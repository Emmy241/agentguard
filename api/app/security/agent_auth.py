"""Gateway authentication: resolves the calling agent from its bearer key (ADR-002).

* Only ``Authorization: Bearer agk_<key_id>.<secret>`` is accepted. Session cookies are
  ignored on the gateway, and agent keys are ignored on the management API.
* Unknown key, wrong secret, expired credential, revoked credential and revoked agent all get
  the same ``401`` so a caller cannot tell which check failed.
* A suspended agent has proven its identity, so it gets ``403 agent_suspended``.
* No caching: credential and agent status are read on every request, so revocation and
  suspension take effect on the next call.
* Failed attempts are rate limited per client IP.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select

from app.models import Agent, AgentCredential, AgentStatus, Tenant
from app.security import agent_keys
from app.security.deps import DbDep
from app.security.rate_limit import SlidingWindowLimiter

log = logging.getLogger("agentguard.gateway.auth")

_LAST_USED_RESOLUTION = timedelta(seconds=60)
# A well-formed hash that matches no secret: unknown key IDs still pay for one comparison.
_NO_MATCH = "0" * 64

UNAUTHENTICATED = HTTPException(
    status.HTTP_401_UNAUTHORIZED,
    "unauthenticated",
    headers={"WWW-Authenticate": 'Bearer realm="agentguard-gateway"'},
)
SUSPENDED = HTTPException(status.HTTP_403_FORBIDDEN, "agent_suspended")


class GatewayAuthLimiter:
    def __init__(self, failures_per_minute: int) -> None:
        self._limiter = SlidingWindowLimiter(failures_per_minute, 60)

    def retry_after(self, ip: str) -> int:
        return self._limiter.retry_after(ip)

    def failed(self, ip: str) -> None:
        self._limiter.hit(ip)


@dataclass(frozen=True)
class AgentIdentity:
    agent: Agent
    credential: AgentCredential
    tenant: Tenant


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def get_agent_identity(request: Request, db: DbDep) -> AgentIdentity:
    limiter: GatewayAuthLimiter = request.app.state.gateway_auth_limiter
    ip = _client_ip(request)
    wait = limiter.retry_after(ip)
    if wait:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too_many_failed_authentications",
            headers={"Retry-After": str(wait)},
        )

    def fail(reason: str, key_id: str | None = None) -> HTTPException:
        limiter.failed(ip)
        log.warning("gateway authentication failed", extra={"reason": reason, "key_id": key_id})
        return UNAUTHENTICATED

    parsed = agent_keys.parse_authorization(request.headers.get("authorization"))
    if parsed is None:
        raise fail("missing_or_malformed")

    row = db.execute(
        select(AgentCredential, Agent, Tenant)
        .join(Agent, Agent.id == AgentCredential.agent_id)
        .join(Tenant, Tenant.id == Agent.tenant_id)
        .where(AgentCredential.key_id == parsed.key_id)
    ).one_or_none()
    stored = row[0].secret_sha256 if row else _NO_MATCH
    if not agent_keys.secret_matches(stored, parsed.secret) or row is None:
        raise fail("unknown_key_or_wrong_secret", parsed.key_id)
    credential, agent, tenant = row

    now = datetime.now(UTC)
    if credential.tenant_id != agent.tenant_id:  # defence in depth; enforced at mint
        raise fail("tenant_mismatch", parsed.key_id)
    if credential.revoked_at is not None:
        raise fail("credential_revoked", parsed.key_id)
    if credential.expires_at <= now:
        raise fail("credential_expired", parsed.key_id)
    if agent.status is AgentStatus.REVOKED:
        raise fail("agent_revoked", parsed.key_id)
    if agent.status is AgentStatus.SUSPENDED:
        log.warning("suspended agent refused", extra={"agent_id": str(agent.id)})
        raise SUSPENDED

    if credential.last_used_at is None or now - credential.last_used_at >= _LAST_USED_RESOLUTION:
        credential.last_used_at = now
        db.commit()
    return AgentIdentity(agent=agent, credential=credential, tenant=tenant)


AgentDep = Annotated[AgentIdentity, Depends(get_agent_identity)]
