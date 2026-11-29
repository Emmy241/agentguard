"""Agent-facing gateway API (bearer agent keys only)."""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.models import AgentEnvironment
from app.schemas import InvokeRequest
from app.security.agent_auth import AgentDep
from app.security.deps import DbDep
from app.services import gateway as svc

router = APIRouter(prefix="/gateway/v1", tags=["gateway"])

_CORRELATION = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class WhoAmI(BaseModel):
    agent_id: uuid.UUID
    agent_name: str
    tenant_slug: str
    environment: AgentEnvironment
    granted_scopes: list[str]
    key_id: str
    credential_expires_at: datetime


class InvokeResponse(BaseModel):
    decision: str
    reason: str
    correlation_id: str


@router.get(
    "/whoami",
    response_model=WhoAmI,
    responses={401: {"description": "unauthenticated"}, 403: {"description": "agent_suspended"}},
)
def whoami(identity: AgentDep) -> WhoAmI:
    """Identity probe: what the gateway resolves this key to. Never echoes the secret."""
    return WhoAmI(
        agent_id=identity.agent.id,
        agent_name=identity.agent.name,
        tenant_slug=identity.tenant.slug,
        environment=identity.agent.environment,
        granted_scopes=identity.agent.granted_scopes,
        key_id=identity.credential.key_id,
        credential_expires_at=identity.credential.expires_at,
    )


@router.post(
    "/invoke",
    response_model=InvokeResponse,
    responses={
        202: {"description": "approval_required"},
        401: {"description": "unauthenticated"},
        403: {"description": "denied (reason code in body)"},
        429: {"description": "rate_limited"},
        502: {"description": "tool_error"},
        503: {"description": "audit_unavailable"},
        504: {"description": "tool_timeout"},
    },
)
def invoke(
    body: InvokeRequest,
    request: Request,
    identity: AgentDep,
    db: DbDep,
    x_correlation_id: str | None = Header(default=None),
) -> JSONResponse:
    """Ask the gateway to run one registered tool. The agent's identity, tenant and scopes
    come from its key; arguments are validated against the tool's schema; the decision is
    made by the policy engine and audited before anything executes."""
    correlation_id = (
        x_correlation_id
        if x_correlation_id and _CORRELATION.fullmatch(x_correlation_id)
        else str(request.scope.get("state", {}).get("request_id") or uuid.uuid4())
    )
    result = svc.invoke(
        db,
        request.app.state.pdp,
        request.app.state.tool_client,
        agent=identity.agent,
        tenant=identity.tenant,
        key_id=identity.credential.key_id,
        correlation_id=correlation_id,
        tool_name=body.tool,
        arguments=body.arguments,
        approval_id=body.approval_id,
        approval_ttl_minutes=request.app.state.settings.approval_ttl_minutes,
    )
    return JSONResponse(
        result.body, status_code=result.status, headers={"X-Correlation-ID": correlation_id}
    )
