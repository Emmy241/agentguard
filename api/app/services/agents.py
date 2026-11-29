"""Agent registry and credential lifecycle (ADR-002).

Callers hold a TenantAccess (router dependency). Every query here is scoped by that tenant's
ID, so an agent or credential ID from another tenant is indistinguishable from a missing one.

Destructive actions (suspend, revoke, credential revoke) follow the shared rule: a dry run
reports the impact without changing anything, the real call needs an exact confirmation, and
the change is audited in the same transaction.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.config import Settings
from app.models import (
    Agent,
    AgentCredential,
    AgentEnvironment,
    AgentStatus,
    Tenant,
    TenantMember,
    User,
)
from app.security import agent_keys
from app.services import approvals


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class ConfirmationError(Exception):
    def __init__(self, expected_hint: str) -> None:
        super().__init__("confirmation does not match")
        self.expected_hint = expected_hint


def _now() -> datetime:
    return datetime.now(UTC)


CredentialState = Literal["active", "expired", "revoked"]


def credential_state(cred: AgentCredential, now: datetime | None = None) -> CredentialState:
    now = now or _now()
    if cred.revoked_at is not None:
        return "revoked"
    if cred.expires_at <= now:
        return "expired"
    return "active"


# --- queries -----------------------------------------------------------------------------


def list_agents(db: DbSession, tenant_id: uuid.UUID) -> list[Agent]:
    return list(db.scalars(select(Agent).where(Agent.tenant_id == tenant_id).order_by(Agent.name)))


def get_agent(db: DbSession, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> Agent:
    agent = db.scalar(select(Agent).where(Agent.tenant_id == tenant_id, Agent.id == agent_id))
    if agent is None:
        raise NotFoundError
    return agent


def credentials_for(db: DbSession, agent: Agent) -> list[AgentCredential]:
    return list(
        db.scalars(
            select(AgentCredential)
            .where(
                AgentCredential.agent_id == agent.id, AgentCredential.tenant_id == agent.tenant_id
            )
            .order_by(AgentCredential.created_at.desc())
        )
    )


def active_credential_counts(db: DbSession, tenant_id: uuid.UUID) -> dict[uuid.UUID, int]:
    rows = db.execute(
        select(AgentCredential.agent_id, func.count())
        .where(
            AgentCredential.tenant_id == tenant_id,
            AgentCredential.revoked_at.is_(None),
            AgentCredential.expires_at > _now(),
        )
        .group_by(AgentCredential.agent_id)
    ).all()
    return {agent_id: count for agent_id, count in rows}


def _active_credentials(db: DbSession, agent: Agent) -> list[AgentCredential]:
    now = _now()
    return [c for c in credentials_for(db, agent) if credential_state(c, now) == "active"]


def _require_member(db: DbSession, tenant_id: uuid.UUID, user_id: uuid.UUID) -> None:
    exists = db.scalar(
        select(TenantMember.id).where(
            TenantMember.tenant_id == tenant_id, TenantMember.user_id == user_id
        )
    )
    if exists is None:
        raise ConflictError("The owner must be a member of this tenant")


# --- create / update ---------------------------------------------------------------------


def create(
    db: DbSession,
    *,
    actor: User,
    tenant: Tenant,
    name: str,
    description: str,
    environment: AgentEnvironment,
    labels: list[str],
    granted_scopes: list[str],
    owner_user_id: uuid.UUID | None,
) -> Agent:
    owner_id = owner_user_id or actor.id
    _require_member(db, tenant.id, owner_id)
    if db.scalar(select(Agent.id).where(Agent.tenant_id == tenant.id, Agent.name == name)):
        raise ConflictError("An agent with that name already exists in this tenant")
    agent = Agent(
        tenant_id=tenant.id,
        name=name,
        description=description,
        environment=environment,
        labels=labels,
        granted_scopes=granted_scopes,
        owner_user_id=owner_id,
        created_by=actor.id,
    )
    db.add(agent)
    db.flush()
    audit.record(
        db,
        action="agent.create",
        actor_id=actor.id,
        tenant_id=tenant.id,
        resource_type="agent",
        resource_id=agent.id,
        details={
            "name": name,
            "environment": environment.value,
            "granted_scopes": granted_scopes,
            "owner_user_id": str(owner_id),
        },
    )
    db.commit()
    db.refresh(agent)
    return agent


def update(db: DbSession, *, actor: User, agent: Agent, changes: dict[str, Any]) -> Agent:
    if agent.status is AgentStatus.REVOKED:
        raise ConflictError("A revoked agent cannot be changed")
    if changes.get("owner_user_id") is not None:
        _require_member(db, agent.tenant_id, changes["owner_user_id"])
    diff: dict[str, Any] = {}
    for key, value in changes.items():
        if value is None or getattr(agent, key) == value:
            continue
        before = getattr(agent, key)
        diff[key] = {"from": _jsonable(before), "to": _jsonable(value)}
        setattr(agent, key, value)
    if diff:
        audit.record(
            db,
            action="agent.update",
            actor_id=actor.id,
            tenant_id=agent.tenant_id,
            resource_type="agent",
            resource_id=agent.id,
            details=diff,
        )
    db.commit()
    db.refresh(agent)
    return agent


def _jsonable(value: Any) -> Any:
    return str(value) if isinstance(value, uuid.UUID) else value


# --- credentials -------------------------------------------------------------------------


@dataclass(frozen=True)
class MintResult:
    credential: AgentCredential
    plaintext: str


def mint_credential(
    db: DbSession,
    settings: Settings,
    *,
    actor: User,
    agent: Agent,
    label: str,
    expires_in_days: int | None,
) -> MintResult:
    if agent.status is AgentStatus.REVOKED:
        raise ConflictError("A revoked agent cannot receive credentials")
    days = expires_in_days or settings.credential_default_days
    if days > settings.credential_max_days:
        raise ConflictError(f"Credentials may last at most {settings.credential_max_days} days")
    # Lock the agent row so concurrent mints cannot exceed the per-agent limit.
    db.execute(select(Agent.id).where(Agent.id == agent.id).with_for_update())
    if len(_active_credentials(db, agent)) >= settings.max_active_credentials_per_agent:
        raise ConflictError(
            f"An agent may hold at most {settings.max_active_credentials_per_agent} active "
            "credentials; revoke one first"
        )
    minted = agent_keys.mint()
    credential = AgentCredential(
        agent_id=agent.id,
        tenant_id=agent.tenant_id,
        key_id=minted.key_id,
        secret_sha256=minted.secret_sha256,
        label=label,
        created_by=actor.id,
        expires_at=_now() + timedelta(days=days),
    )
    db.add(credential)
    db.flush()
    audit.record(
        db,
        action="credential.create",
        actor_id=actor.id,
        tenant_id=agent.tenant_id,
        resource_type="credential",
        resource_id=credential.id,
        details={"agent_id": str(agent.id), "key_id": minted.key_id, "expires_in_days": days},
    )
    db.commit()
    db.refresh(credential)
    return MintResult(credential=credential, plaintext=minted.plaintext)


def get_credential(db: DbSession, agent: Agent, credential_id: uuid.UUID) -> AgentCredential:
    cred = db.scalar(
        select(AgentCredential).where(
            AgentCredential.id == credential_id,
            AgentCredential.agent_id == agent.id,
            AgentCredential.tenant_id == agent.tenant_id,
        )
    )
    if cred is None:
        raise NotFoundError
    return cred


# --- destructive actions -----------------------------------------------------------------

DestructiveName = Literal["agent.suspend", "agent.revoke", "credential.revoke"]


@dataclass(frozen=True)
class ImpactReport:
    action: DestructiveName
    agent: Agent
    credentials_affected: list[str]
    reversible: bool
    confirm_with: str
    applied: bool
    approvals_cancelled: int = 0


def _check_confirmation(confirm: str | None, expected: str, hint: str) -> None:
    if confirm is None or confirm.strip() != expected:
        raise ConfirmationError(hint)


def suspend(
    db: DbSession, *, actor: User, agent: Agent, dry_run: bool, confirm: str | None, reason: str
) -> ImpactReport:
    if agent.status is not AgentStatus.ACTIVE:
        raise ConflictError(f"Only an active agent can be suspended (status: {agent.status})")
    affected = [c.key_id for c in _active_credentials(db, agent)]
    pending = len(approvals.open_for_agent(db, agent))
    report = ImpactReport("agent.suspend", agent, affected, True, agent.name, not dry_run, pending)
    if dry_run:
        return report
    _check_confirmation(confirm, agent.name, "type the agent's name")
    approvals.cancel_for_agent(db, actor=actor, agent=agent, why="agent suspended")
    agent.status = AgentStatus.SUSPENDED
    agent.status_reason = reason or None
    agent.status_changed_at = _now()
    audit.record(
        db,
        action="agent.suspend",
        actor_id=actor.id,
        tenant_id=agent.tenant_id,
        resource_type="agent",
        resource_id=agent.id,
        details={"reason": reason, "credentials_refused": affected},
    )
    db.commit()
    return report


def resume(db: DbSession, *, actor: User, agent: Agent) -> Agent:
    if agent.status is not AgentStatus.SUSPENDED:
        raise ConflictError(f"Only a suspended agent can be resumed (status: {agent.status})")
    agent.status = AgentStatus.ACTIVE
    agent.status_reason = None
    agent.status_changed_at = _now()
    audit.record(
        db,
        action="agent.resume",
        actor_id=actor.id,
        tenant_id=agent.tenant_id,
        resource_type="agent",
        resource_id=agent.id,
    )
    db.commit()
    db.refresh(agent)
    return agent


def revoke_agent(
    db: DbSession, *, actor: User, agent: Agent, dry_run: bool, confirm: str | None, reason: str
) -> ImpactReport:
    if agent.status is AgentStatus.REVOKED:
        raise ConflictError("The agent is already revoked")
    open_creds = [c for c in credentials_for(db, agent) if c.revoked_at is None]
    affected = [c.key_id for c in open_creds]
    pending = len(approvals.open_for_agent(db, agent))
    report = ImpactReport("agent.revoke", agent, affected, False, agent.name, not dry_run, pending)
    if dry_run:
        return report
    _check_confirmation(confirm, agent.name, "type the agent's name")
    approvals.cancel_for_agent(db, actor=actor, agent=agent, why="agent revoked")
    now = _now()
    for cred in open_creds:
        cred.revoked_at = now
        cred.revoked_by = actor.id
    agent.status = AgentStatus.REVOKED
    agent.status_reason = reason or None
    agent.status_changed_at = now
    audit.record(
        db,
        action="agent.revoke",
        actor_id=actor.id,
        tenant_id=agent.tenant_id,
        resource_type="agent",
        resource_id=agent.id,
        details={"reason": reason, "credentials_revoked": affected},
    )
    db.commit()
    return report


def revoke_credential(
    db: DbSession,
    *,
    actor: User,
    agent: Agent,
    credential: AgentCredential,
    dry_run: bool,
    confirm: str | None,
    reason: str,
) -> ImpactReport:
    if credential.revoked_at is not None:
        raise ConflictError("The credential is already revoked")
    report = ImpactReport(
        "credential.revoke", agent, [credential.key_id], False, credential.key_id, not dry_run
    )
    if dry_run:
        return report
    _check_confirmation(confirm, credential.key_id, "type the credential's key ID")
    credential.revoked_at = _now()
    credential.revoked_by = actor.id
    audit.record(
        db,
        action="credential.revoke",
        actor_id=actor.id,
        tenant_id=agent.tenant_id,
        resource_type="credential",
        resource_id=credential.id,
        details={"agent_id": str(agent.id), "key_id": credential.key_id, "reason": reason},
    )
    db.commit()
    return report
