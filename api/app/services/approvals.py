"""Approvals bound to exact calls (ADR-003).

Lifecycle: pending -> approved | denied | cancelled; approved -> consumed | cancelled.
"Expired" is never stored: anything past ``expires_at`` simply cannot be decided or used.

* **Request:** raised by the gateway when a decision is ``require_approval``. It stores the
  agent, the tool version, the canonical arguments and their hash, the resource and an expiry.
* **Decision:** a member with ``approvals.decide`` approves or denies. Separation of duties:
  the agent's owner cannot decide their own agent's requests. Approving also requires typing
  the first 8 characters of the parameter hash, proving the approver saw *these* arguments.
* **Use:** the agent repeats the same call with ``approval_id``. ``consume`` is one UPDATE that
  checks status, expiry, agent, tool version, parameter hash and resource together; zero rows
  means replay, changed parameters, expiry, another agent, a new tool version or a cancelled
  approval, and they are all the same ``approval_invalid``.
* **Cancellation:** suspending or revoking the agent cancels its open approvals.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import ActorType, Agent, Approval, ApprovalStatus, AuditOutcome, User

CONFIRM_PREFIX = 8
OPEN = (ApprovalStatus.PENDING, ApprovalStatus.APPROVED)


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class SeparationOfDutiesError(Exception):
    pass


class ConfirmationError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def effective_status(approval: Approval, now: datetime | None = None) -> str:
    if approval.status in OPEN and approval.expires_at <= (now or _now()):
        return "expired"
    return approval.status.value


def create(
    db: DbSession,
    *,
    agent: Agent,
    key_id: str,
    tool_id: uuid.UUID,
    tool_name: str,
    tool_version_id: uuid.UUID,
    tool_version: int,
    risk_tier: str,
    params_canonical: str,
    params_sha256: str,
    resource_type: str,
    resource_ref: str,
    policy_version_id: uuid.UUID | None,
    reason_code: str,
    correlation_id: str,
    ttl_minutes: int,
) -> Approval:
    """Adds the request to the current transaction (the gateway commits it together with its
    audited decision)."""
    now = _now()
    approval = Approval(
        tenant_id=agent.tenant_id,
        agent_id=agent.id,
        credential_key_id=key_id,
        tool_id=tool_id,
        tool_name=tool_name,
        tool_version_id=tool_version_id,
        tool_version=tool_version,
        risk_tier=risk_tier,
        params_canonical=params_canonical,
        params_sha256=params_sha256,
        resource_type=resource_type,
        resource_ref=resource_ref,
        policy_version_id=policy_version_id,
        reason_code=reason_code,
        correlation_id=correlation_id,
        requested_at=now,
        expires_at=now + timedelta(minutes=ttl_minutes),
    )
    db.add(approval)
    db.flush()
    return approval


def consume(
    db: DbSession,
    *,
    approval_id: uuid.UUID,
    agent: Agent,
    tool_version_id: uuid.UUID,
    params_sha256: str,
    resource_ref: str,
) -> uuid.UUID | None:
    """Atomically use an approval exactly once. Returns its ID, or None if any binding fails.
    The caller commits (together with the audited decision)."""
    now = _now()
    return db.scalar(
        update(Approval)
        .where(
            Approval.id == approval_id,
            Approval.tenant_id == agent.tenant_id,
            Approval.agent_id == agent.id,
            Approval.status == ApprovalStatus.APPROVED,
            Approval.expires_at > now,
            Approval.tool_version_id == tool_version_id,
            Approval.params_sha256 == params_sha256,
            Approval.resource_ref == resource_ref,
        )
        .values(status=ApprovalStatus.CONSUMED, consumed_at=now)
        .returning(Approval.id)
    )


# --- human decisions ---------------------------------------------------------------------


def list_for_tenant(
    db: DbSession, tenant_id: uuid.UUID, status: str | None, limit: int = 200
) -> list[Approval]:
    stmt = select(Approval).where(Approval.tenant_id == tenant_id)
    now = _now()
    if status == "expired":
        stmt = stmt.where(Approval.status.in_(OPEN), Approval.expires_at <= now)
    elif status in ("pending", "approved"):
        stmt = stmt.where(Approval.status == ApprovalStatus(status), Approval.expires_at > now)
    elif status is not None:
        stmt = stmt.where(Approval.status == ApprovalStatus(status))
    return list(db.scalars(stmt.order_by(Approval.requested_at.desc()).limit(limit)))


def get(db: DbSession, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> Approval:
    approval = db.scalar(
        select(Approval).where(Approval.tenant_id == tenant_id, Approval.id == approval_id)
    )
    if approval is None:
        raise NotFoundError
    return approval


def _decidable(db: DbSession, approval: Approval, actor: User) -> None:
    # Lock the row so a decision cannot race another decision or a cancellation.
    db.execute(select(Approval.id).where(Approval.id == approval.id).with_for_update())
    db.refresh(approval)
    state = effective_status(approval)
    if state != "pending":
        raise ConflictError(f"This request is {state} and can no longer be decided")
    if approval.agent.owner_user_id == actor.id:
        raise SeparationOfDutiesError


def approve(db: DbSession, *, actor: User, approval: Approval, confirm: str, note: str) -> Approval:
    _decidable(db, approval, actor)
    if confirm.strip().lower() != approval.params_sha256[:CONFIRM_PREFIX]:
        raise ConfirmationError
    approval.status = ApprovalStatus.APPROVED
    approval.decided_by = actor.id
    approval.decided_at = _now()
    approval.decision_note = note
    _audit_decision(db, actor, approval, "approval.approve", AuditOutcome.SUCCESS)
    db.commit()
    db.refresh(approval)
    return approval


def deny(db: DbSession, *, actor: User, approval: Approval, note: str) -> Approval:
    _decidable(db, approval, actor)
    approval.status = ApprovalStatus.DENIED
    approval.decided_by = actor.id
    approval.decided_at = _now()
    approval.decision_note = note
    _audit_decision(db, actor, approval, "approval.deny", AuditOutcome.SUCCESS)
    db.commit()
    db.refresh(approval)
    return approval


def _audit_decision(
    db: DbSession, actor: User, approval: Approval, action: str, outcome: AuditOutcome
) -> None:
    audit.record(
        db,
        action=action,
        outcome=outcome,
        actor_id=actor.id,
        tenant_id=approval.tenant_id,
        resource_type="approval",
        resource_id=approval.id,
        details={
            "agent_id": str(approval.agent_id),
            "tool": approval.tool_name,
            "tool_version": approval.tool_version,
            "params_sha256": approval.params_sha256,
            "note": approval.decision_note,
        },
        gateway={"tool_version_id": approval.tool_version_id, "approval_id": approval.id},
    )


# --- cancellation ------------------------------------------------------------------------


def open_for_agent(db: DbSession, agent: Agent) -> list[Approval]:
    return list(
        db.scalars(
            select(Approval).where(
                Approval.agent_id == agent.id,
                Approval.tenant_id == agent.tenant_id,
                Approval.status.in_(OPEN),
                Approval.expires_at > _now(),
            )
        )
    )


def cancel_for_agent(db: DbSession, *, actor: User, agent: Agent, why: str) -> int:
    """Cancels open approvals in the current transaction; the caller commits."""
    open_ids = [a.id for a in open_for_agent(db, agent)]
    if not open_ids:
        return 0
    db.execute(
        update(Approval)
        .where(Approval.id.in_(open_ids), Approval.status.in_(OPEN))
        .values(status=ApprovalStatus.CANCELLED, decision_note=why)
    )
    audit.record(
        db,
        action="approval.cancel",
        actor_type=ActorType.USER,
        actor_id=actor.id,
        tenant_id=agent.tenant_id,
        resource_type="agent",
        resource_id=agent.id,
        details={"approvals": [str(i) for i in open_ids], "reason": why},
    )
    return len(open_ids)
