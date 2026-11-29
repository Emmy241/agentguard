"""Activity timeline and Overview metrics, derived only from stored records.

Every Overview number is a count over audit events, agents or approvals, and each one maps
to an Activity (or Agents / Approvals) filter that lists exactly the records it counts.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session as DbSession

from app.models import Agent, AgentStatus, Approval, ApprovalStatus, AuditEvent

GATEWAY_ACTIONS = ("gateway.decision", "gateway.execution")
ACTIVITY_ACTIONS = (*GATEWAY_ACTIONS, "approval.approve", "approval.deny", "approval.cancel")
WINDOW = timedelta(hours=24)


@dataclass(frozen=True)
class ActivityFilter:
    decision: str | None = None  # allow | deny | require_approval
    reason: str | None = None
    agent_id: uuid.UUID | None = None
    tool: str | None = None
    since: datetime | None = None
    action: str | None = None


def _filtered(tenant_id: uuid.UUID, f: ActivityFilter) -> Select[AuditEvent]:
    stmt = select(AuditEvent).where(
        AuditEvent.tenant_id == tenant_id,
        AuditEvent.action.in_(ACTIVITY_ACTIONS if f.action is None else (f.action,)),
    )
    if f.decision:
        stmt = stmt.where(AuditEvent.decision == f.decision)
    if f.reason:
        stmt = stmt.where(AuditEvent.reason_code == f.reason)
    if f.agent_id:
        stmt = stmt.where(AuditEvent.actor_id == f.agent_id)
    if f.tool:
        stmt = stmt.where(AuditEvent.details["tool"].as_string() == f.tool)
    if f.since:
        stmt = stmt.where(AuditEvent.occurred_at >= f.since)
    return stmt


def list_activity(
    db: DbSession, tenant_id: uuid.UUID, f: ActivityFilter, limit: int = 200
) -> list[tuple[AuditEvent, str | None]]:
    """Events newest first, each with the agent's name when the actor is an agent of this
    tenant (names are looked up within the tenant only)."""
    events = list(
        db.scalars(_filtered(tenant_id, f).order_by(AuditEvent.occurred_at.desc()).limit(limit))
    )
    agent_ids = {e.actor_id for e in events if e.actor_type.value == "agent" and e.actor_id}
    names = (
        dict(
            db.execute(
                select(Agent.id, Agent.name).where(
                    Agent.tenant_id == tenant_id, Agent.id.in_(agent_ids)
                )
            ).all()
        )
        if agent_ids
        else {}
    )
    return [(e, names.get(e.actor_id) if e.actor_id else None) for e in events]


def _count(db: DbSession, stmt: Select[Any]) -> int:
    return int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)


def overview(db: DbSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    now = datetime.now(UTC)
    since = now - WINDOW

    def decisions(**kw: Any) -> int:
        return _count(
            db, _filtered(tenant_id, ActivityFilter(action="gateway.decision", since=since, **kw))
        )

    return {
        "window_start": since,
        "generated_at": now,
        "active_agents": _count(
            db,
            select(Agent.id).where(
                Agent.tenant_id == tenant_id, Agent.status == AgentStatus.ACTIVE
            ),
        ),
        "suspended_agents": _count(
            db,
            select(Agent.id).where(
                Agent.tenant_id == tenant_id, Agent.status == AgentStatus.SUSPENDED
            ),
        ),
        "allowed_24h": decisions(decision="allow"),
        "denied_24h": decisions(decision="deny"),
        "approval_required_24h": decisions(decision="require_approval"),
        # Explicit tenant deny rules that matched: calls the policy says must never happen.
        "policy_violations_24h": decisions(decision="deny", reason="policy_denied"),
        "pending_approvals": _count(
            db,
            select(Approval.id).where(
                Approval.tenant_id == tenant_id,
                Approval.status == ApprovalStatus.PENDING,
                Approval.expires_at > now,
            ),
        ),
        "executions_24h": _count(
            db,
            _filtered(
                tenant_id,
                ActivityFilter(action="gateway.execution", reason="executed", since=since),
            ),
        ),
    }
