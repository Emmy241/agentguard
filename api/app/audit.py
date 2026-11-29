"""Audit trail for material actions. Details are redacted and must never carry passwords,
tokens, keys, argument values or tool output (gateway rows store hashes and sizes)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session as DbSession

from app.logging_config import request_id_var
from app.models import ActorType, AuditEvent, AuditOutcome
from app.security.redaction import redact

GATEWAY_FIELDS = frozenset(
    {
        "tool_id",
        "tool_version_id",
        "decision",
        "reason_code",
        "policy_version_id",
        "policy_sha256",
        "bundle_version",
        "params_sha256",
        "latency_ms",
        "approval_id",
    }
)


def record(
    db: DbSession,
    *,
    action: str,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    actor_type: ActorType = ActorType.USER,
    actor_id: uuid.UUID | None = None,
    tenant_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | str | None = None,
    details: dict[str, Any] | None = None,
    correlation_id: str | None = None,
    gateway: dict[str, Any] | None = None,
) -> AuditEvent:
    """Add an audit event to the current transaction (the caller commits)."""
    extra = gateway or {}
    unknown = set(extra) - GATEWAY_FIELDS
    if unknown:
        raise ValueError(f"unknown gateway audit fields: {sorted(unknown)}")
    event = AuditEvent(
        action=action,
        outcome=outcome,
        actor_type=actor_type,
        actor_id=actor_id,
        tenant_id=tenant_id,
        resource_type=resource_type,
        resource_id=str(resource_id)[:64] if resource_id is not None else None,
        correlation_id=correlation_id or request_id_var.get(),
        details=redact(details or {}),
        **extra,
    )
    db.add(event)
    return event
