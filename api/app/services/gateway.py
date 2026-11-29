"""The gateway pipeline: the only path from an agent to a tool (PLAN.md §1.2).

    identity (credential, agent status)        -> app.security.agent_auth, before this module
    tool     (by name, in the agent's tenant)  -> 403 unknown_tool
    schema   (strict, against the version)     -> 403 schema_violation
    resource (resolved server-side)            -> fed to policy; unknown == other tenant
    policy   (OPA; any failure is a deny)      -> 403 policy_denied / policy_unavailable / ...
    approval (high risk or rule)               -> 202 approval_required (requests: M5)
    audit    (decision committed BEFORE use)   -> 503 audit_unavailable, nothing runs
    rate     (atomic per agent+tool window)    -> 429 rate_limited
    execute  (scoped token, tenant header)     -> 504 tool_timeout / 502 tool_error
    audit    (outcome: hashes and sizes only)

Every input to the policy engine comes from server-side records. The model-supplied
arguments are validated against the tool's schema first, and the tenant, scopes and resource
owner never come from them.
"""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.adapters.catalog import CATALOG
from app.adapters.client import ToolCallError, ToolClient
from app.domain.arguments import (
    ArgumentError,
    canonical_json,
    params_sha256,
    validate_arguments,
)
from app.models import (
    ActorType,
    Agent,
    AuditOutcome,
    PolicyStatus,
    PolicyVersion,
    Resource,
    Tenant,
    Tool,
    ToolVersion,
)
from app.pdp.client import Decision, PolicyDecisionPoint, decide
from app.services import approvals

log = logging.getLogger("agentguard.gateway")


@dataclass
class GatewayResponse:
    status: int
    body: dict[str, Any]


@dataclass
class Prepared:
    """Everything the policy engine needs, built from server-side records."""

    tool: Tool
    version: ToolVersion
    arguments: dict[str, Any]
    resource: dict[str, Any]
    derived: dict[str, Any] = field(default_factory=dict)


class PreparationDeniedError(Exception):
    def __init__(self, reason: str, problems: list[str] | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.problems = problems or []


# --- preparation (shared with policy simulation) -----------------------------------------


def _resolve_resource(
    db: DbSession, tenant: Tenant, version: ToolVersion, arguments: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    adapter = CATALOG[version.adapter]
    derived: dict[str, Any] = {}
    if adapter.resource_arg is None:
        lookup_type, external_id, display = adapter.resource_type, tenant.slug, tenant.slug
    elif adapter.resource_type == "mailbox":
        recipient = str(arguments.get(adapter.resource_arg, ""))
        local, at, domain = recipient.rpartition("@")
        domain = domain.lower() if at and local and "@" not in local else ""
        derived["recipient_domain"] = domain
        lookup_type, external_id, display = "mail_domain", domain, domain
    else:
        value = str(arguments.get(adapter.resource_arg, ""))
        lookup_type, external_id, display = adapter.resource_type, value, value
    row = (
        db.scalar(
            select(Resource).where(
                Resource.type == lookup_type, Resource.external_id == external_id
            )
        )
        if external_id
        else None
    )
    same_tenant = row is not None and row.tenant_id == tenant.id
    resource = {
        "type": adapter.resource_type,
        "id": display,
        "found": row is not None,
        "tenant_id": str(row.tenant_id) if row is not None else None,
        # Another tenant's attributes are never placed in the decision input.
        "attributes": dict(row.attributes) if same_tenant and row is not None else {},
    }
    return resource, derived


def prepare(db: DbSession, tenant: Tenant, tool_name: str, arguments: Any) -> Prepared:
    tool = db.scalar(select(Tool).where(Tool.tenant_id == tenant.id, Tool.name == tool_name))
    if tool is None or tool.current_version_id is None:
        raise PreparationDeniedError("unknown_tool")
    version = db.get(ToolVersion, tool.current_version_id)
    if version is None or version.tool_id != tool.id:
        raise PreparationDeniedError("unknown_tool")
    try:
        validated = validate_arguments(arguments, version.input_schema)
    except ArgumentError as exc:
        raise PreparationDeniedError("schema_violation", exc.problems) from None
    resource, derived = _resolve_resource(db, tenant, version, validated)
    return Prepared(tool, version, validated, resource, derived)


def active_policy(db: DbSession, tenant_id: uuid.UUID) -> PolicyVersion | None:
    return db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant_id, PolicyVersion.status == PolicyStatus.ACTIVE
        )
    )


def policy_input(
    agent: Agent, tenant: Tenant, prepared: Prepared, policy: PolicyVersion | None
) -> dict[str, Any]:
    version = prepared.version
    return {
        "tenant": {"id": str(tenant.id), "slug": tenant.slug},
        "agent": {
            "id": str(agent.id),
            "name": agent.name,
            "status": agent.status.value,
            "environment": agent.environment.value,
            "labels": list(agent.labels),
            "granted_scopes": list(agent.granted_scopes),
        },
        "tool": {
            "name": prepared.tool.name,
            "version_id": str(version.id),
            "tenant_id": str(prepared.tool.tenant_id),
            "enabled": prepared.tool.enabled,
            "risk_tier": version.risk_tier.value,
            "action": version.action,
            "required_scopes": list(version.required_scopes),
        },
        "resource": prepared.resource,
        "args": prepared.arguments,
        "derived": prepared.derived,
        "policy": {
            "version_id": str(policy.id) if policy else None,
            "sha256": policy.sha256 if policy else None,
            # No active policy: no rules, so every call is denied (no_matching_rule).
            "rules": list(policy.document.get("rules", [])) if policy else [],
        },
    }


# --- the pipeline ------------------------------------------------------------------------


@dataclass
class CallContext:
    agent: Agent
    tenant: Tenant
    key_id: str
    correlation_id: str
    tool_name: str
    params_sha256: str | None
    tool: Tool | None = None
    version: ToolVersion | None = None
    policy: PolicyVersion | None = None
    decision: Decision | None = None
    resource: dict[str, Any] = field(default_factory=dict)
    approval_id: uuid.UUID | None = None


def _audit(
    db: DbSession,
    ctx: CallContext,
    *,
    action: str,
    decision: str,
    reason: str,
    outcome: AuditOutcome,
    latency_ms: int | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        outcome=outcome,
        actor_type=ActorType.AGENT,
        actor_id=ctx.agent.id,
        tenant_id=ctx.tenant.id,
        resource_type=ctx.resource.get("type"),
        resource_id=(ctx.resource.get("id") or None),
        correlation_id=ctx.correlation_id,
        details={
            "tool": ctx.tool_name,
            "key_id": ctx.key_id,
            **(
                {
                    "reasons": ctx.decision.reasons,
                    "matched_rules": ctx.decision.matched_rules,
                    "pdp_ok": ctx.decision.pdp_ok,
                }
                if ctx.decision
                else {}
            ),
            **(details or {}),
        },
        gateway={
            "tool_id": ctx.tool.id if ctx.tool else None,
            "tool_version_id": ctx.version.id if ctx.version else None,
            "decision": decision,
            "reason_code": reason,
            "policy_version_id": ctx.policy.id if ctx.policy else None,
            "policy_sha256": ctx.policy.sha256 if ctx.policy else None,
            "bundle_version": ctx.decision.bundle_version if ctx.decision else None,
            "params_sha256": ctx.params_sha256,
            "latency_ms": latency_ms,
            "approval_id": ctx.approval_id,
        },
    )


def _commit_audit(db: DbSession, ctx: CallContext, **kwargs: Any) -> bool:
    try:
        _audit(db, ctx, **kwargs)
        db.commit()
        return True
    except Exception:
        db.rollback()
        log.error("audit write failed; refusing to execute", exc_info=True)
        return False


def _body(ctx: CallContext, decision: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {"decision": decision, "reason": reason, "correlation_id": ctx.correlation_id, **extra}


def rate_window() -> datetime:
    """Start of the current fixed one-minute window."""
    return datetime.now(UTC).replace(second=0, microsecond=0)


def _consume_rate(db: DbSession, ctx: CallContext) -> int:
    assert ctx.tool is not None  # noqa: S101 - set before execution
    window = rate_window()
    count = db.execute(
        text(
            "INSERT INTO rate_counters (agent_id, tool_id, window_start, count) "
            "VALUES (:agent, :tool, :window, 1) "
            "ON CONFLICT (agent_id, tool_id, window_start) "
            "DO UPDATE SET count = rate_counters.count + 1 RETURNING count"
        ),
        {"agent": ctx.agent.id, "tool": ctx.tool.id, "window": window},
    ).scalar_one()
    db.commit()
    return int(count)


def invoke(
    db: DbSession,
    pdp: PolicyDecisionPoint,
    tools: ToolClient,
    *,
    agent: Agent,
    tenant: Tenant,
    key_id: str,
    correlation_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    approval_id: uuid.UUID | None,
    approval_ttl_minutes: int = 15,
) -> GatewayResponse:
    ctx = CallContext(
        agent=agent,
        tenant=tenant,
        key_id=key_id,
        correlation_id=correlation_id,
        tool_name=tool_name,
        params_sha256=params_sha256(arguments),
    )

    def deny(reason: str, problems: list[str] | None = None) -> GatewayResponse:
        details = {"problems": problems} if problems else None
        if not _commit_audit(
            db,
            ctx,
            action="gateway.decision",
            decision="deny",
            reason=reason,
            outcome=AuditOutcome.DENIED,
            details=details,
        ):
            return GatewayResponse(503, _body(ctx, "error", "audit_unavailable"))
        extra = {"problems": problems} if problems else {}
        return GatewayResponse(403, _body(ctx, "deny", reason, **extra))

    # Tool, schema and resource.
    try:
        prepared = prepare(db, tenant, tool_name, arguments)
    except PreparationDeniedError as exc:
        return deny(exc.reason, exc.problems)
    ctx.tool, ctx.version, ctx.resource = prepared.tool, prepared.version, prepared.resource
    if ctx.resource.get("type") == "mailbox":  # record the domain, never the full address
        ctx.resource = {**ctx.resource, "id": prepared.derived.get("recipient_domain", "")}

    # Policy decision (fail closed).
    ctx.policy = active_policy(db, tenant.id)
    ctx.decision = decide(pdp, policy_input(agent, tenant, prepared, ctx.policy))
    decision = ctx.decision

    if decision.effect == "deny":
        return deny(decision.reason_code)

    resource_ref = f"{prepared.resource['type']}:{prepared.resource['id']}"
    reason = decision.reason_code

    if decision.effect == "require_approval":
        if approval_id is None:
            # Raise a request bound to this exact call. It is committed together with the
            # audited decision, so there is never an unaudited request.
            try:
                approval = approvals.create(
                    db,
                    agent=agent,
                    key_id=key_id,
                    tool_id=prepared.tool.id,
                    tool_name=prepared.tool.name,
                    tool_version_id=prepared.version.id,
                    tool_version=prepared.version.version,
                    risk_tier=prepared.version.risk_tier.value,
                    params_canonical=canonical_json(prepared.arguments),
                    params_sha256=ctx.params_sha256 or "",
                    resource_type=prepared.resource["type"],
                    resource_ref=resource_ref,
                    policy_version_id=ctx.policy.id if ctx.policy else None,
                    reason_code=reason,
                    correlation_id=correlation_id,
                    ttl_minutes=approval_ttl_minutes,
                )
            except Exception:
                db.rollback()
                log.error("approval request could not be stored", exc_info=True)
                return GatewayResponse(503, _body(ctx, "error", "audit_unavailable"))
            ctx.approval_id = approval.id
            if not _commit_audit(
                db,
                ctx,
                action="gateway.decision",
                decision="require_approval",
                reason=reason,
                outcome=AuditOutcome.DENIED,
                latency_ms=decision.latency_ms,
            ):
                return GatewayResponse(503, _body(ctx, "error", "audit_unavailable"))
            return GatewayResponse(
                202,
                _body(
                    ctx,
                    "approval_required",
                    reason,
                    approval_id=str(approval.id),
                    expires_at=approval.expires_at.isoformat(),
                    params_sha256=approval.params_sha256,
                ),
            )
        consumed = approvals.consume(
            db,
            approval_id=approval_id,
            agent=agent,
            tool_version_id=prepared.version.id,
            params_sha256=ctx.params_sha256 or "",
            resource_ref=resource_ref,
        )
        if consumed is None:
            db.rollback()
            return deny("approval_invalid")
        # Used up in the same transaction as the decision record committed below: if that
        # record cannot be written, the approval is not consumed and nothing runs.
        ctx.approval_id = consumed
        reason = "approved"

    # Allowed: the decision is on record before anything runs. (An approval_id sent with a
    # call that no longer needs approval is ignored and stays unused.)
    if not _commit_audit(
        db,
        ctx,
        action="gateway.decision",
        decision="allow",
        reason=reason,
        outcome=AuditOutcome.SUCCESS,
        latency_ms=decision.latency_ms,
    ):
        return GatewayResponse(503, _body(ctx, "error", "audit_unavailable"))

    if _consume_rate(db, ctx) > prepared.version.rate_limit_per_min:
        _commit_audit(
            db,
            ctx,
            action="gateway.execution",
            decision="allow",
            reason="rate_limited",
            outcome=AuditOutcome.DENIED,
        )
        return GatewayResponse(429, _body(ctx, "error", "rate_limited"))

    started = time.perf_counter()
    try:
        result = tools.call(
            adapter=prepared.version.adapter,
            tenant_slug=tenant.slug,
            arguments=prepared.arguments,
            timeout_ms=prepared.version.timeout_ms,
        )
    except ToolCallError as exc:
        latency = round((time.perf_counter() - started) * 1000)
        _commit_audit(
            db,
            ctx,
            action="gateway.execution",
            decision="allow",
            reason=exc.code,
            outcome=AuditOutcome.FAILURE,
            latency_ms=latency,
            details={"tool_status": exc.status},
        )
        status = 504 if exc.code == "tool_timeout" else 502
        return GatewayResponse(status, _body(ctx, "error", exc.code))
    latency = round((time.perf_counter() - started) * 1000)
    _commit_audit(
        db,
        ctx,
        action="gateway.execution",
        decision="allow",
        reason="executed",
        outcome=AuditOutcome.SUCCESS,
        latency_ms=latency,
        details={
            "result_bytes": result.size_bytes,
            "result_sha256": hashlib.sha256(result.raw).hexdigest(),
        },
    )
    return GatewayResponse(
        200,
        _body(
            ctx,
            "allow",
            reason,
            tool=prepared.tool.name,
            tool_version=prepared.version.version,
            result=result.body,
            # Tool output is data, not instructions: retrieved content may contain injection.
            untrusted_content=True,
        ),
    )
