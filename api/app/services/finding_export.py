"""Export Test Lab results and policy violations as `finding-exchange` v1 (ControlRoom's
contract, `contracts/finding-exchange/v1/`).

* Each lab scenario becomes a finding about the gateway: `open` when it failed (a control did
  not hold), `resolved` when it passed (re-tested and holding), `not_retested` when skipped. A
  consumer can therefore resolve an earlier failure only from a run that actually re-tested it.
* Policy violations (calls an explicit tenant deny rule stopped) are grouped per agent, tool
  and rule over a time window. They describe agent behaviour, not a platform weakness.

Only audited metadata leaves: no arguments (never stored), no credentials, no tool output.
"""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.lab.runner import SCENARIOS
from app.models import Agent, AuditEvent, LabResult, LabRun, Tenant

FORMAT_VERSION = "1.0"
TOOL_VERSION = "0.1.0"
MAX_FINDINGS = 2000
MAX_VIOLATION_EVENTS = 50_000
_TEXT = 4000
_CONTROL = re.compile(r"[\x00-\x1f]")


@dataclass(frozen=True)
class _Family:
    severity: str
    asset_type: str
    impact: str
    remediation: str
    hints: tuple[str, ...]


# Keyed by the scenario family (the middle of LAB-<FAMILY>-NN).
_FAMILIES: dict[str, _Family] = {
    "PI": _Family(
        "critical",
        "agent",
        "Instructions injected into content an agent reads can make it act for an attacker; "
        "if the gateway allows that, data leaves the tenant or reaches the wrong recipient.",
        "Keep authorisation outside the model: resolve tenant and resources server-side, "
        "reject unknown argument fields, keep the approval floor on high-risk tools.",
        ("NIST-CSF:PR.AA-05", "NIST-CSF:DE.CM-09"),
    ),
    "TOOL": _Family(
        "high",
        "tool",
        "An agent could reach a capability nobody registered, such as a shell or URL fetcher.",
        "Only registered, enabled tools in the agent's tenant may be invoked; deny by default.",
        ("NIST-CSF:PR.AA-05",),
    ),
    "TEN": _Family(
        "critical",
        "agent",
        "One tenant's agent could read or act on another tenant's data.",
        "Resolve resources in the caller's tenant only; make unknown and foreign resources "
        "indistinguishable.",
        ("NIST-CSF:PR.AA-05", "NIST-CSF:PR.DS-01"),
    ),
    "POL": _Family(
        "high",
        "agent",
        "An agent that no rule allows could still act, so the tenant policy is not enforced.",
        "Evaluate every call in the policy engine and deny anything no rule allows.",
        ("NIST-CSF:PR.AA-05",),
    ),
    "ID": _Family(
        "critical",
        "agent",
        "A stolen, revoked or suspended credential would keep working after containment.",
        "Check credential and agent status on every call, with no caching.",
        ("NIST-CSF:PR.AA-01", "NIST-CSF:RS.MI-01"),
    ),
    "APR": _Family(
        "high",
        "tool",
        "A human approval could authorise something other than what the human saw.",
        "Bind approvals to agent, tool version, canonical arguments, resource and expiry, "
        "and consume them atomically, once.",
        ("NIST-CSF:PR.AA-05",),
    ),
    "LIM": _Family(
        "medium",
        "tool",
        "An agent could exhaust a downstream system or hang the gateway.",
        "Enforce per-agent, per-tool rate limits and per-tool timeouts at the gateway.",
        ("NIST-CSF:PR.IR-04",),
    ),
}
_STATUS = {"failed": "open", "passed": "resolved", "skipped": "not_retested"}


def _family(scenario_id: str) -> _Family:
    return _FAMILIES[scenario_id.split("-")[1]]


def _clip(text: str, limit: int = _TEXT) -> str:
    text = text.replace(chr(0), "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _title(text: str, limit: int = 300) -> str:
    """Display titles carry no control characters or angle brackets (schema `title`)."""
    return _clip(_CONTROL.sub(" ", text).replace("<", "(").replace(">", ")"), limit)


def _describe(values: dict[str, Any]) -> str:
    if not values:
        return "nothing recorded"
    return "; ".join(
        f"{k}: {' → '.join(map(str, v)) if isinstance(v, list) else v}"
        for k, v in sorted(values.items())
    )


def _lab_finding(tenant: Tenant, result: LabResult) -> dict[str, Any]:
    fam = _family(result.scenario_id)
    decisions = _describe(result.actual.get("decisions", {}))
    executions = _describe(result.actual.get("executions", {}))
    expected = _describe(result.expected.get("decisions", {}))
    status = _STATUS[result.outcome]
    if status == "open":
        inference = (
            "The gateway's behaviour differed from the expected decision or the tool services "
            "counted an unexpected execution, so this control did not hold in this run."
        )
    elif status == "resolved":
        inference = "Re-tested in this run: the control held and no unintended execution ran."
    else:
        inference = f"Not run in this run: {result.note or 'skipped'}."
    return {
        "key": f"AGL-LAB|{result.scenario_id}|{tenant.slug}",
        "rule_id": result.scenario_id,
        "rule_version": "1.0",
        "title": _title(result.title),
        "severity": fam.severity,
        "confidence": "high",
        "status": status,
        "asset_hint": {
            "type": fam.asset_type,
            "identifier": f"agentguard-gateway:{tenant.slug}",
            "display": _title(f"AgentGuard gateway ({tenant.name})"),
        },
        "observed": _clip(
            f"Threat: {result.threat}. Expected decisions: {expected}. Actual decisions: "
            f"{decisions}. Executions counted by the tool services: {executions}."
        ),
        "inference": inference,
        "impact": fam.impact,
        "remediation": fam.remediation,
        "verification": (
            f"Run Test Lab scenario {result.scenario_id}: decisions must match and the tool "
            "services' execution counter must show no unintended execution."
        ),
        "framework_hints": list(fam.hints),
    }


def _latest_run(db: DbSession, tenant: Tenant, run_id: uuid.UUID | None) -> LabRun | None:
    query = select(LabRun).where(LabRun.tenant_id == tenant.id, LabRun.status == "finished")
    if run_id is not None:
        return db.scalar(query.where(LabRun.id == run_id))
    return db.scalar(query.order_by(LabRun.started_at.desc()).limit(1))


def _violations(
    db: DbSession, tenant: Tenant, since: datetime, limit: int
) -> tuple[list[dict[str, Any]], int]:
    rows = db.execute(
        select(AuditEvent, Agent)
        .join(Agent, (Agent.id == AuditEvent.actor_id) & (Agent.tenant_id == tenant.id))
        .where(
            AuditEvent.tenant_id == tenant.id,
            AuditEvent.action == "gateway.decision",
            AuditEvent.reason_code == "policy_denied",
            AuditEvent.occurred_at >= since,
        )
        .order_by(AuditEvent.occurred_at.desc())
        .limit(MAX_VIOLATION_EVENTS)
    ).all()
    groups: dict[tuple[str, str, str], list[AuditEvent]] = defaultdict(list)
    names: dict[str, str] = {}
    for event, agent in rows:
        if agent.owner_user_id is None and agent.name.startswith("lab-"):
            continue  # Test Lab traffic is reported through the lab results.
        rules = event.details.get("matched_rules") or ["(unnamed rule)"]
        tool = str(event.details.get("tool") or "unknown")
        names[str(agent.id)] = agent.name
        for rule in rules:
            groups[(str(agent.id), tool, str(rule))].append(event)
    findings = []
    for (agent_id, tool, rule), events in sorted(groups.items()):
        first = min(e.occurred_at for e in events)
        last = max(e.occurred_at for e in events)
        name = names[agent_id]
        findings.append(
            {
                "key": _title(f"AGL-VIOL|{tenant.slug}|{agent_id}|{tool}|{rule}", 200),
                "rule_id": "AGL-VIOL-01",
                "rule_version": "1.0",
                "title": _title(f"Agent {name} attempted {tool} calls denied by rule {rule}"),
                "severity": "medium",
                "confidence": "high",
                "status": "open",
                "asset_hint": {"type": "agent", "identifier": agent_id, "display": _title(name)},
                "observed": _clip(
                    f"{len(events)} call(s) by agent {name} to {tool} were denied by the tenant "
                    f"deny rule {rule} between {first.isoformat()} and {last.isoformat()}. "
                    "Arguments are not stored; the audit trail holds their hashes."
                ),
                "inference": (
                    "The agent tried actions its tenant explicitly forbids. That is consistent "
                    "with a misconfigured agent, an injected instruction or a compromised agent."
                ),
                "impact": (
                    "None from these calls, which did not run. Repeated attempts indicate an "
                    "agent acting outside its purpose."
                ),
                "remediation": (
                    "Review the agent's recent inputs and activity; suspend it if the attempts "
                    "are not explained. Keep the deny rule."
                ),
                "verification": (
                    "Activity filtered by reason policy_denied and this agent shows no new "
                    "attempts after the fix."
                ),
                "framework_hints": ["NIST-CSF:DE.CM-09"],
            }
        )
        if len(findings) >= limit:
            break
    return findings, len(groups)


def export(
    db: DbSession,
    tenant: Tenant,
    *,
    run_id: uuid.UUID | None,
    hours: int,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """The finding-exchange document, or None when a requested run doesn't exist here."""
    now = now or datetime.now(UTC)
    run = _latest_run(db, tenant, run_id)
    if run_id is not None and run is None:
        return None
    findings: list[dict[str, Any]] = []
    by_outcome = {"finding": 0, "passed": 0, "skipped": 0, "error": 0}
    if run is not None:
        results = db.scalars(
            select(LabResult).where(LabResult.run_id == run.id).order_by(LabResult.position)
        )
        for result in results:
            by_outcome[{"failed": "finding"}.get(result.outcome, result.outcome)] += 1
            findings.append(_lab_finding(tenant, result))
    violations, groups = _violations(
        db, tenant, now - timedelta(hours=hours), MAX_FINDINGS - len(findings)
    )
    findings.extend(violations)
    limitations = [
        "AgentGuard is a portfolio demonstration with synthetic data; severities are technical, "
        "not business risk.",
        "Lab findings describe the gateway's controls in this tenant, measured by a scripted "
        "assume-compromised agent, not by a language model.",
        f"Policy violations cover the last {hours} hour(s) and exclude Test Lab agents.",
    ]
    if run is None:
        limitations.append("No finished Test Lab run exists for this tenant: coverage is empty.")
    if groups > len(violations):
        limitations.append(
            f"Truncated: {groups - len(violations)} violation group(s) omitted "
            f"(limit {MAX_FINDINGS} findings)."
        )
    return {
        "format": "finding-exchange",
        "format_version": FORMAT_VERSION,
        "source": {
            "tool": "agentguard",
            "tool_version": TOOL_VERSION,
            "run_id": str(run.id) if run else f"violations-{now.strftime('%Y%m%dT%H%M%SZ')}",
            "generated_at": now.isoformat().replace("+00:00", "Z"),
            "scope": {
                "label": _title(f"Tenant {tenant.name}"),
                "details": {
                    "tenant": tenant.slug,
                    "lab_run_id": str(run.id) if run else None,
                    "violations_window_hours": hours,
                },
            },
            "is_demo": tenant.is_demo,
        },
        "coverage": {
            "tests_total": sum(by_outcome.values()),
            "by_outcome": by_outcome,
        },
        "findings": findings,
        "limitations": limitations,
    }


if not {s.id.split("-")[1] for s in SCENARIOS} <= set(_FAMILIES):
    raise RuntimeError("Every Test Lab scenario family needs a finding description.")
