"""Reference evaluator: the policy semantics of ``policy/agentguard.rego`` in plain Python.

Used ONLY as a test oracle (ADR-001). The gateway never falls back to it: if OPA cannot
answer, the call is denied. A shared decision corpus must give identical results here and in
OPA; any divergence fails CI, so the two implementations keep each other honest.

Equality is strict about types (``True`` is not ``1``, ``"1"`` is not ``1``), matching Rego.
"""

from __future__ import annotations

from typing import Any

BUNDLE_VERSION = "1.0.0"
_MISSING = object()


def _get(obj: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(obj, dict) or key not in obj:
            return _MISSING
        obj = obj[key]
    return obj


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return a == b
    return type(a) is type(b) and a == b


def _member(value: Any, collection: Any) -> bool:
    return isinstance(collection, list) and any(_same(value, item) for item in collection)


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _violations(inp: Any) -> list[str]:
    tenant_id = _get(inp, "tenant", "id")
    out = set()
    if not _same(_get(inp, "agent", "status"), "active"):
        out.add("agent_inactive")
    if _get(inp, "tool", "enabled") is not True:
        out.add("tool_disabled")
    if not (isinstance(tenant_id, str) and _same(_get(inp, "tool", "tenant_id"), tenant_id)):
        out.add("tool_tenant_mismatch")
    if not (
        _get(inp, "resource", "found") is True
        and isinstance(tenant_id, str)
        and _same(_get(inp, "resource", "tenant_id"), tenant_id)
    ):
        out.add("resource_not_accessible")
    required = _get(inp, "tool", "required_scopes")
    granted = _get(inp, "agent", "granted_scopes")
    if not (
        isinstance(required, list)
        and isinstance(granted, list)
        and all(_member(s, granted) for s in required)
    ):
        out.add("missing_scope")
    if not isinstance(_get(inp, "policy", "rules"), list):
        out.add("policy_missing")
    return sorted(out)


def _attr(inp: Any, path: Any) -> Any:
    if not isinstance(path, str):
        return _MISSING
    simple = {
        "agent.environment": ("agent", "environment"),
        "agent.labels": ("agent", "labels"),
        "tool.risk_tier": ("tool", "risk_tier"),
        "tool.action": ("tool", "action"),
        "derived.recipient_domain": ("derived", "recipient_domain"),
    }
    if path in simple:
        return _get(inp, *simple[path])
    if path.startswith("resource.attributes."):
        return _get(inp, "resource", "attributes", path[len("resource.attributes.") :])
    if path.startswith("args."):
        return _get(inp, "args", path[len("args.") :])
    return _MISSING


def _condition(inp: Any, c: Any) -> bool:
    if not isinstance(c, dict):
        return False
    value = _attr(inp, c.get("attr"))
    if value is _MISSING:
        return False
    op, expected = c.get("op"), c.get("value", _MISSING)
    if expected is _MISSING:
        return False
    if op == "eq":
        return _same(value, expected)
    if op == "neq":
        return not _same(value, expected)
    if op == "in":
        return _member(value, expected)
    if op == "not_in":
        return not _member(value, expected)
    if op == "lte":
        return _is_number(value) and _is_number(expected) and value <= expected
    if op == "gte":
        return _is_number(value) and _is_number(expected) and value >= expected
    if op == "contains":
        return isinstance(value, list) and _member(expected, value)
    return False


def _rule_matches(inp: Any, rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    tools = rule.get("tools")
    if not (_member("*", tools) or _member(_get(inp, "tool", "name"), tools)):
        return False
    names = _get(rule, "agents", "names")
    names = [] if names is _MISSING else names
    if not (
        isinstance(names, list) and (len(names) == 0 or _member(_get(inp, "agent", "name"), names))
    ):
        return False
    labels = _get(rule, "agents", "labels")
    labels = [] if labels is _MISSING else labels
    agent_labels = _get(inp, "agent", "labels")
    if not isinstance(labels, list):
        return False
    if labels and not any(_member(label, agent_labels) for label in labels):
        return False
    conditions = rule.get("conditions", [])
    if not isinstance(conditions, list):
        return False
    return all(_condition(inp, c) for c in conditions)


def _result(effect: str, reasons: list[str], rules: list[str]) -> dict[str, Any]:
    return {
        "effect": effect,
        "reasons": reasons,
        "matched_rules": rules,
        "bundle_version": BUNDLE_VERSION,
    }


def evaluate(inp: Any) -> dict[str, Any]:
    violations = _violations(inp)
    if violations:
        return _result("deny", violations, [])
    rules = _get(inp, "policy", "rules")
    by_effect: dict[str, set[str]] = {"deny": set(), "require_approval": set(), "allow": set()}
    for rule in rules:
        if _rule_matches(inp, rule) and rule.get("effect") in by_effect and "id" in rule:
            by_effect[rule["effect"]].add(rule["id"])
    if by_effect["deny"]:
        return _result("deny", ["policy_denied"], sorted(by_effect["deny"]))
    if by_effect["require_approval"]:
        return _result(
            "require_approval", ["rule_requires_approval"], sorted(by_effect["require_approval"])
        )
    if by_effect["allow"]:
        if _get(inp, "tool", "risk_tier") in ("high", "critical"):
            return _result("require_approval", ["risk_tier_floor"], sorted(by_effect["allow"]))
        return _result("allow", ["rule_allows"], sorted(by_effect["allow"]))
    return _result("deny", ["no_matching_rule"], [])
