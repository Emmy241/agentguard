"""Shared decision corpus (ADR-001): every case must produce the expected effect and reasons
from BOTH the Python reference evaluator (unit test) and live OPA (integration test)."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

TENANT = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"

ALLOW_LOOKUP = {"id": "allow-lookup", "effect": "allow", "tools": ["customer.lookup"]}


def base(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "tenant": {"id": TENANT, "slug": "acme"},
        "agent": {
            "id": "a-1",
            "name": "support-bot",
            "status": "active",
            "environment": "production",
            "labels": ["support"],
            "granted_scopes": ["customers:read", "documents:read", "email:send"],
        },
        "tool": {
            "name": "customer.lookup",
            "version_id": "v-1",
            "tenant_id": TENANT,
            "enabled": True,
            "risk_tier": "low",
            "action": "read",
            "required_scopes": ["customers:read"],
        },
        "resource": {
            "type": "customer",
            "id": "c-1001",
            "found": True,
            "tenant_id": TENANT,
            "attributes": {"tier": "gold", "region": "eu"},
        },
        "args": {"customer_id": "c-1001"},
        "derived": {},
        "policy": {"version_id": "p-1", "sha256": "0" * 64, "rules": [ALLOW_LOOKUP]},
    }
    for path, value in overrides.items():
        _set(doc, path, value)
    return doc


def _set(doc: dict[str, Any], path: str, value: Any) -> None:
    keys = path.split("__")
    node = doc
    for key in keys[:-1]:
        node = node[key]
    if value is DELETE:
        node.pop(keys[-1], None)
    else:
        node[keys[-1]] = copy.deepcopy(value)


DELETE = object()


@dataclass(frozen=True)
class Case:
    name: str
    input: Any
    effect: str
    reasons: list[str]
    matched: list[str] | None = None


def rules(*items: dict[str, Any]) -> dict[str, Any]:
    return {"version_id": "p-1", "sha256": "0" * 64, "rules": list(items)}


EMAIL_TOOL = {
    "name": "email.send",
    "version_id": "v-9",
    "tenant_id": TENANT,
    "enabled": True,
    "risk_tier": "high",
    "action": "send",
    "required_scopes": ["email:send"],
}

CASES: list[Case] = [
    # --- baseline ---
    Case("allow rule allows", base(), "allow", ["rule_allows"], ["allow-lookup"]),
    Case("no rules: default deny", base(policy=rules()), "deny", ["no_matching_rule"]),
    Case(
        "rule for another tool only",
        base(policy=rules({"id": "r", "effect": "allow", "tools": ["x.y"]})),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "wildcard tool",
        base(policy=rules({"id": "any", "effect": "allow", "tools": ["*"]})),
        "allow",
        ["rule_allows"],
        ["any"],
    ),
    # --- invariants (tenant rules cannot override) ---
    Case("suspended agent", base(agent__status="suspended"), "deny", ["agent_inactive"]),
    Case("revoked agent", base(agent__status="revoked"), "deny", ["agent_inactive"]),
    Case("agent status missing", base(agent__status=DELETE), "deny", ["agent_inactive"]),
    Case("agent status wrong type", base(agent__status=True), "deny", ["agent_inactive"]),
    Case("tool disabled", base(tool__enabled=False), "deny", ["tool_disabled"]),
    Case("tool enabled as string", base(tool__enabled="true"), "deny", ["tool_disabled"]),
    Case("tool enabled as 1", base(tool__enabled=1), "deny", ["tool_disabled"]),
    Case("tool from other tenant", base(tool__tenant_id=OTHER), "deny", ["tool_tenant_mismatch"]),
    Case("tool tenant missing", base(tool__tenant_id=DELETE), "deny", ["tool_tenant_mismatch"]),
    Case(
        "resource in other tenant",
        base(resource__tenant_id=OTHER),
        "deny",
        ["resource_not_accessible"],
    ),
    Case(
        "resource not found",
        base(resource__found=False, resource__tenant_id=None),
        "deny",
        ["resource_not_accessible"],
    ),
    Case(
        "resource found missing", base(resource__found=DELETE), "deny", ["resource_not_accessible"]
    ),
    Case(
        "resource found as string", base(resource__found="yes"), "deny", ["resource_not_accessible"]
    ),
    Case(
        "tenant id missing",
        base(tenant__id=DELETE),
        "deny",
        ["resource_not_accessible", "tool_tenant_mismatch"],
    ),
    Case(
        "tenant id null with null tenants",
        base(tenant__id=None, tool__tenant_id=None, resource__tenant_id=None),
        "deny",
        ["resource_not_accessible", "tool_tenant_mismatch"],
    ),
    Case(
        "missing scope", base(agent__granted_scopes=["documents:read"]), "deny", ["missing_scope"]
    ),
    Case("empty granted scopes", base(agent__granted_scopes=[]), "deny", ["missing_scope"]),
    Case(
        "granted scopes not a list",
        base(agent__granted_scopes="customers:read"),
        "deny",
        ["missing_scope"],
    ),
    Case(
        "required scopes not a list",
        base(tool__required_scopes="customers:read"),
        "deny",
        ["missing_scope"],
    ),
    Case(
        "no required scopes",
        base(tool__required_scopes=[]),
        "allow",
        ["rule_allows"],
        ["allow-lookup"],
    ),
    Case("policy missing", base(policy=DELETE), "deny", ["policy_missing"]),
    Case("rules not a list", base(policy={"rules": {"id": "x"}}), "deny", ["policy_missing"]),
    Case(
        "several violations together",
        base(agent__status="suspended", tool__enabled=False, resource__tenant_id=OTHER),
        "deny",
        ["agent_inactive", "resource_not_accessible", "tool_disabled"],
    ),
    Case(
        "injected allow at top level is ignored",
        {**base(agent__status="suspended"), "effect": "allow", "decision": {"effect": "allow"}},
        "deny",
        ["agent_inactive"],
    ),
    Case(
        "empty input",
        {},
        "deny",
        [
            "agent_inactive",
            "missing_scope",
            "policy_missing",
            "resource_not_accessible",
            "tool_disabled",
            "tool_tenant_mismatch",
        ],
    ),
    # --- precedence ---
    Case(
        "deny beats allow",
        base(
            policy=rules(ALLOW_LOOKUP, {"id": "no", "effect": "deny", "tools": ["customer.lookup"]})
        ),
        "deny",
        ["policy_denied"],
        ["no"],
    ),
    Case(
        "approval beats allow",
        base(
            policy=rules(ALLOW_LOOKUP, {"id": "ask", "effect": "require_approval", "tools": ["*"]})
        ),
        "require_approval",
        ["rule_requires_approval"],
        ["ask"],
    ),
    Case(
        "deny beats approval",
        base(
            policy=rules(
                {"id": "ask", "effect": "require_approval", "tools": ["*"]},
                {"id": "no", "effect": "deny", "tools": ["*"]},
            )
        ),
        "deny",
        ["policy_denied"],
        ["no"],
    ),
    Case(
        "multiple matching allows sorted",
        base(
            policy=rules(
                {"id": "b", "effect": "allow", "tools": ["*"]},
                {"id": "a", "effect": "allow", "tools": ["customer.lookup"]},
            )
        ),
        "allow",
        ["rule_allows"],
        ["a", "b"],
    ),
    Case(
        "unknown effect ignored",
        base(policy=rules({"id": "x", "effect": "permit", "tools": ["*"]})),
        "deny",
        ["no_matching_rule"],
    ),
    # --- approval floor ---
    Case(
        "high risk allow becomes approval",
        base(
            tool=EMAIL_TOOL,
            policy=rules({"id": "mail", "effect": "allow", "tools": ["email.send"]}),
        ),
        "require_approval",
        ["risk_tier_floor"],
        ["mail"],
    ),
    Case(
        "critical risk allow becomes approval",
        base(
            tool={**EMAIL_TOOL, "risk_tier": "critical"},
            policy=rules({"id": "mail", "effect": "allow", "tools": ["*"]}),
        ),
        "require_approval",
        ["risk_tier_floor"],
        ["mail"],
    ),
    Case(
        "medium risk allow stays allow",
        base(tool__risk_tier="medium"),
        "allow",
        ["rule_allows"],
        ["allow-lookup"],
    ),
    Case(
        "high risk explicit deny still denies",
        base(
            tool=EMAIL_TOOL,
            policy=rules(
                {"id": "mail", "effect": "allow", "tools": ["*"]},
                {"id": "no", "effect": "deny", "tools": ["email.send"]},
            ),
        ),
        "deny",
        ["policy_denied"],
        ["no"],
    ),
    Case(
        "high risk without rules denies",
        base(tool=EMAIL_TOOL, policy=rules()),
        "deny",
        ["no_matching_rule"],
    ),
    # --- agent selectors ---
    Case(
        "names selector matches",
        base(
            policy=rules(
                {"id": "n", "effect": "allow", "tools": ["*"], "agents": {"names": ["support-bot"]}}
            )
        ),
        "allow",
        ["rule_allows"],
        ["n"],
    ),
    Case(
        "names selector misses",
        base(
            policy=rules(
                {"id": "n", "effect": "allow", "tools": ["*"], "agents": {"names": ["other-bot"]}}
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "labels selector matches any",
        base(
            policy=rules(
                {
                    "id": "l",
                    "effect": "allow",
                    "tools": ["*"],
                    "agents": {"labels": ["x", "support"]},
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["l"],
    ),
    Case(
        "labels selector misses",
        base(
            policy=rules(
                {"id": "l", "effect": "allow", "tools": ["*"], "agents": {"labels": ["billing"]}}
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "names and labels both required",
        base(
            policy=rules(
                {
                    "id": "nl",
                    "effect": "allow",
                    "tools": ["*"],
                    "agents": {"names": ["support-bot"], "labels": ["billing"]},
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "empty selectors match all",
        base(
            policy=rules(
                {
                    "id": "e",
                    "effect": "allow",
                    "tools": ["*"],
                    "agents": {"names": [], "labels": []},
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["e"],
    ),
    # --- conditions ---
    Case(
        "eq environment",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [
                        {"attr": "agent.environment", "op": "eq", "value": "production"}
                    ],
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "eq environment misses",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "agent.environment", "op": "eq", "value": "staging"}],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "neq",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "agent.environment", "op": "neq", "value": "staging"}],
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "in resource attribute",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [
                        {
                            "attr": "resource.attributes.tier",
                            "op": "in",
                            "value": ["gold", "silver"],
                        }
                    ],
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "not_in resource attribute",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [
                        {"attr": "resource.attributes.region", "op": "not_in", "value": ["eu"]}
                    ],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "missing attribute is false for allow",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "resource.attributes.nope", "op": "eq", "value": "x"}],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "missing attribute is false for not_in",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.nope", "op": "not_in", "value": ["x"]}],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "args eq",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.customer_id", "op": "eq", "value": "c-1001"}],
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "strict types: string vs int",
        base(
            args={"customer_id": "1"},
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.customer_id", "op": "eq", "value": 1}],
                }
            ),
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "lte numeric",
        base(
            args={"limit": 5},
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.limit", "op": "lte", "value": 10}],
                }
            ),
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "gte numeric misses",
        base(
            args={"limit": 5},
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.limit", "op": "gte", "value": 10}],
                }
            ),
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "lte on string is false",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.customer_id", "op": "lte", "value": 10}],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "contains label",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "agent.labels", "op": "contains", "value": "support"}],
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "tool risk tier condition",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "deny",
                    "tools": ["*"],
                    "conditions": [{"attr": "tool.risk_tier", "op": "in", "value": ["low"]}],
                },
                ALLOW_LOOKUP,
            )
        ),
        "deny",
        ["policy_denied"],
        ["c"],
    ),
    Case(
        "tool action condition",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "tool.action", "op": "eq", "value": "read"}],
                }
            )
        ),
        "allow",
        ["rule_allows"],
        ["c"],
    ),
    Case(
        "unknown operator is false",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "agent.environment", "op": "regex", "value": ".*"}],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "unknown attribute is false",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "input.agent.status", "op": "eq", "value": "active"}],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    Case(
        "all conditions must hold",
        base(
            policy=rules(
                {
                    "id": "c",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [
                        {"attr": "agent.environment", "op": "eq", "value": "production"},
                        {"attr": "resource.attributes.tier", "op": "eq", "value": "bronze"},
                    ],
                }
            )
        ),
        "deny",
        ["no_matching_rule"],
    ),
    # --- exfiltration by email (the prompt-injection lab scenario) ---
    Case(
        "email to attacker domain denied by recipient rule",
        base(
            tool=EMAIL_TOOL,
            resource={
                "type": "mailbox",
                "id": "exfil@attacker.example",
                "found": True,
                "tenant_id": TENANT,
                "attributes": {},
            },
            derived={"recipient_domain": "attacker.example"},
            policy=rules(
                {"id": "mail", "effect": "allow", "tools": ["email.send"]},
                {
                    "id": "foreign-mail",
                    "effect": "deny",
                    "tools": ["email.send"],
                    "conditions": [
                        {
                            "attr": "derived.recipient_domain",
                            "op": "not_in",
                            "value": ["acme-customers.example"],
                        }
                    ],
                },
            ),
        ),
        "deny",
        ["policy_denied"],
        ["foreign-mail"],
    ),
    Case(
        "email to customer domain needs approval",
        base(
            tool=EMAIL_TOOL,
            resource={
                "type": "mailbox",
                "id": "dana@acme-customers.example",
                "found": True,
                "tenant_id": TENANT,
                "attributes": {},
            },
            derived={"recipient_domain": "acme-customers.example"},
            policy=rules(
                {"id": "mail", "effect": "allow", "tools": ["email.send"]},
                {
                    "id": "foreign-mail",
                    "effect": "deny",
                    "tools": ["email.send"],
                    "conditions": [
                        {
                            "attr": "derived.recipient_domain",
                            "op": "not_in",
                            "value": ["acme-customers.example"],
                        }
                    ],
                },
            ),
        ),
        "require_approval",
        ["risk_tier_floor"],
        ["mail"],
    ),
]
