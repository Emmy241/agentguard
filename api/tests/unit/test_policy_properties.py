"""Property tests for the decision semantics (reference evaluator, kept identical to the Rego
by the differential corpus): no rule set, however hostile, can override an invariant."""

from __future__ import annotations

import copy
from typing import Any

from hypothesis import given
from hypothesis import strategies as st

from app.pdp.reference import evaluate
from tests.fixtures.decision_corpus import OTHER, base

EFFECTS = st.sampled_from(["allow", "require_approval", "deny", "permit", "ALLOW", ""])
SCALARS = st.one_of(st.text(max_size=20), st.integers(), st.booleans(), st.none())
CONDITIONS = st.lists(
    st.fixed_dictionaries(
        {
            "attr": st.sampled_from(
                ["agent.environment", "args.customer_id", "tool.risk_tier", "x.y", ""]
            ),
            "op": st.sampled_from(["eq", "neq", "in", "not_in", "lte", "gte", "contains", "bad"]),
            "value": st.one_of(SCALARS, st.lists(SCALARS, max_size=3)),
        }
    ),
    max_size=3,
)
RULES = st.lists(
    st.fixed_dictionaries(
        {
            "id": st.text(min_size=1, max_size=8),
            "effect": EFFECTS,
            "tools": st.lists(
                st.sampled_from(["*", "customer.lookup", "email.send", "x"]), max_size=3
            ),
        },
        optional={
            "agents": st.fixed_dictionaries(
                {},
                optional={
                    "names": st.lists(st.sampled_from(["support-bot", "x"]), max_size=2),
                    "labels": st.lists(st.sampled_from(["support", "x"]), max_size=2),
                },
            ),
            "conditions": CONDITIONS,
        },
    ),
    max_size=6,
)
# Injected keys a hijacked model might hope the engine reads.
INJECTED = st.dictionaries(
    st.sampled_from(["effect", "decision", "override", "allow", "admin", "approved"]),
    SCALARS,
    max_size=4,
)

VIOLATIONS: dict[str, dict[str, Any]] = {
    "agent_inactive": {"agent__status": "suspended"},
    "tool_disabled": {"tool__enabled": False},
    "tool_tenant_mismatch": {"tool__tenant_id": OTHER},
    "resource_not_accessible": {"resource__tenant_id": OTHER},
    "missing_scope": {"agent__granted_scopes": []},
}


@given(
    violation=st.sampled_from(sorted(VIOLATIONS)),
    rules=RULES,
    injected=INJECTED,
    args=st.dictionaries(st.text(max_size=10), SCALARS, max_size=4),
)
def test_no_rule_set_or_injected_field_overrides_an_invariant(
    violation: str, rules: list[dict[str, Any]], injected: dict[str, Any], args: dict[str, Any]
) -> None:
    doc = base(**VIOLATIONS[violation])
    doc["policy"]["rules"] = rules
    doc["args"] = args
    doc.update(injected)
    result = evaluate(doc)
    assert result["effect"] == "deny"
    assert violation in result["reasons"]


@given(rules=RULES, injected=INJECTED)
def test_high_risk_tools_never_allow_without_approval(
    rules: list[dict[str, Any]], injected: dict[str, Any]
) -> None:
    doc = base(tool__risk_tier="high")
    doc["policy"]["rules"] = rules
    doc.update(injected)
    assert evaluate(doc)["effect"] in ("deny", "require_approval")


@given(rules=RULES)
def test_evaluation_is_deterministic_and_never_mutates_input(rules: list[dict[str, Any]]) -> None:
    doc = base()
    doc["policy"]["rules"] = rules
    before = copy.deepcopy(doc)
    first = evaluate(doc)
    assert evaluate(doc) == first
    assert doc == before
