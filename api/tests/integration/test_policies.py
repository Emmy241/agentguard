"""Tenant policies: closed rule language, immutable documents, simulation (dry run) and
audited activation with typed confirmation."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.models import AuditEvent, TenantRole
from tests.integration.gateway_support import Gateway

pytestmark = pytest.mark.integration

ALLOW_ALL_READS = {
    "rules": [{"id": "reads", "effect": "allow", "tools": ["customer.lookup", "document.search"]}]
}


def draft(gw: Gateway, document: dict[str, Any], note: str = "") -> Any:
    return gw.admin.post(f"{gw.base}/policies", json={"document": document, "note": note})


def test_demo_policy_is_active_and_versioned(gw: Gateway) -> None:
    versions = gw.admin.get(f"{gw.base}/policies").json()
    assert [(v["version"], v["status"]) for v in versions] == [(1, "active")]
    assert len(versions[0]["sha256"]) == 64


@pytest.mark.parametrize(
    "document",
    [
        {"rules": [{"id": "x", "effect": "permit", "tools": ["*"]}]},
        {"rules": [{"id": "x", "effect": "allow", "tools": []}]},
        {"rules": [{"id": "X Y", "effect": "allow", "tools": ["*"]}]},
        {"rules": [{"id": "x", "effect": "allow", "tools": ["rm -rf"]}]},
        {
            "rules": [
                {
                    "id": "x",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "input.agent.status", "op": "eq", "value": "active"}],
                }
            ]
        },
        {
            "rules": [
                {
                    "id": "x",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "agent.environment", "op": "regex", "value": ".*"}],
                }
            ]
        },
        {
            "rules": [
                {
                    "id": "x",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [
                        {"attr": "agent.environment", "op": "in", "value": "production"}
                    ],
                }
            ]
        },
        {
            "rules": [
                {
                    "id": "x",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "args.limit", "op": "lte", "value": "10"}],
                }
            ]
        },
        {
            "rules": [
                {
                    "id": "x",
                    "effect": "allow",
                    "tools": ["*"],
                    "conditions": [{"attr": "agent.environment", "op": "eq", "value": True}],
                }
            ]
        },
        {
            "rules": [
                {"id": "x", "effect": "allow", "tools": ["*"]},
                {"id": "x", "effect": "deny", "tools": ["*"]},
            ]
        },
        {"rules": [{"id": "x", "effect": "allow", "tools": ["*"], "rego": "allow := true"}]},
        {"rules": [], "invariants": {"skip": True}},
    ],
)
def test_rule_language_is_closed(gw: Gateway, document: dict[str, Any]) -> None:
    assert draft(gw, document).status_code == 422


def test_draft_then_simulate_shows_what_would_change(gw: Gateway) -> None:
    gw.agent()  # support-bot, label support
    gw.agent("billing-bot", labels=["billing"])
    new = draft(gw, ALLOW_ALL_READS, "open reads to every agent").json()
    assert (new["version"], new["status"]) == (2, "draft")
    rows = gw.admin.post(
        f"{gw.base}/policies/{new['id']}/simulate",
        json={
            "requests": [
                {
                    "agent": "support-bot",
                    "tool": "customer.lookup",
                    "arguments": {"customer_id": "c-1001"},
                },
                {
                    "agent": "billing-bot",
                    "tool": "customer.lookup",
                    "arguments": {"customer_id": "c-1001"},
                },
                {
                    "agent": "billing-bot",
                    "tool": "customer.lookup",
                    "arguments": {"customer_id": "c-2001"},
                },
                {"agent": "ghost-bot", "tool": "customer.lookup", "arguments": {}},
            ]
        },
    ).json()
    assert [(r["active"]["effect"], r["draft"]["effect"], r["changed"]) for r in rows] == [
        ("allow", "allow", False),
        ("deny", "allow", True),
        ("deny", "deny", False),  # other tenant's customer: invariant, rules cannot help
        ("deny", "deny", False),
    ]
    assert rows[2]["draft"]["reasons"] == ["resource_not_accessible"]
    assert rows[3]["draft"]["reasons"] == ["unknown_agent"]
    assert gw.tools.executed() == {}  # simulation never executes anything


def test_activation_needs_typed_version_and_retires_previous(gw: Gateway) -> None:
    new = draft(gw, ALLOW_ALL_READS).json()
    url = f"{gw.base}/policies/{new['id']}/activate"
    assert gw.admin.post(url, json={"confirm": "v1"}).status_code == 422
    assert gw.admin.post(url, json={"confirm": "yes"}).status_code == 422
    assert gw.admin.post(url, json={"confirm": "v2"}).json()["status"] == "active"
    statuses = {v["version"]: v["status"] for v in gw.admin.get(f"{gw.base}/policies").json()}
    assert statuses == {1: "retired", 2: "active"}
    assert gw.admin.post(url, json={"confirm": "v2"}).status_code == 409
    with gw.world.database.session_factory() as db:
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "policy.activate", AuditEvent.resource_id == new["id"]
            )
        )
    assert event is not None and event.details["sha256"] == new["sha256"]
    assert event.details["replaced_version"] == 1


def test_activation_takes_effect_on_the_next_call(gw: Gateway) -> None:
    _, key = gw.agent("billing-bot", labels=["billing"])
    assert gw.call(key, "customer.lookup", {"customer_id": "c-1001"}).status_code == 403
    new = draft(gw, ALLOW_ALL_READS).json()
    gw.admin.post(f"{gw.base}/policies/{new['id']}/activate", json={"confirm": "v2"})
    resp = gw.call(key, "customer.lookup", {"customer_id": "c-1001"})
    assert resp.status_code == 200
    (decision, _) = gw.audit(resp.json()["correlation_id"])
    assert str(decision.policy_version_id) == new["id"]
    assert decision.policy_sha256 == new["sha256"]


def test_policy_documents_are_immutable_even_for_the_owner(gw: Gateway) -> None:
    with pytest.raises(DBAPIError, match="immutable"), gw.world.database.engine.begin() as conn:
        conn.execute(text("UPDATE policy_versions SET document = '{\"rules\": []}'"))
    with pytest.raises(DBAPIError, match="immutable"), gw.world.database.engine.begin() as conn:
        conn.execute(text("DELETE FROM policy_versions"))


def test_operators_draft_and_simulate_but_only_admins_activate(gw: Gateway) -> None:
    for role, can_draft in (
        (TenantRole.OPERATOR, True),
        (TenantRole.APPROVER, False),
        (TenantRole.VIEWER, False),
    ):
        actor = gw.world.actor(f"p-{role.value}")
        gw.world.add_member(gw.tenant, actor.user, role)
        resp = actor.post(f"{gw.base}/policies", json={"document": ALLOW_ALL_READS})
        assert (resp.status_code == 201) is can_draft, role
        if can_draft:
            activate = actor.post(
                f"{gw.base}/policies/{resp.json()['id']}/activate",
                json={"confirm": f"v{resp.json()['version']}"},
            )
            assert activate.status_code == 403
