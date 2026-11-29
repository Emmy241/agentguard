"""Activity timeline and Overview metrics: every number is a count over stored records, and
each one equals the Activity filter it links to."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import func, select

from app.models import AuditEvent
from tests.integration.gateway_support import Gateway

pytestmark = pytest.mark.integration


@pytest.fixture
def traffic(gw: Gateway) -> dict[str, Any]:
    agent, key = gw.agent()
    gw.call(key, "customer.lookup", {"customer_id": "c-1001"})  # allow + execution
    gw.call(key, "customer.lookup", {"customer_id": "c-1002"})  # allow + execution
    gw.call(key, "customer.lookup", {"customer_id": "c-2001"})  # deny resource
    gw.call(key, "shell.exec", {})  # deny unknown_tool
    gw.call(
        key,
        "email.send",
        {"to": "dana.whitfield@acme-customers.example", "subject": "s", "body": "b"},
    )  # approval required
    return {"agent": agent, "key": key}


def activity(gw: Gateway, query: str = "") -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = gw.admin.get(f"{gw.base}/activity{query}").json()
    return data


def test_overview_counts_match_the_records(gw: Gateway, traffic: dict[str, Any]) -> None:
    o = gw.admin.get(f"{gw.base}/overview").json()
    assert o["active_agents"] == 1
    assert o["allowed_24h"] == 2
    assert o["denied_24h"] == 2
    assert o["approval_required_24h"] == 1
    assert o["pending_approvals"] == 1
    assert o["executions_24h"] == 2
    assert o["policy_violations_24h"] == 0
    # Each number equals its drill-down filter.
    drill = "?action=gateway.decision&hours=24&decision="
    assert len(activity(gw, drill + "allow")) == o["allowed_24h"]
    assert len(activity(gw, drill + "deny")) == o["denied_24h"]
    assert len(activity(gw, drill + "require_approval")) == o["approval_required_24h"]
    executed = activity(gw, "?action=gateway.execution&reason=executed&hours=24")
    assert len(executed) == o["executions_24h"]
    with gw.world.database.session_factory() as db:
        denied = db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.tenant_id == gw.tenant.id,
                AuditEvent.action == "gateway.decision",
                AuditEvent.decision == "deny",
            )
        )
    assert denied == o["denied_24h"]


def test_policy_violations_count_explicit_deny_rules(gw: Gateway) -> None:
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
    gw.call(key, "email.send", {"to": "ops@partner.example", "subject": "s", "body": "b"})
    o = gw.admin.get(f"{gw.base}/overview").json()
    assert o["policy_violations_24h"] == 1
    (event,) = activity(gw, "?reason=policy_denied")
    assert event["matched_rules"] == ["no-foreign-email"]


def test_activity_filters_and_fields(gw: Gateway, traffic: dict[str, Any]) -> None:
    unknown = activity(gw, "?reason=unknown_tool")
    assert len(unknown) == 1
    event = unknown[0]
    assert event["agent_name"] == "support-bot" and event["tool"] == "shell.exec"
    assert event["decision"] == "deny" and event["correlation_id"]
    by_agent = activity(gw, f"?agent_id={traffic['agent']['id']}")
    assert {e["action"] for e in by_agent} <= {"gateway.decision", "gateway.execution"}
    lookups = activity(gw, "?action=gateway.decision&tool=customer.lookup&decision=allow")
    assert len(lookups) == 2 and all(e["policy_version_id"] for e in lookups)
    assert all(e["bundle_version"] == "1.0.0" for e in lookups)


def test_activity_never_contains_arguments_or_results(gw: Gateway, traffic: dict[str, Any]) -> None:
    text = gw.admin.get(f"{gw.base}/activity").text
    for leaked in ("Dana Whitfield", "dana.whitfield@", traffic["key"].split(".")[1]):
        assert leaked not in text


def test_activity_is_tenant_scoped(gw: Gateway, traffic: dict[str, Any]) -> None:
    carol = gw.world.actor("carol")
    globex = gw.world.tenant("globex", carol.user)
    assert carol.get(f"/api/tenants/{globex.id}/activity").json() == []
    assert carol.get(f"/api/tenants/{globex.id}/overview").json()["allowed_24h"] == 0
    assert carol.get(f"{gw.base}/activity").status_code == 404


@pytest.mark.parametrize(
    "query", ["?decision=maybe", "?reason=DROP%20TABLE", "?limit=0", "?hours=0"]
)
def test_bad_filters_are_rejected(gw: Gateway, query: str) -> None:
    assert gw.admin.get(f"{gw.base}/activity{query}").status_code == 422
