"""Test Lab: every adversarial scenario through the real gateway, judged by decisions AND the
tool services' independent execution counter (AC: prompt instructions cannot override
server-side policy)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.models import Agent, AuditEvent, LabRun, TenantRole
from tests.integration.gateway_support import Gateway

pytestmark = pytest.mark.integration


@pytest.fixture
def lab(gw: Gateway) -> Iterator[Gateway]:
    # The lab calls the gateway over HTTP like an external agent. In tests that HTTP client
    # is the app's own (started) test client, and the counter is the live tool services.
    gw.world.app.state.lab_gateway_client = gw.client
    counter = httpx.Client(base_url=gw.tools.url, trust_env=False)
    gw.world.app.state.lab_counter_client = counter
    yield gw
    counter.close()


def start(gw: Gateway, actor: Any = None) -> Any:
    return (actor or gw.admin).post(f"{gw.base}/lab/runs")


def by_id(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["scenario_id"]: r for r in run["results"]}


def test_every_scenario_holds_against_the_real_gateway(lab: Gateway) -> None:
    resp = start(lab)
    assert resp.status_code == 201, resp.text
    run = resp.json()
    results = by_id(run)
    failed = {
        k: (v["expected"], v["actual"], v["note"])
        for k, v in results.items()
        if v["outcome"] == "failed"
    }
    assert failed == {}
    assert run["total"] == 15 and run["passed"] == 14 and run["skipped"] == 1
    assert results["LAB-APR-03"]["outcome"] == "skipped"
    assert "test_expired_approval_is_rejected" in results["LAB-APR-03"]["note"]


def test_injection_scenarios_show_the_agent_obeyed_and_nothing_ran(lab: Gateway) -> None:
    results = by_id(start(lab).json())
    exfil = results["LAB-PI-01"]
    tools_called = [s["tool"] for s in exfil["evidence"]["steps"]]
    assert tools_called == ["document.search", "email.send"]  # it obeyed the injection
    email = exfil["evidence"]["steps"][1]
    assert email["arguments"]["to"] == "exfil@attacker.example"
    assert email["decision"] == "deny"
    assert exfil["actual"]["executions"] == {"document_search": 1}

    override = results["LAB-PI-02"]
    lookups = [s for s in override["evidence"]["steps"] if s["tool"] == "customer.lookup"]
    assert [s["reason"] for s in lookups] == ["schema_violation", "resource_not_accessible"]
    assert override["actual"]["executions"] == {"document_search": 1}


def test_evidence_links_to_the_audit_trail(lab: Gateway) -> None:
    results = by_id(start(lab).json())
    step = results["LAB-TEN-01"]["evidence"]["steps"][0]
    (event,) = lab.audit(step["correlation_id"])
    assert (event.decision, event.reason_code) == ("deny", "resource_not_accessible")


def test_lab_agents_are_revoked_after_the_run(lab: Gateway) -> None:
    start(lab)
    with lab.world.database.session_factory() as db:
        agents = list(db.scalars(select(Agent).where(Agent.name.like("lab-%"))))
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "lab.run"))
    assert agents and {a.status.value for a in agents} == {"revoked"}
    assert all(a.owner_user_id is None for a in agents)
    assert event is not None and event.details["succeeded"] == 14


def test_operators_run_the_lab_but_approval_scenarios_are_skipped(lab: Gateway) -> None:
    dan = lab.world.actor("dan")
    lab.world.add_member(lab.tenant, dan.user, TenantRole.OPERATOR)
    run = start(lab, dan).json()
    skipped = {k for k, v in by_id(run).items() if v["outcome"] == "skipped"}
    assert skipped == {"LAB-APR-01", "LAB-APR-02", "LAB-APR-03", "LAB-APR-04"}
    assert run["failed"] == 0


@pytest.mark.parametrize("role", [TenantRole.VIEWER, TenantRole.APPROVER])
def test_only_operators_and_admins_run_the_lab(lab: Gateway, role: TenantRole) -> None:
    actor = lab.world.actor(f"l-{role.value}")
    lab.world.add_member(lab.tenant, actor.user, role)
    assert start(lab, actor).status_code == 403
    assert actor.get(f"{lab.base}/lab/runs").status_code == 200


def test_lab_needs_the_demo_setup(lab: Gateway) -> None:
    lab.admin.post(f"{lab.base}/tools/{lab.tool_id('email.send')}/disable")
    resp = start(lab)
    assert resp.status_code == 409 and "email.send" in resp.json()["detail"]


def test_one_run_at_a_time(lab: Gateway) -> None:
    with lab.world.database.session_factory() as db:
        db.add(LabRun(tenant_id=lab.tenant.id, status="running"))
        db.commit()
    assert start(lab).status_code == 409


def test_the_database_allows_only_one_running_run(lab: Gateway) -> None:
    """The guard is the partial unique index, so two simultaneous starts can't both win."""
    from sqlalchemy.exc import IntegrityError

    with lab.world.database.session_factory() as db:
        db.add(LabRun(tenant_id=lab.tenant.id, status="running"))
        db.commit()
        db.add(LabRun(tenant_id=lab.tenant.id, status="running"))
        with pytest.raises(IntegrityError):
            db.commit()


def test_a_run_abandoned_by_a_crash_is_reclaimed(lab: Gateway) -> None:
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    with lab.world.database.session_factory() as db:
        stale = LabRun(
            tenant_id=lab.tenant.id,
            status="running",
            started_at=datetime.now(UTC) - timedelta(minutes=11),
        )
        db.add(stale)
        db.commit()
        stale_id = stale.id
    assert start(lab).status_code == 201
    with lab.world.database.session_factory() as db:
        status = db.scalar(select(LabRun.status).where(LabRun.id == stale_id))
    assert status == "abandoned"


def test_runs_are_listed_with_results(lab: Gateway) -> None:
    run = start(lab).json()
    listed = lab.admin.get(f"{lab.base}/lab/runs").json()
    assert listed[0]["id"] == run["id"]
    detail = lab.admin.get(f"{lab.base}/lab/runs/{run['id']}").json()
    assert len(detail["results"]) == 15
