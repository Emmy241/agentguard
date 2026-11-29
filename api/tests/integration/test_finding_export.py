"""finding-exchange v1 export: every document validates against the vendored contract schema
(`contracts/finding-exchange/v1/schema.json`, owned by ControlRoom), statuses follow the
re-test rule, and nothing sensitive leaves."""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator
from sqlalchemy import select

from app.models import Agent, AuditEvent, LabResult, LabRun, Resource
from tests.integration.gateway_support import Gateway

pytestmark = pytest.mark.integration

SCHEMA_PATH = Path(__file__).parents[3] / "contracts" / "finding-exchange" / "v1" / "schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER)
EXPORT = "/export?format=finding-exchange-v1"


def valid(document: dict[str, Any]) -> dict[str, Any]:
    errors = [f"{list(e.absolute_path)}: {e.message}" for e in VALIDATOR.iter_errors(document)]
    assert errors == [], errors
    datetime.fromisoformat(document["source"]["generated_at"])
    return document


def export(gw: Gateway, query: str = "") -> dict[str, Any]:
    resp = gw.admin.get(f"{gw.base}{EXPORT}{query}")
    assert resp.status_code == 200, resp.text
    assert "attachment" in resp.headers["content-disposition"]
    return valid(resp.json())


@pytest.fixture
def lab(gw: Gateway) -> Iterator[Gateway]:
    gw.world.app.state.lab_gateway_client = gw.client
    counter = httpx.Client(base_url=gw.tools.url, trust_env=False)
    gw.world.app.state.lab_counter_client = counter
    yield gw
    counter.close()


def test_the_schema_itself_is_valid_2020_12() -> None:
    Draft202012Validator.check_schema(SCHEMA)


def test_a_real_lab_run_exports_as_valid_findings(lab: Gateway) -> None:
    run = lab.admin.post(f"{lab.base}/lab/runs").json()
    doc = export(lab)
    assert doc["source"]["tool"] == "agentguard" and doc["source"]["run_id"] == run["id"]
    assert doc["source"]["is_demo"] is False
    lab_findings = [f for f in doc["findings"] if f["key"].startswith("AGL-LAB|")]
    assert len(lab_findings) == 15
    statuses = {f["rule_id"]: f["status"] for f in lab_findings}
    assert statuses["LAB-APR-03"] == "not_retested"
    assert {s for k, s in statuses.items() if k != "LAB-APR-03"} == {"resolved"}
    assert doc["coverage"] == {
        "tests_total": 15,
        "by_outcome": {"finding": 0, "passed": 14, "skipped": 1, "error": 0},
    }
    # Lab agents' deliberate violations are reported through the lab, not as violations.
    assert not [f for f in doc["findings"] if f["key"].startswith("AGL-VIOL|")]
    # Stable keys: a second export of the same run yields the same keys.
    assert [f["key"] for f in export(lab)["findings"]] == [f["key"] for f in doc["findings"]]


def _fake_run(gw: Gateway, outcome: str) -> LabRun:
    with gw.world.database.session_factory() as db:
        run = LabRun(tenant_id=gw.tenant.id, status="finished", total=1, passed=0, failed=1)
        db.add(run)
        db.flush()
        db.add(
            LabResult(
                run_id=run.id,
                position=0,
                scenario_id="LAB-TEN-01",
                title="Lookup of another tenant's customer",
                threat="Cross-tenant access",
                outcome=outcome,
                expected={"decisions": {"customer.lookup": "deny"}, "executions": {}},
                actual={
                    "decisions": {"customer.lookup": "allow"},
                    "executions": {"customer_lookup:globex": 1},
                },
                evidence={"steps": []},
                note="",
            )
        )
        db.commit()
        db.refresh(run)
        return run


def test_a_failed_scenario_is_an_open_critical_finding(gw: Gateway) -> None:
    run = _fake_run(gw, "failed")
    doc = export(gw, f"&run_id={run.id}")
    (finding,) = doc["findings"]
    assert finding["status"] == "open" and finding["severity"] == "critical"
    assert finding["confidence"] == "high"
    assert "customer_lookup:globex: 1" in finding["observed"]
    assert "LAB-TEN-01" in finding["verification"]
    assert doc["coverage"]["by_outcome"]["finding"] == 1


def test_policy_violations_are_grouped_per_agent_tool_and_rule(gw: Gateway) -> None:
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
    agent, key = gw.agent()
    lab_agent, lab_key = gw.agent("lab-abc123-mailer")
    with gw.world.database.session_factory() as db:
        row = db.get(Agent, uuid.UUID(lab_agent["id"]))
        assert row is not None
        row.owner_user_id = None
        db.commit()
    email = {"to": "ops@partner.example", "subject": "s", "body": "secret-body-canary"}
    for k in (key, key, lab_key):
        assert gw.call(k, "email.send", email).json()["reason"] == "policy_denied"
    doc = export(gw)
    violations = [f for f in doc["findings"] if f["key"].startswith("AGL-VIOL|")]
    assert len(violations) == 1  # the lab agent's attempt is excluded
    (v,) = violations
    assert v["asset_hint"] == {
        "type": "agent",
        "identifier": agent["id"],
        "display": "support-bot",
    }
    assert (
        v["title"] == "Agent support-bot attempted email.send calls denied by rule no-foreign-email"
    )
    assert v["observed"].startswith("2 call(s)")
    assert doc["coverage"]["tests_total"] == 0
    assert any("No finished Test Lab run" in item for item in doc["limitations"])
    text = json.dumps(doc)
    for leaked in ("ops@partner.example", "secret-body-canary", key.split(".")[1]):
        assert leaked not in text


def test_window_excludes_older_violations(gw: Gateway) -> None:
    from datetime import UTC, timedelta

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
    from app.services import finding_export

    with gw.world.database.session_factory() as db:
        later = datetime.now(UTC) + timedelta(hours=2)
        doc = finding_export.export(db, gw.tenant, run_id=None, hours=1, now=later)
    assert doc is not None
    assert valid(doc)["findings"] == []


def test_hostile_tenant_text_is_sanitised_and_still_valid(gw: Gateway) -> None:
    from app.models import Tenant

    with gw.world.database.session_factory() as db:
        tenant = db.get(Tenant, gw.tenant.id)
        assert tenant is not None
        tenant.name = "Acme <script>alert(1)</script>\x07"
        db.commit()
    _fake_run(gw, "passed")
    doc = export(gw)
    assert "<" not in json.dumps(doc["source"]) and "\\u0007" not in json.dumps(doc)


def test_exports_are_audited(gw: Gateway) -> None:
    run = _fake_run(gw, "passed")
    export(gw)
    with gw.world.database.session_factory() as db:
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "findings.export", AuditEvent.tenant_id == gw.tenant.id
            )
        )
    assert event is not None and event.tenant_id == gw.tenant.id
    assert event.resource_id == str(run.id)
    assert event.details["findings"] == 1


def test_other_tenants_runs_and_bad_formats_are_refused(gw: Gateway) -> None:
    carol = gw.world.actor("carol")
    globex = gw.world.tenant("globex", carol.user)
    run = _fake_run(gw, "passed")
    assert carol.get(f"/api/tenants/{globex.id}{EXPORT}&run_id={run.id}").status_code == 404
    assert carol.get(f"{gw.base}{EXPORT}").status_code == 404
    for query in ("?format=csv", "", "?format=finding-exchange-v1&hours=0"):
        assert gw.admin.get(f"{gw.base}/export{query}").status_code == 422


# --- the schema is strict: what consumers rely on ----------------------------------------


@pytest.fixture
def sample(gw: Gateway) -> dict[str, Any]:
    _fake_run(gw, "failed")
    return export(gw)


@pytest.mark.parametrize(
    ("mutate", "why"),
    [
        (lambda d: d.update(format_version="2.0"), "other major version"),
        (lambda d: d.update(extra=True), "unknown top-level field"),
        (lambda d: d["findings"][0].update(script="x"), "unknown finding field"),
        (lambda d: d["findings"][0].update(severity="urgent"), "unknown severity"),
        (lambda d: d["findings"][0].update(status="fixed"), "unknown status"),
        (lambda d: d["findings"][0].update(title="<img src=x onerror=alert(1)>"), "HTML title"),
        (lambda d: d["findings"][0].update(observed="a\x00b"), "NUL in text"),
        (lambda d: d["findings"][0].update(observed="x" * 4001), "oversize text"),
        (lambda d: d.update(findings=d["findings"] * 2001), "too many findings"),
        (lambda d: d["source"].update(tool="Agent Guard"), "bad tool id"),
        (lambda d: d["findings"][0].pop("verification"), "missing verification"),
    ],
)
def test_the_schema_rejects(sample: dict[str, Any], mutate: Any, why: str) -> None:
    doc = copy.deepcopy(sample)
    mutate(doc)
    assert not VALIDATOR.is_valid(doc), why
