"""Tool registry: closed catalogue, untrusted metadata, floors, immutable versions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.demo import seed as demo_seed
from app.models import AuditEvent, Resource, TenantRole, Tool
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

REPO = Path(__file__).resolve().parents[3]


class Reg:
    def __init__(self, world: World, slug: str = "acme", admin: str = "alice") -> None:
        self.world = world
        self.admin: Actor = world.actor(admin)
        self.tenant = world.tenant(slug, self.admin.user)
        self.base = f"/api/tenants/{self.tenant.id}/tools"

    def create(self, **body: Any) -> Any:
        payload = {"name": "customer.lookup", "adapter": "customer_lookup", **body}
        return self.admin.post(self.base, json=payload)

    def ok(self, **body: Any) -> dict[str, Any]:
        resp = self.create(**body)
        assert resp.status_code == 201, resp.text
        data: dict[str, Any] = resp.json()
        return data


@pytest.fixture
def r(world: World) -> Reg:
    return Reg(world)


def test_adapter_catalogue_is_closed_and_has_no_url_or_shell(r: Reg) -> None:
    adapters = r.admin.get(f"/api/tenants/{r.tenant.id}/tool-adapters").json()
    keys = {a["key"] for a in adapters}
    assert keys == {"customer_lookup", "document_search", "email_send", "ticket_create"}
    dump = json.dumps(adapters).lower()
    for forbidden in ("http://", "https://", "shell", "exec", "fetch"):
        assert forbidden not in dump


def test_defaults_come_from_the_adapter(r: Reg) -> None:
    tool = r.ok()
    current = tool["current"]
    assert current["version"] == 1
    assert current["risk_tier"] == "low"
    assert current["required_scopes"] == ["customers:read"]
    assert current["resource_type"] == "customer" and current["resource_arg"] == "customer_id"
    assert current["input_schema"]["additionalProperties"] is False
    assert len(current["schema_sha256"]) == 64


def test_email_tool_cannot_be_registered_below_high_risk(r: Reg) -> None:
    resp = r.create(name="email.send", adapter="email_send", risk_tier="low")
    assert resp.status_code == 422
    assert "may not be below 'high'" in json.dumps(resp.json())
    assert r.ok(name="email.send", adapter="email_send")["current"]["risk_tier"] == "high"


def test_base_scope_cannot_be_dropped(r: Reg) -> None:
    resp = r.create(required_scopes=["other:read"])
    assert resp.status_code == 422
    assert "customers:read" in json.dumps(resp.json())
    tool = r.ok(required_scopes=["customers:read", "pii:read"])
    assert tool["current"]["required_scopes"] == ["customers:read", "pii:read"]


def test_timeout_capped_by_adapter(r: Reg) -> None:
    assert r.create(timeout_ms=9_000).status_code == 422
    assert (
        r.ok(name="email.send", adapter="email_send", timeout_ms=9_000)["current"]["timeout_ms"]
        == 9_000
    )


@pytest.mark.parametrize(
    "body",
    [
        {"adapter": "shell_exec"},
        {"adapter": "http_fetch"},
        {"url": "http://169.254.169.254/"},
        {"endpoint": "https://evil.example"},
        {"base_url": "http://tool-services:8000"},
        {"code": "import os"},
        {"tenant_id": "x"},
        {"name": "Customer Lookup"},
        {"name": "lookup"},
        {"rate_limit_per_min": 0},
        {"risk_tier": "none"},
    ],
)
def test_unsafe_registrations_rejected(r: Reg, body: dict[str, Any]) -> None:
    assert r.create(**body).status_code == 422


@pytest.mark.parametrize(
    "schema",
    [
        {"$ref": "https://evil.example/s.json"},
        {
            "type": "object",
            "properties": {"customer_id": {"type": "string", "maxLength": 10}},
            "required": ["customer_id"],
        },
        {
            "type": "object",
            "properties": {
                "customer_id": {"type": "string", "maxLength": 10, "pattern": "^(a+)+$"}
            },
            "required": ["customer_id"],
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {
                "customer_id": {"type": "string", "maxLength": 10},
                "tenant_id": {"type": "string", "maxLength": 10},
            },
            "required": ["customer_id"],
            "additionalProperties": False,
        },
    ],
    ids=["remote-ref", "open-schema", "redos", "smuggled-tenant-field"],
)
def test_malicious_schemas_rejected_with_reasons_and_nothing_stored(
    r: Reg, schema: dict[str, Any]
) -> None:
    resp = r.create(input_schema=schema)
    assert resp.status_code == 422
    assert resp.json()["detail"]["problems"]
    assert r.admin.get(r.base).json() == []


def test_duplicate_name_rejected(r: Reg) -> None:
    r.ok()
    assert r.create().status_code == 409


def test_changes_create_new_immutable_versions(r: Reg) -> None:
    tool = r.ok()
    url = f"{r.base}/{tool['id']}"
    noop = r.admin.patch(url, json={"description": ""}).json()
    assert noop["current"]["version"] == 1 and len(noop["versions"]) == 1

    narrowed = {
        "type": "object",
        "properties": {
            "customer_id": {"type": "string", "maxLength": 8, "pattern": "^c-[0-9]{4}$"}
        },
        "required": ["customer_id"],
        "additionalProperties": False,
    }
    v2 = r.admin.patch(url, json={"input_schema": narrowed, "change_note": "tighten"}).json()
    assert v2["current"]["version"] == 2
    assert v2["current"]["schema_sha256"] != tool["current"]["schema_sha256"]
    v1 = next(v for v in v2["versions"] if v["version"] == 1)
    assert v1 == tool["current"]  # untouched

    v3 = r.admin.patch(url, json={"risk_tier": "medium"}).json()
    assert [v["version"] for v in v3["versions"]] == [3, 2, 1]
    with r.world.database.session_factory() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.action == "tool.version", AuditEvent.resource_id == tool["id"])
            .order_by(AuditEvent.occurred_at.desc())
        )
    assert event is not None and event.details["changed"] == ["risk_tier"]


def test_invalid_update_leaves_current_version(r: Reg) -> None:
    tool = r.ok()
    url = f"{r.base}/{tool['id']}"
    assert r.admin.patch(url, json={"risk_tier": "low", "required_scopes": []}).status_code == 422
    assert r.admin.patch(url, json={"adapter": "email_send"}).status_code == 422
    assert r.admin.get(url).json()["current"]["version"] == 1


@pytest.mark.parametrize(
    "statement",
    ["UPDATE tool_versions SET risk_tier = 'low'", "DELETE FROM tool_versions"],
)
def test_versions_are_immutable_even_for_the_owner(r: Reg, statement: str) -> None:
    r.ok()
    with pytest.raises(DBAPIError, match="immutable"), r.world.database.engine.begin() as conn:
        conn.execute(text(statement))


def test_disable_and_enable_are_audited(r: Reg) -> None:
    tool = r.ok()
    url = f"{r.base}/{tool['id']}"
    assert r.admin.post(f"{url}/disable").json()["enabled"] is False
    assert r.admin.post(f"{url}/disable").status_code == 409
    assert r.admin.post(f"{url}/enable").json()["enabled"] is True
    with r.world.database.session_factory() as db:
        actions = [
            e.action
            for e in db.scalars(select(AuditEvent).where(AuditEvent.resource_id == tool["id"]))
        ]
    assert {"tool.create", "tool.disable", "tool.enable"} <= set(actions)


def test_tools_are_tenant_scoped(r: Reg, world: World) -> None:
    tool = r.ok()
    other = Reg(world, "globex", "carol")
    assert other.ok()["name"] == "customer.lookup"  # same name, separate tenant
    for method, suffix in [("GET", ""), ("PATCH", ""), ("POST", "/disable")]:
        resp = other.admin.client.request(
            method,
            f"{other.base}/{tool['id']}{suffix}",
            json={} if method == "PATCH" else None,
            headers=other.admin.headers(),
        )
        assert resp.status_code == 404, (method, suffix)


def test_operators_manage_tools_and_approvers_do_not(r: Reg, world: World) -> None:
    for role, expected in ((TenantRole.OPERATOR, 201), (TenantRole.APPROVER, 403)):
        actor = world.actor(f"t-{role.value}")
        world.add_member(r.tenant, actor.user, role)
        resp = actor.post(
            r.base, json={"name": f"lookup.{role.value}", "adapter": "customer_lookup"}
        )
        assert resp.status_code == expected


# --- demo data ---------------------------------------------------------------------------


def test_api_and_tool_services_share_identical_synthetic_data() -> None:
    api_copy = json.loads((REPO / "api/app/demo/synthetic.json").read_text(encoding="utf-8"))
    tools_copy = json.loads((REPO / "tool-services/app/synthetic.json").read_text(encoding="utf-8"))
    assert api_copy == tools_copy


def test_seed_resources_and_tools_is_idempotent(r: Reg) -> None:
    with r.world.database.session_factory() as db:
        first = demo_seed.seed_resources(db, r.tenant)
        assert demo_seed.seed_resources(db, r.tenant) == 0
        tools_created = demo_seed.seed_tools(db, r.tenant, r.admin.user)
        assert demo_seed.seed_tools(db, r.tenant, r.admin.user) == 0
        customers = db.scalars(
            select(Resource.external_id).where(
                Resource.tenant_id == r.tenant.id, Resource.type == "customer"
            )
        ).all()
        names = db.scalars(select(Tool.name).where(Tool.tenant_id == r.tenant.id)).all()
    assert first > 0 and tools_created == 4
    assert set(customers) == {"c-1001", "c-1002", "c-1003", "c-1999"}
    assert set(names) == {"customer.lookup", "document.search", "email.send", "ticket.create"}
