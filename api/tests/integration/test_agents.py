"""Agent registry and credential lifecycle (management API)."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select, text

from app.models import AgentCredential, AuditEvent, TenantRole
from app.security import agent_keys
from tests.integration.agent_support import AgentSetup, setup_agents
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


@pytest.fixture
def s(world: World) -> AgentSetup:
    return setup_agents(world)


# --- registry ----------------------------------------------------------------------------


def test_create_defaults_owner_to_creator_and_normalises_lists(s: AgentSetup) -> None:
    agent = s.create(labels=["support", "support", "eu"], granted_scopes=["email:send", "a:b"])
    assert agent["owner_user_id"] == str(s.admin.id)
    assert agent["labels"] == ["eu", "support"]
    assert agent["granted_scopes"] == ["a:b", "email:send"]
    assert agent["status"] == "active"
    assert agent["credentials"] == []


def test_owner_must_be_a_tenant_member(s: AgentSetup) -> None:
    outsider = s.world.user("outsider")
    resp = s.admin.post(
        s.base,
        json={"name": "bot", "environment": "development", "owner_user_id": str(outsider.id)},
    )
    assert resp.status_code == 409


def test_duplicate_name_in_tenant_rejected_but_allowed_across_tenants(
    s: AgentSetup, world: World
) -> None:
    s.create("same-name")
    assert (
        s.admin.post(s.base, json={"name": "same-name", "environment": "staging"}).status_code
        == 409
    )
    other = setup_agents(world, "globex", "carol")
    other.create("same-name")


@pytest.mark.parametrize(
    "body",
    [
        {"name": "Bad Name", "environment": "production"},
        {"name": "x", "environment": "production"},
        {"name": "bot", "environment": "moon"},
        {"name": "bot", "environment": "production", "granted_scopes": ["*"]},
        {"name": "bot", "environment": "production", "granted_scopes": ["admin"]},
        {"name": "bot", "environment": "production", "labels": ["UPPER"]},
        {"name": "bot", "environment": "production", "tenant_id": "x"},
        {"name": "bot", "environment": "production", "status": "active"},
        {"name": "bot", "environment": "production", "granted_scopes": ["a:b"] * 40},
    ],
)
def test_invalid_or_smuggled_fields_rejected(s: AgentSetup, body: dict[str, object]) -> None:
    assert s.admin.post(s.base, json=body).status_code == 422


def test_update_is_audited_with_diff(s: AgentSetup) -> None:
    agent = s.create(granted_scopes=["customers:read"])
    resp = s.admin.patch(
        f"{s.base}/{agent['id']}", json={"granted_scopes": ["customers:read", "email:send"]}
    )
    assert resp.status_code == 200
    with s.world.database.session_factory() as db:
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "agent.update", AuditEvent.resource_id == agent["id"]
            )
        )
    assert event is not None
    assert event.details["granted_scopes"]["to"] == ["customers:read", "email:send"]


def test_agent_ids_from_another_tenant_are_404(s: AgentSetup, world: World) -> None:
    agent = s.create()
    other = setup_agents(world, "globex", "carol")
    for method, suffix in [("GET", ""), ("PATCH", ""), ("POST", "/credentials")]:
        resp = other.admin.client.request(
            method,
            f"{other.base}/{agent['id']}{suffix}",
            json={} if method != "GET" else None,
            headers=other.admin.headers(),
        )
        assert resp.status_code == 404, (method, suffix)


# --- credentials -------------------------------------------------------------------------


def test_key_is_shown_once_and_only_its_hash_is_stored(s: AgentSetup) -> None:
    agent = s.create()
    minted = s.mint(agent["id"], label="primary")
    key = minted["key"]
    parsed = agent_keys.parse(key)
    assert parsed is not None and parsed.key_id == minted["credential"]["key_id"]
    detail = s.admin.get(f"{s.base}/{agent['id']}")
    assert parsed.secret not in detail.text
    assert detail.json()["credentials"][0]["state"] == "active"
    with s.world.database.engine.connect() as conn:
        dump = json.dumps(
            [list(r) for r in conn.execute(text("SELECT * FROM agent_credentials"))]
            + [list(r) for r in conn.execute(text("SELECT * FROM audit_events"))],
            default=str,
        )
    assert parsed.secret not in dump
    assert key not in dump


def test_default_and_maximum_expiry(s: AgentSetup) -> None:
    agent = s.create()
    minted = s.mint(agent["id"])
    with s.world.database.session_factory() as db:
        cred = db.get(AgentCredential, minted["credential"]["id"])
        assert cred is not None
        assert 89 <= (cred.expires_at - cred.created_at).days <= 90
    too_long = s.admin.post(f"{s.base}/{agent['id']}/credentials", json={"expires_in_days": 400})
    assert too_long.status_code == 409


def test_active_credential_limit(s: AgentSetup) -> None:
    agent = s.create()
    for _ in range(5):
        s.mint(agent["id"])
    resp = s.admin.post(f"{s.base}/{agent['id']}/credentials", json={})
    assert resp.status_code == 409


def test_credential_revoke_dry_run_changes_nothing(s: AgentSetup) -> None:
    agent = s.create()
    cred = s.mint(agent["id"])["credential"]
    url = f"{s.base}/{agent['id']}/credentials/{cred['id']}/revoke"
    dry = s.admin.post(url, json={"dry_run": True})
    assert dry.status_code == 200
    assert dry.json() | {"agent_id": None} == {
        "action": "credential.revoke",
        "agent_id": None,
        "agent_name": "support-bot",
        "credentials_affected": [cred["key_id"]],
        "pending_approvals_cancelled": 0,
        "reversible": False,
        "confirm_with": cred["key_id"],
        "applied": False,
    }
    assert s.admin.get(f"{s.base}/{agent['id']}").json()["credentials"][0]["state"] == "active"


@pytest.mark.parametrize("confirm", [None, "", "wrong", "support-bot"])
def test_credential_revoke_requires_exact_key_id(s: AgentSetup, confirm: str | None) -> None:
    agent = s.create()
    cred = s.mint(agent["id"])["credential"]
    url = f"{s.base}/{agent['id']}/credentials/{cred['id']}/revoke"
    assert s.admin.post(url, json={"dry_run": False, "confirm": confirm}).status_code == 422
    assert s.admin.get(f"{s.base}/{agent['id']}").json()["credentials"][0]["state"] == "active"


def test_credential_revoke_applies_and_is_audited(s: AgentSetup) -> None:
    agent = s.create()
    cred = s.mint(agent["id"])["credential"]
    url = f"{s.base}/{agent['id']}/credentials/{cred['id']}/revoke"
    resp = s.admin.post(url, json={"dry_run": False, "confirm": cred["key_id"], "reason": "leak"})
    assert resp.json()["applied"] is True
    assert s.admin.get(f"{s.base}/{agent['id']}").json()["credentials"][0]["state"] == "revoked"
    assert s.admin.post(url, json={"dry_run": True}).status_code == 409
    with s.world.database.session_factory() as db:
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "credential.revoke", AuditEvent.resource_id == cred["id"]
            )
        )
    assert event is not None and event.details["reason"] == "leak"


@pytest.mark.parametrize("field", ["dry_run"])
def test_destructive_body_requires_explicit_dry_run_flag(s: AgentSetup, field: str) -> None:
    agent = s.create()
    for body in ({}, {"dry_run": "false"}, {"dry_run": 0}, {"confirm": "support-bot"}):
        assert s.act(agent, "suspend", **body).status_code == 422, body
    assert s.admin.get(f"{s.base}/{agent['id']}").json()["status"] == "active"


# --- suspend / resume / revoke -----------------------------------------------------------


def test_suspend_dry_run_reports_impact_without_change(s: AgentSetup) -> None:
    agent = s.create()
    keys = [s.mint(agent["id"])["credential"]["key_id"] for _ in range(2)]
    dry = s.act(agent, "suspend", dry_run=True).json()
    assert sorted(dry["credentials_affected"]) == sorted(keys)
    assert dry["reversible"] is True and dry["applied"] is False
    assert s.admin.get(f"{s.base}/{agent['id']}").json()["status"] == "active"


def test_suspend_needs_agent_name_then_resume(s: AgentSetup) -> None:
    agent = s.create()
    assert s.act(agent, "suspend", dry_run=False, confirm="other").status_code == 422
    assert s.confirm(agent, "suspend", reason="investigating").status_code == 200
    detail = s.admin.get(f"{s.base}/{agent['id']}").json()
    assert detail["status"] == "suspended" and detail["status_reason"] == "investigating"
    assert s.confirm(agent, "suspend").status_code == 409
    assert s.admin.post(f"{s.base}/{agent['id']}/resume").json()["status"] == "active"
    assert s.admin.post(f"{s.base}/{agent['id']}/resume").status_code == 409


def test_revoke_is_permanent_and_revokes_every_credential(s: AgentSetup) -> None:
    agent = s.create()
    for _ in range(2):
        s.mint(agent["id"])
    dry = s.act(agent, "revoke", dry_run=True).json()
    assert dry["reversible"] is False and len(dry["credentials_affected"]) == 2
    assert s.confirm(agent, "revoke", reason="decommissioned").json()["applied"] is True
    detail = s.admin.get(f"{s.base}/{agent['id']}").json()
    assert detail["status"] == "revoked"
    assert {c["state"] for c in detail["credentials"]} == {"revoked"}
    assert s.admin.post(f"{s.base}/{agent['id']}/resume").status_code == 409
    assert s.admin.post(f"{s.base}/{agent['id']}/credentials", json={}).status_code == 409
    assert s.admin.patch(f"{s.base}/{agent['id']}", json={"labels": ["x"]}).status_code == 409
    assert s.confirm(agent, "revoke").status_code == 409


def test_suspended_agent_can_be_revoked(s: AgentSetup) -> None:
    agent = s.create()
    s.confirm(agent, "suspend")
    assert s.confirm(agent, "revoke").status_code == 200


def test_lifecycle_audit_trail(s: AgentSetup) -> None:
    agent = s.create()
    s.mint(agent["id"])
    s.act(agent, "suspend", dry_run=True)
    s.confirm(agent, "suspend")
    s.admin.post(f"{s.base}/{agent['id']}/resume")
    s.confirm(agent, "revoke")
    with s.world.database.session_factory() as db:
        actions = [
            e.action
            for e in db.scalars(
                select(AuditEvent)
                .where(AuditEvent.tenant_id == s.tenant.id)
                .order_by(AuditEvent.occurred_at)
            )
        ]
    lifecycle = [a for a in actions if a.startswith(("agent.", "credential."))]
    # Dry runs are not material changes and are not audited.
    assert lifecycle == [
        "agent.create",
        "credential.create",
        "agent.suspend",
        "agent.resume",
        "agent.revoke",
    ]


def test_viewer_and_approver_cannot_manage_agents(s: AgentSetup, world: World) -> None:
    agent = s.create()
    for role in (TenantRole.VIEWER, TenantRole.APPROVER):
        actor = world.actor(f"member-{role.value}")
        world.add_member(s.tenant, actor.user, role)
        assert actor.get(f"{s.base}/{agent['id']}").status_code == 200
        assert actor.post(f"{s.base}/{agent['id']}/credentials", json={}).status_code == 403
        resp = actor.post(f"{s.base}/{agent['id']}/suspend", json={"dry_run": True})
        assert resp.status_code == 403  # even the dry run reveals credential IDs
