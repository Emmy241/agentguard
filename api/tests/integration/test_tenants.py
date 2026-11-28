"""Tenants and memberships: listing, role changes, last-admin protection, no self-service."""

from __future__ import annotations

import pytest

from app.models import TenantRole
from tests.integration.conftest import World

pytestmark = pytest.mark.integration


def test_tenant_detail_reports_role_and_permissions(world: World) -> None:
    alice = world.actor("alice")
    tenant = world.tenant("acme", alice.user)
    body = alice.get(f"/api/tenants/{tenant.id}").json()
    assert body["my_role"] == "admin"
    assert "members.manage" in body["my_permissions"]


def test_permissions_listed_match_role(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    tenant = world.tenant("acme", alice.user)
    world.add_member(tenant, bob.user, TenantRole.APPROVER)
    body = bob.get(f"/api/tenants/{tenant.id}").json()
    assert body["my_permissions"] == ["approvals.decide", "tenant.read"]


def test_no_api_route_creates_tenants(world: World) -> None:
    alice = world.actor("alice")
    resp = alice.post("/api/tenants", json={"name": "Mine", "slug": "mine"})
    assert resp.status_code == 405


def test_add_change_and_remove_member(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    tenant = world.tenant("acme", alice.user)
    base = f"/api/tenants/{tenant.id}/members"
    added = alice.post(base, json={"email": bob.email, "role": "viewer"})
    assert added.status_code == 201
    assert added.json()["role"] == "viewer"
    assert alice.post(base, json={"email": bob.email, "role": "viewer"}).status_code == 409
    changed = alice.patch(f"{base}/{bob.id}", json={"role": "operator"})
    assert changed.json()["role"] == "operator"
    assert alice.delete(f"{base}/{bob.id}").status_code == 204
    assert {m["email"] for m in alice.get(base).json()} == {alice.user.email}


def test_add_unknown_or_inactive_user_is_404(world: World) -> None:
    alice = world.actor("alice")
    world.user("dormant", active=False)
    tenant = world.tenant("acme", alice.user)
    base = f"/api/tenants/{tenant.id}/members"
    for email in ("nobody@test.agentguard.local", "dormant@test.agentguard.local"):
        assert alice.post(base, json={"email": email, "role": "viewer"}).status_code == 404


@pytest.mark.parametrize("action", ["demote", "remove"])
def test_last_admin_cannot_be_removed_or_demoted(world: World, action: str) -> None:
    alice = world.actor("alice")
    tenant = world.tenant("acme", alice.user)
    url = f"/api/tenants/{tenant.id}/members/{alice.id}"
    resp = alice.patch(url, json={"role": "viewer"}) if action == "demote" else alice.delete(url)
    assert resp.status_code == 409
    assert alice.get(f"/api/tenants/{tenant.id}").json()["my_role"] == "admin"


def test_second_admin_allows_demotion(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    tenant = world.tenant("acme", alice.user)
    world.add_member(tenant, bob.user, TenantRole.ADMIN)
    resp = alice.patch(f"/api/tenants/{tenant.id}/members/{alice.id}", json={"role": "viewer"})
    assert resp.status_code == 200


def test_role_change_applies_on_next_request(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    tenant = world.tenant("acme", alice.user)
    world.add_member(tenant, bob.user, TenantRole.ADMIN)
    assert bob.get(f"/api/tenants/{tenant.id}/audit").status_code == 200
    alice.patch(f"/api/tenants/{tenant.id}/members/{bob.id}", json={"role": "viewer"})
    assert bob.get(f"/api/tenants/{tenant.id}/audit").status_code == 403


@pytest.mark.parametrize("field", ["tenant_id", "user_id", "is_admin"])
def test_member_add_rejects_smuggled_fields(world: World, field: str) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    tenant = world.tenant("acme", alice.user)
    resp = alice.post(
        f"/api/tenants/{tenant.id}/members",
        json={"email": bob.email, "role": "viewer", field: "x"},
    )
    assert resp.status_code == 422


def test_unknown_role_rejected(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    tenant = world.tenant("acme", alice.user)
    resp = alice.post(
        f"/api/tenants/{tenant.id}/members", json={"email": bob.email, "role": "superadmin"}
    )
    assert resp.status_code == 422
