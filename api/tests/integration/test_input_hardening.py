"""Input hardening carried over from APIShield's fuzzing findings: NUL characters anywhere in a
request body are rejected with 422 (PostgreSQL text cannot store them)."""

from __future__ import annotations

import pytest

from tests.integration.conftest import World

pytestmark = pytest.mark.integration


def test_nul_in_login_is_422_not_500(world: World) -> None:
    resp = world.client().post(
        "/api/auth/login", json={"email": "a\u0000@test.agentguard.local", "password": "x"}
    )
    assert resp.status_code == 422
    resp = world.client().post(
        "/api/auth/login", json={"email": "a@test.agentguard.local", "password": "x\u0000"}
    )
    assert resp.status_code == 422


def test_nul_in_member_body_or_key_is_422(world: World) -> None:
    alice = world.actor("alice")
    tenant = world.tenant("acme", alice.user)
    url = f"/api/tenants/{tenant.id}/members"
    assert alice.post(url, json={"email": "b\u0000@x.local", "role": "viewer"}).status_code == 422
    assert (
        alice.post(url, json={"email": "b@x.local", "role": "viewer", "k\u0000": 1}).status_code
        == 422
    )


@pytest.mark.parametrize("tenant_id", ["not-a-uuid", "1 OR 1=1", "%00"])
def test_malformed_tenant_id_is_422_without_detail_leak(world: World, tenant_id: str) -> None:
    alice = world.actor("alice")
    resp = alice.get(f"/api/tenants/{tenant_id}")
    assert resp.status_code == 422
    assert "input" not in resp.json()["detail"][0]
