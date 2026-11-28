"""Audit trail: coverage of material actions, secret hygiene, tenant scoping and append-only
storage."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.models import ActorType, AuditEvent, TenantRole
from app.security.tokens import SESSION_COOKIE
from tests.integration.conftest import PASSWORD, World

pytestmark = pytest.mark.integration


def _events(world: World, **filters: object) -> list[AuditEvent]:
    with world.database.session_factory() as db:
        stmt = select(AuditEvent).order_by(AuditEvent.occurred_at, AuditEvent.action)
        for key, value in filters.items():
            stmt = stmt.where(getattr(AuditEvent, key) == value)
        return list(db.scalars(stmt))


def test_login_success_and_failure_are_audited(world: World) -> None:
    user = world.user("alice")
    c = world.client()
    c.post("/api/auth/login", json={"email": user.email, "password": "Wrong-pass-0000"})
    c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    events = [(e.action, e.outcome.value) for e in _events(world, actor_id=user.id)]
    assert ("auth.login", "failure") in events
    assert ("auth.login", "success") in events


def test_tenant_lifecycle_audited_with_actor_type_and_correlation_id(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    tenant = world.tenant("acme", alice.user)
    base = f"/api/tenants/{tenant.id}/members"
    alice.post(
        base,
        json={"email": bob.email, "role": "viewer"},
        headers={"X-Request-ID": "req-audit-0001"},
    )
    alice.patch(f"{base}/{bob.id}", json={"role": "operator"})
    alice.delete(f"{base}/{bob.id}")

    events = _events(world, tenant_id=tenant.id)
    actions = [e.action for e in events]
    for expected in ("tenant.create", "member.add", "member.role_change", "member.remove"):
        assert expected in actions
    create = next(e for e in events if e.action == "tenant.create")
    assert create.actor_type is ActorType.SYSTEM  # created by the operator CLI
    member_events = [e for e in events if e.action.startswith("member.")]
    assert all(e.actor_type is ActorType.USER and e.actor_id == alice.id for e in member_events)
    add = next(e for e in events if e.action == "member.add")
    assert add.correlation_id == "req-audit-0001"
    change = next(e for e in events if e.action == "member.role_change")
    assert change.details == {"from": "viewer", "to": "operator"}


def test_audit_never_contains_passwords_or_tokens(world: World) -> None:
    alice = world.actor("alice")
    token = alice.client.cookies[SESSION_COOKIE]  # capture before logout clears it
    world.tenant("acme", alice.user)
    alice.post("/api/auth/logout")
    with world.database.engine.connect() as conn:
        dump = json.dumps(
            [list(r) for r in conn.execute(text("SELECT * FROM audit_events"))], default=str
        )
    assert PASSWORD not in dump
    assert alice.csrf not in dump
    assert token not in dump


def test_tenant_audit_endpoint_is_scoped_to_tenant(world: World) -> None:
    alice, carol = world.actor("alice"), world.actor("carol")
    acme = world.tenant("acme", alice.user)
    globex = world.tenant("globex", carol.user)
    events = alice.get(f"/api/tenants/{acme.id}/audit").json()
    assert events
    assert str(globex.id) not in json.dumps(events)
    assert all(e["resource_id"] != str(globex.id) for e in events)


def test_audit_endpoint_is_admin_only(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    tenant = world.tenant("acme", alice.user)
    world.add_member(tenant, bob.user, TenantRole.VIEWER)
    for role in ("viewer", "operator", "approver"):
        alice.patch(f"/api/tenants/{tenant.id}/members/{bob.id}", json={"role": role})
        assert bob.get(f"/api/tenants/{tenant.id}/audit").status_code == 403, role


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_events SET action = 'tampered'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ],
)
def test_audit_table_is_append_only_even_for_owner(world: World, statement: str) -> None:
    world.actor("alice")  # guarantees at least one row
    with pytest.raises(DBAPIError, match="append-only"), world.database.engine.begin() as conn:
        conn.execute(text(statement))
