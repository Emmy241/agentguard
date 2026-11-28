"""Negative-authorization matrix: every tenant-scoped route x every kind of caller.

Expected behaviour:
* anonymous                                  -> 401
* not a member (incl. admins of other tenants) -> 404, indistinguishable from a missing ID
* member whose role lacks the route's permission -> 403
* member whose role grants it                  -> success (the guard does not over-deny)

Add every new tenant-scoped route to ROUTES. ``test_every_tenant_route_is_in_matrix`` fails
if one is missed. The matrix grows with every milestone.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from app.models import Permission, TenantRole
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # {t} tenant, {m} target member
    permission: Permission
    ok_status: int
    body: dict[str, Any] | None = None


ROUTES = [
    Route("GET", "/api/tenants/{t}", Permission.TENANT_READ, 200),
    Route("GET", "/api/tenants/{t}/members", Permission.TENANT_READ, 200),
    Route(
        "POST",
        "/api/tenants/{t}/members",
        Permission.MEMBERS_MANAGE,
        201,
        {"email": "newcomer@test.agentguard.local", "role": "viewer"},
    ),
    Route(
        "PATCH",
        "/api/tenants/{t}/members/{m}",
        Permission.MEMBERS_MANAGE,
        200,
        {"role": "operator"},
    ),
    Route("DELETE", "/api/tenants/{t}/members/{m}", Permission.MEMBERS_MANAGE, 204),
    Route("GET", "/api/tenants/{t}/audit", Permission.AUDIT_READ, 200),
]

SNAPSHOT_SUFFIXES = ("", "/members")
MEMBER_ROLES = [role.value for role in TenantRole]
CALLERS = ["anonymous", "outsider", "other_tenant_admin", *MEMBER_ROLES]


@dataclass
class Scenario:
    members: dict[str, Actor]
    outsider: Actor
    other_admin: Actor
    tenant_id: str
    target_member_id: str
    world: World


@pytest.fixture
def scenario(world: World) -> Scenario:
    members = {role: world.actor(role) for role in MEMBER_ROLES}
    outsider, other_admin = world.actor("outsider"), world.actor("otheradmin")
    world.user("newcomer")
    target = world.user("target")
    tenant = world.tenant("acme", members["admin"].user)
    for role in (TenantRole.VIEWER, TenantRole.OPERATOR, TenantRole.APPROVER):
        world.add_member(tenant, members[role.value].user, role)
    world.add_member(tenant, target, TenantRole.VIEWER)
    world.tenant("globex", other_admin.user)
    return Scenario(members, outsider, other_admin, str(tenant.id), str(target.id), world)


def _call(s: Scenario, caller: str, route: Route, tenant_id: str | None = None) -> httpx.Response:
    path = route.path.format(t=tenant_id or s.tenant_id, m=s.target_member_id)
    kwargs: dict[str, Any] = {"json": route.body, "headers": {}}
    if caller == "anonymous":
        resp: httpx.Response = s.world.client().request(route.method, path, **kwargs)
        return resp
    actor = {"outsider": s.outsider, "other_tenant_admin": s.other_admin, **s.members}[caller]
    kwargs["headers"] = actor.headers()
    resp = actor.client.request(route.method, path, **kwargs)
    return resp


def _expected(caller: str, route: Route) -> int:
    if caller == "anonymous":
        return 401
    if caller in ("outsider", "other_tenant_admin"):
        return 404
    return route.ok_status if TenantRole(caller).can(route.permission) else 403


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_authorization_matrix(scenario: Scenario, route: Route, caller: str) -> None:
    resp = _call(scenario, caller, route)
    assert resp.status_code == _expected(caller, route), resp.text


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_non_member_cannot_distinguish_existing_from_missing(
    scenario: Scenario, route: Route
) -> None:
    real = _call(scenario, "outsider", route)
    missing = _call(scenario, "outsider", route, tenant_id=str(uuid.uuid4()))
    assert real.status_code == missing.status_code == 404
    assert real.json() == missing.json()


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_denied_requests_do_not_mutate(scenario: Scenario, route: Route) -> None:
    admin = scenario.members["admin"]
    base = f"/api/tenants/{scenario.tenant_id}"
    snapshot = [admin.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES]
    for caller in CALLERS:
        if _expected(caller, route) >= 400:
            _call(scenario, caller, route)
    assert [admin.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES] == snapshot


def test_list_shows_only_member_tenants(scenario: Scenario) -> None:
    assert scenario.outsider.get("/api/tenants").json() == []
    other_view = {t["slug"] for t in scenario.other_admin.get("/api/tenants").json()}
    assert other_view == {"globex"}
    viewer_view = scenario.members["viewer"].get("/api/tenants").json()
    assert [(t["slug"], t["my_role"]) for t in viewer_view] == [("acme", "viewer")]


def test_removed_member_loses_access_immediately(scenario: Scenario) -> None:
    viewer = scenario.members["viewer"]
    path = f"/api/tenants/{scenario.tenant_id}"
    assert viewer.get(path).status_code == 200
    resp = scenario.members["admin"].delete(f"{path}/members/{viewer.id}")
    assert resp.status_code == 204
    assert viewer.get(path).status_code == 404


def test_every_tenant_route_is_in_matrix(scenario: Scenario) -> None:
    covered = {
        (r.method, r.path.replace("{t}", "{tenant_id}").replace("{m}", "{user_id}")) for r in ROUTES
    }
    # The OpenAPI schema lists every mounted operation regardless of router nesting.
    actual = {
        (method.upper(), path)
        for path, operations in scenario.world.app.openapi()["paths"].items()
        if "{tenant_id}" in path
        for method in operations
    }
    assert actual, "no tenant-scoped routes discovered; route discovery is broken"
    assert actual == covered, (
        f"missing from matrix: {actual - covered}; stale in matrix: {covered - actual}"
    )


def test_every_route_requires_authentication(scenario: Scenario) -> None:
    """Outside the tenant matrix: only health and login may be called anonymously."""
    public = {("GET", "/api/healthz"), ("GET", "/api/readyz"), ("POST", "/api/auth/login")}
    anon = scenario.world.client()
    for path, operations in scenario.world.app.openapi()["paths"].items():
        for method in operations:
            if (method.upper(), path) in public:
                continue
            concrete = path.replace("{tenant_id}", str(uuid.uuid4())).replace(
                "{user_id}", str(uuid.uuid4())
            )
            resp = anon.request(method.upper(), concrete, json={})
            assert resp.status_code == 401, f"{method.upper()} {path} -> {resp.status_code}"
