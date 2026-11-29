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

import hashlib
import re
import uuid
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from app.models import Agent, LabRun, Permission, TenantRole
from app.services import approvals as approval_service
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

EMPTY_PARAMS_SHA256 = hashlib.sha256(b"{}").hexdigest()


@dataclass(frozen=True)
class Route:
    method: str
    # {t} tenant, {m} member, {a} active agent, {c} its credential, {p} paused agent,
    # {o} enabled tool, {x} disabled tool, {d} draft policy version, {q} pending approval,
    # {r} lab run
    path: str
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
    # --- agents (M2) ---
    Route("GET", "/api/tenants/{t}/agents", Permission.TENANT_READ, 200),
    Route(
        "POST",
        "/api/tenants/{t}/agents",
        Permission.AGENTS_MANAGE,
        201,
        {"name": "new-bot", "environment": "development", "granted_scopes": ["customers:read"]},
    ),
    Route("GET", "/api/tenants/{t}/agents/{a}", Permission.TENANT_READ, 200),
    Route("PATCH", "/api/tenants/{t}/agents/{a}", Permission.AGENTS_MANAGE, 200, {"labels": ["x"]}),
    Route("POST", "/api/tenants/{t}/agents/{a}/credentials", Permission.AGENTS_MANAGE, 201, {}),
    Route(
        "POST",
        "/api/tenants/{t}/agents/{a}/credentials/{c}/revoke",
        Permission.AGENTS_MANAGE,
        200,
        {"dry_run": False, "confirm": "{key_id}"},
    ),
    Route(
        "POST",
        "/api/tenants/{t}/agents/{a}/suspend",
        Permission.AGENTS_MANAGE,
        200,
        {"dry_run": False, "confirm": "matrix-bot"},
    ),
    Route("POST", "/api/tenants/{t}/agents/{p}/resume", Permission.AGENTS_MANAGE, 200),
    Route(
        "POST",
        "/api/tenants/{t}/agents/{a}/revoke",
        Permission.AGENTS_MANAGE,
        200,
        {"dry_run": False, "confirm": "matrix-bot"},
    ),
    # --- tools (M3) ---
    Route("GET", "/api/tenants/{t}/tool-adapters", Permission.TENANT_READ, 200),
    Route("GET", "/api/tenants/{t}/tools", Permission.TENANT_READ, 200),
    Route(
        "POST",
        "/api/tenants/{t}/tools",
        Permission.TOOLS_MANAGE,
        201,
        {"name": "ticket.create", "adapter": "ticket_create"},
    ),
    Route("GET", "/api/tenants/{t}/tools/{o}", Permission.TENANT_READ, 200),
    Route(
        "PATCH",
        "/api/tenants/{t}/tools/{o}",
        Permission.TOOLS_MANAGE,
        200,
        {"description": "changed", "change_note": "matrix"},
    ),
    Route("POST", "/api/tenants/{t}/tools/{o}/disable", Permission.TOOLS_MANAGE, 200),
    Route("POST", "/api/tenants/{t}/tools/{x}/enable", Permission.TOOLS_MANAGE, 200),
    # --- policies (M4) ---
    Route("GET", "/api/tenants/{t}/policies", Permission.TENANT_READ, 200),
    Route(
        "POST",
        "/api/tenants/{t}/policies",
        Permission.POLICIES_EDIT,
        201,
        {"document": {"rules": [{"id": "r", "effect": "allow", "tools": ["*"]}]}},
    ),
    Route("GET", "/api/tenants/{t}/policies/{d}", Permission.TENANT_READ, 200),
    Route(
        "POST",
        "/api/tenants/{t}/policies/{d}/simulate",
        Permission.POLICIES_EDIT,
        200,
        {"requests": [{"agent": "matrix-bot", "tool": "customer.lookup", "arguments": {}}]},
    ),
    Route(
        "POST",
        "/api/tenants/{t}/policies/{d}/activate",
        Permission.POLICIES_ACTIVATE,
        200,
        {"confirm": "v1"},
    ),
    # --- approvals (M5) ---
    Route("GET", "/api/tenants/{t}/approvals", Permission.TENANT_READ, 200),
    Route("GET", "/api/tenants/{t}/approvals/{q}", Permission.TENANT_READ, 200),
    Route(
        "POST",
        "/api/tenants/{t}/approvals/{q}/approve",
        Permission.APPROVALS_DECIDE,
        200,
        {"confirm": EMPTY_PARAMS_SHA256[:8]},
    ),
    Route("POST", "/api/tenants/{t}/approvals/{q}/deny", Permission.APPROVALS_DECIDE, 200, {}),
    # --- activity, overview, lab (M6) ---
    Route("GET", "/api/tenants/{t}/activity", Permission.TENANT_READ, 200),
    Route("GET", "/api/tenants/{t}/overview", Permission.TENANT_READ, 200),
    Route("GET", "/api/tenants/{t}/lab/runs", Permission.TENANT_READ, 200),
    Route("GET", "/api/tenants/{t}/lab/runs/{r}", Permission.TENANT_READ, 200),
    # Authorised callers reach the lab's preconditions, which this tenant does not meet
    # (no demo tools, no counter token): 409 proves the permission check passed.
    Route("POST", "/api/tenants/{t}/lab/runs", Permission.LAB_RUN, 409),
    # --- export (M7) ---
    Route("GET", "/api/tenants/{t}/export?format=finding-exchange-v1", Permission.TENANT_READ, 200),
]

SNAPSHOT_SUFFIXES = (
    "",
    "/members",
    "/agents",
    "/agents/{a}",
    "/agents/{p}",
    "/tools",
    "/tools/{o}",
    "/tools/{x}",
    "/policies",
    "/approvals",
)
MEMBER_ROLES = [role.value for role in TenantRole]
CALLERS = ["anonymous", "outsider", "other_tenant_admin", *MEMBER_ROLES]


@dataclass
class Scenario:
    members: dict[str, Actor]
    outsider: Actor
    other_admin: Actor
    tenant_id: str
    target_member_id: str
    agent_id: str
    credential_id: str
    key_id: str
    paused_agent_id: str
    tool_id: str
    disabled_tool_id: str
    draft_policy_id: str
    approval_id: str
    lab_run_id: str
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
    admin = members["admin"]
    base = f"/api/tenants/{tenant.id}/agents"
    agent = admin.post(base, json={"name": "matrix-bot", "environment": "production"}).json()
    cred = admin.post(f"{base}/{agent['id']}/credentials", json={}).json()["credential"]
    paused = admin.post(base, json={"name": "paused-bot", "environment": "staging"}).json()
    resp = admin.post(
        f"{base}/{paused['id']}/suspend", json={"dry_run": False, "confirm": "paused-bot"}
    )
    assert resp.status_code == 200, resp.text
    tools = f"/api/tenants/{tenant.id}/tools"
    tool = admin.post(tools, json={"name": "customer.lookup", "adapter": "customer_lookup"}).json()
    off = admin.post(tools, json={"name": "document.search", "adapter": "document_search"}).json()
    assert admin.post(f"{tools}/{off['id']}/disable").status_code == 200
    policy = admin.post(
        f"/api/tenants/{tenant.id}/policies",
        json={"document": {"rules": [{"id": "reads", "effect": "allow", "tools": ["*"]}]}},
    ).json()
    # An approval whose agent is owned by another member, so separation of duties does not
    # block the admin and approver in the success cases.
    owned = admin.post(
        base,
        json={"name": "approval-bot", "environment": "production", "owner_user_id": str(target.id)},
    ).json()
    with world.database.session_factory() as db:
        owned_agent = db.get(Agent, uuid.UUID(owned["id"]))
        assert owned_agent is not None
        approval = approval_service.create(
            db,
            agent=owned_agent,
            key_id="0" * 16,
            tool_id=uuid.uuid4(),
            tool_name="email.send",
            tool_version_id=uuid.uuid4(),
            tool_version=1,
            risk_tier="high",
            params_canonical="{}",
            params_sha256=EMPTY_PARAMS_SHA256,
            resource_type="mailbox",
            resource_ref="mailbox:acme-customers.example",
            policy_version_id=None,
            reason_code="risk_tier_floor",
            correlation_id="matrix-approval-01",
            ttl_minutes=15,
        )
        db.commit()
        approval_id = str(approval.id)
        lab_run = LabRun(tenant_id=uuid.UUID(str(tenant.id)), status="finished")
        db.add(lab_run)
        db.commit()
        lab_run_id = str(lab_run.id)
    return Scenario(
        members,
        outsider,
        other_admin,
        str(tenant.id),
        str(target.id),
        agent["id"],
        cred["id"],
        cred["key_id"],
        paused["id"],
        tool["id"],
        off["id"],
        policy["id"],
        approval_id,
        lab_run_id,
        world,
    )


def _format(s: Scenario, template: str, tenant_id: str | None = None) -> str:
    return template.format(
        t=tenant_id or s.tenant_id,
        m=s.target_member_id,
        a=s.agent_id,
        c=s.credential_id,
        p=s.paused_agent_id,
        o=s.tool_id,
        x=s.disabled_tool_id,
        d=s.draft_policy_id,
        q=s.approval_id,
        r=s.lab_run_id,
    )


def _fill(body: dict[str, Any] | None, s: Scenario) -> dict[str, Any] | None:
    if body is None:
        return None
    return {k: (s.key_id if v == "{key_id}" else v) for k, v in body.items()}


def _call(s: Scenario, caller: str, route: Route, tenant_id: str | None = None) -> httpx.Response:
    path = _format(s, route.path, tenant_id)
    kwargs: dict[str, Any] = {"json": _fill(route.body, s), "headers": {}}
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
    paths = [_format(scenario, base + suffix) for suffix in SNAPSHOT_SUFFIXES]
    snapshot = [admin.get(path).json() for path in paths]
    for caller in CALLERS:
        if _expected(caller, route) >= 400:
            _call(scenario, caller, route)
    assert [admin.get(path).json() for path in paths] == snapshot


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
        (
            r.method,
            r.path.split("?")[0]
            .replace("{t}", "{tenant_id}")
            .replace("{m}", "{user_id}")
            .replace("{a}", "{agent_id}")
            .replace("{p}", "{agent_id}")
            .replace("{c}", "{credential_id}")
            .replace("{o}", "{tool_id}")
            .replace("{x}", "{tool_id}")
            .replace("{d}", "{version_id}")
            .replace("{q}", "{approval_id}")
            .replace("{r}", "{run_id}"),
        )
        for r in ROUTES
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
            concrete = re.sub(r"\{[a-z_]+\}", lambda _: str(uuid.uuid4()), path)
            resp = anon.request(method.upper(), concrete, json={})
            assert resp.status_code == 401, f"{method.upper()} {path} -> {resp.status_code}"
