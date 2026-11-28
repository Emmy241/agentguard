"""Gateway identity (ADR-002): who an agent key resolves to, and every way it can fail.

AC: unknown or revoked agents are denied; suspension/revocation blocks subsequent calls.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.models import Agent, AgentCredential, AgentStatus
from app.security import agent_keys
from app.security.tokens import SESSION_COOKIE
from tests.integration.agent_support import AgentSetup, setup_agents
from tests.integration.conftest import World

pytestmark = pytest.mark.integration

WHOAMI = "/gateway/v1/whoami"


@pytest.fixture
def s(world: World) -> AgentSetup:
    return setup_agents(world)


def _call(world: World, key: str | None, client: TestClient | None = None) -> httpx.Response:
    c = client or world.client()
    headers = {"Authorization": f"Bearer {key}"} if key is not None else {}
    resp: httpx.Response = c.get(WHOAMI, headers=headers)
    return resp


def test_valid_key_resolves_agent_and_tenant(s: AgentSetup) -> None:
    agent = s.create(granted_scopes=["customers:read"])
    minted = s.mint(agent["id"])
    resp = _call(s.world, minted["key"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["agent_id"] == agent["id"]
    assert body["tenant_slug"] == "acme"
    assert body["granted_scopes"] == ["customers:read"]
    assert body["key_id"] == minted["credential"]["key_id"]
    assert minted["key"].split(".", 1)[1] not in resp.text


def _expire(s: AgentSetup, credential_id: str) -> None:
    with s.world.database.session_factory() as db:
        db.execute(
            update(AgentCredential)
            .where(AgentCredential.id == credential_id)
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        db.commit()


def test_every_failure_is_the_same_401(s: AgentSetup) -> None:
    agent = s.create()
    good = s.mint(agent["id"])
    parsed = agent_keys.parse(good["key"])
    assert parsed is not None
    wrong_secret = f"agk_{parsed.key_id}." + ("A" * 43)
    unknown_key = agent_keys.mint().plaintext

    expired = s.mint(agent["id"])
    _expire(s, expired["credential"]["id"])

    revoked = s.mint(agent["id"])
    s.admin.post(
        f"{s.base}/{agent['id']}/credentials/{revoked['credential']['id']}/revoke",
        json={"dry_run": False, "confirm": revoked["credential"]["key_id"]},
    )

    revoked_agent = s.create("gone-bot")
    revoked_agent_key = s.mint(revoked_agent["id"])["key"]
    s.confirm(revoked_agent, "revoke")

    cases = {
        "no header": None,
        "empty": "",
        "malformed": "not-a-key",
        "unknown key id": unknown_key,
        "wrong secret": wrong_secret,
        "expired credential": expired["key"],
        "revoked credential": revoked["key"],
        "revoked agent": revoked_agent_key,
    }
    bodies = {}
    for name, key in cases.items():
        resp = _call(s.world, key)
        assert resp.status_code == 401, name
        assert resp.headers["www-authenticate"].startswith("Bearer")
        bodies[name] = resp.json()
    assert len({str(b) for b in bodies.values()}) == 1, bodies
    assert _call(s.world, good["key"]).status_code == 200


def test_suspension_blocks_the_next_call_and_resume_restores(s: AgentSetup) -> None:
    agent = s.create()
    key = s.mint(agent["id"])["key"]
    c = s.world.client()
    assert _call(s.world, key, c).status_code == 200
    s.confirm(agent, "suspend")
    resp = _call(s.world, key, c)
    assert resp.status_code == 403
    assert resp.json() == {"detail": "agent_suspended"}
    s.admin.post(f"{s.base}/{agent['id']}/resume")
    assert _call(s.world, key, c).status_code == 200


def test_revocation_blocks_the_next_call(s: AgentSetup) -> None:
    agent = s.create()
    key = s.mint(agent["id"])["key"]
    c = s.world.client()
    assert _call(s.world, key, c).status_code == 200
    s.confirm(agent, "revoke")
    assert _call(s.world, key, c).status_code == 401


def test_rotation_overlap_then_old_key_revoked(s: AgentSetup) -> None:
    agent = s.create()
    old = s.mint(agent["id"], label="old")
    new = s.mint(agent["id"], label="new")
    assert _call(s.world, old["key"]).status_code == 200
    assert _call(s.world, new["key"]).status_code == 200
    s.admin.post(
        f"{s.base}/{agent['id']}/credentials/{old['credential']['id']}/revoke",
        json={"dry_run": False, "confirm": old["credential"]["key_id"]},
    )
    assert _call(s.world, old["key"]).status_code == 401
    assert _call(s.world, new["key"]).status_code == 200


def test_session_cookie_is_not_accepted_on_the_gateway(s: AgentSetup) -> None:
    token = s.admin.client.cookies[SESSION_COOKIE]
    c = s.world.client()
    c.cookies.set(SESSION_COOKIE, token)  # sent on every path, including /gateway
    resp = c.get(WHOAMI, headers={"X-CSRF-Token": s.admin.csrf})
    assert resp.status_code == 401


def test_agent_key_is_not_accepted_on_the_management_api(s: AgentSetup) -> None:
    agent = s.create()
    key = s.mint(agent["id"])["key"]
    c = s.world.client()
    for path in ("/api/auth/session", "/api/tenants", f"{s.base}/{agent['id']}"):
        assert c.get(path, headers={"Authorization": f"Bearer {key}"}).status_code == 401


def test_failed_attempts_are_rate_limited_per_ip(s: AgentSetup) -> None:
    agent = s.create()
    good = s.mint(agent["id"])["key"]
    statuses = [_call(s.world, "agk_bad").status_code for _ in range(21)]
    assert statuses[:20] == [401] * 20
    assert statuses[20] == 429
    blocked = _call(s.world, good)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def test_last_used_is_recorded(s: AgentSetup) -> None:
    agent = s.create()
    minted = s.mint(agent["id"])
    assert s.admin.get(f"{s.base}/{agent['id']}").json()["credentials"][0]["last_used_at"] is None
    _call(s.world, minted["key"])
    used = s.admin.get(f"{s.base}/{agent['id']}").json()["credentials"][0]["last_used_at"]
    assert used is not None


def test_keys_never_reach_logs(s: AgentSetup, capsys: pytest.CaptureFixture[str]) -> None:
    agent = s.create()
    key = s.mint(agent["id"])["key"]
    secret = key.split(".", 1)[1]
    _call(s.world, key)
    _call(s.world, f"agk_{key[4:20]}." + "B" * 43)  # failed attempt logs the key ID only
    out = capsys.readouterr()
    assert secret not in out.out + out.err


def test_tenants_are_isolated_through_keys(s: AgentSetup, world: World) -> None:
    acme_agent = s.create()
    acme_key = s.mint(acme_agent["id"])["key"]
    globex = setup_agents(world, "globex", "carol")
    globex_agent = globex.create("support-bot")
    globex_key = globex.mint(globex_agent["id"])["key"]
    assert _call(world, acme_key).json()["tenant_slug"] == "acme"
    assert _call(world, globex_key).json()["tenant_slug"] == "globex"
    # A Globex admin cannot manage the Acme agent behind that key.
    resp = globex.admin.post(
        f"/api/tenants/{s.tenant.id}/agents/{acme_agent['id']}/suspend", json={"dry_run": True}
    )
    assert resp.status_code == 404


def test_revoked_agent_refused_even_if_a_credential_was_left_open(s: AgentSetup) -> None:
    """Defence in depth: agent status is checked independently of credential state."""
    agent = s.create()
    key = s.mint(agent["id"])["key"]
    with s.world.database.session_factory() as db:
        db.execute(update(Agent).where(Agent.id == agent["id"]).values(status=AgentStatus.REVOKED))
        db.commit()
    assert _call(s.world, key).status_code == 401
