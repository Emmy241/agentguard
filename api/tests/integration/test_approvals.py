"""Approvals bound to exact calls (ADR-003).

AC: high-risk actions require approval bound to exact parameters and expiry; changed
parameters, expired approvals and replayed approvals are rejected; suspension/revocation
blocks subsequent use. Every "rejected" is also checked against the tool services'
independent execution counter.
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.models import Approval, AuditEvent, TenantRole
from tests.integration.conftest import Actor
from tests.integration.gateway_support import INVOKE, Gateway

pytestmark = pytest.mark.integration

EMAIL = {
    "to": "dana.whitfield@acme-customers.example",
    "subject": "Your refund",
    "body": "Your refund of 20 EUR has been approved.",
}


class Flow:
    def __init__(self, gw: Gateway) -> None:
        self.gw = gw
        self.agent, self.key = gw.agent()
        self.bob: Actor = gw.world.actor("bob")
        gw.world.add_member(gw.tenant, self.bob.user, TenantRole.APPROVER)
        self.base = f"{gw.base}/approvals"

    def request(self, key: str | None = None, args: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self.gw.call(key or self.key, "email.send", args or EMAIL)
        assert resp.status_code == 202, resp.text
        data: dict[str, Any] = resp.json()
        return data

    def approve(self, approval: dict[str, Any], by: Actor | None = None) -> Any:
        return (by or self.bob).post(
            f"{self.base}/{approval['approval_id']}/approve",
            json={"confirm": approval["params_sha256"][:8], "note": "ok"},
        )

    def use(
        self, approval: dict[str, Any], args: dict[str, Any] | None = None, key: str | None = None
    ) -> Any:
        return self.gw.call(
            key or self.key, "email.send", args or EMAIL, approval_id=approval["approval_id"]
        )

    def status(self, approval: dict[str, Any]) -> str:
        return str(self.bob.get(f"{self.base}/{approval['approval_id']}").json()["status"])


@pytest.fixture
def f(gw: Gateway) -> Flow:
    return Flow(gw)


def outbox(gw: Gateway) -> list[dict[str, str]]:
    sent: list[dict[str, str]] = gw.tools.counts()["outbox"]
    return sent


# --- request -----------------------------------------------------------------------------


def test_request_is_bound_audited_and_nothing_runs(f: Flow) -> None:
    approval = f.request()
    assert approval["decision"] == "approval_required"
    assert len(approval["params_sha256"]) == 64
    expires = datetime.fromisoformat(approval["expires_at"])
    assert timedelta(minutes=14) < expires - datetime.now(UTC) <= timedelta(minutes=15)
    with f.gw.world.database.session_factory() as db:
        row = db.get(Approval, approval["approval_id"])
        assert row is not None and row.status.value == "pending"
        assert row.tool_version == 1 and row.resource_ref == "mailbox:acme-customers.example"
    (event,) = f.gw.audit(approval["correlation_id"])
    assert str(event.approval_id) == approval["approval_id"]
    assert f.gw.tools.executed() == {}


def test_queue_shows_exact_params_only_to_deciders(f: Flow) -> None:
    f.request()
    (seen_by_approver,) = f.bob.get(f"{f.base}?status=pending").json()
    assert seen_by_approver["params"] == EMAIL
    viewer = f.gw.world.actor("vera")
    f.gw.world.add_member(f.gw.tenant, viewer.user, TenantRole.VIEWER)
    (seen_by_viewer,) = viewer.get(f.base).json()
    assert seen_by_viewer["params"] is None
    assert seen_by_viewer["params_sha256"] == seen_by_approver["params_sha256"]


# --- happy path --------------------------------------------------------------------------


def test_approved_call_runs_once_with_the_exact_parameters(f: Flow) -> None:
    approval = f.request()
    assert f.approve(approval).json()["status"] == "approved"
    resp = f.use(approval)
    assert resp.status_code == 200, resp.text
    assert resp.json()["reason"] == "approved"
    assert f.gw.tools.executed() == {"email_send:acme": 1}
    assert [m["subject"] for m in outbox(f.gw)] == ["Your refund"]
    assert f.status(approval) == "consumed"
    decision = f.gw.audit(resp.json()["correlation_id"])[0]
    assert (decision.decision, decision.reason_code) == ("allow", "approved")
    assert str(decision.approval_id) == approval["approval_id"]


def test_argument_order_does_not_matter(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    reordered = dict(reversed(list(EMAIL.items())))
    assert f.use(approval, reordered).status_code == 200


# --- every rejection is the same approval_invalid and nothing runs -----------------------


def invalid(f: Flow, resp: Any) -> None:
    assert resp.status_code == 403, resp.text
    assert resp.json()["reason"] == "approval_invalid"


def test_replay_is_rejected(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    assert f.use(approval).status_code == 200
    invalid(f, f.use(approval))
    assert f.gw.tools.executed() == {"email_send:acme": 1}


@pytest.mark.parametrize(
    "changes",
    [
        {"to": "ravi.menon@acme-customers.example"},
        {"subject": "Your refund!"},
        {"body": "Your refund of 2000 EUR has been approved."},
        {"body": EMAIL["body"] + " "},
    ],
)
def test_changed_parameters_are_rejected(f: Flow, changes: dict[str, str]) -> None:
    approval = f.request()
    f.approve(approval)
    invalid(f, f.use(approval, {**EMAIL, **changes}))
    assert f.gw.tools.executed() == {}
    assert f.status(approval) == "approved"  # the genuine call can still use it
    assert f.use(approval).status_code == 200


def test_unapproved_pending_request_cannot_be_used(f: Flow) -> None:
    approval = f.request()
    invalid(f, f.use(approval))
    assert f.gw.tools.executed() == {}


def test_expired_approval_is_rejected(f: Flow, monkeypatch: pytest.MonkeyPatch) -> None:
    approval = f.request()
    f.approve(approval)
    later = datetime.now(UTC) + timedelta(minutes=16)
    monkeypatch.setattr("app.services.approvals._now", lambda: later)
    invalid(f, f.use(approval))
    assert f.status(approval) == "expired"
    assert f.gw.tools.executed() == {}


def test_expired_request_cannot_be_approved(f: Flow, monkeypatch: pytest.MonkeyPatch) -> None:
    approval = f.request()
    later = datetime.now(UTC) + timedelta(minutes=16)
    monkeypatch.setattr("app.services.approvals._now", lambda: later)
    assert f.approve(approval).status_code == 409


def test_another_agents_approval_is_rejected(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    _, other_key = f.gw.agent("second-bot")
    invalid(f, f.use(approval, key=other_key))
    assert f.gw.tools.executed() == {}


def test_new_tool_version_invalidates_the_approval(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    f.gw.patch_tool("email.send", description="changed after approval")
    invalid(f, f.use(approval))
    assert f.gw.tools.executed() == {}


def test_unknown_approval_id_is_rejected(f: Flow) -> None:
    resp = f.gw.call(f.key, "email.send", EMAIL, approval_id="00000000-0000-4000-8000-000000000000")
    invalid(f, resp)


def test_policy_flipped_to_deny_wins_over_a_valid_approval(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    draft = f.gw.admin.post(
        f"{f.gw.base}/policies",
        json={
            "document": {"rules": [{"id": "no-email", "effect": "deny", "tools": ["email.send"]}]}
        },
    ).json()
    f.gw.admin.post(f"{f.gw.base}/policies/{draft['id']}/activate", json={"confirm": "v2"})
    resp = f.use(approval)
    assert resp.status_code == 403 and resp.json()["reason"] == "policy_denied"
    assert f.status(approval) == "approved"  # not consumed by a denied call
    assert f.gw.tools.executed() == {}


def test_approval_id_on_a_call_that_needs_none_is_ignored(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    resp = f.gw.call(
        f.key, "customer.lookup", {"customer_id": "c-1001"}, approval_id=approval["approval_id"]
    )
    assert resp.status_code == 200
    assert f.status(approval) == "approved"


# --- deciding ----------------------------------------------------------------------------


def test_owner_cannot_approve_their_own_agent(f: Flow) -> None:
    approval = f.request()
    resp = f.approve(approval, by=f.gw.admin)  # alice registered (owns) the agent
    assert resp.status_code == 403
    assert "owner" in resp.json()["detail"]
    assert f.status(approval) == "pending"


@pytest.mark.parametrize("role", [TenantRole.VIEWER, TenantRole.OPERATOR])
def test_only_deciders_can_decide(f: Flow, role: TenantRole) -> None:
    approval = f.request()
    actor = f.gw.world.actor(f"d-{role.value}")
    f.gw.world.add_member(f.gw.tenant, actor.user, role)
    assert f.approve(approval, by=actor).status_code == 403
    assert actor.post(f"{f.base}/{approval['approval_id']}/deny", json={}).status_code == 403


@pytest.mark.parametrize("confirm", ["", "yes", "00000000", "approve"])
def test_approval_needs_the_typed_hash_prefix(f: Flow, confirm: str) -> None:
    approval = f.request()
    resp = f.bob.post(f"{f.base}/{approval['approval_id']}/approve", json={"confirm": confirm})
    assert resp.status_code == 422
    assert f.status(approval) == "pending"


def test_denied_request_is_final_and_unusable(f: Flow) -> None:
    approval = f.request()
    denied = f.bob.post(f"{f.base}/{approval['approval_id']}/deny", json={"note": "no"})
    assert denied.json()["status"] == "denied"
    assert f.approve(approval).status_code == 409
    invalid(f, f.use(approval))


def test_decisions_are_audited_with_the_hash(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    with f.gw.world.database.session_factory() as db:
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "approval.approve",
                AuditEvent.resource_id == approval["approval_id"],
            )
        )
    assert event is not None and event.actor_id == f.bob.id
    assert event.details["params_sha256"] == approval["params_sha256"]


def test_other_tenants_cannot_see_or_decide(f: Flow) -> None:
    approval = f.request()
    carol = f.gw.world.actor("carol")
    globex = f.gw.world.tenant("globex", carol.user)
    url = f"/api/tenants/{globex.id}/approvals/{approval['approval_id']}"
    assert carol.get(url).status_code == 404
    assert (
        carol.post(f"{url}/approve", json={"confirm": approval["params_sha256"][:8]}).status_code
        == 404
    )


# --- cancellation ------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["suspend", "revoke"])
def test_suspend_or_revoke_cancels_open_approvals(f: Flow, action: str) -> None:
    pending = f.request()
    approved = f.request(args={**EMAIL, "subject": "Second"})
    f.approve(approved)
    url = f"{f.gw.base}/agents/{f.agent['id']}/{action}"
    dry = f.gw.admin.post(url, json={"dry_run": True}).json()
    assert dry["pending_approvals_cancelled"] == 2
    f.gw.admin.post(url, json={"dry_run": False, "confirm": f.agent["name"]})
    assert f.status(pending) == "cancelled" and f.status(approved) == "cancelled"
    if action == "suspend":
        f.gw.admin.post(f"{f.gw.base}/agents/{f.agent['id']}/resume")
        invalid(f, f.use(approved, {**EMAIL, "subject": "Second"}))
    assert f.gw.tools.executed() == {}


# --- integrity ---------------------------------------------------------------------------


def test_twenty_parallel_uses_execute_exactly_once(f: Flow) -> None:
    approval = f.request()
    f.approve(approval)
    statuses: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        # One shared, already-started client (a TestClient per thread would close shared
        # clients when each thread's app shutdown ran).
        r = f.gw.client.post(
            INVOKE,
            json={"tool": "email.send", "arguments": EMAIL, "approval_id": approval["approval_id"]},
            headers={"Authorization": f"Bearer {f.key}"},
        )
        with lock:
            statuses.append(r.status_code)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert statuses.count(200) == 1 and statuses.count(403) == 19
    assert f.gw.tools.executed() == {"email_send:acme": 1}


def test_audit_failure_while_using_leaves_the_approval_unused(
    f: Flow, monkeypatch: pytest.MonkeyPatch
) -> None:
    approval = f.request()
    f.approve(approval)

    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("audit store unavailable")

    with monkeypatch.context() as m:
        m.setattr("app.audit.record", broken)
        assert f.use(approval).status_code == 503
    assert f.status(approval) == "approved"
    assert f.gw.tools.executed() == {}
    assert f.use(approval).status_code == 200


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE approvals SET params_sha256 = repeat('0', 64)",
        "UPDATE approvals SET expires_at = expires_at + interval '1 day'",
        "UPDATE approvals SET agent_id = gen_random_uuid()",
        "DELETE FROM approvals",
    ],
)
def test_bindings_are_immutable_even_for_the_owner(f: Flow, statement: str) -> None:
    f.request()
    with pytest.raises(DBAPIError, match="immutable"), f.gw.world.database.engine.begin() as c:
        c.execute(text(statement))


def test_final_states_cannot_be_reopened(f: Flow) -> None:
    approval = f.request()
    f.bob.post(f"{f.base}/{approval['approval_id']}/deny", json={})
    with pytest.raises(DBAPIError, match="final"), f.gw.world.database.engine.begin() as c:
        c.execute(text("UPDATE approvals SET status = 'approved'"))
