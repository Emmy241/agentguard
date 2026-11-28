from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from app.pdp.client import OpaClient
from tests.conftest import FakeDatabase, FakePdp, make_settings

READY = {"database": "ok", "policy_engine": "ok"}


def test_healthz_ok(client: TestClient) -> None:
    resp = client.get("/api/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_readyz_ready_when_db_and_pdp_healthy(client: TestClient) -> None:
    resp = client.get("/api/readyz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ready", "checks": READY}


def test_readyz_503_when_db_down_without_leaking(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    resp = client.get("/api/readyz")
    assert resp.status_code == 503
    assert resp.json() == {
        "status": "unavailable",
        "checks": {"database": "fail", "policy_engine": "ok"},
    }
    assert "hunter2" not in resp.text
    assert "postgresql" not in resp.text


def test_readyz_503_when_policy_engine_down(client: TestClient, fake_pdp: FakePdp) -> None:
    fake_pdp.healthy = False
    resp = client.get("/api/readyz")
    assert resp.status_code == 503
    assert resp.json() == {
        "status": "unavailable",
        "checks": {"database": "ok", "policy_engine": "fail"},
    }
    assert "hunter2" not in resp.text
    assert "opa:8181" not in resp.text


def test_healthz_does_not_depend_on_dependencies(
    client: TestClient, fake_db: FakeDatabase, fake_pdp: FakePdp
) -> None:
    fake_db.healthy = False
    fake_pdp.healthy = False
    assert client.get("/api/healthz").status_code == 200


# --- OpaClient health probe -------------------------------------------------------------


def _opa(handler: httpx.MockTransport) -> OpaClient:
    return OpaClient(make_settings(opa_url="http://opa:8181"), transport=handler)


def test_opa_health_ok() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    _opa(httpx.MockTransport(handler)).health()
    assert [str(r.url) for r in seen] == ["http://opa:8181/health"]


@pytest.mark.parametrize("status", [301, 500, 503])
def test_opa_health_non_200_is_failure(status: int) -> None:
    transport = httpx.MockTransport(
        lambda r: httpx.Response(status, headers={"location": "http://evil.test/"})
    )
    with pytest.raises(ConnectionError):
        _opa(transport).health()


def test_opa_unreachable_raises() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(httpx.ConnectError):
        _opa(httpx.MockTransport(handler)).health()


def test_opa_client_ignores_proxy_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    client = OpaClient(make_settings(opa_url="http://opa:8181"))
    assert client._http._trust_env is False
    assert client._http.follow_redirects is False
    client.close()
