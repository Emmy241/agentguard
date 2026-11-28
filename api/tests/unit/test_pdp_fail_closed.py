"""Fail-closed policy decisions (AC: policy service failure fails closed)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.pdp.client import DECISION_PATH, OpaClient, decide
from tests.conftest import make_settings

GOOD = {
    "result": {
        "effect": "allow",
        "reasons": ["rule_allows"],
        "matched_rules": ["r"],
        "bundle_version": "1.0.0",
    }
}


def opa(handler: Callable[[httpx.Request], httpx.Response]) -> OpaClient:
    return OpaClient(
        make_settings(opa_url="http://opa:8181"), transport=httpx.MockTransport(handler)
    )


def respond(status: int = 200, body: Any = GOOD, raw: bytes | None = None) -> OpaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == DECISION_PATH
        content = raw if raw is not None else json.dumps(body).encode()
        return httpx.Response(status, content=content)

    return opa(handler)


def test_well_formed_allow_is_returned() -> None:
    decision = decide(respond(), {"x": 1})
    assert decision.effect == "allow" and decision.pdp_ok
    assert decision.bundle_version == "1.0.0"


def test_request_sends_input_wrapper() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=GOOD)

    decide(opa(handler), {"agent": {"name": "a"}})
    assert seen == [{"input": {"agent": {"name": "a"}}}]


def _raise(exc: Exception) -> OpaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    return opa(handler)


FAILURES: dict[str, OpaClient] = {
    "connection refused": _raise(httpx.ConnectError("refused")),
    "timeout": _raise(httpx.ReadTimeout("slow")),
    "500": respond(500),
    "401 (authz policy)": respond(401),
    "redirect": respond(302),
    "not json": respond(raw=b"<html>oops</html>"),
    "empty body": respond(raw=b""),
    "oversized": respond(raw=b'{"result": "' + b"x" * 70_000 + b'"}'),
    "no result (undefined decision)": respond(body={}),
    "result not an object": respond(body={"result": "allow"}),
    "result empty object": respond(body={"result": {}}),
    "effect as boolean": respond(body={"result": {**GOOD["result"], "effect": True}}),
    "unknown effect": respond(body={"result": {**GOOD["result"], "effect": "permit"}}),
    "effect wrong case": respond(body={"result": {**GOOD["result"], "effect": "ALLOW"}}),
    "reasons missing": respond(body={"result": {"effect": "allow", "bundle_version": "1"}}),
    "reasons empty": respond(body={"result": {**GOOD["result"], "reasons": []}}),
    "reasons not strings": respond(body={"result": {**GOOD["result"], "reasons": [1]}}),
    "matched rules not a list": respond(body={"result": {**GOOD["result"], "matched_rules": "r"}}),
    "bundle version missing": respond(
        body={"result": {"effect": "allow", "reasons": ["rule_allows"]}}
    ),
    "body is a list": respond(body=[GOOD]),
}


@pytest.mark.parametrize("name", sorted(FAILURES))
def test_every_failure_is_deny_policy_unavailable(name: str) -> None:
    decision = decide(FAILURES[name], {})
    assert decision.effect == "deny"
    assert decision.reasons == ["policy_unavailable"]
    assert decision.pdp_ok is False


def test_unreachable_real_socket_fails_closed() -> None:
    client = OpaClient(make_settings(opa_url="http://127.0.0.1:1"))
    decision = decide(client, {})
    assert decision.effect == "deny" and not decision.pdp_ok
    client.close()


def test_client_never_follows_redirects_or_proxies() -> None:
    client = OpaClient(make_settings(opa_url="http://opa:8181"))
    assert client._http.follow_redirects is False
    assert client._http._trust_env is False
    client.close()


def _flaky(failures: list[Exception]) -> tuple[OpaClient, list[int]]:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if failures:
            raise failures.pop(0)
        return httpx.Response(200, json=GOOD)

    return opa(handler), calls


@pytest.mark.parametrize(
    "error", [httpx.ReadError("stale"), httpx.RemoteProtocolError("closed"), httpx.WriteError("x")]
)
def test_one_retry_on_a_dead_pooled_connection(error: Exception) -> None:
    client, calls = _flaky([error])
    decision = decide(client, {})
    assert decision.effect == "allow" and decision.pdp_ok
    assert len(calls) == 2


def test_second_connection_failure_still_fails_closed() -> None:
    client, calls = _flaky([httpx.ReadError("a"), httpx.ReadError("b")])
    decision = decide(client, {})
    assert decision.reasons == ["policy_unavailable"] and len(calls) == 2


@pytest.mark.parametrize("error", [httpx.ReadTimeout("slow"), httpx.ConnectError("refused")])
def test_timeouts_and_refused_connections_are_not_retried(error: Exception) -> None:
    client, calls = _flaky([error])
    decision = decide(client, {})
    assert decision.reasons == ["policy_unavailable"] and len(calls) == 1
