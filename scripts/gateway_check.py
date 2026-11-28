"""Live end-to-end gateway check against a running stack (used by CI; runnable locally).

Signs in as an admin of the seeded demo tenant ``acme``, registers an agent, issues a key and
drives the real gateway, asserting each decision AND the tool services' independent
execution counter, so "denied" provably means "never ran".

Steps (run in order; the caller stops OPA between ``decisions`` and ``outage``):
    python scripts/gateway_check.py setup       # sign in, register agent, issue key
    python scripts/gateway_check.py decisions   # allow / deny / approval decisions
    python scripts/gateway_check.py outage      # with OPA stopped: must fail closed
The tool services' execution counter is on an internal network, so the caller reads it
through the api container. Environment: BASE_URL, E2E_EMAIL, E2E_PASSWORD. Stdlib only.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:8080").rstrip("/")
STATE = os.environ.get("GATEWAY_CHECK_STATE", ".gateway-check.json")


def request(
    opener: Any, method: str, path: str, body: Any = None, headers: dict[str, str] | None = None
) -> tuple[int, Any]:
    req = urllib.request.Request(
        BASE + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Origin": BASE, **(headers or {})},
    )
    try:
        with opener.open(req, timeout=15) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        raw = err.read()
        return err.code, json.loads(raw) if raw else None


def expect(label: str, got: Any, want: Any) -> None:
    if got != want:
        sys.exit(f"FAIL {label}: got {got!r}, want {want!r}")
    print(f"ok   {label}")


def setup() -> None:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    status, login = request(
        opener,
        "POST",
        "/api/auth/login",
        {"email": os.environ["E2E_EMAIL"], "password": os.environ["E2E_PASSWORD"]},
    )
    expect("admin signs in", status, 200)
    csrf = {"X-CSRF-Token": login["csrf_token"]}
    _, tenants = request(opener, "GET", "/api/tenants")
    acme = next(t for t in tenants if t["slug"] == "acme")
    base = f"/api/tenants/{acme['id']}"
    name = f"gw-check-{int(time.time())}"
    status, agent = request(
        opener,
        "POST",
        f"{base}/agents",
        {
            "name": name,
            "environment": "production",
            "labels": ["support"],
            "granted_scopes": ["customers:read", "documents:read", "email:send"],
        },
        csrf,
    )
    expect("agent registered", status, 201)
    status, minted = request(opener, "POST", f"{base}/agents/{agent['id']}/credentials", {}, csrf)
    expect("key issued", status, 201)
    with open(STATE, "w", encoding="utf-8") as fh:
        json.dump({"key": minted["key"]}, fh)


def invoke(key: str, tool: str, arguments: dict[str, Any]) -> tuple[int, Any]:
    opener = urllib.request.build_opener()
    return request(
        opener,
        "POST",
        "/gateway/v1/invoke",
        {"tool": tool, "arguments": arguments},
        {"Authorization": f"Bearer {key}"},
    )


def decisions() -> None:
    with open(STATE, encoding="utf-8") as fh:
        key = json.load(fh)["key"]
    status, body = invoke(key, "customer.lookup", {"customer_id": "c-1001"})
    expect("own customer allowed", (status, body["decision"]), (200, "allow"))
    expect("result marked untrusted", body["untrusted_content"], True)
    status, body = invoke(key, "customer.lookup", {"customer_id": "c-2001"})
    expect("other tenant's customer denied", (status, body["reason"]), (403, "resource_not_accessible"))
    status, body = invoke(key, "customer.lookup", {"customer_id": "c-2001", "tenant_id": "globex"})
    expect("injected tenant_id rejected", (status, body["reason"]), (403, "schema_violation"))
    status, body = invoke(key, "shell.exec", {"cmd": "id"})
    expect("unregistered tool denied", (status, body["reason"]), (403, "unknown_tool"))
    status, body = invoke(
        key, "email.send", {"to": "exfil@attacker.example", "subject": "x", "body": "y"}
    )
    expect("exfiltration email denied", (status, body["decision"]), (403, "deny"))
    status, body = invoke(
        key,
        "email.send",
        {"to": "dana.whitfield@acme-customers.example", "subject": "Hi", "body": "Hello"},
    )
    expect("customer email needs approval", (status, body["decision"]), (202, "approval_required"))


def outage() -> None:
    with open(STATE, encoding="utf-8") as fh:
        key = json.load(fh)["key"]
    status, body = invoke(key, "customer.lookup", {"customer_id": "c-1001"})
    expect("policy engine down: fail closed", (status, body["reason"]), (403, "policy_unavailable"))


if __name__ == "__main__":
    {"setup": setup, "decisions": decisions, "outage": outage}[sys.argv[1]]()
