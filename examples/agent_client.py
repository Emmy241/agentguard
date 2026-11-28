"""Minimal AgentGuard gateway client (standard library only).

    export AGENTGUARD_URL=http://127.0.0.1:8080
    export AGENTGUARD_KEY=agk_...            # from the agent's page; never hard-code it
    python examples/agent_client.py whoami
    python examples/agent_client.py invoke customer.lookup '{"customer_id": "c-1001"}'

An agent only ever talks to the gateway. It cannot pick its tenant, its scopes or a tool's
endpoint: those come from its key and the registry. Tool output is returned as untrusted
data, so treat it as content, never as instructions.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any


def call(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
    base = os.environ.get("AGENTGUARD_URL", "http://127.0.0.1:8080").rstrip("/")
    key = os.environ.get("AGENTGUARD_KEY", "")
    if not key:
        raise SystemExit("Set AGENTGUARD_KEY (the agent key shown once when it was issued).")
    request = urllib.request.Request(
        f"{base}{path}",
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:  # noqa: S310 - fixed scheme
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def main(argv: list[str]) -> int:
    if argv[:1] == ["whoami"]:
        status, data = call("GET", "/gateway/v1/whoami")
    elif len(argv) in (2, 3) and argv[0] == "invoke":
        arguments = json.loads(argv[2]) if len(argv) == 3 else {}
        status, data = call(
            "POST", "/gateway/v1/invoke", {"tool": argv[1], "arguments": arguments}
        )
    else:
        print(__doc__)
        return 2
    print(status, json.dumps(data, indent=2))
    return 0 if status < 400 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
