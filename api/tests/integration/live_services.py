"""Live collaborators for gateway tests: real OPA and the real tool-services app.

* OPA: ``TEST_OPA_URL`` (an OPA started with policy/ mounted, as in compose). Required in CI;
  locally the gateway tests are skipped without it.
* Tool services: the actual ``tool-services/app/main.py`` served by uvicorn in a thread on a
  free port, configured with the same per-tool tokens as the test settings, so every call
  crosses a real HTTP boundary and the independent execution counter can be read.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from tests.conftest import TEST_TOOL_TOKENS

REPO = Path(__file__).resolve().parents[3]
LAB_TOKEN = "test-lab-counter-token-".ljust(40, "z")


def tool_services_env() -> dict[str, str]:
    env = {key.upper(): value for key, value in TEST_TOOL_TOKENS.items()}
    env["TOOL_LAB_TOKEN"] = LAB_TOKEN
    return env


def _load_tool_services_app() -> Any:
    path = REPO / "tool-services" / "app" / "main.py"
    spec = importlib.util.spec_from_file_location("agentguard_tool_services_main", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.create_app(tool_services_env())


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


class ToolServer:
    def __init__(self) -> None:
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        config = uvicorn.Config(
            _load_tool_services_app(), host="127.0.0.1", port=self.port, log_level="warning"
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{self.url}/healthz", timeout=0.5).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        raise RuntimeError("tool services did not start")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5)

    def _lab(self, method: str, path: str) -> httpx.Response:
        return httpx.request(
            method, f"{self.url}{path}", headers={"Authorization": f"Bearer {LAB_TOKEN}"}
        )

    def counts(self) -> dict[str, Any]:
        data: dict[str, Any] = self._lab("GET", "/lab/executions").json()
        return data

    def executed(self) -> dict[str, int]:
        executed: dict[str, int] = self.counts()["executed"]
        return executed

    def reset(self) -> None:
        self._lab("POST", "/lab/reset")


@pytest.fixture(scope="session")
def tool_server() -> Iterator[ToolServer]:
    server = ToolServer()
    server.start()
    yield server
    server.stop()


@pytest.fixture(scope="session")
def opa_url() -> str:
    url = os.environ.get("TEST_OPA_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("TEST_OPA_URL must be set in CI; gateway tests may not be skipped")
        pytest.skip("TEST_OPA_URL not set (needs OPA with policy/ mounted)")
    if httpx.get(f"{url}/health", timeout=2).status_code != 200:
        pytest.fail(f"OPA at {url} is not healthy")
    return url
