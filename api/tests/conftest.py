from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.main import create_app
from app.pdp import reference

# Random-looking test value; never used outside tests.
TEST_SECRET = "t3st-Q8vZ1mK4pR7xW2nB5yL9dF6hJ0cS3gA"  # gitleaks:allow - fake test-only key
TEST_DB_URL = "postgresql+psycopg://agentguard:pw@127.0.0.1:1/agentguard"
# Fake, test-only tool tokens (distinct, 32+ chars). Tool-services tests use their own.
TEST_TOOL_TOKENS = {
    f"tool_token_{tool}": f"test-{tool}-token-".ljust(40, "x")
    for tool in ("customer_lookup", "document_search", "email_send", "ticket_create")
}


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "app_env": "test",
        "database_url": TEST_DB_URL,
        "secret_key": TEST_SECRET,
        "session_cookie_secure": False,
        "opa_url": "http://127.0.0.1:1",
        "tool_services_url": "http://127.0.0.1:1",
        **TEST_TOOL_TOKENS,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


class FakeDatabase(Database):
    """Database stand-in whose health can be toggled; no network access."""

    def __init__(self, healthy: bool = True) -> None:
        self.healthy = healthy

    def check(self) -> None:
        if not self.healthy:
            raise ConnectionError("db down: postgresql://agentguard:hunter2@db/x")

    def dispose(self) -> None:
        pass


class FakePdp:
    """Policy decision point stand-in. Decisions come from the reference evaluator (the
    same semantics as the Rego policy); ``healthy = False`` simulates an outage. Gateway
    integration tests use real OPA instead (tests/integration/conftest.py)."""

    def __init__(self, healthy: bool = True) -> None:
        self.healthy = healthy
        self.inputs: list[dict[str, Any]] = []

    def health(self) -> None:
        if not self.healthy:
            raise ConnectionError("opa down at http://opa:8181 token=hunter2")

    def evaluate(self, policy_input: dict[str, Any]) -> Any:
        self.inputs.append(policy_input)
        if not self.healthy:
            raise ConnectionError("opa down")
        return {"result": reference.evaluate(policy_input)}

    def close(self) -> None:
        pass


@pytest.fixture
def fake_db() -> FakeDatabase:
    return FakeDatabase()


@pytest.fixture
def fake_pdp() -> FakePdp:
    return FakePdp()


@pytest.fixture
def client(fake_db: FakeDatabase, fake_pdp: FakePdp) -> Iterator[TestClient]:
    app = create_app(make_settings(), database=fake_db, pdp=fake_pdp)
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


# Property tests: at least 500 examples per property in CI, fewer for quick local runs.
from hypothesis import settings as _hypothesis_settings  # noqa: E402

_hypothesis_settings.register_profile("ci", max_examples=500)
_hypothesis_settings.register_profile("dev", max_examples=60)
_hypothesis_settings.load_profile("ci" if __import__("os").environ.get("CI") else "dev")
