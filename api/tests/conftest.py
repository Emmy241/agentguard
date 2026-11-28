from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.main import create_app

# Random-looking test value; never used outside tests.
TEST_SECRET = "t3st-Q8vZ1mK4pR7xW2nB5yL9dF6hJ0cS3gA"  # gitleaks:allow - fake test-only key
TEST_DB_URL = "postgresql+psycopg://agentguard:pw@127.0.0.1:1/agentguard"


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "app_env": "test",
        "database_url": TEST_DB_URL,
        "secret_key": TEST_SECRET,
        "session_cookie_secure": False,
        "opa_url": "http://127.0.0.1:1",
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
    """Policy decision point stand-in whose health can be toggled."""

    def __init__(self, healthy: bool = True) -> None:
        self.healthy = healthy

    def health(self) -> None:
        if not self.healthy:
            raise ConnectionError("opa down at http://opa:8181 token=hunter2")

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
