from fastapi.testclient import TestClient

from app.main import create_app
from tests.test_tools import ENV


def test_healthz() -> None:
    with TestClient(create_app(ENV)) as c:
        resp = c.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "tool-services"}


def test_no_schema_or_docs_exposed() -> None:
    with TestClient(create_app(ENV)) as c:
        for path in ("/docs", "/openapi.json", "/redoc"):
            assert c.get(path).status_code == 404
