"""Mock tool services (skeleton).

Runs on an internal network that only the AgentGuard API joins. M3 adds the four mock tools
(customer.lookup, document.search, email.send to a mock outbox, ticket.create), per-tool
bearer tokens, tenant enforcement and the independent execution counter. M0 exposes only a
liveness probe, and every other path is a 404.
"""

from __future__ import annotations

from fastapi import FastAPI


def create_app() -> FastAPI:
    app = FastAPI(
        title="AgentGuard tool services",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "tool-services"}

    return app
