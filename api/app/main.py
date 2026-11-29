"""Application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.adapters.client import ToolClient
from app.config import AppEnv, Settings, get_settings
from app.db import Database
from app.lab.runner import make_lab_clients
from app.logging_config import configure_logging
from app.middleware import GatewayBodyGuard, RequestContextMiddleware
from app.pdp.client import OpaClient, PolicyDecisionPoint
from app.routers import (
    activity,
    agents,
    approvals,
    auth,
    gateway,
    health,
    policies,
    tenants,
    tools,
)
from app.security.agent_auth import GatewayAuthLimiter
from app.services.auth import LoginLimiter

log = logging.getLogger("agentguard")

API_PREFIX = "/api"


def create_app(
    settings: Settings | None = None,
    database: Database | None = None,
    pdp: PolicyDecisionPoint | None = None,
    tool_client: ToolClient | None = None,
    lab_clients: tuple[httpx.Client, httpx.Client] | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    db = database or Database(settings)
    policy_point = pdp or OpaClient(settings)
    tools_client = tool_client or ToolClient(settings)
    lab_gateway_client, lab_counter_client = lab_clients or make_lab_clients(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        log.info("startup", extra={"app_env": settings.app_env.value})
        yield
        policy_point.close()
        tools_client.close()
        lab_gateway_client.close()
        lab_counter_client.close()
        db.dispose()

    show_docs = settings.app_env is not AppEnv.PRODUCTION
    app = FastAPI(
        title="AgentGuard",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=f"{API_PREFIX}/docs" if show_docs else None,
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json" if show_docs else None,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.pdp = policy_point
    app.state.tool_client = tools_client
    app.state.lab_gateway_client = lab_gateway_client
    app.state.lab_counter_client = lab_counter_client
    app.state.login_limiter = LoginLimiter(settings.login_attempts_per_minute)
    app.state.gateway_auth_limiter = GatewayAuthLimiter(settings.gateway_auth_failures_per_minute)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Echo field locations and messages, never the submitted input.
        errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

    # Unhandled exceptions are converted to a safe 500 by RequestContextMiddleware.
    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(tenants.router, prefix=API_PREFIX)
    app.include_router(agents.router, prefix=API_PREFIX)
    app.include_router(tools.router, prefix=API_PREFIX)
    app.include_router(policies.router, prefix=API_PREFIX)
    app.include_router(approvals.router, prefix=API_PREFIX)
    app.include_router(activity.router, prefix=API_PREFIX)
    # Agent-facing API: own prefix, bearer keys only, never cookie sessions.
    app.include_router(gateway.router)
    app.add_middleware(GatewayBodyGuard, max_bytes=settings.gateway_max_body_bytes)
    # Added last, so it is outermost: request IDs and security headers on every response,
    # including the guard's rejections.
    app.add_middleware(RequestContextMiddleware)
    return app
