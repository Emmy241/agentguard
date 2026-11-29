"""A seeded tenant, agents and keys wired to real OPA and the real tool services."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from app.adapters.client import ToolClient
from app.config import Settings
from app.db import Database
from app.demo import seed as demo_seed
from app.main import create_app
from app.models import AuditEvent, Tenant
from app.pdp.client import OpaClient
from tests.integration.conftest import Actor, World
from tests.integration.live_services import LAB_TOKEN, ToolServer

INVOKE = "/gateway/v1/invoke"
SUPPORT_SCOPES = ["customers:read", "documents:read", "email:send", "tickets:create"]


class Gateway:
    def __init__(self, world: World, tool_server: ToolServer) -> None:
        self.world = world
        self.tools = tool_server
        self.admin: Actor = world.actor("alice")
        self.tenant: Tenant = world.tenant("acme", self.admin.user)
        with world.database.session_factory() as db:
            tenant = db.get(Tenant, self.tenant.id)
            assert tenant is not None
            demo_seed.seed_resources(db, tenant)
            demo_seed.seed_tools(db, tenant, self.admin.user)
            demo_seed.seed_policy(db, tenant, self.admin.user)
        self.base = f"/api/tenants/{self.tenant.id}"
        self.client: TestClient = world.client()

    # --- agents and keys -------------------------------------------------------------

    def agent(
        self,
        name: str = "support-bot",
        *,
        labels: list[str] | None = None,
        scopes: list[str] | None = None,
    ) -> tuple[dict[str, Any], str]:
        resp = self.admin.post(
            f"{self.base}/agents",
            json={
                "name": name,
                "environment": "production",
                "labels": ["support"] if labels is None else labels,
                "granted_scopes": SUPPORT_SCOPES if scopes is None else scopes,
            },
        )
        assert resp.status_code == 201, resp.text
        agent: dict[str, Any] = resp.json()
        key = self.admin.post(f"{self.base}/agents/{agent['id']}/credentials", json={})
        assert key.status_code == 201, key.text
        return agent, str(key.json()["key"])

    def call(
        self,
        key: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        headers: dict[str, str] | None = None,
        **extra: Any,
    ) -> httpx.Response:
        body: dict[str, Any] = {"tool": tool, "arguments": arguments or {}, **extra}
        resp: httpx.Response = self.client.post(
            INVOKE, json=body, headers={"Authorization": f"Bearer {key}", **(headers or {})}
        )
        return resp

    # --- registry helpers ------------------------------------------------------------

    def tool_id(self, name: str) -> str:
        tools = self.admin.get(f"{self.base}/tools").json()
        return str(next(t["id"] for t in tools if t["name"] == name))

    def patch_tool(self, name: str, **changes: Any) -> None:
        resp = self.admin.patch(f"{self.base}/tools/{self.tool_id(name)}", json=changes)
        assert resp.status_code == 200, resp.text

    # --- evidence --------------------------------------------------------------------

    def audit(self, correlation_id: str) -> list[AuditEvent]:
        with self.world.database.session_factory() as db:
            return list(
                db.scalars(
                    select(AuditEvent)
                    .where(AuditEvent.correlation_id == correlation_id)
                    .order_by(AuditEvent.occurred_at)
                )
            )


def gateway_app(pg_settings: Settings, database: Database, opa_url: str, tool_url: str) -> Any:
    # A generous OPA timeout: tests here exercise the pipeline under parallel load, not OPA
    # latency. Fail-closed on timeouts and outages has its own tests.
    settings = pg_settings.model_copy(
        update={
            "opa_url": opa_url,
            "tool_services_url": tool_url,
            "opa_timeout_ms": 2_000,
            "tool_lab_token": SecretStr(LAB_TOKEN),
        }
    )
    return create_app(
        settings, database=database, pdp=OpaClient(settings), tool_client=ToolClient(settings)
    )


@pytest.fixture
def gw(
    pg_settings: Settings, database: Database, opa_url: str, tool_server: ToolServer
) -> Iterator[Gateway]:
    tool_server.reset()
    world = World(gateway_app(pg_settings, database, opa_url, tool_server.url), database)
    yield Gateway(world, tool_server)
    world.close()
