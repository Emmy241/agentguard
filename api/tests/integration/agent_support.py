"""Shared helpers for agent and gateway tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.models import Tenant
from tests.integration.conftest import Actor, World


@dataclass
class AgentSetup:
    world: World
    admin: Actor
    tenant: Tenant

    @property
    def base(self) -> str:
        return f"/api/tenants/{self.tenant.id}/agents"

    def create(self, name: str = "support-bot", **extra: Any) -> dict[str, Any]:
        body = {"name": name, "environment": "production", **extra}
        resp = self.admin.post(self.base, json=body)
        assert resp.status_code == 201, resp.text
        data: dict[str, Any] = resp.json()
        return data

    def mint(self, agent_id: str, **extra: Any) -> dict[str, Any]:
        resp = self.admin.post(f"{self.base}/{agent_id}/credentials", json=extra)
        assert resp.status_code == 201, resp.text
        data: dict[str, Any] = resp.json()
        return data

    def act(self, agent: dict[str, Any], action: str, **body: Any) -> Any:
        return self.admin.post(f"{self.base}/{agent['id']}/{action}", json=body)

    def confirm(self, agent: dict[str, Any], action: str, reason: str = "") -> Any:
        return self.act(agent, action, dry_run=False, confirm=agent["name"], reason=reason)


def setup_agents(world: World, slug: str = "acme", admin_name: str = "alice") -> AgentSetup:
    admin = world.actor(admin_name)
    return AgentSetup(world, admin, world.tenant(slug, admin.user))
