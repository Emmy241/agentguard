"""Agent-facing gateway API (bearer agent keys only). Tool invocation arrives in M4."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel

from app.models import AgentEnvironment
from app.security.agent_auth import AgentDep

router = APIRouter(prefix="/gateway/v1", tags=["gateway"])


class WhoAmI(BaseModel):
    agent_id: uuid.UUID
    agent_name: str
    tenant_slug: str
    environment: AgentEnvironment
    granted_scopes: list[str]
    key_id: str
    credential_expires_at: datetime


@router.get(
    "/whoami",
    response_model=WhoAmI,
    responses={401: {"description": "unauthenticated"}, 403: {"description": "agent_suspended"}},
)
def whoami(identity: AgentDep) -> WhoAmI:
    """Identity probe: what the gateway resolves this key to. Never echoes the secret."""
    return WhoAmI(
        agent_id=identity.agent.id,
        agent_name=identity.agent.name,
        tenant_slug=identity.tenant.slug,
        environment=identity.agent.environment,
        granted_scopes=identity.agent.granted_scopes,
        key_id=identity.credential.key_id,
        credential_expires_at=identity.credential.expires_at,
    )
