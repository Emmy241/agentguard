"""Request/response models. Request models forbid unknown fields so clients cannot smuggle
attributes such as ``role``, ``tenant_id`` or ``user_id`` (mass assignment)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.adapters.catalog import RiskTier
from app.models import ActorType, AgentEnvironment, AgentStatus, AuditOutcome, TenantRole

# Login identifier, not a deliverable address: synthetic accounts use the reserved .local TLD.
# Pydantic checks the pattern before to_lower, so the pattern must accept upper case.
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=254,
        pattern=r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,63}$",
    ),
]


def _contains_nul(value: object) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if "\x00" in item:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list | tuple):
            stack.extend(item)
    return False


class StrictModel(BaseModel):
    """Base for request bodies: unknown fields are rejected (mass assignment), and so is any
    NUL character anywhere in the payload (PostgreSQL text cannot store NUL; APIShield's
    fuzzing found that a NUL otherwise surfaces as a 500)."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _reject_nul(cls, data: object) -> object:
        if _contains_nul(data):
            raise ValueError("text must not contain NUL characters")
        return data


class LoginRequest(StrictModel):
    email: Email
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    display_name: str


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class TenantOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_demo: bool
    created_at: datetime
    my_role: TenantRole
    my_permissions: list[str]


class MemberAdd(StrictModel):
    email: Email
    role: TenantRole


class MemberUpdate(StrictModel):
    role: TenantRole


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    display_name: str
    role: TenantRole
    added_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    occurred_at: datetime
    actor_type: ActorType
    actor_id: uuid.UUID | None
    action: str
    outcome: AuditOutcome
    resource_type: str | None
    resource_id: str | None
    correlation_id: str | None
    details: dict[str, Any]


# --- agents (M2) -------------------------------------------------------------------------

AgentName = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$"),
]
Label = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")]
# resource:action, e.g. customers:read, email:send
Scope = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}:[a-z][a-z0-9_]{0,31}$")]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]


def _unique_sorted(values: list[str]) -> list[str]:
    return sorted(set(values))


class AgentCreate(StrictModel):
    name: AgentName
    description: Description = ""
    environment: AgentEnvironment
    labels: list[Label] = Field(default_factory=list, max_length=16)
    granted_scopes: list[Scope] = Field(default_factory=list, max_length=32)
    owner_user_id: uuid.UUID | None = None  # defaults to the creator; must be a tenant member

    @field_validator("labels", "granted_scopes")
    @classmethod
    def _dedupe(cls, value: list[str]) -> list[str]:
        return _unique_sorted(value)


class AgentUpdate(StrictModel):
    description: Description | None = None
    labels: list[Label] | None = Field(default=None, max_length=16)
    granted_scopes: list[Scope] | None = Field(default=None, max_length=32)
    owner_user_id: uuid.UUID | None = None

    @field_validator("labels", "granted_scopes")
    @classmethod
    def _dedupe(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _unique_sorted(value)


class CredentialOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    key_id: str
    label: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None
    state: Literal["active", "expired", "revoked"]


class AgentOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    description: str
    environment: AgentEnvironment
    labels: list[str]
    granted_scopes: list[str]
    status: AgentStatus
    status_reason: str | None
    status_changed_at: datetime | None
    owner_user_id: uuid.UUID | None
    owner_display_name: str | None
    created_at: datetime
    active_credentials: int


class AgentDetailOut(AgentOut):
    credentials: list[CredentialOut]


class CredentialCreate(StrictModel):
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=100)] = ""
    expires_in_days: int | None = Field(default=None, ge=1, le=730)


class CredentialMinted(BaseModel):
    """The only response that ever contains the key. It is not retrievable later."""

    credential: CredentialOut
    key: str


class DestructiveAction(StrictModel):
    """Destructive actions run in two steps: ``dry_run: true`` returns the impact and changes
    nothing; the real call must repeat the exact confirmation text (the agent's name, or the
    credential's key ID)."""

    dry_run: StrictBool
    confirm: Annotated[str, StringConstraints(max_length=100)] | None = None
    reason: Reason = ""


class Impact(BaseModel):
    action: Literal["agent.suspend", "agent.revoke", "credential.revoke"]
    agent_id: uuid.UUID
    agent_name: str
    credentials_affected: list[str]  # key IDs
    pending_approvals_cancelled: int  # approvals arrive in M5; always 0 until then
    reversible: bool
    confirm_with: str
    applied: bool


# --- tools (M3) --------------------------------------------------------------------------

ToolName = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, pattern=r"^[a-z][a-z0-9_]{0,30}(\.[a-z][a-z0-9_]{0,30}){1,2}$"
    ),
]
ChangeNote = Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)]


class ToolCreate(StrictModel):
    name: ToolName
    adapter: Annotated[str, StringConstraints(max_length=32)]
    description: Description = ""
    # Omitted: the adapter's widest allowed schema. Always validated as untrusted metadata.
    input_schema: dict[str, Any] | None = None
    risk_tier: RiskTier | None = None  # defaults to the adapter's floor; cannot go below it
    required_scopes: list[Scope] | None = Field(default=None, max_length=8)
    timeout_ms: int = Field(default=3_000, ge=100, le=10_000)
    rate_limit_per_min: int = Field(default=60, ge=1, le=600)

    @field_validator("required_scopes")
    @classmethod
    def _dedupe(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _unique_sorted(value)


class ToolUpdate(StrictModel):
    """Any change creates a new immutable version. The adapter cannot change."""

    description: Description | None = None
    input_schema: dict[str, Any] | None = None
    risk_tier: RiskTier | None = None
    required_scopes: list[Scope] | None = Field(default=None, max_length=8)
    timeout_ms: int | None = Field(default=None, ge=100, le=10_000)
    rate_limit_per_min: int | None = Field(default=None, ge=1, le=600)
    change_note: ChangeNote = ""

    @field_validator("required_scopes")
    @classmethod
    def _dedupe(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _unique_sorted(value)


class ToolVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    version: int
    adapter: str
    action: str
    resource_type: str
    resource_arg: str | None
    description: str
    input_schema: dict[str, Any]
    schema_sha256: str
    risk_tier: RiskTier
    required_scopes: list[str]
    timeout_ms: int
    rate_limit_per_min: int
    change_note: str
    created_at: datetime


class ToolOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    enabled: bool
    created_at: datetime
    current: ToolVersionOut


class ToolDetailOut(ToolOut):
    versions: list[ToolVersionOut]


class AdapterOut(BaseModel):
    key: str
    label: str
    description: str
    action: str
    resource_type: str
    resource_arg: str | None
    min_risk: RiskTier
    base_scope: str
    max_timeout_ms: int
    default_schema: dict[str, Any]
