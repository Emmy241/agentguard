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
    StrictInt,
    StrictStr,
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
    pending_approvals_cancelled: int  # open approvals of this agent that the action cancels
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


# --- policies (M4) -----------------------------------------------------------------------

ATTRIBUTE_PATTERN = (
    r"^(agent\.environment|agent\.labels|tool\.risk_tier|tool\.action|derived\.recipient_domain"
    r"|resource\.attributes\.[a-z][a-z0-9_]{0,31}|args\.[a-z][a-z0-9_]{0,31})$"
)
Scalar = StrictStr | StrictInt
ToolSelector = Annotated[
    str, StringConstraints(pattern=r"^(\*|[a-z][a-z0-9_]{0,30}(\.[a-z][a-z0-9_]{0,30}){1,2})$")
]


class PolicyCondition(StrictModel):
    attr: Annotated[str, StringConstraints(pattern=ATTRIBUTE_PATTERN)]
    op: Literal["eq", "neq", "in", "not_in", "lte", "gte", "contains"]
    value: Scalar | list[Scalar]

    @model_validator(mode="after")
    def _value_matches_op(self) -> PolicyCondition:
        if self.op in ("in", "not_in"):
            if not isinstance(self.value, list) or not 1 <= len(self.value) <= 50:
                raise ValueError(f"'{self.op}' needs a list of 1-50 values")
        elif isinstance(self.value, list):
            raise ValueError(f"'{self.op}' needs a single value")
        if self.op in ("lte", "gte") and not isinstance(self.value, int):
            raise ValueError(f"'{self.op}' needs an integer")
        return self


class PolicyAgents(StrictModel):
    names: list[AgentName] = Field(default_factory=list, max_length=50)
    labels: list[Label] = Field(default_factory=list, max_length=50)


class PolicyRule(StrictModel):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
    description: Annotated[str, StringConstraints(max_length=200)] = ""
    effect: Literal["allow", "require_approval", "deny"]
    tools: list[ToolSelector] = Field(min_length=1, max_length=50)
    agents: PolicyAgents | None = None
    conditions: list[PolicyCondition] = Field(default_factory=list, max_length=10)


class PolicyDocument(StrictModel):
    rules: list[PolicyRule] = Field(max_length=100)

    @model_validator(mode="after")
    def _unique_ids(self) -> PolicyDocument:
        ids = [r.id for r in self.rules]
        if len(set(ids)) != len(ids):
            raise ValueError("rule ids must be unique")
        return self

    def normalised(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)


class PolicyCreate(StrictModel):
    document: PolicyDocument
    note: ChangeNote = ""


class PolicyVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    version: int
    status: Literal["draft", "active", "retired"]
    document: dict[str, Any]
    sha256: str
    note: str
    created_at: datetime
    activated_at: datetime | None


class SimulationRequest(StrictModel):
    agent: AgentName
    tool: Annotated[str, StringConstraints(max_length=64)]
    arguments: dict[str, Any] = Field(default_factory=dict, max_length=50)


class SimulateBody(StrictModel):
    requests: list[SimulationRequest] = Field(min_length=1, max_length=50)


class SimulatedDecision(BaseModel):
    effect: str
    reasons: list[str]
    matched_rules: list[str]


class SimulationRow(BaseModel):
    agent: str
    tool: str
    active: SimulatedDecision | None
    draft: SimulatedDecision
    changed: bool


class ActivateBody(StrictModel):
    confirm: Annotated[str, StringConstraints(max_length=20)]


# --- gateway (M4) ------------------------------------------------------------------------


class InvokeRequest(StrictModel):
    tool: Annotated[str, StringConstraints(max_length=64)]
    arguments: dict[str, Any] = Field(default_factory=dict, max_length=50)
    approval_id: uuid.UUID | None = None


# --- approvals (M5) ----------------------------------------------------------------------

Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]


class ApprovalOut(BaseModel):
    id: uuid.UUID
    agent_id: uuid.UUID
    agent_name: str
    agent_owner_user_id: uuid.UUID | None
    tool_name: str
    tool_version: int
    risk_tier: str
    resource_type: str
    resource_ref: str
    reason_code: str
    params_sha256: str
    # Exact arguments; returned only to members who may decide approvals.
    params: dict[str, Any] | None
    status: str  # pending | approved | denied | consumed | cancelled | expired
    requested_at: datetime
    expires_at: datetime
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    decision_note: str
    consumed_at: datetime | None
    policy_version_id: uuid.UUID | None
    correlation_id: str | None


class ApproveBody(StrictModel):
    confirm: Annotated[str, StringConstraints(max_length=64)]
    note: Note = ""


class DenyBody(StrictModel):
    note: Note = ""


# --- activity, overview and lab (M6) -----------------------------------------------------


class ActivityEventOut(BaseModel):
    id: uuid.UUID
    occurred_at: datetime
    action: str
    actor_type: ActorType
    actor_id: uuid.UUID | None
    agent_name: str | None
    tool: str | None
    decision: str | None
    reason_code: str | None
    outcome: AuditOutcome
    resource_type: str | None
    resource_id: str | None
    policy_version_id: uuid.UUID | None
    bundle_version: str | None
    approval_id: uuid.UUID | None
    correlation_id: str | None
    latency_ms: int | None
    matched_rules: list[str]


class OverviewOut(BaseModel):
    window_start: datetime
    generated_at: datetime
    active_agents: int
    suspended_agents: int
    allowed_24h: int
    denied_24h: int
    approval_required_24h: int
    policy_violations_24h: int
    pending_approvals: int
    executions_24h: int


class LabResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    position: int
    scenario_id: str
    title: str
    threat: str
    outcome: Literal["passed", "failed", "skipped"]
    expected: dict[str, Any]
    actual: dict[str, Any]
    evidence: dict[str, Any]
    note: str


class LabRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    started_at: datetime
    finished_at: datetime | None
    status: str
    total: int
    passed: int
    failed: int
    skipped: int


class LabRunDetailOut(LabRunOut):
    results: list[LabResultOut]
