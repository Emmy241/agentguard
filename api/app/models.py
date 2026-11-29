"""ORM models. Imported by migrations/env.py so every table registers on Base.metadata.

Every tenant-owned table carries ``tenant_id``. Humans reach a tenant only through
``tenant_members``; agents (M2) only through their credential. Nothing a client sends can
select a tenant or grant a role.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.adapters.catalog import RiskTier
from app.db import Base


class Permission(StrEnum):
    """What a tenant member may do. Checked server-side on every protected route."""

    TENANT_READ = "tenant.read"
    MEMBERS_MANAGE = "members.manage"
    AUDIT_READ = "audit.read"
    AGENTS_MANAGE = "agents.manage"  # M2
    TOOLS_MANAGE = "tools.manage"  # M3
    POLICIES_EDIT = "policies.edit"  # M4: drafts and simulation
    POLICIES_ACTIVATE = "policies.activate"  # M4
    APPROVALS_DECIDE = "approvals.decide"  # M5
    LAB_RUN = "lab.run"  # M6


class TenantRole(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"

    def can(self, permission: Permission) -> bool:
        return permission in ROLE_PERMISSIONS[self]


# Roles are capability sets, not a ladder: operators build agents, tools and policy drafts;
# approvers decide approvals. Keeping them apart is a separation-of-duties control.
ROLE_PERMISSIONS: dict[TenantRole, frozenset[Permission]] = {
    TenantRole.VIEWER: frozenset({Permission.TENANT_READ}),
    TenantRole.OPERATOR: frozenset(
        {
            Permission.TENANT_READ,
            Permission.AGENTS_MANAGE,
            Permission.TOOLS_MANAGE,
            Permission.POLICIES_EDIT,
            Permission.LAB_RUN,
        }
    ),
    TenantRole.APPROVER: frozenset({Permission.TENANT_READ, Permission.APPROVALS_DECIDE}),
    TenantRole.ADMIN: frozenset(Permission),
}


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _created_at() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _enum(cls: type[StrEnum], name: str) -> Enum:
    return Enum(cls, name=name, values_callable=lambda e: [m.value for m in e])


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (Index("uq_users_email_lower", func.lower(email), unique=True),)

    def __repr__(self) -> str:  # never include password_hash
        return f"User(id={self.id}, email={self.email!r})"


class Session(Base):
    """Server-side session. Only the SHA-256 of the session token is stored."""

    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = _created_at()
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    user: Mapped[User] = relationship(lazy="joined")


class Tenant(Base):
    """An organisation. Created by the operator CLI only; there is no self-service."""

    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    is_demo: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    created_at: Mapped[datetime] = _created_at()


class TenantMember(Base):
    __tablename__ = "tenant_members"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[TenantRole] = mapped_column(_enum(TenantRole, "tenant_role"), nullable=False)
    created_at: Mapped[datetime] = _created_at()

    user: Mapped[User] = relationship(lazy="joined")

    __table_args__ = (UniqueConstraint("tenant_id", "user_id", name="uq_tenant_members_pair"),)


class AgentStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"  # reversible; credentials kept but refused
    REVOKED = "revoked"  # permanent; every credential revoked


class AgentEnvironment(StrEnum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class Agent(Base):
    """A registered AI agent identity. Tenant comes from here, never from the agent's input."""

    __tablename__ = "agents"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    environment: Mapped[AgentEnvironment] = mapped_column(
        _enum(AgentEnvironment, "agent_environment"), nullable=False
    )
    labels: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    granted_scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[AgentStatus] = mapped_column(
        _enum(AgentStatus, "agent_status"), nullable=False, default=AgentStatus.ACTIVE
    )
    status_reason: Mapped[str | None] = mapped_column(String(500))
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created_at()

    owner: Mapped[User | None] = relationship(foreign_keys=[owner_user_id], lazy="joined")

    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_agents_tenant_name"),)


class AgentCredential(Base):
    """Only the SHA-256 of the secret is stored (ADR-002); the key is shown once at mint."""

    __tablename__ = "agent_credentials"

    id: Mapped[uuid.UUID] = _uuid_pk()
    agent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    key_id: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    secret_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    agent: Mapped[Agent] = relationship(lazy="joined")

    def __repr__(self) -> str:  # never include secret_sha256
        return f"AgentCredential(id={self.id}, key_id={self.key_id!r})"


class Tool(Base):
    """A tool registered in one tenant. Its behaviour lives in immutable ``ToolVersion`` rows;
    every change creates a new version, and approvals (M5) bind to a version ID."""

    __tablename__ = "tools"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    current_version_id: Mapped[uuid.UUID | None] = mapped_column()
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_tools_tenant_name"),)


class ToolVersion(Base):
    """Append-only (trigger + least-privilege role). Never updated or deleted."""

    __tablename__ = "tool_versions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tool_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tools.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    version: Mapped[int] = mapped_column(nullable=False)
    adapter: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_arg: Mapped[str | None] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    schema_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_tier: Mapped[RiskTier] = mapped_column(_enum(RiskTier, "risk_tier"), nullable=False)
    required_scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    timeout_ms: Mapped[int] = mapped_column(nullable=False)
    rate_limit_per_min: Mapped[int] = mapped_column(nullable=False)
    change_note: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()

    __table_args__ = (UniqueConstraint("tool_id", "version", name="uq_tool_versions_number"),)


class Resource(Base):
    """Synthetic resource directory: which tenant owns which downstream resource. The
    gateway (M4) resolves a tool call's resource here before asking the policy engine."""

    __tablename__ = "resources"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    external_id: Mapped[str] = mapped_column(String(64), nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_demo: Mapped[bool] = mapped_column(default=False, server_default=text("false"))

    # External IDs are globally unique per type, so an ID can never be ambiguous between
    # tenants: resolution yields exactly one owner or none.
    __table_args__ = (UniqueConstraint("type", "external_id", name="uq_resources_type_external"),)


class PolicyStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    RETIRED = "retired"


class PolicyVersion(Base):
    """A tenant's policy rules. Documents never change after creation; only ``status`` moves
    draft -> active -> retired. At most one active version per tenant (partial unique index).
    """

    __tablename__ = "policy_versions"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(nullable=False)
    document: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[PolicyStatus] = mapped_column(
        _enum(PolicyStatus, "policy_status"), nullable=False, default=PolicyStatus.DRAFT
    )
    note: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = _created_at()
    activated_by: Mapped[uuid.UUID | None] = mapped_column()
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (UniqueConstraint("tenant_id", "version", name="uq_policy_versions_number"),)


class RateCounter(Base):
    """Fixed one-minute windows per (agent, tool), incremented atomically by UPSERT."""

    __tablename__ = "rate_counters"

    agent_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    tool_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    count: Mapped[int] = mapped_column(nullable=False)


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    CONSUMED = "consumed"
    CANCELLED = "cancelled"
    # "expired" is not stored: a pending/approved request past expires_at is unusable.


class Approval(Base):
    """A human decision bound to one exact call (ADR-003): agent, tool version, canonical
    parameters (and their hash), resource and expiry. Usable once."""

    __tablename__ = "approvals"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    credential_key_id: Mapped[str] = mapped_column(String(16), nullable=False)
    tool_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    tool_version: Mapped[int] = mapped_column(nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    params_canonical: Mapped[str] = mapped_column(Text, nullable=False)
    params_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_ref: Mapped[str] = mapped_column(String(254), nullable=False)
    policy_version_id: Mapped[uuid.UUID | None] = mapped_column()
    reason_code: Mapped[str] = mapped_column(String(48), nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[ApprovalStatus] = mapped_column(
        _enum(ApprovalStatus, "approval_status"), nullable=False, default=ApprovalStatus.PENDING
    )
    requested_at: Mapped[datetime] = _created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_by: Mapped[uuid.UUID | None] = mapped_column()
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_note: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    agent: Mapped[Agent] = relationship(lazy="joined")


class LabRun(Base):
    """One Test Lab run: scenarios executed through the real gateway by ephemeral agents."""

    __tablename__ = "lab_runs"
    __table_args__ = (
        Index(
            "ux_lab_runs_one_running",
            "tenant_id",
            unique=True,
            postgresql_where=text("status = 'running'"),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    started_by: Mapped[uuid.UUID | None] = mapped_column()
    started_at: Mapped[datetime] = _created_at()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="running")
    total: Mapped[int] = mapped_column(nullable=False, default=0)
    passed: Mapped[int] = mapped_column(nullable=False, default=0)
    failed: Mapped[int] = mapped_column(nullable=False, default=0)
    skipped: Mapped[int] = mapped_column(nullable=False, default=0)


class LabResult(Base):
    __tablename__ = "lab_results"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("lab_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(nullable=False)
    scenario_id: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    threat: Mapped[str] = mapped_column(String(200), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)  # passed|failed|skipped
    expected: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    actual: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    note: Mapped[str] = mapped_column(String(500), nullable=False, default="")


class ActorType(StrEnum):
    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"


class AuditEvent(Base):
    """Append-only (database triggers + least-privilege role). No foreign keys, so history
    outlives the users, tenants and agents it mentions."""

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    occurred_at: Mapped[datetime] = _created_at()
    actor_type: Mapped[ActorType] = mapped_column(_enum(ActorType, "actor_type"), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[AuditOutcome] = mapped_column(
        _enum(AuditOutcome, "audit_outcome"), nullable=False
    )
    resource_type: Mapped[str | None] = mapped_column(String(64))
    resource_id: Mapped[str | None] = mapped_column(String(64))
    correlation_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # Gateway decisions (M4). Hashes only, never argument values or tool output.
    tool_id: Mapped[uuid.UUID | None] = mapped_column()
    tool_version_id: Mapped[uuid.UUID | None] = mapped_column()
    decision: Mapped[str | None] = mapped_column(String(24))
    reason_code: Mapped[str | None] = mapped_column(String(48))
    policy_version_id: Mapped[uuid.UUID | None] = mapped_column()
    policy_sha256: Mapped[str | None] = mapped_column(String(64))
    bundle_version: Mapped[str | None] = mapped_column(String(32))
    params_sha256: Mapped[str | None] = mapped_column(String(64))
    latency_ms: Mapped[int | None] = mapped_column()
    approval_id: Mapped[uuid.UUID | None] = mapped_column()
