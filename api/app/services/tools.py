"""Tool registry use cases (threat model T3, T10).

* A tool names one adapter from the closed catalogue; there is no URL or code field.
* Its input schema is validated as untrusted metadata and stored normalised with a hash.
* Risk tier and scopes cannot drop below the adapter's floor and base scope.
* Every change creates a new immutable version; the adapter of a tool never changes.
Callers hold a TenantAccess; every query is scoped by that tenant.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.adapters.catalog import CATALOG, AdapterSpec, RiskTier
from app.domain.tool_schema import (
    ToolSchemaError,
    default_schema,
    schema_sha256,
    validate_tool_schema,
)
from app.models import Tenant, Tool, ToolVersion, User


class NotFoundError(Exception):
    pass


class InvalidToolError(Exception):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


class ConflictError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class Spec:
    """The behaviour-defining fields of a version (everything except identity/metadata)."""

    description: str
    input_schema: dict[str, Any]
    risk_tier: RiskTier
    required_scopes: list[str]
    timeout_ms: int
    rate_limit_per_min: int


def _adapter(key: str) -> AdapterSpec:
    adapter = CATALOG.get(key)
    if adapter is None:
        raise InvalidToolError([f"unknown adapter '{key}'; allowed: {sorted(CATALOG)}"])
    return adapter


def _validate(adapter: AdapterSpec, spec: Spec) -> Spec:
    problems: list[str] = []
    try:
        schema = validate_tool_schema(spec.input_schema, adapter)
    except ToolSchemaError as exc:
        problems.extend(f"input_schema: {p}" for p in exc.problems)
        schema = spec.input_schema
    if spec.risk_tier.rank < adapter.min_risk.rank:
        problems.append(
            f"risk_tier may not be below '{adapter.min_risk}' for adapter '{adapter.key}'"
        )
    if adapter.base_scope not in spec.required_scopes:
        problems.append(f"required_scopes must include '{adapter.base_scope}'")
    if spec.timeout_ms > adapter.max_timeout_ms:
        problems.append(f"timeout_ms may not exceed {adapter.max_timeout_ms} for this adapter")
    if problems:
        raise InvalidToolError(problems)
    return Spec(
        description=spec.description,
        input_schema=schema,
        risk_tier=spec.risk_tier,
        required_scopes=sorted(set(spec.required_scopes)),
        timeout_ms=spec.timeout_ms,
        rate_limit_per_min=spec.rate_limit_per_min,
    )


def _spec_of(version: ToolVersion) -> Spec:
    return Spec(
        description=version.description,
        input_schema=version.input_schema,
        risk_tier=version.risk_tier,
        required_scopes=list(version.required_scopes),
        timeout_ms=version.timeout_ms,
        rate_limit_per_min=version.rate_limit_per_min,
    )


def _new_version(
    db: DbSession,
    *,
    tool: Tool,
    adapter: AdapterSpec,
    spec: Spec,
    number: int,
    actor: User,
    note: str,
) -> ToolVersion:
    version = ToolVersion(
        tool_id=tool.id,
        tenant_id=tool.tenant_id,
        version=number,
        adapter=adapter.key,
        action=adapter.action,
        resource_type=adapter.resource_type,
        resource_arg=adapter.resource_arg,
        description=spec.description,
        input_schema=spec.input_schema,
        schema_sha256=schema_sha256(spec.input_schema),
        risk_tier=spec.risk_tier,
        required_scopes=spec.required_scopes,
        timeout_ms=spec.timeout_ms,
        rate_limit_per_min=spec.rate_limit_per_min,
        change_note=note,
        created_by=actor.id,
    )
    db.add(version)
    db.flush()
    tool.current_version_id = version.id
    return version


# --- queries -----------------------------------------------------------------------------


def list_tools(db: DbSession, tenant_id: uuid.UUID) -> list[tuple[Tool, ToolVersion]]:
    rows = db.execute(
        select(Tool, ToolVersion)
        .join(ToolVersion, ToolVersion.id == Tool.current_version_id)
        .where(Tool.tenant_id == tenant_id)
        .order_by(Tool.name)
    ).all()
    return [(t, v) for t, v in rows]


def get_tool(db: DbSession, tenant_id: uuid.UUID, tool_id: uuid.UUID) -> Tool:
    tool = db.scalar(select(Tool).where(Tool.tenant_id == tenant_id, Tool.id == tool_id))
    if tool is None:
        raise NotFoundError
    return tool


def versions(db: DbSession, tool: Tool) -> list[ToolVersion]:
    return list(
        db.scalars(
            select(ToolVersion)
            .where(ToolVersion.tool_id == tool.id, ToolVersion.tenant_id == tool.tenant_id)
            .order_by(ToolVersion.version.desc())
        )
    )


def current_version(db: DbSession, tool: Tool) -> ToolVersion:
    version = db.get(ToolVersion, tool.current_version_id)
    if version is None or version.tool_id != tool.id:  # pragma: no cover - integrity guard
        raise NotFoundError
    return version


# --- commands ----------------------------------------------------------------------------


def create(
    db: DbSession,
    *,
    actor: User,
    tenant: Tenant,
    name: str,
    adapter_key: str,
    description: str,
    input_schema: dict[str, Any] | None,
    risk_tier: RiskTier | None,
    required_scopes: list[str] | None,
    timeout_ms: int,
    rate_limit_per_min: int,
) -> Tool:
    adapter = _adapter(adapter_key)
    spec = _validate(
        adapter,
        Spec(
            description=description,
            input_schema=input_schema if input_schema is not None else default_schema(adapter),
            risk_tier=risk_tier or adapter.min_risk,
            required_scopes=required_scopes
            if required_scopes is not None
            else [adapter.base_scope],
            timeout_ms=timeout_ms,
            rate_limit_per_min=rate_limit_per_min,
        ),
    )
    if db.scalar(select(Tool.id).where(Tool.tenant_id == tenant.id, Tool.name == name)):
        raise ConflictError("A tool with that name already exists in this tenant")
    tool = Tool(tenant_id=tenant.id, name=name, created_by=actor.id)
    db.add(tool)
    db.flush()
    version = _new_version(
        db, tool=tool, adapter=adapter, spec=spec, number=1, actor=actor, note="Registered"
    )
    audit.record(
        db,
        action="tool.create",
        actor_id=actor.id,
        tenant_id=tenant.id,
        resource_type="tool",
        resource_id=tool.id,
        details={
            "name": name,
            "adapter": adapter.key,
            "version": 1,
            "risk_tier": spec.risk_tier.value,
            "schema_sha256": version.schema_sha256,
        },
    )
    db.commit()
    db.refresh(tool)
    return tool


def update(db: DbSession, *, actor: User, tool: Tool, changes: dict[str, Any]) -> Tool:
    # Serialise version numbering per tool.
    db.execute(select(Tool.id).where(Tool.id == tool.id).with_for_update())
    current = current_version(db, tool)
    adapter = _adapter(current.adapter)
    before = _spec_of(current)

    def pick(key: str, default: Any) -> Any:
        value = changes.get(key)
        return default if value is None else value

    proposed = Spec(
        description=pick("description", before.description),
        input_schema=pick("input_schema", before.input_schema),
        risk_tier=pick("risk_tier", before.risk_tier),
        required_scopes=pick("required_scopes", before.required_scopes),
        timeout_ms=pick("timeout_ms", before.timeout_ms),
        rate_limit_per_min=pick("rate_limit_per_min", before.rate_limit_per_min),
    )
    after = _validate(adapter, proposed)
    if after == before:
        db.rollback()
        return tool
    changed = sorted(
        k for k in Spec.__dataclass_fields__ if getattr(after, k) != getattr(before, k)
    )
    version = _new_version(
        db,
        tool=tool,
        adapter=adapter,
        spec=after,
        number=current.version + 1,
        actor=actor,
        note=changes.get("change_note") or "",
    )
    audit.record(
        db,
        action="tool.version",
        actor_id=actor.id,
        tenant_id=tool.tenant_id,
        resource_type="tool",
        resource_id=tool.id,
        details={
            "version": version.version,
            "previous_version": current.version,
            "changed": changed,
            "schema_sha256": version.schema_sha256,
        },
    )
    db.commit()
    db.refresh(tool)
    return tool


def set_enabled(db: DbSession, *, actor: User, tool: Tool, enabled: bool) -> Tool:
    if tool.enabled is enabled:
        raise ConflictError(f"The tool is already {'enabled' if enabled else 'disabled'}")
    tool.enabled = enabled
    audit.record(
        db,
        action="tool.enable" if enabled else "tool.disable",
        actor_id=actor.id,
        tenant_id=tool.tenant_id,
        resource_type="tool",
        resource_id=tool.id,
    )
    db.commit()
    db.refresh(tool)
    return tool
