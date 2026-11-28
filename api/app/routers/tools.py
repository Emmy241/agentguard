"""Tool registry (management API)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.adapters.catalog import CATALOG
from app.domain.tool_schema import default_schema
from app.models import Tool, ToolVersion
from app.schemas import (
    AdapterOut,
    ToolCreate,
    ToolDetailOut,
    ToolOut,
    ToolUpdate,
    ToolVersionOut,
)
from app.security.deps import DbDep, TenantReader, ToolsManager
from app.services import tools as svc

router = APIRouter(prefix="/tenants/{tenant_id}", tags=["tools"])

TOOL_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Tool not found")


def _out(tool: Tool, current: ToolVersion) -> ToolOut:
    return ToolOut(
        id=tool.id,
        tenant_id=tool.tenant_id,
        name=tool.name,
        enabled=tool.enabled,
        created_at=tool.created_at,
        current=ToolVersionOut.model_validate(current),
    )


def _detail(db: DbDep, tool: Tool) -> ToolDetailOut:
    history = svc.versions(db, tool)
    current = next(v for v in history if v.id == tool.current_version_id)
    return ToolDetailOut(
        **_out(tool, current).model_dump(),
        versions=[ToolVersionOut.model_validate(v) for v in history],
    )


def _load(db: DbDep, tenant_id: uuid.UUID, tool_id: uuid.UUID) -> Tool:
    try:
        return svc.get_tool(db, tenant_id, tool_id)
    except svc.NotFoundError:
        raise TOOL_NOT_FOUND from None


def _invalid(exc: svc.InvalidToolError) -> HTTPException:
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT,
        {"message": "Tool definition rejected", "problems": exc.problems},
    )


@router.get("/tool-adapters", response_model=list[AdapterOut])
def list_adapters(access: TenantReader) -> list[AdapterOut]:
    """The closed catalogue a tool can be registered from."""
    return [
        AdapterOut(
            key=a.key,
            label=a.label,
            description=a.description,
            action=a.action,
            resource_type=a.resource_type,
            resource_arg=a.resource_arg,
            min_risk=a.min_risk,
            base_scope=a.base_scope,
            max_timeout_ms=a.max_timeout_ms,
            default_schema=default_schema(a),
        )
        for a in CATALOG.values()
    ]


@router.get("/tools", response_model=list[ToolOut])
def list_tools(access: TenantReader, db: DbDep) -> list[ToolOut]:
    return [_out(t, v) for t, v in svc.list_tools(db, access.tenant.id)]


@router.post("/tools", response_model=ToolDetailOut, status_code=status.HTTP_201_CREATED)
def create_tool(body: ToolCreate, access: ToolsManager, db: DbDep) -> ToolDetailOut:
    try:
        tool = svc.create(
            db,
            actor=access.user,
            tenant=access.tenant,
            name=body.name,
            adapter_key=body.adapter,
            description=body.description,
            input_schema=body.input_schema,
            risk_tier=body.risk_tier,
            required_scopes=body.required_scopes,
            timeout_ms=body.timeout_ms,
            rate_limit_per_min=body.rate_limit_per_min,
        )
    except svc.InvalidToolError as exc:
        raise _invalid(exc) from None
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    return _detail(db, tool)


@router.get("/tools/{tool_id}", response_model=ToolDetailOut)
def get_tool(tool_id: uuid.UUID, access: TenantReader, db: DbDep) -> ToolDetailOut:
    return _detail(db, _load(db, access.tenant.id, tool_id))


@router.patch("/tools/{tool_id}", response_model=ToolDetailOut)
def update_tool(
    tool_id: uuid.UUID, body: ToolUpdate, access: ToolsManager, db: DbDep
) -> ToolDetailOut:
    tool = _load(db, access.tenant.id, tool_id)
    try:
        tool = svc.update(
            db, actor=access.user, tool=tool, changes=body.model_dump(exclude_unset=True)
        )
    except svc.InvalidToolError as exc:
        raise _invalid(exc) from None
    return _detail(db, tool)


@router.post("/tools/{tool_id}/disable", response_model=ToolDetailOut)
def disable_tool(tool_id: uuid.UUID, access: ToolsManager, db: DbDep) -> ToolDetailOut:
    tool = _load(db, access.tenant.id, tool_id)
    try:
        tool = svc.set_enabled(db, actor=access.user, tool=tool, enabled=False)
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    return _detail(db, tool)


@router.post("/tools/{tool_id}/enable", response_model=ToolDetailOut)
def enable_tool(tool_id: uuid.UUID, access: ToolsManager, db: DbDep) -> ToolDetailOut:
    tool = _load(db, access.tenant.id, tool_id)
    try:
        tool = svc.set_enabled(db, actor=access.user, tool=tool, enabled=True)
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    return _detail(db, tool)
