"""Activity timeline, Overview metrics and the Test Lab (management API)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app import audit
from app.lab import runner
from app.models import LabResult, LabRun
from app.schemas import (
    ActivityEventOut,
    LabResultOut,
    LabRunDetailOut,
    LabRunOut,
    OverviewOut,
)
from app.security.deps import DbDep, LabRunner, SettingsDep, TenantReader
from app.services import activity as svc
from app.services import finding_export

router = APIRouter(prefix="/tenants/{tenant_id}", tags=["activity"])

DecisionFilter = Literal["allow", "deny", "require_approval"]
ActionFilter = Literal[
    "gateway.decision", "gateway.execution", "approval.approve", "approval.deny", "approval.cancel"
]
ReasonFilter = Annotated[str, Query(pattern=r"^[a-z_]{1,48}$")]


@router.get("/activity", response_model=list[ActivityEventOut])
def activity(
    access: TenantReader,
    db: DbDep,
    action: ActionFilter | None = None,
    decision: DecisionFilter | None = None,
    reason: ReasonFilter | None = None,
    agent_id: uuid.UUID | None = None,
    tool: Annotated[str | None, Query(max_length=64)] = None,
    hours: Annotated[int | None, Query(ge=1, le=24 * 90)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> list[ActivityEventOut]:
    since = datetime.now(UTC) - timedelta(hours=hours) if hours else None
    rows = svc.list_activity(
        db,
        access.tenant.id,
        svc.ActivityFilter(
            decision=decision,
            reason=reason,
            agent_id=agent_id,
            tool=tool,
            since=since,
            action=action,
        ),
        limit,
    )
    return [
        ActivityEventOut(
            id=e.id,
            occurred_at=e.occurred_at,
            action=e.action,
            actor_type=e.actor_type,
            actor_id=e.actor_id,
            agent_name=name,
            tool=e.details.get("tool"),
            decision=e.decision,
            reason_code=e.reason_code,
            outcome=e.outcome,
            resource_type=e.resource_type,
            resource_id=e.resource_id,
            policy_version_id=e.policy_version_id,
            bundle_version=e.bundle_version,
            approval_id=e.approval_id,
            correlation_id=e.correlation_id,
            latency_ms=e.latency_ms,
            matched_rules=list(e.details.get("matched_rules", [])),
        )
        for e, name in rows
    ]


@router.get("/overview", response_model=OverviewOut)
def overview(access: TenantReader, db: DbDep) -> OverviewOut:
    return OverviewOut(**svc.overview(db, access.tenant.id))


# --- Test Lab ----------------------------------------------------------------------------


def _detail(db: DbDep, run: LabRun) -> LabRunDetailOut:
    results = db.scalars(
        select(LabResult).where(LabResult.run_id == run.id).order_by(LabResult.position)
    )
    return LabRunDetailOut(
        **LabRunOut.model_validate(run).model_dump(),
        results=[LabResultOut.model_validate(r) for r in results],
    )


@router.get("/lab/runs", response_model=list[LabRunOut])
def lab_runs(access: TenantReader, db: DbDep) -> list[LabRunOut]:
    runs = db.scalars(
        select(LabRun)
        .where(LabRun.tenant_id == access.tenant.id)
        .order_by(LabRun.started_at.desc())
        .limit(20)
    )
    return [LabRunOut.model_validate(r) for r in runs]


@router.get("/lab/runs/{run_id}", response_model=LabRunDetailOut)
def lab_run(run_id: uuid.UUID, access: TenantReader, db: DbDep) -> LabRunDetailOut:
    run = db.scalar(select(LabRun).where(LabRun.tenant_id == access.tenant.id, LabRun.id == run_id))
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Lab run not found")
    return _detail(db, run)


@router.post("/lab/runs", response_model=LabRunDetailOut, status_code=status.HTTP_201_CREATED)
def start_lab_run(
    request: Request, access: LabRunner, db: DbDep, settings: SettingsDep
) -> LabRunDetailOut:
    """Runs every scenario now, through the real gateway, with ephemeral lab agents that are
    revoked when the run ends."""
    try:
        run = runner.run(
            db,
            settings,
            tenant=access.tenant,
            actor=access.user,
            role=access.role,
            gateway_client=request.app.state.lab_gateway_client,
            counter_client=request.app.state.lab_counter_client,
        )
    except runner.LabUnavailableError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    return _detail(db, run)


# --- Export ------------------------------------------------------------------------------


@router.get(
    "/export",
    response_class=JSONResponse,
    responses={200: {"description": "A finding-exchange v1 document, as a download"}},
)
def export_findings(
    access: TenantReader,
    db: DbDep,
    format: Literal["finding-exchange-v1"],
    run_id: uuid.UUID | None = None,
    hours: Annotated[int, Query(ge=1, le=24 * 90)] = 24,
) -> JSONResponse:
    """Test Lab results (latest finished run, or `run_id`) and policy violations in the last
    `hours`, in ControlRoom's finding-exchange v1 format. Audited."""
    document = finding_export.export(db, access.tenant, run_id=run_id, hours=hours)
    if document is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Lab run not found")
    audit.record(
        db,
        action="findings.export",
        actor_id=access.user.id,
        tenant_id=access.tenant.id,
        resource_type="lab_run",
        resource_id=document["source"]["scope"]["details"]["lab_run_id"],
        details={"format": format, "findings": len(document["findings"]), "hours": hours},
    )
    db.commit()
    filename = f"agentguard-{access.tenant.slug}-findings.json"
    return JSONResponse(
        document, headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )
