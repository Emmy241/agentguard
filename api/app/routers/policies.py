"""Tenant policies (management API): drafts, simulation and activation."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request, status

from app.models import PolicyVersion
from app.pdp.client import Decision
from app.schemas import (
    ActivateBody,
    PolicyCreate,
    PolicyVersionOut,
    SimulateBody,
    SimulatedDecision,
    SimulationRow,
)
from app.security.deps import DbDep, PolicyActivator, PolicyEditor, TenantReader
from app.services import policies as svc

router = APIRouter(prefix="/tenants/{tenant_id}/policies", tags=["policies"])

VERSION_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Policy version not found")


def _load(db: DbDep, tenant_id: uuid.UUID, version_id: uuid.UUID) -> PolicyVersion:
    try:
        return svc.get_version(db, tenant_id, version_id)
    except svc.NotFoundError:
        raise VERSION_NOT_FOUND from None


def _sim(decision: Decision | None) -> SimulatedDecision | None:
    if decision is None:
        return None
    return SimulatedDecision(
        effect=decision.effect, reasons=decision.reasons, matched_rules=decision.matched_rules
    )


@router.get("", response_model=list[PolicyVersionOut])
def list_versions(access: TenantReader, db: DbDep) -> list[PolicyVersionOut]:
    return [PolicyVersionOut.model_validate(v) for v in svc.list_versions(db, access.tenant.id)]


@router.post("", response_model=PolicyVersionOut, status_code=status.HTTP_201_CREATED)
def create_draft(body: PolicyCreate, access: PolicyEditor, db: DbDep) -> PolicyVersionOut:
    version = svc.create_draft(
        db,
        actor=access.user,
        tenant=access.tenant,
        document=body.document.normalised(),
        note=body.note,
    )
    return PolicyVersionOut.model_validate(version)


@router.get("/{version_id}", response_model=PolicyVersionOut)
def get_version(version_id: uuid.UUID, access: TenantReader, db: DbDep) -> PolicyVersionOut:
    return PolicyVersionOut.model_validate(_load(db, access.tenant.id, version_id))


@router.post("/{version_id}/simulate", response_model=list[SimulationRow])
def simulate(
    version_id: uuid.UUID, body: SimulateBody, request: Request, access: PolicyEditor, db: DbDep
) -> list[SimulationRow]:
    """Dry run: compares this version with the active one for the given calls. Nothing is
    executed."""
    draft = _load(db, access.tenant.id, version_id)
    results = svc.simulate(
        db,
        request.app.state.pdp,
        tenant=access.tenant,
        draft=draft,
        requests=[r.model_dump() for r in body.requests],
    )
    rows: list[SimulationRow] = []
    for r in results:
        draft_out = _sim(r.draft)
        assert draft_out is not None  # noqa: S101 - draft is always evaluated
        active_out = _sim(r.active)
        rows.append(
            SimulationRow(
                agent=r.agent,
                tool=r.tool,
                active=active_out,
                draft=draft_out,
                changed=active_out is None or active_out.effect != draft_out.effect,
            )
        )
    return rows


@router.post("/{version_id}/activate", response_model=PolicyVersionOut)
def activate(
    version_id: uuid.UUID, body: ActivateBody, access: PolicyActivator, db: DbDep
) -> PolicyVersionOut:
    version = _load(db, access.tenant.id, version_id)
    try:
        version = svc.activate(
            db, actor=access.user, tenant=access.tenant, version=version, confirm=body.confirm
        )
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    except svc.ConfirmationError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"Confirmation does not match: type v{version.version}",
        ) from None
    return PolicyVersionOut.model_validate(version)
