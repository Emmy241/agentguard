"""Approval queue (management API)."""

from __future__ import annotations

import json
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status

from app.models import Approval, Permission
from app.schemas import ApprovalOut, ApproveBody, DenyBody
from app.security.deps import ApprovalDecider, DbDep, TenantAccess, TenantReader
from app.services import approvals as svc

router = APIRouter(prefix="/tenants/{tenant_id}/approvals", tags=["approvals"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Approval not found")

StatusFilter = Literal["pending", "approved", "denied", "consumed", "cancelled", "expired"]


def _out(approval: Approval, access: TenantAccess) -> ApprovalOut:
    may_decide = access.role.can(Permission.APPROVALS_DECIDE)
    return ApprovalOut(
        id=approval.id,
        agent_id=approval.agent_id,
        agent_name=approval.agent.name,
        agent_owner_user_id=approval.agent.owner_user_id,
        tool_name=approval.tool_name,
        tool_version=approval.tool_version,
        risk_tier=approval.risk_tier,
        resource_type=approval.resource_type,
        resource_ref=approval.resource_ref,
        reason_code=approval.reason_code,
        params_sha256=approval.params_sha256,
        params=json.loads(approval.params_canonical) if may_decide else None,
        status=svc.effective_status(approval),
        requested_at=approval.requested_at,
        expires_at=approval.expires_at,
        decided_by=approval.decided_by,
        decided_at=approval.decided_at,
        decision_note=approval.decision_note,
        consumed_at=approval.consumed_at,
        policy_version_id=approval.policy_version_id,
        correlation_id=approval.correlation_id,
    )


def _load(db: DbDep, access: TenantAccess, approval_id: uuid.UUID) -> Approval:
    try:
        return svc.get(db, access.tenant.id, approval_id)
    except svc.NotFoundError:
        raise NOT_FOUND from None


@router.get("", response_model=list[ApprovalOut])
def list_approvals(
    access: TenantReader,
    db: DbDep,
    status_filter: Annotated[StatusFilter | None, Query(alias="status")] = None,
) -> list[ApprovalOut]:
    return [_out(a, access) for a in svc.list_for_tenant(db, access.tenant.id, status_filter)]


@router.get("/{approval_id}", response_model=ApprovalOut)
def get_approval(approval_id: uuid.UUID, access: TenantReader, db: DbDep) -> ApprovalOut:
    return _out(_load(db, access, approval_id), access)


@router.post("/{approval_id}/approve", response_model=ApprovalOut)
def approve(
    approval_id: uuid.UUID, body: ApproveBody, access: ApprovalDecider, db: DbDep
) -> ApprovalOut:
    approval = _load(db, access, approval_id)
    try:
        approval = svc.approve(
            db, actor=access.user, approval=approval, confirm=body.confirm, note=body.note
        )
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    except svc.SeparationOfDutiesError:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "The agent's owner cannot decide its approval requests"
        ) from None
    except svc.ConfirmationError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Confirmation does not match: type the first 8 characters of the parameter hash",
        ) from None
    return _out(approval, access)


@router.post("/{approval_id}/deny", response_model=ApprovalOut)
def deny(approval_id: uuid.UUID, body: DenyBody, access: ApprovalDecider, db: DbDep) -> ApprovalOut:
    approval = _load(db, access, approval_id)
    try:
        approval = svc.deny(db, actor=access.user, approval=approval, note=body.note)
    except svc.ConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, exc.detail) from None
    except svc.SeparationOfDutiesError:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "The agent's owner cannot decide its approval requests"
        ) from None
    return _out(approval, access)
