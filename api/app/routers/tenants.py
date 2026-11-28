from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, Response, status

from app.models import ROLE_PERMISSIONS, Tenant, TenantMember, TenantRole
from app.schemas import AuditEventOut, MemberAdd, MemberOut, MemberUpdate, TenantOut
from app.security.deps import AuditReader, AuthDep, DbDep, MembersManager, TenantReader
from app.services import tenants as svc

router = APIRouter(prefix="/tenants", tags=["tenants"])

MEMBER_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
LAST_ADMIN = HTTPException(status.HTTP_409_CONFLICT, "A tenant must keep at least one admin")


def _tenant_out(tenant: Tenant, role: TenantRole) -> TenantOut:
    return TenantOut(
        id=tenant.id,
        name=tenant.name,
        slug=tenant.slug,
        is_demo=tenant.is_demo,
        created_at=tenant.created_at,
        my_role=role,
        my_permissions=sorted(p.value for p in ROLE_PERMISSIONS[role]),
    )


def _member_out(member: TenantMember) -> MemberOut:
    return MemberOut(
        user_id=member.user_id,
        email=member.user.email,
        display_name=member.user.display_name,
        role=member.role,
        added_at=member.created_at,
    )


@router.get("", response_model=list[TenantOut])
def list_tenants(auth: AuthDep, db: DbDep) -> list[TenantOut]:
    """Only tenants the caller is a member of; there is no global listing."""
    return [_tenant_out(t, r) for t, r in svc.list_for_user(db, auth.user.id)]


@router.get("/{tenant_id}", response_model=TenantOut)
def get_tenant(access: TenantReader) -> TenantOut:
    return _tenant_out(access.tenant, access.role)


@router.get("/{tenant_id}/members", response_model=list[MemberOut])
def list_members(access: TenantReader, db: DbDep) -> list[MemberOut]:
    return [_member_out(m) for m in svc.list_members(db, access.tenant.id)]


@router.post("/{tenant_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED)
def add_member(body: MemberAdd, access: MembersManager, db: DbDep) -> MemberOut:
    try:
        member = svc.add_member(
            db, actor=access.user, tenant=access.tenant, email=body.email, role=body.role
        )
    except svc.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No active user with that email") from None
    except svc.MemberExistsError:
        raise HTTPException(status.HTTP_409_CONFLICT, "User is already a member") from None
    return _member_out(member)


@router.patch("/{tenant_id}/members/{user_id}", response_model=MemberOut)
def change_member_role(
    user_id: uuid.UUID, body: MemberUpdate, access: MembersManager, db: DbDep
) -> MemberOut:
    try:
        member = svc.change_role(
            db, actor=access.user, tenant=access.tenant, user_id=user_id, role=body.role
        )
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastAdminError:
        raise LAST_ADMIN from None
    return _member_out(member)


@router.delete("/{tenant_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(user_id: uuid.UUID, access: MembersManager, db: DbDep) -> Response:
    try:
        svc.remove_member(db, actor=access.user, tenant=access.tenant, user_id=user_id)
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastAdminError:
        raise LAST_ADMIN from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{tenant_id}/audit", response_model=list[AuditEventOut])
def tenant_audit(
    access: AuditReader, db: DbDep, limit: int = Query(default=100, ge=1, le=500)
) -> list[AuditEventOut]:
    return [AuditEventOut.model_validate(e) for e in svc.audit_events(db, access.tenant.id, limit)]
