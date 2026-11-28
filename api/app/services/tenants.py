"""Tenant and membership use cases. Callers must already hold a TenantAccess for the tenant
(enforced by router dependencies); functions here re-scope every query by tenant_id and never
accept a tenant_id from request bodies."""

from __future__ import annotations

import re
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import ActorType, AuditEvent, Tenant, TenantMember, TenantRole, User
from app.services.auth import find_user_by_email

SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")


class LastAdminError(Exception):
    """A tenant must always keep at least one admin."""


class MemberExistsError(Exception):
    pass


class NotFoundError(Exception):
    pass


class InvalidTenantError(ValueError):
    pass


def list_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[Tenant, TenantRole]]:
    rows = db.execute(
        select(Tenant, TenantMember.role)
        .join(TenantMember, TenantMember.tenant_id == Tenant.id)
        .where(TenantMember.user_id == user_id)
        .order_by(Tenant.name)
    ).all()
    return [(t, r) for t, r in rows]


def create(db: DbSession, *, name: str, slug: str, admin: User, is_demo: bool = False) -> Tenant:
    """Operator CLI only (no API route): creates a tenant with its first admin."""
    name = name.strip()
    if not 1 <= len(name) <= 120:
        raise InvalidTenantError("name must be 1-120 characters")
    if not SLUG.fullmatch(slug):
        raise InvalidTenantError("slug must be 3-40 lowercase letters, digits or hyphens")
    if db.scalar(select(Tenant.id).where(Tenant.slug == slug)) is not None:
        raise InvalidTenantError("a tenant with that slug already exists")
    tenant = Tenant(name=name, slug=slug, is_demo=is_demo)
    db.add(tenant)
    db.flush()
    db.add(TenantMember(tenant_id=tenant.id, user_id=admin.id, role=TenantRole.ADMIN))
    audit.record(
        db,
        action="tenant.create",
        actor_type=ActorType.SYSTEM,
        tenant_id=tenant.id,
        resource_type="tenant",
        resource_id=tenant.id,
        details={"first_admin": str(admin.id)},
    )
    db.commit()
    return tenant


def list_members(db: DbSession, tenant_id: uuid.UUID) -> list[TenantMember]:
    return list(
        db.scalars(
            select(TenantMember)
            .where(TenantMember.tenant_id == tenant_id)
            .order_by(TenantMember.created_at)
        )
    )


def _get_member(db: DbSession, tenant_id: uuid.UUID, user_id: uuid.UUID) -> TenantMember:
    member = db.scalar(
        select(TenantMember).where(
            TenantMember.tenant_id == tenant_id, TenantMember.user_id == user_id
        )
    )
    if member is None:
        raise NotFoundError
    return member


def _admin_count(db: DbSession, tenant_id: uuid.UUID) -> int:
    """Count admins while row-locking them, so two concurrent demotions/removals cannot both
    pass the check and leave the tenant without an admin."""
    admin_ids = db.scalars(
        select(TenantMember.id)
        .where(TenantMember.tenant_id == tenant_id, TenantMember.role == TenantRole.ADMIN)
        .with_for_update()
    ).all()
    return len(admin_ids)


def add_member(
    db: DbSession, *, actor: User, tenant: Tenant, email: str, role: TenantRole
) -> TenantMember:
    user = find_user_by_email(db, email)
    if user is None or not user.is_active:
        raise NotFoundError
    exists = db.scalar(
        select(TenantMember.id).where(
            TenantMember.tenant_id == tenant.id, TenantMember.user_id == user.id
        )
    )
    if exists is not None:
        raise MemberExistsError
    member = TenantMember(tenant_id=tenant.id, user_id=user.id, role=role)
    db.add(member)
    audit.record(
        db,
        action="member.add",
        actor_id=actor.id,
        tenant_id=tenant.id,
        resource_type="user",
        resource_id=user.id,
        details={"role": role.value},
    )
    db.commit()
    db.refresh(member)
    return member


def change_role(
    db: DbSession, *, actor: User, tenant: Tenant, user_id: uuid.UUID, role: TenantRole
) -> TenantMember:
    member = _get_member(db, tenant.id, user_id)
    demoting_admin = member.role is TenantRole.ADMIN and role is not TenantRole.ADMIN
    if demoting_admin and _admin_count(db, tenant.id) <= 1:
        raise LastAdminError
    previous = member.role
    member.role = role
    audit.record(
        db,
        action="member.role_change",
        actor_id=actor.id,
        tenant_id=tenant.id,
        resource_type="user",
        resource_id=user_id,
        details={"from": previous.value, "to": role.value},
    )
    db.commit()
    return member


def remove_member(db: DbSession, *, actor: User, tenant: Tenant, user_id: uuid.UUID) -> None:
    member = _get_member(db, tenant.id, user_id)
    if member.role is TenantRole.ADMIN and _admin_count(db, tenant.id) <= 1:
        raise LastAdminError
    db.delete(member)
    audit.record(
        db,
        action="member.remove",
        actor_id=actor.id,
        tenant_id=tenant.id,
        resource_type="user",
        resource_id=user_id,
        details={"role": member.role.value},
    )
    db.commit()


def audit_events(db: DbSession, tenant_id: uuid.UUID, limit: int = 100) -> list[AuditEvent]:
    return list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.occurred_at.desc())
            .limit(limit)
        )
    )
