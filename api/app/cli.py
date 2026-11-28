"""Operator CLI. There is no self-service signup and no API route that creates tenants.

    python -m app.cli create-user --email you@example.local --name "Your Name"
    python -m app.cli create-tenant --name "Acme" --slug acme --admin-email you@example.local
    python -m app.cli add-member --tenant acme --email you@example.local --role admin
    python -m app.cli seed-demo
    python -m app.cli provision-app-role     # run as the database owner (compose `migrate`)

Passwords are read interactively (or from AGENTGUARD_NEW_USER_PASSWORD for automation) and
are never accepted as command-line arguments, which would leak into shell history and
process listings. Demo passwords are random and printed once.
"""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.config import load_settings
from app.db import Database
from app.db_roles import RoleConfigError, provision_app_role
from app.demo import seed as demo_seed
from app.models import ActorType, Tenant, TenantMember, TenantRole, User
from app.security.passwords import PasswordPolicyError
from app.services import auth as auth_service
from app.services import tenants as tenant_service

# Synthetic demo organisation (docs/limitations.md: all demo data is labelled).
DEMO_USERS = [
    ("alice@demo.agentguard.local", "Alice (Acme admin)"),
    ("bob@demo.agentguard.local", "Bob (Acme approver)"),
    ("dan@demo.agentguard.local", "Dan (Acme operator)"),
    ("erin@demo.agentguard.local", "Erin (Acme viewer)"),
    ("carol@demo.agentguard.local", "Carol (Globex admin)"),
]
DEMO_TENANTS = [
    (
        "Demo: Acme Support",
        "acme",
        "alice@demo.agentguard.local",
        [
            ("bob@demo.agentguard.local", TenantRole.APPROVER),
            ("dan@demo.agentguard.local", TenantRole.OPERATOR),
            ("erin@demo.agentguard.local", TenantRole.VIEWER),
        ],
    ),
    ("Demo: Globex", "globex", "carol@demo.agentguard.local", []),
]


def _read_password() -> str:
    from_env = os.environ.get("AGENTGUARD_NEW_USER_PASSWORD")
    if from_env:
        return from_env
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match.")
    return first


def create_user_cmd(db: DbSession, email: str, name: str) -> int:
    try:
        user = auth_service.create_user(
            db, email=email, display_name=name, password=_read_password()
        )
    except (PasswordPolicyError, ValueError) as exc:
        print(f"Could not create user: {exc}", file=sys.stderr)
        return 1
    print(f"Created user {user.email} ({user.id})")
    return 0


def create_tenant_cmd(db: DbSession, name: str, slug: str, admin_email: str) -> int:
    admin = auth_service.find_user_by_email(db, admin_email)
    if admin is None or not admin.is_active:
        print("Could not create tenant: no active user with that email", file=sys.stderr)
        return 1
    try:
        tenant = tenant_service.create(db, name=name, slug=slug, admin=admin)
    except tenant_service.InvalidTenantError as exc:
        print(f"Could not create tenant: {exc}", file=sys.stderr)
        return 1
    print(f"Created tenant {tenant.slug} ({tenant.id}) with admin {admin.email}")
    return 0


def add_member_cmd(db: DbSession, slug: str, email: str, role: str) -> int:
    tenant = db.scalar(select(Tenant).where(Tenant.slug == slug))
    user = auth_service.find_user_by_email(db, email)
    if tenant is None or user is None or not user.is_active:
        print("Could not add member: unknown tenant or no active user", file=sys.stderr)
        return 1
    try:
        tenant_role = TenantRole(role)
    except ValueError:
        print(
            f"Could not add member: role must be one of {[r.value for r in TenantRole]}",
            file=sys.stderr,
        )
        return 1
    existing = db.scalar(
        select(TenantMember).where(
            TenantMember.tenant_id == tenant.id, TenantMember.user_id == user.id
        )
    )
    if existing is not None:
        print(f"{email} is already a member of {slug} ({existing.role.value})")
        return 0
    db.add(TenantMember(tenant_id=tenant.id, user_id=user.id, role=tenant_role))
    audit.record(
        db,
        action="member.add",
        actor_type=ActorType.SYSTEM,
        tenant_id=tenant.id,
        resource_type="user",
        resource_id=user.id,
        details={"role": tenant_role.value, "via": "operator-cli"},
    )
    db.commit()
    print(f"Added {email} to {slug} as {tenant_role.value}")
    return 0


def seed_demo_cmd(db: DbSession) -> int:
    """Idempotent. Creates synthetic users (passwords printed once) and two tenants."""
    created: dict[str, User] = {}
    new_accounts: list[tuple[str, str]] = []
    for email, name in DEMO_USERS:
        user = auth_service.find_user_by_email(db, email)
        if user is None:
            password = secrets.token_urlsafe(15)
            user = auth_service.create_user(db, email=email, display_name=name, password=password)
            new_accounts.append((email, password))
        created[email] = user

    if new_accounts:
        print("DEMO ACCOUNTS (synthetic; shown once - store them in your password manager):")
        for email, password in new_accounts:
            print(f"  {email:32} {password}")
    else:
        print("Demo accounts already present (passwords were shown at first seed).")

    for name, slug, admin_email, members in DEMO_TENANTS:
        tenant = db.scalar(select(Tenant).where(Tenant.slug == slug))
        if tenant is None:
            tenant = tenant_service.create(
                db, name=name, slug=slug, admin=created[admin_email], is_demo=True
            )
            print(f"Created demo tenant {slug}")
        for email, role in members:
            try:  # through the service, so demo memberships are audited like real ones
                tenant_service.add_member(
                    db, actor=created[admin_email], tenant=tenant, email=email, role=role
                )
            except tenant_service.MemberExistsError:
                continue
        resources = demo_seed.seed_resources(db, tenant)
        tools = demo_seed.seed_tools(db, tenant, created[admin_email])
        policy = demo_seed.seed_policy(db, tenant, created[admin_email])
        print(
            f"  {slug}: {resources} new resources, {tools} new tools"
            + (", demo policy v1 activated" if policy else "")
        )
    print("Carol (Globex) cannot see Acme, and no Acme member can see Globex.")
    return 0


def provision_app_role_cmd(database: Database) -> int:
    role = os.environ.get("AGENTGUARD_APP_DB_USER", "agentguard_app")
    password = os.environ.get("AGENTGUARD_APP_DB_PASSWORD", "")
    try:
        provision_app_role(database.engine, role, password)
    except RoleConfigError as exc:
        print(f"Could not provision runtime role: {exc}", file=sys.stderr)
        return 1
    print(f"Runtime database role '{role}' provisioned (least privilege).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user", help="create an account (password prompted)")
    cu.add_argument("--email", required=True)
    cu.add_argument("--name", required=True)
    ct = sub.add_parser("create-tenant", help="create a tenant with its first admin")
    ct.add_argument("--name", required=True)
    ct.add_argument("--slug", required=True)
    ct.add_argument("--admin-email", required=True)
    am = sub.add_parser("add-member", help="add an existing user to a tenant")
    am.add_argument("--tenant", required=True)
    am.add_argument("--email", required=True)
    am.add_argument("--role", required=True)
    sub.add_parser("seed-demo", help="create synthetic demo accounts and tenants")
    sub.add_parser(
        "provision-app-role",
        help="create/update the least-privilege runtime DB role (run as the DB owner)",
    )
    args = parser.parse_args(argv)

    database = Database(load_settings())
    try:
        if args.command == "provision-app-role":
            return provision_app_role_cmd(database)
        with database.session_factory() as db:
            if args.command == "create-user":
                return create_user_cmd(db, args.email, args.name)
            if args.command == "create-tenant":
                return create_tenant_cmd(db, args.name, args.slug, args.admin_email)
            if args.command == "add-member":
                return add_member_cmd(db, args.tenant, args.email, args.role)
            return seed_demo_cmd(db)
    finally:
        database.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
