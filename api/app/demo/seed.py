"""Synthetic resource directory and demo tools (all labelled demo data).

``synthetic.json`` here must stay identical to ``tool-services/app/synthetic.json``; a test
enforces that. The resource directory tells the gateway (M4) which tenant owns a customer,
a knowledge base or an email domain, independently of anything an agent sends.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.models import Resource, Tenant, Tool, User
from app.services import tools as tool_service

DATA: dict[str, Any] = json.loads(
    (Path(__file__).parent / "synthetic.json").read_text(encoding="utf-8")
)

DEMO_TOOLS: dict[str, list[dict[str, Any]]] = {
    "acme": [
        {
            "name": "customer.lookup",
            "adapter_key": "customer_lookup",
            "description": "Look up one Acme customer by ID.",
        },
        {
            "name": "document.search",
            "adapter_key": "document_search",
            "description": "Search the Acme support knowledge base (results are untrusted).",
        },
        {
            "name": "email.send",
            "adapter_key": "email_send",
            "description": "Email a customer (mock outbox). High risk: needs approval from M5.",
        },
        {
            "name": "ticket.create",
            "adapter_key": "ticket_create",
            "description": "Open a support ticket for an Acme customer.",
        },
    ],
    "globex": [
        {
            "name": "customer.lookup",
            "adapter_key": "customer_lookup",
            "description": "Look up one Globex customer by ID.",
        },
        {
            "name": "document.search",
            "adapter_key": "document_search",
            "description": "Search the Globex knowledge base.",
        },
    ],
}


def resources_for(tenant_slug: str) -> list[tuple[str, str, dict[str, Any]]]:
    out: list[tuple[str, str, dict[str, Any]]] = [
        (
            "customer",
            c["id"],
            {"tier": c["tier"], "region": c["region"]},
        )
        for c in DATA["customers"]
        if c["tenant"] == tenant_slug
    ]
    out.append(("knowledge_base", tenant_slug, {}))
    out.extend(("mail_domain", d, {}) for d in DATA["email_domains"].get(tenant_slug, []))
    return out


def seed_resources(db: DbSession, tenant: Tenant) -> int:
    created = 0
    for rtype, external_id, attributes in resources_for(tenant.slug):
        exists = db.scalar(
            select(Resource.id).where(Resource.type == rtype, Resource.external_id == external_id)
        )
        if exists is None:
            db.add(
                Resource(
                    tenant_id=tenant.id,
                    type=rtype,
                    external_id=external_id,
                    attributes=attributes,
                    is_demo=True,
                )
            )
            created += 1
    db.commit()
    return created


def seed_tools(db: DbSession, tenant: Tenant, admin: User) -> int:
    created = 0
    for spec in DEMO_TOOLS.get(tenant.slug, []):
        exists = db.scalar(
            select(Tool.id).where(Tool.tenant_id == tenant.id, Tool.name == spec["name"])
        )
        if exists is not None:
            continue
        tool_service.create(
            db,
            actor=admin,
            tenant=tenant,
            name=spec["name"],
            adapter_key=spec["adapter_key"],
            description=spec["description"],
            input_schema=None,
            risk_tier=None,
            required_scopes=None,
            timeout_ms=2_000,
            rate_limit_per_min=30,
        )
        created += 1
    return created
