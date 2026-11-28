"""Tenant policy versions: drafts, simulation (the dry run) and activation.

* Documents are validated (closed rule language), normalised and hashed; once stored they
  never change (database trigger). Only the status moves draft -> active -> retired.
* Simulation runs sample calls through the real preparation path and the real policy engine
  for both the active version and the draft, so the operator sees exactly which decisions
  would change. Nothing executes and nothing is audited as a gateway decision.
* Activation needs the typed confirmation ``v<number>`` and is audited with the hash. The
  previously active version is retired in the same transaction.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import Agent, PolicyStatus, PolicyVersion, Tenant, User
from app.pdp.client import Decision, PolicyDecisionPoint, decide
from app.services import gateway


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class ConfirmationError(Exception):
    pass


def document_sha256(document: dict[str, Any]) -> str:
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def list_versions(db: DbSession, tenant_id: uuid.UUID) -> list[PolicyVersion]:
    return list(
        db.scalars(
            select(PolicyVersion)
            .where(PolicyVersion.tenant_id == tenant_id)
            .order_by(PolicyVersion.version.desc())
        )
    )


def get_version(db: DbSession, tenant_id: uuid.UUID, version_id: uuid.UUID) -> PolicyVersion:
    version = db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant_id, PolicyVersion.id == version_id
        )
    )
    if version is None:
        raise NotFoundError
    return version


def create_draft(
    db: DbSession, *, actor: User | None, tenant: Tenant, document: dict[str, Any], note: str
) -> PolicyVersion:
    # Serialise numbering per tenant.
    db.execute(select(Tenant.id).where(Tenant.id == tenant.id).with_for_update())
    last = db.scalar(
        select(func.max(PolicyVersion.version)).where(PolicyVersion.tenant_id == tenant.id)
    )
    version = PolicyVersion(
        tenant_id=tenant.id,
        version=(last or 0) + 1,
        document=document,
        sha256=document_sha256(document),
        note=note,
        created_by=actor.id if actor else None,
    )
    db.add(version)
    db.flush()
    audit.record(
        db,
        action="policy.draft",
        actor_id=actor.id if actor else None,
        tenant_id=tenant.id,
        resource_type="policy_version",
        resource_id=version.id,
        details={
            "version": version.version,
            "sha256": version.sha256,
            "rules": len(document["rules"]),
        },
    )
    db.commit()
    db.refresh(version)
    return version


def activate(
    db: DbSession, *, actor: User | None, tenant: Tenant, version: PolicyVersion, confirm: str
) -> PolicyVersion:
    if version.status is not PolicyStatus.DRAFT:
        raise ConflictError(f"Only a draft can be activated (status: {version.status})")
    if confirm.strip() != f"v{version.version}":
        raise ConfirmationError
    previous = gateway.active_policy(db, tenant.id)
    if previous is not None:
        previous.status = PolicyStatus.RETIRED
        db.flush()  # the partial unique index allows only one active version
    version.status = PolicyStatus.ACTIVE
    version.activated_by = actor.id if actor else None
    version.activated_at = datetime.now(UTC)
    audit.record(
        db,
        action="policy.activate",
        actor_id=actor.id if actor else None,
        tenant_id=tenant.id,
        resource_type="policy_version",
        resource_id=version.id,
        details={
            "version": version.version,
            "sha256": version.sha256,
            "replaced_version": previous.version if previous else None,
        },
    )
    db.commit()
    db.refresh(version)
    return version


@dataclass(frozen=True)
class SimulatedCall:
    agent: str
    tool: str
    active: Decision | None
    draft: Decision


def simulate(
    db: DbSession,
    pdp: PolicyDecisionPoint,
    *,
    tenant: Tenant,
    draft: PolicyVersion,
    requests: list[dict[str, Any]],
) -> list[SimulatedCall]:
    active = gateway.active_policy(db, tenant.id)
    out: list[SimulatedCall] = []
    for req in requests:
        agent = db.scalar(
            select(Agent).where(Agent.tenant_id == tenant.id, Agent.name == req["agent"])
        )
        if agent is None:
            denied = Decision("deny", ["unknown_agent"])
            out.append(SimulatedCall(req["agent"], req["tool"], denied, denied))
            continue
        try:
            prepared = gateway.prepare(db, tenant, req["tool"], req.get("arguments", {}))
        except gateway.PreparationDeniedError as exc:
            denied = Decision("deny", [exc.reason])
            out.append(SimulatedCall(agent.name, req["tool"], denied, denied))
            continue
        draft_decision = decide(pdp, gateway.policy_input(agent, tenant, prepared, draft))
        active_decision = (
            decide(pdp, gateway.policy_input(agent, tenant, prepared, active)) if active else None
        )
        out.append(SimulatedCall(agent.name, req["tool"], active_decision, draft_decision))
    return out
