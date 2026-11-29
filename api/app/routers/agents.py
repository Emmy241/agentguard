"""Agent registry (management API, human sessions only)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.models import Agent, AgentCredential
from app.schemas import (
    AgentCreate,
    AgentDetailOut,
    AgentOut,
    AgentUpdate,
    CredentialCreate,
    CredentialMinted,
    CredentialOut,
    DestructiveAction,
    Impact,
)
from app.security.deps import AgentsManager, DbDep, SettingsDep, TenantReader
from app.services import agents as svc

router = APIRouter(prefix="/tenants/{tenant_id}/agents", tags=["agents"])

AGENT_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
CREDENTIAL_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Credential not found")


def _credential_out(cred: AgentCredential) -> CredentialOut:
    return CredentialOut(
        id=cred.id,
        key_id=cred.key_id,
        label=cred.label,
        created_at=cred.created_at,
        expires_at=cred.expires_at,
        revoked_at=cred.revoked_at,
        last_used_at=cred.last_used_at,
        state=svc.credential_state(cred),
    )


def _agent_out(agent: Agent, active_credentials: int) -> AgentOut:
    return AgentOut(
        id=agent.id,
        tenant_id=agent.tenant_id,
        name=agent.name,
        description=agent.description,
        environment=agent.environment,
        labels=agent.labels,
        granted_scopes=agent.granted_scopes,
        status=agent.status,
        status_reason=agent.status_reason,
        status_changed_at=agent.status_changed_at,
        owner_user_id=agent.owner_user_id,
        owner_display_name=agent.owner.display_name if agent.owner else None,
        created_at=agent.created_at,
        active_credentials=active_credentials,
    )


def _detail(db: DbDep, agent: Agent) -> AgentDetailOut:
    creds = svc.credentials_for(db, agent)
    active = sum(1 for c in creds if svc.credential_state(c) == "active")
    return AgentDetailOut(
        **_agent_out(agent, active).model_dump(),
        credentials=[_credential_out(c) for c in creds],
    )


def _load(db: DbDep, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> Agent:
    try:
        return svc.get_agent(db, tenant_id, agent_id)
    except svc.NotFoundError:
        raise AGENT_NOT_FOUND from None


def _impact(report: svc.ImpactReport) -> Impact:
    return Impact(
        action=report.action,
        agent_id=report.agent.id,
        agent_name=report.agent.name,
        credentials_affected=report.credentials_affected,
        pending_approvals_cancelled=report.approvals_cancelled,
        reversible=report.reversible,
        confirm_with=report.confirm_with,
        applied=report.applied,
    )


def _conflict(exc: svc.ConflictError) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, exc.detail)


def _bad_confirmation(exc: svc.ConfirmationError) -> HTTPException:
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT, f"Confirmation does not match: {exc.expected_hint}"
    )


@router.get("", response_model=list[AgentOut])
def list_agents(access: TenantReader, db: DbDep) -> list[AgentOut]:
    counts = svc.active_credential_counts(db, access.tenant.id)
    return [_agent_out(a, counts.get(a.id, 0)) for a in svc.list_agents(db, access.tenant.id)]


@router.post("", response_model=AgentDetailOut, status_code=status.HTTP_201_CREATED)
def create_agent(body: AgentCreate, access: AgentsManager, db: DbDep) -> AgentDetailOut:
    try:
        agent = svc.create(
            db,
            actor=access.user,
            tenant=access.tenant,
            name=body.name,
            description=body.description,
            environment=body.environment,
            labels=body.labels,
            granted_scopes=body.granted_scopes,
            owner_user_id=body.owner_user_id,
        )
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    return _detail(db, agent)


@router.get("/{agent_id}", response_model=AgentDetailOut)
def get_agent(agent_id: uuid.UUID, access: TenantReader, db: DbDep) -> AgentDetailOut:
    return _detail(db, _load(db, access.tenant.id, agent_id))


@router.patch("/{agent_id}", response_model=AgentDetailOut)
def update_agent(
    agent_id: uuid.UUID, body: AgentUpdate, access: AgentsManager, db: DbDep
) -> AgentDetailOut:
    agent = _load(db, access.tenant.id, agent_id)
    try:
        agent = svc.update(
            db, actor=access.user, agent=agent, changes=body.model_dump(exclude_unset=True)
        )
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    return _detail(db, agent)


@router.post(
    "/{agent_id}/credentials", response_model=CredentialMinted, status_code=status.HTTP_201_CREATED
)
def mint_credential(
    agent_id: uuid.UUID,
    body: CredentialCreate,
    access: AgentsManager,
    db: DbDep,
    settings: SettingsDep,
) -> CredentialMinted:
    agent = _load(db, access.tenant.id, agent_id)
    try:
        result = svc.mint_credential(
            db,
            settings,
            actor=access.user,
            agent=agent,
            label=body.label,
            expires_in_days=body.expires_in_days,
        )
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    return CredentialMinted(credential=_credential_out(result.credential), key=result.plaintext)


@router.post("/{agent_id}/credentials/{credential_id}/revoke", response_model=Impact)
def revoke_credential(
    agent_id: uuid.UUID,
    credential_id: uuid.UUID,
    body: DestructiveAction,
    access: AgentsManager,
    db: DbDep,
) -> Impact:
    agent = _load(db, access.tenant.id, agent_id)
    try:
        credential = svc.get_credential(db, agent, credential_id)
    except svc.NotFoundError:
        raise CREDENTIAL_NOT_FOUND from None
    try:
        report = svc.revoke_credential(
            db,
            actor=access.user,
            agent=agent,
            credential=credential,
            dry_run=body.dry_run,
            confirm=body.confirm,
            reason=body.reason,
        )
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    except svc.ConfirmationError as exc:
        raise _bad_confirmation(exc) from None
    return _impact(report)


@router.post("/{agent_id}/suspend", response_model=Impact)
def suspend_agent(
    agent_id: uuid.UUID, body: DestructiveAction, access: AgentsManager, db: DbDep
) -> Impact:
    agent = _load(db, access.tenant.id, agent_id)
    try:
        report = svc.suspend(
            db,
            actor=access.user,
            agent=agent,
            dry_run=body.dry_run,
            confirm=body.confirm,
            reason=body.reason,
        )
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    except svc.ConfirmationError as exc:
        raise _bad_confirmation(exc) from None
    return _impact(report)


@router.post("/{agent_id}/resume", response_model=AgentDetailOut)
def resume_agent(agent_id: uuid.UUID, access: AgentsManager, db: DbDep) -> AgentDetailOut:
    agent = _load(db, access.tenant.id, agent_id)
    try:
        agent = svc.resume(db, actor=access.user, agent=agent)
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    return _detail(db, agent)


@router.post("/{agent_id}/revoke", response_model=Impact)
def revoke_agent(
    agent_id: uuid.UUID, body: DestructiveAction, access: AgentsManager, db: DbDep
) -> Impact:
    agent = _load(db, access.tenant.id, agent_id)
    try:
        report = svc.revoke_agent(
            db,
            actor=access.user,
            agent=agent,
            dry_run=body.dry_run,
            confirm=body.confirm,
            reason=body.reason,
        )
    except svc.ConflictError as exc:
        raise _conflict(exc) from None
    except svc.ConfirmationError as exc:
        raise _bad_confirmation(exc) from None
    return _impact(report)
