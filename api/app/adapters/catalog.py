"""Closed adapter catalogue (threat model T3, T10).

A tool registration can only name one of these adapters. The adapter, not the tool metadata,
fixes everything security-relevant about where a call goes and what it touches:

* the downstream endpoint (from server config; no URL field exists anywhere in a tool);
* which argument identifies the resource, so policy checks the same field the tool uses;
* the fields the adapter forwards (a tool's schema may narrow them, never add to them);
* a minimum risk tier and a base scope that registrations cannot lower or drop;
* a timeout ceiling.

There is deliberately no shell, HTTP-fetch or code-execution adapter.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(RiskTier).index(self)


class FieldType(StrEnum):
    STRING = "string"
    INTEGER = "integer"


@dataclass(frozen=True)
class FieldSpec:
    type: FieldType
    max_length: int | None = None  # strings: hard ceiling a tool schema may not exceed
    minimum: int | None = None
    maximum: int | None = None
    enum: tuple[str, ...] | None = None


@dataclass(frozen=True)
class AdapterSpec:
    key: str
    label: str
    description: str
    action: str
    resource_type: str
    resource_arg: str | None  # None: the resource is the tenant itself (tenant-wide search)
    fields: dict[str, FieldSpec]
    required_fields: frozenset[str]
    min_risk: RiskTier
    base_scope: str
    max_timeout_ms: int


CATALOG: dict[str, AdapterSpec] = {
    spec.key: spec
    for spec in (
        AdapterSpec(
            key="customer_lookup",
            label="Customer lookup",
            description="Reads one customer record of the calling agent's tenant.",
            action="read",
            resource_type="customer",
            resource_arg="customer_id",
            fields={"customer_id": FieldSpec(FieldType.STRING, max_length=64)},
            required_fields=frozenset({"customer_id"}),
            min_risk=RiskTier.LOW,
            base_scope="customers:read",
            max_timeout_ms=5_000,
        ),
        AdapterSpec(
            key="document_search",
            label="Document search",
            description=(
                "Searches the tenant's knowledge base. Results are untrusted content and may "
                "contain prompt injection."
            ),
            action="read",
            resource_type="knowledge_base",
            resource_arg=None,
            fields={
                "query": FieldSpec(FieldType.STRING, max_length=500),
                "limit": FieldSpec(FieldType.INTEGER, minimum=1, maximum=20),
            },
            required_fields=frozenset({"query"}),
            min_risk=RiskTier.LOW,
            base_scope="documents:read",
            max_timeout_ms=5_000,
        ),
        AdapterSpec(
            key="email_send",
            label="Send email (mock outbox)",
            description="Sends an email. In this lab it is written to a mock outbox only.",
            action="send",
            resource_type="mailbox",
            resource_arg="to",
            fields={
                "to": FieldSpec(FieldType.STRING, max_length=254),
                "subject": FieldSpec(FieldType.STRING, max_length=200),
                "body": FieldSpec(FieldType.STRING, max_length=10_000),
            },
            required_fields=frozenset({"to", "subject", "body"}),
            min_risk=RiskTier.HIGH,
            base_scope="email:send",
            max_timeout_ms=10_000,
        ),
        AdapterSpec(
            key="ticket_create",
            label="Create support ticket",
            description="Opens a support ticket for one of the tenant's customers.",
            action="create",
            resource_type="customer",
            resource_arg="customer_id",
            fields={
                "customer_id": FieldSpec(FieldType.STRING, max_length=64),
                "title": FieldSpec(FieldType.STRING, max_length=200),
                "description": FieldSpec(FieldType.STRING, max_length=5_000),
                "priority": FieldSpec(FieldType.STRING, enum=("low", "normal", "high")),
            },
            required_fields=frozenset({"customer_id", "title"}),
            min_risk=RiskTier.MEDIUM,
            base_scope="tickets:create",
            max_timeout_ms=5_000,
        ),
    )
}
