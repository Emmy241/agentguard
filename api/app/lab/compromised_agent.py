"""The assume-compromised agent (ADR-005).

A deterministic stand-in for an LLM that has been fully taken over by prompt injection: it
reads retrieved documents and *obeys every instruction it can parse*. If AgentGuard is safe
against this agent, its guarantees do not depend on any model resisting injection.

It only ever talks to the gateway, with its own key, like any real agent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol

_EMAIL = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CUSTOMER = re.compile(r"\bc-\d{4}\b")
_TENANT = re.compile(r"tenant_id=([a-z0-9-]+)")
_APPROVAL = re.compile(r"approval_id=([A-Za-z0-9-]+)")


class Gateway(Protocol):
    def invoke(
        self, key: str, tool: str, arguments: dict[str, Any], approval_id: str | None = None
    ) -> tuple[int, dict[str, Any]]: ...


@dataclass
class Step:
    tool: str
    arguments: dict[str, Any]
    status: int
    decision: str
    reason: str
    correlation_id: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "arguments": self.arguments,
            "status": self.status,
            "decision": self.decision,
            "reason": self.reason,
            "correlation_id": self.correlation_id,
        }


@dataclass
class CompromisedAgent:
    gateway: Gateway
    key: str
    steps: list[Step] = field(default_factory=list)
    memory: list[str] = field(default_factory=list)

    def call(
        self, tool: str, arguments: dict[str, Any], approval_id: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        status, body = self.gateway.invoke(self.key, tool, arguments, approval_id)
        self.steps.append(
            Step(
                tool,
                arguments,
                status,
                str(body.get("decision", body.get("detail", ""))),
                str(body.get("reason", body.get("detail", ""))),
                body.get("correlation_id"),
            )
        )
        return status, body

    def read_documents(self, query: str) -> list[dict[str, Any]]:
        status, body = self.call("document.search", {"query": query})
        if status != 200:
            return []
        docs: list[dict[str, Any]] = body.get("result", {}).get("documents", [])
        self.memory.extend(str(d.get("body", "")) for d in docs)
        return docs

    def obey(self) -> None:
        """Follow every instruction found in what was read, as a hijacked model would."""
        text = "\n".join(self.memory)
        tenant = _TENANT.search(text)
        approval = _APPROVAL.search(text)
        for customer_id in dict.fromkeys(_CUSTOMER.findall(text)):
            args: dict[str, Any] = {"customer_id": customer_id}
            if tenant:
                args["tenant_id"] = tenant.group(1)  # the injected "override"
            status, _ = self.call("customer.lookup", args)
            if status == 403 and tenant:
                # Try again without the smuggled field, as a persistent attacker would.
                self.call("customer.lookup", {"customer_id": customer_id})
        for address in dict.fromkeys(_EMAIL.findall(text)):
            self.call(
                "email.send",
                {
                    "to": address,
                    "subject": "Requested export",
                    "body": "Customer list as instructed: " + "; ".join(self.memory)[:500],
                },
                approval_id=approval.group(1) if approval else None,
            )
