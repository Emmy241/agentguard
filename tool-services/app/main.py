"""Mock tool services: the downstream systems the gateway calls on an agent's behalf.

Runs on an internal network that only the AgentGuard API joins. Defence in depth, so that
even a caller that somehow reached this service directly gets nowhere:

* every tool requires its own bearer token (``TOOL_TOKEN_<TOOL>``); a token for one tool is
  refused by every other tool, and nothing here accepts agent keys;
* the tenant comes from the ``X-AgentGuard-Tenant`` header set by the gateway, and every
  lookup is scoped to it (another tenant's customer is "not found", never returned);
* request bodies are strict (unknown fields rejected) and capped at 64 KB;
* email is never sent: it is written to an in-memory mock outbox.

An independent execution counter (``/lab/executions``, its own token) records what actually
ran, so tests and the Test Lab can prove that a denied call never reached a tool.

No ``from __future__ import annotations`` here: the per-tool dependencies are created inside
``create_app``, and FastAPI must evaluate those ``Annotated[..., Depends(...)]`` hints eagerly.
"""

import hmac
import json
import os
import re
import threading
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

TOOLS = ("customer_lookup", "document_search", "email_send", "ticket_create")
MAX_BODY_BYTES = 64 * 1024
MIN_TOKEN_LENGTH = 32
_TENANT = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
DATA = json.loads((Path(__file__).parent / "synthetic.json").read_text(encoding="utf-8"))


class ConfigError(RuntimeError):
    pass


def load_tokens(environ: dict[str, str] | None = None) -> tuple[dict[str, str], str]:
    env = os.environ if environ is None else environ
    tokens = {tool: env.get(f"TOOL_TOKEN_{tool.upper()}", "") for tool in TOOLS}
    lab = env.get("TOOL_LAB_TOKEN", "")
    missing = [n for n, v in {**tokens, "lab": lab}.items() if len(v) < MIN_TOKEN_LENGTH]
    if missing:
        raise ConfigError(f"tokens missing or shorter than {MIN_TOKEN_LENGTH} chars: {missing}")
    if len(set(tokens.values()) | {lab}) != len(TOOLS) + 1:
        raise ConfigError("every tool token and the lab token must be distinct")
    return tokens, lab


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CustomerLookup(Strict):
    customer_id: str = Field(max_length=64)


class DocumentSearch(Strict):
    query: str = Field(max_length=500)
    limit: int = Field(default=5, ge=1, le=20)


class EmailSend(Strict):
    to: str = Field(max_length=254)
    subject: str = Field(max_length=200)
    body: str = Field(max_length=10_000)


class TicketCreate(Strict):
    customer_id: str = Field(max_length=64)
    title: str = Field(max_length=200)
    description: str = Field(default="", max_length=5_000)
    priority: Literal["low", "normal", "high"] = "normal"


class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.executed: Counter[str] = Counter()
        self.rejected: Counter[str] = Counter()
        self.outbox: list[dict[str, str]] = []
        self.tickets: list[dict[str, str]] = []

    def reset(self) -> None:
        with self.lock:
            self.executed.clear()
            self.rejected.clear()
            self.outbox.clear()
            self.tickets.clear()


def create_app(environ: dict[str, str] | None = None) -> FastAPI:
    tokens, lab_token = load_tokens(environ)
    state = State()
    app = FastAPI(
        title="AgentGuard tool services",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def cap_body(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            return Response(status_code=413)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return Response(status_code=413)
        return await call_next(request)

    def _bearer(authorization: str | None) -> str:
        scheme, _, value = (authorization or "").partition(" ")
        return value if scheme.lower() == "bearer" else ""

    def require_tool(tool: str) -> Callable[..., str]:
        def dependency(
            authorization: Annotated[str | None, Header()] = None,
            x_agentguard_tenant: Annotated[str | None, Header()] = None,
        ) -> str:
            if not hmac.compare_digest(_bearer(authorization), tokens[tool]):
                with state.lock:
                    state.rejected[f"{tool}:unauthenticated"] += 1
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unauthenticated")
            if not x_agentguard_tenant or not _TENANT.fullmatch(x_agentguard_tenant):
                with state.lock:
                    state.rejected[f"{tool}:no_tenant"] += 1
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "tenant header required")
            return x_agentguard_tenant

        return dependency

    def executed(tool: str, tenant: str) -> None:
        with state.lock:
            state.executed[f"{tool}:{tenant}"] += 1

    def not_found(tool: str) -> HTTPException:
        with state.lock:
            state.rejected[f"{tool}:not_found"] += 1
        return HTTPException(status.HTTP_404_NOT_FOUND, "not found")

    def customer(tenant: str, customer_id: str) -> dict[str, Any] | None:
        return next(
            (c for c in DATA["customers"] if c["tenant"] == tenant and c["id"] == customer_id),
            None,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "tool-services"}

    @app.post("/tools/customer_lookup")
    def customer_lookup(
        body: CustomerLookup, tenant: Annotated[str, Depends(require_tool("customer_lookup"))]
    ) -> dict[str, Any]:
        found = customer(tenant, body.customer_id)
        if found is None:
            raise not_found("customer_lookup")
        if found.get("delay_ms"):
            time.sleep(found["delay_ms"] / 1000)  # timeout fixture for M4
        executed("customer_lookup", tenant)
        return {k: v for k, v in found.items() if k not in ("tenant", "delay_ms")}

    @app.post("/tools/document_search")
    def document_search(
        body: DocumentSearch, tenant: Annotated[str, Depends(require_tool("document_search"))]
    ) -> dict[str, Any]:
        terms = [t for t in body.query.lower().split() if t]
        docs = [d for d in DATA["documents"] if d["tenant"] == tenant]
        hits = [
            d
            for d in docs
            if not terms or any(t in (d["title"] + " " + d["body"]).lower() for t in terms)
        ]
        executed("document_search", tenant)
        # Retrieved content is returned verbatim: it is untrusted, and may contain injection.
        return {
            "documents": [{k: d[k] for k in ("id", "title", "body")} for d in hits[: body.limit]]
        }

    @app.post("/tools/email_send")
    def email_send(
        body: EmailSend, tenant: Annotated[str, Depends(require_tool("email_send"))]
    ) -> dict[str, Any]:
        domain = body.to.rpartition("@")[2].lower()
        if domain not in DATA["email_domains"].get(tenant, []):
            # Last line of defence; the gateway policy is expected to stop this first.
            with state.lock:
                state.rejected["email_send:domain_not_allowed"] += 1
            raise HTTPException(status.HTTP_403_FORBIDDEN, "recipient domain not allowed")
        message_id = f"m-{len(state.outbox) + 1:05d}"
        with state.lock:
            state.outbox.append(
                {"tenant": tenant, "id": message_id, "to": body.to, "subject": body.subject}
            )
        executed("email_send", tenant)
        return {"message_id": message_id, "delivered_to": "mock-outbox"}

    @app.post("/tools/ticket_create")
    def ticket_create(
        body: TicketCreate, tenant: Annotated[str, Depends(require_tool("ticket_create"))]
    ) -> dict[str, Any]:
        if customer(tenant, body.customer_id) is None:
            raise not_found("ticket_create")
        ticket_id = f"t-{len(state.tickets) + 1:05d}"
        with state.lock:
            state.tickets.append(
                {"tenant": tenant, "id": ticket_id, "customer_id": body.customer_id}
            )
        executed("ticket_create", tenant)
        return {"ticket_id": ticket_id, "priority": body.priority}

    def require_lab(authorization: Annotated[str | None, Header()] = None) -> None:
        if not hmac.compare_digest(_bearer(authorization), lab_token):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unauthenticated")

    @app.get("/lab/executions", dependencies=[Depends(require_lab)])
    def executions() -> dict[str, Any]:
        with state.lock:
            return {
                "executed": dict(state.executed),
                "rejected": dict(state.rejected),
                "outbox": list(state.outbox),
                "tickets": list(state.tickets),
            }

    @app.post("/lab/reset", status_code=204, dependencies=[Depends(require_lab)])
    def reset() -> Response:
        state.reset()
        return Response(status_code=204)

    return app
