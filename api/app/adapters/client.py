"""The only code that calls tool services. Imported by ``app.services.gateway`` alone; a unit
test (test_architecture.py) fails if anything else imports it, so no route can reach a tool
without passing the gateway pipeline.

Egress controls: the base URL comes from server config; the adapter key maps to a fixed path;
each adapter has its own token; the tenant header is set from the agent's identity; no
redirects, no proxy variables, a per-call timeout and a response size cap.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx

from app.adapters.catalog import CATALOG
from app.config import Settings


class ToolCallError(Exception):
    def __init__(self, code: str, status: int | None = None) -> None:
        super().__init__(code)
        self.code = code  # tool_timeout | tool_unreachable | tool_error | tool_response_invalid
        self.status = status


@dataclass(frozen=True)
class ToolResult:
    body: dict[str, Any]
    size_bytes: int
    raw: bytes


class ToolClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self._settings = settings
        self._http = httpx.Client(
            base_url=settings.tool_services_url,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def call(
        self, *, adapter: str, tenant_slug: str, arguments: dict[str, Any], timeout_ms: int
    ) -> ToolResult:
        if adapter not in CATALOG:  # defence in depth; versions only ever name catalogue keys
            raise ToolCallError("tool_error")
        headers = {
            "Authorization": f"Bearer {self._settings.tool_token(adapter)}",
            "X-AgentGuard-Tenant": tenant_slug,
        }
        limit = self._settings.tool_max_response_bytes
        try:
            with self._http.stream(
                "POST",
                f"/tools/{adapter}",
                json=arguments,
                headers=headers,
                timeout=httpx.Timeout(timeout_ms / 1000),
            ) as resp:
                body = b""
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > limit:
                        raise ToolCallError("tool_response_invalid", resp.status_code)
                status = resp.status_code
        except httpx.TimeoutException:
            raise ToolCallError("tool_timeout") from None
        except httpx.TransportError:
            raise ToolCallError("tool_unreachable") from None
        if status != 200:
            raise ToolCallError("tool_error", status)
        try:
            parsed = json.loads(body)
        except ValueError:
            raise ToolCallError("tool_response_invalid", status) from None
        if not isinstance(parsed, dict):
            raise ToolCallError("tool_response_invalid", status)
        return ToolResult(body=parsed, size_bytes=len(body), raw=body)

    def close(self) -> None:
        self._http.close()
