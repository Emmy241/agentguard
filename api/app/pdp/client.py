"""Client for the OPA policy decision point (ADR-001).

OPA runs stateless on an internal network. This client never follows redirects, ignores
proxy environment variables and applies a short timeout. Decision evaluation (and the
fail-closed wrapper around it) arrives in M4; M0 only needs the health probe.
"""

from __future__ import annotations

from typing import Protocol

import httpx

from app.config import Settings


class PolicyDecisionPoint(Protocol):
    def health(self) -> None:
        """Raise if the PDP is not able to serve decisions."""

    def close(self) -> None: ...


class OpaClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        timeout = settings.opa_timeout_ms / 1000
        self._http = httpx.Client(
            base_url=settings.opa_url,
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def health(self) -> None:
        resp = self._http.get("/health")
        if resp.status_code != 200:
            raise ConnectionError(f"OPA health returned {resp.status_code}")

    def close(self) -> None:
        self._http.close()
