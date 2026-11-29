"""Client for the OPA policy decision point, and the fail-closed wrapper (ADR-001).

OPA runs stateless on an internal network. The client never follows redirects, ignores
proxy environment variables, applies a short timeout and caps the response size.

``decide`` is the only way the gateway obtains a decision. It never raises: a timeout,
connection error, non-200 status, oversized or non-JSON body, missing ``result`` or any
value outside the expected shape becomes ``deny / policy_unavailable``. There is no fallback
engine, because falling back would weaken fail-closed.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from app.config import Settings

log = logging.getLogger("agentguard.pdp")

DECISION_PATH = "/v1/data/agentguard/decision"
MAX_RESPONSE_BYTES = 64 * 1024
EFFECTS = frozenset({"allow", "deny", "require_approval"})


class PolicyDecisionPoint(Protocol):
    def health(self) -> None:
        """Raise if the PDP is not able to serve decisions."""

    def evaluate(self, policy_input: dict[str, Any]) -> Any:
        """Return OPA's raw JSON response body, or raise on transport problems."""

    def close(self) -> None: ...


@dataclass(frozen=True)
class Decision:
    effect: str
    reasons: list[str]
    matched_rules: list[str] = field(default_factory=list)
    bundle_version: str | None = None
    pdp_ok: bool = True
    latency_ms: int = 0

    @property
    def reason_code(self) -> str:
        return self.reasons[0] if self.reasons else "unspecified"


def unavailable(why: str, latency_ms: int = 0) -> Decision:
    log.warning("policy decision unavailable; failing closed", extra={"why": why})
    return Decision("deny", ["policy_unavailable"], [], None, False, latency_ms)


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

    def evaluate(self, policy_input: dict[str, Any]) -> Any:
        # A decision is read-only, so one retry is safe when a pooled keep-alive connection
        # turns out to be dead (ReadError / RemoteProtocolError on reuse). Timeouts are never
        # retried, and a second failure propagates: decide() then denies (fail closed).
        try:
            return self._evaluate_once(policy_input)
        except httpx.TimeoutException:
            raise
        except (httpx.ReadError, httpx.RemoteProtocolError, httpx.WriteError):
            log.info("retrying policy decision on a fresh connection")
            return self._evaluate_once(policy_input)

    def _evaluate_once(self, policy_input: dict[str, Any]) -> Any:
        with self._http.stream("POST", DECISION_PATH, json={"input": policy_input}) as resp:
            if resp.status_code != 200:
                raise ConnectionError(f"OPA returned {resp.status_code}")
            body = b""
            for chunk in resp.iter_bytes():
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ConnectionError("OPA response too large")
        return json.loads(body)

    def close(self) -> None:
        self._http.close()


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def decide(pdp: PolicyDecisionPoint, policy_input: dict[str, Any]) -> Decision:
    started = time.perf_counter()

    def elapsed() -> int:
        return round((time.perf_counter() - started) * 1000)

    try:
        body = pdp.evaluate(policy_input)
    except Exception as exc:  # noqa: BLE001 - every failure must become a deny
        return unavailable(type(exc).__name__, elapsed())
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict):
        return unavailable("missing_result", elapsed())
    effect = result.get("effect")
    reasons = result.get("reasons")
    matched = result.get("matched_rules", [])
    bundle = result.get("bundle_version")
    if not isinstance(effect, str) or effect not in EFFECTS:
        return unavailable("bad_effect", elapsed())
    if not _str_list(reasons) or not reasons or not _str_list(matched):
        return unavailable("bad_reasons", elapsed())
    if not isinstance(bundle, str):
        return unavailable("bad_bundle_version", elapsed())
    return Decision(effect, list(reasons), list(matched), bundle, True, elapsed())
