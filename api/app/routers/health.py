"""Liveness and readiness probes. Responses never include error details.

Readiness requires both the database and the policy decision point: without a PDP every
gateway call would be denied (fail closed), so the service is not ready to do its job.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

router = APIRouter(tags=["health"])
log = logging.getLogger("agentguard.health")

CheckState = Literal["ok", "fail"]


class Liveness(BaseModel):
    status: Literal["ok"]


class Readiness(BaseModel):
    status: Literal["ready", "unavailable"]
    checks: dict[str, CheckState]


@router.get("/healthz", response_model=Liveness)
def healthz() -> Liveness:
    return Liveness(status="ok")


async def _probe(name: str, check: Callable[[], None]) -> CheckState:
    try:
        await run_in_threadpool(check)
        return "ok"
    except Exception:
        log.warning("readiness check failed", extra={"check": name}, exc_info=True)
        return "fail"


@router.get(
    "/readyz",
    response_model=Readiness,
    responses={503: {"model": Readiness}},
)
async def readyz(request: Request, response: Response) -> Readiness:
    checks: dict[str, CheckState] = {
        "database": await _probe("database", request.app.state.db.check),
        "policy_engine": await _probe("policy_engine", request.app.state.pdp.health),
    }
    if any(state == "fail" for state in checks.values()):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return Readiness(status="unavailable", checks=checks)
    return Readiness(status="ready", checks=checks)
