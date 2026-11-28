"""Differential test (ADR-001): the shared corpus against live OPA. The same corpus runs
against the Python reference evaluator in tests/unit/test_reference_evaluator.py; both must
match the expected results, so the two implementations cannot drift apart unnoticed."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from app.pdp import reference
from app.pdp.client import OpaClient, decide
from tests.conftest import make_settings
from tests.fixtures.decision_corpus import CASES, Case

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def opa(opa_url: str) -> Iterator[OpaClient]:
    client = OpaClient(make_settings(opa_url=opa_url, opa_timeout_ms=2_000))
    yield client
    client.close()


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_opa_matches_corpus_and_reference(opa: OpaClient, case: Case) -> None:
    decision = decide(opa, case.input)
    assert decision.pdp_ok, "OPA did not return a well-formed decision"
    assert decision.effect == case.effect
    assert decision.reasons == case.reasons
    if case.matched is not None:
        assert decision.matched_rules == case.matched
    oracle = reference.evaluate(case.input)
    assert (decision.effect, decision.reasons, decision.matched_rules, decision.bundle_version) == (
        oracle["effect"],
        oracle["reasons"],
        oracle["matched_rules"],
        oracle["bundle_version"],
    )


def test_opa_refuses_policy_changes_at_runtime(opa_url: str) -> None:
    import httpx

    with httpx.Client(base_url=opa_url, trust_env=False, timeout=2) as c:
        upload = c.put("/v1/policies/agentguard", content="package agentguard\ndecision := {}")
        assert upload.status_code == 401
        assert c.post("/v1/query", json={"query": "data"}).status_code == 401
