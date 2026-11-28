"""The reference evaluator against the shared corpus (OPA runs the same corpus in
tests/integration/test_pdp_opa.py)."""

from __future__ import annotations

import pytest

from app.pdp.reference import evaluate
from tests.fixtures.decision_corpus import CASES, Case


def test_corpus_is_large_enough() -> None:
    assert len(CASES) >= 60
    assert len({c.name for c in CASES}) == len(CASES)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_reference_matches_corpus(case: Case) -> None:
    result = evaluate(case.input)
    assert result["effect"] == case.effect
    assert result["reasons"] == case.reasons
    if case.matched is not None:
        assert result["matched_rules"] == case.matched
