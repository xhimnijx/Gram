"""Pin C-11's "runs in CI" clause mechanically.

The audit's finding: the fuzz corpus runs because the file happens to be unmarked and CI runs the default selection --
but nothing *states* that, so a future `pytestmark = pytest.mark.slow` would silently move the fuzz budget out of the
push gate with every test still green. This test makes that move fail.
"""

from __future__ import annotations

import pathlib

FUZZ = pathlib.Path("tests/test_proof_fuzz.py")
CI = pathlib.Path(".github/workflows/ci.yml")


def test_the_fuzz_budget_is_not_quarantined():
    """C-11's done-when is 'a fuzz corpus runs in CI for a fixed budget'; the file must stay in the default selection."""
    source = FUZZ.read_text(encoding="utf-8")
    assert "pytestmark" not in source, (
        "tests/test_proof_fuzz.py gained a pytestmark; if that is `slow`, the fuzz budget has left the push gate "
        "silently (C-11's done-when). Remove the marker or add an explicit CI fuzz step."
    )
    assert "pytest.mark.slow" not in source, "the fuzz file was marked slow; C-11's CI budget is gone"
    assert "skipif" not in source, "the fuzz file gained a skip guard; a skipped budget is not a run budget"


def test_the_push_gate_is_what_runs_it():
    """The default selection must be the one CI executes, and it must not be narrowed past this file."""
    text = CI.read_text(encoding="utf-8")
    assert '-m "not slow"' in text, "the CI push gate no longer uses the default (non-slow) selection"
    # A bare `pytest tests/...` list in the push-gate step would be an explicit allowlist that could omit the fuzzer;
    # the gate runs the whole default selection, which is what makes the previous test meaningful.
    assert "tests/test_proof_fuzz.py" not in text, (
        "CI names the fuzz file explicitly; the guard above assumes the default selection includes it, so keep the "
        "selection default or update this test"
    )
