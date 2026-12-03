"""T-11: machine-checked arithmetic identities for the Candidate-B ring.

This module is a thin pytest wrapper around ``experiments/formal_arith/checks.py``.
The checks themselves are deliberately outside the test tree so that the full,
slow report can be produced by

    python experiments/formal_arith/verify_arithmetic.py

and so that the claims they make are documented as artefacts rather than buried in
a test file. `docs/FORMAL-ARITHMETIC.md` maps every check to the algebraic fact it
discharges and to whether the check is complete or only adversarial sampling.

D1 is the one known defect these checks found (`balance.build` on a balanced
spend). It WAS a strict xfail so the fix had to flip it; the fix landed and the marker is gone. It was
outside the ring core and outside the files T-11 could edit, so it was reported rather than repaired.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.formal_arith import checks  # noqa: E402

_REPORTABLE = [entry for entry in checks.CHECKS if entry[0].split()[0] != "D1"]


@pytest.mark.parametrize(
    "identifier,claim,function",
    [(identifier, claim, function) for identifier, claim, fast, function in _REPORTABLE if fast],
    ids=[identifier for identifier, _claim, fast, _function in _REPORTABLE if fast],
)
def test_arithmetic_identity(identifier: str, claim: str, function) -> None:
    """Run one machine check; the check itself raises with the counterexample."""
    evidence = function()
    assert isinstance(evidence, dict), f"{identifier} returned no evidence dict"
    assert evidence, f"{identifier} recorded no evidence"


def test_known_defect_balance_build_balanced_spend() -> None:
    """FIXED (was D1). `balance.build` used to raise `SubringError` on EVERY balanced spend.

    It passed a 128-coefficient carry vector to `subring.from_constants`, which requires exactly one entry per
    slot -- 32. The module's own tests only exercised the refusal paths, so the success path had never run: a
    module tested only on its error cases looks covered.

    The marker was strict, so the fix had to flip it. It did, in the same change.
    """
    for identifier, _claim, _fast, function in checks.CHECKS:
        if identifier.split()[0] == "D1":
            function()
            return
    raise AssertionError("D1 check is no longer registered")
