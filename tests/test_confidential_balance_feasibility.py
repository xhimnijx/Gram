"""The balance-check feasibility experiment, pinned.

Four properties, each of which the ZK brief leans on:

* the value commitment is additively homomorphic;
* a spender can cancel masks so the verifier's balance check is a public ring-element equality with no opening;
* a spender who does NOT cancel them is caught, so the check is a real constraint;
* the check is a field equation: a `q - 1` output balances and mints one unit, so range is mandatory.

If any of these stops being true, `docs/ZK-CONSTRAINTS.md`'s route R2 is wrong and must be corrected.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from radix_core.candidate_b.lattice import bdlop, ring
from radix_core.candidate_b.lattice.params import SMILE

REPO = Path(__file__).resolve().parent.parent
EXPERIMENT = REPO / "experiments" / "confidential_balance_feasibility.py"
Q = SMILE.modulus


def test_additive_homomorphism_holds():
    import random

    rng = random.Random(7)
    key = bdlop.setup(rng)
    left_randomness = bdlop.opening(rng)
    right_randomness = bdlop.opening(rng)
    left = bdlop.commit(key, ring.constant(11), left_randomness)
    right = bdlop.commit(key, ring.constant(31), right_randomness)
    combined_randomness = tuple(ring.add(a, b) for a, b in zip(left_randomness, right_randomness))
    assert bdlop.verify(key, bdlop.add_commitments(left, right), ring.constant(42), combined_randomness)


def test_the_balance_check_is_public_and_masks_must_cancel():
    import random

    rng = random.Random(11)
    key = bdlop.setup(rng)
    zero_mask = tuple(ring.zero() for _ in range(key.width))

    def check(values_in, values_out, fee, cancel):
        masks_in = [bdlop.opening(rng) for _ in values_in]
        if cancel:
            total = tuple(
                _sum_column([mask[column] for mask in masks_in]) for column in range(key.width)
            )
        else:
            total = zero_mask
        masks_out = [zero_mask for _ in values_out[:-1]] + [total]
        commitments_in = [bdlop.commit(key, ring.constant(v), m) for v, m in zip(values_in, masks_in)]
        commitments_out = [bdlop.commit(key, ring.constant(v), m) for v, m in zip(values_out, masks_out)]
        left = commitments_in[0]
        for commitment in commitments_in[1:]:
            left = bdlop.add_commitments(left, commitment)
        right = commitments_out[0]
        for commitment in commitments_out[1:]:
            right = bdlop.add_commitments(right, commitment)
        difference = bdlop.add_commitments(
            left,
            type(right)(t=tuple(ring.neg(x) for x in right.t), u=ring.neg(right.u)),
        )
        expected = type(difference)(
            t=tuple(ring.zero() for _ in difference.t), u=ring.constant(fee)
        )
        return difference == expected

    assert check([500_000, 300_000], [200_000, 599_990], 10, cancel=True)
    assert not check([500_000, 300_000], [200_000, 599_990], 10, cancel=False), (
        "a spender who does not cancel the masks must be caught, or the public check is meaningless"
    )


def test_a_q_minus_one_output_balances_and_mints():
    """The check is a field equation. This is why range is not optional."""
    import random

    rng = random.Random(13)
    key = bdlop.setup(rng)
    zero_mask = tuple(ring.zero() for _ in range(key.width))
    mask = bdlop.opening(rng)

    inputs = [bdlop.commit(key, ring.constant(3), mask)]
    outputs = [
        bdlop.commit(key, ring.constant(4), zero_mask),
        bdlop.commit(key, ring.constant(Q - 1), mask),
    ]
    left = inputs[0]
    right = outputs[0]
    right = bdlop.add_commitments(right, outputs[1])
    difference = bdlop.add_commitments(
        left, type(right)(t=tuple(ring.neg(x) for x in right.t), u=ring.neg(right.u))
    )
    zero = type(difference)(t=tuple(ring.zero() for _ in difference.t), u=ring.zero())
    assert difference == zero, "the minting transaction must pass the public balance check"
    assert (4 + (Q - 1)) - 3 == Q, "the integers are short by q, i.e. the -1 output created a unit"
    assert not (0 <= Q - 1 < 2 ** 30), "a range check with K = 30 rejects it"


def test_the_experiment_runs_and_reports_the_same_properties():
    completed = subprocess.run(
        [sys.executable, str(EXPERIMENT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
        cwd=str(REPO),
    )
    assert completed.returncode == 0, completed.stderr[-800:]
    import json

    report = json.loads(completed.stdout)
    assert report["1_homomorphism"]["commitments_add"] is True
    assert report["2_public_balance_check"]["honest_balance_passes"] is True
    assert report["2_public_balance_check"]["opening_needed"] is False
    assert report["2_public_balance_check"]["wrong_mask_cancellation_is_caught"] is True
    assert report["3_range_is_still_required"]["minting_transaction_balances_mod_q"] is True
    assert report["3_range_is_still_required"]["q_minus_one_is_in_range_K30"] is False


def _sum_column(elements):
    total = elements[0]
    for element in elements[1:]:
        total = ring.add(total, element)
    return total
