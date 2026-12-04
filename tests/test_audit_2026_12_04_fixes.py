"""Regression tests for the 2026-12-04 independent review's findings F5a, F5b, F7.

These are deliberately fast (no proofs): they pin the predicates and the statement-selection seam that
the audit showed could disagree between Python, Rust, and the chain.
"""

from __future__ import annotations

import pathlib

import pytest

from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output, SpendError
from radix_testnet import rust_backend
from radix_testnet.tagged import TaggedSpend

POLY = (0,) * SMILE.ring_degree
KEY = tuple(POLY for _ in range(4))
RING = tuple(KEY for _ in range(1))


def tagged_spend(**overrides) -> TaggedSpend:
    fields = dict(
        anchor=b"\x00" * 32,
        input_values=(1,),
        rings=(RING,),
        outputs=(Output(key=KEY, value=1),),
        fee=0,
        signatures=(None,),
        tags=((POLY,),),
        proof_rings=None,
        class_bits=None,
    )
    fields.update(overrides)
    return TaggedSpend(**fields)


def test_infinity_bound_is_inclusive_and_matches_the_rust_rule():
    # F5a: Python accepted exactly +/-limit; Rust rejected it. The rule is |centered| <= limit.
    assert S.within_infinity_bound(31_001, 31_001, SMILE.modulus) is True
    assert S.within_infinity_bound(SMILE.modulus - 31_001, 31_001, SMILE.modulus) is True
    assert S.within_infinity_bound(31_002, 31_001, SMILE.modulus) is False
    assert S.within_infinity_bound(SMILE.modulus - 31_002, 31_001, SMILE.modulus) is False
    assert S.within_infinity_bound(20_075, 20_075, SMILE.modulus) is True
    assert S.within_infinity_bound(20_076, 20_075, SMILE.modulus) is False


def test_tagged_spend_rejects_an_output_that_is_not_an_output():
    # F7: a duck-typed object can answer differently when verified and when serialized.
    class NotAnOutput:
        value = 1

    with pytest.raises(ValueError, match="Output notes"):
        tagged_spend(outputs=(NotAnOutput(),))


def test_the_rust_seam_checks_the_statement_rings_not_the_referenced_rings():
    # F5b: Python honoured proof_rings; the Rust seam used spend.rings, so the two disagreed.
    changed_poly = (1,) + (0,) * (SMILE.ring_degree - 1)
    changed_key = tuple(changed_poly for _ in range(4))
    proof_ring = ((changed_key,),)
    spend = tagged_spend(proof_rings=proof_ring)
    assert spend.statement_rings() == proof_ring
    assert rust_backend._statement_rings(spend) == proof_ring
    # The chain clears proof_rings, so consensus input always checks the referenced rings.
    assert tagged_spend().statement_rings() == (RING,)


def test_both_implementations_state_the_same_bound_in_their_source():
    """The Rust predicate has the same inclusive rule; its own unit test pins the boundary values."""
    verifier = pathlib.Path("proof_rust/src/verifier.rs").read_text(encoding="utf-8")
    assert "within_infinity_bound" in verifier
    assert "-limit <= centered && centered <= limit" in verifier
