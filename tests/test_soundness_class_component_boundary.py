"""The 2026-12-03 soundness review's reachable defect: the Rust boundary must refuse non-constant class components.

The reviewer built a proof over a decoy whose class component was `X` and found `rust_backend.verify_tagged_spend`
returned True while the Python verifier returned False. The chain was safe because `tagged.py` re-derives the components
from the ledger, but the lower-level boundary accepted a statement its own soundness argument does not cover.

These tests pin the boundary check itself (no Rust build needed) and the two entry points' behaviour before any heavy
work happens.
"""

from __future__ import annotations

import pytest

from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import rust_backend

# In this project's member encoding the constant term is index 0: the constant 1 is `(1, 0, ..., 0)`.
ZERO = (0,) * SMILE.ring_degree
ONE = (1,) + (0,) * (SMILE.ring_degree - 1)
X = (0, 1) + (0,) * (SMILE.ring_degree - 2)


def test_a_constant_zero_or_one_is_accepted():
    assert rust_backend._class_components_are_constants(((ZERO,), (ONE,)), SMILE.ring_degree)


def test_all_coefficients_equal_is_NOT_the_constant_encoding_in_this_project():
    # (1,1,...,1) is the polynomial 1 + X + ... + X^127, not the constant 1; the boundary must refuse it.
    all_ones = (1,) * SMILE.ring_degree
    assert not rust_backend._class_components_are_constants(((all_ones,),), SMILE.ring_degree)


def test_a_polynomial_with_any_higher_coefficient_is_refused():
    assert not rust_backend._class_components_are_constants(((X,),), SMILE.ring_degree)
    just_one_higher = (1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1) + (0,) * (SMILE.ring_degree - 18)
    assert not rust_backend._class_components_are_constants(((just_one_higher,),), SMILE.ring_degree)


def test_values_outside_zero_and_one_are_refused():
    twos = (2,) + (0,) * (SMILE.ring_degree - 1)
    assert not rust_backend._class_components_are_constants(((twos,),), SMILE.ring_degree)


def test_a_wrong_length_component_is_refused():
    short = (0,) * (SMILE.ring_degree - 1)
    assert not rust_backend._class_components_are_constants(((short,),), SMILE.ring_degree)


def test_none_is_refused():
    assert not rust_backend._class_components_are_constants(None, SMILE.ring_degree)


def test_the_prover_refuses_a_non_constant_component_before_any_work():
    """The check runs before tag computation and before the Rust child is started."""
    with pytest.raises(rust_backend.RustProverError, match="constant 0 or 1"):
        rust_backend.prove_tagged(
            parameters=type("P", (), {"class_rows": 1})(),
            secret=None,
            public=None,
            ring_keys=[None],
            message=b"",
            class_bits=[((X,),)],
        )
