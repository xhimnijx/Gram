"""Fast, executable evidence for the C-1 boundary theorem.

The full report is `experiments/value_binding_obstruction.py` (`python experiments/
value_binding_obstruction.py`). These tests run the same checks at a smaller trial
count so a regression -- someone changing the ring, the packing, or the pairing element
-- fails in the normal gate rather than in a document.

No proofs are built here; the algebra is a few seconds. The proof-level consequences
are in `tests/test_candidate_b_slot_amounts.py` and
`tests/test_candidate_b_relation_soundness.py`.
"""

import importlib.util
import pathlib

_PATH = pathlib.Path(__file__).resolve().parent.parent / "experiments" / "value_binding_obstruction.py"
_SPEC = importlib.util.spec_from_file_location("value_binding_obstruction", _PATH)
obs = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(obs)


def test_the_ring_the_verifier_checks_in_is_slot_wise():
    """32 quartic slots; a ring identity is 32 independent slot equations.

    This is the fact the whole impossibility argument turns on: the verifier's checks
    are R_q polynomial identities, and those decompose slot by slot.
    """
    report = obs.check_ring_is_slot_wise()
    assert report["ring_degree"] == 128
    assert report["slots"] == 32
    assert report["slot_field_degree"] == 4


def test_coefficient_domain_digits_are_not_a_product_set():
    """Splicing two digit polynomials produces a message in the product set, not a digit.

    A slot-wise range check cannot tell the splice from an honest witness: every slot
    value is copied from a genuine digit polynomial.
    """
    report = obs.check_digit_set_is_not_a_product(trials=20)
    assert report["splices_that_pass_every_per_slot_membership_test"] == 20
    assert report["splices_that_are_not_coefficient_digit_polynomials"] == 20


def test_integer_balance_is_not_a_product_set():
    """Splicing two balanced output pairs produces an unbalanced pair.

    Every slot comes from a balanced witness, so the splice is inside the product set the
    verifier's equations could ever describe -- and it does not balance.
    """
    report = obs.check_balance_is_not_a_product(trials=20)
    assert report["spliced_pairs_that_are_unbalanced"] == 20


def test_the_trace_pairing_is_exact_but_not_multiplicative():
    """C2's statement-level identity is real, and cannot survive the challenge.

    The pairing recovers the amount exactly (mod q), but the challenge-scaled pairing is
    a different linear functional, not a scalar multiple of the plain one. That is why
    the scalar trace check was measured and reverted.
    """
    report = obs.check_trace_pairing(trials=2, basis_count=8)
    assert all(report["pairing_recovers_amount"])
    assert report["challenge_scaled_trace_is_the_same_functional"] is False


def test_eval_at_four_is_one_coefficient_of_a_public_product():
    """The functional is representable and still uncheckable by a ring identity.

    `(a*m)_0 = ǎ(4)` for a public `a`, but the verifier checks whole ring elements; for
    any non-zero public `w` a message with evaluation zero and `w*m != 0` exists.
    """
    report = obs.check_eval_at_four_is_one_coefficient()
    assert report["eval_at_four_is_coefficient_zero_of_public_product"] is True
    assert report["no_ring_identity_realises_the_functional"] is True
