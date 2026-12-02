"""The multi-relation soundness gap in `LinearRelation`, demonstrated and repaired.

`LinearRelation` is how a statement says "these committed messages satisfy a linear
equation". The implementation adds every relation's residual into ONE ring element and
multiplies that sum by the challenge `c`, so the verifier forces only the *sum* of the
residuals to vanish. Two false relations whose residuals are opposite therefore verify.

That matters for value binding: a confidential-amount statement needs at least two
independent relations -- one decomposition per amount tying a committed amount to its
range bits, and one balance equation among the amounts. A primitive that checks only
their sum lets a prover trade an out-of-range amount against an unbalanced transaction,
which is exactly the failure mode PLAN C-1 exists to prevent.

This module pins the defect **positively** -- the attack test asserts ACCEPTANCE, so a
green run is evidence the gap is real rather than evidence it is fixed -- and shows the
opt-in independent-challenge mode (`setmembership.prove/verify(...,
independent_relation_challenges=True)`) rejecting the same attack.

What is not done: no consensus wiring, and `proof_rust` still has the sum semantics
(verifier.rs, the `relations_sum` fold). A wire-format deployment needs the same change
in Rust and a cross-language fixture; until then only Python tests can exercise the
sound mode.

Both proofs below cost one to three minutes; the module is marked slow.
"""

import random

import pytest

from radix_core.candidate_b.lattice import ring, setmembership as S
from radix_core.candidate_b.lattice.params import SMILE

pytestmark = pytest.mark.slow

DEPTH = 2
ROWS = 4
MESSAGE = b"relation-cancellation"


def build(range_count: int, seed: int = 61):
    rng = random.Random(seed)
    keys = S.setup(rng, DEPTH, None, ROWS, range_count=range_count)
    matrix = tuple(
        tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_cols))
        for _ in range(ROWS)
    )
    secret = ring.sample_vector(rng, SMILE.matrix_cols, small=True, parameters=SMILE)
    public = tuple(ring.dot(row, secret, SMILE) for row in matrix)
    ring_keys = [
        tuple(ring.sample_uniform(rng) for _ in range(ROWS)) for _ in range(1024)
    ]
    ring_keys[4] = public
    statement = S.Statement(matrix=matrix, keys=tuple(ring_keys), depth=DEPTH)
    return keys, statement, secret


def attack_relations():
    """Two FALSE relations whose residuals are +1 and -1.

    The committed messages are binary (they are range rows, so the proof's `b(b-1)=0`
    check applies and they must be honest), both equal to `1`:
      relation 1: m_0 - 0 = 0   -> residual 1
      relation 2: m_1 - 2 = 0   -> residual -1
    Neither is true; their sum is. The legacy verifier checks the sum.
    """
    first = S.LinearRelation(
        weights=(ring.constant(1, SMILE),),
        positions=(-1,),
        constant=ring.zero(SMILE),
    )
    second = S.LinearRelation(
        weights=(ring.constant(1, SMILE),),
        positions=(-2,),
        constant=ring.constant(2, SMILE),
    )
    return (first, second)


def test_legacy_mode_accepts_two_cancelling_false_relations():
    """The defect, asserted positively: both relations are false and the proof verifies.

    If this test ever starts failing, someone has changed the legacy semantics (which
    would be the fix); flip it to an assertion of rejection only together with a change
    of the wire-format story, not to make a suite green.
    """
    keys, statement, secret = build(range_count=2)
    messages = (ring.constant(1, SMILE), ring.constant(1, SMILE))  # m_0 = m_1 = 1
    relations = attack_relations()
    proof = S.prove(
        keys, statement, secret, 4, MESSAGE, random.Random(8), None, None,
        messages, relations,
    )
    assert S.verify(keys, statement, proof, MESSAGE, relations=relations) is True


def test_independent_challenges_reject_the_same_cancelling_relations():
    """The repair: one challenge per relation, so residuals cannot cancel.

    The verifier equation now preserves `c^2 * (eta_0*rho_0 + eta_1*rho_1)`; with the
    two random eta's the bracket vanishes only with negligible probability, so the same
    two false relations are refused.
    """
    keys, statement, secret = build(range_count=2)
    messages = (ring.constant(1, SMILE), ring.constant(1, SMILE))
    relations = attack_relations()
    proof = S.prove(
        keys, statement, secret, 4, MESSAGE, random.Random(8), None, None,
        messages, relations, (), True,
    )
    assert (
        S.verify(
            keys, statement, proof, MESSAGE, relations=relations,
            independent_relation_challenges=True,
        )
        is False
    )


def test_the_sound_mode_still_verifies_a_true_relation():
    """The mode must not reject honest constraints, or it would be useless.

    `m_0 - 1 = 0` is true for the committed message `1`; the independent challenge only
    changes the coefficient in front of a residual that is genuinely zero.
    """
    keys, statement, secret = build(range_count=1)
    holds = S.LinearRelation(
        weights=(ring.constant(1, SMILE),),
        positions=(-1,),
        constant=ring.constant(1, SMILE),
    )
    messages = (ring.constant(1, SMILE),)
    proof = S.prove(
        keys, statement, secret, 4, b"relation-holds", random.Random(8), None, None,
        messages, (holds,), (), True,
    )
    assert (
        S.verify(
            keys, statement, proof, b"relation-holds", relations=(holds,),
            independent_relation_challenges=True,
        )
        is True
    )
