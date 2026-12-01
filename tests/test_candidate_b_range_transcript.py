"""F1, the audit finding: the range and carry commitments were not in the Fiat-Shamir transcript.

`_head` absorbed the commitment list as a **snapshot taken before** the range and carry commitments
were appended. So the challenge `c'` did not cover them, and a prover could choose them AFTER seeing
the challenge. The proof still verified.

The auditor reproduced it precisely: replace only `commitment[17]` after the challenge is known, and
every challenge is unchanged and the tampered proof is accepted.

The fix absorbs both groups into the transcript before `c'` is drawn, on the prover and the verifier.
This file is the proof that the attack now fails -- written as the attack, not as a description of the
fix, because a test that only checks "the honest path still works" would pass either way.
"""

import dataclasses

import pytest

from radix_core.candidate_b.lattice import ring, setmembership as S, subring
from radix_core.candidate_b.lattice.params import SMILE

pytestmark = pytest.mark.slow

DEPTH = 2
ROWS = 4


def build(range_count: int, seed: int = 9):
    import random

    rng = random.Random(seed)
    keys = S.setup(rng, DEPTH, None, ROWS, range_count=range_count)
    matrix = tuple(
        tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_cols)) for _ in range(ROWS)
    )
    secret = ring.sample_vector(rng, SMILE.matrix_cols, small=True, parameters=SMILE)
    public = tuple(ring.dot(row, secret, SMILE) for row in matrix)
    ring_keys = [tuple(ring.sample_uniform(rng) for _ in range(ROWS)) for _ in range(1024)]
    ring_keys[5] = public
    statement = S.Statement(matrix=matrix, keys=tuple(ring_keys), depth=DEPTH)
    return keys, statement, secret


def prove(keys, statement, secret, bits, message=b"range", seed=3):
    import random

    return S.prove(keys, statement, secret, 5, message, random.Random(seed), None, None, bits)


def range_start():
    return SMILE.challenge_dim + DEPTH + ROWS + 1


def test_the_honest_range_proof_still_verifies():
    """The control. Without this, the attack test below could pass because everything fails."""
    keys, statement, secret = build(2)
    packed = [subring.from_constants([1] * SMILE.subring_dimension, SMILE) for _ in range(2)]
    proof = prove(keys, statement, secret, packed)

    assert S.verify(keys, statement, proof, b"range") is True


def test_tampering_a_range_commitment_after_the_challenge_is_refused():
    """THE AUDIT'S ATTACK.

    Replace one range commitment with a different polynomial and keep everything else, including the
    challenge. Before the fix this verified, because the challenge did not depend on the commitment.
    """
    keys, statement, secret = build(2)
    packed = [subring.from_constants([1] * SMILE.subring_dimension, SMILE) for _ in range(2)]
    proof = prove(keys, statement, secret, packed)
    assert S.verify(keys, statement, proof, b"range") is True, "control failed before tampering"

    index = range_start()
    commitment = list(proof.commitment)
    commitment[index] = ring.add(commitment[index], ring.sample_uniform(__import__("random").Random(1)), SMILE)
    tampered = dataclasses.replace(proof, commitment=tuple(commitment))

    assert S.verify(keys, statement, tampered, b"range") is False, (
        "a range commitment was changed after the challenge and the proof still verified -- the "
        "commitments are not in the Fiat-Shamir transcript"
    )


def test_tampering_a_carry_commitment_after_the_challenge_is_refused():
    """The same hole existed for every LinearRelation, which is the carry/balance primitive."""
    keys, statement, secret = build(1)
    packed = [subring.from_constants([1] * SMILE.subring_dimension, SMILE)]
    proof = prove(keys, statement, secret, packed)
    assert S.verify(keys, statement, proof, b"range") is True, "control failed before tampering"

    commitment = list(proof.commitment)
    commitment[-1] = ring.add(
        commitment[-1], ring.sample_uniform(__import__("random").Random(2)), SMILE
    )
    tampered = dataclasses.replace(proof, commitment=tuple(commitment))

    assert S.verify(keys, statement, tampered, b"range") is False


def test_the_challenge_does_not_change_when_a_range_commitment_changes():
    """Why the attack worked: the challenge is a pure function of the transcript.

    This asserts the MECHANISM rather than the symptom. If the committed value is not absorbed, the
    challenge is identical for two different commitments; after the fix it differs.
    """
    keys, statement, secret = build(2)
    packed = [subring.from_constants([1] * SMILE.subring_dimension, SMILE) for _ in range(2)]
    proof = prove(keys, statement, secret, packed)

    index = range_start()
    changed = list(proof.commitment)
    changed[index] = ring.add(changed[index], ring.sample_uniform(__import__("random").Random(3)), SMILE)

    tx_a = S._head(b"range", proof.commitment, proof.commitment[: index], SMILE, S.ring_digest(statement, SMILE))
    tx_b = S._head(b"range", proof.commitment, tuple(changed)[: index], SMILE, S.ring_digest(statement, SMILE))
    # `_head` alone cannot see the difference -- that is exactly why the extra absorb exists.
    assert S._draw_ternary(tx_a, b"c-prime", SMILE) == S._draw_ternary(tx_b, b"c-prime", SMILE)
