"""The same-witness tag: A_ext = [A; A'], one proof, no separate tag proof.

This replaces the withdrawn separate-tag construction. The tag T = A' s is a row
of the same relation the ring signature already proves, so a forger cannot choose
it independently of the secret it opened.
"""

import random

import pytest

from radix_core.candidate_b.lattice import params, ring, ring_signature as RS

pytestmark = pytest.mark.slow

P_ = params.SMILE
DEPTH = 2
#: Test-rig shape: `k' = 4` exercises the wider `A_ext` proof and keeps the historical
#: size relationship the last test checks. The shipped testnet uses `k' = 1`
#: (`radix_testnet/params.py`; C2's pricing in REVIEW-FINDINGS.md).
TAG_ROWS = 4
MESSAGE = b"spend once"


def _random_key(rng):
    return tuple(ring.sample_uniform(rng) for _ in range(P_.matrix_rows))


@pytest.fixture(scope="module")
def built():
    rng = random.Random(31)
    parameters = RS.setup(rng, DEPTH, None, TAG_ROWS)
    secret, public = RS.keygen(parameters, rng)
    ring_keys = [_random_key(rng) for _ in range(parameters.ring_size)]
    ring_keys[200] = public
    ring_keys = tuple(ring_keys)
    proof, tag = RS.sign_tagged(parameters, secret, public, ring_keys, MESSAGE, rng)
    # A second ring, identical except for one non-signer. The mask is derived from the
    # ring digest, so this proof must differ from the first while the note -- and hence
    # the tag -- stays the same.
    other = list(ring_keys)
    other[5] = _random_key(rng)
    other = tuple(other)
    second, second_tag = RS.sign_tagged(parameters, secret, public, other, MESSAGE, rng)
    return parameters, secret, public, ring_keys, proof, tag, second, second_tag, other


def test_tagged_proof_verifies(built):
    parameters, _s, _p, ring_keys, proof, tag, _second, _st, _other = built
    assert RS.verify_tagged(parameters, ring_keys, tag, MESSAGE, proof)


def test_the_tag_is_a_linear_image_of_the_note_secret(built):
    parameters, secret, _p, _rk, _proof, tag, _second, _st, _other = built
    assert tag == RS.tag_of(parameters, secret)


def test_the_same_note_gives_the_same_tag_every_time(built):
    """Linkability: the tag is deterministic in s, not in the mask.

    The old assertion here was ``second != _proof`` for two signings with the same
    key, message and ring, and it is wrong since the nonce change (PLAN C-6): the
    mask is derived from the witness, the message and the ring digest, so a caller
    RNG no longer changes it (``_nonce_stream``, and ``sign_tagged``'s docstring).
    The fast test ``test_candidate_b_nonce_domains`` asserts the same for the
    untagged path. Two things are actually true and worth asserting:

    * same witness, message and ring -> byte-identical proof and tag (determinism);
    * a different ring -> a different mask, hence a different proof, but the same tag,
      because the tag is a function of the note alone. That is the linkability the
      construction exists for.
    """
    parameters, secret, public, ring_keys, proof, tag, second, second_tag, other = built
    again, again_tag = RS.sign_tagged(
        parameters, secret, public, ring_keys, MESSAGE, random.Random(99)
    )
    assert again.encode() == proof.encode(), "the prover is not deterministic"
    assert again_tag == tag
    assert second.encode() != proof.encode(), "a different ring must change the mask"
    assert second_tag == tag
    assert RS.verify_tagged(parameters, other, second_tag, MESSAGE, second)


def test_a_modified_tag_is_rejected(built):
    parameters, _s, _p, ring_keys, proof, tag, _second, _st, _other = built
    rng = random.Random(32)
    forged = tuple(ring.add(t, ring.constant(1, P_)) for t in tag)
    assert not RS.verify_tagged(parameters, ring_keys, forged, MESSAGE, proof)
    # and a tag that is not even the right shape
    assert not RS.verify_tagged(parameters, ring_keys, (), MESSAGE, proof)


def test_the_untagged_api_refuses_tagged_parameters(built):
    parameters, secret, public, ring_keys, _proof, _tag, _second, _st, _other = built
    with pytest.raises(RS.RingSignatureError, match="sign_tagged"):
        RS.sign(parameters, secret, public, ring_keys, MESSAGE, random.Random(33))
    assert not RS.verify(parameters, ring_keys, b"x", _proof)


def test_the_extended_proof_is_only_slightly_larger(built):
    """The tag must not dominate the transaction.

    This used to assert a hardcoded 36,000-40,000 byte range, which had to be edited
    every time the wire format improved -- once for the response compression, once for
    k' = 1. Asserting the *relationship* survives both and still catches the thing the
    test is for: a tag that costs more than the proof it rides on.
    """
    parameters, _s, _p, _rk, proof, tag, _second, _st, _other = built
    rows = len(parameters.matrix)
    tag_block = len(tag) * P_.ring_degree * 4
    # The proof is the extended one: A_ext is `rows + k'` rows high, so it carries k'
    # extra commitments and z is k' components wider. `tagged_size_bytes` prices that
    # plus the tag, which is sent as k' full R_q elements.
    assert proof.size_bytes == RS.size_bytes(DEPTH, rows=rows + TAG_ROWS)
    assert tag_block == TAG_ROWS * P_.ring_degree * 4
    total = proof.size_bytes + tag_block
    assert total == RS.tagged_size_bytes(DEPTH, TAG_ROWS, rows=rows)
    assert tag_block < proof.size_bytes, "the tag is larger than the proof it rides on"
    assert total < 32_000, f"the tagged proof grew to {total} bytes"
