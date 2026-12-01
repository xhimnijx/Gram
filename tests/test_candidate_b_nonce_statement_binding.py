"""F2 (AUDIT-1-PROOF.md): the prover nonce must bind the ring/statement, not just the message.

The defect. ``ring_signature._nonce_stream`` derived the whole prover randomness
from ``(secret, message, domain)``. The Fiat-Shamir challenge ``c'``, however, is
also a function of the ring (``setmembership.ring_digest`` is absorbed into the
transcript), so two signatures of the same message over two different rings drew
the *same* masks ``y, y'`` and the same commitment randomness ``r``. Both proofs
verified, and the responses then differenced to

    z1' - z2' = (c1' - c2') * s        =>  s = (z1' - z2') / (c1' - c2'),

which is the ECDSA nonce-reuse failure one level up, with the commitment
randomness leaking the same way. AUDIT-1 finding F2 reproduced exactly that with
two verifier-accepted proofs.

The fix. ``csprng.derive_nonce`` takes the ring/statement digest as another
length-prefixed field, and ``sign`` / ``sign_tagged`` pass
``setmembership.ring_digest(statement, ...)`` -- the same digest the transcript
already absorbs, so there is one notion of the statement, not two. That changes
mask *values*; it must not change the proof encoding, so these tests pin the
21,760-byte untagged format and a byte-identical decode round-trip.

Why the two signings bypass rejection sampling: ``S._reject`` is forced to accept
attempt 1 so the test compares the two mask streams directly instead of depending
on how often a retry happens to abort. Rejection sampling is not verifier-checked
and the unpatched path is exercised by ``test_candidate_b_nonce_domains.py``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

import pytest

from radix_core.candidate_b.lattice import csprng, ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.ring import Poly
from radix_testnet.codec import decode_proof

DEPTH = 2
MESSAGE = b"same message, two rings"
DOMAIN = b"radix/domain/ring-signature"
TAGGED_DOMAIN = b"radix/domain/tagged-signature"
PROOF_BYTES = 21_760
SECRET = b"a wallet seed"
STATEMENT = bytes(range(32))


def _random_key(rng: random.Random) -> tuple[Poly, ...]:
    return tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_rows))


def _rig(seed: int, tag_rows: int = 0):
    rng = random.Random(seed)
    parameters = RS.setup(rng, DEPTH, None, tag_rows)
    secret, public = RS.keygen(parameters, rng)
    return rng, parameters, secret, public


def _sign_with_recording(signer, *args):
    """Sign once with attempt 1 forced, recording the masks and nonce digests.

    Two internals are wrapped for the duration of one signing call:

    * ``S._reject`` returns ``False`` so the first attempt is kept, which makes the
      comparison independent of rejection-sampling retries;
    * ``S._gaussian`` records every mask the prover draws;
    * ``RS._nonce_stream`` records the statement digest it is handed.

    Both are restored even if signing raises, so a failure here cannot leak into a
    later test.
    """
    original_reject, original_gaussian = S._reject, S._gaussian
    original_nonce = RS._nonce_stream
    masks: list[tuple[Poly, ...]] = []
    digests: list[bytes] = []

    def recording_gaussian(rng, width, parameters):
        mask = original_gaussian(rng, width, parameters)
        masks.append(mask)
        return mask

    def recording_nonce(*nonce_args, **nonce_kwargs):
        digest = nonce_kwargs.get("statement_digest")
        if digest is None and len(nonce_args) > 3:
            digest = nonce_args[3]
        digests.append(digest)
        return original_nonce(*nonce_args, **nonce_kwargs)

    S._reject = lambda *args, **kwargs: False
    S._gaussian = recording_gaussian
    RS._nonce_stream = recording_nonce
    try:
        result = signer(*args)
    finally:
        S._reject, S._gaussian = original_reject, original_gaussian
        RS._nonce_stream = original_nonce
    return result, tuple(masks), tuple(digests)


@dataclass(frozen=True)
class TwoRings:
    parameters: RS.Parameters
    secret: tuple[Poly, ...]
    public: tuple[Poly, ...]
    ring_one: tuple[tuple[Poly, ...], ...]
    ring_two: tuple[tuple[Poly, ...], ...]
    first: S.Proof
    second: S.Proof
    first_masks: tuple[tuple[Poly, ...], ...]
    second_masks: tuple[tuple[Poly, ...], ...]
    digests: tuple[bytes, ...]


@pytest.fixture(scope="module")
def signed_twice() -> TwoRings:
    """One secret, one message, two different rings, both signed for real.

    This is the F2 situation: a wallet retry or a duplicate click rebuilds the
    same transaction message, and ``Chain.ring_for`` chooses the ring randomly, so
    two signings of one message over two rings are normal operation.
    """
    rng, parameters, secret, public = _rig(5150)
    ring_one = [_random_key(rng) for _ in range(parameters.ring_size)]
    ring_two = [_random_key(rng) for _ in range(parameters.ring_size)]
    ring_one[37] = public
    ring_two[200] = public
    ring_one, ring_two = tuple(ring_one), tuple(ring_two)

    first, first_masks, first_digests = _sign_with_recording(
        RS.sign, parameters, secret, public, ring_one, MESSAGE, random.Random(1)
    )
    second, second_masks, second_digests = _sign_with_recording(
        RS.sign, parameters, secret, public, ring_two, MESSAGE, random.Random(2)
    )
    return TwoRings(
        parameters=parameters,
        secret=secret,
        public=public,
        ring_one=ring_one,
        ring_two=ring_two,
        first=first,
        second=second,
        first_masks=first_masks,
        second_masks=second_masks,
        digests=first_digests + second_digests,
    )


@pytest.fixture(scope="module")
def tagged_once():
    """One real tagged signing: the second call site of the nonce derivation."""
    rng, parameters, secret, public = _rig(6060, tag_rows=1)
    ring_keys = [_random_key(rng) for _ in range(parameters.ring_size)]
    ring_keys[200] = public
    ring_keys = tuple(ring_keys)
    (proof, tag), masks, digests = _sign_with_recording(
        RS.sign_tagged,
        parameters,
        secret,
        public,
        ring_keys,
        MESSAGE,
        random.Random(7),
    )
    return parameters, secret, ring_keys, proof, tag, masks, digests


# ---------------------------------------------------------------- the regression


def test_two_rings_do_not_reuse_the_mask_stream(signed_twice: TwoRings):
    """The F2 defect: identical masks across two rings.

    Each attempt draws two masks -- the main mask ``y`` (width W) and the mask
    ``y'`` (matrix width) -- so the recording must hold four entries for the two
    signings, and the same ring must still be deterministic (asserted from the
    nonce derivation below).
    """
    assert len(signed_twice.first_masks) == 2
    assert len(signed_twice.second_masks) == 2
    assert signed_twice.first_masks[0] != signed_twice.second_masks[0], (
        "the main mask y was reused across two different rings: F2 is back, and two "
        "responses difference to (c1' - c2') * s"
    )
    assert signed_twice.first_masks[1] != signed_twice.second_masks[1], (
        "the mask y' was reused across two different rings"
    )
    assert signed_twice.first.challenge_prime != signed_twice.second.challenge_prime, (
        "the ring digest must still be absorbed into c'; an equal c' would make the "
        "old extraction equation directly solvable"
    )


def test_each_signing_binds_the_ring_digest_the_transcript_uses(signed_twice: TwoRings):
    """The nonce must use ``S.ring_digest`` -- the transcript's own notion of the statement.

    Not a second statement encoding invented for the nonce: the digest the prover
    hands ``derive_nonce`` must equal the digest the challenge machinery absorbs.
    """
    statement_one = S.Statement(
        matrix=signed_twice.parameters.matrix, keys=signed_twice.ring_one, depth=DEPTH
    )
    statement_two = S.Statement(
        matrix=signed_twice.parameters.matrix, keys=signed_twice.ring_two, depth=DEPTH
    )
    digest_one = S.ring_digest(statement_one, SMILE)
    digest_two = S.ring_digest(statement_two, SMILE)
    assert digest_one != digest_two
    assert signed_twice.digests == (digest_one, digest_two)


def test_the_old_extraction_equation_no_longer_holds(signed_twice: TwoRings):
    """z1' - z2' = (c1' - c2') * s no longer gives the witness.

    Before the fix the residual was exactly zero; after it the residual is the
    difference of the two masks, which the attacker does not know. The residual is
    checked against the recorded masks so this is an identity, not a tolerance.
    """
    secret = signed_twice.secret
    delta_c = ring.sub(
        signed_twice.first.challenge_prime, signed_twice.second.challenge_prime, SMILE
    )
    delta_z = tuple(
        ring.sub(left, right, SMILE)
        for left, right in zip(
            signed_twice.first.response_prime, signed_twice.second.response_prime
        )
    )
    old_attack = tuple(ring.mul(delta_c, value, SMILE) for value in secret)
    assert delta_z != old_attack, (
        "the two responses still difference to (c1' - c2') * s: the witness is "
        "recoverable from two accepted proofs"
    )
    # z' - c' * s = y', so the leftover must be exactly the mask difference.
    residual = tuple(ring.sub(left, right, SMILE) for left, right in zip(delta_z, old_attack))
    mask_difference = tuple(
        ring.sub(left, right, SMILE)
        for left, right in zip(signed_twice.first_masks[1], signed_twice.second_masks[1])
    )
    assert residual == mask_difference
    assert mask_difference != tuple(ring.zero(SMILE) for _ in secret)


def test_the_honest_path_still_verifies(signed_twice: TwoRings):
    """Changing the nonce must not break honest proofs, and the ring stays bound."""
    assert RS.verify(
        signed_twice.parameters, signed_twice.ring_one, MESSAGE, signed_twice.first
    ) is True
    assert RS.verify(
        signed_twice.parameters, signed_twice.ring_two, MESSAGE, signed_twice.second
    ) is True
    # The transcript already binds the ring: a proof does not transfer to the other.
    assert RS.verify(
        signed_twice.parameters, signed_twice.ring_two, MESSAGE, signed_twice.first
    ) is False


# ---------------------------------------------------------------- the proof format


def test_a_fresh_proof_keeps_the_21760_byte_format(signed_twice: TwoRings):
    """Only mask values change; the wire format and its decoder contract do not.

    The Rust implementation is pinned to this shape: 21 tensor/commitment
    polynomials at 4 bytes per coefficient plus the two compressed response
    vectors and the two ternary challenges. These counts are asserted so a change
    to the nonce derivation cannot silently move a byte.
    """
    proof = signed_twice.first
    encoded = proof.encode()
    assert len(encoded) == PROOF_BYTES
    assert proof.size_bytes == PROOF_BYTES
    assert len(proof.commitment) == (
        SMILE.challenge_dim + SMILE.matrix_rows + 2 * DEPTH + 1
    )
    assert len(proof.response) == S.masking_width(DEPTH, SMILE, SMILE.matrix_rows)
    assert len(proof.response_prime) == SMILE.matrix_cols
    assert len(proof.challenge) == SMILE.ring_degree
    assert len(proof.challenge_prime) == SMILE.ring_degree

    decoded = decode_proof(encoded, depth=DEPTH, rows=SMILE.matrix_rows, parameters=SMILE)
    assert decoded == proof
    assert decoded.encode() == encoded
    assert decoded.size_bytes == PROOF_BYTES


# ---------------------------------------------------------------- the primitive


def test_derive_nonce_binds_the_statement():
    first = csprng.derive_nonce(
        SECRET, MESSAGE, DOMAIN, statement=STATEMENT
    ).sample_bytes(64)
    second = csprng.derive_nonce(
        SECRET, MESSAGE, DOMAIN, statement=bytes(reversed(STATEMENT))
    ).sample_bytes(64)
    assert first != second, "two different statements derived the same nonce stream"


def test_derive_nonce_is_deterministic_per_statement():
    assert (
        csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, statement=STATEMENT).sample_bytes(64)
        == csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, statement=STATEMENT).sample_bytes(64)
    )


def test_the_statement_field_is_length_framed():
    """``("a", "bc")`` and ``("ab", "c")`` across the message/statement boundary differ.

    The same concatenation ambiguity the ``_frame`` helper exists to prevent; a new
    field must not reintroduce it.
    """
    left = csprng.derive_nonce(
        SECRET, b"a", DOMAIN, statement=b"bc"
    ).sample_bytes(32)
    right = csprng.derive_nonce(
        SECRET, b"ab", DOMAIN, statement=b"c"
    ).sample_bytes(32)
    assert left != right


def test_an_absent_statement_is_not_the_same_as_a_real_one():
    empty = csprng.derive_nonce(SECRET, MESSAGE, DOMAIN).sample_bytes(32)
    bound = csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, statement=STATEMENT).sample_bytes(32)
    assert empty != bound


def test_a_non_bytes_statement_is_refused():
    with pytest.raises(TypeError, match="statement"):
        csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, statement="not bytes")


# ---------------------------------------------------------------- the tagged call site


def test_the_tagged_signer_binds_the_extended_ring(tagged_once):
    """``sign_tagged`` must bind the extended ``(pk, T)`` ring, not the untagged one.

    The tag rows are part of the statement, so the digest handed to the nonce
    derivation must be ``ring_digest`` of the extended statement.
    """
    parameters, _secret, ring_keys, proof, tag, masks, digests = tagged_once
    extended_statement = S.Statement(
        matrix=parameters.extended,
        keys=tuple(key + tag for key in ring_keys),
        depth=DEPTH,
    )
    assert digests == (S.ring_digest(extended_statement, SMILE),)
    assert len(masks) == 2
    assert RS.verify_tagged(parameters, ring_keys, tag, MESSAGE, proof) is True

    encoded = proof.encode()
    decoded = decode_proof(
        encoded, depth=DEPTH, rows=len(parameters.extended), parameters=SMILE
    )
    assert decoded == proof
    assert decoded.encode() == encoded
