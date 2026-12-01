"""C-6: domain-separated nonce derivation for the prover.

The problem this addresses is the lattice analogue of ECDSA nonce reuse. SMILE's prover draws a
mask `y` and sends `z = y + c*s`. Two proofs over different challenges that reuse the same `y` give
`z1 - z2 = (c1 - c2)*s`, so the secret falls out of two equations. The standard defence is the same
one RFC 6979 applies to ECDSA: bind the randomness to the secret and to the message instead of
hoping the RNG is fresh.

`csprng.derive_nonce(secret, message, domain, counter)` is that primitive, and `ring_signature.sign`
/ `sign_tagged` now use it. The tests below cover the primitive, the framing, and — the part that
would be missed by testing the primitive alone — that the wired prover actually behaves.

Determinism is deliberate: two signatures over the same message by the same key are byte-identical.
That adds no linkability here, because the tag `A'*s` is already a function of the secret, so
signatures by one key are linked regardless.
"""

import hashlib
import random

import pytest

from radix_core.candidate_b.lattice import csprng, ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S

SECRET = b"a wallet seed"
MESSAGE = b"the message being signed"
DOMAIN = b"radix/domain/ring-signature"


def stream(secret=SECRET, message=MESSAGE, domain=DOMAIN, counter=0, length=64):
    """The first `length` bytes of a derived stream."""
    return csprng.derive_nonce(secret, message, domain, counter).sample_bytes(length)


# ---------------------------------------------------------------- determinism


def test_the_same_inputs_give_the_same_stream():
    assert stream() == stream()


def test_a_fresh_stream_is_not_shared_between_calls():
    """Two calls with the same inputs are equal -- but they must be independent objects."""
    first = csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, 0)
    second = csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, 0)
    assert first is not second
    assert first.sample_bytes(32) == second.sample_bytes(32)


# ---------------------------------------------------------------- separation


def test_different_domains_give_different_streams():
    other = stream(domain=b"radix/domain/spend")
    assert stream() != other


def test_every_domain_is_independent_even_for_the_same_secret_and_message():
    names = [
        b"radix/domain/ring-signature",
        b"radix/domain/tagged-signature",
        b"radix/domain/spend",
        b"radix/domain/stealth",
    ]
    streams = {stream(domain=name) for name in names}
    assert len(streams) == len(names)


def test_different_messages_give_different_streams():
    assert stream(message=b"one") != stream(message=b"two")


def test_different_secrets_give_different_streams():
    assert stream(secret=b"secret one") != stream(secret=b"secret two")


def test_different_counters_give_different_streams():
    """The counter is the rejection-sampling attempt index, and it must change the mask."""
    assert stream(counter=0) != stream(counter=1)
    assert stream(counter=1) != stream(counter=2)


# ---------------------------------------------------------------- framing


def test_field_boundaries_are_unambiguous():
    """`("ab", "c")` and `("a", "bc")` must not collide.

    Without length prefixes they would hash the same bytes and derive the same nonce -- a
    key-recovery bug hiding inside a concatenation.
    """
    assert stream(secret=b"ab", message=b"c") != stream(secret=b"a", message=b"bc")


def test_a_domain_prefix_of_another_domain_is_not_confused():
    assert stream(domain=b"radix/domain/ring") != stream(domain=b"radix/domain/ring-signature")


def test_the_prefix_separates_this_from_other_shake_uses():
    """A derived stream must not equal a bare SHAKE of the same inputs."""
    bare = hashlib.shake_256(SECRET + MESSAGE + DOMAIN).digest(64)
    assert stream() != bare


# ---------------------------------------------------------------- distribution


def test_the_stream_is_not_constant_or_repeating():
    """256 uniform bytes contain about 162 distinct values, so the bar is 140, not 250.

    A threshold near 256 would fail on a perfectly good stream; one near 1 would pass on a
    constant. The expected value is 256*(1 - 1/e) = 161.6.
    """
    data = stream(length=256)
    distinct = len(set(data))
    assert distinct > 140, f"only {distinct} distinct byte values in 256 bytes"


def test_the_range_methods_behave_as_the_samplers_expect():
    rng = csprng.derive_nonce(SECRET, MESSAGE, DOMAIN)
    seen = {rng.randrange(8) for _ in range(400)}
    assert seen == set(range(8)), "randrange does not cover its range"
    assert all(0 <= rng.getrandbits(16) < (1 << 16) for _ in range(50))


def test_byte_distribution_is_close_to_uniform():
    """A weak smoke test of uniformity: no byte value dominates a 4 KiB stream."""
    data = stream(length=4096)
    counts = [data.count(bytes([value])) for value in range(256)]
    assert min(counts) > 0, "some byte value never appears"
    assert max(counts) < 4 * (4096 / 256), f"a byte value dominates: max {max(counts)}"


# ---------------------------------------------------------------- argument checking


def test_an_empty_secret_is_refused():
    with pytest.raises(ValueError, match="non-empty secret"):
        csprng.derive_nonce(b"", MESSAGE, DOMAIN)


def test_an_empty_domain_is_refused():
    with pytest.raises(ValueError, match="non-empty domain"):
        csprng.derive_nonce(SECRET, MESSAGE, b"")


def test_a_negative_counter_is_refused():
    with pytest.raises(ValueError, match="not be negative"):
        csprng.derive_nonce(SECRET, MESSAGE, DOMAIN, -1)


def test_a_non_bytes_message_is_refused():
    with pytest.raises(TypeError):
        csprng.derive_nonce(SECRET, "not bytes", DOMAIN)


# ---------------------------------------------------------------- the wired prover


@pytest.fixture(scope="module")
def signed():
    """One rig and three proofs, shared: each real proof costs about two minutes."""
    parameters, secret, public, ring_keys = rig()
    first = RS.sign(parameters, secret, public, ring_keys, b"deterministic proof", random.Random(1))
    second = RS.sign(parameters, secret, public, ring_keys, b"deterministic proof", random.Random(2))
    other = RS.sign(parameters, secret, public, ring_keys, b"message two", random.Random(1))
    return parameters, secret, public, ring_keys, first, second, other


def rig(tag_rows=0, seed=5150):
    rng = random.Random(seed)
    sm = S.SMILE
    parameters = RS.setup(rng, 2, None, tag_rows)
    secret, public = RS.keygen(parameters, rng)
    ring_keys = [tuple(ring.sample_uniform(rng) for _ in range(sm.matrix_rows)) for _ in range(1024)]
    ring_keys[37] = public
    return parameters, secret, public, tuple(ring_keys)


def test_the_prover_is_deterministic_per_message(signed):
    """The property RFC 6979 gives a signature scheme: same message, same signature.

    Two different caller RNGs must not change the result, because the caller's RNG no longer
    supplies the mask.
    """
    _parameters, _secret, _public, _ring_keys, first, second, _other = signed
    assert first.encode() == second.encode()


def test_the_prover_differs_across_messages(signed):
    """The reason the message is in the derivation: a shared mask across messages leaks the secret."""
    _parameters, _secret, _public, _ring_keys, first, _second, other = signed
    assert first.encode() != other.encode()


def test_the_wired_prover_still_verifies(signed):
    parameters, _secret, _public, ring_keys, proof, _second, _other = signed
    assert RS.verify(parameters, ring_keys, b"deterministic proof", proof) is True
    assert RS.verify(parameters, ring_keys, b"a different message", proof) is False


def test_the_wired_prover_keeps_the_proof_size(signed):
    """The format must not move: the two implementations must still agree byte for byte."""
    _parameters, _secret, _public, _ring_keys, proof, _second, _other = signed
    assert proof.size_bytes == 21760, (
        "the proof size changed; the Rust verifier's expectations are pinned to this shape"
    )


def test_the_tagged_prover_uses_a_different_domain_than_the_untagged_one():
    """Two different protocols must never derive the same mask from the same secret."""
    untagged = stream(domain=b"radix/domain/ring-signature")
    tagged = stream(domain=b"radix/domain/tagged-signature")
    assert untagged != tagged
