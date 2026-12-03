"""The Rust backend, behind the seam, checked by the Python verifier.

Slow by nature: a real tagged proof plus the Python verifier, which is itself slow.
Skipped when the Rust binary is not built rather than silently passing.
"""

import random

import pytest

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import params as P, prover, rust_backend, tagged

pytestmark = pytest.mark.slow


@pytest.fixture(scope="module")
def rig():
    if not rust_backend.available():
        # Distinguish STALE from UNBUILT. A stale binary fails with a proof error that reads like a
        # cryptographic defect, which cost three investigations this session; naming it here means the
        # next reader sees "build it" instead of "the proofs are broken".
        reason = rust_backend.stale()
        if reason:
            pytest.skip(f"the Rust prover is STALE, not built: {reason}")
        pytest.skip(f"the Rust prover is not built: {rust_backend.binary_path()}")
    parameters = P.parameters()
    rng = random.Random(11)
    secret, public = RS.keygen(parameters, rng)
    ring_keys = [tuple(ring.sample_uniform(rng) for _ in range(4)) for _ in range(1024)]
    ring_keys[42] = public
    return parameters, secret, public, tuple(ring_keys)


def test_the_rust_backend_produces_a_proof_python_accepts(rig):
    parameters, secret, public, ring_keys = rig
    message = b"seam"

    start = prover.BACKEND
    assert prover.set_backend("rust") is prover.ProverBackend.RUST
    try:
        # P0-1b: the proved matrix has a zero class row, so the seam needs one component per member.
        # This test proves a raw statement, so every component is 0 -- the neutral statement.
        from radix_core.candidate_b.lattice import value_binding as VB

        class_bits = VB.neutral_components(ring_keys, parameters.smile)
        proof, tag = rust_backend.prove_tagged(
            parameters, secret, public, ring_keys, message, class_bits=class_bits
        )
    finally:
        prover.set_backend(start.value)

    # 22,528, not the old 36,608: the tagged proof shrank when k' moved from 4 to 1. The old
    # number was pinned against a configuration that no longer exists, so this test was
    # asserting a size the scheme had stopped producing. Pinned to the current shape instead --
    # and the verification below is what actually matters at the seam.
    assert proof.size_bytes == 23_296  # tagged, k' = 1, one class row
    assert RS.verify_tagged(parameters, ring_keys, tag, message, proof, class_bits=class_bits)
    assert not RS.verify_tagged(parameters, ring_keys, tag, b"other", proof, class_bits=class_bits)


def test_a_tagged_spend_built_through_the_backend_verifies(rig):
    parameters, secret, public, ring_keys = rig
    start = prover.BACKEND
    assert prover.set_backend("rust") is prover.ProverBackend.RUST
    try:
        spend = tagged.build_tagged_spend(
            parameters,
            secrets=(secret,),
            publics=(public,),
            rings=(ring_keys,),
            input_values=(1000,),
            outputs=(Output(key=public, value=1000),),
            fee=0,
            anchor=b"\x00" * 32,
            rng=random.Random(3),
        )
    finally:
        prover.set_backend(start.value)

    assert tagged.verify_tagged_spend(parameters, spend)


def test_the_backend_refuses_when_the_binary_is_missing(monkeypatch):
    monkeypatch.setenv("RADIX_PROVE_BIN", "C:/definitely/not/here.exe")
    with pytest.raises(prover.ProverUnavailable, match="not built"):
        prover.set_backend("rust")


def test_the_rust_verifier_agrees_with_the_python_verifier(rig):
    """The node's verification path, both ways, on the same tagged spend."""
    parameters, secret, public, ring_keys = rig
    from radix_core.candidate_b.lattice.spend import Output

    start = prover.BACKEND
    try:
        prover.set_backend("rust")
        spend = tagged.build_tagged_spend(
            parameters,
            secrets=(secret,),
            publics=(public,),
            rings=(ring_keys,),
            input_values=(1000,),
            outputs=(Output(key=public, value=1000),),
            fee=0,
            anchor=b"\x00" * 32,
            rng=random.Random(4),
        )
        rust_verdict = prover.verify_tagged(parameters, spend)

        prover.set_backend("python")
        python_verdict = prover.verify_tagged(parameters, spend)
    finally:
        prover.set_backend(start.value)

    assert rust_verdict is True
    assert rust_verdict == python_verdict


def test_the_rust_verifier_rejects_a_tampered_proof(rig):
    parameters, secret, public, ring_keys = rig
    from radix_core.candidate_b.lattice.spend import Output

    start = prover.BACKEND
    try:
        prover.set_backend("rust")
        spend = tagged.build_tagged_spend(
            parameters,
            secrets=(secret,),
            publics=(public,),
            rings=(ring_keys,),
            input_values=(1000,),
            outputs=(Output(key=public, value=1000),),
            fee=0,
            anchor=b"\x00" * 32,
            rng=random.Random(6),
        )
        assert prover.verify_tagged(parameters, spend) is True

        tampered = tagged.TaggedSpend(
            anchor=spend.anchor,
            input_values=spend.input_values,
            rings=spend.rings,
            outputs=(Output(key=public, value=999),),
            fee=0,
            signatures=spend.signatures,
            tags=spend.tags,
        )
        assert prover.verify_tagged(parameters, tampered) is False
    finally:
        prover.set_backend(start.value)

def test_a_stale_binary_is_not_available(tmp_path, monkeypatch):
    """A binary older than the Rust sources must count as UNBUILT, not as available.

    This is the regression test for the most expensive confusion of the session: the checked-in
    `.exe` files were 21 days older than `prove_request.rs`, so the Python seam failed with
    "the secret does not open the claimed ring member" -- which reads as a cryptographic defect and
    is a build problem. Three investigations chased it. Two agents concluded cargo was unavailable.

    A stale binary cannot be evidence about sources it predates, so `available()` must say no.
    """
    import os

    from radix_testnet import rust_backend

    fake = tmp_path / "prove_request.exe"
    fake.write_bytes(b"not a real binary")
    # Older than every source file by a year.
    old = 1_000_000_000
    os.utime(fake, (old, old))
    monkeypatch.setenv("RADIX_PROVE_BIN", str(fake))

    reason = rust_backend.stale()
    assert reason is not None, "a year-old binary must be reported as stale"
    assert "older than the Rust sources" in reason
    assert "cargo build --release" in reason, "the message must say how to fix it"
    assert rust_backend.available() is False


def test_a_missing_binary_is_not_reported_as_stale(tmp_path, monkeypatch):
    """Absent and stale are different problems, and the message must not conflate them."""
    from radix_testnet import rust_backend

    monkeypatch.setenv("RADIX_PROVE_BIN", str(tmp_path / "does-not-exist"))
    assert rust_backend.stale() is None
    assert rust_backend.available() is False

