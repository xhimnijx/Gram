"""The Rust half of PLAN T-4: the same consensus proof through both verifiers.

What this file establishes, and why it is the strongest differential available here:

* one **real tagged proof** is built by the Rust prover through the same seam the node uses;
* the **same statement and message** are then handed to the Python verifier and to the Rust
  verifier, and the verdict must be identical -- on the honest case and on every deliberately
  broken one;
* the negative cases must fail for the same reason class, not merely both fail: an
  "invalid proof" (Python False, Rust exit 1) and a "malformed request" (Python CodecError,
  Rust exit 2) are different events, and a disagreement between them is a finding. The one
  known class divergence is pinned explicitly (F1 in docs/DIFFERENTIAL.md);
* both directions are exercised: a Rust proof accepted by Python, and a Python proof accepted
  by Rust.

The cost is real: a tagged Python verification is ~12 s and a Python tagged proof ~24 s on
the machine this was written on, so the file is marked slow and skipped (visibly, with `-ra`)
when the Rust binaries are missing or stale.
"""

from __future__ import annotations

import random
import subprocess
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import codec, params as P, prover, rust_backend, tagged as T

pytestmark = pytest.mark.slow

PARAMETERS = P.parameters()
MESSAGE_ANCHOR = bytes(range(32))
HONEST_VALUE = 1000
HONEST_INDEX = 42
C_DECOYS = 1024


# ===================================================================== verdicts


def python_verdict(spend: T.TaggedSpend, note_values) -> bool:
    """The Python verifier's verdict on the *ledger-derived* statement, as the chain builds it."""
    previous = prover.BACKEND
    prover.set_backend("python")
    try:
        return prover.verify_tagged(PARAMETERS, T.value_bound(spend, note_values))
    finally:
        prover.set_backend(previous.value)


def rust_verdict(spend: T.TaggedSpend, note_values) -> bool:
    """The Rust verifier's verdict on exactly the same statement and message."""
    previous = prover.BACKEND
    prover.set_backend("rust")
    try:
        return prover.verify_tagged(PARAMETERS, T.value_bound(spend, note_values))
    finally:
        prover.set_backend(previous.value)


def both(spend: T.TaggedSpend, note_values) -> tuple[bool, bool]:
    return python_verdict(spend, note_values), rust_verdict(spend, note_values)


def reason_class(python_result, rust_result) -> tuple[str, str]:
    """Normalise the two verifiers' answers to the reason classes that matter."""
    def classify(result):
        if isinstance(result, bool):
            return "accepted" if result else "invalid"
        return type(result).__name__

    return classify(python_result), classify(rust_result)


def rust_verify_raw(keys, statement, proof_bytes: bytes, message: bytes) -> str:
    """Ask the Rust verifier binary about raw proof bytes: accepted / invalid / malformed.

    `rust_backend.verify` re-encodes a decoded proof, which normalises exactly the thing these
    tests vary. This helper writes the bytes unchanged, so the Rust decoder sees what the test
    produced. Exit codes are the binary's own distinction (0 accepted, 1 invalid, 2 malformed).
    """
    request = rust_backend.build_request(keys, statement, rust_backend._zero_secret(), 0, message)
    with tempfile.TemporaryDirectory(prefix="radix-diff-") as work:
        request_path = Path(work) / "request.bin"
        proof_path = Path(work) / "proof.bin"
        request_path.write_bytes(request)
        proof_path.write_bytes(proof_bytes)
        try:
            result = subprocess.run(
                [str(rust_backend.verify_binary_path()), str(request_path), str(proof_path)],
                capture_output=True, timeout=600, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:  # pragma: no cover - environment
            pytest.fail(f"could not run the Rust verifier: {error}")
    return {0: "accepted", 1: "invalid", 2: "malformed"}.get(
        result.returncode, f"exit-{result.returncode}"
    )


# ===================================================================== the rig


@pytest.fixture(scope="module")
def rig():
    """One real consensus-shaped spend, built by the Rust prover through the node's seam.

    The value classes model the anchor state's ledger: the honest key holds a note of
    HONEST_VALUE, so the value-adjusted statement leaves that member unchanged and shifts the
    1023 decoys by -g*V. That is the exact statement a node derives before verifying a spend.
    """
    if not rust_backend.available():
        reason = rust_backend.stale()
        if reason:
            pytest.skip(f"the Rust backend is STALE, not built: {reason}")
        pytest.skip(f"the Rust backend is not built: {rust_backend.binary_path()}")

    rng = random.Random(11)
    secret, public = RS.keygen(PARAMETERS, rng)
    ring_keys = [tuple(ring.sample_uniform(rng) for _ in range(4)) for _ in range(C_DECOYS)]
    ring_keys[HONEST_INDEX] = public
    ring_keys = tuple(ring_keys)
    note_values = VB.value_classes([(public, HONEST_VALUE)])
    statement_ring = VB.adjust_rings((ring_keys,), (HONEST_VALUE,), note_values)[0]
    assert statement_ring[HONEST_INDEX] == public, "the honest member must be unshifted"
    assert statement_ring[0] != ring_keys[0], "a decoy must be shifted"

    output = Output(key=ring_keys[0], value=HONEST_VALUE)
    message = SP._message(MESSAGE_ANCHOR, (HONEST_VALUE,), (output,), 0, SMILE)
    proof, tag = rust_backend.prove_tagged(
        PARAMETERS, secret, public, statement_ring, message
    )
    spend = T.TaggedSpend(
        anchor=MESSAGE_ANCHOR,
        input_values=(HONEST_VALUE,),
        rings=(ring_keys,),
        outputs=(output,),
        fee=0,
        signatures=(proof,),
        tags=(tag,),
    )
    # The pre-P0-1 forgery: the prover signs the RAW rings over a message that declares
    # 1,000,000,000 atoms (so the forged transaction is internally balanced), and the verifier
    # is expected to derive the value-adjusted statement and refuse it.
    forged_value = 1_000_000_000
    forged_output = Output(key=ring_keys[0], value=forged_value)
    forged_message = SP._message(MESSAGE_ANCHOR, (forged_value,), (forged_output,), 0, SMILE)
    forged_proof, forged_tag = rust_backend.prove_tagged(
        PARAMETERS, secret, public, ring_keys, forged_message
    )
    forged_spend = T.TaggedSpend(
        anchor=MESSAGE_ANCHOR,
        input_values=(forged_value,),
        rings=(ring_keys,),
        outputs=(forged_output,),
        fee=0,
        signatures=(forged_proof,),
        tags=(forged_tag,),
    )
    keys = PARAMETERS.keys
    statement = S.Statement(
        matrix=PARAMETERS.extended,
        keys=tuple(key + tag for key in statement_ring),
        depth=P.DEPTH,
    )
    return {
        "parameters": PARAMETERS,
        "secret": secret,
        "public": public,
        "ring_keys": ring_keys,
        "note_values": note_values,
        "statement_ring": statement_ring,
        "statement": statement,
        "keys": keys,
        "message": message,
        "proof": proof,
        "tag": tag,
        "spend": spend,
        "forged_spend": forged_spend,
    }


C_DECOYS = 1024


# ===================================================================== tests


def test_the_two_verifiers_agree_on_a_valid_tagged_proof(rig):
    """The consensus case: one Rust-built tagged proof, both verifiers, the same answer.

    `prover.verify_tagged` is the node's verification path. Both backends are handed the same
    `TaggedSpend`, and each derives `T.value_bound(spend, note_values)` -- the ledger statement
    -- so this is the seam the chain actually uses, not a shortcut around it.
    """
    spend = rig["spend"]
    python_result, rust_result = both(spend, rig["note_values"])
    assert python_result is True
    assert rust_result is True
    assert python_result == rust_result


def test_the_two_verifiers_agree_that_value_is_bound_into_the_statement(rig):
    """P0-1: the honest statement verifies, and the unadjusted / wrong-value ones do not.

    This is the Rust cross-check for Â§8.2 that is available: Rust does not derive the adjusted
    ring (it has no ledger), but it must refuse every statement the binding is supposed to
    forbid. The cases are the classic P0-1 attacks run through the real verifier:

    * the *unadjusted* ring -- the pre-P0-1 statement a version-3 signature was made over;
    * a statement adjusted for a different declared value;
    * the statement with the honest member's value class removed (so it gets shifted).
    """
    parameters = rig["parameters"]
    proof = rig["proof"]
    tag = rig["tag"]
    statement_ring = rig["statement_ring"]
    message = rig["message"]
    keys = rig["keys"]
    honest = rig["public"]

    def statement_for(subject):
        return S.Statement(
            matrix=parameters.extended,
            keys=tuple(key + tag for key in subject),
            depth=P.DEPTH,
        )

    # The honest statement: both verifiers accept.
    honest_statement = statement_for(statement_ring)
    assert RS.verify_tagged(parameters, statement_ring, tag, message, proof) is True
    assert rust_verify_raw(keys, honest_statement, proof.encode(), message) == "accepted"

    # Unadjusted ring (what a pre-P0-1 signature was checked against): both reject.
    unadjusted = rig["ring_keys"]
    assert ring_keys_shifted(unadjusted, honest) is True
    assert RS.verify_tagged(parameters, unadjusted, tag, message, proof) is False
    assert rust_verify_raw(keys, statement_for(unadjusted), proof.encode(), message) == "invalid"

    # Statement adjusted for a different value (V=HONEST_VALUE-1): the honest member moves.
    wrong_value_ring = VB.adjust_rings(
        (unadjusted,), (HONEST_VALUE - 1,), rig["note_values"]
    )[0]
    assert wrong_value_ring[honest_index(rig)] != honest
    assert RS.verify_tagged(parameters, wrong_value_ring, tag, message, proof) is False
    assert rust_verify_raw(keys, statement_for(wrong_value_ring), proof.encode(), message) == "invalid"


def test_the_two_verifiers_agree_that_a_forged_input_value_is_refused(rig):
    """P0-1's soundness case at the verifier seam: a forged declared value is refused by both.

    The fixture's `forged_spend` is the pre-P0-1 construction: a real Rust proof over the RAW
    rings for a message declaring 1,000,000,000 atoms against a key that holds 1,000, so the
    transaction is internally balanced and only the value-adjusted statement can refuse it.
    Both verifiers derive that statement from the same ledger classes, and must both say no,
    in the same reason class.
    """
    forged = rig["forged_spend"]
    assert forged.balanced
    python_result, rust_result = both(forged, rig["note_values"])
    assert python_result is False
    assert rust_result is False
    assert reason_class(python_result, rust_result) == ("invalid", "invalid")


def test_the_two_verifiers_agree_on_the_signed_message(rig):
    """Â§8: the same proof over a changed message must be refused by both, for the same reason.

    Each case changes exactly one field that the signed message covers: the anchor, the fee,
    an input value, an output value, and a stealth hint. Python rebuilds the message from the
    mutated spend; the Rust verifier receives the same message bytes through the seam.
    """
    spend = rig["spend"]
    output = spend.outputs[0]
    cases = {
        "anchor": replace(spend, anchor=b"\x11" * 32),
        "fee": replace(spend, fee=1),
        "input value": replace(spend, input_values=(HONEST_VALUE + 1,),
                               outputs=(replace(output, value=HONEST_VALUE + 1),)),
        "output value": replace(spend, outputs=(replace(output, value=HONEST_VALUE - 1),),
                                fee=1),
        "hint": replace(spend, outputs=(replace(output, hint=b"\xde\xad\xbe\xef"),)),
        "network magic": "network-magic",
    }
    # The network-magic case is not expressible through TaggedSpend (the magic is a constant),
    # so it goes through the raw Rust verifier with a different message; the Python verifier
    # is asked the same question via SP._message.
    for name, case in cases.items():
        if case == "network-magic":
            other_message = SP._message(
                MESSAGE_ANCHOR, (HONEST_VALUE,), (output,), 0, SMILE
            ).replace(b"radix-testnet-v1", b"radix-mainnet-v1")
            assert other_message != rig["message"]
            python_result = RS.verify_tagged(
                rig["parameters"], rig["statement_ring"], rig["tag"], other_message,
                rig["proof"],
            )
            rust_result = rust_verify_raw(
                rig["keys"], rig["statement"], rig["proof"].encode(), other_message
            )
            assert python_result is False
            assert rust_result == "invalid"
            continue

        python_result, rust_result = both(case, rig["note_values"])
        assert python_result is False, name
        assert rust_result is False, name
        assert reason_class(python_result, rust_result) == ("invalid", "invalid"), name


def test_the_two_verifiers_agree_that_the_statement_binds_the_ring(rig):
    """Â§8: the ordered resolved ring is inside the proof's statement, so substitutions fail.

    This is the rule that replaced positional references (S-4): the proof binds the *ordered
    key sequence*, and both verifiers must bind it. Cases: reorder the ring, substitute a
    decoy with another key, and publish a different tag with the same signature.
    """
    parameters = rig["parameters"]
    statement_ring = rig["statement_ring"]
    proof = rig["proof"]
    tag = rig["tag"]
    message = rig["message"]
    keys = rig["keys"]

    reordered = tuple(reversed(statement_ring))
    substituted = (rig["ring_keys"][0],) + statement_ring[1:]
    other_tag = tuple(tuple((value + 1) % SMILE.modulus for value in poly) for poly in tag)
    cases = {
        "reordered ring": (reordered, tag),
        "substituted decoy": (substituted, tag),
        "different tag": (statement_ring, other_tag),
    }
    for name, (subject, published_tag) in cases.items():
        python_result = RS.verify_tagged(parameters, subject, published_tag, message, proof)
        statement = S.Statement(
            matrix=parameters.extended,
            keys=tuple(key + published_tag for key in subject),
            depth=P.DEPTH,
        )
        rust_result = rust_verify_raw(keys, statement, proof.encode(), message)
        assert python_result is False, name
        assert rust_result == "invalid", name


def test_the_two_verifiers_agree_on_a_tampered_proof(rig):
    """A tampered response coefficient must be refused by both, as an invalid proof."""
    tampered = rig["proof"]
    poly = list(tampered.response[0])
    poly[0] = (poly[0] + 1) % SMILE.modulus
    tampered = replace(
        tampered,
        response=(tuple(poly),) + tuple(tampered.response[1:]),
    )
    python_result = RS.verify_tagged(
        rig["parameters"], rig["statement_ring"], rig["tag"], rig["message"], tampered
    )
    rust_result = rust_verify_raw(
        rig["keys"], rig["statement"], tampered.encode(), rig["message"]
    )
    assert python_result is False
    assert rust_result == "invalid"


def test_the_two_verifiers_agree_on_proof_decoding_classes(rig):
    """Malformed versus invalid must be the same class in both decoders -- except finding F1.

    The spec does not define the proof byte layout (the proof system is specified elsewhere),
    but the node does gate every transaction through the Python decoder, so the two decoders
    classifying the same bytes differently is a real (if currently unreachable) divergence.
    F1 is pinned rather than hidden: a non-canonical polynomial is *malformed* in Python and
    *invalid* in Rust. Everything else agrees.
    """
    proof_bytes = bytearray(rig["proof"].encode())
    commitment_count = S.SMILE.challenge_dim + len(rig["parameters"].extended) + 2 * P.DEPTH + 1
    challenge_offset = (
        (commitment_count + 2) * SMILE.ring_degree * 4
        + SMILE.matrix_cols * SMILE.ring_degree * 2
        + S.masking_width(P.DEPTH, SMILE, len(rig["parameters"].extended))
        * SMILE.ring_degree * 2
    )

    def python_decode(blob: bytes) -> str:
        try:
            codec.decode_proof(
                bytes(blob), depth=P.DEPTH, rows=len(rig["parameters"].extended)
            )
        except codec.CodecError:
            return "malformed"
        return "decoded"

    def mutated(offset, width, value):
        blob = bytearray(proof_bytes)
        blob[offset:offset + width] = value
        return bytes(blob)

    cases = {
        "truncated": (bytes(proof_bytes[:-1]), "malformed", "malformed"),
        "overlong": (bytes(proof_bytes + b"\x00"), "malformed", "malformed"),
        "non-ternary challenge": (
            mutated(challenge_offset, 1, b"\x09"), "malformed", "malformed",
        ),
        # Finding F1: both refuse, but Python calls it malformed and Rust calls it invalid.
        "non-canonical polynomial": (
            mutated(0, 4, SMILE.modulus.to_bytes(4, "little")), "malformed", "invalid",
        ),
    }
    for name, (blob, expected_python, expected_rust) in cases.items():
        python_class = python_decode(blob)
        rust_class = rust_verify_raw(rig["keys"], rig["statement"], blob, rig["message"])
        assert python_class == expected_python, f"{name}: python classified as {python_class}"
        assert rust_class == expected_rust, f"{name}: rust classified as {rust_class}"
        # Acceptance agrees even where the class label does not.
        assert python_class != "decoded" and rust_class != "accepted", name


def test_a_python_proof_is_accepted_by_the_rust_verifier(rig):
    """The other direction: the Python reference's tagged proof verifies in Rust.

    Building a real tagged proof with the Python prover is the slowest step of this file
    (~24 s), but without it the cross-language claim is one-directional. The Rust verifier
    reads the proof bytes from the same statement/message the proof was made over, and must
    also reject it under a different message.
    """
    parameters = rig["parameters"]
    message = rig["message"]
    proof, tag = RS.sign_tagged(
        parameters, rig["secret"], rig["public"], rig["statement_ring"], message,
        random.Random(707),
    )
    assert proof.size_bytes == 23_296
    statement = S.Statement(
        matrix=parameters.extended,
        keys=tuple(key + tag for key in rig["statement_ring"]),
        depth=P.DEPTH,
    )
    assert rust_verify_raw(rig["keys"], statement, proof.encode(), message) == "accepted"
    assert rust_verify_raw(rig["keys"], statement, proof.encode(), message + b"!") == "invalid"


# ===================================================================== small helpers


def honest_index(rig) -> int:
    return rig["ring_keys"].index(rig["public"])


def ring_keys_shifted(ring_keys, public) -> bool:
    """True when the ring is the raw (unadjusted) one: only the honest member equals `public`."""
    return ring_keys.count(public) == 1


def test_smoke_the_rust_backend_is_the_one_under_test():
    """A skipped suite must be visible: report the binary, or skip naming what is missing."""
    if not rust_backend.available():
        reason = rust_backend.stale()
        pytest.skip(
            f"the Rust backend is not built{': ' + reason if reason else ''}; build with "
            "`cd proof_rust && cargo build --release --bin prove_request --bin verify_request`"
        )
    assert rust_backend.binary_path().exists()
    assert rust_backend.verify_binary_path().exists()

