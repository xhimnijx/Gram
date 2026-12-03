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

    The value classes model the anchor state's ledger: the honest key holds a note of HONEST_VALUE, so
    its class component is 0 and every decoy's is 1. That is the exact statement a node derives before
    verifying a spend (P0-1b: the ring is never rewritten; the filter is one component per member on the
    proved matrix's zero row).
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
    class_bits = VB.class_rings((ring_keys,), (HONEST_VALUE,), note_values)[0]
    zero, one = (0,) * SMILE.ring_degree, (1,) + (0,) * (SMILE.ring_degree - 1)
    assert class_bits[HONEST_INDEX][0] == zero, "the honest member must carry component 0"
    # Exactly one member of the 1,024 is in the value class: the honest key. If a random decoy happened
    # to be recorded at this value the fixture would be measuring something else, so say so loudly.
    assert sum(1 for bits in class_bits if bits[0] == zero) == 1, "exactly one member holds the value"

    output = Output(key=ring_keys[0], value=HONEST_VALUE)
    message = SP._message(MESSAGE_ANCHOR, (HONEST_VALUE,), (output,), 0, SMILE)
    proof, tag = rust_backend.prove_tagged(
        PARAMETERS, secret, public, ring_keys, message, class_bits=class_bits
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
    # The attacker's best move: build a GENUINE proof over a statement that lies about the ledger --
    # every member stamped 0, so the attacker's own key looks openable at 10^9 atoms. The verifier
    # derives the real components and the two statements differ, so the proof cannot verify.
    forged_value = 1_000_000_000
    forged_output = Output(key=ring_keys[0], value=forged_value)
    forged_message = SP._message(MESSAGE_ANCHOR, (forged_value,), (forged_output,), 0, SMILE)
    lying_bits = tuple((zero,) for _ in ring_keys)
    forged_proof, forged_tag = rust_backend.prove_tagged(
        PARAMETERS, secret, public, ring_keys, forged_message, class_bits=lying_bits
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
        keys=tuple(key + tag + tuple(bits) for key, bits in zip(ring_keys, class_bits)),
        depth=P.DEPTH,
    )
    return {
        "parameters": PARAMETERS,
        "secret": secret,
        "public": public,
        "ring_keys": ring_keys,
        "note_values": note_values,
        "class_bits": class_bits,
        "statement_ring": ring_keys,
        "statement": statement,
        "keys": keys,
        "message": message,
        "proof": proof,
        "tag": tag,
        "spend": spend,
        "forged_spend": forged_spend,
        "lying_bits": lying_bits,
        "zero": zero,
        "one": one,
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


def test_the_rust_boundary_refuses_a_non_constant_class_component(rig):
    """The 2026-12-03 review's reachable defect, end to end.

    The reviewer built a proof over a decoy whose class component was the polynomial `X`; the Rust verifier accepted it
    while the Python verifier refused. The chain was safe because `tagged.py` re-derives the components from the ledger,
    but a lower-level boundary that silently accepts a statement its own soundness argument does not cover is exactly
    what this project is trying to stop. `rust_backend` now fails closed on a non-constant component.
    """
    from radix_testnet import prover as prover_module

    spend = T.value_bound(rig["spend"], rig["note_values"])
    per_member = list(spend.class_bits[0])
    x = (0, 1) + (0,) * (SMILE.ring_degree - 2)
    per_member[0] = (x,)
    tampered = replace(spend, class_bits=(tuple(tuple(bits) for bits in per_member),))

    previous = prover_module.BACKEND
    prover_module.set_backend("rust")
    try:
        assert prover_module.verify_tagged(PARAMETERS, tampered) is False, (
            "the Rust boundary accepted a non-constant class component"
        )
        # The honest spend still verifies through the same boundary: the check is not a blanket refusal.
        assert prover_module.verify_tagged(PARAMETERS, spend) is True
    finally:
        prover_module.set_backend(previous.value)


def test_the_two_verifiers_agree_that_value_is_bound_into_the_statement(rig):
    """P0-1b: the component is what binds, and both verifiers enforce it identically.

    The ring is never rewritten, so the cases are about the class components the verifier derives from
    the ledger. Each case is a different way of lying about them, and both implementations must refuse.
    """
    parameters = rig["parameters"]
    proof = rig["proof"]
    tag = rig["tag"]
    ring_keys = rig["ring_keys"]
    message = rig["message"]
    keys = rig["keys"]
    honest_bits = rig["class_bits"]

    def statement_for(bits):
        return S.Statement(
            matrix=parameters.extended,
            keys=tuple(key + tag + tuple(member) for key, member in zip(ring_keys, bits)),
            depth=P.DEPTH,
        )

    def python_accepts(bits):
        return RS.verify_tagged(
            parameters, ring_keys, tag, message, proof, class_bits=bits
        )

    # The honest statement: both verifiers accept.
    assert python_accepts(honest_bits) is True
    assert rust_verify_raw(keys, statement_for(honest_bits), proof.encode(), message) == "accepted"

    honest_index_ = honest_index(rig)

    # The spender's component flipped to 1: its own member becomes unopenable, so both refuse.
    stamped_out = list(honest_bits)
    stamped_out[honest_index_] = (rig["one"],)
    assert python_accepts(tuple(stamped_out)) is False
    assert (
        rust_verify_raw(keys, statement_for(tuple(stamped_out)), proof.encode(), message)
        == "invalid"
    )

    # A decoy's component flipped to 0: the statement the proof was made over has changed, so both
    # refuse. (The decoy still has no witness; this is the ring-digest binding catching the edit.)
    opened_decoy = list(honest_bits)
    decoy = next(index for index, bits in enumerate(honest_bits) if bits[0] != rig["zero"])
    opened_decoy[decoy] = (rig["zero"],)
    assert python_accepts(tuple(opened_decoy)) is False
    assert (
        rust_verify_raw(keys, statement_for(tuple(opened_decoy)), proof.encode(), message) == "invalid"
    )

    # The attacker's lie -- every member stamped 0 -- is a different statement from the one the chain
    # derives, so the honest proof does not verify against it either.
    assert python_accepts(rig["lying_bits"]) is False


def test_the_two_verifiers_agree_that_a_forged_input_value_is_refused(rig):
    """The soundness case at the verifier seam: a lie about the value is refused by both.

    `forged_spend` carries a GENUINE proof made over the attacker's own statement, in which every member
    is stamped 0 so their key looks openable at 1,000,000,000 atoms. Both verifiers derive the real
    components from the anchor ledger, get 1 for the spender, and refuse -- in the same reason class.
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

    bits = rig["class_bits"]
    reordered = tuple(reversed(statement_ring))
    # A key that is definitely NOT in the ring. Substituting one of the ring's own members is a no-op
    # now that P0-1b leaves the ring references untouched, and a no-op would assert nothing.
    outsider = tuple(ring.sample_uniform(random.Random(999_983), SMILE) for _ in range(4))
    assert outsider not in statement_ring, "the substitute must be outside the ring"
    substituted = (outsider,) + statement_ring[1:]
    other_tag = tuple(tuple((value + 1) % SMILE.modulus for value in poly) for poly in tag)
    reordered_bits = tuple(reversed(bits))
    cases = {
        "reordered ring": (reordered, tag, reordered_bits),
        "substituted decoy": (substituted, tag, bits),
        "different tag": (statement_ring, other_tag, bits),
    }
    for name, (subject, published_tag, subject_bits) in cases.items():
        python_result = RS.verify_tagged(
            parameters, subject, published_tag, message, proof, class_bits=subject_bits
        )
        statement = S.Statement(
            matrix=parameters.extended,
            keys=tuple(
                key + published_tag + tuple(member)
                for key, member in zip(subject, subject_bits)
            ),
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
    bits = rig["class_bits"]
    proof, tag = RS.sign_tagged(
        parameters, rig["secret"], rig["public"], rig["statement_ring"], message,
        random.Random(707), class_bits=bits,
    )
    assert proof.size_bytes == 23_296
    statement = S.Statement(
        matrix=parameters.extended,
        keys=tuple(key + tag + tuple(member) for key, member in zip(rig["statement_ring"], bits)),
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

