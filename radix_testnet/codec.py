"""Wire format for a testnet spend envelope.

`setmembership.Proof` has an `encode` but no decoder, so this module supplies one
and then wraps proof, outputs and ring indices into JSON.

Rings travel as *indices* into the node's ring pool, not as keys: a depth-2 ring is
1024 lattice public keys, about 2 MB, and no chain would put that in a block. The
verifier rebuilds the ring from its own pool. That is how Monero-style ring
references work and it keeps a spend envelope around 70 KB instead of 2 MB.
"""

from __future__ import annotations

import json

from radix_core.candidate_b.lattice import ring, setmembership as S
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters
from radix_core.candidate_b.lattice.spend import Output, Spend

ENVELOPE_VERSION = 1

#: Hard ceiling on a decoded proof, in bytes. The testnet proof is 21,760 bytes at the
#: declared shape; the cap leaves room for a larger ring while making it impossible for a
#: shape argument to turn into an unbounded allocation. Checked before any decode work.
MAX_PROOF_BYTES = S.MAX_PROOF_BYTES


class CodecError(ValueError):
    """A malformed envelope or proof."""


def encode_proof(proof: S.Proof) -> bytes:
    return proof.encode()


def _proof_shape_bytes(
    depth: int, rows: int, range_count: int, p: SmileParameters
) -> tuple[int, int]:
    """`(expected_bytes, width)` for a proof at this statement shape.

    Validates the shape itself, because these counts decide how much a decode will
    allocate. They come from consensus parameters today, but a decoder must not
    depend on its caller for its own memory safety.
    """
    if type(depth) is not int or depth < 2:
        raise CodecError("proof depth must be an integer of at least 2")
    if type(rows) is not int or rows < 1:
        raise CodecError("proof row count must be a positive integer")
    if type(range_count) is not int or range_count < 0:
        raise CodecError("proof range count must be a non-negative integer")
    try:
        width = S.masking_width(depth, p, rows)
    except S.SetMembershipError as error:
        raise CodecError(f"invalid proof shape: {error}") from None
    commitment_count = p.challenge_dim + rows + 2 * depth + 1 + range_count
    poly_bytes = p.full_element_bytes
    expected = (
        (commitment_count + 2) * poly_bytes
        + p.matrix_cols * p.ring_degree * 2
        + width * p.ring_degree * 2
        + 2 * p.ring_degree
    )
    if expected > MAX_PROOF_BYTES:
        raise CodecError(
            f"proof shape needs {expected} bytes, above the {MAX_PROOF_BYTES}-byte maximum"
        )
    return expected, width


def decode_proof(
    data: bytes, *, depth: int, rows: int, parameters: SmileParameters | None = None,
    range_count: int = 0,
) -> S.Proof:
    """Inverse of `Proof.encode`, given the shape the statement implies.

    Layout: commitment (kappa + rows + 2*depth + 1 + range polynomials), h, omega,
    response_prime (ell), response (W), then the two ternary challenges at one byte
    per coefficient.

    Strictness is the point of this function: proof bytes arrive from an untrusted
    peer, and the previous version checked only the total length, so (a) a
    non-canonical polynomial or a non-ternary challenge byte surfaced as a bare
    `ValueError` from a helper -- indistinguishable to a caller from an internal
    fault -- and (b) `decode_bounded` was trusted to police its own count. Everything
    here now raises `CodecError` and refuses before allocating.
    """
    p = SMILE if parameters is None else parameters
    if type(data) is not bytes:
        raise CodecError("proof encoding must be bytes")
    expected, width = _proof_shape_bytes(depth, rows, range_count, p)

    poly_bytes = p.full_element_bytes
    if len(data) != expected:
        raise CodecError(f"proof must be {expected} bytes for this statement, got {len(data)}")

    cursor = 0

    def take(count: int) -> tuple[tuple[int, ...], ...]:
        nonlocal cursor
        end = cursor + count * poly_bytes
        if end > len(data):
            raise CodecError("truncated proof")
        start = cursor
        cursor = end
        try:
            return tuple(
                ring.decode(
                    data[start + index * poly_bytes : start + (index + 1) * poly_bytes], p
                )
                for index in range(count)
            )
        except ValueError as error:
            raise CodecError(f"malformed proof polynomial: {error}") from None

    def take_bounded(count: int) -> tuple[tuple[int, ...], ...]:
        nonlocal cursor
        chunk = count * 2 * p.ring_degree
        end = cursor + chunk
        if end > len(data):
            raise CodecError("truncated proof")
        try:
            decoded = S.decode_bounded(data[cursor:end], count, p)
        except S.SetMembershipError as error:
            raise CodecError(f"malformed proof response: {error}") from None
        cursor = end
        return decoded

    def take_challenge() -> tuple[int, ...]:
        nonlocal cursor
        end = cursor + p.ring_degree
        if end > len(data):
            raise CodecError("truncated proof")
        raw = data[cursor:end]
        cursor = end
        # The encoder emits coefficients in {-1,0,1} as bytes {0,1,2}; the Rust port
        # rejects anything greater, so the Python reference must too or the two
        # implementations disagree about which byte strings are proofs.
        if any(value > 2 for value in raw):
            raise CodecError("challenge coefficient outside {-1,0,1}")
        return tuple(value - 1 for value in raw)

    commitment = take(p.challenge_dim + rows + 2 * depth + 1 + range_count)
    h = take(1)[0]
    omega = take(1)[0]
    response_prime = take_bounded(p.matrix_cols)
    response = take_bounded(width)
    challenge = take_challenge()
    challenge_prime = take_challenge()
    return S.Proof(
        commitment=commitment,
        h=h,
        omega=omega,
        challenge=challenge,
        challenge_prime=challenge_prime,
        response_prime=response_prime,
        response=response,
    )


def range_witness(amounts: list[int]) -> dict:
    """The digits and packed bits a range proof will need, as wire data.

    This is the data-model step before the proof change: a spend can now CARRY a range
    witness and the node validates its internal consistency, so the encoding, the packing
    and the checks are exercised on real traffic before the alpha slots exist. The witness
    is not yet proved -- it is checked in the clear -- and `docs/PAPER.md` lists that
    distinction under the limitations rather than here.
    """
    from radix_core.candidate_b.lattice import digits as D

    return {
        "digits": [list(D.encode_amount(amount, D.DIGITS)) for amount in amounts],
        "bits": [list(D.bits_of(amount, D.DIGITS)) for amount in amounts],
    }


def check_range_witness(payload: dict) -> None:
    """Refuse a range witness that does not agree with itself."""
    from radix_core.candidate_b.lattice import range as R

    witness = payload.get("range")
    if witness is None:
        return
    try:
        statement = {
            "bits": [tuple(bits) for bits in witness["bits"]],
            "digits": [tuple(digits_) for digits_ in witness["digits"]],
        }
    except (KeyError, TypeError) as error:
        raise CodecError(f"malformed range witness: {error}") from None
    if not R.verify_digits(statement):
        raise CodecError("the range witness does not hold")


def spend_to_dict(spend: Spend, indices: tuple[tuple[int, ...], ...]) -> dict:
    return {
        "v": ENVELOPE_VERSION,
        "anchor": spend.anchor.hex(),
        "input_values": list(spend.input_values),
        "ring_indices": [list(ring_) for ring_ in indices],
        "outputs": [{"key": [list(poly) for poly in note.key], "value": note.value} for note in spend.outputs],
        "fee": spend.fee,
        "signatures": [encode_proof(signature).hex() for signature in spend.signatures],
    }


def spend_from_dict(payload: dict, pool, *, depth: int, rows: int, p: SmileParameters = SMILE) -> tuple[Spend, tuple[tuple[int, ...], ...]]:
    """Rebuild a Spend, reconstructing each ring from the pool indices."""
    if payload.get("v") != ENVELOPE_VERSION:
        raise CodecError("unknown envelope version")
    # A range witness travels with the spend and must agree with itself before the rest
    # of the envelope is decoded, so a malformed one is rejected for the right reason.
    check_range_witness(payload)
    try:
        indices = tuple(tuple(int(index) for index in ring_) for ring_ in payload["ring_indices"])
        rings = tuple(tuple(pool[index] for index in ring_) for ring_ in indices)
        outputs = tuple(
            Output(key=tuple(tuple(int(value) for value in poly) for poly in note["key"]), value=int(note["value"]))
            for note in payload["outputs"]
        )
        signatures = tuple(
            decode_proof(bytes.fromhex(blob), depth=depth, rows=rows, parameters=p)
            for blob in payload["signatures"]
        )
        spend = Spend(
            anchor=bytes.fromhex(payload["anchor"]),
            input_values=tuple(int(value) for value in payload["input_values"]),
            rings=rings,
            outputs=outputs,
            fee=int(payload["fee"]),
            signatures=signatures,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise CodecError(str(error)) from None
    return spend, indices


def envelope_bytes(spend: Spend, indices: tuple[tuple[int, ...], ...]) -> bytes:
    return json.dumps(spend_to_dict(spend, indices), separators=(",", ":")).encode()
