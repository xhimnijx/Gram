"""Tagged spends: a spend the node can reject on the second attempt.

A ring signature deliberately hides *which* key it opens, so a plain UTXO set
cannot tell a first spend from a second one -- that is the anonymity working as
designed. The linkable tag is what restores double-spend detection, and the
same-witness extension from `ring_signature.sign_tagged` is the sound version of
it, so that is what the testnet uses. `k' = 1 (the shipped TAG_ROWS; C2 priced k'=1, see params.py)` per `REVIEW-FINDINGS.md`.

`radix_core.candidate_b.lattice.spend.build_spend` predates the extension and calls
the untagged signer, so this module supplies the tagged equivalent rather than
changing radix_core.

Value binding (PLAN P0-1b)
--------------------------
A spend carries one declared ``input_value`` per input, and a ring signature hides which
member is real, so the verifier cannot read a note's value off the member it opens. The
shipped construction is the **class row**: the proved matrix is ``[A; A'; 0]`` and every
ring member carries a *constant* class component on the zero row -- ``0`` if the anchor
ledger records a note of the declared value under that member, ``1`` otherwise. Only a
member stamped ``0`` is openable, which binds the declared value to a note the ledger
actually records; the argument is in ``docs/SOUNDNESS-PROOFS.md``.

* ``rings`` -- the ring members the transaction references, in the order the proof binds
  them. These are the keys in the ring pool; ``chain.spend_to_wire`` names them by key
  hash and the wire never carries anything else.
* ``class_bits`` -- the per-member class components, computed by ``value_bound`` from the
  anchor snapshot for consensus; a spend's own copy is discarded and recomputed.
* ``proof_rings`` -- an optional statement override for a direct verifier (derived state,
  never wire data). The chain always clears it before verifying, so a peer cannot choose
  the statement its signature is checked against.

The retired public-shift construction that this module used to describe is kept as a
superseded record in ``docs/VALUE-BINDING.md``; the shipped rule is the class row above.
A direct verifier handed a locally built spend falls back to the rings the builder
recorded when ``proof_rings`` is set; a spend that never went through the ledger carries
``proof_rings=None`` and is checked against ``rings`` -- which is exactly why the chain
always re-derives the statement and never relies on that fallback.
"""

from __future__ import annotations

import dataclasses
import random
from dataclasses import dataclass

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters
from radix_core.candidate_b.lattice.spend import Output

Poly = tuple[int, ...]


class SpendError(ValueError):
    """A malformed or unbalanced spend."""


@dataclass(frozen=True)
class TaggedSpend:
    """Inputs (rings, signatures, tags, values), outputs, fee and anchor.

    ``rings`` are the ring references (pool keys); ``proof_rings``, when present, are the
    value-adjusted keys the signatures bind (PLAN P0-1). See the module docstring.
    """

    anchor: bytes
    input_values: tuple[int, ...]
    rings: tuple[tuple[Poly, ...], ...]
    outputs: tuple[Output, ...]
    fee: int
    signatures: tuple[S.Proof, ...]
    tags: tuple[tuple[Poly, ...], ...]
    proof_rings: tuple[tuple[Poly, ...], ...] | None = None
    #: Per input, per ring member, the class component(s) on the proved matrix's zero rows.
    #: ``((P0,...,Pn), (b0,...,bn))`` -- one polynomial per member per zero row, ``0`` when the
    #: anchor ledger records a note of the declared value under that member, ``1`` otherwise.
    #: Derived state: never serialized, always recomputed from the ledger by `value_bound`.
    class_bits: tuple[tuple[tuple[Poly, ...], ...], ...] | None = None

    def __post_init__(self) -> None:
        count = len(self.input_values)
        if not (len(self.rings) == len(self.signatures) == len(self.tags) == count):
            raise SpendError("one ring, signature, tag and value per input are required")
        if not count:
            raise SpendError("a spend needs at least one input")
        if len(self.anchor) != 32:
            raise SpendError("anchor must be 32 bytes")
        # A duck-typed object can return one value during verification and a different one
        # when the payload is serialized, so the spend a node verified would not be the
        # spend it submitted (2026-12-04 audit, F7). Require the real note type.
        if not all(isinstance(note, Output) for note in self.outputs):
            raise SpendError(
                "outputs must be Output notes; an object that only looks like one can differ "
                "between verification and serialization"
            )
        if self.proof_rings is not None:
            if len(self.proof_rings) != count:
                raise SpendError("one proof ring per input is required")
            for statement_ring, referenced_ring in zip(self.proof_rings, self.rings):
                if len(statement_ring) != len(referenced_ring):
                    raise SpendError("a proof ring must have one key per referenced member")
        if self.class_bits is not None:
            if len(self.class_bits) != count:
                raise SpendError("one class ring per input is required")
            for bits, referenced_ring in zip(self.class_bits, self.rings):
                if len(bits) != len(referenced_ring):
                    raise SpendError("a class ring must have one component per referenced member")

    def message(self, p: SmileParameters | None = None) -> bytes:
        return SP._message(self.anchor, self.input_values, self.outputs, self.fee, p)

    def tag_bytes(self, p: SmileParameters | None = None) -> tuple[bytes, ...]:
        """Each tag as bytes: k' polynomials, the double-spend key."""
        sm = SMILE if p is None else p
        return tuple(b"".join(ring.encode(poly, sm) for poly in tag) for tag in self.tags)

    def statement_rings(self) -> tuple[tuple[Poly, ...], ...]:
        """The rings the signatures are checked against: adjusted if the builder recorded them."""
        return self.rings if self.proof_rings is None else self.proof_rings

    @property
    def total_in(self) -> int:
        return sum(self.input_values)

    @property
    def total_out(self) -> int:
        return sum(note.value for note in self.outputs) + self.fee

    @property
    def balanced(self) -> bool:
        return self.total_in == self.total_out


def _sign(parameters, secret, public, ring_keys, message, rng, class_bits=None):
    """Sign one input, through whichever backend is selected.

    The Rust path cannot be a drop-in replacement for `RS.sign_tagged` at the call
    site because it returns the same pair from a subprocess; keeping the choice here
    means `build_tagged_spend` reads the same either way.

    `public` and `ring_keys` are the ring members the proof must satisfy, and
    `class_bits` are their class components on the proved matrix's zero rows (P0-1b).
    """
    from . import prover

    if prover.BACKEND is prover.ProverBackend.RUST:
        from . import rust_backend

        return rust_backend.prove_tagged(
            parameters, secret, public, ring_keys, message, class_bits=class_bits
        )

    return RS.sign_tagged(
        parameters, secret, public, ring_keys, message, rng, class_bits=class_bits
    )


def build_tagged_spend(
    parameters: RS.Parameters,
    secrets: tuple[tuple[Poly, ...], ...],
    publics: tuple[tuple[Poly, ...], ...],
    rings: tuple[tuple[tuple[Poly, ...], ...], ...],
    input_values: tuple[int, ...],
    outputs: tuple[Output, ...],
    fee: int,
    anchor: bytes,
    rng: random.Random,
    params: SmileParameters | None = None,
    note_values=None,
) -> TaggedSpend:
    """Sign one tagged spend: one signature and one tag per input.

    Slow by construction -- a depth-2 proof is ~1-2 minutes in CPython -- which is
    why the node and the tests take a `verify` hook rather than always paying it.

    `note_values` is the ledger's ``key -> {note values}`` map at the anchor
    (``Chain.note_values()``). When it is supplied the proof is built over the
    **value-class statement** (PLAN P0-1b): every ring member carries a component on the proved
    matrix's zero row -- ``0`` if the anchor ledger records a note of the declared value under
    it, ``1`` otherwise -- so only members holding the declared value are openable, and the
    prover refuses before computing a proof if its own note does not hold the value it is
    declaring ("this note does not hold the value this spend declares"). When it is omitted the
    rings are proved over the **neutral** statement (every class component 0); the chain still
    derives its own components from the ledger and rejects any disagreement, so the omission fails
    closed on-chain and is only appropriate for unit tests with synthetic rings.
    """
    if not (len(secrets) == len(publics) == len(rings) == len(input_values)):
        raise SpendError("one secret, ring and value per input are required")
    if len(anchor) != 32:
        raise SpendError("anchor must be 32 bytes")

    rings = tuple(tuple(ring_keys) for ring_keys in rings)
    if note_values is None:
        # No ledger: prove the neutral statement (every component 0). The chain derives its own and
        # will reject a mismatch, so this is the same test-only escape hatch it always was.
        class_bits = (
            VB.neutral_rings(rings, params) if parameters.class_rows else None
        )
    else:
        class_bits = VB.class_rings(rings, input_values, note_values, params)
        for public, ring_keys, bits, value in zip(publics, rings, class_bits, input_values):
            try:
                own = ring_keys.index(public)
            except ValueError:
                raise SpendError("the public key is not in the ring") from None
            if not VB.holds(public, value, note_values):
                raise SpendError(
                    "this note does not hold the value this spend declares: the anchor ledger "
                    "records no note of that value under the key being spent"
                )

    message = SP._message(anchor, input_values, outputs, fee, params)
    signed = tuple(
        _sign(parameters, secret, public, tuple(ring_keys), message, rng, bits)
        for secret, public, ring_keys, bits in zip(secrets, publics, rings, class_bits or (None,) * len(rings))
    )
    return TaggedSpend(
        anchor=anchor,
        input_values=input_values,
        rings=rings,
        outputs=outputs,
        fee=fee,
        signatures=tuple(proof for proof, _tag in signed),
        tags=tuple(tag for _proof, tag in signed),
        proof_rings=None,
        class_bits=class_bits,
    )


def value_bound(spend: TaggedSpend, note_values, params: SmileParameters | None = None) -> TaggedSpend:
    """The spend as the *chain* must verify it: the class components re-derived from the ledger.

    This is the one place the value classes are applied for consensus, and it is
    deliberately a function of the spend and the ledger only: a spend's own ``class_bits`` are
    discarded and recomputed, so a peer cannot choose the statement its signature is checked
    against.
    """
    return dataclasses.replace(
        spend,
        class_bits=VB.class_rings(spend.rings, spend.input_values, note_values, params),
        proof_rings=None,
    )


def verify_tagged_spend(
    parameters: RS.Parameters, spend: TaggedSpend, params: SmileParameters | None = None
) -> bool:
    """Check the ring signature(s) against the value-class statement.

    Uses ``spend.class_bits`` when the builder recorded them (a locally built spend) and
    derives nothing otherwise: ``Chain._check_spend`` always calls `value_bound` first, so the
    components it verifies against are the ones the ledger produced.
    """
    try:
        if not spend.balanced:
            return False
        message = spend.message(params)
        rings = spend.statement_rings()
        bits = spend.class_bits
        if parameters.class_rows:
            if bits is None:
                # A consensus verifier must never fall back to a caller-supplied statement.
                return False
        else:
            bits = None
        return all(
            RS.verify_tagged(parameters, tuple(ring_keys), tag, message, signature, params, bits_i)
            for ring_keys, tag, signature, bits_i in zip(
                rings, spend.tags, spend.signatures, bits or (None,) * len(rings)
            )
        )
    except (TypeError, ValueError):
        return False
