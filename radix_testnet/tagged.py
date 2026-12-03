"""Tagged spends: a spend the node can reject on the second attempt.

A ring signature deliberately hides *which* key it opens, so a plain UTXO set
cannot tell a first spend from a second one -- that is the anonymity working as
designed. The linkable tag is what restores double-spend detection, and the
same-witness extension from `ring_signature.sign_tagged` is the sound version of
it, so that is what the testnet uses. `k' = 1 (the shipped TAG_ROWS; C2 priced k'=1, see params.py)` per `REVIEW-FINDINGS.md`.

`radix_core.candidate_b.lattice.spend.build_spend` predates the extension and calls
the untagged signer, so this module supplies the tagged equivalent rather than
changing radix_core.

Value binding (PLAN P0-1)
-------------------------
A spend carries one declared ``input_value`` per input, and a ring signature hides which
member is real, so the verifier cannot read a note's value off the member it opens. This
module therefore keeps **two** ring tuples per spend:

* ``rings`` -- the ring members the transaction references, in the order the proof binds
  them. These are the keys in the ring pool; ``chain.spend_to_wire`` names them by key
  hash and the wire never carries anything else.
* ``proof_rings`` -- the *value-adjusted* keys the signatures actually verify against
  (``radix_core.candidate_b.lattice.value_binding``). They are derived from ``rings``,
  ``input_values`` and the anchor-state ledger: a member that holds a note of the
  declared value is unchanged, a member that does not is shifted by ``-g*V``. Only a
  member holding the value keeps an openable key, so the declared value is bound to the
  note by the proof.

``proof_rings`` is derived state, never wire data: the chain recomputes it from the
ledger before verifying (``Chain._check_spend``), and only a direct verifier that was
handed a locally built spend falls back to the rings the builder recorded. A spend that
never went through the ledger therefore carries ``proof_rings=None`` and verifies
against ``rings`` unchanged -- the pre-P0-1 statement -- which is exactly why the chain
must never rely on it.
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

    def __post_init__(self) -> None:
        count = len(self.input_values)
        if not (len(self.rings) == len(self.signatures) == len(self.tags) == count):
            raise SpendError("one ring, signature, tag and value per input are required")
        if not count:
            raise SpendError("a spend needs at least one input")
        if len(self.anchor) != 32:
            raise SpendError("anchor must be 32 bytes")
        if self.proof_rings is not None:
            if len(self.proof_rings) != count:
                raise SpendError("one proof ring per input is required")
            for statement_ring, referenced_ring in zip(self.proof_rings, self.rings):
                if len(statement_ring) != len(referenced_ring):
                    raise SpendError("a proof ring must have one key per referenced member")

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


def _sign(parameters, secret, public, ring_keys, message, rng):
    """Sign one input, through whichever backend is selected.

    The Rust path cannot be a drop-in replacement for `RS.sign_tagged` at the call
    site because it returns the same pair from a subprocess; keeping the choice here
    means `build_tagged_spend` reads the same either way.

    `public` and `ring_keys` are the *value-adjusted* statement the proof must satisfy,
    not the raw pool keys, when value binding is active.
    """
    from . import prover

    if prover.BACKEND is prover.ProverBackend.RUST:
        from . import rust_backend

        return rust_backend.prove_tagged(parameters, secret, public, ring_keys, message)

    return RS.sign_tagged(parameters, secret, public, ring_keys, message, rng)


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
    value-adjusted rings (PLAN P0-1), so the declared input values are bound to real
    notes and the proof cannot be produced for a value a ring member does not hold --
    the prover refuses before computing a proof ("the secret does not open the claimed
    ring member"). When it is omitted the rings are proved as given; the chain will still
    derive its own adjusted statement and reject the result, so the omission fails
    closed on-chain and is only appropriate for unit tests with synthetic rings.
    """
    if not (len(secrets) == len(publics) == len(rings) == len(input_values)):
        raise SpendError("one secret, ring and value per input are required")
    if len(anchor) != 32:
        raise SpendError("anchor must be 32 bytes")

    rings = tuple(tuple(ring_keys) for ring_keys in rings)
    if note_values is None:
        statement_rings = rings
        statement_publics = tuple(publics)
    else:
        statement_rings = VB.adjust_rings(rings, input_values, note_values, params)
        statement_publics = []
        for public, ring_keys, statement_ring in zip(publics, rings, statement_rings):
            try:
                index = ring_keys.index(public)
            except ValueError:
                raise SpendError("the public key is not in the ring") from None
            statement_publics.append(statement_ring[index])
        statement_publics = tuple(statement_publics)

    message = SP._message(anchor, input_values, outputs, fee, params)
    signed = tuple(
        _sign(parameters, secret, public, tuple(ring_keys), message, rng)
        for secret, public, ring_keys in zip(secrets, statement_publics, statement_rings)
    )
    return TaggedSpend(
        anchor=anchor,
        input_values=input_values,
        rings=rings,
        outputs=outputs,
        fee=fee,
        signatures=tuple(proof for proof, _tag in signed),
        tags=tuple(tag for _proof, tag in signed),
        proof_rings=None if note_values is None else tuple(statement_rings),
    )


def value_bound(spend: TaggedSpend, note_values) -> TaggedSpend:
    """The spend as the *chain* must verify it: rings replaced by the adjusted statement.

    This is the one place the value classes are applied for consensus, and it is
    deliberately a function of the spend and the ledger only: a spend's own
    ``proof_rings`` are ignored, so a peer cannot choose the statement its signature is
    checked against.
    """
    return dataclasses.replace(
        spend,
        rings=VB.adjust_rings(spend.rings, spend.input_values, note_values),
        proof_rings=None,
    )


def verify_tagged_spend(
    parameters: RS.Parameters, spend: TaggedSpend, params: SmileParameters | None = None
) -> bool:
    """Check the ring signature(s) against the value-adjusted statement.

    Uses ``spend.proof_rings`` when the builder recorded them (a locally built spend) and
    the referenced rings otherwise. ``Chain._check_spend`` never reaches the fallback: it
    replaces both with the adjusted statement it derives from the ledger.
    """
    try:
        if not spend.balanced:
            return False
        message = spend.message(params)
        rings = spend.statement_rings()
        return all(
            RS.verify_tagged(parameters, tuple(ring_keys), tag, message, signature, params)
            for ring_keys, tag, signature in zip(rings, spend.tags, spend.signatures)
        )
    except (TypeError, ValueError):
        return False
