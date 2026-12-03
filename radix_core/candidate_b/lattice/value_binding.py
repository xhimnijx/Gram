"""Binding a note's value into the statement a spend proof verifies (PLAN P0-1).

The defect this module exists to close
--------------------------------------
A spend carries one declared ``input_value`` per input. Nothing used to connect that
declared number to the note the ring signature actually opens: the balance check is
``sum(input_values) == sum(outputs) + fee``, so a spender could declare 1,000,000,000
atoms against a 4,000-atom note, sign the lie (the message binds ``input_values``), and
the arithmetic balanced. PLAN.md P0-1.

The mechanism, in one paragraph
-------------------------------
A ring signature proves "one of these public keys is mine" without saying which. So the
verifier cannot ask the real member what it is worth. What it *can* do is change the
question: for an input declaring value ``V``, the verifier derives a **value-adjusted
ring** whose ``j``-th key is

    K_j = P_j                      if the ledger records a note of value V under P_j
    K_j = P_j - g * V              otherwise

and verifies the proof against ``(K_1, .., K_n)``. If some ``K_j`` opens, the prover knows
a secret ``s`` with ``A s = K_j``. In the first case ``s`` opens the ring key ``P_j`` --
a real note of exactly the declared value, so the declared value is genuine. In the
second case ``s`` is a short solution of ``A s = P_j - g*V``; the owner of ``P_j`` knows a
short ``p`` with ``A p = P_j``, so ``s - p`` is a short solution of ``A x = -g*V`` --
an inhomogeneous module-SIS instance that is believed hard and that the honest spender
cannot produce. Thus a ring member only opens for a value it actually holds, and the
declared input value is bound to the note by the proof rather than re-read from the
message.

``g`` is the public value shift: ``matrix_rows`` polynomials derived from a
nothing-up-my-sleeve SHAKE-256 stream (no trapdoor, no setup). ``g * V`` is scalar
multiplication of each polynomial by the constant ``V``. The shift is public, identical
in every node, and part of consensus (``docs/CONSENSUS-SPEC.md`` section 8.2), so a
second implementation derives the same adjusted ring.

What this is not
----------------
- It does not hide the amount. Values stay public on the wire; the commitment here is
  the binding of value to the note identity and to the proof, which is what makes
  balance sound. Confidential amounts (amount commitments, range proofs, a balance
  relation proven inside the proof) are C-1/P0-1's larger half and are not implemented;
  see ``docs/VALUE-BINDING.md``.
- It is not a range proof. The ledger's integer bounds (``chain.MAX_ATOM``) are what
  keep the shift from wrapping modulo ``q``; they are checked as consensus rules.
- It says nothing about *which* ring member is real. That is the ring signature's job and
  it is unchanged: the adjusted keys still hide the index.

Security statement, stated as an assumption rather than a claim
---------------------------------------------------------------
If the ring signature is knowledge-sound for ``exists short s, j: A_ext s = key_j`` (the
existing SMILE assumption) then a verifying value-bound spend proves knowledge of a
short ``s`` and an index ``j`` with ``A_ext s = (K_j, T)`` for the tag ``T``. If
``has_note_value(P_j, V)`` then ``s`` opens a real note of value ``V``. Otherwise the
prover has solved the inhomogeneous module-SIS problem ``A x = -g*V`` with
``A' x = 0``; the reduction is ``x = s - p`` where ``p`` is the key's secret, so the
assumption is exactly that no such short ``x`` is findable. This is a **new assumption on
top of the ring signature's**, written down in ``docs/VALUE-BINDING.md`` and not
independently reviewed.

Research component: no security claim without independent review.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache

from . import ring
from .params import SMILE, SmileParameters
from .ring import Poly

#: Domain separation. The shift vector is the only public constant this module adds, and
#: changing it changes the adjusted rings for every spend -- a consensus change.
VALUE_SHIFT_TAG = b"radix/b/value-shift/v1"

#: The largest value a note may hold or an input may declare, in atoms. Deliberately
#: below ``q/2``: with declared values and note values in ``[0, MAX_ATOM]`` the integer
#: equality "this key holds a note worth V" can never be confused with ``V + q`` in the
#: field, and the supply cap (about 2^29.1) is far below it. Enforced by the chain.
MAX_ATOM = SMILE.modulus // 2


class ValueBindingError(ValueError):
    """A key, a value class, or an adjusted ring is malformed."""


def _p(parameters: SmileParameters | None = None) -> SmileParameters:
    return SMILE if parameters is None else parameters


@lru_cache(maxsize=8)
def _shift_cached(modulus: int, degree: int, rows: int) -> tuple[Poly, ...]:
    material = (
        VALUE_SHIFT_TAG
        + int(modulus).to_bytes(8, "little")
        + int(degree).to_bytes(4, "little")
        + int(rows).to_bytes(4, "little")
    )
    raw = hashlib.shake_256(material).digest(rows * degree * 4)
    return tuple(
        tuple(
            int.from_bytes(raw[4 * (row * degree + column) : 4 * (row * degree + column + 1)], "little")
            % modulus
            for column in range(degree)
        )
        for row in range(rows)
    )


def shift(parameters: SmileParameters | None = None) -> tuple[Poly, ...]:
    """The public value shift ``g``: one polynomial per row of ``A``.

    Derived from ``SHAKE256(VALUE_SHIFT_TAG || u64le(q) || u32le(d) || u32le(k))`` read as
    little-endian 32-bit words reduced modulo ``q``. Nothing-up-my-sleeve: no party knows a
    trapdoor, which is what makes ``A x = g*V`` an ordinary SIS inversion instance rather
    than one with a known solution.
    """
    p = _p(parameters)
    return _shift_cached(p.modulus, p.ring_degree, p.matrix_rows)


def adjusted(key: tuple[Poly, ...], delta: int, parameters: SmileParameters | None = None) -> tuple[Poly, ...]:
    """``key + delta * g``, coefficient by coefficient.

    ``delta`` is a signed integer number of atoms and is reduced modulo ``q``; callers only
    reach here for ``delta = -V`` with ``0 < V < q`` (see ``adjust_ring``), so the shift is
    never the zero map.
    """
    p = _p(parameters)
    if type(delta) is not int:
        raise ValueBindingError("the value shift must be an integer")
    g = shift(p)
    if len(key) != len(g):
        raise ValueBindingError(
            f"a ring key has {len(key)} components but the shift has {len(g)}"
        )
    scalar = delta % p.modulus
    if scalar == 0:
        return tuple(key)
    return tuple(ring.add(poly, ring.scalar(scalar, base, p), p) for poly, base in zip(key, g))


def holds(key: tuple[Poly, ...], value: int, note_values) -> bool:
    """Whether the ledger records a note of `value` under `key` (the value class test).

    ``note_values`` maps a key to the set of values of the notes ever paid to it. A key
    can only ever be spent once (the tag is per key), so if it has a note of this value at
    the anchor state it is a note the spender legitimately holds.
    """
    if type(value) is not int:
        raise ValueBindingError("a declared input value must be an integer")
    if note_values is None:
        raise ValueBindingError("a value class lookup is required")
    return value in note_values.get(key, ())


def adjust_ring(ring_keys, value: int, note_values, parameters: SmileParameters | None = None):
    """The adjusted ring for an input declaring ``value``.

    Public and deterministic: the prover and every verifier derive the same sequence from
    the same ring and the same anchor-state value classes. Members that do hold the value
    are unchanged; members that do not are shifted by ``-g*value``. The shift is what
    makes the declared value part of what the proof opens, because only a key that
    actually holds ``value`` keeps its unshifted preimage.
    """
    if note_values is None:
        raise ValueBindingError(
            "a value class lookup is required: verify against the ledger, never against a "
            "caller-supplied claim"
        )
    return tuple(
        key if holds(key, value, note_values) else adjusted(key, -value, parameters)
        for key in ring_keys
    )


def adjust_rings(rings, input_values, note_values, parameters: SmileParameters | None = None):
    """``adjust_ring`` per input, in input order."""
    rings = tuple(rings)
    input_values = tuple(input_values)
    if len(rings) != len(input_values):
        raise ValueBindingError(
            f"{len(rings)} rings and {len(input_values)} input values: one value per input"
        )
    return tuple(
        adjust_ring(ring_keys, value, note_values, parameters)
        for ring_keys, value in zip(rings, input_values)
    )


def value_classes(notes) -> dict:
    """Build the ``key -> {values}`` lookup from an iterable of (key, value) pairs.

    A function rather than a method so the chain, the checkpoint and the wallet all derive
    the same map from the same notes; the map is derived state, never persisted.
    """
    classes: dict = {}
    for key, value in notes:
        if type(value) is not int:
            raise ValueBindingError("a note value must be an integer")
        classes.setdefault(key, set()).add(value)
    return classes


# ---------------------------------------------------------------------------------------------
# P0-1b: the value-class filter. This is the construction consensus uses.
#
# The shift above is RETIRED. It was broken: an adversary plants P = A s + g V in the ring pool
# and the verifier's own derivation hands them A s back (docs/VALUE-BINDING-REVIEW.md). It is
# kept below only as the historical record, and nothing in the consensus path calls it.
#
# P0-1b needs no shift and adds no new assumption. The proved matrix gains one identically zero
# row, and each ring member carries a component on that row: zero if the anchor ledger records a
# note of the declared value under it, one otherwise. The zero row makes `0 = c* * b_iota` for the
# extracted challenge difference c*, and because b_iota is a CONSTANT 0 or 1, b_iota = 1 forces
# c* = 0 -- which the extractor excludes. So the filter is exact GIVEN SMILE's extraction theorem,
# which the scheme already assumes: no new assumption, but not assumption-free. Components must be
# constants; `ring_signature._members` refuses anything else.
# ---------------------------------------------------------------------------------------------


def _params(parameters: SmileParameters | None) -> SmileParameters:
    from .params import SMILE

    return SMILE if parameters is None else parameters


def _zero(p: SmileParameters) -> Poly:
    return (0,) * p.ring_degree


def _one(p: SmileParameters) -> Poly:
    return (1,) + (0,) * (p.ring_degree - 1)


def class_component(key: tuple[Poly, ...], value: int, note_values, parameters: SmileParameters | None = None) -> Poly:
    """The member's single class component: ``0`` when the ledger holds ``value`` at ``key``, else ``1``.

    ``0`` is in the image of a zero row; ``1`` is not, and no witness can make it so.
    """
    p = _params(parameters)
    if type(value) is not int:
        raise ValueBindingError("a declared input value must be an integer")
    return _zero(p) if holds(key, value, note_values) else _one(p)


def class_components(
    ring_keys, value: int, note_values, parameters: SmileParameters | None = None
) -> tuple[tuple[Poly, ...], ...]:
    """One class component per ring member, in ring order (a 1-tuple: one class row)."""
    if note_values is None:
        raise ValueBindingError(
            "a value class lookup is required: derive the statement from the ledger, never "
            "from a caller-supplied claim"
        )
    if type(value) is not int:
        raise ValueBindingError("a declared input value must be an integer")
    return tuple((class_component(key, value, note_values, parameters),) for key in ring_keys)


def neutral_components(ring_keys, parameters: SmileParameters | None = None):
    """All-zero class components: the statement as if every member held the declared value.

    For tests and offline builds only. The chain never uses this -- it derives the components from
    its anchor state -- so a proof made over the neutral statement is rejected on-chain unless the
    spender's key really does hold the declared value (in which case the two statements agree on the
    member that matters).
    """
    p = _params(parameters)
    return tuple((_zero(p),) for _ in ring_keys)


def neutral_rings(rings, parameters: SmileParameters | None = None):
    """``neutral_components`` per input, in input order."""
    return tuple(neutral_components(ring_keys, parameters) for ring_keys in rings)


def class_rings(rings, input_values, note_values, parameters: SmileParameters | None = None):
    """``class_components`` per input, in input order."""
    rings = tuple(rings)
    input_values = tuple(input_values)
    if len(rings) != len(input_values):
        raise ValueBindingError(
            f"{len(rings)} rings and {len(input_values)} input values: one value per input"
        )
    return tuple(
        class_components(ring_keys, value, note_values, parameters)
        for ring_keys, value in zip(rings, input_values)
    )
