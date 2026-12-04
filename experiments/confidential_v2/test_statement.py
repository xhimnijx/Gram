#!/usr/bin/env python3
"""Tests for the toy Confidential V2 statement object (``statement.py``).

Run from the repository root::

    python -m pytest -q experiments/confidential_v2/test_statement.py -o addopts=""

These tests are toy arithmetic checks, not a proof, a security test or a measurement.
They assert that:

* an honest toy 2-in/2-out statement is accepted by every acceptance predicate;
* the named negatives (ring, tag, coin head, coin binding, balance, range, no-wrap,
  canonical input amount) are each refused, with distinct stable error codes;
* an **off-slot** input or output amount is refused by the canonical amount relations --
  E8/E9 ``(1-e)*A_in = 0`` and E7 ``A_out = sum_i 2^i * e * b_i`` (amount weight 1,
  ``e``-weighted digits) -- even when no statement-level encoding rule exists to catch it.
  This is the executable counterpart of review finding A3;
* the round-2 finding C1 mutant is refused: a **binary off-slot digit** construction whose
  plain-digit residual ``A_out - sum_i 2^i b_i`` is exactly zero is refused by the
  ``e``-weighted E7, while honest outputs still pass (positive control), at no extra
  relation cost;
* the amount layer has 9 relation challenges after canonicalisation (7 before), and the
  toy executes the range, balance and E8/E9 relations (the four anchor zero-sum relations
  are counted but not modelled; the exact anchor equations are checked instead, A11
  assumed);
* the round-2 review P1 pad zero-component consensus check is exercised: an honest
  statement and a fresh random pad are accepted; the canonical ``rho_tilde = rho_iota``
  statement (``named_input``) is refused with the distinct code
  ``zero-member-component``; the rule is index-blind (a zero component forced onto a decoy
  position is refused the same way, and the predicate ignores the witness's claimed index);
  and it is blind to zero, constant, affine-with-public-delta and reused pads, which is what
  remains the wallet rule (``docs/CONFIDENTIAL-V2-PAD-RULE.md`` §3-§5);
* a unit c* scaling of the extracted witness still accepts (the relaxed-extraction shape
  of ``docs/SOUNDNESS-PROOFS.md`` L1; the extraction itself is assumed A3/A11, only the
  relaxation algebra is exercised), and the simulated extraction recovers the note;
* the named-input (Alt-B) variant is refused by the consensus zero-component check, and the
  retained ``check_one_of_ring`` policy predicate still classifies it as an anonymity leak
  (``ANONYMITY``), with the algebra otherwise valid;
* the toy dimensions agree with the design's counts as transcribed in
  ``statement_sketch.py``.

No optional dependency is used beyond pytest itself.
"""

from __future__ import annotations

import dataclasses
import random
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import statement as v2  # noqa: E402  (path set above so this works from the repo root)
import statement_sketch as sketch  # noqa: E402

PARAMS = v2.V2Params.toy()
RING = PARAMS.ring()
MATRICES = v2.toy_matrices(PARAMS)


# --------------------------------------------------------------------------------------
# Fixtures and mutation helpers.
# --------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def honest():
    """An honest toy 2-in/2-out statement and its witness-side proof data."""
    return v2.prove_toy(PARAMS, seed=20261204)


def _failure(statement: v2.V2Statement, proof: v2.V2ToyProof) -> v2.V2Error:
    verdict = v2.verify_toy(statement, proof)
    assert not verdict.ok, "expected the toy verifier to refuse this statement"
    assert verdict.failure is not None
    return verdict.failure.code


def _replace_input(proof: v2.V2ToyProof, input_index: int,
                   **changes) -> v2.V2ToyProof:
    inputs = list(proof.inputs)
    inputs[input_index] = dataclasses.replace(inputs[input_index], **changes)
    return dataclasses.replace(proof, inputs=tuple(inputs))


def _replace_member(statement: v2.V2Statement, input_index: int, member_index: int,
                    note: v2.Note) -> v2.V2Statement:
    rings = list(statement.rings)
    members = list(rings[input_index])
    members[member_index] = note
    rings[input_index] = tuple(members)
    return dataclasses.replace(statement, rings=tuple(rings))


def _with_input_pad(statement: v2.V2Statement, proof: v2.V2ToyProof,
                    input_index: int, pad_opening: v2.RingVec
                    ) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """Rebuild one input's pad, anchors and relation witness consistently.

    The ledger note is untouched; ``T_0 = B_c*pad``, ``t' = <b_c,pad> + A`` and
    ``rho_w = rho_iota - pad`` are re-derived exactly as an honest prover would, so the
    24-row relation and the exact anchor equations stay satisfied.  This isolates a pad
    choice from the rest of the algebra (the toy witnesses are visible; A3/A11 assumed).
    """
    witness = proof.inputs[input_index]
    inputs = list(proof.inputs)
    inputs[input_index] = dataclasses.replace(
        witness,
        pad_opening=pad_opening,
        relation_opening=RING.vec_sub(witness.note_opening, pad_opening),
    )
    head_anchors = list(proof.head_anchors)
    amount_anchors = list(proof.amount_anchors)
    pad_openings = list(proof.pad_openings)
    head_anchors[input_index] = RING.mat_vec(MATRICES.B_c, pad_opening)
    amount_anchors[input_index] = RING.add(
        RING.dot(MATRICES.b_c[0], pad_opening),
        proof.amount_messages[input_index],
    )
    pad_openings[input_index] = pad_opening
    return statement, dataclasses.replace(
        proof,
        head_anchors=tuple(head_anchors),
        amount_anchors=tuple(amount_anchors),
        pad_openings=tuple(pad_openings),
        inputs=tuple(inputs),
    )


def _ring_negative(statement: v2.V2Statement,
                   proof: v2.V2ToyProof) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """The opened member's public key is altered: the forged membership row fails."""
    index = proof.inputs[0].index
    note = statement.rings[0][index]
    key = list(note.key)
    key[0] = RING.add(key[0], RING.one)
    forged = dataclasses.replace(note, key=tuple(key))
    return _replace_member(statement, 0, index, forged), proof


def _tag_negative(statement: v2.V2Statement,
                  proof: v2.V2ToyProof) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """The public tag row is altered: the same-witness tag equation fails."""
    tag = list(statement.tags[0])
    tag[0] = RING.add(tag[0], RING.one)
    altered = dataclasses.replace(statement, tags=(tuple(tag),) + statement.tags[1:])
    return altered, proof


def _coin_head_negative(statement: v2.V2Statement,
                        proof: v2.V2ToyProof) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """The ledger coin head t_0 of the opened member is altered (E3 fails)."""
    index = proof.inputs[0].index
    note = statement.rings[0][index]
    coin_head = list(note.coin.t_0)
    coin_head[0] = RING.add(coin_head[0], RING.one)
    coin = dataclasses.replace(note.coin, t_0=tuple(coin_head))
    return _replace_member(statement, 0, index,
                           dataclasses.replace(note, coin=coin)), proof


def _binding_negative(statement: v2.V2Statement,
                      proof: v2.V2ToyProof) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """Claim input amount v+1 while keeping the exact anchor equation: the b_c row fails."""
    amount = RING.add(proof.amount_messages[0], RING.idempotent(0))
    anchor = RING.add(RING.dot(MATRICES.b_c[0], proof.pad_openings[0]), amount)
    messages = list(proof.amount_messages)
    messages[0] = amount
    anchors = list(proof.amount_anchors)
    anchors[0] = anchor
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors))
    return statement, bad_proof


def _balance_negative(statement: v2.V2Statement,
                      proof: v2.V2ToyProof) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """Inflate an output's amount message and its derived coin: balance must fail."""
    n_in = statement.n_inputs
    amount = RING.add(proof.amount_messages[n_in], RING.idempotent(0))
    anchor = RING.add(proof.amount_anchors[n_in], RING.idempotent(0))
    messages = list(proof.amount_messages)
    messages[n_in] = amount
    anchors = list(proof.amount_anchors)
    anchors[n_in] = anchor
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors))
    coins = list(statement.output_coins)
    coins[0] = v2.NoteCoin(t_0=coins[0].t_0, u=anchor)  # still the proof-derived coin
    return dataclasses.replace(statement, output_coins=tuple(coins)), bad_proof


def _range_negative(statement: v2.V2Statement,
                    proof: v2.V2ToyProof) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """A range digit is set to the non-binary constant 2: b^2 != b."""
    digits = list(proof.range_digits[0])
    digits[0] = RING.constant(2)
    bad_proof = dataclasses.replace(
        proof, range_digits=(tuple(digits),) + proof.range_digits[1:])
    return statement, bad_proof


def _no_wrap_negative() -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """A parameter set on which a reachable wrap exists, with a wrapping amount tuple.

    ``MAX_ATOM_V2 = 2^15`` with q_toy = 65,537 makes ``(n_out+1)*(M-1) = 98,301 > q``,
    so the shape rule must refuse.  The amounts are chosen so that the field congruence
    holds while the integer residual is exactly ``-q`` (mint doc W2 arithmetic):

        in = [32,764, 0], out = [32,767, 32,767], fee = 32,767
        residual = 32,764 - 32,767 - 32,767 - 32,767 = -65,537 = -q_toy
    """
    broken = dataclasses.replace(PARAMS, max_atom_v2=1 << 15, range_bits=15)
    return v2.prove_toy(
        broken,
        seed=7,
        input_values=(32_764, 0),
        output_values=(32_767, 32_767),
        fee=32_767,
        require_balance=False,  # negative-test constructor only; see prove_toy's docstring
    )


def _off_slot_input_negative(statement: v2.V2Statement,
                             proof: v2.V2ToyProof
                             ) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """``A_in,0`` gains a slot-1 component, and the exact anchor and member ``u`` follow it.

    The 24-row relation, the anchor equations and the ``e``-weighted balance residual all
    stay satisfied; only E8/E9 ``(1-e)*A_in = 0`` can refuse.  Before review A3 the toy
    caught this with a statement-level "amounts must be slot-0" shape rule the real
    verifier does not have; that rule is gone, so the relation is doing the work.
    """
    delta = RING.idempotent(1)  # supported in slot 1, zero in slot 0 (in the kernel of e)
    messages = list(proof.amount_messages)
    anchors = list(proof.amount_anchors)
    messages[0] = RING.add(messages[0], delta)
    anchors[0] = RING.add(anchors[0], delta)
    index = proof.inputs[0].index
    note = statement.rings[0][index]
    coin = dataclasses.replace(note.coin, u=RING.add(note.coin.u, delta))
    bad_statement = _replace_member(statement, 0, index,
                                    dataclasses.replace(note, coin=coin))
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors))
    return bad_statement, bad_proof


def _off_slot_output_negative(statement: v2.V2Statement,
                              proof: v2.V2ToyProof
                              ) -> tuple[v2.V2Statement, v2.V2ToyProof]:
    """``A_out,0`` gains a slot-1 component, and its anchor and derived coin follow it.

    Shape, balance and the canonical-input relations stay satisfied; E7 refuses because its
    ``e``-weighted digit sum has no off-slot component (both the plain-digit and the
    ``e``-weighted residuals detect this simple mutant -- the plain-digit loophole needs
    digits that carry the off-slot part too; see ``_binary_off_slot_output_negative``).
    """
    delta = RING.idempotent(1)
    n_in = statement.n_inputs
    messages = list(proof.amount_messages)
    anchors = list(proof.amount_anchors)
    messages[n_in] = RING.add(messages[n_in], delta)
    anchors[n_in] = RING.add(anchors[n_in], delta)
    coins = list(statement.output_coins)
    coins[0] = dataclasses.replace(coins[0], u=anchors[n_in])
    bad_statement = dataclasses.replace(statement, output_coins=tuple(coins))
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors))
    return bad_statement, bad_proof


def _binary_off_slot_output_negative(
        statement: v2.V2Statement, proof: v2.V2ToyProof
) -> tuple[v2.V2Statement, v2.V2ToyProof, v2.RingElem]:
    """Round-2 finding C1: a binary off-slot digit cancels an off-slot output amount.

    The plane-0 digit gains a binary slot-1 component and ``A_out,0`` gains the matching
    off-slot amount ``delta``, with its anchor and proof-derived output coin following.  The
    24-row relation, shape, balance and the anchor equations all stay satisfied, and the
    *plain-digit* residual ``A_out - sum_i 2^i b_i`` is exactly zero -- the earlier E7
    accepted this non-canonical output.  The corrected ``e``-weighted E7 refuses it.  The
    third result is the off-slot amount that the plain form cancelled.
    """
    delta = RING.idempotent(1)  # slot 1 only: e annihilates it, (1-e) does not
    n_in = statement.n_inputs
    digits = list(proof.range_digits[0])
    digits[0] = RING.add(digits[0], delta)
    off_slot_amount = delta
    messages = list(proof.amount_messages)
    anchors = list(proof.amount_anchors)
    messages[n_in] = RING.add(messages[n_in], off_slot_amount)
    anchors[n_in] = RING.add(anchors[n_in], off_slot_amount)
    coins = list(statement.output_coins)
    coins[0] = dataclasses.replace(coins[0], u=anchors[n_in])
    groups = list(proof.range_digits)
    groups[0] = tuple(digits)
    bad_statement = dataclasses.replace(statement, output_coins=tuple(coins))
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors),
                                    range_digits=tuple(groups))
    return bad_statement, bad_proof, off_slot_amount


def _plain_digit_range_residual(amount: v2.RingElem, digits) -> v2.RingElem:
    """``A - sum_i 2^i b_i``: the plain-digit E7 form the round-2 review rejected (C1)."""
    decomposed = RING.zero
    for bit_index, digit in enumerate(digits):
        decomposed = RING.add(decomposed, RING.scale_int(1 << bit_index, digit))
    return RING.sub(amount, decomposed)


def _e_weighted_range_residual(amount: v2.RingElem, digits) -> v2.RingElem:
    """``A - sum_i 2^i * e * b_i``: the corrected E7 (amount weight 1, digits e-weighted)."""
    slot_zero = RING.idempotent(0)
    decomposed = RING.zero
    for bit_index, digit in enumerate(digits):
        term = RING.mul(slot_zero, digit)
        decomposed = RING.add(decomposed, RING.scale_int(1 << bit_index, term))
    return RING.sub(amount, decomposed)


# --------------------------------------------------------------------------------------
# Positive path.
# --------------------------------------------------------------------------------------

def test_honest_statement_accepted(honest):
    statement, proof = honest
    assert statement.n_inputs == 2 and statement.n_outputs == 2
    verdict = v2.verify_toy(statement, proof)
    assert verdict.ok
    assert verdict.failure is None
    for check_name in v2.CHECK_ORDER:
        assert getattr(statement, check_name)(proof) is None, check_name
    assert statement.zero_component_members(proof) == ()
    assert statement.check_no_zero_member_component(proof) is None
    assert statement.check_one_of_ring(proof) is None


def test_honest_relation_is_the_24_row_system(honest):
    statement, proof = honest
    for input_index in range(statement.n_inputs):
        residual = statement.relation_residual(proof, input_index)
        assert len(residual) == 24
        assert all(RING.is_zero(value) for value in residual)
        assert len(statement.relation_vector(proof, input_index)) == 24
        assert len(statement.relation_target(proof, input_index)) == 24


def test_simulated_extraction_recovers_the_ledger_coin(honest):
    statement, proof = honest
    for input_index in range(statement.n_inputs):
        extraction = v2.extract_coin_opening(statement, proof, input_index)
        assert extraction.unit_ok
        assert extraction.head_ok
        assert extraction.message_ok
        assert extraction.ok
        assert extraction.rho_coin == proof.inputs[input_index].note_opening
        assert extraction.member_index == proof.inputs[input_index].index


# --------------------------------------------------------------------------------------
# The named negatives, each with its own error code (or, for the output-amount
# canonicalisation, the range code that E7's weight-1 check uses).
# --------------------------------------------------------------------------------------

def test_ring_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _ring_negative(statement, proof)
    assert _failure(bad_statement, bad_proof) is v2.V2Error.RING


def test_tag_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _tag_negative(statement, proof)
    assert _failure(bad_statement, bad_proof) is v2.V2Error.TAG


def test_coin_head_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _coin_head_negative(statement, proof)
    assert _failure(bad_statement, bad_proof) is v2.V2Error.COIN_HEAD


def test_coin_binding_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _binding_negative(statement, proof)
    # The exact anchor equations and the coin-head rows still pass; only the b_c row fails.
    assert bad_statement.check_anchor_commitments(bad_proof) is None
    assert bad_statement.check_coin_head_relation(bad_proof) is None
    assert _failure(bad_statement, bad_proof) is v2.V2Error.COIN_BINDING


def test_balance_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _balance_negative(statement, proof)
    # Everything up to the amount layer still passes; balance is what refuses.
    assert bad_statement.check_output_derivation(bad_proof) is None
    assert bad_statement.check_anchor_commitments(bad_proof) is None
    assert bad_statement.check_coin_binding_relation(bad_proof) is None
    assert _failure(bad_statement, bad_proof) is v2.V2Error.BALANCE


def test_range_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _range_negative(statement, proof)
    assert _failure(bad_statement, bad_proof) is v2.V2Error.RANGE


# --------------------------------------------------------------------------------------
# Review A3 + round-2 review C1, executable: off-slot amounts are refused by the canonical
# relations, not by a statement-level encoding rule; the binary off-slot-digit output the
# plain-digit E7 accepted is refused by the e-weighted E7; honest outputs still pass.
# --------------------------------------------------------------------------------------

def test_off_slot_input_amount_refused_by_canonical_relation(honest):
    statement, proof = honest
    bad_statement, bad_proof = _off_slot_input_negative(statement, proof)
    # A statement-level slot-0 rule is deliberately absent (review A3: the real verifier
    # has no such predicate), so the shape predicate accepts the mutant...
    assert bad_statement.check_shape(bad_proof) is None
    # ...and so does the e-weighted balance relation (E6), because slot 0 is untouched.
    assert bad_statement.check_balance_relation(bad_proof) is None
    # Every other predicate in CHECK_ORDER still passes: the 24-row relation and the
    # exact anchor equations moved with the amount, so only E8/E9 can refuse.
    for check_name in v2.CHECK_ORDER:
        if check_name == "check_canonical_input_relation":
            continue
        assert getattr(bad_statement, check_name)(bad_proof) is None, check_name
    failure = bad_statement.check_canonical_input_relation(bad_proof)
    assert failure is not None
    assert failure.code is v2.V2Error.CANONICAL_INPUT
    assert _failure(bad_statement, bad_proof) is v2.V2Error.CANONICAL_INPUT


def test_off_slot_output_amount_refused_by_e_weighted_range_relation(honest):
    statement, proof = honest
    bad_statement, bad_proof = _off_slot_output_negative(statement, proof)
    n_in = statement.n_inputs
    # Both E7 forms see this simple mutant: its digits carry no off-slot part at all.
    assert not RING.is_zero(_plain_digit_range_residual(
        bad_proof.amount_messages[n_in], bad_proof.range_digits[0]))
    assert not RING.is_zero(_e_weighted_range_residual(
        bad_proof.amount_messages[n_in], bad_proof.range_digits[0]))
    # Shape, balance and the canonical input relations all still pass...
    assert bad_statement.check_shape(bad_proof) is None
    assert bad_statement.check_balance_relation(bad_proof) is None
    assert bad_statement.check_canonical_input_relation(bad_proof) is None
    # ...so the refusal is attributable to E7.
    failure = bad_statement.check_range_relation(bad_proof)
    assert failure is not None
    assert failure.code is v2.V2Error.RANGE
    assert _failure(bad_statement, bad_proof) is v2.V2Error.RANGE


def test_binary_off_slot_output_refused_by_e_weighted_e7(honest):
    """Round-2 C1 reproduction: the plain-digit E7 accepted this; the e-weighted E7 refuses.

    The plane-0 range digit gains a binary slot-1 component and ``A_out,0`` gains the
    matching off-slot amount ``delta``, so the plain-digit residual
    ``A_out - sum_i 2^i b_i`` is exactly zero while ``A_out`` is non-canonical.  This is the
    review's reproduction: residual ``(0,0,0,0)``, ``A_out`` slots ``(v,1,0,0)`` and an
    accepting verifier under the earlier E7.  The corrected equation
    ``A_out - sum_i 2^i * e * b_i = 0`` must refuse it, and the refusal must be the only
    difference: every predicate before the range relation still passes.
    """
    statement, proof = honest
    n_in = statement.n_inputs
    bad_statement, bad_proof, off_slot_amount = _binary_off_slot_output_negative(
        statement, proof)

    # The mutant keeps the old acceptance preconditions: every digit is slot-wise binary,
    # and the plain-digit residual that the old E7 checked is exactly zero.
    for digit in bad_proof.range_digits[0]:
        assert RING.mul(digit, digit) == digit
    assert RING.is_zero(_plain_digit_range_residual(
        bad_proof.amount_messages[n_in], bad_proof.range_digits[0]))
    # The amount really is non-canonical: its slot-1 component carries the off-slot part,
    # reproducing the review's ``A_out`` slots ``(v,1,0,0)``.
    amount_slots = RING.slots(bad_proof.amount_messages[n_in])
    assert amount_slots[0] == RING.slots(proof.amount_messages[n_in])[0]
    assert amount_slots[1:] == (1, 0, 0)
    assert not RING.is_zero(off_slot_amount)
    # The corrected residual sees it.
    assert not RING.is_zero(_e_weighted_range_residual(
        bad_proof.amount_messages[n_in], bad_proof.range_digits[0]))
    # Every predicate before E7 still passes: shape, output derivation, the exact anchor
    # equations, the e-weighted balance (slot 0 only) and the canonical input relations.
    assert bad_statement.check_shape(bad_proof) is None
    assert bad_statement.check_output_derivation(bad_proof) is None
    assert bad_statement.check_anchor_commitments(bad_proof) is None
    assert bad_statement.check_balance_relation(bad_proof) is None
    assert bad_statement.check_canonical_input_relation(bad_proof) is None
    # The corrected E7 is what refuses, with its e-weighted-digit detail.
    failure = bad_statement.check_range_relation(bad_proof)
    assert failure is not None
    assert failure.code is v2.V2Error.RANGE
    assert "e-weighted" in failure.detail
    assert _failure(bad_statement, bad_proof) is v2.V2Error.RANGE


def test_honest_outputs_pass_e_weighted_e7(honest):
    """Positive control: honest slot-0 digits satisfy the corrected E7 exactly.

    ``prove_toy`` commits slot-0 message bits, so ``e*b = b`` and the plain-digit and
    e-weighted forms coincide; the honest statement must stay accepted after the repair.
    """
    statement, proof = honest
    assert v2.verify_toy(statement, proof).ok
    n_in = statement.n_inputs
    slot_zero = RING.idempotent(0)
    for output_index, digits in enumerate(proof.range_digits):
        position = n_in + output_index
        amount = proof.amount_messages[position]
        for digit in digits:
            assert RING.mul(slot_zero, digit) == digit
        assert RING.is_zero(_plain_digit_range_residual(amount, digits))
        assert RING.is_zero(_e_weighted_range_residual(amount, digits))
    assert statement.check_range_relation(proof) is None


def test_canonical_input_relations_cover_every_input(honest):
    """E8 and E9 each bind their own input, not just the first one."""
    statement, proof = honest
    for input_index in range(statement.n_inputs):
        delta = RING.idempotent(1)
        messages = list(proof.amount_messages)
        anchors = list(proof.amount_anchors)
        messages[input_index] = RING.add(messages[input_index], delta)
        anchors[input_index] = RING.add(anchors[input_index], delta)
        index = proof.inputs[input_index].index
        note = statement.rings[input_index][index]
        coin = dataclasses.replace(note.coin, u=RING.add(note.coin.u, delta))
        bad_statement = _replace_member(statement, input_index, index,
                                        dataclasses.replace(note, coin=coin))
        bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                        amount_anchors=tuple(anchors))
        failure = bad_statement.check_canonical_input_relation(bad_proof)
        assert failure is not None and failure.code is v2.V2Error.CANONICAL_INPUT


def test_amount_layer_has_nine_relations_after_canonicalisation():
    """The design count is 7 before E8/E9 and 9 after; the toy executes five of the nine.

    The round-2 E7 repair (amount weight 1, ``e``-weighted digits) changes the equation and
    adds no relation challenge, so it must not move this count.
    """
    layers = v2.amount_relation_blocks(PARAMS.max_inputs, PARAMS.max_outputs)
    assert [count for _name, count, _modelled in layers] == [2, 1, 4, 2]
    assert v2.AMOUNT_RELATIONS_2IN2OUT_BEFORE_CANONICAL == 2 + 1 + 4 == 7
    assert v2.AMOUNT_RELATIONS_2IN2OUT_AFTER_CANONICAL == 7 + 2 == 9
    assert v2.amount_relation_count(PARAMS.max_inputs, PARAMS.max_outputs) == 9
    # The canonicalisation relations E8/E9 are exactly the 7 -> 9 difference.
    assert (v2.amount_relation_count(PARAMS.max_inputs, PARAMS.max_outputs)
            - v2.AMOUNT_RELATIONS_2IN2OUT_BEFORE_CANONICAL) == 2
    # The anchor zero-sum relations are counted (coin-binding doc section 3.4) but replaced
    # by the exact anchor equations in the toy (A11 assumed).
    assert v2.modelled_amount_relation_count(PARAMS.max_inputs, PARAMS.max_outputs) == 5
    # An arbitrary shape uses the same formulas: 1-in/1-out has 5 (3 before E8/E9).
    assert v2.amount_relation_count(1, 1) == 5
    assert v2.modelled_amount_relation_count(1, 1) == 3
    with pytest.raises(ValueError):
        v2.amount_relation_blocks(0, 1)


def test_no_wrap_negative_refused():
    statement, proof = _no_wrap_negative()
    # Shape, balance congruence and toy range all pass; the no-wrap shape rule refuses.
    assert statement.check_shape(proof) is None
    assert statement.check_range_relation(proof) is None
    assert statement.check_balance_relation(proof) is None
    assert v2.integer_balance_residual(statement, proof) == -statement.params.q_toy
    failure = statement.check_no_wrap(proof)
    assert failure is not None and failure.code is v2.V2Error.NO_WRAP
    assert _failure(statement, proof) is v2.V2Error.NO_WRAP


def test_negative_error_codes_are_distinct(honest):
    statement, proof = honest
    cases = (
        (_ring_negative(statement, proof), v2.V2Error.RING),
        (_tag_negative(statement, proof), v2.V2Error.TAG),
        (_coin_head_negative(statement, proof), v2.V2Error.COIN_HEAD),
        (_binding_negative(statement, proof), v2.V2Error.COIN_BINDING),
        (_balance_negative(statement, proof), v2.V2Error.BALANCE),
        (_range_negative(statement, proof), v2.V2Error.RANGE),
        (_no_wrap_negative(), v2.V2Error.NO_WRAP),
        (_off_slot_input_negative(statement, proof), v2.V2Error.CANONICAL_INPUT),
        (v2.prove_toy(PARAMS, seed=99, named_input=True),
         v2.V2Error.ZERO_MEMBER_COMPONENT),
    )
    observed = []
    for (bad_statement, bad_proof), expected in cases:
        code = _failure(bad_statement, bad_proof)
        assert code is expected
        observed.append(code)
    # The off-slot *output* negative shares the range code (E7 is the range relation), so it
    # is checked separately rather than counted as a tenth distinct code.
    output_statement, output_proof = _off_slot_output_negative(statement, proof)
    assert _failure(output_statement, output_proof) is v2.V2Error.RANGE
    assert len(set(observed)) == len(observed) == 9
    # The new consensus pad code is distinct from the retained anonymity classification.
    assert v2.V2Error.ZERO_MEMBER_COMPONENT is not v2.V2Error.ANONYMITY


def test_anchor_tamper_and_output_rebinding_refused(honest):
    """Two extra shape rules: the anchor commitment is exact, outputs are derived."""
    statement, proof = honest
    anchors = list(proof.head_anchors)
    tampered = list(anchors[0])
    tampered[0] = RING.add(tampered[0], RING.one)
    anchors[0] = tuple(tampered)
    bad_proof = dataclasses.replace(proof, head_anchors=tuple(anchors))
    assert _failure(statement, bad_proof) is v2.V2Error.ANCHOR

    rebound = v2.NoteCoin(t_0=statement.output_coins[0].t_0,
                          u=RING.add(statement.output_coins[0].u, RING.one))
    bad_statement = dataclasses.replace(
        statement, output_coins=(rebound,) + statement.output_coins[1:])
    assert _failure(bad_statement, proof) is v2.V2Error.OUTPUT_COIN


# --------------------------------------------------------------------------------------
# Relaxed extraction: the homogeneous relation survives a unit c* scaling.
# --------------------------------------------------------------------------------------

def test_relaxed_extraction_unit_scale_still_accepts(honest):
    statement, proof = honest
    c_star = RING.from_slots((2, 3, 5, 7))  # non-zero in every toy slot -> a unit
    assert RING.is_unit(c_star)
    scaled = v2.relax_toy_proof(proof, RING, (c_star,) * statement.n_inputs)
    verdict = v2.verify_toy(statement, scaled)
    assert verdict.ok
    for input_index in range(statement.n_inputs):
        residual = statement.relation_residual(scaled, input_index)
        assert all(RING.is_zero(value) for value in residual)
        extraction = v2.extract_coin_opening(statement, scaled, input_index)
        assert extraction.ok
        # Extraction divides the c* relaxation back out and recovers the ledger opening.
        assert extraction.rho_coin == proof.inputs[input_index].note_opening


def test_non_unit_relaxation_refused(honest):
    """A zero-divisor c* makes the relaxed equation vacuous in a slot: refuse it."""
    statement, proof = honest
    c_bad = RING.from_slots((1, 0, 1, 1))
    assert not RING.is_unit(c_bad)
    scaled = v2.relax_toy_proof(proof, RING, (c_bad,) * statement.n_inputs)
    assert _failure(statement, scaled) is v2.V2Error.RELAXATION_UNIT


# --------------------------------------------------------------------------------------
# Round-2 review P1: the pad zero-component consensus check.
# --------------------------------------------------------------------------------------

def test_canonical_pad_leak_refused_with_zero_component_code(honest):
    """P1: ``rho_tilde_in = rho_iota`` is refused by the consensus check, with a new code.

    Setting the input pad to the note opening makes ``T_0 = t_0,iota`` and
    ``t' = u_iota``, so the true member's verifier-derived component
    ``(t_0,iota - T_0, u_iota - t')`` is identically zero.  A verifier needs no witness to
    see that, so the statement is refused.  The algebra is otherwise valid -- every other
    acceptance predicate passes -- which is why the earlier toy accepted the leak as a mere
    anonymity-policy matter.  The policy classification remains a separate method/code.
    """
    statement, proof = honest
    signer = proof.inputs[0].index
    bad_statement, bad_proof = _with_input_pad(
        statement, proof, 0, proof.inputs[0].note_opening)

    # The true member's component is identically zero, and the anchors are the ledger coin's.
    assert bad_statement.zero_component_members(bad_proof) == ((0, signer),)
    component = bad_statement.member_components(bad_proof, 0)[signer]
    assert all(RING.is_zero(value) for value in component.coin_head)
    assert RING.is_zero(component.coin_message)
    assert bad_proof.head_anchors[0] == statement.rings[0][signer].coin.t_0
    assert bad_proof.amount_anchors[0] == statement.rings[0][signer].coin.u

    # Every other predicate passes: the refusal is the new consensus rule alone.
    for check_name in v2.CHECK_ORDER:
        if check_name == "check_no_zero_member_component":
            continue
        assert getattr(bad_statement, check_name)(bad_proof) is None, check_name
    failure = bad_statement.check_no_zero_member_component(bad_proof)
    assert failure is not None and failure.code is v2.V2Error.ZERO_MEMBER_COMPONENT
    assert _failure(bad_statement, bad_proof) is v2.V2Error.ZERO_MEMBER_COMPONENT

    # The retained policy predicate classifies the same statement as an anonymity leak.
    policy = bad_statement.check_one_of_ring(bad_proof)
    assert policy is not None and policy.code is v2.V2Error.ANONYMITY


def test_fresh_random_pad_accepted(honest):
    """P1 positive control: a fresh random pad is accepted and singles out no member."""
    statement, proof = honest
    rng = random.Random("radix/confidential-v2/tests/fresh-pad")
    fresh = tuple(RING.random_short(rng, 2) for _ in range(PARAMS.coin_width))
    fresh_statement, fresh_proof = _with_input_pad(statement, proof, 0, fresh)

    assert fresh_statement.zero_component_members(fresh_proof) == ()
    assert fresh_statement.check_no_zero_member_component(fresh_proof) is None
    verdict = v2.verify_toy(fresh_statement, fresh_proof)
    assert verdict.ok and verdict.failure is None
    # A fresh pad is not the shortest response: rho_w != 0, and the 24-row relation holds.
    assert not all(RING.is_zero(value) for value in fresh_proof.inputs[0].relation_opening)
    for input_index in range(fresh_statement.n_inputs):
        residual = fresh_statement.relation_residual(fresh_proof, input_index)
        assert all(RING.is_zero(value) for value in residual), input_index


def test_zero_component_check_is_index_blind(honest):
    """P1 index-blindness: the rule rejects on the component being zero, not on the member.

    **Index-blind** here means the predicate is computed from the public per-member
    components alone.  It scans every ring position, never reads ``proof.inputs[i].index``,
    needs neither the witness nor an extraction, and applies the same rejection wherever a
    zero component sits.  It does not mean the check hides *where* the zero is: that
    position is public arithmetic.  Tested consequences:
      * a zero component forced onto a decoy position (not the opened member) is refused
        with the same code;
      * changing every witness's claimed index leaves the detector's answer unchanged;
      * rotating the ring moves the reported position and the refusal persists.
    """
    statement, proof = honest

    # (1) A zero component at a decoy position: refused although the opened member's
    #     component is nonzero and untouched.
    decoy = (proof.inputs[0].index + 1) % PARAMS.ring_size
    assert decoy != proof.inputs[0].index
    note = statement.rings[0][decoy]
    forced = v2.NoteCoin(t_0=proof.head_anchors[0], u=proof.amount_anchors[0])
    bad_statement = _replace_member(statement, 0, decoy,
                                    dataclasses.replace(note, coin=forced))
    assert bad_statement.zero_component_members(proof) == ((0, decoy),)
    true_component = bad_statement.member_components(proof, 0)[proof.inputs[0].index]
    assert not (all(RING.is_zero(value) for value in true_component.coin_head)
                and RING.is_zero(true_component.coin_message))
    failure = bad_statement.check_no_zero_member_component(proof)
    assert failure is not None and failure.code is v2.V2Error.ZERO_MEMBER_COMPONENT
    assert _failure(bad_statement, proof) is v2.V2Error.ZERO_MEMBER_COMPONENT

    # (2) The detector ignores the prover's claimed index entirely: spoofing every witness
    #     index (same anchors, same statement) changes nothing.
    def _shifted_witnesses(target_proof, shift):
        return tuple(
            dataclasses.replace(witness,
                                index=(witness.index + shift) % PARAMS.ring_size)
            for witness in target_proof.inputs)

    spoofed = dataclasses.replace(proof, inputs=_shifted_witnesses(proof, 1))
    assert (statement.zero_component_members(spoofed)
            == statement.zero_component_members(proof) == ())
    named_statement, named_proof = v2.prove_toy(PARAMS, seed=99, named_input=True)
    expected_named = tuple((input_index, named_proof.inputs[input_index].index)
                           for input_index in range(named_statement.n_inputs))
    assert named_statement.zero_component_members(named_proof) == expected_named
    spoofed_named = dataclasses.replace(named_proof,
                                        inputs=_shifted_witnesses(named_proof, 1))
    assert named_statement.zero_component_members(spoofed_named) == expected_named

    # (3) Rotating the ring moves the zero component's position; the refusal persists.
    #     ``rotated[k] = original[k + shift]``, so original position p moves to p - shift.
    shift = 1
    rotated_rings = tuple(
        tuple(members[shift:] + members[:shift]) for members in named_statement.rings)
    rotated_statement = dataclasses.replace(named_statement, rings=rotated_rings)
    rotated_proof = dataclasses.replace(
        named_proof, inputs=_shifted_witnesses(named_proof, -shift))
    rotated_expected = tuple(
        (input_index, (named_proof.inputs[input_index].index - shift) % PARAMS.ring_size)
        for input_index in range(rotated_statement.n_inputs))
    assert rotated_statement.zero_component_members(rotated_proof) == rotated_expected
    rotated_verdict = v2.verify_toy(rotated_statement, rotated_proof)
    assert rotated_verdict.failure is not None
    assert rotated_verdict.failure.code is v2.V2Error.ZERO_MEMBER_COMPONENT


def test_zero_component_check_blind_to_zero_constant_affine_and_reused_pads(honest):
    """P2's evasions pass the verifier-visible check; the rest stays a wallet rule.

    A zero pad publishes the amount message (``t' = A``), a constant pad has no entropy, an
    affine pad ``rho_iota + public_delta`` lets anyone recover
    ``t_0,iota = T_0 - B_c*delta``, and a reused pad links coins/amount differences.  None
    makes a member's verifier-derived component zero, so the consensus check -- and the toy
    verifier, which has no other pad rule -- accepts them.  That blindness is exactly why
    PAD-RULE keeps the wallet/builder rule as defence in depth (PAD-RULE §3-§5).
    """
    statement, proof = honest
    opening = proof.inputs[0].note_opening
    coin_width = PARAMS.coin_width
    zero_pad = tuple(RING.zero for _ in range(coin_width))
    constant_pad = tuple(RING.constant(3) for _ in range(coin_width))
    delta = tuple(RING.constant(5) for _ in range(coin_width))
    affine_pad = tuple(RING.add(a, b) for a, b in zip(opening, delta))

    for label, pad in (("zero", zero_pad), ("constant", constant_pad),
                       ("affine-public-delta", affine_pad)):
        bad_statement, bad_proof = _with_input_pad(statement, proof, 0, pad)
        assert bad_statement.zero_component_members(bad_proof) == (), label
        assert bad_statement.check_no_zero_member_component(bad_proof) is None, label
        assert v2.verify_toy(bad_statement, bad_proof).ok, label

    # A pad reused from the other input: same blindness.
    reused_statement, reused_proof = _with_input_pad(
        statement, proof, 1, proof.pad_openings[0])
    assert reused_proof.pad_openings[1] == reused_proof.pad_openings[0]
    assert reused_statement.zero_component_members(reused_proof) == ()
    assert v2.verify_toy(reused_statement, reused_proof).ok

    # Contrast: the canonical leak IS refused by the same check.
    leak_statement, leak_proof = _with_input_pad(statement, proof, 0, opening)
    assert _failure(leak_statement, leak_proof) is v2.V2Error.ZERO_MEMBER_COMPONENT


# --------------------------------------------------------------------------------------
# Named-input (Alt-B) variant: refused by the consensus check; policy classifies it.
# --------------------------------------------------------------------------------------

def test_named_input_variant_refused_by_consensus_zero_component_check():
    """The named variant is the canonical leak; it is now refused with the consensus code."""
    statement, proof = v2.prove_toy(PARAMS, seed=99, named_input=True)
    verdict = v2.verify_toy(statement, proof)
    assert not verdict.ok
    assert verdict.failure is not None
    assert verdict.failure.code is v2.V2Error.ZERO_MEMBER_COMPONENT

    # The detector names exactly the opened member of each input.
    expected = tuple((input_index, proof.inputs[input_index].index)
                     for input_index in range(statement.n_inputs))
    assert statement.zero_component_members(proof) == expected
    for input_index, member_index in expected:
        component = statement.member_components(proof, input_index)[member_index]
        assert all(RING.is_zero(value) for value in component.coin_head)
        assert RING.is_zero(component.coin_message)

    # The algebra is valid: every other predicate passes.
    for check_name in v2.CHECK_ORDER:
        if check_name == "check_no_zero_member_component":
            continue
        assert getattr(statement, check_name)(proof) is None, check_name

    # The anonymity consequence is still classified separately, with its own code.
    policy = statement.check_one_of_ring(proof)
    assert policy is not None and policy.code is v2.V2Error.ANONYMITY


def test_honest_statement_does_not_single_out_a_member(honest):
    statement, proof = honest
    assert statement.zero_component_members(proof) == ()
    assert statement.one_of_ring_leaks(proof) == ()
    assert statement.check_one_of_ring(proof) is None


def test_named_variant_is_not_equivalent_to_the_honest_statement(honest):
    honest_statement, honest_proof = honest
    named_statement, named_proof = v2.prove_toy(PARAMS, seed=99, named_input=True)
    # Different anonymity signature and different public anchors (fresh vs. ledger-derived).
    assert honest_statement.zero_component_members(honest_proof) == ()
    assert named_statement.zero_component_members(named_proof) != ()
    assert honest_proof.head_anchors != named_proof.head_anchors
    # The statement that verifies the honest proof refuses the named one, with the new code.
    assert v2.verify_toy(honest_statement, honest_proof).ok
    named_verdict = v2.verify_toy(named_statement, named_proof)
    assert not named_verdict.ok
    assert named_verdict.failure is not None
    assert named_verdict.failure.code is v2.V2Error.ZERO_MEMBER_COMPONENT


# --------------------------------------------------------------------------------------
# Dimension / count cross-checks against statement_sketch.py, and the mint-doc inequality.
# --------------------------------------------------------------------------------------

def test_count_and_dimension_cross_checks_against_statement_sketch(honest):
    statement, proof = honest

    # Structural widths are transcribed from the design, not downsized, so they must equal
    # statement_sketch.py's constants.
    assert PARAMS.key_rows == sketch.K == 4
    assert PARAMS.key_width == sketch.ELL == 13
    assert PARAMS.tag_rows == sketch.TAG_ROWS == 1
    assert PARAMS.coin_head_rows == sketch.COIN_HEAD_ROWS == 18
    assert PARAMS.coin_width == sketch.COIN_OPEN_WIDTH == 21

    # The 24-row system is A + A' + B_c + the b_c amount row (coin-binding doc section 3.3).
    block_rows = [rows for _name, rows in v2.relation_blocks(PARAMS)]
    assert block_rows == [sketch.K, sketch.TAG_ROWS, sketch.COIN_HEAD_ROWS, 1]
    expected_rows = sketch.K + sketch.TAG_ROWS + sketch.COIN_HEAD_ROWS + 1
    assert expected_rows == v2.relation_row_count(PARAMS) == v2.REAL_RELATION_ROWS == 24
    # statement_sketch's 27-row layout is the superseded R_in/R_out form: the coin-binding
    # document replaces its 2+2 recommit rows with the single b_c row.
    assert sketch.matrix_height() == 27
    assert expected_rows == sketch.matrix_height() - sketch.N_INPUTS - sketch.N_OUTPUTS + 1

    expected_witness = sketch.ELL + sketch.COIN_OPEN_WIDTH
    assert expected_witness == v2.relation_witness_width(PARAMS) == 34
    assert v2.REAL_RELATION_WITNESS == 34

    # Real reference constants copied into statement.py match the sketch.
    assert v2.REAL_Q == sketch.Q
    assert v2.REAL_D == sketch.D
    assert v2.REAL_SLOTS == sketch.SLOTS
    assert v2.REAL_RING_SIZE == sketch.RING
    assert v2.REAL_MAX_ATOM_V2 == sketch.MAX_ATOM_V2
    assert v2.REAL_RANGE_BITS == sketch.RANGE_BITS
    assert v2.REAL_MAX_INPUTS == sketch.N_INPUTS
    assert v2.REAL_MAX_OUTPUTS == sketch.N_OUTPUTS

    # The downsized dimensions really are smaller than the real reference.
    assert PARAMS.q_toy < v2.REAL_Q
    assert PARAMS.d_toy < v2.REAL_D
    assert PARAMS.ring_size < v2.REAL_RING_SIZE
    assert PARAMS.max_atom_v2 < v2.REAL_MAX_ATOM_V2
    assert PARAMS.range_bits < v2.REAL_RANGE_BITS

    # The proof-side dimensions agree with the statement's counts.
    assert len(proof.head_anchors) == statement.n_coins == statement.n_inputs + statement.n_outputs
    assert len(proof.amount_anchors) == statement.n_coins
    assert len(proof.amount_messages) == statement.n_coins
    assert len(proof.pad_openings) == statement.n_coins
    assert len(proof.inputs) == statement.n_inputs
    assert len(statement.rings) == statement.n_inputs
    assert all(len(members) == PARAMS.ring_size for members in statement.rings)
    assert all(len(tag) == PARAMS.tag_rows for tag in statement.tags)


def test_no_wrap_inequality_matches_the_mint_doc():
    # toy shape is inside the rule
    assert PARAMS.no_wrap_ok(PARAMS.max_inputs, PARAMS.max_outputs)
    # real constants: n_in <= 3 and n_out <= 2 (mint doc section 4.2)
    assert v2.no_wrap_holds(v2.REAL_Q, v2.REAL_MAX_ATOM_V2, 3, 2)
    assert not v2.no_wrap_holds(v2.REAL_Q, v2.REAL_MAX_ATOM_V2, 4, 2)
    assert not v2.no_wrap_holds(v2.REAL_Q, v2.REAL_MAX_ATOM_V2, 2, 3)
    assert v2.no_wrap_holds(v2.REAL_Q, v2.REAL_MAX_ATOM_V2, 2, 2)


# --------------------------------------------------------------------------------------
# Toy ring invariant used by every predicate: the CRT slots and the slot-0 idempotent.
# --------------------------------------------------------------------------------------

def test_toy_ring_crt_invariants():
    for name, ok, detail in RING.self_check():
        assert ok, (name, detail)
    assert RING.slots(RING.idempotent(0)) == (1, 0, 0, 0)
    assert RING.slots(RING.one) == (1, 1, 1, 1)
    assert RING.slots(RING.amount_element(5)) == (5, 0, 0, 0)
    for value in (RING.zero, RING.one, RING.amount_element(3)):
        assert RING.from_slots(RING.slots(value)) == value
