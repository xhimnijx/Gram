#!/usr/bin/env python3
"""Tests for the toy Confidential V2 *transaction*-level statement.

Run from the repository root::

    python -m pytest -q experiments/confidential_v2/test_transaction_statement.py -o addopts=""

These tests are toy integer-arithmetic checks, not a proof, a security test or a measurement.
They assert that:

* an honest toy 2-in/2-out transaction is accepted by every acceptance predicate, with the
  composed 48-row / 68-witness relation (two 24 x 34 relations stacked; A9 ASSUMED) accepting
  in both blocks;
* the 1-in/1-out shape is accepted with the documented counts 24 rows, ``z' = 34``, ``z = 91``
  and 30 range rows;
* each required negative -- relation-1, relation-2, duplicate-key, duplicate-tag, balance,
  range, no-wrap, pad-count, size-mismatch -- is refused with its own distinct stable code;
* a unit ``c*`` scaling of the extracted per-input witness still accepts (the relaxed
  extraction shape; the extraction itself is A3/A11, assumed), and a non-unit ``c*`` is refused;
* the documented coin-binding section 3.7 size numbers (48 x 68, witness 68, pads 84, z 157,
  z' 68, 60 range rows, 204 components, 163,328 B proof, 408,320 B wire) are reproduced by
  formula;
* the A9 composition is explicitly labelled as assumed (the toy says so in code and text), and
  a missing pad block set (84 not 0) and a witness of 67 / 69 components are refused.

No optional dependency is used beyond pytest itself.  No import from ``radix_core``.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import transaction_statement as txn  # noqa: E402  (path set above so this works from root)

PARAMS = txn.TransactionParams.toy()
RING = PARAMS.ring()
MATRICES = txn.toy_matrices(PARAMS)


# --------------------------------------------------------------------------------------
# Fixtures and mutation helpers.
# --------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def honest():
    """An honest toy 2-in/2-out transaction statement and its witness-side proof data."""
    return txn.prove_toy(PARAMS, seed=20261204)


def _failure(statement: txn.TransactionStatement,
             proof: txn.TransactionProof) -> txn.TransactionError:
    verdict = txn.verify_toy(statement, proof)
    assert not verdict.ok, "expected the toy verifier to refuse this transaction"
    assert verdict.failure is not None
    return verdict.failure.code


def _relation_negative(statement: txn.TransactionStatement, proof: txn.TransactionProof,
                       input_index: int):
    """Alter one public input key: that input's 24-row relation must fail."""
    inputs = list(statement.inputs)
    key = list(inputs[input_index].key)
    key[0] = RING.add(key[0], RING.one)
    inputs[input_index] = dataclasses.replace(inputs[input_index], key=tuple(key))
    return dataclasses.replace(statement, inputs=tuple(inputs)), proof


def _duplicate_key_negative(statement: txn.TransactionStatement,
                            proof: txn.TransactionProof):
    """The same input note placed in both input positions: key/coin reuse."""
    return (dataclasses.replace(statement,
                                inputs=(statement.inputs[0], statement.inputs[0])),
            proof)


def _duplicate_tag_negative(statement: txn.TransactionStatement,
                            proof: txn.TransactionProof):
    """Both tag rows equal: the distinct-tag predicate must refuse."""
    return dataclasses.replace(statement,
                               tags=(statement.tags[1], statement.tags[1])), proof


def _balance_negative(statement: txn.TransactionStatement, proof: txn.TransactionProof):
    """Inflate one output amount by 1 and re-derive its exact anchor/coin (fee included)."""
    n_in = statement.n_inputs
    position = n_in
    amount = RING.add(proof.amount_messages[position], RING.idempotent(0))
    anchor = RING.add(RING.dot(MATRICES.b_c[0], proof.pad_openings[position]), amount)
    messages = list(proof.amount_messages)
    messages[position] = amount
    anchors = list(proof.amount_anchors)
    anchors[position] = anchor
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors))
    coins = list(statement.output_coins)
    coins[0] = txn.NoteCoin(t_0=coins[0].t_0, u=anchor)  # still the proof-derived coin
    return dataclasses.replace(statement, output_coins=tuple(coins)), bad_proof


def _range_negative(statement: txn.TransactionStatement, proof: txn.TransactionProof):
    """A range plane set to the non-binary constant 2: b^2 != b."""
    digits = list(proof.range_digits[0])
    digits[0] = RING.constant(2)
    return statement, dataclasses.replace(
        proof, range_digits=(tuple(digits),) + proof.range_digits[1:])


def _pad_negative(statement: txn.TransactionStatement, proof: txn.TransactionProof):
    """All 84 pad components missing."""
    return statement, dataclasses.replace(proof, pad_openings=())


def _witness_size_negative(statement: txn.TransactionStatement, proof: txn.TransactionProof,
                           width: int):
    """Re-assemble the witness with the wrong number of components (67 / 69)."""
    flat = proof.witness.flat
    if width < len(flat):
        resized = flat[:width]
    else:
        resized = flat + (RING.one,) * (width - len(flat))
    return statement, dataclasses.replace(proof,
                                          witness=txn.TransactionWitness(resized))


def _no_wrap_negative():
    """A parameter set on which a reachable wrap exists, with a wrapping amount tuple.

    ``MAX_ATOM_V2 = 2^15`` with q_toy = 65,537 makes ``(n_out+1)*(M-1) = 98,301 > q``, so the
    shape rule must refuse.  The amounts are chosen so that the field congruence holds while
    the integer residual is exactly ``-q`` (mint doc W2 arithmetic)::

        in = [32,764, 0], out = [32,767, 32,767], fee = 32,767
        residual = 32,764 - 32,767 - 32,767 - 32,767 = -65,537 = -q_toy
    """
    broken = dataclasses.replace(PARAMS, max_atom_v2=1 << 15)
    return txn.prove_toy(broken, seed=7, input_values=(32_764, 0),
                         output_values=(32_767, 32_767), fee=32_767,
                         require_balance=False)


# --------------------------------------------------------------------------------------
# Positive path.
# --------------------------------------------------------------------------------------

def test_honest_2in2out_transaction_accepted(honest):
    statement, proof = honest
    assert statement.n_inputs == 2 and statement.n_outputs == 2
    verdict = txn.verify_toy(statement, proof)
    assert verdict.ok
    assert verdict.failure is None
    for check_name in txn.CHECK_ORDER:
        assert getattr(statement, check_name)(proof) is None, check_name


def test_composed_relation_is_two_stacked_24_row_relations(honest):
    statement, proof = honest
    # The 48-row stacked system accepts in both 24-row blocks.
    residual = statement.transaction_relation_residual(proof)
    assert len(residual) == 48
    assert all(RING.is_zero(value) for value in residual)
    for input_index in range(statement.n_inputs):
        block = statement.input_relation_residual(proof, input_index)
        assert len(block) == 24
        assert all(RING.is_zero(value) for value in block)
        assert len(statement.input_relation_vector(proof, input_index)) == 24
        assert len(statement.input_relation_target(proof, input_index)) == 24
    # The stacking is block diagonal diag(M, M) over the shared 68-component witness.
    stacked = statement.transaction_matrix()
    relation = txn.relation_matrix(PARAMS)
    assert len(stacked) == 48 and all(len(row) == 68 for row in stacked)
    assert len(relation) == 24 and all(len(row) == 34 for row in relation)
    assert [row[:34] for row in stacked[:24]] == list(relation)
    assert [row[34:] for row in stacked[24:]] == list(relation)
    assert all(RING.is_zero(value) for row in stacked[:24] for value in row[34:])
    assert all(RING.is_zero(value) for row in stacked[24:] for value in row[:34])
    # Witness assembly, pad blocks, range rows.
    assert proof.witness.width == 68 == 2 * 34
    assert txn.split_witness(PARAMS, proof.witness)[0].flatten() == \
        proof.witness.flat[:34]
    assert len(proof.pad_openings) == 4
    assert txn.pad_component_count(proof) == 84
    assert txn.range_row_count(proof) == 60
    assert RING.is_unit(proof.relaxation[0]) and RING.is_unit(proof.relaxation[1])


def test_honest_amounts_balance_with_the_fee(honest):
    statement, proof = honest
    assert txn.integer_balance_residual(statement, proof) == 0
    values = txn.toy_amount_values(proof, RING)
    assert len(values) == 4
    assert sum(values[:2]) - sum(values[2:]) - statement.fee == 0
    # The public fee is part of the balance: changing only the fee must refuse.
    bad_statement = dataclasses.replace(statement, fee=statement.fee + 1)
    assert txn.integer_balance_residual(bad_statement, proof) == -1
    assert _failure(bad_statement, proof) is txn.TransactionError.BALANCE


def test_inputs_and_tags_are_distinct_on_the_honest_transaction(honest):
    statement, proof = honest
    assert statement.check_distinct_inputs(proof) is None
    assert statement.check_distinct_tags(proof) is None
    assert statement.inputs[0].key != statement.inputs[1].key
    assert statement.inputs[0].coin != statement.inputs[1].coin
    assert statement.tags[0] != statement.tags[1]


def test_1in1out_counts_accepted():
    params = txn.TransactionParams.toy(n_inputs=1, n_outputs=1)
    layout = txn.transaction_layout(params)
    assert (layout.rows, layout.columns, layout.witness) == (24, 34, 34)
    assert layout.z_prime_width == 34
    assert layout.z_width == 91           # W_0 = 49 + 2 x 21 pads
    assert layout.pads == 42
    assert layout.range_rows == 30
    assert layout.components == 112
    assert layout.proof_bytes == 90_624
    assert layout.wire_bytes == 226_560
    statement, proof = txn.prove_toy(params, seed=5)
    assert statement.n_inputs == 1 and statement.n_outputs == 1
    assert proof.witness.width == 34
    assert txn.pad_component_count(proof) == 42
    assert txn.range_row_count(proof) == 30
    verdict = txn.verify_toy(statement, proof)
    assert verdict.ok, verdict.failure
    assert all(RING.is_zero(value)
               for value in statement.transaction_relation_residual(proof))
    assert statement.sizes == layout


# --------------------------------------------------------------------------------------
# The required negatives, each with its own distinct code.
# --------------------------------------------------------------------------------------

def test_relation_1_and_relation_2_refused_separately(honest):
    statement, proof = honest
    bad_statement, bad_proof = _relation_negative(statement, proof, 0)
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.RELATION_1
    bad_statement, bad_proof = _relation_negative(statement, proof, 1)
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.RELATION_2
    # Only the tampered input's block is nonzero.
    bad_statement, _ = _relation_negative(statement, proof, 0)
    block_one = bad_statement.input_relation_residual(proof, 0)
    block_two = bad_statement.input_relation_residual(proof, 1)
    assert any(not RING.is_zero(value) for value in block_one)
    assert all(RING.is_zero(value) for value in block_two)


def test_duplicate_key_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _duplicate_key_negative(statement, proof)
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.DUPLICATE_KEY


def test_duplicate_tag_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _duplicate_tag_negative(statement, proof)
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.DUPLICATE_TAG


def test_balance_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _balance_negative(statement, proof)
    # Everything up to the amount layer still passes; balance is what refuses.
    assert bad_statement.check_output_derivation(bad_proof) is None
    assert bad_statement.check_anchor_commitments(bad_proof) is None
    assert bad_statement.check_relations(bad_proof) is None
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.BALANCE


def test_range_negative_refused(honest):
    statement, proof = honest
    bad_statement, bad_proof = _range_negative(statement, proof)
    # Balance still passes; the non-binary range plane is what refuses.
    assert bad_statement.check_balance_relation(bad_proof) is None
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.RANGE


def test_no_wrap_negative_refused():
    statement, proof = _no_wrap_negative()
    # Shape, pad count and the toy range checks pass; the no-wrap shape rule refuses.
    assert statement.check_shape(proof) is None
    assert statement.check_pad_blocks(proof) is None
    assert statement.check_range_relation(proof) is None
    assert txn.integer_balance_residual(statement, proof) == -statement.params.q_toy
    failure = statement.check_no_wrap(proof)
    assert failure is not None and failure.code is txn.TransactionError.NO_WRAP
    assert _failure(statement, proof) is txn.TransactionError.NO_WRAP


def test_all_required_negative_codes_refused_and_distinct(honest):
    statement, proof = honest
    cases = (
        (_relation_negative(statement, proof, 0), txn.TransactionError.RELATION_1),
        (_relation_negative(statement, proof, 1), txn.TransactionError.RELATION_2),
        (_duplicate_key_negative(statement, proof), txn.TransactionError.DUPLICATE_KEY),
        (_duplicate_tag_negative(statement, proof), txn.TransactionError.DUPLICATE_TAG),
        (_balance_negative(statement, proof), txn.TransactionError.BALANCE),
        (_range_negative(statement, proof), txn.TransactionError.RANGE),
        (_no_wrap_negative(), txn.TransactionError.NO_WRAP),
        (_pad_negative(statement, proof), txn.TransactionError.PAD_COUNT),
        (_witness_size_negative(statement, proof, 67), txn.TransactionError.SIZE_MISMATCH),
    )
    observed = []
    for (bad_statement, bad_proof), expected in cases:
        code = _failure(bad_statement, bad_proof)
        assert code is expected, (expected, code, bad_statement)
        observed.append(code)
    assert len(set(observed)) == len(observed) == 9


# --------------------------------------------------------------------------------------
# Pad blocks and the witness assembly (the required 84 / 67 / 69 tests).
# --------------------------------------------------------------------------------------

def test_missing_pads_and_bad_witness_size_refused(honest):
    statement, proof = honest
    # The documented shape has 4 pad blocks / 84 components, not 0.
    assert statement.sizes.pads == 84
    assert len(proof.pad_openings) == 4
    assert txn.pad_component_count(proof) == 84
    assert proof.witness.width == 68

    # Missing pads: 0 components, not 84.
    bad_statement, bad_proof = _pad_negative(statement, proof)
    assert bad_statement.sizes.pads == 84
    assert txn.pad_component_count(bad_proof) == 0
    assert _failure(bad_statement, bad_proof) is txn.TransactionError.PAD_COUNT

    # A witness of 67 or 69 components (instead of 68 = 2 x 34).
    for width in (67, 69):
        bad_statement, bad_proof = _witness_size_negative(statement, proof, width)
        assert bad_proof.witness.width == width
        assert _failure(bad_statement, bad_proof) is txn.TransactionError.SIZE_MISMATCH


# --------------------------------------------------------------------------------------
# Relaxed extraction: each relation is homogeneous under a unit c* scaling.
# --------------------------------------------------------------------------------------

def test_relaxed_unit_cstar_transaction_accepted(honest):
    statement, proof = honest
    c_star_one = RING.from_slots((2, 3, 5, 7))   # non-zero in every slot -> a unit
    c_star_two = RING.from_slots((3, 5, 7, 11))
    assert RING.is_unit(c_star_one) and RING.is_unit(c_star_two)
    relaxed = txn.relax_toy_transaction(proof, RING, (c_star_one, c_star_two))
    verdict = txn.verify_toy(statement, relaxed)
    assert verdict.ok, verdict.failure
    assert all(RING.is_zero(value)
               for value in statement.transaction_relation_residual(relaxed))
    for input_index in range(statement.n_inputs):
        assert all(RING.is_zero(value)
                   for value in statement.input_relation_residual(relaxed, input_index))
    # The anchors/pads/amount messages are not scaled (the commitment equation is exact).
    assert relaxed.head_anchors == proof.head_anchors
    assert relaxed.pad_openings == proof.pad_openings
    assert relaxed.amount_messages == proof.amount_messages


def test_non_unit_relaxation_refused(honest):
    """A zero-divisor c* makes the relaxed equation vacuous in a slot: refuse it."""
    statement, proof = honest
    c_bad = RING.from_slots((1, 0, 1, 1))
    assert not RING.is_unit(c_bad)
    relaxed = txn.relax_toy_transaction(proof, RING, (c_bad, RING.one))
    assert _failure(statement, relaxed) is txn.TransactionError.RELAXATION_UNIT


# --------------------------------------------------------------------------------------
# The documented size numbers, reproduced by formula (coin-binding section 3.7).
# --------------------------------------------------------------------------------------

def test_documented_size_numbers_reproduced_by_formula():
    layout = txn.transaction_layout(PARAMS)
    # 2-in/2-out counts.
    assert (layout.inputs, layout.outputs) == (2, 2)
    assert (layout.relation_rows, layout.relation_witness) == (24, 34)
    assert (layout.rows, layout.columns, layout.witness) == (48, 68, 68)
    assert layout.pads == 84
    assert layout.z_width == 157
    assert layout.z_prime_width == 68
    assert layout.amount_slots == 4
    assert layout.range_rows == 60
    assert layout.range_relations == 2
    assert layout.components == 204
    assert layout.proof_bytes == 163_328
    assert layout.wire_bytes == 408_320

    # The formulas behind the numbers, recomputed independently in the test.
    components = 10 + 48 + 5 + 4 + 4 * 19 + 60 + 1
    assert components == 204
    proof_bytes = components * 512 + (68 + 157) * 256 + 2 * 512 + 2 * 128
    assert proof_bytes == 163_328
    assert int(round(proof_bytes * 2.5)) == 408_320
    assert layout.z_width == 73 + 84          # W_0 = kappa+lambda+rows+2m+1, then pads
    assert layout.pads == 4 * 21              # four coins x lambda_c
    assert layout.range_rows == 30 * 2        # 30 planes for each of two outputs

    # The documented constant table and the parameter properties agree with the layout.
    for name, value in txn.DOCUMENTED_2IN2OUT.items():
        assert getattr(layout, name) == value, name
    assert PARAMS.relation_rows == 24
    assert PARAMS.relation_witness == 34
    assert PARAMS.tx_rows == 48
    assert PARAMS.tx_columns == 68
    assert PARAMS.tx_witness == 68
    assert PARAMS.pad_blocks == 84
    assert PARAMS.z_width == 157
    assert PARAMS.z_prime_width == 68
    assert PARAMS.range_rows == 60
    assert PARAMS.commitment_components == 204
    assert PARAMS.proof_bytes == 163_328
    assert PARAMS.wire_bytes == 408_320
    assert PARAMS.wire_factor == 2.5


def test_no_wrap_inequality_is_the_real_formula():
    # The exact mint-doc inequality, evaluated at the documented real constants.
    m = txn.REAL_MAX_ATOM_V2
    q = txn.REAL_Q
    assert txn.REAL_MAX_ATOM_V2 == 1 << 30
    assert txn.REAL_Q == 4_294_966_337
    assert 2 * (m - 1) < q          # n_in = 2
    assert 3 * (m - 1) < q          # n_out + 1 = 3
    assert 4 * (m - 1) >= q         # so n_in <= 3
    assert txn.real_no_wrap_holds(2, 2)
    assert txn.real_no_wrap_holds(3, 2)
    assert not txn.real_no_wrap_holds(4, 2)
    assert not txn.real_no_wrap_holds(2, 3)
    # And the toy parameter set is inside its own (downsized) form of the same rule.
    assert txn.no_wrap_holds(PARAMS.q_toy, PARAMS.max_atom_v2, 2, 2)
    assert PARAMS.max_atom_v2 == 1 << 12
    # An over-wide toy parameter set breaks the rule (the W2 negative shape).
    assert not txn.no_wrap_holds(PARAMS.q_toy, 1 << 15, 2, 2)


# --------------------------------------------------------------------------------------
# A9: the composition is ASSUMED, and the toy says so.
# --------------------------------------------------------------------------------------

def test_a9_composition_is_documented_as_assumed():
    # The flags and the disclosure text are explicit in code.
    assert txn.A9_ASSUMED is True
    assert txn.A9_COMPOSITION_PROVEN is False
    assert "A9" in txn.A9_DISCLOSURE
    disclosure_lower = txn.A9_DISCLOSURE.lower()
    assert "assumed" in disclosure_lower
    assert "not proven" in disclosure_lower or "not modelled" in disclosure_lower
    assert any("A9" in assumption for assumption in txn.ASSUMPTIONS)
    # A3/A11 and CB-1 are labelled too (no security claim anywhere in this module).
    joined = " ".join(txn.ASSUMPTIONS)
    assert "A3/A11" in joined and "CB-1" in joined
    assert "no security" in joined.lower()

    # The module and the verifier docstrings say the composition is not proven.
    module_doc = (txn.__doc__ or "").lower()
    assert "a9" in module_doc and "assumed" in module_doc
    verifier_doc = (txn.verify_toy.__doc__ or "").lower()
    assert "a9" in verifier_doc and "assumed" in verifier_doc and "not modelled" in verifier_doc

    # The transaction object reports the same thing, including the stacked shape.
    statement, _proof = txn.prove_toy(PARAMS, seed=20261204)
    report = statement.a9_disclosure()
    assert report["a9_assumed"] is True
    assert report["a9_composition_proven"] is False
    assert report["relation_count"] == 2
    assert report["relation_shape"] == (24, 34)
    assert report["transaction_shape"] == (48, 68)
    assert report["witness"] == 68
    assert "assumed" in report["detail"].lower()
    assert "not modelled" in report["composition"].lower()
