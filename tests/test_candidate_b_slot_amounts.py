"""The slot-0 hidden-amount construction, with real proofs and real refusals.

`slot_amounts.py` is the only sound amount-confidential encoding the current proof
system admits. These tests are the evidence for that sentence and for its cost:

* an honest hidden-amount spend **verifies** (the amount messages are committed, not
  transmitted, and the verifier is given only the shape and the public fee);
* an **unbalanced** spend is refused by the proof: the slot-0 balance relation does not
  hold, so the verifier's equation fails;
* an amount that is **negative mod q** passes the balance congruence and is refused by
  the range relation -- this is the test that isolates what the range layer is for,
  because `3 = (q-1) + 4 (mod q)` balances while `q-1` is not in `[0, 2^bits)`;
* the measured proof size equals the exact cost formula the doc quotes.

The last one is how the cost claim is made honest: the proof format writes every
commitment component as a full ring element, so `(bits+1)` components per amount is a
measured increment, not an estimate.

Scope: this is a statement-level prototype. The amount messages are not yet bound to
input/output *coins* -- that is the paper's auxiliary-commitment/recommitment layer, and
it is not built here (`docs/C-1-VALUE-BINDING.md`). Proofs cost one to three minutes
each, so the module is marked slow.
"""

import random

import pytest

from radix_core.candidate_b.lattice import ring, setmembership as S, slot_amounts as A
from radix_core.candidate_b.lattice.params import SMILE

pytestmark = pytest.mark.slow

DEPTH = 2
ROWS = 4
INDEX = 2
BITS = 2


def build(n_amounts: int, seed: int = 82):
    """Keys and a ring statement sized for the amount construction."""
    range_count, carry_count = A.shape(n_amounts, BITS)
    rng = random.Random(seed)
    keys = S.setup(
        rng, DEPTH, None, ROWS, range_count=range_count, carry_count=carry_count
    )
    matrix = tuple(
        tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_cols))
        for _ in range(ROWS)
    )
    secret = ring.sample_vector(rng, SMILE.matrix_cols, small=True, parameters=SMILE)
    public = tuple(ring.dot(row, secret, SMILE) for row in matrix)
    ring_keys = [
        tuple(ring.sample_uniform(rng) for _ in range(ROWS)) for _ in range(1024)
    ]
    ring_keys[INDEX] = public
    statement = S.Statement(matrix=matrix, keys=tuple(ring_keys), depth=DEPTH)
    return keys, statement, secret


def prove(keys, statement, secret, witness, message=b"slot-amounts", seed=5):
    return S.prove(
        keys,
        statement,
        secret,
        INDEX,
        message,
        random.Random(seed),
        None,
        None,
        witness["range_bits"],
        witness["relations"],
        witness["carry_bits"],
        True,
    )


def test_a_hidden_amount_spend_verifies_and_costs_the_stated_size():
    # input 3 = output 2 + fee 1, with 2 bits per amount (amounts must be below 4).
    keys, statement, secret = build(n_amounts=2)
    witness = A.build_witness([3], [2], fee=1, bits=BITS)
    proof = prove(keys, statement, secret, witness)

    assert A.verify_spend(
        keys, statement, proof, b"slot-amounts", n_inputs=1, n_outputs=1, fee=1, bits=BITS
    ) is True

    # The cost formula: one component per range message plus one per amount message.
    extra = witness["range_count"] + witness["carry_count"]
    assert proof.size_bytes == A.BASELINE_PROOF_BYTES + extra * A.COMPONENT_BYTES

    # The amounts are committed, never transmitted.
    encoded = proof.encode()
    for message in witness["carry_bits"] + witness["range_bits"]:
        assert ring.encode(message, SMILE) not in encoded


def test_an_unbalanced_spend_is_refused_by_the_proof():
    """The slot-0 balance relation is not satisfied, so the verifier's equation fails.

    The prover library is given the amount messages as witnesses; the residual
    `e*(3 - 0 - 1)` is non-zero, and with independent relation challenges nothing else
    in the equation can cancel it.
    """
    keys, statement, secret = build(n_amounts=2)
    witness = A.build_witness([3], [2], fee=1, bits=BITS)
    bad = dict(witness)
    bad["carry_bits"] = (A.amount_message(3), A.amount_message(0))  # output claims 0
    proof = prove(keys, statement, secret, bad)

    assert A.verify_spend(
        keys, statement, proof, b"slot-amounts", n_inputs=1, n_outputs=1, fee=1, bits=BITS
    ) is False


def test_the_range_relation_refuses_an_amount_that_is_negative_mod_q():
    """Balance alone cannot catch this: `3 = (q-1) + 4 (mod q)` is a true congruence.

    The output amount message holds `q-1` (i.e. -1) in slot 0, the fee is 4, and the
    input is 3: the balance relation residual is `e*(3 - (q-1) - 4) = e*(-q) = 0`, which
    the test asserts directly. The bit messages can only produce sums in `[0, 3]`, so
    the decomposition residual `e*((q-1) - 0)` is non-zero and the proof is refused.
    That is precisely the job the range layer does for a construction without carries.
    """
    keys, statement, secret = build(n_amounts=2)
    fee = 4
    input_amount, output_amount = 3, SMILE.modulus - 1

    e = A.slot_idempotent()
    # The balance congruence really holds: e*(in - out - fee) == 0 over R_q.
    total = ring.sub(
        ring.sub(A.amount_message(input_amount), A.amount_message(output_amount)),
        ring.scalar(fee, e),
        SMILE,
    )
    assert ring.mul(e, total, SMILE) == ring.zero(SMILE)

    # The honest bit messages of the input, and *all-zero* bits for the output: no bit
    # assignment in {0,1}^2 can equal q-1, so the range relation cannot be satisfied.
    range_bits = A.bit_messages(input_amount, BITS) + A.bit_messages(0, BITS)
    witness = {
        "range_bits": range_bits,
        "carry_bits": (A.amount_message(input_amount), A.amount_message(output_amount)),
        "relations": A.relations(1, 1, fee, BITS),
    }
    proof = prove(keys, statement, secret, witness)

    assert A.verify_spend(
        keys, statement, proof, b"slot-amounts", n_inputs=1, n_outputs=1, fee=fee, bits=BITS
    ) is False


def test_the_cost_of_the_paper_transaction_pair():
    """The number the report quotes: (2,2) at 30 bits per amount.

    4 amounts * (30 range messages + 1 amount message) = 124 components of 512 bytes =
    63,488 bytes, on top of the 21,760-byte baseline => 85,248 proof bytes. The 8,296
    byte budget is a **wire** budget and PROOF-BUDGET measures the JSON/hex envelope at
    2.5x the proof, so the honest figure is ~213 KB on the wire, ~26x the budget. Both
    multiples are asserted so an accidental reframing of the claim fails the test.
    """
    measured = A.cost(2, 2, 30)
    assert measured["components"] == 124
    assert measured["increment_bytes"] == 124 * 512 == 63_488
    assert measured["proof_bytes"] == 21_760 + 63_488 == 85_248
    assert measured["wire_bytes_estimate"] == int(85_248 * 2.5) == 213_120
    assert 25.5 < measured["budget_multiple"] < 26.0
    assert 10.0 < measured["proof_budget_multiple"] < 10.5, (
        "the proof-bytes-only comparison must stay visible; it is the figure that "
        "understates the gap if the wire budget is misread as a proof budget"
    )

    # The single-slot range at the project's own supply cap is already 30 bits.
    assert 570_093_820 < (1 << 30) <= SMILE.modulus // 2
