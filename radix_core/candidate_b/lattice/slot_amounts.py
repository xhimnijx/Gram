"""Confidential amounts at the boundary the current proof system can actually reach.

STATUS: research prototype for PLAN C-1. Library level only -- nothing here is wired
into the chain, the wallet, or the wire format, and the consensus path does not import
it. The soundness argument below is conditional on assumptions named at the end.

Why this is not the paper's construction
----------------------------------------
The paper commits an amount as a coefficient-domain base-4 digit polynomial
``ǎ = sum d_i X^i`` with ``d_i in {0,1,2,3}``; the amount is ``ǎ(4)`` and balance is the
polynomial identity ``sum(in) - sum(out) - fee = carry * (X - 4)``. Every check there is
about *coefficients*. The range primitive this codebase has proves a statement about
*CRT slots*: a committed message whose 32 quartic slots each hold a 0 or a 1. Those two
constraint systems do not compose, and `docs/C-1-VALUE-BINDING.md` shows that no
constraint the current verifier can check can enforce the coefficient-domain statement:
the verifier's relations decompose over the 32 slots, while coefficient-domain digit
membership and the evaluation at 4 couple them. The gap is not an encoding choice; it
is the absence of a proof of Z_q-linear relations over committed message coordinates
(the "bridge").

What is built instead
---------------------
The only encoding that *is* expressible is slot-wise, so the amount lives in **slot 0**
of a committed amount message ``A`` (the other 31 slots are unused padding -- and this
module never reads them). Then:

* **Range.** ``bits`` committed messages ``b_i`` are proven slot-wise binary by the
  proof's existing ``b(b-1) = 0`` constraint (one beta challenge each). One relation
  ``e * (A - sum 2^i b_i) = 0``, where ``e`` is the CRT idempotent of slot 0, forces
  ``A``'s slot-0 value to be the integer ``sum 2^i * (b_i's slot-0 value)``, which is in
  ``[0, 2^bits)`` because every bit is in ``{0,1}``. The idempotent weight is what makes
  the relation read slot 0 and nothing else: ``e * x`` is zero in every other slot, so
  the identity ``e*(...) = 0`` is exactly "the slot-0 components agree".
* **Balance.** One relation per amount and one for the sum, all weighted by the same
  idempotent, force the slot-0 amounts of the inputs to equal the slot-0 amounts of the
  outputs plus the public fee, mod q. Because every amount is below ``2^bits`` and the
  supply cap is below ``q/2``, the congruence is an integer equality, not a wrap.

The fee is public and is subtracted in the same slot: the balance relation's constant is
`fee * e`, i.e. the scalar `fee` in slot 0 and zero elsewhere.

Soundness argument (conditional, and what it rests on)
------------------------------------------------------
Let an accepting proof exist. The SMILE extraction argument for ``[A | I_k]`` returns
messages ``A_j`` and ``b_{j,i}`` for the commitment and the range rows; the
``b(b-1)=0`` check then forces every slot value of every ``b_{j,i}`` to be 0 or 1, and
the independent-challenge relations force the polynomial identities
``e*(A_j - sum_i 2^i b_{j,i}) = 0`` and ``e*(sum_in A - sum_out A - fee) = 0`` to hold.
In slot 0 those are ``a_j = sum_i 2^i beta_{j,i}`` with ``beta in {0,1}`` and
``sum_in a - sum_out a = fee (mod q)``. Since ``0 <= a_j < 2^bits`` and the total supply
is below ``2^bits <= q/2``, the last congruence is an equality over the integers. The
commitment is binding under M-SIS, so the extracted amounts are the committed ones.

Every step except the two named below is implemented and cross-checked in this tree; the
honest half of the range statement is the same machinery `test_candidate_b_range_proof`
already exercises. What it *rests on*, and does not itself supply:

1. the SMILE extraction argument (C1's, unwritten -- stated in `docs/PAPER.md` section
   8 as a limitation). Without it this is a statement about equations, not a proof of
   knowledge;
2. M-SIS binding of the BDLOP commitment at the declared parameters;
3. ``2^bits <= q/2`` and a consensus supply cap: ``bits=30`` covers the whole emission
   minted schedule (570,100,000 < 2^30; the emission function's total including the unminted
   genesis block is 570,102,000) and ``q/2 = 2,147,483,168``;
4. the **new** independent-challenge relation mode in `setmembership` (see
   `docs/C-1-VALUE-BINDING.md`): the legacy mode checks only the sum of relation
   residuals, and this construction has ``n_amounts + 1`` relations, so without the
   mode two false relations could cancel.

What this construction does **not** do -- the part a real confidential transaction needs
beyond it:

* it does not bind the amount messages to the input/output *coins*. The paper does that
  with the auxiliary commitment ``t'`` and the ``c*beta_i`` recommitment equations
  (Fig. 12); that is a second layer of protocol, not a linear relation, and it is not
  built here;
* it cannot prove that an amount is a single scalar shared by all slots. That is the
  coefficient-domain bridge, and it is impossible in this proof system (the theorem in
  the doc). A wallet that accepts a coin must therefore read its amount from slot 0 and
  treat the other slots as non-semantic padding;
* it says nothing about the privacy of the amount vector beyond what the commitment
  hides; the range bits are committed, not transmitted, as in the existing range layer.

Cost (measured, formula asserted by the tests)
---------------------------------------------
Each amount costs ``bits`` range messages and one amount message: ``bits + 1``
commitment components, 512 bytes each at these parameters, over the 21,760-byte
baseline proof. For the paper's (2,2) transaction at ``bits = 30`` that is
``4 * 31 * 512 = 63,488`` bytes of commitments, i.e. an 85,248-byte proof. The chain's
budget in `docs/PROOF-BUDGET.md` is stated **on the wire**, and that document measures
the JSON/hex envelope at 2.5-2.7x the proof bytes, so the honest comparison is
``~213 KB on the wire, about 26x the 8,296-byte wire budget`` (comparing the proof bytes
straight to the wire budget would understate the gap at 10x). The construction is sound
at the statement level and far too large to ship -- which is the honest cost of the only
encoding the current proof system admits.
"""

from __future__ import annotations

import random

from radix_core.candidate_b.lattice import ring, setmembership as S, subring
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters

#: CRT slots in one ring element (128 coefficients / 4 per quartic slot).
SLOTS = 32

#: Bits per amount: the minted emission totals 570,100,000 < 2^30, and 2^30 < q/2.
DEFAULT_BITS = 30

#: Proof size of the same statement with no range or amount components, in bytes. The
#: tests derive the increment from real proofs rather than trusting this number; it is
#: here so a cost estimate can be printed without building four proofs.
BASELINE_PROOF_BYTES = 21_760

#: One commitment component is one full R_q element, 4 bytes per coefficient.
COMPONENT_BYTES = 4 * SMILE.ring_degree

#: Per-transaction budget derived in `docs/PROOF-BUDGET.md`. It is a **wire** budget.
TX_PROOF_BUDGET_BYTES = 8_296

#: Measured JSON/hex envelope growth from `docs/PROOF-BUDGET.md` §2.3: a transaction is
#: 2.5-2.7x its proof bytes. The lower end is used so the reported wire figure is not
#: inflated by the estimate.
WIRE_OVERHEAD_FACTOR = 2.5


class SlotAmountError(ValueError):
    """An amount, a fee, or a shape is outside what this construction states."""


def slot_idempotent(parameters: SmileParameters = SMILE) -> tuple:
    """The CRT idempotent of slot 0: 1 in slot 0, 0 in every other slot.

    Multiplying by it projects a committed ring element onto its slot-0 component, which
    is the only projection a linear relation over committed messages can express (the
    relation's weights are public ring elements, and multiplication is diagonal in the
    slot basis).
    """
    return subring.from_constants((1,) + (0,) * (SLOTS - 1), parameters)


def _slot_zero_message(value: int, parameters: SmileParameters) -> tuple:
    """A message whose slot-0 component is `value` and whose other slots are zero."""
    return subring.from_constants((value % parameters.modulus,) + (0,) * (SLOTS - 1), parameters)


def amount_message(amount: int, parameters: SmileParameters = SMILE) -> tuple:
    """The committed amount message: the amount in slot 0, padding zero elsewhere."""
    return _slot_zero_message(amount, parameters)


def bit_messages(amount: int, bits: int, parameters: SmileParameters = SMILE) -> tuple:
    """The `bits` slot-wise-binary messages for one amount, least significant first."""
    _check_amount(amount, bits, parameters)
    return tuple(
        _slot_zero_message((amount >> index) & 1, parameters) for index in range(bits)
    )


def _check_amount(amount: int, bits: int, parameters: SmileParameters) -> None:
    if type(amount) is not int or amount < 0:
        raise SlotAmountError("an amount must be a non-negative integer")
    if amount >= (1 << bits):
        raise SlotAmountError(f"amount {amount} does not fit {bits} bits")
    if amount >= parameters.modulus // 2:
        raise SlotAmountError("amount is at or above q/2: balance could wrap")


def shape(n_amounts: int, bits: int) -> tuple[int, int]:
    """`(range_count, carry_count)` for a statement over `n_amounts` amounts.

    Range messages are the `bits` bit planes of every amount; carry rows are the amount
    messages themselves. Both are ordinary BDLOP rows, so adding them does not change
    the commitment width, the Gaussian tables, or the masking dimension.
    """
    if type(n_amounts) is not int or n_amounts < 1:
        raise SlotAmountError("a statement needs at least one amount")
    if type(bits) is not int or bits < 1:
        raise SlotAmountError("bits must be a positive integer")
    if (1 << bits) > SMILE.modulus // 2:
        raise SlotAmountError("2^bits must not exceed q/2")
    return n_amounts * bits, n_amounts


def relations(n_inputs: int, n_outputs: int, fee: int, bits: int) -> tuple[S.LinearRelation, ...]:
    """The verifier-side relations; they depend on the shape and the fee, not the amounts.

    Layout, and the reason the ids are what they are: `setmembership` indexes the extra
    committed messages with negative positions, range rows first and carry rows after
    them. So range row `r` is position `-(r+1)` and carry row `j` is position
    `-(range_count + j + 1)`.
    """
    if fee < 0:
        raise SlotAmountError("the fee must not be negative")
    n_amounts = n_inputs + n_outputs
    range_count, _carry_count = shape(n_amounts, bits)
    e = slot_idempotent()
    out: list[S.LinearRelation] = []

    # Per amount: e * (A_j - sum_i 2^i b_{j,i}) = 0, i.e. the slot-0 components agree.
    for j in range(n_amounts):
        weights = [e]
        positions = [-(range_count + j + 1)]
        for index in range(bits):
            weights.append(ring.scalar(-(1 << index), e))
            positions.append(-(j * bits + index + 1))
        out.append(
            S.LinearRelation(
                weights=tuple(weights), positions=tuple(positions), constant=ring.zero()
            )
        )

    # Balance, in slot 0 only: e * (sum_in A - sum_out A - fee) = 0.
    weights = tuple([e] * n_inputs + [ring.neg(e)] * n_outputs)
    positions = tuple(-(range_count + j + 1) for j in range(n_amounts))
    out.append(
        S.LinearRelation(
            weights=weights, positions=positions, constant=ring.scalar(fee, e)
        )
    )
    return tuple(out)


def build_witness(
    inputs: list[int],
    outputs: list[int],
    fee: int,
    bits: int = DEFAULT_BITS,
    parameters: SmileParameters = SMILE,
) -> dict:
    """The amount messages, the range bit messages, and the relations.

    Raises rather than producing a proof of a statement that is false or meaningless:
    an out-of-range amount has no bit decomposition, so there is nothing honest to
    prove. A caller that wants a *negative* demonstration passes a message that does not
    match its bits (see the tests).
    """
    if not inputs:
        raise SlotAmountError("a spend needs at least one input")
    if not outputs:
        raise SlotAmountError("a spend needs at least one output")
    if fee < 0:
        raise SlotAmountError("the fee must not be negative")
    amounts = list(inputs) + list(outputs)
    for amount in amounts:
        _check_amount(amount, bits, parameters)
    _check_amount(fee, bits, parameters)

    range_bits = tuple(
        message for amount in amounts for message in bit_messages(amount, bits, parameters)
    )
    carry_bits = tuple(amount_message(amount, parameters) for amount in amounts)
    return {
        "range_bits": range_bits,
        "carry_bits": carry_bits,
        "relations": relations(len(inputs), len(outputs), fee, bits),
        "range_count": len(range_bits),
        "carry_count": len(carry_bits),
        "amounts": amounts,
    }


def prove_spend(
    keys: S.Keys,
    statement: S.Statement,
    secret: tuple,
    index: int,
    message: bytes,
    inputs: list[int],
    outputs: list[int],
    fee: int,
    rng: random.Random,
    bits: int = DEFAULT_BITS,
    parameters: SmileParameters = SMILE,
) -> S.Proof:
    """Prove the hidden amounts balance and are in range, in independent-challenge mode."""
    witness = build_witness(inputs, outputs, fee, bits, parameters)
    return S.prove(
        keys,
        statement,
        secret,
        index,
        message,
        rng,
        parameters,
        None,
        witness["range_bits"],
        witness["relations"],
        witness["carry_bits"],
        True,
    )


def verify_spend(
    keys: S.Keys,
    statement: S.Statement,
    proof: S.Proof,
    message: bytes,
    n_inputs: int,
    n_outputs: int,
    fee: int,
    bits: int = DEFAULT_BITS,
    parameters: SmileParameters = SMILE,
) -> bool:
    """Verify without seeing any amount: only the shape and the public fee are needed."""
    _, carry_count = shape(n_inputs + n_outputs, bits)
    if carry_count != len(keys.carry_rows):
        return False
    try:
        verify_relations = relations(n_inputs, n_outputs, fee, bits)
    except SlotAmountError:
        return False
    return S.verify(
        keys,
        statement,
        proof,
        message,
        parameters,
        None,
        verify_relations,
        True,
    )


def cost(
    n_inputs: int = 2, n_outputs: int = 2, bits: int = DEFAULT_BITS
) -> dict:
    """Bytes added by the construction, by construction and measured against the budget.

    The per-component figure is exact: the proof format is `encode`d full ring elements
    for commitments, so one extra row is exactly `COMPONENT_BYTES`. The tests assert the
    increment on a real proof equals `components * COMPONENT_BYTES`.
    """
    n_amounts = n_inputs + n_outputs
    components = n_amounts * (bits + 1)
    increment = components * COMPONENT_BYTES
    total = BASELINE_PROOF_BYTES + increment
    wire = int(total * WIRE_OVERHEAD_FACTOR)
    return {
        "inputs": n_inputs,
        "outputs": n_outputs,
        "bits": bits,
        "components": components,
        "increment_bytes": increment,
        "proof_bytes": total,
        "wire_bytes_estimate": wire,
        "budget_bytes": TX_PROOF_BUDGET_BYTES,
        # The budget is a wire budget, so this is the honest multiple:
        "budget_multiple": wire / TX_PROOF_BUDGET_BYTES,
        # Kept separately so the proof/commitment arithmetic is auditable on its own:
        "proof_budget_multiple": total / TX_PROOF_BUDGET_BYTES,
        "wire_seconds_at_8333_bps": wire / 8_333,
    }
