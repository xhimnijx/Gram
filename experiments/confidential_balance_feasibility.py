"""Is the balance half of a confidential transaction free here? (ZK brief route R2.)

`docs/ZK-CONSTRAINTS.md` claims the BDLOP commitment is additively homomorphic, so value *balance* could be a public
check on commitments with no proof at all -- leaving range/non-negativity as the only part that needs the missing
proof primitive. That is the most valuable claim in the brief to test, because if it is false the confidential-amount
programme is further away than the brief says.

This experiment does not implement confidential transactions and touches no consensus code. It checks, with the real
commitment code:

1. a value commits as a message row and the commitment is additively homomorphic;
2. a spender who knows every input's randomness can cancel the masks across inputs and outputs, after which the
   verifier's check -- `sum(C_in) - sum(C_out) = fee` as ring elements -- is a public check with no opening;
3. a prover who cancels incorrectly is caught;
4. a *minting* transaction (an output of `q - 1`, i.e. `-1`) still satisfies that public check, because it is a
   field equation; the integer equation is what fails. Range is therefore not optional, and it is exactly the part
   the current proof system cannot express (C-1 section 2);
5. what a value commitment costs at the shipped parameters.

Run:
    python experiments/confidential_balance_feasibility.py
"""

from __future__ import annotations

import json
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from radix_core.candidate_b.lattice import bdlop, ring  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402

Q = SMILE.modulus
ZERO_MASK = None  # built lazily once the key width is known


def value_poly(value: int):
    """A value is a constant polynomial in the message row: coefficient 0 holds it."""
    return ring.constant(value % Q)


def add_all(elements):
    total = elements[0]
    for element in elements[1:]:
        total = ring.add(total, element)
    return total


def negate_commitment(commitment):
    return type(commitment)(
        t=tuple(ring.neg(element) for element in commitment.t), u=ring.neg(commitment.u)
    )


def sum_commitments(commitments):
    total = commitments[0]
    for commitment in commitments[1:]:
        total = bdlop.add_commitments(total, commitment)
    return total


def commitment_bytes(commitment) -> int:
    """Wire size of one commitment: the t rows plus the u row, one R_q element each."""
    return (len(commitment.t) + 1) * SMILE.ring_degree * 4


def main() -> int:
    rng = random.Random(20261203)
    key = bdlop.setup(rng)
    zero_mask = tuple(ring.zero() for _ in range(key.width))

    # ---------------------------------------------------------------- 1. homomorphism
    random_a = bdlop.opening(rng)
    random_b = bdlop.opening(rng)
    commit_a = bdlop.commit(key, value_poly(1_234), random_a)
    commit_b = bdlop.commit(key, value_poly(4_321), random_b)
    combined = bdlop.add_commitments(commit_a, commit_b)
    combined_randomness = tuple(ring.add(x, y) for x, y in zip(random_a, random_b))
    homomorphic = bdlop.verify(key, combined, value_poly(1_234 + 4_321), combined_randomness)

    # ---------------------------------------------------------------- 2 and 3. the public balance check
    def balance_check(values_in, values_out, fee, cancel=True):
        """The verifier's public check, for a spender who cancels the masks (or fails to, with cancel=False)."""
        masks_in = [bdlop.opening(rng) for _ in values_in]
        if cancel:
            total_mask = tuple(
                add_all([mask[column] for mask in masks_in]) for column in range(key.width)
            )
        else:
            total_mask = tuple(ring.zero() for _ in range(key.width))
        masks_out = [zero_mask for _ in values_out[:-1]] + [total_mask]
        commitments_in = [bdlop.commit(key, value_poly(v), m) for v, m in zip(values_in, masks_in)]
        commitments_out = [bdlop.commit(key, value_poly(v), m) for v, m in zip(values_out, masks_out)]
        difference = bdlop.add_commitments(
            sum_commitments(commitments_in), negate_commitment(sum_commitments(commitments_out))
        )
        expected = type(difference)(
            t=tuple(ring.zero() for _ in difference.t), u=value_poly(fee)
        )
        return difference == expected

    fee = 10
    # 500,000 + 300,000 = 200,000 + 599,990 + 10 fee. The fixture has to balance as INTEGERS, or the honest
    # case proves nothing.
    honest_balance = balance_check([500_000, 300_000], [200_000, 599_990], fee)
    wrong_cancellation_caught = not balance_check(
        [500_000, 300_000], [200_000, 599_990], fee, cancel=False
    )

    # ---------------------------------------------------------------- 4. range is still required
    # The classic mint: one input, two outputs, one of them q - 1 (i.e. -1). The field equation holds; the integers
    # mint a unit. This is why the balance check alone is unsound and a range proof is mandatory.
    honest_small = balance_check([3], [2, 1], 0)
    minting_balances = balance_check([3], [4, Q - 1], 0)
    integer_difference = (4 + (Q - 1)) - 3  # = Q: the integers do not balance, the field does
    minted_units = 1  # the -1 output creates one unit
    K = 30  # every legal amount is below 2^30 < q/2, so one range check covers all of them
    q_minus_one_in_range = 0 <= (Q - 1) < (2 ** K)
    legal_amounts_below = 2 ** K <= Q // 2

    report = {
        "parameters": {
            "q": Q,
            "ring_degree": SMILE.ring_degree,
            "matrix_rows": SMILE.matrix_rows,
            "matrix_cols": SMILE.matrix_cols,
        },
        "1_homomorphism": {
            "commitments_add": homomorphic,
            "consequence": "value commitments sum: the message row adds and the masks add",
        },
        "2_public_balance_check": {
            "opening_needed": False,
            "honest_balance_passes": honest_balance,
            "wrong_mask_cancellation_is_caught": wrong_cancellation_caught,
            "consequence": (
                "the balance half of a confidential transaction can be a public ring-element check on the "
                "commitments -- no zero-knowledge proof, no missing primitive -- provided the spender cancels the "
                "masks, which a spender (who knows every input's opening) can always do"
            ),
        },
        "3_range_is_still_required": {
            "honest_small_balance_passes": honest_small,
            "minting_transaction_balances_mod_q": minting_balances,
            "integer_difference_equals_q": integer_difference == Q,
            "minted_units_if_allowed": minted_units,
            "q_minus_one_is_in_range_K30": q_minus_one_in_range,
            "legal_amounts_stay_below_q_over_2": legal_amounts_below,
            "consequence": (
                "the check is a field equation, so an output of q-1 (-1) balances and mints one unit. Range and "
                "non-negativity are not optional, and they are exactly the statements C-1 section 2 shows this "
                "proof system cannot express: the balance half is nearly free, the range half is the wall"
            ),
        },
        "4_cost": {
            "bytes_per_full_value_commitment": commitment_bytes(commit_a),
            "bytes_per_message_row": SMILE.ring_degree * 4,
            "range_planes_per_amount_at_K30": K,
            "note": (
                "the t rows dominate a standalone commitment, but in the real proof the value is one message row of "
                "the SMILE commitment, so its marginal cost is 512 B plus the K range planes per amount"
            ),
        },
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
