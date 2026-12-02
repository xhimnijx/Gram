"""Why the coefficient-domain amount path cannot be closed in this proof system.

This script is the quantitative evidence behind `docs/C-1-VALUE-BINDING.md`. It builds
no proofs; it measures the algebra that every proof in this tree runs on. Run it with

    python experiments/value_binding_obstruction.py

and it prints a report. The claims it checks, in order:

1. **The verifier's algebra is slot-wise.** `R_q = Z_q[X]/(X^128+1)` splits into 32
   irreducible quartic slots, and ring multiplication is the slot-wise product. Every
   check the SMILE verifier makes on committed messages is an R_q polynomial identity
   (the linear relations are multiplication by public ring elements, which is diagonal
   in the slot basis). A polynomial identity vanishes iff it vanishes in every slot, so
   the constraint set on the committed messages is a **product of per-slot constraint
   sets**. Nothing a slot-wise system checks can couple slot i to slot j.

2. **The paper's digit set is not a product set.** Its amounts are coefficient-domain
   polynomials `ǎ = sum d_i X^i` with `d_i in {0,1,2,3}`. Take two such polynomials and
   splice their slot values: for every slot, take the slot residue from one or the
   other. The result passes every per-slot test either input passes -- it is in the
   product set -- and it is essentially never a digit polynomial. So a sound slot-wise
   system cannot even state "each coefficient is a digit": it would have to accept
   messages the statement excludes. The same splice refutes the balance statement,
   because two balanced outputs can be spliced into an unbalanced pair while staying
   inside the product set.

3. **The trace pairing is exact at the statement level, and unusable inside the proof.**
   A public `w4` exists with `P(w4, m) = sum 4^i d_i` on slot-domain digits (this is
   C2's observation, confirmed), but `P` is a scalar Z_q-bilinear form: the challenge
   enters as a ring product, `P(w4, c*k)` is not a function of `P(w4, k)` and `c`, so
   the prover cannot commit a masked trace and have the verifier compare it. Measured
   below: same trace, different challenge-scaled trace.

4. **Even the evaluation at 4 is only one coefficient of a public product.** There is a
   public `a` with `(a*m)_0 = ǎ(4)` for every m, but the verifier checks whole ring
   elements, not nominated coefficients of hidden messages (the one coefficient check it
   does make is on a *transmitted* element, `h`, which is pinned by the equations and
   cannot be steered to a hidden message). So the functional exists and still cannot be
   checked.

The conclusion is in the doc; this file exists so the conclusion can be reproduced.
"""

from __future__ import annotations

import json

from radix_core.candidate_b.lattice import carry, ring, subring
from radix_core.candidate_b.lattice.params import SMILE

SLOTS = 32
P_ = SMILE


def slot_residues(poly) -> tuple:
    return subring.slots(poly, P_)


def splice(left, right, mask) -> tuple:
    """Slot-wise mixture: slot i from `left` if mask[i], else from `right`."""
    residues = tuple(
        a if choose else b for a, b, choose in zip(slot_residues(left), slot_residues(right), mask)
    )
    return subring.glue(residues, P_)


def is_digit_poly(poly, digits: int = 32) -> bool:
    return all(value in (0, 1, 2, 3) for value in poly[:digits]) and all(
        value == 0 for value in poly[digits:]
    )


def check_ring_is_slot_wise() -> dict:
    """1. CRT decomposition and slot-wise multiplication, checked on random elements."""
    import random

    rng = random.Random(11)
    for _ in range(8):
        left = ring.sample_uniform(rng, P_)
        right = ring.sample_uniform(rng, P_)
        assert subring.glue(slot_residues(left), P_) == left
        product = ring.mul(left, right, P_)
        expected = subring.glue(
            subring.slot_multiply(slot_residues(left), slot_residues(right), P_), P_
        )
        assert product == expected
    degree = P_.ring_degree
    return {
        "ring_degree": degree,
        "slots": SLOTS,
        "slot_field_degree": degree // SLOTS,
        "slot_wise_multiplication": "verified on 8 random pairs",
        "consequence": (
            "a ring identity is a conjunction of 32 independent slot equations; the "
            "constraint set on committed messages is a product of per-slot sets"
        ),
    }


def check_digit_set_is_not_a_product(trials: int = 200) -> dict:
    """2a. Splice two coefficient-domain digit polynomials; the splice is not one."""
    import random

    rng = random.Random(12)
    spliced_not_digit = 0
    for _ in range(trials):
        amounts = [rng.randrange(1 << 60), rng.randrange(1 << 60)]
        polys = [carry.digit_poly(_digits(amount)) for amount in amounts]
        mask = [rng.randrange(2) for _ in range(SLOTS)]
        mixed = splice(polys[0], polys[1], mask)
        # Every slot residue equals one of the two honest residues, so any per-slot
        # predicate both honest polynomials satisfy is satisfied by the splice.
        for index in range(SLOTS):
            assert slot_residues(mixed)[index] in (
                slot_residues(polys[0])[index],
                slot_residues(polys[1])[index],
            )
        if not is_digit_poly(mixed):
            spliced_not_digit += 1
    return {
        "trials": trials,
        "splices_that_are_not_coefficient_digit_polynomials": spliced_not_digit,
        "splices_that_pass_every_per_slot_membership_test": trials,
        "consequence": (
            "any slot-wise range check accepts messages that are not digit polynomials; "
            "the standard cannot be expressed as a slot-wise constraint set"
        ),
    }


def _digits(amount: int, digits: int = 32) -> tuple:
    """Base-4 digits, least significant first (module-local copy to keep the script thin)."""
    out = []
    for _ in range(digits):
        out.append(amount & 3)
        amount >>= 2
    return tuple(out)


def check_balance_is_not_a_product(trials: int = 200) -> dict:
    """2b. Splice two balanced output pairs into an unbalanced pair."""
    import random

    rng = random.Random(13)
    total = 1234
    unbalanced = 0
    for _ in range(trials):
        first = rng.randrange(total + 1)
        pairs = [
            (
                carry.digit_poly(_digits(first)),
                carry.digit_poly(_digits(total - first)),
            )
        ]
        second = rng.randrange(total + 1)
        pairs.append(
            (
                carry.digit_poly(_digits(second)),
                carry.digit_poly(_digits(total - second)),
            )
        )
        mask = [rng.randrange(2) for _ in range(SLOTS)]
        # ONE mask for the whole output pair: in every slot the pair of slot values comes
        # from the same balanced witness, so the spliced pair really is in the product of
        # the per-slot projections of the balanced set. A mask chosen independently per
        # output would leave that product and the argument would be weaker.
        left = splice(pairs[0][0], pairs[1][0], mask)
        right = splice(pairs[0][1], pairs[1][1], mask)
        if carry.evaluate(left) + carry.evaluate(right) != total:
            unbalanced += 1
    return {
        "trials": trials,
        "spliced_pairs_that_are_unbalanced": unbalanced,
        "note": (
            "each slot of the spliced pair comes from a genuinely balanced witness -- the "
            "pair is in the product set -- and the pair does not balance"
        ),
        "consequence": (
            "a slot-wise system cannot enforce the integer balance equation either; "
            "the balance statement is not a product of per-slot statements"
        ),
    }


def pairing(w, m) -> int:
    """`P(w, m) = sum over slots of the constant coordinate of w_s * m_s`."""
    product = ring.mul(w, m, P_)
    return sum(residue[0] for residue in slot_residues(product)) % P_.modulus


def check_trace_pairing(trials: int = 5, basis_count: int = P_.ring_degree) -> dict:
    """3. The pairing recovers the slot-domain amount, and is not multiplicative."""
    import random

    rng = random.Random(14)
    w4 = subring.from_constants(tuple(pow(4, index, P_.modulus) for index in range(SLOTS)), P_)
    amounts = [rng.randrange(1 << 60) for _ in range(trials)]
    recovered = []
    for amount in amounts:
        digits = _digits(amount)
        message = subring.from_constants(digits, P_)
        # The pairing is evaluated over Z_q, so it recovers the integer modulo q. The
        # supply cap exists precisely to make that residue the integer again.
        recovered.append(pairing(w4, message) == amount % P_.modulus)
    assert all(recovered), "the pairing must recover the amount exactly, as C2 claimed"

    # The failure, in its sharpest form: `m -> P(w4, c*m)` is a *different* linear
    # functional of m than `m -> P(w4, m)`, for every challenge c that is not a scalar.
    # Weights of the two functionals on the coefficient basis X^k.
    challenge = tuple(rng.randrange(-1, 2) for _ in range(P_.ring_degree))
    weights_plain = []
    weights_scaled = []
    for index in range(basis_count):
        vector = tuple(1 if position == index else 0 for position in range(P_.ring_degree))
        weights_plain.append(pairing(w4, vector))
        scaled = ring.mul(tuple(value % P_.modulus for value in challenge), vector, P_)
        weights_scaled.append(pairing(w4, scaled))
    pivot = next(index for index, value in enumerate(weights_plain) if value)
    ratio = weights_scaled[pivot] * pow(weights_plain[pivot], -1, P_.modulus) % P_.modulus
    proportional = all(
        weights_scaled[index] == ratio * weights_plain[index] % P_.modulus
        for index in range(basis_count)
    )
    return {
        "pairing_recovers_amount": recovered,
        "challenge_scaled_trace_is_the_same_functional": proportional,
        "same_trace_different_challenge_scaled_trace": {
            "plain_weights_head": weights_plain[:4],
            "scaled_weights_head": weights_scaled[:4],
        },
        "consequence": (
            "P(w4, c*m) is not a scalar multiple of P(w4, m) unless c is a scalar, so a "
            "prover cannot commit a masked trace P(w4, sum w a) and have the verifier "
            "reconcile it against the challenge-scaled one. This is the failure measured "
            "in REVIEW-FINDINGS ('the trace pairing does not survive being turned into a "
            "scalar check'), reproduced independently"
        ),
    }


def check_eval_at_four_is_one_coefficient() -> dict:
    """4. `(a*m)_0 = ǎ(4)`, yet the verifier has no way to check a coefficient."""
    import random

    rng = random.Random(15)
    modulus = P_.modulus
    # Coefficient 0 of a*m is a_0*m_0 - sum_{i=1}^{127} a_i*m_{128-i}. To make it equal
    # sum_i 4^i m_i, set a_0 = 1 and a_{128-i} = -(4^i) for i >= 1.
    a = [0] * P_.ring_degree
    a[0] = 1
    for index in range(1, P_.ring_degree):
        a[(P_.ring_degree - index) % P_.ring_degree] = -(pow(4, index, modulus)) % modulus
    a = tuple(a)

    for _ in range(4):
        message = ring.sample_uniform(rng, P_)
        coefficient = ring.mul(a, message, P_)[0]
        evaluation = carry.evaluate(message)
        assert coefficient == evaluation % modulus
    digits_poly = carry.digit_poly(_digits(987654321))
    assert ring.mul(a, digits_poly, P_)[0] == carry.evaluate(digits_poly) % modulus

    # No non-zero public ring element can turn "the evaluation is zero" into a ring
    # identity: pick w != 0, then find m with ǎ(4)=0 but a·m != 0.
    w = ring.sample_uniform(rng, P_)
    witness = list(ring.sample_uniform(rng, P_))
    # Adjust the constant coefficient so the evaluation is exactly zero.
    current = carry.evaluate(tuple(witness))
    witness[0] = (witness[0] - current) % modulus
    message = tuple(witness)
    assert carry.evaluate(message) % modulus == 0
    product = ring.mul(w, message, P_)
    return {
        "eval_at_four_is_coefficient_zero_of_public_product": True,
        "public_element_found": True,
        "no_ring_identity_realises_the_functional": any(product),
        "consequence": (
            "the verifier checks whole ring elements, not nominated coefficients of "
            "hidden messages; the one coefficient check in the protocol (h's prefix) "
            "applies to a transmitted element pinned by the equations, so it cannot be "
            "steered to a coefficient of a committed message"
        ),
    }


def report() -> dict:
    return {
        "parameters": {
            "modulus": P_.modulus,
            "ring_degree": P_.ring_degree,
            "slots": SLOTS,
        },
        "1_ring_is_slot_wise": check_ring_is_slot_wise(),
        "2a_digit_set_is_not_a_product": check_digit_set_is_not_a_product(),
        "2b_balance_is_not_a_product": check_balance_is_not_a_product(),
        "3_trace_pairing": check_trace_pairing(),
        "4_eval_at_four": check_eval_at_four_is_one_coefficient(),
    }


def main() -> None:
    print(json.dumps(report(), indent=2))


if __name__ == "__main__":
    main()
