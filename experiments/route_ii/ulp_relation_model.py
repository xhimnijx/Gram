#!/usr/bin/env python3
"""Route (ii) costing toy: the ULP (unstructured linear proof) relation shape versus
the current SMILE-style relation, at a toy scale that is fully executable.

Companion to ``docs/ROUTE-II-ULP.md`` (the route-(ii) costing component of
docs/C-1-VALUE-BINDING.md section 5, docs/CONFIDENTIAL-V2-A11-ANALYSIS.md route (d),
and PLAN C-27/C-34-adjacent work).  Standard library only.

WHAT THIS SCRIPT DEMONSTRATES
-----------------------------
(a) The current SMILE-style relation is a product of per-slot constraint sets: every
    check it makes on committed messages is an ``R_q`` polynomial identity (or a
    challenge/norm check), and after the CRT decomposition such identities are
    diagonal in the slot basis.  The toy constructs three concrete
    accepted-but-wrong witnesses at toy scale:
      1. a slot-binary message (every slot value in {0,1}) whose *coefficients* are
         not binary -- the current ``b(b-1) = 0`` slot check accepts it, while the
         paper's coefficient-domain range statement must reject it;
      2. a splice of two honest coefficient-domain digit polynomials: every slot
         value belongs to an honest witness, so every slot-wise test that accepts
         the honest witnesses accepts the splice, but its coefficient vector is not
         a digit polynomial;
      3. a splice of two honestly balanced spends: every slot's tuple comes from a
         balanced witness, so the ``R_q`` balance identity passes, while the
         integer balance equation fails.
    It also shows why the ``a(4)`` value row cannot be stated as a ring identity:
    for every non-zero public ``w`` the message ``X - 4`` has ``a(4) = 0`` but
    ``w * (X-4) != 0``, so no whole-ring identity pins the coefficient-domain value.

(b) The ULP shape: a public ``Z_q``-linear map ``M`` over committed message
    vectors, an opening proof (commitment binding, weak opening and extraction are
    ASSUMED, not modelled cryptographically), a random challenge vector ``gamma``
    with soundness error ``q^-1`` per challenge in the fully-split case and
    ``q^-k`` with ``k`` independent (in the real construction, Galois-derived)
    challenges.  With it the toy enforces:
      * a coefficient-domain digit identity: a committed polynomial's slot vector
        ``s`` is tied to a coefficient vector ``d`` by the Vandermonde matrix, ``d``
        is decomposed into two bit planes ``b0 + 2*b1``, and the bit planes are
        binary (the componentwise product constraint is ASSUMED available);
      * a balance identity: the coefficient-wise addition relation with a carry
        message, ``sum(in) - sum(out) - fee = (X - 4) * carry``, plus the ``a(4)``
        evaluation row, plus the relaxed-range check ``g = B*carry`` on the carry.
    Positive paths (honest digit witness, honest balanced spend) verify; negative
    paths (spliced coefficient vector, unbalanced spend, a q-1 wrap-mint output)
    are refused, and the ``q^-k`` challenge soundness is shown empirically.

WHAT THIS IS NOT
----------------
It is **not** a proof, **not** a implementation of Esgin-Nguyen-Seiler [15] or
Lyubashevsky-Nguyen-Seiler [25], **not** a measurement of proof sizes, and **not** a
security claim.  It is a statement-level model at toy parameters
(``q = 257``, ``d = 8``, digit base 4, amounts < 64).  Every probability printed is
either an exact count over the toy or formula arithmetic; the real parameters and
the real protocols must be implemented and measured separately.

ASSUMED, NOT PROVED (printed by the script as well)
---------------------------------------------------
* COMMITMENT BINDING: the toy has no commitment algebra; the verifier's checks are
  evaluated on the extracted message vector.  In the real system this step is the
  BDLOP commitment's M-SIS binding.
* WEAK OPENING: [2,15,25] extraction returns a weak opening (possibly with a
  challenge factor and a norm bound), not necessarily the honest opening.  The toy
  takes the extracted opening to be exact; route (ii)'s key question is whether
  the real extraction gives an exact ``Z_q`` witness for the linear system.
* EXTRACTION: knowledge soundness of the ULP (two accepting transcripts) and of
  the product proof are not modelled; the toy evaluates the predicates on the
  opening directly.
* PRODUCT PROOF: the componentwise product check ``b o (1-b) = 0`` is ASSUMED to be
  provided by the [2] machinery; the toy evaluates it directly.
* GALOIS AMPLIFICATION: the toy models ``k`` independent challenge draws.  [15]/[25]
  derive them from one challenge with ring automorphisms and prove the
  ``q^{-k d/l}`` error; the toy's independence is the shape, not the proof.
* FULLY-SPLITTING TRANSFER: the toy ring is fully split (``q = 257``, 8 scalar
  slots, ``d/l = 1``), which is C-1 section 5's route-(ii) assumption; the real
  construction needs a new prime ``q ~ 2^32`` with ``q = 1 mod 2d`` and a rewritten
  extraction argument.
* ZK / HIDING: nothing here is zero-knowledge or hiding; the toy verifier sees the
  message.
* NO-WRAP / RANGE: toy amounts are small by construction; the real statement needs
  the separate range/no-wrap argument.

Run from the repository root::

    python experiments/route_ii/ulp_relation_model.py

Exit code 0 means every *expected* check behaved as described above.
"""

from __future__ import annotations

import itertools
import random
import sys
from dataclasses import dataclass

# --------------------------------------------------------------------------------------
# Toy parameters.  q = 257 is prime and 256 | q - 1, so X^8 + 1 splits into 8 linear
# factors mod q: the toy ring is fully split with d/l = 1, the shape C-1 section 5 asks
# for.  Amounts are base-4 with DIGIT_COUNT digits, so 0 <= amount < 4^3 = 64.
# --------------------------------------------------------------------------------------

Q = 257
D = 8
BASE = 4
DIGIT_COUNT = 3
MAX_AMOUNT = BASE**DIGIT_COUNT
SEED = 20261204

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    """Record one expected behaviour of the model."""
    CHECKS.append((name, bool(ok), detail))
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))


# --------------------------------------------------------------------------------------
# 0. Toy ring arithmetic and the CRT slot decomposition.
# --------------------------------------------------------------------------------------


def sub(left, right):
    return [(a - b) % Q for a, b in zip(left, right)]


def mul(left, right):
    """Negacyclic multiplication in R_q = Z_q[X]/(X^8 + 1)."""
    out = [0] * D
    for i, a in enumerate(left):
        if not a:
            continue
        for j, b in enumerate(right):
            if not b:
                continue
            k = i + j
            if k < D:
                out[k] = (out[k] + a * b) % Q
            else:
                out[k - D] = (out[k - D] - a * b) % Q
    return out


def mul_x_minus_base(poly, base=BASE):
    """Multiplication by (X - base) in R_q, written coefficient-wise."""
    shifted = [0] * D
    shifted[0] = (-poly[D - 1]) % Q          # X * poly wraps coefficient D-1 with -1
    for i in range(1, D):
        shifted[i] = poly[i - 1]
    return [(shifted[i] - base * poly[i]) % Q for i in range(D)]


def mat_inverse_mod(matrix, modulus):
    """Gauss-Jordan inverse of a square matrix over the prime field."""
    size = len(matrix)
    work = [row[:] + [1 if i == j else 0 for j in range(size)] for i, row in enumerate(matrix)]
    for column in range(size):
        pivot = next(r for r in range(column, size) if work[r][column] % modulus)
        work[column], work[pivot] = work[pivot], work[column]
        inverse = pow(work[column][column], modulus - 2, modulus)
        work[column] = [(value * inverse) % modulus for value in work[column]]
        for r in range(size):
            if r != column and work[r][column]:
                factor = work[r][column]
                work[r] = [
                    (value - factor * other) % modulus
                    for value, other in zip(work[r], work[column])
                ]
    return [row[size:] for row in work]


def mat_vec_mod(matrix, vector, modulus=Q):
    return [
        sum(entry * value for entry, value in zip(row, vector)) % modulus
        for row in matrix
    ]


def find_roots():
    """Roots of X^8 + 1 mod 257: the primitive 16th roots of unity, raised to odd powers."""
    generator = 3
    zeta = pow(generator, (Q - 1) // 16, Q)
    assert pow(zeta, 16, Q) == 1 and pow(zeta, 8, Q) == Q - 1
    roots = [pow(zeta, 2 * j + 1, Q) for j in range(D)]
    assert len(set(roots)) == D
    for root in roots:
        assert pow(root, D, Q) == Q - 1
    return roots


ROOTS = find_roots()
V = [[pow(ROOTS[i], j, Q) for j in range(D)] for i in range(D)]
V_INV = mat_inverse_mod(V, Q)


def slots(poly):
    """The CRT slot vector: slots(p)_i = p(r_i), a fully-split linear image of p."""
    return mat_vec_mod(V, poly)


def coeffs(slot_vector):
    """Inverse CRT: the unique coefficient vector with these slot values."""
    return mat_vec_mod(V_INV, slot_vector)


def center(value):
    """Centred representative in [-q//2, q//2] for a residue mod q."""
    value %= Q
    return value if value <= Q // 2 else value - Q


# --------------------------------------------------------------------------------------
# 1. Coefficient-domain digit polynomials and the paper's balance/carry algebra.
# --------------------------------------------------------------------------------------


def digit_poly(amount):
    """Coefficient-domain base-4 digit polynomial for an amount < 4^DIGIT_COUNT."""
    if not 0 <= amount < MAX_AMOUNT:
        raise ValueError("amount outside the toy digit range")
    poly = [0] * D
    value = amount
    for index in range(DIGIT_COUNT):
        poly[index] = value % BASE
        value //= BASE
    return poly


def value_at_base(poly):
    """Evaluate a coefficient vector at X = 4, over the integers (small vectors only)."""
    return sum(center(coefficient) * (BASE**index) for index, coefficient in enumerate(poly))


def horner_value(poly):
    """Formal Horner evaluation at X = 4 using residues 0..q-1, as in the C-1 experiment."""
    total = 0
    for coefficient in reversed(poly):
        total = total * BASE + (coefficient % Q)
    return total


def is_digit_vector(poly):
    """Coefficient-domain digit membership: every coefficient in {0,1,2,3}, support <= 3."""
    return all(center(coefficient) in range(BASE) for coefficient in poly)


def digit_projections():
    """Per-slot projection of the honest digit-polynomial set (the product-set model)."""
    projections = [set() for _ in range(D)]
    for amount in range(MAX_AMOUNT):
        slot_vector = slots(digit_poly(amount))
        for index, slot_value in enumerate(slot_vector):
            projections[index].add(slot_value)
    return projections


def integer_quotient_x_minus_4(poly):
    """Exact integer division by (X - 4); returns None when the polynomial is not divisible."""
    coefficients = [center(coefficient) for coefficient in poly]
    while coefficients and coefficients[-1] == 0:
        coefficients.pop()
    if not coefficients:
        return [0] * D
    descending = list(reversed(coefficients))
    degree = len(descending) - 1
    if degree == 0:
        return None
    quotient = [0] * degree
    quotient[0] = descending[0]
    for index in range(1, degree):
        quotient[index] = descending[index] + BASE * quotient[index - 1]
    remainder = descending[degree] + BASE * quotient[degree - 1]
    if remainder != 0:
        return None
    return list(reversed(quotient)) + [0] * (D - degree)


def balance_residual(in_amounts, out_amounts, fee, carry):
    """The coefficient-domain residual D - (X - 4)*carry as an R_q element."""
    difference = [0] * D
    for poly in in_amounts:
        for index in range(D):
            difference[index] += center(poly[index])
    for poly in out_amounts:
        for index in range(D):
            difference[index] -= center(poly[index])
    difference[0] -= fee
    residual = sub([coefficient % Q for coefficient in difference], mul_x_minus_base(carry))
    return residual


def spend_messages(inputs, outputs, fee):
    """Honest coefficient-domain witness: four digit polynomials and the exact carry."""
    in_amounts = [digit_poly(amount) for amount in inputs]
    out_amounts = [digit_poly(amount) for amount in outputs]
    difference = [0] * D
    for poly in in_amounts:
        for index in range(D):
            difference[index] += poly[index]
    for poly in out_amounts:
        for index in range(D):
            difference[index] -= poly[index]
    difference[0] -= fee
    if value_at_base([coefficient % Q for coefficient in difference]) != 0:
        raise ValueError("the toy spend is not balanced")
    quotient = integer_quotient_x_minus_4([coefficient % Q for coefficient in difference])
    if quotient is None:
        raise ValueError("balanced difference had no integer (X - 4) quotient")
    carry = [coefficient % Q for coefficient in quotient]
    return {
        "in_amounts": in_amounts,
        "out_amounts": out_amounts,
        "carry": carry,
        "difference": difference,
    }


# --------------------------------------------------------------------------------------
# 2. Section (a): the current relation is a product of per-slot sets.
# --------------------------------------------------------------------------------------


def section_current_relation():
    print("\n" + "=" * 88)
    print("2. CURRENT SMILE-STYLE RELATION (model): a product of per-slot constraint sets")
    print("=" * 88)
    print(
        "  MODEL: setmembership.verify checks R_q polynomial identities on committed\n"
        "  messages.  In the slot basis every such identity is per-slot, so the accepted\n"
        "  message set is a product over slots (C-1 section 2; a sketch there, a model here)."
    )

    # --- (a1) slot-binary accepted, coefficient-binary refused. ----------------------
    slot_binary_witness = None
    for pattern in itertools.product((0, 1), repeat=D):
        candidate = list(pattern)
        polynomial = coeffs(candidate)
        if any(coefficient not in (0, 1) for coefficient in polynomial):
            slot_binary_witness = (candidate, polynomial)
            break
    assert slot_binary_witness is not None
    slot_vector, polynomial = slot_binary_witness
    slot_check = all(value in (0, 1) for value in slot_vector)
    coefficient_check = all(value in (0, 1) for value in polynomial)
    check(
        "a1 current relation: b(b-1)=0 holds in every slot",
        slot_check,
        f"slot vector {slot_vector}",
    )
    check(
        "a1 same message is not coefficient-binary (paper's range must reject)",
        not coefficient_check,
        f"coefficients {polynomial} (mod q); not all in {{0,1}}",
    )

    # --- (a2) digit-polynomial splice accepted by every slot-wise test. --------------
    projections = digit_projections()
    first, second = digit_poly(5), digit_poly(30)
    first_slots, second_slots = slots(first), slots(second)
    spliced = None
    for mask in range(2**D):
        candidate = [
            first_slots[index] if (mask >> index) & 1 else second_slots[index]
            for index in range(D)
        ]
        candidate_coefficients = coeffs(candidate)
        in_projections = all(candidate[index] in projections[index] for index in range(D))
        if in_projections and not is_digit_vector(candidate_coefficients):
            spliced = (mask, candidate, candidate_coefficients)
            break
    assert spliced is not None
    mask, spliced_slots, spliced_coefficients = spliced
    check(
        "a2 splice passes every per-slot test that accepts honest digit polynomials",
        all(spliced_slots[index] in projections[index] for index in range(D)),
        f"mask {mask:08b}; {sum(v in p for v, p in zip(spliced_slots, projections))}/8 slots "
        "lie in the honest projection",
    )
    check(
        "a2 splice is not a coefficient-domain digit polynomial",
        not is_digit_vector(spliced_coefficients),
        f"coefficients {spliced_coefficients} are not all in {{0,1,2,3}}",
    )

    # --- (a3) balanced-spend splice: R_q balance passes, integer balance fails. ------
    spend_a = spend_messages([7, 1], [4, 4], 0)
    spend_b = spend_messages([15, 1], [8, 8], 0)
    tuple_a = (
        spend_a["in_amounts"] + spend_a["out_amounts"] + [spend_a["carry"]]
    )
    tuple_b = (
        spend_b["in_amounts"] + spend_b["out_amounts"] + [spend_b["carry"]]
    )
    passing_masks = 0
    balanced_splice = None
    for mask in range(2**D):
        spliced_rings = []
        for component in range(len(tuple_a)):
            slot_vector = [
                slots(tuple_a[component])[index]
                if (mask >> index) & 1
                else slots(tuple_b[component])[index]
                for index in range(D)
            ]
            spliced_rings.append(coeffs(slot_vector))
        residual = balance_residual(
            spliced_rings[0:2], spliced_rings[2:4], 0, spliced_rings[4]
        )
        if any(value != 0 for value in residual):
            continue
        passing_masks += 1
        in_value = horner_value(spliced_rings[0]) + horner_value(spliced_rings[1])
        out_value = horner_value(spliced_rings[2]) + horner_value(spliced_rings[3])
        if in_value != out_value and balanced_splice is None:
            balanced_splice = (mask, spliced_rings, in_value, out_value)
    assert balanced_splice is not None
    mask, spliced_rings, in_value, out_value = balanced_splice
    check(
        "a3 balance splice: every slot satisfies the current R_q balance identity",
        passing_masks == 2**D,
        f"mask {mask:08b}; {passing_masks} of 256 slot masks pass the per-slot identity",
    )
    check(
        "a3 balance splice: the formal integer balance fails",
        in_value != out_value,
        f"Horner evaluation at X=4: inputs {in_value} vs outputs {out_value} "
        "(the C-1 section 2.2 splice measurement; coefficients are not digit polys)",
    )

    # --- (a4) the a(4) value row is not a whole-ring identity. -----------------------
    value_zero_message = [(Q - BASE) % Q, 1] + [0] * (D - 2)
    rng = random.Random(SEED)
    witnesses = 0
    for _ in range(16):
        weight = [rng.randrange(Q) for _ in range(D)]
        if all(value == 0 for value in weight):
            continue
        if value_at_base(value_zero_message) == 0 and any(
            value != 0 for value in mul(weight, value_zero_message)
        ):
            witnesses += 1
    check(
        "a4 no whole-ring identity can enforce the coefficient-domain a(4) row",
        witnesses == 16,
        "a(4)(X-4) = 0, yet w*(X-4) != 0 for 16/16 random non-zero public w",
    )


# --------------------------------------------------------------------------------------
# 3. Section (b): the ULP shape -- a public Z_q-linear map over committed messages.
# --------------------------------------------------------------------------------------


@dataclass
class Commitment:
    """A commitment handle.

    ASSUMED COMMITMENT BINDING: the toy has no commitment algebra.  In the real system
    the message vector is encoded in a BDLOP commitment and binding is M-SIS.
    """

    label: str
    size: int


@dataclass
class UlpProof:
    """A ULP proof handle.

    ASSUMED WEAK OPENING / EXTRACTION: [2,15,25] extraction returns an opening; the toy
    simply carries the exact message vector.  All assumptions are printed in section 3.1.
    """

    commitment: Commitment
    message: tuple


def residual(matrix, target, message):
    """The public Z_q-linear relation's residual M*m - u, one row per equation."""
    return [
        (sum(row[index] * message[index] for index in range(len(message))) - target[position])
        % Q
        for position, row in enumerate(matrix)
    ]


def dot(left, right):
    return sum(a * b for a, b in zip(left, right)) % Q


def draw_challenges(relations, rng, count):
    """`count` independent uniform challenge vectors (the Galois-amplified draws, modelled)."""
    rows = len(relations)
    return [[rng.randrange(Q) for _ in range(rows)] for _ in range(count)]


def ulp_verifies(matrix, target, message, challenges):
    """The ULP's challenge-projection check: <A m - u, gamma_i> = 0 for every i.

    Shape of [15]/[25] Appendix A.4 in the fully-split case (d/l = 1): the response ``h``
    reveals one coefficient of f, i.e. one scalar projection of the residual per
    challenge; a non-zero residual survives one uniform projection with probability 1/q.
    """
    difference = residual(matrix, target, message)
    return all(dot(difference, gamma) == 0 for gamma in challenges)


def verify_ulp_proof(commitment, matrix, target, proof, challenges):
    """Verifier-side model: ASSUMED opening and binding, then the ULP projection check.

    ASSUMED COMMITMENT BINDING / WEAK OPENING: the toy has no commitment algebra; a proof
    is checked on the opening it carries, with length matching the commitment.  In the
    real system these are the BDLOP binding and the [2,15,25] weak-opening extraction.
    """
    if not isinstance(proof, UlpProof):
        return False
    if proof.commitment is not commitment or len(proof.message) != commitment.size:
        return False
    return ulp_verifies(matrix, target, proof.message, challenges)


def verify_products(message, bit_positions):
    """ASSUMED PRODUCT PROOF [2]: componentwise b o (1 - b) = 0 on the bit messages."""
    for position in bit_positions:
        value = message[position] % Q
        if value * (1 - value) % Q != 0:
            return False
    return True


def build_digit_relation():
    """M_digit * m = 0 over message (s | d | b0 | b1).

    Rows 0..7   : s - V*d = 0          (the ULP-only Vandermonde/NTT tie)
    Rows 8..15  : d_i - b0_i - 2*b1_i = 0   (coefficient-domain digit identity)
    Rows 16..20 : d_i = 0 for i >= DIGIT_COUNT   (canonical support of the amount)
    """
    size = 4 * D
    rows = []
    for index in range(D):
        row = [0] * size
        row[index] = 1
        for column in range(D):
            row[D + column] = (-V[index][column]) % Q
        rows.append(row)
    for index in range(D):
        row = [0] * size
        row[D + index] = 1
        row[2 * D + index] = Q - 1
        row[3 * D + index] = Q - 2
        rows.append(row)
    for index in range(DIGIT_COUNT, D):
        row = [0] * size
        row[D + index] = 1
        rows.append(row)
    return rows, [0] * len(rows)


def digit_message(amount):
    digits = digit_poly(amount)
    bit_zero = [digits[index] & 1 for index in range(D)]
    bit_one = [(digits[index] >> 1) & 1 for index in range(D)]
    return tuple(slots(digits) + digits + bit_zero + bit_one)


def has_binary_decomposition(digits):
    """Search all two-bit decompositions of the forced coefficient vector (toy has 2^(2d))."""
    for pattern in itertools.product((0, 1), repeat=2 * D):
        if all(
            digits[index] == (pattern[index] + 2 * pattern[D + index]) % Q
            for index in range(D)
        ):
            return True
    return False


def build_balance_relation(fee, with_value_row=True):
    """M_bal * m = u over message (in1 | in2 | out1 | out2 | carry).

    Coefficient rows 0..7: sum(in) - sum(out) - fee*e_0 = (X - 4)*carry.
    Value row (optional): sum 4^i (in - out) = fee -- the ``a(4)`` row.
    """
    size = 5 * D
    rows = []
    for index in range(D):
        row = [0] * size
        row[index] = 1
        row[D + index] = 1
        row[2 * D + index] = Q - 1
        row[3 * D + index] = Q - 1
        # row = -(X - 4)*carry at coefficient `index`
        if index == 0:
            row[4 * D] = 4
            row[4 * D + D - 1] = 1
        else:
            row[4 * D + index] = 4
            row[4 * D + index - 1] = Q - 1
        rows.append(row)
    target = [0] * len(rows)
    target[0] = fee
    if with_value_row:
        row = [0] * size
        for index in range(D):
            weight = pow(BASE, index, Q)
            row[index] = weight
            row[D + index] = weight
            row[2 * D + index] = (-weight) % Q
            row[3 * D + index] = (-weight) % Q
        rows.append(row)
        target.append(fee)
    return rows, target


def balance_message(spend):
    return tuple(
        spend["in_amounts"][0] + spend["in_amounts"][1]
        + spend["out_amounts"][0] + spend["out_amounts"][1] + spend["carry"]
    )


CARRY_MATRIX = [[0] * D for _ in range(D)]
for _row in range(D):
    CARRY_MATRIX[_row][_row] = (Q - BASE) % Q
    if _row == 0:
        CARRY_MATRIX[0][D - 1] = (Q - 1) % Q
    else:
        CARRY_MATRIX[_row][_row - 1] = 1
CARRY_INVERSE = mat_inverse_mod(CARRY_MATRIX, Q)


def carry_for_difference(difference):
    """Solve (X - 4)*carry = difference in R_q; always solvable because 4 is not a root."""
    target = [coefficient % Q for coefficient in difference]
    return mat_vec_mod(CARRY_INVERSE, target)


def relaxed_range_accepts(carry, rng, rows=16, bound=32):
    """[25] Appendix A.5 relaxed range: g = B*carry for a fresh public binary B; ||g|| small.

    No bit decomposition of the carry is needed.  With threshold bound < ||carry||/2, a
    carry above the threshold passes with probability at most 2^-rows (Lemma 2.4).
    """
    centred = [center(coefficient) for coefficient in carry]
    for _ in range(rows):
        projection = 0
        for index in range(D):
            if rng.randrange(2):
                projection += centred[index]
        if abs(center(projection)) > bound:
            return False
    return True


def relaxed_range_pass_count(carry, rng, rows, bound, trials):
    accepted = 0
    for _ in range(trials):
        if relaxed_range_accepts(carry, rng, rows=rows, bound=bound):
            accepted += 1
    return accepted


def section_ulp():
    print("\n" + "=" * 88)
    print("3. ULP-STYLE Z_q-LINEAR RELATION OVER COMMITTED MESSAGES (model)")
    print("=" * 88)
    print(
        "  3.1 ASSUMPTIONS (all ASSUMED, none proved by this script):\n"
        "      - COMMITMENT BINDING: the toy's opening is the extracted message; the real\n"
        "        system relies on BDLOP M-SIS binding.\n"
        "      - WEAK OPENING: [2,15,25] extraction may return a challenge-scaled/normed\n"
        "        opening; the toy assumes the extraction is exact (route (ii)'s open item).\n"
        "      - ULP EXTRACTION: knowledge soundness of the challenge-projection argument is\n"
        "        not modelled; a fixed non-zero residual survives k draws with probability\n"
        "        q^-k (formula), which section 3.4 checks empirically at toy scale.\n"
        "      - PRODUCT PROOF [2]: componentwise b o (1-b) = 0 evaluated directly.\n"
        "      - GALOIS AMPLIFICATION: k independent draws model [15]/[25]'s automorphism\n"
        "        amplification of one challenge; the toy's independence is a shape.\n"
        "      - FULLY SPLITTING: q = 257, d = 8 is fully split (d/l = 1), as C-1 section 5\n"
        "        requires for route (ii); the real parameters differ.\n"
        "      - ZK/hiding and no-wrap are not modelled."
    )

    rng = random.Random(SEED + 1)

    # --- 3.2 digit identity: honest path. -------------------------------------------
    digit_relation, digit_target = build_digit_relation()
    honest_digit = digit_message(30)  # 30 = 2 + 3*4 + 1*16: a base-4 digit polynomial
    bit_positions = list(range(2 * D, 4 * D))
    check(
        "b1 ULP digit identity: honest witness satisfies M_digit*m = 0",
        all(value == 0 for value in residual(digit_relation, digit_target, honest_digit)),
        "Vandermonde tie, coefficient digit identity and canonical support all hold",
    )
    check(
        "b1 ULP digit identity: honest binary product constraints hold",
        verify_products(honest_digit, bit_positions),
        "2*d componentwise b(1-b)=0 checks pass",
    )
    honest_challenges = draw_challenges(digit_relation, rng, 3)
    digit_commitment = Commitment("digit-honest", len(honest_digit))
    check(
        "b1 ULP digit identity: honest proof accepted under k=3 challenges",
        verify_ulp_proof(
            digit_commitment,
            digit_relation,
            digit_target,
            UlpProof(digit_commitment, honest_digit),
            honest_challenges,
        ),
        "the ULP residual is identically zero, so every challenge projection is zero",
    )

    # --- 3.3 digit identity: the splice the current relation accepts is refused. -----
    projections = digit_projections()
    first, second = digit_poly(5), digit_poly(30)
    first_slots, second_slots = slots(first), slots(second)
    bad_slots = None
    for mask in range(2**D):
        candidate = [
            first_slots[index] if (mask >> index) & 1 else second_slots[index]
            for index in range(D)
        ]
        forced_digits = coeffs(candidate)
        if not is_digit_vector(forced_digits):
            bad_slots = candidate
            break
    assert bad_slots is not None
    forced_digits = coeffs(bad_slots)
    check(
        "b2 spliced slot vector is not a coefficient-domain digit polynomial",
        not is_digit_vector(forced_digits),
        f"forced coefficients {forced_digits} include a value outside {{0,1,2,3}}",
    )
    check(
        "b2 no binary decomposition exists for the forced coefficient vector",
        not has_binary_decomposition(forced_digits),
        f"searched all 2^{2 * D} two-bit assignments; none reproduces the forced digits",
    )
    bad_digit_message = tuple(bad_slots + forced_digits + [0] * (2 * D))
    bad_challenges = draw_challenges(digit_relation, rng, 3)
    bad_residual = residual(digit_relation, digit_target, bad_digit_message)
    bad_commitment = Commitment("digit-spliced", len(bad_digit_message))
    check(
        "b2 spliced digit witness is refused by the ULP digit relation",
        any(value != 0 for value in bad_residual)
        and not verify_ulp_proof(
            bad_commitment,
            digit_relation,
            digit_target,
            UlpProof(bad_commitment, bad_digit_message),
            bad_challenges,
        ),
        "the digit identity rows are non-zero; the challenge check refuses it",
    )

    # --- 3.4 challenge soundness: the q^-1 leak and its q^-k amplification. ----------
    residual_vector = [1] + [0] * (len(digit_relation) - 1)
    trials = 8192
    accepted_one = 0
    for _ in range(trials):
        gamma = [rng.randrange(Q) for _ in range(len(residual_vector))]
        if dot(residual_vector, gamma) == 0:
            accepted_one += 1
    expected_one = trials / Q
    check(
        "b3 one challenge accepts a fixed non-zero residual about 1/q of the time",
        3 <= accepted_one <= 3 * expected_one + 6,
        f"{accepted_one}/{trials} accepted; q^-1 = {1 / Q:.4f} (expected {expected_one:.1f})",
    )
    accepted_three = 0
    for _ in range(trials):
        if all(
            dot(residual_vector, [rng.randrange(Q) for _ in range(len(residual_vector))])
            == 0
            for _ in range(3)
        ):
            accepted_three += 1
    check(
        "b3 three independent challenges give q^-3: no accepted dishonest draw",
        accepted_three == 0,
        f"0/{trials}; q^-3 = {1 / Q**3:.2e} (expected {trials / Q**3:.4f})",
    )
    print(
        "      formula arithmetic: with k = 4 and q ~ 2^32, q^-4 = 2^-128; at [25]'s\n"
        "      q ~ 2^30, q^-4 = 2^-120.  The toy's q^-3 = 2^-24.0 at q = 257."
    )

    # --- 3.5 balance: honest path. --------------------------------------------------
    # 7 + 1 = 4 + 4, so the coefficient difference is (X-4)*(-1): a non-trivial carry.
    honest_spend = spend_messages([7, 1], [4, 4], 0)
    honest_balance = balance_message(honest_spend)
    balance_relation, balance_target = build_balance_relation(0, with_value_row=True)
    honest_balance_residual = residual(balance_relation, balance_target, honest_balance)
    check(
        "b4 ULP balance: honest spend satisfies the carry identity and the a(4) row",
        all(value == 0 for value in honest_balance_residual),
        f"carry coefficients {[center(c) for c in honest_spend['carry']]} (centred)",
    )
    check(
        "b4 ULP balance: honest carry passes the relaxed range check",
        all(relaxed_range_accepts(honest_spend["carry"], rng) for _ in range(64)),
        "g = B*carry stays inside the public bound in 64/64 draws",
    )
    honest_balance_challenges = draw_challenges(balance_relation, rng, 3)
    balance_commitment = Commitment("balance-honest", len(honest_balance))
    check(
        "b4 ULP balance: honest spend accepted under k=3 challenges",
        verify_ulp_proof(
            balance_commitment,
            balance_relation,
            balance_target,
            UlpProof(balance_commitment, honest_balance),
            honest_balance_challenges,
        ),
        "residual zero, so every projection passes",
    )

    # --- 3.6 balance: unbalanced spend, and the two load-bearing checks. ------------
    bad_inputs, bad_outputs = [3, 2], [1, 3]  # 5 != 4: not balanced
    bad_in = [digit_poly(amount) for amount in bad_inputs]
    bad_out = [digit_poly(amount) for amount in bad_outputs]
    bad_difference = [0] * D
    for poly in bad_in:
        for index in range(D):
            bad_difference[index] += poly[index]
    for poly in bad_out:
        for index in range(D):
            bad_difference[index] -= poly[index]
    check(
        "b5 unbalanced spend violates the coefficient-domain value row",
        value_at_base([coefficient % Q for coefficient in bad_difference]) != 0,
        f"sum(in) - sum(out) = {value_at_base([c % Q for c in bad_difference])} != 0",
    )
    # The full relation (with the a(4) row) has a non-zero residual and is refused.
    forged_carry = carry_for_difference(bad_difference)
    forged_balance = balance_message(
        {"in_amounts": bad_in, "out_amounts": bad_out, "carry": forged_carry}
    )
    full_relation, full_target = build_balance_relation(0, with_value_row=True)
    full_residual = residual(full_relation, full_target, forged_balance)
    full_challenges = draw_challenges(full_relation, rng, 3)
    forged_commitment = Commitment("balance-forged", len(forged_balance))
    check(
        "b5 unbalanced spend with a forged carry is refused by the full ULP relation",
        any(value != 0 for value in full_residual)
        and not verify_ulp_proof(
            forged_commitment,
            full_relation,
            full_target,
            UlpProof(forged_commitment, forged_balance),
            full_challenges,
        ),
        "the a(4) row residual is non-zero; q^-3 acceptance probability",
    )
    # If the a(4) row is omitted, the forged carry satisfies the linear system exactly:
    # only the relaxed range on the carry stands between the forger and acceptance.
    carry_only_relation, carry_only_target = build_balance_relation(0, with_value_row=False)
    carry_only_residual = residual(
        carry_only_relation, carry_only_target, forged_balance
    )
    check(
        "b5 without the a(4) row the forged carry satisfies the linear relation exactly",
        all(value == 0 for value in carry_only_residual),
        "the (X-4) map is invertible in R_q because 4 is not a root of X^8+1",
    )
    huge_centred = [abs(center(coefficient)) for coefficient in forged_carry]
    check(
        "b5 the forged carry is rejected by the relaxed range check",
        relaxed_range_pass_count(forged_carry, rng, rows=16, bound=32, trials=256) == 0
        and max(huge_centred) > 32,
        f"forged carry max |coefficient| = {max(huge_centred)} > bound 32; "
        "0/256 draws accepted (bound 2^-16, formula arithmetic)",
    )
    # Exhibit the 2^-rows law cleanly with a synthetic single-coefficient carry.
    synthetic_huge = [128] + [0] * (D - 1)
    accepted_synthetic = relaxed_range_pass_count(
        synthetic_huge, rng, rows=4, bound=32, trials=4096
    )
    check(
        "b5 relaxed range exhibits the 2^-rows soundness shape",
        180 <= accepted_synthetic <= 330,
        f"synthetic carry [128,0,...]: {accepted_synthetic}/4096 accepted at rows=4; "
        "2^-4 = 1/16 = 256 expected (formula)",
    )

    # --- 3.7 the range/balance coupling: a q-1 output would mint on a congruence. --
    mint_outputs = [[(Q - 1) % Q] + [0] * (D - 1), [5] + [0] * (D - 1)]
    mint_inputs = [digit_poly(2), digit_poly(2)]  # 2 + 2 = (q-1) + 5 mod q
    mint_difference = [0] * D
    for poly in mint_inputs:
        for index in range(D):
            mint_difference[index] += poly[index]
    for poly in mint_outputs:
        for index in range(D):
            mint_difference[index] -= poly[index]
    mint_balance = tuple(
        mint_inputs[0] + mint_inputs[1] + mint_outputs[0] + mint_outputs[1] + [0] * D
    )
    mint_relation, mint_target = build_balance_relation(0, with_value_row=True)
    mint_residual = residual(mint_relation, mint_target, mint_balance)
    check(
        "b6 a q-1 output balances the ULP congruence (it would mint 256 units)",
        all(value == 0 for value in mint_residual),
        "2 + 2 = (q-1) + 5 mod q; the value row and carry rows are both zero",
    )
    check(
        "b6 the coefficient-domain digit identity is what refuses the q-1 output",
        not is_digit_vector(mint_outputs[0])
        and not has_binary_decomposition(mint_outputs[0])
        and not is_digit_vector(mint_outputs[1]),
        "(q-1) and 5 have no coefficient-domain base-4 digit representation",
    )
    print(
        "      The two demonstrations together are the point of route (ii): the ULP makes\n"
        "      coefficient-domain digits and the a(4) row expressible, while the relaxed\n"
        "      range makes a short carry meaningful.  None of the three primitives is\n"
        "      proved here -- each is transcribed as an ASSUMED interface."
    )


def main() -> int:
    print("Route (ii) costing toy -- ULP relation shape vs the current SMILE-style relation")
    print(f"toy ring: q = {Q}, d = {D}, X^{D} + 1 fully split, digit base {BASE}, "
          f"amounts < {MAX_AMOUNT}")
    print("This is a statement-level model.  It is not a proof and makes no security claim.")
    print("Ring sanity (CRT round trip): ", end="")
    ring_ok = True
    rng = random.Random(SEED + 7)
    for _ in range(8):
        poly = [rng.randrange(Q) for _ in range(D)]
        if coeffs(slots(poly)) != poly:
            ring_ok = False
    check("CRT round trip slots(coeffs(x)) = x on random polynomials", ring_ok,
          "V * V^-1 = I over Z_257")
    section_current_relation()
    section_ulp()
    failed = [name for name, ok, _ in CHECKS if not ok]
    print("\n" + "=" * 88)
    if failed:
        print(f"RESULT: {len(failed)} expected check(s) FAILED: {', '.join(failed)}")
        return 1
    print(
        f"RESULT: all {len(CHECKS)} expected checks behaved as stated. Toy arithmetic only "
        f"(q={Q}, d={D}); commitment binding, weak opening, ULP extraction, product proof, "
        "Galois amplification and the fully-splitting transfer are ASSUMED, not proved; "
        "nothing here is a proof, a measurement or a security claim."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
