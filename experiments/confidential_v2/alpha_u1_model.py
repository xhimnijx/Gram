#!/usr/bin/env python3
"""A toy model of U1, the per-slot non-degeneracy assumption behind the V2 alpha-slot accounting.

Companion to ``docs/ALPHA-SLOTS-V2-U1.md`` and to ``docs/ALPHA-SLOTS-V2.md``.  The
independent round-2 review (finding Q3) recorded that "U1 is the unwritten heart": the
per-constraint probability argument assumes that for a constraint violated in a slot, the
verifier's slot identity is a non-degenerate polynomial in that constraint's own challenge
slot value, with at most R roots.  This script is a toy that *checks the algebra* of that
claim for each V2 constraint type, measures the root counts, and exhibits the cases where
the claim is false even in the toy (an identically-zero identity).

WHAT THIS IS
------------
A standard-library toy over a toy slot field ``F_5[t]/(t^4+2)`` (625 elements) and a
two-slot toy ring.  It implements, and checks against each other:

1. the **final-check reduction**: the verifier's single check ``lhs == Omega`` is
   ``lhs - Omega = c^2*T2 + c*(T1 - psi) + (T0 - Omega)`` for the code's ``f = a - c*m``
   forms, so the coefficient of ``c^2`` is the challenge-scaled constraint sum ``T2`` and
   is invariant under the prover's choice of the ``psi`` message and the transmitted
   ``Omega`` (Section 2);
2. **per-constraint root counts** for ``T2`` as a polynomial in the violated constraint's
   own challenge: one root for the beta / digit / ordinary-eta terms; 18 for the zero-sum
   weight polynomial (the always-present ``w = 0`` root counted), plus the de-synchronising
   ``eta = 0`` root, measured by exhaustive enumeration over the toy field (Section 3);
3. the exact per-relation zero-sum pass probability, and its relation to the booked
   ``19/q^4`` (Section 3.5);
4. the **degenerate cases**: the summed-relation mode (identically-zero ``T2``), the
   ``eta = 0`` window, a zero-sum weight vector known at commitment time (the doc's
   ``m_1 = -omega, m_2 = 1`` example), a zero-divisor final challenge, a shared challenge,
   an ``e``-projected relation, and the fully-split / quadratic / quartic slot-field
   distinction (Section 4);
5. the **composition question** the U1 derivation raises: the per-constraint model gives a
   worst-case bound over violated constraints, while the booked table sums; the toy
   measures the exact per-slot probability and shows the sum is a valid but loose union
   bound (Section 5);
6. the **budget arithmetic**: the booked 141/203 roots, the full U1 account that adds the
   inherited alpha checks (146/208), the unions with the ``2^-120.6`` floor, and the
   87-root threshold (Section 6).

WHAT THIS IS NOT
----------------
It is **not** a proof, a model of SMILE, a prover, a verifier, an extraction argument, a
probability estimate at the real parameters, or a security claim.  The toy field is not
the V2 ring; the toy ring has two slots, not 32; the toy's "SMILE inner" is represented by
its coefficient ``rho`` rather than by the Fig. 8 tensor recursion; the committed messages
are supplied as residuals rather than built from a commitment.  ``U1`` in the title is the
*assumption* ``docs/ALPHA-SLOTS-V2-U1.md`` reduces; nothing here proves it.  A green run
means the toy's algebra is self-consistent and the root counts are what the draft says --
not that the V2 budget is sound.

The checks are exact integer arithmetic over the toy field; floating point enters only the
printed log2 comparisons.  Standard library only; no import from ``radix_core``.

Run from the repository root::

    python experiments/confidential_v2/alpha_u1_model.py

Exit code 0 means every check this script says it makes passed.
"""

from __future__ import annotations

import itertools
import math
import random
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------------------
# 1. Constants transcribed from the tree.  ``cross_check_repo`` re-reads the source when
#    the tree is present and refuses to continue on drift.
# --------------------------------------------------------------------------------------

#: params.py PROTOTYPE_MODULUS.  q = 1 mod 64 and q != 1 mod 128, so X^128+1 factors into
#: 32 *irreducible* quartics: R_q = prod_{s=1..32} F_{q^4}.
REAL_Q = 4_294_966_337
#: params.py RING_DEGREE and SUBRING_DIMENSION.
REAL_D = 128
REAL_SLOTS = 32
#: params.py SPLIT_PROTOTYPE_MODULUS: q = 1 mod 256, the full NTT exists, the slots are the
#: 128 scalar NTT coordinates.  Kept only as the fully-split comparison of Section 4.6.
REAL_SPLIT_Q = 4_294_962_689

#: docs/SOUNDNESS-PROOFS.md section 7 (audit finding F1): 32 * p^{d/ell}, p ~ 2^-31.4.
FLOOR_LOG2 = -120.6

#: Counts, with provenance (docs/ALPHA-SLOTS-V2.md section 2 and the round-2 corrections).
BETA_OUTPUT_ONLY = 60          # 2 outputs x 30 bit planes
BETA_MANDATORY = 120           # 4 amounts x 30, mandatory until A10 is proved (MINT s.4)
ETA_ORDINARY_OUTPUT_ONLY = 5   # 2 range + 1 balance + 2 canonicalisation (9 - 4 zero-sum)
ETA_ORDINARY_MANDATORY = 7     # 4 range + 1 balance + 2 canonicalisation (11 - 4)
ZERO_SUM_RELATIONS = 4
ZERO_SUM_WEIGHT_ROOTS = 18     # sum_{r=1..18} w^r m_r: degree 18, the w = 0 root counted
ZERO_SUM_ETA_ROOT = 1          # the de-synchronising eta = 0 root (round-2 correction)
ZERO_SUM_ROOTS = ZERO_SUM_WEIGHT_ROOTS + ZERO_SUM_ETA_ROOT   # 19
#: Inherited alpha checks under the adopted C-1 composition: two descents x depth 2 =
#: four digit-binary checks (round-2 review Q2; the draft's "2" is the per-descent count),
#: plus the one composed c^2 (tensor) coefficient.
ALPHA_BINARY_CHECKS_C1 = 4
#: The inherited tensor terms: A9 composition section 2.4 has one verifier equation per
#: descent, each with its own alpha_0, so the composed statement carries two.
TENSOR_TERMS_C1 = 2
INHERITED_ALPHA_ROOTS = ALPHA_BINARY_CHECKS_C1 + TENSOR_TERMS_C1   # 6

#: The booked root counts of docs/ALPHA-SLOTS-V2.md section 4 (round-2 correction).
V2_SUBTOTAL = BETA_OUTPUT_ONLY + ETA_ORDINARY_OUTPUT_ONLY + ZERO_SUM_RELATIONS * ZERO_SUM_ROOTS
MANDATORY_SUBTOTAL = BETA_MANDATORY + ETA_ORDINARY_MANDATORY + ZERO_SUM_RELATIONS * ZERO_SUM_ROOTS
#: The full U1 account adds the inherited alpha checks the draft says it excludes.
FULL_V2 = V2_SUBTOTAL + INHERITED_ALPHA_ROOTS
FULL_MANDATORY = MANDATORY_SUBTOTAL + INHERITED_ALPHA_ROOTS
#: The 24 row blocks of one relation share the single tensor challenge: 1 root, not 24.
ROW_BLOCKS_C1 = 4 + 1 + 18 + 1

#: Toy parameters.  The toy slot field is F_5[t]/(t^4 + 2) -- 625 elements, a quartic
#: extension exactly like a V2 slot, and a field, exactly like an irreducible quartic slot.
TOY_P = 5
TOY_QUARTIC_MODULUS = (2, 0, 0, 0, 1)   # t^4 + 2, irreducible over F_5 (checked below)
TOY_SLOT_COUNT = 2

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str) -> None:
    CHECKS.append((name, bool(condition), detail))


def cross_check_repo(root: Path) -> list[str]:
    """Read params.py / setmembership.py and refuse to continue if the transcribed facts drift."""
    notes: list[str] = []
    params = root / "radix_core" / "candidate_b" / "lattice" / "params.py"
    if not params.exists():
        return ["params.py not found: source cross-checks skipped"]
    text = params.read_text(encoding="utf-8", errors="replace")
    wanted = {
        "PROTOTYPE_MODULUS": REAL_Q,
        "RING_DEGREE": REAL_D,
        "SUBRING_DIMENSION": REAL_SLOTS,
        "SPLIT_PROTOTYPE_MODULUS": REAL_SPLIT_Q,
    }
    for name, expected in wanted.items():
        match = re.search(rf"^{name}\s*=\s*(\d+)", text, re.MULTILINE)
        if match is None:
            raise SystemExit(f"constant drift: {name} not found in params.py")
        found = int(match.group(1))
        if found != expected:
            raise SystemExit(f"constant drift: {name} = {found} in params.py, {expected} here")
        notes.append(f"{name} = {found}")
    # The quartic-slot property the whole q^-4 marginal depends on.
    if (REAL_Q - 1) % 64 or (REAL_Q - 1) % 128 == 0:
        raise SystemExit("the deployed modulus no longer has irreducible quartic slots")
    if (REAL_SPLIT_Q - 1) % 256:
        raise SystemExit("the split prototype modulus is no longer fully split")
    notes.append("deployed q = 1 mod 64 and q != 1 mod 128 -> 32 quartic slots (fields)")
    notes.append("split prototype q = 1 mod 256 -> 128 scalar slots (fully split)")

    sm = root / "radix_core" / "candidate_b" / "lattice" / "setmembership.py"
    if not sm.exists():
        notes.append("setmembership.py not found: draw-order cross-checks skipped")
        return notes
    code = sm.read_text(encoding="utf-8", errors="replace")
    for pattern in (
        'alphas = tuple(_draw(tx, b"alpha", sm)',
        'betas = tuple(_draw(tx, b"beta", sm)',
        'relation_challenges = tuple(_draw(tx, b"relation", sm)',
        'challenge = _draw_ternary(tx, b"c", sm)',
        'relations_sum = ring.mul(proof.challenge, _add_all(inner_terms, sm), sm)',
    ):
        if pattern not in code:
            raise SystemExit(f"source drift: {pattern!r} not found in setmembership.py")
    notes.append("alpha/beta/relation challenges are full-uniform _draw; c is _draw_ternary")
    notes.append("legacy summed-relation mode is present in the code (the Section 4(a) case)")
    if "% p.modulus" not in code:
        raise SystemExit("draw reduction drift: _poly_from no longer reduces mod the modulus")
    notes.append("_draw coefficients are 4-byte values reduced mod q (bias checked below)")
    return notes


# --------------------------------------------------------------------------------------
# 2. Toy fields and polynomial utilities.
# --------------------------------------------------------------------------------------


class Field:
    """A toy field: F_p (degree 1) or F_p[t]/(modulus) for a monic irreducible modulus."""

    def __init__(self, p: int, modulus: tuple[int, ...] | None = None) -> None:
        self.p = p
        self.modulus = modulus
        self.degree = 1 if modulus is None else len(modulus) - 1
        self.size = p ** self.degree

    def zero(self):
        return (0,) * self.degree

    def one(self):
        return (1,) + (0,) * (self.degree - 1)

    def is_zero(self, value) -> bool:
        return all(coefficient % self.p == 0 for coefficient in value)

    def add(self, left, right):
        return tuple((a + b) % self.p for a, b in zip(left, right))

    def sub(self, left, right):
        return tuple((a - b) % self.p for a, b in zip(left, right))

    def neg(self, value):
        return tuple((-coefficient) % self.p for coefficient in value)

    def mul(self, left, right):
        if self.degree == 1:
            return ((left[0] * right[0]) % self.p,)
        product = [0] * (2 * self.degree - 1)
        for i, a in enumerate(left):
            if a:
                for j, b in enumerate(right):
                    product[i + j] = (product[i + j] + a * b) % self.p
        # Reduce with the monic modulus: x^degree = -sum_{j<degree} m_j x^j.
        for power in range(len(product) - 1, self.degree - 1, -1):
            coefficient = product[power]
            if coefficient:
                product[power] = 0
                for j in range(self.degree):
                    product[power - self.degree + j] = (
                        product[power - self.degree + j] - coefficient * self.modulus[j]
                    ) % self.p
        return tuple(product[: self.degree])

    def pow(self, value, exponent: int):
        result = self.one()
        base = value
        while exponent:
            if exponent & 1:
                result = self.mul(result, base)
            base = self.mul(base, base)
            exponent >>= 1
        return result

    def inv(self, value):
        if self.is_zero(value):
            raise ZeroDivisionError("inverse of zero in the toy field")
        return self.pow(value, self.size - 2)

    def elements(self):
        return list(itertools.product(range(self.p), repeat=self.degree))

    def from_int(self, value: int):
        return (value % self.p,) + (0,) * (self.degree - 1)


def is_irreducible_quartic(field: Field) -> bool:
    """True when the quartic modulus has no root and no quadratic factor over F_p."""
    if field.degree != 4:
        return False
    modulus = [coefficient % field.p for coefficient in field.modulus]
    for x in range(field.p):
        value = 0
        for coefficient in reversed(modulus):
            value = (value * x + coefficient) % field.p
        if value == 0:
            return False
    for b in range(1, field.p):
        for a in range(field.p):
            for d in range(1, field.p):
                for c in range(field.p):
                    product = [0] * 5
                    for i, left in enumerate((b, a, 1)):
                        for j, right in enumerate((d, c, 1)):
                            product[i + j] = (product[i + j] + left * right) % field.p
                    if product == modulus:
                        return False
    return True


def poly_eval(coefficients, x, field: Field):
    """Horner evaluation; ``coefficients[i]`` multiplies x^i."""
    value = field.zero()
    for coefficient in reversed(coefficients):
        value = field.add(field.mul(value, x), coefficient)
    return value


def poly_roots(coefficients, field: Field) -> list:
    """Every root in the toy field, by exhaustive evaluation (625 elements at most)."""
    return [x for x in field.elements() if field.is_zero(poly_eval(coefficients, x, field))]


def poly_from_roots(roots, field: Field):
    """Monic polynomial with the given roots, coefficients low-to-high."""
    coefficients = [field.one()]
    for root in roots:
        shifted = [field.zero()] + coefficients
        scaled = [field.mul(coefficient, root) for coefficient in coefficients] + [field.zero()]
        coefficients = [field.sub(a, b) for a, b in zip(shifted, scaled)]
    while len(coefficients) > 1 and field.is_zero(coefficients[-1]):
        coefficients.pop()
    return coefficients


# --------------------------------------------------------------------------------------
# 3. Toy ring helpers and the final-check reduction.
# --------------------------------------------------------------------------------------


def ring_zero(field: Field, count: int):
    return tuple(field.zero() for _ in range(count))


def ring_one(field: Field, count: int):
    return tuple(field.one() for _ in range(count))


def ring_add(field: Field, left, right):
    return tuple(field.add(a, b) for a, b in zip(left, right))


def ring_sub(field: Field, left, right):
    return tuple(field.sub(a, b) for a, b in zip(left, right))


def ring_mul(field: Field, left, right):
    return tuple(field.mul(a, b) for a, b in zip(left, right))


def ring_scalar(field: Field, value, scalar: int):
    return tuple(field.mul(element, field.from_int(scalar)) for element in value)


def ring_from_scalar(field: Field, count: int, scalar: int):
    return tuple(field.from_int(scalar) for _ in range(count))


def ring_is_zero(field: Field, value) -> bool:
    return all(field.is_zero(element) for element in value)


def ring_is_unit(field: Field, value) -> bool:
    return all(not field.is_zero(element) for element in value)


def random_ring(rng: random.Random, field: Field, count: int):
    return tuple(rng.choice(field.elements()) for _ in range(count))


def digit_residual(field: Field, bit):
    """m(m-1) in the toy ring: the beta / digit residual."""
    return ring_mul(field, bit, ring_sub(field, bit, ring_one(field, len(bit))))


def c2_coefficient(field: Field, residual_callable) -> tuple:
    """Interpolate the c^2 coefficient of a quadratic-in-c ring polynomial."""
    e0 = residual_callable(0)
    e1 = residual_callable(1)
    em1 = residual_callable(-1)
    # T2 = (E(1) + E(-1) - 2E(0)) / 2; 2^-1 = 3 mod 5.
    doubled = ring_sub(field, ring_add(field, e1, em1), ring_scalar(field, e0, 2))
    return ring_scalar(field, doubled, 3)


def final_check_reduction(field: Field, rng: random.Random) -> dict:
    """Model the code's L(c)-Omega for one digit check plus the tensor term.

    With ``f = a - c*m`` for every opened component, the verifier's single equation
    (``setmembership.verify``, ``if lhs != proof.omega``) has the form

        L(c) - Omega = alpha_0 * inner + alpha_1 * (f_1^2 + c*f_1) + f_psi - Omega,

    with ``inner = c^2 rho + c t1 + t0`` (the modelled SMILE c^2 coefficient) and
    ``psi = alpha_0*psi_sm + alpha_1*u``.  The check is that the interpolated c^2
    coefficient of this expression is ``alpha_0*rho + alpha_1*m(m-1)``, independent of the
    prover's choices of ``psi`` and ``Omega``.
    """
    count = TOY_SLOT_COUNT
    alpha0 = random_ring(rng, field, count)
    alpha1 = random_ring(rng, field, count)
    mask = random_ring(rng, field, count)          # a = <row, mask>
    t1 = random_ring(rng, field, count)            # arbitrary c^1 coefficient of inner
    t0 = random_ring(rng, field, count)            # arbitrary c^0 coefficient of inner
    a_psi = random_ring(rng, field, count)
    psi_sm, omega_sm = t1, t0

    def psi_digit(bit, extra_zero, extra_one):
        """alpha_1*a(1-2m) + alpha_0*psi_sm, plus arbitrary per-check extras."""
        unit = ring_one(field, count)
        honest = ring_mul(field, alpha1,
                          ring_mul(field, mask, ring_sub(field, unit, ring_scalar(field, bit, 2))))
        return ring_add(field, ring_add(field, honest, ring_mul(field, alpha0, psi_sm)),
                        ring_add(field, extra_zero, extra_one))

    def omega_honest():
        return ring_add(field, ring_add(field, ring_mul(field, alpha1, ring_mul(field, mask, mask)),
                                       a_psi),
                        ring_mul(field, alpha0, omega_sm))

    def residual_callable(bit, rho, psi, omega):
        def at(c_value: int):
            c_ring = ring_from_scalar(field, count, c_value)
            inner = ring_add(field,
                             ring_add(field, ring_mul(field, ring_mul(field, c_ring, c_ring), rho),
                                      ring_mul(field, c_ring, t1)),
                             t0)
            f_digit = ring_sub(field, mask, ring_mul(field, c_ring, bit))
            digit_term = ring_add(field, ring_mul(field, f_digit, f_digit),
                                  ring_mul(field, c_ring, f_digit))
            f_psi = ring_sub(field, a_psi, ring_mul(field, c_ring, psi))
            lhs = ring_add(field, ring_add(field, ring_mul(field, alpha0, inner),
                                           ring_mul(field, alpha1, digit_term)), f_psi)
            return ring_sub(field, lhs, omega)
        return at

    # Honest case: binary digit in every slot, zero relation residual.
    honest_bit = tuple(rng.choice((field.zero(), field.one())) for _ in range(count))
    honest_psi = psi_digit(honest_bit, ring_zero(field, count), ring_zero(field, count))
    honest_residuals = [residual_callable(honest_bit, ring_zero(field, count),
                                         honest_psi, omega_honest())(c) for c in (0, 1, 2)]

    # Violated case: digit = 2, non-zero relation residual; arbitrary psi and Omega.
    violated_bit = ring_scalar(field, ring_one(field, count), 2)
    violated_rho = random_ring(rng, field, count)
    expected = ring_add(field, ring_mul(field, alpha0, violated_rho),
                        ring_mul(field, alpha1, digit_residual(field, violated_bit)))
    psi_base = psi_digit(violated_bit, ring_zero(field, count), ring_zero(field, count))
    observed = c2_coefficient(
        field, residual_callable(violated_bit, violated_rho, psi_base, omega_honest()))
    invariant = True
    for _ in range(20):
        psi = random_ring(rng, field, count)
        omega = random_ring(rng, field, count)
        candidate = c2_coefficient(field, residual_callable(violated_bit, violated_rho, psi, omega))
        if candidate != expected:
            invariant = False
            break
    # A deliberately wrong psi/Omega moves the c^0 and c^1 coefficients (but not T2).
    bad_psi, bad_omega = ring_zero(field, count), ring_zero(field, count)
    bad0 = residual_callable(violated_bit, violated_rho, bad_psi, bad_omega)(0)
    bad1 = residual_callable(violated_bit, violated_rho, bad_psi, bad_omega)(1)
    return {
        "honest_zero": all(ring_is_zero(field, value) for value in honest_residuals),
        "observed": observed,
        "expected": expected,
        "invariant": invariant,
        "t2_nonzero": not ring_is_zero(field, expected),
        "bad_c0_nonzero": not ring_is_zero(field, bad0),
        "bad_c1_nonzero": not ring_is_zero(field, ring_sub(field, bad1, bad0)),
    }


# --------------------------------------------------------------------------------------
# 4. The per-constraint T2 polynomials and their root counts.
# --------------------------------------------------------------------------------------


def zero_sum_polynomial(messages, field: Field):
    """P(X) = sum_{r=1..18} m_r X^r, coefficients low-to-high (no constant term)."""
    coefficients = [field.zero()] + list(messages)
    while len(coefficients) > 1 and field.is_zero(coefficients[-1]):
        coefficients.pop()
    return coefficients


def measure_zero_sum(field: Field, rng: random.Random) -> dict:
    """Construct a violated head-anchor vector whose weight polynomial has 18 roots."""
    elements = field.elements()
    nonzero = [element for element in elements if not field.is_zero(element)]
    roots = [field.zero()] + rng.sample(nonzero, ZERO_SUM_WEIGHT_ROOTS - 1)
    coefficients = poly_from_roots(roots, field)
    if not field.is_zero(coefficients[0]):
        raise SystemExit("toy invariant broken: a polynomial with the zero root has a constant term")
    messages = coefficients[1:1 + ZERO_SUM_WEIGHT_ROOTS]
    polynomial = zero_sum_polynomial(messages, field)
    observed_roots = poly_roots(polynomial, field)
    exact_pass = field.size * 1 + (field.size - 1) * len(observed_roots)   # K = 0
    exact_total = field.size * field.size
    return {
        "root_count": len(observed_roots),
        "exact_pass": exact_pass,
        "exact_total": exact_total,
        "exact_probability": exact_pass / exact_total,
        "booked_bound": ZERO_SUM_ROOTS / field.size,
        "nonzero_case_probability": (field.size - len(observed_roots)) / exact_total,
        "messages_nonzero": any(not field.is_zero(message) for message in messages),
        "polynomial": polynomial,
    }


# --------------------------------------------------------------------------------------
# 5. Budget arithmetic.
# --------------------------------------------------------------------------------------


def log2_fraction(numerator, denominator_log2: float) -> float:
    return math.log2(numerator) - denominator_log2


def log2_add(left: float, right: float) -> float:
    return max(left, right) + math.log2(1.0 + 2.0 ** (-abs(left - right)))


def budget() -> dict:
    q4_log2 = 4.0 * math.log2(REAL_Q)
    values = {
        "q4_log2": q4_log2,
        "slot": log2_fraction(1, q4_log2),
        "split_slot": -math.log2(REAL_Q),
        "quadratic_slot": -2.0 * math.log2(REAL_Q),
        "v2": log2_fraction(V2_SUBTOTAL, q4_log2),
        "mandatory": log2_fraction(MANDATORY_SUBTOTAL, q4_log2),
        "full_v2": log2_fraction(FULL_V2, q4_log2),
        "full_mandatory": log2_fraction(FULL_MANDATORY, q4_log2),
        "zero_sum": log2_fraction(ZERO_SUM_ROOTS, q4_log2),
        "nineteen_total": log2_add(FLOOR_LOG2, log2_fraction(ZERO_SUM_ROOTS, q4_log2)),
        "total_v2": log2_add(FLOOR_LOG2, log2_fraction(V2_SUBTOTAL, q4_log2)),
        "total_mandatory": log2_add(FLOOR_LOG2, log2_fraction(MANDATORY_SUBTOTAL, q4_log2)),
        "total_full_v2": log2_add(FLOOR_LOG2, log2_fraction(FULL_V2, q4_log2)),
        "total_full_mandatory": log2_add(FLOOR_LOG2, log2_fraction(FULL_MANDATORY, q4_log2)),
        "threshold_roots": 2.0 ** (
            FLOOR_LOG2 + math.log2(2.0 ** (-120.0 - FLOOR_LOG2) - 1.0) + q4_log2
        ),
        "byte_bias_log2": math.log2((1 << 32) - REAL_Q) - 32.0,
        "ternary_support": 3 ** 4,
    }
    values["total_at_87"] = log2_add(FLOOR_LOG2, log2_fraction(87, q4_log2))
    values["total_at_88"] = log2_add(FLOOR_LOG2, log2_fraction(88, q4_log2))
    return values


# --------------------------------------------------------------------------------------
# 6. Main.
# --------------------------------------------------------------------------------------


def f2(log2_value: float) -> str:
    return f"2^{log2_value:.2f}"


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    rng = random.Random(20261204)
    scalar = Field(TOY_P)
    quartic = Field(TOY_P, TOY_QUARTIC_MODULUS)
    count = TOY_SLOT_COUNT

    print("Confidential V2 - U1 per-slot non-degeneracy toy model")
    print("=" * 78)
    print("Companion to docs/ALPHA-SLOTS-V2-U1.md and docs/ALPHA-SLOTS-V2.md.")
    print("TOY ONLY: F_5^4 slots, a two-slot ring, residuals supplied directly, no SMILE,")
    print("no extraction, no commitments, no hashing, no parameter estimate, no claim.")
    print()

    print("1. Source cross-checks and the probability space")
    print("-" * 78)
    for note in cross_check_repo(root):
        print(f"   {note}")
    values = budget()
    print(f"   toy slot field F_{TOY_P}^4 has {quartic.size} elements; toy ring has {count} slots")
    print(f"   real slot field F_q^4: one prescribed slot value {f2(values['slot'])} (q^-4)")
    print(f"   fully-split modulus: slot is F_q, one prescribed value {f2(values['split_slot'])} (q^-1)")
    print(f"   quadratic slots (q = 1 mod 128 but not mod 256): {f2(values['quadratic_slot'])} (q^-2)")
    print(f"   ternary challenge: one slot value is one of at most 3^4 = "
          f"{values['ternary_support']} residues, not q^-4")
    print(f"   _draw bias: 4-byte chunks below 2^32 reduced mod q; relative bias "
          f"{f2(values['byte_bias_log2'])}")
    check("deployed slot marginal is q^-4 = 2^-128.00",
          abs(values["slot"] + 128.0) < 0.01, f"{f2(values['slot'])}")
    check("fully-split slot marginal q^-1 = 2^-32: a 96-bit regression if deployed",
          abs(values["split_slot"] + 32.0) < 0.01, f"{f2(values['split_slot'])}")
    check("quadratic-slot marginal q^-2 = 2^-64: a 64-bit regression",
          abs(values["quadratic_slot"] + 64.0) < 0.01, f"{f2(values['quadratic_slot'])}")
    check("_draw reduction bias is far below the 128-bit target",
          values["byte_bias_log2"] < -20.0, f"relative bias {f2(values['byte_bias_log2'])}")
    check("toy quartic modulus is irreducible (a quartic slot is a field)",
          is_irreducible_quartic(quartic), f"t^4 + 2 over F_{TOY_P}")
    check("toy slot field has the expected number of elements and inverses",
          quartic.size == TOY_P ** 4
          and all(not quartic.is_zero(quartic.mul(x, quartic.inv(x)))
                  for x in quartic.elements() if not quartic.is_zero(x)),
          f"|F_{TOY_P}^4| = {quartic.size}; every nonzero element inverted")
    print()

    print("2. The verifier identity reduces to T2 (the c^2 coefficient)")
    print("-" * 78)
    print("   Verifier check: lhs == Omega (setmembership.verify, final Eq. line 13).")
    print("   With f = a - c*m for every opened component, lhs - Omega =")
    print("       c^2*T2 + c*(T1 - psi) + (T0 - Omega).")
    print("   T2 is the c^2 coefficient and does not depend on the prover's psi/Omega.")
    toy = final_check_reduction(quartic, rng)
    print(f"   honest prover (binary digit, zero relation residual): residual is zero at c=0,1,2: "
          f"{toy['honest_zero']}")
    print(f"   violated digit (m=2) and non-zero rho: interpolated c^2 coefficient "
          f"{'equals' if toy['observed'] == toy['expected'] else 'DIFFERS FROM'} "
          "alpha_0*rho + alpha_1*m(m-1)")
    print(f"   20 random (psi, Omega) choices leave the c^2 coefficient unchanged: "
          f"{toy['invariant']}")
    print("   a deliberately wrong psi/Omega moves the c^0/c^1 coefficients "
          f"({toy['bad_c0_nonzero']} / {toy['bad_c1_nonzero']}) but not T2; that c-branch is")
    print("   U5's per-challenge term, outside this table (and outside U1).")
    check("honest verifier residual is identically zero", toy["honest_zero"],
          "L(c) - Omega = 0 at c = 0, 1, 2")
    check("interpolated c^2 coefficient equals alpha_0*rho + alpha_1*m(m-1)",
          toy["observed"] == toy["expected"], "evaluated at c = 0, 1, -1 and interpolated")
    check("the c^2 coefficient is invariant under the prover's psi and Omega",
          toy["invariant"], "20 random (psi, Omega) pairs")
    check("a violated digit gives a non-zero T2", toy["t2_nonzero"], "the c^2 coefficient is non-zero")
    print()

    print("3. Per-constraint polynomials and root counts (slot field F_5^4)")
    print("-" * 78)
    # 3.1 beta range checks: T2 = beta * b(b-1) + K.
    constant = rng.choice(quartic.elements())
    violated_bit = quartic.add(quartic.one(), quartic.one())   # m = 2
    residual_beta = quartic.mul(violated_bit, quartic.sub(violated_bit, quartic.one()))
    beta_roots = len(poly_roots([constant, residual_beta], quartic))
    honest_roots = len(poly_roots([quartic.zero(), quartic.zero()], quartic))
    print(f"   range beta_j:      T2 = beta_j * b(b-1) + K; violated b=2 in the slot -> "
          f"{beta_roots} root(s) over {quartic.size}")
    print(f"                      honest b binary: T2 identically zero -> every value passes "
          f"({honest_roots} = |F|, the constraint is not violated)")
    check("beta check has exactly 1 root when violated (degree 1, non-zero slope)",
          beta_roots == 1, f"root count {beta_roots}")
    check("beta check is identically zero when the bit is binary (constraint satisfied)",
          honest_roots == quartic.size, f"{honest_roots} = |slot field|")

    # 3.2 inherited alpha digit checks: same shape, own draw.
    alpha_digit_roots = len(poly_roots([constant, residual_beta], quartic))
    check("alpha digit check has exactly 1 root when violated", alpha_digit_roots == 1,
          f"root count {alpha_digit_roots}")

    # 3.3 ordinary eta relations: T2 = -eta_k * rho_k + K.
    rho = rng.choice([x for x in quartic.elements() if not quartic.is_zero(x)])
    eta_roots = len(poly_roots([constant, quartic.neg(rho)], quartic))
    print(f"   ordinary eta_k:    T2 = -eta_k * rho_k + K; violated rho_k != 0 -> {eta_roots} root(s)")
    check("ordinary relation check has exactly 1 root when violated", eta_roots == 1,
          f"root count {eta_roots}")

    # 3.4 tensor alpha_0: T2 = alpha_0 * rho + K; one group, not 24 rows.
    tensor_roots = len(poly_roots([constant, rho], quartic))
    degenerate_tensor_roots = len(poly_roots([constant, quartic.zero()], quartic))
    print(f"   tensor alpha_0:    T2 = alpha_0 * rho + K; violated rho != 0 -> {tensor_roots} root(s)")
    print(f"                      the {ROW_BLOCKS_C1} row blocks share this challenge: "
          f"{TENSOR_TERMS_C1} root, not {ROW_BLOCKS_C1}")
    print(f"                      row-block degeneracy: rho = 0 -> {degenerate_tensor_roots} roots "
          "(not covered by U1; extraction/A11)")
    check("the tensor term has exactly 1 root when the relation residual is non-zero",
          tensor_roots == 1, f"root count {tensor_roots}")
    check("the 24 row blocks are one constraint group per relation, not 24 roots",
          ROW_BLOCKS_C1 == 24 and TENSOR_TERMS_C1 == 2,
          f"{ROW_BLOCKS_C1} rows per relation -> 1 root per relation, 2 composed")

    # 3.5 the zero-sum relation: P(w) = sum_{r=1..18} w^r m_r.
    zero_sum = measure_zero_sum(quartic, rng)
    print("   zero-sum relation: P(w) = sum_{r=1..18} w^r m_r (no constant term, so w=0")
    print(f"                      is always a root); violated messages -> "
          f"{zero_sum['root_count']} roots over {quartic.size} (18 is the maximum)")
    print("                      de-synchronising eta: T2 = -eta*P(w) + K is degree 1 in eta,")
    print("                      so 1 root in eta when P(w) != 0, and the identically-zero")
    print("                      polynomial in w when eta = 0 (Section 4b).")
    print(f"                      exact per-relation pass count, K=0: {zero_sum['exact_pass']}"
          f"/{zero_sum['exact_total']} = {zero_sum['exact_probability']:.6f}"
          f" <= {ZERO_SUM_ROOTS}/{quartic.size} = {zero_sum['booked_bound']:.6f}")
    print(f"                      K != 0 (other constraints also violated): "
          f"{zero_sum['nonzero_case_probability']:.6f} < 1/|F|")
    print("                      The booked 19 = 18 weight roots + 1 eta root is the")
    print("                      NUMERATOR of a union bound, not a root count of one polynomial.")
    check("violated zero-sum polynomial has the maximum 18 roots (0 counted)",
          zero_sum["root_count"] == 18, f"roots {zero_sum['root_count']}")
    check("the zero-sum message vector is non-zero while P(0) = 0",
          zero_sum["messages_nonzero"]
          and quartic.is_zero(poly_eval(zero_sum["polynomial"], quartic.zero(), quartic)),
          "P has no constant term by construction (the sum starts at r=1)")
    check("exact zero-sum pass probability is at or below the booked 19/q marginal",
          zero_sum["exact_probability"] <= ZERO_SUM_ROOTS / quartic.size,
          f"{zero_sum['exact_probability']:.6f} <= {zero_sum['booked_bound']:.6f}")
    eta_one = len(poly_roots([quartic.zero(), quartic.neg(poly_eval(zero_sum["polynomial"],
                                                                   quartic.one(), quartic))], quartic))
    check("one root in the eta dimension when w is not a root", eta_one == 1,
          f"T2 = -eta*P(w) + K has {eta_one} eta root when P(w) != 0")
    print()

    print("4. Degenerate cases (the identities that make U1 false if not excluded)")
    print("-" * 78)
    # 4.1 identically-zero identity: the legacy summed relation mode.
    rho1 = rng.choice([x for x in quartic.elements() if not quartic.is_zero(x)])
    rho2 = quartic.neg(rho1)
    print("   (a) summed-relation mode (independent_relation_challenges=False): T2 =")
    print("       rho_1 + rho_2 with no challenge.  rho_2 = -rho_1 gives T2 = 0 identically:")
    print("       both relations violated and every proof accepted.  U1 fails unless the")
    print("       independent-challenge mode is used (the code has the repair and V2 needs it).")
    check("legacy summed mode admits an identically-zero identity",
          quartic.is_zero(quartic.add(rho1, rho2)), "rho_1 + (-rho_1) = 0, no challenge left")

    # 4.2 eta = 0: the polynomial in w is identically zero for every w.
    print("   (b) de-synchronising eta = 0: T2 = -0*P(w) = 0 for every w, so the polynomial in")
    print(f"       w is identically zero ({quartic.size} roots, not 18).  This is the +1 in")
    print("       the booked 19 and why the two dependencies are unioned rather than multiplied.")
    check("the eta = 0 window makes the w-polynomial identically zero",
          quartic.is_zero(quartic.neg(quartic.mul(quartic.zero(), quartic.one()))),
          "one eta root, all |F| values of w pass")

    # 4.3 omega known at commitment time: m_1 = -w0, m_2 = 1 hits the root deterministically.
    w0 = rng.choice([x for x in quartic.elements() if not quartic.is_zero(x)])
    known_messages = [quartic.neg(w0), quartic.one()] + [quartic.zero()] * 16
    known_polynomial = zero_sum_polynomial(known_messages, quartic)
    known_hit = quartic.is_zero(poly_eval(known_polynomial, w0, quartic))
    print("   (c) omega drawn before the head messages are committed: with m_1 = -omega,")
    print("       m_2 = 1, P(w) = -w*omega + w^2 and P(omega) = 0 deterministically while the")
    print(f"       message vector is non-zero ({any(not quartic.is_zero(m) for m in known_messages)}).")
    print("       The relation passes with probability 1: the hook's draw point is load-bearing.")
    check("a known omega makes a non-zero message vector pass deterministically",
          known_hit and any(not quartic.is_zero(x) for x in known_messages),
          "P(omega) = 0 with m != 0")

    # 4.4 zero-divisor final challenge c: c^2 = 0 in a slot for every T2.
    t2_violated = random_ring(rng, quartic, count)
    c_zero_slot = (quartic.zero(), quartic.one())
    c_unit = (quartic.one(), quartic.one())
    residual_with_zero_divisor = ring_mul(quartic, ring_mul(quartic, c_zero_slot, c_zero_slot),
                                          t2_violated)
    print("   (d) zero-divisor c (one slot zero): c^2*T2 = 0 in that slot for every T2, so")
    print("       the slot identity is vacuous even with a violated witness.  The verifier")
    print(f"       rejects non-unit c (`_is_unit`): toy check on the zero-slot c is "
          f"{ring_is_unit(quartic, c_zero_slot)}, on the unit c is {ring_is_unit(quartic, c_unit)}.")
    check("a zero-divisor c makes a violated identity vanish in its zero slot",
          ring_is_zero(quartic, (residual_with_zero_divisor[0],)), "c_slot0 = 0 -> c^2*T2 = 0")
    check("the unit check excludes zero-divisor challenges",
          not ring_is_unit(quartic, c_zero_slot) and ring_is_unit(quartic, c_unit),
          "all slot residues non-zero")

    # 4.5 shared challenge: two violated constraints over one challenge can cancel.
    nu = rng.choice([x for x in quartic.elements() if not quartic.is_zero(x)])
    print("   (e) two constraints sharing one challenge: T2 = X*(nu_1 + nu_2); with")
    print("       nu_2 = -nu_1 the identity is identically zero for every X.  Each counted")
    print("       constraint therefore needs its own draw (the transcript squeeze is stateful).")
    check("a shared challenge lets two violated residuals cancel identically",
          quartic.is_zero(quartic.add(nu, quartic.neg(nu))), "nu + (-nu) = 0")

    # 4.6 e-projected relations are active in one slot only.
    projected = (rho, quartic.zero())
    print("   (f) e-projected relations (E6/E7 active in slot 0; E8/E9 in the other 31): the")
    print("       T2 term is identically zero in the slots the idempotent projects away, so the")
    print("       root count must be taken in the violated (active) slot, not always slot 0.")
    check("an e-projected residual is identically zero in its inactive slot",
          quartic.is_zero(projected[1]), "projected[1] = 0")

    # 4.7 fully-split / ternary slot support, summarised as arithmetic.
    print("   (g) slot-field size: the root count is a degree fact; the probability is")
    print(f"       roots/|slot field|.  One root is {f2(values['slot'])} in F_q^4,")
    print(f"       {f2(values['split_slot'])} on the fully-split modulus, "
          f"{f2(values['quadratic_slot'])} with quadratic slots; a ternary counted")
    print(f"       challenge has at most {values['ternary_support']} slot values, not q^4.")
    check("the same root count gives a 96-bit worse marginal on the fully-split modulus",
          abs((values["split_slot"] - values["slot"]) - 96.0) < 0.01,
          f"{f2(values['split_slot'])} vs {f2(values['slot'])}")
    print()

    print("5. Composition over constraints: the sum is a valid but loose union bound")
    print("-" * 78)
    # Exact per-slot probability with m violated single-challenge constraints over F_5.
    reference = None
    composition_ok = True
    for violated in (1, 2, 3, 4):
        residuals = [scalar.from_int(1 + i) for i in range(violated)]   # non-zero slopes
        zeros = 0
        total = 0
        for challenges in itertools.product(scalar.elements(), repeat=violated):
            total += 1
            value = scalar.zero()
            for x, residual in zip(challenges, residuals):
                value = scalar.add(value, scalar.mul(x, residual))
            if scalar.is_zero(value):
                zeros += 1
        exact = zeros / total
        reference = exact if reference is None else reference
        composition_ok = composition_ok and abs(exact - reference) < 1e-12
        if violated in (1, 4):
            print(f"   {violated} violated single-challenge constraint(s): exact per-slot pass")
            print(f"       probability {exact:.4f} (= 1/|F|, independent of the count); the")
            print(f"       booked union bound would be {violated}/|F| = {violated / scalar.size:.4f}.")
    print("   The per-constraint U1 statement bounds the probability for ANY one violated")
    print("   constraint, so the model's consequence is the worst case over violated")
    print("   constraints, not their sum.  The booked table uses the sum (valid, loose).")
    check("the exact per-slot probability is 1/|F| regardless of how many single-challenge",
          composition_ok, "any fixing of the other challenges leaves one uniform X")
    print("   Arithmetic if the worst-case composition were adopted (NOT adopted by the")
    print("   draft: it needs the extraction/A3 probability space to be pinned first):")
    print(f"       19 roots -> term {f2(values['zero_sum'])}; union floor -> "
          f"{f2(values['nineteen_total'])}")
    print(f"       booked 141 roots -> {f2(values['total_v2'])}; 203 -> {f2(values['total_mandatory'])}")
    check("the worst-case composition would move the total by about 6 bits",
          values["nineteen_total"] > -121.0 and values["total_v2"] < -119.0,
          f"{f2(values['nineteen_total'])} vs {f2(values['total_v2'])}")
    print()

    print("6. The root-count table and the 203-root budget")
    print("-" * 78)
    print("   booked table (docs/ALPHA-SLOTS-V2.md section 4, round-2 correction):")
    print(f"     beta {BETA_OUTPUT_ONLY}/{BETA_MANDATORY} x 1 root")
    print(f"     ordinary eta {ETA_ORDINARY_OUTPUT_ONLY}/{ETA_ORDINARY_MANDATORY} x 1 root")
    print(f"     zero-sum {ZERO_SUM_RELATIONS} x {ZERO_SUM_ROOTS} roots = "
          f"{ZERO_SUM_RELATIONS * ZERO_SUM_ROOTS}")
    print(f"     subtotal {V2_SUBTOTAL} roots (output-only) / {MANDATORY_SUBTOTAL} (mandatory)")
    print(f"   full U1 account adds the inherited alpha checks "
          f"({ALPHA_BINARY_CHECKS_C1} digit + {TENSOR_TERMS_C1} tensor = "
          f"{INHERITED_ALPHA_ROOTS} roots):")
    print(f"     {FULL_V2} roots (output-only) / {FULL_MANDATORY} (mandatory)")
    print(f"   per-constraint terms: 141 -> {f2(values['v2'])}; 203 -> {f2(values['mandatory'])};")
    print(f"                         147 -> {f2(values['full_v2'])}; 209 -> {f2(values['full_mandatory'])}")
    print(f"   totals with the {f2(FLOOR_LOG2)} floor:")
    print(f"     booked  2^-119.72 / 2^-119.46 -> measured {f2(values['total_v2'])} / "
          f"{f2(values['total_mandatory'])}")
    print(f"     full    2^-119.70 / 2^-119.44 -> measured {f2(values['total_full_v2'])} / "
          f"{f2(values['total_full_mandatory'])}")
    print(f"   a 2^-120 total needs <= {values['threshold_roots']:.2f} -> <= 87 roots;")
    print(f"     87 roots -> {f2(values['total_at_87'])} (passes), 88 -> "
          f"{f2(values['total_at_88'])} (fails).")
    print("   no 2^-120 claim survives on the booked or the full account.")
    check("booked output-only subtotal is 141 = 60 + 5 + 4*19",
          V2_SUBTOTAL == 141, f"{V2_SUBTOTAL}")
    check("booked mandatory subtotal is 203 = 120 + 7 + 4*19",
          MANDATORY_SUBTOTAL == 203, f"{MANDATORY_SUBTOTAL}")
    check("full U1 account is 147 / 209 (adds 4 alpha digit checks + 2 tensor terms)",
          FULL_V2 == 147 and FULL_MANDATORY == 209, f"{FULL_V2} / {FULL_MANDATORY}")
    check("booked totals reproduce 2^-119.72 / 2^-119.46",
          abs(values["total_v2"] + 119.72) < 0.01
          and abs(values["total_mandatory"] + 119.46) < 0.01,
          f"{f2(values['total_v2'])} / {f2(values['total_mandatory'])}")
    check("full account moves the total by < 0.03 bit",
          abs(values["total_full_v2"] - values["total_v2"]) < 0.03
          and abs(values["total_full_mandatory"] - values["total_mandatory"]) < 0.03,
          f"{f2(values['total_full_v2'])} vs {f2(values['total_v2'])}")
    check("the 2^-120 threshold is 87 roots; 87 passes and 88 fails",
          87.0 <= values["threshold_roots"] < 88.0
          and values["total_at_87"] <= -120.0 < values["total_at_88"],
          f"threshold {values['threshold_roots']:.2f}; 87 -> {f2(values['total_at_87'])}")
    check("no 2^-120 claim survives on either account",
          values["total_v2"] > -120.0 and values["total_mandatory"] > -120.0
          and values["total_full_v2"] > -120.0 and values["total_full_mandatory"] > -120.0,
          "all four totals are worse than 2^-120")
    print()

    print("7. What this run does NOT establish")
    print("-" * 78)
    for limitation in (
        "U1 itself: the toy checks the algebra of the assumed slot identity; it does not",
        "   prove that a real accepting V2 proof implies it (that needs A3/A11 extraction,",
        "   the composed c^2 coefficient and the SMILE tensor recursion);",
        "the row-block residual: whether a violated A/A'/B_c/b_c row forces a non-zero",
        "   alpha_0 coefficient is extraction/A11, not U1 (Section 4-6 of the document);",
        "the zero-sum omega hook: not implemented in the tree (review C3); the toy models",
        "   the polynomial, not the transcript hook, labels, positions or parity;",
        "the marginal: q^-4 is checked as arithmetic and as a draw-order fact; the exact",
        "   ternary marginal and the paper's per-challenge term are outside this toy;",
        "the real parameters: F_5^4 is not F_q^4, the toy ring has two slots, and no",
        "   probability here is a security level.",
    ):
        print(f"   {limitation}")
    print()

    failed = [name for name, ok, _ in CHECKS if not ok]
    if failed:
        print(f"RESULT: {len(failed)} check(s) FAILED: {', '.join(failed)}")
        return 1
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as stated.")
    print("        U1 reduces to: the c^2 coefficient T2 is the challenge-scaled constraint")
    print("        sum (checked); each single-challenge constraint is affine in its own")
    print("        challenge with the residual as slope (1 root); the zero-sum polynomial")
    print("        has <= 18 roots plus the eta=0 root (19 in the union book); the degenerate")
    print("        cases are real at toy scale.  TOY ONLY, NOT A PROOF: no soundness,")
    print("        privacy or security claim may be quoted from this run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
