"""T-11: machine checks of the Candidate-B ring arithmetic.

The object under test is ``R_q = Z_q[X]/(X^128 + 1)`` with the prototype modulus
``q = 4_294_966_337`` and the 32-way quartic CRT that stands in for the NTT at
this modulus.  This module does not attempt to verify the proof system (that is
a research project); it checks the finite algebraic claims the proof system's
arithmetic rests on, and it records honestly which checks are *complete* (a
basis argument, an exhaustive enumeration, or a proof certificate) and which are
only *adversarial samples*.

Design rules:

* Pure standard library, deterministic, no new dependency.  Import-safe.
* Every check raises :class:`CheckFailure` on a counterexample; success returns
  a dict of evidence (sizes, counts, witnesses) for the generated report.
* A check that cannot be made complete is labelled as such in its evidence, so
  ``docs/FORMAL-ARITHMETIC.md`` cannot overstate it.

Run ``python experiments/formal_arith/verify_arithmetic.py`` for the full report.
"""

from __future__ import annotations

import math
import random
from typing import Callable

from radix_core.candidate_b.lattice import ntt, params, ring, subring

Q = params.PROTOTYPE_MODULUS
Q_SPLIT = params.SPLIT_PROTOTYPE_MODULUS
D = params.RING_DEGREE
NSLOTS = D // subring.SLOT_DEGREE
SLOT_DEGREE = subring.SLOT_DEGREE

#: A second prime with the same 2-adic shape as the prototype but small enough
#: that every intermediate number is checkable by eye.  ``q = 193``:
#: ``q - 1 = 2^6 * 3``, so the same 32 irreducible quartic factors exist, while
#: ``q % 256 = 193`` still forbids a 256th root of unity.  The CRT path is
#: exercised at a modulus that is not the one it was written for.
Q_TOY = 193

#: ``v2(q - 1)`` at the prototype: 64 | q - 1, 128 does not divide q - 1.
V2_Q = 6


class CheckFailure(AssertionError):
    """A machine check found a counterexample or a violated precondition."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


# ---------------------------------------------------------------------------
# Independent integer / polynomial helpers
#
# These are deliberately *not* the library's routines: a check that calls the
# code under test to compute the expected value proves nothing.
# ---------------------------------------------------------------------------


def _poly_convolution(left: tuple[int, ...], right: tuple[int, ...]) -> list[int]:
    """Exact integer convolution, no reductions."""
    out = [0] * (len(left) + len(right) - 1)
    for i, a in enumerate(left):
        if not a:
            continue
        for j, b in enumerate(right):
            if b:
                out[i + j] += a * b
    return out


def _negacyclic_reference(
    left: tuple[int, ...], right: tuple[int, ...], modulus: int
) -> tuple[int, ...]:
    """Independent exact product in ``Z_q[X]/(X^d + 1)`` via Kronecker substitution.

    ``X^d = -1`` folds the top half of the convolution onto the bottom with a
    minus sign.  The convolution is computed by packing both polynomials into
    big integers in base ``2**72``; 128 terms of ``(q-1)**2 < 2**64`` sum to
    fewer than ``2**71``, so no carry can cross a base-``2**72`` digit and the
    extraction is exact.  This is a different algorithm from ``ring.mul_naive``
    and from both production paths.
    """
    degree = len(left)
    _require(degree == len(right), "reference product needs equal degrees")
    bits = 72
    mask = (1 << bits) - 1
    packed_left = 0
    packed_right = 0
    for index in range(degree - 1, -1, -1):
        packed_left = (packed_left << bits) | left[index]
        packed_right = (packed_right << bits) | right[index]
    raw = packed_left * packed_right
    convolution = [(raw >> (bits * index)) & mask for index in range(2 * degree - 1)]
    out = []
    for index in range(degree):
        value = convolution[index]
        wrapped = convolution[index + degree] if index + degree < len(convolution) else 0
        out.append((value - wrapped) % modulus)
    return tuple(out)


def _horner_slot(
    poly: tuple[int, ...], root: int, modulus: int, degree: int = SLOT_DEGREE
) -> tuple[int, ...]:
    """Reduce ``poly`` modulo ``X**4 - root`` by Horner, independently of ``subring.slot``.

    Multiplication by ``X`` inside the quartic is ``(c0..c3) -> (root*c3, c0, c1, c2)``.
    """
    residue = [0] * degree
    for coefficient in reversed(poly):
        top = residue[-1]
        for index in range(degree - 1, 0, -1):
            residue[index] = residue[index - 1]
        residue[0] = (root * top + coefficient) % modulus
    return tuple(residue)


def _poly_divmod(
    dividend: list[int], divisor: list[int], modulus: int
) -> tuple[list[int], list[int]]:
    """Univariate division over ``F_q``; lists are little-endian, trimmed of zeros."""
    def trim(values: list[int]) -> list[int]:
        while len(values) > 1 and values[-1] % modulus == 0:
            values.pop()
        return values

    dividend = trim([value % modulus for value in dividend])
    divisor = trim([value % modulus for value in divisor])
    _require(any(divisor), "division by the zero polynomial")
    if len(dividend) < len(divisor):
        return [0], dividend
    inverse_lead = pow(divisor[-1], -1, modulus)
    quotient = [0] * (len(dividend) - len(divisor) + 1)
    remainder = list(dividend)
    for position in range(len(dividend) - len(divisor), -1, -1):
        factor = remainder[position + len(divisor) - 1] * inverse_lead % modulus
        quotient[position] = factor
        if factor:
            for index, value in enumerate(divisor):
                remainder[position + index] = (
                    remainder[position + index] - factor * value
                ) % modulus
    remainder = trim(remainder[: len(divisor) - 1] or [0])
    return trim(quotient), remainder


def _poly_gcd(left: list[int], right: list[int], modulus: int) -> list[int]:
    """Monic gcd over ``F_q`` for small polynomials."""
    left = [value % modulus for value in left]
    right = [value % modulus for value in right]
    while any(right):
        _, remainder = _poly_divmod(left, right, modulus)
        left, right = right, remainder
    if not any(left):
        return [0]
    lead = pow(left[-1], -1, modulus)
    return [value * lead % modulus for value in left]


def _poly_is_constant(gcd: list[int]) -> bool:
    return len(gcd) == 1 and gcd[0] != 0


def _quartic_mod_multiply(
    left: list[int], right: list[int], root: int, modulus: int
) -> list[int]:
    """Multiply in ``F_q[X]/(X**4 - root)``, independent of ``subring.quartic_multiply``."""
    product = _poly_convolution(tuple(left), tuple(right))
    out = [value % modulus for value in product[:SLOT_DEGREE]]
    for index in range(SLOT_DEGREE, len(product)):
        out[index - SLOT_DEGREE] = (
            out[index - SLOT_DEGREE] + root * product[index]
        ) % modulus
    return out


def _quartic_pow(
    base: list[int], exponent: int, root: int, modulus: int
) -> list[int]:
    """Square-and-multiply in ``F_q[X]/(X**4 - root)``."""
    result = [1, 0, 0, 0]
    current = [value % modulus for value in base]
    while exponent:
        if exponent & 1:
            result = _quartic_mod_multiply(result, current, root, modulus)
        exponent >>= 1
        if exponent:
            current = _quartic_mod_multiply(current, current, root, modulus)
    return result


def _quartic_is_irreducible(root: int, modulus: int) -> bool:
    """Rabin's irreducibility test for ``X**4 - root`` over ``F_q``.

    For a quartic ``f``: ``f`` is irreducible iff ``x**(q**4) == x (mod f)`` and
    ``gcd(x**(q**2) - x, f) == 1`` (the only prime divisor of 4 is 2).  The
    second condition rules out any factor of degree 1 or 2.  ``modulus`` must be
    prime, which the primality certificate check establishes separately.
    """
    x_poly = [0, 1, 0, 0]
    x_q = _quartic_pow(x_poly, modulus, root, modulus)
    x_q2 = _quartic_pow(x_q, modulus, root, modulus)
    x_q4 = _quartic_pow(x_q2, modulus * modulus, root, modulus)
    _require(x_q4 == x_poly, f"x^(q^4) != x modulo X^4 - {root}")
    difference = [(x_q2[index] - x_poly[index]) % modulus for index in range(SLOT_DEGREE)]
    _require(
        _poly_is_constant(_poly_gcd(difference, [(-root) % modulus, 0, 0, 1], modulus)),
        f"X^4 - {root} has a factor of degree <= 2 over F_q",
    )
    x_q_difference = [(x_q[index] - x_poly[index]) % modulus for index in range(SLOT_DEGREE)]
    _require(
        _poly_is_constant(
            _poly_gcd(x_q_difference, [(-root) % modulus, 0, 0, 1], modulus)
        ),
        f"X^4 - {root} has a root in F_q",
    )
    return True


# ---------------------------------------------------------------------------
# Primality: a Pocklington/Pratt certificate, verified in pure Python
# ---------------------------------------------------------------------------

_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97,
]

_PRIME_CACHE: dict[int, bool] = {prime: True for prime in _SMALL_PRIMES}
_WITNESSES: dict[int, int] = {}


def _factor_by_trial_division(n: int) -> dict[int, int]:
    """Complete factorisation of ``n`` for the 32-bit numbers used here."""
    _require(n > 1, "factorisation needs n > 1")
    out: dict[int, int] = {}
    for prime in _SMALL_PRIMES:
        while n % prime == 0:
            out[prime] = out.get(prime, 0) + 1
            n //= prime
    candidate = 101
    while candidate * candidate <= n:
        while n % candidate == 0:
            out[candidate] = out.get(candidate, 0) + 1
            n //= candidate
        candidate += 2
    if n > 1:
        out[n] = out.get(n, 0) + 1
    return out


def _prove_prime(n: int) -> bool:
    """Pocklington's theorem, applied recursively; returns True only with a certificate.

    For each prime factor ``p`` of ``n - 1`` (which is fully factored, hence
    ``F = n - 1 > sqrt(n)``) the certificate is a witness ``a`` with

        a**(n-1) == 1 (mod n)   and   gcd(a**((n-1)/p) - 1, n) == 1.

    Pocklington's theorem then proves ``n`` prime.  Nothing here is
    probabilistic: if the witness search fails, the check fails.
    """
    known = _PRIME_CACHE.get(n)
    if known is not None:
        return known
    factors = _factor_by_trial_division(n - 1)
    _require(
        math.prod(prime**power for prime, power in factors.items()) == n - 1,
        f"factorisation of {n - 1} does not multiply back",
    )
    for prime in factors:
        _require(_prove_prime(prime), f"cofactor {prime} of {n - 1} is not proved prime")
    for witness in range(2, 200_000):
        if pow(witness, n - 1, n) != 1:
            continue
        if all(
            math.gcd(pow(witness, (n - 1) // prime, n) - 1, n) == 1 for prime in factors
        ):
            _WITNESSES[n] = witness
            _PRIME_CACHE[n] = True
            return True
    _PRIME_CACHE[n] = False
    return False


# ---------------------------------------------------------------------------
# Check registry
# ---------------------------------------------------------------------------

CheckFunction = Callable[[], dict]

CHECKS: list[tuple[str, str, bool, CheckFunction]] = []


def check(identifier: str, claim: str, *, fast: bool) -> Callable[[CheckFunction], CheckFunction]:
    """Register a check.  ``fast`` marks it for the pytest suite as well."""

    def register(function: CheckFunction) -> CheckFunction:
        CHECKS.append((identifier, claim, fast, function))
        return function

    return register


# ---------------------------------------------------------------------------
# M: the modulus
# ---------------------------------------------------------------------------


@check(
    "M1",
    "q is an odd 32-bit prime with v2(q-1) = 6; q mod 256 = 65, so ord_256(q) = 4; "
    "the split modulus is prime with 256 | q_split - 1.",
    fast=True,
)
def check_modulus_shape() -> dict:
    _require(Q.bit_length() == 32, "prototype modulus is not 32 bits")
    _require(Q % 2 == 1, "prototype modulus is even")
    _require((Q - 1) % (1 << V2_Q) == 0, "64 does not divide q - 1")
    _require((Q - 1) % (1 << (V2_Q + 1)) != 0, "128 divides q - 1: v2 is not 6")
    _require(Q % 256 == 65, "q mod 256 is not 65")
    _require(pow(Q, 4, 256) == 1 and Q % 128 != 1, "ord_256(q) is not 4")
    _require((Q - 1) % 3911 == 0 and (Q - 1) % 17159 == 0, "q-1 factorisation mismatch")
    _require(Q.bit_length() <= 32, "modulus does not fit 32 bits")
    _require(Q_SPLIT.bit_length() == 32 and Q_SPLIT % 256 == 1, "split modulus shape")
    return {
        "q": Q,
        "q_split": Q_SPLIT,
        "q-1": f"2^{V2_Q} * 3911 * 17159",
        "q_split-1": f"2^9 * 17 * 493447",
        "q mod 256": Q % 256,
        "gcd(256, q-1)": math.gcd(256, Q - 1),
        "verdict": "no primitive 256th root exists at q (gcd(256, q-1)=64<256)",
    }


@check(
    "M2",
    "q and q_split are PROVED prime by a recursive Pocklington certificate, not "
    "merely probable-prime; the certificate is verified in pure Python.",
    fast=True,
)
def check_modulus_primality_certificate() -> dict:
    _require(_prove_prime(Q), f"Pocklington certificate failed for {Q}")
    _require(_prove_prime(Q_SPLIT), f"Pocklington certificate failed for {Q_SPLIT}")
    # The toy modulus is small enough for trial division to be a proof.
    _require(all(Q_TOY % prime for prime in range(2, int(Q_TOY**0.5) + 1)), "193 not prime")
    _require((Q_TOY - 1) % 64 == 0 and Q_TOY % 128 != 1, "193 has the wrong 2-adic shape")
    proved = sorted(n for n, ok in _PRIME_CACHE.items() if ok)
    return {
        "proved primes": proved,
        "witnesses": dict(sorted(_WITNESSES.items())),
        "q-1 factors": sorted(_factor_by_trial_division(Q - 1).items()),
        "note": "Pocklington: full factorisation of n-1 plus a witness for every prime factor",
    }


# ---------------------------------------------------------------------------
# F: factorisation of X^128 + 1
# ---------------------------------------------------------------------------


@check(
    "F1",
    "The 32 slot constants are exactly the roots of Y^32 = -1, i.e. eta^(2i+1) "
    "for a primitive 64th root eta; they are distinct and their product is 1.",
    fast=True,
)
def check_root_table() -> dict:
    table = subring.roots(Q, D)
    _require(len(table) == NSLOTS, "wrong number of slot constants")
    _require(len(set(table)) == NSLOTS, "slot constants are not distinct")
    _require(all(pow(value, NSLOTS, Q) == Q - 1 for value in table), "r_i^32 != -1")
    product = 1
    for value in table:
        product = product * value % Q
    _require(product == 1, "product of the slot constants is not the constant term 1")
    # Every primitive 64th root generates the same set; find one independently.
    exponent = (Q - 1) // 64
    eta = None
    for base in range(2, 4096):
        candidate = pow(base, exponent, Q)
        if pow(candidate, 32, Q) == Q - 1:
            eta = candidate
            break
    _require(eta is not None, "no element of order 64 found")
    _require(
        set(table) == {pow(eta, 2 * index + 1, Q) for index in range(NSLOTS)},
        "the slot constants are not the odd powers of a primitive 64th root",
    )
    return {
        "count": NSLOTS,
        "eta": eta,
        "check": "exhaustive over the 32 values (a finite claim)",
    }


@check(
    "F2",
    "X^128 + 1 is exactly the product of the 32 quartics X^4 - r_i; the factors are "
    "pairwise coprime and squarefree.",
    fast=True,
)
def check_factorisation() -> dict:
    table = subring.roots(Q, D)
    product_poly = [1]
    for root in table:
        product_poly = _poly_convolution(tuple(product_poly), ((-root) % Q, 0, 0, 0, 1))
        product_poly = [value % Q for value in product_poly]
    _require(len(product_poly) == D + 1, "product degree is not 128")
    expected = [1] + [0] * (D - 1) + [1]
    _require(
        [value % Q for value in product_poly] == expected,
        "prod_i (X^4 - r_i) != X^128 + 1",
    )
    # Pairwise coprimality: gcd(X^4 - r_i, X^4 - r_j) must be a nonzero constant.
    for first in range(NSLOTS):
        for second in range(first + 1, NSLOTS):
            difference = (table[second] - table[first]) % Q
            _require(
                _poly_is_constant(
                    _poly_gcd(
                        [(-table[first]) % Q, 0, 0, 1],
                        [(-table[second]) % Q, 0, 0, 1],
                        Q,
                    )
                ),
                f"quartic factors {first}, {second} are not coprime",
            )
            _require(difference != 0, "slot constants repeat")
    # Squarefree: gcd(f, f') = 1 for each quartic.
    for root in table:
        derivative = [0, 0, 0, 4]
        _require(
            _poly_is_constant(
                _poly_gcd([(-root) % Q, 0, 0, 1], derivative, Q)
            ),
            f"X^4 - {root} has a repeated root",
        )
    return {
        "factors": NSLOTS,
        "identity": "X^128 + 1 == prod_i (X^4 - r_i) mod q",
        "coprime pairs checked": NSLOTS * (NSLOTS - 1) // 2,
        "check": "complete: one explicit polynomial identity plus all 496 gcds",
    }


@check(
    "F3",
    "Each of the 32 quartics is irreducible over F_q (Rabin test), so every slot is "
    "the field F_{q^4}. Checked at the prototype modulus and at q = 193.",
    fast=True,
)
def check_irreducibility() -> dict:
    results = {}
    for modulus in (Q, Q_TOY):
        table = subring.roots(modulus, D)
        _require(len(table) == NSLOTS, f"wrong slot count at {modulus}")
        for root in table:
            _require(
                _quartic_is_irreducible(root, modulus),
                f"X^4 - {root} is reducible over F_{modulus}",
            )
        results[modulus] = len(table)
    return {
        "quartics proved irreducible": results,
        "test": "Rabin: x^(q^4)=x, gcd(x^(q^2)-x, f)=1, gcd(x^q-x, f)=1",
        "check": "complete per factor (the test is an iff theorem)",
    }


@check(
    "F4",
    "At q = 193 the same 32-quartic factorisation holds and the library's CRT path "
    "(not the NTT) is the one that runs.",
    fast=True,
)
def check_toy_modulus() -> dict:
    toy = params.SmileParameters(modulus=Q_TOY)
    _require(ntt.try_transform(Q_TOY, D) is None, "the toy modulus must not admit a 256th root")
    _require((Q_TOY - 1) % 64 == 0, "the toy modulus must admit the quartic decomposition")
    table = subring.roots(Q_TOY, D)
    _require(len(table) == NSLOTS, "toy slot count")
    product_poly = [1]
    for root in table:
        product_poly = _poly_convolution(tuple(product_poly), ((-root) % Q_TOY, 0, 0, 0, 1))
        product_poly = [value % Q_TOY for value in product_poly]
    _require(
        product_poly == [1] + [0] * (D - 1) + [1],
        "toy factorisation identity failed",
    )
    rng = random.Random(1930)
    left = ring.sample_uniform(rng, toy)
    right = ring.sample_uniform(rng, toy)
    _require(ring.mul(left, right, toy) == ring.mul_naive(left, right, toy), "toy ring.mul mismatch")
    x_poly = (0, 1) + (0,) * (D - 2)
    x_top = (0,) * (D - 1) + (1,)
    _require(
        ring.mul(x_poly, x_top, toy) == ring.neg(ring.constant(1, toy), toy),
        "toy modulus does not wrap X^128 to -1",
    )
    _require(ntt.supports(params.SMILE) is False, "prototype modulus gained a transform")
    return {
        "modulus": Q_TOY,
        "path": "subring.multiply (quartic CRT)",
        "slot constants": NSLOTS,
    }


# ---------------------------------------------------------------------------
# C: the CRT / slot decomposition
# ---------------------------------------------------------------------------


def _residue_basis() -> list[tuple[tuple[int, ...], ...]]:
    basis = []
    for slot_index in range(NSLOTS):
        for offset in range(SLOT_DEGREE):
            residues = []
            for index in range(NSLOTS):
                residue = [0] * SLOT_DEGREE
                if index == slot_index:
                    residue[offset] = 1
                residues.append(tuple(residue))
            basis.append(tuple(residues))
    return basis


def _coefficient_basis() -> list[tuple[int, ...]]:
    return [tuple(1 if index == position else 0 for index in range(D)) for position in range(D)]


@check(
    "C1",
    "All 32 CRT idempotents select their own slot and vanish in every other; they are "
    "idempotent, their closed form is r_i^(-t)/32 at X^(4t), and they sum to 1.",
    fast=True,
)
def check_idempotents() -> dict:
    total = ring.zero()
    for index in range(NSLOTS):
        idempotent = subring.crt_idempotent(index)
        _require(len(idempotent) == D, "idempotent has the wrong degree")
        _require(
            all(idempotent[position] == 0 for position in range(D) if position % SLOT_DEGREE),
            "idempotent has a coefficient outside the multiples of X^4",
        )
        for other in range(NSLOTS):
            expected = (1, 0, 0, 0) if other == index else (0, 0, 0, 0)
            _require(
                subring.slot(idempotent, other) == expected,
                f"idempotent {index} does not select slot {other} correctly",
            )
        _require(ring.mul(idempotent, idempotent) == idempotent, f"e_{index} is not idempotent")
        root_inverse = pow(subring.roots(Q, D)[index], -1, Q)
        expected_coeffs = [0] * D
        power = 1
        for block in range(NSLOTS):
            expected_coeffs[SLOT_DEGREE * block] = power * pow(NSLOTS, -1, Q) % Q
            power = power * root_inverse % Q
        _require(
            list(idempotent) == expected_coeffs,
            f"idempotent {index} does not match the closed form",
        )
        total = ring.add(total, idempotent)
    _require(total == ring.constant(1), "sum of idempotents is not 1")
    return {
        "idempotents": NSLOTS,
        "slot selections checked": NSLOTS * NSLOTS,
        "check": "complete over the 32 x 32 slot matrix",
    }


@check(
    "C2",
    "subring.slots really is the quotient map R_q -> prod_i F_q[X]/(X^4 - r_i): on all "
    "128 basis monomials it gives the closed-form residue, and on random polynomials it "
    "agrees with independent Horner reduction.",
    fast=True,
)
def check_slot_map() -> dict:
    table = subring.roots(Q, D)
    for position, basis_poly in enumerate(_coefficient_basis()):
        residues = subring.slots(basis_poly)
        block, offset = divmod(position, SLOT_DEGREE)
        for index in range(NSLOTS):
            expected = [0] * SLOT_DEGREE
            expected[offset] = pow(table[index], block, Q)
            _require(
                residues[index] == tuple(expected),
                f"slots(X^{position})[{index}] does not match the quotient map",
            )
    rng = random.Random(2024)
    for _ in range(5):
        poly = ring.sample_uniform(rng)
        residues = subring.slots(poly)
        for index, residue in enumerate(residues):
            _require(
                residue == _horner_slot(poly, table[index], Q),
                "slot disagrees with independent Horner reduction",
            )
    # Linearity, which is what lets the basis check above be complete.
    left, right = ring.sample_uniform(rng), ring.sample_uniform(rng)
    summed = subring.slots(ring.add(left, right))
    _require(
        all(
            tuple((a + b) % Q for a, b in zip(x, y)) == z
            for x, y, z in zip(subring.slots(left), subring.slots(right), summed)
        ),
        "slots is not additive",
    )
    return {
        "basis polynomials checked": D,
        "random Horner cross-checks": 5 * NSLOTS,
        "check": "complete for the linear map given the closed-form basis values",
    }


@check(
    "C3",
    "glue_crt is the inverse of slots for ALL residues: both compositions are the "
    "identity on the 128-element basis of each space (complete because both maps are "
    "Z_q-linear), and agree with the independent Horner/closed-form model.",
    fast=True,
)
def check_glue_inverse() -> dict:
    residues_basis = _residue_basis()
    for basis_index, residues in enumerate(residues_basis):
        poly = subring.glue_crt(residues)
        back = subring.slots(poly)
        _require(back == residues, f"slots(glue_crt(e_{basis_index})) != e_{basis_index}")
    for position, basis_poly in enumerate(_coefficient_basis()):
        _require(
            subring.glue_crt(subring.slots(basis_poly)) == basis_poly,
            f"glue_crt(slots(X^{position})) != X^{position}",
        )
    # A random self-consistency check of the same two statements.
    rng = random.Random(77)
    for _ in range(5):
        residues = tuple(
            tuple(rng.randrange(Q) for _ in range(SLOT_DEGREE)) for _ in range(NSLOTS)
        )
        _require(subring.slots(subring.glue_crt(residues)) == residues, "random residues do not round-trip")
        poly = ring.sample_uniform(rng)
        _require(subring.glue_crt(subring.slots(poly)) == poly, "random polynomial does not round-trip")
    # Linearity of glue_crt, which the basis argument uses.
    first = residues_basis[0]
    second = residues_basis[1]
    third = residues_basis[77]
    scaled = tuple(
        tuple((a + b + c) % Q for a, b, c in zip(x, y, z))
        for x, y, z in zip(first, second, third)
    )
    _require(
        subring.glue_crt(scaled)
        == ring.add(ring.add(subring.glue_crt(first), subring.glue_crt(second)), subring.glue_crt(third)),
        "glue_crt is not additive",
    )
    return {
        "residue basis checked": len(_residue_basis()),
        "coefficient basis checked": D,
        "check": "complete: slots(glue_crt(x)) = x for all x, given Z_q-linearity",
    }


@check(
    "C4",
    "The NTT-based glue and the CRT glue are the same map: at the split modulus they "
    "agree on all 128 basis residues, and both invert slots.",
    fast=True,
)
def check_glue_paths_agree() -> dict:
    for residues in _residue_basis():
        by_ntt = subring.glue(residues, params.SMILE_SPLIT)
        by_crt = subring.glue_crt(residues, params.SMILE_SPLIT)
        _require(by_ntt == by_crt, "NTT glue and CRT glue disagree on a basis residue")
        _require(subring.slots(by_crt, params.SMILE_SPLIT) == residues, "glue does not invert slots")
    return {
        "basis residues": len(_residue_basis()),
        "modulus": Q_SPLIT,
        "check": "complete on the basis; linearity gives all residues",
    }


@check(
    "C5",
    "g(y) = 32*(y_0, y_1, y_2, y_3) for all y, the roots' power sums vanish for degrees "
    "1..31, and the constant-vector inner product equals the scalar dot product.",
    fast=True,
)
def check_g_identity() -> dict:
    table = subring.roots(Q, D)
    power_sums = [sum(pow(root, turn, Q) for root in table) % Q for turn in range(32)]
    _require(power_sums[0] == NSLOTS, "the 0th power sum is not 32")
    _require(all(value == 0 for value in power_sums[1:]), "a power sum is nonzero")
    for position, basis_poly in enumerate(_coefficient_basis()):
        expected = [0] * 4
        if position < 4:
            expected[position] = 32
        _require(
            subring.g(basis_poly) == tuple(expected),
            f"g(X^{position}) is not 32 times its low coefficient",
        )
    rng = random.Random(31)
    for _ in range(3):
        poly = ring.sample_uniform(rng)
        _require(
            subring.g(poly) == tuple(32 * poly[index] % Q for index in range(4)),
            "g identity fails on a random polynomial",
        )
    for _ in range(3):
        left = tuple(rng.randrange(Q) for _ in range(NSLOTS))
        right = tuple(rng.randrange(Q) for _ in range(NSLOTS))
        product = ring.mul(subring.from_constants(left), subring.from_constants(right))
        dot = sum(a * b for a, b in zip(left, right)) % Q
        _require(subring.g(product) == (dot, 0, 0, 0), "constant-lift inner product mismatch")
        _require(
            all(residue[1:] == (0, 0, 0) for residue in subring.slots(product)),
            "constant-lift product is not slot-constant",
        )
    return {
        "power sums checked": 32,
        "basis monomials checked": D,
        "random inner products": 3,
        "check": "complete for g (linear + basis), sampled for the inner product",
    }


@check(
    "C6",
    "quartic_multiply is exact and bilinear in each slot: all 16 monomial pairs of "
    "quartic residues agree with an independent convolution reference for every one of "
    "the 32 roots, and structured/random quartics agree too.",
    fast=True,
)
def check_quartic_multiply() -> dict:
    table = subring.roots(Q, D)
    basis = [
        (1, 0, 0, 0),
        (0, 1, 0, 0),
        (0, 0, 1, 0),
        (0, 0, 0, 1),
    ]
    checked = 0
    for root in table:
        for left in basis:
            for right in basis:
                expected = tuple(_quartic_mod_multiply(list(left), list(right), root, Q))
                _require(
                    subring.quartic_multiply(left, right, root, Q) == expected,
                    "quartic_multiply disagrees with the independent reference on a basis pair",
                )
                checked += 1
    rng = random.Random(31337)
    for root in table:
        for _ in range(10):
            left = tuple(rng.randrange(Q) for _ in range(SLOT_DEGREE))
            right = tuple(rng.randrange(Q) for _ in range(SLOT_DEGREE))
            expected = tuple(_quartic_mod_multiply(list(left), list(right), root, Q))
            _require(
                subring.quartic_multiply(left, right, root, Q) == expected,
                "quartic_multiply disagrees with the independent reference",
            )
            checked += 1
    return {
        "products checked": checked,
        "roots": len(table),
        "check": "complete on the 4x4 monomial basis (bilinear map), sampled elsewhere",
    }


# ---------------------------------------------------------------------------
# N: the NTT at the split modulus
# ---------------------------------------------------------------------------


def _evaluation_power_table(modulus: int, root: int) -> list[list[int]]:
    """table[k][j] = root^(j*(2k+1)), i.e. the j-th power of the k-th root of X^128+1."""
    table = []
    for turn in range(D):
        point = pow(root, 2 * turn + 1, modulus)
        powers = [1] * D
        for exponent in range(1, D):
            powers[exponent] = powers[exponent - 1] * point % modulus
        table.append(powers)
    return table


@check(
    "N1",
    "The transform tables are consistent: zeta is a primitive 256th root with "
    "zeta^128 = -1, omega = zeta^2, twists invert, bit reversal is a permutation and "
    "d^-1 is the inverse of the degree.",
    fast=True,
)
def check_transform_tables() -> dict:
    table = ntt.transform(params.SMILE_SPLIT)
    modulus = table.modulus
    _require(pow(table.root, 2 * D, modulus) == 1, "zeta^(2d) != 1")
    _require(pow(table.root, D, modulus) == modulus - 1, "zeta^d != -1")
    omega = pow(table.root, 2, modulus)
    _require(pow(omega, D, modulus) == 1, "omega^d != 1")
    _require(all(value != 1 for value in (pow(omega, D // 2, modulus),)), "omega is not primitive")
    for index in range(D):
        _require(table.twist[index] * table.inverse_twist[index] % modulus == 1, "twist is not invertible")
        _require(table.twist[index] == pow(table.root, index, modulus), "twist table mismatch")
    _require(sorted(table.bit_reversal) == list(range(D)), "bit reversal is not a permutation")
    _require(table.inverse_degree * D % modulus == 1, "d^-1 is wrong")
    _require(len(table.forward_steps) == len(table.inverse_steps) == 7, "stage count is not 7")
    return {
        "modulus": modulus,
        "root": table.root,
        "stages": len(table.forward_steps),
        "check": "direct arithmetic identities",
    }


@check(
    "N2",
    "ntt.forward computes evaluation at the d roots of X^d + 1: on all 128 basis "
    "monomials the result equals the closed-form root-power vector (complete for a "
    "linear map); random inputs also match a direct O(d^2) evaluation.",
    fast=True,
)
def check_forward_is_evaluation() -> dict:
    table = ntt.transform(params.SMILE_SPLIT)
    powers = _evaluation_power_table(table.modulus, table.root)
    for position in range(D):
        basis = [0] * D
        basis[position] = 1
        forward = ntt.forward(tuple(basis), params.SMILE_SPLIT)
        expected = tuple(powers[turn][position] for turn in range(D))
        _require(forward == expected, f"forward(X^{position}) is not evaluation")
    rng = random.Random(99)
    for _ in range(3):
        poly = ring.sample_uniform(rng, params.SMILE_SPLIT)
        direct = tuple(
            sum(
                coefficient * powers[turn][position]
                for position, coefficient in enumerate(poly)
            )
            % table.modulus
            for turn in range(D)
        )
        _require(ntt.forward(poly, params.SMILE_SPLIT) == direct, "forward differs from direct evaluation")
    return {
        "basis monomials": D,
        "random polynomials": 3,
        "check": "complete for the linear map (basis), plus independent direct evaluation",
    }


@check(
    "N3",
    "ntt.inverse is the inverse of ntt.forward for all polynomials: the compositions fix "
    "all 128 basis monomials (complete for linear maps) and random inputs round-trip.",
    fast=True,
)
def check_inverse() -> dict:
    basis_polys = _coefficient_basis()
    forward_of_basis = [ntt.forward(poly, params.SMILE_SPLIT) for poly in basis_polys]
    for position in range(D):
        _require(
            ntt.inverse(forward_of_basis[position], params.SMILE_SPLIT) == basis_polys[position],
            f"inverse(forward(X^{position})) != X^{position}",
        )
        inverse_of_basis = ntt.inverse(basis_polys[position], params.SMILE_SPLIT)
        _require(
            ntt.forward(inverse_of_basis, params.SMILE_SPLIT) == basis_polys[position],
            f"forward(inverse(X^{position})) != X^{position}",
        )
    rng = random.Random(123)
    for _ in range(3):
        poly = ring.sample_uniform(rng, params.SMILE_SPLIT)
        _require(ntt.inverse(ntt.forward(poly, params.SMILE_SPLIT), params.SMILE_SPLIT) == poly, "round-trip")
    return {"basis monomials": D, "random polynomials": 3, "check": "complete via basis + linearity"}


@check(
    "N4",
    "ntt.forward is multiplicative: forward(x*y) equals the pointwise product on all "
    "128 x 128 pairs of basis monomials, so the evaluation map is a ring homomorphism for "
    "every input (both sides are bilinear).",
    fast=True,
)
def check_forward_homomorphism() -> dict:
    table = ntt.transform(params.SMILE_SPLIT)
    modulus = table.modulus
    basis_polys = _coefficient_basis()
    forward_of_basis = [ntt.forward(poly, params.SMILE_SPLIT) for poly in basis_polys]
    for first in range(D):
        left = forward_of_basis[first]
        for second in range(D):
            right = forward_of_basis[second]
            position = first + second
            if position < D:
                actual = forward_of_basis[position]
                expected = tuple(left[turn] * right[turn] % modulus for turn in range(D))
            else:
                actual = tuple((-value) % modulus for value in forward_of_basis[position - D])
                expected = tuple(left[turn] * right[turn] % modulus for turn in range(D))
            _require(actual == expected, f"forward(X^{first} X^{second}) is not pointwise")
    return {
        "basis pairs": D * D,
        "coordinates per pair": D,
        "check": "complete for the bilinear map; the ring-isomorphism claim follows from "
        "an injective ring homomorphism between 128-dimensional F_q-algebras",
    }


@check(
    "N5",
    "ntt.multiply agrees with the naive negacyclic convolution on adversarial pairs, "
    "including the wrap monomials, at the split modulus.",
    fast=True,
)
def check_ntt_multiply() -> dict:
    polys = _adversarial_polys(params.SMILE_SPLIT)
    comparisons = 0
    for first in range(0, len(polys), 2):
        for second in range(0, len(polys), 3):
            left, right = polys[first], polys[second]
            expected = ring.mul_naive(left, right, params.SMILE_SPLIT)
            _require(ntt.multiply(left, right, params.SMILE_SPLIT) == expected, "ntt.multiply mismatch")
            comparisons += 1
    for first, second in ((0, 127), (1, 127), (127, 127), (64, 64)):
        delta_first = tuple(1 if index == first else 0 for index in range(D))
        delta_second = tuple(1 if index == second else 0 for index in range(D))
        _require(
            ntt.multiply(delta_first, delta_second, params.SMILE_SPLIT)
            == ring.mul_naive(delta_first, delta_second, params.SMILE_SPLIT),
            "wrap monomial pair mismatch",
        )
    return {"products compared": comparisons + 4, "check": "adversarial samples, not exhaustive"}


# ---------------------------------------------------------------------------
# R: ring arithmetic
# ---------------------------------------------------------------------------


def _adversarial_polys(parameters: params.SmileParameters | None = None) -> list[tuple[int, ...]]:
    """A fixed set of polynomials chosen to hit reductions, wraps and slot structure."""
    p = params.SMILE if parameters is None else parameters
    q, degree = p.modulus, p.ring_degree
    zero = (0,) * degree
    one = (1,) + (0,) * (degree - 1)
    minus_one = (q - 1,) + (0,) * (degree - 1)
    x_poly = (0, 1) + (0,) * (degree - 2)
    x_top = (0,) * (degree - 1) + (1,)
    all_ones = (1,) * degree
    all_minus_one = (q - 1,) * degree
    alternating = tuple(q - 1 if index % 2 else 0 for index in range(degree))
    ramp = tuple(index % q for index in range(degree))
    ramp_tail = tuple((q - 1 - index) % q for index in range(degree))
    near_half = tuple((q // 2 + (index % 3) - 1) % q for index in range(degree))
    x_minus_four = ((-4) % q, 1) + (0,) * (degree - 2)
    delta_edges = tuple(
        [1 if index in (0, 1, 4, 31, 32, 63, 64, 95, 96, 123, 124, 127) else 0 for index in range(degree)]
    )
    rng = random.Random(11)
    uniform = ring.sample_uniform(rng, p)
    small = ring.sample_small(rng, p)
    slot_constants = subring.from_constants(tuple(index % 7 for index in range(NSLOTS)), p)
    idempotent = subring.crt_idempotent(5, p)
    return [
        zero,
        one,
        minus_one,
        x_poly,
        x_top,
        all_ones,
        all_minus_one,
        alternating,
        ramp,
        ramp_tail,
        near_half,
        x_minus_four,
        delta_edges,
        uniform,
        small,
        slot_constants,
        idempotent,
    ]


@check(
    "R1 (prototype)",
    "ring.mul (quartic-CRT path) equals an independent exact Kronecker-substitution "
    "reference for 12 adversarial polynomials (all 78 pairs), and its output is canonical.",
    fast=True,
)
def check_ring_mul_prototype() -> dict:
    _require(
        ntt.try_transform(Q, D) is None and (Q - 1) % 64 == 0,
        "the prototype modulus would not dispatch to subring.multiply",
    )
    polys = _adversarial_polys(params.SMILE)[:12]
    comparisons = 0
    for first in range(len(polys)):
        for second in range(first, len(polys)):
            left, right = polys[first], polys[second]
            expected = _negacyclic_reference(left, right, Q)
            naive = ring.mul_naive(left, right)
            product = ring.mul(left, right)
            _require(naive == expected, f"mul_naive mismatch at ({first},{second})")
            _require(product == expected, f"ring.mul mismatch at ({first},{second})")
            _require(all(0 <= value < Q for value in product), "non-canonical product")
            comparisons += 1
    return {
        "products compared": comparisons,
        "modulus": Q,
        "path": "subring.multiply (quartic CRT)",
        "check": "adversarial samples; mul_naive itself checked against an independent reference",
    }


@check(
    "R2 (split)",
    "At the split modulus, ring.mul (NTT path), subring.multiply (CRT path), mul_naive "
    "and the independent reference all agree, so the two production paths are equal.",
    fast=True,
)
def check_ring_mul_split() -> dict:
    polys = _adversarial_polys(params.SMILE_SPLIT)
    comparisons = 0
    for first in range(0, len(polys), 2):
        for second in range(0, len(polys), 3):
            left, right = polys[first], polys[second]
            expected = _negacyclic_reference(left, right, Q_SPLIT)
            _require(ring.mul_naive(left, right, params.SMILE_SPLIT) == expected, "mul_naive mismatch")
            _require(ring.mul(left, right, params.SMILE_SPLIT) == expected, "NTT path mismatch")
            _require(
                subring.multiply(left, right, params.SMILE_SPLIT) == expected,
                "CRT path mismatch at split modulus",
            )
            comparisons += 1
    return {"products compared": comparisons, "check": "adversarial samples"}


@check(
    "R3",
    "Ring axioms hold on the adversarial set: identity, commutativity, associativity, "
    "distributivity, add/sub/neg laws, X^d = -1, and scalar/constant consistency.",
    fast=True,
)
def check_ring_axioms() -> dict:
    polys = _adversarial_polys(params.SMILE)
    rng = random.Random(5)

    def random_pair() -> tuple[tuple[int, ...], tuple[int, ...]]:
        return ring.sample_uniform(rng), ring.sample_uniform(rng)

    x_poly = (0, 1) + (0,) * (D - 2)
    x_top = (0,) * (D - 1) + (1,)
    _require(ring.mul(x_poly, x_top) == ring.neg(ring.constant(1)), "X^d != -1")
    for left in polys:
        _require(ring.mul(left, ring.constant(1)) == left, "1 is not the identity")
        _require(ring.add(left, ring.zero()) == left, "0 is not the additive identity")
        _require(ring.add(left, ring.neg(left)) == ring.zero(), "additive inverse")
        _require(ring.mul(left, ring.constant(3)) == ring.scalar(3, left), "scalar mismatch")
        _require(ring.sub(left, left) == ring.zero(), "sub self is not zero")
    for index in range(0, len(polys) - 2, 2):
        left, right, third = polys[index], polys[index + 1], polys[index + 2]
        _require(ring.mul(left, right) == ring.mul(right, left), "commutativity")
        _require(
            ring.mul(left, ring.add(right, third))
            == ring.add(ring.mul(left, right), ring.mul(left, third)),
            "distributivity",
        )
        _require(
            ring.mul(ring.mul(left, right), third) == ring.mul(left, ring.mul(right, third)),
            "associativity",
        )
    for _ in range(5):
        left, right = random_pair()
        third, _ = random_pair()
        _require(
            ring.mul(ring.mul(left, right), third) == ring.mul(left, ring.mul(right, third)),
            "associativity (random)",
        )
        _require(ring.mul(left, right) == ring.mul(right, left), "commutativity (random)")
        _require(ring.add(ring.sub(left, right), right) == left, "sub/add")
    return {"polynomials": len(polys), "random triples": 5, "check": "adversarial samples"}


@check(
    "R4",
    "Representatives are canonical: centred maps into (-q/2, q/2] and is congruent mod q; "
    "the l2 norm is the exact sum of squares of centred coefficients; decoded encodings "
    "reject non-canonical coefficients.",
    fast=True,
)
def check_canonical_representatives() -> dict:
    q = Q
    for residue in (0, 1, 2, q // 2 - 1, q // 2, q // 2 + 1, q - 2, q - 1):
        centred = ring.centered(residue)
        _require(centred % q == residue % q, "centred is not congruent")
        _require(-(q // 2) <= centred <= q // 2, "centred is outside (-q/2, q/2]")
        if residue <= q // 2:
            _require(centred == residue, "centred changed a positive representative")
        else:
            _require(centred == residue - q, "centred did not pick the negative representative")
    rng = random.Random(13)
    poly = ring.sample_uniform(rng)
    expected_l2 = sum(ring.centered(value) ** 2 for value in poly)
    _require(ring.l2_squared(poly) == expected_l2, "l2_squared is not the exact sum of squares")
    _require(ring.norm_inf(poly) == max(abs(ring.centered(value)) for value in poly), "norm_inf")
    for value in (0, 1, q - 1, q // 2):
        built = ring.constant(value)
        _require(ring.decode(ring.encode(built)) == built, "encode/decode round-trip")
    encoded_canonical = ring.encode(ring.constant(q - 1))
    _require(len(encoded_canonical) == 4 * D, "encoded polynomial has the wrong length")
    raw_noncanonical = q.to_bytes(4, "little") + b"\x00" * (4 * (D - 1))
    try:
        ring.decode(raw_noncanonical)
    except ValueError:
        pass
    else:
        raise CheckFailure("decode accepted a non-canonical coefficient")
    try:
        ring.decode(b"\xff" * (4 * D))
    except ValueError:
        pass
    else:
        raise CheckFailure("decode accepted out-of-range coefficients")
    # Record the asymmetry rather than asserting a behaviour that does not hold:
    # encode writes 4 bytes for any coefficient below 2^32, including q, while
    # decode rejects such a byte string.  The module-level invariant "polynomials
    # are always reduced into [0, q)" is therefore not enforced on encode.
    noncanonical_poly = (q,) + (0,) * (D - 1)
    noncanonical_bytes = ring.encode(noncanonical_poly)
    _require(len(noncanonical_bytes) == 4 * D, "encode of a non-canonical coefficient changed shape")
    try:
        ring.decode(noncanonical_bytes)
    except ValueError:
        pass
    else:
        raise CheckFailure("decode accepted the bytes encode produced for coefficient q")
    return {
        "boundary residues": 8,
        "note": "unchecked precondition (not a broken identity): ring.encode accepts a "
        "coefficient in [q, 2^32) and writes it, while ring.decode refuses to read it "
        "back; callers must keep polynomials canonical.",
    }


@check(
    "D1",
    "KNOWN DEFECT (outside the ring core, found by this check): balance.build must "
    "produce a witness for a balanced spend, but every balanced spend raises "
    "SubringError because a 128-coefficient carry vector is passed to "
    "subring.from_constants, which requires exactly 32 entries (one per slot).",
    fast=True,
)
def check_balance_builder_balanced_spend() -> dict:
    """The success path of ``balance.build``, which no existing test exercised."""
    from radix_core.candidate_b.lattice import balance

    cases = [
        ([1000], [500], 500),
        ([10, 20], [25], 5),
        ([1 << 40], [1 << 20], (1 << 40) - (1 << 20)),
    ]
    for inputs, outputs, fee in cases:
        try:
            balance.build(inputs, outputs, fee)
        except subring.SubringError as error:
            raise CheckFailure(
                "DEFECT D1: balance.build(%r, %r, %r) raises %s: %s. "
                "The difference polynomial has %d coefficients; "
                "subring.from_constants needs %d (one per CRT slot). "
                "See the evidence dict for the precise call site."
                % (
                    inputs,
                    outputs,
                    fee,
                    type(error).__name__,
                    error,
                    D,
                    NSLOTS,
                )
            ) from error
        except Exception as error:  # noqa: BLE001 - any failure is the defect
            raise CheckFailure(
                f"DEFECT D1: balance.build({inputs!r}, {outputs!r}, {fee!r}) raises "
                f"{type(error).__name__}: {error}"
            ) from error
    return {
        "cases": cases,
        "call site": "radix_core/candidate_b/lattice/balance.py:158 passes "
        "tuple(carry_values) (len 128) to subring.from_constants (expects 32)",
        "status": "defect is open; this file does not edit radix_core/",
    }


# ---------------------------------------------------------------------------
# S: secondary arithmetic the balance/range layer rests on
# ---------------------------------------------------------------------------


@check(
    "S1",
    "Base-4 digit and bit packing round-trips, and the slot-binary predicate accepts "
    "exactly slot-constant 0/1 polynomials.",
    fast=True,
)
def check_digit_packing() -> dict:
    from radix_core.candidate_b.lattice import digits

    for amount in list(range(0, 1024)) + [4**8 - 1, 2**32 + 3]:
        _require(digits.decode_amount(digits.encode_amount(amount)) == amount, "digit round-trip")
        _require(digits.amount_of(digits.bits_of(amount)) == amount, "bit round-trip")
    rng = random.Random(41)
    bits = tuple(rng.randint(0, 1) for _ in range(64))
    packed = digits.pack_bits(bits)
    _require(len(packed) == 2, "64 bits should pack into 2 polynomials")
    _require(digits.unpack_bits(packed) == bits, "pack/unpack round-trip")
    _require(digits.is_slot_binary(packed), "packed bits are not slot-binary")
    bad = subring.from_constants((2,) + (0,) * (NSLOTS - 1))
    _require(not digits.is_slot_binary((bad,)), "constant 2 accepted as binary")
    try:
        digits.unpack_bits((bad,))
    except ValueError:
        pass
    else:
        raise CheckFailure("unpack_bits accepted a non-binary polynomial")
    return {"amounts checked": 1026, "bits": 64, "check": "exhaustive over the small domain"}


@check(
    "S2",
    "The base-4 carry relation a + b + f(X-4) = c holds coefficient-by-coefficient for "
    "every two-term addition below 4^4 (exhaustive) and on randomised 64-bit additions; "
    "the two-term carry is binary; the quotient satisfies balance.divide_by_x_minus_base.",
    fast=True,
)
def check_carry_relation() -> dict:
    from radix_core.candidate_b.lattice import balance, carry

    small_digits = 4
    polys = [carry.digit_poly(tuple(((value >> (2 * index)) & 3) for index in range(small_digits))) for value in range(4**small_digits)]
    checked = 0
    for left_value in range(4**small_digits):
        for right_value in range(4**small_digits - left_value):
            left = polys[left_value]
            right = polys[right_value]
            total = polys[left_value + right_value]
            carry_poly = carry.addition_carry(left, right, total, small_digits)
            _require(carry.holds(left, right, total, carry_poly), "carry identity failed")
            _require(carry.bound(carry_poly) <= 1, "two-term carry is not binary")
            checked += 1
    rng = random.Random(17)
    limit = 4**32
    for _ in range(50):
        left_value = rng.randrange(limit)
        right_value = rng.randrange(limit - left_value)
        left = carry.digit_poly(_digit_vector(left_value))
        right = carry.digit_poly(_digit_vector(right_value))
        total = carry.digit_poly(_digit_vector(left_value + right_value))
        carry_poly = carry.addition_carry(left, right, total)
        _require(carry.holds(left, right, total, carry_poly), "64-bit carry identity failed")
        _require(carry.bound(carry_poly) <= 1, "64-bit two-term carry is not binary")
        _require(carry_poly[-1] == 0, "balanced 64-bit addition has a top carry")
        checked += 1
    # The carry is the quotient of the polynomial difference by (X - 4).
    for _ in range(10):
        left_value = rng.randrange(1 << 63)
        right_value = rng.randrange((1 << 64) - 1 - left_value)
        left = carry.digit_poly(_digit_vector(left_value))
        right = carry.digit_poly(_digit_vector(right_value))
        total = carry.digit_poly(_digit_vector(left_value + right_value))
        carry_poly = carry.addition_carry(left, right, total)
        difference = ring.sub(ring.sub(left, total), ring.neg(right))
        quotient = balance.divide_by_x_minus_base(difference)
        expected = ring.neg(carry_poly + (0,) * (D - len(carry_poly)))
        _require(quotient == expected, "divide_by_x_minus_base did not return -f")
        _require(carry.holds(left, right, total, carry_poly), "identity lost")
    return {"exhaustive additions": 4**small_digits * (4**small_digits + 1) // 2,
            "random 64-bit additions": 60, "check": "exhaustive below 4^4, sampled at 64 bits"}


def _digit_vector(amount: int, digits_count: int = 32) -> tuple[int, ...]:
    return tuple((amount >> (2 * index)) & 3 for index in range(digits_count))


@check(
    "S3",
    "The balance layer's refusals and carry arithmetic are sound: an unbalanced spend is "
    "refused, a negative amount is refused, the carry is the quotient of the digit-polynomial "
    "difference by (X - 4), and an undivisible difference is refused.",
    fast=True,
)
def check_balance_refusals() -> dict:
    from radix_core.candidate_b.lattice import balance

    refusals = 0
    for inputs, outputs, fee in (([500], [500], 100), ([-1], [], 0), ([], [100], 0)):
        try:
            balance.build(inputs, outputs, fee)
        except (balance.BalanceError, ValueError):
            refusals += 1
        else:
            raise CheckFailure(f"balance.build accepted a malformed spend {inputs, outputs, fee}")
    rng = random.Random(23)
    for _ in range(10):
        first = rng.randrange(1 << 31)
        second = rng.randrange(1 << 31)
        fee = first + second
        difference = balance._digit_difference([first, second], [], fee, params.SMILE)
        carry_poly = balance.divide_by_x_minus_base(difference, params.SMILE)
        # (a + b - fee) = f * (X - 4); check by multiplication, not by division again.
        product = ring.mul(carry_poly, balance.x_minus_base(), params.SMILE)
        _require(product == difference, "divide_by_x_minus_base does not invert multiplication")
    try:
        balance.divide_by_x_minus_base(
            tuple([1] + [0] * (D - 1)), params.SMILE
        )
    except balance.BalanceError:
        pass
    else:
        raise CheckFailure("divide_by_x_minus_base accepted a non-divisible polynomial")
    return {
        "refusals": refusals,
        "random quotient checks": 10,
        "check": "sample plus refusals; the success path of build is the D1 defect",
    }
