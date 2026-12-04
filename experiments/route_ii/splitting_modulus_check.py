"""Route (ii) modulus component: fully-splitting q, slot structure, extraction marginals.

Route (ii) is a fully-splitting modulus (`q = 1 mod 2d`, `d = 128`) plus the
Esgin-Nguyen-Seiler ULP ([15], ePrint 2020/518) and the Lyubashevsky-Nguyen-Seiler
integer relations ([25], ePrint 2020/1183). This script checks the *modulus*
component and nothing else.

Standard library only. Every number printed is formula arithmetic over
transcribed constants, or an exact integer computation on a 32-bit prime --
not a measurement, not a security estimate, not a claim. The provenance of each
constant is on the line that introduces it.

What it does

  1. Checks the shipped modulus `q = 4,294,966,337`: prime, `q mod 256`, the
     multiplicative order `ord_256(q)`, and the 32-quartic factorisation of
     `X^128 + 1` (product identity and Rabin irreducibility, exact). Asserts
     that it does NOT satisfy `q = 1 mod 256`, so route (i) cannot reuse it.
  2. Enumerates qualifying primes `q = 1 mod 256` near `2^32` and near `2^30`,
     and verifies the 128-linear-slot structure on each (a primitive 256th root,
     128 distinct roots of `X^128 + 1`, hence 128 linear factors).
  3. Computes the challenge-difference collision marginal per slot for both
     regimes (full-uniform marginal and the paper's ternary marginal) and the
     conjunction over the slots.
  4. Writes down the automorphism counts/limits of `X^128 + 1` over `Z_q`, the
     [25] Appendix A.3 Galois-amplification formula, and the number of
     automorphisms needed to restore the ~2^-120.6 knowledge-error floor.
  5. Prints the q dependence of the M-SIS instances that C-2 must re-run. No
     old estimator figure is quoted as a route-(ii) price.

Run from the repository root:

    python experiments/route_ii/splitting_modulus_check.py

Exit code 0 means every check printed `ok`; a failed check raises.
"""

from __future__ import annotations

import math
from collections import Counter

# ------------------------------------------------------------------ constants
# radix_core/candidate_b/lattice/params.py: PROTOTYPE_MODULUS and its comment.
SHIPPED_Q = 4_294_966_337
# params.py: SPLIT_PROTOTYPE_MODULUS, the NTT reference modulus (q = 1 mod 256).
SPLIT_Q = 4_294_962_689
# SMILE ring degree; params.py: RING_DEGREE.
DEGREE = 128
# SMILE [2021/564] Lemma A.1: at q ~ 2^32 the maximum atom of a challenge
# coefficient modulo (X^(d/l) - zeta) is p ~ 2^-31.4. Transcribed from the paper.
P_PAPER_BITS = -31.4
# SMILE [2021/564] Theorem B.1: the extractor needs the prover's advantage to
# exceed 32 * p^(d/l). At d/l = 4 that is 32 * p^4 = 2^-120.6, the
# knowledge-error floor recorded in docs/SOUNDNESS-PROOFS.md section 7.
TARGET_BITS = -120.6

CHECKS: list[tuple[str, bool]] = []


# ------------------------------------------------------------------ utilities
def check(label: str, condition: bool) -> None:
    """Record and print one check; abort on the first failure."""
    CHECKS.append((label, bool(condition)))
    if not condition:
        raise AssertionError(label)
    print(f"  ok  {label}")


def is_prime(n: int) -> bool:
    """Deterministic Miller-Rabin for n < 2^64 (the bases are a known set)."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def factor(n: int) -> dict[int, int]:
    """Trial division; n is below 2^33 here, so the loop is bounded by 2^16.5."""
    out: dict[int, int] = {}
    d = 2
    while d * d <= n:
        while n % d == 0:
            out[d] = out.get(d, 0) + 1
            n //= d
        d = 3 if d == 2 else d + 2
    if n > 1:
        out[n] = out.get(n, 0) + 1
    return out


def ord_mod(a: int, m: int) -> int:
    """Multiplicative order of a modulo m, or 0 when a is not a unit."""
    a %= m
    if math.gcd(a, m) != 1:
        return 0
    power = 1
    for exponent in range(1, m + 1):
        power = power * a % m
        if power == 1:
            return exponent
    raise AssertionError("no order found")


def ord_256(q: int) -> int:
    return ord_mod(q % 256, 256)


def two_adic_valuation(n: int) -> int:
    value = 0
    while n % 2 == 0:
        value += 1
        n //= 2
    return value


def ntt_capacity(q: int) -> int:
    """Largest power of two dividing q - 1: the longest NTT the ring admits."""
    return 1 << two_adic_valuation(q - 1)


def primitive_generator(q: int, factors: dict[int, int]) -> int:
    """A multiplicative generator of F_q^* (q prime), by trial over small bases."""
    for base in range(2, 4096):
        if all(pow(base, (q - 1) // p, q) != 1 for p in factors):
            return base
    raise AssertionError("no multiplicative generator found")


def log2_float(value: float) -> str:
    return f"2^{value:.2f}"


# ------------------------------------------------- polynomial arithmetic mod q
def poly_mul(a: list[int], b: list[int], q: int) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                out[i + j] = (out[i + j] + ai * bj) % q
    return out


def poly_mod(a: list[int], b: list[int], q: int) -> list[int]:
    """a mod b over F_q, with a, b coefficient lists (low degree first)."""
    a = [coefficient % q for coefficient in a]
    b = [coefficient % q for coefficient in b]
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    while len(b) > 1 and b[-1] == 0:
        b.pop()
    if a == [0]:
        return [0]
    inverse_lead = pow(b[-1], -1, q)
    while len(a) >= len(b):
        coefficient = a[-1] * inverse_lead % q
        shift = len(a) - len(b)
        for index, value in enumerate(b):
            a[index + shift] = (a[index + shift] - coefficient * value) % q
        while len(a) > 1 and a[-1] == 0:
            a.pop()
        if a == [0]:
            return [0]
    return a


def poly_gcd(a: list[int], b: list[int], q: int) -> list[int]:
    while b != [0]:
        a, b = b, poly_mod(a, b, q)
    inverse = pow(a[-1], -1, q)
    return [coefficient * inverse % q for coefficient in a]


def poly_mulmod_quartic(a: list[int], b: list[int], r: int, q: int) -> list[int]:
    """Multiply in F_q[X]/(X^4 - r), with inputs/outputs of length four."""
    product = [0] * 7
    for i in range(4):
        if a[i]:
            for j in range(4):
                product[i + j] += a[i] * b[j]
    out = [0] * 4
    for degree, value in enumerate(product):
        value %= q
        if degree >= 4:
            out[degree - 4] = (out[degree - 4] + value * r) % q
        else:
            out[degree] = (out[degree] + value) % q
    return out


def poly_powmod_quartic(base: list[int], exponent: int, r: int, q: int) -> list[int]:
    result = [1, 0, 0, 0]
    current = list(base)
    while exponent:
        if exponent & 1:
            result = poly_mulmod_quartic(result, current, r, q)
        current = poly_mulmod_quartic(current, current, r, q)
        exponent >>= 1
    return result


def is_irreducible_quartic(r: int, q: int) -> bool:
    """Rabin's test for f = X^4 - r over F_q (degree 4 = 2^2)."""
    modulus = [(-r) % q, 0, 0, 0, 1]
    x = [0, 1, 0, 0]
    half = poly_powmod_quartic(x, q * q, r, q)
    difference = [(half[i] - x[i]) % q for i in range(4)]
    if poly_gcd(difference, modulus, q) != [1]:
        return False
    full = poly_powmod_quartic(x, q**4, r, q)
    return full == x


# --------------------------------------------------------------- slot regimes
def linear_slots(q: int) -> tuple[list[int], int, dict[int, int]]:
    """Verify R_q = F_q^128: 128 distinct roots of X^128 + 1 in F_q.

    A primitive 256th root exists iff 256 divides q - 1; the 128 odd powers
    zeta^j (j odd) are the distinct roots of X^128 + 1, so the monic degree-128
    polynomial splits into 128 linear factors.
    """
    if q % 256 != 1:
        raise AssertionError(f"q = {q} is not 1 mod 256")
    factors = factor(q - 1)
    generator = primitive_generator(q, factors)
    zeta = pow(generator, (q - 1) // 256, q)
    if pow(zeta, 256, q) != 1 or pow(zeta, 128, q) != q - 1:
        raise AssertionError("zeta is not a primitive 256th root")
    roots = [pow(zeta, exponent, q) for exponent in range(1, 256, 2)]
    if len(set(roots)) != 128:
        raise AssertionError("the 128 roots are not distinct")
    if any(pow(root, 128, q) != q - 1 for root in roots):
        raise AssertionError("a power is not a root of X^128 + 1")
    return roots, zeta, factors


def quartic_slots(q: int) -> tuple[list[int], int, dict[int, int]]:
    """Verify R_q = (F_{q^4})^32: X^128 + 1 = prod_i (X^4 - r_i), all irreducible.

    r_i = eta^(2i+1) for eta a primitive 64th root. The product identity is
    checked exactly and each quartic is checked irreducible by Rabin's test, so
    the 32 slots are fields and a nonzero slot residue is a unit.
    """
    if q % 64 != 1 or q % 128 == 1:
        raise AssertionError("not a quartic-slot modulus (q = 1 mod 64, q != 1 mod 128)")
    factors = factor(q - 1)
    generator = primitive_generator(q, factors)
    eta = pow(generator, (q - 1) // 64, q)
    if pow(eta, 32, q) != q - 1:
        raise AssertionError("eta is not a primitive 64th root")
    roots = [pow(eta, 2 * index + 1, q) for index in range(32)]
    if len(set(roots)) != 32 or any(pow(root, 32, q) != q - 1 for root in roots):
        raise AssertionError("the 32 quartic constant terms are wrong")
    product = [1]
    for root in roots:
        product = poly_mul(product, [(-root) % q, 0, 0, 0, 1], q)
    expected = [0] * 129
    expected[0] = 1
    expected[DEGREE] = 1
    if product != expected:
        raise AssertionError("prod_i (X^4 - r_i) != X^128 + 1")
    if not all(is_irreducible_quartic(root, q) for root in roots):
        raise AssertionError("a quartic factor is reducible")
    return roots, eta, factors


# --------------------------------------------------- automorphism / boost facts
def isometry_orders() -> Counter:
    """Orders of the 128 coefficient isometries sigma_k, k odd in (Z/256)^*."""
    return Counter(ord_mod(k, 256) for k in range(1, 256, 2))


def usable_boost_orders(slot_count: int, slot_degree: int) -> list[int]:
    """The k usable in [25] Appendix A.3: sigma_{2l/k+1} must have order k*d/l.

    `k` divides `2l`; the automorphism sigma_i has order ord_256(i). The
    amplified soundness is q^{-k*d/l}, so k is the exponent multiplier.
    """
    orders: list[int] = []
    k = 1
    while k <= 2 * slot_count:
        if (2 * slot_count) % k == 0:
            index = (2 * slot_count // k + 1) % (2 * slot_count)
            if index and math.gcd(index, 2 * slot_count) == 1:
                if ord_mod(index, 2 * slot_count) == k * slot_degree:
                    orders.append(k)
        k *= 2
    return orders


def log2_factorial(n: int) -> float:
    return sum(math.log2(value) for value in range(1, n + 1))


# ------------------------------------------------------------ parameter search
def primes_one_mod_256_below(limit: int, wanted: int) -> list[int]:
    """Qualifying primes q = 1 mod 256 below `limit`, descending (near 2^32)."""
    found: list[int] = []
    m = (limit - 2) // 256
    while m > 0 and len(found) < wanted:
        q = 256 * m + 1
        if q < limit and is_prime(q):
            found.append(q)
        m -= 1
    return found


def primes_one_mod_256_above(low: int, wanted: int) -> list[int]:
    """Qualifying primes q = 1 mod 256 above `low`, ascending (near 2^30)."""
    found: list[int] = []
    m = low // 256
    while len(found) < wanted:
        q = 256 * m + 1
        if q >= low and is_prime(q):
            found.append(q)
        m += 1
    return found


def count_primes_one_mod_256(lo: int, hi: int) -> int:
    """Exact count in [lo, hi) by enumeration of the arithmetic progression."""
    count = 0
    m = (lo - 1) // 256 + 1
    while True:
        q = 256 * m + 1
        if q >= hi:
            break
        if q >= lo and is_prime(q):
            count += 1
        m += 1
    return count


# ------------------------------------------------------------------ sections
def section_shipped_modulus() -> None:
    print("\n## 1. The shipped modulus cannot host route (ii)")
    print(f"  q = {SHIPPED_Q} (params.py PROTOTYPE_MODULUS)")
    check("shipped q is prime", is_prime(SHIPPED_Q))
    check("shipped q != 1 mod 256 (q mod 256 = 65)", SHIPPED_Q % 256 == 65)
    check("shipped q != 1 mod 128 (q mod 128 = 65)", SHIPPED_Q % 128 == 65)
    check("shipped q = 1 mod 64", SHIPPED_Q % 64 == 1)
    check("shipped ord_256(q) = 4", ord_256(SHIPPED_Q) == 4)
    check("shipped v2(q - 1) = 6 (64-point NTT at most)", two_adic_valuation(SHIPPED_Q - 1) == 6)
    check("no 2d-th (256th) root of unity at the shipped q", (SHIPPED_Q - 1) % 256 != 0)
    roots, eta, factors = quartic_slots(SHIPPED_Q)
    print(f"  q - 1 = {SHIPPED_Q - 1} = " + " * ".join(
        f"{prime}^{power}" for prime, power in sorted(factors.items())))
    print(f"  X^128 + 1 = prod_(i=0..31) (X^4 - r_i), r_i = eta^(2i+1), eta = {eta}")
    print("  32 quartic factors, all irreducible by Rabin's test -> 32 slots F_(q^4)")
    print(f"  q^4 = 2^{4 * math.log2(SHIPPED_Q):.2f}; per-slot collision marginal q^-4 = "
          f"2^{-4 * math.log2(SHIPPED_Q):.2f}")
    check("shipped slot count = 32 and slot degree = 4", len(roots) == 32)
    print("  CONSEQUENCE: route (i) cannot reuse this q for the [15]/[25] proofs.")
    print("  The fully-splitting hypothesis of those proofs needs 128 F_q slots; at")
    print("  this q the slots are 32 copies of F_(q^4), the coefficient<->slot map is")
    print("  a quartic CRT, and there is no 128-point NTT.")


def section_candidate_primes() -> None:
    print("\n## 2. Candidate fully-splitting primes near 2^32 and near 2^30")
    top = primes_one_mod_256_below(1 << 32, 6)
    low = primes_one_mod_256_above(1 << 30, 6)
    check("six qualifying primes found below 2^32", len(top) == 6)
    check("six qualifying primes found above 2^30", len(low) == 6)
    check("the tree's SPLIT_PROTOTYPE_MODULUS is the largest qualifying prime",
          top[0] == SPLIT_Q)
    print(f"  {'q':>12}  {'2^32 - q':>8}  {'ord_256':>7}  {'v2(q-1)':>7}  {'slots':>5}")
    for q in top:
        roots, zeta, factors = linear_slots(q)
        print(f"  {q:>12}  {2**32 - q:>8}  {ord_256(q):>7}  "
              f"{two_adic_valuation(q - 1):>7}  {len(roots):>5}")
        check(f"q = {q}: prime, q = 1 mod 256, ord_256 = 1, 128 linear slots",
              is_prime(q) and q % 256 == 1 and ord_256(q) == 1 and len(roots) == 128)
    print(f"  {'q':>12}  {'q - 2^30':>8}  {'ord_256':>7}  {'v2(q-1)':>7}  {'slots':>5}")
    for q in low:
        roots, zeta, factors = linear_slots(q)
        print(f"  {q:>12}  {q - 2**30:>8}  {ord_256(q):>7}  "
              f"{two_adic_valuation(q - 1):>7}  {len(roots):>5}")
        check(f"q = {q}: prime, q = 1 mod 256, ord_256 = 1, 128 linear slots",
              is_prime(q) and q % 256 == 1 and ord_256(q) == 1 and len(roots) == 128)
    check("every candidate has a 128-point (2d-th root) NTT",
          all(ntt_capacity(q) >= 256 for q in top + low))
    # Window densities: exact enumeration in a 2^20-wide window at each end.
    near_top = count_primes_one_mod_256(1 << 32, (1 << 32) + (1 << 20))
    near_low = count_primes_one_mod_256(1 << 30, (1 << 30) + (1 << 20))
    print(f"  exact count in [2^32, 2^32 + 2^20): {near_top} primes = 1 mod 256")
    print(f"  exact count in [2^30, 2^30 + 2^20): {near_low} primes = 1 mod 256")
    expected = (2**20 / 256) * 2 / math.log(2**31)
    print(f"  expected (numbers coprime to 256 have twice the average prime density):")
    print(f"  about {expected:.0f} per 2^20 window; both windows are not empty")
    check("the 2^32-side window count is nonzero", near_top > 0)
    check("the 2^30-side window count is nonzero", near_low > 0)
    print("  NOTE: q = 2^32 - 4607 is already in the tree as the NTT reference")
    print("  modulus. It is the *ring* of route (ii); it is not a route-(ii)")
    print("  parameter set: SMILE_SPLIT keeps subring_dimension = 32, while a fully")
    print("  split ring has 128 slots and therefore l = 128 in the tensor recursion.")


def section_slot_structure() -> None:
    print("\n## 3. Slot structure change: 32 quartic -> 128 linear")
    shipped_aut_bits = 32 * 2 + log2_factorial(32)
    split_aut_bits = log2_factorial(128)
    print(f"  {'':28}{'shipped':>18}{'fully split':>18}")
    print(f"  {'slot field':28}{'F_(q^4)':>18}{'F_q':>18}")
    print(f"  {'slot count l':28}{32:>18}{128:>18}")
    print(f"  {'ord_256(q) = d/l':28}{ord_256(SHIPPED_Q):>18}{1:>18}")
    print(f"  {'Frobenius order on slots':28}{4:>18}{1:>18}")
    print(f"  {'Aut_(F_q-alg)(R_q)':28}{'(Z/4)^32 : S_32':>18}{'S_128':>18}")
    print(f"  {'log2 |Aut|':28}{shipped_aut_bits:>18.2f}{split_aut_bits:>18.2f}")
    print(f"  {'coefficient isometries':28}{128:>18}{128:>18}")
    print(f"  {'kernel of G on slots':28}{4:>18}{1:>18}")
    print(f"  {'G orbits on slots':28}{1:>18}{1:>18}")
    print(f"  {'max NTT length (2^k | q-1)':28}"
          f"{ntt_capacity(SHIPPED_Q):>18}{ntt_capacity(SPLIT_Q):>18}")
    print("  (256 = 2d is enough for the 128-point negacyclic NTT; SPLIT_Q has 512)")
    check("Aut order grows from 2^181.66 to 2^716.16",
          abs(shipped_aut_bits - 181.663) < 0.01 and abs(split_aut_bits - 716.162) < 0.01)
    check("the isometry subgroup has order 128 in both regimes",
          sum(isometry_orders().values()) == 128)
    check("isometry element orders are 1,2,4,8,16,32,64",
          set(isometry_orders()) == {1, 2, 4, 8, 16, 32, 64})
    print(f"  128! = 2^{split_aut_bits:.2f}; 4^32 * 32! = 2^{shipped_aut_bits:.2f}")
    print("  Only the 128 maps sigma_k: X -> X^k (k odd) are coefficient isometries;")
    print("  they are the ones a norm-bounded witness/extraction can use. The rest")
    print("  of S_128 is not norm-preserving and is not usable this way.")
    print("  RING-SIZE LADDER: n = l^m with l the slot count, so 32/1,024/32,768")
    print("  becomes 128/16,384/2,097,152. The deployed 1,024-member ring is not on")
    print("  the new ladder; at m = 2 the 12,582,912 B ring statement becomes")
    print(f"  {16 * 12_582_912:,} B (formula arithmetic), and the set-matrix work is")
    print("  linear in ring size (16x). The 32-bit slot-constant messages become")
    print("  128-coordinate ones; the tensor dimensions and alpha index checks change.")


def section_extraction_marginals() -> None:
    print("\n## 4. Challenge-difference collision marginal per slot (FA / EXACT)")
    print("  c* = c' - c~' is a difference of two ternary challenges. The extraction")
    print("  needs c* to be a unit in every slot; a slot where it vanishes is the")
    print("  event counted here. The full-uniform marginal is exact for a full-uniform")
    print("  R_q draw; the paper marginal uses SMILE Lemma A.1's p ~ 2^-31.4.")
    shipped_q = math.log2(SHIPPED_Q)
    split_q = math.log2(SPLIT_Q)
    print(f"  {'regime':38}{'per slot':>14}{'conjunction':>16}")
    print(f"  {'shipped: q^-4 (full-uniform)':38}{log2_float(-4 * shipped_q):>14}"
          f"{log2_float(5 - 4 * shipped_q):>16}")
    print(f"  {'shipped: p^4 (paper, d/l=4)':38}{log2_float(4 * P_PAPER_BITS):>14}"
          f"{log2_float(5 + 4 * P_PAPER_BITS):>16}")
    print(f"  {'fully split: q^-1 (full-uniform)':38}{log2_float(-split_q):>14}"
          f"{log2_float(7 - split_q):>16}")
    print(f"  {'fully split: p (paper, d/l=1)':38}{log2_float(P_PAPER_BITS):>14}"
          f"{log2_float(7 + P_PAPER_BITS):>16}")
    check("the shipped per-slot marginal is q^-4 = 2^-128", abs(-4 * shipped_q + 128) < 0.01)
    check("the fully split per-slot marginal is q^-1 = 2^-32", abs(-split_q + 32) < 0.01)
    check("the slot conjunction changes by about 98 bits",
          abs((7 - split_q) - (5 - 4 * shipped_q) - 98) < 2)
    shipped_threshold = math.log2(32) + 4 * P_PAPER_BITS
    split_threshold = math.log2(32) + P_PAPER_BITS
    print(f"  SMILE Theorem B.1 threshold 32 * p^(d/l): shipped {log2_float(shipped_threshold)},"
          f" fully split {log2_float(split_threshold)}")
    print(f"  attenuation: {split_threshold - shipped_threshold:.1f} bits lost")
    print("  The shipped q^-4 is not accidental: d/l = ord_256(q) = 4 is the order of")
    print("  the Frobenius automorphism on a quartic slot. Fully split, that order is")
    print("  1, and the exponent has to come back from the [25] Galois boost below.")
    print("  CONSEQUENCE FOR EXTRACTION: the shipped extraction arithmetic does not")
    print("  transfer. Route (ii) must use [15]/[25]'s weak-opening extraction with")
    print("  k conjugate challenges; SMILE's Theorem B.1 is written for d/l = 4.")


def section_galois_amplification() -> None:
    print("\n## 5. Galois amplification: formula, limits, verdict (FA)")
    orders = usable_boost_orders(128, 1)
    check("usable boost orders in the fully split ring are 1,2,4,8,16,32,64",
          orders == [1, 2, 4, 8, 16, 32, 64])
    print("  [25] Appendix A.3: let sigma = sigma_(2l/k+1) have order k*d/l; combining")
    print("  the k conjugates sigma^0(c)..sigma^(k-1)(c) with independent challenges")
    print("  phi_i turns soundness q^(-d/l) into q^(-k*d/l). Fully split d/l = 1, so")
    print("  the exponent multiplier is k, and k must divide 2l = 256:")
    print(f"  usable k = {orders}; k = 128 gives sigma_3 of order 64, so the exponent")
    print("  multiplier is capped at 64 even though the group has 128 elements.")
    print("  COST: k masks/responses per boosted challenge. [25]'s size formula")
    print("  (Figure 8, q^(-d/l) not negligible) multiplies its response term by k:")
    print("  (15+3d/l+kappa)d log q + k(lambda+kappa+15+2d/l)d log(2 delta_1) + ...")
    print("  So k = 4 multiplies the response/mask component by 4; k = 8 by 8.")
    target = TARGET_BITS
    print(f"  Target: {log2_float(target)} (SMILE's floor at the shipped parameters;")
    print("  SOUNDNESS-PROOFS.md section 7. No 128-bit line exists there to restore.)")
    print(f"  {'k':>3}{'32*p^k':>12}{'128*p^k':>12}{'32*q^-k':>13}{'128*q^-k':>13}")
    split_q = math.log2(SPLIT_Q)
    for k in orders:
        p_term = math.log2(32) + k * P_PAPER_BITS
        p_union = 7 + k * P_PAPER_BITS
        q_term = math.log2(32) - k * split_q
        q_union = 7 - k * split_q
        print(f"  {k:>3}{p_term:>12.1f}{p_union:>12.1f}{q_term:>13.1f}{q_union:>13.1f}")
    print("  Reading the table (formula arithmetic):")
    print("  * k = 4 restores 32*p^4 = 2^-120.6 EXACTLY -- equality with the floor,")
    print("    no margin; and 128*p^4 = 2^-118.6 is 2.0 bits *above* the floor.")
    print("  * k = 8 gives 2^-246.2 / 2^-244.2, i.e. ample margin, and is the smallest")
    print("    usable k that also puts the 128-slot c*-unit conjunction below the floor.")
    print("  * with the exact full-uniform marginal q^-1 instead of p, k = 4 gives")
    print("    128*q^-4 = 2^-121.0, which is 0.4 bits below the floor, so k = 4 suffices.")
    print("  * required multiplicative amplification: 2^94.2 (threshold) / 2^96.2")
    print("    (c*-unit conjunction). The boost supplies 2^(31.4*(k-1)): k=4 -> 2^94.2.")
    pessimistic = -(target - (7 + P_PAPER_BITS - math.log2(128)))
    print("  PESSIMISTIC READING: if the intended 'amplification' were only the group")
    print("  order |G| = 128 = 2^7 as a multiplicative factor, the unboosted 128*p =")
    print(f"  2^-24.4 becomes 2^-31.4, still {pessimistic:.1f} bits short of the floor")
    print("  (87-89 bits depending on the marginal). That reading CANNOT reach")
    print("  the target; only the exponent-multiplying [25] boost can.")
    print("  HONEST LIMITS:")
    print("  (a) the boost is a protocol change (k conjugate answers + phi challenges),")
    print("      not a free add-on; it is k-fold parallel repetition of a different")
    print("      protocol, and its cost is k times the response component;")
    print("  (b) the transfer to SMILE's per-challenge accounting is UNWRITTEN. It is")
    print("      exactly the new extraction argument named in C-1-VALUE-BINDING.md sec 5")
    print("      and in [15]; this script does not supply it;")
    print("  (c) every counted challenge would have to be boosted, not just c/c': the")
    print("      141-root alpha-slot term is 141*q^-1 = 2^-24.86 unboosted, versus")
    print("      141*q^-4 = 2^-120.86 at the shipped parameters; boosting it needs the")
    print("      same k and multiplies the transcript, the proof and both languages;")
    print("  (d) only these 128 automorphisms are coefficient isometries. The full")
    print("      128! group is not usable for a norm-bounded witness.")
    check("the factor-|G| reading is more than 80 bits short",
          (math.log2(128) + 7 + P_PAPER_BITS) - target > 80)
    check("k = 4 exactly reproduces the shipped floor with the paper marginal",
          abs((math.log2(32) + 4 * P_PAPER_BITS) - target) < 0.001)
    check("k = 8 puts the c*-unit conjunction below the floor",
          (7 + 8 * P_PAPER_BITS) < target)


def section_estimator_impact() -> None:
    print("\n## 6. What the q change does to the C-2 instances (formula arithmetic)")
    print("  For a module-SIS relation with rho rows and m columns over R_q, the")
    print("  q-ary kernel lattice has dimension n = m*d and covolume q^(rho*d), so")
    print("  det^(1/n) = q^(rho/m). q enters only there; the target norm is set by")
    print("  the response width and does not depend on q at this level.")
    instances = [
        ("A (4x13)", 4, 13, "2 beta'(13) = 2^17.56"),
        ("B0 shipped (10x31)", 10, 31, "8 d beta'(31) = 2^27.81"),
        ("B0-V2-C1 (10x162)", 10, 162, "8 d beta'(162) = 2^30.20"),
        ("B_c (18x21)", 18, 21, "placeholder 2 beta'(68) = 2^19.95"),
        ("[B_c;b_c] (19x21)", 19, 21, "same placeholder"),
    ]
    print(f"  {'instance':22}{'det^(1/n) q=2^32':>20}{'q=2^30':>10}{'delta bits':>12}")
    for label, rows, columns, target in instances:
        exponent = rows / columns
        at_32 = 32 * exponent
        at_30 = 30 * exponent
        print(f"  {label:22}{log2_float(at_32):>20}{log2_float(at_30):>10}"
              f"{at_32 - at_30:>12.3f}")
        assert exponent > 0
    print("  A 2-bit q change moves every det^(1/n) by well under 2 bits, i.e. at")
    print("  the project's ~0.3 bits of cost per bit of target, a few tenths of a")
    print("  bit of M-SIS price. But it costs 4 bits on every q^-4 term (see section")
    print("  4): the modulus bit size is a soundness-margin lever, not an M-SIS one.")
    print("  The large M-SIS lever is the response width: the two committed B0")
    print("  anchors are 2^153.9 at W=31 and 2^122.06 at W=162. The [25] boost and")
    print("  the ULP statement change the widths, so C-2 must re-run:")
    print("    A, B0 (new widths), B_c/[B_c;b_c] or their ULP replacements, plus any")
    print("    ULP-internal SIS instance, at both ADPS16 and MATZOV, in the committed")
    print("    JSON artifact with labels -- and no old figure may be quoted (D14).")
    print("  Nothing here is a measurement; the run is the measurement.")


def main() -> int:
    print("Route (ii) modulus component -- standard library, formula arithmetic.")
    print(f"d = {DEGREE}; shipped q = {SHIPPED_Q}; split candidate q = {SPLIT_Q}")
    print(f"paper constants: p = 2^{P_PAPER_BITS}, target floor = 2^{TARGET_BITS}")
    section_shipped_modulus()
    section_candidate_primes()
    section_slot_structure()
    section_extraction_marginals()
    section_galois_amplification()
    section_estimator_impact()
    print(f"\nRESULT: shipped q = {SHIPPED_Q} does not satisfy q = 1 mod 256")
    print("RESULT: (q mod 256 = 65, ord_256 = 4, 32 quartic slots), so route (i)")
    print("RESULT: cannot reuse it for the [15]/[25] fully-splitting proofs.")
    print(f"RESULT: qualifying primes include {SPLIT_Q} (the tree's split modulus),")
    print("RESULT: all prime, q = 1 mod 256, ord_256 = 1, with 128 verified linear slots.")
    print("RESULT: the slot change takes the per-slot challenge-difference marginal")
    print("RESULT: from q^-4 = 2^-128 to q^-1 = 2^-32: the 32-slot conjunction goes")
    print("RESULT: from 2^-123 to 128/q = 2^-25 (paper marginal: 2^-120.6 to 2^-24.4).")
    print("RESULT: [25] Appendix A.3 Galois boost q^(-d/l) -> q^(-k*d/l) with")
    print("RESULT: k in {1,2,4,8,16,32,64}: k=4 restores 32*p^4 = 2^-120.6 exactly;")
    print("RESULT: k=8 also puts the 128-slot c*-unit conjunction below the floor.")
    print("RESULT: a factor-|G| = 2^7 reading is 87-89 bits short and cannot reach it.")
    print("RESULT: the transfer to SMILE's extraction/alpha-slot accounting is")
    print("RESULT: unwritten: that is the new extraction argument, not this script.")
    print("RESULT: no estimator figure may be reused; C-2 must re-run every instance.")
    failed = [label for label, passed in CHECKS if not passed]
    if failed:
        print(f"RESULT: FAILED checks: {failed}")
        return 1
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as stated. Exit 0.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
