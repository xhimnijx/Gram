#!/usr/bin/env python3
"""A11 / review-A2 extraction-norm arithmetic: the c*-scaled opening against the CB-1 margin.

Companion to ``docs/CONFIDENTIAL-V2-A11-ANALYSIS.md`` (PLAN C-27; independent review
2026-12-04, finding A2; assumption A11 in ``docs/CONFIDENTIAL-V2-ASSUMPTIONS.md``).

WHAT THIS SCRIPT DOES (standard library only; toy arithmetic throughout)
-----------------------------------------------------------------------
1. Reproduces the norm ledger of the adopted parameters: ``beta'(W) = 464*W*16`` (exact,
   from ``setmembership.MASK_STD_FACTOR`` and ``_response_bound``), ``2 beta'`` at the
   34- and 68-component witness widths and at the 157-component commitment-opening width,
   and the det-arithmetic and Gaussian-heuristic ``lambda_1(ker B_c)`` margins.
2. Samples SMILE's first-challenge difference ``c*`` (the extractor's relaxation factor):
   the verifier draws ``c'`` from the ternary challenge space (``_draw_ternary``), so
   ``c* = c' - c~'`` has coefficients in ``{-2..2}`` over ``d = 128``. Reports the
   distribution of ``||c*||_1``, ``||c*||_2`` and the multiplication operator norm
   ``max_k |c*(zeta_k)|`` over the roots of ``X^128 + 1``.
3. Computes the extracted-opening block norm that would be needed for the c*-scaled
   ``h = rho_w* + c*(rho_tilde* - rho_iota)`` to stay inside the CB-1 hardness region
   ``||h|| <= 2 beta'`` (the priced instance), and compares it with the norms SMILE can
   supply for the extracted commitment-opening block.
4. Toy demonstration A, with exact integer negacyclic arithmetic at ``d = 128``: an honest
   extracted witness gives ``h = 0`` and the recovered coin opening stays inside the
   admissible region; a cheating pad block at the mask scale, multiplied by ``c*``, leaves
   the CB-1 region in every sampled draw.
5. Toy demonstration B, exact integer arithmetic on a 3x4 scalar toy kernel: ``B_c h0 = 0``
   and ``<b_c,h0> != 0``, then ``h = c* h0`` still satisfies ``B_c h = 0`` and
   ``<b_c,h> = c* * <b_c,h0>``; the unscaled vector fits the priced region, the scaled
   target class does not.

WHAT THIS IS NOT
----------------
It is **not** a proof, a break, a lattice computation, an estimator run, a parameter
estimate, a measurement or a security test. There is no lattice and no Gaussian sampler of
the real distribution in it: the pad block in demonstration A is modelled by a rounded
Gaussian at the mask scale, the toy kernel in demonstration B is trivially searchable, and
every norm claim is arithmetic about the numbers the documents quote. A green run means the
document's norm ledger reproduces and that the c* multiplication moves the object out of the
priced region; it does not show that CB-1 is true or false. Nothing printed here may be
quoted as a security result.

Run from the repository root::

    python experiments/confidential_v2/a11_extraction.py

Exit code 0 means every *expected* check behaved as described here.
"""

from __future__ import annotations

import cmath
import math
import random
import sys

# --------------------------------------------------------------------------------------
# 1. Parameters, transcribed with their sources. Every number is either a repo constant or
#    formula arithmetic from one; nothing here is measured from the protocol.
# --------------------------------------------------------------------------------------

Q = 4_294_966_337            # PROTOTYPE_MODULUS (params.py); log2 q = 31.9999997
D = 128                      # RING_DEGREE, X^128 + 1
KAPPA_C = 18                 # B_c rows  (note coin head, design / coin-binding 3.1)
LAMBDA_C = 21                # B_c columns (note opening width, rho_iota)
MASK_STD_FACTOR = 464.0      # setmembership.MASK_STD_FACTOR: per-coefficient mask std / sqrt(W)
WITNESS_ONE = 34             # per-input relation witness width (13 + 21)
WITNESS_TX = 68              # 2-in/2-out relation witness width (2*13 + 2*21)
OPENING_TX = 157             # 2-in/2-out commitment opening width W' (z components)
COIN_ID_FREE = LAMBDA_C - KAPPA_C   # 21 - 18 free R_q coordinates of ker B_c

CSTAR_SAMPLES = 20_000       # challenge-difference draws for the norm distribution
OPNORM_SAMPLES = 400         # draws used for the (more expensive) operator norm
PAD_TRIALS = 12              # negacyclic-multiplication trials in demonstration A

SEED_CSTAR = 20261204
SEED_DEMO_A = 20261205
SEED_DEMO_B = 20261206


def log2(value: float) -> float:
    return math.log2(value) if value > 0 else float("-inf")


def beta_prime(width: int) -> float:
    """beta'(W) = sigma * sqrt(2 W d) with sigma = MASK_STD_FACTOR * sqrt(W).

    setmembership.mask_std / _response_bound. The closed form is exact:
    beta'(W) = 464 * W * sqrt(2d) = 464 * W * 16 = 7424 * W.
    """
    return MASK_STD_FACTOR * math.sqrt(width) * math.sqrt(2.0 * width * D)


def two_beta_prime(width: int) -> float:
    """The extraction norm bound the project prices against ('2*beta'')."""
    return 2.0 * beta_prime(width)


MASK_SIGMA_OPENING = MASK_STD_FACTOR * math.sqrt(OPENING_TX)      # 5,814.0 per coefficient
PAD_BLOCK_NORM = MASK_SIGMA_OPENING * math.sqrt(LAMBDA_C * D)     # one 21-component block

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str) -> None:
    CHECKS.append((name, bool(condition), detail))


# --------------------------------------------------------------------------------------
# 2. The c* multiplier: ternary challenge space, difference in {-2..2}^d.
# --------------------------------------------------------------------------------------

def ternary(rng: random.Random) -> list[int]:
    """One ternary challenge polynomial: 0 w.p. 1/2, +1 w.p. 1/4, -1 w.p. 1/4.

    Same marginal as setmembership._draw_ternary (byte < 128 -> 0, < 192 -> +1, else -1).
    """
    out = []
    for _ in range(D):
        bits = rng.getrandbits(2)
        out.append(0 if bits < 2 else (1 if bits == 2 else -1))
    return out


def challenge_difference(rng: random.Random) -> list[int]:
    """c* = c' - c~' : difference of two ternary first challenges."""
    return [a - b for a, b in zip(ternary(rng), ternary(rng))]


def l1(vec: list[int]) -> int:
    return sum(abs(v) for v in vec)


def l2(vec: list[int]) -> float:
    return math.sqrt(sum(v * v for v in vec))


def fft(values: list[complex]) -> list[complex]:
    """Iterative radix-2 Cooley-Tukey; length must be a power of two."""
    a = list(values)
    n = len(a)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    length = 2
    while length <= n:
        angle = -2.0 * math.pi / length
        step = cmath.exp(1j * angle)
        half = length // 2
        for start in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = a[start + k]
                v = a[start + k + half] * w
                a[start + k] = u + v
                a[start + k + half] = u - v
                w *= step
        length <<= 1
    return a


def operator_norm(c_star: list[int]) -> float:
    """max_k |c*(zeta_k)| over the 128 roots zeta of X^128 + 1 = the multiplication opnorm.

    Multiplication by c* in R_q is diagonal over the slot/eigenvalue basis; over C its
    singular values are |c*(zeta_k)| at the 256-th roots with odd exponent, i.e. the odd
    bins of the 256-point FFT of the coefficient vector zero-padded to 256.
    """
    spectrum = fft([complex(v, 0.0) for v in c_star] + [0j] * D)
    return max(abs(spectrum[k]) for k in range(1, 2 * D, 2))


def quantile(ordered: list[float], fraction: float) -> float:
    if not ordered:
        return float("nan")
    index = min(len(ordered) - 1, max(0, int(fraction * (len(ordered) - 1))))
    return ordered[index]


# --------------------------------------------------------------------------------------
# 3. Exact integer negacyclic arithmetic at d = 128 (no modulus: exact comparisons).
# --------------------------------------------------------------------------------------

def negacyclic_mul(a: list[int], b: list[int]) -> list[int]:
    """(a * b) mod (X^D + 1) over the integers. Exact; no reduction."""
    out = [0] * D
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                if bj:
                    index = i + j
                    if index < D:
                        out[index] += ai * bj
                    else:
                        out[index - D] -= ai * bj
    return out


def vector_norm(components: list[list[int]]) -> float:
    return math.sqrt(sum(value * value for component in components for value in component))


# --------------------------------------------------------------------------------------
# 4. Section 1: the norm ledger.
# --------------------------------------------------------------------------------------

def section_norm_ledger() -> dict:
    print("1. The norm ledger (formula arithmetic from MASK_STD_FACTOR; no reduction)")
    print("-" * 78)
    closed_form_ok = all(
        abs(beta_prime(width) - MASK_STD_FACTOR * width * math.sqrt(2.0 * D)) < 1e-6
        for width in (21, 34, 68, 91, 157, 162)
    )
    check("beta'(W) = 464 * W * 16 (closed form)", closed_form_ok,
          "sigma = 464*sqrt(W); sqrt(2Wd) = 16*sqrt(W); product = 7424*W")

    print(f"   {'W':>4s} {'beta(W)':>12s} {'2*beta(W)':>14s} {'log2 2beta':>11s}"
          f" {'det margin':>11s} {'GH margin':>10s}")
    log_q = log2(Q)
    lambda1_det = log_q * KAPPA_C / LAMBDA_C            # q^(kappa_c/lambda_c)
    gh_constant = 0.5 * math.log2(LAMBDA_C * D / (2.0 * math.pi * math.e))
    lambda1_gh = lambda1_det + gh_constant
    for width in (21, 34, 68, 157, 162):
        print(f"   {width:4d} {beta_prime(width):12,.0f} {two_beta_prime(width):14,.0f}"
              f" {log2(two_beta_prime(width)):11.3f}"
              f" {lambda1_det - log2(two_beta_prime(width)):11.3f}"
              f" {lambda1_gh - log2(two_beta_prime(width)):10.3f}")

    print()
    print(f"   lambda_1(ker B_c): det heuristic q^({KAPPA_C}/{LAMBDA_C}) = 2^{lambda1_det:.3f}")
    print(f"                      Gaussian-heuristic constant sqrt(lambda_c d / 2 pi e)"
          f" = 2^{gh_constant:.3f}")
    print(f"                      GH lambda_1 = 2^{lambda1_gh:.3f}; ker B_c has"
          f" {LAMBDA_C} - {KAPPA_C} = {COIN_ID_FREE} free R_q coordinates")
    print(f"   extraction bound at the commitment opening (W' = {OPENING_TX}):"
          f" 2beta' = 2^{log2(two_beta_prime(OPENING_TX)):.3f}")
    print(f"   expected norm of ONE extracted pad block (lambda_c = {LAMBDA_C} components,"
          f" mask std): 2^{log2(PAD_BLOCK_NORM):.3f}")
    print()
    return {"lambda1_det": lambda1_det, "lambda1_gh": lambda1_gh,
            "gh_constant": gh_constant}


# --------------------------------------------------------------------------------------
# 5. Section 2: the c* distribution.
# --------------------------------------------------------------------------------------

def section_cstar(rng: random.Random) -> dict:
    print("2. The c* multiplier: SMILE first-challenge difference c* = c' - c~'")
    print("-" * 78)
    print(f"   challenge space: ternary^{D} (setmembership._draw_ternary);"
          f" c* in {{-2..2}}^{D}")
    samples = [challenge_difference(rng) for _ in range(CSTAR_SAMPLES)]
    ones = sorted(l1(s) for s in samples)
    twos = sorted(l2(s) for s in samples)
    mean_l1 = sum(ones) / len(ones)

    theoretical_l1 = 0.75 * D     # E|difference| = 2*(1/4) + 2*(1/16)*2 = 3/4
    theoretical_l2 = math.sqrt(D)  # E[(difference)^2] = 1
    check("E ||c*||_1 = (3/4) d (formula)", abs(mean_l1 - theoretical_l1) < 1.5,
          f"mean {mean_l1:.2f} vs 0.75*{D} = {theoretical_l1:.1f}")
    check("E ||c*||_2^2 = d (formula)", abs(sum(v*v for v in twos) / len(twos) - D) < 1.0,
          f"mean ||c*||_2 = {sum(twos)/len(twos):.3f} vs sqrt({D}) = {theoretical_l2:.3f}")

    print(f"   ||c*||_1 : mean {mean_l1:.2f} = 2^{log2(mean_l1):.3f};"
          f" median {quantile(ones, 0.5):.0f} = 2^{log2(quantile(ones, 0.5)):.3f};"
          f" p05 {quantile(ones, 0.05):.0f}; p95 {quantile(ones, 0.95):.0f}")
    print(f"              observed max {ones[-1]:.0f} = 2^{log2(ones[-1]):.3f};"
          f" theoretical max 2*{D} = {2*D} = 2^{log2(2*D):.0f}")
    print(f"   ||c*||_2 : mean {sum(twos)/len(twos):.3f} = 2^{log2(sum(twos)/len(twos)):.3f}"
          f"  (typical multiplier for a random opening-shaped vector)")
    print(f"              operator norm max_k |c*(zeta_k)|: (next line)")

    opnorms = sorted(operator_norm(challenge_difference(rng))
                     for _ in range(OPNORM_SAMPLES))
    op_median = quantile(opnorms, 0.5)
    print(f"              mean {sum(opnorms)/len(opnorms):.2f},"
          f" median {op_median:.2f} = 2^{log2(op_median):.3f},"
          f" p95 {quantile(opnorms, 0.95):.2f}, max {opnorms[-1]:.2f}")

    print()
    print("   The documents quote '||c*||_1 up to 2^8 (~2^5 typical)' (review A2). The")
    print("   sampled worst-case bound 2^8 is right; the 'typical' figure is a matter of")
    print("   which norm is meant: L1 median 2^6.58, operator norm median 2^4.58,")
    print("   L2 2^3.50. The analysis below reports all three so the conclusion does not")
    print("   depend on the choice.")
    print()
    return {"l1_median": quantile(ones, 0.5), "l1_mean": mean_l1,
            "l1_max": 2 * D, "l2_mean": sum(twos) / len(twos),
            "op_median": op_median}


# --------------------------------------------------------------------------------------
# 6. Section 3: needed opening-block bound vs what extraction can supply.
# --------------------------------------------------------------------------------------

def section_needed(stats: dict) -> dict:
    print("3. The extracted-opening block bound the CB-1 region would need")
    print("-" * 78)
    target_68 = two_beta_prime(WITNESS_TX)     # priced CB-1 region, 2-in/2-out
    target_34 = two_beta_prime(WITNESS_ONE)    # priced CB-1 region, one relation
    multipliers = [
        ("worst-case ||c*||_1 = 2^8", float(2 * D)),
        ("median ||c*||_1", stats["l1_median"]),
        ("median operator norm", stats["op_median"]),
        ("typical ||c*||_2", stats["l2_mean"]),
    ]
    print(f"   requirement: ||c* . (rho_tilde* - rho_iota)|| <= 2beta', i.e.")
    print(f"   ||rho_tilde* - rho_iota|| <= 2beta' / multiplier (formula arithmetic)")
    print()
    print(f"   {'multiplier':32s} {'log2':>7s} {'needed (68)':>13s} {'needed (34)':>13s}")
    needed = {}
    for label, multiplier in multipliers:
        bound_68 = target_68 / multiplier
        bound_34 = target_34 / multiplier
        needed[label] = bound_68
        print(f"   {label:32s} {log2(multiplier):7.3f} {log2(bound_68):13.3f}"
              f" {log2(bound_34):13.3f}")
    print()
    print(f"   headline (the review's accounting): ||c*||_1 = 2^8 and 2beta'({WITNESS_TX})"
          f" = 2^{log2(target_68):.3f}")
    print(f"   give a needed opening-block bound of 2^{log2(target_68 / 256):.3f}.")
    print(f"   What extraction can supply for one pad block: expected 2^{log2(PAD_BLOCK_NORM):.3f};")
    print(f"   the whole commitment response is bounded by 2beta'({OPENING_TX})"
          f" = 2^{log2(two_beta_prime(OPENING_TX)):.3f}, and the theorem has no")
    print("   block-wise bound at all.")
    print()
    print(f"   {'multiplier':32s} {'scaled pad':>11s} {'over 2b(68)':>12s}"
          f" {'det margin':>11s} {'GH margin':>10s}")
    scaled_pad = {}
    for label, multiplier in multipliers:
        scaled = log2(PAD_BLOCK_NORM) + log2(multiplier)
        scaled_pad[label] = scaled
        print(f"   {label:32s} {scaled:11.3f}"
              f" {scaled - log2(target_68):12.3f}"
              f" {stats.get('lambda1_det', 0.0) - scaled:11.3f}"
              f" {stats.get('lambda1_gh', 0.0) - scaled:10.3f}")
    print()
    print("   Shortfall of the extraction-supplied block (2^18.20) against the needed")
    print("   bound (supplied and needed are the same quantity up to the multiplier):")
    for label, multiplier in multipliers:
        shortfall = log2(PAD_BLOCK_NORM) - log2(target_68 / multiplier)
        print(f"     {label:32s} {shortfall:6.2f} bits too weak")
    print()
    print(f"   Worst-case total bound implied by the verifier's norm checks (formula):")
    print(f"     ||h|| <= 2beta'({WITNESS_TX}) + ||c*||_1 * 2beta'({OPENING_TX})"
          f" = 2^{log2(target_68 + 256 * two_beta_prime(OPENING_TX)):.3f}")
    print(f"     the paper's M-SIS-branch scale 8*d*beta'({OPENING_TX})"
          f" = 2^{log2(8 * D * beta_prime(OPENING_TX)):.3f}")
    print(f"     -> the only branch with a printed theorem has about"
          f" {(log2(8 * D * beta_prime(OPENING_TX)) - log2(target_68 + 256 * two_beta_prime(OPENING_TX))):.2f}"
          f" bits of headroom at the worst case.")
    print()
    return {"needed": needed, "scaled_pad": scaled_pad}


# --------------------------------------------------------------------------------------
# 7. Section 4: demonstration A, honest vs c*-scaled opening (exact integers, d = 128).
# --------------------------------------------------------------------------------------

def section_demo_a(rng: random.Random) -> dict:
    print("4. Demonstration A: an honest opening stays inside; the c*-scaled object leaves")
    print("-" * 78)
    # A declared-short note opening: 21 components, coefficients uniform in {-2..2}.
    rho_iota = [[rng.randint(-2, 2) for _ in range(D)] for _ in range(LAMBDA_C)]
    rho_iota_norm = vector_norm(rho_iota)
    check("declared-short note opening is inside the priced region (34)",
          rho_iota_norm <= two_beta_prime(WITNESS_ONE),
          f"||rho_iota|| = 2^{log2(rho_iota_norm):.3f} <= 2beta'(34)"
          f" = 2^{log2(two_beta_prime(WITNESS_ONE)):.3f}")

    pad = [[rng.randint(-2, 2) for _ in range(D)] for _ in range(LAMBDA_C)]
    c_star = challenge_difference(rng)

    # Honest extraction shape: the extractor returns rho_w* = c* * (rho_iota - pad).
    rho_w_star = [negacyclic_mul(c_star, [a - b for a, b in zip(ri, pi)])
                  for ri, pi in zip(rho_iota, pad)]
    # Then h = rho_w* + c*(pad - rho_iota) = 0 exactly, and H = rho_w* + c*pad = c* rho_iota.
    h_honest = [[a + b for a, b in zip(left, right)]
                for left, right in zip(
                    rho_w_star,
                    [negacyclic_mul(c_star, [p - r for p, r in zip(pi, ri)])
                     for pi, ri in zip(pad, rho_iota)])]
    h_honest_zero = all(value == 0 for component in h_honest for value in component)
    H = [[a + b for a, b in zip(left, right)]
         for left, right in zip(rho_w_star, [negacyclic_mul(c_star, p) for p in pad])]
    H_is_scaled_opening = H == [negacyclic_mul(c_star, ri) for ri in rho_iota]
    check("honest extracted witness gives h = 0 exactly (formula arithmetic)",
          h_honest_zero, "rho_w* + c*(rho_tilde* - rho_iota) = c*(rho_iota - rho_tilde)"
          " + c*(rho_tilde - rho_iota) = 0")
    check("honest coin opening H/c* = rho_iota exactly",
          H_is_scaled_opening, "H = rho_w* + c* rho_tilde* = c* rho_iota; checked as"
          " coefficient vectors")

    # A cheating pad block at the mask scale, and the c*-scaled difference.
    pad_star = [[round(rng.gauss(0.0, MASK_SIGMA_OPENING)) for _ in range(D)]
                for _ in range(LAMBDA_C)]
    pad_star_norm = vector_norm(pad_star)
    outside = 0
    norms = []
    for _ in range(PAD_TRIALS):
        c_star = challenge_difference(rng)
        difference = [[p - r for p, r in zip(pi, ri)] for pi, ri in zip(pad_star, rho_iota)]
        h = [negacyclic_mul(c_star, component) for component in difference]
        norm = vector_norm(h)
        norms.append(norm)
        if norm > two_beta_prime(WITNESS_TX):
            outside += 1
    norms.sort()
    print(f"   extracted pad block modelled at the mask scale: "
          f"||rho_tilde*|| = 2^{log2(pad_star_norm):.3f}")
    print(f"   {PAD_TRIALS} sampled c*: ||h|| median 2^{log2(quantile(norms, 0.5)):.3f},"
          f" range 2^{log2(norms[0]):.3f}..2^{log2(norms[-1]):.3f};"
          f" out of the CB-1 region in {outside}/{PAD_TRIALS}")
    check("c*-scaled extracted object leaves the CB-1 region",
          outside == PAD_TRIALS,
          f"{outside}/{PAD_TRIALS} draws above 2beta'(68)"
          f" = 2^{log2(two_beta_prime(WITNESS_TX)):.3f}; honest h stays at 0")
    print("   So 'multiplying by c*' is exactly what leaves the admissible region: the")
    print("   honest opening is inside, the c*-scaled pad is not. The toy computes the")
    print("   norm of the product, not a lattice problem.")
    print()
    return {"rho_iota_norm": rho_iota_norm, "pad_star_norm": pad_star_norm,
            "h_median": quantile(norms, 0.5), "outside": outside}


# --------------------------------------------------------------------------------------
# 8. Section 5: demonstration B, the target class is the c*-scaled class.
# --------------------------------------------------------------------------------------

def integer_null_vector(matrix: list[list[int]]) -> list[int]:
    """A nonzero integer kernel vector of a 3x4 integer matrix (signed 3x3 minors)."""
    rows, columns = len(matrix), len(matrix[0])
    assert rows == 3 and columns == 4

    def det3(block: list[list[int]]) -> int:
        return (block[0][0] * (block[1][1] * block[2][2] - block[1][2] * block[2][1])
                - block[0][1] * (block[1][0] * block[2][2] - block[1][2] * block[2][0])
                + block[0][2] * (block[1][0] * block[2][1] - block[1][1] * block[2][0]))

    null = []
    for skip in range(columns):
        block = [[matrix[r][c] for c in range(columns) if c != skip] for r in range(rows)]
        null.append(((-1) ** skip) * det3(block))
    return null


def section_demo_b(rng: random.Random) -> dict:
    print("5. Demonstration B: the CB-1 target class is the c*-scaled class")
    print("-" * 78)
    print("   Toy 3x4 scalar coin-key stand-in (the real B_c is 18x21 over R_q);")
    print("   B_c h0 = 0 and <b_c,h0> != 0 is found by exact cofactor arithmetic.")
    matrix = [[2, 1, 0, 1], [1, 3, 1, 0], [0, 1, 2, 1]]
    b_c = [1, 2, -1, 3]
    h0 = integer_null_vector(matrix)
    null_ok = all(sum(matrix[r][j] * h0[j] for j in range(4)) == 0 for r in range(3))
    delta = sum(b_c[j] * h0[j] for j in range(4))
    check("toy kernel: B_c h0 = 0 and <b_c,h0> = Delta != 0",
          null_ok and delta != 0, f"h0 = {h0}; Delta = {delta}")

    # Scale h0 so its norm equals the extracted pad-block norm (a norm match, not a claim).
    base_norm = math.sqrt(sum(value * value for value in h0))
    scale = round(PAD_BLOCK_NORM / base_norm)
    h0_scaled = [scale * value for value in h0]
    h0_norm = math.sqrt(sum(value * value for value in h0_scaled))
    delta_scaled = sum(b_c[j] * h0_scaled[j] for j in range(4))
    check("scaled toy kernel still in the kernel and functional nonzero",
          all(sum(matrix[r][j] * h0_scaled[j] for j in range(4)) == 0 for r in range(3))
          and delta_scaled != 0,
          f"scale = {scale:,}; ||h0|| = 2^{log2(h0_norm):.3f};"
          f" Delta = {delta_scaled:,}")

    c_star = challenge_difference(rng)
    # h = c* * h0, applied to constant polynomials: each component is h0_j * c*.
    h = [[h0_scaled[j] * c_star[i] for i in range(D)] for j in range(4)]
    kernel_ok = all(
        all(sum(matrix[r][j] * h[j][i] for j in range(4)) == 0 for i in range(D))
        for r in range(3))
    functionals = [sum(b_c[j] * h[j][i] for j in range(4)) for i in range(D)]
    target = [delta_scaled * value for value in c_star]
    functional_ok = functionals == target
    h_norm = vector_norm(h)
    check("c* preserves the kernel equation", kernel_ok,
          "B_c (c* h0) = c* (B_c h0) = 0 as coefficient vectors")
    check("c* multiplies the CB-1 target functional", functional_ok,
          "<b_c, c* h0> = c* <b_c,h0> = c* Delta (coefficient vectors equal)")
    check("the unscaled vector is inside the region, the c*-scaled target is not",
          h0_norm <= two_beta_prime(WITNESS_ONE) and h_norm > two_beta_prime(WITNESS_TX),
          f"||h0|| = 2^{log2(h0_norm):.3f} <= 2beta'(34) = 2^{log2(two_beta_prime(WITNESS_ONE)):.3f};"
          f" ||c* h0|| = 2^{log2(h_norm):.3f} > 2beta'(68) = 2^{log2(two_beta_prime(WITNESS_TX)):.3f}")
    print(f"   ||h0|| = 2^{log2(h0_norm):.3f} (inside the 34-component priced region)")
    print(f"   ||c* h0|| = 2^{log2(h_norm):.3f} (outside the 68-component priced region)")
    print(f"   multiplier here = ||c*||_2 = 2^{log2(h_norm / h0_norm):.3f}; a generic")
    print("   opening-shaped vector sees the operator norm (~2^4.6), i.e. more, not less.")
    print("   This is the whole A11 step in one line: the equation is preserved exactly;")
    print("   the norm is multiplied by c*.")
    print()
    return {"h0_norm": h0_norm, "h_norm": h_norm}


# --------------------------------------------------------------------------------------
# 9. Main.
# --------------------------------------------------------------------------------------

def main() -> int:
    print("Confidential V2 - A11 extraction-norm arithmetic (c*-scaled opening vs CB-1)")
    print("=" * 78)
    print("TOY ARITHMETIC, NOT A PROOF: no lattice, no estimator, no security claim.")
    print("Real constants are transcribed; every norm line below is formula arithmetic or")
    print("exact integer arithmetic at toy scale. See docs/CONFIDENTIAL-V2-A11-ANALYSIS.md.")
    print()

    ledger = section_norm_ledger()
    stats = section_cstar(random.Random(SEED_CSTAR))
    stats.update(ledger)
    needed = section_needed(stats)
    demo_a = section_demo_a(random.Random(SEED_DEMO_A))
    demo_b = section_demo_b(random.Random(SEED_DEMO_B))

    print("6. Checks")
    print("-" * 78)
    for name, ok, detail in CHECKS:
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"          {detail}")
    print()

    print("7. ASSUMPTIONS")
    print("-" * 78)
    for line in (
        "q, d, kappa_c, lambda_c, the widths 34/68/157 and MASK_STD_FACTOR are transcribed "
        "from the repo (params.py, setmembership.py) and the design/coin-binding documents; "
        "they are not re-derived here.",
        "beta'(W) = 464*W*16 and 2beta'(W) = 14,848*W are closed-form formula arithmetic "
        "from setmembership._response_bound; the '2beta'' extraction convention is the "
        "project's (experiments/estimate_sis.py: 'extraction against 2*beta'').",
        "c* is sampled as the difference of two ternary challenges, i.e. the extractor's "
        "first-challenge difference as documented; the real extractor's marginal is not "
        "derived anywhere (SOUNDNESS-PROOFS.md open item 9).",
        "the operator norm is a numeric eigenvalue computation over C for sampled c*; it is "
        "not a bound and not a distributional claim about SMILE's challenge space.",
        "the extracted opening block is modelled at the mask scale; the real extractor's "
        "output distribution is not known and is exactly what A11 would have to supply.",
        "the toy kernel in demonstration B is trivially searchable by design and is a norm "
        "demonstration, not a break or an instance of the real CB-1 problem.",
        "no security, soundness, hardness or parameter estimate is established here.",
    ):
        print(f"   - {line}")
    print()

    print("8. RESULT")
    print("-" * 78)
    print(f"   c* (ternary-difference, d = {D}): ||c*||_1 median"
          f" 2^{log2(stats['l1_median']):.2f}, worst case 2^8; L2 2^{log2(stats['l2_mean']):.2f};"
          f" operator norm median 2^{log2(stats['op_median']):.2f}.")
    print(f"   Need, for the c*-scaled h to sit in the priced CB-1 region"
          f" (2beta'({WITNESS_TX}) = 2^{log2(two_beta_prime(WITNESS_TX)):.2f}),"
          f" an opening-block bound of")
    print(f"     2^{log2(needed['needed']['worst-case ||c*||_1 = 2^8']):.2f}"
          f" (worst case) .. 2^{log2(needed['needed']['median ||c*||_1']):.2f}"
          f" (median ||c*||_1) .. 2^{log2(needed['needed']['typical ||c*||_2']):.2f}"
          f" (typical ||c*||_2).")
    print(f"   Extraction supplies: expected pad block 2^{log2(PAD_BLOCK_NORM):.2f}, whole")
    print(f"   commitment response bound 2^{log2(two_beta_prime(OPENING_TX)):.2f}, no block bound.")
    print(f"   Demonstration A: honest h = 0 and ||rho_iota|| = 2^{log2(demo_a['rho_iota_norm']):.2f}"
          f" inside; c*-scaled h median 2^{log2(demo_a['h_median']):.2f},"
          f" outside in {demo_a['outside']}/{PAD_TRIALS} draws.")
    print(f"   Demonstration B: ||h0|| = 2^{log2(demo_b['h0_norm']):.2f} inside,"
          f" ||c* h0|| = 2^{log2(demo_b['h_norm']):.2f} outside;"
          f" the equations are preserved exactly.")
    print()
    print("   Arithmetic conclusion (not a security statement): the c* multiplication")
    print("   consumes more than the whole det-arithmetic CB-1 margin, so the reduction")
    print("   step that A11 needs does not close at the adopted parameters as written.")
    print()

    failed = [name for name, ok, _ in CHECKS if not ok]
    if failed:
        print(f"RESULT: {len(failed)} expected check(s) FAILED: {', '.join(failed)}")
        return 1
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as stated. Toy arithmetic")
    print("        only; no security, soundness, hardness or measurement claim.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
