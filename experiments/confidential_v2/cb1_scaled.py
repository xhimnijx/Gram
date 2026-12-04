#!/usr/bin/env python3
"""Scaled-down CB-1 experiment (PLAN C-34; D17 prerequisite).

Companion to ``docs/CONFIDENTIAL-V2-A11-ANALYSIS.md`` section 5 and the record in
``docs/CONFIDENTIAL-V2-CB1-EXPERIMENT.md``.  CB-1 (``docs/CONFIDENTIAL-V2-COIN-BINDING.md``
section 4.2) is the assumption that no *short* ``h`` exists with

    B_c * h = 0   and   (<b_c, h>)_0 != 0              (prover path)
    B_c * h = 0   and   <b_c, h> = c* * Delta * e      (extraction path),

where ``B_c`` is 18 x 21 over ``R_q = Z_q[X]/(X^d + 1)`` at the adopted V2 parameters
``d = 128``, ``q = 4,294,966,337`` and the extraction target class sits at the norms
``2^19.95`` (priced CB-1), ``2^24.8`` (typical c*-scaled object) and ``2^29.2`` (worst case).
A break at those parameters is unreachable, so this script runs the *scaled-down* instance
specified in the analysis: reduced ``d`` and ``q``, the same ``kappa_c/lambda_c = 18/21``
row/column ratio, and a modulus ``q == 1 (mod 2d)`` so that ``X^d + 1`` splits completely and
the slot decomposition exists.  It builds ``B_c`` (and the row ``b_c``) from a deterministic
KDF/seed, builds the integer ``18d x 21d`` representation, the kernel lattice
``{h in Z^{21d} : B_c h = 0 mod q}``, reduces it with LLL/BKZ (fpylll) or a pure-Python LLL
fallback, and checks every short vector: ``B_c h = 0 mod q`` and the slot-0 functional
``(<b_c,h>)_0``.  A second reduction is run on the extraction sublattice where every slot
except slot 0 vanishes, i.e. ``<b_c,h> = Delta * e`` (the extraction path with the constant
challenge difference ``c* = 1``; slot labels are symmetric in the scaled ring, so any nonzero
slot-0 functional is the extraction target up to that relabelling).

WHAT IS SCALED, AND HOW
-----------------------
The three target norms are scaled by the ratio of the kernel-lattice determinant roots:
``rho_i(d,q) = 2^(target_bits_i - 27.428571) * q^(18/21)``.  This preserves exactly the
det-heuristic margins quoted in the A11 analysis (``-7.48``, ``-2.63``, ``+1.77`` bits relative
to ``q^(18/21)``).  The bounds are therefore *scaled/illustrative*: they are not V2's security
level, and at small ``d`` the scaled length sits relatively higher above the Gaussian-heuristic
shortest vector than V2's does (the Gaussian constant ``sqrt(21d/2pi e)`` shrinks with ``d``).
The script prints that ratio and a Gaussian-heuristic expected-count for every target so the
reader can see whether a miss is a density fact or a reduction limit.

WHAT THIS IS NOT
----------------
It is **not** a proof, a break, a counterexample at the adopted parameters, a security
estimate, an estimator run or a measurement of V2.  A found vector falsifies the CB-1 analogue
at that scaled point only; a not-found result is evidence-for-a-regime only.  Lattice reduction
at ``d = 128`` is not established here, and LLL/BKZ output norms are upper bounds, not exact
shortest-vector lengths.  Nothing printed here may be quoted as a security result or used to
claim anything about V2; D17's unclaimed-prototype status is unchanged.

USAGE
-----
From the repository root::

    python experiments/confidential_v2/cb1_scaled.py                 # d=2 only if no fpylll
    python experiments/confidential_v2/cb1_scaled.py --d 2 --seeds 3 # pure-Python fallback
    python experiments/confidential_v2/cb1_scaled.py --d 2 4 8       # fpylll where installed

Exit code 0 means every expected check behaved as described.  The deterministic instances are
selected by ``--seed-base`` and ``--seeds``; the modulus defaults to the smallest prime
``q == 1 (mod 2d)`` (``q = 5`` at ``d = 2``, ``q = 17`` at ``d = 4`` and ``d = 8``).
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import math
import platform
import random
import sys
import time

try:  # optional: the pure-Python fallback is the point of the script; fpylll is a bonus
    import fpylll  # type: ignore

    FPYLLL_VERSION: str | None = getattr(fpylll, "__version__", "unknown")
except Exception:  # pragma: no cover - Windows without fpylll is the expected path
    fpylll = None  # type: ignore
    FPYLLL_VERSION = None

# --------------------------------------------------------------------------------------
# 1. Transcribed V2 parameters and the scaled target construction.
# --------------------------------------------------------------------------------------

Q_V2 = 4_294_966_337          # params.py PROTOTYPE_MODULUS; 32 - 2^-25.03
D_V2 = 128                    # params.py RING_DEGREE, X^128 + 1
KAPPA_C = 18                  # B_c rows (coin head)
LAMBDA_C = 21                 # B_c columns (note opening width)
KERNEL_FREE = LAMBDA_C - KAPPA_C   # 3 free R_q coordinates in ker B_c
TARGET_BITS = (19.95, 24.8, 29.2)  # A11 analysis sections 2.2/2.4
LOG2_Q_V2 = math.log2(Q_V2)
LOG2_DET_ROOT_V2 = (KAPPA_C / LAMBDA_C) * LOG2_Q_V2   # log2 q^(18/21) = 27.428571
TARGET_LOG2_MARGINS = tuple(bits - LOG2_DET_ROOT_V2 for bits in TARGET_BITS)

SEED_BASE = 20261204
SEED_COUNT = 3
PURE_MAX_D = 2                # pure-Python LLL is offered for the tiny d=2 instance only
DEFAULT_BKZ_BLOCK = {2: 40, 4: 30, 8: 20}
INPUT_WORDS = 32

PRIME_TEST_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def log2(value: float) -> float:
    """log2 that tolerates 0 (used only for display of empty/trivial targets)."""
    return math.log2(value) if value > 0.0 else float("-inf")


# --------------------------------------------------------------------------------------
# 2. Number theory for the fully split slot ring.
# --------------------------------------------------------------------------------------

def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in PRIME_TEST_BASES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in PRIME_TEST_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime_factors(n: int) -> list[int]:
    out: list[int] = []
    d = 2
    while d * d <= n:
        if n % d == 0:
            out.append(d)
            while n % d == 0:
                n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        out.append(n)
    return out


def primitive_root(q: int) -> int:
    factors = prime_factors(q - 1)
    g = 2
    while True:
        if all(pow(g, (q - 1) // p, q) != 1 for p in factors):
            return g
        g += 1


def smallest_split_prime(d: int) -> int:
    """Smallest prime q with q == 1 (mod 2d), so X^d + 1 splits into d linear factors."""
    q = 2 * d + 1
    while not (is_prime(q) and (q - 1) % (2 * d) == 0):
        q += 2 * d
    return q


def slot_roots(d: int, q: int) -> tuple[list[int], int, int]:
    """The d roots of X^d + 1 in F_q, sorted; slot k is the k-th smallest root.

    Sorted order is a canonical choice: the scaled ring has no public slot labelling, so
    slot 0 is fixed for reproducibility only.  Returns (roots, primitive 2d-th root, generator).
    """
    if q % (2 * d) != 1:
        raise ValueError(f"q={q} is not 1 mod 2d={2 * d}; the slot decomposition needs it")
    if not is_prime(q):
        raise ValueError(f"q={q} is not prime")
    g = primitive_root(q)
    zeta = pow(g, (q - 1) // (2 * d), q)
    if pow(zeta, d, q) != q - 1:
        raise AssertionError("zeta is not a primitive 2d-th root")
    roots = sorted(pow(zeta, 2 * k + 1, q) for k in range(d))
    if len(set(roots)) != d or any(pow(r, d, q) != q - 1 for r in roots):
        raise AssertionError("bad slot roots")
    return roots, zeta, g


# --------------------------------------------------------------------------------------
# 3. Deterministic instance generation (KDF/seed -> B_c and b_c).
# --------------------------------------------------------------------------------------

def derive_mod_q(label: bytes, count: int, q: int) -> list[int]:
    """SHAKE-256 counter-mode stream reduced to Z_q by rejection (deterministic)."""
    limit = ((1 << INPUT_WORDS) // q) * q
    out: list[int] = []
    counter = 0
    while len(out) < count:
        need = count - len(out) + 8
        block = hashlib.shake_256(label + b"|" + str(counter).encode("ascii")).digest(4 * need)
        for pos in range(0, len(block) - 3, 4):
            raw = int.from_bytes(block[pos:pos + 4], "big")
            if raw < limit:
                out.append(raw % q)
                if len(out) == count:
                    break
        counter += 1
    return out


def derive_instance(d: int, q: int, seed: int) -> tuple[list[list[list[int]]], list[list[int]], str]:
    """Deterministic B_c (18 x 21 polys) and b_c (21 polys), plus a short KDF label id."""
    key = (
        f"radix-cb1-scaled-v1|d={d}|q={q}|kappa={KAPPA_C}|lambda={LAMBDA_C}|seed={seed}"
    ).encode("ascii")
    flat = derive_mod_q(key + b"|B_c", KAPPA_C * LAMBDA_C * d, q)
    Bc: list[list[list[int]]] = []
    for r in range(KAPPA_C):
        row: list[list[int]] = []
        for c in range(LAMBDA_C):
            start = (r * LAMBDA_C + c) * d
            row.append(flat[start:start + d])
        Bc.append(row)
    row_flat = derive_mod_q(key + b"|b_c", LAMBDA_C * d, q)
    b_c = [row_flat[c * d:(c + 1) * d] for c in range(LAMBDA_C)]
    return Bc, b_c, hashlib.sha256(key).hexdigest()[:16]


def build_integer_matrix(Bc: list[list[list[int]]], d: int) -> list[list[int]]:
    """The 18d x 21d integer matrix of B_c: row (r,k), column (c,j), negacyclic convolution.

    (B_c h)_{r,k} = sum_c sum_j sign(k-j) (B_c[r,c])_{(k-j) mod d} h_{c,j}, with sign -1 when
    j > k (the wrap of X^d = -1).  Entries are the KDF values in [0, q), never reduced here.
    """
    m, n = KAPPA_C * d, LAMBDA_C * d
    M = [[0] * n for _ in range(m)]
    for r in range(KAPPA_C):
        for c in range(LAMBDA_C):
            poly = Bc[r][c]
            base_c = c * d
            for k in range(d):
                row = M[r * d + k]
                for j in range(d):
                    value = poly[(k - j) % d]
                    row[base_c + j] = value if j <= k else -value
    return M


def slot_functional(b_c: list[list[int]], root: int, d: int, q: int) -> list[int]:
    """Coefficient vector w with w . h = (<b_c,h>)(root) mod q (one linear slot functional)."""
    w = [0] * (LAMBDA_C * d)
    power = 1
    for c in range(LAMBDA_C):
        bc_value = 0
        for coeff in reversed(b_c[c]):
            bc_value = (bc_value * root + coeff) % q
        power = 1
        for ell in range(d):
            w[c * d + ell] = (bc_value * power) % q
            power = (power * root) % q
    return w


# --------------------------------------------------------------------------------------
# 4. Linear algebra over F_q, kernel lattice basis (split coordinates, no HNF needed).
# --------------------------------------------------------------------------------------

def rref_mod_q(rows: list[list[int]], q: int) -> tuple[list[list[int]], list[int]]:
    """Reduced row echelon form over F_q; returns (non-zero rows, pivot columns)."""
    work = [list(row) for row in rows]
    m = len(work)
    n = len(work[0]) if m else 0
    pivots: list[int] = []
    r = 0
    for col in range(n):
        pivot = None
        for i in range(r, m):
            if work[i][col] % q:
                pivot = i
                break
        if pivot is None:
            continue
        work[r], work[pivot] = work[pivot], work[r]
        inv = pow(work[r][col] % q, q - 2, q)
        work[r] = [(x * inv) % q for x in work[r]]
        for i in range(m):
            if i == r:
                continue
            factor = work[i][col] % q
            if factor:
                work[i] = [(a - factor * b) % q for a, b in zip(work[i], work[r])]
        pivots.append(col)
        r += 1
        if r == m:
            break
    return work[:r], pivots


def kernel_basis(
    rref_rows: list[list[int]], pivots: list[int], n: int, q: int
) -> tuple[list[list[int]], list[int]]:
    """A Z-basis of {h in Z^n : M h = 0 mod q} in split coordinates.

    The RREF gives x_P = -R x_F (mod q).  A basis in the coordinate order (pivots, free) is
        q e_i for each pivot coordinate    and    (centered(-R[:,j]), e_j) for each free column.
    It is block triangular, hence independent, and every vector satisfies the congruence.
    """
    rank = len(pivots)
    pivot_set = set(pivots)
    free = [c for c in range(n) if c not in pivot_set]
    basis: list[list[int]] = []
    for i in range(rank):
        vector = [0] * n
        vector[i] = q
        basis.append(vector)
    for j, free_col in enumerate(free):
        vector = [0] * n
        for i in range(rank):
            value = (-rref_rows[i][free_col]) % q
            if value > q // 2:
                value -= q
            vector[i] = value
        vector[rank + j] = 1
        basis.append(vector)
    return basis, free


def expand_split(vector: list[int], pivots: list[int], free: list[int]) -> list[int]:
    """Split-order coordinates (pivots then free) -> the original 21d coordinates."""
    n = len(vector)
    out = [0] * n
    for i, pivot in enumerate(pivots):
        out[pivot] = vector[i]
    base = len(pivots)
    for j, free_col in enumerate(free):
        out[free_col] = vector[base + j]
    return out


def kernel_residual(M: list[list[int]], h: list[int], q: int) -> list[int]:
    """M h mod q, computed exactly (the explicit B_c h = 0 check)."""
    return [sum(row[j] * h[j] for j in range(len(h))) % q for row in M]


def negacyclic_product_slots(
    b_c: list[list[int]], h: list[int], d: int, q: int, roots: list[int]
) -> tuple[list[int], list[int]]:
    """g = <b_c,h> in R_q; returns (g evaluated at every slot, g's coefficients)."""
    g = [0] * d
    for c in range(LAMBDA_C):
        poly = b_c[c]
        hc = h[c * d:(c + 1) * d]
        for i in range(d):
            ai = poly[i] % q
            if not ai:
                continue
            for j in range(d):
                index = i + j
                if index < d:
                    g[index] = (g[index] + ai * hc[j]) % q
                else:
                    g[index - d] = (g[index - d] - ai * hc[j]) % q
    values = []
    for root in roots:
        value = 0
        for coeff in reversed(g):
            value = (value * root + coeff) % q
        values.append(value)
    return values, g


# --------------------------------------------------------------------------------------
# 5. Reduction: pure-Python LLL fallback and the optional fpylll backend.
# --------------------------------------------------------------------------------------

def dot(a: list[int], b: list[int]) -> int:
    return sum(x * y for x, y in zip(a, b))


def norm2(vector: list[int]) -> int:
    return sum(x * x for x in vector)


def _gso(basis: list[list[int]]) -> tuple[list[list[float]], list[float]]:
    """Gram-Schmidt coefficients and squared norms (floating point; LLL-quality only)."""
    n = len(basis)
    mu = [[0.0] * n for _ in range(n)]
    star = [[0.0] * n for _ in range(n)]
    bnorm = [0.0] * n
    for i in range(n):
        star[i] = [float(x) for x in basis[i]]
        for j in range(i):
            if bnorm[j] == 0.0:
                continue
            mu[i][j] = sum(basis[i][k] * star[j][k] for k in range(n)) / bnorm[j]
            coeff = mu[i][j]
            if coeff:
                for k in range(n):
                    star[i][k] -= coeff * star[j][k]
        bnorm[i] = sum(x * x for x in star[i])
    return mu, bnorm


def lll_reduce(
    basis: list[list[int]], delta: float = 0.99, deadline: float | None = None,
    max_swaps: int = 200_000,
) -> tuple[list[list[int]], str, int]:
    """Textbook LLL on integer rows; GSO is recomputed on swaps only, which is enough here."""
    B = [list(row) for row in basis]
    n = len(B)
    mu, bnorm = _gso(B)
    k, swaps = 1, 0
    while k < n:
        if deadline is not None and time.perf_counter() > deadline:
            return B, "timeout", swaps
        for j in range(k - 1, -1, -1):
            mu_kj = mu[k][j]
            if bnorm[j] <= 0.0 or abs(mu_kj) <= 0.5:
                continue
            qq = int(round(mu_kj))
            if not qq:
                continue
            B[k] = [a - qq * b for a, b in zip(B[k], B[j])]
            for i in range(j):
                mu[k][i] -= qq * mu[j][i]
            mu[k][j] -= qq
        if bnorm[k] >= (delta - mu[k][k - 1] ** 2) * bnorm[k - 1]:
            k += 1
        else:
            B[k - 1], B[k] = B[k], B[k - 1]
            mu, bnorm = _gso(B)
            swaps += 1
            if swaps > max_swaps:
                return B, "swap-cap", swaps
            k = max(k - 1, 1)
    return B, "ok", swaps


def reduce_with_fpylll(
    basis: list[list[int]], n: int, block_size: int
) -> tuple[list[list[int]], dict]:
    """LLL then BKZ through fpylll; returns reduced rows and timing/method metadata."""
    from fpylll import BKZ, IntegerMatrix, LLL  # type: ignore

    matrix = IntegerMatrix(n, n)
    for i, row in enumerate(basis):
        for j, value in enumerate(row):
            matrix[i, j] = int(value)
    t0 = time.perf_counter()
    LLL.reduction(matrix)
    lll_s = time.perf_counter() - t0
    bkz_s = 0.0
    bkz_note = "skipped"
    if block_size and block_size >= 2:
        t1 = time.perf_counter()
        try:
            BKZ.reduction(matrix, BKZ.Param(block_size=min(block_size, n), max_loops=2))
            bkz_note = f"BKZ(block={min(block_size, n)},max_loops=2)"
        except Exception as exc:  # pragma: no cover - defensive only
            bkz_note = f"BKZ-failed:{type(exc).__name__}"
        bkz_s = time.perf_counter() - t1
    rows = [[int(matrix[i, j]) for j in range(n)] for i in range(n)]
    return rows, {"lll_s": lll_s, "bkz_s": bkz_s, "bkz": bkz_note}


# --------------------------------------------------------------------------------------
# 6. Short-vector search in a reduced basis (rows, pairs, triples, random sparse combos).
# --------------------------------------------------------------------------------------

def _candidate_pattern(coeffs: list[tuple[int, int]], patterns: list[list[int]], d: int, q: int) -> list[int]:
    out = [0] * d
    for index, coeff in coeffs:
        pattern = patterns[index]
        for slot in range(d):
            out[slot] = (out[slot] + coeff * pattern[slot]) % q
    return out


def search_short_vectors(
    rows: list[list[int]],
    patterns: list[list[int]],
    d: int,
    q: int,
    top_k: int,
    rng: random.Random,
    random_trials: int,
) -> dict:
    """Search the reduced lattice for short vectors, slot-0 functionals and extraction forms.

    Returns the best (smallest Euclidean norm^2) overall vector, the best vector whose slot-0
    functional is nonzero, and the best vector of the form <b_c,h> = Delta * e (only slot 0
    nonzero).  Norms found are upper bounds on the true minima.
    """
    n = len(rows)
    norms2 = [norm2(row) for row in rows]
    order = sorted(range(n), key=lambda i: norms2[i])
    best: dict = {
        "shortest": None,      # (norm2, source, coeffs)
        "slot0": None,         # (norm2, source, coeffs)
        "extraction": None,    # (norm2, source, coeffs)
    }

    def consider(source: str, coeffs: list[tuple[int, int]], n2: int, pattern: list[int]) -> None:
        if n2 <= 0:
            return
        if best["shortest"] is None or n2 < best["shortest"][0]:
            best["shortest"] = (n2, source, coeffs)
        if pattern[0] % q:
            if best["slot0"] is None or n2 < best["slot0"][0]:
                best["slot0"] = (n2, source, coeffs)
            if all(slot_value % q == 0 for slot_value in pattern[1:]):
                if best["extraction"] is None or n2 < best["extraction"][0]:
                    best["extraction"] = (n2, source, coeffs)

    for i in order:
        consider(f"basis row {i}", [(i, 1)], norms2[i], patterns[i])

    k = min(top_k, n)
    top = order[:k]
    gram = [[0] * k for _ in range(k)]
    for a in range(k):
        for b in range(a, k):
            value = dot(rows[top[a]], rows[top[b]])
            gram[a][b] = value
            gram[b][a] = value

    for a in range(k):
        for b in range(a + 1, k):
            for ca in (-2, -1, 1, 2):
                for cb in (-2, -1, 1, 2):
                    n2 = ca * ca * gram[a][a] + cb * cb * gram[b][b] + 2 * ca * cb * gram[a][b]
                    if n2 <= 0:
                        continue
                    coeffs = [(top[a], ca), (top[b], cb)]
                    consider(
                        f"pair({top[a]}{ca:+d},{top[b]}{cb:+d})",
                        coeffs,
                        n2,
                        _candidate_pattern(coeffs, patterns, d, q),
                    )

    triple_count = min(8, k)
    triple_idx = top[:triple_count]
    for choice in itertools.product((-1, 0, 1), repeat=triple_count):
        if not any(choice):
            continue
        n2 = 0
        for a in range(triple_count):
            if not choice[a]:
                continue
            for b in range(triple_count):
                if choice[b]:
                    n2 += choice[a] * choice[b] * gram[a][b]
        if n2 <= 0:
            continue
        coeffs = [(triple_idx[a], choice[a]) for a in range(triple_count) if choice[a]]
        consider(
            "triple(" + ",".join(f"{triple_idx[a]}{choice[a]:+d}" for a in range(triple_count) if choice[a]) + ")",
            coeffs,
            n2,
            _candidate_pattern(coeffs, patterns, d, q),
        )

    for _ in range(random_trials):
        size = rng.choice((1, 1, 2, 2, 3, 3, 4))
        picks = rng.sample(range(k), min(size, k))
        coeffs = [(top[p], rng.choice((-2, -1, 1, 2))) for p in picks]
        n2 = 0
        for a in range(len(coeffs)):
            for b in range(len(coeffs)):
                n2 += coeffs[a][1] * coeffs[b][1] * dot(rows[coeffs[a][0]], rows[coeffs[b][0]])
        if n2 <= 0:
            continue
        consider(
            "random(" + ",".join(f"{idx}{coef:+d}" for idx, coef in coeffs) + ")",
            coeffs,
            n2,
            _candidate_pattern(coeffs, patterns, d, q),
        )
    return best


def materialise(rows: list[list[int]], coeffs: list[tuple[int, int]]) -> list[int]:
    out = [0] * len(rows[0])
    for index, coeff in coeffs:
        row = rows[index]
        for j in range(len(out)):
            out[j] += coeff * row[j]
    return out


# --------------------------------------------------------------------------------------
# 7. Gaussian-heuristic arithmetic for interpretation (heuristic, labelled as such).
# --------------------------------------------------------------------------------------

def log2_gaussian_heuristic(n: int, rank: int, q: int) -> float:
    """log2 of sqrt(n/(2 pi e)) * det^(1/n), det = q^rank (Gaussian heuristic; heuristic)."""
    return 0.5 * math.log2(n / (2.0 * math.pi * math.e)) + rank * math.log2(q) / n


def log2_expected_count(n: int, rank: int, q: int, max_norm2: int) -> float:
    """log2 of the Gaussian-heuristic expected number of lattice vectors in the closed ball."""
    if max_norm2 <= 0:
        return float("-inf")
    log2_r = 0.5 * math.log2(max_norm2)
    log2_ball = 0.5 * n * math.log2(math.pi) + n * log2_r - math.lgamma(n / 2.0 + 1.0) / math.log(2.0)
    return log2_ball - rank * math.log2(q)


def scaled_targets(d: int, q: int) -> list[dict]:
    """The three analysis target norms scaled by q^(18/21), preserving the det margins."""
    log2_det_root = (KAPPA_C / LAMBDA_C) * math.log2(q)
    out = []
    for bits, margin in zip(TARGET_BITS, TARGET_LOG2_MARGINS):
        log2_rho = log2_det_root + margin
        rho = 2.0 ** log2_rho
        max_norm2 = int(math.floor(rho * rho + 1e-9)) if rho > 1.0 else 0
        out.append({
            "class": f"2^{bits:g}",
            "bits": bits,
            "margin": margin,
            "log2_rho": log2_rho,
            "rho": rho,
            "max_norm2": max_norm2,
        })
    return out


# --------------------------------------------------------------------------------------
# 8. One scaled instance.
# --------------------------------------------------------------------------------------

class Report:
    """Small printer that also keeps every RESULT line for the final summary."""

    def __init__(self) -> None:
        self.result_lines: list[str] = []
        self.checks: list[tuple[str, bool, str]] = []

    def line(self, text: str = "") -> None:
        print(text, flush=True)

    def result(self, text: str) -> None:
        self.result_lines.append(text)
        print("RESULT " + text, flush=True)

    def check(self, name: str, condition: bool, detail: str) -> None:
        self.checks.append((name, bool(condition), detail))


def _fmt(value: float, digits: int = 3) -> str:
    if value == float("-inf"):
        return "-inf"
    if value != value:  # NaN
        return "nan"
    return f"{value:.{digits}f}"


def run_instance(
    d: int,
    q: int,
    seed: int,
    backend: str,
    bkz_block: int,
    timeout_s: float,
    top_k: int,
    random_trials: int,
    run_extraction: bool,
    report: Report,
    index: int,
    total: int,
) -> dict:
    start = time.perf_counter()
    n = LAMBDA_C * d
    m = KAPPA_C * d
    Bc, b_c, kdf_id = derive_instance(d, q, seed)
    roots, zeta, generator = slot_roots(d, q)
    report.line("-" * 100)
    report.line(
        f"INSTANCE {index}/{total}  d={d}  q={q}  seed={seed}  backend={backend}"
    )
    report.line(
        f"  slots: q={q} prime, q == 1 (mod {2 * d}); {d} linear slots; "
        f"primitive 2d-th root={zeta}, generator g={generator}; slot 0 root={roots[0]}"
    )
    report.line(f"  KDF: SHAKE-256 counter mode, label id {kdf_id}; B_c is 18 x 21 over R_q")

    M = build_integer_matrix(Bc, d)
    rref_rows, pivots = rref_mod_q(M, q)
    rank = len(pivots)
    det_root_bits = rank * math.log2(q) / n
    gh_bits = log2_gaussian_heuristic(n, rank, q)
    basis, free = kernel_basis(rref_rows, pivots, n, q)

    w0 = slot_functional(b_c, roots[0], d, q)
    _, pivots_aug = rref_mod_q(M + [w0], q)
    functional_nontrivial = len(pivots_aug) > rank
    report.line(
        f"  kernel lattice: n={n}, rank={rank}, det=q^{rank} (log2 det={rank * math.log2(q):.2f}), "
        f"free R_q coords={n - rank}; Gaussian heuristic log2={gh_bits:.2f}"
    )
    report.check("q prime and 1 mod 2d", is_prime(q) and q % (2 * d) == 1, f"q={q}, d={d}")
    report.check("slot roots", len(roots) == d and all(pow(r, d, q) == q - 1 for r in roots), f"{d} roots")
    report.check("rank full for B_c rows", rank == m, f"rank={rank} of {m}")
    report.check("slot-0 functional nonzero on ker", functional_nontrivial, "w0 not in rowspace(B_c)")

    # --- main kernel lattice: reduce, verify, search -----------------------------------
    block = bkz_block if bkz_block else DEFAULT_BKZ_BLOCK.get(d, 20)
    if backend == "fpylll":
        reduced, redinfo = reduce_with_fpylll(basis, n, block)
        method = f"LLL+{redinfo['bkz']}"
        reduction_s = redinfo["lll_s"] + redinfo["bkz_s"]
        timeout_hit = False
    else:
        deadline = start + timeout_s if timeout_s > 0 else None
        t0 = time.perf_counter()
        reduced, status, swaps = lll_reduce(basis, deadline=deadline)
        reduction_s = time.perf_counter() - t0
        method = f"pure-Python LLL(delta=0.99,swaps={swaps})"
        timeout_hit = status == "timeout"
    report.line(
        f"  reduction: method={method} time={reduction_s:.3f}s timeout_hit={timeout_hit} "
        f"budget={timeout_s:.0f}s"
    )

    reduced_full = [expand_split(vector, pivots, free) for vector in reduced]
    residuals = [kernel_residual(M, vector, q) for vector in reduced_full]
    report.check(
        "every reduced kernel vector satisfies B_c h = 0 mod q",
        all(not any(row) for row in residuals),
        f"{len(residuals)} vectors",
    )
    patterns = [negacyclic_product_slots(b_c, vector, d, q, roots)[0] for vector in reduced_full]

    # cross-check one slot functional against the direct product evaluation
    probe = reduced_full[0]
    direct = negacyclic_product_slots(b_c, probe, d, q, roots)[0][0]
    linear = sum(w0[j] * probe[j] for j in range(n)) % q
    report.check("slot functional direct == linear form", direct == linear, f"{direct} == {linear}")

    rng = random.Random(seed * 1_000_003 + d * 1009 + q)
    main_search = search_short_vectors(reduced_full, patterns, d, q, top_k, rng, random_trials)

    witness_main = {}
    for key in ("shortest", "slot0", "extraction"):
        item = main_search[key]
        if item is None:
            witness_main[key] = None
            continue
        n2, source, coeffs = item
        vector = materialise(reduced_full, coeffs)
        slots, _g = negacyclic_product_slots(b_c, vector, d, q, roots)
        residual_ok = not any(kernel_residual(M, vector, q))
        witness_main[key] = {
            "norm2": norm2(vector),
            "norm": math.sqrt(norm2(vector)),
            "source": source,
            "slots": slots,
            "residual_ok": residual_ok,
        }
        report.check(
            f"witness {key} in kernel",
            residual_ok and witness_main[key]["norm2"] == n2 and (key != "slot0" or slots[0] % q),
            f"norm2={n2} source={source}",
        )

    shortest_norm = math.sqrt(main_search["shortest"][0])
    report.line(
        f"  shortest kernel vector found: norm^2={main_search['shortest'][0]} "
        f"(norm={shortest_norm:.3f}) source={main_search['shortest'][1]}"
    )
    report.line(
        f"  note: q*e_i (norm {q}) lies in the kernel and has zero slot functionals; the "
        f"functional-relevant minimum is the slot-0 line below"
    )
    slot0_item = main_search["slot0"]
    if slot0_item is None:
        report.line("  shortest with slot-0 functional != 0: NOT FOUND")
    else:
        report.line(
            f"  shortest with slot-0 functional != 0: norm^2={slot0_item[0]} "
            f"(norm={math.sqrt(slot0_item[0]):.3f}) source={slot0_item[1]} "
            f"slot values={witness_main['slot0']['slots']}"
        )
    extraction_item = main_search["extraction"]
    if extraction_item is None:
        report.line("  chance extraction-form vector (only slot 0 nonzero): NOT FOUND")
    else:
        report.line(
            f"  chance extraction-form vector (only slot 0 nonzero): norm^2={extraction_item[0]} "
            f"(norm={math.sqrt(extraction_item[0]):.3f}) source={extraction_item[1]}"
        )

    # --- extraction sublattice: enforce every non-slot-0 functional = 0 ----------------
    extraction_lattice = None
    if run_extraction and d >= 2:
        extra_rows = [slot_functional(b_c, roots[k], d, q) for k in range(1, d)]
        Me = M + extra_rows
        rref_e, pivots_e = rref_mod_q(Me, q)
        rank_e = len(pivots_e)
        basis_e, free_e = kernel_basis(rref_e, pivots_e, n, q)
        _, pivots_e_aug = rref_mod_q(Me + [w0], q)
        slot0_nontrivial = len(pivots_e_aug) > rank_e
        report.line(
            f"  extraction sublattice (all slots except slot 0 forced to zero): n={n}, rank={rank_e}, "
            f"det=q^{rank_e}; slot-0 functional nonzero on it: {slot0_nontrivial}"
        )
        if backend == "fpylll":
            reduced_e, redinfo_e = reduce_with_fpylll(basis_e, n, block)
            method_e = f"LLL+{redinfo_e['bkz']}"
            time_e = redinfo_e["lll_s"] + redinfo_e["bkz_s"]
            timeout_e = False
        else:
            deadline = time.perf_counter() + timeout_s if timeout_s > 0 else None
            t0 = time.perf_counter()
            reduced_e, status_e, swaps_e = lll_reduce(basis_e, deadline=deadline)
            time_e = time.perf_counter() - t0
            method_e = f"pure-Python LLL(delta=0.99,swaps={swaps_e})"
            timeout_e = status_e == "timeout"
        reduced_e_full = [expand_split(vector, pivots_e, free_e) for vector in reduced_e]
        residual_e = [kernel_residual(Me, vector, q) for vector in reduced_e_full]
        report.check(
            "every extraction-sublattice vector satisfies its equations",
            all(not any(row) for row in residual_e),
            f"{len(residual_e)} vectors",
        )
        patterns_e = [negacyclic_product_slots(b_c, vector, d, q, roots)[0] for vector in reduced_e_full]
        rng_e = random.Random(seed * 7_919 + d * 101 + q)
        search_e = search_short_vectors(reduced_e_full, patterns_e, d, q, top_k, rng_e, random_trials)
        item = search_e["slot0"]
        report.line(
            f"  extraction reduction: method={method_e} time={time_e:.3f}s timeout_hit={timeout_e}"
        )
        if item is None or not slot0_nontrivial:
            report.line("  shortest extraction-form vector with slot-0 functional != 0: NOT FOUND")
            extraction_lattice = None
        else:
            n2, source, coeffs = item
            vector = materialise(reduced_e_full, coeffs)
            slots, _g = negacyclic_product_slots(b_c, vector, d, q, roots)
            residual_ok = not any(kernel_residual(Me, vector, q))
            extraction_lattice = {
                "norm2": n2,
                "norm": math.sqrt(n2),
                "source": source,
                "slots": slots,
                "residual_ok": residual_ok,
                "rank": rank_e,
                "time_s": time_e,
            }
            report.line(
                f"  shortest extraction-form vector with slot-0 functional != 0: "
                f"norm^2={n2} (norm={math.sqrt(n2):.3f}) source={source} slot values={slots}"
            )
            report.check(
                "extraction witness has only slot 0 nonzero",
                residual_ok and slots[0] % q and all(value % q == 0 for value in slots[1:]),
                f"norm2={n2}",
            )

    # --- target classes ----------------------------------------------------------------
    targets = scaled_targets(d, q)
    class_results = []
    report.line("  target classes (scaled: rho = 2^(target bits - 27.428571) * q^(18/21)):")
    for target in targets:
        max_norm2 = target["max_norm2"]
        log2_count = log2_expected_count(n, rank, q, max_norm2)
        ratio_bits = target["log2_rho"] - gh_bits
        prover_found = main_search["slot0"] is not None and main_search["slot0"][0] <= max_norm2
        extraction_found = (
            extraction_lattice is not None and extraction_lattice["norm2"] <= max_norm2
        )
        if max_norm2 == 0:
            reason = "trivial: scaled bound is below the unit norm"
        elif prover_found:
            reason = "found"
        elif log2_count >= 2.0:
            reason = f"reduction/method limited: Gaussian heuristic puts 2^{log2_count:.1f} vectors in the ball"
        else:
            reason = f"density limited: Gaussian heuristic count 2^{log2_count:.1f} << 1"
        report.line(
            f"    class {target['class']}: margin={target['margin']:+.3f} bits, "
            f"scaled rho={target['rho']:.4f} (norm^2<={max_norm2}), "
            f"rho/GH={2.0 ** ratio_bits:.3f} ({ratio_bits:+.2f} bits), "
            f"log2 expected count={_fmt(log2_count, 1)}"
        )
        report.line(
            f"      prover path (slot-0 functional != 0) within bound: "
            f"{'FOUND' if prover_found else 'not found'} [{reason}]"
        )
        if extraction_lattice is not None:
            report.line(
                f"      extraction path (<b_c,h> = Delta*e, only slot 0) within bound: "
                f"{'FOUND' if extraction_found else 'not found'}"
            )
        class_results.append({
            "class": target["class"],
            "rho": target["rho"],
            "max_norm2": max_norm2,
            "log2_count": log2_count,
            "ratio_bits": ratio_bits,
            "prover_found": prover_found,
            "extraction_found": extraction_found,
            "reason": reason,
        })

    elapsed = time.perf_counter() - start
    report.line(f"  instance wall time: {elapsed:.2f}s")
    result = {
        "d": d,
        "q": q,
        "seed": seed,
        "backend": backend,
        "method": method,
        "reduction_s": reduction_s,
        "timeout_hit": timeout_hit,
        "n": n,
        "rank": rank,
        "gh_bits": gh_bits,
        "shortest_norm": shortest_norm,
        "slot0_norm": None if main_search["slot0"] is None else math.sqrt(main_search["slot0"][0]),
        "slot0_source": None if main_search["slot0"] is None else main_search["slot0"][1],
        "extraction_norm": None if extraction_lattice is None else extraction_lattice["norm"],
        "extraction_rank": None if extraction_lattice is None else extraction_lattice["rank"],
        "targets": class_results,
        "wall_s": elapsed,
        "kdf_id": kdf_id,
    }
    return result


# --------------------------------------------------------------------------------------
# 9. Command line and summary.
# --------------------------------------------------------------------------------------

def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scaled-down CB-1 experiment (PLAN C-34); scaled/illustrative, no claim."
    )
    parser.add_argument("--d", type=int, nargs="+", default=[2, 4, 8],
                        help="ring degrees to run (default: 2 4 8; d>2 needs fpylll)")
    parser.add_argument("--seeds", type=int, default=SEED_COUNT,
                        help="number of deterministic seeds (default: 3)")
    parser.add_argument("--seed-base", type=int, default=SEED_BASE,
                        help="first seed; seeds are base..base+count-1 (default: 20261204)")
    parser.add_argument("--q", type=int, nargs="+", default=None,
                        help="explicit modulus (must equal 1 mod 2d for every --d); default smallest")
    parser.add_argument("--backend", choices=("auto", "pure", "fpylll"), default="auto",
                        help="reduction backend (default: fpylll when importable, else pure)")
    parser.add_argument("--bkz-block", type=int, default=0,
                        help="BKZ block size override (defaults: d=2 -> 40, d=4 -> 30, d=8 -> 20)")
    parser.add_argument("--timeout", type=float, default=300.0,
                        help="per-reduction wall-clock budget in seconds for the pure LLL (default 300)")
    parser.add_argument("--top-k", type=int, default=20,
                        help="reduced basis rows used for pair/triple/random combinations (default 20)")
    parser.add_argument("--random-trials", type=int, default=3000,
                        help="random sparse combination trials per lattice (default 3000)")
    parser.add_argument("--no-extraction", action="store_true",
                        help="skip the extraction-sublattice reduction")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    report = Report()

    backend = args.backend
    if backend == "auto":
        backend = "fpylll" if fpylll is not None else "pure"
    if backend == "fpylll" and fpylll is None:
        print("ERROR: --backend fpylll requested, but fpylll is not importable", file=sys.stderr)
        return 2

    report.line("=" * 100)
    report.line("Scaled-down CB-1 experiment (PLAN C-34 / D17 prerequisite)")
    report.line("=" * 100)
    report.line("V2 parameters: d=128, q=4,294,966,337, B_c 18x21 over R_q, target classes 2^19.95/2^24.8/2^29.2")
    report.line(
        "Scaling rule: rho_i(d,q) = 2^(target_bits_i - 27.428571) * q^(18/21), preserving the A11 "
        "det-heuristic margins; scaled/illustrative only, NOT V2's security level."
    )
    report.line(
        f"Environment: python {platform.python_version()} on {platform.system().lower()}; "
        + (f"fpylll {FPYLLL_VERSION}" if fpylll is not None else "fpylll NOT importable (pure-Python LLL fallback)")
    )
    report.line(
        f"Settings: seeds={args.seed_base}..{args.seed_base + args.seeds - 1} "
        f"({args.seeds}), timeout={args.timeout:.0f}s, top_k={args.top_k}, "
        f"random_trials={args.random_trials}"
    )

    instances: list[tuple[int, int, int]] = []
    skipped: list[tuple[int, int]] = []
    for d in args.d:
        if backend == "pure" and d > PURE_MAX_D:
            skipped.append((d, 0))
            continue
        if args.q is not None:
            qs = list(args.q)
        else:
            qs = [smallest_split_prime(d)]
        for q in qs:
            if q % (2 * d) != 1 or not is_prime(q):
                print(f"ERROR: q={q} must be prime and == 1 (mod {2 * d}) for d={d}", file=sys.stderr)
                return 2
            for offset in range(args.seeds):
                instances.append((d, q, args.seed_base + offset))

    for d, _q in skipped:
        report.line(
            f"SKIP d={d}: the pure-Python LLL fallback is offered only up to d={PURE_MAX_D}; "
            f"fpylll is not importable here"
        )
    if not instances:
        report.line("No instances to run (all requested degrees were skipped or invalid).")
        report.line("RESULT skipped_all=yes")
        return 0

    results: list[dict] = []
    for index, (d, q, seed) in enumerate(instances, start=1):
        results.append(
            run_instance(
                d=d,
                q=q,
                seed=seed,
                backend=backend,
                bkz_block=args.bkz_block,
                timeout_s=args.timeout,
                top_k=args.top_k,
                random_trials=args.random_trials,
                run_extraction=not args.no_extraction,
                report=report,
                index=index,
                total=len(instances),
            )
        )

    # --- summary ----------------------------------------------------------------------
    report.line("=" * 100)
    report.line("SUMMARY")
    report.line("=" * 100)
    for result in results:
        report.result(
            "instance "
            f"d={result['d']} q={result['q']} seed={result['seed']} backend={result['backend']} "
            f"dim={result['n']} rank={result['rank']} reduction_s={result['reduction_s']:.3f} "
            f"shortest_kernel_norm={result['shortest_norm']:.3f} "
            f"slot0_norm={_fmt(result['slot0_norm'])} "
            f"extraction_norm={_fmt(result['extraction_norm'])}"
        )
        for target in result["targets"]:
            report.result(
                "target "
                f"d={result['d']} q={result['q']} seed={result['seed']} class={target['class']} "
                f"rho={target['rho']:.4f} max_norm2={target['max_norm2']} "
                f"found={'yes' if target['prover_found'] else 'no'} "
                f"extraction_found={'yes' if target['extraction_found'] else 'no'} "
                f"reason={target['reason'].split(':')[0]}"
            )

    found_by_class: dict[str, list[bool]] = {f"2^{bits:g}": [] for bits in TARGET_BITS}
    for result in results:
        for target in result["targets"]:
            found_by_class[target["class"]].append(target["prover_found"])
    for class_name, flags in found_by_class.items():
        report.result(
            f"overall class={class_name} found_instances={sum(flags)}/{len(flags)}"
        )

    per_d: dict[int, list[dict]] = {}
    for result in results:
        per_d.setdefault(result["d"], []).append(result)
    for d in sorted(per_d):
        rows = per_d[d]
        report.result(
            f"degree d={d}: instances={len(rows)} q={rows[0]['q']} "
            f"slot0_found_at_2^29.2={sum(r['targets'][2]['prover_found'] for r in rows)}/{len(rows)} "
            f"extraction_found_at_2^29.2={sum(r['targets'][2]['extraction_found'] for r in rows)}/{len(rows)}"
        )

    report.line("")
    report.line("RESULT verdict: see docs/CONFIDENTIAL-V2-CB1-EXPERIMENT.md section 5 for the honest")
    report.line("RESULT verdict: interpretation. A found vector falsifies the CB-1 analogue at that scaled")
    report.line("RESULT verdict: point only; a miss is evidence-for-a-regime only. This script runs on a")
    report.line("RESULT verdict: reduced random instance and says nothing about V2's security level; no claim.")
    checks_ok = all(condition for _name, condition, _detail in report.checks)
    passed = sum(1 for _n, ok, _d in report.checks if ok)
    report.line("")
    report.line(f"CHECKS: {passed}/{len(report.checks)} passed")
    if not checks_ok:
        for name, ok, detail in report.checks:
            if not ok:
                report.line(f"  FAILED: {name} ({detail})")
        report.result(f"exit=1 checks={passed}/{len(report.checks)}")
        return 1
    report.result(f"exit=0 checks={passed}/{len(report.checks)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
