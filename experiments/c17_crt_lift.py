"""C-17: does the 32-way quartic-slot decomposition of R_q split Lambda^perp(A)?

R_q = Z_q[X]/(X^128+1), q = 4294966337, splits as a product of 32 quartic fields
K_i = F_{q^4}.  For A in R_q^{4 x 13} the SIS relation A v = 0 is therefore
*slotwise*:  A v = 0  iff  A_i v_i = 0 in K_i for every i.  That is a genuine
decomposition of the mod-q kernel,

    Lambda^perp(A) / q Z^1664  ~=  prod_{i=1..32} ker(A_i),
    dim_Fq ker(A_i) = (13-4)*4 = 36,   total 1152 = 1664 - 512,

and if the Euclidean norm were the product norm, relation "A" would split into 32
independent SIS problems of dimension 52 and determinant q^16 -- each trivial
(the target 2^17.56 is 2^7.7 above the Gaussian heuristic of a dimension-52
lattice of determinant q^16).  The estimator prices the *unsplit* 1664-dimensional
lattice.  This script answers, with numbers, whether the split is real:

  * it solves the 32 per-slot problems exactly (shortest vector of each
    dimension-52 q-ary lattice via fpylll LLL), producing the best per-slot data;
  * it lifts those residues through the CRT (I_4 (x) Vandermonde) back to
    coefficient space and measures the actual Euclidean norm of the resulting
    vector of Lambda^perp(A);
  * it measures the norm of uniformly random elements of the kernel's mod-q
    image, which is what the cheap decomposition actually produces;
  * it computes the volume/counting numbers: how many lattice vectors of
    Lambda^perp(A) satisfy the SIS bound, and what fraction of the mod-q kernel
    that is.

Run in the WSL Sage environment (fpylll lives there), from /mnt/c/Radix:

  wsl -d Ubuntu -e bash -c 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; \
      cd /mnt/c/Radix && /opt/bin/micromamba run -n est python experiments/c17_crt_lift.py'
"""

import math
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fpylll import IntegerMatrix, LLL  # noqa: E402

from radix_core.candidate_b.lattice import ring, subring  # noqa: E402
from radix_core.candidate_b.lattice import setmembership as S  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_testnet import params as TP  # noqa: E402

Q = SMILE.modulus
D = SMILE.ring_degree
TABLE = subring.roots(Q, D)
ZERO = (0, 0, 0, 0)
ONE = (1, 0, 0, 0)


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


# ---------------------------------------------------------------------------
# F_{q^4} arithmetic on quartic residues mod X^4 - r
# ---------------------------------------------------------------------------
def mul4(a, b, r):
    return subring.quartic_multiply(a, b, r, Q)


def sub4(a, b):
    return tuple((x - y) % Q for x, y in zip(a, b))


def add4(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b))


def scale4(a, k):
    return tuple((k * x) % Q for x in a)


def mult_monomial4(residue, j, r):
    """Multiply a quartic residue by X^j modulo X^4 - r."""
    a, b = divmod(j, 4)
    monomial = [0, 0, 0, 0]
    monomial[b] = pow(r, a, Q)
    return mul4(residue, tuple(monomial), r)


def inv4(a, r):
    columns = [mul4(a, e, r) for e in (ONE, (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1))]
    mat = [[columns[j][i] for j in range(4)] for i in range(4)]
    rhs = [1, 0, 0, 0]
    for col in range(4):
        pivot = next(row for row in range(col, 4) if mat[row][col] % Q)
        mat[col], mat[pivot] = mat[pivot], mat[col]
        rhs[col], rhs[pivot] = rhs[pivot], rhs[col]
        factor = pow(mat[col][col], -1, Q)
        mat[col] = [x * factor % Q for x in mat[col]]
        rhs[col] = rhs[col] * factor % Q
        for row in range(4):
            if row != col and mat[row][col] % Q:
                f = mat[row][col]
                mat[row] = [(x - f * y) % Q for x, y in zip(mat[row], mat[col])]
                rhs[row] = (rhs[row] - f * rhs[col]) % Q
    return tuple(rhs)


def rref_with_pivots(mat, r):
    m = [[tuple(x) for x in row] for row in mat]
    rows, cols = len(m), len(m[0])
    pivot_cols = []
    row = 0
    for col in range(cols):
        pivot = next((rr for rr in range(row, rows) if m[rr][col] != ZERO), None)
        if pivot is None:
            continue
        m[row], m[pivot] = m[pivot], m[row]
        inv = inv4(m[row][col], r)
        m[row] = [mul4(x, inv, r) for x in m[row]]
        for other in range(rows):
            if other != row and m[other][col] != ZERO:
                f = m[other][col]
                m[other] = [sub4(x, mul4(f, y, r)) for x, y in zip(m[other], m[row])]
        pivot_cols.append(col)
        row += 1
        if row == rows:
            break
    return m, pivot_cols


def field_kernel(mat, r):
    """A basis of {v in K^13 : mat v = 0} over K = F_q[X]/(X^4 - r)."""
    reduced, pivots = rref_with_pivots(mat, r)
    free = [c for c in range(len(mat[0])) if c not in pivots]
    basis = []
    for f in free:
        v = [ZERO] * len(mat[0])
        v[f] = ONE
        for row, pivot_col in enumerate(pivots):
            v[pivot_col] = sub4(ZERO, reduced[row][f])
        basis.append(v)
    return basis


# ---------------------------------------------------------------------------
# CRT lift / slot map, using the project's own slot decomposition
# ---------------------------------------------------------------------------
def slot_matrices(A):
    """SL[slot][row][column] = quartic residue of A[row][column] in that slot."""
    n_slots = len(TABLE)
    out = [[[None] * len(A[0]) for _ in range(len(A))] for _ in range(n_slots)]
    for r in range(len(A)):
        for c in range(len(A[0])):
            residues = subring.slots(A[r][c], SMILE)
            for s in range(n_slots):
                out[s][r][c] = residues[s]
    return out


def lift(residues):
    """CRT lift of residues[slot][ring coordinate] -> 1664 integer coefficients."""
    out = []
    for c in range(len(residues[0])):
        poly = subring.glue(tuple(residues[s][c] for s in range(len(residues))), SMILE)
        out.extend(poly)
    return out


def centered(vector):
    half = Q // 2
    return [x if x <= half else x - Q for x in vector]


def norm2(vector):
    return sum(x * x for x in centered(vector))


def log2(value):
    return math.log2(value) if value > 0 else float("-inf")


# ---------------------------------------------------------------------------
section("1. The instance and the SIS bound the estimator uses")
# ---------------------------------------------------------------------------
A = TP.parameters().matrix
SL = slot_matrices(A)
n = 4 * D                      # rows of the unrolled SIS matrix: 512
m = 13 * D                     # solution-lattice dimension: 1664
det_L = Q**n
beta_prime = math.sqrt(S._response_bound(SMILE.matrix_cols, SMILE))
beta = 2.0 * beta_prime
print("A shape                        =", (len(A), len(A[0])))
print("unrolled SIS matrix            =", n, "x", m)
print("det(Lambda^perp(A))            = q^512, log2 =", 512 * log2(Q))
print("det^(1/1664)                   = 2^%.3f" % (512 * log2(Q) / m))
print("Gaussian heuristic             = 2^%.3f"
      % (log2(math.sqrt(m / (2 * math.pi * math.e)) * Q ** (n / m))))
print("SIS bound beta = 2*beta'       = 2^%.3f" % log2(beta))

# ---------------------------------------------------------------------------
section("2. Solve all 32 per-slot problems exactly (dimension-52 q-ary lattices)")
# ---------------------------------------------------------------------------
rng = random.Random(20261201)
per_slot_short = []        # one integer 52-vector per slot
per_slot_lift = []         # its CRT lift, 1664 integers
per_slot_kernel = []       # the K-basis of that slot's kernel (9 vectors of K^13)
print("slot  per-slot dim  det   log2(lambda1)   log2(||lift||_2)   A*lift==0")
for s in range(32):
    r = TABLE[s]
    basis = field_kernel(SL[s], r)
    per_slot_kernel.append(basis)
    # basis of the q-ary lattice {x in Z^52 : x mod q in span of the field kernel}.
    # The kernel is 9-dimensional over K = F_{q^4}, i.e. 36-dimensional over F_q:
    # multiply each K-basis vector by 1, X, X^2, X^3 before taking F_q coordinates.
    rows = []
    for vec in basis:
        for j in range(4):
            rows.append([x for c in range(13)
                         for x in mult_monomial4(vec[c], j, r)])
    B = IntegerMatrix(len(rows) + 52, 52)
    for i, row in enumerate(rows):
        for j, value in enumerate(row):
            B[i, j] = int(value)
    for i in range(52):
        B[len(rows) + i, i] = Q
    LLL.reduction(B)
    norms = []
    for i in range(B.nrows):
        norm_sq = sum(int(B[i, j]) ** 2 for j in range(52))
        norms.append(norm_sq)
    candidates = [i for i in range(B.nrows) if norms[i] > 0]
    best = min(candidates, key=lambda i: norms[i])
    x = [int(B[best, j]) % Q for j in range(52)]
    per_slot_short.append(x)
    residues = [[ZERO] * 13 for _ in range(32)]
    for c in range(13):
        residues[s][c] = tuple(x[4 * c : 4 * c + 4])
    v = lift(residues)
    per_slot_lift.append(v)
    # direct check: the unrolled relation A v == 0 mod q
    ok = True
    for rr in range(4):
        row = [0] * D
        for c in range(13):
            prod = ring.mul(A[rr][c], tuple(v[c * D : (c + 1) * D]), SMILE)
            row = [a + b for a, b in zip(row, prod)]
        ok = ok and all(value % Q == 0 for value in row)
    print("%4d  %13d  q^16    %9.3f      %9.3f            %s"
          % (s, 52, log2(math.sqrt(norms[best])), log2(math.sqrt(norm2(v))), ok))
    assert ok, "the per-slot lift is not in Lambda^perp(A)"

lambda1_per_slot = [math.sqrt(sum((c if c <= Q // 2 else c - Q) ** 2 for c in x))
                    for x in per_slot_short]
print()
print("per-slot shortest norms: log2 min/mean/max = %.3f / %.3f / %.3f"
      % (log2(min(lambda1_per_slot)),
         log2(sum(lambda1_per_slot) / 32),
         log2(max(lambda1_per_slot))))
# Minkowski prediction for a dimension-52 lattice of determinant q^16:
minkowski = math.sqrt(52 / (2 * math.pi * math.e)) * Q ** (16 / 52)
print("Minkowski prediction for the dimension-52 slot lattice = 2^%.3f" % log2(minkowski))

# ---------------------------------------------------------------------------
section("3. The lift is random mod q: measure the assembled norms")
# ---------------------------------------------------------------------------
single_norms = [math.sqrt(norm2(v)) for v in per_slot_lift]
print("log2 ||lift of ONE slot's shortest vector||: min/mean/max = %.3f / %.3f / %.3f"
      % (log2(min(single_norms)), log2(sum(single_norms) / 32), log2(max(single_norms))))

# All 32 per-slot solutions used simultaneously: one lattice vector of L(A).
all_residues = [[tuple(per_slot_short[s][4 * c : 4 * c + 4]) for c in range(13)]
                for s in range(32)]
v_all = lift(all_residues)
print("log2 ||lift of ALL 32 slots' shortest vectors|| = 2^%.3f" % log2(math.sqrt(norm2(v_all))))
assert all(value == 0 for value in
           [(sum(ring.mul(A[rr][c], tuple(v_all[c * D:(c + 1) * D]), SMILE)[jj]
                 for c in range(13))) % Q for rr in range(4) for jj in range(D)])

# Random small integer combinations of the 32 slot lifts: does cancellation help?
best_combo = None
trials = 400
for _ in range(trials):
    coeffs = [rng.choice((-2, -1, 1, 2)) for _ in range(32)]
    v = [0] * (13 * D)
    for s in range(32):
        c = coeffs[s]
        for j in range(13 * D):
            v[j] += c * per_slot_lift[s][j]
    v = [value % Q for value in v]
    length = math.sqrt(norm2(v))
    if best_combo is None or length < best_combo:
        best_combo = length
print("min norm over %d random +-1/+-2 combinations of the 32 slot lifts = 2^%.3f"
      % (trials, log2(best_combo)))

# Uniformly random kernel element (uniform in Lambda^perp(A)/qZ^1664), lifted.
sample_norms = []
for _ in range(120):
    residues = [[ZERO] * 13 for _ in range(32)]
    for s in range(32):
        r = TABLE[s]
        basis = per_slot_kernel[s]
        # uniform element of the kernel over K: sum_i k_i * basis_i with k_i in K,
        # i.e. 9 basis vectors x 4 F_q coefficients each = 36 F_q dimensions.
        v = [ZERO] * 13
        for t in range(9):
            b = basis[t]
            for j in range(4):
                coeff = rng.randrange(Q)
                if coeff:
                    for c in range(13):
                        v[c] = add4(v[c], scale4(mult_monomial4(b[c], j, r), coeff))
        for c in range(13):
            residues[s][c] = v[c]
    v = lift(residues)
    sample_norms.append(math.sqrt(norm2(v)))
print("uniform random kernel element: log2 norm min/mean/max = %.3f / %.3f / %.3f"
      % (log2(min(sample_norms)), log2(sum(sample_norms) / len(sample_norms)),
         log2(max(sample_norms))))
predicted = Q * math.sqrt(13 * D / 12.0)
print("prediction for a uniform residue vector in [0,q)^1664 = 2^%.3f" % log2(predicted))

# A single slot's residue multiplier: can the attacker choose residues to shrink
# the lift?  Scale one slot's basis vector by many multipliers and keep the best.
r0 = TABLE[0]
b0 = per_slot_kernel[0][0]
best_single = None
for _ in range(100):
    coeff = rng.randrange(1, Q)
    residues = [[ZERO] * 13 for _ in range(32)]
    for c in range(13):
        residues[0][c] = scale4(b0[c], coeff)
    v = lift(residues)
    length = math.sqrt(norm2(v))
    best_single = length if best_single is None else min(best_single, length)
print("best lift found over 100 random multipliers of one slot vector = 2^%.3f"
      % log2(best_single))

# ---------------------------------------------------------------------------
section("4. Counting: how often does a kernel element land inside the SIS bound?")
# ---------------------------------------------------------------------------
# Number of lattice vectors of Lambda^perp(A) with Euclidean norm <= beta is
# ~ Vol(ball_m(beta)) / det(L) = pi^(m/2) beta^m / (Gamma(m/2+1) q^n).
log2_vol = (m / 2) * math.log2(math.pi) + m * math.log2(beta) \
    - math.lgamma(m / 2 + 1) / math.log(2)
log2_expected_vectors = log2_vol - 512 * log2(Q)
log2_kernel_size = 1152 * log2(Q)
print("log2 #lattice vectors with ||v|| <= beta (volume heuristic) = %.1f"
      % log2_expected_vectors)
print("log2 |Lambda^perp(A)/qZ^1664| = 1152*log2(q) = %.1f"
      % log2_kernel_size)
print("log2 probability that a uniform kernel element lies in the ball = %.1f"
      % (log2_expected_vectors - log2_kernel_size))
print("i.e. about 2^%.0f uniform slot-decomposition outputs are needed to hit beta once"
      % (log2_kernel_size - log2_expected_vectors))

section("5. What the decomposition would be worth if the metric decomposed")
# Hypothetical: 32 independent dimension-52 q-ary SIS instances, det q^16, bound
# beta.  In each slot beta / det^(1/52) = 2^(17.56 - 9.85) = 2^7.71, far above the
# Gaussian heuristic, so LLL (not BKZ) returns a vector immediately.
print("per-slot lattice: dimension 52, determinant q^16, det^(1/52) = 2^%.3f"
      % (16 * log2(Q) / 52))
gh_slot = math.sqrt(52 / (2 * math.pi * math.e)) * Q ** (16 / 52)
print("per-slot Gaussian heuristic = 2^%.3f" % log2(gh_slot))
print("target/det^(1/52) = 2^%.3f ; target/GH = 2^%.3f"
      % (log2(beta) - 16 * log2(Q) / 52, log2(beta) - log2(gh_slot)))
print("=> if the norm decomposed, relation A would be broken by dimension-52 LLL")
print("   in 32 independent runs; estimated cost well under 2^40.")
print()
print("Measured instead: every decomposition output has norm 2^%.1f,"
      % log2(min(sample_norms)))
print("which is 2^%.1f times the admissible bound 2^%.2f."
      % (log2(min(sample_norms)) - log2(beta), log2(beta)))
print("The CRT map is I_4 (x) Vandermonde at the 32 roots of Y^32 + 1; it is not")
print("an isometry, and the lattice Lambda^perp(A) is a non-split extension of the")
print("product code by qZ^1664.  The 32 small problems do not compose.")
print()
print("OK")
