"""C-17: the automorphisms that preserve the actual M-SIS lattice L(A) = Lambda^perp(A).

A is the 4 x 13 matrix over R_q = Z_q[X]/(X^128+1) that relation "A" of
docs/ESTIMATOR.md is built from: k = 4 rows, ell = 13 columns, solution lattice
of dimension 13*128 = 1664 and determinant q^(4*128) = q^512.

The ring has two families of structural isometries of the coefficient space:

  rotations   T_j : v |-> X^j * v  (componentwise), j in Z/256
              <T> = Z/256 (T^128 = -I).  These preserve L(A) for EVERY A, since
              A (X v) = X (A v).

  Galois      sigma_k : X |-> X^k, k odd in (Z/256)^*, order 128.
              These are signed permutations, but they map L(A) to L(sigma_k A):
              they preserve L(A) only if sigma_k(A) has the same R_q-rowspace
              as A, which for the actual (uniform random) A happens only for
              k = 1 -- computed here, not assumed.

This script tests rowspace equality exactly (rowspace(A) = rowspace(B) iff
Lambda^perp(A) = Lambda^perp(B) over R_q, and R_q is a product of 32 fields so
this is checked slot by slot with exact F_{q^4} arithmetic).  It also runs
sensitivity checks (an A with constant entries IS Galois invariant, which is how
we know the test can see invariance when it exists) and negative checks for
other natural isometries (coordinate permutations, per-coordinate unit
multipliers).

Pure Python.  Run from the repository root:

  python experiments/c17_lattice_automorphisms.py
"""

import hashlib
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from radix_core.candidate_b.lattice import ring, subring  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_testnet import params as TP  # noqa: E402

Q = SMILE.modulus
D = SMILE.ring_degree
TABLE = subring.roots(Q, D)              # r_i, the 32 roots of Y^32 = -1
ZERO = (0, 0, 0, 0)
ONE = (1, 0, 0, 0)


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def pin_matrix(A):
    h = hashlib.sha256()
    for row in A:
        for poly in row:
            for c in poly:
                h.update(int(c).to_bytes(4, "little"))
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Signed permutations on the 128 coefficient positions
# ---------------------------------------------------------------------------
def sigma_perm(k):
    """X -> X^k for odd k, as (perm, sign) with out[perm[i]] = sign[i]*in[i]."""
    assert k % 2 == 1
    perm = [0] * D
    sign = [1] * D
    for m in range(D):
        e = m * k
        perm[m] = e % D
        sign[m] = -1 if (e // D) % 2 else 1
    return tuple(perm), tuple(sign)


def rotate_perm(j):
    """v |-> X^j v, as (perm, sign): out[(i+j)%128] += sign*in[i]."""
    perm = [0] * D
    sign = [1] * D
    for i in range(D):
        e = i + j
        perm[i] = e % D
        sign[i] = -1 if (e // D) % 2 else 1
    return tuple(perm), tuple(sign)


def compose(g, f):
    """g after f."""
    pg, sg = g
    pf, sf = f
    perm = [pg[pf[i]] for i in range(D)]
    sign = [sg[pf[i]] * sf[i] for i in range(D)]
    return tuple(perm), tuple(sign)


def apply_signed_perm(g, poly):
    perm, sign = g
    out = [0] * D
    for i in range(D):
        out[perm[i]] = sign[i] * poly[i]
    return tuple(value % Q for value in out)


def sigma(k, poly):
    return apply_signed_perm(sigma_perm(k), poly)


# ---------------------------------------------------------------------------
# Exact F_{q^4} arithmetic on quartic residues modulo X^4 - r
# ---------------------------------------------------------------------------
def add4(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b))


def sub4(a, b):
    return tuple((x - y) % Q for x, y in zip(a, b))


def mul4(a, b, r):
    return subring.quartic_multiply(a, b, r, Q)


def inv4(a, r):
    """Inverse of a nonzero residue in F_q[X]/(X^4 - r), by solving a 4x4 system."""
    # matrix of multiplication by a, columns = a * X^j
    columns = []
    basis = (ONE, (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1))
    for e in basis:
        columns.append(mul4(a, e, r))
    mat = [[columns[j][i] for j in range(4)] for i in range(4)]  # rows i
    rhs = [1, 0, 0, 0]
    for col in range(4):
        pivot = next((row for row in range(col, 4) if mat[row][col] % Q), None)
        assert pivot is not None, "singular residue in a field: impossible"
        mat[col], mat[pivot] = mat[pivot], mat[col]
        rhs[col], rhs[pivot] = rhs[pivot], rhs[col]
        inv = pow(mat[col][col], -1, Q)
        mat[col] = [value * inv % Q for value in mat[col]]
        rhs[col] = rhs[col] * inv % Q
        for row in range(4):
            if row != col and mat[row][col] % Q:
                factor = mat[row][col]
                mat[row] = [(x - factor * y) % Q for x, y in zip(mat[row], mat[col])]
                rhs[row] = (rhs[row] - factor * rhs[col]) % Q
    return tuple(rhs)


def rref4(mat, r):
    """Canonical reduced row echelon form of a matrix over F_q[X]/(X^4 - r)."""
    m = [[tuple(x) for x in row] for row in mat]
    rows = len(m)
    cols = len(m[0])
    row = 0
    for col in range(cols):
        pivot = None
        for candidate in range(row, rows):
            if m[candidate][col] != ZERO:
                pivot = candidate
                break
        if pivot is None:
            continue
        m[row], m[pivot] = m[pivot], m[row]
        inverse = inv4(m[row][col], r)
        m[row] = [mul4(x, inverse, r) for x in m[row]]
        for other in range(rows):
            if other != row and m[other][col] != ZERO:
                factor = m[other][col]
                m[other] = [sub4(x, mul4(factor, y, r)) for x, y in zip(m[other], m[row])]
        row += 1
        if row == rows:
            break
    return tuple(tuple(x) for x in m)


# ---------------------------------------------------------------------------
# The lattice test
# ---------------------------------------------------------------------------
def slots_of_matrix(A):
    return tuple(
        tuple(subring.slots(A[r][c], SMILE) for c in range(len(A[0])))
        for r in range(len(A))
    )


def rowspaces_equal_slots(SL, SL2):
    """Exact rowspace comparison, one field per CRT slot."""
    for slot in range(32):
        r = TABLE[slot]
        left = [[SL[rr][cc][slot] for cc in range(len(SL[0]))] for rr in range(len(SL))]
        right = [[SL2[rr][cc][slot] for cc in range(len(SL2[0]))] for rr in range(len(SL2))]
        if rref4(left, r) != rref4(right, r):
            return False
    return True


def sigma_matrix(k, A):
    return tuple(tuple(sigma(k, A[r][c]) for c in range(len(A[0]))) for r in range(len(A)))


def rowspace_rank(A):
    """Rank over R_q, computed slotwise: max rank over the 32 fields."""
    SL = slots_of_matrix(A)
    best = 0
    for slot in range(32):
        r = TABLE[slot]
        mat = [[SL[rr][cc][slot] for cc in range(len(SL[0]))] for rr in range(len(SL))]
        reduced = rref4(mat, r)
        rank = sum(1 for row in reduced if row != tuple(ZERO for _ in row))
        best = max(best, rank)
    return best, SL


def per_slot_ranks(SL):
    out = []
    for slot in range(32):
        r = TABLE[slot]
        mat = [[SL[rr][cc][slot] for cc in range(len(SL[0]))] for rr in range(len(SL))]
        reduced = rref4(mat, r)
        out.append(sum(1 for row in reduced if row != tuple(ZERO for _ in row)))
    return out


def mult_monomial(residue, j, r):
    """Multiply a slot residue by X^j modulo X^4 - r."""
    a, b = divmod(j, 4)
    monomial = [0, 0, 0, 0]
    monomial[b] = pow(r, a, Q)
    return mul4(residue, tuple(monomial), r)


def permute_columns(SL, perm):
    return tuple(tuple(SL[r][perm[c]] for c in range(len(SL[0]))) for r in range(len(SL)))


def scale_columns(SL, powers):
    """Apply diag(X^powers[c]) to the solution coordinates, in slot coordinates."""
    out = []
    for r in range(len(SL)):
        row = []
        for c in range(len(SL[0])):
            row.append(tuple(mult_monomial(SL[r][c][slot], powers[c], TABLE[slot])
                             for slot in range(32)))
        out.append(tuple(row))
    return tuple(out)


# ---------------------------------------------------------------------------
section("1. The actual matrix A (relation A of the estimator: 4 x 13 over R_q)")
# ---------------------------------------------------------------------------
params = TP.parameters()
A = params.matrix
assert len(A) == 4 and len(A[0]) == 13
print("A shape                    =", (len(A), len(A[0])))
print("sha256(A coefficients)     =", pin_matrix(A))
print("A[0][0] first coefficients =", A[0][0][:4])
rank, SL = rowspace_rank(A)
slot_ranks = per_slot_ranks(SL)
print("rank over R_q              =", rank)
print("per-slot ranks             =", sorted(set(slot_ranks)), "(32 slots)")
assert rank == 4 and all(rk == 4 for rk in slot_ranks)

# ---------------------------------------------------------------------------
section("2. Rotations T_j: universal automorphisms of every L(A)")
# ---------------------------------------------------------------------------
# X-multiplication: T^128 = -I, and <T> has order 256.
for j in range(1, 256):
    perm, sign = rotate_perm(j)
    assert sorted(perm) == list(range(D))
    if j == 128:
        assert list(perm) == list(range(D)) and all(s == -1 for s in sign), "T^128 != -I"
print("T^128 = -I                 = True")
print("order of <T>               =", 256)

def monomial(j):
    """The coefficient vector of X^j in R_q (X^128 = -1)."""
    out = [0] * D
    out[j % D] = (-1) ** (j // D) % Q
    return tuple(out)


# T_j preserves L(A) because rowspace(A * diag(X^j)) = rowspace(A): test exactly.
for j in (1, 2, 37, 128, 200, 255):
    rotated = tuple(tuple(ring.mul(A[r][c], monomial(j), SMILE) for c in range(13))
                    for r in range(4))
    # rowspace comparison through slots, reusing SL where possible would be faster;
    # here we only check a handful of j with the full test.
    S2 = slots_of_matrix(rotated)
    assert rowspaces_equal_slots(SL, S2), f"rotation {j} does not preserve L(A)"
print("T_j preserves L(A) for j in {1,2,37,128,200,255} = True")
print("=> <T> = Z/256 is an isometry subgroup of Aut(L(A)) for EVERY A")

# The group generated by rotations and Galois maps: H = <T> |x| G?  Verify order.
generators = [rotate_perm(1), sigma_perm(3), sigma_perm(255)]
seen = {rotate_perm(0)}
frontier = [rotate_perm(0)]
while frontier:
    g = frontier.pop()
    for h in generators:
        gh = compose(h, g)
        if gh not in seen:
            seen.add(gh)
            frontier.append(gh)
print("|<T, sigma_3, sigma_255>|   =", len(seen), "= 2^15 =", 2**15)
assert len(seen) == 2**15
# Conjugation law: sigma_k T_j sigma_k^{-1} = T_(j*k).
for k in (3, 255, 65):
    def inverse(g):
        perm, sign = g
        iperm = [0] * D
        isign = [0] * D
        for i, p in enumerate(perm):
            iperm[p] = i
            isign[p] = sign[i]
        return tuple(iperm), tuple(isign)
    lhs = compose(compose(sigma_perm(k), rotate_perm(1)), inverse(sigma_perm(k)))
    rhs = rotate_perm(k % 256)
    assert lhs == rhs, "conjugation law failed"
print("sigma_k T_j sigma_k^{-1} = T_(j*k) for k in {3,255,65} = True")

# ---------------------------------------------------------------------------
section("3. Galois stabiliser of the actual A: which sigma_k preserve L(A)?")
# ---------------------------------------------------------------------------
stabiliser = []
for k in range(1, 256, 2):
    B = sigma_matrix(k, A)
    SB = slots_of_matrix(B)
    if rowspaces_equal_slots(SL, SB):
        stabiliser.append(k)
print("odd k tested               =", len(range(1, 256, 2)))
print("k with L(sigma_k(A)) = L(A) =", stabiliser)
assert stabiliser == [1], "a nontrivial Galois map preserves the actual A!"

elementwise = [k for k in range(1, 256, 2) if sigma_matrix(k, A) == A]
print("k with sigma_k(A) == A      =", elementwise)
assert elementwise == [1]

# ---------------------------------------------------------------------------
section("4. Random matrices: generic stabiliser is trivial (3 independent draws)")
# ---------------------------------------------------------------------------
for seed in (11, 2026, 777):
    rng = random.Random(seed)
    Ar = tuple(tuple(ring.sample_uniform(rng, SMILE) for _ in range(13)) for _ in range(4))
    SLr = slots_of_matrix(Ar)
    stable = [k for k in range(1, 256, 2)
              if rowspaces_equal_slots(SLr, slots_of_matrix(sigma_matrix(k, Ar)))]
    print(f"seed {seed:5d}: stabiliser =", stable)
    assert stable == [1]

# ---------------------------------------------------------------------------
section("5. Sensitivity: the test detects invariance when it exists")
# ---------------------------------------------------------------------------
# Constant entries are fixed by every sigma_k, so every sigma_k preserves L(A).
rng = random.Random(5)
A_const = tuple(tuple(ring.constant(rng.randrange(1, Q), SMILE) for _ in range(13))
                for _ in range(4))
SLc = slots_of_matrix(A_const)
stable = [k for k in range(1, 256, 2)
          if rowspaces_equal_slots(SLc, slots_of_matrix(sigma_matrix(k, A_const)))]
print("constant-entry A: stabiliser =", stable, " (all 128, as predicted)")
assert len(stable) == 128
print("=> the rowspace test is not vacuously false")

# ---------------------------------------------------------------------------
section("6. Negative checks: other natural isometries do not preserve L(A)")
# ---------------------------------------------------------------------------
# (a) coordinate permutations: only the identity should preserve it.
nontrivial_perms = 0
for i in range(13):
    for j in range(i + 1, 13):
        perm = list(range(13))
        perm[i], perm[j] = perm[j], perm[i]
        if rowspaces_equal_slots(SL, permute_columns(SL, perm)):
            nontrivial_perms += 1
print("nontrivial coordinate transpositions preserving L(A) =", nontrivial_perms, "/ 78")
assert nontrivial_perms == 0

# (b) diagonal unit multipliers X^(j_c) on the 13 solution coordinates: only the
#     all-equal choice can be an isometry of the module lattice.
rng = random.Random(9)
preserving = 0
tested = 0
for _ in range(20):
    powers = [rng.randrange(256) for _ in range(13)]
    if len(set(powers)) == 1:
        continue
    tested += 1
    if rowspaces_equal_slots(SL, scale_columns(SL, powers)):
        preserving += 1
print(f"mixed diagonal units preserving L(A) = {preserving} / {tested} tested")
assert preserving == 0
# all-equal powers are the rotations already known to preserve it
assert rowspaces_equal_slots(SL, scale_columns(SL, [7] * 13))

# ---------------------------------------------------------------------------
section("7. Summary of the computed automorphism facts")
# ---------------------------------------------------------------------------
print("Aut(L(A)) contains <T> = Z/256 (rotations, every A).")
print("Aut(L(A)) contains no nontrivial Galois map for the actual A")
print("  (all 128 odd k tested exactly; stabiliser = {1}).")
print("<T, G> has order 2^15, but only the <T> part fixes L(A).")
print("Non-module natural isometries (coordinate permutations, mixed units)")
print("  do not preserve L(A) either.")
print()
print("OK")
