"""C-17 (structural cryptanalysis): computed ring facts for R_q = Z_q[X]/(X^128+1).

Every number printed here is computed by this script. Nothing is quoted from a
paper or from memory. The facts are the input to docs/C-17-STRUCTURAL.md.

Run under the WSL Sage environment documented in docs/ESTIMATOR.md:

  wsl -d Ubuntu -e bash -c 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; \
      cd /mnt/c/Radix && /opt/bin/micromamba run -n est python experiments/c17_ring_facts.py'

Exit status 0 with "OK" on the last line means every assertion passed.
"""

from sage.all import (
    GF,
    PolynomialRing,
    ZZ,
    euler_phi,
    factor,
    factorial,
    is_prime,
    log,
    matrix,
    prod,
)

q = 4294966337          # radix_core.candidate_b.lattice.params.SMILE.modulus
q_split = 4294962689    # SMILE_SPLIT, the old q = 1 mod 256 prototype modulus
d = 128                 # ring degree


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


# ---------------------------------------------------------------------------
section("1. The modulus: primality, 2-adic shape, multiplicative orders")
# ---------------------------------------------------------------------------
print("q                        =", q)
print("is_prime(q)              =", is_prime(q))
print("factor(q - 1)            =", factor(q - 1))
print("v2(q - 1)                =", ZZ(q - 1).valuation(2))
print("q mod 256                =", q % 256)
print("q mod 128                =", q % 128)
orders = {}
for k in range(1, 9):
    m = 2**k
    a = q % m
    x = a % m
    e = 1
    while x != 1 % m:
        x = (x * a) % m
        e += 1
        assert e <= m, "order computation failed"
    orders[m] = e
print("ord_{2^k}(q), k=1..8     =", orders)
assert is_prime(q), "modulus is not prime"
assert orders[256] == 4, "ord_256(q) is not 4"
assert orders[128] == 2, "ord_128(q) is not 2"
assert orders[64] == 1, "ord_64(q) is not 1"

# The contrast modulus, kept in the tree as the NTT reference path.
print()
print("contrast q_split         =", q_split)
print("is_prime(q_split)        =", is_prime(q_split))
print("factor(q_split - 1)      =", factor(q_split - 1))
print("q_split mod 256          =", q_split % 256)
print("ord_256(q_split)         =", int(ZZ(q_split).mod(256).multiplicative_order()))
assert is_prime(q_split)
assert int(ZZ(q_split).mod(256).multiplicative_order()) == 1

# ---------------------------------------------------------------------------
section("2. Factorisation of X^128 + 1 over F_q")
# ---------------------------------------------------------------------------
Fq = GF(q)
R = PolynomialRing(Fq, "X")
X = R.gen()
f = X**d + 1
fac = f.factor()
degrees = [int(p.degree()) for p, _ in fac]
print("number of irreducible factors =", len(fac))
print("factor degrees                =", sorted(set(degrees)))
print("multiplicities                =", sorted(set(int(e) for _, e in fac)))
assert len(fac) == 32, "expected 32 quartic factors"
assert all(p.degree() == 4 and e == 1 for p, e in fac), "factors are not 32 distinct quartics"

# Explicit form: X^128 + 1 = prod_i (X^4 - r_i), with r_i the 32 roots of Y^32 + 1,
# i.e. r_i = eta^(2i+1) for eta a primitive 64th root of unity in F_q.
g = Fq.multiplicative_generator()
eta = g ** ((q - 1) // 64)
print("multiplicative generator  =", int(g))
print("eta                       =", int(eta))
print("eta^32                    =", int(eta**32))
print("eta^64                    =", int(eta**64))
assert eta**32 == -1 and eta**64 == 1, "eta is not a primitive 64th root"
r = [eta ** (2 * i + 1) for i in range(32)]
print("r_i distinct              =", len(set(r)) == 32)
products = prod(X**4 - ri for ri in r)
print("prod_i (X^4 - r_i) == f   =", products == f)
assert products == f, "the 32 quartics do not multiply back to X^128+1"
print("every X^4 - r_i irreducible =", all((X**4 - ri).is_irreducible() for ri in r))
assert all((X**4 - ri).is_irreducible() for ri in r)

# ---------------------------------------------------------------------------
section("3. The quartic slots are F_{q^4}; Frobenius orbits on the 128 roots")
# ---------------------------------------------------------------------------
# Build K = F_{q^4} as F_q[t]/(t^4 - r_0).  t is then a primitive 256th root:
# t^4 = r_0 = eta, so t^128 = eta^32 = -1.
K = Fq.extension(X**4 - r[0], "t")
t = K.gen()
print("t^128 (centred)           =", int(t**128))
print("t^256                     =", int(t**256))
print("t has order 256           =", t.multiplicative_order() == 256)
assert t**128 == -1 and t**256 == 1 and t**128 != 1

# All 128 roots of X^128+1 in K: t^k for odd k.
roots = [t**k for k in range(1, 256, 2)]
print("root count                =", len(roots))
print("all roots satisfy f        =", all(ri**128 == -1 for ri in roots))
print("distinct                  =", len(set(roots)) == 128)
assert len(set(roots)) == 128 and all(ri**128 == -1 for ri in roots)

# Frobenius is z -> z^q, and q = 65 mod 256, so z=t^k -> t^(65k).
qmod = q % 256
print()
print("q mod 256                 =", qmod)
seen = set()
orbits = []
for k in range(1, 256, 2):
    if k in seen:
        continue
    orbit = []
    kk = k
    while kk not in orbit:
        orbit.append(kk)
        kk = (kk * qmod) % 256
    seen.update(orbit)
    orbits.append(orbit)
print("Frobenius orbits on roots =", len(orbits))
print("orbit sizes               =", sorted(set(len(o) for o in orbits)))
assert len(orbits) == 32 and all(len(o) == 4 for o in orbits)

# Match the 32 orbits to the 32 irreducible quartic factors.
orbit_polys = []
for orbit in orbits:
    orbit_polys.append(prod(X - roots[k // 2] for k in orbit))
print("each orbit is one factor  =", sorted(set(orbit_polys)) == sorted(set(p for p, _ in fac)))
assert sorted(set(orbit_polys)) == sorted(set(p for p, _ in fac))

# Over K, X^128+1 splits completely into 128 linear factors.
fac_K = f.change_ring(K).factor()
print("factorisation over F_{q^4}:", len(fac_K), "linear factors")
assert len(fac_K) == 128 and all(p.degree() == 1 for p, _ in fac_K)

# ---------------------------------------------------------------------------
section("4. The CRT basis change: I_4 (x) Vandermonde, and the project's idempotents")
# ---------------------------------------------------------------------------
# slot_i(a) coefficient j  =  sum_t a_{4t+j} r_i^t ,  i.e.  C = I_4 (x) V with
# V[i,t] = r_i^t (32 x 32).  Its inverse uses the CRT idempotents
#   e_i(X) = sum_t r_i^{-t}/32 * X^{4t}      (all other coefficients zero),
# which is what radix_core/candidate_b/lattice/subring.py implements.
V = matrix(Fq, 32, 32, lambda i, j: r[i] ** j)
print("det(V) != 0               =", V.det() != 0)
assert V.det() != 0
W = matrix(Fq, 32, 32, lambda tt, i: r[i] ** (-tt) / Fq(32))
print("V * W == I                =", V * W == matrix.identity(Fq, 32))
assert V * W == matrix.identity(Fq, 32)

print("reconstructing f by CRT slots via I_4 (x) V ...")
import random as _random
rng = _random.Random(20261201)
a = [Fq(rng.randrange(q)) for _ in range(128)]
slots = []
for i in range(32):
    residue = []
    for j in range(4):
        residue.append(sum(a[4 * tt + j] * r[i] ** tt for tt in range(32)))
    slots.append(residue)
back = []
for j in range(4):
    for tt in range(32):
        back.append(None)
for tt in range(32):
    for j in range(4):
        back[4 * tt + j] = sum(W[tt, i] * slots[i][j] for i in range(32))
print("round trip                =", [Fq(v) for v in back] == a)
assert [Fq(v) for v in back] == a

# Cross-check against the project's own roots/idempotent routines.
import sys
sys.path.insert(0, "/mnt/c/Radix")
from radix_core.candidate_b.lattice import subring  # noqa: E402

project_roots = subring.roots(q, d)
print("project roots == computed set =", set(project_roots) == set(int(ri) for ri in r))
for i in (0, 7, 31):
    e = subring.crt_idempotent(i)
    expected = [0] * 128
    for tt in range(32):
        expected[4 * tt] = int(r[i] ** (-tt) / Fq(32))
    print(f"project idempotent e_{i} matches =", list(e) == expected)
    assert list(e) == expected

# ---------------------------------------------------------------------------
section("5. Size of the F_q-algebra automorphism group of R_q")
# ---------------------------------------------------------------------------
# R_q = prod_{i=1..32} K_i with every K_i = F_{q^4}; hence
#   Aut_{F_q-alg}(R_q) = (Z/4)^32  |x|  Sym(32),   |Aut| = 4^32 * 32!
aut_order = 4**32 * factorial(32)
print("|Aut_{F_q-alg}(R_q)|      = 4^32 * 32! =", aut_order)
print("log2                      =", log(aut_order, 2).n(digits=12))

# The subgroup of Aut that is also an isometry of the coefficient Euclidean
# norm is {(X -> X^k) : k in (Z/256)^*}, of order phi(256) = 128.  (Proved in
# docs/C-17-STRUCTURAL.md; enumerated in experiments/c17_galois.py.)
print("phi(256)                  =", euler_phi(256))
print("|isometry subgroup|       =", int(euler_phi(256)))
assert int(euler_phi(256)) == 128

# ---------------------------------------------------------------------------
section("6. Contrast: the split modulus has ord_256 = 1 (128 linear slots)")
# ---------------------------------------------------------------------------
Fq2 = GF(q_split)
R2 = PolynomialRing(Fq2, "X")
X2 = R2.gen()
fac2 = (X2**d + 1).factor()
print("number of factors         =", len(fac2))
print("factor degrees            =", sorted(set(int(p.degree()) for p, _ in fac2)))
assert len(fac2) == 128 and all(p.degree() == 1 for p, _ in fac2)

# ---------------------------------------------------------------------------
section("7. The 256 rotations act freely on nonzero lattice vectors")
# ---------------------------------------------------------------------------
# T_j is multiplication by X^j.  T_j v = v with v != 0 would need (X^j - 1) v = 0,
# i.e. a non-unit X^j - 1.  Show X^j - 1 is a unit of R_q for every j = 1..255.
free = []
for j in range(1, 256):
    if (X**j - 1).gcd(f) == 1:
        free.append(j)
print("j in 1..255 with gcd(X^j - 1, X^128 + 1) = 1 :", len(free), "of 255")
print("all rotations have trivial stabiliser on L(A) \\ {0} :", len(free) == 255)
assert len(free) == 255

# Version stamp, for reproducibility of this document.
try:
    from sage.version import version as sage_version

    print("sage version              =", sage_version)
except Exception:  # noqa: BLE001 - version reporting must not fail the run
    print("sage version              = (not reported)")
try:
    import fpylll

    print("fpylll version            =", fpylll.__version__)
except Exception:  # noqa: BLE001
    print("fpylll version            = (not installed in this interpreter)")

print()
print("OK")
