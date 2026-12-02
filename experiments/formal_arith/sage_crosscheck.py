"""T-11: independent computer-algebra cross-check of the ring arithmetic.

Run from the repository root in the project's documented WSL Sage environment
(``docs/ESTIMATOR.md`` derives it; ``experiments/c17_ring_facts.py`` uses it):

    wsl -d Ubuntu -e bash -lc 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; \
        cd /mnt/c/Radix && /opt/bin/micromamba run -n est python \
        experiments/formal_arith/sage_crosscheck.py'

Why this exists: every other T-11 check verifies the Python implementation
against arithmetic written in Python by the same author.  Sage is an independent
oracle -- its ``is_prime`` is a proven primality test, its ``factor`` performs a
proven factorisation, and its finite-field and polynomial arithmetic is a
separate implementation.  It does not prove the library, but it catches the case
where Python's checker and Python's library share a wrong convention.

Exit status 0 and ``OK`` on the last line means every cross-check agreed.
"""

import os
import random
import sys

from sage.all import GF, PolynomialRing, ZZ, factor, is_prime
from sage.version import version as sage_version

ROOT = "/mnt/c/Radix" if os.path.isdir("/mnt/c/Radix") else os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
sys.path.insert(0, ROOT)

from radix_core.candidate_b.lattice import ntt, params, subring  # noqa: E402

Q = 4294966337
Q_SPLIT = 4294962689
D = 128
SLOTS = 32
SLOT_DEGREE = 4

failures = []


def check(label: str, condition: bool) -> None:
    status = "ok" if condition else "FAIL"
    print(f"  [{status}] {label}")
    if not condition:
        failures.append(label)


def section(title: str) -> None:
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


section("1. The moduli (Sage's is_prime is a proven primality test)")
print("  sage version            =", sage_version)
print("  python version          =", sys.version.split()[0])
check("q is prime", bool(is_prime(Q)))
check("q_split is prime", bool(is_prime(Q_SPLIT)))
print("  factor(q - 1)           =", factor(Q - 1))
print("  factor(q_split - 1)     =", factor(Q_SPLIT - 1))
check("q - 1 == 2^6 * 3911 * 17159", factor(Q - 1) == factor(2**6 * 3911 * 17159))
check("q % 256 == 65", Q % 256 == 65)
check("q_split % 256 == 1", Q_SPLIT % 256 == 1)

Fq = GF(Q)
R = PolynomialRing(Fq, "X")
X = R.gen()
f = X**D + 1

section("2. X^128 + 1 factors into 32 distinct irreducible quartics")
fac = f.factor()
print("  factors                 =", len(fac))
print("  degrees                 =", sorted({int(p.degree()) for p, _ in fac}))
print("  multiplicities          =", sorted({int(e) for _, e in fac}))
check("32 factors", len(fac) == SLOTS)
check("all degree 4, multiplicity 1", all(p.degree() == 4 and e == 1 for p, e in fac))
check("all irreducible", all(p.is_irreducible() for p, _ in fac))

generator = Fq.multiplicative_generator()
eta = generator ** ((Q - 1) // 64)
check("eta has order exactly 64", eta**32 == Fq(-1) and eta**64 == Fq(1))
r = [eta ** (2 * index + 1) for index in range(SLOTS)]
check("the 32 constant terms are distinct", len(set(r)) == SLOTS)
product = R(1)
for value in r:
    product *= X**4 - value
check("prod_i (X^4 - r_i) == X^128 + 1", product == f)

project_roots = subring.roots(Q, D)
print("  project roots[:3]       =", project_roots[:3])
check("project roots are exactly Sage's r_i", set(project_roots) == {int(value) for value in r})

section("3. The slot map is reduction modulo the quartic factors")
rng = random.Random(20240117)
poly = [rng.randrange(Q) for _ in range(D)]
element = R(poly)
project_slots = subring.slots(tuple(poly))
for index in (0, 1, 15, 31):
    remainder = element % (X**4 - r[index])
    sage_residue = [int(remainder.coefficient(k)) for k in range(SLOT_DEGREE)]
    print(f"  slot {index:2d} residue     =", sage_residue)
    check(
        f"slots(poly)[{index}] == poly mod (X^4 - r_{index})",
        list(project_slots[index]) == sage_residue,
    )
# all 32 slots, quietly
all_slots_match = True
for index in range(SLOTS):
    remainder = element % (X**4 - r[index])
    sage_residue = [int(remainder.coefficient(k)) for k in range(SLOT_DEGREE)]
    all_slots_match = all_slots_match and list(project_slots[index]) == sage_residue
check("all 32 slots equal Sage reductions", all_slots_match)

section("4. The CRT idempotents and glue_crt against Sage's own CRT")
project_idempotents = [subring.crt_idempotent(index) for index in range(SLOTS)]
expected_idempotents = []
for index in range(SLOTS):
    factor_i = X**4 - r[index]
    quotient = f // factor_i
    idempotent = (quotient * quotient.inverse_mod(factor_i)) % f
    expected_idempotents.append([int(idempotent.coefficient(k)) for k in range(D)])
check(
    "all 32 project idempotents equal Sage's Q_i * Q_i^-1 mod f",
    all(list(project_idempotents[index]) == expected_idempotents[index] for index in range(SLOTS)),
)

all_glue_match = True
for _ in range(3):
    residues = [
        [rng.randrange(Q) for _ in range(SLOT_DEGREE)] for _ in range(SLOTS)
    ]
    sage_poly = R(0)
    for index in range(SLOTS):
        residue_poly = R([residues[index][k] for k in range(SLOT_DEGREE)])
        sage_poly += residue_poly * R(expected_idempotents[index])
    sage_poly %= f
    expected = [int(sage_poly.coefficient(k)) for k in range(D)]
    project = subring.glue_crt(tuple(tuple(residue) for residue in residues))
    all_glue_match = all_glue_match and list(project) == expected
check("glue_crt == sum_i c_i e_i mod f for 3 random residue vectors", all_glue_match)

section("5. The NTT at the split modulus agrees with direct evaluation in F_q")
split_table = ntt.transform(params.SMILE_SPLIT)
q_split, zeta = split_table.modulus, split_table.root
Fq2 = GF(q_split)
check(
    "zeta has order exactly 256",
    pow(zeta, 128, q_split) == q_split - 1 and pow(zeta, 256, q_split) == 1,
)
poly2 = [rng.randrange(q_split) for _ in range(D)]
project_forward = ntt.forward(tuple(poly2), params.SMILE_SPLIT)
direct = []
for turn in range(D):
    point = Fq2(zeta) ** (2 * turn + 1)
    value = sum(Fq2(poly2[index]) * point**index for index in range(D))
    direct.append(int(value))
check("ntt.forward == evaluation at zeta^(2k+1) in Sage's F_q", list(project_forward) == direct)
project_inverse = ntt.inverse(tuple(project_forward), params.SMILE_SPLIT)
check("ntt.inverse inverts the Sage evaluation", list(project_inverse) == poly2)

section("6. g(y) = 32 * (y_0..y_3) and the power sums")
project_g = subring.g(tuple(poly))
expected_g = [32 * poly[index] % Q for index in range(4)]
check("project g equals 32 * first four coefficients", list(project_g) == expected_g)
power_sums = [sum(Fq(value) ** turn for value in r) for turn in range(32)]
check("sum_i r_i^0 = 32", int(power_sums[0]) == SLOTS)
check("sum_i r_i^t = 0 for t = 1..31", all(int(value) == 0 for value in power_sums[1:]))

print()
if failures:
    print(f"FAILED: {len(failures)} check(s): {failures}")
    raise SystemExit(1)
print("OK")
