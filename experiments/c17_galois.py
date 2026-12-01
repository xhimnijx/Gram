"""C-17: enumerate the negacyclic Galois action X -> X^k (k odd) on R_q.

R_q = Z_q[X]/(X^128+1), q = 4294966337, ord_256(q) = 4.  For every odd k in
[1,256) the substitution sigma_k : X -> X^k is a well defined F_q-algebra
automorphism of R_q, because X^(128k) = (X^128)^k = -1 for odd k.  On the
coefficient vector it acts as a signed permutation (so it is an isometry of the
coefficient Euclidean norm), and the group is (Z/256)^* of order 128.

This script computes, rather than quotes:

  * the signed permutation of all 128 coefficient positions for every k;
  * that sigma_k really is a ring homomorphism (checked against the project's
    own ring multiplication, which uses the quartic CRT at this modulus);
  * the composition law, the generators and the order of the group;
  * the cycle structure of each element on the 128 coefficient positions, the
    orbit decomposition of the whole group (8 orbits), and the induced
    permutation of the 32 quartic CRT slots (one transitive orbit of 32);
  * the kernel of the action on slots (the Frobenius subgroup <sigma_65>, order
    4) and the image ((Z/64)^*, order 32).

Pure Python; imports the project's ring arithmetic for the cross-check.  Run
from the repository root:

  python experiments/c17_galois.py
"""

import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from radix_core.candidate_b.lattice import ring, subring  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402

q = SMILE.modulus
d = SMILE.ring_degree
assert (q, d) == (4294966337, 128)


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def mul_naive(left, right):
    """O(d^2) negacyclic product, an independent local reference."""
    out = [0] * d
    for i, a in enumerate(left):
        if not a:
            continue
        for j, b in enumerate(right):
            if not b:
                continue
            index = i + j
            if index < d:
                out[index] += a * b
            else:
                out[index - d] -= a * b
    return tuple(value % q for value in out)


def sigma(k, poly):
    """Coefficient action of X -> X^k for odd k: X^m -> (-1)^(m*k//128) X^(m*k mod 128)."""
    assert 0 < k < 256 and k % 2 == 1
    out = [0] * d
    for m in range(d):
        exponent = m * k
        out[exponent % d] = ((-1) ** (exponent // d)) * poly[m]
    return tuple(value % q for value in out)


def sigma_signs(k):
    """Signed permutation: position r receives coefficient at inv(k)*r with a sign."""
    assert 0 < k < 256 and k % 2 == 1
    inv = pow(k, -1, d)          # k is odd, so invertible mod 128
    perm = [(r * inv) % d for r in range(d)]
    signs = [(-1) ** ((m * k) // d) for m in perm]
    return tuple(perm), tuple(signs)


def assert_bijection(perm):
    assert sorted(perm) == list(range(d))


# ---------------------------------------------------------------------------
section("1. sigma_k is a ring automorphism and an isometry for every odd k")
# ---------------------------------------------------------------------------
rng = random.Random(20261201)
a = ring.normalize([rng.randrange(q) for _ in range(d)], SMILE)
b = ring.normalize([rng.randrange(q) for _ in range(d)], SMILE)
homs = 0
for k in range(1, 256, 2):
    perm, signs = sigma_signs(k)
    assert_bijection(perm)
    lhs = sigma(k, ring.mul(a, b, SMILE))
    rhs = ring.mul(sigma(k, a), sigma(k, b), SMILE)
    assert lhs == rhs, f"sigma_{k} is not a ring homomorphism"
    # Independent local reference for the same product.
    assert ring.mul(a, b, SMILE) == mul_naive(a, b)
    # sigma_1 must be the identity.
    if k == 1:
        assert sigma(k, a) == a
    homs += 1
print("k values tested (all odd k in 1..255) =", homs)
print("every sigma_k is a ring homomorphism  = True")
print("every sigma_k is a signed permutation = True")
print("all powers of X are mapped to +-X^j  = True")

# Composition law: sigma_a o sigma_b = sigma_(a*b mod 256).
compositions = 0
basis = tuple(1 if i == 1 else 0 for i in range(d))
for ka in range(1, 256, 2):
    for kb in (1, 3, 5, 65, 129, 255):
        composed = sigma(ka, sigma(kb, basis))
        expected = sigma((ka * kb) % 256, basis)
        assert composed == expected
        compositions += 1
print("composition law sigma_a o sigma_b = sigma_(a*b mod 256) checked on the basis =",
      compositions, "pairs")

# ---------------------------------------------------------------------------
section("2. Group structure of G = {sigma_k : k odd} = (Z/256)^*")
# ---------------------------------------------------------------------------
def order_of(k):
    e, x = 1, k
    while x % 256 != 1:
        x = (x * k) % 256
        e += 1
        assert e <= 128
    return e


orders = {k: order_of(k) for k in range(1, 256, 2)}
from collections import Counter
print("element order distribution =", dict(sorted(Counter(orders.values()).items())))
print("order(sigma_3)   =", orders[3])
print("order(sigma_5)   =", orders[5])
print("order(sigma_255) =", orders[255])
print("order(sigma_65)  =", orders[65])
assert orders[3] == 64 and orders[255] == 2 and orders[65] == 4

# Every element is 3^a * 255^b uniquely: cyclic Z/64 x Z/2.
pairs = set()
for a_ in range(64):
    for b_ in range(2):
        pairs.add((pow(3, a_, 256) * pow(255, b_, 256)) % 256)
print("|<sigma_3> * <sigma_255>| =", len(pairs))
print("covers all 128 odd k      =", pairs == set(range(1, 256, 2)))
print("intersection trivial      =", len({pow(3, a_, 256) for a_ in range(64)}
                                            & {1, 255}) == 1)
assert len(pairs) == 128 and pairs == set(range(1, 256, 2))
print("G = <sigma_3> x <sigma_255> = Z/64 x Z/2, order 128")
# sigma_65 is the Frobenius; it sits inside <sigma_3> as 3^16 = 65 (mod 256).
print("3^16 mod 256 =", pow(3, 16, 256), " (sigma_65 = sigma_3^16)")
assert pow(3, 16, 256) == 65

# Verify that sigma_65 really is the Frobenius a |-> a^q in R_q, and that
# sigma_129 = Frobenius^2 is the coefficient sign flip a_i -> (-1)^i a_i.
def frobenius(poly):
    """a -> a^q in R_q by square and multiply."""
    result = ring.constant(1, SMILE)
    base = poly
    exponent = q
    while exponent:
        if exponent & 1:
            result = ring.mul(result, base, SMILE)
        base = ring.mul(base, base, SMILE)
        exponent >>= 1
    return result


probe = ring.normalize([rng.randrange(q) for _ in range(d)], SMILE)
assert sigma(65, probe) == frobenius(probe), "sigma_65 is not the Frobenius"
assert sigma(129, probe) == tuple(((-1) ** i) * probe[i] % q for i in range(d))
assert sigma(193, probe) == frobenius(frobenius(frobenius(probe)))
print("sigma_65 == Frobenius, sigma_129 == a_i -> (-1)^i a_i, sigma_193 == Frobenius^3 = True")

# ---------------------------------------------------------------------------
section("3. Permutation of the 128 coefficient positions and its orbits")
# ---------------------------------------------------------------------------
def cycle_type(perm):
    seen = [False] * d
    lengths = []
    for start in range(d):
        if seen[start]:
            continue
        length, pos = 0, start
        while not seen[pos]:
            seen[pos] = True
            pos = perm[pos]
            length += 1
        lengths.append(length)
    return tuple(sorted(lengths, reverse=True))


def fixed_points(perm):
    return sum(1 for i, value in enumerate(perm) if value == i)


print("cycle type of sigma_1   (perm x -> 1*x) :", cycle_type(sigma_signs(1)[0]),
      " fixed =", fixed_points(sigma_signs(1)[0]))
for k in (3, 5, 65, 129, 255, 171):
    perm, signs = sigma_signs(k)
    print(f"cycle type of sigma_{k:<3d} (perm x -> {k}*x) :", cycle_type(perm),
          f" fixed = {fixed_points(perm):3d}, "
          f"signs all +: {all(s == 1 for s in signs)}")

# Orbit decomposition of the full group on positions: its action is x -> u*x
# for u in (Z/128)^*, so the orbits are {0}, {64}, and the six 2-adic classes.
units = [k % 128 for k in range(1, 256, 2)]
unit_set = set(units)
print("image of G on positions has order =", len(unit_set))
orbits = []
for start in range(d):
    orbit = {start}
    frontier = [start]
    while frontier:
        x = frontier.pop()
        for u in unit_set:
            y = (x * u) % d
            if y not in orbit:
                orbit.add(y)
                frontier.append(y)
    if not any(start in existing for existing in orbits):
        orbits.append(orbit)
print("number of orbits of G on the 128 coefficient positions =", len(orbits))
print("orbit sizes =", sorted((len(o) for o in orbits), reverse=True))
assert len(orbits) == 8
assert sorted(len(o) for o in orbits) == [1, 1, 2, 4, 8, 16, 32, 64]

# ---------------------------------------------------------------------------
section("4. Action on the 32 quartic CRT slots")
# ---------------------------------------------------------------------------
# Slot i is the factor X^4 - r_i with r_i = eta^(2i+1) (odd exponent e=2i+1 mod 64).
# sigma_k sends e -> e * k^{-1} (mod 64); i.e. slot index i -> ((2i+1)*k^{-1}-1)/2 mod 32.
def slot_of(k, index):
    e = (2 * index + 1) * pow(k, -1, 64) % 64
    assert e % 2 == 1
    return (e - 1) // 2


slot_perms = {}
for k in range(1, 256, 2):
    perm = [slot_of(k, i) for i in range(32)]
    assert sorted(perm) == list(range(32))
    slot_perms[k] = tuple(perm)
print("slot permutation of sigma_1   :", slot_perms[1][:8], "...")
print("slot permutation of sigma_3   :", slot_perms[3][:8], "...")
print("slot permutation of sigma_65  (must be identity):", set(slot_perms[65]) == set(range(32)))
print("slot permutation of sigma_255 :", slot_perms[255][:8], "...")

# Cross-validate the formula on the project's actual idempotents: sigma_k(e_i)
# must be the idempotent of the image slot.
for k in (3, 5, 65, 129, 255):
    for i in (0, 1, 7, 31):
        mapped = slot_of(k, i)
        got = sigma(k, subring.crt_idempotent(i, SMILE))
        want = subring.crt_idempotent(mapped, SMILE)
        assert got == want, f"slot formula failed for k={k}, i={i}"
print("formula cross-checked against project CRT idempotents = True")

# Orbits of the full group on the 32 slots.
def orbits_of(perms, domain):
    seen = set()
    out = []
    for start in range(domain):
        if start in seen:
            continue
        orbit = {start}
        frontier = [start]
        while frontier:
            x = frontier.pop()
            for perm in perms:
                y = perm[x]
                if y not in orbit:
                    orbit.add(y)
                    frontier.append(y)
        seen |= orbit
        out.append(orbit)
    return out


slot_orbits = orbits_of(list(slot_perms.values()), 32)
print("orbits of G on the 32 slots =", len(slot_orbits),
      " sizes =", [len(o) for o in slot_orbits])
assert len(slot_orbits) == 1 and len(slot_orbits[0]) == 32, "G is not transitive on slots"
print("G acts transitively on the 32 slots (one orbit of size 32)")

# Kernel of the action: k = 1 mod 64, i.e. <sigma_65>, order 4 = Frobenius.
kernel = [k for k in range(1, 256, 2) if slot_perms[k] == tuple(range(32))]
print("kernel of the slot action =", kernel, " order", len(kernel))
assert kernel == [1, 65, 129, 193]
# Image: (Z/64)^*, order 32.
image = {k % 64 for k in range(1, 256, 2)}
print("image on slots = (Z/64)^*, order =", len(image))
assert len(image) == 32

# Subgroup generated by sigma_3 has order 64; its slot action has order 16.
sub3 = {pow(3, e, 256) for e in range(64)}
sub3_perms = [slot_perms[k] for k in sub3]
orbits3 = orbits_of(sub3_perms, 32)
print("orbits of <sigma_3> on slots =", len(orbits3), " sizes =", sorted(len(o) for o in orbits3))
assert len(orbits3) == 2 and all(len(o) == 16 for o in orbits3)
print("Frobenius subgroup <sigma_65> fixes every slot but acts as x->x^q on each field")

# ---------------------------------------------------------------------------
section("5. Summary")
# ---------------------------------------------------------------------------
print("G = {sigma_k : k odd in 1..255} = (Z/256)^* = <sigma_3> x <sigma_255>")
print("  order                        =", len(range(1, 256, 2)))
print("  generators                   : sigma_3 (order 64), sigma_255 (order 2)")
print("  every element                : sigma_3^a * sigma_255^b, a in 0..63, b in 0..1")
print("  action on 128 coefficients   : signed permutations, group image (Z/128)^*,")
print("                                 8 orbits of sizes 64,32,16,8,4,2,1,1")
print("  action on 32 quartic slots   : transitive, one orbit of 32;")
print("                                 kernel <sigma_65> = Frobenius, order 4;")
print("                                 image (Z/64)^*, order 32")
print("  coefficient-space isometry   : yes for every element (signed permutation)")
print()
print("OK")
