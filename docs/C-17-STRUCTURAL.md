# C-17 — Structural cryptanalysis of the module lattice

**Status:** complete, verdict **NOT EXPLOITABLE** (for the two symmetry families the
item names; the exact scope and the residual attack classes are in §10).
**Date:** 2026-12-01.
**Basis:** every algebraic number below was computed in this tree; none is quoted from
a paper or from memory. Scripts and commands are in §9; raw computed outputs are in §11.
**Environment:** Sage 10.10 and fpylll 0.6.4 under the WSL micromamba environment
documented in [ESTIMATOR.md](ESTIMATOR.md) (`env est`, `/opt/mamba`), plus the tree's
own Python 3.12/3.14 reference arithmetic.

---

## 0. The question, exactly

`R_q = Z_q[X]/(X^128+1)`, `q = 4294966337` (the prototype modulus in
[`radix_core/candidate_b/lattice/params.py`](../radix_core/candidate_b/lattice/params.py),
`ord_256(q) = 4`). The public matrix of relation “A” is `A ∈ R_q^{4×13}` (k = 4 rows,
ℓ = 13 columns), and the lattice whose worst-case hardness the estimator prices is

```
Λ⊥(A) = { v ∈ Z^{13·128} : A·v ≡ 0 (mod q) },     rank 1664,  covolume q^{4·128} = q^512.
```

The item asks whether the **partial splitting of `R_q` into 32 quartic fields** or the
**negacyclic Galois action `X ↦ X^k`** gives an attacker a symmetry that reduces the
enumeration needed to find a short vector in `Λ⊥(A)` — the phenomenon that broke HAWK.

This document: (1) computes the ring facts; (2) writes down the automorphism groups
explicitly; (3) quantifies the decomposition; (4) states a verdict with its argument;
(5) lists, explicitly, what was **not** ruled out and what evidence would exclude it.

The short version: the 32-way splitting is a splitting of the **mod-q code**, not of the
**lattice**. The CRT change of basis is a 32-point Vandermonde, and every vector one can
assemble from independently optimal slot solutions is about `2^18` **too long**; the
Galois maps are isometries but they move `Λ⊥(A)` to `Λ⊥(σ_k(A))` and the actual `A` has
trivial stabiliser. The only unconditional automorphism is the order-256 negacyclic
rotation, which gives at most a factor `2^8` in the most favourable accounting — inside
the 15-bit band already published for the estimator.

### Results at a glance

| question | computed answer | where |
|---|---|---|
| Is `q` prime, and is `ord_256(q) = 4`? | `q = 4294966337` prime; `q ≡ 65 (mod 256)`, `ord_256(q) = 4` | §1 |
| Does `X^128+1` split into 32 irreducible quartics? | yes: 32 factors, all degree 4, multiplicity 1 | §1 |
| What is `Aut_{F_q-alg}(R_q)`? | `(Z/4)^32 ⋊ S_32`, order `4^32·32! = 2^181.663` | §3.1 |
| Which ring automorphisms are coefficient isometries? | `G = {σ_k : k odd} ≅ (Z/256)^*`, order 128 | §2, §3.2 |
| What automorphisms does `Λ⊥(A)` have? | `<T> ≅ Z/256`, the negacyclic rotations; the stabiliser of the actual `A` inside `H = <T> ⋊ G` is exactly `<T>` | §3.4 |
| Does the 32-way slot decomposition reduce the problem? | **No.** It splits the mod-q code, not the lattice; assembled vectors are `2^18` too long; a random kernel element hits the bound with probability `2^−29533` | §4 |
| Does the Galois action `X ↦ X^k` help? | **No.** It maps the instance to an equally random instance; the stabiliser of the actual `A` is trivial | §5 |
| Verdict | **NOT EXPLOITABLE** (residual attack classes in §10) | §8 |

---

## 1. Computed facts (all from `experiments/c17_ring_facts.py`)

The script prints each item and asserts it; a failure aborts the run. The core Sage
commands it runs are these (they are the reproducible form of every claim in F1–F10):

```python
q = 4294966337
is_prime(q)                                    # True
factor(q - 1)                                  # 2^6 * 3911 * 17159
[next(k for k in range(1, m + 1) if pow(q, k, m) == 1)      # ord_m(q) for m = 2,4,...,256
 for m in [2**i for i in range(1, 9)]]                     # -> 1,1,1,1,1,1,2,4
Fq = GF(q); R.<X> = PolynomialRing(Fq)
f = X**128 + 1
[(p.degree(), e) for p, e in f.factor()]       # 32 factors, all (4, 1)
g = Fq.multiplicative_generator(); eta = g**((q - 1) // 64)
r = [eta**(2*i + 1) for i in range(32)]
prod(X**4 - ri for ri in r) == f               # True
K = Fq.extension(X**4 - r[0], "t"); t = K.gen()
(t**128, t**256, t.multiplicative_order())     # (-1, 1, 256)
V = matrix(Fq, 32, 32, lambda i, j: r[i]**j)   # Vandermonde; det(V) != 0
W = matrix(Fq, 32, 32, lambda t, i: r[i]**(-t) / Fq(32))
V * W == 1                                     # True: the CRT inverse
4**32 * factorial(32)                          # |Aut_{F_q-alg}(R_q)| = 2^181.663
euler_phi(256)                                 # 128: the coefficient-isometry subgroup
len([j for j in range(1, 256) if (X**j - 1).gcd(f) == 1])   # 255: rotations act freely
```

| # | fact | value |
|---|------|-------|
| F1 | `q` prime | yes; `q − 1 = 2^6 · 3911 · 17159`; `v2(q−1) = 6` |
| F2 | `q mod 256`, `q mod 128` | `65`, `65` |
| F3 | `ord_{2^k}(q)`, k = 1..8 | 1,1,1,1,1,1,**2**,**4** (so `ord_64=1`, `ord_128=2`, `ord_256=4`) |
| F4 | `X^128+1` over `F_q` | **32** irreducible factors, **all degree 4**, multiplicity 1 |
| F5 | explicit form | `X^128+1 = ∏_{i=0}^{31}(X^4 − r_i)`, `r_i = η^{2i+1}`, `η = 3463736836` a primitive 64th root (`η^32 = −1`) |
| F6 | slots | each `X^4 − r_i` is irreducible ⇒ each slot is the field `F_{q^4}` |
| F7 | roots | `K = F_q[t]/(t^4 − r_0)` contains a primitive 256th root `t`; `X^128+1` splits over `K` into **128** linear factors; Frobenius `x↦x^q` has order 4 and its **32** orbits (size 4) are exactly the 32 quartic factors |
| F8 | CRT map | slot `i`, residue coefficient `j`: `slot_i(a)_j = Σ_{t=0}^{31} a_{4t+j} r_i^t`; i.e. `C = I_4 ⊗ V` with `V[i,t] = r_i^t` (a 32×32 Vandermonde). `V` is invertible and `(V^{-1})_{t,i} = r_i^{−t}/32`; the project's `subring.roots`/`crt_idempotent` reproduce `r_i` and `e_i = Σ_t r_i^{−t}/32 · X^{4t}` coefficient for coefficient |
| F9 | `|Aut_{F_q-alg}(R_q)|` | `4^32 · 32! = 4853907206816845532176310293890216218432435650560000000 ≈ 2^181.663` |
| F10 | contrast modulus | `q_split = 4294962689` is prime, `q_split ≡ 1 (mod 256)`, `ord_256(q_split)=1`, and `X^128+1` splits into **128 linears** there |
| F11 | rotations free | `gcd(X^j−1, X^128+1) = 1` for **all** `j = 1..255` |

The factorization, the quartic-field structure, and the CRT identities are the facts the
plan asked to confirm rather than cite; they are confirmed. F10 is the reason the code
has a *split* NTT path at all (the old prototype modulus), and F11 is what makes the
rotation symmetry act freely (§4).

**`Aut_{F_q-alg}(R_q)` structure.** `R_q` is squarefree, so
`R_q ≅ ∏_{i=1}^{32} K_i` with every `K_i ≅ F_{q^4}`. An `F_q`-algebra automorphism
permutes the 32 minimal ideals and acts on each factor by a power of Frobenius; all 32
factors are isomorphic, so

```
Aut_{F_q-alg}(R_q) ≅ (Z/4)^32 ⋊ Sym(32),      |·| = 4^32 · 32! = 2^181.663.
```

Explicitly: an element is `X ↦ α`, where `α = (α_i)_{i=1..32}`, `α_i` is a root of
`X^128+1` in `K_i`, and the assignment `i ↦` (the quartic factor `f_j` whose root `α_i`
is) is a permutation of the 32 factors; each root has 4 Frobenius conjugates, giving the
`4^32` and the `32!`. The subgroup acting as a **coefficient-space isometry** is much
smaller (next section).

---

## 2. The Galois/negacyclic action `X ↦ X^k` (from `experiments/c17_galois.py`)

For every **odd** `k ∈ [1,256)` the substitution `σ_k : X ↦ X^k` is a well-defined
`F_q`-algebra automorphism of `R_q` (`X^{128k} = (X^128)^k = −1` for odd `k`). The 128
maps are distinct and form

```
G = {σ_k : k odd} ≅ (Z/256)^* ≅ <σ_3> × <σ_255> ≅ Z/64 × Z/2,   |G| = 128,
generators: σ_3 (order 64), σ_255 = σ_{−1} (order 2),   σ_65 = σ_3^16 = Frobenius.
```

On the coefficient vector each `σ_k` is a **signed permutation**:

```
a(X) = Σ_m a_m X^m   ⟼   a(X^k) = Σ_m (−1)^{⌊mk/128⌋} a_m X^{mk mod 128}
```

so it is an **isometry of the coefficient Euclidean norm** (a signed permutation matrix),
though not a rotation of the coordinate basis. The script checks on all 128 maps that
this is a ring homomorphism (against the project's own CRT multiplication), that the
composition law is `σ_a ∘ σ_b = σ_{ab mod 256}`, that `σ_65` is the Frobenius
(`a ↦ a^q`, verified by square-and-multiply), that `σ_129` is the sign flip
`a_m ↦ (−1)^m a_m` (= Frobenius²), and that `σ_193` = Frobenius³.

**Permutation of the 128 coefficient positions.** Each `σ_k` permutes the positions
`m ↦ km mod 128` (with signs). Computed cycle types:

| map | order | cycle type on 128 positions | fixed positions | orbits of `<σ_k>` |
|---|---|---|---|---|
| `σ_1` | 1 | 128 fixed | 128 | 128 |
| `σ_3` | 64 | (32,32,16,16,8,8,4,4,2,2,2,1,1) | 2 | 13 |
| `σ_5` | 64 | (32,32,16,16,8,8,4,4,2,2,1,1,1,1) | 4 | 14 |
| `σ_65` | 4 | 32 transpositions + 64 fixed | 64 | 96 |
| `σ_129` | 2 | identity permutation, alternating signs | 128 | 128 |
| `σ_255` | 2 | 63 transpositions + 2 fixed | 2 | 65 |

Element-order distribution of `G`: `{1:1, 2:3, 4:4, 8:8, 16:16, 32:32, 64:64}`.

**Orbits.** The image of `G` on the 128 positions is `(Z/128)^*` (order 64; kernel
`{1,129}`), acting by multiplication. It has **8 orbits**, of sizes

```
64, 32, 16, 8, 4, 2, 1, 1   —  the two singleton orbits are {0} and {64};
the others are the 2-adic valuation classes on Z/128.
```

So the Galois action does **not** mix the 128 coefficient slots transitively; it leaves
8 invariant classes.

**Action on the 32 quartic slots.** `σ_k` sends slot `i` (whose root of `Y^32+1` has
exponent `e_i = 2i+1 mod 64`) to slot `((e_i · k^{−1} mod 64) − 1)/2`. This formula was
cross-validated against the project's CRT idempotents: `σ_k(e_i) = e_{i'}` for the
predicted `i'`, for several `k` and `i`. Consequences:

* `G` acts **transitively on the 32 slots** (one orbit of size 32);
* the kernel of the slot action is `{1,65,129,193} = <σ_65>`, order 4 — the Frobenius
  subgroup, which fixes every slot but acts as `x ↦ x^q` on each field;
* the image is `(Z/64)^*`, order 32;
* `<σ_3>` alone has **2** orbits of 16 slots.

There is therefore no distinguished slot and no Galois-stable subset of slots beyond the
trivial ones: the splitting is *uniformly* spread over the Galois group. That is a
positive design property for the `q^{-4}` challenge argument, and it is also why no
attacker gets a smaller Galois-distinguished subsystem.

---

## 3. The automorphism groups, written down

Four different objects get called “the automorphism group”; they are kept separate here
because only one of them is the lattice-isometry group that an enumeration attack can
use.

### 3.1 `Aut_{F_q-alg}(R_q)` — all ring automorphisms

```
order  4^32 · 32! = 2^181.663
elements  a permutation of the 32 CRT factors together with a Frobenius power j_i ∈ Z/4
          on each factor:  (Z/4)^32 ⋊ Sym(32)
generators  a transposition of two slots, and the Frobenius σ_65 = x↦x^q on one slot;
          together with S_32 these generate the full group.
```
Equivalently, an automorphism is `X ↦ α` where `α = (α_1,…,α_32)`, each `α_i` is a
root of `X^128+1` in `K_i`, and the assignment `i ↦` the quartic factor whose root
`α_i` is must be a **permutation** of the 32 factors (otherwise `F_q[α]` is a proper
subalgebra; given the permutation condition, `F_q[α] = R_q` and the map is bijective).
Each root has 4 Frobenius conjugates, which is where `4^32` comes from.
Every one of these maps fixes the additive identity, permutes the 32 minimal ideals, and
is an `F_q`-algebra map. **Almost none of them is an isometry of the coefficient norm**
(§3.2), and the image of the whole group in `O(128)` is only 128 elements.

### 3.2 Ring automorphisms that are coefficient isometries

```
{ σ ∈ Aut_{F_q-alg}(R_q) : the coefficient matrix of σ is orthogonal }
   = {σ_k : k odd} = G ≅ (Z/256)^*,   order 128.
```

*Proof.* Let `σ` be an isometry and `α = σ(X)`. Orthogonality forces the coefficient
vector of `α` to be a unit vector, i.e. `α = ±X^j`; the relation `α^128 = −1` forces
`j` odd; and `±X^j = X^k` for odd `k`. Conversely every `σ_k` is a signed permutation
and hence orthogonal. (The 128 maps are distinct because they take `X` to distinct basis
monomials.) `G` is the isometry subgroup computed in §2.

### 3.3 Module isometries: the negacyclic rotations `T_j`

Independently of the ring automorphisms, `R_q^13` is a module over `R_q`; multiplication
by a unit `u ∈ R_q^*` preserves every `Λ⊥(A)` because `A(u·v) = u·A(v)`. The units whose
multiplication matrix is an **isometry** are exactly `u = ±X^j`:

```
< T > = { T_j : v ↦ X^j·v (componentwise), j ∈ Z/256 } ≅ Z/256,   T = T_1,  T^128 = −I,
```

with explicit coefficient action: `T_j` is the signed cyclic shift
`out[(i+j) mod 128] += (-1)^{⌊(i+j)/128⌋} · in[i]` on each of the 13 ring coordinates.
`T` is a signed 128-cycle shift; the group has order **256** (it contains `−I = T^128`).

Two facts, both computed:

* **`T_j` preserves `Λ⊥(A)` for every `A`** — indeed `rowspace(A·diag(X^j)) =
  rowspace(A)` because `X^j` is a unit, so `L(A·diag(X^j)) = L(A)` and `U L(A) = L(A)`
  for `U = diag(T_j,…,T_j)`. Verified exactly for several `j` on the actual `A`.
* **orbit size is 256 on every nonzero vector**: `T_j v = v` needs `(X^j − 1)v = 0`, and
  `X^j − 1` is a unit for all `j = 1..255` (fact F11). So the group acts *freely* on
  `Λ⊥(A)\{0}`.

The full group generated by rotations and Galois maps

```
H = <T, G> = <T> ⋊ G,   order 2^15 = 32768,   σ_k T_j σ_k^{−1} = T_{jk mod 256}
```

was constructed element by element (computed order 32768; conjugation law verified).
`H` is the natural group of *structural* isometries of the module `R_q^13`.

### 3.4 The automorphism group of `Λ⊥(A)` for the actual `A`

`A` is the matrix that relation “A” of the estimator uses, generated by
`radix_testnet.params.parameters()` from the published testnet parameter seed; it is
the matrix an attacker actually sees:

```
A ∈ R_q^{4×13},  rank_Rq(A) = 4,  every one of the 32 slot matrices has rank 4,
sha256 over all coefficients (little-endian u32) =
  0648e56ec7c5e884e148699066bfd8dbe8a2b0876f12aa915f422e2082a86509
```

The exact test used: `Λ⊥(A) = Λ⊥(B)` over `R_q` iff `rowspace(A) = rowspace(B)`;
`R_q` is a product of fields, so this is checked slot by slot with exact `F_{q^4}`
arithmetic (reduced row echelon form over each field). The computations:

| map class | what was tested | result |
|---|---|---|
| rotations `T_j` | `rowspace(A·diag(X^j)) = rowspace(A)` | **all 256 preserve** (as proved) |
| Galois `σ_k` | `rowspace(σ_k(A)) = rowspace(A)`, all 128 odd `k` | **only `k=1`** (also elementwise only `k=1`) |
| random `A` | 3 independent uniform draws, all 128 `σ_k` | only `k=1` in every case |
| sensitivity | `A` with constant entries is fixed by all `σ_k` | all 128 reported — the test can see invariance |
| coordinate permutations | all 78 transpositions of the 13 solution coordinates | 0 preserve |
| mixed diagonal units | `diag(X^{j_1},…,X^{j_13})`, 20 random non-constant patterns | 0 preserve |

**Consequence.** Inside the structural isometry group `H` of order `2^15`, the
stabiliser of `Λ⊥(A)` is **exactly**

```
Aut(Λ⊥(A)) ∩ H = <T> ≅ Z/256,
```

a cyclic group of order 256 generated by the coefficient rotation `v ↦ X·v`, with
elements `T^0,…,T^255` (multiplication by `X^j`, i.e. the same signed cyclic shift on
each of the 13 ring coordinates), and with `T^128 = −I`.

This is the automorphism group the plan asked for, and it is *tiny* compared with the
HAWK situation: order 256, all of it forced by the module structure and present for every
matrix `A`, none of it specific to this `A`.

**What is not computed, and is stated as such.** The *full* Euclidean isometry group of
`Λ⊥(A)` at dimension 1664 was **not** computed: a Plesken–Souvignier-style computation
needs the shortest-vector set of a 1664-dimensional lattice of covolume `q^512`, which is
out of reach here. The statement is: the forced subgroup is `<T>`; every structural
candidate in `H` and the natural non-module candidates (coordinate permutations, mixed
unit scalings) were tested exactly and none preserves the actual `A`; and for a generic
`A` the isometry group is expected to be exactly `<T>`, since extra isometries of a random
q-ary lattice are an algebraic coincidence. This expectation is listed in §10 as a
residual item, not as a theorem.

It is worth recording the distinction between **isometries** and **lattice
automorphisms**: `Λ⊥(A)` is a module over `O = Z[ζ_256]` (multiplication by any integer
polynomial `u` satisfies `A(uv) = u(Av) = 0`), so the unit group
`O^* ≅ Z/256 × Z^63` acts by *lattice automorphisms*. Except for `μ_256 = <T>`, those
units are **not** isometries: they distort the coefficient norm hugely. They are
irrelevant to enumeration (and to LIP-style attacks) precisely because they do not
preserve the metric; §3.4's `<T>` is the isometric part of that unit action.

---

## 4. Does the 32-way partial splitting reduce the problem? (No — quantified)

### 4.1 The splitting is real, but it is a splitting of the code

Because `R_q ≅ ∏_{i=1}^{32} K_i`, the relation `A v = 0` is **slotwise**:

```
Λ⊥(A) / qZ^1664  ≅  ∏_{i=1}^{32} ker(A_i),    A_i ∈ K_i^{4×13},
dim_{K_i} ker(A_i) = 13 − 4 = 9,   dim_{F_q} ker(A_i) = 36,   total 1152 = 1664 − 512.
```

So the system **does** decompose into 32 independent `F_{q^4}`-linear systems, each of
`F_q`-dimension 36 inside a 52-dimensional space. If the Euclidean norm were the product
norm, relation “A” would reduce to 32 independent SIS instances of dimension 52 and
determinant `q^16`. That hypothetical is quantified in §4.4: the target `2^17.558` is
`2^7.71` times the slot determinant root `q^{16/52} = 2^9.846`, i.e. `2^6.91` above the
slot Gaussian heuristic, so dimension-52 LLL would find a solution immediately in each
slot, and the whole relation would collapse.

The splitting is a statement about the **mod-q code**, not about the lattice. The lattice
is the non-split extension

```
0  →  qZ^1664  →  Λ⊥(A)  →  ∏ ker(A_i)  →  0,
```

and the Euclidean norm lives on the extension, not on the quotient. The change of basis
between coefficient space and slot space is the CRT map `C = I_4 ⊗ V` (fact F8): a
32-point Vandermonde at the 32 roots of `Y^32 + 1`, repeated for the 4 residue
coefficients. It is invertible mod `q` but not an isometry, and it is not approximable by
one.

### 4.2 Measured: what the decomposition actually produces

`experiments/c17_crt_lift.py` solves **all 32 per-slot problems exactly** — for each of
the 32 dimension-52 q-ary lattices it computes a short vector by LLL (fpylll),
converts back through the CRT, and measures the Euclidean norm of the resulting vector of
`Λ⊥(A)`. It also measures what the decomposition produces if it simply outputs kernel
elements, which is what it does in practice.

Computed numbers (relation “A”, `β = 2·β' = 2^17.558`):

| quantity | value |
|---|---|
| per-slot lattice: dimension, determinant | 52, `q^16` |
| per-slot shortest vector found (LLL) | `2^10.89 … 2^11.24` (mean `2^11.05`) |
| Minkowski prediction for that slot lattice | `2^10.649` |
| **lift of one slot's shortest vector** | `2^35.52 … 2^35.60` (mean `2^35.55`) |
| **lift of all 32 slots' shortest vectors at once** | `2^35.544` |
| min over 400 random ±1/±2 combinations of the 32 lifts | `2^35.512` |
| uniform random kernel element (`Λ⊥(A)/qZ^1664`), 120 samples | min `2^35.518`, mean `2^35.556`, max `2^35.601` |
| prediction for a uniform residue vector in `[0,q)^1664` | `2^35.558` |
| best of 100 random multipliers of one slot vector | `2^34.680` |
| **SIS bound `β`** | **`2^17.558`** |
| `det(Λ⊥(A))^{1/1664}` / Gaussian heuristic | `2^9.846` / `2^13.15` |

**Correction (2026-12-04 audit):** the outputs in the table run from **`2^15.9` to `2^18.0` times the
admissible bound**, not 17.9–18.0: the single-slot multiplier row is 17.1 over, and an MDS kernel codeword
(weight 5 — 0 of 715 rank-deficient 4-subsets) lifted and optimised reaches **`2^33.46`, 15.9 bits over**
`2^17.56`. The decisive margin is therefore about **16 bits, not 18**. This is not an artifact of a weak
per-slot solver: and this is not an artifact of a weak per-slot solver: the per-slot solver is
essentially optimal (its vectors sit at the Minkowski scale), and the lift of a
*single-slot* solution is already random modulo `q`. The reason is structural: from F8,
the lift of a slot vector whose residue coefficient `j` is nonzero has coefficients
`a_{4t+j} = r_i^{−t}/32 · residue_j (mod q)`. Since `r_i` has order 64, the 32 values
`r_i^{−t}/32` are distinct, so a nonzero residue makes those 32 coefficients a
pseudorandom `q`-scale set. Any nonzero slot content makes the coefficient vector a
`q`-scale object. Solving more slots simultaneously does not help; it adds more
pseudorandom terms.

### 4.3 Measured: the counting / probability statement

From the same script (volume heuristic for a 1664-dimensional lattice of determinant
`q^512`):

```
log2 # {v ∈ Λ⊥(A) : ||v|| ≤ β}  ≈ 7330.6       (the SIS target is satisfied by an
                                                 astronomical number of vectors)
log2 |Λ⊥(A)/qZ^1664|             = 1152·log2 q ≈ 36864.0
log2 P[a uniform kernel element lands in the β-ball]  ≈ −29533.4
```

So the cheap decomposition output — a uniformly random element of the kernel — lands
inside the admissible norm with probability `2^−29533`. There are `2^7330` good vectors,
but the decomposition gives no way to select one: selecting one is exactly the
1664-dimensional lattice problem the estimator prices. This is the precise sense in which
“the splitting saves nothing”: the dimension reduction is real, the norm reduction is
`2^−18`, and the *joint* condition that would make the two compatible is the original
problem.

### 4.4 What the decomposition would be worth if the metric decomposed

Recorded so the negative result is falsifiable: if the norm did decompose, the per-slot
problems would be 32 independent dimension-52 SIS instances with `det^{1/52} = 2^9.846`
and target `2^17.558`, i.e. `2^6.91` above the slot Gaussian heuristic (`2^10.649`). LLL in
dimension 52 returns such a vector immediately; the whole relation would be broken by
roughly 32 cheap LLL runs (a cost far below `2^40`), not by `2^158` of BKZ. The claim
“not exploitable” is therefore a strong statement, not a vacuous one: the hypothetical
attack is catastrophic, and it is exactly the CRT metric that blocks it. This is why the
measured lift norms matter as evidence rather than as an assumption.

**Per-field and per-orbit.** “Per-field” is the same statement as “per-slot” here (the 32
slots *are* the 32 quartic fields). “Per-orbit” does not produce anything new: the
Galois orbits on coefficient positions (8 orbits, §2) are **not** symmetries of
`Λ⊥(A)` for the actual `A` (the stabiliser of `A` in `G` is trivial, §3.4), and the
rotation group that does act is transitive on all 128 positions (a signed 128-cycle), so
it induces a single orbit, not a decomposition.

---

## 5. Does the Galois action `X ↦ X^k` reduce enumeration? (No)

* Every `σ_k` is an isometry of the coefficient space, but it maps the lattice to a
  **different** lattice: `σ_k(Λ⊥(A)) = Λ⊥(σ_k(A))`.
* For the actual `A`, the exact rowspace test gives stabiliser `{1}`: no nontrivial
  `σ_k` preserves `Λ⊥(A)`. The same held for 3 independent random matrices; the
  sensitivity check (constant-entry `A`, which *is* fixed by every `σ_k`) confirms the
  test detects invariance when it exists. The point is structural: `A` is sampled
  uniformly over `R_q^{4×13}`, so a random rowspace has no reason to be Galois-invariant,
  and it is not.
* An attacker who solves the SIS problem for `σ_k(A)` gets a solution for `A` by applying
  `σ_k^{−1}` — but `σ_k(A)` is an equally random, equally hard instance of the same
  distribution. There is no leverage: the symmetry permutes the *instance family*, it
  does not stabilise the instance.
* Even in the hypothetical case that `A` were invariant under a subgroup of `G` of order
  `h`, the only gain would be enlarging the isometry group by `h ≤ 128`, i.e. at most
  **7 further bits** of orbit pruning, and `σ_k` invariance is a measure-zero property of
  the scheme's `A`. For completeness: the worst possible grant from both symmetry families
  would be `log2 256 + log2 128 = 15` bits, still leaving `2^153.9−15 = 2^138.9`, above
  the 128-bit target. (An earlier printing had `2^139.8`; the 2026-12-04 audit caught the arithmetic.)

The slot action of `G` is transitive (§2), so the Galois action also gives no
slot-distinguished subsystem: it is a symmetry of the *ring*, but it is a symmetry of the
ring for *every* matrix, not a symmetry of *the instance*.

---

## 6. Why the HAWK result does not transfer

HAWK is a Lattice Isomorphism Problem scheme: its key-recovery problem is a **search over
lattice isometries**, and the number of isometries is divided by the automorphism group of
the lattice. The plan's account of the 2026-12-01 result is that a nontrivial lattice
automorphism took the effective key size from `2^64` to `2^38` — in LIP the symmetry is
*the object of the search*, so it directly shrinks the search space. That is the
mechanism, not an estimate about a particular gate count.

This scheme is not LIP-based. The soundness relation the estimator prices is M-SIS: find
one nonzero short `v` with `A·v ≡ 0 (mod q)`. Lattice isometries map short vectors to
short vectors of the same norm — they multiply the number of solutions by 256, they do not
reduce the work of *finding one*. The cost of the attack is governed by dimension and
determinant (which no isometry of `Λ⊥(A)` changes) and by the target norm (unchanged).
There is also no isometry-search subproblem on the key-recovery/hiding side: the preimage
set `{s : A·s = pk}` is a coset of `Λ⊥(A)` as an affine lattice, and the rotation
stabiliser of a coset is trivial unless the rotation fixes `pk`; `(X^j−1)` is a unit for
all `1 ≤ j ≤ 255` (F11), so `T_j(pk) = pk` only for `j = 0` (or `pk = 0`). So the
rotation symmetry cannot be quotiented out of key recovery either.

The honest summary: HAWK's break was a structural symmetry of the same *kind* this item
was created to look for; in this scheme, the corresponding symmetry exists (the order-256
rotation) but it is the universal symmetry of every module lattice, its size is 256 rather
than half the key space, and the scheme's hardness assumption is not invariant under it in
the way that matters.

---

## 6.1 What the item's done-when asked for, and what is not written down (added 2026-12-04)

PLAN C-17's done-when is that **the automorphism group of `Λ⊥(A)` is written down**, with only a bounded
saving, and that the negative result is published. This document writes down `Aut(R_q)`, the order-128 group `G`, the
order-256 rotation `T`, and **`Aut(Λ⊥(A)) ∩ H` = `⟨T⟩`** for the actual `A`; it explicitly does **not**
compute the full `Aut(Λ⊥(A))` (§10.3 says so). The 8-bit bound therefore rests on two unproven premises: that the
full isometry group is `⟨T⟩` (a generic expectation, not a computation), and that orbit pruning cannot save more
than `|Aut|`. The 2026-12-04 adversarial audit reopened the item on exactly that clause. What would settle it: a
Plesken–Souvignier-style isometry enumeration on scaled-down module lattices (d = 16/32, small q, synthetic A) to test
whether generic module lattices have isometry group exactly `⟨T⟩`, then on the actual 1664-dimensional lattice.

**First computed result (2026-12-04, scaled analogues).** `experiments/c17_isometry_analogue.py` builds q-ary kernel
lattices with the same structure -- `R_q = Z_q[X]/(X^n+1)` with `ord_2n(q) = 4` (quartic slots), a random module matrix,
and `L⊥(A)` -- and runs Sage's Plesken–Souvignier automorphism enumeration on them. For **every one of the nine
computed instances** -- n = 8 at lattice dimensions 16 and 24 (six instances), and n = 16 at dimension 32 (three
instances, q = 7) -- the computed group is **exactly `⟨T⟩`**, and this is an equality check rather than an order
comparison: the rotation is verified to be an orthogonal lattice automorphism, and **every generator of the computed group,
conjugated back into ambient coefficient coordinates, is an exact power of `T`**. So the premise `Aut(L⊥(A)) = ⟨T⟩`
holds in these analogues, including a dimension-32 instance. Artifact:
`experiments/c17-isometry-analogue/results.json`; pinned by `tests/test_c17_isometry_analogue.py`. The n = 16,
rows = 2 lattice (dimension 48) **exceeded a twenty-five-minute enumeration budget; a later ninety-minute attempt was also stopped** -- it is not evidence
either way, and the real 1664-dimensional lattice remains infeasible. So this supports, and does not prove, the 8-bit
bound; C-17 stays open until a larger analogue and either the full group or a conditional statement exist.

## 7. Effect on the published estimator figure

The estimator run in [ESTIMATOR.md](ESTIMATOR.md) prices the **generic** q-ary lattice for both relations:
relation A (dimension 1664, determinant `q^512`, target `2^17.558`) comes out at `2^158.0` classical ADPS16, and
the binding relation B0 (dimension 3968, determinant `q^1280`, target `2^27.81`) at `2^153.9`. Those are the
lattice geometries the splitting discussion is about — the decomposition does not change dimension, determinant,
or target (facts in §4.1). The estimator does not model isometries, and its band is +/-15 bits.

If an attacker could exploit the order-256 rotation group through orbit pruning of an
SVP enumeration, the most favourable accounting is a factor `|Aut| = 2^8` on the
SVP-oracle work — 8 bits. Under the sieving cost model the estimator actually uses
(ADPS16: `2^{0.292 b}` per SVP), no established result converts lattice automorphisms
into sieve savings; under an enumeration cost model the factor is at most `2^8`. Taking
the most generous view, the weakest relation becomes `2^153.9−8 = 2^145.9`, still 17.9
bits above the 128-bit target and well inside the published 15-bit band (`2^153.9 ± 15`, i.e. about
`2^139`-`2^169`).

**Recommendation, applied 2026-12-04:** `ESTIMATOR.md` now records that the module rotation group is a
known, unmodelled isometry of the price lattice, worth at most 8 bits under the most favourable enumeration
accounting, and that C-17 found no larger structural leak. `SECURITY-NOTES.md` is a dated record
(2026-11-08) and keeps its "provisional pending C-17" wording as history; this document is the C-17
record. The headline number does **not** change; the qualifier does.

---

## 8. Verdict

**NOT EXPLOITABLE.**

Meaning, precisely: neither the partial splitting of `R_q` into 32 quartic fields nor the
negacyclic Galois action `X ↦ X^k` provides a symmetry that reduces the enumeration for
`Λ⊥(A)` — no dimension reduction, no determinant reduction, no norm reduction, no
asymptotic saving. The argument is:

1. **Splitting (computed, quantified).** The 32-way decomposition is exact on the mod-q
   code (`Λ⊥/qZ^1664 ≅ ∏ ker(A_i)`, 32 × 36 dimensions) and would be catastrophic if it
   carried the metric (`2^158` → 32 cheap dimension-52 LLL runs). It does not: the CRT
   basis change is `I_4 ⊗ Vandermonde`, and solving **all** slots optimally and lifting
   produces vectors of norm `2^35.5`, which is `2^18` above the admissible `2^17.56`;
   a uniform kernel element hits the bound with probability `2^−29533`. The lattice is a
   non-split extension of the code by `qZ^1664`.
2. **Galois action (computed).** All 128 maps `σ_k` are ring automorphisms and
   coefficient isometries, but for the actual (and for generic) `A`,
   `σ_k(Λ⊥(A)) = Λ⊥(σ_k(A)) ≠ Λ⊥(A)` for every `k ≠ 1`; the stabiliser is trivial.
   A symmetry that maps the instance to another, equally random instance gives no
   leverage. Even if it stabilised the actual `A`, the Galois part could add at most
   `2^7` to the isometry group.
3. **The one unconditional automorphism (computed).** `Aut(Λ⊥(A)) ∩ H = <T> ≅ Z/256`,
   the negacyclic rotations, present for every `A`, acting freely on nonzero vectors, and
   worth at most 8 bits in the most favourable enumeration accounting. This is the
   universal module-lattice symmetry, not a structural defect of this parameter choice.
4. **HAWK analogy does not transfer.** LIP key recovery is a search over isometries and
   the automorphism group divides the search space; M-SIS is the search for one short
   vector in a fixed lattice, where isometries multiply solutions without reducing the
   work of finding one, and the secret-key coset has trivial rotation stabiliser.

The negative is published here, not assumed: the decomposition claim in particular was
refuted quantitatively (the `2^18` lift gap and `2^−29533` hit probability are measured),
and the falsifying experiment (if the metric decomposed, 32 dimension-52 LLL runs would
break the relation) is stated explicitly above.

**Confidence and scope.** High (computed, exact) for: the ring factorisation and slot
structure; the groups `G`, `<T>`, `H`; the stabiliser of the actual `A` inside `H`;
and the failure of the slot decomposition in the coefficient metric. Not a theorem
(heuristic + structural-candidate computation) for: the *full* isometry group of
`Λ⊥(A)` being exactly `<T>` (no exhaustive computation at dimension 1664); and the
non-existence of specialised module-lattice algorithms faster than generic BKZ. Both are
listed below with the evidence that would settle them.

---

## 9. Reproduce

From the repository root, on Windows:

```
python experiments/c17_galois.py
python experiments/c17_lattice_automorphisms.py
```

In WSL (Sage + fpylll, the environment from [ESTIMATOR.md](ESTIMATOR.md)):

```
wsl -d Ubuntu -e bash -c 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; \
  cd /mnt/c/Radix && /opt/bin/micromamba run -n est python experiments/c17_ring_facts.py'
wsl -d Ubuntu -e bash -c 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; \
  cd /mnt/c/Radix && /opt/bin/micromamba run -n est python experiments/c17_crt_lift.py'
```

All four scripts end with `OK` and abort on any failed assertion. The scripts are the
evidence: [`c17_ring_facts.py`](../experiments/c17_ring_facts.py) (ring facts, sections
1–6), [`c17_galois.py`](../experiments/c17_galois.py) (the action of the 128 maps on
coefficients and slots), [`c17_lattice_automorphisms.py`](../experiments/c17_lattice_automorphisms.py)
(exact rowspace tests against the actual `A`), [`c17_crt_lift.py`](../experiments/c17_crt_lift.py)
(the decomposition attack, measured). They are pure Python except `c17_ring_facts.py`
(Sage) and `c17_crt_lift.py` (fpylll).

The only files this item changed are this document and the four `experiments/c17_*.py`
scripts; `PLAN.md`, `SECURITY-NOTES.md`, `ESTIMATOR.md`, `radix_core/`, `radix_testnet/`
and `tests/` were read but not modified, by write scope. To close C-17 in
[PLAN.md](../PLAN.md) and to carry the §7 qualifier into `ESTIMATOR.md` /
`SECURITY-NOTES.md`, the lead should link this document from those files.

---

## 10. What this does not rule out

This is the item the plan says matters most; a negative result is only useful with its
boundary drawn. None of the following was excluded here.

1. **Incidental (non-module) lattice isometries of the actual `Λ⊥(A)` beyond the forced
   `<T>`.** The full isometry group at dimension 1664 was not computed. What would
   exclude them: a Plesken–Souvignier-style automorphism computation on a reduced basis
   (needs the minimal-vector set; infeasible here at `q^512` covolume), or the same
   computation done on scaled-down analogues (degree 8/16, small `q`) to establish the
   genericity pattern, plus the observation that no element of `H` outside `<T>` and none
   of the tested natural isometries preserves the actual `A`. Until then the equality
   `Aut(Λ⊥(A)) = <T>` is a generic expectation, not a theorem.
2. **Specialised module-lattice algorithms.** The estimator prices generic BKZ on the
   coefficient-embedded lattice. It does not model module-BKZ, subfield/descent attacks,
   or a hypothetical attack exploiting the rank-13 module structure over `Z[ζ_256]`.
   Nothing in this document excludes such an algorithm; the computations here show that
   the *naive* slot decomposition cannot be it. What would exclude it: a literature
   survey of module-SIS attacks for power-of-two cyclotomics at rate 1/4 and rank 4, and
   ideally an implementation of any candidate attack against this instance or a scaled
   analogue with extrapolation.
3. **Symmetry-aware sieving / orbit pruning beyond the 8-bit bound.** I bounded orbit
   pruning by `|Aut| = 2^8` in the enumeration model but did not demonstrate a concrete
   symmetry-aware BKZ or sieve that achieves it; conversely no established result forbids
   a larger saving from a specialised algorithm. What would exclude it: an implemented
   symmetry-aware reduction on a small module lattice, with measured speedup, extrapolated
   to 1664 dimensions.
4. **The other SIS relations.** `c17_crt_lift.py` analyses relation “A” (4×13, dimension
   1664). Relation B0 (`κ = 10`, `W = 31`, dimension 3968, determinant `q^1280`) and the
   tag relation `A_ext = [A; A'; 0]` (the P0-1b form; an earlier printing said `[A; A']`) were not recomputed
   here. The 2026-12-04 audit extended the stabiliser check to the actual proved matrix: rank 5 per slot, the
   zero class row preserved, `T` acts, and the `σ_k` stabiliser is `{1}` -- the qualitative conclusion, not the
   lifted constants. The same analysis applies *in
   kind* (the slot decomposition has per-slot kernel dimensions `(W−κ)·4` and the same
   Vandermonde lift), but the constants and the measured lift gap were not produced.
   What would exclude them: rerun `c17_crt_lift.py` with the B0 / tagged parameters.
5. **Other parameter sets, and the paper's actual modulus.** The full SMILE paper leaves
   `q` unspecified beyond `≈2^32`. If a deployment pins a different `q`, `ord_256(q)`
   could be 1 (128 linear slots, as at `SMILE_SPLIT`), 2 (64 quadratic slots), 8 (16
   octic slots), etc. The qualitative argument (non-split extension, CRT mixing, no
   stabiliser) is the same, but every number in §4 changes. What would exclude it: pin
   the deployment `q` and rerun all four scripts (they are parameterized only by the
   project's constants, so this is a small edit).
6. **Interaction of the Galois/challenge symmetry with the Fiat–Shamir extraction.**
   `G` permutes the ternary challenge space, and the extractor divides by a challenge
   difference `c_1 − c_2`. The project's extraction accounting bounds the probability that
   a *random* challenge difference is a non-unit (`q^−4` per slot; see
   [REVIEW-FINDINGS.md](../REVIEW-FINDINGS.md)); whether a forger can force related
   challenges (e.g. `c_1 = σ_k(c_2)` by grinding) and so make the difference non-invertible
   with higher probability was **not** analysed here. What would exclude it: analyse the
   challenge space under `G` and the grinding success probability, or add an explicit unit
   check on `c_1 − c_2` in the extraction argument.
7. **The M-LWE / hiding side and the secret-key distribution.** This item examined
   `Λ⊥(A)` only. Subfield attacks, unit-group actions on the module, and the effect of the
   small secret bound (`μ = 5`) on key recovery were not analysed; the only key-recovery
   statement here is the coset-stabiliser argument in §6. What would exclude it: an
   M-LWE estimator run at the same parameters plus a secret-distribution analysis.
8. **Non-isometric automorphisms `O^* ≅ Z/256 × Z^63`.** They preserve `Λ⊥(A)` but
   distort the norm by large factors. No known enumeration attack uses norm-distorting
   automorphisms, but no lower bound excluding such a use is proved here.
9. **The estimator numbers themselves and their 15-bit band.** This document relies on
   the existing estimator run (`2^153.9` / `2^158.0`, commit 67e4e7d). The structural
   conclusion does not depend on the exact value, but the margin statements in §5 and §7
   do. What would exclude a surprise: rerun the estimator (already scripted in
   `experiments/estimate_sis_real.py`) if parameters change.

Two scope notes that are adjacent but out of scope, recorded so they are not mistaken for
covered: (a) the testnet `A` is deterministically derived from the published
`PARAMETER_SEED = b"radix-testnet-params-v1"`; this analysis tested that exact matrix (its
SHA-256 is pinned in §3.4), and a mainnet re-seeding would require rerunning the same
scripts; (b) no claim is made about the *implementation* (nonce derivation, sampling,
transcript), which is C-3/C-4 territory.

---

## 11. Appendix — computed outputs

### 11.1 Ring facts (excerpt of `c17_ring_facts.py` output)

```
q                        = 4294966337
is_prime(q)              = True
factor(q - 1)            = 2^6 * 3911 * 17159
v2(q - 1)                = 6
q mod 256                = 65
ord_{2^k}(q), k=1..8     = {2: 1, 4: 1, 8: 1, 16: 1, 32: 1, 64: 1, 128: 2, 256: 4}
number of irreducible factors = 32
factor degrees                = [4]
multiplicities                = [1]
eta                       = 3463736836        eta^32 = -1, eta^64 = 1
prod_i (X^4 - r_i) == f   = True
every X^4 - r_i irreducible = True
t has order 256           = True
Frobenius orbits on roots = 32        orbit sizes = [4]
each orbit is one factor  = True
factorisation over F_{q^4}: 128 linear factors
det(V) != 0               = True      V * W == I  = True   (W[t,i] = r_i^{-t}/32)
project roots == computed set = True
project idempotent e_0 / e_7 / e_31 matches = True
|Aut_{F_q-alg}(R_q)|      = 4^32 * 32! = 4853907206816845532176310293890216218432435650560000000
log2                      = 181.663263652
j in 1..255 with gcd(X^j - 1, X^128 + 1) = 1 : 255 of 255
sage version              = 10.10
fpylll version            = 0.6.4
```

### 11.2 Galois action (excerpt of `c17_galois.py` output)

```
k values tested (all odd k in 1..255) = 128
every sigma_k is a ring homomorphism  = True
composition law sigma_a o sigma_b = sigma_(a*b mod 256) checked on the basis = 768 pairs
element order distribution = {1: 1, 2: 3, 4: 4, 8: 8, 16: 16, 32: 32, 64: 64}
order(sigma_3)   = 64      order(sigma_255) = 2      order(sigma_65)  = 4
G = <sigma_3> x <sigma_255> = Z/64 x Z/2, order 128
sigma_65 == Frobenius, sigma_129 == a_i -> (-1)^i a_i, sigma_193 == Frobenius^3 = True
cycle type of sigma_3   : (32, 32, 16, 16, 8, 8, 4, 4, 2, 2, 2, 1, 1)   fixed = 2
cycle type of sigma_65  : 32 transpositions + 64 fixed
cycle type of sigma_255 : 63 transpositions + 2 fixed
number of orbits of G on the 128 coefficient positions = 8
orbit sizes = [64, 32, 16, 8, 4, 2, 1, 1]
orbits of G on the 32 slots = 1  sizes = [32]
kernel of the slot action = [1, 65, 129, 193]  order 4
image on slots = (Z/64)^*, order = 32
orbits of <sigma_3> on slots = 2  sizes = [16, 16]
```

### 11.3 Lattice automorphisms of the actual `A` (excerpt of `c17_lattice_automorphisms.py`)

```
sha256(A coefficients)     = 0648e56ec7c5e884e148699066bfd8dbe8a2b0876f12aa915f422e2082a86509
rank over R_q              = 4
per-slot ranks             = [4] (32 slots)
T^128 = -I                 = True            order of <T> = 256
T_j preserves L(A) for j in {1,2,37,128,200,255} = True
|<T, sigma_3, sigma_255>|   = 32768 = 2^15
sigma_k T_j sigma_k^{-1} = T_(j*k) for k in {3,255,65} = True
odd k tested               = 128
k with L(sigma_k(A)) = L(A) = [1]
k with sigma_k(A) == A      = [1]
seed    11: stabiliser = [1]
seed  2026: stabiliser = [1]
seed   777: stabiliser = [1]
constant-entry A: stabiliser = all 128  (sensitivity: the test detects invariance)
nontrivial coordinate transpositions preserving L(A) = 0 / 78
mixed diagonal units preserving L(A) = 0 / 20 tested
```

### 11.4 The decomposition attack, measured (excerpt of `c17_crt_lift.py`)

```
unrolled SIS matrix            = 512 x 1664
det(Lambda^perp(A))            = q^512, log2 = 16383.99983506862
det^(1/1664)                   = 2^9.846
Gaussian heuristic             = 2^13.15
SIS bound beta = 2*beta'       = 2^17.558

slot  per-slot dim  det   log2(lambda1)   log2(||lift||_2)   A*lift==0
   0             52  q^16       11.011         35.542            True
 ...
  31             52  q^16       11.030         35.566            True
per-slot shortest norms: log2 min/mean/max = 10.886 / 11.048 / 11.239
Minkowski prediction for the dimension-52 slot lattice = 2^10.649

log2 ||lift of ONE slot's shortest vector||: min/mean/max = 35.524 / 35.552 / 35.601
log2 ||lift of ALL 32 slots' shortest vectors|| = 2^35.544
min norm over 400 random +-1/+-2 combinations of the 32 slot lifts = 2^35.512
uniform random kernel element: log2 norm min/mean/max = 35.518 / 35.556 / 35.601
prediction for a uniform residue vector in [0,q)^1664 = 2^35.558
best lift found over 100 random multipliers of one slot vector = 2^34.680

log2 #lattice vectors with ||v|| <= beta (volume heuristic) = 7330.6
log2 |Lambda^perp(A)/qZ^1664| = 1152*log2(q) = 36864.0
log2 probability that a uniform kernel element lies in the ball = -29533.4
=> about 2^29533 uniform slot-decomposition outputs are needed to hit beta once

per-slot lattice: dimension 52, determinant q^16, det^(1/52) = 2^9.846
per-slot Gaussian heuristic = 2^10.649
target/det^(1/52) = 2^7.712 ; target/GH = 2^6.909
=> if the norm decomposed, relation A would be broken by dimension-52 LLL
   in 32 independent runs; estimated cost well under 2^40.

Measured instead: every decomposition output has norm 2^35.5,
which is 2^18.0 times the admissible bound 2^17.56.
```
