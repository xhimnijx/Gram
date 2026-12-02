# Formal verification of the arithmetic (T-11)

**Status:** decision recorded; arithmetic machine-checked to the limits of the tools
available on this machine; one real defect found outside the ring core (D1, §9).
**Task:** PLAN.md T-11 — *"Formal verification of arithmetic (modulus, CRT, NTT) if
feasible. Done when: the decision is recorded and, if done, the proofs are reviewed."*
**Scope of this document:** the arithmetic of `R_q = Z_q[X]/(X^128 + 1)` at the
prototype modulus `q = 4_294_966_337`, the 32-slot quartic CRT, the NTT at the split
modulus, and the reductions/representations around them. Nothing here is a proof of
the proof system's soundness, and this document does not claim one.

Reproduce everything in this document with:

```
python experiments/formal_arith/verify_arithmetic.py     # 25 checks, ~5 s
python -m pytest tests/test_candidate_b_formal_arithmetic.py -o addopts="" -q
# independent CAS oracle (project's documented WSL Sage env, docs/ESTIMATOR.md):
wsl -d Ubuntu -e bash -lc 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; \
    cd /mnt/c/Radix && /opt/bin/micromamba run -n est python \
    experiments/formal_arith/sage_crosscheck.py'
# Rust side (path dependency only; proof_rust is not modified):
cd experiments/formal_arith/rustcheck && cargo test --release --offline
```

The artefacts are in `experiments/formal_arith/` (`checks.py` is the check code,
`verify_arithmetic.py` the report runner, `rustcheck/` the Rust crate,
`make_rust_parity_fixture.py` the cross-language fixture generator) and
`tests/test_candidate_b_formal_arithmetic.py` (pytest wrapper, 24 passed / 1 xfailed
in ~5 s). No dependency was added to the package.

---

## 1. Verdict

**Full formal verification of the proof system is not feasible here and is not what
T-11 can honestly deliver.** Machine-checking the *arithmetic identities* the
proof system rests on **is** feasible, and has been done, with two independent
implementations and an independent computer-algebra oracle. The result is:

* Every algebraic precondition of the 32-way quartic CRT and of the NTT at the split
  modulus is **machine-checked, several of them completely** over their finite
  domains: `q` and the split modulus are **proved prime by a verified Pocklington
  certificate** (not probable-prime tests); `X^128 + 1` is explicitly verified to be
  the product of the 32 stated quartics; each quartic is proved irreducible by
  Rabin's iff-test; the 32 CRT idempotents are checked on all 1024 slot selections;
  `slots` and `glue_crt` are verified to be mutually inverse **on a basis, which is
  the whole domain because both maps are `Z_q`-linear** (§7); the NTT is verified to
  be the evaluation isomorphism and to be multiplicative **on all 16,384 basis
  pairs**, which extends to all inputs because multiplication is bilinear; and both
  production multiplication paths are compared against an independently written
  exact reference.
* What is **not** machine-checked is the whole-system soundness argument, the
  security of the underlying SIS/lattice problem, and a kernel-checked (Lean/Coq)
  proof that the *implementations* refine the mathematical definitions. §8 states
  exactly what each gap is and what tool would close it.
* **One real defect was found**, outside the files T-11 is allowed to edit:
  `balance.build` cannot produce a witness for any balanced spend (§9, D1). It is
  reported, pinned by a strict xfail test, and not repaired. The arithmetic core
  itself (modulus, CRT, NTT, reduction) produced **no counterexample**.

The honest characterisation: this is **machine-checked arithmetic with an
independent oracle**, not a formal proof of the proof system. That is the useful
part of T-11 and the honest part of "if feasible".

---

## 2. Why the scope was narrowed

A full verification of the proof system would mean formalising the SMILE
protocol, its extraction argument, the Fiat–Shamir transform, and the ring/CRT/NTT
semantics, then proving soundness in a proof assistant — a research project
comparable in size to the protocol work itself, and one that would be obsolete the
first time a parameter changes. It would also target the wrong risk: the history of
this exact area is not "nobody proved the protocol", it is *implemented arithmetic
that is correct on the test vectors and wrong on some inputs* — NTT kernels that
are correct for power-of-two-friendly inputs and wrong on a carry, CRT reconstruction
that fails on a boundary, reduction that is off by one for a particular product.
Those are finite, falsifiable claims, and they are cheap to check exhaustively or
against independent implementations.

So the scope taken is the one T-11 names: **modulus, CRT, NTT**, plus the
representation/reduction invariants everything else uses. The next section
enumerates what the code assumes, before saying what was checked.

---

## 3. The arithmetic under test

* `R_q = Z_q[X]/(X^128 + 1)`, coefficients as tuples of 128 integers reduced into
  `[0, q)`. The prototype modulus is `q = 4_294_966_337`, flagged
  `MODULUS_FROM_PAPER = False` because the paper only specifies `q ≈ 2^32`
  ([`params.py`](../radix_core/candidate_b/lattice/params.py):34,35).
* `q - 1 = 2^6 · 3911 · 17159`, so `q ≡ 1 (mod 64)` but `q ≢ 1 (mod 128)`. This
  gives `ord_256(q) = 4`: there is **no** primitive 256th root of unity, so the
  128-point negacyclic NTT does not exist at the prototype modulus. `X^128 + 1`
  nevertheless factors into **32 irreducible quartics** `X^4 - r_i`, so
  `R_q ≅ ∏ᵢ F_q[X]/(X^4 - r_i)`: 32 quartic slots, each a copy of `F_{q^4}`.
* Because the NTT is unavailable there, `ring.mul` dispatches
  ([`ring.py`](../radix_core/candidate_b/lattice/ring.py):93–107) to
  `subring.multiply`: slot map → 32 quartic products → CRT glue. The split modulus
  `q_split = 4_294_962_689` (`q_split - 1 = 2^9 · 17 · 493447`, so a 256th root
  exists) keeps the NTT path alive as a reference *and* exercises the CRT path
  against it, as do the existing tests.
* The implementation surface verified is `ring.py` (`mul`, `mul_naive`, `add`,
  `sub`, `neg`, `scalar`, `centered`, `l2_squared`, `encode`/`decode`),
  `subring.py` (`roots`, `slot(s)`, `g`, `crt_idempotent`, `glue_crt`, `glue`,
  `quartic_multiply`, `slot_multiply`, `from_constants`), `ntt.py` (table
  construction, `forward`, `inverse`, `multiply`) and the base-4 arithmetic in
  `carry.py`/`digits.py` that the balance/range layer uses.

### 3.1 Why "correct on the tests" is not enough here

The existing suite checks multiplication against `mul_naive` on a handful of
random polynomials and checks `slots∘glue` on a handful more. That is exactly the
shape of test that misses the classical failure modes. The checks below attack the
identities from three directions: (a) **complete** finite verification via basis
arguments or exhaustive enumeration, (b) **adversarial** inputs (all-`q-1`
coefficients, monomials at the wrap boundary, slot constants, idempotents,
reduction boundaries, values near `q/2`), and (c) **independent implementations**
(a `2^72`-base Kronecker reference in Python, a `u128`-accumulation reference in
Rust, and Sage's finite-field/polynomial arithmetic).

---

## 4. Assumption inventory: what the code depends on

Each row is a claim the code relies on somewhere; "Where relied on" names the
module without which the claim would not matter. Status codes: **PROVED** =
verified by a proof certificate (Pocklington) or by an iff-theorem applied by
computation; **COMPLETE** = exhaustive over the claim's finite domain, possibly via
the basis+linearity argument of §7; **SAMPLED** = adversarial but not exhaustive;
**ASSUMED** = not machine-checked here; **ORACLE** additionally re-checked in Sage.

| # | Claim | Where relied on | Status | Evidence |
|---|-------|-----------------|--------|----------|
| A1 | `q = 4_294_966_337` is prime. | every inverse (`r_i^-1`, `32^-1`, `d^-1`), the field/slot argument, `b(b-1)=0`, uniqueness of CRT reconstruction | **PROVED** | M2: recursive Pocklington certificate verified in pure Python; independently Sage `is_prime` (proven test) |
| A2 | `q` is odd, 32-bit, `v2(q-1) = 6`, `q mod 256 = 65`; `q_split` is prime with `256 \| q_split-1`. | the whole 32-quartic design; 4-byte encoding | **PROVED / COMPLETE** | M1 (shape, exact powers of two), M2 (primality) |
| A3 | `ord_256(q) = 4`: no primitive 256th root exists at `q`, so the NTT cannot exist there; equivalently `gcd(256, q-1) = 64`. | `ntt.try_transform(q,128) is None`; `ring.mul` must take the CRT path | **COMPLETE** | M1: `q mod 256 = 65`, `q^4 ≡ 1`, `q^2 ≢ 1 (mod 256)`; general fact: order of any 256th root divides `gcd(256,q-1)` |
| A4 | The slot constants `r_i = η^(2i+1)` (`η` a primitive 64th root) are 32 **distinct** values with `r_i^32 = -1` and `∏ r_i = 1`. | `subring.roots`; slot/inverse existence; the power-sum argument behind `g` | **COMPLETE** | F1: all 32 values checked; equality with the odd powers of an independently found `η` |
| A5 | `X^128 + 1 = ∏ᵢ (X^4 - r_i)` exactly over `F_q`. | CRT decomposition; `glue_crt` semantics | **COMPLETE** | F2: explicit independent polynomial product equals `X^128+1`; F4 same at `q = 193` |
| A6 | The 32 quartics are **irreducible** over `F_q`. | "a nonzero slot is a unit"; the `q^-4` extraction probability; `v(v-1)=0` gives 32 bits, not a 128-coordinate idempotent | **PROVED (computational)** | F3: Rabin's irreducibility test (an iff theorem) on all 32 factors at `q` **and** at `q=193`; ORACLE: Sage `is_irreducible` |
| A7 | The 32 quartics are pairwise coprime and squarefree. | Chinese Remainder Theorem (injectivity/surjectivity of `slots`) | **COMPLETE** | F2: all 496 pairwise gcds and 32 squarefree gcds computed over `F_q` |
| A8 | `subring.slot` computes `poly mod (X^4 - r_i)`; `slots` is that map componentwise. | the protocol's "NTT" is this quotient map; inner-product identity | **COMPLETE** (basis + linearity, §7) | C2: all 128 basis monomials against the closed form; random polys against independent Horner reduction; ORACLE: Sage polynomial remainder for all 32 slots |
| A9 | `glue_crt` is the inverse of `slots` for **all** residue vectors and all polynomials. | reconstruction after slotwise multiplication; `from_constants`; idempotent relations | **COMPLETE** (basis + linearity, §7) | C3: both compositions identity on the 128 basis vectors of each 128-dimensional space; C4: agrees with the NTT-based glue at the split modulus; ORACLE: Sage CRT (`Σ c_i e_i mod f`) |
| A10 | The CRT idempotents are `e_i = Σ_t r_i^(-t)/32 · X^(4t)`, select slot `i`, vanish elsewhere, are idempotent and sum to 1. | slot-wise relations (`e·x`), `from_constants`, `slot_amounts` encoding | **COMPLETE** | C1: 32×32 slot selections, closed form, `e_i·e_i = e_i`, `Σ e_i = 1`; ORACLE: Sage `Q_i · Q_i^-1 mod f`; Rust: all 32 slots |
| A11 | `g(y) = 32·(y_0,y_1,y_2,y_3)`, i.e. the power sums of the roots vanish for degrees 1..31; and the inner product of constant lifts is the scalar dot product. | the paper's inner-product identity `<w,w'> = g(Φ^-1(w)Φ^-1(w'))`; range/selector rows | **COMPLETE** for the formula (C5: all 32 power sums + all 128 basis monomials); **SAMPLED** for the inner-product corollary (3 random constant vectors), and it also follows from C2/C3/C5 | C5; ORACLE: Sage power sums and `g` |
| A12 | At the split modulus the NTT is the evaluation isomorphism at the 128 roots `ζ^(2k+1)`: `forward = ev`, `inverse = ev^-1` with normalisation `d^-1`, and `forward(xy) = forward(x)·forward(y)` pointwise. | the NTT reference path; paper Lemma 2.1/2.2 conventions | **COMPLETE** | N1–N4: table identities; `forward` = closed-form evaluation on all 128 basis monomials; `inverse∘forward = id` on the basis; multiplicativity on all 16,384 basis pairs (both sides bilinear); ORACLE: Sage evaluation/interpolation at `ζ^(2k+1)` |
| A13 | `ring.mul` computes the exact negacyclic product on both production paths; reduction is exact (no floating point anywhere). | the entire proof system | **COMPLETE modulo the CRT/NTT theorems** (§7) plus **SAMPLED** equality with two independent references | R1: 78 pairs through the CRT path vs a `2^72`-Kronecker exact reference; R2: 54 pairs at the split modulus across NTT path, CRT path, naive and reference; N5; Rust: 225 adversarial pairs vs two references. The mathematical chain is in §7.3 |
| A14 | All arithmetic outputs are canonical residues in `[0, q)`; `centered` maps to `(-q/2, q/2]`; `l2_squared` is the exact sum of squared centred coefficients. | encoding; norm checks; rejection sampling | **SAMPLED** at boundaries and adversarially (R4, R3, Rust `norms_use_signed_representatives`); canonicality of the arithmetic functions is structural (every function ends in `% q`) | R4; note the `encode`/`decode` asymmetry (O1, §9) |
| A15 | The Rust port agrees with the Python reference coefficient-for-coefficient. | the Rust verifier that the node uses for proofs | **SAMPLED, cross-language** | `experiments/formal_arith/rustcheck`: fixture generated by Python from the real code (roots, idempotents, slots, two products, l2 norm) matched bit-for-bit; Rust-internal identities against two independent references; existing vector tests in `proof_rust` remain the production gate |
| A16 | The same quartic-CRT construction works at a second modulus (`q = 193`: prime, `v2(q-1)=6`, `q mod 256 = 193`) — the path is not special-cased to `q`. | confidence that the CRT code is parameter-generic | **COMPLETE** for the structural claims at `q=193` (F4: prime by trial division, 32 irreducible quartics, product identity, `ring.mul` takes the CRT path and agrees with naive) | F4 |
| A17 | Python's integer arithmetic is exact (arbitrary precision) and `q < 2^32` so 4-byte canonical encoding is faithful. | Python reference implementation; encoding | **ASSUMED** (language semantics; standard) | A2 checks `q.bit_length() == 32`; `decode` rejects `≥ q` |
| A18 | The modulus used is **not** the paper's modulus (`MODULUS_FROM_PAPER = False`). | any claim tying this arithmetic to the security of the published SMILE parameters | **OUT OF SCOPE / recorded** | see `params.py`; this is a parameter-provenance question, not an arithmetic identity |

Anything marked COMPLETE that depends on a *linearity-by-inspection* step is
explained in §7, including which functions are checked for linearity empirically
and what code-level property makes the step sound. "SAMPLED" is never presented as
complete.

### 4.1 What is *not* even assumed by this document

The arithmetic facts above are the substrate of the proof system; they do **not**
imply any of the following, and this document deliberately claims none of them:

* the SMILE extraction/soundness argument, or that the implemented equations are the
  paper's equations (`docs/PAPER.md`, `REVIEW-FINDINGS.md`);
* the hardness of M-SIS/the lattice problem at these parameters (`experiments/estimate_sis*.py`
  is the estimator; no hardness proof exists);
* the security of the challenge space beyond the field argument (A5/A6);
* constant-time behaviour (`docs/C-10-CONSTANT-TIME.md` is the separate analysis);
* wire-format or proof-size correctness (that is `ring_signature._proof_size`,
  `docs/PROOF-BUDGET.md`; the two arithmetic-adjacent defects that motivated T-11
  — a proof-size formula and a `Parameters` width check — live there, are outside
  this document's scope, and are already fixed and pinned by tests in the current
  tree).

---

## 5. What was machine-checked, and how

The runner prints one block per check. Abbreviations: **py** =
`experiments/formal_arith/checks.py`; **test** =
`tests/test_candidate_b_formal_arithmetic.py`; **rust** =
`experiments/formal_arith/rustcheck/tests/arithmetic_identities.rs`; **sage** =
`experiments/formal_arith/sage_crosscheck.py` (Sage 10.10, Python 3.14.10).

### 5.1 Modulus and primality (M1, M2)

* M1 checks the exact 2-adic shape: `q.bit_length() == 32`, `q` odd,
  `(q-1) % 64 == 0`, `(q-1) % 128 == 64`, `q % 256 == 65`, `q mod 128 != 1`;
  `q_split % 256 == 1` and 32-bit; the claimed factorisations of `q-1` and
  `q_split-1` multiply back.
* M2 verifies a **recursive Pocklington certificate** in pure Python. For each
  `n`, `n-1` is completely factored by trial division; every prime factor is
  itself certified recursively; a witness `w` is found with
  `w^(n-1) ≡ 1 (mod n)` and `gcd(w^((n-1)/p) - 1, n) = 1` for every prime
  `p | n-1`. Pocklington's theorem then proves `n` prime. This is a *proof
  certificate*, not a probabilistic test: `q` and `q_split` are proved prime, and
  the certificates for the primes used by the recursive proof are
  `{2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,97,
  257, 373, 3911, 17159, 82241, 493447, q_split, q}`. (Every small prime below 101
  is in the certificate base; the non-trivial ones have witnesses
  `257→3, 373→2, 3911→13, 17159→7, 82241→3, 493447→3, q_split→3, q→3`.)
  Sage's independently implemented `is_prime` agrees, which catches errors in the
  certificate checker itself.
* The old suite only said *probable* prime (`test_candidate_b_lattice.py:14` uses
  a Miller–Rabin test). T-11 upgrades that claim to "proved prime", which matters
  because `b(b-1)=0`, `q^-4` extraction bounds and uniqueness of CRT
  reconstruction all use that `F_q` is a field.

### 5.2 Factorisation and irreducibility (F1–F4)

* F1: the `subring.roots` tuple has 32 distinct entries, each with `r^32 = q-1`,
  product 1, and equals `{η^(2i+1)}` for an independently found primitive 64th
  root `η`.
* F2: multiplying the 32 explicit factors `(X^4 - r_i)` with independent integer
  polynomial convolution gives exactly `X^128 + 1` (coefficient vector
  `[1,0,…,0,1]`). All 496 pairs of factors have gcd 1 over `F_q` and each factor
  is squarefree, so the Chinese Remainder Theorem applies and `slots` is a
  bijection at the level of the decomposition.
* F3: for every one of the 32 quartics, Rabin's test over `F_q` succeeds:
  `x^(q^4) ≡ x (mod f)` and `gcd(x^(q^2) - x, f) = 1` (the only prime divisor of
  4 is 2, so ruling out factors of degree 1 and 2 rules out every proper
  factorisation). This is an *iff* theorem, so the computation is a proof of
  irreducibility per factor. Repeated at `q = 193`, whose factorisation is also a
  genuine instance with the same shape (`q-1 = 2^6·3`, `q mod 256 = 193`).
* F4 additionally confirms that at `q = 193` the library takes the CRT path
  (`ntt.try_transform` is `None`, `(q-1) % 64 == 0`) and `ring.mul` agrees with
  `mul_naive` there. This is the "not special-cased to one number" check.

### 5.3 CRT: idempotents, slot map, glue (C1–C5)

* C1 checks all 32 idempotents against the closed form `r_i^(-t)/32` at `X^(4t)`,
  evaluates **every** idempotent in **every** slot (1024 slot selections), checks
  `e_i·e_i = e_i` through the real multiplication path, and checks `Σ e_i = 1`.
  This is exhaustive over the relevant finite structure.
* C2 checks `slots(X^j)` against the closed-form quotient residue for all 128 `j`,
  and compares `slots` on random polynomials with an independently written Horner
  reduction modulo `X^4 - r_i`. Completeness argument: `slots` is `Z_q`-linear,
  so the 128 basis values determine it on every polynomial (§7).
* C3 checks **both** compositions `slots∘glue_crt` and `glue_crt∘slots` on the
  128-element basis of each space, which is the complete check of the mutual
  inverse property (both maps `Z_q`-linear). Random residues and random
  polynomials are also checked, and additivity is checked explicitly.
* C4 checks the NTT-based `glue` against `glue_crt` at the split modulus on all 128
  basis residues, so the two independently written reconstruction paths agree;
  this is the "two implementations of one map" discipline that catches
  convention/indexing bugs (e.g. slot ordering) rather than arithmetic bugs.
* C5 checks the `g` identity on all 128 basis monomials (complete, since `g` is
  linear) and the 32 power sums explicitly, and samples the constant-lift inner
  product.
* C6 checks `quartic_multiply` against an independent convolution reference for
  every one of the 32 roots on all 16 monomial pairs (complete, since the function
  is bilinear in its two arguments), plus 320 structured/random products. This is
  the building block behind §7.2.
* Sage independently re-derives: the 32 factorisations, all 32 slot reductions as
  polynomial remainders, all 32 idempotents as `Q_i·Q_i^-1 mod f`, `glue_crt` as
  `Σ c_i e_i mod f`, and `g`. The Sage run is a second *implementation* of the
  same definitions in a different computer algebra system; it is the strongest
  available defence against "the Python checker and the Python library share a
  wrong convention".

### 5.4 NTT at the split modulus (N1–N5)

* N1: root primitivity (`ζ^256 = 1`, `ζ^128 = -1`), `ω = ζ^2`, twist and inverse
  twist invert on all 128 entries, bit reversal is a permutation, `d^-1·d = 1`,
  seven stages.
* N2: `forward(X^j)` equals the closed-form evaluation vector
  `(ζ^(j(2k+1)))_k` for all 128 `j`. Because `forward` is `Z_q`-linear, this
  determines it on every polynomial: the check is **complete** for the linear map.
* N3: `inverse(forward(X^j)) = X^j` and `forward(inverse(X^j)) = X^j` for all 128
  `j`; complete for the two linear maps.
* N4: for all 16,384 pairs of basis monomials, `forward(X^i·X^j)` equals the
  pointwise product `forward(X^i)·forward(X^j)`. Both sides are bilinear in the
  two inputs, so the basis-pair check implies multiplicativity for **all**
  `(x, y)`. This is the check that directly targets "NTT correct on vectors,
  wrong for some inputs".
* N5: `ntt.multiply` equals `mul_naive` on adversarial pairs including all wrap
  monomial pairs (`X^i·X^(127)` and `X^127·X^127`); with N2–N4 this is a
  *consequence* of the isomorphism, and the sample is an independent confirmation.
* The mathematical chain from N1–N4 to "the NTT path computes the negacyclic
  product for all inputs" is spelled out in §7.3.
* Sage evaluates a random polynomial at `ζ^(2k+1)` directly in `F_{q_split}` and
  compares with `forward`, and interpolates back through `inverse`.

### 5.5 Ring arithmetic and representation (R1–R4, S1–S3)

* R1: on 12 adversarial polynomials (all 78 pairs), `ring.mul` through the quartic
  CRT equals an **independent exact reference**: a `2^72`-base Kronecker
  substitution computes the integer convolution without carries, folds `X^128 =
  -1`, and reduces. `mul_naive` is checked against the same reference. Products
  are canonical.
* R2: at the split modulus, `ring.mul` (NTT path), `subring.multiply` (CRT path),
  `mul_naive` and the exact reference agree on 54 pairs — the two production
  paths are equal, not just each correct against the naive one.
* R3: ring axioms on the adversarial set: identity, commutativity, associativity,
  distributivity, additive inverse, `X^128 = -1`, scalar/constant consistency.
* R4: boundaries of `centered` (`q//2`, `q//2+1`, `q-1`), `l2_squared` and
  `norm_inf` against direct sums, encode/decode round-trips, `decode` rejection of
  non-canonical and out-of-range bytes. It records O1 (§9) as an unchecked
  precondition rather than a failure.
* S1: base-4 digit and bit packing round-trips over 1,026 amounts, 64-bit bit
  packing/unpacking, and the slot-binary predicate (accepts packed bits, rejects
  a constant-2 slot).
* S2: the base-4 carry relation `a + b + f(X-4) = c` is checked
  coefficient-by-coefficient for **all 32,896 additions below `4^4`** (exhaustive)
  plus 50 random and boundary 64-bit additions; for two terms the carry is binary
  and the top carry is zero on balanced sums; `balance.divide_by_x_minus_base`
  is checked by multiplying its quotient back.
* S3: the balance layer's refusals and the carry quotient arithmetic.
* Rust: the same identities in the production Rust arithmetic, against two
  independent references, plus a bit-for-bit Python↔Rust parity fixture and the
  Barrett reduction analysis (§6, §8).

### 5.6 Counts and runtime

`verify_arithmetic.py`: 25 checks in ~5.4 s; 24 pass, D1 fails (the real defect).
`pytest tests/test_candidate_b_formal_arithmetic.py`: 24 passed, 1 xfailed in
~5 s with the rest of the suite's plugins disabled. `sage_crosscheck.py`: `OK`,
all checks green. `cargo test --release --offline`: 11 tests passed in 0.02 s
(plus crate compilation ~3 s). All deterministic; no network access required;
Rust builds offline because `proof_rust` has no external dependencies.

---

## 6. Independent verification is part of the claim

A machine check is only as good as its checker, and a Python checker written by the
same author as the Python library is a real risk. Three defences are part of the
evidence, not afterthoughts:

1. **A second implementation for every reference value.** The Python checks
   compute expected products with `2^72`-base Kronecker substitution (different
   algorithm from `mul_naive`), expected slot residues with Horner reduction
   (different from the power-sum loop in `subring.slot`), and expected CRT
   reconstruction with the closed-form idempotent formula rather than the
   library's cached idempotents.
2. **An independent CAS oracle.** Sage recomputes primality, factorisation,
   irreducibility, slot reductions as polynomial remainders, CRT reconstruction
   via extended-gcd idempotents, NTT evaluation and `g`. It runs under a different
   Python (3.14.10) as well. Sage is not a dependency of this repository; it is
   the pre-existing environment documented in `docs/ESTIMATOR.md` and used by
   other `experiments/` scripts.
3. **A second language.** The Rust crate consumes the production Rust arithmetic
   through its public API and compares it bit-for-bit against vectors generated by
   the Python code (`make_rust_parity_fixture.py`), and checks the same identities
   against Rust-local independent references. A convention/indexing disagreement
   between the two implementations would show up here even if each passed its own
   tests.

The checker code itself is ~1,300 lines of plain Python (plus a pytest wrapper, a
Sage oracle script and the fixture generator) and ~450 lines of Rust; it is
written to be read alongside this document, and every check returns an
evidence dictionary that the runner prints ("how many objects were checked"), so a
reader can see whether a claim is exhaustive or sampled without reading code.

---

## 7. Why a basis check is a complete check (the linearity argument)

Four checks (C2, C3, C4, N2, N3) verify a function on a basis and then claim "for
all inputs". That is only valid if the function is `Z_q`-linear, so the argument
must be explicit and auditable.

**The functions are compositions of `+`, multiplication by a constant, and `% q`,
with no value-changing control flow.** Concretely:

* `subring.slot` is `Σ_blocks power · poly[4·block + offset] mod q` with `power`
  independent of `poly`; `slots` is its componentwise tuple. Additive and
  homogeneous in `poly`.
* `subring.glue_crt` accumulates `residue[offset] · idempotent[base] mod q`; the
  only branch is `if coefficient:` which skips a zero addend and therefore does
  not change the value. It is linear in the residues.
* `subring.evaluate_slot` is Horner with a fixed point; linear in the residue
  coefficients.
* `subring._glue_ntt` evaluates each residue through the linear `evaluate_slot`
  and applies the linear `ntt.inverse`; linear in the residues.
* `ntt._butterfly` performs a fixed permutation, then additions, subtractions and
  multiplications by constant twiddle factors; linear in the input vector.
  `forward`/`inverse` are compositions of a diagonal twist (constant factors),
  `_butterfly`, and a diagonal normalisation; linear.
* `subring.g` sums `slots`; linear.
* `ring.mul_naive` is bilinear in its two arguments.

Linearity is also checked empirically on random inputs in C2/C3, but the
*completeness* claim rests on the structural property above; a reader who
distrusts it can read the five small functions (`subring.slot`, `glue_crt`,
`evaluate_slot`, `_glue_ntt`, `_butterfly`) in full. This is the standard
"the map is linear, so a basis check is exhaustive" argument, stated rather than
hidden. Where a check is only sampled (R1, R2, N5, S2's 64-bit half), the
document says so (§4 table). In particular, **the 2^256 input space of ring
multiplication is never claimed to be exhaustively tested.**

### 7.1 The CRT inverse is complete

`Φ = slots : R_q → ∏ᵢ F_q[X]/(X^4 - r_i)` is `Z_q`-linear (above) and
`Ψ = glue_crt` is `Z_q`-linear (above). C3 verifies `Φ(Ψ(e_j)) = e_j` on the 128
standard basis vectors `e_j` of the product ring, and `Ψ(Φ(X^j)) = X^j` on the 128
coefficient basis vectors. Linear maps over a field that agree with the identity on
all basis vectors *are* the identity, so `Φ∘Ψ = id` and `Ψ∘Φ = id` on their
domains. The domains and codomains are both 128-dimensional `F_q`-vector spaces
(`q` prime is A1), so this is a complete verification of the inverse property for
all `q^128` possible residue vectors and all polynomials.

`Φ` being the *quotient* map (A8) is verified by C2 on the 128 monomial basis
against the mathematically defined closed form; its linearity makes that complete.

### 7.2 The slot-wise multiplication is correct

`subring.multiply = Ψ ∘ slot_multiply ∘ (Φ × Φ)`. `slot_multiply` applies
`quartic_multiply` in every slot; `quartic_multiply` is bilinear in its two
arguments and C6 checks it on all 16 basis pairs for all 32 roots against an
independent convolution reference (plus structured/random products, and a second
time in Rust against a `u128` reference). `Φ` being a ring homomorphism is not an
extra assumption: it is the quotient map (A8), and
reduction modulo the ideals `(X^4 - r_i)` is a ring homomorphism; the ideals are
pairwise comaximal (A7) and their product is `X^128+1` (A5), so CRT gives both the
homomorphism and the bijectivity. Therefore `Ψ(Φ(x)·Φ(y)) = x·y` for all `x, y`:
the CRT multiplication path is correct as a consequence of the verified building
blocks and the Chinese Remainder Theorem. This is why the sampled comparisons in
R1 are confirmations rather than the load-bearing evidence.

### 7.3 The NTT path is correct

At the split modulus, the roots `ζ^(2k+1)` (`k = 0..127`) are distinct and satisfy
`(ζ^(2k+1))^128 = -1`, so evaluation at each of them is a ring homomorphism
`R_q → F_{q_split}`, and evaluation at all of them is an algebra homomorphism into
the product of 128 fields. N2 verifies that the implemented `forward` equals this
evaluation map on a basis (hence for all inputs, by linearity); N3 verifies
`inverse` is its two-sided inverse on a basis (hence for all inputs); N4 verifies
multiplicativity on all basis pairs, which by bilinearity is a second, independent
confirmation of the homomorphism property. Distinct roots also make the evaluation
map injective (a nonzero polynomial of degree < 128 cannot have 128 distinct roots
in a field), and both sides have dimension 128, so it is an isomorphism. Hence
`inverse(pointwise(forward(x), forward(y))) = x·y` for every pair of polynomials:
the NTT path is correct as a consequence of N1–N4. N5's sampled comparison with
`mul_naive` is a redundancy check on top of that.

### 7.4 What is *not* covered by this style of argument

The argument above proves statements of the form "this implementation computes this
map (over finite fields of this size), and the map has the claimed property". It
does **not** prove that the map is the mathematical object the protocol's
soundness proof uses (that is a paper/implementation correspondence question,
§4.1), it does not prove the Rust `u64`/`u128` code free of overflow (the Python
side has no overflow; §8 covers Rust), and it does not formalise the algorithm in a
proof assistant (§8).

---

## 8. What is not machine-checked here, and what would be needed

These are reported as gaps with a named tool and a stated claim, not hand-waved.
None of them is currently installed; none was added, per the "no heavy dependency"
rule.

1. **A kernel-checked proof (Lean 4 / Coq).** Claim to prove:
   *Lean:* define `R_q`, the 32 quartics, `Φ`, `Ψ`, `quartic_multiply`, the NTT,
   and prove `Φ∘Ψ = id`, `Ψ∘Φ = id`, `Φ(xy) = Φ(x)Φ(y)`, `forward` is the
   evaluation isomorphism, and `ntt.multiply = ring product`. Tools: Lean 4 +
   mathlib (or Coq + math-comp), plus a refinement proof connecting the Python/Rust
   code to the definitions (the hard part — Coq/Lean extraction or a
   verification-oriented language such as F* / Dafny for the implementations).
   Effort: order person-months for the ring layer alone; not installed; not
   attempted. The finite facts of §5 are exactly the lemmas such a development
   would need, so this document is a specification of what to formalise.
2. **A bit-vector proof of the Rust reductions.** Claim:
   `∀ a b < Q, mul_mod(a,b) = a·b mod Q`, with `a·b`, `a·BARRETT_MU` and all
   intermediate `u64`/`u128` values shown not to overflow. Tools: Z3
   (`pip install z3-solver`, ~30–60 MB wheel) or cvc5 for the bit-vector/SMT
   encoding, or Kani / CBMC / Prusti for the Rust code directly. A 64-bit
   nonlinear multiplication is hard for SMT; a realistic plan is the one taken
   here — verify the *numeric preconditions* of the standard Barrett argument
   (`q² < 2^64`, `q·(2^64 mod q) < 2^64`, checked in
   `rustcheck/tests/arithmetic_identities.rs`), exhaustively validate the *same
   reduction scheme* on an 8-bit analogue (`barrett_scheme_is_correct_on_an_exhaustive_small_analogue`),
   and exercise the real function through every public path (the Rust parity and
   multiplication tests). The remaining gap is small but real: it is a
   machine-checked argument, not a machine-checked proof of the compiled code.
   `ruint`-style exhaustive tests over all 2^64 pairs are infeasible.
3. **Exhaustive ring multiplication.** Impossible (2^256 pairs). The substitute is
   §7: verified building blocks + CRT theorem + NTT isomorphism, with adversarial
   sampling against independent references as regression protection.
4. **The protocol's soundness/extraction argument and SIS hardness.** Out of scope
   for T-11; research-level; would need a paper-level proof and review, not a
   solver.
5. **The paper's exact modulus.** Unknown (`MODULUS_FROM_PAPER = False`); the
   arithmetic verified is the prototype's. A reviewer pinning the SMILE modulus
   should re-run this suite with the new constants; nothing here is specific to
   `4_294_966_337` except the two checked primes and the tests' instantiation. F4
   demonstrates the construction at a second prime (`q=193`), which is the
   mechanical evidence that the checks are parameterised rather than memorised.
6. **A general theorem over all admissible moduli.** We verify two instances
   (`q`, `q_split`, plus `q=193` for the structure), not "for every prime
   `q ≡ 1 mod 64, q ≢ 1 mod 128`. That universal statement is the natural Lean
   target and is why item 1 is worth doing eventually; as a *security* matter the
   repository ships one manifest constant, so checking the instance is what
   protects the deployed code.

---

## 9. Defects and observations found

### D1 — `balance.build` cannot produce a witness for any balanced spend (real defect)

Found by check D1 of `experiments/formal_arith/checks.py`. Reproduction:

```python
>>> from radix_core.candidate_b.lattice import balance
>>> balance.build([1000], [500], 500)
radix_core.candidate_b.lattice.subring.SubringError: constant vector must have one entry per slot
>>> balance.build([10, 20], [25], 5)      # also balanced
radix_core.candidate_b.lattice.subring.SubringError: constant vector must have one entry per slot
```

Diagnosis: `balance.build` computes the carry polynomial (128 coefficients, of
which at most the first 31 are non-zero for 64-bit amounts), centres it into
`carry_values` (length 128), and then calls
`subring.from_constants(tuple(carry_values), parameters)`
([`balance.py`](../radix_core/candidate_b/lattice/balance.py):158).
`from_constants` deliberately requires exactly one entry per CRT slot — 32 — so
the call raises for *every* balanced spend. The quotient itself is correct (S2/S3
verify `divide_by_x_minus_base` by multiplying back); the defect is the last
packing step. `carry_low`/`carry_high` two lines above use `_pack`, which pads and
chunks correctly; line 158 should use the same slot-constant packing (or a
`carry_values[:32]` lift if the caller guarantees the carry has degree < 32, which
it can here because amounts are 32 base-4 digits — but `_pack` is the honest
fix).

Impact: **low for the deployed system** — `balance` is a research-prototype module
not imported by `radix_testnet` (grep: only tests and this document's checks import
it), and the note at the bottom of `balance.py` records that the balance
*relations* were deliberately removed rather than shipped. It is nevertheless a
real defect in a public function whose module docstring says "computing the carry
... [is] sound in the coefficient domain", and it is exactly the class of defect
T-11 exists to find: a path no test exercised (`tests/test_candidate_b_balance.py`
only tests refusals). It is pinned by a **strict xfail** in
`tests/test_candidate_b_formal_arithmetic.py` so that fixing it flips the marker;
it was **not repaired** because T-11's write scope excludes `radix_core/`.

### Observations (not failures; recorded so they are not mistaken for verified facts)

* **O1 — `encode`/`decode` asymmetry.** `ring.encode` writes 4 bytes for any
  coefficient below `2^32`, including values in `[q, 2^32)`; `ring.decode` then
  rejects those bytes (`≥ q`). The module docstring's invariant "always reduced
  into `[0, q)`" is therefore not enforced on encode. No in-tree caller passes a
  non-canonical polynomial (all arithmetic functions end in `% q`), but a
  debug-mode assertion in `encode` would make the invariant local. Recorded in
  R4, not treated as a broken identity.
* **O2 — `add`/`sub`/`neg`/`scalar` do not validate degree.** They use `zip`, so
  a malformed (shorter) operand is silently truncated instead of raising; `dot`
  and `mat_vec` do check their shape. All in-tree callers pass 128-coefficient
  tuples, and a wrong-length polynomial would be a bug in the caller, but the
  asymmetry (some functions validate, some do not) is worth knowing.
* **O3 — `SmileParameters.__post_init__` does not check primality or the 2-adic
  shape.** It checks that the modulus is in the expected range but not that it is
  prime or that `64 | q-1` / `256 ∤ q-1`. A composite or wrong-shape modulus would
  make `ring.mul` take the CRT path over a non-field (or raise from `subring`), and
  the `b(b-1)=0` argument would lose its basis. The manifest constant is checked
  here (A1/A2/M1/M2) and the functions fail loudly in many cases, but a cheap
  startup assertion (the Pocklington check takes milliseconds) would turn a
  latent configuration hazard into an immediate error. Not changed (out of write
  scope).
* **O4 — `carry.addition_carry`'s 33rd coefficient is a duplicate.** The loop
  appends the carry-out of each position and then appends the last carry-out
  again (`carry_in` after the loop is unchanged), so the returned tuple is
  `[f_0, …, f_31, f_31]`, not the `[f_0, …, f_31, f_32]` the docstring describes.
  For the module's stated 32-digit inputs this is harmless: a valid balanced
  total has `f_31 = 0`, so the extra entry is zero. For an out-of-contract
  33-digit total, `holds` rejects the relation (which is safe, not silent) but the
  rejection happens for a slightly different reason than the comment claims. The
  existing test `test_the_carry_has_one_more_coefficient_than_the_amount` passes
  for the zero reason. Reported as an observation; the deployed range/balance
  code uses `divide_by_x_minus_base`, not `addition_carry`.
* **O5 — dead check.** `balance.divide_by_x_minus_base`'s
  `if any(value for value in quotient[degree-1:])` can never trigger
  (`quotient[degree-1]` is never assigned). Cosmetic.

### Context: the two defects that motivated T-11

Both were found by hand before T-11 and are **already fixed and pinned** in the
current tree, outside the arithmetic core, and outside this document's scope:
`ring_signature._proof_size` now asks `Proof.encode` for the real length instead of
restating a byte formula ([`ring_signature.py`](../radix_core/candidate_b/lattice/ring_signature.py):207–240
documents the failure), and `ring_signature.Parameters.__post_init__` validates the
matrix width against the *statement's own* `SmileParameters` rather than silently
dropping the check ([`ring_signature.py`](../radix_core/candidate_b/lattice/ring_signature.py):57–82).
They are the reason T-11's scope includes "identities the code assumes" rather than
"the proof system": both were definition/measurement mismatches that a
machine-checked identity would have caught.

---

## 10. Reproduce, record, maintain

### 10.1 Commands and observed results

| Command | Environment | Observed |
|---|---|---|
| `python experiments/formal_arith/verify_arithmetic.py` | Windows, Python 3.12.10, pytest 9.1.1, numpy 2.1.3 present but unused | `VERDICT: 1 of 25 checks FAILED` — the failure is D1; 24 pass, ~5.4 s; exit status 1 because the defect is open |
| `python -m pytest tests/test_candidate_b_formal_arithmetic.py -o addopts="" -q` | same | `24 passed, 1 xfailed in 4.62s` |
| `wsl -d Ubuntu -e bash -lc 'export HOME=/root MAMBA_ROOT_PREFIX=/opt/mamba; cd /mnt/c/Radix && /opt/bin/micromamba run -n est python experiments/formal_arith/sage_crosscheck.py'` | WSL Ubuntu, micromamba `est`, **Sage 10.10, Python 3.14.10** | every section `[ok]`, final `OK` |
| `cd experiments/formal_arith/rustcheck && cargo test --release --offline` | Windows, cargo/rustc 1.99.1 (matches `rust-toolchain.toml`), no network | `11 passed; 0 failed`, compilation ~3 s, test runtime 0.02 s; crate exit code 0 |

The Rust crate was verified to build **offline**: `proof_rust` has no external
dependencies, and the only dependency edge is `radix-lattice = { path = "../../../proof_rust" }`.
Building it writes only inside `experiments/formal_arith/rustcheck/target`
(git-ignored by `**/target/`); `proof_rust/` was not modified.

No SMT solver, headless prover, `hypothesis`, `sympy` or `z3` is installed on this
machine (checked: `pip list` has none of them; no `z3`/`cvc5`/`lean`/`coq`
binaries). That is why §8 lists them as the tools a stronger claim would need.
Sage exists only because the project already documents it for the estimator work;
it is a verification oracle here, not a dependency.

### 10.2 Maintenance

* If `radix_core/candidate_b/lattice/{ring,ntt,subring,params}.py` changes its
  conventions, re-run `verify_arithmetic.py` and the pytest file; if the change
  touches arithmetic at all, run the Sage cross-check too.
* If `proof_rust/src/lib.rs` changes, re-run the Rust crate. If the *fixture
  inputs* change (they are generated by the Python reference), regenerate with
  `python experiments/formal_arith/make_rust_parity_fixture.py` and re-run the
  Rust tests; the parity test deliberately fails when the two sides disagree.
* When D1 is fixed in `balance.py`, the strict xfail in
  `tests/test_candidate_b_formal_arithmetic.py` will fail (strict xfail semantics)
  and must be removed/flipped as part of that fix; that is intentional.
* If the prototype modulus is ever replaced by the paper's modulus, re-run
  everything with the new constants. The checks are written against the constants
  in `params.py` except for the assertions about the 2-adic shape, the explicit
  `q-1` factorisation, and the fixture; those will fail loudly and should be
  updated with a new Pocklington certificate, not skipped.
* `experiments/formal_arith/__init__.py` says this is outside the shipped package;
  nothing here is imported by `radix_core` or `radix_testnet`.

### 10.3 What a reviewer should look at

1. The check code and its evidence output (`checks.py`; the "complete vs sampled"
   labels in §4 and the linearity argument in §7 are the parts that carry the
   weight).
2. D1 and its proposed fix (§9) — the one open defect.
3. The Sage transcript, which is the independent re-derivation.
4. Whether the assumption inventory in §4 is complete for the arithmetic modules:
   additions from other reviewers are the most likely way this document is
   incomplete, not a bug in the checks.

---

## 11. The T-11 decision (done-when clause)

T-11 says "if feasible" and its done-when clause is *"the decision is recorded and,
if done, the proofs are reviewed."* This document records the decision:

> **Decision.** Full formal verification of the proof system is not feasible in
> this project at this stage and is not attempted. Verification is scoped to the
> arithmetic identities the proof system rests on. That scope is feasible with the
> tooling already available: it has been machine-checked exhaustively where the
> domain is finite (prime certificates, factorisation, irreducibility, CRT
> idempotents, CRT inverse via a basis, NTT evaluation/inverse/multiplicativity via
> a basis), adversarially where it is not (multiplication paths, reduction
> boundaries), cross-checked against an independent computer-algebra system
> (Sage 10.10) and against the Rust port. The arithmetic core produced no
> counterexample; the check found one real defect elsewhere (`balance.build`, D1),
> which is reported and pinned. The programme is maintenance-cheap (one runner,
> one pytest file, one Rust crate) and re-runnable in under ten seconds.
>
> **Not claimed:** a proof of the proof system, SIS hardness, or kernel-checked
> correctness of the implementations. Those need the tools in §8, principally a
> Lean 4/mathlib formalisation and a bit-vector/taint analysis of the Rust
> reductions, and would be a separate, larger piece of work.

**"Proofs are reviewed" status:** not yet. The machine checks and this document are
the reviewable artefact; a second reviewer (ideally someone who did not write
`checks.py`) should read §4, §7 and §9 before T-11 is ticked. The only part that is
a *proof* in the strict sense is the Pocklington certificate (M2) and the
iff-theorem applications (F3); the rest is exhaustive/adversarial computation
against independent references, and §4 is careful to say which is which.

---

## Appendix A — check inventory

| ID | What it establishes | Where |
|----|---------------------|-------|
| M1 | modulus 32-bit shape, `v2(q-1)=6`, `ord_256(q)=4`, no 256th root, split modulus shape | `checks.py::check_modulus_shape` |
| M2 | recursive Pocklington primality certificates for `q`, `q_split` | `checks.py::check_modulus_primality_certificate` |
| F1 | slot constants are the 32 roots of `Y^32 = -1` | `checks.py::check_root_table` |
| F2 | `X^128+1 = ∏(X^4-r_i)`, factors coprime and squarefree | `checks.py::check_factorisation` |
| F3 | all 32 quartics irreducible (Rabin) at `q` and `q=193` | `checks.py::check_irreducibility` |
| F4 | second modulus `q=193`: same structure, CRT path taken, multiplication agrees | `checks.py::check_toy_modulus` |
| C1 | 32 idempotents: closed form, 32×32 slot selection, idempotence, sum = 1 | `checks.py::check_idempotents` |
| C2 | `slots` is the quotient map (128 basis + random Horner) | `checks.py::check_slot_map` |
| C3 | `slots∘glue_crt = id`, `glue_crt∘slots = id` (all inputs via basis+linearity) | `checks.py::check_glue_inverse` |
| C4 | NTT glue and CRT glue agree at the split modulus | `checks.py::check_glue_paths_agree` |
| C5 | `g(y)=32·(y_0..y_3)`, root power sums, constant-lift inner product | `checks.py::check_g_identity` |
| C6 | `quartic_multiply` exact on the 16 monomial pairs for all 32 roots | `checks.py::check_quartic_multiply` |
| N1 | transform tables (root, twists, bit reversal, normalisation) | `checks.py::check_transform_tables` |
| N2 | `forward` = evaluation at the roots (128 basis + direct evaluation) | `checks.py::check_forward_is_evaluation` |
| N3 | `inverse` is the inverse of `forward` (basis, both orders) | `checks.py::check_inverse` |
| N4 | `forward` multiplicative on all 128×128 basis pairs | `checks.py::check_forward_homomorphism` |
| N5 | `ntt.multiply` = naive convolution on adversarial/wrap pairs | `checks.py::check_ntt_multiply` |
| R1 | CRT multiplication = independent Kronecker reference (12 polys, 78 pairs) | `checks.py::check_ring_mul_prototype` |
| R2 | NTT path = CRT path = naive = reference at the split modulus | `checks.py::check_ring_mul_split` |
| R3 | ring axioms on the adversarial set | `checks.py::check_ring_axioms` |
| R4 | centred/norm/encode/decode canonicality boundaries; O1 recorded | `checks.py::check_canonical_representatives` |
| S1 | base-4 digit/bit packing round-trips, slot-binary predicate | `checks.py::check_digit_packing` |
| S2 | carry relation exhaustive below `4^4` + 60 64-bit additions | `checks.py::check_carry_relation` |
| S3 | balance refusals + `divide_by_x_minus_base` quotient relation | `checks.py::check_balance_refusals` |
| D1 | **the defect**: `balance.build` fails on every balanced spend | `checks.py::check_balance_builder_balanced_spend` |

## Appendix B — the formal statements a proof assistant would receive

Stated over `F_q`, `q` the prototype modulus; `d = 128`, `n = 32`, `e = 4`.

1. `q` prime, `q ≡ 1 (mod 64)`, `q ≢ 1 (mod 128)`, `q < 2^32`.
2. Let `η` have order 64, `r_i = η^(2i+1)`. Then the `r_i` are distinct and
   `∏_i (X^4 - r_i) = X^128 + 1` in `F_q[X]`.
3. Each `X^4 - r_i` is irreducible, so `K_i := F_q[X]/(X^4 - r_i)` is a field and
   `Φ : R_q → ∏_i K_i`, `Φ(f) = (f mod (X^4 - r_i))_i`, is an `F_q`-algebra
   isomorphism.
4. `e_i = Σ_t r_i^(-t)/32 · X^(4t)` satisfies `Φ(e_i) = (0,..,1,..,0)` (1 in
   component `i`) and `Σ_i e_i = 1`; `Φ^-1(c) = Σ_i c_i e_i`.
5. At the split modulus: let `ζ` have order 256. `E(f) = (f(ζ^(2k+1)))_k` is an
   `F_q`-algebra isomorphism (evaluation), and the implemented `forward` equals
   `E`; `multiply(x,y) = E^-1(E(x)·E(y))` is the ring product.
6. `g(Φ^-1(v)) = 32·(v-sum in compressed coordinates)` and the power sums
   `Σ_i r_i^t = 0` for `1 ≤ t ≤ 31`, `= 32` for `t = 0`. (This is the identity
   behind the paper's `<w,w'> = g(Φ^-1(w)Φ^-1(w'))`.)
7. `mul_naive`/`ring.mul` compute the unique `h` with
   `h ≡ x·y (mod X^128+1, q)`; all outputs are in `[0,q)`; Rust `u64`/`u128`
   intermediates do not overflow and Barrett reduction returns `a·b mod q`.

Items 1–6 are machine-checked here in the sense of §5–§7; item 7 is partly
machine-checked (Python exact; Rust via boundaries, analogue and parity) with the
gaps in §8. A Lean development would restate 1–6 and prove 7 at the implementation
level.
