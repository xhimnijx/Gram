# Route (ii) — the fully-splitting modulus component of the costing

> **Status: cost record, not a plan, commitment or claim.** Route (ii) is [D15](DECISIONS.md)'s named
> fallback: a fully-splitting modulus + the Esgin–Nguyen–Seiler ULP ([15], ePrint 2020/518) + the
> Lyubashevsky–Nguyen–Seiler integer relations ([25], ePrint 2020/1183). This file costs **only the
> modulus component**; the ULP, statement, implementations and fork are
> [`ROUTE-II-IMPLEMENTATION.md`](ROUTE-II-IMPLEMENTATION.md)'s. **FA** = formula arithmetic over
> transcribed constants, not a measurement; **EXACT** = exact integer computation on a 32-bit prime.
> No estimator was run for this file and no proof was written; nothing is wired. The numbers are the
> output of [`splitting_modulus_check.py`](../experiments/route_ii/splitting_modulus_check.py)
> (standard library, 36 checks, exit 0) or labelled citations. Route (ii) is not adopted and no
> claim follows.

## 1. The requirement, and why the shipped modulus cannot meet it

Route (ii)'s proof systems are stated for **fully splitting** rings: `q ≡ 1 mod 2d`, so that
`R_q = Z_q[X]/(X^d+1)` splits into `d` copies of `F_q`. With `d = 128` that is `q ≡ 1 mod 256`.
[15]'s ULP proves `Z_q`-linear relations on committed coordinates slot-by-slot in scalar fields,
and [25]'s range and addition relations are coefficient-wise in the slot fields; a partially split
ring puts a quartic CRT in the middle, where the ULP's relations are not expressible
([ZK-CONSTRAINTS.md](ZK-CONSTRAINTS.md) §3.4,
[CONFIDENTIAL-V2-A11-ANALYSIS.md](CONFIDENTIAL-V2-A11-ANALYSIS.md) §4(d)).

**The shipped modulus fails the hypothesis — EXACT.** `q = 4,294,966,337` is prime;
`q mod 256 = 65`, `q mod 128 = 65`, `q mod 64 = 1`; `ord_256(q) = 4`;
`q − 1 = 2^6 · 3911 · 17159`; `X^128+1 = ∏(X^4 − r_i)` with all 32 quartics irreducible (Rabin);
the largest NTT it admits is 64 points. There is no primitive 256th root, no 128-point NTT, no
`F_q` slot. The shipped ring is 32 `F_{q^4}` fields, which is exactly what makes its `q^-4` margin:
the slot degree is `d/l = ord_256(q) = 4`, the order of the Frobenius on a slot, so a full-uniform
residue hits a prescribed slot value with probability `q^-4 = (q^-1)^4`. Route (i) **cannot** add
the [15]/[25] machinery here; route (ii) is a hard fork of the ring, not a flag
([DECISIONS.md](DECISIONS.md) D15; [PAPER.md](PAPER.md) §5.3 records that the shipped set holds a
*conjecture* where the split modulus holds the literature's theorem, since module-LWE hardness
proofs are stated for `q ≡ 1 mod 2n`). The trade: route (ii) buys ULP expressivity and the
parameter hypothesis, and gives up the free `q^-4` margin; §4 buys it back arithmetically.

## 2. Candidate `q`: constraints, search, choice

**Constraints.** `q` prime; `q < 2^32` (the tree's `u32`/`u64` ring arithmetic); `2d | q − 1`
(`v2(q−1) ≥ 8`) so a primitive 256th root exists and `X^128+1` has 128 distinct linear factors;
`ord_256(q) = 1`; `q` large — each `q`-bit is **4 bits** on every `q^-4` term, while the M-SIS
determinant moves only ~0.3 bits per `q`-bit for `A`/`B0` (FA, §5); and `q` above every response
bound once the widths are re-derived.

**Search — EXACT.** The first six qualifying primes below `2^32` are `4,294,962,689`,
`4,294,961,921`, `4,294,957,057`, `4,294,955,009`, `4,294,954,753`, `4,294,953,473` (within 14 KB
of `2^32`); the first six above `2^30` are `1,073,748,737`, `1,073,750,017`, `1,073,753,089`,
`1,073,754,113`, `1,073,755,393`, `1,073,759,233`. Window counts: 365 and 408 primes
`≡ 1 mod 256` in the `2^20`-wide windows at each end (expected ≈381; numbers coprime to 256 carry
twice the average prime density). The window is not empty.

**The tree already holds the natural pin.** `params.SPLIT_PROTOTYPE_MODULUS = 4,294,962,689`
(`= 2^32 − 4607`) is the largest qualifying prime below `2^32`: prime, `≡ 1 mod 256`,
`ord_256 = 1`, `v2(q−1) = 9`, 128 verified linear slots. It is the NTT reference ring the tree
already cross-checks against — but `SMILE_SPLIT` is **not** a route-(ii) parameter set: it keeps
`subring_dimension = 32` (§3). A `q ≈ 2^30` alternative costs 8 bits on every `q^-4` term
(`p ≈ 1.45/q`, so the `32p^4` floor falls from `2^-120.6` to ≈`2^-112.6`, FA extrapolation) for
under 0.65 bits of M-SIS determinant (FA, §5). Pin the largest surviving `q`; the toy scans both
ends and a `2^20` window at each exactly.

## 3. The slot structure change: 32 quartic → 128 linear

| | shipped `q` | fully split `q` |
|---|---:|---:|
| `X^128+1` factors | 32 quartics | 128 linears |
| slot field / count `l` | `F_{q^4}` / 32 | `F_q` / 128 |
| `ord_256(q) = d/l` | 4 | 1 |
| `Aut_{F_q-alg}(R_q)` | `(Z/4)^32 ⋊ S_32` | `S_128` |
| log2 order of `Aut` | 181.66 | 716.16 |
| coefficient isometries | 128 | 128 |
| kernel of `G` on slots | 4 | 1 |
| max NTT length | 64 | 256 (512 at the pinned candidate) |

The **isometry count does not change**: `{σ_k : X ↦ X^k, k odd} ≅ (Z/256)^*`, order 128, element
orders `{1,2,4,8,16,32,64}` in both regimes. The full automorphism group explodes from
`4^32·32! = 2^181.66` to `128! = 2^716.16`, but almost all of it is norm-distorting and unusable for
a bounded witness (§6).

The change reaches past the algebra:

1. **`l` is also the set-membership tensor branching factor.** The tree proves `A·s = pk_ι` for
   `n = l^m` members ([tensor.py](../radix_core/candidate_b/lattice/tensor.py); the ring size is
   `32^m`). Fully split, `l = 128`, so the ladder is `128, 16,384, 2,097,152`; the deployed
   **1,024-member ring is not on it**. 128 is too small for anonymity; 16,384 costs 16× the ring
   statement (`12,582,912 B → 201,326,592 B = 192 MiB` per input, FA) and 16× the set-matrix work,
   which is linear in ring size. A statement re-design, not a re-run.
2. **Binaryness dimension.** `v(v−1) = 0` forces 128 binary coordinates instead of 32; the
   slot-constant messages, the `alpha` index checks and the tensor dimensions change with it.
3. **Extraction arithmetic.** Per-slot marginal `q^-4 = 2^-128` → `q^-1 = 2^-32`; the conjunction
   `32q^-4 = 2^-123` → `128/q = 2^-25` (paper ternary marginal: `32p^4 = 2^-120.6` →
   `128p = 2^-24.4`): **94–98 bits lost** (FA/EXACT). SMILE's Theorem B.1 threshold `32p^{d/l}`
   becomes `32p = 2^-26.4`, not `2^-120.6` — **the theorem does not transfer**. Route (ii) needs
   [15]/[25]'s weak-opening extraction with `k` conjugate challenges: the rewritten extraction
   [C-1](C-1-VALUE-BINDING.md) §5 names, and it is unwritten.
4. **Implementations.** `subring.slots`, the quartic CRT and `proof_rust/src/lib.rs`
   (`SLOT_DEGREE = 4`, `SLOTS = 32`) are quartic-specific; the scalar/NTT path replaces them.
   Python already has `ntt.py` and `_is_unit` branches on NTT existence; the Rust port does not.

## 4. Galois amplification: formula, limits, verdict

**Formula ([25] Appendix A.3).** Let `σ = σ_{2l/k+1}` have order `k·d/l`. Combining the `k`
conjugate challenges `σ^0(c), …, σ^{k−1}(c)` with independent coefficients `φ_i` turns soundness
`q^{-d/l}` into `q^{-k·d/l}`, at `k` masks/responses; fully split, `d/l = 1`, so the exponent
multiplier is `k`. The usable `k` divide `2l = 256` with `ord_256(2l/k+1) = k`:
`k ∈ {1, 2, 4, 8, 16, 32, 64}` — `k = 128` gives `σ_3` of order 64, so the multiplier is **capped
at 64**, not 128, though the group has 128 elements. [25]'s Figure 8 size formula multiplies its
response term by `k`, so `k = 4` costs 4× the response/mask component and `k = 8` costs 8×.

**Arithmetic (FA).** Target `T = 2^-120.6`, SMILE's knowledge-error floor at the shipped
parameters — the only level to restore; no 128-bit line exists there
([SOUNDNESS-PROOFS.md](SOUNDNESS-PROOFS.md) §7).

| `k` | `32·p^k` | `128·p^k` | `32·q^-k` | `128·q^-k` |
|---:|---:|---:|---:|---:|
| 1 | `2^-26.4` | `2^-24.4` | `2^-27.0` | `2^-25.0` |
| 2 | `2^-57.8` | `2^-55.8` | `2^-59.0` | `2^-57.0` |
| **4** | **`2^-120.6`** | `2^-118.6` | `2^-123.0` | `2^-121.0` |
| **8** | `2^-246.2` | `2^-244.2` | `2^-251.0` | `2^-249.0` |

* `k = 4` restores `32p^4 = 2^-120.6` **exactly** — equality with the floor, no margin — and the
  128-slot `c*`-unit conjunction is then `2^-118.6`, 2.0 bits *above* the floor.
* `k = 8` gives ample margin, and is the smallest usable `k` that also puts the conjunction below
  the floor under the paper's marginal.
* With the exact full-uniform marginal `q^-1`, `k = 4` already gives `128q^-4 = 2^-121.0` (0.4 bits
  below); `p` is the honest ternary stream.
* Required multiplicative amplification: `2^94.2` (threshold) / `2^96.2` (conjunction). The boost
  supplies `2^{31.4(k−1)}`; `k = 4` gives `2^94.2` exactly.
* **Pessimistic reading.** If "amplified with Galois automorphisms" meant only a multiplicative
  factor `|G| = 2^7`, then `128p = 2^-24.4` becomes `2^-31.4`, **89.2 bits short** of the floor.
  That reading cannot reach the target; only the exponent-multiplying [25] boost can.

**Verdict, labelled.** The amplification **can reach the target**: `k = 4` restores the floor
exactly, `k = 8` adds margin, and the automorphism *count* is not the obstruction (cap 64 ≫ 4). But
(a) it is a different protocol — `k` conjugate answers plus `φ` challenges, a `k×` response cost;
(b) the transfer to SMILE's per-challenge accounting and the weak-opening extraction is
**unwritten** — the new extraction argument (C-1 §5, [15] Theorem 4.1, [25] §A.3) this document does
not supply; (c) every counted challenge must be boosted, not just `c`/`c'` (§7); (d) only the 128
isometries are usable; the rest of `S_128` is not norm-preserving. The arithmetic is unambiguous;
the theorem is not there yet.

## 5. Estimator impact (C-2): what must be re-run

`q` enters a module-SIS instance only through the covolume: with `ρ` rows and `m` columns of ring
elements, `det^{1/n} = q^{ρ/m}` (FA). `q = 2^30` vs `2^32` moves it by 0.62 bits (`A`, `q^{4/13}`),
0.65 (`B0` at `W = 31`, `q^{10/31}`), 0.12 (`B0-V2-C1` at `W = 162`, `q^{10/162}`), 1.71 (`B_c`,
`q^{18/21}`) and 1.81 (`[B_c;b_c]`, `q^{19/21}`). At ~0.3 bits of price per bit of target that is a
few tenths of a bit: **the modulus bit size is a soundness-margin lever, not an M-SIS lever.** The
strong lever is the response width, as the two committed B0 anchors show: `2^153.9` at `W = 31` and
`2^122.06` at `W = 162` ([ESTIMATOR.md](ESTIMATOR.md); `docs/vectors/estimator-sis-v2.json`) —
generic-attack estimates only, with the project's ±15-bit band, not a security level.

So **nothing may be reused** (D14 rule, [CONFIDENTIAL-V2-PRICING.md](CONFIDENTIAL-V2-PRICING.md)
§5). C-2 must re-run, at the new `q` and widths, both ADPS16 and MATZOV, into a fresh committed
JSON: `A` (512×1664 if the key matrix is), `B0` at the ULP statement's widths, `B_c`/`[B_c;b_c]` or
their ULP replacements, and any SIS instance internal to the ULP and Figure-12's auxiliary
commitment. Every row needs label, exact `n×m`, target formula and provenance, estimator commit and
script path. The C-17 caveat applies with more force: the estimator prices a generic lattice, not
the split ring's structure.

## 6. C-17-style structural risk: the ring is more structured

C-17's result — `Aut(Λ⊥(A)) ∩ H = ⟨T⟩ ≅ Z/256`, at most 8 bits under the most favourable
enumeration accounting — is computed for the quartic ring and **does not transfer**. The HAWK
lesson still does not apply in its original form: HAWK's break is a LIP key-recovery search over
isometries, where the automorphism group divides the search space; M-SIS searches for one short
vector in a fixed lattice, and isometries multiply solutions without reducing the work of finding
one ([C-17-STRUCTURAL.md](C-17-STRUCTURAL.md) §6). The enlarged `128!` group is a new object, not
the HAWK mechanism, and the quantitative work must be redone for the linear ring. The new analysis
must check:

1. **Ring facts and groups** — §3 above: 128 linear slots, `S_128`, and `G` now acting
   **regularly** (kernel 1, no fixed slot) rather than with the quartic ring's order-4 kernel.
2. **The CRT decomposition and lift** — the mod-`q` code splits into 128 scalar `q`-ary systems with
   a `128×128` Vandermonde instead of `I_4 ⊗ V`; per-slot kernels are `F_q`-vector spaces
   (`ℓ − k = 9` for `A`). C-17 §4's measured lift facts (`2^35.5` lifted norms vs a `2^17.56`
   target, the `2^18` gap, `2^-29533` hit probability) must be recomputed for the 128-slot
   combination search: same argument shape, new constants.
3. **`Aut(Λ⊥(A))` for the actual `A`**, with `H = ⟨T⟩ ⋊ G`; the rotation `⟨T⟩ ≅ Z/256` is
   unchanged (present for every module lattice; worth at most 8 bits in the enumeration model).
4. **The challenge/Galois interaction** (C-17 §10 item 6, never analysed): `G` now acts freely on
   128 slots and the marginal is `q^-1`, so related-challenge/grinding strategies must be analysed
   as a soundness question, not assumed harmless by the old `q^-4`.
5. **M-LWE/hiding, non-isometric automorphisms, specialised module algorithms** — C-17 §10 items
   2, 7, 8, unchanged in kind and unaddressed here.

The expected answer is "same order, no new leak", but the 8-bit bound is a quartic-ring fact and
must be recomputed, not inherited.

## 7. Challenge-space and α-slot impact

The α/β/η challenges are full-uniform `R_q` draws; their per-constraint marginal is exact `q^-4` at
the shipped modulus and becomes `q^-1` fully split, so the 141/203-root table of
[ALPHA-SLOTS-V2.md](ALPHA-SLOTS-V2.md) becomes `141/q = 2^-24.86` / `203/q = 2^-24.33` — not a
soundness level. Every counted challenge must be Galois-boosted (`k = 4` restores `2^-120.86` /
`2^-120.33`, exactly the shipped table; `k = 8` gives `2^-248.9` / `2^-248.3`), **or** the relation
set must be replaced by [25]'s integer machinery so fewer challenges are counted. The table must be
**regenerated, not scaled** (ALPHA-SLOTS-V2 §5). The `c`/`c'` streams are ternary, so their marginal
is `p`, not `q^-1`: SMILE's `32p` threshold and the `c*`-unit/tag condition `128p` are re-derived,
not copied.

Fiat–Shamir follows: new draws and labels, `k` conjugate answers per boosted challenge, new byte
lengths, transcript order and statement digest, Python/Rust parity, a hard fork. The floor does not
vanish: `32p^4 = 2^-120.6` is SMILE's knowledge-error cap, and the modulus change does not remove
it. The boost, if written, would raise the exponent in principle — the unwritten theorem again —
and no 2^-128 claim is supported either way.

## 8. The exact parameter search that must be run

The toy scripts the checks; the real search is C-2/W4 work
([ROUTE-II-IMPLEMENTATION.md](ROUTE-II-IMPLEMENTATION.md) §2). It must:

1. **Pin the final constraint list** — prime, `q < 2^32`, `q ≡ 1 mod 256`, `v2(q−1) ≥ 8`,
   `ord_256(q) = 1`, 128 distinct linear factors, every response bound below `q` after the widths
   are re-derived, and the 128-point negacyclic NTT (`256 | q−1`).
2. **Scan the allowed range** for the largest `q` (or a justified window), not only the ends.
3. **Record** `q`, `q−1`'s factorisation, a generator, the primitive 256th root, the 128-root
   verification, the NTT length, the Aut/isometry data, the marginal table and the boost table.
4. **Run the same checks on the shipped `q`**, so "cannot reuse it" is machine-checked.

The toy is not a parameter set: it fixes no ULP message counts, widths, pads, labels or extraction
theorem; it establishes that the modulus window exists and what the arithmetic says.

## 9. What could make route (ii) fail at the parameters stage

1. **Width/boost interaction on M-SIS.** The `k`-fold boost multiplies the response width, and B0's
   price is steep in width (`2^153.9` at `W = 31` vs `2^122.06` at `W = 162`). If the ULP + boost
   layout lands B0 materially below `2^128`, the binding margin fails whatever the expressivity.
   Price this before building anything.
2. **The extraction transfer.** The target is reachable only via the exponent-multiplying [25]
   boost; the factor-`|G|` reading is ≈89 bits short, and a partial boost (only `c`/`c'`) leaves the
   α-slot term at `2^-24.9`. The written argument must cover the extraction, the `c*` unit and
   every counted challenge.
3. **`q` pinned too low.** Each `q`-bit costs 4 bits of `q^-4` margin; `q ≈ 2^30` puts the floor at
   ≈`2^-112.6` (FA extrapolation), below the shipped floor. The largest qualifying prime,
   `4,294,962,689`, is the natural pin.
4. **The ring-size ladder.** `l = 128` gives `128/16,384/…`; 1,024 is unavailable, 16,384 costs a
   192 MiB per-input ring statement and 16× verification work, 128 is too small for anonymity. If
   the composition has no usable fixed point, route (ii) fails on the statement.
5. **"Same code, new parameters" is false.** `l`, the tensor logic, the α-slot counts, the
   transcript, the Rust port and the vectors all change; the effort estimate must not assume reuse.
6. **Structural risk.** If the split ring yields a slot-decomposition attack or a challenge-grinding
   route at the `2^-25` marginal, route (ii) dies on structure; C-17 must be redone, not assumed.
7. **The knowledge-error floor.** A 2^-128 claim would need the boost argument to raise SMILE's
   `32p^4 = 2^-120.6` floor (possible in principle, unwritten); otherwise route (ii) buys
   expressivity, not a higher security level.
8. **Deployment constraints.** Any further arithmetic requirement (a larger NTT, or [15]/[25]'s own
   choices for their published sizes) changes the candidate intersection; the toy shows the `2^32`
   window is available, not that the final intersection is.

## 10. What this document is not, and reproduction

Not a proof, plan, schedule, commitment or security claim, and not a price for the ULP, statement,
implementations or fork: formula arithmetic over transcribed constants plus exact 32-bit integer
checks; no estimator was run for it and no extractor was written. Route (ii) remains D15's fallback
and D17's costed alternative; the repository holds [25] and the SMILE paper but **not [15]**
([ROUTE-II-IMPLEMENTATION.md](ROUTE-II-IMPLEMENTATION.md) §0).

```
python experiments/route_ii/splitting_modulus_check.py
```

Standard library only; it prints the shipped-modulus checks, the candidate search, the
slot/automorphism table, the marginal and amplification tables, the C-2 determinant arithmetic and
`RESULT: all 36 expected checks behaved as stated`, and exits 0. This document's numbers are its
output; if the two disagree, the script is right and this file is corrected.
