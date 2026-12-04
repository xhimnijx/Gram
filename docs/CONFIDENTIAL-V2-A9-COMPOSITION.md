# Confidential V2 — A9: the two-relation composition (adopted as the design record by D18)

> **Status: the composition was adopted as the design record by DECISIONS D18 (2026-12-04); no claim.** This
> writes the composition A9 names, closing the *words* gap; the round-2 review found no attack on C-1 beyond
> the naive one it closes, but the joint extraction lemma and prover mirror remain unwritten. Original note:
> of PLAN C-28 / review finding A5. It is not a proof, measurement or security estimate: every number is
> **formula arithmetic** on constants quoted from the tree (`radix_core/candidate_b/lattice/v2_statement.py`,
> `radix_core/candidate_b/lattice/setmembership.py`, `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3.7). Nothing is
> implemented, activated, reviewed or claimed (V2 status: `docs/CONFIDENTIAL-V2-ASSUMPTIONS.md` §8). The
> companion `experiments/confidential_v2/composition_model.py` models check algebra at toy scale only. No
> tracked file was changed.

A5 records that design §3.3 invokes "independent challenge streams ... as the independent-relation mode does"
and "two relaxation factors `c_1*, c_2*`", while (i) that mode is a `LinearRelation` **η** challenge, not a
per-relation SMILE first challenge; (ii) one SMILE Fiat–Shamir instance has exactly one `c'`, hence one
relaxation difference `c*`; and (iii) the adopted 48-row / 68-witness single-recursion layout cannot select two
ring indices. The 163,328 B estimate mixes the arithmetic of two different compositions.

## 1. What is unspecified today

| Item | The open question | What the tree actually supports |
|---|---|---|
| **Verifier identity** | One equation over the stacked 48-row relation, or two Fig. 9 checks inside one instance? | Nothing states it: `v2_statement.py` gives the stacked *layout*; `transaction_statement.py` checks residuals and labels A9 "assumed". |
| **Descents** | One set-matrix recursion over 48 stacked rows, or one descent per relation? | One: `_set_matrix` builds `P` from one ring and one index vector, so one `v` forces both inputs to the same index; an independent pair needs a `1024²`-column set matrix (≈12.9 GB, formula arithmetic). **Two descents are required.** |
| **`c'` streams** | One first challenge for both descents, or two independent draws? | One: one `challenge_prime`, drawn once; `z'` is one 68-component response (two 34-component slices). Two draws in one transcript is a **new Fiat–Shamir variant** whose forks/error terms must be specified first. |
| **`c*`** | Shared, or independent `c_1*, c_2*`? | One instance gives one `c'`, hence one fork difference `c*` (L1 in `docs/SOUNDNESS-PROOFS.md` §3), shared by both relaxed equations; independent factors need §5's fallback. |
| **η / ω** | How do the descents' checks and the relation challenges compose? | `η` is the `LinearRelation` layer (drawn after `h`, before `psi`, one per relation; survivor `-c²·Σ η_kρ_k`), and cannot separate the descents, which are not `LinearRelation` objects. `ω` is one committed full polynomial per check equation; one shared `ω` is the naive composition the toy breaks. |

The arithmetic each choice implies (κ = 10, λ = 10, `k = 24`, `m = 2`, coin width 21):

| Option | rows | cols | witness | `W_0` | `z` | `z'` | components | proof B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| D0 — one descent over 48 stacked rows | 48 | 68 | 68 | `κ+λ+48+2m+1` = 73 | 157 | 68 | 204 | 163,328 |
| D1 — two descents, one instance (**proposed**) | 48 | 68 | 68 | `κ+λ+2(k+2m+1)` = 78 | 162 | 68 | 204 | 165,632 |
| D2 — two descents, two `c'` streams (fallback) | 48 | 68 | 68 | 78 | 162 | 68 | 204 | 165,760 |

D0 is internally inconsistent: its component formula budgets ten per-descent auxiliaries (`2·(m+(m-1)+g+ψ) = 10`)
but its `W_0` formula budgets five (one descent); the halves disagree by `2m+1 = 5`, the one-vs-two-descent
difference. D1/D2 keep the stacked rows/columns/witness bookkeeping (`M_tx = diag(M,M)` is 48×68, witness 68);
the *instance* widths `W_0, z` and the `h/ω` line change.

## 2. Proposed composition C-1: one instance, two descents, one `c'`, one `c*`

### 2.1 Statement, witness, instance

Public: the anchor; two ordered rings `E^(1), E^(2)` of 1,024 members, member `j` of ring `i`
carrying the 24-row extended member vector

```
E^(i)_j = (P_j^(i),  T_i,  t_{0,j}^(i) − T_{0,i},  u_j^(i) − t'_i)  in R_q^24,
```

with `T_{0,i}, t'_i` the proof's committed anchors (fixed before `c'`); the tags; the four coins (two
derived); the fee; the shape. The matrix is the adopted one:

```
M = [ A   | 0   ]  4 rows      witness w_i = (s_i, rho_w,i) in R_q^34,  rho_w,i = rho_iota,i − rho_tilde_i
    [ A'  | 0   ]  1 row       stacked M_tx = diag(M, M),  w = (w_1, w_2) in R_q^68
    [ 0   | B_c ] 18 rows
    [ 0   | b_c ]  1 row
```

and the extracted relations are `M·w_i* = c*·E^(i)_{iota_i}` for the **same** `c*` (L1 on the two disjoint
witness slices; §4 item 1 is the obligation). One BDLOP commitment: one `r in R_q^W` with 84 reserved pad
coordinates (4 coins × 21), one `z' = (z'_1,z'_2)` of 68, one `z` of 162, one `c'`, one `c`, and per descent
its own `h_i, ω_i` and challenge/recursion slices.

### 2.2 Where the two index vectors live

The one-hot vectors are **committed messages in the single commitment**, not matrix columns or wire fields:
`v^(i)_1,v^(i)_2` are the 32-slot one-hot lifts and `v^(i)=v^(i)_1⊗v^(i)_2` the 1,024-member selector, two
messages per descent (four total). The shared response `z` opens them through the `f`-values; the c²
coefficient forces digit-binary and `⟨1,v⟩=1`, so the extracted `ι_i` is unique (α-term, obligation A6), with
`P_i = SetMatrix(c',E^(i))`. **One `v^(i)` selects all 24 rows of relation `i`** — forbidding mixed-index
theft; the toy's attack 1 is that failure mode.

### 2.3 Commitment layout and absorb order (exact; Python/Rust byte parity required)

```
head      t_kappa                                    10
descent 1 t_v1, t_v2, t_w'1..24, t_x2, t_g, t_psi1   29
descent 2 t_v1, t_v2, t_w'1..24, t_x2, t_g, t_psi2   29
anchors   4 coins x (18 head + 1 amount)             76
range     2 outputs x 30 planes                      60     total 204 components
```

`z'` 68; `z` 162 = `W_0+84`; `h_1,h_2,ω_1,ω_2` four full `R_q` elements; `c',c` two ternary challenges. Absorb order: (1) message frame (anchor, both ring refs, output keys, fee, tags, shape) under
`message`; (2) `ring-1`, `ring-2` — one SHAKE256 digest each over parameters, `M`, `T_i` and the 1,024 ledger
triples `(P_j,t_{0,j},u_j)` (12.0 MiB/ring, zero bytes; both, so neither is swappable); (3) `w`
and the `t` head; (4) `t-descent-1` (1-26 plus `t_g`) and `t-descent-2` under distinct labels — never
concatenated; (5) `t-anchor` (76) and `t-range` (60); (6) draw `c'` = ternary `c-prime`, reject non-unit;
(7) `z-prime` (68, both slices in order); (8) per descent: draw `γ^(i)_1` (24, `gamma-i-1`), absorb
`t-level-i` (`x_2`), draw `γ^(i)_m` (3, `gamma-m-i`); (9) `h-1`, `h-2`; (10) draw `α^(i)` (3, `alpha-i`), 60
`β_j` (`beta`), one `η_k` per `LinearRelation` (`relation`, existing mode); (11) `t-psi-1`, `omega-1`,
`t-psi-2`, `omega-2`; (12) draw `c` = ternary `c`, reject non-unit. No challenge follows `c`; every
commitment precedes its challenge; per-descent labels keep the constraint families from sharing a challenge,
as with `β`.

### 2.4 The verifier equation

Let `f^(i)_a := ⟨b^(i)_a,z⟩ − c·t^(i)_a` on descent `i`'s 29 positions, and `f_anchor,j`, `f_range,j` the
same on the 76 anchor and 60 range rows. With positions 1-2 the `v` digits, 3-26 the masked images, 27 `x_2`,
28 `g`, 29 `ψ`, define

```
T_d = f^(d)_1·f^(d)_27
    + c·Σ_{a=1..24} γ^(d)_{1,a}·f^(d)_{2+a}
    + c·( γ^(d)_{m,0}·f^(d)_27 − Σ_{a=1,2} x_last^(d)_a·f^(d)_a )
    − c²·⟨e_1, γ^(d)_{m,1}+γ^(d)_{m,2}⟩
inner_d = T_d − c·f^(d)_28 − c²·h_d
```

and the **two** verification equations are

```
Ω_1 := α^(1)_0·inner_1 + α^(1)_1·((f^(1)_1)²+c·f^(1)_1) + α^(1)_2·((f^(1)_2)²+c·f^(1)_2)
     + Σ_{j=1..60} β_j·(f_range,j² + c·f_range,j)
     + Σ_k c·η_k·(Σ_a W_{k,a}·f_anchor,a + c·C_k)  + f^(1)_29
Ω_2 := α^(2)_0·inner_2 + α^(2)_1·((f^(2)_1)²+c·f^(2)_1) + α^(2)_2·((f^(2)_2)²+c·f^(2)_2) + f^(2)_29

accept iff  Ω_1 = ω_1,  Ω_2 = ω_2,  and prefix(h_1) = prefix(h_2) = 0
```

`prefix` is Fig. 9 line 15 (first `d/ℓ = 4` coefficients zero, `d=128`, `ℓ=32`); `C_k` are the public
constants (`fee·e` for balance, `0` for zero-sum). The `β`/`η` terms appear **once**, in `Ω_1`. `ω_1,ω_2` are
the prover's commitment mirrors of `Ω_1,Ω_2`, computed as `_prove_once` computes `omega` per descent; the full
prover-side mirror must be written before implementation (not re-derived here).

### 2.5 What is shared, what is per-descent, and how η/ω compose

**Shared:** one `t`, one `r` (four pads), one `B_0`, one `z'` (disjoint, non-interchangeable slices), one
`c'`, one `c`, one `c*`, and the stacked bookkeeping. **Per-descent:** its 29 messages (its `v` digits,
masked images, `x_2`, `g`, `ψ`), its `z'` slice, `γ`/`α` streams, `h`, `ω`, index vector. `g`/`ψ` are
duplicated so each check is an exact copy of Fig. 9 — fewest new theorems; sharing them saves 256 B of `z` but
needs a shared-prefix cancellation lemma. The `LinearRelation` η stream stays at the amount/anchor layer, and
`ω` is two components, one per equation. One `ω` (`Ω_1+Ω_2 = ω`, no per-descent weight) is the naive
shared-challenge composition the toy breaks: a mixed-index defect in relation 1 is cancelled by relation 2's
witness and the shared equation accepts though neither relation holds (attack 1; attack 2 is the tag swap). A
one-`ω` repair needs a fresh post-`h` weight — a new stream and lemma — for 512 B; not recommended.

## 3. Cost table — formula arithmetic, not measurements

Constants: κ = 10, λ = 10, `k = 24`, `m = 2`, `λ_c = 21`, `κ_c = 18`, 30 range planes per output; full `R_q`
element 512 B, bounded component 256 B, ternary challenge 128 B. Recomputed from the layout module's formulas
with the composition's own message families:

```
messages   = n_in·(k+2m+1)                     (29 per descent)
W_0        = κ + λ + messages
pads       = (n_in+n_out)·λ_c                  (n_coins, not 2·n_in — see note)
z          = W_0 + pads,   z' = 34·n_in
components = κ + messages + (n_in+n_out)·(κ_c+1) + 30·n_out
h/ω bytes  = 2·n_in·512 ; challenges = 2·128   # one h + one omega per descent, 512 B each
proof      = components·512 + (z'+z)·256 + 4·n_in·512 + 2·128
```

| 2-in/2-out | rows | cols | witness | `W_0` | pads | `z` | `z'` | components | proof B |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D0 documented single descent | 48 | 68 | 68 | 73 | 84 | 157 | 68 | 204 | 163,328 |
| **C-1 proposed** | 48 | 68 | 68 | 78 | 84 | 162 | 68 | 204 | **165,632** |
| D2 fallback, two `c'` | 48 | 68 | 68 | 78 | 84 | 162 | 68 | 204 | 165,760 |

`163,328 = 204·512 + (68+157)·256 + 2·512 + 2·128`; `165,632` adds `5·256 = 1,280` (five extra `z`
coordinates) and one more `h` and `ω` (+1,024), total +2,304 B; wire at the 2.5× envelope is
408,320 / 414,080 / 414,400 B. Other shapes: 1-in/1-out → 24 rows, 34 columns/witness, `W_0` 49, 42 pads,
`z` 91, `z'` 34, 107 components, 88,064 B; 3-in/2-out (arithmetic maximum) → 72 rows, 102 columns/witness,
`W_0` 107, 105 pads, `z` 212, `z'` 102, 252 components, 212,736 B. The four carries of review G4 add 4
components / 2,048 B → 208 components / 167,680 B. **Note:** `v2_statement.transaction_layout` computes
`pads = 2*inputs*λ_c`, which equals `n_coins·λ_c` only for square shapes; the composition must use
`(n_in+n_out)·λ_c`, else 3-in/2-out is over-padded by 21. All formula arithmetic.

Ring digest: 1,024 members × 24 components × 512 B = 12,582,912 B per input, so 25,165,824 B (24.0 MiB)
hashed for 2-in and 37,748,736 B for 3-in — zero proof bytes. Verification multiplications: one set matrix per
relation, 1,024 × 24 = 24,576 per input; 49,152 for 2-in, 73,728 for 3-in. At the design's quoted 19.5 µs that
is 0.958 s / 1.438 s, plus the digest at 370 MB/s (0.068 s / 0.102 s): ≈1.03 s and ≈1.54 s desktop — formula
arithmetic. The design's 55,296 = `2·1024·27` was the superseded 27-row count.

## 4. What must be proved, and what remains assumed

1. **Joint extraction (A9-L).** Forking extraction of SMILE on C-1 yields `(w_1*,w_2*,c*)` with
   `M·w_i* = c*·E^(i)_{iota_i}` for the same `c*`, both index vectors one-hot, one exact BDLOP opening, and no
   M-SIS branch beyond A1; the two checks' extraction must not couple (separate equations, disjoint slices).
   This is A11 extended to two descents in one instance.
2. **Index separation.** Within a descent one `v` selects all 24 rows (structural); across descents the
   indices are independent, and forbidden coincidences (duplicate key/coin/tag) are statement rules, not
   proof facts. Extraction must not mix `v^(1)` with `w_2*`.
3. **No cross-witness mix.** `M_tx = diag(M,M)`, zero-padded rows, disjoint slices, labelled streams; a
   mutation swapping the descents' slices or `γ`/`α` streams must be refused.
4. **Tag consistency.** `T_i` appears identically in every `E^(i)_j`; extraction gives `A'·s_i* = c*·T_i`; tags
   are distinct, and one-note-per-key makes the tag spend the note (toy attack 2 is the check-level shadow).
5. **Transcript.** §2.3's order, both digests, per-descent labels, unit checks, Python/Rust parity, a ring
   permutation test, and no challenge before every commitment it constrains.
6. **A6 α-slot accounting** for 2×3 `α`, 60 `β`, and the `LinearRelation` η count (itself in dispute); the
   c²-coefficient argument for the composed equation is not in the tree and not written here.
7. **ZK.** Per-descent HVZK does not compose for the shared `r` (`docs/CONFIDENTIAL-V2-ZK.md` §2.5); a joint
   simulator for the one-commitment / two-descent / four-pad view is separate and unproven.

**Remains assumed:** A3/A11 (including the `rho_tilde*` norm bound), CB-1/A8, the `c*`-unit marginal, A6, A10,
the note-commitment fixed point (design F2), Fiat–Shamir in the ROM and its parity, and ZK. The composition is
**adopted as the design record, not proved**: D18 pins one shared `c*`, A11's two descents, and the regenerated
figures (165,632 B proof / 414,080 B wire; `v2_statement.py` now implements C-1). The joint extraction lemma,
prover mirror and A6 coverage remain the reviewer's attack surface.

## 5. Fallback, and recommendation

If a reviewer requires full independence at the first challenge — two `c'` streams and two relaxation factors
— the fallback D2 is §2.1–§2.5 with `c'` drawn twice (each driving its own set matrix and `z'` line),
`c_1*,c_2*` taken from the two first-challenge differences, and each descent's `z'`/`ψ` bound to its own
`c'`. Rows, columns, widths and components do not change; only the challenge line does: +128 B → **165,760 B**
on 204 components, plus a joint two-dimensional fork/extraction theorem, two unit events, doubled simulator
burden. Two *separate proofs* are not a fallback: they need a cross-proof balance/range equality rule, the
rule the one-proof design exists to delete (design §3, D14 generalised), and their cost is not estimated here.

**Recommendation: adopt C-1.** It reuses the shipped single-instance Fiat–Shamir and single `c*` (fewest new
theorems), adds no challenge stream beyond domain-separated copies of the existing `γ`/`α` streams, and buys
the two independent check equations — the actual soundness requirement — for +2,304 B over the broken
163,328 B estimate. A reviewer should attack, in order: (a) joint extraction — can one shared `c*` let a fork
extract a witness satisfying only one equation; (b) `c'` reuse across two set matrices (cross-ring
substitution, joint-fork shortcuts); (c) the absorb order and two-digest separation, with a slice swap;
(d) the shared `c*`-unit event, now load-bearing twice; (e) the joint ZK simulator; (f) whether `Ω_1` carrying
the transaction terms while `Ω_2` does not admits a split. Nothing here closes A9; it makes the target
explicit.

## 6. Reproduction

```
python experiments/confidential_v2/composition_model.py
```

recomputes the D1/D2 arithmetic, shows one descent forces the same index in both relations, accepts honest
check data under all three candidates, and demonstrates the cancellation attack on the naive shared-challenge
composition with its refusal by the independent-streams and two-equation compositions. Check algebra only: no
SMILE, commitments, norms, measurement or security claim.
