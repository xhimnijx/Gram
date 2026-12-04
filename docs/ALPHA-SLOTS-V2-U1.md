# U1 — the per-slot non-degeneracy argument for the V2 α-slot accounting

> **Status: DRAFT, 2026-12-04. Not a proof, not audited; no number here may be quoted as a security
> level or a claim.** This answers round-2 review finding **Q3**
> (`docs/AUDITS/2026-12-04-confidential-v2-design-review-round2.md`): **U1 is the unwritten heart** of
> [`ALPHA-SLOTS-V2.md`](ALPHA-SLOTS-V2.md). It writes the missing lemma as far as the tree supports
> (exact per-constraint polynomials in §2, algebra in `experiments/confidential_v2/alpha_u1_model.py`,
> 37 checks, exit 0) and **does not close it**: §3 separates code facts from assumptions, §7 says
> where to attack first. The status in [`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) §8 item 2 ("A6
> not written") is unchanged.

## 0. The job, and the result in one page

U1, as the accounting draft states it (§1.2): *fix the prover's first-phase message; for a
constraint violated in slot `s`, the verifier's slot-`s` identity is a non-degenerate polynomial in
that constraint's own challenge slot value of degree `R`, so it holds with probability at most
`R/q^4`; distinct constraints' challenges are independent draws.* Four questions hide in that
sentence: which identity, which challenge, what "violated" means after extraction, and whether the
probabilities combine as a sum or a worst case. This document answers the first two from the code
(§1–§2), reduces U1 to five checkable facts (§3), and flags the fourth (§3 F6, §4).

**Result.** For the constraints U1 is actually for — the range `β` checks, the ordinary `η`
relations (range E7, balance E6, canonical E8/E9), and the four anchor zero-sum relations — U1
reduces to five facts: the `c²` coefficient of the verifier identity is the challenge-scaled
constraint sum `T2` (F2); each counted constraint contributes one term affine in its own challenge
slot with the constraint residual as slope (F3); the zero-sum term is a degree-≤18 polynomial in its
weight challenge with no constant term, plus a degree-1 `η` term (F4); the counted challenges are
full-uniform `_draw`s whose slot values are uniform in `F_{q^4}` (F5); the ring really splits into
32 quartic fields (F1). **The four row blocks are not U1 statements at all**: extraction already
supplies `M·w* = c*·E`, so a "violated row" is exactly what A3/A11 rules out, and the `α₀` term that
would count them is inherited SMILE bookkeeping (§2.4).

## 1. Setting: one check, 32 slots, and the `c²` coefficient

### 1.1 Objects and order

`R_q = Z_q[X]/(X^128+1)`, `q = 4,294,966,337`. Because `q ≡ 1 mod 64` and `q ≢ 1 mod 128`
([`params.py`](../radix_core/candidate_b/lattice/params.py):25–34;
[`subring.py`](../radix_core/candidate_b/lattice/subring.py)), `X^128+1` factors into 32
**irreducible** quartics, so `R_q ≅ ∏_{s=1..32} F_{q^4}` and every slot is a field. `_draw` reads 512
bytes and reduces mod `q` (full-uniform: its 32 slot values are independent uniform `F_{q^4}`
elements); `_draw_ternary` maps bytes to `{0,±1}` (`setmembership.py:113–119`). Order: commitments,
`c'`, `z'`, the `γ`s, `h`; then `α`, `β` and the relation `η`s (815, 819, 828–831); then `ψ` committed (947–963), `ω` absorbed (964), then the final ternary `c` (965); the
verifier mirrors every absorption (1180–1220).

### 1.2 The verifier identity and its `c²` coefficient (Lemma 1)

For every opened component `k` the verifier forms `f_k = a_k − c·m_k` (`a_k = ⟨row_k, mask⟩`, `m_k`
the committed message; 1103–1110). Substituting into the single check `lhs == Ω` (1307) and
collecting powers of `c`:

```
L(c) − Ω = c²·T2 + c·(T1 − ψ) + (T0 − Ω)                                       (1)

T2 = α₀·ρ + Σ_{i=1..2} α_i·v_i(v_i−1) + Σ_j β_j·b_j(b_j−1)
     − Σ_{k ordinary} η_k·ρ_k − Σ_{c=1..4} η_c·P_c(ω_c),   P_c(X) = Σ_{r=1..18} X^r m_{c,r}
```

`ρ` is the `c²` coefficient of the SMILE inner identity (A9 §2.4's `inner_d`); the `b_j`/`v_i` are
the committed bit/digit messages; `ρ_k` are the committed-message residuals. `T2` depends only on
the committed messages, the drawn challenges and `c'` — **not** on `ψ`, `Ω` or the response `z`.
`ψ` and `Ω` are chosen after `α`, `β`, `η` and before `c`, so a prover can zero the `c⁰`/`c¹`
coefficients but cannot touch `T2`; the toy re-derives (1) by interpolating the verifier identity in
`c` (§2). In the C-1 composition the `β` and `η` terms sit once, in the first verification equation
(A9 §2.4). **What Lemma 1 does not say:** acceptance does not imply `T2 = 0` (a prover may leave the
lower-order parts nonzero and hit a root of the quadratic in `c`; that branch is the final-challenge
event **U5**), and (1) does not supply extraction — the messages are A3/A11's; U1 is used inside the
extraction argument, not instead of A3.

### 1.3 U1′ — the form this draft reduces

For constraint type `C`, let `S_C` be the slots where the extracted messages violate `C` (nonempty
for a forgery). **U1′(C):** for every `s ∈ S_C`, and every fixing of all challenge slot values
except `C`'s own (one for `β`/`η`/`α`, two for the zero-sum relation), `T2_s` is a nonzero polynomial
in `C`'s own slot value of degree ≤ `R_C`; hence for a full-uniform draw `Pr[T2_s = 0] ≤ R_C/q^4`,
and the 32 slot components of a full-uniform draw are independent. The probability space is the
challenge draw made **after** the messages are fixed (the model's U2/U4). "Violated in slot `s`"
means the violated **active** slot: `e`-projected relations are identically zero in the slots the
idempotent projects away (§2.2), so the bound is not always slot 0.

## 2. The per-constraint polynomials

`K_s` is "everything else in slot `s`", independent of the challenge under discussion; the toy
measures over `F_5^4` (625 elements), which plays the role of `F_{q^4}`.

### 2.1 Range `β` checks — 60 output-only, 120 under the mandatory range-all-four shape

`T2_s = β_{j,s}·b_j(s)(b_j(s)−1) + K_s`. The committed bit `b_j` is fixed before `c'`, hence before
`β` (commitment at `setmembership.py:727–760`). A violation means `ν_j(s) = b_j(b_j−1) ≠ 0`; in a
field the term is affine with nonzero slope, so **exactly one root** `β_{j,s} = −K_s/ν_j(s)`.
Degree 1, `R = 1`, marginal `q^-4` (the root is a count, not generally zero). Degenerate: a
binary bit is not a violation and makes the term identically zero in `β` (all `q^4` values pass — correct).

### 2.2 Ordinary `η` relations — E7 range (2 output-only / 4 mandatory), E6 balance (1), E8/E9 canonical (2)

`T2_s = −η_{k,s}·ρ_{k,s} + K_s`, with the committed-message residuals of
[`slot_amounts.py`](../radix_core/candidate_b/lattice/slot_amounts.py):186–222 for E7 and E6
(`e·(A_j − Σ_i 2^i b_{j,i})` or the design's `A_j − Σ_i 2^i e·b_{j,i}`; `e·(Σ_in A − Σ_out A −
fee)`), and `(1−e)·A_in,i` (E8/E9) from [`CONFIDENTIAL-V2-DESIGN.md`](CONFIDENTIAL-V2-DESIGN.md)
§3.3 and `experiments/confidential_v2/statement.py`. A violation means `ρ_{k,s} ≠ 0`; the term is
affine, so **exactly one root**, degree 1, `R = 1`, marginal `q^-4`.
Degenerate: **(a)** the legacy summed mode (`independent_relation_challenges=False`,
`setmembership.py:1245–1248`) checks `Σ_k ρ_k` with no `η`: `ρ_1 = −ρ_2` gives an identically-zero
`T2` and both relations can be false — U1 fails; V2 must use the independent mode (repair at
828–831, 1186–1189, 1252–1262; [`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) §6); **(b)**
`e`-projection: E6/E7 are active in slot 0 only, E8/E9 in the other 31, so the count is taken in the
violated active slot — a blanket "slot 0" claim is wrong for E8/E9; **(c)** a shared `η` permits
cancellation; **(d)** the relation constant (`fee·e`) changes `K`, not the count.

### 2.3 Anchor zero-sum `η` relations — 4, with transcript-drawn weights `ω_c`

`T2_s = −η_{c,s}·P_{c,s}(ω_{c,s}) + K_s`, `P_c(X) = Σ_{r=1..18} X^r m_{c,r}` (relation (11) of
[`CONFIDENTIAL-V2-COIN-BINDING.md`](CONFIDENTIAL-V2-COIN-BINDING.md) §3.4). In a violated slot some
coefficient is nonzero, so `P_{c,s}` is a nonzero polynomial of degree ≤ 18; the sum starts at
`r = 1`, so `P_{c,s}(0) = 0` always: **at most 18 roots in `ω`**, one of them 0. In `η` the term is
affine: one root `η = 0` when `P(ω) ≠ 0`. The booked **19 is not a root count of one polynomial**:
it is the numerator of the union bound — `#{(η,ω): T2 = 0} = q^4 + 18(q^4−1)` when `K = 0`, so the
pass probability is `19/q^4 − 18/q^8 < 19/q^4`; when other constraints are also violated (`K ≠ 0`)
the count is ≤ `q^4 − 18`, probability below `q^-4`. The toy measures 11857/390625 = 0.030354
against `19/625 = 0.0304` (§3.5). Degenerate: the zero root is real (a constant term in (11), or a
unit check on `ω`, would make the count 17); **`ω` known at commitment time** lets
`m_1 = −ω, m_2 = 1` give `P(ω) = 0` deterministically (the design's own warning; toy case (c)); the 18
positions, powers, labels and group order must be pinned byte-identically or `P` does not carry the
messages; a ternary `ω` has ≤ 81 slot values. **The hook does not exist in the tree** (review C3).

### 2.4 The four row blocks and the inherited `α` family — not a U1 statement

Rows `A` (4), `A'` (1), `B_c` (18), `b_c` (1): 24 per relation, 48 for C-1. In (1) they appear only
through the tensor term `α₀·ρ`, one per descent equation (A9 §2.4: two equations, two tensor terms).
*Conditional* on `ρ_s ≠ 0` the term is affine in `α₀,s`: one root, `R = 1`. But **`ρ_s ≠ 0` is not
U1's to establish**: extraction (A3/A11) supplies `M·w* = c*·E_ι`, and a violated row relation is
exactly what extraction rules out (up to the `c*`-unit event and CB-1). Counting the row blocks as a
U1 constraint is a category error: the `α₀` term is inherited bookkeeping, and `h`/the level
commitments are chosen after `γ`, before `α₀` (`h` enters the `c²` coefficient with `−1`), so the
coefficient is not frozen by the commitment — the 1-root count cannot enforce the 24 rows. The same
applies to the 4 inherited digit-binary checks. The row blocks are **not** 24 (or 48) roots under
one `α₀`: they share it.

### 2.5 The per-constraint table

| constraint | count | challenge(s) | `T2` term | degree in own challenge | roots `R` | marginal |
|---|---:|---|---|---:|---:|---:|
| range `β` checks | 60 / 120 | `β_j` (`_draw`) | `β_j·b_j(b_j−1)` | 1 | 1 | `q^-4` |
| ordinary `η`: E7 / E6 / E8,E9 | 5 / 7 | `η_k` (`_draw`) | `−η_k·ρ_k` | 1 | 1 | `q^-4` |
| zero-sum relations | 4 | `η_c`, `ω_c` | `−η_c·P_c(ω_c)` | 1 in `η`; ≤18 in `ω` | 19 (union) | `19/q^4` |
| row blocks (`A`, `A'`, `B_c`, `b_c`) | 1 α₀ per relation | `α₀` | `α₀·ρ` | 1 | 1 **conditional** | inherited, not U1 |
| digit-binary checks | 4 (C-1) | `α_i` | `α_i·v_i(v_i−1)` | 1 | 1 **conditional** | inherited, not U1 |

## 3. What is provable from the code, what the toy checks, what is assumed

| fact | statement | status |
|---|---|---|
| **F1** | `R_q ≅ ∏_{s=1..32} F_{q^4}`; identity and challenges slotwise; one violated slot bounds the 32-slot conjunction. | code + `FORMAL-ARITHMETIC.md` M1–M2 |
| **F2** | The `c²` coefficient of the verifier identity is (1)'s `T2`, independent of `ψ`, `Ω`, `z`. | code expansion (`1103–1230`, `1252–1306`); toy §2 |
| **F3** | Each counted constraint contributes a term affine in its own challenge with the residual as slope; committed messages are fixed before the challenge. | code order + toy §2–§3 |
| **F4** | Root counts 1 (β/digit/ordinary η/tensor), 18 in `ω` with 0 counted, 1 in `η`, 19 in the zero-sum union; exact zero-sum pass probability `19/q^4 − 18/q^8` worst case. | field arithmetic; toy §3 |
| **F5** | Counted challenges are full-uniform `_draw`s, slot values uniform in `F_{q^4}` up to the `_draw` bias (959 of `2^32` double up: relative `2^-22.09`); `_draw_ternary` has ≤ 81 slot values. | code 113–119, 815, 819, 828–831; toy §1 |
| **F6** | **OPEN — composition.** U1′ bounds the probability *per violated constraint*, so its consequence is the **worst case** over violated constraints (≤ 19 roots), not the sum (203). The sum is a valid union bound but not tight under U1′. | toy §5; **not adopted** (§4) |

Remaining assumptions: **U2** extraction supplies the messages (A3 + A11); **U4/U6** the V2
transcript uses these full-uniform draws after the commitments they constrain (the V2 schedule does
not exist); **U5** the `T2 ≠ 0` branch is the paper's term, not counted here; **A4** SHAKE256 is a
random oracle (draws are stateful and distinct); and the **zero-sum hook** exists with pinned draw
point, labels, positions and powers.

## 4. The root table and the budget

The booked table reproduces exactly: 60 + 5 + 4·19 = **141** output-only, 120 + 7 + 4·19 = **203**
mandatory; the derivation confirms the `R` values and supplies the polynomials. Two
presentational items change:

- **The row blocks contribute one root per relation (two for C-1), not 24 (or 48).** They share the
  tensor challenge; per-row summing would add 48 roots (~0.4 bit) unjustifiably.
- **The inherited `α` family is excluded from 141/203.** Under C-1 there are 4 digit-binary checks
  (round-2 Q2: the draft's "2" is the per-descent count) and 2 tensor terms (A9 §2.4's two
  equations): 6 roots. A full U1 account is therefore **147 / 209**; its term is `2^-120.80 /
  2^-120.29`, and the union with the `2^-120.6` floor is `2^-119.70 / 2^-119.44` against the booked
  `2^-119.72 / 2^-119.46` — a **0.02-bit** worsening. The `2^-120` threshold (87.10 roots) and the
  "no `2^-120` claim" conclusion are unchanged.

**F6 could move the budget.** If U1′ is proven as stated, a proof violating any single-challenge
constraint leaves one affine equation in one uniform slot value, so `Pr[T2_s = 0] ≤ 1/q^4`
**regardless of how many constraints are violated** — the toy measures exactly this (1/5 for 1–4
violations over `F_5`). The U1-shaped term would then be the worst case, 19 roots = `2^-123.75`,
total `2^-120.45`: a `2^-120` *bound* would survive with ~0.45 bit. **Not adopted**: the step to the
soundness event runs through the extraction probability space (A3) and the `T2 ≠ 0` branch (U5). The
union-bound table is valid under either reading; deciding F6 is the reviewer's highest-value
question and needs no new root count.

## 5. Degenerate cases that must be excluded

1. **Identically-zero `T2` from a shared challenge** (legacy summed `η`; two `β`s on one draw; one
   `ω` for two relations): opposite violated residuals cancel for every challenge. Excluded by the
   independent mode and one draw per constraint (the squeeze is stateful).
2. **The `η = 0` window**: makes the zero-sum term identically zero in `ω` — the `+1` in the booked
   19, and why the dependencies are unioned, not multiplied.
3. **`ω` drawn too early**: `m_1 = −ω, m_2 = 1` passes deterministically (toy case (c)).
4. **Row-block residual zero**: the `α₀` coefficient is the SMILE `c²` coefficient; its
   non-degeneracy is A3/A11/A9, not U1 (§2.4).
5. **Zero-divisor `c`**: `c_s = 0` kills `c²·T2` in that slot for every `T2`; `_is_unit(c)` (1049)
   rejects, so accepted proofs have `c` a unit. `c*` is unchecked — L3's open item 9.
6. **Slot field not `F_{q^4}`**: one root is `2^-128` in `F_{q^4}`, `2^-32` on the fully-split
   `SPLIT_PROTOTYPE_MODULUS` (128 scalar slots), `2^-64` with quadratic slots. The modulus pin is a
   hypothesis, and a reducible-quartic modulus would break `_is_unit`'s residue branch.
7. **Ternary counted challenge**: ≤ 81 slot values, nowhere near `q^-4`; U4/U6 are load-bearing.
8. **`_draw` bias**: 959 of `2^32` values double up, `q^-4(1+O(2^-20))`; negligible at 121 bits.
9. **`e`-projection; a constant term in (11); a unit check on `ω`; hook parity**: the count is taken
   in the violated active slot; a constant term or unit check makes the zero-sum count 17; and the
   18 positions, powers, label and group order must be pinned byte-identically or the relation
   becomes a free pass.

## 6. What a reviewer must be given

In audit order: **(i)** the exact verifier polynomials, not counts — equation (1) with its
coefficients and the code lines for each term (`setmembership.py:1103–1110, 1127–1230, 1252–1306`;
`slot_amounts.py:186–222`); **(ii)** a pinned V2 statement and transcript schedule (C-1, including
the `ω` hook's label, absorb index, byte length, group order, powers and positions); **(iii)** the
A3 statement and exactly where U1 attaches; **(iv)** the toy and its negatives (legacy mode,
known-`ω`, non-unit `c`); **(v)** the F6 adjudication and the modulus pin. The missing source is C2's note.

## 7. What is not proved, and the cheapest counterexample attempts

**Not proved.** U1 as an implication from "a proof verifies" to "a violated extracted witness is
caught" needs A3/A11 extraction and A9 composition; this document supplies neither. The row-block
non-degeneracy (§2.4) and the `α₀` role are inherited, not derived. The zero-sum hook does not
exist. F6's worst-case composition is suggested and not adopted. No marginal is derived for the
ternary streams or the paper's per-challenge term.

**Cheapest attacks, in expected order of success.** **(1) The row blocks.** Find a witness violating
one of the 24 rows whose SMILE `c²` coefficient is zero in a slot, or move it through `h`/the level commitments (chosen after `γ`, before `α₀`; `h` enters with `−1`). A success shows the
`α₀` 1-root count does no work for the rows and pushes everything onto A3/A11 — the toy only shows
the count is conditional. **(2) The composition.** Produce two violated constraints whose `T2` terms
cancel across all draws: a shared/reused challenge (legacy `η` mode, one `ω` for two relations) or a
draw-order bug; if impossible, decide F6. **(3) The zero-sum window.** Implement the hook with `ω`
drawn before the anchors, with a constant term, or with shifted positions: any makes `P` vanish
identically or at the known `ω`; also try a ternary `ω`. **(4) The marginal.** Find a counted V2
challenge that is a `_draw_ternary`, or deploy the fully-split modulus: `2^-32` per root instead of
`2^-128`. **(5) `e`-projection.** Violate E8/E9 in slot 31 and quote the count in slot 0. **(6) The
legacy mode.** If V2 forgets `independent_relation_challenges=True`, the code's own broken mode
accepts two false relations; the toy exhibits it.

## 8. Reproduction

```powershell
python experiments/confidential_v2/alpha_u1_model.py   # 37 checks, exit 0, RESULT line
python experiments/confidential_v2/alpha_slots_v2.py   # the booked arithmetic used here
python scripts/check_docs_truth.py                     # the repository's claims gate
```

The toy is arithmetic over a toy field and a two-slot ring, not a model of SMILE, hashing, norms,
extraction or the real parameters; its log2 figures are comparisons. A green run means the algebra
in §1–§2 is self-consistent and the root counts are as stated. Nothing here is a soundness, privacy
or security claim.
