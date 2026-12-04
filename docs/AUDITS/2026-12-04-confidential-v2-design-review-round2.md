# Independent review — Confidential V2, round 2 (remediation)

**Reviewer:** independent cryptographer, engaged against `AUDIT-BRIEF-V2.md` (round-2 request). **Delivered:**
2026-12-04. **Target:** `C:\Radix` @ `6b96736` plus the then-uncommitted round-2 brief. **Status:** design review;
no V2 implementation exists. **Method:** read the round-2 brief and every document it names in order, ran every new
reproduction command and the suites, re-derived the decisive arithmetic, and ran three independent attack workstreams.
No tracked file was changed by the reviewer; `git status` showed only the pre-existing `AUDIT-BRIEF-V2.md` (the
round-2 request) and `vault/.obsidian/*`. **Recorded by the project from the reviewer's report; finding IDs, page-one
attacks and verdict are the reviewer's.**

This review attacks the **remediation**, not the original design. First-review findings are not re-reported; where
the remediation *records* a finding correctly but has not fixed it, that is stated.

---

## 0. Page one: the cheapest fatal lines, and the verdict

Three one-line attacks, no lattice computation needed:

1. **A11 is structurally blocked, not merely missing a norm lemma.** For pad-based coin binding to hide the amount,
   the pad must live in the commitment randomness (`t'_c = ⟨b_c, ρ̃_c⟩ + A_c` must hide `A_c`; a public pad reveals the
   amount). SMILE's extractor returns **weak openings scaled by a challenge product** (ePrint 2021/564 pp. 40–41,
   recorded by the first review). The exact, block-bounded opening A11 needs is not a derivation that can be written —
   it is a different extractor. Decisive arithmetic: needed bound `2β′(68)/2^8 = 2^11.945`; extraction supplies
   `2^18.201` (pad block) and `2^21.153` (whole response). Reproduced by `python experiments/confidential_v2/a11_extraction.py`.
2. **The canonical-output repair E7 is the wrong equation; a non-canonical output is accepted.** E7 is written
   `A_out − Σ 2^i b_i = 0` (plain digit weights). A binary off-slot-digit construction makes the relation hold while
   `A_out` is non-canonical: residual `(0,0,0,0)`, `A_out` slots `(411,1,0,0)`, verifier `ok=True`. The first review's
   suggested repair was **`A_out − Σ 2^i·e·b_i = 0`** (amount weight 1, digits `e`-weighted); that one-word change
   canonicalises outputs at zero relation cost. As written, PRICING's "target is only `c*Δe` once amounts are
   canonical" is true for inputs (E8/E9 work) and false for outputs.
3. **The 2^-120 soundness line is already gone, more strongly than the remediation admits.** With MINT making the
   **range-all-four** variant mandatory until A10 is proved, the A6 set is `120 β + 7 ordinary η + 4 zero-sum` =
   `120 + 7 + 4·19 = 203` roots (the draft says 137; its "conservative" 197 misses the two extra range η's and the
   η-cancellation root of each zero-sum relation). Honest totals: **≈2^-119.72** (output-only default) and
   **≈2^-119.46** (mandatory shape) — the 2^-120 line fails by 0.28–0.54 bits. The draft's "paper-marginal" column
   (2^-118.2) is a category error (§3 below).

**Verdict (Q7).** The remediation is industrious and honest and fixes most mechanical findings (mint identity, fork
plan, retired figures, input canonicalisation, pad rule, A6 draft, A11 diagnosis, C-1 specification). But **there is
still no claim to sign, and route (i) cannot produce one at these parameters**: A11's exactness gap is structural, the
A6 budget is ~119.5 bits at best, the composition is specified but not adopted (three sizes coexist), and the tree still
carries two statements (D0 `W_0=73, z=157, 163,328 B`; C-1 `W_0=78, z=162, 165,632 B`; fallback D2 165,760 B).
**Recommendation: pause the claim track.** D17 should choose between (a) route (ii) — the costed ULP/fully-splitting
modulus programme, the only route on which value binding has any chance, or (b) route (i) explicitly as an *unclaimed*
research prototype: fix E7, adopt C-1 everywhere, add the verifier zero-component pad check, correct A6's counts, then
run C-2 on the priced instances and the scaled-down CB-1 experiment the A11 analysis specifies — **before** any claim
decision. A reviewer could then sign a **design record with no security claim**; nothing higher.

## 1. Answers to the seven round-2 questions (condensed)

**Q1 — A11 routes.** No route works at the adopted parameters; the reason is structural (hiding forces the pad into the
commitment randomness; SMILE extracts only weak, challenge-scaled openings). The analysis's arithmetic is reproduced.
Three corrections: route (a)'s "printed theorem" is **`B_0`-only**, not the extended anchor block `[B_c;b_c]` (carrying
it there is another A11-extension assumption, and the 1-bit headroom needs that instance priced); route (e)
("no division, no exactness") is **incomplete** — `H = ρ_w* + c*·ρ̃*` is defined through the extracted opening, so a
weak opening breaks the object the argument needs; route (c) is a **costed option** (in a hard fork `q` is a design
parameter; larger `q` repairs the price, not extraction). Route (d)/route (ii) remains the only viable path to a claim.
Cheapest honest artefact if no claim is wanted: route (e) as a "no security level" record, plus the **scaled-down CB-1
experiment** (reduced `d, q`, same `κ_c/λ_c = 18/21`, three target norms) — specified but **not run**, and D17 should
not decide without it.

**Q2 — composition.** C-1 is credible; the shared `c*` is the natural choice and not the obstacle; independent
`c_1*, c_2*` would need two `c′` draws (D2, +128 B) and a new FS variant for no soundness gain. No attack beyond the
naive shared-`ω` composition was found (the toy closes that). Remaining obligations: written joint extraction lemma
(error terms union ≈+1 bit; the `c*`-unit event stays single), prover mirror, A6 coverage of the composed `c²`
coefficient and **four** α checks (draft says 2), absorb order/parity. **Process findings S1/S2/S3 block Q2 about *the*
statement:** C-1 is not adopted (three sizes coexist), and DESIGN §3.3, ASSUMPTIONS A9 row and ZK §2.5 still say
independent streams/independent factors. If C-1 is adopted, `B0 = 10×162 = 1280×20736` and target
`8·d·β′(162) = 2^30.20` — no document says this.

**Q3 — A6.** The draft is the right kind of document and its no-2^-120 conclusion is right, but its arithmetic errs in
both directions: each zero-sum relation has **two** dependencies (`ω`: 18 roots; the de-synchronising `η`: one root) →
19 per relation; output-only 141 roots, mandatory 203. The "paper-marginal p⁴" column is a **category error**:
α/β/η are full-uniform `_draw` challenges with exact `q^-4 = 2^-128`; `p⁴` belongs to ternary `c/c′/c*` and is already
in the `2^-120.6` knowledge-error floor. Honest pessimistic = optimistic: 2^-119.72 base / 2^-119.46 mandatory. The
draft's "ternary ω ⇒ 2^-4 slot vanishing" claim is wrong (a ternary slot vanishes with `p⁴`, not `2^-4`; use `_draw`
for the exact marginal). To make 2^-120 defensible the threshold is ≤87 roots; with 203/141 that is unreachable with
bit-plane range — the only visible route is the **relaxed range/carry proof** (paper [25]; `relaxed.py` exists, the
linear proof is unimplemented), giving ~83–85 roots, still bounded by the 2^-120.6 floor. **U1** (per-constraint
non-degeneracy) remains the unwritten heart; relation (11) is **not expressible** with the current `LinearRelation`
(fixed public weights) — it needs a transcript-drawn `ω` hook, absorb points, parity, and no toy exists.

**Q4 — canonical amounts + A10.** Inputs: yes — E8/E9 are verifier-enforceable, executable (24 tests) and make input
amounts canonical. Outputs: no — E7 is the wrong equation (page one). **A10:** conservation's `D≡0 ⇒ D=0` needs input
range; MINT now makes range-all-four mandatory (correct), but this makes the A6 budget the 203-root one, DESIGN §3.4
still carries the superseded no-wrap/A10-optional wording, and the relation count becomes **11** (7→9 was output-only).
The four amount messages are the same ones the anchor rows use, so canonicalising all four suffices.

**Q5 — anonymity.** The pad rule is a good conservative wallet rule, not necessary-and-sufficient, and **partly
verifier-enforceable after all**: with `ρ̃ = ρ_ι` and honest `A_in` the true member's verifier-derived components are
identically zero, and the verifier can refuse a statement containing an identically-zero member vector (cheap,
index-blind). The rule is not necessary as written (a fresh-random shift `ρ_ι + δ` is safe but forbidden by clause 4;
an affine pad with public Δ leaks but passes the zero-detector); the tests cover only the `ρ̃ = ρ_ι` case, and
`coin_binding.py` models a **zero pad as honest**. The pad is also the amount-row hiding randomness: all four pads live
in one `r_comm`, reuse leaks amount differences, and the **output pads are the recipient's KDF openings**, not fresh
draws — distributions unreconciled. Correct attacker-visible effective set under pool share is
**`1 + (1−f)·(min(R,P) − 1)`** (the signer is always in the ring), not `(1−f)·min(R,P)`; acceptance criteria still
target the unconditional `min(1024,P)`; spent keys as decoys depend on tag→key unlinkability (L3), not among the four
conditions; and the ring-selector trust actor (node vs wallet) is unpinned.

**Q6 — cheapest fatal tests.** In order: (1) A11 arithmetic (`2^11.945` needed vs `2^18.20` supplied); (2) the E7
mutant (non-canonical output accepted — reproduced); (3) the A6 counts (203 roots → 2^-119.46); (4) the statement pin
(163,328 / 165,632 / 165,760 B coexisting); (5) for the construction itself, the scaled-down CB-1 search — not run.

**Q7 — verdict.** Specification: repairable and worth repairing (fix E7, adopt C-1 everywhere, unify the shared-`c*`
premise, add the verifier zero-component pad check, correct A6 counts). **Claim: no** — value binding cannot be claimed
on route (i); confidentiality unproven; anonymity conditional; conservation conditional on A10/A3/A6; best soundness on
route (i) ≈2^-119.5 before CB-1/A11. **Recommendation: pause the claim track and decide D17 between route (ii) (costed)
and an explicitly unclaimed research prototype with the repairs, C-2 pricing and the scaled CB-1 experiment.** A
reviewer could sign a "design record, no security claim" after those repairs; nothing higher.

## 2. Findings (remediation severity)

### S — statement and consistency
- **S1 — MEDIUM–HIGH: the remediation did not converge on one statement.** D0 (`W_0=73, z=157, 163,328 B / 408,320 B`)
  in `v2_statement.py`, its tests, figure ledger, PRICING and ZK; C-1 (`W_0=78, z=162, 165,632 B / 414,080 B`) in
  A9/DESIGN note/`composition_model.py`; D2 fallback `165,760 B`. If C-1 is adopted, `B0 = 10×162 = 1280×20736`,
  target `2^30.20` — no document says this. Reproduce: `python -c "...v2_statement.transaction_layout()"` → `204 163328
  157 408320`; `python experiments/confidential_v2/composition_model.py` → `204 … 165632 … W0=78 z=162`.
- **S2 — MEDIUM: shared-vs-independent `c*` contradiction.** A9 says one `c′`/one shared `c*`; DESIGN §3.3,
  ASSUMPTIONS A9 row and ZK §2.5 still say independent streams and `c_1*, c_2*`; ASSUMPTIONS A11/A6 rows are stale
  ("63 pairs / 3 relations"). The ledger is the first document a reviewer is told to read.
- **S3 — LOW–MEDIUM: A9's own arithmetic block inconsistent.** `h/ω bytes = 4·n_in·512` vs tables using
  `2·n_in·512` (gives 167,680, colliding with carries); 1-in/1-out and 3-in/2-out disagree with `v2_statement.py`
  (107/88,064 vs 112/90,624; 252/212,736 vs 266/220,672); `v2_statement` still uses `pads = 2·inputs·λ_c` and the
  single-descent `z_base`.
- **S4 — LOW: residual arithmetic/documentation errors.** DESIGN §6 wire: `163,328·2.5 = 408,320` exactly, so adding
  refs/keys cannot leave the total at 408,320 (true wire ≈454 KB); ZK §2.1 "commitment is 10×68" (should be 10×157/10×91);
  MINT §4.3 `|D| = M−1` where worst case is `3(M−1)`; PRICING F2 ceiling uses 2^7.2 vs correct 2^4.95 at `λ_c=d`
  (ceiling ≈19 bits); D16 residue `570,093,820` survives in DESIGN/DECISIONS/C-1; fork-plan "V1 retains every note
  (13,824 B each)" is wrong; vault lessons quote 57,010,000/513,090,000 instead of 56,773,480/513,326,520; test counts
  in CONFIDENTIAL-V2.md/brief stale (statement 24 not 20, ring policy 66 not 47, conservation 14 not 10).

### A11 — extraction
- **E1 — HIGH (claim): A11 cannot close; exactness gap structural.** See page one/Q1. The analysis's own record is its
  strongest evidence; attack: route (a) is B0-only, route (e) incomplete, the scaled-CB-1 experiment not run.

### C — canonical amounts
- **C1 — MEDIUM–HIGH: E7 wrong; non-canonical outputs accepted (reproduced).** Fix `A_out − Σ 2^i·e·b_i = 0`. No
  inflation found (non-canonical output = burn), but the design/PRICING claim fails for outputs. E8/E9 hold; the
  9-relation count is consistent across DESIGN/A6/toy, but COIN-BINDING still says 7 in two places.

### A9 — composition
- **A9-1 — MEDIUM: C-1 credible, no attack beyond the naive one it closes, but not adopted/propagated** (S1/S2/S3).
  Remaining: joint extraction lemma, prover mirror, A6 for the composed `c²`/four α, pinned statement/sizes.

### A6 — α-slot
- **A6-1 — MEDIUM: counts wrong under mandatory shape; honest ceiling ≈2^-119.5.** 203 roots (not 137/197); `2^-4`
  ternary claim wrong; η root missing; no 2^-120; ≤87 needed; plain-ω alternative does not help; relaxed range/carry is
  the only route; U1 unwritten; relation (11) needs a new hook and has no toy.

### P — pad/anonymity/ZK
- **P1 — MEDIUM:** "verifier cannot enforce" wrong for the canonical D1 leak; add zero-component consensus check.
- **P2 — MEDIUM:** pad-rule test covers only `ρ̃=ρ_ι`; affine/zero/constant pads pass; `coin_binding.py` models zero pad
  as honest; "effective set MUST be 1" clause untested.
- **P3 — MEDIUM:** pad is also amount-hiding randomness; four pads in one `r_comm`; reuse leaks; output pads are KDF
  openings; distributions unreconciled; clause-1 wording contradicts per-coin freshness.
- **P4 — MEDIUM:** ZK mislabels the hidden domains (witness 68 is in `z'`; commitment randomness/pads 157 in `z`; §2.5
  says `r_comm ∈ R_q^68`, wrong); E2 acknowledged but not repaired; E4 self-contradictory; C-33 done-when will not close them.
- **P5 — MEDIUM:** pool-share statement inconsistent (correct `1+(1−f)(min(R,P)−1)`); boundaries wrong; "controls or can
  attribute" wrong; acceptance criteria unconditional; `select_ring` still not enforcing consensus size (new test pins
  non-enforcement) so C-30's done-when unmet; ANONYMITY §2.1.1 still false and its replacement test undefined;
  `value_blindness_check` has no negative control.
- **P6 — MEDIUM:** spent-keys-as-decoys depend on tag→key unlinkability (L3), not among the four conditions; "other
  wallets unaffected" overstated; ring-selector trust actor unpinned.

### M — mint/fork/pricing (first-review fixes verified; residuals)
- **M1 — LOW–MEDIUM:** one-note-per-key "ever" pinned, but same-block duplicates and coinbase-vs-output collisions not
  covered; enforcement-location sentence reads pre-block. Pin "including notes created earlier in the same block/
  transaction" and where it is checked; griefing/burn rationale.
- **M2 — LOW:** DESIGN §3.4 still carries the superseded no-wrap sentence and treats range-all-four as optional while
  MINT makes it mandatory; F8 mandatory input range stated only in MINT.
- **M3 — LOW:** MINT §4.3 `|D|`/headroom wording; fork-plan V1-retention precedent; D16 residues (S4).
- **Verified fixed:** empty-coinbase identity + executable model; corrected treasury/circulation figures; MINT-5 reward
  bound/fee caps; no-wrap W1–W3 arithmetic/fee term; "never had a note, ever"; fork plan (activation-citation withdrawn,
  per-network magics, parent-hash-bound reward coins; no replay/double-mint hole found); retired-figure purge;
  pricing/β′/GH arithmetic; A6 draft structure and honest conclusion; A11 analysis; C-1 spec and toy; pad detector;
  pool-share sweep; minimum disjunction.

## 3. What the reviewer could not check

A6's U1 derivation (does not exist); CB-1 hardness (no estimator/Sage — all margin numbers formula/heuristic); the
scaled-down CB-1 experiment (not run); A9 joint extraction lemma/prover mirror; SMILE's extraction theorem itself;
joint ZK simulator existence; real KDF-output/pad distributions and F2 parameters (unpriced); A10; any V2 implementation;
consensus wiring/fork machinery/light clients. Privacy conclusions are statement-level only.

## 4. Workspace note and offer

No tracked file was changed; scratch under `%TEMP%`. New reproduction commands all run; suites 115–133 passed;
`check_docs_truth.py` green. The reviewer offered this record and then the project recorded it; the offer stands for
any correction the reviewer wants to make to this file.

---

**Project note.** Recording this does not upgrade any claim. The project's position after this review is exactly the
reviewer's recommendation: the route-(i) claim track is **paused** pending **D17** (`docs/BLOCKED.md` §5), mechanical
findings are being fixed, and no V2 confidentiality/anonymity claim is made anywhere. The shipped protocol remains
P0-1b with public amounts.
