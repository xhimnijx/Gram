# Confidential V2 — assumptions and evidence ledger

> **Independent design review (2026-12-04): status unproven.** A fresh external review of this design found the
> issues recorded in [`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md);
> the decisive ones are that the amount messages are not forced to be slot-0 only, that the pad can be chosen to
> reveal the index, and that the `c*`-scaled extraction cannot close inside the stated CB-1 margin. No coin-binding,
> value-binding, confidentiality or anonymity claim is supported by this document as it stands. Findings are
> tracked as PLAN C-25..C-33.


**Status: a design-programme ledger, 2026-12-04. Nothing described here is implemented, activated, reviewed or
claimed.** Confidential V2 has no construction in `radix_core/`, `radix_testnet/`, `proof_rust/` or the wire; it exists
only as the documents and toy models below. The shipped protocol remains **P0-1b with public amounts and
value-filtered rings** (`docs/CONFIDENTIAL-V2.md` §7; `docs/DECISIONS.md` D15): no confidentiality claim, no anonymity
improvement, no security level, no launch.

## 1. Conventions

Status vocabulary: *unproven* (sketch only), *argued* (written, with stated gaps), *toy-checked* (model of
algebra/counting, not cryptography), *measured* (executed code; V1 unless stated), *externally reviewed* (covered by
`docs/AUDITS/2026-12-04-independent-cryptographer.md`, which excluded V2).

Three collisions. **(1)** `A8` and `CB-1` name the same load-bearing gap (`docs/CONFIDENTIAL-V2-DESIGN.md` §5.2 vs
`docs/CONFIDENTIAL-V2-COIN-BINDING.md` §4.2); written
once here as **CB-1 (= A8)**. **(2)** Design falsifiers F1–F5 and audit findings F1–F8 share numbers: "design F2" is the
note-commitment width fixed point, "audit F2" the tag reduction. **(3)** The two V2 documents now specify one statement —
the 24-row four-block per-input relation (48 rows / witness 68 for 2-in/2-out, `W′` = 157, `z'` = 68) of design §3 and
coin-binding §3.3/§3.7; the design's earlier first pass is retired (`docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`). No reviewer
can check a statement from a size figure, and no size figure is evidence.

## 2. Inherited assumptions

V2 reuses the shipped proof system, inheriting A1–A7 of `docs/SOUNDNESS-PROOFS.md` §2. "Evidence applies?" asks whether
evidence for the shipped statement bears on V2 as designed. A2 (M-LWE hiding) is omitted because it bears only on P1;
it is recorded with P1 in §4.

| Assumption | What it says | What V2 changes | Evidence applies? |
|---|---|---|---|
| **A1 M-SIS binding** | Key rows `A` (512×1664, **2^158.0**) for opening uniqueness; BDLOP `B0` (1280×3968, **2^153.9**) for commitment binding; generic-attack estimates, ±15-bit band, not proofs (`docs/SOUNDNESS-PROOFS.md` §2; `docs/vectors/estimator-sis.json`). | **Shipped instances** are the two above. **V2 instances:** `A` is **unchanged** (512×1664; the proved relation's key block is the same `A` followed by zero coin columns — 34 columns per relation, 68 per transaction — which is not a binding instance); `B0` → 1280×20096 (2-in/2-out) or 1280×11648 (1-in/1-out); note coin `[B_c; b_c]` (2432×2688 integers; `B_c` 2304×2688) is new. The V2 figures are **formula arithmetic, not priced** — C-2 has not been re-run (design §4; coin-binding §3.7, §4.3; review G1). | **No** for the new instances (D14 precedent); the unchanged `A` figure still applies to `A` only. C-2 not re-run. |
| **A3 SMILE extraction** | Rewinding extractor yields `s*` with `A_ext·s* = c*·E_ι`; unproven in-repo, the load-bearing external assumption. | Block witness, 18+1 coin rows, pad blocks, two relations; applicability is extension A11, not the paper's theorem (audit F4). | **No, beyond the shape.** Review checked the extracted relation against the paper (p. 34/41) for the shipped M, not A3 itself; V2 not seen. |
| **A4 Fiat–Shamir (ROM)** | SHAKE256 transcript; used by V4 and extraction's challenge differences. | New absorb points: per-member `t'_a − u_j`, derived output coins, `eta`/zero-sum stream, before the challenges they constrain (`docs/CONFIDENTIAL-V2-ZK.md` §2.4; `docs/CONFIDENTIAL-V2-RISK.md` attack 19). None in code. | **No.** V1 transcript passed parity review; the two modes V2 needs are Python-only (audit F5c). |
| **A5 rejection sampling** | Prover-side abort hiding; ZK only. V1 measured mean attempts ≈4.25 (`docs/SOUNDNESS-PROOFS.md` §2); a later profile says 5.77 (`docs/BLOCKED.md` C-10). | Widths 157 (`z`) / 68 (`z'`), two Rej1 instances, σ = 464·√W, plus `rho_coin`/`r_comm` norms that are a precondition (ZK §2.2, §2.5). | **No.** V1 attempts are not V2 evidence; calibration and G-RS1 unproven. |
| **A6 α-slot accounting** | Per-constraint argument making the β slot checks a per-slot claim. **Status corrected 2026-12-04 (review C1): the argument is NOT written** — `docs/ALPHA-SLOTS.md` says it is unwritten and that the per-constraint accounting came from an external reviewer; the earlier 'written, unaudited' status was wrong. | Union bound 2 → 63 pairs (60 β + 3 relation challenges) per the design, but the coin-binding layout has 7 relations (2 range + 1 balance + 4 anchor zero-sum), and its zero-sum rule is invented. Counts disagree; re-derive, don't extend (coin-binding §7.4). | **No.** Unaudited; does not cover the new rows or relation count. |
| **A7 no-wrap** | `K = 30`, amounts `< 2^30`, per-transaction sums `< q/2` as a **caller invariant**; V1 consensus enforces only `MAX_ATOM = q//2` per output. | `MAX_ATOM_V2 = 2^30` plus `n_in·(M−1) < q`, `(n_out+1)·(M−1) < q`, i.e. `n_in ≤ 3`, `n_out ≤ 2` (2-in/2-out recommended), at decode, admission and apply (`docs/CONFIDENTIAL-V2-MINT.md` §4). | **No.** Spec vectors W1–W3 only; no executable test or mutation proof; supply side blocked by D16. |

## 3. New assumptions

None is proven or independently reviewed. One-note-per-key, derived output coins and the anchor zero-sum relation are
rules to implement and test, not assumptions (design §2, §3.1; coin-binding §3.4–§3.5, §4.4).

### CB-1 (= A8) — coin-binding short-kernel-target
**Statement.** Given public `B_c`, `b_c`, challenge difference `c*` and range `[0, 2^30)`, it is hard to find short `h`
with `B_c·h = 0` and `<b_c,h> = c*·Delta·e`, `0 != Delta` (the `|Delta| < 2^30` restriction is circular against
A10 — review A1/F8), `e` the slot-0 CRT idempotent (coin-binding §4.2). The `c*`-free prover instance is the
broader condition `(⟨b_c,h⟩)_0 ≠ 0`. **Restated after the 2026-12-04 review (A1): this IS an M-SIS-style
short-kernel-target problem on the 18-row `B_c`; the earlier 'not an M-SIS reduction' sentence was wrong and
the 19-row-kernel wording vacuous. `ker B_c` has 3 free `R_q` coordinates (384 over `Z_q`), not 2/256.** The
canonicalisation relations (PLAN C-25) are a prerequisite for the narrow `c*·Delta·e` target.
**Why needed.** It is the only step making the proved amount message the ledger coin's committed value; without it CP
has no hardness statement, and `radix_core/candidate_b/lattice/slot_amounts.py` says it does not bind amounts to coins.
**Falsified by.** A short `h` satisfying (15), or an accepted spend whose extracted amount differs from the opened
note's value — design falsifier F1, "the decisive one" (design §5.2; coin-binding §6.1).
**Evidence: unproven; toy-checked algebra.** `python experiments/confidential_v2/coin_binding.py` runs 33 expected
checks; the toy kernel is searchable by design. Only arithmetic exists: λ₁(ker `B_c`) ≈ q^(18/21) ≈ 2^27.4 against
2β′ ≈ 2^19.95 at the 68-component transaction witness (≈7.5 bits, coin-binding §4.2) — a parameter
check, not a security estimate.

### A11 — extraction of the extended statement
**Statement.** A3's extractor extends to the block witness, 18+1 coin rows, pad blocks and two shared-witness relations
with one relaxation factor each; critically, a **norm bound on the extracted opening blocks `rho_tilde*`** must hold
(coin-binding §3.6, §7.2). **Why needed.** It supplies relaxed relation (12), hence "if CB-1 holds, the amount must be
the note's committed value". **Falsified by.** An extraction counterexample — pad blocks fail, or the relaxation is not
a single `c*` (coin-binding §6.2); A11 is stated for the adopted 24-row per-input relation, matching design §9.5. **Evidence: unproven** —
the missing norm bound is "the sharpest technical gap" (§7.2); the toy simulates relaxation; A3 itself is unproven
in-repo (audit Q1; `docs/SOUNDNESS-PROOFS.md` §8.1).

### A9 — two-relation composition under a shared witness
**Statement.** One proof, one commitment, one witness `w = (s_1, s_2, rho_in, rho_out, r_comm)` across two relations
with independent challenge streams and relaxation factors `c_1*, c_2*` (both units); extraction yields the same witness
for both; one-hot index vectors do not mix (design §3.3, §4; coin-binding §4.5). **Why needed.** One proof per
transaction ties balance, range and both coins, but SMILE Fig. 8 proves **one** relation, and per-relation HVZK does
not compose for a shared `r_comm` (`docs/CONFIDENTIAL-V2-ZK.md` §2.5). **Falsified by.** Composition breaking extraction
(design F5), both factors failing, index mixing, or no joint simulator. **Evidence: unproven** — the size estimate
assumes separately committed masked images "(A9, not specified here)" (coin-binding §3.7); the toy ignores it.

### A10 — range induction for slot-0 amounts
**Statement.** Every input coin was range-proven at creation; no edge path injects an unproven coin — outputs are
range-proven with balance, genesis is the burned-key note with no secret, the reward is derived and bounded by MINT-5
(`R(B) < 2^30`), and future emission or migration re-checks (design §3.4, §9.3; `docs/CONFIDENTIAL-V2-MINT.md` §1.2).
**Why needed.** It lets the spend range-prove outputs only, saving an estimated 30,720 B. **Falsified by.** An accepted
input never range-proven, or a creation edge producing a note without the proof. **Evidence: unproven for V2** — only
the self-contained slot-layer fallback exists (`tests/test_candidate_b_slot_amounts.py`, 4 tests, measured 129 s with
`-n 2`, `docs/C-1-VALUE-BINDING.md` §4.5), not wired.

### The `c*`-unit marginal, now load-bearing for value
**Statement.** The probability that a SMILE challenge difference is a non-unit in some of the 32 slots is negligible;
available is only the heuristic 32/q⁴ ≈ 2^-123 against the paper's floor ≈2^-120.6 and per-challenge term
≈2^-124…2^-123 (audit F1; `docs/SOUNDNESS-PROOFS.md` §7, §8.9). The paper does not require `c*` invertible; the unit
checks are the project's addition (audit F4(c)). **Why needed.** (13) divides by `c*`; a zero divisor vanishing in slot
0 makes CB-1's target `c*·Delta·e` zero and lets an amount difference escape, so the event is now load-bearing for
**value**, not only tag uniqueness (coin-binding §4.1; design §4). **Falsified by.** A non-negligible slot-0 non-unit
event or a different marginal. **Evidence: argued at heuristic depth**; the exact marginal is open item 9 of
`docs/SOUNDNESS-PROOFS.md` §8, never derived.

### The note-commitment parameter fixed point (design F2)
**Statement.** There exist `(kappa_c, lambda_c)` and pad widths meeting both the CB-1 binding margin and the hiding
margin at the final witness width; the loop — wider witness → larger β′ → stronger binding → more coin rows → wider
witness — may have no fixed point (design §1, F2; coin-binding §6.9). **Why needed.** The note coin's binding is not a
BDLOP reduction; its margin is chosen. If the loop has no fixed point, route (ii) becomes mandatory. **Falsified by.**
No such parameters; C-2 re-pricing below target for `[B_c; b_c]`, `A` or `B0`. **Evidence: unproven; parameter
arithmetic only** (the ≈7.5-bit margin above); `experiments/confidential_v2/statement_sketch.py` still prints the
retired 6.2-bit figure (review G7), which must not be quoted.

## 4. Evidence ledger

No row is externally reviewed **for V2**. "V1" is the shipped P0-1b scheme.

| Item | Status | Evidence (file/command) | Next required |
|---|---|---|---|
| A1 M-SIS | Externally reviewed (V1; generic estimates) | `docs/SOUNDNESS-PROOFS.md` §2; `docs/vectors/estimator-sis.json` | C-2 re-run, labels pinned |
| A2 M-LWE | Unproven | `docs/CONFIDENTIAL-V2-ZK.md` §2.3, §6.5 | Hiding argument; estimator run |
| A3 SMILE extraction | In-scope review; unproven in-repo | `docs/SOUNDNESS-PROOFS.md` §2–§3; audit Q1 | A11; mechanised extractor |
| A4 Fiat–Shamir | Reviewed for V1; unproven for V2 | audit Q7/F5 | V2 transcript spec, absorb-order + parity |
| A5 rejection sampling | Measured V1; unproven V2 | `docs/SOUNDNESS-PROOFS.md` §2; C-10 | V2 calibration, G-RS1, timing |
| A6 α-slot accounting | **Unwritten** (review C1 corrected 'written, unaudited'); U1 now has a draft (`docs/ALPHA-SLOTS-V2-U1.md`, 147/209-root account, F6 open) | `docs/ALPHA-SLOTS.md`, `docs/ALPHA-SLOTS-V2.md`, `docs/ALPHA-SLOTS-V2-U1.md` | Write the full argument for 60/120 β + 9 η (+4 ω) and resolve U1′/F6 |
| A7 no-wrap | Argued; no consensus rule | `docs/CONFIDENTIAL-V2-MINT.md` §4 (W1–W3) | Mutation-tested shape negatives; supply arithmetic (D16 retracted) |
| CB-1 (= A8) | Unproven; toy-checked algebra | coin-binding §4.2; `python experiments/confidential_v2/coin_binding.py` | Written argument, recomputed margin, review |
| A11 extraction | Unproven | coin-binding §7.2 | Written extension incl. `rho_tilde*` norm |
| A9 two-relation | Unproven | design §3.3, §9.2 | Written composition/shared-witness lemma |
| A10 range induction | Unproven | design §3.4, §9.3 | Creation-rule proof; edge-path mutation tests |
| `c*`-unit marginal | Argued at heuristic depth | `docs/SOUNDNESS-PROOFS.md` §8.9; audit F1/F4 | Derived challenge marginal |
| Design F2 fixed point | Unproven; parameter arithmetic | design §4; coin-binding §4.2 | Parameter search; C-2 for all instances |
| **S1** spend authority | V1 externally reviewed; V2 unproven | `docs/SOUNDNESS-PROOFS.md` §0, §7; `python -m pytest -q tests/test_value_binding_is_fixed.py` | V2 statement/prototype; review |
| **S2** one-spend | V1 reviewed (conditional); V2 not re-reviewed | `docs/SOUNDNESS-PROOFS.md` L3; `radix_testnet/chain.py` registry | Re-derive tag at new `A`/width; V2 registry tests |
| **CP** value binding | Unproven; toy-checked algebra | coin-binding §3–§4; toy script above | CB-1/A11 closed or explicitly stated |
| **P1** confidentiality | Unproven | `docs/CONFIDENTIAL-V2-ZK.md` | Simulator + negative-control toy test; hiding estimates |
| **P2** sender ambiguity | Argued; synthetic-model only | `docs/ANONYMITY-V2.md` §1.2, §4; `python experiments/confidential_v2/anonymity_simulation.py` | Live-testnet effective set; pool-share sweep |
| **P3** recipient unlinkability | Argued, inherited from C-8; not measured for V2 | `tests/test_testnet_stealth_end_to_end.py`; `docs/PRIVACY-MODEL.md` | V2 hint/scan measurement |
| **No inflation** | Unproven for V2; V1 conservation is accounting | `docs/CONFIDENTIAL-V2-MINT.md`; audit V1 bottom line | Mint mutation tests; CB-1 closed; D16 retracted |
| **Fork safety** | Designed only | design §7; `docs/CONFIDENTIAL-V2-MINT.md` §5; `PLAN.md` C-23 | Pinned genesis/vectors; replay tests; apply-time gate |

## 5. What the 2026-12-04 audit's F1–F8 imply for V2

- **F1 (error floor) — carries over and gets worse.** V2 leaves `q`, `d`, the 32 slots and the extraction floor
  unchanged (design §1), so ≈2^-120.6 knowledge error still bounds the system and "128-bit" remains unsupported. Worse:
  under hidden amounts the floor sits beneath value attachment, so an extraction failure can mint, not only forge. The
  owner's F1 decision precedes any V2 claim number (`docs/SOUNDNESS-PROOFS.md` §7).
- **Audit F2 (tag reduction) — carries over in shape; arithmetic does not transfer.** The tag is unchanged
  (`docs/CONFIDENTIAL-V2-MINT.md` §5.1), so L3's corrected reduction applies, but `A`'s geometry and β′ change, so the
  ~0.16-bit/~2.4-bit extrapolations at `2β′ = 2^17.56` cannot move to V2. One-note-per-key narrows the scope (attack 7),
  not the gap.
- **F3 (stale normative text) — carries over, worse.** More documents go stale on activation
  (`docs/CONFIDENTIAL-V2-RISK.md` §4), and `scripts/check_docs_truth.py` lacks V2 constants; a normative V2 text written
  now would freeze the row ambiguity.
- **F4 (paper extensions) — carries over and becomes load-bearing.** The shipped M-relation was already inferred; V2
  adds rows and a second relation. "Plausible, not proven" is exactly A3's V2 applicability, written out as A11/A9.
- **F5 (Rust/Python divergence) — carries over, worse.** V2 requires the two Python-only modes (independent relation
  challenges, range/carry absorption) and adds absorb points in no implementation; a divergence becomes a consensus
  fork, not a latent bug (`docs/CONFIDENTIAL-V2-RISK.md` attack 19; `PLAN.md` C-22).
- **F6/F7 (apply-path and payload checks) — implementation hardening, not assumptions.** MINT-6 needs apply-time checks
  including locally mined blocks (`verify_transactions=False`), and V2's payload re-opens F7's verified-equals-mined
  contract.
- **F8 (positive: estimator matches paper) — does not carry.** It verifies V1's `A`/`B0` labels only; V2 changes both
  and adds `[B_c; b_c]`, so quoting it repeats the D14 defect class; it remains the labelling template for the re-run.
- **Irrelevant:** F5(a)'s exact boundaries (±31,001 / ±20,075) are parameter-specific; F5(d)'s raw-Rust class-constancy
  gap is moot once the class row is deleted.

## 6. Minimum evidence set before any claim

Ordered; none is satisfied today. Owners are the programme brief's workstreams A–F (`docs/CONFIDENTIAL-V2.md` §6).

1. **One pinned statement.** Owner B. The 24-row per-input relation is adopted (design §3 reconciliation; coin-binding
   §3.7) and the earlier layout dispute is closed; specify every matrix row, weight, commitment position, digest input
   and challenge draw; show no wire field can influence an accepted statement (D14 generalised). Line-by-line spec
   checked against code, row count closed.
2. **CB-1, A11 and A9 written or explicitly stated.** Owners B, C. Derive the `rho_tilde*` norm bound; argue the
   two-relation composition; every gap gets a closure plan or stated assumption; no unresolved critical (C-19).
3. **Parameters re-priced and design F2 closed.** Owners B, C, E. C-2 on exact `A`, `B0`, `[B_c; b_c]` with labels
   pinned; `(kappa_c, lambda_c)` fixed point; C-17 re-run; A6 re-derived for the actual count; F1 claim-level decision.
   All margins at target, reproducible from a clean tree.
4. **Executable negatives with mutation proofs, and a prototype.** Owner D. Honest 2-in/2-out prove/verify; unbalanced,
   out-of-range, `q−1`, sum-wrap, transplant, vacuous-opening, rebound-output, cross-input, duplicate-note and two-tag
   negatives fail, with mutation proofs; P0-1b path still passes.
5. **A ZK simulator and its evidence.** Owners B, F. Witness-free simulator for the exact statement/transcript (H1–H4,
   G-RS1, unit conditioning) reviewed; a toy simulation that verifies; a distinguishability test with a negative control;
   hiding-parameter evidence. Acceptance: reviewed simulator; negative control fails.
6. **Anonymity measured.** Owner A. Effective set = `min(1,024, |E(anchor)|)` on synthetic pools then a live testnet;
   adversary pool-share sweep; value-blind decoy policy; bootstrap and `log2(P)` disclosure; no value filter in either
   implementation. Acceptance: measured set equals target.
7. **Mint and fork evidence.** Owners C, E. Derived coinbase rule mutation-tested; D16 retracted (minted path = cap); genesis/vectors pinned;
   replay refused; apply-time gate. Acceptance: no reachable mint; no replay.
8. **Python/Rust parity.** Owner D. Byte-identical fixtures for the new transcript points, both challenge streams and the
   zero-sum relation; transcript-order test; adversarial-envelope differential corpus (C-22). Acceptance: both directions
   agree.
9. **Independent review of the new construction.** Owner F. A named external cryptographer reviews the new statement,
   A3's V2 applicability, coin binding and the simulator; findings recorded, closed or stated. Acceptance: review
   recorded; no claim before then (`docs/CONFIDENTIAL-V2.md` §6 F; `docs/CONFIDENTIAL-V2-RISK.md` §5 G).
10. **Reproduction and doc-truth.** Owner E. V2 constants in `scripts/check_docs_truth.py`; figures reproducible from a
    clean tree; stale normative text (`docs/SOUNDNESS-PROOFS.md` L2/§7/§8, `docs/CONSENSUS-SPEC.md` §8.2,
    `docs/ANONYMITY.md`, `docs/C-1-VALUE-BINDING.md`) marked historical. Acceptance: gate passes clean.

## 7. What would falsify the programme

1. **A mint** (risk falsifier 1): an accepted transaction whose committed inputs exceed the notes they opened, or a
   coinbase commitment above emission plus fees.
2. **A class-row deletion without replacement** (falsifier 2): any accepted statement or per-member component
   influenced by the spend rather than derived from the anchor — D14 exactly.
3. **CB-1 or extraction failure** (design F1; coin-binding falsifiers 1–2): a short `h` with `B_c·h = 0` and
   `<b_c,h> = c*·Delta·e`; an accepted spend whose extracted amount differs from the opened note's value; A11 fails; or a
   `c*`-zero-divisor slot makes a range or coin-binding relation vacuous.
4. **Parameter failure** (design F2; falsifier 3): no note-commitment fixed point, any estimator re-run below target,
   or a structural attack on the extended proved matrix.
5. **A wrap, negative amount, or supply failure** (falsifiers 3–4): an accepted sum reaching `q`, an output at
   `q−1`/negative, a `check_supply` bypass, or vectors frozen against a wrong supply assumption (D16 was retracted: the minted path equals the cap).
6. **A double spend** (falsifier 5): two accepted spends of one note, or a tag not a function of the opened witness.
7. **A confidentiality break** (falsifier 8): a distinguisher between real and simulated transcripts, or any
   transcript/wire field revealing an amount or index beyond the stated leakage.
8. **An anonymity failure** (falsifier 9): effective set collapsing at ring size under adversarial pool share, or a
   value/timing-correlated decoy policy by construction.
9. **A divergence, replay or practical failure** (falsifiers 10–12): Python and Rust disagreeing on one envelope, an
   old-chain spend accepted on V2, a migrated note claimed twice, or unbounded verification cost.
10. **A missing or unstated assumption**: CB-1, A9, A10, A11, the `c*` marginal or design F2 silently inherited — the
    failure this ledger prevents.

## 8. Standing statement

Nothing here is implemented, activated, reviewed or claimed. There is no V2 construction, proof, test, vector, genesis or
review; every evidence entry is a document, a toy model, or a measurement of the **shipped** protocol. The shipped
protocol remains **P0-1b with public amounts and value-filtered rings** until the construction exists, the minimum
evidence set is met and an independent review is recorded (`docs/CONFIDENTIAL-V2.md` §7; `docs/DECISIONS.md` D15).

## Status update (2026-12-04, same day)

Since the first pass, the layout dispute this document flagged has been **resolved in favour of the 24-row per-input
relation** (4 `A` + 1 `A'` + 18 `B_c` + 1 `b_c`, witness 34 components): that is what
`experiments/confidential_v2/statement.py` implements and what the coin-binding document specifies. The design
document's earlier first-pass statement is retired and its §6 size estimate now carries the adopted figures and the G4
carry caveat (retired figures: `docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`). The "design F2" falsifier label
is document-local and distinct from the 2026-12-04 audit's F2; both documents now say so.

Executable artifacts now exist and are toy-only:
- `experiments/confidential_v2/coin_binding.py` — 33 toy checks for the binding equations;
- `experiments/confidential_v2/statement.py` + `test_statement.py` — 30 tests: honest/relaxed acceptance, nine
  distinct negative codes (ring, tag, coin head, coin binding, balance, range, no-wrap, canonical amount,
  zero-component), unit-c* and zero-divisor cases, and a
  named-input leak detector;
- `radix_testnet/ring_policy_v2.py` + `tests/test_ring_policy_v2.py` — 47 tests for the unfiltered-ring policy
  (experimental; not imported by any product path).

**None of this changes the evidence status in the tables above**: the load-bearing steps (CB-1/A8, A11, A9, A10, the
c*-unit marginal, the parameter fixed point, the real extraction and the ZK simulator) remain unproven. The toys can
refuse constructed negatives; they cannot show security.
**Update.** The first real-parameter slices now exist (still toy/experimental and not wired):
`radix_testnet/v2_conservation.py` (mint/conservation/no-wrap arithmetic and the corrected supply status) and
`radix_core/candidate_b/lattice/v2_statement.py` (the reviewed layout at real parameters: one relation 24×34
with W_0 = 49; 2-in/2-out 48×68, witness 68, `z` 157, `z'` 68, 60 range rows, 204 components, 163,328 B proof). Their tests prove counts and negative codes,
not soundness; the assumption statuses in the tables above are unchanged. There is also a **transaction-level
toy** (`experiments/confidential_v2/transaction_statement.py`, 18 tests): two stacked relations (48 rows),
witness 68, four pads, 60 range rows, fee-inclusive balance, the §3.7 size arithmetic and 13 refusal codes.
A9's single-proof composition is *assumed and labelled*, not modelled -- stacking linear equations is not a
proof that one SMILE proof realises the composition.
