# Confidential V2 — programme brief

> **Status update (2026-12-04, after the round-2 review of the remediation).** A second independent review
> attacked the remediation itself and recommended **pausing the route-(i) claim track**; its record is
> [`docs/AUDITS/2026-12-04-confidential-v2-design-review-round2.md`](AUDITS/2026-12-04-confidential-v2-design-review-round2.md).
> The mechanical findings are being fixed (E7, C-1 convergence, A6 counts, pad/ZK claims). **D17 is decided:
> option (b), an explicitly unclaimed prototype**, with the scaled-down CB-1 experiment and C-2 pricing as the
> prerequisites for any future claim decision (PLAN C-34/C-35); **D18** records the design-record choices
> (C-1 adopted, range-all-four mandatory). **D17 prerequisites are done (2026-12-04):** the scaled CB-1
experiment neither falsifies nor supports CB-1 at V2, and the C-1 mask's generic-SIS estimate is 2^122.06
classical (5.9 bits below 2^128) — route (i) cannot support a 128-bit claim and continues only as an unclaimed
prototype; route (ii) costing is the next step. No claim. Original status: The independent design review is recorded at
> [`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md).
> V2 remains unproven; the decisive blocker is **A11** (the `c*`-scaled extraction cannot close at these
> parameters — [`CONFIDENTIAL-V2-A11-ANALYSIS.md`](CONFIDENTIAL-V2-A11-ANALYSIS.md)), and the owner route/claim-level
> decision is **D17** in `docs/BLOCKED.md` §5. The seven remediation workstreams (composition, A6 draft, pad rule,
> mint/fork fixes, canonical amounts, pricing plan, figure purge) are landed and unproven; **no confidentiality or
> anonymity claim is made**, and the shipped protocol remains P0-1b.


**Status: owner decision D15 (2026-12-04). Design and implementation are underway; nothing here is a claim.**
This document is the contract for the programme: what is being built, why the two problems are one, what is known
to be hard, how the work is split, and when a result may be believed. The policy decision is recorded in
`docs/DECISIONS.md` D15; the research it replaces is `docs/C-1-VALUE-BINDING.md`.

## 1. What the owner decided

- **Private amounts.** Notes and spends must hide values; the ledger must not publish them.
- **Fix the `1,024 -> n_V` anonymity gap.** The ring must not be filtered down by equal-value classes.
- **Size and phone constraints are withdrawn.** Desktop-class nodes are the target; a large proof/wire is acceptable
  if the privacy argument is sound.
- **No launch claim.** No protocol change is activated, and no confidentiality claim is made, until the soundness
  argument is written and independently reviewed.

## 2. Why these are one problem

Today's value binding is a *filter*: a ring member is openable only if the ledger records a note of the declared value
under it, so the plausible set is `n_V` (members whose note holds that value), not the ring size. The filter exists
because values are public. Hide the values, and the verifier cannot tell which members hold what: the filter
disappears, and the plausible set becomes the ring (subject to pool size and decoy policy). So private amounts are not
an add-on to the anonymity fix; they *are* the anonymity fix. The converse also holds: any design that hides values
must still prove **value attachment** (the note really holds the declared amount) or inflation returns -- so the
class row must be replaced, not merely deleted.

## 3. The target architecture (to be confirmed by the design workstream)

- **Note:** `(key, commitment C, hint)`. The ledger records `C` and the ring/tag state; values are never on chain.
- **Spend proof:**
  1. ring membership over **keys only** (1,024 members, no value filter);
  2. linkable tag from the same witness (unchanged from the current design);
  3. **coin binding**: the note's committed value is the value being spent (replaces the class row);
  4. **balance**: committed inputs equal committed outputs plus the fee;
  5. **range**: each output value lies in `[0, MAX_ATOM)`.
- **Decoy selection:** over all eligible notes with a stated, measured policy; bootstrap rule for a young pool; no
  value filtering. Effective anonymity must be measured, not asserted.
- **Fork:** new protocol version and envelope, new genesis, new vectors, activation gated.

## 4. The known obstacle and the two routes

C-1 proved the central obstruction: coefficient-domain digit membership and integer balance are not product sets over
the 32 quartic slots, so they cannot be stated in the current relation class without help. Options:

1. **Slot-0 amounts.** Carry the amount in slot 0 with binary planes and `e`-weighted relations
   (`slot_amounts.py`). The prototype's proof was ~85 KB and ~1.78x the old wire budget -- now affordable. Open:
   coin binding to the ledger commitment, composition with extraction, alpha-slot accounting (A6), and the
   relation-challenge mode's Python/Rust parity.
2. **New relation class.** A fully-splitting modulus plus a `Z_q`-linear-relation proof (the paper's ULP route):
   new extraction argument, estimator and C-17 re-runs, both implementations. Larger, but removes the slot-0 hack.

The design workstream must pick one, justify it, and state what would falsify the choice.

## 5. Hard problems to be solved (not assumed away)

- **Coin binding.** The ledger commitment `C` and the proof's committed value must be tied to the same witness and
  the same opening; the retired shift's failure was exactly a statement the attacker could influence. The new
  binding must be derived from the ledger, not the spend.
- **Range and balance soundness.** A commitment opening is not a range proof; the coefficient-domain obstruction is
  real. The slot-0 construction's assumptions (A6/A7) must be written, not inherited silently.
- **Extraction composition.** The relaxed relation `A_ext s* = c* E_iota` and the `c*`-unit event must be re-derived
  for the new statement; a zero-divisor `c*` must not let a value escape.
- **Anonymity accounting.** With values hidden, `n_V` should become the ring; this must be measured against decoy
  selection, pool size, change patterns, and any value-correlated timing.
- **Fee and reward leakage.** Mining rewards and fees are still visible in some form; what that reveals and how to
  bound it is part of the design.
- **No wrap / supply cap.** Range bounds must interact correctly with `MAX_ATOM` and the supply cap.

## 6. Workstreams and done-when

| Stream | Output | Done when |
|---|---|---|
| **A. Anonymity** | `docs/ANONYMITY-V2.md`, simulation under `experiments/confidential_v2/` | decoy policy stated; measured effective set on synthetic pools; bootstrap rule; no value filter remains |
| **B. Construction** | `docs/CONFIDENTIAL-V2-DESIGN.md`, statement/commitment/range/balance/coin-binding spec, prototype sketch | every relation named with its matrix rows, transcript, and assumptions; route chosen with justification |
| **C. Soundness/risk** | `docs/CONFIDENTIAL-V2-RISK.md` | adversarial review of A+B; each gap has a closure or a stated assumption; no unresolved critical |
| **D. Implementation** | Python prototype; then Rust | private notes prove/verify end to end; balance/range/coin-binding negatives refused; Python/Rust parity |
| **E. Fork** | version/envelope/genesis/vectors/activation | new genesis and vectors pinned; activation gated on review |
| **F. Audit** | independent review of the new construction | review recorded; no confidentiality claim before it |

PLAN items C-18..C-23 track these; BLOCKED records what is needed from outside.

## 7. What is explicitly not claimed now

No confidentiality, no anonymity improvement, no security level, no launch. The current shipped protocol remains
P0-1b with public amounts and value-filtered rings until the new design is reviewed and activated. This brief is a
plan; it is not evidence that the plan works.

## 8. Workstream outputs (2026-12-04, first pass)

The first pass landed three documents and two executable sketches. They are **design/analysis, not results**:

- `docs/CONFIDENTIAL-V2-DESIGN.md` (workstream B): chooses the **slot-0 route with a new coin-binding layer**,
  specifies the note format (key + commitment + hint), the proved statement's blocks and equations, the hard cases
  (relaxed extraction, c* units, coin binding, balance, range, no-wrap), a fork plan, a size estimate, and a
  "what would falsify this" list. Companion: `experiments/confidential_v2/statement_sketch.py`.
- `docs/ANONYMITY-V2.md` (workstream A): quantifies the value-filter leak, proposes the **unfiltered ring policy**
  (ring = min(1024, |eligible pool|), value-blind decoys, bootstrap rule, retirement of the deterministic
  never-used decoys), states the leaks that remain, and defines acceptance targets.
  Companion: `experiments/confidential_v2/anonymity_simulation.py` (synthetic pools only -- not chain data).
- `docs/CONFIDENTIAL-V2-COIN-BINDING.md` (coin-binding workstream): the one-of-ring construction. Each note
  carries a coin `C=(t_0,u)=(B_c·rho, <b_c,rho>+v·e)`; per coin the proof adds 18 zero-message `B_c` rows and
  one `b_c` row carrying the amount message, publishing fresh anchors `T_0=B_c·rho_tilde`, `t'=<b_c,rho_tilde>+A`;
  the 24-row relation proves ring/tag/coin-opening together and the slot-0 relations prove range/balance. Named-input
  binding is rejected because it collapses the effective set to 1 (and repeats D14's attacker-chosen statement).
  Companion `experiments/confidential_v2/coin_binding.py`: 33 toy checks (honest/relaxed extraction pass;
  substitutions refused; named-coin leak detector vs one-of-ring permutation-equivariance). New assumptions are
  named, not hidden: **CB-1** (short-kernel-target binding, not an M-SIS reduction), **A11** (extraction extension),
  the `c*`-unit marginal now load-bearing for value, A6 for 60 β checks plus 7 relation challenges, and parameter
  re-pricing for `[B_c;b_c]`, `A`, `B0` and the F2 width fixed point (A9 two-relation composition assumed).
- `docs/CONFIDENTIAL-V2-MINT.md` (mint/fee workstream): the mint rule (one creation path: genesis + one derived
  reward note per block, public emission and fees, committed coinbases), the fee decision (fees stay public -- a
  stated leak), the block conservation identity, the exact no-wrap inequality (`n_in·(M-1) < q` and
  `(n_out+1)·(M-1) < q`, i.e. `n_in <= 3`, `n_out <= 2`), and the corrected supply arithmetic: the minted path
  (heights 1..) sums to exactly the cap, and the earlier D16 'exceeds the cap / halts early' claim was
  retracted after review (the extra 2,000 belongs to the unminted genesis block).
- `docs/CONFIDENTIAL-V2-ZK.md` (ZK workstream): the privacy target, the Fiat-Shamir-with-aborts simulator outline
  (Rej1 responses, hidden messages, programmed challenges, back-substituted first move), nine leakage channels,
  the evidence checklist, and the explicitly unproven steps (H4 first-move reconstruction, G-RS1 Rej1/FS
  interaction). No theorem is claimed.
- `docs/CONFIDENTIAL-V2-RISK.md` (workstream C): the adversarial review. Its critical findings are the next design
  tasks: (1) **coin binding has no construction yet** -- the existing slot-0 prototype does not bind amount messages
  to coins, and a uniform-blinding commitment would be vacuously closed; (2) the **mint side is outside every
  proof** (coinbase/fees) and must gain a rule; (3) **no-wrap is a caller invariant**, not consensus; (4) retiring
  the class row leaves **index-to-note binding** unowned; (5) the anonymity policy's "coin binding must be
  one-of-ring" constraint must be reconciled with the design (a binding that dereferences the input commitment makes
  the effective set 1); (6) the **ZK/simulation argument is unowned**.

**Implementation workstream (same day, toy-only):** `docs/CONFIDENTIAL-V2-ASSUMPTIONS.md` (the assumptions/evidence
ledger, 6 inherited + 6 new assumptions), `radix_testnet/ring_policy_v2.py` + 66 tests (experimental unfiltered-ring
policy; not imported by any product path), and `experiments/confidential_v2/statement.py` + 30 tests (toy statement:
24-row relation, nine negative codes, canonical-amount and zero-component rules, relaxed-extraction shape,
named-input leak detector) and
`experiments/confidential_v2/transaction_statement.py` + 18 tests (the 2-in/2-out toy transaction:
48-row stacked relation, witness 68, four pad blocks, 60 range rows, balance including the fee, the
§3.7 size arithmetic, and 13 distinct refusal codes; A9's single-proof composition is assumed, not
modelled). **Layout
reconciliation:** the C-1 statement is adopted (DECISIONS D18): 204 components, `W_0` 78, `z` 162, 165,632 B
proof / 414,080 B wire (`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`).
The toys prove nothing about security.

**First code slices (same day, toy/experimental only):** `radix_testnet/v2_conservation.py` + 10 tests
(block-reward identity, conservation residual, the exact no-wrap bound and shape limits, and the corrected
supply arithmetic after the D16 retraction); `radix_core/candidate_b/lattice/v2_statement.py` + 21 tests (C-1
layout at real parameters: one relation 24 rows × 34 columns, 2-in/2-out 48×68 with witness 68, four pads,
`W_0` 78, `z` 162, `z'` 68, 60 range rows, 204 components, 165,632 B proof / 414,080 B wire; formula
arithmetic). Both modules are experimental, are not imported by any product path (an AST
test proves it), and change no consensus rule.

**Remediation workstreams (2026-12-04, all unproven):**
`docs/CONFIDENTIAL-V2-A11-ANALYSIS.md` (the decisive A11 analysis: the `c*`-scaled extraction cannot close at these
parameters; four repair routes, all needing a lemma, a parameter change or route (ii));
`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` (the composition spec: one instance, one shared `c*`, two descents, 165,632 B);
`docs/ALPHA-SLOTS-V2.md` (the A6 draft; no 2^-120 claim survives its arithmetic);
`docs/CONFIDENTIAL-V2-PAD-RULE.md` (normative pad freshness + the `(1−f)·min(R,P)` effective set);
`docs/CONFIDENTIAL-V2-FORK-PLAN.md` (activation records, per-network magic, block-hash-bound reward coins);
`docs/CONFIDENTIAL-V2-PRICING.md` (what must be priced, by which estimator run);
`docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md` (current vs retired figures). Executable: `experiments/confidential_v2/`
`a11_extraction.py`, `composition_model.py`, `alpha_slots_v2.py`, plus canonical-amount rules E8/E9 in
`statement.py` and pool-share/pad checks in `anonymity_simulation.py`.

**Review package (2026-12-04):** `AUDIT-BRIEF-V2.md` at the repository root is the engagement brief for an
independent cryptographer: seven scopes (coin binding first), the construction in five minutes, the seven
questions we most want answered (including "what is the cheapest way to kill this?"), the evidence and
reproduction commands, and the statement that no audit, claim or activation exists.

**Route-(ii) costing is complete (2026-12-04, D19).** Four workstreams produced
[`ROUTE-II-COSTING.md`](ROUTE-II-COSTING.md), [`ROUTE-II-ULP.md`](ROUTE-II-ULP.md),
[`ROUTE-II-MODULUS.md`](ROUTE-II-MODULUS.md), [`ROUTE-II-IMPLEMENTATION.md`](ROUTE-II-IMPLEMENTATION.md) and
[`ROUTE-II-CLAIM-FEASIBILITY.md`](ROUTE-II-CLAIM-FEASIBILITY.md), plus five executable scripts under
`experiments/route_ii/`. **Outcome: route (ii) is costed and not chosen** — it cannot support a 128-bit claim on
today's evidence (ceiling ≈121.66 bits under unpriced assumptions; 2^-113.66 at [25]'s own parameters; the
fully-splitting modulus destroys SMILE's extraction theorem; the ring-size ladder breaks; 16–30 months and a
budget renegotiation). **The V2 claim track is stopped.** Route (i) remains D17's explicitly unclaimed
prototype; the only optional next spend is the bounded no-code feasibility package in `ROUTE-II-COSTING.md` §4,
which is not authorised. No claim is made anywhere.

**AI-only experiment package (2026-12-04, D20):** the owner-authorised experiment produced the auditor, cryptographer,
legal, genesis and release/ops reports plus the launch-readiness review under `docs/experiment/`; D21 records the
published claim level (≥121-bit P0-1b soundness, 121–124 band, no 128/confidentiality claim, amounts public,
anonymity n_V) and D22 defines the experiment's "launch" as a monitored value-free research network with the
mainnet gate closed. No value launch is approved and the real audit/ceremony/legal/ops work remains open.

**Next design tasks (critical path):** coin binding under the one-of-ring constraint; the mint/fee conservation rule;
consensus-level no-wrap; the ZK simulation argument; then the Python prototype, with the "minimum evidence set" in the
risk document as the acceptance bar.
