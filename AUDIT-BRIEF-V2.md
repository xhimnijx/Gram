# Audit brief — Confidential V2 (D15): private amounts and unfiltered rings

**Status: design review, not a code audit.** Nothing in this brief is implemented, activated, audited, or claimed.
The shipped protocol remains **P0-1b** (public amounts, value-filtered rings); its own review package is
[`AUDIT-BRIEF.md`](AUDIT-BRIEF.md). This brief exists because owner decision **D15** (2026-12-04) chose a different
construction, and the V2 programme's own assumptions ledger says what must be attacked before that construction is
entitled to any claim at all.

**What this is.** A self-contained brief for an independent cryptographer considering a review of the V2 *design*: the
note/coin-binding construction, the composition of its two relations, the anonymity change, the confidentiality
argument, the mint/conservation rules, and the parameter repricing that is missing. It says what to audit, what the
project already knows is unproven, where the evidence is, how to reproduce the executable toys, and what a useful
report would look like.

**Review history (2026-12-04).** This design has already had one independent review; its record is
[`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](docs/AUDITS/2026-12-04-confidential-v2-design-review.md).
It found that no V2 claim is supported as the documents stand: off-slot amounts are accepted (A3), the pad can
reveal the index (D1), the `c*`-scaled extraction cannot close in the CB-1 margin (A2/A11), and A6 is not
written (C1). The remediation round is recorded in `docs/CONFIDENTIAL-V2-A11-ANALYSIS.md`,
`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`, `docs/ALPHA-SLOTS-V2.md`, `docs/CONFIDENTIAL-V2-FORK-PLAN.md`,
`docs/CONFIDENTIAL-V2-PRICING.md` and `docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`; PLAN C-25..C-33 track the
remaining work. A second review should concentrate on A11's four repair routes, the C-1 composition, and the
draft A6 argument; the owner route decision is D17 in `docs/BLOCKED.md` §5.

**What this is not.** Not a security claim, not a certification, not a substitute for reading the documents. There is
no implementation of V2 to audit — deliberately, so the design can be broken on paper first. The executable artifacts
are *toy models with integer arithmetic*; they check algebra and refusal codes, not security.

**Repository:** `https://github.com/xhimnijx/Gram` (MIT). Pin the commit audited. The programme brief is
[`docs/CONFIDENTIAL-V2.md`](docs/CONFIDENTIAL-V2.md); the evidence ledger is
[`docs/CONFIDENTIAL-V2-ASSUMPTIONS.md`](docs/CONFIDENTIAL-V2-ASSUMPTIONS.md) — read its tables before anything else.

---

## 1. What you are being asked to review

| # | Scope | The question | Where the argument is |
|---|---|---|---|
| **A** | **Coin binding (highest value)** | Does the one-of-ring construction actually bind the amount to the note, or can a prover substitute value, member, anchor or coin while remaining one-of-1,024? What would a reduction to M-SIS/SIS need, and is **CB-1** (short-kernel-target) a reasonable stand-in? | [`docs/CONFIDENTIAL-V2-COIN-BINDING.md`](docs/CONFIDENTIAL-V2-COIN-BINDING.md) |
| **B** | **Two-relation composition and extraction (A9/A11)** | Does stacking two 24-row relations into one proof preserve soundness (no cross-relation witness mix, no index mix)? Does SMILE extraction extend to the 24-row block witness, and is the extracted coin-opening block's norm bound adequate for the short-`h` step? | same, §3, §6; [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) §3–§6 |
| **C** | **Range, balance, α-slot accounting (A6/A10)** | Are 60 β checks (2 outputs × 30 planes) plus 7 relation challenges sound under the α-slot argument? Is balance with the public fee correct in both the congruence and the no-wrap sense, and is **A10** (input range by induction) really needed or avoidable? | [`docs/CONFIDENTIAL-V2-DESIGN.md`](docs/CONFIDENTIAL-V2-DESIGN.md) §3–§4, [`docs/CONFIDENTIAL-V2-MINT.md`](docs/CONFIDENTIAL-V2-MINT.md) §4, [`docs/ALPHA-SLOTS.md`](docs/ALPHA-SLOTS.md) |
| **D** | **Anonymity (D15's other half)** | With the value filter removed and decoys chosen value-blind over the eligible pool, is the effective set really the pool? Do the fresh anchors/pad blocks/zero-sum relation leak a link to the input coin? Does one-note-per-key make per-key tags per-coin, or does it create a linking handle? | [`docs/ANONYMITY-V2.md`](docs/ANONYMITY-V2.md), [`radix_testnet/ring_policy_v2.py`](radix_testnet/ring_policy_v2.py) |
| **E** | **Confidentiality / ZK** | Can the simulator for the extended statement actually be written (Fiat–Shamir with aborts, hidden messages under M-LWE, programmed challenges, back-substituted first move)? Which of the nine leakage channels are protocol leaks rather than proof leaks? | [`docs/CONFIDENTIAL-V2-ZK.md`](docs/CONFIDENTIAL-V2-ZK.md) |
| **F** | **Mint, conservation, fork** | Is there exactly one creation path (genesis + derived reward note)? Is the fee staying public acceptable, and is the no-wrap inequality (`n_in·(M−1) < q`, `(n_out+1)·(M−1) < q`) sufficient for every reachable configuration? Is the fork plan honest about what activation would require? | [`docs/CONFIDENTIAL-V2-MINT.md`](docs/CONFIDENTIAL-V2-MINT.md), [`docs/CONFIDENTIAL-V2-DESIGN.md`](docs/CONFIDENTIAL-V2-DESIGN.md) §7 |
| **G** | **Parameters** | `A` (4×34 / 4×68), `B0` (10×91 / 10×157), the new `[B_c; b_c]` (19×21), and the F2 pad/witness fixed point are **not** in the estimator; the documented margins are 6.2/7.5-bit heuristic checks, not security estimates. What should be priced, and by whom? | [`docs/CONFIDENTIAL-V2-DESIGN.md`](docs/CONFIDENTIAL-V2-DESIGN.md) §6, [`docs/CONFIDENTIAL-V2-ASSUMPTIONS.md`](docs/CONFIDENTIAL-V2-ASSUMPTIONS.md) |

**A alone is the highest-value review**, and it is the smallest: the construction is a page of equations (§3 of the
coin-binding document), with the load-bearing step named (CB-1) and the thing a reviewer must check (A11) stated.

## 2. The construction in five minutes

- Each note carries a **coin** `C = (t0, u) = (B_c·ρ, ⟨b_c, ρ⟩ + v·e)` with a short KDF-derived opening `ρ`.
- A spend proves, in one ring proof over **1,024 keys** and **without naming the input**, four blocks per input:
  `A·s = P_ι` (key rows, 4 rows), `A'·s = T` (tag row, 1), `18` zero-message `B_c` rows, and `1` `b_c` row carrying
  the amount message. **24 rows, 34 witness components per input** (`w = (s, rho_w)`, `rho_w = ρ − ρ̃`).
- Per coin the prover publishes **fresh anchors** `T0 = B_c·ρ̃` and `t' = ⟨b_c, ρ̃⟩ + A`; the 24-row relation ties them
  to the note coin via extraction on the relaxed matrix: `M·w* = c*·E_ι`, then divide by the unit `c*` in every slot.
- The four amount messages feed the slot-0 range/balance relations, so the range-proven amount is the output coin's
  committed value. The value filter is gone: the ring is **all eligible keys**, decoys are value-blind.
- **Named-input binding is rejected** on purpose: a public input commitment is a ledger object whose key is recorded,
  so the effective set collapses to 1 (and it repeats the D14 attacker-chosen-statement failure). The rejection is part
  of what needs checking: does the one-of-ring form really avoid it?
- **Assumptions**, stated not hidden: **CB-1** (short-kernel-target binding — not an M-SIS reduction), **A11**
  (extraction extends to the 24-row relation; the extracted opening-block norm bound is underived), **A9** (the
  two-relation composition is assumed), **A10** (input range by induction), the **c\*-unit marginal** (now carrying
  value, not just uniqueness), **A6** for 60 β + 7 relation challenges, and the parameter/F2 fixed point.

## 3. What the project already knows is unproven (read this before spending time on it)

From [`docs/CONFIDENTIAL-V2-ASSUMPTIONS.md`](docs/CONFIDENTIAL-V2-ASSUMPTIONS.md) and
[`docs/CONFIDENTIAL-V2-RISK.md`](docs/CONFIDENTIAL-V2-RISK.md):

1. **CB-1 and A11 are the decisive gaps.** The toy's kernel is trivially searchable; nothing here is a reduction.
2. **No ZK argument is written.** There is an outline, nine leakage channels, and an evidence checklist; no theorem.
3. **No implementation of V2 exists** — no prover, no verifier, no wire format, no fork machinery. The toy modules
   (`experiments/confidential_v2/statement.py`, `transaction_statement.py`, `coin_binding.py`,
   `radix_core/candidate_b/lattice/v2_statement.py`, `radix_testnet/v2_conservation.py`) check layout, algebra and
   refusal codes only.
4. **Parameters are unpriced.** The estimator covers neither `B0`'s new geometry nor `[B_c; b_c]`; the remaining margins
   are heuristic. Where a number is quoted, it is formula arithmetic and says so.
5. **The 2026-12-04 audit's F1 applies with more force**: the SMILE knowledge-error floor gives a proven level of about
   121–124 bits, and hidden amounts now depend on it. The claim-level decision is the owner's and is still open.
6. **Two adversarial reviews of the first slices found real defects** — the layout had the response widths backwards
   (now 157/68, not 49/13) and the conservation module misread the supply schedule (D16 was a false alarm: genesis
   mints nothing, the minted path sums to the cap exactly). Both are recorded
   ([`CONFIDENTIAL-V2-LAYOUT-REVIEW.md`](docs/CONFIDENTIAL-V2-LAYOUT-REVIEW.md),
   [`CONFIDENTIAL-V2-SLICE-REVIEW.md`](docs/CONFIDENTIAL-V2-SLICE-REVIEW.md)). The project expects more of this kind
   of finding, which is why the design is being reviewed before code.

## 4. Questions we most want answered

1. **CB-1:** is the short-kernel-target problem (find short `h` in `ker(B_c)` with `⟨b_c, h⟩ ≠ 0`) a reasonable
   assumption for this parameter regime, and what would a reduction to M-SIS require? Is there a simpler construction
   that avoids it (e.g. a direct commitment to `(value, key)` that still hides the member)?
2. **A11:** does the relaxed extraction actually produce a short enough coin-opening block after division by `c*`, and
   what norm bound would make the short-`h` argument valid? If it fails, does the value-binding argument fail with it?
3. **A9:** does the 2-relation composition require independent challenges, and if so what does that do to the
   proof size and to the D15 anonymity claim? Is there an adversary that exploits a shared challenge across the two
   relations?
4. **Anonymity:** with value-blind decoys and fresh anchors, can a verifier link a spend to the input coin through the
   anchors, pad blocks or the zero-sum relation? Is one-note-per-key enough to keep tags per-coin?
5. **ZK:** is the FS-with-aborts simulation in the ZK document repairable, or is it the wrong approach for this
   statement? What is the minimum honest disjunction that would be acceptable?
6. **Soundness budget:** with the 121–124-bit knowledge-error floor, is a 2^{-120}-level claim the most the design can
   honestly support, or do the new relations add their own error terms that push the bound lower?
7. **Kill it early:** what is the cheapest experiment or counterexample that would show the construction cannot work
   (as the coefficient-domain obstruction did for the earlier design)? Please say so in the first page of the report.

## 5. Evidence and how to reproduce what exists

All commands are run from the repository root.

```bash
python experiments/confidential_v2/coin_binding.py                 # 33 toy checks of the binding equations
python experiments/confidential_v2/statement.py                    # one-relation toy statement, exit 0 on success
python -m pytest -q experiments/confidential_v2/test_statement.py -o addopts=""          # 20 passed
python experiments/confidential_v2/transaction_statement.py        # 2-in/2-out toy transaction, 18 tests companion
python -m pytest -q experiments/confidential_v2/test_transaction_statement.py -o addopts=""  # 18 passed
python -m pytest -q tests/test_v2_conservation.py tests/test_v2_statement_layout.py tests/test_ring_policy_v2.py -o addopts=""
python scripts/check_docs_truth.py                                  # the repository's own claims gate
```

The toys use integer toy arithmetic; they are written so a negative is **refused with a distinct code**, and they are
explicit that A9/A11/CB-1/A3 are assumed. They cannot test the load-bearing step at toy scale — that is the point of
asking a cryptographer.

## 6. Out of scope

- The **shipped** P0-1b construction and its code (see [`AUDIT-BRIEF.md`](AUDIT-BRIEF.md)).
- Any implementation review of V2 — there is no implementation.
- Formal verification of SMILE itself, or of the BDLOP commitment; those are inherited assumptions (A1/A3).
- The website, node operations and wallet UX, except where a V2 privacy claim would be weakened by a deployment
  decision (e.g. a public API that exposes per-payment data).

## 7. What a useful report looks like

The 2026-12-04 review (([`docs/AUDITS/2026-12-04-independent-cryptographer.md`](docs/AUDITS/2026-12-04-independent-cryptographer.md)))
is the model: findings labelled by severity, each with the claim, why it is wrong or unproven, and a reproduction;
answers to the numbered questions above; a clear statement of what was **not** reviewed; and an overall "can this
construction claim what it claims" verdict, not a score.

Specifically useful: **reproduce a break of CB-1 or A11** at the parameter scale; show the composition admits a
cross-relation attack; show the anchors leak the input coin; or show the design admits a simple counterexample that
kills it cheaply. A "cannot conclude" report that explains exactly which step is unproven is more useful than a
confidence claim.

**Engagement:** the project pays no audit fee and has no funding; it offers co-authorship of the resulting review record
if the reviewer wants attribution, and an explicit statement of what was not reviewed. Nothing in this repository may
be presented as audited until a signed report exists.

**Send findings to:** the repository issues (label `audit`) or the owner directly. Findings are recorded and reproduced
before they are believed; that working rule has already caught real defects in this programme.
