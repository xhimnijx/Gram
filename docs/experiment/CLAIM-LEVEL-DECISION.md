# Claim-level decision — what may be published for a mainnet-candidate launch

> **AI role-play experiment — no human/independent review, no third-party audit, no security guarantee.**

**Status and scope.** AI-recorded, owner-delegated decision of the AI-only experiment (D20,
`docs/EXPERIMENT-AI-ONLY.md`), by its cryptographer role. It fixes the claim level for a mainnet-candidate
launch and supplies the exact wording for owner decision **D21** in `docs/DECISIONS.md`. Not an audit,
certification, DECISIONS.md edit or security guarantee; the lead must transcribe §5's D21 record before any
launch surface states the claim. Scope: the shipped P0-1b class-row value binding over the tagged SMILE ring
signature (`M = [A; A'; 0]`, `R_q = Z_q[X]/(X^128 + 1)`, `q = 4,294,966,337`, ring 1,024, `k = 4`, `k' = 1`,
23,296-byte proof / 23,808-byte tagged proof) with **public amounts** (D2/D9). Confidential V2 is out of scope
and unclaimed (D17 option b, D19).

## 1. The decision

> **At least 121-bit soundness for the shipped P0-1b construction under assumptions A1–A7, with the F1
> knowledge-error floor stated (the project's 121–124-bit band, not 128); no 128-bit claim; no confidentiality
> claim; amounts public; effective sender anonymity set n_V.**

- **Adopted:** value binding and one-spend-per-key sound to **at least 121 bits**, conditional on A1–A7 of
  `docs/SOUNDNESS-PROOFS.md` §2, at the quoted **121–124-bit** band. The binding term is F1's knowledge-error
  floor, **≈2^-120.6** — the band's conservative end under the project's nearest-integer convention (§2.1).
- **Withdrawn:** any **128-bit** claim (including 127-bit or "≈128-bit" variants) and any implication that the
  lattice prices establish 128 bits; every **confidentiality** claim (hidden amounts, confidential transactions,
  amount/value privacy, shielded value). Amounts are public (D9); V2 is an unclaimed prototype.
- **Anonymity:** signature-level hiding only (the proof does not reveal which ring member signed), with the
  **effective sender anonymity set n_V** — ring members whose note holds the declared value — stated wherever
  anonymity appears. n_V is public, bounded by `S/V`, and often 1; it is not 1,024.
- **Unchanged:** "research prototype, no value, not a currency, not audited"; the experiment label on every
  artifact; the gap to a real cryptographer's review (**C-3**) and a third-party audit remains stated.

The claim is deliberately **conditional, banded and unaudited**, not a security level of the kind an audit
produces: the number is publishable only with the F1 floor, the A1–A7 condition, the generic-lattice caveat, the
public-amounts statement and the n_V statement attached. It is a claim about the pinned tree, not a floating
promise; failing gates or a drifting commit suspend it.

## 2. Why this level — the inputs

### 2.1 F1: the proof system's own error floor sets the level

From the 2026-12-04 review (`docs/AUDITS/2026-12-04-independent-cryptographer.md`, F1) and the SMILE paper's
Lemma A.1/Theorem B.1, at `p ≈ 2^-31.4`, `d/ℓ = 4`: knowledge error **`32·p^4 ≈ 2^-120.6`**, per-challenge term
**`2·p^4 + q^-4 ≈ 2^-124 … 2^-123`**. The **proven** soundness of the shipped proof system is therefore on the
order of **121–124 bits, not 128** (`SOUNDNESS-PROOFS.md` §7; recomputed here as 2^-120.600 and 2^-124.469).
`SECURITY_BITS = 128` in `radix_core/candidate_b/lattice/params.py` is the paper's parameter target, not a proof
claim. Whether 2^-120.6 caps practical security or is proof looseness needs Fiat–Shamir loss accounting, which
neither the paper nor this tree performs, so the claim states the floor rather than resolving it.

### 2.2 A3, L1 and L2: value binding inherits the floor

Everything is conditional on **A3**, SMILE knowledge soundness: an extractor yields the relaxed `M·s* = c*·E_ι`,
not `M·w = E_ι`. The repository does not prove A3 or mechanise an extractor; the M-extension and added unit
checks are project additions outside the paper's printed theorems (F4). The zero row gives `0 = c*·b_ι`; `b_ι`
is a constant 0 or 1 because `ring_signature._members` refuses anything else and the chain re-derives components
from the anchor ledger; `b_ι = 1` forces `c* = 0`, which the extractor excludes (≈2^-181). The chain snapshots
anchor value classes before a block's first transaction and re-derives the statement; a transaction-supplied
class list is refused (`radix_testnet/tagged.py::value_bound`). The filter is exact **given** A3 — no new
assumption, but not assumption-free — and the claim cannot exceed the proof floor.

### 2.3 F2: the tag reduction is corrected, and it stays inside the band

S2 (one spend per key) is not 128-bit on the paper's argument. Against an **honest tag**, `y = s* − c*·s` with
`‖y‖ ≤ 2β' + 128·μ·√(ℓd) ≈ 2^17.7`, within ~0.2 bits of the priced `2β' = 2^17.56`, so the committed A instance
covers it. When **both spends are forged**, `x = c₂s₁ − c₁s₂` is bounded by
`128(‖s₁‖+‖s₂‖) ≤ 2^7·2β' ≈ 2^24.56`; the instance was priced at `2β'`, so extrapolating the estimator's
sensitivity gives up to ~2.4 bits lower cost (≈2^155.6) — far above 128 but **not covered by the exact priced
instance** (a correction to the reduction, not a break; `SOUNDNESS-PROOFS.md` §5). The tag-uniqueness error term
is the `c* = 0` event plus the probability that `c*` is a non-unit; the uniform-slot heuristic `32/q^4 ≈ 2^-123`
is optimistic against the F1 floor, so the honest figure is the same ~2^-120.6 floor, not a new 128-bit term.
Enforcement is ledger state (`Chain.spent_tags`), so S2 is a proof+state hybrid.

### 2.4 A6 and A7: unwritten / non-consensus, and outside the shipped claim

- **A6 (α-slot accounting): not written.** `docs/ALPHA-SLOTS.md` records the range/bit-constraint soundness
  argument as unwritten; the 2026-12-04 V2 review (finding C1) corrected an earlier "written but not audited"
  status.
- **A7 (no-wrap arithmetic): not a consensus fact.** Consensus enforces `MAX_ATOM = q//2` per input/output and
  bounds the fee, but there is **no per-transaction sum bound**; `K = 30` and sums below `q/2` are caller
  invariants of the slot-amount layer, which is **implemented but not wired**.

Neither is used by the shipped P0-1b spend path: they bear on L4/S3, the unwired range/balance layer, and are
named only because the project's assumption list is A1–A7. They neither strengthen nor weaken the shipped claim,
but they constrain any future S3 claim — a wired slot layer would still need L4's review and has no coin
binding, so it still would not be a confidentiality claim.

### 2.5 The M-SIS prices are margins, not the claim

From the committed estimator run (commit `67e4e7d`, `docs/vectors/estimator-sis.json`): relation A (512 × 1664)
**2^158.0** classical ADPS16 / 2^182.2 MATZOV, and relation B0 (1280 × 3968) **2^153.9** / 2^179.5. Both are
**generic-attack estimates only, with a ±15-bit band** (B0 ≈2^139–2^169; A ≈2^143–2^173); they are not the
security level, because they price generic BKZ on an unstructured lattice, not this module lattice's partial
splitting. C-17 bounds the most favourable rotation-isometry accounting at 8 bits — 2^145.9 for B0 worst case —
inside the band and still a margin.

## 3. The exact wording a launch may publish — and what must not appear

### 3.1 Approved canonical paragraph (README, site, release notes)

> **Claim level: at least 121-bit soundness for the shipped P0-1b value binding** — conditional on assumptions
> A1–A7 and bounded by the proof system's own F1 knowledge-error floor (≈2^-120.6; the project's 121–124-bit
> band, not 128). The estimator's 2^158.0 / 2^153.9 figures are generic-attack prices with a ±15-bit band, not a
> security level. Amounts are public; the effective sender anonymity set is n_V, the ring members whose note holds
> the declared value (not 1,024); no confidentiality claim is made. This is unaudited — a real cryptographer's
> review (C-3) is required before any external claim. **AI role-play experiment — no human/independent review, no
> third-party audit, no security guarantee.**

### 3.2 Approved AUDIT-BRIEF insertion

> **Published claim level (the project's own analysis, not an auditor's finding; no audit exists).** At least
> 121-bit soundness for the shipped P0-1b value binding under A1–A7, with the F1 knowledge-error floor ≈2^-120.6
> stated (121–124 bits; no 128-bit claim). The estimator's 2^158.0 (A) / 2^153.9 (B0) classical prices are
> generic-attack estimates with a ±15-bit band, not the claim. Amounts are public; effective anonymity set n_V;
> no confidentiality claim. A review is asked to test this claim, not to certify it. AI role-play experiment — no
> human/independent review, no third-party audit, no security guarantee.

The brief's "not a security claim / not a certification" header must become "not a certification, and not an
auditor's finding — a bounded claim level is published below, which a review should test".

### 3.3 What must not appear on any launch surface

1. **"128-bit"** (or "128 bit", "≈128", "127-bit", "128-bit security") as a current claim — only as the
   explicitly withdrawn statement above; not "the lattice is 128-bit anyway".
2. **"Audited", "independently audited/reviewed/certified", "third-party audit", "signed off"**, or wording
   presenting the recorded 2026-12-04 review as an audit. Approved: "unaudited; C-3 review required before an
   external claim".
3. **"Confidential transactions", "shielded/private/hidden amount", "amount privacy", "value privacy"** as
   properties of the shipped protocol or V2; `confidential: true` in product copy.
4. **"Anonymity set 1,024"** or "sender anonymity of 1,024" as the effective set; "untraceable", "fully
   anonymous", "anonymous" without the n_V statement.
5. **"Post-quantum secure", "quantum-proof", "immune", "unbreakable", "unhackable", "proven secure", "no
   inflation is possible", "mathematically guaranteed"**; "post-quantum assumptions: module-SIS/module-LWE" is
   acceptable.
6. **"The estimator proves security", "2^153.9 is the security level"**, or quoting the retired delta-model
   2^169.4, the superseded 2^154.8, or the band 2^154–2^184 as current. Use 2^158.0 / 2^153.9, generic attacks
   only, ±15-bit band.
7. **"Security guarantee"** outside the mandatory label's negation; any claim of value, sale, custody, exchange or
   financial return (D20 rule 2), and the claim itself **before D21 is recorded** with the §3.1 wording.

## 4. Sensitivity: what would change the published claim

The claim is the minimum of the proof floor, the corrected tag term and the lattice margin under A3, at a pinned
commit; any trigger below reopens the decision and may not be absorbed silently.

| Trigger | Effect on the claim | Required action |
|---|---|---|
| **F1 floor tightened or improved** by Fiat–Shamir loss accounting | New level = the changed floor. Below 2^-121 the "at least 121-bit" sentence is false and must be replaced; a better floor (e.g. 2^-124) may raise the claim but caps it at 124 — never 128 on today's parameters. | Amend D21 and every surface; if the floor caps practical security, choose a parameter change (hard fork; reopens C-2/C-17) or stop. |
| **A6 is written, or A7 becomes a consensus rule** | No change to the shipped S1/S2 claim — both cover only the unwired L4 layer. They may enable a separate future S3 claim after wiring and review; still no confidentiality claim (no coin binding). | Record in SOUNDNESS-PROOFS/ALPHA-SLOTS; any S3 claim or consensus change is a new decision. |
| **C-2 re-prices** (re-run, new commit, parameter/width change) | If A/B0 stay inside the ±15-bit band and B0 stays above the floor, only prices change. If B0's central value drops below the floor, the lattice becomes binding; at ≤121 bits the sentence fails and the claim is restated lower or withdrawn. | Re-run the committed artifact, update surfaces, amend D21 if the level moves; a parameter change reopens F1/C-17. |
| **C-17 finds a structural saving beyond 8 bits** | Recompute the worst-case B0 margin (2^145.9 today); restate if it crosses the floor; withdraw and stop if M-SIS or the tag relation breaks. | C-17 record update; no launch without the recomputation. |
| **A3 is proven/mechanised — or refuted** | Mechanisation makes the largest residual evidence, but the level still cannot exceed the F1 floor. Refutation, or failure to transfer to `[A; A'; 0]`, collapses S1/S2 and withdraws the claim. | SOUNDNESS-PROOFS rewrite; D21 amendment; stop on refutation. |
| **A real cryptographer's review (C-3) completes** | The claim may cite its findings, and only then may an external claim lean on independent review; C-3 alone does not raise the level. | New recorded decision; "reviewed by X" must be accurate and must not say "audited". |
| **Parameters change** (q, k, ℓ, k', W, ring size) | F1's `p` and `d/ℓ`, the class-row geometry and both lattice instances change; the claim is void until re-derived and re-priced. | Hard fork; reopens C-2/C-17 and the claim decision. |

Precision note: floor-based counting makes the defensible wording "at least 120.6 bits"; 121 is the project's
nearest-integer convention, with the raw floor always stated beside it (changing it requires a D21 amendment).

## 5. Authority, D21 record, and the missing human review

**This is an AI-recorded, owner-delegated decision for the experiment.** D20 authorises the AI to take the
cryptographer role and record the published claim level as D21, assuming the project's own analyses are correct
**for internal decisions**. It is not a real cryptographer's review and creates no external assurance; the
experiment's failure mode — an invented external fact or an upgraded claim without a record — is what this
section guards against.

**Proposed D21 record** (to be added to `docs/DECISIONS.md` by the lead, not by this file): the decision in §1
and the wording in §3.1, recorded for the experiment's mainnet-candidate research network (no value, no sale),
pinned to the tested commit. It upgrades no security property: it states a bounded, conditional, unaudited claim
and withdraws the 128-bit and confidentiality framings. It may be published only in the approved wording; a real
cryptographer's review (C-3) is still required before any external claim, and any level change needs a new
record.

**What the real review is still required for.** The claim is publishable as the project's own conditional claim
under a labelled experiment; it must not be presented as externally validated or used in a sale, custody,
exchange or investment context. Before any external claim — to users, funds, partners, or an auditor's reliance
statement — a real cryptographer must review A3, the M-extension, L2/L3 and the F1 accounting (C-3), recording
what was and was not covered. A review is not an audit; C-4 and T-9 remain separate.

## 6. Evidence and reproducibility

Run from the repository root; results recorded 2026-12-04. The claim is tied to this state.

- **Soundness/tag suite** (nine files under `tests/`: value-binding, inflation regression, relation soundness,
  slot amounts, formal arithmetic, class-component boundary, tagged ring/spend, tag-withdrawn): **67 passed,
  4 skipped in 306.43 s**. Skips are the Rust halves of the inflation regression (`prove_request.exe` stale, no
  `cargo` on PATH); the Python end-to-end forgery/refusal path passed.
- **Docs and arithmetic**: `scripts/check_docs_truth.py` consistent (B0 2^153.9); `test_docs_truth.py` plus
  `test_launch_gate.py` 44 passed; `experiments/formal_arith/verify_arithmetic.py` all 25 checks passed.
- **Estimator**: `experiments/estimate_sis.py --check` reproduces A 2^158.0 and the delta model's B0 2^169.4 —
  its B0 is superseded and optimistic; the published estimator figure is 2^153.9.
- **C-17**: `experiments/c17_galois.py` and `c17_lattice_automorphisms.py` both print `OK` (Galois stabiliser
  `{1}`; rotation `Z/256` the unconditional automorphism); the two Sage/fpylll-dependent C-17 scripts were not
  re-run.
- **Scratch arithmetic** (`%TEMP%/claim_arith.py`): F1 2^-120.600; per-challenge 2^-124.469; `32/q^4 =
  2^-123.000`; F2 both-forged 2^24.558 → ~2.1 bits under-price (2^155.9; review up to 2.4/2^155.6); honest-tag
  2^17.74.

**Bottom line.** Adopt the §1 claim level; publish only the §3 wording; keep the 128-bit and confidentiality
claims withdrawn; carry the label, public amounts, n_V and the C-3 requirement wherever the claim appears.

---

**AI role-play experiment — no human/independent review, no third-party audit, no security guarantee.**
