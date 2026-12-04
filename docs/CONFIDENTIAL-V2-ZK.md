# CONFIDENTIAL-V2-ZK — the simulation argument for private amounts

> **Round-2 correction (2026-12-04, finding P4).** The hidden-domain mapping below is now the code's, not the earlier
> prose: the **witness `w = (s_1, rho_w1, s_2, rho_w2)`, 68 components, is masked in `z'`**, and the **commitment
> randomness `r_comm` — 162 components in the adopted C-1 layout, the four pad blocks included — is masked in `z`**.
> `r_comm` is not `R_q^68`; the round-2 review's "157" was the retired D0 single-descent width
> ([`docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`](CONFIDENTIAL-V2-FIGURE-LEDGER.md) §2). Two findings remain **unrepaired
> and open**: **E2/H3** (the "exact order" programming of §2.3 step 3 conflicts with the simulator's back-substitution,
> which needs `c` programmed before `c'`) and **E4** (the timing channel's requirement that attempts not correlate with
> the witness is self-contradictory because Rej1 acceptance depends on `‖c·secret‖`). Neither is fixed here and no
> simulation claim covers either. The plan otherwise uses the adopted C-1 layout (`z = 162`, `z' = 68`,
> `B0 = 1280×20736` / `1280×11648`); the first-pass quantification is retired
> (`docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`). See the first review
> [`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md) and
> the round-2 record
> [`docs/AUDITS/2026-12-04-confidential-v2-design-review-round2.md`](AUDITS/2026-12-04-confidential-v2-design-review-round2.md);
> the open corrections are tracked by PLAN C-33 (and C-29 for A6).


**Status: analysis only, 2026-12-04. Not a simulator, proof, review or confidentiality claim; no measurements.** This is
the ZK workstream output that `docs/CONFIDENTIAL-V2-RISK.md` §5 A.4 records as unowned and
`docs/CONFIDENTIAL-V2-DESIGN.md` §9.8 calls unwritten. It fixes the V2 privacy target, the
simulation/Fiat–Shamir-with-aborts argument structure, leakage the simulator cannot cover, the evidence bar, the
falsifiers and the open items. Steps are labelled **standard**, **standard, needs V2 instantiation**, or **unproven**.
Nothing here is a theorem.

---

## 1. The privacy target

### 1.1 The game

Let `X` be the verifier's data before the proof: anchor; two ordered rings; each member's coin `(t_{0,j}, u_j)`; tags
`T_1, T_2`; output keys; fee; message; shape. Output coins are derived from the proof and stored by the ledger
(`docs/CONFIDENTIAL-V2-DESIGN.md` §3.1). Let `W` be the §3.2 witness plus the indices and committed amount/bit
messages.

**P1-ZK.** For every efficient adversary with auxiliary input, every valid `X` and every opening `W`,
`Real(1^λ, X, W)` must be indistinguishable from `Sim(1^λ, X)`, where `Sim` receives only `X` — no `W`, indices,
amounts or openings. Witness-free is the only form that supports "nothing about the opened note's value/witness"; a
simulator handed the index proves amount-hiding *conditional on it* and must be labelled as such. P2 also needs this
proof half, plus the §3 channels.

**Claim boundary.** P1a (input/output amounts) is the target. **P1b (fee) is not achieved** — V2 keeps the fee public
(`docs/CONFIDENTIAL-V2-DESIGN.md` §3.3 E6, §4), and hiding it recreates `docs/CONFIDENTIAL-V2-RISK.md` O9 and attacks
15–16. **Mint and reward values** sit outside every spend proof and derive from emission; no claim covers them.

### 1.2 What must not be learned

For the observer/full node, the peer and the miner alike: input, output and change values; openings `rho_coin` and
`r_comm`; amount messages and bit planes; which ring member signed and hence which note (one-note-per-key makes
note = key); pairwise input–output matching (which output is change); any function of amounts beyond the statement.
What the statement proves, and therefore makes public: `Σv_in = Σv_out + fee` and `0 ≤ v_out < 2^30`.

### 1.3 What is unavoidably public

Emission, coinbase/treasury arithmetic and miner revenue; supply and the burned allocation; the fee; tags; commitments
`t_0, u` and note records `(id, P, C, hint)`; note existence and count per key; ring membership, order and size
`min(1024, |E(anchor)|)` including the bootstrap disclosure; input/output counts and shape; hint presence and size;
anchor and age; timing and position; derived output coin bytes; wire length unless padding fixes it; the ~12.0 MiB
per-input ring statement; and every member's public coin commitment, including the opened one — amount hiding is opening/index
hiding, not removal of the commitment. The fee is the one deliberate leak the design could remove and does not.

---

## 2. The simulation argument, structured

### 2.1 Transcript parts and what hides what

Two hidden domains matter, and the mapping is the code's (`setmembership._prove_once`; round-2 review P4):

* **Witness response `z'` — 68 components.** The proved-matrix witness `w = (s_1, rho_w1, s_2, rho_w2)` is 2·13 key
  components plus 2·21 shifted openings (`rho_w = rho_iota − rho_tilde_in`), so 68; it is masked by Rej1 into `z'`
  (`mask_prime`). The pads are **not** in this response: `rho_w` cancels the pad against the note opening.
* **Commitment-randomness response `z` — 162 components.** The BDLOP commitment opening `r_comm` is 78 base opening
  coordinates (the C-1 two-descent `W_0 = κ + λ + 2(k + 2m + 1)`, `docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` §2-§3) plus
  the four 21-coordinate pad blocks (84), so 162 (91 for 1-in/1-out: 49 + 42); it is masked by Rej1 into `z` (`mask`).
  **The four pads are coordinates of `r_comm` and therefore live in `z`**: `rho_tilde_in1/2` are fresh draws,
  `rho_tilde_out1/2` equal the recipients' KDF openings `rho_out`. (The D0 single-descent width `W_0 = 73`, `z = 157`
  is retired; the round-2 review's P4 figure 157 is that retired layout.)

**Committed messages** — amount messages `A`, 30 bit planes per amount, carry and recursion messages — are hidden by
the BDLOP commitment under Module-LWE; they are not response coordinates. Order: statement/ring digest and message;
`w`, commitment head and derived output coins; conditional `t-range`/`t-carry`; `c'`; `z'`; `t-level`; `h`; `alpha`s,
`beta`s, relation `eta`s; `t-psi`; `omega`; `c`; `z`. After the first move everything depends on challenges or masks,
not amounts — so amount-hiding is principally commitment hiding.

| Stage | Content | Secret input | Device | Status |
|---|---|---|---|---|
| 0 | anchor, rings/coins, tags, fee, keys, shape, message | none | digest only | standard |
| 1 | `w`, commitment head, derived output coins | mask images, messages, one-hots | M-LWE | unproven at V2 instance |
| 2 | `c'`, `gamma`s, `alpha`s, `beta`s, `eta`s | none | RO programming | standard, needs V2 transcript |
| 3 | `z`, `t-level`, `h` | 162 commitment-randomness components (`r_comm`, pads included) | Rej1, σ = 464·√162 | unproven calibration |
| 4 | `psi`, `omega`, `t-psi` | mask images | Rej1 / back-substitution | unproven |
| 5 | `c`, `z'` | 68 witness components (`s`, `rho_w`) | RO; Rej1, σ = 464·√68 | standard; unproven calibration |
| 6 | tags, output coins | tag is a function of `s` | none / M-LWE | leakage §3.6 |

### 2.2 Rejection sampling

The only sampler is Rej1, twice: mask discrete Gaussian `σ = 464·√W`, with `W = 68` for the witness response `z'` and
`W = 162` for the commitment-randomness response `z` (`r_comm`, pads included); response `mask + challenge·secret`;
reject if `⟨response, challenge·secret⟩ < 0`, else accept with the bimodal probability
`exp(min(0, (−2⟨response, product⟩ + ‖product‖²)/(2σ²) − log M))`, `M = √(3/2)` (`setmembership.py` `_reject`;
calibration `experiments/mask_calibration.py`, `T(W) = 296·√W`; `MAX_ATTEMPTS = 64`; expected ≈3, measured mean 4.25
for the current scheme, `docs/SOUNDNESS-PROOFS.md` §2 A5). Unit checks on `c`/`c'` abort with the uniform-slot
heuristic `32/q^4`; the exact marginal is open item 9 of `docs/SOUNDNESS-PROOFS.md` §8 — a *conditioning* question for
ZK as well as soundness.

**There is no range-digit rejection in this route.** `radix_core/candidate_b/lattice/slot_amounts.py` commits the 30 bit
planes as messages; the range relation is a verifier equation and the `α`/`β` checks are soundness accounting
(`docs/ALPHA-SLOTS.md`, A6), not a sampler. The coefficient-domain base-4 digit construction of
`docs/CONFIDENTIAL-TRANSACTIONS.md` would need its own digit-sampler ZK analysis; V2 does not use it. Writing "range
rejection" into a V2 claim would describe a protocol V2 does not have.

The abort/simulation requirement: accepted responses must be witness-independent, not merely attempts invisible;
acceptance may depend on the witness — the standard rejection lemma bounds the distance — but the transcript-level
version is harder because the Fiat–Shamir challenge depends on a first move that depends on the mask and, through
committed one-hots, the index. Conditioning on acceptance is conditioning on a challenge-dependent event: call it
**G-RS1**. FS-with-aborts analyses have this shape, but none is instantiated for this transcript. **Unproven.**

### 2.3 How the simulation would go

1. **H1 — messages.** Replace honest committed messages and their commitments by simulator-chosen ones; BDLOP hiding
   under Module-LWE (`docs/SOUNDNESS-PROOFS.md` A2). **Standard shape, unproven at the V2 instance**: the commitment is
   10×162 (2-in/2-out) / 10×91 (1-in/1-out) — the earlier "10×68" was a stale first-pass figure, and 10×157 was the
   retired D0 width — and `B0` becomes 1280×20736 / 1280×11648; the earlier first-pass widths are retired
   (`docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`); the estimator re-run is absent (`docs/CONFIDENTIAL-V2-DESIGN.md` §9.4);
   quoting an old `B0` figure inherits the D14 defect class.
2. **H2 — responses.** Sample `z'` and `z` from the accepted Rej1 output distributions; then they are
   witness-independent by construction. Honest transcripts are close only if the V2 masks dominate every new
   coordinate — the 68 witness components in `z'` and the 162 `r_comm` components (pads included) in `z`. **Standard
   per response; unproven at V2 widths** (G-RS1).
3. **H3 — challenges.** Program SHAKE256 at the transcript points (`radix_core/candidate_b/lattice/transcript.py`) in
   the exact order. **Standard in the ROM; needs the V2 transcript and unit conditioning.** **OPEN — review E2,
   unrepaired:** "exact order" contradicts the H4 simulation: `w = B0·z − c·t0` is computed from the final response
   and challenge and then absorbed first, so a simulator must program `c` before `c'`, out of the document's order.
   Full ROM programmability may repair this, but H3/H4 as written is not a simulation argument and no simulator is
   claimed here.
4. **H4 — first move.** Given responses and challenges, back-substitute `w`, commitments, `t-level`, `h`, `psi`,
   `omega` and derived output coins from the verifier's coefficient equations (the reverse simulator: satisfy the
   identity, do not produce a witness). Range messages can be chosen binary and balanced, so the `α`/`β` checks pass.
   This is **unwritten** and hard: the `c^0/c^1/c^2` coefficient equations, the `h` zero prefix, the coin rows and the
   two-relation composition are not one-line back-substitution. The coin rows `(E4)/(E5)` tie `t'_a` to the public
   `u_j` of the *opened* member; plugging in the real `u_iota` yields amount hiding conditional on the index, not
   index hiding. Choosing a fake one-hot and fake openings and absorbing the residual is the witness-free play; whether
   that joint distribution is honest must be proven.
5. **If H1–H4 hold.** A witness-free simulator for the full view; P1a follows because the input amount is a committed
   message and the output amount a fresh hidden commitment. **Nothing above is proven in this repository.**

### 2.4 Fiat–Shamir

One accepted transcript on the wire; aborts never reach the verifier. FS over the multi-challenge transcript in the
random-oracle model, SHAKE256 with length-prefixed framing (`radix_core/candidate_b/lattice/transcript.py`). Three V2
obligations are unspecified. (i) Every new commitment-derived value must be absorbed before the challenges it
constrains — the F1 defect class in `setmembership.py`; V2 adds the per-member coin components `t'_a − u_j` and the
derived output coins, both before `c'`, the `eta`s and `c`, in both implementations (`docs/CONFIDENTIAL-V2-RISK.md`
F5c: the relation-challenge mode and range/carry absorption are Python-only). (ii) Output coins become public through
the proof, so the simulator must emit indistinguishable fresh commitments and the digest must cover them. (iii) The
unit-conditioned challenge distribution must be simulatable; the exact marginal is open item 9, and `32/q^4` is not an
argument.

FS of a sigma protocol in the ROM is **standard**; this transcript's application is **unproven**. A classical-RO
argument is not a QROM result, and the quantum adversary of `docs/CONFIDENTIAL-V2-RISK.md` §1.2 is not covered.

### 2.5 What V2 adds and must prove

- **Slot-0 digit commitments.** `A` and 30 bit planes per amount are committed messages with M-LWE hiding; the
  simulator picks them freely. The 31 padding slots are unconstrained (`slot_amounts.py` never reads them): no leak
  through hiding, but the semantic message is not the whole committed message and canonicality must be stated.
  **Unproven: the hiding instance and the joint distribution with the coin rows.**
- **Coin-binding rows.** The witness `rho_w` (the coin openings folded into the 68 witness components) changes the
  `z'` source distribution; `r_comm` — **162 components in the adopted C-1 layout, the four 21-coordinate pad blocks
  included** — changes the `z` source distribution. `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3.2 reserves the four pad
  blocks inside `r_comm` but states no total width or norm, and the earlier `r_comm ∈ R_q^68` figure is wrong
  (round-2 review P4): under the adopted layout `r_comm` is 162 components for 2-in/2-out (78 base + 84 pads), 91 for
  1-in/1-out (49 + 42); the review's 157 was the retired D0 single-descent width. A uniform opening means no Gaussian
  mask hides `c'·r_comm`, the response bound fails and no simulator exists. **Distribution and norm bounds for
  `r_comm`, the note's Gaussian `rho_coin`, and the two kinds of pad block (fresh input draws vs KDF output
  openings) are a precondition for any simulator, not a detail.**
- **Two relations.** Shared witness. The C-1 composition spec (`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`) uses one
  shared `c*` and two descents, while this document still carries the earlier "two challenge streams / independent
  factors" wording, not reconciled with C-1 (round-2 review S2, open; C-1 is not yet adopted everywhere). Per-relation
  HVZK does not compose for a shared `r_comm`. **Unproven.**
- **Tags.** `T = A'·s` is public by design; linkage is §3.6. **The retired class row**: `docs/ZK-CONSTRAINTS.md` §6 Q9
  (simulating class challenges) is replaced by the coin-row question, and the constant device that made the old row
  harmless is gone.

---

## 3. Leakage the simulator does not cover

These are not ZK failures; their absence would still break the confidentiality claim.

1. **Commitment determinism and decoding.** Hiding commitments need fresh openings per note
   (`docs/ANONYMITY-V2.md` §2.1.2); deterministic or reused openings group equal-value notes without opening anything.
   Canonical encoding matters equally: two spellings of one commitment give two note ids or two disagreeing
   duplicate-input checks (`docs/CONFIDENTIAL-V2-RISK.md` attack 17).
2. **Variable proof/wire size and padding.** D15 withdrew the size constraints, so only a padding policy bounds size.
   Values must not influence it: 30 planes per amount, all four amounts range-proved (the cheaper outputs-only variant
   of `docs/CONFIDENTIAL-V2-DESIGN.md` §3.4 must be mandatory or unused), fixed caps, fixed ring-size rule, fixed hint
   size. A padding test can falsify this.
3. **Transcript size.** A fixed shape fixes challenge counts; a variable shape or relation count makes proof and
   transcript length vary together. The claim must publish the shape-dependent size function.
4. **Timing of proving and verification.** Rej1 attempts vary, and **observable** timing must not correlate with
   amount or index. **OPEN — review E4, unrepaired:** the earlier requirement that attempts not correlate with
   "amount, index *or witness*" is self-contradictory, because Rej1 acceptance depends on `‖c·secret‖`; the achievable
   requirement is that observable timing not correlate with amount/index, with the residual secret-norm dependence
   quantified. That quantification does not exist for V2: A5's 4.25-attempt figure is not V2 evidence, timing for the
   new widths and abort rates does not exist, and `docs/C-10-CONSTANT-TIME.md` must be re-run, not inherited.
5. **Fee, reward and mint quantities.** The fee is public and emission deterministic, so block fee totals and miner
   revenue are derivable; a visible fee is a visible amount, and with change it constrains the split. P1b is not
   claimed, and the design must say so beside P1a.
6. **Tag linkage.** The tag is stable per key, appears once under spend-once, and is public; a refused double-spend
   reveals two envelopes share a tag, and mempool observation reveals spend attempts. The one-note-per-key rule keeps
   "tag per key" from becoming "tag per note".
7. **Decoy selection and ring overlap.** The public ring reveals the wallet's view. Ring overlap, disjoint decoys, pool
   age, adversarial pool share and a hostile ring builder are the `docs/ANONYMITY-V2.md` §2.4/§3 channels; the proof
   hides the index only inside a ring chosen from public data. No simulator argument makes a bad ring good.
8. **Reorgs and anchors.** The anchor is public; a reorg can orphan it, force a different ring and expose re-submitted
   transactions with different anchors or rings — timing and ring-content linkage, not value leakage.
9. **Wallet behaviour.** Change order, coin selection (`docs/COIN-SELECTION.md`'s exact-match and least-change rules
   leak value structure), output ordering (recipient first, change second today), address reuse, hint presence,
   batching, consolidation and spend timing. The ZK argument begins after the wallet has revealed a shape.

Two further channels: the public note ledger (creation height, per-key note existence) and the fixed ring statement
(12.0 MiB per input, `docs/CONFIDENTIAL-V2-DESIGN.md` §4) reveal pool maturity, not values.

---

## 4. Minimum evidence before a confidentiality claim

None of this exists yet. Each item must be readable or runnable; none is a thing to trust.

1. **A written simulator** for the exact V2 statement and transcript: `X`, order, hybrids H1–H4, G-RS1, unit
   conditioning, new coordinates, two-relation composition, assumptions and claim numbers; independently reviewed per
   `docs/CONFIDENTIAL-V2.md` §6 F.
2. **A mechanised or independently checked toy simulation**: small ring, one relation, small widths; a real prover and
   a simulator; a checker that the simulated transcript verifies; a second implementation writing the equations from
   the spec. No toy result may be quoted at production parameters.
3. **A statistical distinguishability test at toy parameters** on responses, commitments and accepts, with sample sizes
   and a declared tolerance, **and a negative control** the test detects (a too-narrow mask or a deterministic
   commitment must fail). A test without a negative control is not evidence.
4. **Padding-policy tests**: permute all amounts in a fixed shape; envelope length and every public field except hidden
   commitments must be identical; remove the padding and the test must fail.
5. **Rej1/V2 calibration**: mask widths `W = 68` for the witness response `z'` and `W = 162` for the
   commitment-randomness response `z` (`r_comm`, pads included); norms and distributions for `s`, `rho_coin`,
   `rho_w`, `r_comm` and the four pad blocks (two fresh input draws, two KDF output openings), the
   statistical-distance bound, the measured attempt distribution and its independence from the witness, and the
   unit-challenge marginal (open item 9).
6. **Hiding-parameter re-run** for the enlarged BDLOP instance (`B0` 1280×20736 / 1280×11648) and the note coin
   key `[B_c; b_c]`,
   labels pinned, old figures not quoted (C-2, D14 precedent). P1a is a computational hiding claim, so this is
   evidence, not just soundness.
7. **Transcript parity and order tests** in Python and Rust for the new absorb points, plus the F1 mutation test
   (replace a commitment post-challenge; the proof must fail). **Minimum honest disjunction (review E1/E2):** M-LWE
   hiding at these corrected instances ∧ G-RS1 ∧ H4 ∧ unit conditioning ⇒ P1a; if it fails, the most claimable is
   unpriced commitment hiding and no amount-ZK. Without parity the claim describes a protocol one
   implementation does not run.
8. **Timing re-measurement** (C-10 shape) at V2 abort rates: prove time, verify time, and a correlation test against
   **amount and index**, with the residual secret-norm dependence quantified. **E4 is open, unrepaired:** the original
   requirement "no correlation with the witness" is unachievable because Rej1 acceptance depends on `‖c·secret‖`.
9. **A signed leakage table** for §3 covering the fee/mint decision, padding policy, tag policy and workstream A's
   measured anonymity.
10. **Reproduction**: every claim pinned by a test or experiment from a clean tree; V2 constants covered by
    `scripts/check_docs_truth.py`, or the F3 stale-text failure recurs.
11. **Independent review**: a named external cryptographer reviews the simulator, the transcript and the assumptions —
    not only soundness — with findings closed or stated (`docs/CONFIDENTIAL-V2-RISK.md` §5 G). No confidentiality claim
    before that review is recorded.

---

## 5. What would falsify this

- A simulator that needs the index, the amount or an opening: the claim collapses to conditional or partial hiding.
- A distinguisher between real and simulated transcripts — theoretical, or statistical at toy parameters beyond the
  declared tolerance — or a valid proof whose wire or size reveals an amount.
- A new witness coordinate that cannot be masked (for example a uniform `r_comm` of 162 components in `z`): Rej1
  cannot give a witness-independent response distribution, and the response bound fails too.
- Any challenge drawn before a new commitment or derived output coin is absorbed (the F1 defect class).
- Rej1 accept/reject correlating with witness or index at V2 widths (G-RS1), or measured timing correlation.
- Hiding-parameter failure at the enlarged commitment, or a claim quoting old `B0`/`A` figures.
- **A transcript that requires programming challenges out of the order the simulator absorbs them** (the open E2/H3
  conflict): as written, H3's "exact order" and H4's back-substitution cannot both hold, so the written simulation is
  not a simulation. Unrepaired (round-2 review P4).
- **Observable Rej1 timing correlating with the witness or the secret norm** (the open E4 contradiction): rejection
  acceptance depends on `‖c·secret‖`, so the original "no correlation with the witness" requirement cannot be met;
  until the residual secret-norm dependence is quantified, the timing channel is open (round-2 review P4).
- Unit-challenge conditioning whose accepted distribution the simulator cannot reproduce.
- Two-relation composition admitting a joint split: per-relation simulations that cannot share `r_comm`.
- Deterministic or non-canonical commitment encoding; equal-value notes grouped by commitment bytes; two ids for one
  note.
- Any value-dependent size: an optional range variant, variable input caps without a padding rule, or hint/batch
  presence left unstated.
- The claim read as covering fee, mint or reward values, or as covering P2 without workstream A's measurement and the
  §3 channels.

## 6. What remains unproven

1. **No simulator for the shipped scheme.** `docs/ZK-CONSTRAINTS.md` §1 Z1 and §8, `docs/SOUNDNESS-PROOFS.md` §8.7:
   believed, unwritten. V2 inherits nothing; it adds rows and a wider secret.
2. **The multi-round simulation (H4)**: the `c^0/c^1/c^2` equations, the `h` zero prefix, the back-substitution and
   the distribution of its output.
3. **G-RS1**: FS-with-aborts at this transcript, including Rej1 acceptance against a challenge derived from the
   accepted first move; no theorem here.
4. **Hiding for the new coordinates**: `r_comm` distribution and norm (the design gives the four pad blocks and a
   "short" adjective, no total width or norm; the layout is 162 components in `z` under C-1), the note's Gaussian
   `rho_coin` width, the two pad-block distributions, and the `z` source distribution at 162 components.
5. **M-LWE hiding at the new instances**: revised `B0` and the note coin key are not in the estimator; C-2 outstanding.
6. **Two-relation shared-witness composition (A9)** and its ZK counterpart, the joint simulator.
7. **The unit-challenge marginal and conditioning** (open item 9), for soundness and simulation.
8. **Output-coin derivation and transcript binding**: absorb order, ledger-byte rule, Python/Rust parity (F5c).
9. **QROM**: nothing here covers a quantum adversary recording transcripts now; ROM FS-ZK does not lift for free.
10. **The semantics beyond the proof**: fee/mint confidentiality, tag linkage, ring selection, timing, wallet and reorg
    channels — other workstreams, and this document measures none of them.
11. **E2/H3 and E4 are open, unrepaired round-2 findings** (review P4): the "exact order" challenge programming of H3
    conflicts with H4's back-substitution (a simulator must program `c` before `c'`), and the timing requirement of
    channel 4 is self-contradictory because Rej1 acceptance depends on the secret norm. Neither has a fix here, and no
    claim covers them. The mapping correction (witness 68 in `z'`; `r_comm` 162 in `z` under C-1) is applied above, but
    the open items stand.

The honest one-line state: V2 has a *target* and an *argument skeleton* for zero knowledge of its amounts; it does not
have the simulator, the V2 hiding estimates, the FS-with-aborts argument, the transcript spec or the leakage evidence a
confidentiality claim requires. `docs/CONFIDENTIAL-V2.md` §7 and D15's "no launch claim" stand unchanged.
