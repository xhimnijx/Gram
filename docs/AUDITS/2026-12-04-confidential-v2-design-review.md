# Independent review — Confidential V2 design (fresh audit)

**Reviewer:** independent cryptographer, engaged against `AUDIT-BRIEF-V2.md`. **Delivered:** 2026-12-04.
**Target:** `C:\Radix` at commit `1b7121d`. **Recorded by:** the project, from the reviewer's report; finding IDs,
reproductions and verdicts are the reviewer's. Where a reproduction is a command or arithmetic line, it is recorded
verbatim; narrative is condensed.

**Status of the design after this review: unproven, with specific open gaps.** The reviewer explicitly declined to sign
a "V2 works" review, and explicitly did **not** declare the design dead. No tracked file was changed by the reviewer
(`git status` showed only the pre-existing `vault/.obsidian/*` edits); all scratch work was under `%TEMP%` and removed.

---

## 0. Bottom line and the cheapest falsifier (reviewer's own order)

> The design is not dead, but no coin-binding — hence no value-binding, confidentiality or anonymity claim — can be
> supported by the documents as they stand. The pad/anchor idea is coherent and, corrected, the constructive attack
> reduces to a standard M-SIS instance that looks hard. What fails is the stated assumption chain and the extraction
> step: three separate, checkable errors, any one of which defeats the proof as written.

The cheap falsifier, no lattice computation needed:

1. **The amount messages are never forced to be slot-0 only.** Every range/balance relation is `e`-weighted
   (`slot_amounts.py:200-221`); nothing adds `(1−e)·A_c = 0`. Reproduced: all three relation residuals are exactly
   zero for `A_in = 3e + δ` with `δ` supported in slot 1, and a real SMILE proof carrying that non-canonical amount
   verifies (`all relation residuals zero: [True, True, True]`, `off-slot amount proof verifies: True`). Extraction
   (`COIN-BINDING §3.6`) therefore yields `⟨b_c,h⟩ = c*·((v−a)e − δ)` with free off-slot `δ` — a target class CB-1
   does not cover.
2. **The prover can set its pad to the note opening `ρ̃ = ρ_ι`.** Then the true member's verifier-derived coin
   components are `(0, v·e − A_in)` — for honest `A_in` both identically zero, publishing the index to any observer —
   and the forging problem collapses to the `c*=1` instance, again outside CB-1's stated `c*`-scaled problem. The pad
   is prover-chosen and unconstrained; the verifier cannot detect it.
3. **The norm step still fails after a target repair.** Extraction gives `h = ρ_w* + c*·(ρ̃* − ρ_ι)` (§3.6 eq 14);
   `‖c*‖₁` up to `2^8` (~`2^5` typical), while the whole quoted CB-1 margin is 6.2–7.5 bits. To land inside the CB-1
   hardness region (`‖h‖ ≤ 2β′ = 2^18.95/2^19.95`) the extracted opening block would have to be ≤ `2^11.95` — far
   below anything SMILE supplies. The extractor produces a weak (challenge-scaled) opening, not the exact one the
   lemma asserts.

A reviewer can confirm (1) with the repository's own code, (2) with one algebra line, and (3) with the arithmetic
`log2(operand of c*) = 5–8 > 7.5`. That is the one-page refutation of the *claim* (not of the construction's viability).

## 1. What was verified sound

- **The toys do what they claim.** `coin_binding.py` → 33/33 expected checks; `statement.py` → honest accepted,
  named-input variant detected; `transaction_statement.py` → honest 2-in/2-out and 1-in/1-out accepted; 9/9 negative
  codes refused. Suites: 108 passed (two toy suites + conservation + layout + ring policy); `test_v2_conservation.py`
  alone 12 passed (the ledger's "+10 tests" is a stale count).
- **Mint/no-wrap arithmetic is largely correct.** `M = 2^30`, `q = 4,294,966,337`: `3(M−1) = 3,221,225,469 < q`,
  `4(M−1) = q + 955`, so `n_in ≤ 3`, `n_out ≤ 2` is the exact side-split bound; W1–W3 (`D = −q`) and the headroom
  `q − 3(M−1) = 1,073,740,868` reproduce; the fee is the `+1` term and `fee < M` is load-bearing; the fee is inside the
  signed message/transcript.
- **The supply retraction is numerically right.** Minted path heights 1..1,000,103 sums to exactly the cap
  570,100,000; the emission-function total is 570,102,000; the difference is the unminted genesis block; `check_supply`
  refuses only `>`. (Figure quoting still wrong in `CONFIDENTIAL-V2-MINT.md` §1.1 — see M3/F3.)
- **No inflation path through the mint layer was found.** With a sound output range proof,
  `D ≥ −(n_out+1)(M−1) > −q`, so the slot-0 congruence can never accept a negative `D`; the remaining `D=+q`
  acceptance is a burn/accounting case (F1/M8).
- **Ring policy's eligibility/maturity handling matches the prose**, the selector is value-blind by API shape, and the
  effective-size helpers report honest `min(R,P)` (subject to D3/D4).
- **No replay path across the fork was found**: `NETWORK_MAGIC`, protocol/envelope bumps and the burned genesis block
  line up; V1's snapshot/replay machinery supports "recompute, never cache".

## 2. Findings

IDs are this review's; "design F1–F4" and the 2026-12-04 audit's F1–F8 are different labels (the docs say so).

### A. Coin binding and extraction (Scopes A/B) — the decisive area

- **A1 — HIGH/CRITICAL (claim): CB-1 is the wrong assumption, mis-stated, and not the one the security needs.**
  The decisive adversary instance is the `c*`-free one (pad normalised to the note opening), and the target class is
  the broad "nonzero slot-0 functional" class, not `c*Δe`, because the amount message's off-slot components are free.
  Both point to: a short `h ∈ ker B_c` with `(⟨b_c,h⟩)_0 ≠ 0` — a plain M-SIS instance on the 18-row `B_c`, not the
  19-row `[B_c;b_c]`. Consequently "not an M-SIS reduction" (COIN-BINDING §4.2) is false; the "Equivalently: no short
  vector in the kernel of the 19-row map [B_c;b_c]" sentence (l.245) is vacuous as written (a kernel vector has
  `⟨b_c,h⟩ = 0` by definition; it should be a preimage statement); and "the kernel of B_c has two free `R_q`
  coordinates (dimension 256)" is wrong: `21−18 = 3` free coordinates (384) — the 2/256 belongs to the 19-row map.
  Correct statement (either form): no short `h` with `B_c·h = 0` and `⟨b_c,h⟩ = c*Δe` (extraction path), and no short
  `h` with `B_c·h = 0` and `(⟨b_c,h⟩)_0 ≠ 0` (prover path; the `c*=1` instance). The latter is a standard SIS
  assumption — good news, but it must be stated and priced as such. Reproduced by §0(1); the toy's own
  `run_toy_reopening_demo` searches exactly this broader functional class.
- **A2 — HIGH: A11 and CB-1 do not compose at the stated margin; the value-binding lemma does not close.**
  `‖c*·(ρ̃* − ρ_ι)‖ ≤ ‖c*‖₁·‖·‖ ≤ 2^8·‖·‖` (typical ~2^5) vs CB-1 hardness region ≈`2β′ = 2^18.95/2^19.95`: the `c*`
  factor alone exceeds the whole 6.2–7.5-bit margin. The only related norm the paper supplies is the `8dβ ≈ 2^30`
  M-SIS-branch scale (8+ bit gap). The design also asserts exactness of the extracted BDLOP opening ("Exactness … is
  not relaxed", COIN-BINDING §3.6); the paper's extractor yields a weak opening scaled by a challenge product with an
  M-SIS escape ([2021/564 pp.40–41]). Exactness/normalisation is not in the theorem and would need its own lemma.
  A11's "missing norm bound" is therefore not a loose end that can be derived — the composition is quantitatively
  incompatible with the margin. Answer to brief Q2: **no**; value binding fails with it as written.
- **A3 — HIGH (verified executable): the amount messages are not canonical, so the extraction target class is broader
  than CB-1.** No relation enforces `(1−e)·A_c = 0`; all amount relations are `e`-weighted (`slot_amounts.py:200-221`).
  Consequences: (a) the O-B statement `A_ι = v_ι·e` (eq 2) and §3.6's extraction form are stronger than the relation
  set; (b) eq (14)'s `= c*(v_ι − A_in*)·e` silently assumes `A_in*` canonical; (c) a malicious creation can set
  `A_out = v e + δ` (wallet-level burn, not a mint; conservation unaffected); (d) the toys hide the gap behind a
  statement-level "canonical slot-0" rule the real verifier does not have (`statement.py:844-849`,
  `transaction_statement.py:1122-1129`). Cheap repair: change the output range relation's amount weight from `e` to `1`
  (canonicalises outputs at no extra relation count) and add two `(1−e)A_in = 0` relations (7→9); or restate CB-1 in
  projected form (`e·⟨b_c,h⟩ = c*Δe`). The first makes CB-1's structured target the actual requirement.
- **A4 — HIGH: output-coin derivation silently depends on the `c*=1` CB-1 instance; the stated defence is wrong.**
  §3.5 derives the output coin from the prover's pad components and never sees the recipient's KDF opening. A sender
  who knows `ρ_out` (C-8 shared secret) can set `ρ̃_out = ρ_out + h` with `h ∈ ker B_c`, `⟨b_c,h⟩ = Δe`: head
  unchanged, message shifts by `Δ`, recipient's scan passes, and a later spend claims `A_out + Δ` while the creation
  proof balanced only `A_out` — a mint if such `h` is found. §4.7's claim that "the pair of accepted proofs would
  exhibit the CB-1 vector of (14)" is inaccurate: the spend proof's extracted amount equals the coin's message under
  `ρ_out`; the only stop is the creation-side, `c*=1` kernel-functional problem — the same A1 assumption. Severity:
  mechanism gap High; exploitability SIS-hard.
- **A5 — MEDIUM: A9's composition is not the protocol the documents invoke, and the adopted layout cannot realise
  it.** Design §3.3 and the ledger say independent challenge streams and independent relaxation factors `c1*, c2*`,
  "as the independent-relation mode does". That mode is the V1 LinearRelation η-challenge
  (`setmembership.py:828-831`), not a per-relation SMILE first-challenge. A single SMILE FS instance has one `c′`,
  hence one `c*`; if two independent `c′` draws in one transcript are intended, that is a new FS variant whose
  extraction/forks/error terms must be specified. The toys hard-code per-input `relaxation[i]` without modelling the
  derivation. The adopted 48-row/68-witness single-recursion layout (`v2_statement.py:9-13`) cannot select two ring
  indices with one set-matrix recursion; two descents are required, which changes the row/width/component arithmetic
  the 163,328-byte estimate assumes. The coin-binding doc itself says the size assumes "each relation's masked image
  committed separately (A9, not specified here)" (§3.7). Answer to Q3: no cross-relation adversary was constructed, but
  the composition is **under-specified, not merely unproven**: verifier identity, one or two recursions, one or two
  `c′` streams, and how the η's and ω's compose must be written before any extraction claim.

### C. Range, balance, α-slot accounting (Scope C)

- **C1 — HIGH (claim-level): A6 is recorded as "written, unaudited" but is not written.** The ledger
  (ASSUMPTIONS:35, :113) and SOUNDNESS-PROOFS:102 cite `ALPHA-SLOTS.md`, which itself says the α-slot soundness
  argument is unwritten and the per-constraint accounting was supplied externally by reviewer "C2"
  (`ALPHA-SLOTS:84-91`). No derivation, probability space or per-constraint probability exists in the tree. Any
  "≈120-bit" statement for V2's constraint set currently rests on a document that says it does not have the argument.
- **C2 — MEDIUM–HIGH: the constraint/challenge counts are wrong in the design, and the one genuinely new relation is
  counted nowhere.** Correct count for the adopted layout: 60 β + 7 independent relation η (+4 ω weight draws):
  2 range + 1 balance + 4 anchor zero-sum (COIN-BINDING:145-156); the design's "3 relations / 63 pairs"
  (DESIGN:46,228-230) is the amount layer only and mixes per-amount with per-transaction units. Conservative variant
  (range all four amounts): 120 β + 9 relations. Zero-sum error term: `Σ_{r=1..18} ω^r m_r = 0` has degree ≤18 in ω
  (17 only if ω were unit-checked — not specified); ω = 0 is always a root. Correct bound is `18/q⁴ ≈ 2^-123.8` per
  relation (conjunction over slots, not ×32), 4-relation union `72/q⁴ ≈ 2^-121.8` under the project's optimistic
  `q⁻⁴`; under the paper's own marginal `p⁴ = 2^-125.6` it is `≈2^-119.4`, above the `2^-120.6` floor. The doc's
  "degree 17 … q⁻⁴ times 17" (COIN-BINDING:149-156) omits the zero root, the union, and the marginal. Total honest
  budget: floor `2^-120.6` + 67 pairs (`≈67/q⁴ = 2^-121.9`) + zero-sum (`≈2^-121.8`) → `≈2^-119.7`; with the paper's
  marginal `≈2^-118`. The design's "≈120 bits" has no margin and is not established until A6 is actually written.
- **C3 — MEDIUM: the zero-sum relation is not expressible with the relation primitive as claimed, and has no
  executable model.** `LinearRelation` takes fixed public weights passed before prove/verify
  (`setmembership.py:430-450`); relation (11) needs transcript-drawn ω after the commitment, so a new challenge hook,
  absorb point/order and Python–Rust parity are required. No toy implements it (`coin_binding.py` asserts
  `RELATION_COUNT == 7` and nothing more). "Same code, new parameters" is false here: `W′ = 157 =
  masking_width(48 rows) + 4·21` cannot be produced by `masking_width`/setup (all key rows are width 73; no pad
  parameter, no anchor rows/positions in `Keys`).

### D. Anonymity (Scope D)

- **D1 — HIGH (unstated, verifier-unenforceable): pad freshness/independence is load-bearing for anonymity, and the
  "natural" pad choice reveals the index.** Setting `ρ̃ = ρ_ι` (equivalently `ρ_w = 0`, the shortest response,
  always inside the bounds) makes `T_0,in = t0_ι`, `t'_in = u_ι`, so the true member's coin components in the
  verifier-derived statement are identically zero; any observer recovers the index (effective set 1). This is exactly
  the named-input failure the toy detector looks for (`coin_binding.py:238-246`). The only statement of the
  requirement is one sentence (COIN-BINDING:321-323); it is absent from ANONYMITY-V2 §2.1, its acceptance criteria,
  and the ledger's "rules, not assumptions" line. It cannot be enforced by the verifier (the pad is secret), so
  anonymity is conditional on wallet behaviour and must be made normative + tested.
- **D2 — MEDIUM (reproduced): the only executable "value-blindness" evidence is vacuous.** The simulation's check
  calls the same deterministic selector three times with identical arguments (`anonymity_simulation.py:214-224`); the
  ring-policy test constructs `labels_a`/`labels_b` and never passes them (`test_ring_policy_v2.py:314-331`). Both
  pass for any deterministic selector; the real check is only the API-shape test.
- **D3 — MEDIUM: `min(1,024, |E|)` is not the attacker-visible set under adversarial pool share.** A uniform ring over
  `E` with adversary fraction `f` gives that adversary `(1−f)·min(R,P)` plausible members; the claim and helpers
  (`ring_policy_v2.py:393-423`) publish the unconditional number and no artifact sweeps `f`. Should be stated/measured
  as `(1−f)·min(R,P)` with the worst observed share.
- **D4 — LOW: the selector does not enforce the consensus ring-size rule it documents** (`select_ring` accepts any
  caller size ≤ pool; only `ring_size_for` computes `min(R,P)`), so a wallet can construct a ring the future verifier
  would reject.
- **D5 — LOW: ANONYMITY §2.1.1 is literally violated and its test is undefined.** "No verifier-derived component of
  ring membership may depend on note values" is false once `u_j` is in the statement
  (`⟨b_c,ρ_j⟩ + (v_j − A_in)e`); the proposed test ("permute every note value in the anchor") is undefined because
  V2's anchor stores no values. Restate as "no value-class/filter component; coins used only as hiding commitments" and
  test by re-randomising member coins.
- **D6 — LOW: fee-leak wording is imprecise.** "Reveals shape and the presence of change, not amounts" understates:
  the fee is a public amount and every transaction certifies one exact linear equation on hidden values.
- **Tag / one-note-per-key:** sound as far as it goes — `T = A'·s` is per-key/per-note, carries no value or coin data,
  no tag→coin/value link found; it inherits L3's `c*`-unit condition and needs "key never had a note" semantics pinned
  (see M5/F5).

### E. Confidentiality / ZK (Scope E)

- **E1 — HIGH: the ZK plan (and the ledger) quantify the superseded statement.** ZK doc:53-56,66-68,96-98,200-203 uses
  162 responded secrets, 52 randomness, B0 = 1280×6656, masks σ = 464√162/√52. The adopted layout is `z′ = 68`,
  `z = 157` (pads live in z, not z′), so B0 = 1280×20096 (2-in/2-out) / 1280×11648 (1-in/1-out); the ledger repeats
  the stale 6656 and widths 52/162 (ASSUMPTIONS:31,34) — the exact "old figures for new instances" defect the ledger
  forbids. H2 ("masks dominate every new coordinate") cannot be assessed from the document.
- **E2 — MEDIUM: the simulator's programming order conflicts with the transcript.** `w = B0·z − c·t0` is computed from
  the final response and challenge and then absorbed first; a simulator must program `c` before `c′`, out of the
  document's "exact order". Full ROM programmability can repair this, but H3/H4 as written is not a simulation
  argument.
- **E3 — LOW: the timing-channel requirement is self-contradictory.** Channel 4 requires attempt counts not correlate
  with "amount, index or witness", while Rej1 acceptance depends on `‖c·secret‖`; the achievable requirement is that
  observable timing not correlate with amount/index, with the residual secret-norm dependence quantified.
- **Minimum honest disjunction:** not stated in the doc. The minimum is: M-LWE hiding at the corrected instances ∧
  G-RS1 ∧ H4 ∧ unit conditioning ⇒ P1a; on failure, the most claimable is unpriced commitment hiding and no amount-ZK.
  The nine leakage channels themselves are correctly separated (all protocol/wire/ledger/wallet, none a proof leak);
  no new concrete break was found in the outline.

### F. Mint, conservation, fork (Scope F)

- **F1 — HIGH (reachable, no mint): the empty-coinbase block identity is inconsistent.** MINT §1.1 defines `E_cb = 0`,
  `R = E_cb − T + F`, `burned = T + F`; §3.2 gives `created = E_cb + F − burned = −T`; these disagree for `F > 0`,
  and the §3.3 invariant loses `T` per empty-coinbase block although no emission was minted. V1 does it correctly (no
  coinbase ⇒ no minted/treasury, `burned += F` only). MINT-3 explicitly permits empty-coinbase blocks. The
  conservation theorem is false on a reachable configuration (over-books a burn; no inflation path). Fix: condition
  `treasury[h] = T(h)` and the `T` terms on coinbase presence.
- **F2 — MEDIUM: `v2_conservation.block_reward_v2` still cannot express the empty-coinbase case, and its docstring
  falsely says it raises** (`v2_conservation.py:77-88`); slice-review F4's fix was documented, not implemented; no test
  covers it.
- **F3 — MEDIUM: MINT §1.1's treasury/circulation figures do not reproduce and contradict §3.3.** Quoted treasury sum
  56,773,620 / circulation 513,326,380; actual **56,773,480 / 513,326,520** (+4,000 genesis = 513,330,520, exactly
  §3.3). Off by 140 atoms.
- **F4 — MEDIUM/LOW: MINT-5 is not the universal backstop §4.3 claims.** At the tail (`E=T=0`) the reward cap is
  exactly `M−1`, and for empty-coinbase blocks it is not formed at all; W2/W3 are stopped only by the shape rule there.
- **F5 — MEDIUM/LOW: one-note-per-key is ambiguous over time.** "No note in the anchor ledger" (MINT-3) vs "the ledger
  refuses an output whose key already appears" (design §2) differ for a spent key. Under the first reading a second
  note to a spent key is creatable but unspendable (same tag already in `spent_tags`) — griefing/burn, breaking "one
  tag = one note". Under the second, the ledger must retain every key ever used (V1 retains all notes, so attainable) —
  pin "never had a note, ever" and where it lives.
- **F6 — LOW: the 3-input "hard bound" is arithmetic only.** Only 2-in/2-out has a layout/size; the brief's
  "3-in/3-out arithmetic maximum" is wrong — with the fee as the `(n_out+1)`-th term, 3 outputs fail at any fee; the
  arithmetic maximum is 3-in/2-out.
- **F7 — LOW: D16 retraction not applied everywhere.** 570,093,820 survives in product comments (`chain.py:813`,
  `slot_amounts.py:63`); there is no D16 record in `DECISIONS.md` (only BLOCKED and the slice review mention it).
- **F8 — MEDIUM: CB-1's `|Δ| < 2^30` target restriction is circular against A10.** `A*` is the amount committed in
  this proof, and inputs are not range-proven in it (outputs only). The extracted `h` can have `|Δ| ≥ 2^30`, which
  CB-1-as-stated does not exclude. What saves the design from inflation is the output-side range
  (`D ≥ −(n_out+1)(M−1) > −q`), so the anti-mint side is sound, but conservation's "`D ≡ 0 ⇒ D = 0`" requires input
  range — i.e. A10 must be proved or the conservative range-all-four variant (+30,720 B) made mandatory.
- **F9 — MEDIUM/LOW: the state-root/note-record change is the right direction but incomplete.** Committing
  `(P,C,hint)` + apply-time coinbase/output-coin recomputation is right; missing: the "all notes ever retained"
  statement (needed for the unfiltered ring), where eligibility (maturity, one-note-per-key-ever, burned keys) is
  committed, and the canonical encoding/ordering of the 19 components.
- **F10 — LOW/MEDIUM: fork-plan gaps.** Reward-note derivation does not bind block hash/anchor, so the same reward
  coin is produced on two branches at the same `(h,K,R)` (not a double-mint on one chain, but chain-agnostic); the plan
  names one `radix-testnet-v2` magic while V1 has per-network magics; and "`ACTIVATIONS['confidential-v2']` refuses
  unless an activation record cites the D15 review" has no mechanism — `ACTIVATIONS` is a feature→height map and cannot
  encode a citation.

### G. Parameters (Scope G)

- **G1 — HIGH: the repricing targets in the ledger/design are wrong.** `A` is the 4×13 key matrix and is unchanged
  (512×1664, `2β′(13) = 193,024 = 2^17.56`, `2^158.0` still applies — estimator figure for generic lattice attacks only, ±15-bit band); the 34/68-column object is the proved matrix's
  key block `[A|0]`, not a binding instance. `B0` at the adopted widths is 10×157 = **1280×20096** (2-in/2-out) or
  10×91 = **1280×11648**; not 1280×6656 (ASSUMPTIONS:31, DESIGN:208-215, ZK:97,203). Length bounds (shipped `8·d·β`
  convention): W=91 → `2^29.37`; W=157 → `2^30.15`. The coin-binding doc §4.3 has this right; the others contradict it.
- **G2 — HIGH/MEDIUM: the margins reproduce within their formula but answer the wrong question.** `β′(W) = 464·W·16`
  is exact; `2β′(34)=2^18.95`, `2β′(68)=2^19.95`, `2β′(162)=2^21.20` — hence design §4's "6.2 bits" uses the
  superseded 162-width; the adopted layout has **8.5/7.5-bit** det-arithmetic margins. The ledger quotes 6.2 and 7.5
  as alternatives without noting this. `λ₁ ≈ q^{18/21} = 2^27.43` omits the Gaussian-heuristic constant
  `√(2688/(2πe)) = 2^3.65` (the project's own delta model includes it): GH margins are 11.13 bits (68) / 9.88 (162)
  for the 18-row `B_c`, and 12.66/11.40 for the 19-row `[B_c;b_c]` — the documented numbers are conservative by
  3.65 bits, not overstated — but the instance/target pair is wrong (see A1) and the `c*`/opening norms are underived,
  so `2β′` is a placeholder. The 6.2/7.5-bit margin lives in `statement_sketch.py`, which still prints the superseded
  27-row layout (111 components, 112,896 B, 6.23 bits) — see G7.
- **G3 — MEDIUM: the layout component formula is wrong for non-2-in/2-out shapes.** `v2_statement.py:200` hard-codes
  76 anchor components (4 coins); 1-in/1-out returns 150 components / 110,080 B instead of 112 / 90,624 B, and the test
  pins the bug.
- **G4 — MEDIUM: 163,328 B omits the four carry components the design's own count includes** (DESIGN:272-274 vs
  COIN-BINDING:199-210); if carries are needed, the adopted 2-in/2-out proof is 208 components / 165,376 B (wire
  413,440), not 163,328/408 KB. 204 and 111 are counts for different layouts, not cross-checks.
- **G5 — MEDIUM: the documented MAX_PROOF_BYTES minimum rejects the adopted proof.** "At least 131,072 (proposal
  262,144)" is below 163,328; only 262,144 is adequate. Capacity figures (3 tx/1 MB, 0.025 tx/s; ~12 at 4 MB) are
  computed on the stale 112,896 B; the adopted ~408 KB wire gives 2 tx/1 MB and ~8 at 4 MB.
- **G6 — MEDIUM/HIGH: design F2 (the width fixed point) has a hard ceiling ≈15 bits.** Binding needs
  `λ₁(ker B_c) ≈ q^{κ_c/λ_c}·√(λ_c·128/(2πe))` against the witness/pad norm; hiding needs `κ_c < λ_c` (otherwise
  `t_0` determines ρ and v). So `κ_c/λ_c < 1` and the heuristic margin peaks at ≈14.8 bits (≈14.2 at λ_c=21, κ_c=20;
  det-only ≈10.7). Positive margin is a no-short-solution predicate, not a security level; if "all margins at target"
  means 121–124 bits, F2 is obstructed, not merely open.
- **G7 — LOW: stale numbers.** Design §4/§6 and `statement_sketch.py` are the superseded 27-row layout (111
  components, 112,896 B, 110.2 KiB, 1.15 s, 14.2 MB, 27 polys/member, 6.23 bits); current numbers are
  204/163,328/12.0 MiB/≈1.0 s (and 204 is itself a lower bound, G4).
- **G8 — positive:** proof-size formula is pinned by the shipped measured proof
  (`21·512 + (31+13)·256 + 2·512 + 2·128 = 23,296 B`); `β′` and `8·d·β` reproduce the shipped estimator bounds exactly;
  `W_0 = 25+rows` reproduces 49/73/157 and 1-in/1-out 91; `[B_c;b_c]` integer dims 2432×2688 and `B_c` 18×21 are
  correct; note byte sizes `2,048+9,728+≤2,048 = 13,824` are correct.

## 3. Answers to the brief's seven questions (reviewer's conclusions)

1. **CB-1:** not as stated. The security-relevant instance is the `c*`-free short-kernel-vector problem
   "`B_c·h = 0, (⟨b_c,h⟩)_0 ≠ 0`", which **is** an M-SIS reduction (on the 18-row `B_c`, at an explicit norm); the
   `c*Δe` form belongs to the extraction path; "not an M-SIS reduction"/"kernel of `[B_c;b_c]`" is wrong. A simpler
   construction: canonicalise amounts (`(1−e)A_c = 0`, or output-range weight `e→1`) and restate CB-1 in projected
   form; the pad idea then avoids the anonymity collapse and the assumption is ordinary SIS. If A11 cannot be fixed,
   the ULP/route-(ii) becomes the honest option.
2. **A11:** no — the extractor gives a relaxed witness `‖s*‖ ≤ 2β′`, not an exact/short coin opening; the design's
   `h` multiplies the opening by `c*` (up to `2^8`), so the short-`h` step needs `‖ρ̃*‖ ≲ 2^12`, which SMILE does not
   supply; at the extraction norm the kernel-target lattice has ≤3 bits of GH margin. Value binding fails with it as
   written; a tightened extraction, a different anchor step, or a larger parameter set is required.
3. **A9:** under-specified, not merely unproven — a single SMILE FS instance has one first challenge (one `c*`); the
   "independent-relation mode" is a `LinearRelation` η mechanism, not per-relation SMILE relaxations. If two `c′`
   streams are intended, that new FS variant must be written. A single 48-row recursion cannot select two ring
   indices; the layout/widths/size are inconsistent with the two-ring claim. No cross-relation adversary found, but
   the verifier equation for the composed statement does not exist yet.
4. **Anonymity:** with fresh independent pads, value-blind decoys and no value filter, the statement is
   member-symmetric and no deterministic/statistical link from anchors, pads or zero-sum to the input coin was found;
   the tag is per-note and carries no value/coin data. But pad freshness/independence is unstated, unenforced and
   verifier-undetectable (D1), the "value-blind" test is vacuous (D2), and the effective set is `(1−f)·min(R,P)` under
   pool share (D3). So the claim is arguably correct for an honest wallet, but it is a **wallet rule, not a protocol
   property**, and it is not measured.
5. **ZK:** not as written — it simulates the superseded statement (162/52, B0 6656) and programs challenges out of
   transcript order. Repairable in principle with explicit out-of-order ROM programming at the corrected 68/157
   statement, but no simulator exists and the honest disjunction is not stated; minimum: hiding at corrected instances
   ∧ G-RS1 ∧ H4 ∧ unit conditioning ⇒ P1a, else no amount-ZK claim. The nine leakage channels are correctly classified
   as protocol, not proof, leaks.
6. **Soundness budget:** with the `2^-120.6` floor, 67 constraint-challenge pairs (`≈2^-121.9` optimistic) and the
   four-relation zero-sum term (`≈2^-121.8` optimistic; `≈2^-119.4` under the paper's `p⁴` marginal), the honest total
   is `≈2^-118` to `2^-120`; the design can support at most a `2^-120`-level claim, and only after A6 is written.
   Because the extraction composition fails (A2), **no numeric claim is established at all today**.
7. **Kill it early:** the cheapest falsifier is §0 — three checks needing no lattice reduction: the off-slot amount
   proof verification (executable today), the pad normalisation (one line, simultaneously an anonymity break), and the
   `2^8`-vs-6.2–7.5-bits arithmetic. Single decisive experiment: implement `(1−e)A_c = 0`, restate CB-1 as the
   projected kernel problem, and show A11's opening bound — if A11 cannot be shown, pad construction cannot claim
   value binding.

## 4. What the reviewer did not check

SMILE's extraction theorem and its re-derivation for the extended statement (A3/A11); CB-1/A9/A10 as proofs; the actual
C2 per-constraint accounting (not in the repository, so the A6 dispute cannot be resolved beyond "not written here");
the base ring-selector α₀/γ accounting for a 48-row matrix; any estimator run (no estimator/Sage — parameter numbers are
formula/heuristic arithmetic); hiding/M-LWE estimates; the relationship between the two proposed statement layouts
beyond counts; mint/fork consensus machinery (no implementation); ZK/anonymity beyond documents and toy shapes; SMILE
beyond the transcript/reject logic relied on; the shipped P0-1b system (covered by the 2026-12-04 record). The four prior
review documents and two slice reviews were spot-checked where cited, not re-reviewed.

## 5. What must change before any V2 claim (reviewer's list)

1. **One pinned statement** — 24-row per input, one or two descents, one or two `c′` streams, exact widths; kill the
   27-row/162/6656 figures everywhere (including the ledger and ZK doc).
2. **Canonical amounts** — `(1−e)A_c = 0` relations (or output-range weight `e→1` + two input relations) so the
   extraction target is `c*Δe`.
3. **Restate CB-1** as the projected short-kernel problem (`B_c·h = 0`, `e·⟨b_c,h⟩ = c*Δe`) and the prover-side
   `c*=1` instance; price `B_c` (2304×2688, length bound = witness/pad norm) and `[B_c;b_c]`; drop "not M-SIS".
4. **Close or replace A11** — exactness and a norm bound on the extracted opening block, or redesign the pad/anchor
   step; if impossible, route (ii).
5. **Write A6** for 60 β + 7 η + 4 ω and re-derive the counts; write the zero-sum relation correctly (degree 18/zero
   root, union over 4, transcript-drawn ω hook).
6. **Make pad freshness/independence normative + tested**; fix the value-blindness test and the pool-share claim.
7. **Fix the mint identity for empty coinbases, the §1.1 figures, the empty-coinbase case in code, and the
   one-note-per-key time semantics**; make input range (A10) mandatory or prove it.
8. **Reprice**: B0 1280×20096/11648, `[B_c;b_c]`, `B_c`; the F2 ceiling; proof size with carries; `MAX_PROOF_BYTES`.

**Reviewer's verdict on the brief's own bar:** the design is not dead — the pad construction is a genuine idea and A1/A3
reduce its security to a standard, plausibly-hard SIS instance — but the documents' load-bearing assumption is
mis-stated, the extraction step cannot close at these parameters, and the supporting evidence (A6, ZK, anonymity
measurement, mint identity, parameters) is either not written or not the statement being quoted. **The correct status
remains unproven.**

---

**Project note (added on recording).** No claim on the site, in the papers, in the vault or in the code has been
upgraded by this review; the project status remains "V2: designed, not implemented, not proven". The reviewer declined
to sign a "V2 works" review and did not declare the design dead. Findings are opened as PLAN C-25..C-33
(`PLAN.md`) and the first document-level remediations are tracked there.
