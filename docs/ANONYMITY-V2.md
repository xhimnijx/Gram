# ANONYMITY-V2 — unfiltered rings: the leak, the policy, what remains

**Status: design analysis for the Confidential V2 programme (D15). Not a result, not a measurement, not a claim.**
No protocol change is activated and no anonymity or confidentiality claim is made. Until V2 is designed, reviewed and
activated, `docs/ANONYMITY.md` describes what ships. The synthetic figures below come from
`experiments/confidential_v2/anonymity_simulation.py`; they are properties of generated pools, not chain measurements.

## 1. The leak, precisely

### 1.1 What public data determines today

A spend declares one value per input, and `input_values`, output `value`s and the `fee` are plain integers on the wire
(`docs/CONSENSUS-SPEC.md` §7.1). For declared value `V` the verifier derives a class component per ring member:

```
b_j = 0   if the anchor ledger records a note of value V under P_j
b_j = 1   otherwise
```

The proved matrix ends in an identically zero row `[A; A'; 0]`; an accepting proof forces `b_ι = 0`, and a member stamped
`1` has no witness (`radix_testnet/tagged.py`, `radix_core/candidate_b/lattice/value_binding.py`). The verifier re-derives
the components from the anchor itself (`docs/CONSENSUS-SPEC.md` §8.2), but every input is public — ring references, `V`,
ledger — so an observer computes the same set:

```
plausible set = { j in ring : has_note_value(P_j, V) }
```

This is the `n_V` leak of `docs/ANONYMITY.md` that D15 makes a thing to fix; the signature still hides *which* member
signed, but public amounts narrow the set.

Three implementation details sharpen it. `Chain.note_values()` maps a key to the values of notes **ever** paid to it
(`radix_testnet/chain.py`); spent notes are included because `outputs` is never pruned (the chain cannot attribute a
spent tag to a key), so the plausible set counts *distinct keys*, not notes, and a static key that received many values
is plausible for each. The pool is 1,024 deterministic decoys generated from `random.Random(1024)` plus every output key
ever created; `docs/ANONYMITY.md` states the deterministic keys never received a note, and they are reconstructable from
source, so they can never be signers. `Chain.ring_for()` samples the spender plus 1,023 distinct decoys uniformly without
replacement and shuffles the ring order.

### 1.2 The formula

With `N` note-holding keys, `K_V` keys that ever held `V`, `R = 1,024` and `D = 1,024` deterministic decoys, the spender
is always plausible and the 1,023 decoys are hypergeometric draws:

```
E[plausible set] = 1 + (R - 1) · (K_V - 1) / (D + N - 1)
```

Two consequences matter most. A **unique value gives exactly 1** at every pool size: `K_V = 1`, so the plausible set
is the spender alone. A **repeated value is capped by its frequency**: on a mature pool (`N` much larger than `D`) the
set is about `R · f` for a value held by a fraction `f` of keys, and `1 + (R-1) · Σ_V f_V²` for an average spender — the
ring has become a value-collision count.

A supply bound applies to a different set. At most `S/V` notes of value `V` can be **unspent** at once
(`S = 570,100,000` atoms), so the signer's true candidate set is bounded by `S/V`; `docs/ANONYMITY.md` tabulates it
(1,000,000 atoms allows at most 570 notes, so 1,024 effective candidates are impossible above `S/1,024 ≈ 556,700
atoms`). The class-0 count above can be larger: spent notes stay in `outputs` and their keys stay in the pool, so `K_V`
accumulates over time and can exceed `S/V`. Spent keys cannot sign, but spentness is not publicly attributable, so an
observer cannot remove them — the gap is a survival-weighting leak (§2.4), not extra privacy. Hiding values removes the
supply bound as an anonymity limit, because the observer can no longer count the notes of `V`. That is why private
amounts *are* the anonymity fix, and why partial hiding is not enough (§2.1).

### 1.3 Young chain vs mature chain

Young, the deterministic decoys dominate and the ring barely intersects the note-holding set; mature, the ring is almost
all note-holders but the value frequency still applies. `docs/ANONYMITY.md` measures the shipped genesis: pool 1,025, one
note-holding key, ring 1,024, `class-0 members in the ring 1 of 1024` for `V = 4,000 atoms`. The synthetic model
reproduces that in its `N = 1` row. All rows below are synthetic, not chain data:

| distribution | N | today eff. set | today H | V2-naive | V2 eff. set | V2 H |
|---|---:|---:|---:|---:|---:|---:|
| unique (all amounts different) | 1 | 1.0 | 0.00 | 1.0 | 1 | 0.00 |
| unique | 100 | 1.0 | 0.00 | 91.2 | 100 | 6.64 |
| unique | 10,000 | 1.0 | 0.00 | 929.0 | 1,024 | 10.00 |
| unique | 1,000,000 | 1.0 | 0.00 | 1,023.0 | 1,024 | 10.00 |
| 8 equal denominations | 1,000,000 | 128.7 | 7.00 | 1,023.0 | 1,024 | 10.00 |
| 40% one repeated value | 1,000,000 | 165.1 | 3.48 | 1,023.0 | 1,024 | 10.00 |

`H = E[log2(effective set)]` is the entropy of a uniform posterior; `V2-naive` keeps the never-used decoys (§2.1.3). The
first four rows are the headline: a value no other note holds gives an effective set of 1 at every pool size. Young-chain
deterministic dilution is a second, independent shrink.

## 2. The unfiltered ring policy for V2

### 2.1 Four conditions for "the filter is gone"

Removing the class row is necessary, not sufficient; the effective set is the ring only if all four hold.

**Normative addition after the 2026-12-04 review (D1/D3).** The coin pads must be fresh and independent. A
wallet that sets `ρ̃ = ρ_ι` (equivalently `ρ_w = 0`, the shortest response) makes the true member's
verifier-derived coin components identically zero and reveals the index; this is verifier-unenforceable and
therefore a **wallet rule**, not a protocol property (PLAN C-30). The rule — freshness, independence, the
prohibition on any deterministic function of `ρ_ι`, the implementation sites and the negative test — is normative in
`docs/CONFIDENTIAL-V2-PAD-RULE.md`. And the attacker-visible set under pool
share `f` is `(1−f)·min(R,P)`, not the unconditional ring; reports must state the worst observed share.

1. **No value-class or filter component.** Neither the wire nor the verifier-derived statement carries a per-member
   value class or filter: nothing computed from a note value separates candidate members (`b_j = has_note_value(P_j, V)`
   is gone). Each member's coin `(t_{0,j}, u_j)` enters only as a hiding commitment, shifted by the public fresh anchor
   `(−T_0,in, −t'_in)`; that the message component `u_j` contains the member's value is not a class, because the
   commitment hides it and no verifier component is a function of it. The coin-binding layer must not dereference the
   input note's commitment: if the balance proof names which ring member's commitment is the input, the effective set
   is 1 whatever the class row does. Test: re-randomise every member coin's opening in the anchor (same values, fresh
   hiding randomness) and re-derive the statement — no per-member component may be a function of a value or become
   constant, no member may be singled out, and acceptance of the rebuilt honest proof must be unchanged. (The earlier
   "permute every note value in the anchor" test was undefined: the V2 anchor stores no plaintext values — review D5.)
   This is the open coin-binding problem in `docs/CONFIDENTIAL-V2.md` §3 and §5 and `docs/C-1-VALUE-BINDING.md` §4.3 —
   a hard requirement on workstream B.
2. **Hiding notes.** Commitments must be probabilistically hiding with fresh randomness per note. Deterministic
   commitments let an observer group notes by value without opening anything; the filter returns from outside the proof
   system.
3. **Plausible-only decoys.** Every ring member must be a key the attacker cannot rule out signing: note-holding, not
   immature, not publicly burned. The 1,024 never-used deterministic decoys must be retired from selection; the `V2-naive`
   column shows the young-chain cost of keeping them.
4. **Value-blind selection.** The draw takes only public keys, public ages and fresh randomness — never values,
   commitments, hints or the spender's secret, and never a deterministic function of the spender's key (which would let an
   observer recompute each candidate's ring and identify the signer directly).

### 2.2 Eligibility: `E(anchor)`

Derived from the anchor state (parent block, before the block's own transactions, as today): `P_j` has at least one
ledger note at the anchor; `P_j` is not a key with an immature coinbase reward (maturity is a key property,
`COINBASE_MATURITY = 100`, `_immature_keys` in `radix_testnet/chain.py`); `P_j` is not publicly known to be unable to
sign (the shipped genesis `burned_key(0)` under a published seed, `docs/CONSENSUS-SPEC.md` §4, must not be a decoy); the
spender's key appears once, and members are distinct keys.

**Spent tags are not an eligibility rule.** The tag `T = A'·s` is public and the chain refuses a repeat, but no shipped
rule attributes a tag to a ring member, and `docs/SOUNDNESS-PROOFS.md` L3 claims only key-determination under the
`c*`-unit condition. A public tag-to-key test would be a lattice problem; excluding spent decoys by consensus would need
exactly that linkage, trading a real property for an efficiency. Spent keys stay in the pool (only immature keys leave),
so a spent-note key is indistinguishable from an unspent one and costs the attacker-visible set nothing; a wallet should
exclude keys it knows it spent — hygiene, not consensus.

**One-time address hints do not enter eligibility.** `HINT_BYTES = 1,088 + 1 + 16 = 1,105` bytes
(`radix_testnet/stealth.py`); hinted and plain outputs are both eligible keys and the hint reveals no value. Its presence
bit is a separate leak (§3).

### 2.3 Ring size and the bootstrap rule

Keep `R = 1,024`; D15 withdrew the size and phone constraints, so the desktop-class node pays for it. The consensus rule
should be:

> A ring has exactly `min(R, |E(anchor)|)` distinct eligible keys. When `|E| < R` the ring is the whole eligible set.

The verifier can enforce this: `|E|` is derived from public anchor state, as class components are today. Padding a small
ring with ineligible keys is forbidden: it costs wire, adds zero attacker-visible anonymity, and hides the true pool size
from the user. A variable size is the only rule that lets a young chain spend at all.

Wallet-side bootstrap policy (proposed, not consensus). Let `P = |E|`. `P = 0` or `1`: a spend is fully identified;
refuse by default, with an explicit unsafe flag only for testnet plumbing. `2 ≤ P < MIN_SPEND_POOL` (candidate
`MIN_SPEND_POOL = 64`, under 6 bits): refuse by default; if overridden, warn and report `log2(P)`. `64 ≤ P < 1,024`:
allow with ring = `P`, warn and report `log2(P)` bits. `P ≥ 1,024`: ring is 1,024. There must be no fallback to the
deterministic decoys, to value classes, or to a smaller ring when a larger eligible pool exists. A launch wanting full-ring
spends from the first payment should seed at least `MIN_SPEND_POOL` spendable note-holding keys in the genesis allocation
(the burned allocation does not count) — a launch parameter, not an anonymity result.

### 2.4 Decoy selection above the threshold

1. **Inputs:** eligible public keys, public ages (creating height) and a fresh CSPRNG. No values, commitments, hints or
   spender secrets. The model's `select_v2_ring` is the minimal version of this API and is value-blindness-checked.
2. **Baseline:** uniform without replacement over `E \ {spender}`, then a uniform shuffle of ring order. The shipped
   `ring_for` already shuffles; its earlier position-0 spender must never come back. Draw disjoint decoy sets for the
   inputs of one transaction so intersecting rings cannot eliminate a member.
3. **Target:** sample ages from the measured real spend-age distribution (gamma-family fit or empirical CDF). With real
   age density `p` and decoy density `q`, an attacker's posterior over members is proportional to `p(age)/q(age)`, so only
   `q ≈ p` flattens the age channel. No measured spend-age distribution exists for this chain, and the privacy property
   keeps real spend ages off-chain, so calibration needs wallet-side ground truth from a testnet window. Until then:
   uniform, a published age-heuristic test, and no age-resistance claim.
4. **Freshness:** selection randomness must be independent of the spender's key and note, and never deterministic from
   the spender. Today the node builds the ring (`Chain.ring_for`) and D2 says the sender cannot choose a ring of their
   own keys; V2 should preserve that.

### 2.5 What consensus can and cannot enforce

The verifier enforces eligibility, distinctness, size and the ordered ring digest, not the decoy *distribution*: any
eligible subset is a legal ring, so a buggy or hostile wallet can still choose badly. §4 is therefore conditional on the
honest selector; consensus guarantees only "no ineligible member" and "size = `min(R, |E|)`".

## 3. The leaks that remain

Hidden values remove one filter, not the graph.

| Leak | Does V2 change it? | Mitigation / status |
|---|---|---|
| **Change output** — number and order of outputs, creation and spend times. Today the wallet pays the recipient first and change second (`wallet.py:_outputs_for`), and change is `sum(inputs) - amount - fee`. | Value hidden; the pattern is not. | Randomise output order; consider a fixed output count; randomise coin selection (`docs/COIN-SELECTION.md` prefers exact match and least change); delay spending change. Owner-linkability of one wallet's notes remains. |
| **Transaction graph** — ring overlap, co-spent inputs, and today's input/output values. | The value edge disappears; overlap and co-spend edges remain. | 1,024-member rings over a large pool make random overlap rare; disjoint decoys per input; measure intersection attacks. Not solved. |
| **Fee visibility** — the fee is on the wire today; the slot-0 route keeps it public (`docs/C-1-VALUE-BINDING.md` §4.1), and block reward = `emission(h) - treasury(h) + fees` (spec §13), so the block fee total is public and single-fee inference is easy in small blocks. | No. | Fixed/rounded fee policy or batching; hiding the fee inside the balance proof is a decision for B. If the proof force-reveals it, treat it as public. |
| **Rewards, tail, treasury** — `emission(h)` is fixed: linear decay 2,000→60 atoms over 525,600 blocks, tail 60 until height 1,000,104, then 0; the treasury is 10% of emission and burned bookkeeping, not a note (D10). | No; it reveals the block fee total, not user amounts. | State it. Reward-note values are publicly derivable; the ring hides which member signed, not the miner's income. |
| **Address-hint presence** — a 1,105-byte hint marks a meta-address payment; content is opaque without the viewing secret (view-key disclosure is the accepted G3 leak, `docs/PRIVACY-MODEL.md`). | No value leak. | Fixed-size hints already; a uniform hint policy would hide the presence bit. |
| **Counts** — 1–2 inputs today (`MAX_INPUTS = 2`, spec §7.1, a proof-budget bound), 1–2 outputs, and ring size at bootstrap. | Ring size varies at bootstrap; input caps change with V2 proof size. | Disclose the bootstrap size; re-measure `MAX_INPUTS` for the chosen V2 parameters. |
| **Spending patterns** — deterministic coin selection: exact match, then smallest covering note, then least-change pair, older pair on ties. | No. | Randomised selection with a privacy objective; measure the cost. |
| **Timing, anchor, reorg** — the anchor is the parent block; ring contents show the wallet's view; a reorg can orphan the anchor state. | No; bootstrap may worsen it. | Anchor policy (k-deep parent), confirmation waits, reorg monitoring. Network-layer anonymity is out of scope. |
| **Commitment and proof shape** — deterministic commitments group equal values; size-dependent proofs leak amounts. | A requirement on B, not a residual. | Hiding commitments, fresh randomness, fixed-size proofs (`K = 30` planes) and outputs; tests in §4. |

## 4. Acceptance criteria (targets, not results)

1. **Structural.** No wire field or verifier-derived per-member component is a value class or filter, and no coin is
   dereferenced; the class row is gone in Python and Rust, and each member coin enters only as a hiding commitment.
   Test: re-randomising every member coin's opening (same values, fresh hiding randomness) singles out no member and
   leaves every verdict unchanged. (The earlier "permute every note value in the anchor" test was undefined: the V2
   anchor stores no plaintext values — review D5.)
2. **Hiding.** Equal-value notes have different commitments; proof and output size are constant across values.
3. **Eligibility.** On a synthetic chain, every ring member is in `E(anchor)` — no never-used, immature or burned keys, no
   duplicates — and size is exactly `min(R, |E|)`.
4. **Value-blind selection.** The selector takes no value/commitment/hint/spender secret; the same keys and RNG seed give
   the same ring after permuting the values (the simulation prints this check).
5. **Effective set.** Target: the attacker-computable plausible set is `min(1,024, P)`, i.e. 1,024 on every spend once
   `P ≥ 1,024`. Measured on synthetic chains first, then on a live testnet.
6. **Entropy.** Uniform-posterior target `H = log2(min(1,024, P))` — 10.0 bits at full ring. Against a stated
   age/survival/change attacker, target `H ≥ 9.90` bits at full ring; bootstrap rows report their true `log2(P)`, not 10.
7. **Bootstrap contract.** Below threshold: refuse or report exact `log2(P)`; never pad, never fall back to value classes;
   launch seeding should give `P ≥ MIN_SPEND_POOL` from the first ordinary spend.
8. **"1024 → n_V fixed" means all of:** the filter is gone from both verifier statements; decoys come only from `E`;
   selection is value-blind; the measured effective set equals the ring; small pools are disclosed; Python and Rust
   agree. Only then may a document say the effective set is the ring subject to pool size.
9. **Adversary simulations (future gate).** Age-heuristic, ring-overlap, change-timing and fee-linkability simulations
   must not identify the spender better than `1/R` beyond a stated tolerance. This needs testnet-wallet ground truth, not
   public chain data.

## 5. What would falsify this

* An accepted spend whose statement or wire encodes a note value (a class row, a value-dependent commitment class, a
  dereferenced input commitment) — the filter is still there, renamed.
* Coin binding or balance naming the input note or its commitment — the effective set is 1 by construction.
* Non-hiding or deterministic commitments, or value-dependent proof/output size — the filter returns from outside the
  proof system.
* Never-used, immature or burned keys surviving in ring selection — the effective set is smaller than the ring, and the
  `V2-naive` column is the honest number.
* A selector that reads values, or is computable from the spender's key — recomputation identifies the signer.
* A real spend-age/survival distribution so different from the policy that an age heuristic beats `1/R` — the entropy
  target fails even though the set-size target holds.
* Change, timing, fee or ring-overlap analysis identifying the spender in a realistic simulation.
* A distinct-key pool that never reaches the ring size (notes concentrated on few static keys) — "subject to pool size"
  would be doing all the work and must be said loudly.
* Any citation of `experiments/confidential_v2/anonymity_simulation.py`'s numbers as chain measurements: the model is
  synthetic and says so; treating it as evidence falsifies the analysis's honesty.

## 6. Dependencies and open questions

Workstream B must deliver one-of-ring coin binding that does not dereference the input commitment, hiding commitments,
and fixed-size proofs and outputs; C must review anonymity with soundness, because the tag's `c*`-unit condition and the
class row live at the same extraction boundary (`docs/SOUNDNESS-PROOFS.md`); E owns genesis seeding and the activation
gate. Deliberately open: whether the fee stays public; which hiding commitment avoids reintroducing a class; how spend-age
calibration can be collected without privacy-destroying telemetry; how fast the distinct-key pool grows under one-time
addressing; and which change/timing policies the wallet can adopt. Until then the honest claim remains
`docs/ANONYMITY.md`: signature-level 1-of-1,024, effective `1`-of-`n_V`, public amounts.
