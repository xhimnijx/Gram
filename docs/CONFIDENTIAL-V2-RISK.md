# Confidential V2 — adversarial risk and soundness review

**Status: workstream C review, 2026-12-04. Not a design, not a proof, not an audit, and not a reason to activate
anything.** It attacks the V2 design space before the construction solidifies, names what will break, marks what
is being hand-waved, and states the evidence a reviewer must see.

**Scope.** `docs/CONFIDENTIAL-V2-DESIGN.md` was still absent when this was written; `docs/ANONYMITY-V2.md`
appeared during the review and §3 and §5 attack it. It attacks the target architecture in `docs/CONFIDENTIAL-V2.md`
§3–§5, the two routes in §4, and the mechanisms V2 will reuse: `radix_core/candidate_b/lattice/slot_amounts.py`,
`radix_core/candidate_b/lattice/setmembership.py`, `radix_core/candidate_b/lattice/ring_signature.py`,
`radix_testnet/tagged.py`, `radix_testnet/chain.py`, `radix_testnet/amounts.py`, read against
`docs/SOUNDNESS-PROOFS.md`, `docs/C-1-VALUE-BINDING.md`, `docs/C-17-STRUCTURAL.md`, `docs/ZK-CONSTRAINTS.md`,
`docs/DECISIONS.md` (D7, D8, D9, D14, D15) and `docs/AUDITS/2026-12-04-independent-cryptographer.md`. Re-run it
against the siblings: §2 becomes their acceptance criteria and §3 their negative tests. Nothing here edits code;
"marked" means named and deliberately not solved.

---

## 1. Threat model for V2

### 1.1 Assets

- **V1 Value integrity.** No value is created except by emission; nobody spends value they do not hold; the
  `570,100,000`-atom cap (D8) holds. Conservation must be about *opened* values: `Chain.total_supply` already
  records that its identity is "an identity of the accounting, not of the value".
- **V2 Spend authority.** An accepted spend was authorised by the opened note's holder, exactly once.
- **P1 Amount confidentiality.** Values unrecoverable from ledger, wire or proofs without the note's secrets.
- **P2 Sender ambiguity.** No observer identifies which eligible note was consumed: a measured effective set,
  not the nominal 1,024.
- **P3 Recipient unlinkability.** C-8 survives and the hint does not become a plaintext value channel.
- **P4 Transaction unlinkability.** Amounts, change, fee, shape and timing do not link transactions beyond the
  stated leakage.
- **P5 Availability.** Verification cost is bounded; in a chain whose only anti-DoS lever is consensus refusal,
  an unbounded verifier attacks liveness, not just performance.

### 1.2 Adversaries

| Adversary | Power | Must not achieve |
|---|---|---|
| **Outsider / full node** | Reads every block, envelope, proof, tag, commitment, state root; submits transactions | Recover amounts; link payer to payee; mint; double spend |
| **Peer** | Outsider plus mempool, pre-confirmation transactions, relay origin; can drop, delay, inject | Learn amount or identity pre-confirmation; force divergent acceptance; use timing to link |
| **Miner** | Block content and order, coinbase, fee revenue, reorg within finality | Mint beyond emission plus fees; censor to infer; turn mempool metadata into linkage |
| **Wallet-owner** | Secrets, blinding, hints, decoys, shape, nonces; malicious, compromised or coerced | Get an accepted proof for value it does not hold; spend one note twice; leak others' values through chosen randomness |
| **Quantum** | Records now, runs Shor/Grover later | Learn historical amounts or links; forge value or spend authority |

### 1.3 What the protocol must prevent

1. **Conservation over openings:** created value equals consumed plus burned plus outstanding, where value means
   what a binding commitment was *proven* to open to.
2. **Value attachment:** every input value is the value of the exact ledger note the proof opened, and that note
   is in the anchor state.
3. **Once-only:** each note is consumed once; refusals come from the tag registry.
4. **Boundedness and no wrap:** all opened values in `[0, MAX_ATOM)`, with no sum read modulo `q` as an integer.
5. **Confidentiality:** zero knowledge of amount, index and blinding, and hiding of output commitments.
   Soundness does not imply secrecy; the simulation argument does not exist yet (§5, A4).
6. **Measured ambiguity** under a stated decoy policy and adversary model.
7. **Mint integrity:** coinbase and fees obey a rule no party can inflate.

**Out of scope, stated or the claim is false:** view-key disclosure (G3, `docs/PRIVACY-MODEL.md`), wallet
endpoint compromise, network-layer origin linkage, voluntary disclosure, exchange/KYC data. Otherwise P2 and P4
will be claimed unconditionally and will be false.

---

## 2. Soundness obligations

Each row is mechanism, assumption and failure mode; where one does not exist yet, that is the finding.

| # | Obligation | Mechanism available | Assumption | Failure mode if wrong |
|---|---|---|---|---|
| O1 | **Ring membership, unfiltered** | Set-membership proof over 1,024 keys (`_set_matrix`, Fig. 8 recursion); `ring_digest` binds matrix and ordered keys | A3, A1 key rows, A4 | An accepted member not in the anchor ring; one proof accepted against two rings; **or the opened index's committed note is not that member's ledger note** |
| O2 | **Tag uniqueness / double spend** | `T = A'·s` inside the same relation (`sign_tagged`); ledger `spent_tags`; duplicate tags in one spend refused; F2-corrected reduction | A3, A1, `c*`-unit event (~2^-123 heuristic), ledger state | Two accepted spends of one note; a tag not a function of the opening witness; note-per-key ambiguity (attack 7) |
| O3 | **Coin binding** | **None exists.** C-1 §4.3: the prototype "does not bind the amount messages to the input/output coins"; Fig. 12 is "the next piece" | M-SIS for **short** openings; ledger-derived statement; A3 | Inflation (claim value not in the note) or theft (drain another's note); silent either way, because the ring hides the index |
| O4 | **Balance over commitments** | Slot-0 `e·(Σ_in A − Σ_out A − fee) = 0`, one independent challenge per relation; or the public homomorphic equality of R2 | A7 no-wrap, A6, A3 | A congruence mod `q` read as integer equality; mask cancellation not binding; wrong fee sign/constant; balance split across per-input proofs |
| O5 | **Range / positivity** | 30 committed bit messages per amount; slot-wise `b(b−1)=0`; `e·(A_j − Σ 2^i b_{j,i}) = 0` | A6 (written, unaudited), A7 | A committed `q−1` (i.e. `−1`) balances and mints; out-of-range values; bit mis-indexing; outputs-only range whose induction needs O3 |
| O6 | **Extraction composition** | Relaxed `A_ext·s* = c*·E_ι`, one challenge per relation, unit checks on `c`, `c'` | A3, `c*` non-unit event (open item 9), F4 (the extension is inferred, not printed) | Residual cancellation in the summed mode (demonstrated by `tests/test_candidate_b_relation_soundness.py`); a zero-divisor `c*` leaving a slot unconstrained; a `c²` factor collapsing; a new relation outside the transcript |
| O7 | **Commitment binding (M-SIS)** | BDLOP (`bdlop.py`); priced A `2^158.0`, B0 `2^153.9`, generic attacks ±15 bits | A1 | Two short openings; the wrong matrix priced (D14's re-run precedent); new rows/width inheriting old figures |
| O8 | **No-wrap / supply cap** | `MAX_ATOM` per note; `check_supply(minted)`; a per-transaction sum bound is **not** consensus (A7 says so) | A7 must become a consensus rule | Wrap mints `q`; the cap checks emission arithmetic only and cannot see committed values |
| O9 | **Fee / reward handling** | `block_reward(height, total_fees)` creates the coinbase outside every spend proof; fee public today | A consensus rule, and a mint-side proof if amounts are hidden | The miner mints in the coinbase; a hidden fee is unprovable at block level; a visible fee leaks; treasury accrual unverifiable; `assert_conservation` stops being independent |
| O10 | **Replay / activation / fork** | `NETWORK_MAGIC` in the signed message; `PROTOCOL_VERSION`; retired envelope versions; new genesis and vectors | Consensus discipline; one-way activation | An old public-amount spend replayed on the new chain; cross-chain signature replay; a dual-accept window; format or state-root divergence; stale normative text (F3) |

**O1 is not the hard part; index-plus-note binding is.** Retiring the class row deletes the only check tying the
opened index to a ledger fact. The unfiltered ring proves "some member's key opens" and nothing about *which note
that member holds*; `b_ι` used to do that. The verifier must derive per-member note commitments from the anchor
ledger, the wire must carry only references, and the digest must cover the derived statement. Any caller-chosen
component re-opens D14: "the attacker constructs the statement instead of breaking it"; the shipped
`statement_rings()` versus `rings` divergence (F5b) is the same bug class, latent.

**O3 is a protocol layer, not a relation.** `docs/CONFIDENTIAL-V2.md` §5 lists it as a hard problem and
`slot_amounts.py` says in its docstring that it does not do it; no document in the tree contains a coin-binding
statement, construction, proof or test.

**The opening must be short, or binding is vacuous.** `radix_testnet/amounts.py` commits `C = G·a + B·r` with
**uniform** `r`, and `open_commitment` imposes no norm bound. For fixed `C`, every claimed `a'` has an opening
`r' = B⁻¹(C − G·a')`; M-SIS binding protects only short openings, so a proof that "an opening exists" is
satisfied by any value. The docstring's claim that binding follows from `B` being random is true only for bounded
openings. The ledger commitment must be a proof-system commitment whose extraction the argument already covers,
or the coin-binding proof must extract short randomness.

**O4/O8's no-wrap claim is not yet a fact.** A7 states plainly that consensus enforces `MAX_ATOM` per output and
nothing about per-transaction sums; the "integer equality" rests on a caller invariant. At `K = 30`, four
amounts at the per-amount maximum exceed `q` (and two plus a near-`MAX_ATOM` fee can), while D15 withdraws the
size cap that bounded input count. Enforce `max(n_in, n_out)·2^K < q − MAX_ATOM` in consensus, or prove the sums.

---

## 3. Attack catalogue

1. **Commitment transplant.** Claim another party's ledger commitment as input, open your own ring member's key,
   and let the ring hide which index is real. If O3 does not tie the commitment to the opened witness by a
   ledger-derived relation, this drains the note; it is silent until the victim cannot spend.
2. **Vacuous opening (unbounded blinding).** Reuse `amounts.py`'s uniform-`r` commitment as the ledger
   commitment, then re-open any note to any claimed value by solving a linear system. No M-SIS hardness is
   touched; range and balance then describe a number the attacker chose.
3. **Field-wrap balance.** Choose committed amounts whose integer sums exceed `q` but whose difference is `≡ fee
   (mod q)`. The slot-0 relation is a field equation and the prototype checks each amount, not any sum: four
   amounts at the per-amount maximum — or two maximum outputs plus a fee near `MAX_ATOM` — already exceed `q`,
   and the size cap that bounded counts is withdrawn.
4. **Negative output via `q−1`.** Commit an output to `q−1` and balance `3 = (q−1) + 4` modulo `q`; measured as
   possible in `docs/ZK-CONSTRAINTS.md` R2, excluded only if range covers every output — and, for induction,
   every input — inside the same proof that balance uses.
5. **Proof-to-output rebinding (range/balance reuse).** Replay a valid range-plus-balance proof against a
   different output commitment list, or omit binding the proof's amount messages to the wire commitments. The
   anchor, ordered input references, output records and fee must all be in the signed message and transcript; a
   partial binding mints.
6. **Cross-input witness mixing.** Two input proofs (or a proof plus a public commitment check) each bind a
   different rendering of the transaction; if the message does not bind the whole tuple, valid halves of two
   transactions combine. The current `_message` binds values and outputs; V2 changes that frame.
7. **Note multiplicity under one tag.** `Chain.note_values()` is a `key -> {values}` set and the tag is per key,
   so one spend consumes the key and other notes to it become unspendable (value loss). If V2 makes the tag per
   commitment instead, an unbound or malleable commitment lets one value be spent twice. Either note-per-key
   uniqueness becomes consensus, or the tag moves to the note and L3 is re-derived.
8. **Tag collision with forged witnesses.** Two short witnesses for one note with different tags, or two notes
   colliding on one tag. F2 already corrected one reduction here; making the tag a function of `(s, C)` changes
   the reduction entirely, including the both-forged case (~2^24.56 in the corrected L3, not 2^17.56).
9. **Zero-divisor `c*` against coin binding.** The extracted relation is scaled by the challenge difference. L2
   survives a zero-divisor `c*` only because its component is a constant 0/1; a committed amount is not
   constant, so a coin-binding identity checked only up to `c*` can hold in the vanishing slots while the value
   escapes in others. The challenge-space marginal is underived (open item 9) and transcript grinding to make a
   difference non-invertible is unanalysed (C-17 §10.6).
10. **Attacker-built statement (D14 repeat).** If the coin-binding statement, the per-member commitment or the
    class replacement comes from wire data rather than the anchor ledger, the attacker constructs the statement
    it later satisfies — exactly P0-1, one layer over.
11. **ANONYMITY-V2 §2.1.1 forbids the construction it needs.** The sibling requires that coin binding "must not
    dereference the input note's commitment" or the effective set is 1 — but O3 requires proving the opened
    member's ledger commitment opens to the spent value. The two are compatible only if every ring member carries
    its ledger commitment and the wire names no separate input; `docs/ANONYMITY-V2.md` models rings over keys and
    never says this, so read literally its condition forbids the only sound coin binding.
12. **Sybil pool share is missing from the anonymity targets.** `docs/ANONYMITY-V2.md` §4 assumes an honest
    selector over an honest pool; an adversary who mints notes to its own keys fills the eligible set, and a ring
    holding k adversary notes plus one honest note is identified by elimination. The targets never sweep
    adversarial share, so "effective set = ring" is a same-pool claim.
13. **Age and change targets are unscoped.** `docs/ANONYMITY-V2.md` §2.4.3 concedes there is no measured
    spend-age distribution and asks for wallet-side ground truth; until then its `H ≥ 9.90` target cannot be
    tested and its age-channel argument is an aspiration, not a result.
14. **Malicious node ring selection.** `docs/ANONYMITY-V2.md` §2.4.4 keeps ring construction in the node and §2.5
    concedes the decoy distribution is unenforceable; a hostile node can build a ring dominated by keys it owns
    and identify its own user's signer while every consensus check passes.
15. **Fee and emission leakage.** Fees are public and emission is deterministic (`emission(height)`, 90/10
    split), so an observer computes the exact value entering circulation per block and a miner's revenue. A
    visible fee is a visible amount; a hidden fee breaks block accounting (attack 16). Either choice belongs in
    the leakage table with the fee's entropy.
16. **Miner mint via coinbase commitment.** Value enters outside every spend proof: `Chain._apply` builds
    `Output(key=miner_key, value=block_reward(height, total_fees))` from consensus arithmetic. If V2 turns that
    into a commitment with no rule proving it opens to exactly `emission + fees`, the miner chooses the mint; if
    fees are hidden, no transaction proof binds the block's fee sum, and `assert_conservation` — already blind to
    a lying spend — cannot recover it.
17. **Commitment encoding malleability.** Two spellings of one commitment (non-reduced coefficients, alternate
    base64/hex, trailing bytes) give two output ids or two disagreeing duplicate-input checks. The envelope is
    strict today; the commitment is a new field, so every canonical-encoding rule must be restated and fuzzed.
18. **DoS via shape and size.** `MAX_PROOF_BYTES = 64 KiB` and `max_inputs = 2` derive from a 23,296-byte proof;
    one slot-0 proof is 85,248 bytes, so the budget must rise. Withdrawing size constraints removes the
    de-facto anti-DoS bound: amount count, relation count and shape-dependent BDLOP rows become wire-chosen, and
    a peer can force seconds of matrix work before refusal. A block-level bound on verification work, not just
    bytes, is required.
19. **Rust/Python divergence.** The independent-relation-challenge mode and range/carry transcript absorption are
    Python-only (F5c). A V2 statement needing them splits nodes on acceptance — a fork, not a privacy bug — and
    it is reachable exactly when both old and new envelopes are accepted.
20. **Old spend replay across the fork.** The signature binds `NETWORK_MAGIC` and a message frame; if V2 reuses
    the magic or keeps a legacy acceptance window, an old class-row spend can replay against migrated state. If
    V2 migrates balances rather than resetting genesis, one old note can be claimed on both chains; every
    conversion must be single-use and bound to the old chain's state.

---

## 4. What must be re-proven versus inherited, and what goes stale

| Piece | V2 status | Basis |
|---|---|---|
| Ring membership / set matrix | Structure inherited; re-prove in the new statement with per-member commitments in the digest | A3, A4, F4 |
| L1 relaxed relation | Inherited as a shape; the extension to new rows and auxiliary commitment re-argued (F4: inferred, not printed) | A3 |
| L2 class row | **Retired, not inherited.** Its replacement is O3, which does not exist | A1, A3 |
| L3 tag | Inherited only if `T = A'·s` is unchanged; if the tag binds the note, re-derive (F2) | A1, A3, `c*` event |
| L4 range/balance | Inherited at statement level; **not** as a spend lemma, because it has no coin binding | A6, A7 |
| A1 M-SIS | Re-run: new rows/width change the instances; do not quote `2^158.0`/`2^153.9` for them | estimator |
| A2 M-LWE | Inherited for hiding; the confidentiality claim also needs ZK, which is unwritten | — |
| A3 SMILE extraction | Inherited as an assumption, but applicability to the new statement is new | paper |
| A4 Fiat–Shamir | Inherited; re-check every new commitment and the derived statement are absorbed, in order, in both languages | F5c, F1 |
| A5 rejection sampling | Inherited as a device; re-calibrate masks and response bounds for the new witness vectors; ZK/abort argument still unwritten | A5 |
| A6 α-slot accounting | Re-derive for the new range rows; written but unaudited | A6 |
| A7 no-wrap | Promote to consensus and re-derive for variable input counts; not inherited | A7 |
| C-17 structural | Same modulus: holds for A, but B0/tagged matrices were never recomputed (§10.4); route 2 (fully-splitting modulus) invalidates it | C-17 |
| Rust/Python parity | New work: the new challenges and transcript points do not exist in Rust | F5c |
| Coinbase / mint | New: nothing in the proof system covers minting | D8, `chain.py` |
| ZK / simulation | **New and unowned.** No current workstream produces it (§5 A4) | `docs/ZK-CONSTRAINTS.md` §8 |

**Stale on activation** (rewrite or explicitly mark historical — F3 showed stale normative text is a fork
risk): `docs/SOUNDNESS-PROOFS.md` (L2, §7, §8), `docs/CONSENSUS-SPEC.md` §8.2, `docs/ANONYMITY.md`,
`docs/C-1-VALUE-BINDING.md`, `docs/DECISIONS.md` D9 and D2's correction, `docs/PROOF-BUDGET.md` and
`docs/WIRE-V5.md` size rows, `docs/CONFIDENTIAL-TRANSACTIONS.md`, `docs/VALUE-BINDING.md` and
`VALUE-BINDING-REVIEW.md`, `docs/ZK-CONSTRAINTS.md` R1/R2 status, `docs/PAPER.md` §8, `STATUS.md` and
`README.md` claims, the budget claims inside `slot_amounts.py`, and G5's ownership in `docs/PRIVACY-MODEL.md`.
`scripts/check_docs_truth.py` must learn the V2 constants or F3's failure class recurs.

---

## 5. Minimum evidence set before any confidentiality claim

A reviewer must be able to read or run each item; none is a thing to trust.

**A. Written statement and argument.** (1) Full statement spec — every matrix row, weight, commitment position,
digest input and challenge draw, checked line by line against code. (2) The coin-binding statement, with every
per-member component marked "ledger" or "wire" and a demonstration that no wire component can influence an
accepted statement (D14's test, generalised). (3) Extraction composition for the new statement: A3 applicability,
`c* = 0` and `c*`-non-unit events derived from the actual challenge space, each relation's error term, and the F1
floor carried into the claim number. (4) A written zero-knowledge/simulation argument for amounts and index. No
workstream owns it today; D15 gates the claim on soundness, and soundness is not secrecy.

**B. Executable negatives, each with a mutation proof** (remove the mechanism and the test must fail): unbalanced
committed values; out-of-range; negative/`q−1`; sum-wrap at the per-amount maximum; commitment transplant;
vacuous re-opening; rebound outputs; cross-input mixing; duplicate note; two tags for one note; forged statement;
non-canonical encoding; truncated/malformed proof; shape and size DoS.

**C. Positives and parity.** Honest 2-in/2-out hidden-amount prove and verify; a wire scan asserting no amount
value (or distinguishable encoding) appears outside a hiding commitment; byte-identical Python/Rust fixtures
including independent relation challenges and range/carry transcript absorption; a transcript-order test; the
differential corpus on adversarial envelopes.

**D. Anonymity, measured.** Effective-set distribution on synthetic pools; a sweep of adversary pool share; decoy
versus spend age; the bootstrap rule; the decoy policy's value-blindness demonstrated; the exact number the claim
will publish and the adversary model it holds under.

**E. Parameters and structure.** Estimator re-run with the *exact* new matrices (A, B0 and any new coin-binding
instance), labels pinned; C-17 re-run for the extended proved matrix, or the full re-run if route 2 changes the
modulus; the α-slot accounting re-derived and audited.

**F. Mint and fork.** A coinbase rule or proof: attempt to mint through the miner path; supply-cap, treasury and
burn accounting tests; `assert_conservation`'s replacement. Old-chain replay tests; retired envelope and version
refused; new genesis and vectors pinned; network magic bumped; any migration proved single-use.

**G. Independent review.** A named external cryptographer reviews the *new* statement — not the class row —
including A3 applicability and coin binding; findings recorded; no claim until closed or stated.

**H. Reproduction.** Every claim pinned by a test or experiment with a measured figure from a clean tree; V2
constants covered by `scripts/check_docs_truth.py`.

---

## 6. The strongest remaining worry

The programme plans to prove **spends** and has no construction for the **mint**, while removing the only
public-number check that could catch a mint. Under V2 conservation becomes a claim inside proofs, the coinbase is
created outside every spend proof, and the fee is the one amount the design must either publish (a leak) or hide
(an unprovable block accounting). The same seam is coin binding — the item with a written "does not do this"
beside it in `slot_amounts.py` and no construction anywhere. If the design reaches for `amounts.py`'s
commit-with-uniform-blinding, the seam is *vacuously closed*: every commitment re-opens to every value, so every
range and balance proof is about a number the attacker chose. V2 is more likely to fail here — inflation or
silent theft — than on anonymity, and balance/range tests will not catch it because they are statements about the
attacker's own messages. The reviewer's first question should be: *what binds this committed number to that note,
and who mints the first atom under it?* Without a one-sentence answer with a mechanism, no range-proof work
matters. The second worry is the unowned simulation argument: a sound V2 without ZK still proves nothing about
confidentiality.

---

## 7. What would falsify the programme

1. **A mint.** Any accepted transaction whose committed input value exceeds the value of the notes it opened:
   commitment transplant, vacuous re-opening, field wrap, output rebinding, cross-input mixing, or a coinbase
   commitment that opens to more than emission plus fees.
2. **A class-row deletion without replacement.** An accepted spend whose statement or per-member component was
   influenced by the spend rather than derived from the ledger — D14 exactly.
3. **A wrap or a negative amount.** An accepted transaction sum that reaches `q`, or an accepted output at
   `q−1`/negative.
4. **A supply-cap break.** A mint exceeding `check_supply`, or a treasury or burn figure that cannot be
   recomputed.
5. **A double spend.** Two accepted spends of one note, or a tag not a function of the opened witness.
6. **An extraction failure.** A `c*`-zero-divisor slot where a range or coin-binding relation is vacuous, or
   residual cancellation on the new statement.
7. **A parameter failure.** An estimator re-run below the declared target; a structural attack on the new proved
   matrix; or a C-17-style break on the fully split ring if route 2 is chosen.
8. **A confidentiality break.** A distinguisher between real and simulated transcripts, or a proof transcript
   revealing an amount or index beyond the stated leakage.
9. **An anonymity failure** at the stated adversary model: effective set at ring size collapses under adversarial
   pool share, or decoy selection is value- or timing-correlated by construction.
10. **A divergence.** Python and Rust disagree on one envelope — a consensus split.
11. **A replay.** An old-chain spend accepted on the V2 chain, or a migrated note claimed twice across the fork.
12. **A practical failure.** Desktop verification cost or memory becomes unbounded in the wire-chosen shape.

What would *not* falsify it but narrows it: network-layer deanonymisation, view-key disclosure, exchange data
and voluntary disclosure — scope, and the claim must say so.
