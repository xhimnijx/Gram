# Decision record: D1 (architecture) and D2 (privacy claim)

> **Dated record for the measured figures.** Each decision entry quotes the numbers that were in force when it
> was made, and they are left as written because a decision record that is edited after the fact is not a
> record. Where a hard fork has superseded a figure, the entry that superseded it says so -- in particular
> **D14**, which replaced the value-binding construction and with it the proof and wire sizes. Current values:
> `STATUS.md`.

**Date:** 2026-11-10. These are D1 and D2 of `PLAN.md`, the two decisions that everything
downstream depends on. They are frozen here so that work can be scheduled against them and so that
a later change is a visible revision rather than a silent drift.

---

## D1 — The launch architecture is Candidate B

**Decision.** The launch path is **Candidate B**: the SMILE lattice ring signature over a spent-tag
ledger, as implemented in `radix_core/candidate_b/lattice/` (Python, the specification) and
`proof_rust/` (Rust, the second implementation), wrapped in `radix_testnet`.

**What that means concretely.**

- `radix_core/candidate_b/` is the cryptography the chain uses.
- `proof_rust/` is part of the release build. Cross-language agreement is a project invariant:
  each implementation verifies the other's proofs, and a change that breaks that is a defect.
- `radix_core/` Candidate A (the Pedersen/ML-KEM/Merkle reference core) is **not** on the launch
  path. It stays as an archive with its tests, because its primitives are still the reference for
  value commitments, but nothing in the running node imports it. Formal removal is Z-1.
- `launch.py` describes a Plonky3/STARK design that does not exist here. It must either describe
  Candidate B or be removed; a "mainnet switch" that gates a different system is worse than none,
  because it looks like a safety mechanism and is not one. Formal fix is Z-8.
  **Amended 2026-12-03 (PLAN Z-8, now done).** `launch.py` describes Candidate B: one SMILE
  proof profile (1,024 keys, tagged, 23,040 B per input), the shipped node's consensus
  constants, ML-KEM-768 only where the tree really uses it (the hybrid p2p handshake and the
  stealth viewing key), and an explicit statement that the gate is **not wired into the
  node** — the running node does not import it, so opening the gate changes no node's
  behaviour. The Plonky3/STARK profile, the FRI knobs and the classical-LSAG prototype
  profile are deleted. What remains open is the wiring: making the node refuse mainnet
  unless `open_launch_gate` returns is a separate, outstanding change.

**Consequences.**

- The modulus is `q = 4,294,966,337` at `ord_256(q) = 4`, which makes each CRT slot a field. That
  choice is what gives the `q^-4` challenge-difference bound and makes slot-constant binaryness
  sound; it is also what makes a coordinatewise Hadamard product inexpressible in the α-slots. The
  range layer inherits both consequences.
- Proof size is ~22–32 KB and verification ~110 ms in Rust. Those are the numbers the device-fit
  items (F-1, F-2) are measured against.
- `radix_core/wallet_keystore.py` stays; the testnet must use it (W-3).

---

## D2 — The claim: one sentence, two phases

**The normative sentence.** Amended 2026-12-02 by D9: the "will become confidential" half is withdrawn,
because C-1 proved it unreachable in this proof system rather than merely unfinished.

> Gram provides **signature-level sender anonymity within a ring of 1,024 keys** using a post-quantum SMILE ring
> signature, and **binds every spend's declared value to a real note** so a spend cannot claim value it
> does not hold. **Transaction amounts are public in this revision.** Confidential amounts are **not
> reachable in this proof system** (D9, `docs/C-1-VALUE-BINDING.md`); reaching them would require a
> different modulus and a Z_q-linear relation proof, at 3-8x the wire budget. The node reports
> `confidential: false`, and a client must not assume confidential amounts.

**Why this is now a single claim rather than two phases.** Until 2026-12-02 the sentence had a second
phase, "amounts will become confidential when C-1 closes", on the theory that the coefficient-domain bridge
was open research. It was not open: C-1 proved that this proof system's relations decompose into independent
per-slot equations, and both halves of the amount statement are not per-slot constraints. The bridge is
UNREACHABLE here at any cost worth paying, not merely unbuilt. Continuing to promise the phase would be
promising something the mathematics does not allow.

The machine-readable `confidential: false` report stays, because a client must still be able to branch on
it rather than on a document version -- and because if a future design (D9's rejected branch) ever changes
it, the field is where the change shows up.

**What is claimed now, exactly.**

- An observer cannot tell *which* of 1,024 ring members signed a spend **from the signature**, beyond the anonymity the
  ring size and the decoy distribution give.
- An observer **can** see every input value, every output value, and the fee.
- The ring is built from the note pool by the chain, not by the sender, so a sender cannot choose a
  ring of their own keys.

**What is not claimed now, and must not be implied.**

- Amount confidentiality.
- Unlinkability across spends of the *same* key. A tag is derived from the secret, so a key is
  spendable once; one-time addressing (C-8) is what removes that.
- Sender anonymity against an adversary who can spend the ring members' keys.
- Anything about an audited scheme. No audit has been performed (C-3).

**Consequences.**

- The RPC returns the mode (§ below). The docs and the RPC must agree; a mismatch is a defect.
- C-1 stays on the critical path as the **target**, but its absence does not block the interim
  claim, so the plan can proceed while it is open.
- User-facing material must say "amounts are public" in the same place it says "post-quantum ring
  signatures", because the second is true and the first is what a user would be hurt by.

---

## Reflection in the code

| Where | What it must say |
|---|---|
| `GET /api/status` | `"privacy": {"mode": "public-amounts", "ring": 1024, "confidential": false}` |
| `docs/PAPER.md` §8 | amounts are not hidden; the range constraint is in the wrong subspace (already recorded) |
| `README.md` "What this is not" | amounts are visible; ring anonymity is the property that exists |
| The proof statement | the SMILE relation proves ring membership and, once bound, balance over **public** values |

The status field is the normative one: a client that reads `confidential: false` must not present
amounts as private, whatever a document says.


---


> **Correction, 2026-12-03 (P0-1b review).** The ring size is 1,024; the **effective anonymity set was never 1,024.** A verifier derives, from public data, which ring members the anchor ledger records at the declared value, and only those can be opened. For an amount one key holds, the effective set is **1** and the signature names the spender. This is a consequence of public amounts (D9), not of the value-binding construction: the retired shift leaked the same way. Quantified in [`ANONYMITY.md`](ANONYMITY.md). The owner's requirement stands as written, but the honest description of what ships is 'signature-level 1-in-1,024, effective 1-in-holders'.

## D3 — Consensus is PoW as designed, with the security budget stated

> **Amended by D13 (2026-12-02).** The difficulty rule's input is now sanitised monotonically and
> clamped per solve, and the block protocol version is 2. The PoW choice, the window, the slow
> start and the fork-choice rule are unchanged; see D13 for what the fix invalidates.

**Decision.** Proof of work as implemented: LWMA-90 difficulty with 2× clamps, a slow start over
the first 4,000 blocks, median-time-past for timestamps, and fork choice by cumulative work
(`Σ 2^256 / target`, fixed to stop it being the block count).

**Rejected.** PoS/BFT. It removes the 51% economics and adds a validator set, finality and slashing
— a rewrite of `chain.py`, and roughly neutral in effort unless the expertise already exists. It
was not chosen, so the security budget below is a miner-cost model rather than a stake model.

### The security-budget model

An attacker needs more than half the hash rate for long enough to build a competing branch deeper
than the honest one. The cost has three parts:

```
cost  =  (hash_rate_share × network_hash_rate × hardware_cost_per_hash)     capital
       + (the same hash rate × power_per_hash × hours × price_per_kWh)      energy
       + (the value at risk × probability of detection and reversal)        consequence
```

The model is only as good as `network_hash_rate`, and at launch that number is **unknown and
small**. So the honest statement is not a number, it is a bound:

| assumed network hash rate | share needed | capital to rent it (indicative) | verdict |
|---|---|---|---|
| 10 kH/s | 5 kH/s | trivial — a laptop | **no security** |
| 1 MH/s | 0.5 MH/s | one GPU for an afternoon | **no security** |
| 1 GH/s | 0.5 GH/s | a modest farm | weak |
| 1 TH/s | 0.5 TH/s | serious capital | defensible |

**Consequence, stated plainly:** with the emission schedule as written (2,000 atoms decaying to a
tail of 60), the security budget in *value* is zero, because the chain carries no value. PoW is the
right choice precisely because it makes that visible: an attacker's incentive is bounded by what
they can steal, and until the chain holds value there is nothing to steal. What PoW does **not**
give at this size is resistance to a bored attacker with a laptop, and no amount of parameter
tuning fixes that — only value, and therefore a real hash rate, does.

**What this obliges.** E-2 must publish this model with real numbers before launch, and the launch
gate must state the assumed hash rate it is defending against. A chain that launches below its
stated assumption is launching with the security budget unverified.

---

## D4 — Unit, decimals, and the supply cap

**Decision.** One unit is **100 atoms**; two decimal places. The supply cap is **570,100,000 atoms
= 5,701,000 units**.

**Why that cap.** C1's ninth-pass verdict made it load-bearing: the trace-paired balance argument is
a congruence modulo `q`, so it yields integer balance only if every total stays below `q/2`. With
`q = 4,294,966,337`, that is 2,147,483,168 atoms. The minted schedule reaches **570,100,000 = the cap** — a factor
of 3.77 below the bound, so the cap is a property the emission schedule already had rather than one it
had to be given. (The earlier 570,093,820 in this entry was the D16 residue; corrected 2026-12-04.)

The constants live in exactly one place, `radix_testnet/units.py`, and the chain enforces the cap in
`check_supply`.

---

## D5 — The wallet model is one-time addressing

**Decision.** Every payment goes to a **one-time address**. A meta-address publishes a spend key and
its tag image (`T_K = A'·k`); the sender derives a short shift from a shared secret and computes
`P = A·(k + δ)` and `T = T_K + A'·δ`; the recipient derives `p = k + δ` and spends it.

**Why.** Today the tag is a function of the secret, so an account is spendable exactly once and
change has to cycle through four accounts. That is not a wallet limitation that can be papered over
— it is the same key being reused, and it makes a wallet hold four notes rather than four thousand.

**What it costs.** The derivation is implemented and tested (`stealth.py`), but nothing wires it: a
wallet must receive to a meta-address, scan for outputs it can derive, and spend them (C-8, W-1,
W-2). The scan is the hard part, not the derivation.

**Rejected.** An account model with the tag derived per note. Simpler to reason about, but it
changes the tag construction and therefore C-12 and the withdrawn-tag path, and it gives up
unlinkability that one-time addressing provides for free.

---

## D6 — The launch bar

**Not decided here.** D6 requires the go/no-go gate in `PLAN.md` §G to be signed by **named
owners**, and naming people is not something this record can do. It stays open until the owner
assigns names to the eight gate items.


## D7 — The transaction size budget is set by the construction, not by Monero

**Decided 2026-12-02, by the owner.**

`docs/PROOF-BUDGET.md` measured the proof against a budget derived from this chain's own parameters
and cross-checked against Monero: 8.3 KB per transaction. The measured cost is 23,040 B for the
tagged proof and 112,166 B on the wire for a 2-in/2-out spend. Commitments and responses are **92% of
a proof** and do not shrink under any parameter change that preserves the security claim; the full
stack of size levers lands at ~16–18 KB per input, and SMILE's own paper floor is 24–30 KB for a full
transaction.

**Decision: keep the construction and state a budget it can actually meet**, rather than weaken the
privacy or the security claim to chase a number borrowed from a different scheme.

| | value |
|---|---|
| wire size per 2-in/2-out spend | **≤ 120 KB** (≤ 60 KB binary when the wire is moved off hex-in-JSON) |
| verification, phone-class | **≤ 200 ms per input** |
| throughput | **0.07–0.15 tx/s** (6,000–13,000 tx/day) |

This is a real cost and it is not hidden: at these numbers this chain is **not** a point-of-sale
currency and will not feel like Monero. It is a settlement layer for a network that values proofs
over throughput. Writing that down is more useful than a budget the scheme cannot reach.

**What is NOT accepted as a consequence:** the 8.3 KB figure is withdrawn as a target, not reframed as
met. Any future claim that this chain is "Monero-class" in size must be false or must come with a new
construction.

**Follow-on work:** the free verification fix (slot-domain set matrix, measured 3.63x, zero security
cost) and a binary wire format (−52%) are both scheduled. Neither changes the proof or its guarantees.

> **Update 2026-12-03: the verification fix has landed in Rust.** `proof_rust/src/proof.rs`
> builds `P` in the slot domain; on a captured real spend it measures **2.88x** on the stage,
> **1.54x** on the prover and **2.02x** on in-process verification, with **identical proof
> bytes** (`docs/PROOF-BUDGET.md` §3.1, `experiments/f1-results/set-matrix-slot-*.json`).
> The binary wire format is unaffected and still outstanding.

> **Amended by D11 (PLAN F-2, 2026-12-02).** S-4's full-hash ring references pushed the version 4
> envelope to 245,787 B, so the ≤ 120 KB row was exceeded and the ≤ 60 KB binary row was not
> reachable. A compact envelope (version 5) now measures 109,022 B; the binary column is renegotiated.
> See D11 for the measured numbers, the reference-truncation argument and the verification-row status.


## D8 — The monetary policy is ratified as implemented

**Decided 2026-12-02, by the owner.** E-1 asked for a decision; the decision is that the numbers already in
`units.py` and `chain.py` are the final ones, rather than a redesign.

| | |
|---|---|
| supply cap | **570,100,000 atoms** (5,701,000 units at 100 atoms/unit) -- the *emission schedule's total* |
| block reward | **2,000 atoms** (20 units) per block at height 0, **decaying linearly to 60 atoms** (0.6 unit) by block 525,600 |
| split | **90% miner / 10% treasury** of the emission; fees go entirely to the miner |
| block interval | 120 seconds |
| tail | **60 atoms per block from block 525,600 until block 1,000,104, then zero** |

*Corrected 2026-12-03.* The table above previously stated the cap in units and gave the atom figure as
57,010,000,000, the reward as a flat 1.0 unit, and the tail as **perpetual**. All three were wrong, and the
"perpetual tail" bullet below was reasoning from them. The values are now the ones the code enforces:
`emission(height)` decays linearly from `INITIAL_REWARD_ATOMS = 2000` to `TAIL_REWARD_ATOMS = 60` over
`DECAY_BLOCKS = 525,600`, holds 60 until `TAIL_END_BLOCKS = 1,000,104`, then returns **0**, and
`sum(emission(1 .. TAIL_END_BLOCKS - 1)) == 570,100,000` exactly. The decision -- *the implemented numbers are the
final ones* -- is unchanged; only its description is now true.

Consequences that are now settled rather than open:

- **The emission ENDS, and that has consequences that must be stated.** After block 1,000,104 there is no
  block reward at all; the security budget is then fees only. At 120 s/block the schedule completes in about
  **3.8 years**. That is a real design position (a fixed-supply chain rather than an inflationary one) and it
  is the one the code takes -- but it means any statement that miners are paid "forever" is false, and the
  long-run fee market is load-bearing rather than optional. This is recorded as a consequence of the ratified
  policy, not as an open question: the owner's decision was to keep the implemented numbers.
- **570,100,000 atoms is a hard ceiling on EMISSION**, which -- with no other issuance path -- keeps total supply
  at or below it. Unlike the earlier text, there is no tail that grows supply afterwards.
- **The treasury accrues 10% of emission until the schedule ends**, booked as a burn per D10 with a live figure
  in `/api/status`, so E-4's allocation question is about a closing stream rather than a perpetual one.

This does not change code. It changes what the code is allowed to claim, and it unblocks E-2 (security
budget, which needs a revenue curve) and the supply statements in `docs/PAPER.md`.

## D9 — Transaction amounts stay public; C-1 is resolved rather than delivered

**Decided 2026-12-02, by the owner.**

C-1 asked for confidential amounts. The research it commissioned produced a **theorem** rather than an
implementation: this proof system's verification relations are `R_q` polynomial identities, `R_q` decomposes
into 32 independent `F_{q^4}` slots, and therefore every relation it can prove is a *product* of per-slot
constraint sets. Both halves of an amount statement -- coefficient-wise base-4 digit membership, and integer
balance -- are not product sets. The missing primitive is a proof of arbitrary `Z_q`-linear relations over
committed coordinates, which requires a fully-splitting modulus and forfeits the `q^-4` extraction bound the
current ring was chosen for. That is a redesign, not a patch: new modulus, new soundness analysis, estimator
and C-17 re-runs, both implementations, at 3-8x the current wire budget.

**The decision: amounts stay public.** The reasoning, in order of weight:

1. **The economics are already sound.** P0-1 binds every declared value to a real note, so a spend cannot
   claim value it does not hold. Inflation is closed. What public amounts cost is *privacy*, not *correctness*.
2. **Recipient unlinkability is the property this chain actually delivers**, and it is independent of amounts:
   one-time addresses plus view keys mean an observer cannot link a payment to a recipient. That is the part of
   Monero's model that is both achieved and quantum-safe here.
3. **A partial confidentiality layer would be worse than none.** The prototype that IS sound costs 213 KB per
   2-in-2-out -- 25.7x the budget -- and the paper's own confidential transaction is already 8x over. Shipping
   something slower and unproven to claim a word ("confidential") would trade a real property for a label.

**What this closes.** C-1, as RESOLVED: the question it asked has an answer, that answer is "not in this
protocol", and the answer is proved and priced rather than asserted. `docs/C-1-VALUE-BINDING.md` carries the
theorem, the verified premises, the sound prototype and its cost.

**What this does not do.** It does not remove amounts-confidentiality from the long-term goal, and it does not
pretend the chain is private in the way Monero is. The public description must say **public amounts** plainly
(D2, amended above). The claim this project can make without qualification: *quantum-safe ring signature,
unlinkable recipients, and value that cannot be forged.*

**If revisited**, the branch is not "try harder": it is a new modulus with a `Z_q`-linear relation proof and
Galois automorphisms to recover extraction, re-running the estimator and C-17, and accepting a 3-8x larger
transaction. That is a different project with a different budget, and it should be started as one.


> **Correction 2026-12-04 (adversarial audit of C-1).** Two things in this decision were wrong as recorded.
> (1) Premise 1 -- "P0-1 binds every declared value" -- was false the next day: P0-1 was broken by
> `docs/VALUE-BINDING-REVIEW.md` and fixed as P0-1b (D14). The decision's other two reasons stand, so the decision
> does not change, but the premise is annotated here rather than left to be discovered.
> (2) The cost basis used the **8.3 KB** target that D7 had already **withdrawn** hours before (its operative row is
> **120 KB**): against that row the slot-0 prototype is **1.78x**, and the paper's own confidential transaction
> (~66 KB wire) is **inside** the budget -- so "25.7x" and "already 8x over" are arithmetic against a dead target.
> What survives is a scope-and-cost claim: the paper's coefficient-domain encoding is inexpressible in this relation
> class, the in-system prototype is conditional and over budget, and the balance half is a public check outside the
> proof. C-1 itself is reopened until the owner restates its done-when (see `PLAN.md` C-1).

## D10 — The treasury is a burn, exposed as a live figure

**Decided 2026-12-02, by the owner.**

The treasury has accrued 10% of every block's emission since the chain existed, and **no rule has ever been able
to spend it**. It is not a note, has no key, and appears only in the conservation identity and in
`supply.minted`. Nobody asked about it until W-7 asked who controls it, and the answer is nobody, because it is
not money anyone can hold.

**The decision: keep the accrual, keep the figure, and stop calling it a fund.** It is reported in
`/api/status` as a `burned` object with `spendable: false` and wording that says plainly what it is
(`docs/TREASURY.md`).

The reasoning:

1. **It changes no consensus rule.** The accrual, the 90/10 split and the conservation identity are untouched;
   only the reporting and the description change. That means no new vectors, no format bump, and nothing for a
   node to disagree about.
2. **A live figure is worth having.** The quantity is real and auditable and grows forever. An operator should
   be able to watch it, and a reader should be able to verify the accounting with it.
3. **Threshold control was rejected.** W-7 proper would create a pot with an owner: real cryptographic work,
   plus a governance question about who holds the keys, plus a target on whoever does. That is a new system
   with a new threat model, not a completion of this one.
4. **The label was the actual problem.** "Treasury" implies a spender. The money was already burned; only the
   word was wrong, and the word would have misled every reader of the supply figures.

**What this leaves open, deliberately.** E-1's "every parameter is consensus-enforced" clause cannot be
satisfied while a fund exists that nothing can spend — so it stays open, recorded as a decision rather than an
omission. If the treasury ever becomes spendable that is a new decision with a new owner, not an increment of
this one.

## D11 — D7's wire budget, re-stated for the envelope the chain actually writes (PLAN F-2)

**Proposed 2026-12-02 by the F-2 work; the numbers are measured, the signature is still the owner's.**
D7 says a budget must be one the construction can meet. S-4's change to ring references made D7's
own numbers wrong: the version 4 envelope measured **245,787 B** for a real 2-in/2-out spend —
**2.05x** the ≤ 120 KB row, with 131,072 of those bytes ring references. F-2's compact envelope
(version 5, `docs/WIRE-V5.md`) measures **109,022 B** on the same spend. That is inside D7's ceiling,
but D7's **≤ 60 KB binary column is not reachable** at this proof size, and the verification row is
not met at HEAD either. So this is a second renegotiation, and it is written down as one rather than
folded into the first.

**Measured, on a real spend (`experiments/f2_wire_size.py`, Rust proofs, fixed seeds):**

| quantity | version 5, stealth outputs | version 5, plain outputs |
|---|---:|---:|
| 2-in/2-out wire (canonical JSON) | **109,022 B** | 106,054 B |
| 2-in/2-out binary envelope (12-byte refs) | **77,049 B** | 74,839 B |
| 2-in/2-out, version 4 (retired) | 245,787 B | 241,367 B |
| 1-in/2-out wire | 58,832 B | — |
| 2-in spends per 1 MB block / throughput | 9 / **0.075 tx/s** | 9 / 0.075 tx/s |

**The amended budget, and the number that is defensible:**

| | amended value | measured | verdict |
|---|---|---|---|
| wire size per 2-in/2-out spend | **≤ 120,000 B** (D7's own row, unchanged) | 109,022 B | MET (9.1% headroom) |
| binary envelope, same fields | **≤ 80,000 B** (replaces D7's 60 KB column) | 77,049 B | MET (3.7% headroom) |
| verification, phone-class | **≤ 400 ms per input until the slot-domain lever is in Rust, then ≤ 200 ms** | 118.7 ms desktop ⇒ 237-356 ms phone | MET at the interim number; the lever landed 2026-12-03 (2.88x stage, 75.4 ms process desktop measured, 132-198 ms phone projected) — returning the row to ≤ 200 ms is the D11 trigger, owner's call |
| throughput | 0.07-0.15 tx/s | 0.075 tx/s | MET |

**Why 60 KB is withdrawn rather than chased.** The binary envelope at 12-byte references is
77,049 B. The fields that are not ring references total 52,473 B (two 22,528-byte proofs are
45,056 of it), so a 60,000 B envelope would leave ≤ 7,527 bytes for 2,048 references — a 30-bit
identifier. Its birthday probability over a 10^6-key pool is ~1, so it would be a certainty, not a
risk. The only route to 60 KB is a smaller proof (commitment compression plus entropy coding,
`docs/COMPRESSION.md`): a proof-format change, both implementations, new soundness review — a
different work item, not an encoding choice.

**Why the reference is 12 bytes.** It is the one field this decision had to *choose*, and the choice
is security-relevant: 64-bit references would fit the wire budget and save 12 KB, but at the pool
size this chain's own throughput target reaches in a decade (49.9M keys) their birthday probability
is **6.8e-5** — a key that can never receive its funds, about once in 15,000 chain-decades at full
load. 96 bits make it **6.3e-14** and a directed preimage search 2^96 for 12 KB. Full arithmetic in
`docs/WIRE-V5.md` §3. A collision is refused by name, never resolved arbitrarily.

**The verification row is part of this renegotiation, not an afterthought.** The shipped Rust
verifier measures **118.7 ms per input on this desktop** (`docs/BATCH-VERIFICATION.md`), which is
**237-356 ms** at the documented 2-3x phone penalty. The scheduled slot-domain set-matrix lever has
no security cost and is measured at 3.63x in the Python reference, but it is **not in the Rust
verifier yet**. The proposal is therefore phased, not permanent:

* **now:** the phone-class row is **≤ 400 ms per input** until the lever lands. That is the measured
  desktop number times the upper (3x) phone penalty, rounded up; it is a real device-class number,
  not a projection pulled from nowhere.
* **when the slot-domain lever is implemented in `proof_rust` and re-measured:** the row returns to
  D7's original **≤ 200 ms per input** (the lever lands at ~100-180 ms phone by the documented
  estimate). This is the trigger, in writing, so the interim number cannot quietly become permanent.

> **Update 2026-12-03: the trigger condition is satisfied, the owner's confirmation is not.**
> The lever is implemented and re-measured: the set-matrix stage is **2.88x** faster, the
> shipped verification measures **75.4 ms per input through `verify_request.exe`** (in-process
> **58.4 ms**, down from 117.9), and re-pricing D7's own 130.9 ms figure gives **~65.9 ms
> desktop** (`docs/PROOF-BUDGET.md` §3.1). At the documented **2-3x** phone penalty that is
> **132-198 ms per input**, i.e. inside the ≤ 200 ms row at the central 2x and ~1% outside at
> 3x. No phone was measured, so this note records the trigger and the numbers rather than
> declaring the row met; returning the row to ≤ 200 ms is the owner's decision under this D11
> trigger.

F-2's size work does not change this number in either direction; it is included here because D7's
done-when covers the whole budget, and renegotiating only the rows that happened to pass would be
the kind of budget-keeping D7 exists to prevent.

**What is not accepted as a consequence:** no claim that the chain is "Monero-class" in size; no
claim that the 60 KB column is met, or will be met by an encoding change; and no claim that the
verification target is met until the slot-domain lever is in the Rust verifier and re-measured.
*(The lever is now in and re-measured — see the 2026-12-03 update above — so that last condition
now rests on the owner's confirmation and, for a genuine "met", a phone measurement.)*

**What this obliges.** PLAN F-2 can be closed as *size budget met (120 KB column) and binary/phone
columns formally renegotiated*, but the verification renegotiation needs the owner's signature in
this section, exactly as D7 did. The invalidation that came with the change is recorded in
`docs/CONSENSUS-SPEC.md` §15 note U: envelope version 5, every v4 transaction and `chain.json`
invalid, state schema moved to 7 by this change (8 at this HEAD, after S-5's storage modes). The
signed message, the proof format and every proof byte are unchanged.

## D12 — A note is spendable forever; pruning is limited to block bodies (PLAN S-5)

**Decided 2026-12-02 by the S-5 work, as the implementation constraint it had to satisfy: no rule may
make an idle note unspendable, and no node's local storage may change what it accepts. Owner
signature is still needed for the "forever" half to be a promise rather than an implementation
fact.**

S-3 measured storage and stopped at a protocol question: `chain.json` grows 187 KB/block as written
(45.8 GiB/year) and 145 KB compact, and nothing in the ledger is prunable because spent tags are
needed forever (double-spend safety), outputs cannot be linked to spends (the tag is linkable but not
tied to the key) and the ring pool is the set a ring MAY name. The candidates were a **ring window**
(rings draw only from the last `N` outputs) and **note expiry** (notes unspendable after a height).
Both were considered and **both are rejected**:

1. **A ring window is note expiry.** If a ring may only name keys created in the last `W` blocks,
   then a note older than `W` cannot be spent at all — the currency becomes a set of expiring
   vouchers. `W` large enough to be defensible (years) bounds almost nothing; small enough to bound
   storage materially (≤ 1 year) destroys the funds of anyone who forgets a wallet for a season.
   For a payment chain, silently deleting money is a worse failure than growing at 12.7 GiB/year.
2. **Note expiry alone prunes nothing.** Old keys remain referenceable as decoys, the state root
   commits every output, and the value binding derives every ring member's value class from the
   ledger. It only helps combined with the ring window, and then adds nothing.
3. **Both are hard forks with no measured payoff.** New state-root formula, new block hashes, new
   genesis identity, every wallet and proof invalid, every vector regenerated. The measured binding
   limits on a full node are not disk capacity: a new node cannot sync a chain older than 1.67 days
   (transport), 32 GB of RAM stops at 79 days, and the whole-file rewrite crosses the block interval
   at 97 days (`docs/HARDWARE.md` §7.2). A funds-expiry rule moves none of them.
4. **Nothing prunable may depend on local state.** The referenceable set is currently total and a
   function of consensus alone, which is why every node agrees on it. A pruning policy that a node
   could choose locally is a consensus split by construction; a policy that changes the set must
   change it for everyone, i.e. be a consensus rule.

**The decision: prune block bodies only.** A node may run **archival** (every body) or **pruned**
(every header — including the transaction root, so every historical block hash is exactly
reproduced — plus the complete ledger, with bodies below a retention horizon replaced by header
records). The ledger is never pruned by any node in either mode. `docs/S-5-PRUNING.md` records the
argument, the modes, the measured profiles and the evidence that both modes validate identically
(`tests/test_s5_pruning.py`; a 10-candidate adversarial battery gives the same verdict, character for
character, on both).

**Measured consequence** (one 1-in/2-out transaction per block, real coinbase): the state file grows
**117,208 B/block archival, 51,982 B/block pruned as written** — 28.7 GiB/year versus **12.7
GiB/year**, and the whole file at 60 blocks is **44.4 % smaller**. The removed term is exactly the
block bodies; the retained 12.7 GiB/year is the ledger, which no policy in this decision can bound.

**What this obliges.** S-5's pruned mode must never diverge from archival mode in acceptance; a
pruned node must refuse to serve or replay a body it dropped rather than substitute an empty one
(`getchain`/`rebuild` do, by name). Serving history from a pruned node is PLAN N-10's
headers-first/checkpoint sync, not a licence to relax a rule.

**What is not claimed.** No storage bound from this decision: bodies are bounded, the ledger is not.
No pruning of outputs, spent tags or ring-pool keys, now or by a later "compatible" change. No claim
that note expiry is technically impossible — only that it is a different currency with a different
promise, and that nobody has signed up for expiring money here. The state schema moved to 8
(`docs/CONSENSUS-SPEC.md` §15 note V, §16); **no consensus rule, transaction, block hash, proof,
state root or genesis block changed**, and the consensus vectors are unchanged.

## D13 — The difficulty rule's timestamp input is sanitised and clamped; the block protocol version is 2

**Decided 2026-12-02, as the security fix for finding D1 of the independent review
(`docs/LWMA-REVIEW.md`). The implementation is complete and measured; the owner's signature is still
required for it to be a ratified protocol commitment, exactly as D7/D11/D12 distinguish a proposal
from a signed decision.**

An independent review measured that the difficulty rule could be collapsed with timestamps that
break no rule: every sixth block at `real_now + FUTURE_DRIFT`, the other five at
`median_time_past + 1`. Both timestamp rules pass, yet the target went from genesis to
`MAX_TARGET` in **14 blocks**; a solo miner reached the 20,000-block simulation cap in 10 hours, and
a 10 % miner in a mixed chain held the target at `MAX_TARGET` (16,207x mean target, roughly 112x the
honest block rate over two hours). The root cause is precise: the rule weighted **raw** timestamp
differences and floored a negative interval at 1 s *after* the subtraction, so each recurring legal
forward jump was charged in full, every time. The published LWMA-1 resists the same sequence
(max 1.12x) because it (a) sanitises timestamps monotonically before weighting and (b) clamps each
solve time to `6T`.

**The decision: implement exactly those two guards in `Chain.next_target`, and retire protocol
version 1.** The rule is now (§11 of `docs/CONSENSUS-SPEC.md`):

1. **monotone sanitisation.** Each timestamp in the 90-block window is replaced, left to right, by
   `max(t_i, previous_sanitised + 1)`, starting from the oldest timestamp in the window; the solve
   time is taken from the sanitised sequence, never from adjacent raw timestamps;
2. **per-solve clamp.** Each solve time is bounded to `[1, SOLVE_CLAMP * TARGET_INTERVAL]` with
   `SOLVE_CLAMP = 6`, i.e. `[1, 720]` seconds -- the published-LWMA-1 value. The floor is implied by
   (1) and is stated for implementers.

**Why both, and why N = 6.** They stop different halves of the attack and either one alone fails on
a sequence the review's family includes. Measured (`experiments/lwma_dynamics.py`,
`guard_attribution`, and `tests/test_testnet_difficulty_review.py`):
sanitisation-only still reaches `MAX_TARGET` on the review's 1-in-6 sequence, because the single
unclamped ~7200 s borrow carries weight 90 and doubles the target on every block until it leaves the
window; clamp-only survives 1-in-6 but collapses under alternating forward/backward timestamps,
because every other block becomes a fresh ~7200 s borrow under the clamp. With both, neither
strategy reaches `MAX_TARGET` (peak ~1.61x and ~2.06x genesis respectively over the measured window),
the attacker's block rate falls *below* honest (the clamped borrow makes the average look too fast,
so the target hardens), and a 10 % mixed attacker leaves the target near equilibrium instead of at
16,207x. `N = 6` is chosen because it is the published, measured-against value: it bounds one lie to
1.110x (measured, and pinned in `difficulty_guards`) while changing nothing at all on a chain whose
blocks are at most 12 minutes apart. A smaller N would bound a lie tighter but would also change
ordinary slow-block dynamics (a hashrate halving is 240 s blocks; a 2x change is 60 s), and D13 is a
security fix, not a dynamics redesign.

**What is deliberately NOT changed.**

* **The base stays the tip target.** The same review's finding **D2** is real and still open: with a
  constant hash rate, exponential mining noise, the tip-base rule shows a ~105x spread in the
  measured tail (595x before the fix; the guards happen to trim the tail, they do not fix the
  rule), and it never settles after a 2x hashrate change. Changing the base to a window mean is a
  candidate fix -- the mean-base arm in `experiments/lwma_dynamics.py` measures 1.34x spread and
  settles in ~250 blocks -- but it is a **bigger behavioural change than a security fix**: it moves
  the target on every block of every history, on honest chains included, and needs its own
  launch-parameter decision and its own re-baselining of the slow-start interaction. The security fix
  is measurable as a no-op where it cannot bind (`tests/test_testnet_difficulty_review.py` shows
  bit-identical traces for monotone histories with solves at most 720 s), which is exactly the
  property a consensus fix of this kind should have. **There is no launched chain, so sequencing the
  two costs nothing: D2 can be decided before launch as its own change.** Combining them would double
  the surface of a consensus-critical change and make the security evidence harder to attribute.
* **No `timestamp > parent.timestamp` block rule.** The review suggested one of the two mechanisms;
  D13 chooses the DAA input guard, because the defect is that the difficulty rule read raw
  out-of-order differences, and a block rule would additionally reject blocks the timestamp rules in
  §10 accept and couple validity to propagation of a legal future-dated block. The DAA now behaves
  correctly for every timestamp sequence the block rules admit. This is stated normatively in §10 so
  a third party does not add the rule by guess.
* **The slow start, the 2x per-block bound, the absolute clamps and the integer-exact arithmetic are
  unchanged.** The review's D3 (slow-start ceiling with no escape) remains a documented launch
  assumption, not a code change.

**What this invalidates, exactly.**

* **Block protocol version 1 is retired and refused by name** (`RETIRED_PROTOCOL_VERSIONS`); the
  accepted range is `[2, 2]`. A version-1 block is not old-but-readable: its rules no longer exist.
* **Every block hash changes on every chain, genesis included.** The protocol version is the first
  field of the block header, and genesis is built with `version = PROTOCOL_VERSION`, so block zero,
  the genesis hash and the network identity all change even for a chain the difficulty change would
  not have touched.
* **The target additionally changes on any chain whose difficulty window contained an out-of-order
  timestamp step or a solve time longer than 720 s.** On a chain whose timestamps are monotone and
  whose block times are all at most 12 minutes, the target sequence is bit-identical to the pre-D13
  rule; its block hashes still change because of the version field. That is the exact meaning of
  "block hashes change for any chain whose difficulty would have differed": every chain's hashes
  change, and the *difficulty values* change only on the histories the guards can see.
* **Persisted state**: `STATE_VERSION` is **10**. A v9 `chain.json` or database is refused at load,
  by name, with the reason (`radix_testnet/store.py` `_migrate_v9_to_v10` and `_validate_schema`).
  There is no migration; re-hashing from genesis is a new chain identity. An empty (chainless) state
  fixture still migrates, which keeps the migration registry testable.
* **The consensus vectors are regenerated** (`docs/vectors/consensus-v1.json`): `protocol_version`
  is 2, genesis/header/hash vectors change, and a new `difficulty_guards` section pins the two guards,
  the single-lie bound and the review's attack sequence. **`docs/CONSENSUS-SPEC.md` §3, §5, §10, §11,
  §12 and §15 note W are normative for this change**, and `docs/CONSENSUS.md` §3.2/§3.4 is updated to
  match.
* **The reference is updated to the fixed rule** (`experiments/lwma_reference.py`), so the
  differential harness means the same thing it did before: 9,201 adversarial histories, atom for
  atom, zero disagreements (`experiments/lwma_differential.py`). The pre-D13 rule is kept in the
  reference as `spec_next_target_pre_d13`, explicitly labelled as not a rule any node runs, so the
  before/after evidence is reproducible rather than a claim.

**What this obliges.** Any later change to `SOLVE_CLAMP`, to the sanitisation step, or to
`PROTOCOL_VERSION` is a consensus change with the same procedure: vectors regenerated, the
differential reference and the `lwma_dynamics.py` pre-fix arm updated, the store schema bumped, and a
decision recorded. The two guards must not be separated "for simplicity": the measurement above is
that either one alone reopens an attack.

## D14 — The value binding (P0-1) was broken; fixed the same day by P0-1b; the claim was withdrawn until it was

**Recorded 2026-12-03, on an independent review reproduced by the author.**

An independent review (`docs/VALUE-BINDING-REVIEW.md`) demonstrated, and I reproduced
(`tests/test_known_broken_value_binding.py`), that **P0-1's construction does not bind value**. The claim that a
spend must be backed by a note of exactly the value it declares is **false as shipped**, and every document that said
otherwise has been corrected.

### The defect, in one paragraph

The construction adjusts each ring member by the declared value: `K_j = P_j - g*V` unless the ledger records that
`P_j` holds `V`. Its argument assumes the cheater must open `P_j` and therefore must produce a short `x` with
`A*x = -g*V` and `A'*x = 0`. **But the cheater never opens `P_j`.** They pick a short `s`, compute `K = A*s`, and
**plant** `P = K + g*V` in the ring pool by paying it any other amount — a 0-atom output is enough, and any key can
be paid. The verifier then derives `K_j = P - g*V = A*s` for that member, which is exactly the key the attacker can
open. No preimage is inverted, no short vector is found, and the inhomogeneous M-SIS assumption is never touched: the
attacker **constructs** the statement instead of breaking it.

### Reproduced

    created_atoms before: 4001
    created_atoms after : 1000004000     delta: 999,999,999 from a note of ONE atom
    total_supply(): {..., "consistent": true}

Accepted by the real Python verifier and by `Chain.submit` then `Chain.mine`. The accounting identity balances
exactly, because it is exact arithmetic over *declared* numbers — which is the defect P0-1 was built to close, now
reintroduced through the input side.

### What the existing evidence actually proved

Every regression that was cited for P0-1 forges against the spender's **own** key: a real key `A*p` whose note holds
a different value, declared at `V`. Then the adjusted member is `A*p - g*V`, for which the honest prover has no
witness, so the prover refuses and the verifier rejects. That is a real property and it still holds. **It is not
value binding**, and the suite was green because no test planted a key.

### Consequences, stated rather than softened

- **M0 "Safe to demo" is reopened.** Its exit criterion was "no known path to mint coins without a valid proof on a
  peer-connected node"; there is now such a path.
- **P0-1 is reopened.** The item's own done-when is not satisfied.
- **The anti-inflation claim is withdrawn** from `README.md`, `STATUS.md` and this file's D4/D6 language.
- **The privacy properties are unaffected.** Unlinkability of recipients, ring anonymity and post-quantum security do
  not depend on the value binding.
- **The security-budget analysis (E-2) is unaffected as a model**, but its premise — that supply cannot be inflated —
  is now false, so it describes a chain that cannot exist until this is fixed.

### What would fix it, and what would not

**Would not:** restricting ring membership by age (the attacker waits); requiring the opened member to be a pool key
(they plant it); requiring every ring member to hold `V` (this collapses the anonymity set and is the design the note
correctly rejected); making the ring deterministic per block (an attacker who can pay keys can target the set);
tightening value bounds (the attack uses allowed values).

**Would:** tie the value to the **witness**, not to the key. The note must carry a commitment to `(p, V)`, and the
spend must prove that the same witness opens a commitment whose value equals the declared value. The existing proof
system can express `R_q`-linear relations on committed messages; that is the shape required, and it is C-1's
coin-binding layer — a research item with its own review, not a patch.

### The process point worth keeping

The construction was reviewed by nobody for weeks while nine documents called it sound, and the suite was green the
whole time because every test asked the right question about the wrong case. The review found it in a day. The
lesson is not "write more tests"; it is that **an original security argument needs an adversarial reader, and tests
written by the author of the argument will encode the author's assumptions.**

D13's time-warp went the same way: the code matched the spec, and the spec was wrong.

### D14 resolution (2026-12-03, same day)

**Fixed by P0-1b, the class row.** The proved matrix is now `M = [A; A'; 0]`: one identically zero row,
and each ring member carries a component on it -- `0` when the anchor ledger records a note of the
declared value under that member, `1` otherwise. The extractor gives `M·s* = c*·E_ι` (relaxed), so the
zero row yields `0 = c*·b_ι`; because `b_ι` is a **constant**, `b_ι = 1` forces `c* = 0`, which the
extractor excludes. The filter is exact **given SMILE's extraction theorem the scheme already assumes**,
and adds no new assumption. The forged spend cannot be built, no proof exists over a statement that
stamps the spender out, and a genuine proof made over the attacker's own lying statement is refused by
both real verifiers. Cost: 22,528 -> 23,296 B per proof; hard fork to protocol version 3 and envelope 6
with a new genesis.

**The claim is not that this is now safe.** Three adversarial reviews ran the same day and are recorded
in `docs/REVIEWS-2026-12-03.md`. They found:

* a **critical** defect in an adjacent component -- the Rust prover's mask seed travelled on the child's
  command line, and a captured seed recovers the spend secret; it was reproduced end to end and is fixed
  (the seed is gone from the boundary, and the masks are now bound to the transcript, which also closes
  a long-standing gap against the Python signer);
* the **Rust/Python differential suite had been dead** for the whole change -- every test errored in a
  fixture that still implemented the retired shift, and CI did not see it because the file is `slow`.
  It runs again;
* the **estimator was pricing a superseded matrix** because the scripts omitted `class_rows`; the re-run
  gives `2^153.9` classical for B0, not `2^154.8`, and the delta-model per-width correction points the
  wrong way;
* the **effective anonymity set is not 1,024** and never was: it is `n_V`, bounded by `S/V`, and public.
  Recorded in `docs/ANONYMITY.md` and D2's correction.

**The process point, twice over.** This decision originally said the fix would be C-1's coin-binding
layer, a research programme. That was wrong -- a reviewer showed the C-1 theorem forbids relations on
*committed messages*, not a statement-level condition, and a single zero row does it. Two days, two
"this needs a research programme" conclusions that a reviewer overturned in an afternoon: the lesson is
to state the obstacle precisely enough that it can be attacked, not to state it memorably.

 This one is worse, because the
argument matched the code and the CASE was wrong.


## D15 — Confidential amounts and unfiltered ring anonymity are the goal (2026-12-04, by the owner)

**The decision.** The owner decided that the coin must have **private amounts** and must fix the
`1,024 -> n_V` anonymity gap; size and phone constraints are **withdrawn** (desktop-class nodes are acceptable).
Design and implementation proceed as parallel workstreams. This supersedes D9's "amounts stay public" as *policy*;
D9 remains the record of the negative research, and C-1 is reopened as the programme that replaces it. Launch
discipline is unchanged: no protocol change under this programme is activated, and no confidentiality claim is made,
until the new soundness argument is written and independently reviewed.

**Why the two problems are one.** The ring filter that shrinks the effective anonymity set is the value class row:
only members whose note holds the *declared value* are openable, so the plausible set is `n_V`, not the 1,024-member
ring. The fix is to stop revealing values on the wire: if notes carry **value commitments** and spends prove
opening/coin-binding, balance and range without publishing the values, then the verifier no longer knows which
members hold the declared value, and the value filter disappears. Private amounts therefore *are* the anonymity fix.

**Known obstacle, honestly.** The project's own C-1 research proved that coefficient-domain digit membership and
integer balance are not product sets over the 32 slots, so they cannot be stated in the current relation class
without help. Two routes are on the table:
1. **slot-0 amounts** -- carry the amount in one slot with binary planes and `e`-weighted relations
   (`radix_core/candidate_b/lattice/slot_amounts.py`); the prototype's proof was ~85 KB and ~1.78x the old wire
   budget, which is now acceptable because the size constraint is withdrawn. Open problems: coin binding to the
   ledger's note commitment, composition with extraction, and the alpha-slot accounting (A6).
2. **a new relation class** -- a fully-splitting modulus plus a `Z_q`-linear-relation proof (the paper's ULP route):
   new extraction argument, estimator and C-17 re-runs, both implementations. Larger, but removes the slot-0 hack.

**The target architecture (to be designed, not assumed).**
- A *note* becomes `(key, commitment C, hint)`; the ledger records `C` (and the ring/tag state), never the value.
- A spend proves: (a) ring membership over keys only -- no value filter; (b) the tag is a function of the same
  witness (unchanged); (c) **coin binding**: `C` opens to the value the spender declares implicitly; (d) **balance**:
  the committed inputs equal the committed outputs plus the fee; (e) **range**: each output value is in `[0, MAX_ATOM)`.
- Decoy selection then draws from all eligible notes (with a stated policy and bootstrap rule), so the effective
  set approaches the ring size whenever the pool allows it. Change output is itself a commitment; amount leakage
  through timing/change patterns is analysed explicitly.
- Hard fork: new protocol version, new envelope, new genesis, new vectors; the class row is retired or repurposed.

## D16 — The supply schedule exceeds the cap (2026-12-04): RETRACTED the same day

The original note claimed the emission schedule summed to 570,102,000 atoms against the 570,100,000 cap, so
the cap would halt the chain at height 1,000,070. That was a misreading: it counted height 0's emission,
which genesis never mints. The **minted** path (heights 1..1,000,103) sums to exactly **570,100,000 = the
cap**; `check_supply` refuses only `>`, so the cap is reached on the last tail block and the chain is
immortal. No consensus change is needed. Recorded because the retraction must be discoverable from the
decision log, not only from `docs/BLOCKED.md` and the review record. The last D16 residue in this log (D4's
`570,093,820`) was corrected to **570,100,000** on 2026-12-04; the remaining occurrences outside this log
(e.g. `docs/C-1-VALUE-BINDING.md`) are their owners' edits and are not touched here (round-2 S4).

## D17 — The V2 route and claim level (2026-12-04): DECIDED to option (b), owner-delegated

**Status.** The owner delegated the route choice to the project lead ("go with whatever you think is the best
path forward"). **Decision: option (b) — route (i) continues as an explicitly unclaimed research prototype.**
The claim track is paused, accepting both independent reviews' recommendation. Supporting record:
[round-2 review](AUDITS/2026-12-04-confidential-v2-design-review-round2.md). `docs/BLOCKED.md` §5 carries the
same decision.

**Prerequisites before any future claim decision (all needed):**

1. the round-2 mechanical findings are fixed (E7, C-1 convergence, A6 counts, pad/ZK/one-note wording) — mostly
   landed already;
2. the **scaled-down CB-1 experiment** specified in
   [`docs/CONFIDENTIAL-V2-A11-ANALYSIS.md`](CONFIDENTIAL-V2-A11-ANALYSIS.md) §5 is implemented and run (reduced
   `d, q`, same `kappa_c/lambda_c = 18/21`, the three target norms), both outcomes recorded — PLAN C-34;
3. the **C-2 estimator run** prices `B0` (1280x20736 / 1280x11648), `B_c` (2304x2688) and `[B_c;b_c]` (2432x2688),
   committed as `docs/vectors/estimator-sis-v2.json` — PLAN C-35;
4. a **new independent review** signs any revised claim level.

**Prerequisite outcomes (2026-12-04).** (2) The scaled CB-1 experiment is committed and run
(`experiments/confidential_v2/cb1_scaled.py`, `docs/CONFIDENTIAL-V2-CB1-EXPERIMENT.md`): the CB-1 analogue is
falsified only at the smallest scaled points and loosest class; nothing was found at the 2^19.95/2^24.8
classes (where the Gaussian density is 2^-328 or lower), so it neither falsifies nor supports CB-1 at V2.
(3) The C-2 estimator run is committed (`docs/vectors/estimator-sis-v2.json`,
`docs/CONFIDENTIAL-V2-ESTIMATOR-RUN.md`): `B0-V2-C1` is **2^122.06 classical / 2^149.06 MATZOV** (generic
attacks only, ±15-bit band), 5.9 bits below 2^128; `B0-V2-1x1` is 2^131.98 / 2^158.54; `B_c` and
`[B_c;b_c]` remain unpriced pending the A11 norm. **Consequence: route (i) cannot support a 128-bit claim.**
The prototype continues unclaimed; the next owner-delegated step was to cost route (ii) or record the
no-claim outcome — **completed as D19** (`docs/ROUTE-II-COSTING.md`): route (ii) is costed and not chosen, and
the V2 claim track is stopped. No claim is made.

**Why (b) and not (a) or (c).** Route (i) is cheap to keep alive and the CB-1 experiment plus pricing are the two
artefacts that decide whether any claim is possible; they are bounded work. Route (ii) (ULP / fully-splitting
modulus) is the fallback if that evidence says route (i) cannot claim, and it must be costed before adoption;
pausing entirely would throw away a reproducible prototype whose main claim is already qualified. The honest
maximum on route (i) today is ≈`2^-119.5` before CB-1/A11 (203-root mandatory shape; round-2 A6-1), so **no
`2^-120` claim and no confidentiality, anonymity or value-binding claim is made while this work proceeds.**
Nothing activates, nothing is claimed, and every number stays formula arithmetic until measured.

## D18 — V2 adopts C-1 and makes range-all-four mandatory (2026-12-04; design-record decision, not a claim)

**Status.** This is a design-record decision of the V2 remediation workstream, made on the round-2 independent review's
recommendation ([record](AUDITS/2026-12-04-confidential-v2-design-review-round2.md)). It is **not an owner signature,
not an activation, and not a security claim**; the owner route/claim decision is D17 above and is now decided to option (b) (unclaimed prototype). No
claim follows from this entry, and every number below is formula arithmetic, not a measurement.

**1. Range-all-four is mandatory.** Until A10 is proved, every V2 transaction range-proves **all four amounts** (two
inputs and two outputs), not only the outputs; the output-only variant is not available. Cost: **+30,720 B** proof over
the output-only layout (60 extra range rows × 512 B), formula arithmetic — the C-1 output-only 165,632 B becomes
196,352 B for the mandatory shape; not measured. Consequence: the A6 α-slot set is
`120 β + 7 ordinary η + 4 zero-sum × 19 = 203` roots, honest total ≈`2^-119.46` — below the `2^-120` line — and the
retired 137/197 counts must not be quoted as current ([`docs/ALPHA-SLOTS-V2.md`](ALPHA-SLOTS-V2.md); round-2 A6-1).
The mandate itself is stated in [`docs/CONFIDENTIAL-V2-MINT.md`](CONFIDENTIAL-V2-MINT.md) §3.4 and §7 item 8; the
superseded DESIGN §3.4 optional wording is a DESIGN-owner correction.

**2. C-1 is the adopted V2 statement.** One SMILE instance, two descents, one `c'`, one shared `c*` — the A9
composition C-1 ([`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`](CONFIDENTIAL-V2-A9-COMPOSITION.md) §2). For the
2-in/2-out statement it supersedes the D0 layout and the D2 fallback across the V2 documents: 48 rows × 68 columns,
witness 68, `W_0 = 78`, pads 84, `z` = 162, `z'` = 68, 204 components, **165,632 B proof / 414,080 B wire** at the
2.5× envelope (167,680 / 419,200 B with the four carries), formula arithmetic from
`v2_statement.transaction_layout()`; the 1-in/1-out statement keeps one descent and `z` = 91. Its `B0` is
`10 × 162` ring =
**1280×20736**, target `8·d·β′(162) = 1,231,552,512 = 2^30.20`; it is **not priced** until the C-32 estimator run
([`docs/CONFIDENTIAL-V2-PRICING.md`](CONFIDENTIAL-V2-PRICING.md) §2, §6). The authoritative statement/size pins are
`radix_core/candidate_b/lattice/v2_statement.py` and the
[figure ledger](CONFIDENTIAL-V2-FIGURE-LEDGER.md): a document still quoting a D0/D2 size, or treating range-all-four
as optional, is a defect to be corrected, not an alternative.

**3. What C-1 adoption does not do.** It does not close A9: the joint extraction lemma, prover mirror and joint ZK
simulator remain unwritten, and the absorbing order must be implemented byte-for-byte. It does not upgrade A6, A11,
CB-1, A10, ZK or the F2 ceiling. It is a convergence decision so that one statement is priced, reviewed and
implemented; D17 may still choose route (ii), which would retire this layout.

## D19 — Route-(ii) costing outcome and the V2 claim track (2026-12-04; owner-delegated)

The owner-delegated next step after D17 was to cost route (ii) or record the no-claim outcome. **Decision: the
V2 claim track is stopped; route (ii) is recorded as costed-and-not-chosen.** The costing package
(`docs/ROUTE-II-COSTING.md` + four component documents + five scripts) shows that route (ii) cannot support a
128-bit claim on today's evidence: its product-proof bound is 2^-113.66 at [25]'s published parameters and a
ceiling of ≈2^-121.66 under unpriced assumptions at `q≈2^32, k=4`; the fully-splitting modulus turns SMILE's
`q^-4` slot marginal into `q^-1` and the shipped extraction theorem does not transfer; the 1,024-member ring is
off the `l=128` ladder; the honest implementation/audit cost is 16–30 months plus a proof-budget renegotiation.

**Consequences.** (1) No confidentiality, anonymity or value-binding claim is made for V2, ever, without a new
construction and a new independent review. (2) Route (i) is kept only as D17's explicitly unclaimed research
prototype. (3) A bounded no-code feasibility package (statement spec, modulus/C-17/C-2 checks, ULP-extraction +
boost note, internal attack) is described with kill criteria but **not authorised**; it would need the owner's
explicit go-ahead and would still target at most ~121 bits. (4) Nothing activates; the shipped protocol remains
P0-1b with public amounts.

Supporting artefacts: `experiments/route_ii/ulp_relation_model.py`, `splitting_modulus_check.py`,
`ulp_claim_budget.py`, and the four `ROUTE-II-*` documents; reproducible by command.

## D20 — The AI-only experiment: every role, internal assumption (2026-12-04, by the owner)

**What the owner asked for.** The experiment the project exists for: see what one AI can build by itself. The
owner asked the AI to take every role — owner, cryptographer, auditor, lawyer, release engineer, ops, comms — and
to act on the assumption that the project's own analyses are correct, as an informed person would act on their own
conclusions. The experiment is for capability, not for pretending the missing humans exist.

**Authorised:** the AI may act as all of those roles for internal decisions, produce the launch-candidate package
under `docs/experiment/` and `experiments/ai_only/`, and record the resulting owner decisions as D21 (published
claim level) and D22 (genesis/launch parameters and activation gate).

**Hard rules.** (1) Every artifact is labelled "AI role-play experiment — no human/independent review, no
third-party audit, no security guarantee"; simulated roles are never presented as real people. (2) No token
sale, custody, exchange or financial return; the "not a currency, do not move money" warning stays. (3) No claim
is upgraded without an explicit recorded decision; D20 itself upgrades nothing. (4) The documents' limitations
(C-3/C-4 audit, E-3 real ceremony, E-5 legal advice, X-5 ops staffing, the SMILE extraction assumption, the F1
floor, the D17/D19 V2 outcome) remain published wherever they matter.

**What this is not.** Not an audit, not legal advice, not a real ceremony, not a security guarantee, not a
launch of a currency. The experiment's success criterion is an honest, reproducible package plus the stated gap
to the human work it names; its failure mode is an invented external fact or an upgraded claim without a record.

## D21 — Published claim level under the AI-only experiment (2026-12-04; owner-delegated, D20)

**Decision (AI-recorded under D20; no external review has signed it).** The project may publish **at least
121-bit soundness for the shipped P0-1b value binding**, conditional on assumptions A1–A7 and bounded by the
proof system's F1 knowledge-error floor (≈2^-120.6; the project's 121–124-bit band, **not 128**). The estimator's
2^158.0 / 2^153.9 figures are **generic-attack prices with a ±15-bit band, not a security level**. Amounts are
public; the effective sender anonymity set is n_V (the ring members whose note holds the declared value, not
1,024); **no confidentiality claim is made**. This is **unaudited**; a real cryptographer's review (C-3) is
required before any external claim. **AI role-play experiment — no human/independent review, no third-party
audit, no security guarantee.**

**Prohibited wording (claim-suspending if used):** any 128-bit or 127-bit claim; "audited", "independently
reviewed" or "verified" as a status; confidential/shielded/private amounts for V2; 1,024-member anonymity;
absolute security language; the superseded estimator figures as current; any claim before C-3.

**Sensitivity (treat as claim-suspending):** F1 floor materially worse; A3 extraction assumption fails; a
structural break (C-17) appears; parameters change without re-pricing (C-2); the two implementations disagree.
The full decision, exact README/site wording and report are in `docs/experiment/CLAIM-LEVEL-DECISION.md`.


## D22 — Launch-candidate parameters and activation gate under the AI-only experiment (2026-12-04)

**Decision (AI-recorded under D20).** Under this experiment, "launch" means a **monitored, value-free research
network** running the shipped P0-1b protocol (protocol version 3, envelope version 6), not a currency. The
genesis-ceremony rehearsal produced the candidate identity
`e9e0674114d9735cde80dcfe0ff841e368de3d1f1670fdddf6226dabb8ff2224` from seed fingerprint
`2061820153ffe2d608c0ae6860e6ad76cba7ffc1db9d71adc20a34ea7e19f77b` and reproduced the published testnet genesis
(`1101e0d5…`) for conformity; **that candidate is a rehearsal artefact, not adopted** — a real ceremony (E-3)
or an explicitly labelled temporary public-seed research genesis is still required. The per-network magic is to be
fixed at that ceremony under the per-network scheme (`docs/CONFIDENTIAL-V2-FORK-PLAN.md` §2); the activation gate
(`MAINNET_SWITCH`) **stays closed** with empty reviewer keys until the P0 conditions in
`docs/experiment/LAUNCH-READINESS-REVIEW.md` are met. No token sale, custody, exchange or return marketing; the
"do not move money" warning stays. Real genesis work remains E-3/X-2.
