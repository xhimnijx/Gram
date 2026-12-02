# Decision record: D1 (architecture) and D2 (privacy claim)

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

> Radix provides **sender anonymity within a ring of 1,024 keys** using a post-quantum SMILE ring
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

- An observer cannot tell *which* of 1,024 ring members signed a spend, beyond the anonymity the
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

## D3 — Consensus is PoW as designed, with the security budget stated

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
`q = 4,294,966,337`, that is 2,147,483,168 atoms. The schedule reaches 570,093,820 — a factor of
3.77 below the bound, so the cap is a property the emission schedule already had rather than one it
had to be given.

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


## D8 — The monetary policy is ratified as implemented

**Decided 2026-12-02, by the owner.** E-1 asked for a decision; the decision is that the numbers already in
`units.py` and `chain.py` are the final ones, rather than a redesign.

| | |
|---|---|
| supply cap | **570,100,000 units** (57,010,000,000 atoms at 2 decimals) |
| block reward | **1.0 unit** per block, split **90% miner / 10% treasury** |
| block interval | 120 seconds |
| tail | **perpetual**, 0.6 unit per block after the cap is reached |

Consequences that are now settled rather than open:

- **The tail never stops.** `TAIL_END_BLOCKS` bounds the *schedule change*, not the emission: after it, a
  perpetual 0.6/block tail continues. A chain with a hard stop is a chain that eventually has no reward and
  depends entirely on fees, which this design has never claimed to support.
- **The treasury accrues forever at 10%**, which means E-4 (allocation and cap table) has a revenue stream
  to allocate rather than a fixed pot. That item remains open and is a governance question, not a coding one.
- **"Cap" means the emission schedule's horizon, not a hard ceiling on supply.** Supply approaches
  570.1M as the schedule completes and then grows at the tail rate forever. Any documentation claiming a
  fixed maximum supply must say this instead.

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
