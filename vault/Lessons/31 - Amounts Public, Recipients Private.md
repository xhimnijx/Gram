---
title: Amounts Public, Recipients Private
tags: [lesson, module-5]
---

# 31 - Amounts Public, Recipients Private

## What you will be able to do

- State the privacy claim exactly: what is hidden, what is public, and which decision (D9) made amounts public.
- Explain the 2026-12-04 correction: D9 is a scope-and-cost decision, not a proof that confidential amounts are impossible.
- Explain what **recipient unlinkability** means and why it is the property this chain delivers.
- Compute the **effective sender anonymity set** $n_V$ and say why it is usually far below 1,024.
- Describe C-10's measured rejection-sampling timing channel and the constant-work mitigation the owner must decide on.
- Say what network/timing privacy is not delivered, and list the claims an exchange must not make.

## Before you start

Read [[27 - Notes, Transactions and Spends]] and [[24 - The Class Row]]: the effective anonymity set is a consequence of the class bits, and you cannot follow it without the zero row. Read [[30 - Wallet, Keys and Addresses]] for the meta-address and view key. The reference notes [[Amount Confidentiality]] and [[Status and Honest Limitations]] are required companions; this lesson is the honest summary, they are the depth.

## Why this matters

Privacy is the easiest place in a cryptocurrency to overclaim, and this project has already had to retract claims here. A user's mental model of "private money" usually includes hidden amounts, untraceable senders and unlinkable recipients; this chain delivers one fully, one partially and one not at all. Knowing which is which is the difference between a privacy claim and a privacy problem — and for an exchange it decides what can be promised to customers.

## The idea in one paragraph

Amounts are **public**: anyone can read every input value, output value and fee. Recipients are **unlinkable**: a published meta-address sends every payment to a fresh one-time key, so two payments to the same person cannot be tied together on chain. Sender anonymity is **limited**: the signature hides which of 1,024 ring members signed, but with public amounts an observer can compute which members actually hold the declared value, and only those can be the signer — call that number $n_V$. Network and timing privacy are **not addressed**. The project says all of this in the same place it says "post-quantum ring signatures", because the first part is what a user would be hurt by.

## Amounts are public by decision D9

D9 (2026-12-02) decided amounts stay public. Its reasons, in recorded order: (1) the economics are already sound, because the value binding ties every declared input value to a real note, so a spend cannot claim value it does not hold — public amounts cost privacy, not correctness; (2) recipient unlinkability is the property the chain delivers, and it is independent of amounts; (3) a partial confidentiality layer would be worse than none — shipping something slower and unproven to claim the word "confidential" trades a real property for a label.

### The 2026-12-04 correction

The decision stands, but two parts of the record were wrong and are corrected rather than quietly edited:

- **Premise 1 was false the next day.** P0-1 was broken by an independent review and fixed as P0-1b (D14). The other two reasons survive, so the decision does not change, but the premise is annotated.
- **The cost basis used a withdrawn budget.** D9 quoted "213 KB, 25.7×" against an 8.3 KB target D7 had already withdrawn. D7's operative row is **120 KB**; against it the in-system prototype is **1.78×** over budget, and the paper's own confidential transaction is roughly **66 KB on the wire — inside the budget** (about 0.55×). The old ratios were arithmetic against a dead target.

So the honest statement is **scope-and-cost, not impossibility**: the paper's coefficient-domain encoding is inexpressible in this proof system's relation class (its verification relations are products of independent per-slot equations, and an amount statement is not such a product); the in-system prototype is conditional and over the operative wire budget; and the balance half is a public check outside the proof. C-1 is **reopened** (2026-12-04) because its done-when is ambiguous: P0-1b delivered *public-amount value binding*, while the research question asked for *confidential amounts*, which D9 resolved negatively rather than delivering. Until the owner restates the done-when, the plan and the report disagree and neither may be cited as settled.

What is public today: each envelope carries `input_values`, every output `value` and the `fee` in the clear, and the signed message commits to them. The node reports `privacy.confidential: false`; a client that reads that field must not present amounts as private.

## Recipient unlinkability: the delivered property

This one is real. A published **meta-address** contains $K$, $T_K$ and an ML-KEM-768 viewing public key. A payer encapsulates a fresh secret $S$, derives a short shift $\delta = \mathrm{XOF}(S)$, and pays $P = K + A\cdot\delta$, sealing $S$ into the note's hint; every payment lands on a fresh key. Stated with its leakages:

- **Two payments to one meta-address are not linkable on chain** without the viewing key — the property Monero's stealth addresses provide, and the one this chain claims.
- **The payer knows the address it paid** — always, as in Monero.
- **A viewing key links that wallet's whole history** — the accepted leakage G3, disclosed in [[Status and Honest Limitations]], not a break: a scan-based design must let the scanner recognise its own notes.
- **A chain observer learns that a stealth payment happened** (there is a hint) plus its amount, fee and ring; not which address it belongs to. The published tag image gives one linear equation about the shift; it does not yield the short shift without solving module-SIS, but the leakage is recorded.
- **Scanning needs the whole chain**; there is no light-client detection scheme (view tags or PIR) and none is built.

## Sender anonymity is n_V, not 1,024

The ring has 1,024 members and the signature does not reveal which one signed: that is the **signature-level** claim, and it is true. The **effective** set is smaller because amounts are public and the value binding is a statement about the value:

For a spend declaring $V$, the verifier derives, for each ring member $P_j$, a class component on the proved matrix's zero row — $b_j = 0$ if the anchor ledger records a note of value $V$ under $P_j$, and $b_j = 1$ otherwise. An accepting proof forces $b_\iota = 0$ at the opened index (Lesson 24: a member with $b=1$ is outside the matrix's image). Every $b_j$ is a function of public data — the ring references, the declared $V$ and the ledger — so an observer computes the same set:
$$
\text{effective anonymity set} = \{\, j \in \text{ring} : b_j = 0 \,\}, \qquad n_V = \left|\{\, j \in \text{ring} : b_j = 0 \,\}\right|.
$$
Since each such member holds a note of value $V$ and total emission is $S$,
$$
n_V \;\le\; \left|\{\text{notes of value } V\}\right| \;\le\; \frac{S}{V}.
$$
This is information-theoretic under public amounts: **no ring construction, binding rule or proof-system change can widen it**, because a candidate must hold a note of that value and the ledger says who does.

At the shipped supply cap $S = 570{,}100{,}000$ atoms $= 5{,}701{,}000$ units:

| Declared value | At most this many notes can exist | Full 1,024-ring possible? |
|---|---:|---|
| 1 unit | 5,701,000 | yes |
| 1,000 units | 5,701 | yes |
| 5,567 units | 1,024 | exactly |
| 10,000 units | 570 | no |
| 100,000 units | 57 | no |

Measured on the shipped genesis construction: the pool holds 1,025 keys (1,024 deterministic decoys + the genesis key), exactly 1 key has a note, and for the genesis value (4,000 atoms) the ring has **1** class-0 member out of 1,024. For the ordinary early-chain case $n_V = 1$ and the proof names the spender.

Two qualifications. This is a consequence of public amounts, not of P0-1b — the retired shift-based construction leaked the same way, and the effective set was already $n_V$ when the project claimed 1,024. And $n_V$ is a **product decision, not a bug to schedule away**: denominations raise $n_V$ for standard values but cannot exceed $S/V$, so they do nothing for large transfers; only hiding the amount restores the ring. Until then the honest claim is "signature-level 1-in-1,024, effective 1-in-$n_V$", and $n_V$ is public.

## C-10: the measured timing channel and the owner's decision

The prover rejects and retries (SMILE's `Rej1`). The number of attempts depends on secret-derived quantities, so the **attempt count is a timing signal**: an observer who can time proofs learns roughly how many attempts a proof took.

What the project measured and recorded (2026-12-04): over **64 distinct requests**, mean attempts **5.77**, median **4.5**, p95 **14**, max **23** (expected count about 6.0); for keys the protocol generates the leak is **quantitatively negligible**, with the difference in attempt distribution between account keys measured as `delta p1 < 1e-14`; the mask stream is keyed by the whole proving request with a fresh stream per request, so attempts do not reveal masks or the witness. The **Python signer cannot be constant-time** (arbitrary-precision `%`, interpreter variance, `float` in the rejection test), so it is a specification and test oracle, not a signer for value; the **verifier is not a side-channel concern at all**, because it takes only public data.

The fix is to run a **fixed** number of attempts' worth of proving and discard the extra proofs; with the median at 5.77 attempts, the cost multiple is roughly $K/5.77$:

| Fixed attempts $K$ | Hides | Cost |
|---:|---|---:|
| 8 | most of the mass, not the p95 tail | ~1.4× |
| 16 | below p95; the top few percent still leak | ~2.8× |
| 24 | every count observed (max 23) | ~4.2× (0.21 s → 0.9 s per proof) |
| 64 | all attempt-count leak (prover hard cap) | ~11× |

**The decision is the owner's**, recorded as an open owner decision: accept the measured channel, or pay roughly 3–4× proving time for constant work. The project's position so far is that a measured-negligible channel does not justify a 4× cost before an audit prices the threat model — but this trades security margin for usability, so the call is the owner's.

## Network and timing privacy are not addressed

The transport (Lesson 29) encrypts frames, but that is **confidentiality, not traffic-analysis resistance**: frame lengths, timing, direction and count are visible, the handshake is cleartext, and there is no padding or cover traffic, no Dandelion-style relay and no rekeying. An observer learns that two addresses are talking, when and roughly how much, and a connection is attributable to long-term node identities. On chain, the transaction graph, ring and amounts are public, so spend timing can correlate with deposit timing. A node you connect to sees your traffic. The protocol's §15.2 says all of this; "private money" does not mean "an observer cannot tell you are using it".

## What an exchange must and must not claim

An exchange can rely on public amounts (a reconciliation aid), recipient unlinkability, and finality-as-policy after 100 blocks (Lesson 33). Here is the claim list.

**Must not claim:** that deposits are amount-private; that the sender of a transfer is anonymous for an unusual amount ($n_V$ may be 1); that a block is irreversible by proof of work (finality is weak subjectivity, a node policy); that the chain is audited or fit to custody customer funds; that a payment can be re-broadcast after a reorg (its anchor usually moved); that a per-address scan is available (the stock node exposes only its own wallet view); that two payments to one published meta-address are linkable — they are not.

**Must state:** every input value, output value and fee is public; the privacy properties are about *who*, not *how much*; sender anonymity is signature-level 1-in-1,024 but effective 1-in-$n_V$; recipients are unlinkable; network privacy is not provided.

## Worked example

**(a) $n_V$ bounds.** With $S = 5{,}701{,}000$ units:

- value 2,000 units: $5{,}701{,}000/2{,}000 = 2{,}850.5$, so at most **2,850** notes of that value — a 1,024-ring can be fully populated by holders;
- value 10,000 units: at most **570** candidates, so the effective set can never reach the ring size;
- value 100,000 units: at most **57**;
- the crossover to "a full ring is impossible" is $S/1{,}024 = 5{,}567.4$ units.

**(b) The genesis measurement.** The genesis note is 4,000 atoms; the pool is 1,025 keys, of which 1,024 are decoys that never held a note and one holds it. For $V = 4{,}000$ atoms exactly one ring member has class 0. Signature-level: 1-in-1,024. Effective: 1-in-1.

**(c) The D9 cost correction.** In-system prototype ≈213 KB; $213/8.3 \approx 25.7\times$ the withdrawn 8.3 KB target, but $213/120 \approx 1.78\times$ the operative 120 KB row; the paper's ≈66 KB is $66/120 \approx 0.55$, inside the budget. The same prototype gets three verdicts from three denominators — which is why the correction exists.

**(d) Constant-work cost.** Median 5.77 attempts, one proof 0.21 s. Fixed $K = 24$ costs roughly $24/5.77 \approx 4.2$ times the median work, about 0.9 s per proof (the measured figure); $K = 8$ costs about $1.4\times$, about 0.3 s, and hides all but the p95 tail.

## Exercises

1. Compute the maximum number of notes at the supply cap for values of 500 units and 3,000 units.
2. Explain why no better ring or proof can raise the effective anonymity set above $S/V$ under public amounts.
3. The project says "signature-level 1-in-1,024, effective 1-in-$n_V$". Write the exchange-policy consequence of each half.
4. Using the measured 5.77-attempt median and 0.21 s per proof, estimate per-proof cost at $K=8$, $K=16$ and $K=64$, and say why strict constant work is not the default.
5. State three things an exchange must not claim about a Gram deposit, and one thing it can rely on.
6. Run `python -m pytest -q -o addopts="" tests/test_testnet_privacy_claim.py tests/test_testnet_value_binding.py` from `C:\Radix`. Report the pass count and the property the privacy-claim test enforces about the node's status report.

## Answers

1. $5{,}701{,}000/500 = 11{,}402$ notes at most; $5{,}701{,}000/3{,}000 = 1{,}900.3$, so at most 1,900.
2. A candidate must have opened a note worth exactly $V$: the class bit is derived from the ledger, and a member with $b=1$ has no witness. The ledger says who holds which values, and total supply bounds how many such notes exist by $S/V$. The candidate set is a property of the ledger, not the signature.
3. Signature level: the proof itself does not identify the signer, so no conclusion can be drawn from the proof alone. Effective level: an observer reading public values and the ledger may know the spender is one of $n_V$, possibly one — so a transfer of a distinctive amount must not be described as anonymous.
4. $K=8$: $8/5.77 \approx 1.39\times \to \approx 0.29$ s; $K=16$: $2.77\times \to \approx 0.58$ s; $K=64$: $11.1\times \to \approx 2.3$ s. Strict would be $K=64$, but it costs ~11× proving time and the measured channel is negligible for honest keys; the owner must weigh that trade.
5. Must not claim (any three): amount privacy; sender anonymity for an unusual amount; proof-of-work finality; audited security or custody fitness. Can rely on: publicly auditable amounts, recipient unlinkability, or the 100-block finality window.
6. The tests should pass; they enforce that the node's status reports `privacy.confidential: false` (§ D2's reflection-in-code rule), so a document and the RPC cannot drift.

## Where this lives in the code

- `radix_testnet/wallet.py` — `Account.meta`, `Wallet.scan`, hint scanning, meta-address and one-time keys.
- `radix_testnet/stealth.py` — `MetaAddress`, `make_payment`, `claim`, `WatchKey`.
- `radix_testnet/chain.py` — `Chain.note_values`, `_check_spend`, class-component derivation, the `privacy` status field.
- `radix_core/candidate_b/lattice/value_binding.py` — `value_classes`, `value_bound`, class components.
- `radix_core/candidate_b/lattice/ring_signature.py` — the rejection-sampling retry loop (`MAX_ATTEMPTS`).
- Docs: `docs/DECISIONS.md` D9 and its 2026-12-04 correction, D2's correction; `docs/ANONYMITY.md`; `docs/C-1-VALUE-BINDING.md` §4.4b; `docs/PRIVACY-MODEL.md`; `docs/C-10-CONSTANT-TIME.md`; `docs/BLOCKED.md` C-10 section; `docs/CONSENSUS-SPEC.md` §8.2.
- Tests: `tests/test_testnet_privacy_claim.py`, `tests/test_testnet_value_binding.py`, `tests/test_testnet_amounts.py`, `tests/test_c10_wallet_repr.py`.

## Checkpoint

1. Which privacy properties does this chain have, and which does it not have at all?
2. What is $n_V$, why is it public, and why can no ring improve it?
3. What did the 2026-12-04 correction change about D9, and what did it not change?
4. What is the measured timing channel, what does constant work cost, and who decides?
5. Name three claims an exchange must not make about a Gram deposit.
