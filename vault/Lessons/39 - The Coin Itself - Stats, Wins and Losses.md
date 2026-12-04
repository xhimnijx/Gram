---
title: "39 - The Coin Itself: Stats, Wins and Losses"
tags: [lesson, module-7]
---

# 39 - The coin itself: stats, wins and losses

The rest of the course explains *how* the machine works. This lesson asks the question a normal person actually
asks: **is this coin any good?** What are the numbers, where does it genuinely beat Bitcoin/Monero/Zcash, where does
it genuinely lose, and what would you need to believe before trusting it?

Short answer up front: it is a **research prototype**, not a currency. It has real technical wins in exactly two
places (post-quantum signatures and a transparent setup) and real losses in several (public amounts, weak effective
anonymity, size, ecosystem, audit maturity). The honest comparison is below, including the parts that are worse.

## What you will be able to do

- Quote the coin's actual parameters from memory: supply, emission, block time, proof size, ring size, privacy set.
- State three things it does better than deployed privacy coins, with the reason each is better.
- State four things it does worse, with numbers where numbers exist.
- Explain why "better" is not a single axis, and answer "should I use it?" honestly.

## Before you start

[[Quick Start - 30 Minutes]] (the mental model), and optionally [[31 - Amounts Public, Recipients Private]]. You do
not need the proof-system lessons for this one; if a claim here sounds too strong, [[26 - The Fourth Review]] and
[[Status and Honest Limitations]] are the checks.

## Why this matters

Every coin comparison is a sales pitch unless it includes the losses. This lesson is deliberately the one page a
skeptical friend would want: what is real, what is claimed, what is missing.

## The idea in one paragraph

Gram is a proof-of-work coin whose one signature scheme is a lattice ring signature (SMILE), so it does not use
elliptic curves; its transport is hybrid classical + post-quantum; payments are linkable via a tag so the network can
refuse a double spend, while the spender stays hidden inside a set of ring members whose note holds the declared
value. Amounts are public by decision. There is one original piece of cryptography (the class-row value binding),
reviewed once but not audited; the supply is fixed by a capped, scheduled emission with the treasury share burned; and
the mainnet launch gate is deliberately locked. That is the coin.

## The stats sheet

**Money and consensus** (all from `docs/CONSENSUS-SPEC.md`; run the commands in [[35 - Reproducing Everything]] to
re-derive them):

| Quantity | Value |
|---|---|
| ticker / unit | GRAM; 1 GRAM = 100 **atoms**; 2 decimal places |
| supply cap | **570,100,000 atoms** = **5,701,000 GRAM** maximum cumulative emission |
| genesis allocation | 4,000 atoms in one note; genesis mints no block reward |
| block reward | 2,000 atoms at block 0, decreasing linearly to **60 atoms at block 525,600** (~2 years at 120 s), then 60 atoms until block **1,000,104** (~3.8 years), then zero |
| treasury | 10% of **emission** (not fees), and it is **burned** — never spendable money |
| miner | 90% of emission + all fees; minimum fee 1 atom |
| block interval | ~120 s target; difficulty via LWMA over 90 blocks; median-time-past window 11 |
| coinbase maturity | 100 blocks (a key with an immature reward cannot be named by a ring) |
| proof of work | `SHA256(header)` first 8 bytes below target; genesis target `2^50`; bootstrap difficulty over 4,000 blocks in 100-block steps; max block 1,000,000 bytes |

**Privacy and proofs:**

| Quantity | Value |
|---|---|
| ring size | **1,024** = 32², depth 2 |
| effective sender anonymity | `n_V` — the ring members whose note holds the declared value, **not** 1,024 |
| recipient privacy | one-time addresses + view keys; payments are unlinkable |
| amounts | **public** (decision D9); no range proofs, no confidential transactions |
| double-spend detection | linkable tag `T = A'·s`; the ledger refuses a repeat |
| proof size | **23,296 B** untagged; **23,808 B** tagged (includes the 512-byte tag) |
| 2-in/2-out wire size | **111,070 B** |
| transport | hybrid **X25519 + ML-KEM-768** handshake, **AES-256-GCM** frames; implemented, **not audited** (C-14) |

**Performance and device fit:**

| Quantity | Value |
|---|---|
| prove / verify (Rust) | **227.8 ms / 60.4 ms** on the project's desktop machine |
| prove (Python reference) | seconds to a couple of minutes per proof |
| peak memory, phone projection | **28.5 MiB** working set; ~36× margin against a 1 GiB phone cap |
| tests | **2,622 collected**; Python/Rust differential in both directions; independent JS implementations: hashing+note 38/38, wire 48/48, consensus arithmetic 46/46 |

**Assurance and maturity:**

| Quantity | Value |
|---|---|
| independent review | **one** Scope A/B review (2026-12-04): could not break S1/S2; filed F1–F8; **not a certification audit** |
| unaudited parts | transport (C-14), structural analysis (C-17), wallet/app packaging, no trusted-setup ceremony needed but no external audit either |
| public network | **none**; every network test is loopback listeners in one process |
| mainnet | launch gate **locked by design**, requires a signed audit manifest that does not exist |
| ecosystem | no exchange integration, no hardware wallet, no multisig, no light client, unsigned desktop/mobile prototypes |

## Where it genuinely beats the field

1. **Post-quantum signatures without a trusted setup.** Bitcoin uses secp256k1 (ECDSA/Schnorr), Monero uses
   Curve25519-based signatures, Zcash uses pairing-friendly curves: all broken by a sufficiently large quantum
   computer. Gram's SMILE ring signature is module-SIS/module-LWE based — no elliptic curves anywhere in the proof —
   and it needs **no powers-of-tau ceremony or circuit-specific setup**. The proof system is "transparent" in that
   sense. (Caveat: the *parameter choice* and proof composition are the project's own reasoning, reviewed once.)

2. **The post-quantum story covers the wire too, not just the money.** The peer handshake combines X25519 with
   ML-KEM-768, so a recorded session resists a future quantum attacker even if the classical half falls. Most chains
   today either have no PQ transport or bolt on a PQ KEM without a hybrid argument like this.

3. **A simple verifier and a transparent statement.** There is no zkSNARK circuit compiler, no trusted setup, no FRI
   arithmetisation and no giant proving key: the verifier checks ring equations and bounds. That is easier to audit
   (and easier to explain) than a SNARK circuit — and the whole statement the chain enforces is written down in
   `docs/CONSENSUS-SPEC.md` §8.2.
   (Caveat: "simple to explain" is not "simple to prove"; the soundness argument is conditional on SMILE's
   extraction theorem — see the losses below.)

4. **Double-spend detection without revealing the spender.** The tag is a deterministic function of the same witness,
   so the network can reject a second spend of a key without learning which ring member spent it. That is exactly the
   Monero design goal, reached with a different (lattice) construction.

5. **A supply policy you can state in one sentence.** Capped at 570,100,000 atoms; linear decay from 2,000 to 60 atoms
   over ~2 years; tail of 60 atoms until block 1,000,104; then zero; 10% of emission burned so the "treasury" is not
   a slush fund. There is no governance dial and no discretionary mint — a deliberate, checkable choice.

6. **Engineering honesty that is itself rare.** Two implementations (Python reference, Rust production) that verify
   each other's proofs in both directions; independent JavaScript implementations of the hashing, wire and
   consensus-arithmetic layers; a docs-truth gate that fails when a document's number drifts from the code; a public
   record of every review finding, including the defects and the retractions. Most coins cannot show you this.

## Where it genuinely loses

1. **Amounts are public.** Monero hides amounts with RingCT and Bulletproofs; Zcash hides them in shielded pools. Gram
   does not: every input value, output value and fee is readable. Decision D9 keeps it that way because the paper's
   confidential-amount encoding cannot be expressed in this proof system and the in-system prototype is conditional
   and over the operative wire budget. If confidentiality is why you want a privacy coin, **this coin is worse than
   Monero on the axis that matters most**.

2. **Sender anonymity is `n_V`, not 1,024.** A ring signature hides *which* member signed, but the value class filters
   members: the effective set is the members whose note holds the declared value. On a young chain with few
   same-value notes, `n_V` can be small, and the decoys are not drawn with Monero-style heuristics. "1,024" is the
   ring size, not the anonymity set. This limitation is a product decision, and it is stated everywhere.

3. **Size and bandwidth are heavy.** A 2-in/2-out spend is **111,070 bytes** on the wire; a Monero transaction is on
   the order of a couple of kilobytes. That is roughly forty times more data per payment, with a 23 KB proof before
   the tag. For a laptop node this is fine; for a phone on mobile data it is a real cost, and it limits throughput at a
   given block size.

4. **Verification and proving are not cheap.** ~60 ms to verify and ~228 ms to prove in Rust on a desktop; the Python
   reference is seconds to minutes. Curve-based coins verify far faster and hardware wallets cannot help here. The
   prover is "commodity device" scale in memory (28.5 MiB measured floor, phone *projected*), but no phone has ever
   run it.

5. **Maturity and ecosystem: near zero.** No audit certification, no public testnet, no exchange, no hardware wallet,
   no multisig, no light client, no mobile key storage, no independent deployments, one implementation team. Marketing
   aside, this is the difference between "prototype" and "money": trust, uptime, liquidity, and years of adversarial
   pressure. Gram has none of that yet.

6. **The one original construction is conditional.** P0-1b's class-row value binding is the project's own invention.
   One independent review could not break it, but the argument is conditional on SMILE's extraction assumption (A3),
   the audit found the proof system's own error floor is ~2^-120.6 (so the *proven* soundness is ~121–124 bits, not
   128), and the structural analysis (C-17) is unproven. If a break exists, it is most likely here, not in the
   transcription of the paper.

7. **Usability is early.** Plain addresses are 2,749 characters (meta-addresses 5,011), the wallet has four accounts,
   blocks are 2 minutes, and there is no confidential send, no payment requests standard, no mobile keys. The desktop
   apps are unsigned prototypes.

## Head-to-head, roughly

External facts below are approximate public knowledge, not re-audited here; treat them as orientation.

| | Bitcoin | Monero | Zcash (shielded) | Gram |
|---|---|---|---|---|
| **Signatures** | ECDSA/Schnorr, secp256k1 | Curve25519, CLSAG | pairing/Pasta curves | **lattice (SMILE)** |
| **Quantum-safe signatures** | no | no | no | **yes (conditional extraction)** |
| **Quantum-safe transport** | no | no | no | **hybrid X25519+ML-KEM-768** |
| **Trusted setup** | none | none | Sapling: yes; Orchard: no | **none** |
| **Amounts** | public | **hidden** | **hidden (shielded)** | public (D9) |
| **Sender privacy** | none (UTXO linking) | ring of 16 decoys | shielded set | ring 1,024, effective `n_V` |
| **2-in/2-out wire size** | a few hundred bytes | ~2–3 KB | ~1–2 KB shielded | **111,070 B** |
| **Audits** | extensive | extensive | extensive | **one Scope A/B review, no certification** |
| **Ecosystem** | huge | large | medium | **none** |

## The honest scorecard

- **Want privacy today, including amounts?** Monero (or Zcash shielded) is better. Gram is strictly weaker on
  confidentiality and weaker on effective anonymity.
- **Want post-quantum signatures with no trusted setup, in a coin whose supply you can state in one line?** Gram is
  genuinely interesting, and the transparent construction is the reason.
- **Want to store value?** None of these are financial advice; Gram explicitly is **not** a currency, has no value,
  and the launch gate is locked until a signed audit manifest exists.
- **Want to learn or attack a lattice-based payment system?** This is a good target: small codebase, two-languages
  cross-check, every claim reproducible, and reviewers are welcome (`AUDIT-BRIEF.md`).

## Worked example

At block 0, the emission is 2,000 atoms: the miner gets 1,800, the treasury 200, and those 200 are **burned**. At
block 525,600, emission is 60 atoms: miner 54, treasury 6 (burned); every block from there to 1,000,104 does the same.
Total emission to the tail end is
$2000 + 60$ averaged over the decay — a linearly decreasing schedule — plus the tail, which is why the cap is
570,100,000 atoms and not "unlimited". The genesis allocation is 4,000 atoms in one note; block 0 itself mints nothing
because the genesis block has no coinbase recipient.

## Exercises

1. **Compute.** What fraction of total block reward goes to miners at block 0, and at block 600,000? (Treasury = 10%
   of emission; fees are separate.)
2. **Compare.** A 2-in/2-out Gram spend is 111,070 B. If a Monero transaction were 2,500 B, how many Gram spends fit in
   the same bandwidth as 100 Monero transactions?
3. **Reason.** Why does making amounts public make the balance check simpler, and what privacy property does that
   cost? (One paragraph.)
4. **Check the claim.** Which of "quantum-safe signatures", "hidden amounts", "no trusted setup", "audited" are true of
   Gram, and which is the weakest claim? Use [[26 - The Fourth Review]] if stuck.

## Answers

1. Miners get 90% of emission: 90% at block 0 and 90% at block 600,000. The treasury's 10% is burned, not spendable.
2. $111{,}070 / 2{,}500 \approx 44.4$, so about 2.2 Gram spends fit in the bandwidth of 100 Monero transactions — the
   bandwidth cost is roughly a factor of 44 per payment.
3. Public amounts mean the ledger can check `sum(inputs) = sum(outputs) + fee` arithmetically, with no commitments,
   range proofs or balance proof; the cost is that everyone sees every amount, which destroys amount confidentiality
   (and narrows the effective anonymity set to notes with the same value).
4. True: quantum-safe signatures (conditional on A3), no trusted setup. False: hidden amounts (amounts are public),
   audited (one Scope A/B review, not a certification). The weakest claim is "quantum-safe" *as a security level*,
   because the proven floor is conditional (~121–124 bits) and the structural analysis is open.

## Where this lives in the code

- Money rules: `docs/CONSENSUS-SPEC.md` §13 (emission, supply cap, treasury), `radix_testnet/chain.py`
  (`INITIAL_REWARD_ATOMS`, `TAIL_REWARD_ATOMS`, `DECAY_BLOCKS`, `TAIL_END_BLOCKS`, `TREASURY_BPS`, `SUPPLY_CAP_ATOMS`),
  `radix_testnet/units.py`.
- Proof size and wire: `radix_core/candidate_b/lattice/ring_signature.py` (`size_bytes`, `tagged_size_bytes`),
  `radix_testnet/codec.py`, `docs/PROOF-BUDGET.md`.
- Privacy: `docs/ANONYMITY.md` (`n_V`), `docs/DECISIONS.md` D9 (amounts), `docs/C-10*` for the timing channel.
- Reviews and open items: `docs/AUDITS/2026-12-04-independent-cryptographer.md`, `docs/SOUNDNESS-PROOFS.md` §8,
  `docs/BLOCKED.md`.

## Checkpoint

1. State the supply cap and the block-reward schedule in one sentence each.
2. Name the two axes on which Gram genuinely beats Monero, and the two on which it clearly loses.
3. Why is "ring size 1,024" not the same as "anonymity set 1,024"?
4. What would have to happen before the mainnet gate could open?
