---
title: What Value Binding Means
tags: [lesson, module-4]
---

# 22 - What Value Binding Means

## What you will be able to do

- Describe a note as *(key, value, optional hint)* and say which bytes a node actually commits to.
- State the trust question a spend must answer and write down the balance identity the ledger checks.
- Walk through a small inflation attack against an unbound ledger and compute exactly how much value it creates.
- Distinguish **balance** — arithmetic over declared numbers — from **binding** — a declared number equal to the value of a real note.
- Explain why no check placed *beside* the proof can fix the problem, and what the next three lessons put *inside* it.

## Before you start

- Lessons 16 and 17: ring signatures, and the statement the proof is over ([[16 - One-of-Many Without Saying Which]], [[17 - The Statement, the Tag and the Class Row]]). Lesson 20 ([[20 - The Extraction Theorem]]) is helpful for the word "extract", but only the idea is needed here.
- [[The Set Membership Proof]] — the reference note for the ring construction.
- [[Linkable Tags]] — why a spend publishes a tag at all.
- [[Amount Confidentiality]] — read the status box: amounts are **public** in Gram by decision D9, so nothing here hides a value. The question is whether the value a spend declares is true.

## Why this matters

Gram is a research prototype of a private payment system: no audit certification, no value, not deployed. Its centre is a lattice ring signature, SMILE (ePrint 2021/564), over $R_q=\mathbb{Z}_q[X]/(X^{128}+1)$ with $q=4{,}294{,}966{,}337$.

Before any privacy claim matters, a payment system must keep one promise: **nobody can create money**. The ring signature makes that hard to check. It hides *which* of 1,024 keys is being spent — that is the privacy — and the same hiding removes the ledger's ability to ask "what is that note worth?". A spend says "I am moving 1,000,000,000 atoms"; nothing in the signature alone says the note behind the proof ever held that.

This module is the story of the fix: a first attempt was broken, the replacement is the class row, its soundness argument has assumptions and error floors, and an independent review checked it on 2026-12-04.

## The idea in one paragraph

A spend is a signed claim: "I am moving $V$ atoms out of a note I own." Two questions hide in that sentence. Does the arithmetic add up — do the declared inputs equal the declared outputs plus the fee? And is the claim true — is $V$ really the value of a note the spender can open? The first is **balance**, and anyone can answer it with a calculator. The second is **binding**, and it needs the ledger *and* the proof: the ledger knows what each note is worth, while the proof is the only object that knows which note it opened. A system with balance but no binding is a ledger that politely accepts well-formed lies.

## The note model

A note is the record an output creates:

| Field | What it is |
|---|---|
| `key` | $k=4$ polynomials in $R_q$, i.e. $4\times 128$ coefficients mod $q$ (2,048 bytes) |
| `value` | an integer number of **atoms**, the base unit; at most `MAX_ATOM` |
| `hint` | optional bytes (at most 2,048) for one-time addressing; empty in the simple case |

The canonical frame is

```
note_frame = SPEND_TAG || u16(2048) || key_bytes || u16(8) || u64le(value)
             [|| u16(len(hint)) || hint]        # only when the hint is non-empty
```

and the note's identity is `SHA256(note_frame)` (a block reward gets a height-scoped variant so identical rewards stay distinct). Because the frame determines `output_id`, is carried in the signed transaction message, and `output_id` is committed in the state root, the key and value are committed: no one can later claim a note said something else.

The value bound is not cosmetic. With

$$\texttt{MAX\_ATOM} = q // 2 = 2{,}147{,}483{,}168,$$

every allowed value has an unambiguous integer meaning below $q/2$; at or above it, an integer comparison and a modular comparison can disagree, and $V$ becomes indistinguishable from $V+q$. The chain enforces the bound for inputs, outputs and fees.

## What the ledger records

The ledger is a set, not a list of spends:

- `outputs`: note identity $\to$ note (key, value, hint). This is the money.
- `spent_tags`: the tags already published. A key can be spent once, so one tag per key suffices.
- the **ring pool**: every key that may appear as a ring member. It grows whenever an output pays a key it does not already hold, and anyone can pay any key.
- `note_values`: derived state, a map from key to the *set of values ever paid to that key*, rebuilt from `outputs` rather than trusted from a caller.

The derived map is legitimate because of a property from [[Linkable Tags]]: the tag is a function of the key, and a key is spendable once. So while a key is spendable, every note ever paid to it is unspent. "The ledger records value $V$ under key $P$" and "the key $P$ holds an unspent note worth $V$" coincide — which lets a verifier reason about values without tracking individual notes, something a ring signature cannot do. What the ledger does **not** record is which ring member a proof opened; that is the point of the ring, and the fact this module works around.

## The trust question

> **Can a spend declare a value it does not hold?**

Before value binding, the answer was yes, and the reason is visible in the balance rule:

$$\sum_i \text{in}_i \;=\; \sum_j \text{out}_j \;+\; \text{fee}.$$

The right-hand side is fixed by the outputs the transaction creates and its fee. The left-hand side is a list of numbers the **spender** chooses. Those numbers are inside the signed message, so the prover signs the lie honestly rather than having it attached afterwards — the signature genuinely authorises the exact claim, including the false number. The ring proof then says only "one of these 1,024 keys is mine". It does not say which one, and it says nothing about what that key is worth.

## The inflation attack

Here is the attack as the project's regression suite stages it. A spender owns one note worth **4,000 atoms**, claims an input of **1,000,000,000 atoms**, pays **999,999,990** to a key they control, and leaves a **10-atom fee**:

$$1{,}000{,}000{,}000 \;=\; 999{,}999{,}990 \;+\; 10.$$

Every number is legal: $1{,}000{,}000{,}000 < \texttt{MAX\_ATOM}$, the output is in $[0,\texttt{MAX\_ATOM})$, the fee is in $[0,\texttt{MAX\_ATOM})$. The proof is genuine — the spender really can open one member — and the message is signed, balance included.

On a ledger without binding, nothing stops it. The chain records a new note of 999,999,990 atoms and marks the 4,000-atom input spent. Before the spend, 4,000 atoms were spendable; after it, 999,999,990 (recipient) + 10 (fee) are: the money supply has grown by **999,996,000 atoms** out of a well-formed sentence.

This is not a thought experiment. `tests/test_testnet_inflation_regression.py` records that, before the fix, such a spend was "built by the real prover, accepted by the real verifier, admitted by `Chain.submit`, and mined into a block"; `docs/VALUE-BINDING.md` §1 describes the same event from the design side — "the recipient held coins that were never minted."

## Balance is not binding

| | Balance | Binding |
|---|---|---|
| The question | Do the declared numbers add up? | Is each declared number the value of a real note under the opened key? |
| What is checked | an integer equation over declared inputs, outputs and fee | a relation involving the opened witness and the ledger |
| Who can check it | anyone holding the transaction | only the verifier, with the ledger and the proof |
| What it catches | typos, double-counting, conservation slips | inflation |
| What it misses | every well-formed lie | — |

A signed cheque is the analogy: the signature proves the account holder wrote it, the amounts are internally consistent, and neither proves the account holds the money. The ledger's conservation identity is no help either — the project's record of the 2026-12-03 review (D14) put it in one sentence: it balances exactly "because it is exact arithmetic over *declared* numbers." A check that adds the spender's numbers to other numbers does not check that those numbers exist.

## Why a ledger-side check alone cannot fix it

The tempting fixes fail for one structural reason: they check the ledger *beside* the proof, but the proof is the only object that knows which note it opened.

- **"Check that the ring contains a key holding the declared value."** The spender chooses the ring from a permissionless pool. Include a genuine holder as a decoy, open a different member — the check passes, the opened note is unaudited.
- **"Require every ring member to hold the declared value."** This does connect ring and value, and it also collapses the anonymity set to the holders of exactly that value (the effective set $n_V$) — a privacy design decision, not a free fix. [[31 - Amounts Public, Recipients Private]] covers why $n_V$ is a product decision.
- **"Check the opened key's value."** The verifier does not know the opened key. If the proof told it, the ring would no longer be a ring.
- **"Check the balance more carefully."** Still the same equation over the same declared numbers.

So every correct fix has the same shape: **the ledger's answer must become part of the statement the proof is over.** The proof must be unable to verify unless the value it claims is the value the ledger records for the note it opened. That is the class row of [[24 - The Class Row]]. [[23 - The Shift That Failed]] is the story of a first attempt that looked like exactly this — and failed for a reason worth learning.

## Worked example

**(a) A small ledger.** Notes worth 4,000, 7 and 11 atoms. The honest spend of the first pays 3,990 and a 10-atom fee: $4{,}000 = 3{,}990 + 10$, and it is true.

**(b) The attack's arithmetic.** Input 1,000,000,000; output 999,999,990; fee 10.

$$1{,}000{,}000{,}000 = 999{,}999{,}990 + 10. \quad\checkmark$$

The input is below the bound:

$$1{,}000{,}000{,}000 < 2{,}147{,}483{,}168, \quad\text{and}\quad 2 \cdot 2{,}147{,}483{,}168 = 4{,}294{,}966{,}336 = q - 1,$$

so `MAX_ATOM` is exactly the largest integer strictly below $q/2$: no allowed value can be confused with itself plus $q$.

**(c) What the network gains.** Real atoms before: 4,000. Spendable after, if accepted: 999,999,990 to the recipient plus 10 to the miner = 1,000,000,000. Increase:

$$1{,}000{,}000{,}000 - 4{,}000 = 999{,}996{,}000\ \text{atoms},$$

about 250,000 times the value the spender actually owned.

**(d) The fix refuses it, cheaply.** The chain derives the spender's class component from the anchor ledger: the ledger says "4,000 atoms", the spend says "1,000,000,000", so the component is the constant $1$ and the spend is refused at admission. `tests/test_value_binding_is_fixed.py` pins that the builder raises `"does not hold the value this spend declares"` before any proof work; `tests/test_testnet_inflation_regression.py` runs the slow version with a genuine proof over the attacker's own lying statement.

## Exercises

1. Define **balance** and **binding** in one sentence each. Which one is an equation, and which one is about a witness?
2. A spend declares 900 atoms and pays 850 plus a 50-atom fee. Does it balance? If the system has no binding, is that enough to make the spend safe? Explain in two sentences.
3. A note holds 4,000 atoms. An attacker declares 1,000,000,000, pays 999,999,990 to a second key, and leaves a 10-atom fee. (a) Verify the balance equation. (b) Compute how much the network's spendable value increased. (c) Why does `MAX_ATOM = q // 2` allow 1,000,000,000 but forbid 3,000,000,000?
4. Why is it not enough to check that the *ring* contains a key whose note holds the declared value? Describe the attack that satisfies the check and still steals.
5. Run `python -m pytest -q tests/test_value_binding_is_fixed.py`. Report what each test pins in one line, and say which of the three tests would have caught the 4,000-atom attack.
6. Explain why the fee is included in the balance identity, and why the fee bound matters for binding even though a fee is not a note.

## Answers

1. **Balance** checks that declared input values equal declared output values plus the fee — an integer equation over numbers the spender wrote. **Binding** checks that each declared input value is the value of a note the proof actually opened — a statement about a witness and the ledger. Balance is arithmetic; binding is about existence of a real note.
2. Yes: $900 = 850 + 50$. No. Balance only says the spender's own numbers agree; nothing connects the 900 to a note that exists. Without binding, a spend claiming 900 against a 4-atom note balances just as well as an honest one.
3. (a) $1{,}000{,}000{,}000 = 999{,}999{,}990 + 10$. (b) Before: 4,000 spendable; after: 999,999,990 + 10 = 1,000,000,000 spendable; increase 999,996,000 atoms. (c) `MAX_ATOM = q // 2 = 2,147,483,168` keeps every allowed value strictly below $q/2$, so a value and the same value plus $q$ can never be confused as integers. 1,000,000,000 is below the bound; 3,000,000,000 is above it and is refused, because at that size modular coincidence could make the ledger's value class and the proof's arithmetic disagree.
4. The spender includes a genuine holder of the declared value among the 1,024 ring members and opens a *different* member. The ring proof hides which member was opened, so the ring-side check passes while the opened note is not the one holding the value. The spender chooses the ring, so this is always arrangeable.
5. Three tests: (i) no witness exists for a member the ledger does not record at the declared value — the attempt raises inside the prover; (ii) the builder refuses the declaration by name before any proof work; (iii) the class component is a pure function of the anchor ledger, so a peer cannot supply its own. (i) and (ii) are the ones that would have caught the 4,000-atom attack; the file's docstring says it is the inverse of the old break it used to assert.
6. The fee is real value that leaves the inputs for the miner, so an identity that ignored it would not conserve value. The fee bound matters because the fee is subtracted in the same arithmetic that must remain an integer equality below $q/2$; an out-of-range fee could turn a congruence into a wrap and break the "no-wrap" premise of the unwired range layer (Lesson 25).

## Where this lives in the code

- `radix_core/candidate_b/lattice/spend.py` — `Output` (the note: `key`, `value`, `hint`), `Output.encode` (canonical note frame), `_message` (the signed message carrying `input_values`), `Spend.balanced`.
- `radix_core/candidate_b/lattice/params.py` — `SMILE`: modulus, $d=128$, $k=4$, $\ell=13$; `MAX_ATOM` is `SMILE.modulus // 2` in `radix_core/candidate_b/lattice/value_binding.py`.
- `radix_testnet/chain.py` — `note_values()` (derived key-to-values map), `_check_spend` (bounds, tags, balance, then the proof), `_apply` (block-level anchor snapshot).
- `radix_testnet/tagged.py` — `TaggedSpend`, `build_tagged_spend`, `value_bound` (chain-side statement derivation), `verify_tagged_spend`.
- `docs/VALUE-BINDING.md` §1 — the original defect in the design note's own words (the file is SUPERSEDED because its construction was later broken; §1 still records the right problem).
- `docs/CONSENSUS-SPEC.md` §8.2 — the normative value-class rule; `docs/DECISIONS.md` D9 — amounts stay public.
- Tests: `tests/test_value_binding_is_fixed.py` (fast), `tests/test_testnet_inflation_regression.py` (slow, real proofs, both backends), `tests/test_testnet_value_binding.py` (bounds and statement derivation).

## Checkpoint

1. What are the three fields of a note, and which bytes make it a note?
2. Write the balance identity from memory and say what it proves — and what it cannot prove.
3. Walk through the 4,000-atom attack out loud: which numbers are legal, which equation passes, and what is created.
4. Why can the ledger not simply look up the value of the note a proof opened, and where must the fix therefore live?
