---
title: The Shift That Failed
tags: [lesson, module-4]
---

# 23 - The Shift That Failed

## What you will be able to do

- Write the retired adjusted-ring rule $K_j = P_j - g\cdot V$ and say what the public shift $g$ is.
- State the **inhomogeneous module-SIS** assumption the construction added and the reduction that was supposed to justify it.
- Carry out the planted-key attack in three lines of algebra and explain why it needs no lattice computation at all.
- Give the reproduction numbers and explain why the ledger still reported `consistent: true`.
- Name the three sentences in the old argument that fail, and the threat-model assumption they share.
- Explain the project's done-when rule and what replaced the construction.

## Before you start

- [[22 - What Value Binding Means]] — notes, the balance identity, and the difference between balance and binding.
- [[17 - The Statement, the Tag and the Class Row]] — the proved matrix and the tag. [[20 - The Extraction Theorem]] — extraction, and the word "relaxed".
- [[The Set Membership Proof]] — the ring construction this all sits on.
- Read `docs/VALUE-BINDING-REVIEW.md` alongside this lesson; it is the review of record and the source of every number below. `docs/VALUE-BINDING.md` is the retired design note, marked SUPERSEDED.

## Why this matters

This is the most useful failure in the project. A construction was built, implemented, tested, shipped and described as sound in nine documents — and it did not bind value at all. An independent review broke it in a day. The algebra was fine: the hard problem the design added was never touched. The failure was in the threat model, in the sentence "the cheater must open a real key".

## The idea in one paragraph

The first fix said: shift every ring member down by the declared value, so that only a key that genuinely holds that value keeps a key the spender can open. That sounds like binding. But the spender chooses which keys go in the ring, and the ledger lets anyone pay any key. So the attacker picks the secret first, computes the key they *can* open, then adds the declared value back on and gets that key paid one atom. The verifier's own rule — "subtract the declared value from members that do not hold it" — hands the attacker back exactly the key they started with. A genuine proof verifies against it. No assumption is broken; the attacker simply built the statement.

## The construction that was shipped

The public shift $g$ is a list of $k = 4$ polynomials in $R_q$, derived from public constants:

```
SHAKE256(b"radix/b/value-shift/v1" || u64le(q) || u32le(d) || u32le(k))
```

read as little-endian 32-bit words reduced modulo $q$. There is no trapdoor and no setup; every node derives the same bytes. $g\cdot V$ means multiplying each polynomial by the constant $V$ coefficient by coefficient, and adding two keys means adding coefficient by coefficient.

For an input declaring value $V$, the verifier adjusted each ring member:

$$K_j \;=\; \begin{cases} P_j & \text{if the ledger records a note of value } V \text{ under } P_j,\\[2pt] P_j - g\cdot V & \text{otherwise.}\end{cases}$$

The signature was checked against the adjusted ring $(K_1,\dots,K_{1,024})$ instead of the referenced ring $(P_1,\dots,P_{1,024})$. The tag was untouched: it stayed $T = A'\cdot s$, so double-spend detection was unchanged. Both sides derived $K$ from public data — the referenced ring, the declared `input_values` inside the signed message, and the anchor state's value classes — and the chain **ignored** any statement the builder recorded, recomputing it itself in `tagged.value_bound`. The protocol trusted its own derivation, not the prover's copy. That is why the failure was so instructive: the derivation itself was the attack surface.

The intended argument had two cases:

1. If the opened member $K_\iota = P_\iota$, the spender opened a real key whose note the ledger records at value $V$. The declared value is genuine.
2. Otherwise $K_\iota = P_\iota - g\cdot V$. "The owner of $P_\iota$ (if any) knows a short $p$ with $A\cdot p = P_\iota$, so $x = s - p$ is a short solution of $A\cdot x = -g\cdot V$ and $A'\cdot x = 0$." Finding such an $x$ was the added hardness assumption; an honest spender never needs one.

That quoted sentence is from `docs/VALUE-BINDING.md` §2.3, and it is the whole argument. It has three separate problems.

## The assumption it added

A **SIS** (Short Integer Solution) instance asks for a short vector $x$ with $A\cdot x = 0$ over the ring. This construction needed an *inhomogeneous* variant: a short $x$ with a fixed public target,

$$A\cdot x \;=\; -g\cdot V, \qquad A'\cdot x \;=\; 0.$$

That is, "invert the public key map on $g\cdot V$, with a short vector". It looked plausible: $g$ is a hash output with no structure, $V$ is a small scalar multiple of a known vector, and solving $A\cdot x = t$ for random $t$ is the standard SIS problem up to the random target. The code's own docstring called it a new assumption on top of the ring signature's and recorded that it was "not independently reviewed" — in hindsight, the most honest sentence in the module.

The review added a criticism of the assumption's *statement* rather than its hardness: the attacker may choose $V$ as well as $x$, so the relevant problem is the joint search for a short $(x,V)$ with $A\cdot x = -g\cdot V$ — a homogeneous instance of the same family, not the fixed-target instance the note priced. That is a real gap. It is not the break.

## The review, and the sentence that fails

The review of record is dated 2026-12-03 and lives in `docs/VALUE-BINDING-REVIEW.md`. Its verdict: **broken; it does not bind value.** A spend can declare any value below `MAX_ATOM` against a key holding one atom (or none), produce a proof with the real prover, and be accepted by the real verifier and by `Chain.submit` and `Chain.mine`.

The three-part sentence fails as follows:

1. **$A'\cdot x = 0$ does not follow.** Writing $x = s - p$ gives $A'\cdot x = T - A'\cdot p$. But $T = A'\cdot s$ is the tag the prover chose; the expression is zero only if the prover used the tag of $P_\iota$ — which requires knowing $p$. A cheater has no reason to, and the protocol does not force it.
2. **$p$ need not exist.** Decoys are sampled uniformly and have no known short preimage; and the fatal case is a key the adversary creates, which need not have one. The reduction needs the *existence* of $p$, and the adversary is free to deny it.
3. **The cheater need not open a fixed key at all.** This is the break. The ring is chosen from a permissionless pool. The cheater picks a short $s$, computes $K = A\cdot s$, and arranges for

$$P \;:=\; K + g\cdot V \;=\; A\cdot s + g\cdot V$$

to be a pool key. The verifier derives $K = P - g\cdot V = A\cdot s$ for that member and checks the proof against exactly the key whose witness the cheater holds. There is no $x$ anywhere: the cheater did not invert anything; they **constructed the statement**.

The attack is five steps:

1. Choose a target $V$ in $(0, \texttt{MAX\_ATOM})$ and any short secret $s$ from the ordinary key-generation distribution.
2. Compute $K = A\cdot s$ and the planted key $P = K + g\cdot V$.
3. Get $P$ into the ring pool by paying it any amount other than $V$. A **0-atom output is enough**, because output values are allowed in $[0,\texttt{MAX\_ATOM})$.
4. Build an ordinary tagged spend whose ring contains $P$ and 1,023 other pool keys, declaring `input_values = (V,)`, paying $V-1$ to the attacker and a fee of 1. The "secret" is $s$; the "public key" is $P$.
5. `Chain.submit` derives the same adjusted ring, the real verifier accepts, and `Chain.mine` puts it in a block. The balance rule is exact over declared numbers, so it balances.

The prover's own sanity check — that the secret opens the claimed statement member — passes, because the statement member *is* $A\cdot s$. The pool does not save the verifier: `_check_spend` requires the ring to name 1,024 distinct **pool** keys, but the pool grows with every output that pays a new key, an output key is any canonical key, and there is no ownership, age or provenance restriction on a ring member.

## How it was reproduced, and what it created

The review built and ran it end to end: Python reference prover and verifier, depth 2, $q = 4{,}294{,}966{,}337$. Genesis paid a faucet key 4,000 atoms and the planted key 1 atom. The spend declared $V = 1{,}000{,}000{,}000$, paid $999{,}999{,}999$, and left a fee of 1.

| Observation | Value |
|---|---|
| Proof built by the real prover | 36.4 s (CPython; the attack itself is one ring addition) |
| Chain-derived member for the planted key equals $A\cdot s$ | yes |
| Real verifier verdict | accepted |
| `Chain.submit`, then `Chain.mine` | accepted, mined in block 1 |
| `created_atoms` before → after | 4,001 → 1,000,004,000 |
| Atoms created from a 1-atom note | **999,999,999** |
| `total_supply()['consistent']` | **true** |

The accounting identity still reported consistent because every term is a declared number: the spend declares 1,000,000,000, creates a 999,999,999 note, and leaves a 1-atom fee, so the identity — notes created plus treasury plus burned, minus spent, against genesis plus minted — is satisfied by construction. The review put it plainly: "the conservation identity cannot be the check here; it was never able to be."

The per-transaction ceiling was `MAX_ATOM - 1` atoms; each iteration needed a fresh secret and a fresh planted key, and the minted coins paid for the next plant. The test suite's blind spot is the other half of the story: every cited regression forged against the spender's **own** key, where the adjusted key has no witness and the prover correctly refuses. That is a real property, and it still holds. It is not value binding. The suite was green because no test planted a key.

## How it was fixed, and why by replacement

The fix landed the same day, recorded as D14 in `docs/DECISIONS.md`: **P0-1b, the class row.** The public shift is gone. The proved matrix becomes

$$M = [\,A\;;\;A'\;;\;0\,]$$

— the key rows, the tag row, and one identically zero row — and each ring member is $(pk_j, T, b_j)$, where $b_j$ is the constant $0$ if the anchor ledger records a note of the declared value under that member, and the constant $1$ otherwise. There is no derivation that maps a key plus a declared value to a key the attacker can construct. [[24 - The Class Row]] is the mechanism; [[25 - The Soundness Proof Tour]] is the proof.

Why replace instead of patch? Because the shift *is* the seam. Any rule of the form "derive from the declared value a key the proof should open" can be run backwards by someone who chooses their own secret: choose the key you can open, then add the derivation's target to get a key you can plant. The fix had to change what the proof is *about*, not how the verifier transforms its input.

The cost was a hard fork: protocol version 3, envelope version 6, a new genesis, and 22,528 → 23,296 bytes per proof. The claim that the construction was now safe was *not* made: three adversarial reviews ran the same day, and an independent cryptographer's review followed on 2026-12-04 ([[26 - The Fourth Review]]).

## The lesson about threat models

The reduction was not a false statement about its own case. If a cheater opens a pre-existing key $P_\iota$ that has a short preimage $p$, and the statement is adjusted by $V$, then the algebra really does force a solution to the inhomogeneous problem. That case is sound in its own algebra. The deployed protocol never forced it. Three things were assumed and none enforced:

1. **The adversary opens a key that existed before the attack.** False: the adversary creates the key as part of the attack.
2. **Opening a fixed key is the only way to make a verifying proof.** False: the prover's best strategy is to construct a statement it already has a witness for.
3. **Being in the ring pool says something about provenance.** False on a permissionless ledger: any key can be paid, and a 0-atom output is enough.

This is the general lesson. A construction can be sound in its own algebra and still fail because the verifier's statement was attacker-influenced. The thing to review is not only the equation but **who chooses the inputs to the equation**. The tests also encoded the author's assumption, which is why a green suite was compatible with a broken protocol. The review's own header is careful about what it is: an independent technical review by an AI agent with no signing key, explicitly not a substitute for a human professional audit.

**The project's done-when rule.** The same review cycle recorded the rule that governs closure: an item is ticked only when its **literal** done-when is satisfied, and "a tick that survives an unmet done-when is worse than an open item, because it stops anyone from looking" (`docs/C-SECTION-REVIEW-2026-12-03.md`). D14 therefore states the consequences rather than softening them: M0 "Safe to demo" was reopened, P0-1 was reopened, and the anti-inflation claim was withdrawn from `README.md`, `STATUS.md` and the decision record. The replacement was accepted only once the attack had been demonstrated and then made impossible — not because the new argument sounded better.

## Worked example

**(a) The construction, in toy integers.** Let the key map be multiplication by $A = 7$, the honest secret be $s = 3$, the public shift be $g = 5$, and the declared value be $V = 100$. The attacker computes

$$K = A\cdot s = 21, \qquad P = K + g\cdot V = 21 + 500 = 521.$$

The verifier derives $P - g\cdot V = 521 - 500 = 21 = A\cdot s$ and checks the proof against 21 — the key the attacker can open. No inversion of $7$ was needed. (In the toy every target has a preimage; at real parameters it is a module matrix and the point is not that inversion is impossible, but that the attack never attempts it.)

**(b) The two spends side by side.**

| | Honest spender | Cheater |
|---|---|---|
| Key in the ring | $P_\iota$, paid $V$ honestly | $P = A\cdot s + g\cdot V$, paid 1 atom |
| What opens | $P_\iota$ | $P - g\cdot V = A\cdot s$ |
| Proof | genuine | genuine |
| What differs | the verifier derives the statement the spender proved | the verifier derives the statement the cheater proved |

The last row is the whole failure: the verifier did derive the statement itself, but the attacker had arranged for that derivation to output the attacker's key.

**(c) The reproduction's arithmetic.** Genesis: $4{,}000 + 1 = 4{,}001$ atoms. The spend declares $V = 1{,}000{,}000{,}000$, creates an output of $V - 1 = 999{,}999{,}999$, and pays a fee of 1:

$$1{,}000{,}000{,}000 = 999{,}999{,}999 + 1.$$

`created_atoms` after the block: $4{,}001 + 999{,}999{,}999 = 1{,}000{,}004{,}000$. The delta, 999,999,999, is the "minted from nothing" figure in the project record. The declared input is legal because $1{,}000{,}000{,}000 < \texttt{MAX\_ATOM} = 2{,}147{,}483{,}168$.

**(d) The reduction's own algebra, even in its case.** Suppose the cheater *did* open a pre-existing key $P_\iota$ with short preimage $p$, and set $x = s - p$. Then

$$A\cdot x = A\cdot s - A\cdot p = (P_\iota - g\cdot V) - P_\iota = -g\cdot V, \quad\checkmark$$

but

$$A'\cdot x = A'\cdot s - A'\cdot p = T - A'\cdot p,$$

which is zero only if $T = A'\cdot p$ — the tag of the key it claims not to know. So even under its own assumption the second half of the claimed conclusion does not follow; and the assumption itself is avoidable, because the attacker never opens $P_\iota$.

## Exercises

1. Write the adjusted-ring rule and define every symbol. Given $K$, $g$ and $V$, compute the planted key $P$; given $P$, $g$ and $V$, recover $K$. Why is this reversible and what does that mean for binding?
2. State the inhomogeneous module-SIS assumption in one sentence, and say why the review argued the relevant problem is the joint search over $(x,V)$.
3. Of the three failures in the old reduction, which is fatal even if the ring were restricted to keys that existed before the attack? Which is fatal on a permissionless ledger specifically?
4. Recompute the reproduction: genesis 4,001, planted key 1 atom, $V = 1{,}000{,}000{,}000$, output $V-1$, fee 1. Show the balance equation, the `created_atoms` total and the delta. Why did `total_supply()` still report consistent?
5. Run `python -m pytest -q tests/test_value_binding_is_fixed.py`. What do the three tests pin, and why is `tests/test_testnet_inflation_regression.py` a stronger statement?
6. Why do "restrict ring members to keys above some age" and "require the opened key to be a pool key" fail to fix the attack?
7. State the done-when rule in your own words. Name the three consequences D14 records for P0-1 and the anti-inflation claim.

## Answers

1. $K_j = P_j$ if the anchor ledger records value $V$ under $P_j$, else $K_j = P_j - g\cdot V$; $P_j$ is the referenced pool key, $g$ the public shift (four polynomials from a SHAKE256 stream), $V$ the declared input value. $P = K + g\cdot V$ and $K = P - g\cdot V$ are one operation with opposite signs, so anyone who knows a key they can open can manufacture a key whose adjusted form is that key. That is why the derivation cannot bind: the attacker can invert it, so it is not a constraint on the witness.
2. "There is a short vector $x$ with $A\cdot x = -g\cdot V$ and $A'\cdot x = 0$ for the fixed public target $g\cdot V$." The cheater also chooses $V$, so the actual problem is to find a short pair $(x,V)$ with $A\cdot x = -g\cdot V$ — a homogeneous instance of the same family, different from the priced fixed-target one. The point is not that this is easy; it is that the attack uses neither.
3. The $A'\cdot x = 0$ half survives even with pre-existing keys: the tag is the prover's own, so the claimed zero does not follow unless the prover knows the key's tag, which is what the argument was trying to avoid assuming. The permissionless-ledger failure is the third — the cheater creates the key and never opens a fixed one. The "$p$ need not exist" point bridges them.
4. Balance: $1{,}000{,}000{,}000 = 999{,}999{,}999 + 1$. After the block, `created_atoms` $= 4{,}001 + 999{,}999{,}999 = 1{,}000{,}004{,}000$, so the delta is $999{,}999{,}999$. It reported consistent because the identity sums declared numbers: the spend's declared input matches the created output plus fee, and every other term is unchanged. A conservation identity over declared numbers cannot detect that the declared input was never funded.
5. The three tests pin: (i) the prover refuses a member the ledger does not record at the declared value (the inverse of the old break); (ii) the builder refuses the declaration by name before any proof work; (iii) the class component is a pure function of the anchor ledger, so a peer cannot choose it. The slow regression is stronger because it constructs the attack's *best* case — a genuine proof over the attacker's own lying statement — and shows the real verifier and chain refuse it, in both Python and Rust. The fast test shows the lie cannot be built through the ledger-aware path; the slow one shows it cannot verify even if built.
6. Age restriction: the attacker waits, and the planted key can be funded long before use. Requiring the opened key to be in the pool: the planted key is in the pool — that is step 3 of the attack — because anyone can pay any key. Neither touches the real problem: the verifier's derivation maps the planted key to a key the attacker can open.
7. An item is ticked only when its literal done-when is satisfied; a tick that survives an unmet done-when is worse than an open item because it stops anyone from looking. D14 records that M0 "Safe to demo" was reopened, P0-1 was reopened, and the anti-inflation claim was withdrawn from `README.md`, `STATUS.md` and the decision record.

## Where this lives in the code

- `radix_core/candidate_b/lattice/value_binding.py` — the retired shift: `VALUE_SHIFT_TAG`, `shift`, `adjusted`, `adjust_ring`. A comment divider marks it **RETIRED** and says nothing in the consensus path calls it; the P0-1b class-row helpers live below the divider.
- `docs/VALUE-BINDING.md` — the retired design note, marked **SUPERSEDED 2026-12-03**; §2.1–2.3 contain the construction and the argument that failed.
- `docs/VALUE-BINDING-REVIEW.md` — the review of record: §1 the defect in one paragraph, §2 the attack and the run, §4 why the accounting still said consistent, §7 the reproduction script.
- `tests/test_value_binding_is_fixed.py` — formerly `tests/test_known_broken_value_binding.py`; it used to assert the forgery succeeded and now pins that it cannot be built.
- `tests/test_testnet_inflation_regression.py` — the slow end: real proofs, both backends, real verifier and chain.
- `radix_testnet/tagged.py` — `value_bound` (the chain derives the statement itself); its docstring still uses the retired vocabulary as history.
- `docs/DECISIONS.md` D14 — the defect, the reproduction, the consequences and the replacement; `docs/C-SECTION-REVIEW-2026-12-03.md` — the done-when rule.

## Checkpoint

1. Write the adjusted-ring rule from memory and explain, without algebra, why it sounded like binding.
2. What is the inhomogeneous module-SIS assumption, and why did the attack never touch it?
3. Walk through the planted-key attack: which three values does the attacker choose first, and what does the verifier derive?
4. What did the review reproduce, and why did the conservation identity not notice?
5. What was reopened and withdrawn under the done-when rule, and what replaced the construction?
