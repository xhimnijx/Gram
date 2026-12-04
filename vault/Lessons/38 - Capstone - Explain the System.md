---
title: "Capstone: Explain the System"
tags: [lesson, module-6]
---

# 38 - Capstone: Explain the System

## What you will be able to do

- Explain Gram to a friend in the order it was built: maths, ring, proof, value binding, system,
  assurance.
- Answer ten exam-style questions correctly and without overclaiming.
- Choose what you would audit first, and defend the choice in two sentences.
- Write a single paragraph about the project that a stranger could read and that is still honest.

## Before you start

You have finished modules 0–5 and Lessons 34–37. Keep [[Claim to Evidence Map]],
[[Status and Honest Limitations]] and [[26 - The Fourth Review]] beside you as the honesty check. This
capstone assumes the details; it tests whether you can rebuild the argument without them.

## Why this matters

The last skill is not knowing more; it is saying what you know without inflating it. A hireable,
trustworthy engineer can explain a system's guarantee, its assumptions and its gaps in the same
breath. That is what this lesson practises.

## The idea in one paragraph

Teach it back in six layers: the arithmetic that makes the objects, the ring that makes the
arithmetic fast, the proof that makes the statement checkable, the binding that makes value real, the
system that makes it a chain, and the assurance that says how much of it you are allowed to believe.
If any layer is missing from your explanation, the friend will believe more than the project can
support.

## The teach-back checklist

Work down the list without notes. If you stall, open the lesson named in brackets; do not read the
answer first.

**Maths**
1. What "mod $q$" means, and why $7^{20}\bmod17$ is easy by repeated squaring. [01]
2. Why a polynomial is a vector of coefficients, and what an irreducible factor is. [02, 06]
3. What the $\ell_2$ and $\ell_\infty$ norms measure, and why "short" is the whole game. [03, 10]

**The ring**
4. Why $q=4{,}294{,}966{,}337$ and $\mathrm{ord}_{256}(q)=4$ force $R_q$ to split into 32 quartic field slots. [08]
5. What goes wrong at a fully split modulus — the challenge difference, the slot-constancy problem. [08, 21]
6. What SIS/M-SIS asks, and why a random-looking matrix can hide a short secret. [09, 15]

**The proof**
7. What a ring signature proves, and what linkability adds. [16, 17]
8. Walk the prover and verifier: commitments, $c'$, responses, $h$, $\omega$, the final identity. [18]
9. Why $1{,}024$ members is $32^2$ and what the recursion folds. [19]
10. What the extractor gives — the *relaxed* relation — and why that word matters. [20, 37]

**Value binding**
11. The inflation attack: declare $10^9$ atoms against a 4,000-atom note; why balance passes. [22, 36]
12. The class row: $M=[A;A';0]$, constant components from the ledger, $0=c^*b_\iota$. [24, 37]
13. Why the tag $T=A's$ gives one spend per key, and why a second distinct tag is refused. [21]

**The system**
14. Notes, spends, fees, anchors, and what the signed message covers. [27]
15. Blocks, proof of work, LWMA difficulty, maturity, genesis identity. [28]
16. Addresses (`gram1…`, 2,749 characters), accounts, view keys, one-time addressing. [30]
17. What privacy is delivered (recipient unlinkability), what is not (public amounts, sender set $n_V$), and why. [31]

**Assurance**
18. What the test pyramid proves and what no test can prove. [34]
19. What the reviews found, including the broken constructions and the 2026-12-04 findings F1/F2. [26]
20. What remains unproven: A3, zero knowledge, C-17, no audit, no value, no deployment. [Status and Honest Limitations]

## Ten exam questions, with model answers

**1. Compute $7^{20}\bmod17$.** $7^2=49\equiv-2$; $7^4\equiv4$; $7^8\equiv16\equiv-1$; $7^{16}\equiv1$;
$7^{20}=7^{16}\cdot7^{4}\equiv4$.

**2. Why was $q$ chosen so that $\mathrm{ord}_{256}(q)=4$?** So $X^{128}+1$ factors into 32
irreducible quartics and each slot is the field $F_{q^4}$. A nonzero slot value is then a unit, so
the extractor's division by $c^*=c'-\tilde c'$ fails only if a slot value vanishes — about
$32/q^4\approx2^{-123}$ — instead of the split-modulus $\approx2^{-24.4}$ union bound. The same
parameter also makes slot-constant binaryness sound.

**3. Why must a class component be a constant 0 or 1?** The zero row gives $0=c^*b_\iota$. If
$b_\iota$ were an arbitrary polynomial and $c^*$ were a zero divisor (zero in some slots), the
product could vanish without forcing $b_\iota=0$ there, hiding the stamp. A constant 1 is a unit in
every field slot, so $b_\iota=1$ forces $c^*=0$, which the extractor excludes.

**4. What does the extraction lemma actually give?** Not $A_{\text{ext}}w=E_\iota$ but the relaxed
$A_{\text{ext}}s^*=c^*E_\iota$, conditional on SMILE knowledge soundness (A3) and with the extractor's
M-SIS branch excluded by A1. The repository cites, and does not prove, the theorem.

**5. Why is $T=A's$ sound where a separate sigma proof was not?** Because it is the *same witness*:
$s$ produces both the key $A s$ and the tag $A's$, and one Fig. 7–9 proof proves both blocks of
$[A;A']$ at once. The retired separate proof bound only a derived row, so a forger could choose a tag
and an opening it could produce without any secret. Same witness, no free response.

**6. What does the genesis hash commit to?** `1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`
— SHA-256 of the 130-byte genesis header, which covers the protocol version, height, previous hash,
allocation anchor, nonce, timestamp, target, and empty transaction/state roots. It does **not** commit
to the network magic. No third party has reproduced it.

**7. What does the Python/Rust differential harness prove, and what does it not?** That the two
implementations agree on the same statement and message: both directions accept real proofs, both
reject the same tampered inputs, and layer values (digests, transcripts, codec) are byte-identical
where compared. It does not prove soundness, and both sides share an author and a Python-built
statement; Rust has no chain codec, so it cannot check the ledger.

**8. What did the 2026-12-04 review find?** It could not break S1/S2, and confirmed the paper's
extraction relation, but found F1 — the missing knowledge-error floor $\approx2^{-120.6}$, so the
proven system is 121–124-bit, not 128 — and F2 — the tag reduction was stated against the wrong
matrix and under-priced for the both-forged case. F3–F7 were documentation currency, unprinted
extensions, latent Rust/Python divergences and defence-in-depth; Scope C (transport) and D
(structural) were not audited.

**9. Explain the privacy claim in one honest sentence.** Recipients are unlinkable through one-time
addresses and view keys, but amounts are public by decision D9, sender anonymity is the effective set
$n_V$ (ring members whose note holds the declared value), and network/timing privacy is not
addressed.

**10. Sort these into proven, conditional, unproven, not done:** the class-row construction; S1/S2;
A3; zero knowledge; C-17's 8-bit bound; an audit; confidential amounts. **Proven** (for shipped
parameters, on tested paths): the construction works in both languages and the checks are wired.
**Conditional:** S1/S2 on A1/A3/A4 with the error terms above. **Unproven:** A3 itself, zero
knowledge, the C-17 automorphism premise. **Not done:** an audit, confidential amounts (D9), network
privacy, deployment with value.

## Worked example: the paragraph, annotated

Here is a model answer to the final drill. It is one paragraph a stranger could read:

> Gram (the Python packages still say Radix) is a research prototype of a post-quantum,
> privacy-preserving payment system built on the SMILE ring signature over
> $R_q=\mathbb{Z}_q[X]/(X^{128}+1)$, with linkable tags for double-spend detection, a value-binding
> class row, a proof-of-work chain, wallets and a hybrid X25519 + ML-KEM-768 transport. On its tested
> paths it works: one-of-1,024 ring signatures verify in both Python and Rust, a declared input value
> is bound to a note by a class component the chain derives from its ledger, a second spend from one
> key is refused, and the genesis hash is reproducible from published bytes. None of that is an
> audit: there is no certification, transport and structural analysis were not audited, soundness is
> conditional on SMILE's extraction theorem, the proof-system floor is roughly 121–124 bits rather
> than 128, the structural premise C-17 is unproven, amounts are public, the effective anonymity set
> is $n_V$, and the software carries no value and is not deployed.

Now mark it up. "Works on tested paths" — true, with the tests named in Lesson 34. "Both Python and
Rust" — true, both directions. "Bound by a class component the chain derives" — true, and the
qualifier *the chain derives* is the load-bearing half. "Conditional on… floor… C-17" — the honest
limit, and F1/F2 are the review's own wording. "No value, not deployed" — required. Every sentence
that sounds like praise has a qualifier; remove any qualifier and the paragraph becomes a false claim.

## Exercises

1. Do the 20-prompt checklist from memory, out loud, in one sitting. Mark each prompt red.
2. **What would you audit first, and why?** Write a 150-word memo with a first, second and third
   priority and one sentence of justification each. Your answer must use the project's own open
   items, not generic security advice.
3. Write your own version of the honesty paragraph. It must contain: the construction, one tested
   guarantee, one conditional claim, one unproven item, and the no-audit/no-value sentence.
4. Find one sentence on the project's site or in a README that overstates (or that did overstate and
   was corrected), and rewrite it so a reviewer could not object. Explain what you changed.

## Answers

1. No model answer: red prompts are your reading list. A common failure is to explain the maths well
   and the assurance badly — the assurance half is the one this course is really for.
2. A defensible priority order: **first, A3** — SMILE knowledge soundness for this exact
   configuration (extended matrix, $e_1$ at $c^2$, the field regime, Fiat–Shamir for arbitrary
   statements), because every security claim is conditional on it and it is the largest external gap
   (C-5). **Second, the estimator claim's structural gap** — C-17's unproven automorphism premise and
   the ±15-bit generic-only band around 2^153.9, because a structural attack would void A1 itself.
   **Third, the wired/derived boundary** — the chain's ledger derivation, the class-component
   constants and the F5 divergences, because that is where the shipped code must be exactly right;
   these are cheap to check and were cheap to get wrong (the 2026-12-03 differential suite was dead).
   Audit scope C (transport) and D (structural) remain unreviewed and would come after the
   load-bearing assumptions.
3. Sample: any paragraph that names $M=[A;A';0]$ or the SMILE construction, gives one tested guarantee
   with its tests, states the A3 condition and the 121–124-bit floor, names one unproven item
   (C-17/zero-knowledge/no extractor), and ends "no audit, no value, not deployed".
4. Example: the outdated front-door text that once asked reviewers to study the retired public-shift
   construction — a reader following it would audit dead cryptography. Rewrite: point at
   `docs/SOUNDNESS-PROOFS.md` and the class row, and say the shift is a superseded record. The
   general test: every claim must name the artefact that would falsify it.

## Where this lives in the code

- `docs/SOUNDNESS-PROOFS.md`, `docs/AUDITS/2026-12-04-independent-cryptographer.md` — what is
  proven, conditional and open.
- `docs/CONSENSUS-SPEC.md` §8.2 — the normative value-class rule.
- `radix_core/candidate_b/lattice/setmembership.py`, `ring_signature.py`, `value_binding.py` — the
  proof and the binding.
- `radix_testnet/chain.py`, `tagged.py`, `wallet.py`, `p2p.py` — the shipped system.
- `tests/` and `tools/spec/*.mjs` — the assurance layers of Lesson 34.
- `PLAN.md` and `docs/BLOCKED.md` — the live open list (97 of 154 tracked items closed at the time of
  writing; C-5 and the audit items remain open).

## Checkpoint

1. Can you give the six-layer explanation in two minutes without notes?
2. Can you state S1 conditionally, with its assumptions named in the same sentence?
3. Can you say what the 2026-12-04 review changed about the security claim, in numbers?
4. Can you write the no-audit/no-value sentence without hedging it away?
