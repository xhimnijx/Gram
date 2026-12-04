---
title: "Course Map — From A-Level Maths to the Whole System"
tags: [lesson, course-map, index]
---

# Course map: from A-Level maths to the whole system

This folder is a **course**, not a reference. The rest of the vault (`C:\Radix\vault`) is the reference library:
each note goes deep on one mechanism. The 39 lessons here are sequenced so that someone who has finished A-Level
Maths — and remembers roughly what a logarithm is — can build the entire system in their head, one honest step at a
time, ending able to explain and defend every design decision and to say precisely what is proven, what is
implemented, and what is merely believed.

> [!info] The project's name
> The public name is **Gram** (addresses start `gram1`, ticker GRAM, base unit the *atom*). Older notes in this
> vault and every Python package still say **Radix** (`radix_core`, `radix_testnet`). Same project; the rename is a
> public-identity change, not a protocol change. This course uses "Gram" in prose and the real path names in code.

> [!tip] Short on time?
> Read [[Quick Start - 30 Minutes]] first: the mental model plus five five-minute stops that touch the whole
> system. Then pick a path below.

> [!warning] What this course is not
> It is not a security claim. Gram is a research prototype with no audit certification, no value, and no deployment.
> As of 2026-12-04 an independent cryptographer reviewed Scope A (value binding) and Scope B (SMILE and transcript)
> and could not break the value-binding argument, while finding a soundness-floor issue and several documentation
> currency issues (`docs/AUDITS/2026-12-04-independent-cryptographer.md`, summarised in [[26 - The Fourth Review]]).
> Transport and structural analysis were **not** audited. Lesson 26 and [[Status and Honest Limitations]] are
> required reading, not footnotes.

## Who this is for

- **You know A-Level Maths** (or equivalent): algebra, polynomials, matrices, probability, logs, basic calculus is
  *not* needed. You have written some code, or at least can read Python.
- **You want the whole thing**, not a tour: maths first, then cryptography, then the protocol, then the proof, then
  the system, then the assurance story.
- **You may be** a reviewer checking the claims, a student learning lattice cryptography by example, an engineer
  joining the project, or the author re-deriving what was built.

## Diagnostic: are you ready?

Try these five. Answers are at the end of [[01 - Numbers and Clocks]]. If you can do three, start at Lesson 06
(the algebra module) and use Lessons 01–05 as exercises; otherwise start at 01.

1. Compute $7^{20} \bmod 17$.
2. Divide $x^3 - 2x + 1$ by $x - 1$, and say what the remainder tells you.
3. Multiply $\begin{pmatrix}1&2\\3&4\end{pmatrix}\begin{pmatrix}0&1\\1&0\end{pmatrix}$.
4. A fair coin is flipped 10 times. What is the probability of exactly 10 heads?
5. If an algorithm takes $2^{10}$ steps per second, how long is $2^{40}$ steps?

## The seven modules

| Module | Lessons | You finish able to… | Time |
|---|---|---|---|
| **0. Mathematical toolbox** | 01–05 | Read every symbol used later; do modular arithmetic, polynomial algebra, matrix products, norms and probability confidently | 8–12 h |
| **1. The algebra of the ring** | 06–10 | Explain $F_q$, $R_q = Z_q[X]/(X^{128}+1)$, why it splits into 32 quartic slots, and what a short vector is | 12–16 h |
| **2. Cryptographic building blocks** | 11–15 | Explain hashing/transcripts, commitments, zero knowledge, rejection sampling, challenge spaces, and the hardness assumptions with their estimator prices | 12–16 h |
| **3. SMILE and set membership** | 16–21 | Follow the prover/verifier line by line, the recursion to 1,024 keys, the extraction theorem, and the tag argument | 14–18 h |
| **4. Value binding and the class row** | 22–26 | Explain why value binding was broken once, how P0-1b fixes it, what the proof assumes, its error terms, and what the fourth review found | 10–14 h |
| **5. The system** | 27–33 | Explain notes, transactions, the chain, the node, wallets, addresses, transport, privacy limits, SDKs and governance | 12–16 h |
| **6. Assurance and capstones** | 34–38 | Reproduce every claim with a command, stage attacks, read the soundness proof, and explain the system from memory | 8–12 h |
| **7. The coin as a coin** | 39 | Judge it against Bitcoin, Monero and Zcash with the real stats, the genuine wins and the honest losses | 1 h |

Total: roughly **75–105 hours** for a careful first pass. Nobody finishes this in a weekend; the design is not a
weekend design either.

## The lessons

### Module 0 — Mathematical toolbox
- [[01 - Numbers and Clocks]] — integers mod $q$, division, powers, groups in disguise.
- [[02 - Polynomials and Factoring]] — polynomial arithmetic, roots, irreducible factors, why factoring matters.
- [[03 - Vectors, Matrices and Norms]] — linear maps, dot products, $\ell_2$ and $\ell_\infty$, geometry of short vectors.
- [[04 - Probability, Randomness and Gaussians]] — expectation, variance, birthday collisions, union bound, why sampling from a bell curve.
- [[05 - Functions, Algorithms and Failure]] — big-O, randomised algorithms, abort-and-retry, hashing as a random function.

### Module 1 — The algebra of the ring
- [[06 - Finite Fields and Units]] — $F_q$, inverses, orders, zero divisors, the field $F_{q^4}$.
- [[07 - The Ring R_q]] — negacyclic multiplication, $X^{128}+1$, encoding and decoding.
- [[08 - Splitting the Ring into 32 Slots]] — `ord_256(q) = 4`, quartic CRT, idempotents, why slot reasoning works.
- [[09 - Modules, Matrices and Lattice Problems]] — vectors over $R_q$, SIS and LWE as equations, module variants.
- [[10 - Norms and Gaussian Secrets]] — $s$, $s'$, $\beta$, $\beta'$, the $12\sigma$ truncation, and why the norm *is* the security parameter.

### Module 2 — Cryptographic building blocks
- [[11 - Hashing and Transcripts]] — SHAKE/SHA-256, domain separation, Fiat–Shamir, canonical transcript order.
- [[12 - Commitments]] — binding and hiding, the BDLOP commitment, openings, and the quadratic relation trick.
- [[13 - Zero-Knowledge and Rejection Sampling]] — simulation, aborts, `Rej1`, why the prover sometimes retries.
- [[14 - Challenge Spaces]] — ternary challenges, norms, units vs zero divisors, product sets, extraction probability.
- [[15 - Hardness and the Estimator]] — M-SIS/M-LWE, ADPS16, the delta model, the two priced instances, ±15-bit bands.

### Module 3 — SMILE and the set-membership proof
- [[16 - One-of-Many Without Saying Which]] — ring signatures, linkability, the problem SMILE solves.
- [[17 - The Statement, the Tag and the Class Row]] — $A$, $A'$, the tag $T=A's$, and why the proved matrix is $[A;A';0]$.
- [[18 - Prover and Verifier, Step by Step]] — Figures 7–9, the polynomial view, every check, the $e_1$ correction.
- [[19 - The Recursion]] — $1024 = 32^2$, tensor one-hot vectors, depth 2, folding commitments.
- [[20 - The Extraction Theorem]] — rewinding, forking pairs, the relaxed relation $A s^* = c^* E_\iota$.
- [[21 - Tags, Units and Zero Divisors]] — tag uniqueness, the $c^*$-unit event, and what a zero divisor does and does not break.

### Module 4 — Value binding and the class row
- [[22 - What Value Binding Means]] — notes, declared values, the inflation attack, balance vs binding.
- [[23 - The Shift That Failed]] — the retired P0-1 construction, the attack that broke it, and the lessons about threat models.
- [[24 - The Class Row]] — zero row, constant class components from the ledger, and why the filter is exact.
- [[25 - The Soundness Proof Tour]] — S1/S2, assumptions A1–A5, lemmas L1–L3, every error term, and the open list.
- [[26 - The Fourth Review]] — the 2026-12-04 independent review: findings F1–F8, what survived, what changed.

### Module 5 — The system
- [[27 - Notes, Transactions and Spends]] — the note model, inputs, outputs, fees, tags, canonical wire form.
- [[28 - The Chain]] — blocks, state root, proof of work, LWMA, genesis, maturity, supply, reorgs.
- [[29 - The Node, Miner and Transport]] — mempool, gossip, AEAD frames, the hybrid X25519 + ML-KEM-768 handshake.
- [[30 - Wallet, Keys and Addresses]] — accounts, keystore, signer, `gram1…` addresses, one-time addressing, view keys.
- [[31 - Amounts Public, Recipients Private]] — D9, the $n_V$ anonymity set, C-1, and what privacy is *not* delivered.
- [[32 - SDKs, Desktop and Mobile]] — Python/JS/Rust SDKs, Tk desktop apps, the thin Android client, packaging.
- [[33 - Treasury, Governance and Exchange]] — emission, the burn, release discipline, and integrating with an exchange.

### Module 6 — Assurance and capstones
- [[34 - The Testing Pyramid]] — 2,622 collected tests, the differential harness, mutation audits, independent vectors.
- [[35 - Reproducing Everything]] — every command, expected output, and how to recompute the estimator.
- [[36 - Attack Labs]] — six staged attacks with the code and the evidence that stops (or fails to stop) them.
- [[37 - Reading the Soundness Proof]] — a guided pass through `docs/SOUNDNESS-PROOFS.md`.
- [[38 - Capstone - Explain the System]] — teach-back checklist, ten questions, and the final self-assessment.

### Module 7 — The coin as a coin
- [[39 - The Coin Itself - Stats, Wins and Losses]] — the stats sheet, the head-to-head against Bitcoin/Monero/Zcash,
  the genuine wins, the genuine losses, and the honest scorecard.

## How each lesson is built

Every lesson has the same shape, so you can trust the structure:

1. **What you will be able to do** — measurable outcomes.
2. **Before you start** — prerequisites (lesson number or vault note).
3. **Why this matters** — where this piece sits in the money, the proof, or the security argument.
4. **The idea in one paragraph** — the plain-English version, no symbols.
5. **The maths / mechanism** — built up from small numeric examples to the real parameters.
6. **Worked example** — actual numbers, computed by hand or by command.
7. **Exercises** — 4–8 per lesson, increasing difficulty; some require running code.
8. **Answers** — matching answers, with the reasoning, not just results.
9. **Where this lives in the code** — file paths, functions, tests; nothing hand-waved.
10. **Checkpoint** — what you should now be able to explain to someone else.

## Notation used throughout

| Symbol | Meaning |
|---|---|
| $q$ | the prime $4,294,966,337$; every coefficient lives in $Z_q$ |
| $d$ | ring degree, 128 |
| $R_q$ | $Z_q[X]/(X^{128}+1)$, the ring every polynomial lives in |
| $\ell$ | number of columns of the public matrix $A$, 13 |
| $k$ | number of rows of $A$, 4 |
| $\kappa$ | extra rows in the commitment relation, 10 |
| $k'$ | tag rows, 1 |
| $\beta, \beta'$ | $\ell_2$ response bounds: $230{,}144$ and $96{,}512$ |
| $s, s'$ | Gaussian masking widths: $\approx 2{,}583.4$ and $\approx 1{,}673.0$ |
| $\sigma$ | standard deviation of the Gaussian (not "security level") |
| $\|v\|_2$, $\|v\|_\infty$ | Euclidean and max norm of a vector of coefficients |
| $c, c'$ | Fiat–Shamir challenges drawn from the ternary challenge set |
| $c^*$ | the challenge difference obtained by rewinding |
| $\mathrm{ord}_{256}(q)$ | multiplicative order of $q$ modulo 256; equals 4 here |
| SIS / LWE | Short Integer Solution / Learning With Errors |
| M-SIS / M-LWE | their module versions over $R_q$ |

## Learning paths

- **The full course:** 01 → 38 in order. Do every exercise.
- **I already know the maths:** start 06; skim 01–05 answers; continue in order.
- **I am reviewing the security argument:** 07, 08, 12, 13, 14, 17, 20, 21, 24, 25, 26, 37 — then read
  `docs/SOUNDNESS-PROOFS.md` and `docs/AUDITS/2026-12-04-independent-cryptographer.md` directly.
- **I want to use or integrate it:** 22, 27, 28, 30, 31, 33, 34, 35 — then `docs/EXCHANGE-INTEGRATION.md`.
- **I want to run it today:** [[35 - Reproducing Everything]] first; the rest of the course explains what you ran.
- **I just want to judge the coin:** [[39 - The Coin Itself - Stats, Wins and Losses]], then dip into lessons 22–31
  for the privacy-and-money details.

## Rules of the course

1. **Do the exercises with pen and paper (or a Python prompt) before reading the answers.** Cryptography rewards
   the person who computes one small example by hand.
2. **Every number you meet should be reproducible.** The lessons name the file or command behind each figure. If a
   lesson says a number and you cannot find it, that is a bug in the lesson — report it.
3. **Unproven means unproven.** When something is conditional (the SMILE extraction assumption, the rotation-group
   premise in the structural analysis, the fourth review's open questions), the lesson says so in the same
   sentence. Learn that habit; it is the most transferable skill in this course.
4. **Small examples, real parameters.** Every mechanism is first shown at toy size (a small prime, a small ring),
   then at the real $q$ and $d$. Never accept "trust me, it scales".

## Where the course sits in the vault

- **Reference, one topic deep:** the existing notes listed in [[Start Here]] — e.g. [[Modular Arithmetic and the Ring R_q]], [[The Set Membership Proof]], [[The Recursion]], [[Linkable Tags]], [[Amount Confidentiality]].
- **What is proven vs claimed:** [[Claim to Evidence Map]], [[Security Analysis]], [[Status and Honest Limitations]].
- **The reviews:** [[What Reviewers Found]] (2026-11-08 and 2026-12-03) and [[26 - The Fourth Review]] (2026-12-04).
- **Every number:** [[The Parameters and Where Every Number Comes From]], [[Parameter Sheet]].

## Start

Open [[01 - Numbers and Clocks]].
