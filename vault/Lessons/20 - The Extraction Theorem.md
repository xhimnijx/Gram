---
title: The Extraction Theorem
tags: [lesson, module-3]
---

# 20 - The Extraction Theorem

## What you will be able to do

- Explain what **knowledge soundness** means, and why "the verifier accepted" is only useful if it implies
  "a witness exists".
- Describe **rewinding** and the **forking** idea: run the prover again from the same randomness with different
  challenges, and combine the answers.
- Say what the SMILE extractor outputs: the **relaxed** relation $M \cdot s^* = c^* \cdot E_\iota$, where
  $c^* = c' - \tilde c'$ is a difference of two first-challenge draws.
- Explain why the relation is scaled by $c^*$ and not equal to $E_\iota$, and why $c^* \ne 0$ but need not be a
  unit.
- Name which assumptions are external to the repository — above all **A3**, SMILE's knowledge soundness — and
  say honestly that no extractor is implemented.
- Use the relation correctly in the next lesson (tags) and the next module (the class row).

## Before you start

- [[18 - Prover and Verifier, Step by Step]] — the protocol, especially the two challenges $c'$ and $c$ and
  their order in the transcript.
- [[19 - The Recursion]] — the folding that the extraction argument analyses.
- [[14 - Challenge Spaces]] — ternary challenges, units and zero divisors; $c^*$ is a difference of two
  challenges.
- [[15 - Hardness and the Estimator]] — M-SIS, the assumption that makes the extractor's other branch
  impossible.
- [[13 - Zero-Knowledge and Rejection Sampling]] — the difference between *hiding the witness* (zero knowledge)
  and *forcing a witness to exist* (soundness).
- Reference notes: [[The Set Membership Proof]], [[Challenge Spaces and Ternary Secrets]],
  [[What Reviewers Found]]; documents: `docs/SOUNDNESS-PROOFS.md` §2 (assumptions), §3 (lemma L1), §7
  (theorem); `docs/REVIEWS-2026-12-03.md` §3.

## Why this matters

Every security claim in the rest of this module and in module 4 stands on one sentence: *if a proof verifies,
then some witness relation holds*. The class row's filter (lesson 17) and the tag's uniqueness (lesson 21) both
start from "the extractor gives us $s^*$ with …". Without the extraction theorem, a verifying proof is just a
sequence of bytes that the verifier happens to accept. With it, an accepted spend certifies knowledge of a
short secret. The theorem is the load-bearing assumption of the whole project, which is why this lesson is
careful about what is proven, what is assumed, and what a *relaxed* relation can and cannot support.

## The idea in one paragraph

A proof of knowledge is not just convincing; it is supposed to be *extractable*. If a prover can produce an
accepted transcript, then someone who can run that prover twice — same randomness, different verifier
challenges — can pull the secret out of the two answers by algebra, the way two equations solve for two
unknowns. SMILE's extractor does this in two stages: it forks the final challenge to recover a "weak opening"
of the commitments, and it repeats with two different first challenges to recover a relation between the secret
and the opened key. What comes out is not the signer's secret but a short vector scaled by the difference of
the two first challenges. That scaling — the *relaxation* — is the single most important technical fact in this
lesson, because everything downstream must be stated in terms that survive it.

## What soundness has to buy

A deterministic verifier checks a transcript. The statement we want is:

> For every strategy a cheating prover might use, the probability that the verifier accepts while no witness
> exists is negligible.

Call the prover $P^*$. "No witness exists" means: there is no short $s$ and index $\iota$ with
$A \cdot s = pk_\iota$ (and, in the shipped statement, no $s$ with $M \cdot s = E_\iota$). The proof is a
**proof of knowledge** if there is an algorithm — the **extractor** $E$ — that, given black-box rewinding
access to any $P^*$ that convinces the verifier with probability $\varepsilon$, outputs a witness in time
polynomial in the security parameter divided by $\varepsilon$. If such an $E$ exists, a prover that convinces
must "know" a witness, because $E$ can obtain one from it.

This is a statement about an algorithm we do not have. The paper proves the theorem; the repository does not
re-prove it and does not implement the extractor. Everything here is an explanation of the theorem's statement
and its use.

## Rewinding and forking, concretely

The prover is a program with a random tape. Fix that tape: the prover's internal randomness — the masks, the
commitment randomness — is now fixed. Run it once; it interacts with a verifier and produces an accepted
transcript. Now **rewind**: put the prover back at the point after it sent its commitments, and give it a
different verifier challenge. The prover continues from the same state with different challenges and produces a
second transcript.

If both transcripts are accepted, the two responses satisfy the same equations with different challenge values.
Subtracting the equations eliminates the fixed randomness and leaves an equation in the challenge differences —
exactly the "two equations, two unknowns" trick of an interactive proof. This is the **forking lemma**: a
prover that passes with probability $\varepsilon$ can be made to produce forked transcripts, and the extractor
either succeeds or finds a short solution to the M-SIS problem the commitments are binding under.

SMILE's protocol has two kinds of challenge, and the extractor forks both:

1. **The final challenge $c$.** Two accepting transcripts with the same prefix — same commitments, same first
   challenge $c'$, same $\gamma$ and $\alpha$ challenges — but different final challenges $c$ and $\tilde c$.
   Their difference $\bar c = c - \tilde c$ must be a unit; if it is, dividing gives a **weak opening** of the
   commitment: a randomness $r^* = \bar c^{-1}(z - \tilde z)$ and recovered messages
   $m_i^* = t_i - \langle b_i, r^*\rangle$. This is where the verifier's unit checks and the extractor's restart
   on a non-invertible difference earn their keep.
2. **The first challenge $c'$.** The extractor repeats the whole procedure with a **different first challenge**
   and obtains a second weak opening. Comparing the two openings — this is the step where the M-SIS branch of
   the theorem is used — shows that the two openings agree on the same index $\iota$ and the same committed
   messages.

The 2026-12-04 audit checked this description against the paper (finding F4). It is worth stating the correction
plainly: the version of `docs/SOUNDNESS-PROOFS.md` §3 current when the audit was written had the forking
*backwards*, saying the pairs share the final challenge and differ in $c'$. The paper's pairs share the **first**
challenge and differ in the **final** challenge; the relation is scaled by the difference between the two
**first** challenges used across the two pairs. The reference document was corrected in the 2026-12-04 follow-up; this lesson teaches the
corrected version. If you ever have to debug this, the order of the challenges in the transcript is the thing
to check: in this project $c'$ is drawn before $z'$ is absorbed and $c$ is drawn last.

## The relaxed relation

Put the pieces together. An accepted transcript, after the first fork, satisfies a relation of the form

$$
M \cdot z' = w' + c' \cdot E_\iota
$$

for the opened member $E_\iota = (pk_\iota, T, b_\iota)$ — in words: the masked response opens the commitment
$w'$ to the member's six components, scaled by the first challenge. The second pair, with first challenge
$\tilde c'$, gives

$$
M \cdot \tilde z' = w' + \tilde c' \cdot E_\iota .
$$

(The paper states this at the level of the key rows, $A \cdot z' = w' + c' \cdot pk_\iota$; the full-matrix
version is row-wise identical because the extractor never uses "the key is in the image of $A$" or "the rows
are nonzero".) Subtract:

$$
M \cdot (z' - \tilde z') = (c' - \tilde c') \cdot E_\iota .
$$

Define

$$
s^* = z' - \tilde z', \qquad c^* = c' - \tilde c' .
$$

Then the extractor outputs $s^*$ (short, because each $z'$ is bounded) and $c^*$ (short, coefficients in
$\{-2, \dots, 2\}$) with

$$
\boxed{\;M \cdot s^* = c^* \cdot E_\iota\;}
$$

This is the **relaxed** relation. It is *not* $M \cdot w = E_\iota$. The theorem does not say "the prover knows
a secret that opens the member"; it says "the prover can produce a short vector that opens the member **up to a
scalar** $c^*$". That is weaker, and the word for it is exactly right.

The paper's Theorem B.1 is stated as an either/or: the extractor outputs the index $\iota$, a short $c^*$
($\lVert c^* \rVert_\infty \le 2$) and a short $s^*$ ($\lVert s^* \rVert \le 2\beta'$) with
$M \cdot s^* = c^* \cdot E_\iota$, **or** it outputs a short M-SIS solution for the commitment matrix $B_0$.
Assumption A1 rules out the second branch. That is why "A1 is used" here even though the relation itself is
A3's output: the two branches are alternatives, and the project needs the first one.

### Why the relation is relaxed

The extractor never recovers the signer's secret. It recovers a difference of two masked responses, and each
response carries its own first challenge. The best that subtraction can do is the scaled relation. Dividing by
$c^*$ would recover a witness, but division is a ring operation that requires $c^*$ to be a unit — and the
theorem does not give that. It only gives $c^* \ne 0$. So the honest statement of the extraction result is the
scaled one.

This matters, and it was learned the hard way. An earlier project write-up asserted the stronger
$M \cdot w = E_\iota$ and concluded that the class row involved "no hardness assumption". The 2026-12-03 review
corrected it: the relation is relaxed, and the bridge from "the verifier accepted" to "a witness relation
exists" is SMILE's knowledge soundness, which needs M-SIS. The conclusion — the class row works — survives; the
claim about what it rests on was reduced. The correction is recorded in `docs/SOUNDNESS-PROOFS.md` §3 and
`docs/REVIEWS-2026-12-03.md` §3, and it is why this lesson keeps insisting on the boxed relation rather than
the intuitive one.

### Why $c^* \ne 0$, and why it need not be a unit

- **$c^* \ne 0$** because the extractor is defined to use two different first-challenge draws. If the two first
  challenges were the same, $c^* = 0$ and the relation says $M \cdot s^* = 0$ — no information about the opened
  member. The extractor samples a second first challenge with a different difference and retries otherwise.
  The event it excludes is two equal draws; for the ternary challenge distribution that probability is
  $\left(\tfrac{3}{8}\right)^{128} \approx 2^{-181}$, and the project quotes it as the size of the excluded
  event.
- **$c^*$ may be a non-unit.** $c^*$ is a polynomial with coefficients in $\{-2,\dots,2\}$; it is nonzero as a
  ring element, but a nonzero polynomial can still be zero in some of the 32 quartic slots. That is a **zero
  divisor**, and in $R_q$ the unit test is "every slot residue is nonzero", not "the polynomial is nonzero".
  Under the uniform-slot heuristic the probability that a difference vanishes in some slot is at most
  $32 \cdot q^{-4} \approx 2^{-123}$. That number is an estimate, not a theorem: the true marginal for the
  paper's challenge space has not been derived by this project (`docs/SOUNDNESS-PROOFS.md` §8, open item 9).
  The 2026-12-04 review added a related floor: the paper's own $p \approx 2^{-31.4}$ gives a knowledge-error
  floor $32p^{4} \approx 2^{-120.6}$, so "128-bit" is the wrong framing for the proof system (finding F1;
  [[26 - The Fourth Review|the fourth review]]).

What a zero-divisor $c^*$ breaks and does not break is lesson 21's subject. For this lesson, the important
point is structural: **$c^* \ne 0$ is enough for the class row, but not enough for tag uniqueness**, and that
difference is written into the assumptions of the two lemmas.

## What is assumed, and what is proven

| Assumption | What it is | Where it is used |
|---|---|---|
| **A1** | M-SIS binding, at two instances: the key rows $A$ ($512 \times 1664$, $\approx 2^{158.0}$ classical) and the BDLOP commitment $B_0$ ($1280 \times 3968$, $\approx 2^{153.9}$) | the extractor's M-SIS branch; the comparison of two weak openings; opening uniqueness in lesson 21 |
| **A3** | **SMILE knowledge soundness**: a rewinding extractor yields $M \cdot s^* = c^* \cdot E_\iota$ | the entire step from "accepted" to "a relation exists" — the load-bearing external assumption |
| **A4** | Fiat–Shamir in the random-oracle model for SHAKE256 | all challenge derivation, and the extractor's challenges |
| **A2, A5** | M-LWE hiding and rejection sampling | zero knowledge, not soundness; not used here |

Two honest qualifications.

First, **A3 is not proven in this repository**. SMILE's Theorem B.1 is transcribed and its verifier is
implemented, but the extraction theorem is assumed. The repository does not implement an extractor either: the
lemmas reason about what one *would* output. A mechanised extraction test would be a strong addition
(`docs/SOUNDNESS-PROOFS.md` §8, item 6). The paper's analysis was also written for its own modulus regime;
this project's modulus was chosen to keep the 32 quartic slots irreducible, which is argued to be the right
regime but is a deviation the paper does not cover ([[Status and Honest Limitations]], open item 3).

Second, the paper's Theorem B.1 is a statement about the **interactive** protocol. The Fiat–Shamir transform's
*knowledge* soundness for arbitrary statements is not literally the paper's Theorem C.4, which is an
unforgeability statement for rings of honestly generated keys; the audit records this as finding F4. The
project relies on the standard random-oracle argument (A4) on top of A3, and says so rather than presenting the
chain as one printed theorem.

Read `docs/SOUNDNESS-PROOFS.md` §2 for the assumption table, §3 for lemma L1 and the corrected prior error,
and §7 for the theorem that combines the lemmas. (§6 of that document is the separate, unwired amount layer and
plays no part in this argument.)

## What the relation is used for

The relation is not an ornament; every later argument consumes it.

- **The class row (lesson 17, lemma L2).** The last block of $M$ is a zero row, so the last component of
  $M \cdot s^*$ is $0$. The last component of $c^* \cdot E_\iota$ is $c^* \cdot b_\iota$. Hence
  $0 = c^* \cdot b_\iota$. Because $b_\iota$ is a *constant* $0$ or $1$, $b_\iota = 1$ would force $c^* = 0$,
  which the extractor excludes. So $b_\iota = 0$: the opened member is one the ledger records at the declared
  value. Notice that this uses only $c^* \ne 0$ — a zero-divisor $c^*$ does not hurt it, because a constant $1$
  is a unit.
- **The tag (lesson 21, lemma L3).** The tag row gives $A' \cdot s^* = c^* \cdot T_\iota$. Proving that the tag
  is determined by the opened key needs $c^*$ to be invertible in every slot, which is the extra condition L3
  carries. That is the one place the non-unit event matters.

## Worked example

**Step 1 — a toy fork, in a field.** Work modulo $17$ with a toy $1 \times 1$ matrix $A = (2)$, secret
$s = 3$, so $pk = 2 \cdot 3 = 6$. Let the mask be $y' = 4$. Two first challenges: $c' = 5$ and $\tilde c' = 11$.
The two masked responses are

$$
z' = y' + c' s = 4 + 15 = 19 \equiv 2, \qquad
\tilde z' = y' + \tilde c' s = 4 + 33 = 37 \equiv 3 .
$$

The extractor forms

$$
s^* = z' - \tilde z' = 2 - 3 = -1 \equiv 16, \qquad c^* = c' - \tilde c' = 5 - 11 = -6 \equiv 11 .
$$

Check the relation: $A s^* = 2 \cdot 16 = 32 \equiv 15$, and $c^* pk = 11 \cdot 6 = 66 \equiv 15$. So
$A s^* = c^* pk$ holds, and neither side is the unrelaxed $pk = 6$. The extractor has *not* recovered $s = 3$;
it recovered $s^* = 16$, which is a different vector that satisfies the scaled relation. In this toy field
$c^* = 11$ happens to be invertible ($11^{-1} \equiv 14$), and indeed $16 \cdot 14 = 224 \equiv 3 = s$: dividing
recovers the secret. That is a field-only accident; in $R_q$ the theorem gives no such division.

**Step 2 — a non-unit $c^*$, in a toy ring.** In $R_5 = \mathbb{F}_5[X]/(X^2+1)$, take $c^* = X - 2$. It is a
nonzero polynomial, but at the slot $X = 2$ it evaluates to $0$, so it is a zero divisor; the bound
$\lVert c^* \rVert_\infty \le 2$ does not prevent this. The class-row equation $0 = c^* b_\iota$ with the
constant $b_\iota = 1$ still forces $c^* = 0$, because $1$ is a unit; a non-constant $b_\iota$ would not. This
is exactly why lesson 17 insists on constants, and why lesson 21 has to condition the tag argument on
invertibility.

**Step 3 — the sizes.** The theorem's $s^*$ inherits the response bound: $\lVert s^* \rVert \le 2\beta'$, with
$\beta' = 96{,}512$, so $2\beta' = 193{,}024$. The challenge difference is short: $\lVert c^* \rVert_\infty \le 2$.
The excluded equal-draw event is about $2^{-181}$; the non-unit event is estimated at $32/q^4 \approx 2^{-123}$
under the uniform-slot heuristic, with the paper's own floor around $2^{-120.6}$ as the 2026-12-04 review
records. These numbers are small; the point of them is that they are *statements about an assumed theorem*, not
measurements of the implementation.

## Exercises

1. Explain in your own words why "the verifier accepted" does not imply "the prover knows a witness" unless
   knowledge soundness holds.
2. In the toy of Step 1, change the two first challenges to $c' = 5$ and $\tilde c' = 5$. What is $c^*$? What
   does the relation become, and why does the extractor refuse this pair?
3. Repeat Step 1 with $c' = 7$, $\tilde c' = 12$ and the same $s, y'$: compute $z', \tilde z', s^*, c^*$ and
   check $A s^* = c^* pk$.
4. Why is the extracted relation scaled by $c^*$ rather than equal to $E_\iota$? Where exactly would a division
   be needed, and why is it not available?
5. Give a nonzero polynomial in $R_5 = \mathbb{F}_5[X]/(X^2+1)$ that is a zero divisor, and show the product
   that proves it. Why does this not break the class row?
6. Run from the repository root:
   `python -c "from radix_core.candidate_b.lattice.params import SMILE; import math; q=SMILE.modulus; print(q, math.log2(32*q**-4))"`
   What is the number printed, and what assumption does it correspond to?
7. Which of the following are assumptions of this repo, and which are theorems printed in the paper? (a) A1,
   (b) A3, (c) $c^* \ne 0$, (d) the relation $M s^* = c^* E_\iota$, (e) Fiat–Shamir knowledge soundness for
   arbitrary statements.
8. Read `docs/SOUNDNESS-PROOFS.md` §3. Name the two claims in the project's earlier write-up that the
   2026-12-03 review corrected, and say which one was a claim about hardness assumptions.

## Answers

1. A verifier is a predicate on bytes. A cheating prover could in principle produce bytes that satisfy the
   predicate without any witness; soundness says that cannot happen, but only knowledge soundness says the
   proof establishes *knowledge*. The extractor is the formal device that turns many possible accepted
   transcripts into a witness, and it is what the later security arguments consume.
2. $c^* = 5 - 5 = 0$. The relation degenerates to $A s^* = 0$, which says nothing about the opened key — $s^*$
   could be anything in the kernel. The extractor requires the two first-challenge differences to differ, so
   this pair is discarded and it samples another.
3. $z' = 4 + 21 = 25 \equiv 8$; $\tilde z' = 4 + 36 = 40 \equiv 6$; $s^* = 8 - 6 = 2$;
   $c^* = 7 - 12 = -5 \equiv 12$. Check: $A s^* = 4$, $c^* pk = 12 \cdot 6 = 72 \equiv 4$. (In this field
   $c^* = 12$ is invertible and $2 \cdot 12^{-1} = 2 \cdot 10 = 20 \equiv 3 = s$, again a field accident.)
4. The two transcripts each certify their own scaled relation, and subtraction gives the difference scale.
   To get $E_\iota$ itself one would divide $s^*$ by $c^*$, i.e. compute $c^{*-1}$ in $R_q$. The theorem only
   guarantees $c^* \ne 0$; it may be a zero divisor, and the extractor is not given a way to invert it. So the
   honest output is the scaled relation.
5. $c^* = X - 2$ and $b = X + 2$: $(X-2)(X+2) = X^2 - 4 \equiv X^2 + 1 = 0$ in $R_5$. A nonzero zero divisor
   exists, but the class row's $b_\iota$ is the *constant* $1$, so the equation $0 = c^* \cdot b_\iota$ would
   say $0 = c^* \cdot 1 = c^*$, forcing $c^* = 0$ — a contradiction. The unit $1$ cannot be killed by a zero
   divisor, so the class-row conclusion survives.
6. It prints $4294966337$ and about $-123$: $32/q^4 \approx 2^{-123}$ is the uniform-slot heuristic for a
   challenge difference vanishing in some slot — the estimate behind the "non-unit $c^*$" event. It is an
   estimate, not a theorem (`docs/SOUNDNESS-PROOFS.md` §8 item 9).
7. (a) and (b) are assumptions of this repository (A1 a hardness estimate, A3 external, not proven here);
   (c) and (d) are consequences of the paper's Theorem B.1 as used here; (e) is *not literally proven* by the
   paper's Theorem C.4 and is an assumption of the project's Fiat–Shamir use (audit F4).
8. The two corrected claims: (i) the extracted relation is the relaxed $M \cdot s^* = c^* \cdot E_\iota$, not
   $M \cdot w = E_\iota$; (ii) "the class row needs no hardness assumption" was wrong — the bridge from
   acceptance to a relation is SMILE knowledge soundness, which needs M-SIS. The second is the claim about
   assumptions; the first is the algebraic correction.

## Where this lives in the code

- There is no extractor in the code. This is deliberate and stated: nothing in the repository *runs* an
  extractor; the lemmas reason about what one would output (`docs/SOUNDNESS-PROOFS.md` §8 item 6).
- The ordering that the forking argument depends on is in `radix_core/candidate_b/lattice/setmembership.py`:
  `c_prime` is drawn before `z-prime` is absorbed, `c` is drawn last; `verify` re-derives both challenges and
  rejects on mismatch.
- The challenge distributions and unit checks: `setmembership._draw_ternary`, `_is_unit`; the modulus regime in
  `radix_core/candidate_b/lattice/params.py` and `subring.py`.
- `docs/SOUNDNESS-PROOFS.md` §2 (assumptions), §3 (lemma L1, corrected form and the prior error), §7 (theorem),
  §6 (the separate unwired amount layer); `docs/REVIEWS-2026-12-03.md` §3;
  `docs/AUDITS/2026-12-04-independent-cryptographer.md` (F1, F4).
- The use of the relation: `radix_core/candidate_b/lattice/ring_signature.py` (`_members`, the class-row
  boundary) and `docs/CONSENSUS-SPEC.md` §8.2 ("Why this binds the value").

## Checkpoint

1. What does knowledge soundness promise, and what is an extractor?
2. What are the two forks the SMILE extractor performs, and what does each recover?
3. Write the relaxed relation from memory. Why is it scaled, and why is $c^* \ne 0$?
4. Why can $c^*$ be a non-unit, and which later argument needs it to be a unit?
5. Which parts of the extraction story are assumptions rather than proven facts in this repository?
