---
title: Zero-Knowledge and Rejection Sampling
tags: [lesson, module-2]
---

# 13 - Zero-Knowledge and Rejection Sampling

## What you will be able to do

- Explain zero knowledge with the **simulator** idea, and say why a simulated transcript proves that nothing leaked.
- Name the three properties of a sigma protocol and say which one the SMILE proof leans on.
- Show, with small numbers, why a response $z = y + c\,u$ leaks the hidden vector $u$ if the mask $y$ is chosen badly.
- Describe SMILE's **abort-and-retry** rule (`Rej1`, implemented in `_reject`) and why it lets the mask be narrower.
- Explain Fiat–Shamir with aborts, what the verifier can and cannot see, and why the retry count is a timing channel.

## Before you start

- [[04 - Probability, Randomness and Gaussians]] — distributions, expectation, statistical closeness.
- [[10 - Norms and Gaussian Secrets]] — the mask widths (written $\sigma$, $\sigma'$ here to avoid confusing them with
  the hidden vector) and the bounds $\beta$, $\beta'$.
- Lesson 11 — hashing and the Fiat–Shamir transform; Lesson 12 — the masked opening $f_i$ and $z = y + c\,r$.
- [[Norms and Why They Matter]] — the vault reference derivation of the mask widths.

## Why this matters

Gram is a research prototype: no audit certification, no value, not deployed. Its proof must do two jobs that pull in
opposite directions. It must be **convincing**: a verifier who accepts learns that the spender really owns one of the
1,024 keys. And it must be **silent**: the verifier learns nothing about *which* key, or about the secret behind it. The
first job is soundness (Lessons 15–25). The second is zero knowledge, and its engine is masking: the prover hides the
secret under a wide random value, then proves that the masked value still satisfies the equations.

The danger is easy to state and easy to get wrong. If the distribution of the masked response depends on the secret, a
verifier can learn the secret — not by breaking a lattice problem, but by statistics. This lesson explains the mechanism
that prevents that (rejection sampling), why it makes the prover occasionally throw a proof away and start again, and
what that cost means. The retry count is also a **timing side channel**, which is discussed in Lesson 31 and measured in
`docs/C-10-CONSTANT-TIME.md`.

## The idea in one paragraph

Zero knowledge means: seeing the proof tells you nothing beyond "the statement is true". The way cryptographers prove
this is to imagine a **simulator** who can produce a convincing transcript without knowing the secret; if the simulator's
output is indistinguishable from the real prover's, then the real transcript cannot contain secret information. For a
lattice signature the prover masks its secret with a random value, but the masked answer would still have a distribution
that shifts with the secret — so the prover **rejects** any answer whose distribution would give the game away, and
retries. What comes out looks independent of the secret; what it costs is time, because the prover sometimes has to
start over.

## What zero knowledge means

A proof system is **zero-knowledge** if there is a probabilistic algorithm — the *simulator* — that takes only the
public statement and produces a transcript indistinguishable from the one an honest prover would produce with the
witness. The simulator does not know the witness, so if it succeeds, nothing in the transcript can depend on it.

The toy example is a Schnorr-style proof of knowledge of $x$ with $h = g^x$:

1. prover sends $R = g^r$;
2. verifier sends a challenge $c$;
3. prover sends $z = r + c\,x$; verifier checks $g^z = R\,h^{c}$.

The **simulator** goes the other way: it picks $c$ and $z$ *first*, then sets $R = g^{z} h^{-c}$. The check passes by
construction, and the simulator never used $x$. For the honest verifier — who chooses $c$ uniformly after $R$ — the
simulated transcript has the same distribution as the real one. That is *honest-verifier zero knowledge*, and it is the
standard property claimed for sigma protocols. It does **not** say a dishonest verifier learns nothing; the full
argument needs more (and is not written in this project — see the last section).

Once Fiat–Shamir replaces the verifier with a hash (Lesson 11), the simulator cannot pick $c$ freely, because
$c = H(\text{statement}, R)$. In the random-oracle model it may **program** the hash: choose the output of $H$ at an input
nobody has queried. That is a modelling assumption, not a property of SHAKE-256, and it is part of why the security
story is conditional on A4.

## Sigma protocols

An interactive **sigma protocol** has three moves — commitment $R$, challenge $c$, response $z$ — and three properties:

| Property | Meaning |
|---|---|
| **completeness** | an honest prover with a valid witness is always accepted |
| **special soundness** | two accepting transcripts with the same $R$ and different challenges yield the witness |
| **honest-verifier zero knowledge** | a simulator makes transcripts indistinguishable to a verifier who chooses $c$ honestly |

SMILE is a sigma protocol with a lattice relation: the "commitment" is the BDLOP commitment to the index vector and
auxiliary values, the challenge is the ternary polynomial $c$, and the response is the masked vector $z$. Its special
soundness is the extraction argument of Lesson 20 — SMILE's knowledge soundness, assumption **A3**, external to this
repository and not mechanised — and the price of the response bound is the subject of this lesson.

## Why the response leaks the secret

Write the response as

$$z = y + c\,u,$$

where $u$ is the hidden vector (the key secret for $z'$, the commitment opening $r$ for $z$), $c$ is the challenge, and
$y$ is the mask. Three regimes:

- **No mask.** $y = 0$, so $z = c\,u$. One accepted transcript hands over $u = z/c$; the proof would be worthless.
- **A narrow mask.** Suppose $y$ is uniform on $\{0,\dots,7\}$ and $c = 1$. If $u = 0$ then $z \in \{0,\dots,7\}$; if
  $u = 1$ then $z \in \{1,\dots,8\}$. The distributions differ at the edges: observing $z = 8$ proves $u = 1$, and
  observing $z = 0$ proves $u = 0$. With bigger gaps or several transcripts, a verifier distinguishes the secrets with
  certainty.
- **A mask wide enough, chosen before $c$.** If $y$ is drawn from a distribution so wide that shifting it by $c\,u$ is
  statistically invisible, then $z$'s distribution is close to independent of $u$. This is the masking requirement: the
  paper's plain-Gaussian rule uses a standard deviation $\sigma \approx 11\,\|c\cdot u\|_2$, and the vault note derives
  the numbers.

There is a fourth, sudden regime worth naming: **mask reuse**. If the same $y$ is used for two different challenges, then
$z_1 - z_2 = (c_1 - c_2)\,u$ exactly, and $u$ is recovered by division — no statistics needed. That is why the prover's
nonce stream is domain-separated and bound to the message and the ring (Lesson 11; `csprng.derive_nonce`), and why the
project treats it as a key-recovery bug rather than a privacy nuisance.

## Rejection sampling: abort and retry

The mask cannot be arbitrarily wide: $z$ is transmitted, so a wider mask means a bigger proof and a looser verifier
bound. The trick that keeps the mask narrow while keeping the *output* distribution independent of the secret is
**rejection sampling**.

The idea is general. You can sample from a "shifted" distribution $D_u$ (the mask plus $c\,u$) but want a fixed target
distribution $D$ (independent of $u$). Rejection sampling accepts a candidate sample with probability proportional to
$D(\text{sample}) / D_u(\text{sample})$, and discards the rest. The accepted samples have exactly distribution $D$; the
cost is that some candidates are thrown away. The prover never publishes a rejected candidate, so the verifier sees only
the accepted distribution.

SMILE uses the **bimodal** variant: the paper states a family of rejection rules (Rej0 keeps the full Gaussian; Rej1
keeps one side), and this project implements Rej1, in `setmembership._reject`. For a response $z$ and the vector
$v = c\cdot u$ (or $v = c\cdot r$ for the main response), it works as follows:

- if $\langle z, v\rangle < 0$, reject immediately — the prover keeps only one "side", which is what makes the output
  bimodal and lets the mask be narrower (roughly $1.57$ times $\|v\|_2$ instead of $11$ times);
- otherwise accept with probability
  $\min\bigl(1,\; \frac{1}{M}\exp\bigl(\frac{-2\langle z,v\rangle + \|v\|^2}{2\sigma^2}\bigr)\bigr)$,
  where $\sigma$ is the mask's per-coefficient standard deviation and $M = \sqrt{3/2}$ (`MASK_M`).

The rule prefers responses that are short and aligned with $v$; the $\exp$ compares the shifted distribution with the
target, and $M$ controls the average retry rate. The calibration in the code is `MASK_STD_FACTOR = 464.0`:
$\sigma = 464\sqrt{W}$ for a $W$-component response. At the shipped parameters that gives $\sigma \approx 2583.44$ for
$z$ ($W = 31$) and $\sigma' \approx 1672.98$ for $z'$ (13 components), and the verifier's bounds follow:
$\beta = 230{,}144$, $\beta' = 96{,}512$, with infinity-norm limits $12\sigma = 31{,}001$ and $20{,}075$.

The samples come from a **discrete** Gaussian read from a table shared byte-for-byte with the Rust implementation
(`gaussian.py`, `tables/gaussian_w*.bin`). That matters: the paper's masking lemma is stated for a discrete Gaussian,
and an earlier rounded-floating-point sampler was not even the same distribution in the two languages.

## Fiat–Shamir with aborts and what it costs

In the interactive protocol an abort means the verifier sees nothing and the prover tries again. Fiat–Shamir makes this
non-interactive differently: the proof **is** one attempt. The prover builds a fresh attempt — fresh mask, fresh
commitments, fresh transcript — and only if every rejection test passes does it derive the challenge and publish. A
rejected attempt is discarded whole; nobody sees its half-built transcript. This is what "Fiat–Shamir with aborts" means,
and it is why a proof's challenge is derived from values that survived all the rejection points.

SMILE has **two** rejection gates:

1. $z'$ is checked early, before the expensive set matrix is built, so a rejection there is cheap;
2. $z$ is checked at the very end, after the whole attempt has been computed, so a rejection there costs a whole proof.

`setmembership.prove` retries up to `MAX_ATTEMPTS = 64` and raises `SetMembershipError` if none is accepted. The mean
number of attempts is a cost parameter: the 2026-12-03 review measured **6.01 attempts per proof over 480 real proofs**
(two Rej1 gates per attempt), correcting an earlier "about 3" in the project's own note
(`docs/REVIEWS-2026-12-03.md` §1). Because a rejection rebuilds the attempt, the prover's runtime is a random variable;
the measured Rust prover figures are averages over that distribution.

The retry count is also the project's one **secret-dependent branch**: whether an attempt is rejected depends on the
secret through $\langle z, v\rangle$ and $\|v\|^2$. The number of iterations is therefore a random variable whose
distribution depends on the key — a timing channel. `docs/C-10-CONSTANT-TIME.md` records the finding and the options;
the 2026-12-03 review measured the channel as quantitatively negligible for honest keys (a probability difference below
$10^{-14}$ between account keys, about $8\times 10^6$ signatures needed to distinguish any bit) and left it as a
documented owner decision. Lesson 31 tells that story in full.

## What is proven, and what is only believed

- The verifier is deterministic and never samples. Rejection sampling is a **prover-side** device, so **soundness does
  not use it** — it is assumption A5 and it is "ZK only" in the project's assumption table.
- Zero knowledge itself is **believed, not proven** here: the simulator argument for SMILE is not written down in the
  repository (`docs/SOUNDNESS-PROOFS.md` §8 item 7; `docs/ZK-CONSTRAINTS.md` Z1 says "believed yes, unproven here").
  The masking and rejection mechanics are implemented and reviewed; the full simulation argument is outstanding.
- The hiding of the committed messages rests on Module-LWE (A2), and the Fiat–Shamir step on the random-oracle assumption
  (A4). None of these is a theorem about SHAKE-256 or about this parameter set.
- Soundness and extraction (A3) are a separate story: Lesson 14's error floors and Lesson 20's extraction. Nothing in
  this lesson's ZK argument needs A3.

## Worked example

**(a) The leak in the toy table.** Take $y$ uniform on $\{0,\dots,7\}$, $c = 1$.

| hidden $u$ | possible $z = y + c\,u$ | probability |
|---|---|---|
| $u = 0$ | $0,1,2,3,4,5,6,7$ | each $1/8$ |
| $u = 1$ | $1,2,3,4,5,6,7,8$ | each $1/8$ |

Observing $z = 8$ can only happen when $u = 1$; observing $z = 0$ can only happen when $u = 0$. The two distributions
are not equal, so a verifier distinguishes the two secrets with finitely many transcripts. A mask that is wide relative
to $\|c\,u\|$ makes these edge differences statistically negligible; rejection sampling makes the *accepted* output
distribution exactly the target one at a fixed mask width.

**(b) The real widths.** With $W = 31$,

$$\sigma = 464\sqrt{31} \approx 2583.44, \qquad \beta = \sigma\sqrt{2Wd} = 2583.44\cdot\sqrt{7936} \approx 230{,}144,$$

and $12\sigma \approx 31{,}001$, which is the infinity-norm limit the verifier enforces. For $z'$ the width is 13,
$\sigma' = 464\sqrt{13} \approx 1672.98$, $\beta' = 96{,}512$ and $12\sigma' \approx 20{,}075$. The model
$128\cdot E[c^2]\cdot E[u^2] = 128 \cdot \tfrac12 \cdot 10 = 640$ for the variance of a coefficient of $c\cdot u$ is
compared with a measured 627 in `experiments/mask_calibration.py`: the mask is calibrated, not guessed.

**(c) The rejection rule on numbers.** Let $v = 3$, $\sigma = 10$, $M = \sqrt{3/2} \approx 1.2247$. For a candidate
$z$, the acceptance probability is $\exp((-2\langle z,v\rangle + \|v\|^2)/(2\sigma^2))/M$, capped at 1, and zero when
$\langle z,v\rangle < 0$:

| $z$ | $\langle z,v\rangle$ | accept probability |
|---|---|---|
| $-1$ | $-3$ | $0$ (negative side) |
| $0$ | $0$ | $0.854$ |
| $5$ | $15$ | $0.735$ |
| $12$ | $36$ | $0.596$ |
| $20$ | $60$ | $0.469$ |

The pattern is the mechanism: stay on the positive side, and the shorter and better aligned the response, the more likely
it is to be kept. Rejections are not a bug — they are the price of the output distribution being independent of the
secret.

## Exercises

1. **By hand.** Repeat the toy leak table with $y$ uniform on $\{0,\dots,4\}$ and $c = 1$. Which values of $z$ reveal
   the secret completely, and for which values is it ambiguous?
2. **By hand.** In the toy Schnorr protocol ($p = 23$, $g = 5$, $h = 4$), run the simulator with $c = 6$ and $z = 31$:
   compute $R = g^{z} h^{-c}$ and check the verifier's equation holds without using $x = 4$.
3. **By hand.** With $v = 4$, $\sigma = 8$, compute the Rej1 acceptance probability for $z = 3$, $z = -2$ and $z = 10$.
   Which is rejected outright and why?
4. **Explain.** Why does rejecting the negative inner products allow a narrower mask than keeping the full Gaussian? What
   does "bimodal" mean here?
5. **Command.** Print `setmembership.mask_std(31)`, `setmembership.response_bound_infinity(31)` and
   `setmembership._response_bound(31, SMILE)`. Compare with $\sigma \approx 2583.44$, $12\sigma = 31{,}001$ and
   $\beta^2 = 52{,}966{,}260{,}736$.
6. **Explain.** The retry count is invisible in a published proof but visible in the time taken. Why can its distribution
   depend on the secret, what did the 2026-12-03 review measure, and why is soundness unaffected?
7. **Harder.** The verifier checks the response's $\ell_2$ bound and its $12\sigma$ infinity bound. What would go wrong
   for the masking argument if the verifier's bound were much wider than the prover's mask?

## Answers

1. $y \in \{0,\dots,4\}$, so $u = 0$ gives $z \in \{0,\dots,4\}$ and $u = 1$ gives $z \in \{1,\dots,5\}$, each with
   probability $1/5$. $z = 5$ proves $u = 1$; $z = 0$ proves $u = 0$; the values $1,2,3,4$ are ambiguous, each possible
   under both secrets. The leak is the edges, and it shrinks as the mask's range grows relative to $\|c\,u\|$.
2. $R = g^{z} h^{-c} = 5^{31}\cdot 4^{-6} \pmod{23}$. $5^{31} \equiv 11$, $4^{6} \equiv 2$, $2^{-1} \equiv 12$, so
   $R \equiv 11 \cdot 12 = 132 \equiv 17 \pmod{23}$ — the same $R = 17$ the honest prover with $r = 7$ sent. The
   simulator produced an accepting transcript $(17, 6, 31)$ without knowing $x = 4$; for an honest verifier the
   transcripts are identically distributed.
3. $\langle z,v\rangle = 12$ for $z=3$: exponent $=(-24+16)/(2\cdot 64)-\ln M = -0.0625-0.2027 = -0.2652$, so accept
   probability $\approx 0.767$. For $z = -2$, $\langle z,v\rangle = -8 < 0$: rejected outright. For $z = 10$:
   exponent $=(-80+16)/128-0.2027 = -0.5-0.2027 = -0.7027$, probability $\approx 0.495$. The negative side is always
   rejected; among positive responses, the rule keeps shorter/better-aligned ones more often.
4. Keeping the full Gaussian means the output is symmetric; the bimodal target keeps only one side (the distribution is
   "two-humped" around the accepted direction), which needs half the range, so the mask can be about $1.57$ times
   $\|c\cdot s\|$ instead of about $11$ times it. The price is a rejection probability — the prover sometimes retries.
5. `mask_std(31)` $\approx 2583.44$; `response_bound_infinity(31)` $= \lfloor 12\cdot 2583.44\rfloor = 31{,}001$;
   `_response_bound(31, SMILE)` returns the **squared** bound $\sigma^2\cdot 2Wd \approx 52{,}966{,}260{,}736$ (about
   $2^{35.6}$), whose square root is $\beta \approx 230{,}144$ (about $2^{17.8}$). The three numbers are exactly the
   verifier's limits.
6. Each attempt's rejection probability depends on $v = c\cdot s$ (or $c\cdot r$), which depends on the secret; so the
   number of attempts is a random variable with a key-dependent distribution, and a timing observer may estimate it from
   signing time. The 2026-12-03 review measured 6.01 attempts on average over 480 real proofs and found the channel
   quantitatively negligible for honest keys. Soundness is unaffected because the verifier is deterministic: it only
   checks the one published transcript, and never samples or aborts.
7. A response much larger than the mask's support could only come from a masked secret that was not properly hidden; but
   the immediate problem is different: the verifier's bound is what makes the *response* small enough for the masking
   argument, and a loose bound would let a malicious prover submit responses whose distribution is shaped by the secret
   instead of by the mask. The infinity bound additionally protects the 16-bit encoding of $z$. Both bounds are
   load-bearing, which is why they are checked on both responses (`verify`), not only on $z'$.

## Where this lives in the code

- `radix_core/candidate_b/lattice/setmembership.py` — `_reject` (the paper's `Rej1`), `MASK_M`, `MASK_STD_FACTOR`,
  `MAX_ATTEMPTS`, `mask_std`, `_gaussian`, `prove`, `_prove_once`, `response_bound_infinity`, `_response_bound`; the
  two rejection gates and the final challenge draw.
- `radix_core/candidate_b/lattice/gaussian.py` and `tables/gaussian_w*.bin` — the discrete Gaussian table shared with
  Rust; `from_uniform` is the pure cross-language mapping.
- `experiments/mask_calibration.py` — the measured $T$ and the 627-vs-640 variance comparison that fixes the mask width.
- `proof_rust/src/prover.rs` — the same two gates in the Rust prover.
- `tests/test_candidate_b_discrete_gaussian.py`, `tests/test_candidate_b_setmembership.py`,
  `tests/test_candidate_b_nonce_domains.py`.
- `docs/REVIEWS-2026-12-03.md` §1 — the measured attempt count and the timing-channel measurement;
  `docs/C-10-CONSTANT-TIME.md` — the channel, its options and its owner decision; `docs/ZK-CONSTRAINTS.md` §1 — Z1's
  status ("believed yes, unproven here"); `docs/SOUNDNESS-PROOFS.md` §2 (A2, A4, A5) and §8 item 7.

## Checkpoint

1. What does a simulator do, and why does its existence argue that the proof leaks nothing?
2. What are the three properties of a sigma protocol, and which one is the extraction argument?
3. Write down $z = y + c\,u$ and explain, in one sentence, what goes wrong if $y$ is too narrow.
4. What does `Rej1` reject outright, and what does it accept only probabilistically? Why is the rule bimodal?
5. Why is the retry count a side channel, and why does it not affect soundness?
