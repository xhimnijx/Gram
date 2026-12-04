---
title: Challenge Spaces
tags: [lesson, module-2]
---

# 14 - Challenge Spaces

## What you will be able to do

- Describe the ternary challenge set, its distribution and why the challenge is ternary at all.
- Compute a challenge's expected norm and the size of the challenge set.
- Explain **units** and **zero divisors** in $R_q$ using the 32-slot decomposition, and why a difference of two
  distinct challenges is nonzero but not necessarily invertible.
- Compute the probability that two challenge draws are equal, and the uniform-slot heuristic for a challenge
  difference vanishing in some slot.
- Say why that heuristic is **optimistic**, and what the 2026-12-04 review's finding F1 implies for the "128-bit"
  framing.

## Before you start

- [[06 - Finite Fields and Units]] — fields, units, zero divisors.
- [[08 - Splitting the Ring into 32 Slots]] — $R_q \cong \prod_{i=1}^{32} F_{q^4}$ and the quartic CRT.
- Lessons 11 and 13 — where the challenge comes from and why it must be small and unpredictable.
- [[Challenge Spaces and Ternary Secrets]] — the vault reference note; this lesson adds the probabilities and the error
  floor.

## Why this matters

Gram is a research prototype: no audit certification, no value, not deployed. Every security argument in the proof
system ends at a challenge. The challenge must be **unpredictable** (or the prover chooses its own answer), **small**
(or the response $c\,u$ is huge and the proof leaks or bloats), and its **differences must be invertible** (or the
extractor cannot divide). The project's single most consequential parameter decision — the modulus $q$ — was made to
make challenge *differences* land in a good space.

This is also where the project had to correct its own claims. The working number for "a difference is a unit" is about
$2^{-123}$, which looks comfortably above the $2^{-128}$ target — and it is only a heuristic. The 2026-12-04
independent review found that the paper's own analysis gives a slightly worse floor, about $2^{-120.6}$, so the
**proven** soundness of the proof system is roughly 121–124 bits, not 128. The project records this as an open
claim-level issue (finding F1); it does not mean the lattice estimates in Lesson 15 are wrong.

## The idea in one paragraph

The challenge is a polynomial with 128 coefficients, each $-1$, $0$ or $+1$. "Small" means multiplying the secret by it
barely grows the secret, so the masked response stays short and the proof stays small. "Many" means there are
$3^{128}$ of them, so nobody can guess one. The extraction argument needs to divide by the **difference** of two
challenge draws: two different challenges always differ (the difference is a nonzero polynomial), but the difference can
still vanish in some of the ring's 32 slots, which makes it a **zero divisor** rather than a unit. The probability is
estimated by pretending each slot behaves like a uniform element of a field — a heuristic. The paper's own analysis
gives a slightly higher failure probability than the heuristic, so the heuristic is optimistic.

## The ternary challenge set

The challenge space is

$$C = \{-1,0,+1\}^{128} \subset R_q,$$

with the **paper's distribution**: $P(0) = \tfrac12$ and $P(+1) = P(-1) = \tfrac14$. The sampling code is
`setmembership._draw_ternary`: it squeezes 128 bytes and maps each byte by thresholds — below 128 gives $0$, from 128
to 191 gives $+1$, and 192 and above gives $-1$ — which produces exactly those probabilities.

Uniform ternary ($\tfrac13$ each) and this distribution have the same *support* but different norms: under the paper's
distribution,

$$E[c^2] = 0\cdot\tfrac12 + 1\cdot\tfrac14 + 1\cdot\tfrac14 = \tfrac12, \qquad
E\bigl[\|c\|_2^2\bigr] = 128 \cdot \tfrac12 = 64,$$

so a typical challenge has $\|c\|_2 \approx 8$ and $\|c\|_\infty = 1$. Under uniform ternary, $E[c^2] = \tfrac23$ and
products would be about 15% larger. The vault note records that an earlier `sigma.py` drew uniform
$\{-1,0,1\}$ while `setmembership.py` used the paper's distribution; both now use $\tfrac12,\tfrac14,\tfrac14$, because
two protocols in one codebase must not draw from different challenge spaces.

Why ternary? Three reasons:

- **Small norm.** The response is $z = y + c\,u$. A small $c$ keeps $\|c\cdot u\|$ small, so the mask can be narrower,
  the verifier's bound tighter and the proof shorter. For $u$ uniform on $[-5,5]$ (variance 10), one coefficient of
  $c\cdot u$ has variance $128\cdot E[c^2]\cdot E[u^2] = 640$; the measured value is 627
  (`experiments/mask_calibration.py`).
- **Many challenges.** The support has $3^{128} \approx 2^{202.9}$ elements, so guessing a challenge is hopeless and the
  extractor has room to obtain many independent draws.
- **Symmetry.** $-c \in C$ for every $c$, which the extraction argument uses when it differences two transcripts.

## Units and zero divisors in R_q

By Lesson 08, $q \equiv 1 \pmod{64}$ and $\mathrm{ord}_{256}(q)=4$, so

$$X^{128}+1 = \prod_{i=1}^{32} (X^4 - r_i), \qquad R_q \cong \prod_{i=1}^{32} F_{q^4},$$

and ring multiplication is slot-by-slot. In this decomposition:

- an element is a **unit** iff **every one of its 32 slot residues is nonzero** — because each slot is a field, so a
  nonzero residue has an inverse;
- an element is a **zero divisor** iff it is nonzero but has at least one zero slot residue — multiplying by an
  inverse is then impossible, and a constraint in that slot becomes vacuous.

The verifier checks that the challenges are units (`setmembership._is_unit`), because the equation it checks divides by
$c^2$; a non-unit would leave a slot where a constraint is vacuous. The prover retries when its draw is a non-unit.
The probability of that is small — but "small" is what the next three sections are about.

## The difference c*: nonzero but not necessarily a unit

The extraction argument of Lesson 20 obtains two accepting transcripts for the same commitment with different
first-challenge draws, and forms the difference

$$c^* = c' - \tilde c'.$$

That argument is SMILE's knowledge soundness — assumption **A3**, external to this repository and not mechanised — and
everything below conditions on it. Two facts control the argument:

1. **$c^* \neq 0$ as a ring element whenever $c' \neq \tilde c'$.** Coefficients are stored canonically in $[0,q)$; the
   difference of two ternary polynomials has coefficients in $\{-2,\dots,2\}$, so it is the zero element only if every
   coefficient is zero, i.e. only if the draws are identical.
2. **$c^*$ need not be a unit.** Since each draw is a unit, every slot of $c'$ and of $\tilde c'$ is nonzero. The slot of
   $c^*$ is the difference of those two nonzero field elements, which is zero exactly when the two draws **agree in
   that slot**. So a nonzero $c^*$ is a zero divisor precisely when the two challenges agree somewhere and disagree
   somewhere.

Which property needs what is a fact sheet worth memorising:

| Property | Needs of $c^*$ |
|---|---|
| **S1** spend authority (the class row, L2) | only $c^* \neq 0$ |
| **S2** tag uniqueness (L3) | $c^*$ a **unit** in every slot — otherwise the tag is unconstrained in the slot where $c^*$ vanishes |

This separation is why a zero-divisor difference is a tag problem, not a spend-authority problem (Lesson 21).

## The probabilities, and the uniform-slot heuristic

**Two draws are equal** if and only if they agree in all 128 coefficients. For one coefficient the probability that two
independent draws coincide is

$$P(c = \tilde c) = P(0)^2 + P(+1)^2 + P(-1)^2 = \tfrac14 + \tfrac1{16} + \tfrac1{16} = \tfrac38,$$

and coefficients are independent, so over all 128,

$$P(c' = \tilde c') = \left(\tfrac38\right)^{128} \approx 2^{-181.1}.$$

That is the famous $\approx 2^{-181}$ event that the extractor excludes (Lesson 20, and `docs/SOUNDNESS-PROOFS.md`
§5).

**A difference vanishes in a slot.** A slot of $F_{q^4}$ has $q^4$ elements. If a challenge difference behaved like a
uniform slot element, it would be zero in that slot with probability $q^{-4}$, and a union bound over the 32 slots gives

$$P(c^* \text{ is a zero divisor}) \;\lesssim\; \frac{32}{q^4} \approx 2^{-123.0},$$

since $q^4 \approx 2^{128}$ and $32 = 2^5$. The project uses this number in its tag argument
(`docs/SOUNDNESS-PROOFS.md` §5, open item 9). It is a **heuristic**, not a theorem: it assumes the slot residues of a
SMILE challenge difference are uniform over $F_{q^4}$, and the true marginal for this challenge distribution has not
been derived.

### The heuristic is optimistic: finding F1

The 2026-12-04 review checked the paper's own accounting and found a missing term. SMILE's Lemma A.1 gives a per-slot
point mass $p \approx 2^{-31.4}$ at $q \approx 2^{32}$ with $d/\ell = 4$; the extractor needs
$\varepsilon \ge 32\cdot p^{d/\ell}$ (Theorem B.1), and the per-challenge soundness error is about
$2p^{d/\ell} + q^{-d/\ell}$. So:

| quantity | value |
|---|---|
| knowledge error $32\cdot p^{d/\ell} = 32\cdot(2^{-31.4})^4$ | $\approx 2^{-120.6}$ |
| per-challenge error $\approx 2p^{d/\ell} + q^{-d/\ell}$ | $\approx 2^{-124}$ |
| uniform-slot heuristic $32/q^4$ | $\approx 2^{-123.0}$ |

The paper's floor is about $2^{2.4}$ **worse** than the heuristic. The lesson: quote the heuristic as an estimate with
its assumptions, not as the soundness level. The **proven** soundness of the shipped proof system is therefore on the
order of **121–124 bits, not 128**. Whether that caps practical security or is looseness in the paper's proof cannot
be settled without Fiat–Shamir loss accounting, which neither the paper nor this repository does — and that absence is
part of finding F1. The project records the decision as open: restate the security claim, or change parameters.

## Product sets: right decomposition, wrong coordinates

A **product set** is a set built by choosing each coordinate independently from its own allowed list:
$\prod_i S_i$. Two different decompositions are in play, and confusing them is the classic mistake.

- **Coefficient coordinates.** The challenge set *is* a product set here: $C = \prod_{j=0}^{127}\{-1,0,1\}$, because the
  sampler draws each coefficient independently. The same is true of the difference set.
- **Slot coordinates.** Under the CRT, $R_q \cong \prod_{i=1}^{32} F_{q^4}$, and the map from 128 coefficients to the 32
  slot residues is an invertible linear map that **mixes** coefficients. In slot coordinates the challenge set is *not* a
  product set: whether a slot residue is zero is a condition on a linear combination of many coefficients.

This matters because the event the extraction argument cares about — "some slot of $c^*$ is zero" — is not a
coefficient-by-coefficient event, and the set of challenge differences that are **units** is not a product set in the
coefficient domain: you cannot decide it one coefficient at a time. The ring's algebra lives in the slot domain, so the
useful "product" is the one over slots; the challenge distribution does not respect that product, which is exactly why
the project uses a union bound and a heuristic rather than a product of 32 exact per-slot probabilities.

(There is a second, different use of "product set" in this project: every relation the proof system can check is a
product of per-slot constraints, and the statements Gram wants — digit membership, integer balance — are not such
products. That is the value-binding obstruction of `docs/ZK-CONSTRAINTS.md`, not a fact about challenges. Keep the two
ideas apart.)

## Worked example

**Toy sizes.** For $n$ coefficients the chance two independent draws agree is $(3/8)^n$:

| $n$ | $(3/8)^n$ | as a power of two |
|---|---|---|
| 4 | $81/4096 \approx 0.0198$ | $2^{-5.66}$ |
| 8 | $81^2/4096^2 \approx 3.9\times10^{-4}$ | $2^{-11.3}$ |
| 128 | $2.99\times10^{-55}$ | $2^{-181.1}$ |

**The norms.** At $n = 128$: expected counts are 64 zeros, 32 plus-ones and 32 minus-ones; $E[\|c\|_2^2] = 64$, so a
typical $\|c\|_2 = 8$; every coefficient has $|c_j| = 1$ or $0$, so $\|c\|_\infty \le 1$.

**The real numbers.** With $q = 4{,}294{,}966{,}337 \approx 2^{32}$,

$$(3/8)^{128} \approx 2.99\times 10^{-55} \approx 2^{-181.1}, \qquad
32/q^4 = 32 / 3.40\times 10^{38} \approx 9.4\times 10^{-38} \approx 2^{-123.0}.$$

The paper's floor is $32\cdot(2^{-31.4})^4 \approx 2^{-120.6}$, and
$2p^{d/\ell} + q^{-d/\ell} \approx 2^{-124.6} + 2^{-128} \approx 2^{-124.5}$. So the heuristic $2^{-123.0}$ sits between
the per-challenge term and the knowledge error —
above the per-challenge term, below the knowledge error — and the honest statement is "about 121–124 bits, not 128".

**A toy version of the union bound.** If a slot field had only 17 elements and a difference were uniform in each slot, a
slot would be zero with probability $1/17$, and the union bound over 32 slots would give $32/17 > 1$ — useless. The real
slots are $F_{q^4}$ with $q^4 \approx 2^{128}$ elements, so the per-slot probability is $q^{-4}$ and the same union
bound becomes small. That is why the field degree 4 — and the modulus choice that produces it — is the parameter that
decides the extraction probability.

## Exercises

1. **By hand.** Compute $E[c^2]$ and $E[\|c\|_2^2]$ for the paper's challenge distribution, and for uniform ternary.
   Which is smaller, and why does that help the proof size?
2. **By hand.** How many challenges are there? Express $3^{128}$ as a power of two (two decimal places). Why does the
   support size matter for unpredictability?
3. **By hand.** Compute $32/q^4$ and $32\cdot(2^{-31.4})^4$. Which is larger, and by how many bits? What does that say
   about which number is optimistic?
4. **Explain.** The two challenges $c'$ and $\tilde c'$ are both units, yet $c^* = c' - \tilde c'$ can be a zero
   divisor. Explain how, using slots. Which claim — S1 or S2 — is harmed, and which is not?
5. **Explain.** "The challenge set is a product set in the coefficient domain but not in the slot domain." What does
   each half mean, and why does the difference matter for the probability analysis?
6. **Command.** Use `setmembership._draw_ternary` (or draw 128 bytes and apply the thresholds) and check that a
   sampled challenge has coefficients in $\{-1,0,1\}$ and that `_is_unit` accepts it. Then compute `32/q**4` and
   `(3/8)**128` in Python and compare with the lesson's figures.
7. **Harder.** The uniform-slot heuristic is not proven for SMILE's challenge distribution. What exactly would a proof
   need to show, and why is that open item 9 in `docs/SOUNDNESS-PROOFS.md` §8 rather than a settled number?

## Answers

1. Paper's distribution: $E[c^2] = \tfrac12$, $E[\|c\|_2^2] = 64$. Uniform ternary: $E[c^2] = \tfrac23$,
   $E[\|c\|_2^2] = 256/3 \approx 85.3$. The paper's distribution has the smaller second moment, so $c\cdot u$ is
   shorter on average (about 15% in standard deviation), which tightens the response bound and the proof size.
2. $3^{128} \approx 2^{202.88}$ (since $\log_2 3 \approx 1.58496$). Guessing a challenge has probability about
   $2^{-202.9}$; more importantly, the extractor can draw many independent challenges, and the collision probability
   $(3/8)^{128}$ is negligible.
3. $32/q^4 \approx 2^{-123.0}$; $32\cdot(2^{-31.4})^4 = 2^{-120.6}$. The paper's floor is larger by about 2.4 bits,
   so the uniform-slot heuristic is optimistic: it understates the failure probability.
4. Each slot of $c'$ and of $\tilde c'$ is nonzero (both are units). If the two draws happen to have the **same**
   slot residue somewhere, the difference is zero in that slot, so $c^*$ is a zero divisor. If they agree in every slot
   then $c^* = 0$; if they agree nowhere, $c^*$ is a unit. A zero-divisor $c^*$ is harmless for S1 (the class-row
   argument only needs $c^* \neq 0$: the zero row gives $0 = c^*\cdot b_\iota$, and the constant $b_\iota=1$ still
   forces $c^*=0$), but it hurts S2, because the tag is only pinned where $c^*$ is invertible.
5. In coefficient coordinates, the sampler chooses each of the 128 coefficients independently from $\{-1,0,1\}$, so the
   set is a product. Under the CRT, a slot residue is a linear combination of coefficients, so a condition like "this
   slot is zero" cannot be checked coefficient by coefficient; in slot coordinates the set is not a product. The
   difference matters because the soundness analysis is about slot-residue events, and a union bound plus a uniformity
   heuristic is used instead of an exact product computation.
6. A sampled challenge is a 128-tuple of values in $\{-1,0,1\}$; `_is_unit` returns True unless some slot residue is
   zero. The Python expressions give $32/4294966337^4 \approx 9.40\times10^{-38}$ and
   $(3/8)^{128} \approx 2.99\times10^{-55}$, matching the table.
7. A proof would need the **exact marginal distribution** of the 32 slot residues of $c^* = c' - \tilde c'$ for
   SMILE's i.i.d.-ternary challenge distribution, and a bound on the probability that any slot is zero — or a
   different, provable argument that the tag is pinned where it matters. It is open because the paper does not derive
   that marginal for this challenge space; the project records the gap as item 9 in `docs/SOUNDNESS-PROOFS.md` §8 and
   uses the heuristic only as an estimate.

## Where this lives in the code

- `radix_core/candidate_b/lattice/setmembership.py` — `_draw_ternary` (the byte thresholds and the
  $\tfrac12,\tfrac14,\tfrac14$ distribution), `_is_unit` (the two-regime unit test), and the verifier's unit checks on
  both challenges.
- `radix_core/candidate_b/lattice/subring.py` — `slots`, `glue`, `slot_multiply`: the quartic CRT that defines the 32
  slots.
- `radix_core/candidate_b/lattice/ntt.py` — `try_transform` (which regime the modulus is in) and `forward` (the
  split-regime unit test).
- `radix_core/candidate_b/lattice/params.py` — `PROTOTYPE_MODULUS = 4294966337` with the comment recording
  $\mathrm{ord}_{256}(q)=4$, and `SPLIT_PROTOTYPE_MODULUS` for contrast.
- `radix_core/candidate_b/lattice/sigma.py` — `_challenge`: the same ternary distribution, with the comment that sigma
  and set membership must not draw from different spaces.
- `experiments/irreducible_modulus_search.py` — how the modulus was chosen; `experiments/mask_calibration.py` — the
  measured variance 627 versus the model 640.
- `tests/test_candidate_b_unit_checks.py` — the unit tests in both regimes; `tests/test_candidate_b_setmembership.py`
  — honest proofs and the challenge checks.
- `docs/REVIEW-FINDINGS.md` (Q3′ — the old $\sim2^{-24}$ split-modulus failure), `docs/SOUNDNESS-PROOFS.md` §5 and
  §8 item 9, `docs/AUDITS/2026-12-04-independent-cryptographer.md` F1 (the error floor).

## Checkpoint

1. Why is the challenge ternary, and what two things would go wrong with a large challenge?
2. What is the distribution of the challenge coefficients, and why is $E[c^2]$ smaller than under uniform ternary?
3. When is an element of $R_q$ a unit, in terms of slots? When is a nonzero element a zero divisor?
4. Why can $c^* = c' - \tilde c'$ be nonzero and still not invertible? Which claim does that threaten?
5. State the uniform-slot heuristic for a challenge difference vanishing in some slot, and say in one sentence why it
   is optimistic.
