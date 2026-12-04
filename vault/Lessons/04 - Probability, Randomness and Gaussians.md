---
title: Probability, Randomness and Gaussians
tags: [lesson, module-0]
---

# 04 - Probability, Randomness and Gaussians

## What you will be able to do

- Compute probabilities for coins and dice, including exactly $k$ successes in $n$ independent trials.
- Compute expectation and variance, and say what each one measures.
- Use the birthday bound to say how many samples a collision needs, and why a 256-bit hash has 128-bit collision
  security.
- Use the union bound to turn many tiny failure probabilities into one bound on "anything fails".
- Explain rejection sampling — sample, accept with probability, retry — and why a proof system uses it.
- Describe a discrete Gaussian and say why the masking widths are about $2{,}583$ and $1{,}673$.

## Before you start

[[01 - Numbers and Clocks]] and [[03 - Vectors, Matrices and Norms]]. You need fractions, powers of two, and the idea of a
norm. [[Norms and Why They Matter]] is the reference note for the masking part. No statistics course is assumed.

## Why this matters

Gram's security claims are probabilistic, not certainties: a forger succeeds with probability at most about $2^{-120}$, a
collision in a 256-bit hash costs about $2^{128}$ work, and a proof is occasionally abandoned and retried. The verifier
never samples; the **prover** does, and its randomness is what hides the secret. Biased or repeated randomness leaks the
secret — the review history contains exactly such a defect. This lesson gives you the three tools used throughout: the
birthday bound, the union bound, and rejection sampling. The last is the mechanism Lesson 13 depends on, so it is
introduced here in full.

## The idea in one paragraph

Probability is bookkeeping for uncertainty. Ten fair coin flips have a thousand and twenty-four equally likely
sequences, so "all heads" has one chance in a thousand and twenty-four. The average outcome is the expectation, and how
far outcomes typically stray from it is the variance. Two surprising facts follow. First, draw enough samples from a
large set and a repeat becomes likely much sooner than intuition suggests — with a few dozen people in a room, two share
a birthday about half the time. Second, if many separate bad events each have a tiny probability, the chance that at
least one happens is at most the sum of those probabilities. Finally, a computer has no true randomness, only a
deterministic-looking stream, and if it is predictable everything built on it collapses. Some distributions cannot be
sampled directly; the trick then is to produce a candidate and accept or reject it at random until one is accepted — the
same trick that keeps a proof from leaking its secret.

## Probability spaces and coin flips

A **random variable** is a quantity determined by a random outcome. Write $X = 1$ for heads and $X = 0$ for tails; a
fair coin gives each probability $1/2$. Events are **independent** when the probability of both is the product of the
probabilities. Ten independent flips have $2^{10} = 1024$ equally likely sequences, so

$$P(\text{ten heads}) = \left(\tfrac12\right)^{10} = \frac{1}{1024} \approx 0.00098.$$

This is the fourth diagnostic question from [[00 - Course Map]].

## Expectation and variance

The **expectation** is the probability-weighted average, $\mathbb{E}[X] = \sum_x x\,P(X = x)$. For a fair die,
$\mathbb{E}[X] = (1 + \cdots + 6)/6 = 3.5$. The **variance** is the average squared distance from the mean,
$\operatorname{Var}[X] = \mathbb{E}[X^2] - \mathbb{E}[X]^2$, and its square root is the standard deviation $\sigma$. A
fair coin has $\mathbb{E}[X] = 1/2$ and $\mathbb{E}[X^2] = 1/2$, so $\operatorname{Var}[X] = 1/4$ and $\sigma = 1/2$.

Expectation is **linear**: $\mathbb{E}[X + Y] = \mathbb{E}[X] + \mathbb{E}[Y]$ always. For independent variables,
variances add too: $\operatorname{Var}[X + Y] = \operatorname{Var}[X] + \operatorname{Var}[Y]$.

## The binomial distribution

With $n$ independent trials, each succeeding with probability $p$, the number of successes $X$ satisfies

$$P(X = k) = \binom{n}{k} p^k (1-p)^{n-k}, \qquad \binom{n}{k} = \frac{n!}{k!\,(n-k)!}.$$

For ten fair flips, exactly five heads has probability $\binom{10}{5}2^{-10} = 252/1024 \approx 0.246$; all ten heads
is $2^{-10} = 1/1024$.

## Collisions and the birthday bound

If a function has $N$ possible outputs and you sample inputs at random, how soon do two outputs collide? With $k$
samples there are $k(k-1)/2$ pairs, each colliding with probability $1/N$, so for small $k^2/N$,

$$P(\text{collision}) \approx 1 - \exp\!\left(-\frac{k(k-1)}{2N}\right).$$

For $N = 365$ and $k = 23$: $253$ pairs and $1 - e^{-253/365} \approx 0.50$ (exactly about $0.507$). A 50% collision
chance needs $k \approx 1.18\sqrt{N}$. A 256-bit hash has $N = 2^{256}$, so collisions need about $\sqrt{N} = 2^{128}$
samples — 128-bit collision security, not 256-bit. A 16-bit hash collides after about $300$ samples. This is why the
project's SHAKE-256 digests — fixed-length fingerprints of data — are useful bindings at that scale.

## The union bound

For events $A_1, \dots, A_m$,

$$P(A_1 \cup \cdots \cup A_m) \le \sum_{i=1}^{m} P(A_i).$$

If a verifier runs $32$ independent checks and each can be fooled with probability at most $2^{-30}$, at least one fails
with probability at most $32 \cdot 2^{-30} = 2^{-25}$. If each of $1000$ proofs has a $2^{-100}$ bad chance, the total
is at most $1000 \cdot 2^{-100} \approx 2^{-90}$. The bound is deliberately crude, and that is fine: the individual terms
are astronomically small.

## Randomness on a computer

A computer has no true randomness, only a deterministic generator seeded unpredictably. Python's `random` module
(Mersenne Twister) is fine for simulations and **catastrophic for secrets**: $624$ consecutive outputs recover its whole
state. The project uses `CipherRng`, SHAKE-256 in counter mode, and derives per-signature streams with a counter so a
retry after rejection cannot reuse a mask. Similarly, drawing a uniform value
from a range by taking a remainder is biased when the range does not divide the generator's output space; the fix is to
draw again when the value falls outside the largest multiple of the range, which `randrange` does.

## Gaussians

The **discrete Gaussian** with standard deviation $\sigma$ gives integer $x$ probability proportional to

$$P(x) \propto \exp\!\left(-\frac{x^2}{2\sigma^2}\right),$$

normalised so the probabilities sum to one. It is the bell curve: values near zero are most likely, far values are
exponentially unlikely, and $\sigma$ sets the width. The project uses $s \approx 2{,}583.44$ for the response $z$ and
$s' \approx 1{,}672.98$ for $z'$, where $s$ is the paper's symbol for the standard deviation (not a security level).
Sampling is truncated at $12\sigma$, giving infinity-norm bounds $31{,}001$ and $20{,}075$; the code's tables store
exactly these distributions.

Why a bell curve? The mask must make the response's distribution essentially independent of the secret: for two possible
secrets, the distributions of $y + c \cdot s$ must be close. The Gaussian is the distribution the rejection-sampling
lemma is stated for, and its width is only about $1.6$ times the size of what it hides; a uniform mask would have to be
much wider, making every proof bigger.

## Rejection sampling

The concept in general form:

1. **Sample** a candidate from a distribution you can produce cheaply.
2. **Accept** it with some probability (possibly depending on the candidate).
3. If it is rejected, **discard it and retry**.

This is how you shape a distribution you cannot sample directly. Toy example: to get a uniform value in $\{1,2,3,4\}$
from a fair six-sided die, roll and accept $1$–$4$, otherwise roll again. Each accepted value is equally likely, the
acceptance probability is $2/3$, and the expected number of rolls is $1.5$.

The proof system uses the idea less obviously. The prover must send $z = y + c \cdot s$, where $y$ is a fresh Gaussian
mask and $c \cdot s$ is small. The sum is not exactly Gaussian, and a naive correction would leak $s$. Instead the prover
computes the candidate and decides at random whether to accept it, with a probability derived from the candidate and
$s$; on rejection it discards the candidate and draws a fresh mask. The accepted responses follow the intended
distribution (this is the paper's rejection-sampling lemma), so the transcript reveals nothing about $s$, and the
verifier never knows how many attempts were needed. The code caps attempts at $64$ (`MAX_ATTEMPTS` in
`setmembership.py`) and measures a median of about $4$; the earlier Python reference recorded $9.75$ attempts per proof.
Hitting the cap is an abort, never a forged proof.

Two caveats. Retrying costs time, and the retry count can leak through timing — C-10, the rejection-sampling timing
channel, is recorded as a measured owner decision. And every attempt must be fresh: reusing a mask lets two responses
satisfy $z_1 - z_2 = (c_1 - c_2)s$, exposing the secret. The nonce derivation includes the attempt counter for exactly
that reason.

## Worked example

**(a) Coin flips.** $P(\text{all heads in ten}) = 2^{-10} = 1/1024 \approx 0.00098$; exactly five heads is
$252/1024 \approx 0.246$.

**(b) Birthday.** With $N = 365$ and $k = 23$: $253$ pairs, collision probability $\approx 1 - e^{-253/365} \approx 0.50$.

**(c) Union bound.** $1000$ proofs, each bad with probability at most $2^{-100}$: total at most
$1000 \cdot 2^{-100} \approx 2^{-90}$.

**(d) Rejection sampling.** A fair die accepting $1$–$4$: $1.5$ expected rolls; five consecutive rejects has probability
$(1/3)^5 = 1/243 \approx 0.0041$.

**(e) Gaussian widths.** $12 \cdot 2{,}583.44 = 31{,}001.28$, so the truncation bound is $31{,}001$;
$12 \cdot 1{,}672.98 = 20{,}075.76$, so the second bound is $20{,}075$.

## Exercises

1. **By hand.** A fair coin is flipped four times. What is the probability of exactly two heads?
2. **By hand.** A fair die is rolled twice. Compute the expectation and variance of the sum.
3. **By hand.** For a hash with $N = 2^{32}$ outputs, roughly how many samples give a 50% collision chance? Give a power
   of two and the decimal.
4. **By hand.** A verifier performs $32$ checks, each failing with probability at most $2^{-30}$. Bound the probability
   that at least one fails, as a power of two.
5. **By hand.** Using $s \approx 2{,}583.44$ and $s' \approx 1{,}672.98$, check the $12\sigma$ bounds $31{,}001$ and
   $20{,}075$.
6. **By hand.** A fair ten-sided die samples uniformly from $\{1,\dots,7\}$ by rejecting $8,9,10$. What is the expected
   number of rolls, and the chance of ten consecutive rejects?
7. **Python.** Simulate $100{,}000$ runs of ten coin flips and estimate the probability of all heads. Then simulate the
   die-to-seven sampler and report the mean number of rolls and whether each value $1$–$7$ appears equally often.

## Answers

1. $\binom{4}{2} = 6$ of the $16$ equally likely sequences have two heads, so $P = 6/16 = 3/8$.
2. The sum has expectation $3.5 + 3.5 = 7$ and variance $35/12 + 35/12 = 35/6 \approx 5.83$.
3. $k \approx \sqrt{2 \cdot 2^{32}\ln 2} = 2^{16}\sqrt{2\ln 2} \approx 65{,}536 \cdot 1.177 \approx 77{,}000$, about
   $2^{16.2}$.
4. $32 \cdot 2^{-30} = 2^5 \cdot 2^{-30} = 2^{-25}$.
5. $12 \cdot 2{,}583.44 = 31{,}001.28$, truncated to $31{,}001$; $12 \cdot 1{,}672.98 = 20{,}075.76$, truncated to
   $20{,}075$.
6. Acceptance probability $7/10$, so expected rolls $10/7 \approx 1.43$. Ten consecutive rejects:
   $(3/10)^{10} \approx 5.9 \times 10^{-6}$.
7. The estimate should land near $1/1024 \approx 0.001$. The rejection sampler's mean is near $10/7 \approx 1.43$, and
   the counts of $1$–$7$ should be roughly equal — the retry is what removes the bias.

## Where this lives in the code

- `radix_core/candidate_b/lattice/gaussian.py` — `from_uniform` maps a 32-bit uniform and a sign bit to a discrete
  Gaussian sample from a shared table; `sample` is the runtime interface; tables are the `gaussian_w*.bin` files in
  `radix_core/candidate_b/lattice/tables/`, generated by `experiments/make_gaussian_tables.py`.
- `radix_core/candidate_b/lattice/setmembership.py` — `MASK_M = math.sqrt(1.5)`, `MAX_ATTEMPTS = 64`, `_gaussian` (mask
  sampler), `_reject` (the paper's Rej1 decision) and the retry loop in `prove` are the rejection sampler.
- `radix_core/candidate_b/lattice/csprng.py` — `CipherRng` is SHAKE-256 in counter mode; `randrange` rejects out-of-range
  draws to avoid modulo bias; `derive_nonce` binds the attempt counter so a retry cannot reuse a mask.
- `radix_core/candidate_b/lattice/transcript.py` — `challenge` squeezes SHAKE-256 output, so challenges are derived
  from the transcript hash.
- `tests/test_candidate_b_discrete_gaussian.py` — `test_from_uniform_matches_the_rust_implementation` and
  `test_the_truncation_is_negligible`; `tests/test_candidate_b_csprng.py` pins the generator.

## Checkpoint

1. Why does "expected number of tries" matter to a prover, and what would happen if retries were disallowed?
2. What does the birthday bound say about a 256-bit hash, and why is the answer $2^{128}$ rather than $2^{256}$?
3. State the union bound and give the numeric example from this lesson.
4. Why a Gaussian mask rather than a uniform one, and what does the width $\sigma$ measure?
5. Explain rejection sampling in three steps, and say why the verifier need not know how many attempts a proof took.

**Next:** [[05 - Functions, Algorithms and Failure]] turns "how many tries" and "how much work" into big-O, hidden
constants and abort probabilities. In Lesson 13 we will use rejection sampling directly in the zero-knowledge proof (one
that reveals nothing about the secret beyond the statement), and in Lesson 10 these Gaussian widths become the
verifier's $\beta$ and $\beta'$ bounds.
