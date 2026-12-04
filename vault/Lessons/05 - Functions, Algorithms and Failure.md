---
title: Functions, Algorithms and Failure
tags: [lesson, module-0]
---

# 05 - Functions, Algorithms and Failure

## What you will be able to do

- Define big-O precisely, say what it hides, and simplify a running-time expression to leading order.
- Explain why a $2^{60}$ "operations" estimate is meaningless until the constants are fixed.
- Convert between operation counts and real time, and read a security estimate as a cost model with a band.
- Distinguish deterministic from randomised algorithms, and say why a prover may legitimately abort and retry.
- Explain why "a hash behaves like a random function" is an assumption, not a theorem.

## Before you start

[[01 - Numbers and Clocks]] for large-power arithmetic, [[04 - Probability, Randomness and Gaussians]] for expected
attempts, and [[02 - Polynomials and Factoring]] for polynomial multiplication costs. [[Performance Measurements]] has
the measured timings quoted below.

## Why this matters

Every security claim in this course is a statement about work: the project prices its main security relation at about
$2^{158}$ operations, a collision needs about $2^{128}$, and proving takes about $228$ ms. Without a defined unit those
statements are noise. Big-O describes growth, but the project lives at fixed sizes — $q$ is fixed, $d = 128$ is fixed —
so constants and low-order terms decide real answers. This lesson also explains two deliberate behaviours that look like
bugs: the prover sometimes aborts and retries, and the hash is treated as if it produced perfectly random output.

## The idea in one paragraph

A function is a rule turning input into output; an algorithm is a finite procedure computing it. To compare algorithms
we count how the number of steps grows with input size, and big-O records only that growth, throwing away constant
factors. That is right for "which is faster eventually" and wrong for "is this attack feasible on this machine", because
a hidden factor of a trillion is forty binary orders of magnitude. Randomness buys simplicity and hiding, but it also
means an algorithm can occasionally fail or start over, so a randomised algorithm comes with two numbers: average time
and give-up rate. Finally, hash functions are used as though each output were an independent random value; that model is
useful and is an assumption about a concrete algorithm, not a theorem.

## Big-O, honestly

For an algorithm, the input has a size $n$; **running time** counts elementary steps, and an **operation** is whatever
we agree to count — a machine instruction, a comparison, a polynomial multiplication, a "core" operation in an
estimator. Two degree-$128$ polynomials need $128^2 = 16{,}384$ coefficient products naively, or about
$32 \cdot 16 = 512$ through the quartic slots plus reconstruction; at a fixed $d = 128$ those constants are part of the
answer, not noise.

Write $f(n) = O(g(n))$ if there are constants $C > 0$ and $n_0$ with $|f(n)| \le C\,g(n)$ for all $n \ge n_0$: eventually
$f$ is bounded by a constant multiple of $g$. It forgets the constant $C$ and lower-order terms.

For example $f(n) = 4n^3 + 100n^2 + 9$ satisfies $f(n) \le 113n^3$ for $n \ge 1$, so $f(n) = O(n^3)$. At $n = 128$,
though, the terms are $4 \cdot 128^3 = 8{,}388{,}608$ and $100 \cdot 128^2 = 1{,}638{,}400$: the "negligible" term is
nearly a fifth of the leading one. Big-O tells you how cost *grows*, not what it *is*.

This is the central warning for cryptography. "This attack takes $2^{60}$ operations" is not a statement about $2^{60}$
anything until the unit is fixed. If one "operation" in the count is itself $2^{40}$ elementary steps — plausible when
the operation is a matrix-vector product over 1664 coordinates — then the real cost is
$2^{60} \cdot 2^{40} = 2^{100}$ steps. The hidden constant has moved the estimate by forty bits, which dwarfs the
$\pm 15$-bit band the project quotes around its security estimates. Constants can also change by more than a hundred
without changing the algorithm: the quartic-CRT ring multiplication costs $3{,}233$ µs in the Python reference and
$20.1$ µs in Rust on this project's machine, a factor of about $161$, or $7.3$ bits.

So use two languages together: big-O for structure and algorithm choice, concrete counts and measured constants for
security claims. The project's figures are concrete: proof size $23{,}296$ bytes, about $227.8$ ms to prove and
$60.4$ ms to verify in Rust, and security estimates of $2^{158.0}$ classical / $2^{182.2}$ MATZOV and $2^{153.9}$ /
$2^{179.5}$ — **generic-attack estimates only**, with a $\pm 15$-bit band, not proofs of hardness.

## Randomised algorithms

A **deterministic** algorithm always gives the same output for the same input. A **randomised** algorithm draws random
values, so its running time and sometimes its output are random variables. Two useful kinds:

- **Monte Carlo:** always finishes quickly but may be wrong with small probability.
- **Las Vegas:** never wrong, but its running time is random and it may abort.

Proof generation is Las Vegas in spirit: if it returns a proof, the proof is correct; if it cannot, it raises an error
rather than emit something false. The verifier is fully deterministic — randomness enters only through hash challenges,
fixed by the transcript, so every machine accepts or rejects the same bytes identically.

## Why randomised algorithms abort

There are three honest reasons a randomised algorithm gives up.

1. **The distribution must be corrected.** The prover needs a Gaussian-distributed response; the clean way is to sample
   a candidate and accept it with the right probability, discarding it otherwise. Each discard aborts one attempt.
2. **Unlucky randomness is possible.** Each attempt succeeds with some probability $p < 1$, so the number of attempts
   is geometric (tries until the first success): the chance of needing more than $t$ is $(1-p)^t$. A loop must have a
   cap, or a rare input could run forever. The cap here is $64$ (`MAX_ATTEMPTS` in `setmembership.py`); hitting it raises
   an error.
3. **Aborting is safer than continuing.** Sending a response that might leak the secret is worse than stopping. An
   abort costs liveness, not soundness: an attacker who can force aborts can mount a denial-of-service or timing attack,
   but cannot make a false proof verify. C-10, the timing channel from rejection sampling, is recorded as a measured
   owner decision.

The project measures about $4$ attempts per proof at the median; the $64$ cap bounds the tail, not the normal cost.
"With overwhelming probability" means the failure probability is such a small power of two that the union over every
event in the system is still negligible — Lesson 04's union bound cashes that out.

## Hashing and the random-function assumption

A **hash function** $H$ takes any byte string and returns a fixed-length digest; the project's transcript uses SHAKE-256,
which has a 256-bit security level and arbitrary output length (the ring digest is 32 bytes). Three properties are
wanted:

- **preimage resistance:** given an output, finding an input hashing to it costs about $2^{256}$;
- **second-preimage resistance:** given one input, finding a different input with the same output costs about $2^{256}$;
- **collision resistance:** finding any two inputs with the same output costs about $2^{128}$, by the birthday bound.

The last figure is half the 256-bit level, as in Lesson 04; the project's claims are written that way.

The stronger model is the **idealised random function**, or random oracle: every distinct input gets a fresh,
independently uniform output, the same input always gives the same output, and the values are otherwise unrelated and
unpredictable. Under that model challenges behave like independent uniform draws, and Fiat–Shamir — turning an
interactive proof into a non-interactive one by hashing the transcript — has clean security proofs. A real hash, however,
is a concrete algorithm with structure. **"SHAKE-256 behaves like a random function" is an assumption, not a theorem.**
It is assumption A4 in `docs/SOUNDNESS-PROOFS.md` ("Fiat–Shamir in the random-oracle model (SHAKE256)"), and
`docs/ZK-CONSTRAINTS.md` records the claim that the non-interactive proof hides its secret as believed, not proved
here. The project's
`transcript.py` says the same: it "carries no security claim of its own beyond collision resistance of SHAKE-256". The
compensating discipline is domain separation and length-prefixed framing: every protocol has its own tag, and every
field carries its label and length, so two transcripts cannot collide through an encoding ambiguity rather than by
breaking the hash.

## Worked example

**(a) Big-O and constants.** $4n^3 + 100n^2 + 9 = O(n^3)$; at $n = 128$ the quadratic term is $1{,}638{,}400$ against
$8{,}388{,}608$ for the cubic, about a fifth of the total.

**(b) A hidden constant.** $2^{60}$ operations at $2^{40}$ elementary steps each is $2^{100}$ steps; at $2^{32}$ steps
per second that is $2^{68}$ seconds, about $9.4 \times 10^{12}$ years.

**(c) Retry arithmetic.** An attempt succeeds with probability $1/3$, so the expected number is $3$; the chance of ten
consecutive failures is $(2/3)^{10} \approx 0.0173$.

**(d) Hash costs.** A 256-bit digest gives collision search about $2^{128}$ and preimage search about $2^{256}$; a
128-bit digest halves the first to $2^{64}$ but not the second from $2^{128}$.

**(e) Real numbers.** The proof is $23{,}296$ bytes and costs $227.8$ ms to produce and $60.4$ ms to verify in Rust; one
ring multiplication costs $3{,}233$ µs in Python and $20.1$ µs in Rust, a constant-factor difference of $7.3$ bits.

## Exercises

1. **By hand.** Simplify $4n^3 + 100n^2 + 9$ to big-O form, and evaluate both terms at $n = 128$ to show why the
   constant still matters here.
2. **By hand.** How long is $2^{50}$ steps at $2^{32}$ steps per second? Give seconds and days.
3. **By hand.** If an "operation" is really $2^{40}$ elementary steps, how long does a $2^{60}$-operation estimate take on
   a machine doing $2^{60}$ elementary steps per second? Give seconds and years.
4. **By hand.** A randomised attempt succeeds with probability $1/4$. What is the expected number of attempts, and the
   probability of ten consecutive failures?
5. **By hand.** Explain the claimed work for a collision and for a preimage against a 256-bit hash, and why the collision
   number is smaller.
6. **Python.** Simulate a 16-bit hash by sampling integers from $0$ to $65{,}535$ until a repeat occurs; repeat many
   times and report the mean number of draws. Compare with $\sqrt{\pi \cdot 65{,}536/2}$ and with $1.18\sqrt{N}$.
7. **Python.** Time `pow(7, e, 17)` for $e = 10^5, 10^6, 10^7$. Does the time grow like the exponent or like its
   logarithm? Explain with repeated squaring.

## Answers

1. $f(n) \le 113n^3$ for $n \ge 1$, so $O(n^3)$. At $n = 128$: $8{,}388{,}608$ versus $1{,}638{,}400$, so dropping the
   quadratic term understates the cost by about $19.5\%$ — significant when the claim is a budget.
2. $2^{50}/2^{32} = 2^{18} = 262{,}144$ seconds; at $86{,}400$ seconds per day, about $3.03$ days.
3. $2^{60} \cdot 2^{40} = 2^{100}$ elementary steps; at $2^{60}$ per second the time is $2^{40}$ seconds, about
   $34{,}900$ years.
4. Expected attempts $1/p = 4$. Ten failures: $(3/4)^{10} = 59{,}049/1{,}048{,}576 \approx 0.0563$, about $5.6\%$.
5. Collision: birthday bound, about $\sqrt{2^{256}} = 2^{128}$. Preimage: a targeted search over the output space,
   about $2^{256}$. The collision is easier because any pair will do.
6. The simulation mean should be around $321$; the theoretical first-collision mean is
   $\sqrt{\pi N/2} \approx 320.9$ for $N = 65{,}536$, while the 50%-chance point is $1.18\sqrt{N} \approx 302$.
7. The times are tiny and grow slowly — a few squarings per factor of ten in the exponent — because repeated squaring
   needs about $\log_2 e$ multiplications: cost is $O(\log e)$, not $O(e)$.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring.py` — `mul_naive` is the $O(d^2)$ reference; `mul` dispatches to the fast path;
  `MUL_COUNT` instruments measured multiplication counts for the cost model.
- `radix_core/candidate_b/lattice/setmembership.py` — `MAX_ATTEMPTS = 64` and the retry loop in `prove` implement
  abort-and-retry; a cap failure raises an error rather than returning a bad proof.
- `radix_core/candidate_b/lattice/transcript.py` — `Transcript.challenge` squeezes SHAKE-256 with domain tags and
  length-prefixed framing; the docstring claims nothing beyond collision resistance.
- `radix_core/candidate_b/lattice/csprng.py` — `CipherRng` is SHAKE-256 in counter mode, not Python's Mersenne Twister.
- `docs/SOUNDNESS-PROOFS.md` — assumption A4 states the Fiat–Shamir random-oracle model (SHAKE256).
- `PERFORMANCE.md` — measured $3{,}233$ µs (Python quartic CRT) versus $20.1$ µs (Rust), and the $227.8$ ms / $60.4$ ms
  prove and verify figures.
- `tests/test_candidate_b_ntt.py` — `test_multiply_agrees_with_the_naive_convolution`;
  `tests/test_candidate_b_csprng.py` — `test_it_is_not_mersenne_twister`.

## Checkpoint

1. Give the definition of $f(n) = O(g(n))$, and name two things it deliberately ignores.
2. Why is a "$2^{60}$ operations" estimate not a security claim on its own? Give the $2^{40}$-constant example.
3. Explain the difference between a Monte Carlo and a Las Vegas algorithm, and which one proof generation resembles.
4. Why does the prover abort, what does the cap of $64$ protect against, and why is an abort not a soundness failure?
5. What does the random-oracle model assume, and why is it an assumption rather than a theorem about SHAKE-256?

**Next:** [[06 - Finite Fields and Units]] moves from tools to algebra: the field $F_q$, inverses, orders and zero
divisors. In Lesson 06 we will use the clock arithmetic of Lesson 01 to see why "every nonzero element is invertible"
makes division legal; in Lesson 11 hashing becomes the transcript that binds a proof; and in Lesson 15 the cost model
behind the $2^{158.0}$ estimate becomes the subject.
