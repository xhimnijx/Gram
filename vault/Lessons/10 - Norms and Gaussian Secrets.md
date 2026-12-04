---
title: Norms and Gaussian Secrets
tags: [lesson, module-1]
---

# 10 - Norms and Gaussian Secrets

## What you will be able to do

By the end of this lesson you can:

1. Compute the $\ell_2$ and $\ell_\infty$ norms of a vector of polynomial coefficients, using centred representatives.
2. Explain why the verifier checks **both** norms: one sets the security target, the other makes the compact encoding possible.
3. Reproduce the shipped numbers: $s \approx 2{,}583.44$, $s' \approx 1{,}672.98$, $\beta = 230{,}144$, $\beta' = 96{,}512$, and the $12\sigma$ caps $31{,}001$ and $20{,}075$.
4. Explain why a mask is sampled from a discrete Gaussian and what rejection sampling does to the output distribution.
5. Explain the difference between the **secret bound** $\mu = 5$ and the **response bound** $\beta$, and why the second is the security parameter.
6. Explain why short responses are the reason the M-SIS instance is hard.

## Before you start

- [[03 - Vectors, Matrices and Norms]] — $\ell_2$, $\ell_\infty$, and the geometry of short vectors.
- [[04 - Probability, Randomness and Gaussians]] — mean, variance, and the shape of a Gaussian.
- [[07 - The Ring R_q]] and [[09 - Modules, Matrices and Lattice Problems]] — coefficients, SIS, M-SIS, targets.
- [[Norms and Why They Matter]] — the vault's reference note on this material.

## Why this matters

The verifier's norm checks are the most consequential few lines in the protocol. If they are too loose, an attacker can answer with long responses and the M-SIS instance the argument rests on becomes easy — the security parameter silently becomes the size of the bound instead of the size of the secret. If they are too tight, honest proofs are rejected. And the form of the check decides the wire format: a $\ell_\infty$ bound at $12\sigma$ is what lets each coefficient of $z$ be written in two bytes instead of four. The vault note [[Norms and Why They Matter]] records that an earlier infinity-only check was a real defect; this lesson explains why the present pair of checks is right.

## The idea in one paragraph

A response is a list of coefficients. To say how big it is we use the Euclidean length of the whole list, and separately the largest single coefficient. A mask is added to hide the secret, and it must be drawn from a bell curve wide enough that the result reveals nothing; if the result is too large the verifier rejects it, so the prover sometimes retries. The two bounds then do two different jobs: the Euclidean bound is the size the security estimate prices, and the maximum-coefficient bound guarantees every coefficient fits in the two bytes the wire format uses.

## Two ways to measure a vector

A **vector** here is a list of polynomials, each with 128 coefficients. The norms are taken over **all** the coefficients, after centring:

$$
\lVert v\rVert_2 = \sqrt{\sum_{i}\sum_{j} \widehat{v}_{i,j}^{\,2}},
\qquad
\lVert v\rVert_\infty = \max_{i,j} \lvert \widehat{v}_{i,j}\rvert,
$$

where $\widehat{v}_{i,j}$ is the **centred representative** in $(-q/2,q/2]$ of the residue $v_{i,j}$. Centring is essential: a residue stored as $q-1$ is the integer $-1$, not a number near $4.29$ billion. The code is `ring.centered`; `ring.l2_squared` computes the squared norm and `ring.norm_inf` the infinity norm. `l2_squared` deliberately does not reduce modulo $q$ — a residue is meaningless for comparing against a real bound.

For the shipped tagged proof $z$ has $W = 31$ polynomials, so $31\cdot128 = 3968$ coefficients; $z'$ has $\ell = 13$ polynomials, so $13\cdot128 = 1664$. (The untagged shape has $W = 29$; the numbers below are for the shipped tagged shape.)

## The masking problem

The prover does not send the secret $s$. It sends a masked response $z = y + c\cdot s$, where $y$ is a random mask. Two requirements fight each other: $y$ must be **wide** enough that $z$ is statistically independent of $s$, and **narrow** enough that $z$ stays under the verifier's bound and the proof stays small.

The paper's compromise is a **discrete Gaussian** mask: each coefficient of $y$ is drawn from a discrete Gaussian with standard deviation $s$ (the paper's symbol; this is not "security level"). The width is calibrated from the measured size of $c\cdot s$, and rejection sampling — the paper's `Rej1` — lets the prover use a narrower mask than a plain Gaussian would need. The shipped factor is `MASK_STD_FACTOR = 464.0`, and the width for a vector of $W$ polynomials is $s = 464\sqrt{W}$.

For $W=31$ this is $s = 464\sqrt{31} \approx 2{,}583.44$. For $z'$, with width $\ell=13$, it is $s' = 464\sqrt{13} \approx 1{,}672.98$. The ternary challenge distribution is what keeps $c\cdot s$ small enough for these widths to work.

`Rej1` is bimodal: it rejects when the inner product $\langle z, v\rangle$ is negative, and otherwise accepts with a probability chosen so the output distribution is the intended one. With $M = \sqrt{3/2}$ the acceptance probability is at least $1/(2M^{2}) = 1/3$, so the prover retries — an abort behaviour allowed for in the zero-knowledge argument (assumption A5 of `docs/SOUNDNESS-PROOFS.md`; soundness does not use it).

## The four numbers: s, s', β, β'

The $\ell_2$ bound is defined from the mask width by

$$
\beta^{2} = s^{2}\cdot 2Wd, \qquad (\beta')^{2} = (s')^{2}\cdot 2\ell d,
$$

which is what `setmembership._response_bound` computes. Substituting $s = 464\sqrt{W}$ and $s' = 464\sqrt{\ell}$ with $d=128$ gives the exact shipped values:

$$
\beta^{2} = 52{,}966{,}260{,}736 \;\Longrightarrow\; \beta = 230{,}144,
$$

$$
(\beta')^{2} = 9{,}314{,}566{,}144 \;\Longrightarrow\; \beta' = 96{,}512.
$$

There is a neat closed form behind those: $464\sqrt{2d} = 464\cdot16 = 7{,}424$, so

$$
\beta = 7{,}424\,W, \qquad \beta' = 7{,}424\,\ell.
$$

Check: $7{,}424\cdot31 = 230{,}144$ and $7{,}424\cdot13 = 96{,}512$. The untagged width $W=29$ would give $\beta = 215{,}296$.

## The 12σ truncation and the encoding

A discrete Gaussian is unbounded in principle, but the sampler's table stops at $12\sigma$: every coefficient of the mask is in $[-12\sigma, 12\sigma]$. The verifier enforces the same cap on the response:

$$
\lVert z\rVert_\infty \le 12s = \operatorname{int}(12\cdot 2{,}583.44) = 31{,}001,
\qquad
\lVert z'\rVert_\infty \le 12s' = \operatorname{int}(12\cdot 1{,}672.98) = 20{,}075.
$$

This is `response_bound_infinity(width) = int(12 * mask_std(width))`. The tail beyond $12\sigma$ is negligible; `gaussian.py` documents that the shared table covers $\lvert x\rvert \le 12\sigma$, and both Python and Rust read the same table.

Why does the verifier care? Because the wire format writes each response coefficient as a **signed 16-bit integer** (`encode_bounded`, two bytes per coefficient). A signed 16-bit integer holds values up to $32{,}767$, and $31{,}001 < 32{,}767$. Without the cap the encoding could not represent a coefficient, and the proof would need four bytes per coefficient — nearly doubling its largest vectors. So the infinity check is what "makes the encoding fit". The 2026-12-04 review's finding F5 records a boundary-mismatch risk here between Python and Rust: the two must agree on whether the cap is inclusive.

## Why both checks exist

Neither check implies the other, and the shipped verifier performs both (`setmembership.verify`, checks V2). Two examples at the real bounds:

- **Passes $\ell_2$, fails $\ell_\infty$:** all coefficients zero except one equal to $200{,}000$. The $\ell_2$ norm is $200{,}000 \le 230{,}144$, but the $\ell_\infty$ norm is $200{,}000 > 31{,}001$.
- **Passes $\ell_\infty$, fails $\ell_2$:** all $3968$ coefficients equal to $31{,}001$. The $\ell_\infty$ norm is at the cap, but the $\ell_2$ norm is $31{,}001\sqrt{3968} \approx 1.95$ million, far above $230{,}144$.

So the $\ell_\infty$ check controls the *shape* of a response and the encoding; the $\ell_2$ check controls its *total size*, which is what the lattice attack sees.

## The response bound is the security parameter

The secret bound is $\mu = 5$: every coefficient of $s$ is in $[-5,5]$ (`SECRET_BOUND = 5`). The response bound is $\beta = 230{,}144 \approx 2^{17.8}$. These are different numbers, and confusing them is the classic mistake.

The extraction argument takes a **difference of two responses** and produces a witness bounded by roughly $2\beta'$ for the key relation and $8d\beta$ for the commitment rows — exactly the M-SIS target norms the estimator prices:

- key relation $A$: target $2\beta' = 193{,}024 \approx 2^{17.56}$;
- commitment relation B0: target $8d\beta = 235{,}667{,}456 \approx 2^{27.81}$.

Longer responses would enlarge those targets and lower the estimated attack cost. This is why the verifier checks the *response* against a calibrated $\ell_2$ bound rather than trusting that the prover used a short secret: the only thing the proof guarantees to an extractor is that the extracted witness is short because the responses were. A loose per-coefficient cap would price a much larger norm — a cap of $2^{20}$ with 3968 coefficients allows $\ell_2$ norm around $2^{20}\sqrt{3968} \approx 2^{25.9}$, roughly 8 bits above the calibrated target.

There is a second subtlety inside "sampling from a Gaussian and rejecting out-of-bound responses". The check must not change the distribution that hiding relies on:

- the mask must come from a **discrete** Gaussian, because the hiding lemma is stated for that object; rounding a continuous Gaussian is a different distribution and is not portable — Python and Rust could round differently and silently run two protocols (`gaussian.py` records this history);
- the rejection criterion must be the paper's `Rej1`, not "resample until the infinity norm is small": the latter truncates the output distribution and can leak information about the secret;
- the $12\sigma$ cap must be high enough that honest proofs almost never fail it, yet low enough that the bounds above stay under the encoding limit.

## Worked example

**(a) A hand computation.** $v = (3,-4,0,0)$: $\lVert v\rVert_2 = \sqrt{9+16} = 5$ and $\lVert v\rVert_\infty = 4$; against a toy bound $\beta_{\text{toy}} = 6$ both checks pass. $w = (3,-4,0,20)$: $\lVert w\rVert_2 = \sqrt{425} \approx 20.6$, so it fails $\beta_{\text{toy}}=6$; its infinity norm is $20$. One large coefficient can fail the $\ell_2$ check even when the others are small.

**(b) The real arithmetic.** With $W=31$: $s^{2} = 464^{2}\cdot31 = 6{,}674{,}176$ and $2Wd = 7{,}936$, so $\beta^{2} = 6{,}674{,}176\cdot7{,}936 = 52{,}966{,}260{,}736$ and $\beta = 230{,}144$. With $\ell=13$: $(\beta')^{2} = 464^{2}\cdot13\cdot2\cdot13\cdot128 = 9{,}314{,}566{,}144$, so $\beta' = 96{,}512$.

**(c) A typical honest response.** The $\ell_2$ norm of a Gaussian vector with $Wd = 3968$ coefficients of standard deviation $s$ is approximately $s\sqrt{Wd} = 2{,}583.44\cdot\sqrt{3968} \approx 162{,}736$. The bound is $\beta = s\sqrt{2Wd} = \sqrt{2}\cdot162{,}736 = 230{,}144$: the designed slack is exactly a factor $\sqrt{2}$, so honest proofs pass with overwhelming probability.

**(d) The 12σ caps.** $12\cdot2{,}583.44 = 31{,}001.28$, truncated to $31{,}001$; $12\cdot1{,}672.98 = 20{,}075.71$, truncated to $20{,}075$. Both are below $2^{15} = 32{,}768$, which is exactly what the signed 16-bit encoding needs.

**(e) The two checks disagree.** The vector with a single coefficient $200{,}000$ passes $\ell_2$ and fails $\ell_\infty$; the vector with all $3968$ coefficients at $31{,}001$ passes $\ell_\infty$ and fails $\ell_2$ (about $1.95$ million). The verifier rejects both, which is why it checks both.

## Exercises

1. Compute $\lVert v\rVert_2$ and $\lVert v\rVert_\infty$ for $v = (3,-4,0,0)$ and for $w = (3,-4,0,20)$. Are the signs relevant to the norms?
2. The residue $\widehat{a} = q-3 = 4{,}294{,}966{,}334$ represents $-3$. Show with `ring.centered` semantics why it must be read as $-3$, then compute the $\ell_2$ and $\ell_\infty$ norms of the one-coefficient vector $(q-3)$.
3. Verify the identity $\beta = 7{,}424\,W$ from $\beta = s\sqrt{2Wd}$ and $s = 464\sqrt{W}$, using $d=128$. Then compute $s$, $\beta$ and $12s$ for the untagged width $W=29$.
4. Run `python -m pytest -q tests/test_candidate_b_discrete_gaussian.py`. What does the test check, and why does a discrete Gaussian sampled from a shared table matter for a protocol implemented in two languages?
5. Explain the difference between the secret bound $\mu=5$ and the response bound $\beta=230{,}144$. Which one appears in the M-SIS targets, and why?
6. Construct two vectors at the real parameters: one that passes the $\ell_2$ check but fails the $\ell_\infty$ check, and one that passes $\ell_\infty$ but fails $\ell_2$. Show the arithmetic.
7. If the mask width were $s = 3{,}000$ instead of $2{,}583.44$: compute $12s$, decide whether a coefficient still fits in 16 bits, and say what would have to change in the encoding if it did not.
8. Explain why "resample until every coefficient is at most $12\sigma$" is not an acceptable replacement for `Rej1`, even though it produces responses that pass the verifier.

## Answers

1. For $v$: $\lVert v\rVert_2 = \sqrt{3^{2}+(-4)^{2}} = 5$, $\lVert v\rVert_\infty = 4$. For $w$: $\lVert w\rVert_2 = \sqrt{9+16+400} = \sqrt{425}\approx20.6$, $\lVert w\rVert_\infty = 20$. Squaring removes signs, so the norms do not care about the sign of a coefficient.
2. `centered` maps a residue $a \in [0,q)$ to $a$ if $a \le q/2$ and to $a-q$ otherwise. Since $q-3 > q/2$, it becomes $-3$, so the norm is $3$, not something near $4.29$ billion. Without centring every "negative" coefficient would look enormous.
3. $464\sqrt{W}\sqrt{2Wd} = 464\,W\sqrt{2d} = 464\cdot16\,W = 7{,}424\,W$ because $\sqrt{2\cdot128} = 16$. For $W=29$: $s = 464\sqrt{29} \approx 2{,}498.6$; $\beta = 7{,}424\cdot29 = 215{,}296$; $12s \approx 29{,}984$.
4. It checks that the Python and Rust samplers agree exactly on a fixed grid of uniforms and signs, because `from_uniform` is a pure function with no RNG or floating point. A continuous Gaussian rounded in each language can differ in the last bits, which would mean two "implementations" of one protocol sampling two distributions — and the hiding argument applies to neither.
5. $\mu=5$ bounds the secret's coefficients; $\beta=230{,}144$ bounds the response. Extraction produces the witness from *responses*, so the M-SIS targets are $2\beta'$ and $8d\beta$; a long response makes those targets large and the instance easier. So the response bound is the security parameter.
6. Passes $\ell_2$, fails $\ell_\infty$: all zero except one coefficient $200{,}000$ — $\lVert\cdot\rVert_2 = 200{,}000 \le 230{,}144$ but $\lVert\cdot\rVert_\infty = 200{,}000 > 31{,}001$. Passes $\ell_\infty$, fails $\ell_2$: every coefficient equal to $31{,}001$ — $\lVert\cdot\rVert_\infty = 31{,}001$ but $\lVert\cdot\rVert_2 = 31{,}001\sqrt{3968} \approx 1.95\times10^{6} > 230{,}144$.
7. $12s = 36{,}000$, above $2^{15} = 32{,}768$, so signed 16-bit encoding could no longer hold every accepted coefficient. The encoding would need three bytes per coefficient (a 50% increase on the largest vectors) or a recalibration; this is why mask width and wire format are coupled.
8. Resampling until the coefficient is small conditions the output on being small, which changes its distribution in a way that depends on the secret — exactly the leak the mask is supposed to prevent. `Rej1` rejects based on the inner product with a calibrated acceptance probability, chosen so the *accepted* output has the intended distribution independent of the secret.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring.py` — `l2_squared`, `norm_inf`, `centered`.
- `radix_core/candidate_b/lattice/setmembership.py` — `MASK_STD_FACTOR`, `MASK_M`, `mask_std`, `_gaussian`, `_response_bound`, `_l2_squared`, `BOUND_MULTIPLIER`, `response_bound_infinity`, `encode_bounded`, `decode_bounded`, `_reject`, and the V2 checks in `verify`.
- `radix_core/candidate_b/lattice/gaussian.py` — the discrete Gaussian table and `from_uniform`; `experiments/make_gaussian_tables.py` generates the table.
- `experiments/mask_calibration.py` — the measurements behind $s = 464\sqrt{W}$.
- `docs/SOUNDNESS-PROOFS.md` — assumption A5, the extraction targets, and the F5 note on the infinity-norm boundary.
- Tests: `tests/test_candidate_b_discrete_gaussian.py`, `tests/test_candidate_b_lattice.py`.

## Checkpoint

1. Why must norm computations use centred representatives, and what does `ring.centered` do to $q-3$?
2. Write the formulas for $\beta$, $\beta'$, $12s$ and $12s'$, and say what each is for.
3. Why does the verifier check both the $\ell_2$ and the $\ell_\infty$ norm? Give the two failure examples.
4. What is the difference between the secret bound and the response bound, and which one appears in the M-SIS targets?
5. What is subtle about rejecting responses that are too large, and why is `Rej1` the right tool?
6. Why does a 16-bit coefficient encoding depend on the $12\sigma$ truncation?
