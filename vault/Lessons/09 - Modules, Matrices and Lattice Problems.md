---
title: Modules, Matrices and Lattice Problems
tags: [lesson, module-1]
---

# 09 - Modules, Matrices and Lattice Problems

## What you will be able to do

By the end of this lesson you can:

1. Explain what a vector over $R_q$ is and why the object is a **module** rather than a vector space.
2. Write and read $A\cdot s = pk$ with $A \in R_q^{k\times\ell}$, $s \in R_q^{\ell}$, $pk \in R_q^{k}$.
3. State SIS and LWE in their integer and module forms without confusing the two.
4. Say what "short" does in each problem, and why removing it makes the problem easy.
5. Quote the two priced relations with dimensions, determinants, targets and estimates.
6. Explain what "hard" means here and what batching does and does not mean in this codebase.

## Before you start

- [[03 - Vectors, Matrices and Norms]] — vectors, matrices, matrix-vector products, $\ell_2$ and $\ell_\infty$.
- [[06 - Finite Fields and Units]] and [[07 - The Ring R_q]] — fields, rings, and how elements of $R_q$ add and multiply.
- [[08 - Splitting the Ring into 32 Slots]] — the slot view; not needed for the definitions, but it explains why ring algebra is cheap.

## Why this matters

A public key here is one matrix-vector equation: $pk = A\cdot s$. A signature proves knowledge of a short $s$ without revealing it; a commitment hides a message behind a matrix product; the value-binding argument is about what can and cannot lie in the image of a matrix. Every one of those is a statement about SIS and LWE, the two lattice problems defined here. The published estimates — $2^{158.0}$ for one relation and $2^{153.9}$ for another — are estimates of how hard those problems are at these dimensions. When the course says "sound assuming these problems are hard", this is the lesson that defines the assumptions.

## The idea in one paragraph

A vector over $R_q$ is a list of polynomials; a matrix over $R_q$ is a grid of them. Multiplying works exactly as in linear algebra, using ring multiplication for the entries and ring addition for the sums, and gives a system of polynomial equations. If the unknowns are small, finding them is believed to be hard; if they are arbitrary, the same system is solvable by ordinary linear algebra. That contrast — easy with arbitrary numbers, hard with small numbers — is the whole of lattice-based cryptography at this level.

## Vectors and matrices over a ring

For a positive integer $m$, write $R_q^{m}$ for lists of $m$ elements of $R_q$. Addition is componentwise, and an element of $R_q$ can be multiplied into every component. But there is no division in general, because $R_q$ is not a field: a nonzero element may be a zero divisor. A structure like $\mathbb{Z}_q^{m}$ (a vector space) becomes, over $R_q$, a **module** — the same axioms as a vector space except that scalars need not be invertible. This is not pedantry: "the matrix has rank 4, so divide by it" is a step that must be justified, and often cannot be.

The public matrix is $A \in R_q^{k\times\ell}$ with $k=4$, $\ell=13$, and uniformly random polynomial entries. The secret is $s = (s_1,\ldots,s_{13}) \in R_q^{13}$ whose coefficients are small integers, drawn uniformly from $[-5,5]$ (`ring.sample_small`, `SECRET_BOUND = 5`). The public key is

$$
pk = A\cdot s \in R_q^{4}, \qquad pk_i = \sum_{j=1}^{13} A_{i,j}\, s_j,
$$

four polynomials (`ring.dot`, `ring.mat_vec`; the key-generation wrapper is `setmembership.keygen`). Each entry of $A$ is 128 coefficients, so the equation is also a $512 \times 1664$ integer system — but not an *arbitrary* one: each polynomial entry expands to a structured $128\times128$ negacyclic block, as Lesson 07 explains.

## The equation A·s = pk

Three features matter. The arithmetic is modulo $q$. There are **more unknowns than equations** ($1664 > 512$), so for a given $pk$ a solution always exists: set 1152 unknowns to zero and solve the remaining $512\times512$ system, which is invertible with good probability. Ordinary linear algebra therefore finds *a* preimage quickly; it does not find the *short* one. And the secret **is** short: each of the 1664 coefficients is one of the 11 values $-5,\ldots,5$. Recovering that particular short vector from $(A,pk)$ is the hard problem.

## SIS and LWE as problems

**SIS (Short Integer Solution).** Given a uniformly random matrix $A \in \mathbb{Z}_q^{n\times m}$, find a nonzero vector $s \in \mathbb{Z}^{m}$ with

$$
A s \equiv 0 \pmod q \qquad\text{and}\qquad \lVert s\rVert_2 \le \beta.
$$

The **inhomogeneous** version gives a target $t$ and asks for $A s \equiv t$ with the same norm bound: a short vector in a coset rather than in the lattice. Both are used at different points in the argument.

**LWE (Learning With Errors).** Given $A \in \mathbb{Z}_q^{n\times m}$ and $b = A^{\top}s + e$ with $s$ a secret vector and $e$ a small error vector, recover $s$ — or, in the decision form, distinguish $(A,b)$ from a uniformly random pair. The noise is what makes the problem hard; without $e$ it is linear algebra.

Both problems have *worst-case-to-average-case* reductions (Ajtai for SIS, Regev for LWE): solving a random instance is as hard as solving the worst instance of certain lattice problems. This lesson does not prove the reductions; it uses them as the reason a *random* $A$ is a safe choice.

**The module versions.** Replace $\mathbb{Z}_q$ by $R_q$, integer vectors by vectors over $R_q$, and the norm by the norm over all coefficients. Then $A \in R_q^{k\times\ell}$ with a short $s \in R_q^{\ell}$ and $A s = 0$ is an **M-SIS** solution; $b = A s + e$ with short $s,e$ is an **M-LWE** sample. The project's commitments rest on M-LWE for hiding and M-SIS for binding: the BDLOP commitment is $(t;u) = (B;b)\cdot s + (0;m)$ with $B$ a public matrix over $R_q$ (`radix_core/candidate_b/lattice/bdlop.py`).

## Batching

"Batching" appears in three different senses, and it is worth keeping them apart.

1. **Stacking equations into one matrix.** Rows are independent equations and one matrix-vector product evaluates them all. This is how the tag and class rows join the key rows: $M = [A; A'; 0]$ has $4$ key rows, $1$ tag row and $1$ identically zero class row — the six proved rows of the shipped tagged proof. The masking width follows the same count: $W = \kappa + \lambda + \text{rows} + 2m + 1$, giving $W = 29$ untagged and $W = 31$ for the shipped tagged shape (`setmembership.masking_width`), exactly the widths quoted in [[10 - Norms and Gaussian Secrets]].
2. **Batching many keys into one proof.** The statement contains $1024 = 32^{2}$ keys and one proof shows membership in that set — the recursion of [[19 - The Recursion]], not a matrix trick, and what makes a ring signature affordable.
3. **Batching verifications.** `radix_core/candidate_b/lattice/batch_verify.py` checks many proofs per process. Its documentation is explicit that this is **not** algebraic batching: "there is no true algebraic batching in SMILE as implemented — no shared NTTs, no vectorised ring operations across proofs". It amortises setup and process costs and runs proofs on several threads.

## What "hard" means

There is no proof that SIS or LWE is hard. There is no proof for factoring either, but for SIS/LWE the evidence has a specific shape:

- **The best known algorithms.** Lattice reduction (BKZ) is the standard attack. With block size $b$, the classical Core-SVP model prices it at $2^{0.292\,b}$ operations (ADPS16); the MATZOV quantum convention is $2^{0.265\,b}$. The *lattice estimator* computes the block size needed to reach the target norm and converts it to a cost.
- **The priced instances.** The key relation $A$ has unrolled dimension $1664$, determinant $q^{512}$ and target $2\beta' = 193{,}024 \approx 2^{17.56}$; the estimate is **$2^{158.0}$ classical** and $2^{182.2}$ (MATZOV). The commitment binding relation B0 has dimension $3968$, determinant $q^{1280}$ and target $8d\beta = 235{,}667{,}456 \approx 2^{27.81}$; the estimate is **$2^{153.9}$ classical** and $2^{179.5}$ (MATZOV). Both are in `docs/ESTIMATOR.md` and come from the real estimator run.
- **The band.** The estimator's sensitivity is about 15 bits per half-bit of target, so both figures carry a $\pm 15$-bit band. They are generic-attack estimates only: they do not model the module rotation group (`docs/C-17-STRUCTURAL.md`, worth at most 8 bits, which does not change the headline) or a structural breakthrough.
- **The delta model is not the estimator.** `experiments/estimate_sis.py` reproduces $2^{158.0}$ for $A$ exactly but gives $2^{169.4}$ for B0, about 15 bits above the estimator's $2^{153.9}$. The estimator wins; the discrepancy is a documented correction, not a choice of the nicer number.
- **Quantum.** No efficient quantum algorithm is known for SIS or LWE. Shor's algorithm exploits periodicity in abelian groups; these problems have no known such structure.

> [!warning] "128-bit" is an estimate, not a theorem
> The numbers above bound generic attacks, with a $\pm15$-bit band, and a structural attack would void them. Separately, the 2026-12-04 review found the proof system's own knowledge-error floor around $2^{-120.6}$, so soundness is on the order of 121–124 bits even if the lattice assumptions hold (`docs/AUDITS/2026-12-04-independent-cryptographer.md`, [[26 - The Fourth Review]]). Lattice hardness and proof-system soundness are different budgets; do not merge them.

## Worked example

**(a) A toy matrix-vector product.** Let $R = \mathbb{F}_5[X]/(X^{4}+1)$ and

$$
A = \begin{pmatrix} 1 & 2+X \\ X^{2} & 1 \end{pmatrix}, \qquad s = \begin{pmatrix} 2 \\ X \end{pmatrix}.
$$

First row: $1\cdot 2 + (2+X)\cdot X = 2 + 2X + X^{2}$. Second row: $X^{2}\cdot 2 + 1\cdot X = X + 2X^{2}$. So $pk = (2 + 2X + X^{2},\; X + 2X^{2})$. All products have degree at most 3, so no reduction was needed; in the real ring the same computation would wrap with a minus sign.

**(b) Counting the real equation.** With $k=4$, $\ell=13$, $d=128$: $512$ scalar equations, $1664$ unknowns — 1152 more unknowns than equations. The $q$-ary kernel lattice has determinant $q^{512}$ (codimension 512), the number that enters the estimator as $\det = q^{512}$.

**(c) Targets.** $\beta' = 96{,}512$, so $2\beta' = 193{,}024 \approx 2^{17.56}$; with $\beta = 230{,}144$ and $d = 128$, $8d\beta = 235{,}667{,}456 \approx 2^{27.81}$. These are the two target norms priced at $2^{158.0}$ and $2^{153.9}$.

**(d) Running the model.** `python experiments/estimate_sis.py --check` prints a table whose $A$ row reproduces $2^{158.0}$ and whose B0 row shows $2^{169.4}$ — the delta-model value, not the estimator's $2^{153.9}$. `docs/ESTIMATOR.md` explains why the real estimator's smaller number is the one to quote.

## Exercises

1. In $R = \mathbb{F}_5[X]/(X^{4}+1)$, compute $A\cdot s$ for

   $$
   A = \begin{pmatrix} 1 & 2 \\ X & 1+2X \end{pmatrix}, \qquad s = \begin{pmatrix} 1 \\ 2X \end{pmatrix}.
   $$

   (This is the example from the teaching section with different entries; check every product.)
2. For $k=4$, $\ell=13$, $d=128$, write down the number of scalar equations, the number of unknown coefficients, and the determinant of the $q$-ary lattice $\{v : A v \equiv 0 \pmod q\}$. Explain where $q^{512}$ comes from.
3. Why can an attacker not just solve $A s = pk$ by Gaussian elimination? Say precisely what is easy and what is hard, and why the word "short" is doing all the work.
4. State SIS, inhomogeneous SIS, and LWE in your own words. Then write the module versions, replacing $\mathbb{Z}_q$ by $R_q$ and saying what changes in the norm.
5. Run `python experiments/estimate_sis.py --check`. Report the two rows, then explain — using `docs/ESTIMATOR.md` — why the B0 figure printed ($2^{169.4}$) is not the figure the project publishes ($2^{153.9}$).
6. Using $W = \kappa + \lambda + \text{rows} + 2m + 1$ with $\kappa=10$, $\lambda=10$, $m=2$: compute $W$ for $\text{rows}=4$ and for $\text{rows}=6$. Which proof shape does each describe?
7. Explain the difference between stacking equations in one matrix and the "batch verification" in `batch_verify.py`. Why does the code's own documentation refuse to call the latter algebraic batching?

## Answers

1. First row: $1\cdot1 + 2\cdot2X = 1 + 4X$. Second row: $X\cdot1 + (1+2X)\cdot2X = X + 2X + 4X^{2} = 3X + 4X^{2}$. So $pk = (1 + 4X,\; 3X + 4X^{2})$. No reduction is needed because every product has degree at most 3.
2. $512$ equations, $1664$ unknowns. The kernel lattice $\{v \in \mathbb{Z}^{1664} : A v \equiv 0 \pmod q\}$ has rank 1664 and covolume $q^{512}$: 512 independent $q$-ary conditions each divide the covolume by $q$.
3. A preimage exists and is easy to find: 1664 unknowns, only 512 equations, so set 1152 unknowns to zero and solve the remaining $512\times512$ system. Gaussian elimination returns *some* preimage with arbitrary-looking coefficients. Finding one whose 1664 coefficients all lie in $[-5,5]$ is the SIS problem; without that constraint it is ordinary linear algebra.
4. SIS: given random $A$, find nonzero short $s$ with $A s\equiv0$; inhomogeneous SIS: find short $s$ with $As\equiv t$. LWE: given $A$ and $b=As+e$ with short $e$, recover $s$ (or distinguish from uniform). Module versions replace $\mathbb{Z}_q$ by $R_q$: $A \in R_q^{k\times\ell}$, $s \in R_q^{\ell}$, the norm over all $d$ coefficients of every component, and each entry a negacyclic block.
5. The output has rows `A (k=4, tagged width W=31)`: $n=1664$, $\det^{1/n}=2^{9.85}$, ADPS16 $2^{158.0}$, MATZOV $2^{143.3}$; and `B0 (W=31)`: $n=3968$, $\det^{1/n}=2^{10.32}$, ADPS16 $2^{169.4}$, MATZOV $2^{153.7}$. This is the root-Hermite delta model. `docs/ESTIMATOR.md` records that the real estimator gives B0 $=2^{153.9}$ classical, about 15 bits lower, and states that when the estimator disagrees with the delta model, the estimator wins. Only $A$ agrees exactly.
6. $W = 10+10+\text{rows}+4+1 = 25+\text{rows}$: $W=29$ for $\text{rows}=4$ (untagged) and $W=31$ for $\text{rows}=6$ (the shipped tagged proof: four key rows, one tag row, one class row).
7. Stacking rows is one algebraic object: the same matrix-vector product computes all equations and the rows share the witness. Batch verification is a software strategy: one process, one serialisation of the shared statement, several proofs in parallel. No two proofs share algebra — each has its own challenge and responses — so no shared transform is possible.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring.py` — `dot`, `mat_vec`, `sample_small`, `sample_uniform`, `sample_vector`.
- `radix_core/candidate_b/lattice/params.py` — `MATRIX_ROWS`, `MATRIX_COLS`, `SECRET_BOUND`, `PROTOTYPE_MODULUS`.
- `radix_core/candidate_b/lattice/setmembership.py` — `keygen` ($A s = pk$), `masking_width` (the $W$ formula), `verify`.
- `radix_core/candidate_b/lattice/ring_signature.py` — `Parameters`, with `matrix`, `tag_matrix` and `class_rows` building $M = [A; A'; 0]$.
- `radix_core/candidate_b/lattice/bdlop.py` — the commitment $(t;u) = (B;b)s + (0;m)$; `batch_verify.py` — setup batching, not algebraic batching.
- `experiments/estimate_sis.py`, `experiments/estimate_sis_real.py`, `docs/ESTIMATOR.md`, `docs/C-17-STRUCTURAL.md`.
- Tests: `tests/test_candidate_b_lattice.py`, `tests/test_candidate_b_setmembership.py`.

## Checkpoint

1. What is a module over $R_q$, and why does the word matter when we "divide by the matrix"?
2. Write down $A\cdot s = pk$ and give its unrolled dimensions at the real parameters.
3. Why is finding a *short* preimage hard when finding any preimage is easy?
4. State SIS and LWE, and say what the module versions change.
5. What do $2^{158.0}$ and $2^{153.9}$ estimate, and what do they not estimate?
6. What does "batching" mean in this codebase, and what does it explicitly not mean?
