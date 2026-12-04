---
title: Hardness and the Estimator
tags: [lesson, module-2]
---

# 15 - Hardness and the Estimator

## What you will be able to do

- State the SIS and LWE problems, and explain what their **module** versions change.
- Explain ADPS16 Core-SVP costing and the **delta model**, and reproduce its arithmetic for one instance.
- Quote the project's two priced instances with their numbers, dimensions, determinants and targets.
- Explain the "generic attacks only" caveat, the ±15-bit band, and why a price is not a security proof.
- Describe the module rotation group that the estimator does not model (C-17) and how the estimator is reproduced.

## Before you start

- [[09 - Modules, Matrices and Lattice Problems]] — SIS and LWE, and the module versions over $R_q$.
- [[10 - Norms and Gaussian Secrets]] — the response bounds $\beta$, $\beta'$ and why the target is a norm.
- Lesson 14 — the proof system's own error floor, which is a different quantity from a lattice price.
- [[Hard Problems on Lattices]] and [[Reading List]] — the vault reference note and the estimator references.

## Why this matters

Gram is a research prototype: no audit certification, no value, not deployed. The proof's soundness ultimately rests on
**Module-SIS being hard** at two specific instances: the key rows $A$ (opening uniqueness) and the commitment relation
B0 (binding). "Hard" is not proved for any of these problems; what a project can do is price the best known attack.
That price is the closest thing to a security level in this repository, and the lesson is as much about what a price does
**not** say as about how to compute it.

This is also where the project's documentation discipline shows. The published figures are **2^158.0** for relation A
and **2^153.9** for the binding relation B0, classical ADPS16, under **generic lattice attacks only, with a ±15-bit
band** — and the delta model, which had been used as a sanity check, was optimistic on B0 by about 15 bits. The
estimator won, the documents changed, and the headline is now the weaker number.

## The idea in one paragraph

A hardness assumption says no efficient algorithm solves a problem; an estimator does not prove the assumption. It
computes what the best *known* attack would cost, in a stated cost model, against the exact lattice an attacker would
face: its dimension, its determinant, and the length of the vector being sought. For Gram's two relations that cost comes
out around $2^{154}$–$2^{158}$ in the project's chosen models. Around that number sit two qualifiers that must never be
dropped: the attack is generic (the lattice's special module structure is not modelled), and the number has a band. The
right sentence is "prices generic lattice attacks at about this level, in this model, with this band" — not "is this
secure".

## SIS and LWE

**SIS** (Short Integer Solution), parameters $(n,m,q,\beta)$: given a uniformly random matrix
$A \in \mathbb{Z}_q^{n\times m}$, find a **short** nonzero $\mathbf{s}$ with

$$A\mathbf{s} \equiv \mathbf{0} \pmod q, \qquad \|\mathbf{s}\|_2 \le \beta.$$

The inhomogeneous version gives a target $\mathbf{t}$ and asks for $A\mathbf{s} = \mathbf{t}$. SIS is the problem
behind binding: a short kernel vector of the commitment matrix is an opening collision (Lesson 12).

**LWE** (Learning With Errors) asks an algorithm to distinguish $(A, A\mathbf{s} + \mathbf{e})$ from a uniform pair,
where $\mathbf{s}$ and $\mathbf{e}$ are short random vectors. It is the problem behind hiding, and Gram's commitments
use its module form (A2).

**Module versions.** In $R_q = \mathbb{Z}_q[X]/(X^{128}+1)$ a matrix entry is a polynomial, so a $k\times\ell$ module
matrix is $k d \times \ell d$ over $\mathbb{Z}_q$ once unrolled, with $d = 128$. "M-SIS" is SIS on that unrolled
lattice, with the norm taken over all coefficients. The module structure makes keys and proofs much smaller and the
arithmetic faster, but the estimator prices the lattice as if it were generic — it does not model the ring structure.
That gap is what C-17 studies, below.

## The two priced instances

Both instances are built from the project's own parameters, not from remembered numbers
(`experiments/estimate_sis_real.py`):

| Instance | Meaning | Module shape | Unrolled shape | Lattice dimension | Determinant | Target norm |
|---|---|---|---|---:|---|---|
| **A** | extraction / opening uniqueness | $k \times \ell = 4 \times 13$ | $512 \times 1664$ | **1664** | $q^{512}$ | $2\beta' = 193{,}024 = 2^{17.56}$ |
| **B0** | commitment binding | $\kappa \times W = 10 \times 31$ | $1280 \times 3968$ | **3968** | $q^{1280}$ | $8d\beta = 235{,}667{,}456 = 2^{27.81}$ |

The targets deserve a sentence each, because mixing them up is a documented project error. Relation A's target is
$2\beta'$ because the extractor subtracts **two** responses of the $z'$ mask (the bound $\beta' = 96{,}512$ is for the
13-component response $z'$). Relation B0's target is $8d\beta$: the paper's Lemma C.1 bounds the opening by a sum of
masked responses each of size $\beta = 230{,}144$, times the degree $d$, and the factor 8 is the paper's worst case.
An earlier write-up quoted one for the other and got a 32-bit error (`docs/ESTIMATOR.md` records exactly that).

The commissioned estimator run (lattice-estimator at commit `67e4e7d`, artifact `docs/vectors/estimator-sis.json`)
prices them as:

| Instance | ADPS16 (classical) | MATZOV (the estimator's second model) |
|---|---|---|
| A | **2^158.0** | 2^182.2 |
| B0 | **2^153.9** | 2^179.5 |

Both figures bound **generic lattice attacks only**, and each classical figure carries a **±15-bit band**. The two
models are different ways of counting operations; a number is meaningless without its model, which is why the artifact
stores the model names (`ADPS16_classical`, `MATZOV_quantum`) beside the numbers. The exact reproduction command (WSL
plus micromamba, with the estimator checked out at that commit) is recorded in `docs/ESTIMATOR.md` and repeated in
[[35 - Reproducing Everything]].

## Core-SVP and the delta model

**BKZ** is the standard lattice-reduction family: block size $b$ trades time for how short a vector it can find. In the
geometric-series model, a block size $b$ corresponds to a root-Hermite factor

$$\delta(b) = \left(\frac{b}{2\pi e}\,(\pi b)^{1/b}\right)^{1/(2(b-1))},$$

and reduction with block $b$ is expected to reach vectors of length about $\delta(b)^{n}\det^{1/n}$ in a lattice of
dimension $n$ and determinant $\det$. The **Core-SVP** convention then prices the SVP oracle inside BKZ: the classical ADPS16
convention is

$$\text{cost} \approx 2^{0.292\,b},$$

and the conventional quantum figure is $2^{0.265\,b}$; the estimator reports its own named models, which count costs
differently and are not directly comparable with those conventions.

The **delta model** in `experiments/estimate_sis.py` is the hand calculation: set $\delta(b)^n \det^{1/n}$ equal to the
target, solve for $\delta$, invert $\delta(b)$ to get $b$, and price the block. It is a sanity check, not an estimator —
and the project says so in the script.

### The arithmetic, by hand

For relation A: $n = 1664$, $\log_2 \det^{1/n} = 32\cdot 512/1664 = 9.846$, target $2^{17.558}$, so

$$\delta = 2^{(17.558 - 9.846)/1664} = 2^{0.004635} \approx 1.003218,$$

which corresponds to a block size $b \approx 541$ and

$$0.292 \times 541 \approx 157.97 \;\Longrightarrow\; \mathbf{2^{158.0}}.$$

For B0: $n = 3968$, $\log_2 \det^{1/n} = 32\cdot 1280/3968 = 10.323$, target $2^{27.812}$, so
$\delta \approx 1.003060$, $b \approx 580$, and $0.292 \times 580 \approx 169.4$. But the real estimator says
**2^153.9** — about **15.5 bits lower**. The delta model was optimistic on exactly the binding relation that matters;
the estimator wins, and the published headline is 2^153.9. Running `python experiments/estimate_sis.py --check`
reproduces the delta model's 2^158.0 for A and its (optimistic) 2^169.4 for B0, and the script's own comments record the
discrepancy.

The reproduction is itself a lesson. The 2026-12-03 review found that the estimator scripts had computed the width
without the class row, so a "reproduction" reproduced the **old** relation faithfully — a pin that was blind to the
change it existed to guard. The scripts were fixed and re-run; the numbers above are from the fixed run. That is why
the project records the estimator's commit and the artifact, not just a table.

## What the price does not say

Three qualifiers stand between these numbers and a security claim:

1. **Generic attacks only.** The estimator prices an unstructured q-ary lattice of that dimension and determinant. Gram's
   lattice is a **module** lattice over a deliberately partially-split ring, and the estimator does not model that
   structure at all. A structural attack would not show up here. That is the C-17 risk, below.
2. **A band, not a point.** The project's C-2 calibration found about 15 bits of Core-SVP per half-bit of target, so it
   quotes ±15 bits: roughly $2^{143}$–$2^{173}$ for A and $2^{139}$–$2^{169}$ for B0 (classical figures, centred on
   2^158.0 and 2^153.9). Different cost models are different again: the MATZOV figures are not inside the classical
   band.
3. **Not a proof.** A price is an estimate of the best *known* attack inside a model. Nobody proves that no better attack
   exists, and the proof system's own error floor (Lesson 14's $2^{-120.6}$) is a separate constraint. `STATUS.md` and
   [[Status and Honest Limitations]] say plainly that nothing in the repository may claim 128-bit security.

## C-17: the rotation group the estimator ignores

A module lattice has symmetries a generic lattice does not. Multiplication by $X$ rotates the 128 coefficients of every
ring element, so it maps the kernel lattice $\Lambda^\perp(A)$ to itself: the **negacyclic rotation group**
$\langle T\rangle \cong \mathbb{Z}/256$ acts as lattice isometries. The estimator does not model automorphisms.

Could an attacker exploit them? The most generous accounting is orbit pruning of an SVP enumeration: if every short
vector comes in an orbit of size $|\mathrm{Aut}| = 256 = 2^8$, the SVP-oracle work might drop by at most a factor
$2^8$ — **8 bits**. Applying that to the weakest relation gives

$$2^{153.9 - 8} = 2^{145.9},$$

still 17.9 bits above the 128-bit target and inside the ±15-bit band. Under the sieving cost model the estimator
actually uses, no established result converts lattice automorphisms into sieve savings; the 8-bit reduction is the most
favourable enumeration view.

Two premises are unproven, and C-17 says so plainly: that the full isometry group is exactly $\langle T\rangle$, and
that orbit pruning cannot save more than $|\mathrm{Aut}|$. What exists is **supporting evidence from scaled analogues**:
`experiments/c17_isometry_analogue.py` builds q-ary kernel lattices with the same structure ($R_q$ with quartic slots,
a random module matrix) and runs Sage's Plesken–Souvignier automorphism enumeration on them. For every one of the
**nine computed instances** — $n = 8$ at lattice dimensions 16 and 24 (six instances), and $n = 16$ at dimension 32
(three instances, $q = 7$) — the automorphism group order is exactly $2n$, the rotation group. A dimension-48 analogue
exceeded a 25-minute enumeration budget and was stopped; it is evidence neither way, and the real 1664-dimensional
lattice is infeasible. So the analogues **support** — do not prove — the 8-bit bound, and C-17 remains open.

The reason to care is the HAWK break: a structural symmetry surviving two rounds of human review. C-17 found no larger
structural leak, but the honest reading is "not exploitable under stated premises", not "provably safe".

## Worked example

**The full hand calculation.** With $q \approx 2^{32}$:

| | Relation A | Relation B0 |
|---|---|---|
| unrolled rows × columns | $512 \times 1664$ | $1280 \times 3968$ |
| lattice dimension $n$ | 1664 | 3968 |
| determinant | $q^{512} \approx 2^{16384}$ | $q^{1280} \approx 2^{40960}$ |
| $\log_2 \det^{1/n}$ | 9.846 | 10.323 |
| target | $2\beta' = 2^{17.558}$ | $8d\beta = 2^{27.812}$ |
| required $\delta$ | 1.003218 | 1.003060 |
| delta-model block | 541 | 580 |
| delta-model ADPS16 | $2^{158.0}$ | $2^{169.4}$ |
| **estimator ADPS16** | **2^158.0** | **2^153.9** |
| estimator MATZOV | 2^182.2 | 2^179.5 |
| ±15-bit classical band | $2^{143}$–$2^{173}$ | $2^{139}$–$2^{169}$ |
| with the 8-bit rotation allowance | 2^150.0 | 2^145.9 (the figure C-17 quotes) |

The A row is the reassuring one: two independent methods — the hand delta model and the real estimator — agree to the bit.
The B0 row is the useful one: they disagree by 15.5 bits, and the estimator is right. The rotation allowance touches only
B0's headline because B0 is the weaker relation.

**What a 2^153.9 price means in time.** If an attacker could do $2^{40}$ operations per second, $2^{153.9}$ operations
take about $2^{113.9}$ seconds, which is about $2^{89}$ years — some $6\times10^{26}$ years. That number is only as good
as the model that produced it, which is the point of everything above.

## Exercises

1. **By hand.** Write the unrolled shape, lattice dimension and determinant for both relations, starting from
   $k = 4$, $\ell = 13$, $\kappa = 10$, $W = 31$, $d = 128$.
2. **By hand.** Show that $2\beta' = 193{,}024$ and $8d\beta = 235{,}667{,}456$, using $\beta' = 96{,}512$,
   $\beta = 230{,}144$, $d = 128$.
3. **Command.** Run `python experiments/estimate_sis.py --check` and read the two rows. Which relation does the delta
   model reproduce, and which does it overstate? By how many bits?
4. **Explain.** Give three reasons a "2^153.9 generic-attack price with a ±15-bit band" is not the same as "153.9-bit
   security".
5. **Explain.** If the rotation group really allowed a factor-$2^8$ saving, what is the adjusted B0 figure, and under
   what two unproven premises does that saving apply?
6. **Command.** Read `docs/vectors/estimator-sis.json` and list the model names and figures for both labels. Why does
   the project store the estimator's commit `67e4e7d` rather than its own?
7. **Harder.** The delta model agreed exactly with the estimator on A but not on B0. What does that tell you about using
   a hand model as a sanity check, and what did the project's own 2026-12-03 review find about the estimator scripts'
   reproduction pin?

## Answers

1. A: module $4 \times 13$, unrolled $4\cdot128 \times 13\cdot128 = 512 \times 1664$; kernel-lattice dimension 1664;
   determinant $q^{512}$. B0: module $10 \times 31$, unrolled $1280 \times 3968$; dimension 3968; determinant
   $q^{1280}$.
2. $2\cdot96{,}512 = 193{,}024$; $\log_2 193{,}024 = 17.558$. $8\cdot128\cdot230{,}144 = 235{,}667{,}456$;
   $\log_2 235{,}667{,}456 = 27.812$.
3. `--check` asserts that A reproduces $2^{158.0}$ and that B0 reproduces the delta model's own $2^{169.4}$; the real
   estimator gives 2^153.9, so the delta model overstates B0 by about 15.5 bits. The script's comments record that the
   delta model is a sanity check, not the estimator, and the estimator's artifact is the published figure.
4. (i) It prices only **generic** lattice attacks; the module/split-ring structure is unmodelled and a structural attack
   would not appear. (ii) It has a ±15-bit band, so the true model-consistent figure is a range. (iii) It is an estimate
   of the *best known* attack, not a lower bound: no one has proved no faster attack exists, and the proof system has a
   separate error floor (finding F1). Hence not a security level, and the project does not claim one.
5. $2^{153.9-8} = 2^{145.9}$. The premises are that the full isometry group of $\Lambda^\perp(A)$ is exactly the
   order-256 rotation group $\langle T\rangle$, and that orbit pruning cannot save more than the size of the automorphism
   group. C-17's scaled analogues support the first premise but do not prove it; the real dimension is infeasible.
6. `ADPS16_classical` 2^158.0 and `MATZOV_quantum` 2^182.2 for label A; `ADPS16_classical` 2^153.9 and
   `MATZOV_quantum` 2^179.5 for label B0. The estimator's commit is stored because the number depends on which estimator
   version produced it — the project's own commit says nothing about the tool's model. The artifact also stores the model
   names so a reader cannot quote a figure without knowing which cost model it belongs to.
7. A hand model can agree on one instance and be badly off on another, so agreement on the easy instance is not
   validation of the method. The 2026-12-03 review found the estimator scripts had omitted the class row from the width,
   so the documented "reproduction" reproduced the superseded relation exactly; the pin was blind to the parameter
   change it existed to detect. Fixed and re-run, that is why B0 moved to 2^153.9.

## Where this lives in the code

- `experiments/estimate_sis.py` — the delta model: `delta_of_block_size`, `block_size_for`, `gaussian_heuristic`,
  `estimate`, `instances`, `check`, `homework`; it prints the values to paste into `lattice-estimator`.
- `experiments/estimate_sis_real.py` — the estimator run against the real parameters; calls `SIS.estimate` under
  `RC.ADPS16` and `RC.MATZOV` and writes the artifact.
- `docs/vectors/estimator-sis.json` — the committed output: estimator commit `67e4e7d`, labels `A` and `B0`, both
  models, and the log-bounds.
- `docs/ESTIMATOR.md` — the record, the WSL/micromamba reproduction command, the delta-model-vs-estimator discrepancy,
  and the C-17 qualifier.
- `radix_core/candidate_b/lattice/setmembership.py` — `_response_bound` and `response_bound_infinity` produce the
  $\beta$, $\beta'$ inputs; `masking_width` produces $W$; `radix_testnet/params.py` supplies the matrix shape.
- `experiments/c17_isometry_analogue.py` and `experiments/c17-isometry-analogue/results.json`; the pinned test is
  `tests/test_c17_isometry_analogue.py`; the argument is `docs/C-17-STRUCTURAL.md`.
- `scripts/check_docs_truth.py` and `tests/test_docs_truth.py` — they enforce that a quoted estimator figure carries
  its caveat and that no current document says the estimator has never been run.
- [[35 - Reproducing Everything]] — the full command sequence, including the estimator environment.

## Checkpoint

1. State SIS and LWE in one sentence each, and say which property each protects in Gram.
2. What is the difference between the module matrix and its unrolled form, and how does the lattice dimension change?
3. Reproduce the target and required $\delta$ for relation A from its dimension, determinant and target.
4. Why does the project publish 2^153.9 rather than 2^158.0 or 2^169.4 as its headline?
5. What is the rotation-group concern (C-17), how large is its possible effect, and why is it "supporting evidence" and
   not a proof?
