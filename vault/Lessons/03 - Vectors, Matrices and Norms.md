---
title: Vectors, Matrices and Norms
tags: [lesson, module-0]
---

# 03 - Vectors, Matrices and Norms

## What you will be able to do

- Add vectors, multiply them by scalars, and take dot products over the integers and over $\mathbb{Z}_q$.
- Multiply a matrix by a matrix and by a vector, and explain why matrix multiplication is not commutative.
- Read a system of linear equations as a single matrix equation, and see why it usually has many solutions.
- Compute the $\ell_2$ and $\ell_\infty$ norms of a vector, and use centred representatives before measuring.
- Explain why "find a short solution" is a different and harder request than "find any solution".

## Before you start

[[01 - Numbers and Clocks]] for arithmetic modulo $q$, and [[02 - Polynomials and Factoring]] for the idea that a
coefficient list is an object in its own right. [[Polynomials as Vectors]] makes the same move for the project's ring and
is worth reading now; it is the reference note for the second half of this lesson.

## Why this matters

A public key in Gram is a matrix of polynomials times a secret vector of polynomials: $pk = A \cdot s$. A proof response
is a vector of polynomials, and the verifier checks its **length**. The secret is deliberately short — each coefficient
lies in $[-5, 5]$ — because finding a short solution to such an equation is believed to be hard, while finding any
solution is easy linear algebra. So vectors and matrices are not scene-setting: they are the shape of the security
statement. And the norm is not notation: the verifier's bounds $\beta = 230{,}144$ and $\beta' = 96{,}512$ are lengths,
and the difference between an $\ell_2$ bound and an $\ell_\infty$ bound was a real security defect (see
[[Norms and Why They Matter]]). This lesson teaches the objects and the two ways of measuring them.

## The idea in one paragraph

A vector is a list of numbers thought of as a single point, or as an arrow from the origin; a matrix is a table that
turns vectors into other vectors. Multiplying a matrix by a vector mixes the coordinates in a fixed pattern, exactly like
a system of simultaneous equations written compactly. Because there are usually more unknowns than equations, a matrix
equation typically has a whole family of solutions rather than one; the interesting question is not "is there a
solution?" but "is there a solution whose entries are all small?". Length is measured by the norm: the Euclidean length
of the arrow, or the single largest coordinate. Everything in the later security story is about how short a vector an
attacker would have to find, and how the project proves that its own vectors are short enough to verify.

## Vectors

A vector over a field $F$ is an ordered list $v = (v_1, \dots, v_m)$ with entries $v_i \in F$. Its **dimension** is $m$.
Addition and scalar multiplication are componentwise:

$$(u + v)_i = u_i + v_i, \qquad (c\,v)_i = c\,v_i.$$

Over $\mathbb{Z}_{17}$, $(1, 2, 3) + (4, 5, 6) = (5, 7, 9)$, and $3 \cdot (1, 2, 3) = (3, 6, 9)$.

The **dot product** of two vectors of the same dimension is

$$\langle u, v \rangle = \sum_{i=1}^{m} u_i v_i.$$

Over the integers, $\langle(1,2,3), (4,-1,2)\rangle = 4 - 2 + 6 = 8$. Over $\mathbb{Z}_q$ the same sum is reduced mod
$q$. Two vectors are **orthogonal** when their dot product is zero. The dot product is symmetric and linear in each
argument: $\langle u, v + w \rangle = \langle u, v \rangle + \langle u, w \rangle$ and
$\langle c\,u, v \rangle = c\,\langle u, v \rangle$. Those two properties are why matrix multiplication has the pattern
it does.

## Matrices

An $r \times m$ matrix is a table with $r$ rows and $m$ columns; its $(i,j)$ entry is written $A_{ij}$. A matrix acts on a
vector by dot products: the $i$-th output coordinate is the dot product of row $i$ with the vector,

$$(Av)_i = \sum_{j=1}^{m} A_{ij} v_j.$$

Multiplying two matrices composes two such actions. If $A$ is $r \times m$ and $B$ is $m \times c$, then $AB$ is
$r \times c$ with

$$(AB)_{ij} = \sum_{k=1}^{m} A_{ik} B_{kj}.$$

The entry is the dot product of row $i$ of $A$ with column $j$ of $B$. For example,

$$\begin{pmatrix}1&2\\3&4\end{pmatrix}\begin{pmatrix}0&1\\1&0\end{pmatrix}
= \begin{pmatrix}2&1\\4&3\end{pmatrix},$$

because the top-left entry is $1 \cdot 0 + 2 \cdot 1 = 2$, and so on. Reversing the order gives
$\begin{pmatrix}3&4\\1&2\end{pmatrix}$, a different matrix: **matrix multiplication is not commutative.** That matters
when composing operations, because the order in which operations are applied is part of the design.

The identity matrix $I$ has ones on the diagonal and zeros elsewhere, and $IA = AI = A$. A matrix is **invertible** when
some matrix $A^{-1}$ satisfies $A^{-1}A = AA^{-1} = I$; many matrices are not, and the idea of invertibility recurs
whenever a proof divides by a challenge.

## Linear systems and the shape of the solution set

Writing a system of equations as a matrix equation is the main practical use of matrices:

$$A s = t.$$

Read it as "the matrix $A$ applied to the unknown vector $s$ gives the known vector $t$". For example, over
$\mathbb{Z}_{17}$,

$$\begin{pmatrix}1&2&3\\4&5&6\end{pmatrix}\begin{pmatrix}s_1\\s_2\\s_3\end{pmatrix}
= \begin{pmatrix}6\\15\end{pmatrix}$$

says $s_1 + 2s_2 + 3s_3 \equiv 6$ and $4s_1 + 5s_2 + 6s_3 \equiv 15$. The vector $(1,1,1)$ is a solution, and so is
$(0,3,0)$. In fact subtracting four times the first equation from the second leaves $s_2 + 2s_3 \equiv 3$, so
$s_1 \equiv s_3$ and $s_2 \equiv 3 - 2s_3$: one free parameter, hence seventeen solutions over $\mathbb{Z}_{17}$.

This is the normal situation: **more unknowns than equations means many solutions.** The project's real matrix has
$4 \cdot 128 = 512$ rows and $13 \cdot 128 = 1664$ columns of integers, so the solutions of $As = 0$ form a space of
$1664 - 512 = 1152$ dimensions — an enormous family. Any one of them can be found by linear algebra. Only a **short** one
is hard to find, and that is the whole point.

## Norms

A norm measures the size of a vector. The two used in this course are

$$\|v\|_2 = \sqrt{\sum_i v_i^2} \qquad\text{and}\qquad \|v\|_\infty = \max_i |v_i|.$$

For $v = (3, -4)$, $\|v\|_2 = \sqrt{9+16} = 5$ and $\|v\|_\infty = 4$. Both satisfy the triangle inequality,
$\|u + v\| \le \|u\| + \|v\|$; that is the only property of norms the later bounds use, and it is why a difference of
two short vectors is at most twice as long as each.

The subtlety is that coefficients are stored as residues in $[0, q)$. The residue $q - 2 = 4{,}294{,}966{,}335$ "is"
$-2$, and measuring the raw residue would report a length of billions. So before measuring you replace every
coefficient by its **centred representative** in $(-q/2, q/2]$, exactly as in Lesson 01. For $v = (q-2, 5)$ the centred
vector is $(-2, 5)$: $\|v\|_2 = \sqrt{29} \approx 5.39$ and $\|v\|_\infty = 5$.

At the real parameters a polynomial has $d = 128$ coefficients. The secret has coefficients in $[-5, 5]$, so its worst
case $\ell_2$ length is $\sqrt{128 \cdot 25} = \sqrt{3200} \approx 56.6$ — tiny. The proof response $z$ is much longer,
and the verifier bounds it by $\beta = 230{,}144$; the second response $z'$ is bounded by $\beta' = 96{,}512$. Both
numbers are facts about this parameter set, and Lesson 10 explains where they come from. The gap between the secret's
tens and the verifier's hundreds of thousands is the masking that hides it.

## Worked example

**(a) Dot product and norms.** For $u = (1,2,3)$ and $w = (4,-1,2)$, $\langle u,w\rangle = 4 - 2 + 6 = 8$;
$\|u\|_2 = \sqrt{14} \approx 3.74$, $\|w\|_2 = \sqrt{21} \approx 4.58$, and the infinity norms are $3$ and $4$.

**(b) A matrix product.** With $A = \begin{pmatrix}2&1\\0&3\end{pmatrix}$ and
$B = \begin{pmatrix}1&4\\2&1\end{pmatrix}$, $AB = \begin{pmatrix}4&9\\6&3\end{pmatrix}$.

**(c) A matrix times a vector over $\mathbb{Z}_{17}$.** For $A = \begin{pmatrix}1&2\\3&4\end{pmatrix}$ and
$s = (5,6)$, $As = (5 + 12, 15 + 24) = (17, 39) \equiv (0, 5)$.

**(d) A family of solutions.** In the system above, $s = (1,1,1)$ and $s = (0,3,0)$ are both solutions. Their norms are
$\sqrt3 \approx 1.73$ and $\sqrt9 = 3$; other members of the family have larger centred entries, so "which solution is
shortest" is a question about the solution set, not just about any one solution.

**(e) The real shape.** The public matrix is $k \times \ell$ over the ring, $4 \times 13$, and each entry is a
$128$-coefficient polynomial. Flattened, it is a $512 \times 1664$ integer matrix, exactly the kind of object in parts
(a)–(c) — only larger. No hand computation at that size; the point is that the rules do not change.

## Exercises

1. **By hand.** For $u = (1,2,3)$ and $w = (4,-1,2)$, compute $\langle u,w\rangle$, $\|u\|_2$, $\|w\|_2$ and both
   infinity norms.
2. **By hand.** Compute $\begin{pmatrix}2&1\\0&3\end{pmatrix}\begin{pmatrix}1&4\\2&1\end{pmatrix}$.
3. **By hand.** With $A = \begin{pmatrix}1&2\\3&4\end{pmatrix}$ and $B = \begin{pmatrix}0&1\\1&0\end{pmatrix}$, compute
   $AB$ and $BA$ and confirm they differ.
4. **By hand.** Over $\mathbb{Z}_{17}$, compute $As$ for $A = \begin{pmatrix}1&2\\3&4\end{pmatrix}$ and $s = (5,6)$.
5. **By hand.** For $v = (q-2, 5)$ with $q = 4{,}294{,}966{,}337$, write down the centred vector and compute its $\ell_2$
   (squared) and $\ell_\infty$ norms. Compare with the norm of the raw residues.
6. **By hand.** For the system $\begin{pmatrix}1&2&3\\4&5&6\end{pmatrix}s = (6,15)$ over $\mathbb{Z}_{17}$, find all
   solutions. How many are there, and which has the smallest infinity norm?
7. **Python.** Generate random integer vectors and check the triangle inequality $\|u+v\|_2 \le \|u\|_2 + \|v\|_2$ many
   times. Also write the centred-representative function and verify it on $q - 2$.

## Answers

1. $\langle u,w\rangle = 8$; $\|u\|_2 = \sqrt{14}$; $\|w\|_2 = \sqrt{21}$; $\|u\|_\infty = 3$; $\|w\|_\infty = 4$.
2. $\begin{pmatrix}2 \cdot 1 + 1 \cdot 2 & 2 \cdot 4 + 1 \cdot 1\\0 \cdot 1 + 3 \cdot 2 & 0 \cdot 4 + 3 \cdot 1\end{pmatrix}
   = \begin{pmatrix}4&9\\6&3\end{pmatrix}$.
3. $AB = \begin{pmatrix}2&1\\4&3\end{pmatrix}$ and $BA = \begin{pmatrix}3&4\\1&2\end{pmatrix}$; they differ, so the
   order matters.
4. First coordinate $1 \cdot 5 + 2 \cdot 6 = 17 \equiv 0$; second $3 \cdot 5 + 4 \cdot 6 = 39 \equiv 5$. Answer
   $(0,5)$.
5. Centred vector $(-2,5)$; $\|v\|_2^2 = 4 + 25 = 29$, so $\|v\|_2 \approx 5.39$; $\|v\|_\infty = 5$. The raw residues
   $(4{,}294{,}966{,}335,\ 5)$ have squared $\ell_2$ norm around $1.84 \times 10^{19}$, which is meaningless as a measure
   of the coefficient's true size.
6. Subtracting four times row one from row two gives $s_2 + 2s_3 \equiv 3$ and $s_1 \equiv s_3$, so the solutions are
   $(t,\, 3 - 2t,\, t)$ for $t \in \mathbb{Z}_{17}$: seventeen of them. For $t = 0$ the vector is $(0,3,0)$, infinity
   norm $3$; for $t = 1$ it is $(1,1,1)$, infinity norm $1$; this one is shortest.
7. A correct check is:
   ```
   from random import Random
   rng = Random(0)
   for _ in range(10000):
       u = [rng.randint(-10, 10) for _ in range(5)]
       v = [rng.randint(-10, 10) for _ in range(5)]
       assert sum((a+b)**2 for a, b in zip(u, v))**0.5 <= \
              sum(a*a for a in u)**0.5 + sum(b*b for b in v)**0.5
   print("triangle inequality holds")
   ```
   and the centred function is `x if x <= q//2 else x - q`; on $q-2$ it returns $-2$.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring.py` — `dot` and `mat_vec` are matrix-vector products over the ring;
  `l2_squared` sums squares of centred coefficients without reducing mod $q$; `norm_inf` does the same for the maximum;
  `centered` is the representative rule.
- `radix_core/candidate_b/lattice/setmembership.py` — `_inner` is the integer dot product of two response vectors;
  `_l2_squared` and `_response_bound` implement the verifier's $\ell_2$ check; `verify` rejects a response above
  $\beta$ or $\beta'$.
- `radix_core/candidate_b/lattice/params.py` — `RING_DEGREE = 128`, `MATRIX_ROWS = 4`, `MATRIX_COLS = 13`; together
  they give the $512 \times 1664$ flattened matrix.
- `radix_core/candidate_b/lattice/bdlop.py` — the commitment matrix and its vector product; the same `ring.dot` and
  `ring.mat_vec` functions are used there.
- `tests/test_candidate_b_lattice.py` — `test_matrix_vector_product_matches_manual_dot_products` and
  `test_norm_measurement_uses_centered_representatives`.

## Checkpoint

1. Why is a matrix equation with more unknowns than equations expected to have many solutions?
2. In what sense is a "short solution" a harder request than "a solution"?
3. Distinguish the $\ell_2$ and $\ell_\infty$ norms, and give a vector where they differ by a factor of two or more.
4. Why must coefficients be centred before a norm is computed, and what goes wrong otherwise?
5. At the real parameters, how many rows and columns does the flattened public matrix have, and what is the dimension of
   its solution family?

**Next:** [[04 - Probability, Randomness and Gaussians]] asks how a short vector is *sampled* so that it hides a secret,
and what "expected number of tries" means. In Lesson 09 we will use matrices to write the hard problem precisely, and in
Lesson 10 the norms of this lesson become the verifier's bounds and the security parameter itself.
