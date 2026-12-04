---
title: Numbers and Clocks
tags: [lesson, module-0]
---

# 01 - Numbers and Clocks

## What you will be able to do

- Divide one integer by another and read off the quotient and remainder, including for negative numbers.
- Add, subtract, multiply and (when it exists) divide in $\mathbb{Z}_q$, and explain what "divide" means when $q$ is prime.
- State Fermat's little theorem, sketch its proof, and use it to compute a large power without many multiplications.
- Convert a residue into its **centred representative**, the form every length in this course is measured in.
- Answer the five diagnostic questions on [[00 - Course Map]], and say which later lesson each belongs to.

## Before you start

You need A-Level arithmetic and the habit of checking a calculation a second way. No cryptography, programming or
university algebra is assumed. [[Modular Arithmetic and the Ring R_q]] is the faster reference note for this lesson; open
a Python prompt if you can, because `pow(a, e, q)` does today's hardest computation in one call.

## Why this matters

Gram is a research prototype of a private payment system: no audit certification, no value, not deployed. It is built on
the SMILE ring signature — one member of a set proves "one of us signed" without revealing which — over a number system
whose every coefficient is an integer modulo $q = 4{,}294{,}966{,}337$, a prime just below $2^{32}$.

That is not cosmetic. Keys, the public matrix, the double-spend tag and the random challenges are all lists of residues
mod $q$. One coefficient reduced in the wrong representative, or one illegal "division" by a non-unit, and a proof
either fails to verify or verifies when it should not. [[What Reviewers Found]] records real defects of exactly this
flavour. So this lesson is the arithmetic every later claim is written in.

## The idea in one paragraph

Imagine a clock with a prime number of positions. Adding means moving forward; passing the top wraps you back to the
beginning. Multiplying is repeated adding, powers are repeated multiplying, and because there are only finitely many
positions the powers must repeat in an orderly way. Division is the interesting part: on a prime clock every position
except zero has a partner that multiplies with it to give one, so division is always legal; on a composite clock some
positions have no partner. Every number in this course lives on such a clock, and the rest of the course builds with
polynomials and vectors instead of single positions.

## Division with remainder

**Theorem.** For integers $a$ and $b$ with $b > 0$ there are unique integers $q$ and $r$ with

$$a = bq + r, \qquad 0 \le r < b.$$

$q$ is the quotient and $r$ is the remainder, written $r = a \bmod b$. Uniqueness means "mod" is a function, not a
choice. For example $100 = 17 \cdot 5 + 15$, so $100 \bmod 17 = 15$. With a negative input, $-7 = 17 \cdot (-1) + 10$,
so $-7 \bmod 17 = 10$, not $-7$: the remainder always lies in $\{0, 1, \dots, 16\}$.

The **centred representative** is the integer in $(-b/2, b/2]$ congruent to the residue: take the remainder and subtract
$b$ if it is bigger than $b/2$. Modulo $17$ the residue $15$ has centred representative $-2$, and $10$ has $-7$. This
looks like bookkeeping, but it is the difference between "enormous coefficient" and "coefficient $-2$" — and every norm
in Lessons 03 and 10 depends on it.

## Clock arithmetic

For $q > 1$, the set

$$\mathbb{Z}_q = \{0, 1, 2, \dots, q-1\}$$

with addition and multiplication modulo $q$ is the integers modulo $q$. We write $a \equiv b \pmod q$ when $q$ divides
$a - b$. The result never depends on which representative you chose: if $a' \equiv a$ and $b' \equiv b$ then
$a' + b' \equiv a + b$ and $a'b' \equiv ab$, so the usual algebra (associativity, commutativity, distributivity)
survives.

For $q = 17$, $5 \cdot 7 = 35 = 2 \cdot 17 + 1$, so $5 \cdot 7 \equiv 1$ and $7$ is the **inverse** of $5$. A residue
with an inverse is a **unit**. Modulo $12$, by contrast, $4x \equiv 1$ has no solution, because $4x$ is always divisible
by $4$ while $1$ is not. Inverses exist exactly for residues coprime to the modulus; when $q$ is prime every nonzero
residue is coprime to $q$, so every nonzero residue is a unit. A set in which every nonzero element has an inverse is a
**field**, so $\mathbb{Z}_q$ is a field exactly when $q$ is prime. That sentence is why the project's $q$ is prime: the
proof repeatedly divides by a challenge, and the division must be legal.

To invert $a$ modulo a prime you can search (multiply $a$ by $1, 2, \dots$ until you get $1$), use the extended
Euclidean algorithm, or use Fermat's little theorem below.

## Powers and Fermat's little theorem

Computing $a^{20}$ naively takes $19$ multiplications. Repeated squaring computes $a^{2^k}$ with $k$ multiplications and
builds any exponent by adding powers of two, so exponent $2^{40}$ costs about $40$ squarings. For a prime modulus the
powers obey a stronger pattern.

**Theorem (Fermat's little theorem).** Let $p$ be prime and let $a$ be an integer not divisible by $p$. Then

$$a^{p-1} \equiv 1 \pmod p, \qquad\text{equivalently}\qquad a^p \equiv a \pmod p.$$

**Proof sketch.** The nonzero residues $\{1, \dots, p-1\}$ are exactly the units. Multiply each by $a$. The $p-1$
products are nonzero, and no two are equal: if $ax \equiv ay$ then $p$ divides $a(x-y)$, and since $p$ is prime and does
not divide $a$, it divides $x-y$, so $x \equiv y$. Multiplying by $a$ therefore permutes the nonzero residues. Multiply
all $p-1$ products: the left side is $a^{p-1}(p-1)!$ and the right is $(p-1)!$. The factorial is a product of units,
hence a unit, so it can be cancelled, leaving $a^{p-1} \equiv 1$. $\blacksquare$

Two corollaries: exponents wrap modulo $p-1$, so $a^e \equiv a^t$ when $e \equiv t \pmod{p-1}$ and $a \not\equiv 0$; and
$a^{-1} \equiv a^{p-2}$. Neither survives an arbitrary composite modulus: modulo $15$, $2^{14} \equiv 4 \not\equiv 1$.
That is why "our modulus is prime" sits in the facts sheet.

## The real clock

The project uses

$$q = 4{,}294{,}966{,}337 = 2^{32} - 959.$$

It is prime, and $q - 1 = 64 \cdot 67{,}108{,}849$, so $q \equiv 1 \pmod{64}$ — the fact that decides how the
polynomials of Lesson 07 factor. A coefficient is one of $d = 128$ residues in a polynomial (see
[[Modular Arithmetic and the Ring R_q]]), and all of them follow the rules above. Keep $q = 17$ in your head for the rest
of the module.

## Worked example

**(a) A large number.** $123{,}456 = 17 \cdot 7{,}262 + 2$, so $123{,}456 \bmod 17 = 2$.

**(b) A negative number.** $-7 \bmod 17 = 10$; its centred representative is $-7$.

**(c) A large power.** Compute $7^{20} \bmod 17$. Fermat gives $7^{16} \equiv 1$, so $7^{20} \equiv 7^4$. Then
$7^2 = 49 \equiv -2$, so $7^4 \equiv 4$. Answer: $4$.

**(d) An inverse.** $5 \cdot 7 = 35 = 2 \cdot 17 + 1$, so $5^{-1} \equiv 7$.

**(e) The real modulus.** Since $q = 2^{32} - 959$, $2^{32} \equiv 959 \pmod q$; and $q - 1 \equiv -1$, so the
largest residue really does behave like $-1$.

## Exercises

1. **By hand.** Compute $3000 \bmod 17$ and $-3000 \bmod 17$; give residues and centred representatives.
2. **By hand.** Compute $11^{20} \bmod 17$ using Fermat, showing the exponent reduction.
3. **By hand.** Compute $3^{1000} \bmod 17$. (Hint: reduce $1000$ modulo $16$.)
4. **By hand.** Find $6^{-1} \bmod 17$ by search, confirm by multiplication, and say why it also equals $6^{15} \bmod 17$.
5. **By hand.** Explain why $4$ has no inverse modulo $12$, and list every residue modulo $12$ that does.
6. **Python.** Check Fermat for all nonzero $a$ modulo $17$. Then test modulo $15$ and print the first failing $a$; explain
   the failure in one sentence.
7. **Python.** Compare `pow(7, 20, 17)` with your answer to (c). Time `pow(7, 10**9, 17)` and explain why a loop of
   multiplications would be hopeless. Roughly how many multiplications does the shortcut need?

## Answers

1. $17 \cdot 176 = 2992$, so $3000 = 17 \cdot 176 + 8$: residue $8$, centred $8$. Then
   $-3000 = -17 \cdot 177 + 9$: residue $9$, centred $-8$.
2. $11^{16} \equiv 1$ and $20 = 16 + 4$, so $11^{20} \equiv 11^4$. Since $11^2 = 121 = 7 \cdot 17 + 2$, we get
   $11^4 \equiv 2^2 = 4$.
3. $1000 = 16 \cdot 62 + 8$, so $3^{1000} \equiv 3^8$. Then $3^2 = 9$, $3^4 \equiv 13$, and
   $3^8 \equiv 13^2 = 169 = 9 \cdot 17 + 16 \equiv -1$.
4. $6 \cdot 3 = 18 \equiv 1$, so $6^{-1} \equiv 3$. Fermat gives $6^{16} \equiv 1$, so $6 \cdot 6^{15} \equiv 1$ and
   multiplying by $6^{-1}$ gives $6^{15} \equiv 6^{-1}$.
5. $4x$ is a multiple of $4$ and $1$ is not, so $4x \equiv 1 \pmod{12}$ is impossible. The invertible residues are those
   coprime to $12$: $1, 5, 7, 11$ (each is its own inverse).
6. `[a for a in range(1, 17) if pow(a, 16, 17) != 1]` prints `[]`. Modulo $15$ the first failure is $a = 2$, because
   $2^{14} \equiv 4$: $2$ shares the factor $3$ with $15$, so the permutation argument has no reason to hold.
7. `pow(7, 20, 17)` prints `4`. The exponent $10^9$ costs about $2 \log_2(10^9) \approx 60$ modular multiplications by
   repeated squaring, while a loop would need a billion. That gap is Lesson 05's subject.

## Where this lives in the code

- `radix_core/candidate_b/lattice/params.py` — `PROTOTYPE_MODULUS = 4294966337`, with the comment recording that it is
  prime, $q \equiv 1 \pmod{64}$ and $\mathrm{ord}_{256}(q) = 4$.
- `radix_core/candidate_b/lattice/ring.py` — `normalize` reduces coefficients into $[0, q)$; `centered` maps a residue
  to $(-q/2, q/2]$; `add` reduces coefficientwise and `mul_naive` reduces the final convolution.
- `radix_core/candidate_b/lattice/subring.py` — `_primitive_64th_root` finds an element of order $64$ with
  `pow(base, (modulus - 1) // 64, modulus)`.
- `radix_core/candidate_b/lattice/ntt.py` — `_find_root` uses the same modular exponentiation; the module docstring
  contrasts $O(d^2)$ multiplication with $O(d \log d)$.
- `tests/test_candidate_b_lattice.py` — `test_norm_measurement_uses_centered_representatives` and
  `test_negacyclic_wraparound_is_x_to_the_d_equal_minus_one` pin these conventions.

## Checkpoint

1. Why must $q$ be prime, and which operation in a proof system breaks if it is not?
2. What is the difference between the residue $15$ modulo $17$ and its centred representative, and where does that
   matter later?
3. State Fermat's little theorem and reproduce the short reason its proof works.
4. How many modular multiplications does repeated squaring need for an exponent near $10^9$, and why is that useful?

### The five diagnostic questions, answered

The Course Map puts these answers here. Each uses only this lesson's maths and points to where the idea grows.

1. **$7^{20} \bmod 17$.** Fermat: $7^{16} \equiv 1$, so $7^{20} \equiv 7^4$. Since $7^2 = 49 \equiv -2$,
   $7^4 \equiv 4$. **Answer: $4$.** Grown in Lessons 06 and 14.
2. **$(x^3 - 2x + 1) \div (x - 1)$.** Long division: $x^2$ times $(x-1)$ is $x^3 - x^2$; subtract, leaving
   $x^2 - 2x + 1$; $x$ times $(x-1)$ is $x^2 - x$; subtract, leaving $-x + 1$; $-1$ times $(x-1)$ is $-x + 1$; subtract,
   leaving $0$. Quotient $x^2 + x - 1$, remainder $0$, so $x = 1$ is a root. Grown in
   [[02 - Polynomials and Factoring]].
3. **The $2 \times 2$ product.** The $(i,j)$ entry is the dot product of row $i$ with column $j$:
   $\begin{pmatrix}1&2\\3&4\end{pmatrix}\begin{pmatrix}0&1\\1&0\end{pmatrix} = \begin{pmatrix}2&1\\4&3\end{pmatrix}$.
   Grown in [[03 - Vectors, Matrices and Norms]].
4. **Ten heads in ten flips.** Independence multiplies probabilities: $(1/2)^{10} = 1/1024 \approx 0.00098$, about one
   in a thousand. Grown in [[04 - Probability, Randomness and Gaussians]].
5. **$2^{40}$ steps at $2^{10}$ steps per second.** Time is $2^{40}/2^{10} = 2^{30}$ seconds. A year is $31{,}536{,}000$
   seconds and $2^{30} = 1{,}073{,}741{,}824$, so the answer is about $34.05$ years. Grown in
   [[05 - Functions, Algorithms and Failure]].

**Next:** [[02 - Polynomials and Factoring]] takes the same clock arithmetic to polynomials, where division with
remainder finds roots and irreducibility. In Lesson 06 we will use these units and orders to define the field $F_q$, and
in Lesson 07 polynomial division builds $R_q$ itself.
