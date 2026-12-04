---
title: Polynomials and Factoring
tags: [lesson, module-0]
---

# 02 - Polynomials and Factoring

## What you will be able to do

- Add, multiply and evaluate polynomials whose coefficients are ordinary integers or residues modulo a prime.
- Divide one polynomial by another with remainder, and check the answer by multiplying back.
- Use the factor theorem to turn "a root" into "a linear factor", and use roots to test irreducibility of a quadratic.
- Explain what "irreducible over a field" means, and why a polynomial can fail to factor over the reals.
- Say how $X^{128}+1$ factors over the project's field, and why that factorisation decides how multiplication is done.

## Before you start

[[01 - Numbers and Clocks]], especially division with remainder and arithmetic modulo a prime. It also helps to have
skimmed [[Polynomials as Vectors]], which treats a polynomial as its coefficient list.

## Why this matters

The number system at the centre of Gram is

$$R_q = \mathbb{Z}_q[X]/(X^{128}+1),$$

read as "polynomials with coefficients modulo $q$, where $X^{128}$ is declared to equal $-1$". This is a **ring**: a set
where addition and multiplication work, but division need not. Every public matrix entry, secret and proof response is
one of these polynomials. Multiplying two of them is the system's most expensive operation, and the way to make it fast
is to understand how $X^{128}+1$ factors. The project's modulus satisfies $q \equiv 1 \pmod{64}$, and as a result
$X^{128}+1$ splits over $\mathbb{Z}_q$ into exactly **32 irreducible quartics**. That is why the ring behaves like 32
independent small pieces, and why later lessons can reason one piece at a time (Lesson 08).

## The idea in one paragraph

A polynomial is a number written in a base we call $X$: the coefficient in front of each power records how many of that
power you have, exactly as the digits of an ordinary number record how many ones, tens and hundreds. You can add and
multiply such expressions by the usual rules, and — just as with ordinary numbers — you can divide one by another and get
a remainder. A remainder tells you whether the divisor fits exactly; the special case of dividing by "X minus a number"
tells you whether that number is a root, because a polynomial vanishes at a number exactly when "X minus that number" is
a factor. Some polynomials stubbornly refuse to split into factors, and which ones refuse depends on which numbers you
are allowed to use as coefficients. That single dependence — over which field you factor — is what gives the project's
ring its structure.

## Polynomials as coefficient lists

A polynomial over a field $F$ is an expression

$$f(X) = f_0 + f_1 X + f_2 X^2 + \cdots + f_n X^n, \qquad f_i \in F.$$

The **degree** is the largest $n$ with $f_n \ne 0$, and $f_n$ is the leading coefficient. Two polynomials are added
coefficient by coefficient, and multiplied by the distributive law:

$$\Big(\sum_i a_i X^i\Big)\Big(\sum_j b_j X^j\Big) = \sum_k \Big(\sum_{i+j=k} a_i b_j\Big) X^k.$$

All coefficients are then reduced modulo $q$ if the field is $\mathbb{Z}_q$. For example, over $\mathbb{Z}_{17}$,

$$(2 + 3X)(4 + X) = 8 + 2X + 12X + 3X^2 = 8 + 14X + 3X^2.$$

The product of two polynomials of degree $m$ and $n$ has degree at most $m+n$; over a field, if both are nonzero the
leading coefficients multiply to something nonzero, so the degree is exactly $m+n$.

## Division with remainder for polynomials

**Theorem.** Let $F$ be a field, and let $f$ and $g$ be polynomials over $F$ with $g \ne 0$. Then there are unique
polynomials $Q$ and $R$ over $F$ with

$$f = gQ + R, \qquad \deg R < \deg g.$$

$Q$ is the quotient and $R$ the remainder. The method is **long division**: match the leading term of what is left, write
down that term in the quotient, subtract the resulting multiple of $g$, repeat. Over a field the division at every step
is legal because the leading coefficient of $g$ has an inverse.

Worked out: divide $f = x^3 - 2x + 1$ by $g = x - 1$.

- Leading terms: $x^3 / x = x^2$. Subtract $x^2(x-1) = x^3 - x^2$, leaving $x^2 - 2x + 1$.
- Leading terms: $x^2 / x = x$. Subtract $x(x-1) = x^2 - x$, leaving $-x + 1$.
- Leading terms: $-x / x = -1$. Subtract $-1(x-1) = -x + 1$, leaving $0$.

So $x^3 - 2x + 1 = (x-1)(x^2 + x - 1) + 0$: the remainder is zero and $x-1$ is a factor.

## Roots and the factor theorem

Substituting $X = a$ into $f$ gives a number $f(a)$. The **factor theorem** is the observation that

$$f(a) = 0 \quad\Longleftrightarrow\quad (X - a) \text{ divides } f(X) \text{ exactly.}$$

The reason is the remainder theorem: divide $f$ by $X - a$, and the remainder has degree $< 1$, so it is a constant
$c$. Substituting $X = a$ makes $X - a$ vanish, so $f(a) = c$. Hence the remainder is zero precisely when $f(a) = 0$.
For the example above, $f(1) = 1 - 2 + 1 = 0$, which is the same statement as the zero remainder.

A **root** of $f$ is a value $a$ with $f(a) = 0$. The factor theorem converts roots into factors.

## Irreducible factors, and failing to factor

A non-constant polynomial is **irreducible over $F$** if it cannot be written as a product of two non-constant
polynomials with coefficients in $F$. "Over $F$" is essential: the same polynomial can be irreducible over one field and
factor over a bigger one.

The cleanest example is $X^2 + 1$ over the real numbers. There is no real $a$ with $a^2 + 1 = 0$, so it has no linear
factor, so it is irreducible over $\mathbb{R}$. If you allow the complex number $i$ with $i^2 = -1$, then
$X^2 + 1 = (X - i)(X + i)$: the polynomial did not change, the allowed coefficients did. We need nothing more about
complex numbers than this: **a polynomial can fail to factor over the reals, and whether it does is a property of the
coefficient field.**

Over $\mathbb{Z}_{17}$ the opposite happens. Since $4^2 = 16 \equiv -1$, we have
$X^2 + 1 = (X - 4)(X + 4) \pmod{17}$. Meanwhile $X^2 - 3$ is irreducible over $\mathbb{Z}_{17}$: the nonzero squares
modulo $17$ are

$$1^2, 2^2, \dots, 8^2 \equiv 1, 4, 9, 16, 8, 2, 15, 13,$$

and $3$ is not among them, so $X^2 - 3$ has no root and hence no linear factor. Whether a quadratic $aX^2 + bX + c$
factors is decided by whether its discriminant $b^2 - 4ac$ is a square in the field.

## What this means for the real system

Over the project's field, with $q = 4{,}294{,}966{,}337$,

$$X^{128} + 1 \;=\; \prod_{i=1}^{32} \big(X^4 - r_i\big),$$

where the $r_i$ are the 32 roots of $Y^{32} = -1$. Each factor $X^4 - r_i$ is irreducible over $\mathbb{Z}_q$. The
condition $q \equiv 1 \pmod{64}$ guarantees a primitive $64$-th root of unity, and
$q - 1 = 64 \cdot 67{,}108{,}849$ with an odd cofactor means there is no element of order $256$, so the factors are
quartics rather than linear factors. Two consequences matter later:

- Multiplication can be done **slot by slot**: evaluate the polynomial in each of the 32 quartic pieces, multiply
  there, and reconstruct. That is the fast path, and it is why a multiplication costs about $32 \cdot 4^2 = 512$
  coefficient products instead of $128^2 = 16{,}384$.
- The ring is a product of 32 copies of the field-like object $\mathbb{Z}_q[X]/(X^4 - r_i)$, which is the "32 slots"
  of Lesson 08.

In this ring two polynomials are equal when they differ by a multiple of $X^{128}+1$, so $X^{128} \equiv -1$. At the toy
degree $4$ with $q = 17$,

$$(1 + 2X)(3 + X^3) = 3 + X^3 + 6X + 2X^4 \equiv 3 - 2 + 6X + X^3 = 1 + 6X + X^3.$$

Every ring multiplication in the project is this calculation, $128$ coefficients wide.

## Worked example

Divide $f = 2x^3 + x^2 - 3x + 4$ by $g = x^2 + 1$ over $\mathbb{Z}_{17}$.

- Leading terms: $2x^3 / x^2 = 2x$. Subtract $2x(x^2+1) = 2x^3 + 2x$, leaving $x^2 - 5x + 4$.
- Leading terms: $x^2 / x^2 = 1$. Subtract $1(x^2+1) = x^2 + 1$, leaving $-5x + 3$.

So $f = (x^2+1)(2x+1) + (-5x+3)$. Check by multiplying back:
$(x^2+1)(2x+1) = 2x^3 + x^2 + 2x + 1$, and adding $-5x + 3$ gives $2x^3 + x^2 - 3x + 4$. Over $\mathbb{Z}_{17}$ the
remainder is $12x + 3$.

Now test $x = 1$ as a root of $x^3 - 3x + 2$: $1 - 3 + 2 = 0$, so $x-1$ divides. Long division gives
$(x-1)(x^2 + x - 2) = (x-1)(x+2)(x-1)$, so the roots are $1$ (double) and $-2 \equiv 15$.

## Exercises

1. **By hand.** Multiply $(2 + X)(3 + 4X)$ over $\mathbb{Z}_{17}$.
2. **By hand.** Divide $x^3 + 2x^2 + x + 1$ by $x + 1$; give quotient and remainder, and check by multiplication.
3. **By hand.** Use the factor theorem to show $x = 2$ is a root of $x^3 - 3x - 2$, then factor the polynomial completely.
4. **By hand.** Factor $x^2 - 2$ over $\mathbb{Z}_{17}$, and show that $x^2 - 3$ is irreducible there. Use the list of
   squares in this lesson.
5. **By hand.** Compute $(1 + 2X)(3 + X^3)$ in $\mathbb{Z}_{17}[X]/(X^4 + 1)$.
6. **Python.** Write a three-line root finder for polynomials over $\mathbb{Z}_{17}$ and use it to find the roots of
   $X^2 - 3$, $X^3 - X$ and $X^2 - 2$. Report what the results say about factorisation.
7. **Python.** Divide $X^4 + 1$ by $X^2 + 1$ over $\mathbb{Z}_{17}$ using your own long division (or confirm by
   multiplying back). What are the quotient and remainder?

## Answers

1. $(2+X)(3+4X) = 6 + 8X + 3X + 4X^2 = 6 + 11X + 4X^2$.
2. $x^2(x+1) = x^3 + x^2$, leaving $x^2 + x + 1$; $x(x+1) = x^2 + x$, leaving $1$. Quotient $x^2 + x$, remainder
   $1$. Check: $(x+1)(x^2+x) + 1 = x^3 + 2x^2 + x + 1$.
3. $2^3 - 3 \cdot 2 - 2 = 8 - 6 - 2 = 0$. Dividing by $x - 2$ gives quotient $x^2 + 2x + 1 = (x+1)^2$, so
   $x^3 - 3x - 2 = (x-2)(x+1)^2$: roots $2$ and $-1$ (double).
4. The squares modulo $17$ include $2$ (since $6^2 = 36 \equiv 2$), so $x^2 - 2 = (x-6)(x+6)$, roots $6$ and $11$. The
   value $3$ is absent from the square list, so $x^2 - 3$ has no root and is irreducible over $\mathbb{Z}_{17}$.
5. $3 + X^3 + 6X + 2X^4$, and $X^4 \equiv -1$, so the answer is $3 - 2 + 6X + X^3 = 1 + 6X + X^3$.
6. A root finder is `[x for x in range(17) if sum(c * pow(x, i, 17) for i, c in enumerate(coeffs)) % 17 == 0]`. It
   returns `[]` for $X^2 - 3$ (irreducible), `[0, 1, 16]` for $X^3 - X$ (roots $0, 1, -1$), and `[6, 11]` for
   $X^2 - 2$ (splits). No roots for a quadratic means irreducible, exactly as the factor theorem says.
7. $X^4 + 1 = (X^2 + 1)(X^2 - 1) + 2$: quotient $X^2 - 1$, remainder $2$. Check:
   $(X^2+1)(X^2-1) = X^4 - 1$; adding $2$ gives $X^4 + 1$.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring.py` — `mul_naive` is the auditable $O(d^2)$ negacyclic product, with the wrap
  rule `X^d == -1`; `mul` dispatches to the NTT, the quartic CRT, or `mul_naive`, and the tests assert they agree.
- `radix_core/candidate_b/lattice/subring.py` — `roots` computes the 32 values $r_i$ with $r_i^{32} = -1$;
  `quartic_multiply` and `slot_multiply` do the slotwise multiplication; `glue_crt` reconstructs the polynomial.
- `radix_core/candidate_b/lattice/ntt.py` — `try_transform` decides whether $X^{128}+1$ splits all the way into linear
  factors (then an NTT exists); the docstring derives the evaluation map.
- `radix_core/candidate_b/lattice/params.py` — the comment on `PROTOTYPE_MODULUS` records why the modulus gives 32
  irreducible quartics rather than 128 linear factors.
- `tests/test_candidate_b_ntt.py` — `test_multiply_agrees_with_the_naive_convolution`;
  `tests/test_candidate_b_subring.py` — `test_there_are_thirty_two_distinct_quartic_factors`;
  `tests/test_candidate_b_lattice.py` — `test_negacyclic_wraparound_is_x_to_the_d_equal_minus_one`.

## Checkpoint

1. Why does division with remainder require the divisor's leading coefficient to be invertible, and where does a field
   guarantee that?
2. State the factor theorem and explain why a zero remainder and a root are the same thing.
3. What does "irreducible over $F$" mean, and why can the answer change when $F$ changes?
4. In the project's ring, why does $X^{128}+1$ split into 32 quartics rather than into 128 linear factors?
5. Why is the number $32$ the key to fast multiplication, and what does each slot contain?

**Next:** [[03 - Vectors, Matrices and Norms]] looks at the same coefficient lists as points in space, measures how long
they are, and multiplies matrices. In Lesson 07 we will use this lesson's division and factorisation to multiply in
$R_q$, and in Lesson 08 the 32 quartics become 32 independent slots that the proof reasons about one at a time.
