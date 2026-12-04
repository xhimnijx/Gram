---
title: Finite Fields and Units
tags: [lesson, module-1]
---

# 06 - Finite Fields and Units

## What you will be able to do

By the end of this lesson you can:

1. Find the inverse of any nonzero residue modulo a prime with the extended Euclidean algorithm, and explain why one always exists.
2. Compute the multiplicative order of an element of $\mathbb{F}_{17}^{*}$ and list the primitive roots of $17$.
3. Tell a **unit** from a **zero divisor**, with a counterexample modulo 6 and a proof that modulo a prime there are none.
4. Build $\mathbb{F}_{q^{4}}$ as "the same construction one level up": polynomials over $\mathbb{F}_q$ modulo an irreducible quartic.
5. Explain why a product of fields has zero divisors, and why $R_q$ — a product of 32 such fields — is not a field.
6. Say in one sentence why the extraction argument needs a challenge difference to be a unit.

## Before you start

- [[01 - Numbers and Clocks]] — remainders, addition, multiplication and powers modulo $q$. If you can compute $7^{20} \bmod 17$ and know Fermat's little theorem, you are ready.
- [[02 - Polynomials and Factoring]] — polynomial division, roots, and what *irreducible* means.
- [[Modular Arithmetic and the Ring R_q]] — optional background on $R_q = \mathbb{Z}_q[X]/(X^{128}+1)$.

You do not need matrices, norms or probability yet.

## Why this matters

The proof system lives or dies on **division**. The verifier extracts a witness by dividing by a challenge $c$, and the security proof divides by a challenge *difference* $c^{*} = c - \tilde{c}$. Division works only when the thing you divide by is invertible — a **unit**. In a field every nonzero element is a unit, so "not zero" is enough; in the ring $R_q$ it is not, and a slot of the equation can become vacuous. The choice $q = 4{,}294{,}966{,}337$ was made so that each of the ring's 32 components is a field, keeping that failure probability tiny — the story told in [[The NTT and the Quartic Decomposition]] and continued in [[08 - Splitting the Ring into 32 Slots]]. The tag argument's edge case, where a challenge difference is a zero divisor, is [[21 - Tags, Units and Zero Divisors]].

## The idea in one paragraph

A prime modulus is a place where division never fails: for any nonzero residue there is another residue that multiplies with it to give 1. The same recipe works one level up, with *polynomials* in place of integers and an *irreducible polynomial* in place of a prime; our real slots are copies of the resulting field $\mathbb{F}_{q^{4}}$. But take 32 copies of a field and glue them side by side, and an element can be zero in some copies and nonzero in others: those elements have no inverse and can multiply to zero. That glued object is $R_q$, and nearly every soundness statement in the course is about keeping challenge differences out of that bad set.

## From clocks to fields

Write $\mathbb{Z}_q$ for the integers modulo $q$. When $q$ is prime, $\mathbb{Z}_q$ is a **field**, written $\mathbb{F}_q$: every nonzero element has a multiplicative inverse, and there are no zero divisors. The prime here is $q = 4{,}294{,}966{,}337$, verified prime in `docs/C-17-STRUCTURAL.md` (fact F1), and

$$
q - 1 = 2^{6}\cdot 3911\cdot 17159 = 64\cdot 67{,}108{,}849.
$$

So $q-1$ is divisible by 64 but **not** by 128. In a cyclic group of order $q-1$, an element of order $d$ exists exactly when $d \mid q-1$; therefore $\mathbb{F}_q$ contains primitive 64th roots of unity but no 256th root. That rules out a factorisation of $X^{128}+1$ into 128 linear pieces over $\mathbb{F}_q$; Lesson 08 computes the exact order and shows the true factorisation is 32 quartics.

## Why a prime modulus gives inverses

Fix a prime $p$ and a nonzero residue $a$. Because $p$ is prime, $\gcd(a,p)=1$. The extended Euclidean algorithm writes that gcd as an integer combination:

$$
u a + v p = 1.
$$

Reduce this equation modulo $p$. The $vp$ term vanishes, leaving $ua \equiv 1 \pmod p$. So $u \bmod p$ is the inverse of $a$.

**Example, $p = 17$, $a = 7$.** Run Euclid on the pair $(17,7)$:

$$
17 = 2\cdot 7 + 3, \qquad 7 = 2\cdot 3 + 1.
$$

Back-substitute:

$$
1 = 7 - 2\cdot 3 = 7 - 2(17 - 2\cdot 7) = 5\cdot 7 - 2\cdot 17.
$$

So $5\cdot 7 \equiv 1 \pmod{17}$ and $7^{-1} \equiv 5$. Check: $7\cdot 5 = 35 = 2\cdot 17 + 1$.

**Example, $p = 5$, $a = 3$.** Euclid gives $5 = 1\cdot 3 + 2$ and $3 = 1\cdot 2 + 1$, so

$$
1 = 3 - 2 = 3 - (5 - 3) = 2\cdot 3 - 5,
$$

hence $3^{-1} \equiv 2 \pmod 5$, and indeed $3\cdot 2 = 6 \equiv 1$.

Modulo 5 every nonzero residue has an inverse: $1^{-1}=1$, $2^{-1}=3$, $3^{-1}=2$, $4^{-1}=4$. Modulo a *composite* modulus this fails. In $\mathbb{Z}_6$, the units are $1$ and $5$ only, and

$$
2\cdot 3 = 6 \equiv 0 \pmod 6
$$

with $2 \neq 0$ and $3 \neq 0$. Elements like $2$ and $3$ are **zero divisors**. A zero divisor can never be a unit: if $ab = 0$ and $a$ has an inverse $a^{-1}$, multiplying by it gives $b = 0$.

## Orders, and the elements that generate everything

The **multiplicative order** of $a \neq 0$ modulo $p$, written $\operatorname{ord}_p(a)$, is the smallest positive $k$ with $a^{k} \equiv 1 \pmod p$. Fermat's little theorem guarantees such a $k$ exists and that it divides $p-1$. An element of order $p-1$ is called a **primitive root**: its powers run through every nonzero residue exactly once.

A standard theorem says $\mathbb{F}_p^{*}$ is cyclic of order $p-1$; we will use it, not prove it. Modulo 17:

- $2^{4} = 16 \equiv -1$, so $2^{8} \equiv 1$ and $\operatorname{ord}_{17}(2) = 8$;
- $3^{2} = 9$, $3^{4} = 81 \equiv 13$, $3^{8} = 13^{2} = 169 \equiv -1$, so $3^{16} \equiv 1$ and $\operatorname{ord}_{17}(3) = 16$.

So $3$ is a primitive root modulo 17, and $2$ is not. The number of primitive roots is $\varphi(p-1)$; for $p=17$ this is $\varphi(16)=8$, and the eight are $3, 5, 6, 7, 10, 11, 12, 14$.

## Fields of polynomials: the same construction one level up

Now replace the integers by polynomials over a field. Let $f(t)$ be an **irreducible** polynomial of degree 4 over $\mathbb{F}_q$. The quotient

$$
\mathbb{F}_{q^{4}} = \mathbb{F}_q[t]/(f(t))
$$

is a field with $q^{4}$ elements. Its elements are the quartics

$$
a_0 + a_1 t + a_2 t^{2} + a_3 t^{3}, \qquad a_i \in \mathbb{F}_q,
$$

added coefficientwise and multiplied as polynomials, then reduced using the rule $t^{4} \equiv -(\text{lower terms of } f)$. For the real ring the relevant quartics have the shape $t^{4} - r$, so the reduction rule is simply $t^{4} = r$ for a constant $r \in \mathbb{F}_q$; then $t^{128} = r^{32} = -1$, and $t$ behaves like a 256th root of unity.

Inverses work by the *same* Euclid argument, with "prime" replaced by "irreducible". If $a(t)$ is nonzero modulo $f$, then $(a,f)$ is a pair of coprime polynomials, so polynomial Euclid produces $u,v$ with $u(t)a(t) + v(t)f(t) = 1$. Reducing modulo $f$ leaves $u(t)a(t) \equiv 1$. That sentence — integers become polynomials, a prime becomes an irreducible polynomial, Euclid is unchanged — is what "the same construction one level up" means.

**Toy field.** Over $\mathbb{F}_5$, the polynomial $t^{2}+2$ is irreducible: $t^{2} = -2 = 3$, and $3$ is not a square modulo 5 (the squares are $0,1,4$). So $\mathbb{F}_{25} = \mathbb{F}_5[t]/(t^{2}+2)$ with $t^{2} = 3$. The inverse of $t$ is $2t$, since $t\cdot 2t = 2t^{2} = 6 \equiv 1$; the inverse of $2+t$ is $2-t$, since $(2+t)(2-t) = 4-t^{2} = 1$. Every nonzero element has one, exactly as in $\mathbb{F}_5$.

## Products of fields, and the zero divisors that come with them

A **product ring** $K_1 \times K_2$ has pairs $(x_1,x_2)$ as elements, with addition and multiplication done componentwise. If $K_1$ and $K_2$ are fields, this is a perfectly good ring — but not a field, since $(1,0)\cdot(0,1) = (0,0)$ has two nonzero factors. An element $(x_1,x_2)$ is a unit exactly when *both* components are nonzero; if one component is zero, there is no inverse.

The same thing happens inside a single polynomial quotient when the modulus factors. Over $\mathbb{F}_5$, $X^{2}+1 = (X-2)(X-3)$, so by the Chinese Remainder Theorem (stated and used in Lesson 08),

$$
\mathbb{F}_5[X]/(X^{2}+1) \;\cong\; \mathbb{F}_5 \times \mathbb{F}_5,
\qquad a(X) \mapsto (a(2),\, a(3)).
$$

Now look at $X-2$ and $X-3$. Their images are $(0,1)$ and $(4,0)$, whose product is $(0,0)$; equivalently $(X-2)(X-3) = X^{2}-5X+6 \equiv X^{2}+1 \equiv 0$. Two nonzero elements, product zero: zero divisors, produced by a factorisation of the modulus.

This is exactly the situation in the real ring. The modulus is chosen so that $X^{128}+1$ factors into 32 irreducible quartics, and therefore $R_q \cong \prod_{i=1}^{32} \mathbb{F}_{q^{4}}$. Each factor is a field, but the product is not. In slot language: $x \in R_q$ is a **unit** if and only if it is nonzero in all 32 slots; and if $x$ is zero in some slot but not all, then $x$ is a zero divisor — multiply it by the idempotent that is 1 in that slot and 0 elsewhere.

That is why the verifier checks that the challenges are units in every slot (`_is_unit` in `setmembership.py`), and why the extraction argument treats "the challenge difference vanishes in a slot" as a separate, small-probability event. Under the project's uniform-slot estimate that event costs about $32/q^{4} \approx 2^{-123}$; `docs/SOUNDNESS-PROOFS.md` §5 and §8 record it as an estimate, not a theorem.

## Worked example

**(a) Orders modulo 17.** $2^{4}\equiv -1$ so $\operatorname{ord}_{17}(2)=8$; $3^{8}\equiv -1$ so $\operatorname{ord}_{17}(3)=16$. Since $16 = 17-1$, $3$ is a primitive root and $2$ is not.

**(b) The field $\mathbb{F}_{25}$.** With $t^{2}=3$: $(1+t)(2-t) = 2 + t - t^{2} = t + 4$. Check the inverse of $1+t$: write $(1+t)(a+bt) = (a+3b) + (a+b)t = 1$. Then $a = -b$ and $2b = 1$, so $b = 3$, $a = 2$, and $(1+t)^{-1} = 2 + 3t$.

**(c) A zero-divisor pair over $\mathbb{F}_5$.** In $\mathbb{F}_5[X]/(X^{2}+1)$, the residues $X-2$ and $X-3$ are nonzero and their product is $0$; their slot images are $(0,1)$ and $(4,0)$. This is the small-scale picture of a challenge difference that vanishes in one slot of $R_q$.

**(d) The real field.** For the production $q$, $q-1 = 64\cdot 67{,}108{,}849$ with $67{,}108{,}849 = 3911\cdot 17159$. Since $64 \mid q-1$ but $128 \nmid q-1$, the field $\mathbb{F}_q$ contains primitive 64th roots of unity — there are $\varphi(64)=32$ of them — and no primitive 128th root. Each slot field $\mathbb{F}_{q^{4}}$ then has $q^{4} \approx 2^{128}$ elements: a 128-bit object, as Lesson 08 explains.

## Exercises

1. Use the extended Euclidean algorithm to invert $11$, $5$ and $4$ modulo 17, showing the back-substitution. Check each answer by multiplication.
2. Compute $\operatorname{ord}_{17}(4)$, $\operatorname{ord}_{17}(8)$ and $\operatorname{ord}_{17}(16)$. Which residues in $\{1,\dots,16\}$ are primitive roots?
3. In $\mathbb{Z}_6$, list the units and the zero divisors, then prove that $\mathbb{Z}_p$ has no zero divisors when $p$ is prime. (Use the inverse.)
4. In $\mathbb{F}_{25} = \mathbb{F}_5[t]/(t^{2}+2)$, compute $(1+t)(2-t)$ and find $(1+t)^{-1}$ by solving for coefficients.
5. Run

   ```
   python -c "print([a for a in range(1,17) if all(pow(a,k,17) != 1 for k in (1,2,4,8))])"
   ```

   and explain why the output is the list of primitive roots modulo 17. (Remember: the order must be a divisor of 16, so it is enough to rule out the proper divisors $1,2,4,8$.)
6. In $R_q \cong \prod_{i=1}^{32}\mathbb{F}_{q^{4}}$, describe a nonzero element that is not a unit, and explain why no such element exists in $\mathbb{F}_q$.
7. Using $q-1 = 64\cdot 67{,}108{,}849$, decide whether $\mathbb{F}_q$ contains an element of order 64, of order 128, and of order 256. Justify with "an element of order $d$ exists iff $d \mid q-1$".

## Answers

1. For $11$: $17 = 1\cdot 11 + 6$, $11 = 1\cdot 6 + 5$, $6 = 1\cdot 5 + 1$, so $1 = 6 - 5 = 2\cdot 6 - 11 = 2(17-11)-11 = 2\cdot 17 - 3\cdot 11$; hence $11^{-1} = -3 \equiv 14$. For $5$: $17 = 3\cdot 5 + 2$, $5 = 2\cdot 2 + 1$, so $1 = 5 - 2(17-3\cdot 5) = 7\cdot 5 - 2\cdot 17$; hence $5^{-1} = 7$. For $4$: $17 = 4\cdot 4 + 1$, so $1 = 17 - 4\cdot 4$; hence $4^{-1} \equiv -4 \equiv 13$. Checks: $11\cdot 14 = 154 = 9\cdot 17 + 1$, $5\cdot 7 = 35 \equiv 1$, $4\cdot 13 = 52 \equiv 1$.
2. $4^{2} = 16 \equiv -1$, so $\operatorname{ord}_{17}(4) = 4$. $8 = 2^{3}$, and $\operatorname{ord}_{17}(2)=8$ with $\gcd(8,3)=1$, so $\operatorname{ord}_{17}(8)=8$. $16 \equiv -1$, so $\operatorname{ord}_{17}(16)=2$. The elements of order 16 are $3,5,6,7,10,11,12,14$.
3. Units: $1$ and $5$ (coprime to 6). Zero divisors: $2,3,4$ — e.g. $2\cdot 3 = 0$. In $\mathbb{F}_p$, if $ab=0$ with $a\neq 0$, multiply by $a^{-1}$ to get $b = 0$.
4. $(1+t)(2-t) = 2 + t - t^{2} = t + 4$. For the inverse, $(1+t)(a+bt) = (a+3b) + (a+b)t$, so $a = -b$ and $2b = 1$, giving $b = 3$, $a = 2$; the inverse is $2 + 3t$.
5. The output is `[3, 5, 6, 7, 10, 11, 12, 14]`. The order divides 16 by Fermat, so order 16 means not of order $1,2,4$ or $8$; the comprehension tests exactly those proper divisors.
6. Take $x$ that is zero in slot 1 and $1$ in every other slot (a CRT idempotent). It is nonzero, but any product $xy$ is $0$ in slot 1, so $x$ has no inverse. In a field every nonzero element is a unit.
7. Order 64 exists because $64 \mid q-1$ (the factor $2^{6}$). Order 128 does not: $128 = 2^{7}$ does not divide $q-1$; order 256 fails for the same reason. This is why the ring splits into quartic, not linear, slots.

## Where this lives in the code

- `radix_core/candidate_b/lattice/params.py` — `PROTOTYPE_MODULUS = 4294966337` and the order-4 comment.
- `radix_core/candidate_b/lattice/ring.py` — `centered`, which maps a residue to its signed representative.
- `radix_core/candidate_b/lattice/subring.py` — `_primitive_64th_root`, `roots`, `crt_idempotent`.
- `radix_core/candidate_b/lattice/setmembership.py` — `_is_unit` (the modulus-aware unit test), `_draw_ternary`.
- `experiments/c17_ring_facts.py` — the script behind facts F1–F11 in `docs/C-17-STRUCTURAL.md` §1.
- Tests: `tests/test_candidate_b_unit_checks.py`, `tests/test_candidate_b_subring.py`.

## Checkpoint

1. Why does a prime modulus guarantee an inverse for every nonzero residue, but a composite modulus not?
2. What is a primitive root modulo 17, and why is 2 not one?
3. In what sense is $\mathbb{F}_{q^{4}}$ "the same construction one level up" from $\mathbb{F}_q$?
4. How can $R_q$ have zero divisors if every one of its 32 slots is a field?
5. Why does the extraction argument care whether a challenge difference is a unit, and what does "vanishes in a slot" mean?
