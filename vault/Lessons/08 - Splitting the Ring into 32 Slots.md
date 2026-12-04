---
title: Splitting the Ring into 32 Slots
tags: [lesson, module-1]
---

# 08 - Splitting the Ring into 32 Slots

## What you will be able to do

By the end of this lesson you can:

1. Define $\operatorname{ord}_{256}(q)$ and compute it for $q = 4{,}294{,}966{,}337$ by hand.
2. Explain why order 4 means 32 irreducible quartics, and why each slot is a field $\mathbb{F}_{q^{4}}$.
3. State the CRT for polynomials and write down the CRT idempotents $e_i$ of $R_q$.
4. Switch between 128 coefficients and 32 quartic slots, and say what each description is good for.
5. Explain why a ring equation can be checked slot by slot, but a *coefficient-domain* check (the $h$-prefix, constancy, a norm) cannot.
6. Explain why $v(v-1)=0$ in $R_q$ forces a 32-entry binary vector rather than a 128-entry one.

## Before you start

- [[06 - Finite Fields and Units]] — fields, zero divisors, and $\mathbb{F}_{q^{4}}$ as a degree-4 extension.
- [[07 - The Ring R_q]] — $R_q = \mathbb{Z}_q[X]/(X^{128}+1)$ and negacyclic multiplication.
- [[02 - Polynomials and Factoring]] — factorisation and irreducibility.

## Why this matters

This is the lesson where the ring stops being an opaque 128-vector and becomes 32 independent field computations. That structure is used everywhere: the per-slot unit checks, the binaryness constraint that makes the set-membership index meaningful, the class-row zero check, and the engineering trick that makes ring multiplication fast. It is also where the modulus choice is justified: with `ord_256(q) = 4` every slot is a field, so a nonzero challenge residue is automatically invertible — the difference between roughly 123 bits of soundness and roughly 24. The vault reference is [[The NTT and the Quartic Decomposition]]; the computed facts are in `docs/C-17-STRUCTURAL.md` §1.

## The idea in one paragraph

The ring $R_q$ is built by dividing by $X^{128}+1$. Over the right modulus that polynomial breaks into 32 smaller pieces, each of degree 4 and each unable to break further. When a polynomial divides into coprime pieces, the ring built from it breaks into a product of rings built from the pieces — that is the Chinese Remainder Theorem. So $R_q$ becomes 32 quartic rings side by side, and because each piece is irreducible, each of those 32 rings is a *field*. An element of $R_q$ is then 32 field elements, one per slot: 32 chunks of 128 bits, not 128 unrelated residues.

## What ord_256(q) means

The multiplicative order of $q$ modulo 256 is the smallest positive $k$ with $q^{k} \equiv 1 \pmod{256}$. For the production modulus, $q \bmod 256 = 65$, and the powers are

$$
65^{2} \equiv 129, \qquad 65^{3} \equiv 193, \qquad 65^{4} \equiv 1 \pmod{256}.
$$

So $\operatorname{ord}_{256}(q) = 4$ (fact F3 in `docs/C-17-STRUCTURAL.md` gives $\operatorname{ord}_{64}=1$, $\operatorname{ord}_{128}=2$, $\operatorname{ord}_{256}=4$). The superseded prototype modulus $4{,}294{,}962{,}689$ is $1 \pmod{256}$ and has order 1: it splits into 128 linear factors, the regime that capped soundness at about 24 bits.

## From order 4 to 32 quartic factors

Let $\zeta$ be a primitive 256th root of unity. The roots of $X^{128}+1$ are the 128 odd powers $\zeta^{1},\zeta^{3},\ldots,\zeta^{255}$. The Frobenius map $\alpha \mapsto \alpha^{q}$ permutes them, and a root returns to itself after $k$ applications exactly when $q^{k}\equiv 1 \pmod{256}$. So every Frobenius orbit has size $\operatorname{ord}_{256}(q) = 4$.

The 128 roots therefore fall into $128/4 = 32$ orbits of four conjugates. Each orbit is the root set of one irreducible quartic over $\mathbb{F}_q$:

$$
X^{128}+1 = \prod_{i=0}^{31}\left(X^{4} - r_i\right).
$$

The constants $r_i$ are the 32 roots of $Y^{32} = -1$; explicitly $r_i = \eta^{2i+1}$, where $\eta = 3{,}463{,}736{,}836$ is a primitive 64th root of unity modulo $q$ (fact F5). Each $X^{4}-r_i$ is irreducible: a root $t_i$ satisfies $t_i^{4}=r_i$, so $t_i$ has order 256, and the smallest field containing it has degree $\operatorname{ord}_{256}(q)=4$ over $\mathbb{F}_q$.

So there are **32** factors, not 128. A 256th root of unity exists in the base field only in the order-1 regime, and there each factor would be linear.

## The Chinese Remainder Theorem, stated

**Theorem (CRT for polynomials).** Let $f = f_1 f_2 \cdots f_m$ where the $f_i$ are pairwise coprime (no common factor). Then

$$
\mathbb{Z}_q[X]/(f) \;\cong\; \prod_{i=1}^{m} \mathbb{Z}_q[X]/(f_i),
\qquad a \mapsto \bigl(a \bmod f_1,\ \ldots,\ a \bmod f_m\bigr),
$$

and the map is an isomorphism of rings: it preserves addition and multiplication. Its inverse is

$$
(a_1,\ldots,a_m) \;\mapsto\; \sum_{i=1}^{m} a_i\, e_i,
$$

where the **idempotents** $e_i$ satisfy $e_i \equiv 1 \pmod{f_i}$ and $e_i \equiv 0 \pmod{f_j}$ for $j\neq i$.

Apply it to $f = X^{128}+1$ with $f_i = X^{4}-r_i$. The factors are pairwise coprime because they are distinct irreducibles, so $R_q \cong \prod_{i=1}^{32} \mathbb{F}_{q^{4}}$. Each factor is a field. The isomorphism is not an approximation or a trick of notation: it is exact, and the project tests it (`tests/test_candidate_b_subring.py`).

## The 32 slots and the idempotents

A **slot** is one factor. The slot-$i$ image of $a$ is its quartic residue $a \bmod (X^{4}-r_i)$, a quartic $a_{i,0} + a_{i,1}X + a_{i,2}X^{2} + a_{i,3}X^{3}$ — an element of $\mathbb{F}_{q^{4}}$. Equivalently, a root $t_i$ of $X^{4}-r_i$ is a primitive 256th root of unity, and $a \mapsto a(t_i)$ identifies the slot with $\mathbb{F}_q[t_i] = \mathbb{F}_{q^{4}}$. This is often described as "evaluating the polynomial at the 32 slot roots"; strictly, the constants $r_i$ index the factors and each slot root $t_i$ lives one level up, in the quartic field. "Evaluate at the slot root" and "reduce modulo the quartic factor" are the same projection seen from two angles.

The minimal idempotents are built in closed form. The coefficient of $X^{4t}$ in $e_i$ is

$$
r_i^{-t}/32, \qquad t = 0,1,\ldots,31,
$$

and all other coefficients of $e_i$ are zero (`subring.crt_idempotent`). They satisfy

$$
e_i^{2} = e_i, \qquad e_i e_j = 0 \ (i\neq j), \qquad \sum_{i=0}^{31} e_i = 1.
$$

The idempotent $e_0$ lets the soundness proof write "the slot-0 component is zero": $e_0 \cdot x = 0$ exactly when $x$ vanishes in slot 0 (`docs/SOUNDNESS-PROOFS.md` §6; `setmembership._e1` builds it). Any sum of distinct $e_i$ is also idempotent, so $R_q$ has $2^{32}$ idempotents in total — one choice of "0 or 1" per slot. In a field there are only two.

## 32 slots versus 128 coefficients

| | Coefficients | Slots |
|---|---|---|
| Count | 128 | 32 |
| Each holds | one residue in $\mathbb{F}_q$ | one element of $\mathbb{F}_{q^{4}}$ (4 coefficients) |
| Total size | 128 · 32 bits = 4096 bits | 32 · 128 bits = 4096 bits |
| Addition | componentwise | componentwise |
| Multiplication | negacyclic, mixes all 128 coefficients | componentwise across slots; inside one slot, quartic multiplication |
| Zero/one | all 128 zero / first coefficient 1 | all 32 zero / all 32 one |

The two descriptions carry the same information; one is not a compression of the other. **Addition is componentwise in both.** **Multiplication is componentwise in the slot description** — 32 independent multiplications in $\mathbb{F}_{q^{4}}$ — while in the coefficient description it is the negacyclic formula from Lesson 07, which mixes everything.

This is why per-slot reasoning is valid for equations: the CRT map is a ring isomorphism, so it preserves $+$, $\times$ and $=$. An equation built only from ring operations, say $v\cdot(v-1) = 0$, holds in $R_q$ if and only if it holds in each of the 32 slots. In a field $x(x-1)=0$ forces $x\in\{0,1\}$, so $v$ is $0$ or $1$ *in each slot*: a 32-entry binary vector, with $2^{32}$ possibilities. In the split 128-linear regime the same equation would force 128 coefficients to be 0 or 1 — $2^{128}$ idempotents — and "exactly one 1" would have no slot meaning. That is the second reason the modulus matters, beyond invertibility.

## What per-slot reasoning is not for

The CRT preserves ring operations. It does **not** preserve statements about the coefficient list, because the change of basis between coefficients and slots is a 32-point Vandermonde matrix that is invertible but not an isometry (fact F8: the CRT map is $I_4 \otimes V$ with $V[i,t]=r_i^{t}$). Three coefficient-domain checks that must not be reasoned slot by slot:

1. **The $h$-prefix.** The verifier checks that the first $128/32 = 4$ coefficients of $h$ are zero (`setmembership.py`, the `prefix` check near the end of `verify`). The function `subring.g` gives the bridge: the sum of the 32 slot residues is $32\cdot(h_0,h_1,h_2,h_3)$. So a zero prefix says the **sum of the 32 slot residues is zero** — one global condition, not 32 separate conditions. It does not say each slot is zero.
2. **Constancy.** A class component must be a constant polynomial: coefficients above degree 0 are zero. A polynomial whose slot residues all happen to be constants need not be a constant polynomial, and the ledger's filter is deliberately exact about the difference (`docs/SOUNDNESS-PROOFS.md` §4).
3. **Norms.** $\lVert\cdot\rVert_2$ and $\lVert\cdot\rVert_\infty$ are computed over the 128 coefficients. The CRT is not an isometry of that norm, so short per-slot solutions do not lift to a short coefficient vector. `docs/C-17-STRUCTURAL.md` §4 quantifies it: solving all 32 slots optimally and lifting gives vectors around $2^{35.5}$, about $2^{18}$ above the $2^{17.56}$ target — the slot decomposition does *not* break the lattice problem. Lesson 10 develops the norm side.

## Worked example

**(a) Order 4, by hand.** $q \bmod 256 = 65$; $65^{2} = 4225 = 16\cdot 256 + 129$; $65^{3} \equiv 129\cdot 65 = 8385 = 32\cdot 256 + 193$; $65^{4} \equiv 193\cdot 65 = 12545 = 49\cdot 256 + 1$. So the order is 4.

**(b) The same construction one level down: degree 8 over $\mathbb{F}_5$.** Here $5^{2}\equiv 9$ and $5^{4}\equiv 1 \pmod{16}$, so $\operatorname{ord}_{16}(5)=4$ and $X^{8}+1$ should split into $8/4 = 2$ irreducible quartics. It does: over $\mathbb{F}_5$,

$$
X^{8}+1 = (X^{4}-2)(X^{4}-3),
$$

because $Y^{2}+1 = (Y-2)(Y-3)$ and $Y = X^{4}$. Both quartics are irreducible: $2$ and $3$ are not fourth powers modulo 5 (the fourth powers are $0$ and $1$), and a quadratic factorisation would require $2$ or $-2$ to be a square, which fails since the squares modulo 5 are $0,1,4$. So $R = \mathbb{F}_5[X]/(X^{8}+1) \cong \mathbb{F}_{5^{4}} \times \mathbb{F}_{5^{4}}$: two slots, each with $5^{4}=625$ elements, and the ring with $625^{2}=390{,}625=5^{8}$ elements.

**(c) The idempotents.** For $r_0 = 2$ and $r_1 = 3$, the CRT inverse gives

$$
e_0 = \frac{X^{4}-3}{2-3} = 3 - X^{4}, \qquad e_1 = \frac{X^{4}-2}{3-2} = X^{4}-2.
$$

Check: $e_0+e_1 = 1$; $e_0 e_1 = (3-X^{4})(X^{4}-2) = 5X^{4} - 6 - X^{8} \equiv 0 - 1 - (-1) = 0$ (using $5X^{4}\equiv0$, $-6\equiv-1$, $X^{8}=-1$); and $e_0^{2} = 9 - 6X^{4} + X^{8} \equiv 4 - X^{4} - 1 = 3 - X^{4} = e_0$. So $e_0$ is a nonzero zero divisor: it is $1$ in slot 0 and $0$ in slot 1.

**(d) A unit, checked slotwise.** The element $1+X$ is nonzero modulo both quartics, so it is a unit. Its inverse can be found slotwise (slot 0: $4+X+4X^{2}+X^{3}$; slot 1: $2+3X+2X^{2}+3X^{3}$) and recombined to $(1+X)^{-1} = 3 + 2X + 3X^{2} + 2X^{3} + 3X^{4} + 2X^{5} + 3X^{6} + 2X^{7}$. Multiplying by $1+X$ telescopes to $1 - X^{8} = 2$, and $2^{-1}=3$ modulo 5 — exactly the factor built into the inverse.

**(e) The real ring.** An element of $\mathbb{F}_{q^{4}}$ has $q^{4} \approx 2^{128}$ possibilities, so a slot is a 128-bit object; 32 of them give $2^{4096}$ ring elements, matching $q^{128}$. The idempotent formula is `subring.crt_idempotent`; the roots are `subring.roots`; the slot map is `subring.slots`.

## Exercises

1. Compute $\operatorname{ord}_{256}(q)$ from $q \bmod 256 = 65$, showing the three squarings. Why is the answer not 2?
2. Factor $X^{8}+1$ over $\mathbb{F}_5$ into quartics and explain why neither quartic has a root in $\mathbb{F}_5$.
3. Using $r_0=2$, $r_1=3$, verify that $e_0 = 3-X^{4}$ and $e_1=X^{4}-2$ are idempotent, orthogonal, and sum to 1.
4. In the toy ring, is the element $e_0 = 3-X^{4}$ a unit? Explain using the "nonzero in every slot" criterion, and identify a second zero divisor.
5. Run

   ```
   python -c "print(4294966337 % 256, [pow(65,k,256) for k in (1,2,3,4)])"
   ```

   and then `python -m pytest -q tests/test_candidate_b_subring.py`. What does the test suite check that the one-liner cannot?
6. The verifier requires the first four coefficients of $h$ to vanish. Using $g(y) = \sum_i \text{slot}_i(y) = 32\cdot(y_0,y_1,y_2,y_3)$, explain what this condition says about the slots, and why it is not "each slot is zero".
7. Explain why $v(v-1)=0$ gives a 32-entry binary vector in the field regime but a 128-entry binary vector in the split regime. Which count is needed for a one-hot index over $32^{2}=1024$ keys?

## Answers

1. $65^{2}\equiv 129$, $65^{3}\equiv 193$, $65^{4}\equiv 1$, so the order divides 4; it is not 2 because $65^{2}\equiv 129$, and not 1 because $65\not\equiv 1$. Hence 4.
2. $Y^{2}+1=(Y-2)(Y-3)$ over $\mathbb{F}_5$, so with $Y=X^{4}$, $X^{8}+1=(X^{4}-2)(X^{4}-3)$. Neither quartic has a root, since a root would need $x^{4}=2$ or $3$, but $x^{4}\in\{0,1\}$ for $x\in\mathbb{F}_5$. A factorisation into two quadratics would force a square root of $2$ or $-2$, and $2,3$ are both nonsquares modulo 5.
3. $e_0+e_1 = 1$ directly. $e_0^{2} \equiv 4-X^{4}-1 = e_0$ and $e_1^{2}=e_1$. $e_0e_1 = 5X^{4}-6-X^{8}\equiv 0-1+1=0$; both factors are nonzero, so each is a zero divisor.
4. Not a unit: it equals $1$ in slot 0 and $0$ in slot 1, and an element that is zero in a slot cannot be inverted. A second zero divisor is $e_1 = X^{4}-2$; in general any nonzero element with a zero slot.
5. The one-liner prints `65 [65, 129, 193, 1]`, confirming the order arithmetic. The test suite checks the structural claims: the slot map is a ring homomorphism, `glue` inverts `slots`, quartic products and CRT recombination reproduce the reference multiplication, and the idempotents are idempotent.
6. If $h_0=h_1=h_2=h_3=0$, then since $g(h)$ is the sum of the 32 slot residues, the **sum** of the slot residues is zero. It says nothing about an individual slot: slot 0 could be $1$ and slot 1 could be $-1$.
7. In the field regime, $v(v-1)=0$ forces each of the 32 slot values to be 0 or 1, so $v$ has 32 binary entries. In the split regime there are 128 linear slots, so 128 entries. A one-hot vector over $1024 = 32^{2}$ keys needs one 1 among 32 entries per level; the 32-entry meaning is the one that exists here (Lessons 19 and 24 use it).

## Where this lives in the code

- `radix_core/candidate_b/lattice/subring.py` — `roots` (the 32 constants $r_i$), `slots`, `glue`, `glue_crt`, `crt_idempotent`, `quartic_multiply`, `slot_multiply`, `g`, `from_constants`.
- `radix_core/candidate_b/lattice/ring.py` — `mul` dispatches to `subring.multiply` when no 256th root of unity exists.
- `radix_core/candidate_b/lattice/setmembership.py` — `SLOTS = 32`, `_lift`, `_e1`, `_is_unit`, and the $h$-prefix check (`prefix = ring_degree // SLOTS`).
- `docs/C-17-STRUCTURAL.md` §1 and §4 — facts F4–F8, the CRT map as $I_4\otimes V$, and the failure of the slot decomposition as a metric. Script: `experiments/c17_ring_facts.py`.
- Tests: `tests/test_candidate_b_subring.py`, `tests/test_candidate_b_unit_checks.py`.

## Checkpoint

1. What does $\operatorname{ord}_{256}(q)=4$ mean, and why does it give 32 factors rather than 128?
2. State the CRT for polynomials and say exactly what the idempotents $e_i$ do.
3. Why is each slot a field, and what is its size?
4. In what sense is multiplication componentwise in the slot description, and why does that justify per-slot reasoning?
5. Name one check in the system that is *not* valid per slot, and say why.
