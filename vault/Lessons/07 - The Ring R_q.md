---
title: The Ring R_q
tags: [lesson, module-1]
---

# 07 - The Ring R_q

## What you will be able to do

By the end of this lesson you can:

1. Reduce any power of $X$ modulo $X^{128}+1$, using the single rule $X^{128} = -1$.
2. State the negacyclic multiplication formula and use it to multiply two short polynomials.
3. Compute a product by hand in the toy ring $\mathbb{F}_5[X]/(X^{8}+1)$ and explain every sign.
4. Explain why multiplication in $R_q$ is **not** schoolbook polynomial convolution, and what the wrapped minus sign does.
5. Encode a ring element as 128 four-byte residues (512 bytes) and decode it, including the canonical-range check.
6. Say why the shipped code multiplies through 32 quartic products rather than 16,384 coefficient products.

## Before you start

- [[01 - Numbers and Clocks]] — modular addition and multiplication, and reducing a large integer modulo $q$.
- [[02 - Polynomials and Factoring]] — adding, multiplying and dividing polynomials; roots; irreducible polynomials.
- [[06 - Finite Fields and Units]] — the previous lesson. A quotient of a polynomial ring is how both $R_q$ and each of its quartic slots are built; you should know that construction and the extended Euclidean algorithm.
- [[Modular Arithmetic and the Ring R_q]] — the vault's one-page reference for this material; worth skimming first or re-reading after.

## Why this matters

Almost every object in the system is an element of $R_q$: the public matrix $A$, the secret $s$, the public key $A\cdot s$, the commitment randomness, the challenges, the responses, the tag. Getting the multiplication rule right — including the sign on wrapped terms — is the difference between a scheme that interoperates with the paper and its Rust port and one that silently computes in a different ring. The number of coefficients also sets the proof size: one full-size element is 512 bytes, and the tagged proof is 23,808 bytes because it carries many of them. Ring multiplication is the operation whose difficulty, in the form of lattice problems, is the only reason any of this is believed secure.

## The idea in one paragraph

A polynomial in $R_q$ is a list of 128 numbers modulo $q$ — nothing more. What makes it a *ring* rather than just a list is a wrap rule: whenever multiplication would produce $X^{128}$ or a higher power of $X$, that power is replaced using $X^{128} = -1$. The result is that every product is again a list of 128 coefficients, and the wrap folds the top half of a 255-coefficient schoolbook product back onto the bottom half **with a minus sign**. That minus sign is the whole ring. It is why the multiplication is called *negacyclic*, and it is why the ring cannot be split into 128 obvious coordinates unless $q$ is chosen specially.

## The quotient that defines the ring

Start with polynomials in an indeterminate $X$ whose coefficients are residues modulo $q$, written $\mathbb{Z}_q[X]$. The ring is the quotient

$$
R_q = \mathbb{Z}_q[X]/(X^{128}+1).
$$

"Quotient" is a precise statement about equality: two polynomials are the same element of $R_q$ exactly when their difference is a multiple of $X^{128}+1$. Since the divisor has degree 128, every element has a unique representative of degree at most 127:

$$
a = a_0 + a_1 X + \cdots + a_{127}X^{127}, \qquad a_i \in \mathbb{Z}_q.
$$

That is the list of 128 numbers. The same construction with a smaller degree appears in [[06 - Finite Fields and Units]]: there, dividing by an *irreducible* polynomial gave a field; here the divisor $X^{128}+1$ is not irreducible over $\mathbb{Z}_q$, which is exactly why $R_q$ is a ring and not a field.

## The rule X^128 = −1

The divisor is zero in the quotient, so

$$
X^{128}+1 \equiv 0 \quad\Longrightarrow\quad X^{128} \equiv -1.
$$

Everything else follows. Multiplying by $X$ repeatedly:

$$
X^{129} = -X, \qquad X^{130} = -X^{2}, \qquad X^{255} = -X^{127}, \qquad X^{256} = (-1)^{2} = 1.
$$

In general, write an exponent as $e = 128a + b$ with $0 \le b < 128$. Then

$$
X^{e} = (-1)^{a}\,X^{b}.
$$

For example, $X^{200} = X^{128+72} = -X^{72}$, and $X^{383} = X^{256+127} = X^{127}$. Negative exponents are not needed: $X$ is invertible, because $X\cdot(-X^{127}) = -X^{128} = 1$, so $X^{-1} = -X^{127}$.

## Multiplication is negacyclic, not schoolbook convolution

Write $a = \sum a_i X^i$ and $b = \sum b_j X^j$. Ordinary ("schoolbook") polynomial multiplication produces a polynomial of degree up to 254:

$$
a\cdot b = \sum_{k=0}^{254} c_k X^{k}, \qquad c_k = \sum_{i+j=k} a_i b_j.
$$

In $R_q$, every term with $k \ge 128$ is reduced using $X^{k} = -X^{k-128}$. So the coefficient of $X^{k}$ in the product, for $0 \le k \le 127$, is

$$
(a\cdot b)_k = \sum_{i+j=k} a_i b_j \;-\; \sum_{i+j=k+128} a_i b_j \pmod q.
$$

The first sum is the ordinary convolution. The second is the top half folded back **with the minus sign**. This is the precise sense in which the multiplication is not schoolbook convolution: a schoolbook product in degree-128 space would either throw the top half away (wrong), or wrap it back with a plus sign (the *cyclic* ring $\mathbb{Z}_q[X]/(X^{128}-1)$). We need the minus, so the ring is *negacyclic*.

The simplest witness is a single monomial: in $R_q$, $X^{127}\cdot X = X^{128} = -1$. A top-degree monomial times $X$ is the constant $-1$, not $X^{128}$ and not $+1$. One example is enough to see that getting the sign wrong changes every product in the system.

The sign has a second consequence. Because $X^{128}+1$ has no repeated factors and is irreducible over the integers, the ring is a natural object; over $\mathbb{Z}_q$ it factors into pieces that are either fields or products of fields, depending on $q$ — the subject of [[08 - Splitting the Ring into 32 Slots]]. As for cost: naive multiplication is $128^{2} = 16{,}384$ coefficient products, while the shipped path computes 32 quartic products — about $32\cdot 16 = 512$ coefficient products plus transforms and recombination — which is why the Rust prover can afford a tens-of-kilobyte proof with hundreds of ring multiplications.

## What an element looks like in bytes

The coefficients are residues in $[0,q)$, and $q < 2^{32}$, so each fits in four bytes. An element is stored as 128 little-endian 4-byte integers, $4\cdot128 = 512$ bytes. `ring.encode` produces exactly that and `ring.decode` inverts it; the decoder refuses any four-byte value at least $q$ as non-canonical, so an attacker cannot smuggle in a second representative. Signed interpretation is separate: `ring.centered` maps a residue to the representative in $(-q/2, q/2]$, so $q-1$ is read as $-1$ — the convention behind the norm bounds of [[10 - Norms and Gaussian Secrets]].

## A toy ring to compute in

Take the same construction with degree 8 and $q = 5$:

$$
R = \mathbb{F}_5[X]/(X^{8}+1), \qquad X^{8} = -1.
$$

An element is eight residues; addition is coefficientwise; multiplication is the formula above with 8 in place of 128. There is again a fold, but it only appears when the schoolbook product reaches degree 8 or more.

## The real ring

The production ring is

$$
R_q = \mathbb{Z}_q[X]/(X^{128}+1), \qquad q = 4{,}294{,}966{,}337, \quad d = 128.
$$

Its elements have 128 coefficients, its addition is coefficientwise modulo $q$, its zero is the all-zero list and its one is the constant polynomial $1$. Multiplication is the negacyclic formula. Two consequences worth remembering:

- $X^{64}$ is a square root of $-1$, because $(X^{64})^{2} = X^{128} = -1$. The ring contains algebraic structure that a plain 128-vector does not show.
- $X$ is a unit, with $X^{-1} = -X^{127}$.

`ring.mul` chooses one of three implementations: the full NTT when a 256th root of unity exists, the 32-slot quartic CRT when $64 \mid q-1$, and the naive $O(d^{2})$ reference otherwise. At the production modulus the middle path runs; `ring.mul_naive` is kept as the auditable reference, and the test suite asserts the two agree coefficient for coefficient.

## Worked example

**(a) A hand product in the toy ring.** In $\mathbb{F}_5[X]/(X^{8}+1)$, let

$$
a = 1 + 2X + 3X^{6}, \qquad b = 2 + X^{4} + X^{7}.
$$

Multiply schoolbook first, all coefficients mod 5:

| term | product | degree |
|---|---|---|
| $1\cdot 2$ | $2$ | 0 |
| $1\cdot X^{4}$ | $X^{4}$ | 4 |
| $1\cdot X^{7}$ | $X^{7}$ | 7 |
| $2X\cdot 2$ | $4X$ | 1 |
| $2X\cdot X^{4}$ | $2X^{5}$ | 5 |
| $2X\cdot X^{7}$ | $2X^{8}$ | 8 |
| $3X^{6}\cdot 2$ | $6X^{6}\equiv X^{6}$ | 6 |
| $3X^{6}\cdot X^{4}$ | $3X^{10}$ | 10 |
| $3X^{6}\cdot X^{7}$ | $3X^{13}$ | 13 |

Now reduce the three terms at degree 8 or above using $X^{8} = -1$:

- $2X^{8} = 2\cdot(-1) = -2 \equiv 3$ at degree 0;
- $3X^{10} = 3X^{2}X^{8} = -3X^{2} \equiv 2X^{2}$;
- $3X^{13} = 3X^{5}X^{8} = -3X^{5} \equiv 2X^{5}$.

Collect coefficients:

$$
a\cdot b = (2+3) + 4X + 2X^{2} + 0X^{3} + X^{4} + (2+2)X^{5} + X^{6} + X^{7}
= 0 + 4X + 2X^{2} + X^{4} + 4X^{5} + X^{6} + X^{7}.
$$

So the answer is $4X + 2X^{2} + X^{4} + 4X^{5} + X^{6} + X^{7}$. The constant term vanished because $2+3\equiv 0$; the carry from $2X^{8}$ is what cancelled it. Every sign in that cancellation comes from the one rule $X^{8}=-1$.

**(b) The same product, checked by command.** The exercise below runs the reference implementation. It prints `(0, 4, 2, 0, 1, 4, 1, 1)`, matching the coefficient list.

**(c) The real ring in one line.** In $R_q$, $X^{127}\cdot X = -1$, so a top-degree monomial times $X$ is the constant residue $q-1 = 4{,}294{,}966{,}336$, encoded little-endian as the bytes `40 fc ff ff`.

## Exercises

1. Reduce $X^{130}$, $X^{255}$, $X^{256}$ and $X^{300}$ in $R_q$ to the form $\pm X^{b}$ with $0\le b<128$.
2. In the toy ring $\mathbb{F}_5[X]/(X^{8}+1)$ compute $(1+X)(1+X^{7})$ and $(2+X^{3})(1+X^{5})$ by hand.
3. Explain in one paragraph why $X^{127}\cdot X = -1$ and what a schoolbook convolution would have produced instead. What would the *cyclic* ring $\mathbb{Z}_q[X]/(X^{128}-1)$ give?
4. Encode the coefficients $2$, $3$, $q-1$ and $0$ as four-byte little-endian values. Which byte sequence encodes $q-1$, and why must a coefficient at least $q$ be rejected by the decoder?
5. Run the reference implementation on the toy product:

   ```
   python -c "from radix_core.candidate_b.lattice import ring; from radix_core.candidate_b.lattice.params import SmileParameters; p=SmileParameters(modulus=5, ring_degree=8, subring_dimension=4); print(ring.mul_naive((1,2,0,0,0,0,3,0),(2,0,0,0,1,0,0,1),p))"
   ```

   Check the output against your table in the Worked example, and explain what the two tuples passed to `mul_naive` encode as polynomials.
6. Compute $(X^{64})^{2}$ in $R_q$ and $(X^{4})^{2}$ in the toy ring. Why are both results the constant $-1$?
7. A colleague implements the ring with $X^{128}=1$ instead of $X^{128}=-1$ and everything still runs. Give a concrete product from the real ring that comes out different, and say why a test suite that only checks round-trips would not catch it.

## Answers

1. $X^{130} = -X^{2}$; $X^{255} = -X^{127}$; $X^{256} = (-1)^{2}X^{0} = 1$; $X^{300} = X^{256+44} = X^{44}$.
2. $(1+X)(1+X^{7}) = 1 + X^{7} + X + X^{8} = 1 + X + X^{7} - 1 = X + X^{7}$. $(2+X^{3})(1+X^{5}) = 2 + 2X^{5} + X^{3} + X^{8} = 2 + X^{3} + 2X^{5} - 1 = 1 + X^{3} + 2X^{5}$.
3. Schoolbook multiplication gives $X^{127}\cdot X = X^{128}$, a degree-128 monomial with coefficient 1. The ring relation $X^{128}=-1$ turns it into the constant $-1$. The cyclic ring $X^{128}=1$ would turn it into $+1$. The two rings are different, and a verifier that assumed the wrong one would disagree with every honest prover on products involving the wrap.
4. $2$ encodes as `02 00 00 00`, $3$ as `03 00 00 00`, and $q-1$ as `40 fc ff ff` (little-endian). A value at least $q$ is rejected because the byte string would have more than one valid decoding: the same residue class would have several encodings, breaking canonicality.
5. The output is `(0, 4, 2, 0, 1, 4, 1, 1)`, i.e. $4X + 2X^{2} + X^{4} + 4X^{5} + X^{6} + X^{7}$. The tuple `(1,2,0,0,0,0,3,0)` is $1+2X+3X^{6}$; the tuple `(2,0,0,0,1,0,0,1)` is $2+X^{4}+X^{7}$.
6. $(X^{64})^{2} = X^{128} = -1$ in $R_q$; $(X^{4})^{2} = X^{8} = -1$ in the toy ring. In both rings the relation is the same degree-halving fact: the element sits exactly half way around the wrap, so squaring it lands on the relation's left-hand side.
7. For example $(X^{127})^{2} = X^{254} = X^{128+126} = -X^{126}$ in $R_q$, whereas the cyclic rule gives $+X^{126}$. A round-trip test only checks `decode(encode(a)) = a`, which is true for both rules because it never multiplies. A test has to compare a product against the paper or against the independent naive implementation.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring.py` — `mul_naive` (the auditable $O(d^{2})$ negacyclic reference), `mul` (the dispatcher: NTT, quartic CRT, or naive), `add`, `sub`, `scalar`, `encode`, `decode`, `centered`, `dot`, `mat_vec`.
- `radix_core/candidate_b/lattice/subring.py` — `multiply`, `slot_multiply`, `quartic_multiply`, `glue_crt`: the 32-slot implementation of the same product.
- `radix_core/candidate_b/lattice/ntt.py` — the full transform, used only when a 256th root of unity exists (not at the production modulus).
- `radix_core/candidate_b/lattice/params.py` — `PROTOTYPE_MODULUS`, `RING_DEGREE`, and the provenance comments.
- `radix_core/candidate_b/lattice/setmembership.py` — `Proof.encode`, which writes most ring elements at 512 bytes and the bounded responses at two bytes per coefficient.
- Tests: `tests/test_candidate_b_ntt.py` (the multiplication paths agree), `tests/test_candidate_b_subring.py` (slot decomposition round-trips and products agree), `tests/test_candidate_b_lattice.py`.

## Checkpoint

1. Why does $X^{128} = -1$ imply $X^{255} = -X^{127}$ and $X^{256}=1$?
2. In one sentence: what does "negacyclic" mean, and where does the minus sign come from?
3. Why is a member of $R_q$ exactly 128 residues, and why does each take four bytes?
4. What would break if multiplication wrapped with a plus sign instead of a minus?
5. Why does the code keep a slow naive multiplication at all?
