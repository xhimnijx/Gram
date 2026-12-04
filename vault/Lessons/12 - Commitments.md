---
title: Commitments
tags: [lesson, module-2]
---

# 12 - Commitments

## What you will be able to do

- State what **binding**, **hiding** and an **opening** are, and say which one fails in a given attack.
- Use a hash commitment as the simple mental model, and compute one.
- Describe the **BDLOP commitment** this project uses: a matrix $B$, one short random vector $r$, and one ring element per
  committed message.
- Explain why a single **quadratic relation** on committed values lets a verifier check "this committed vector is
  one-hot" without opening anything.
- Say exactly which assumption carries binding (M-SIS, A1) and where the argument first needs SMILE's extraction
  assumption (A3), which is external and not mechanised.

## Before you start

- [[03 - Vectors, Matrices and Norms]] — matrix times vector over a ring, and the $\ell_2$/$\ell_\infty$ norms.
- [[07 - The Ring R_q]] and [[09 - Modules, Matrices and Lattice Problems]] — matrices of polynomials and SIS.
- Lesson 11 — the hash commitment is a hash, and canonical encoding matters.
- [[Commitments and Zero Knowledge]] — the vault reference note; this lesson expands it.

## Why this matters

Gram is a research prototype: no audit certification, no value, not deployed. Its spend proof is a lattice ring
signature: the spender proves "one of these 1,024 keys is mine" without saying which. The proof cannot just *reveal* the
index vector, because that would reveal the spender. It cannot just *hash* it either, because the verifier must check
algebraic facts about it — that it is one-hot, that it selects a real key, and (in the value-binding layer) that a class
component is zero. The tool that makes both possible is a **commitment**: the prover locks values in, publishes the
locked boxes, and proves statements about what is inside without opening them.

The money story is simple: if commitments are not binding, a spender can open the same box as "I put in 1 atom" and
later as "I put in a million", which is a mint. The proof story is subtler: the set-membership relation is a **quadratic**
equation between committed values, and SMILE is powerful precisely because one such equation can force a whole vector to
be a one-hot index. This lesson explains that mechanism conceptually; the line-by-line prover is Lesson 18.

## The idea in one paragraph

A commitment is a sealed envelope: lock a value in, publish the envelope, open it later. It must be **binding** (you
cannot change what is inside) and **hiding** (nobody learns it early). The simplest version is a hash of a secret salt
and the value. The lattice version does something more useful: it commits to *many* ring elements at once using one
short random vector, and it is **additively homomorphic**, so boxes can be added. Then a single polynomial equation in
the challenge lets the verifier check that the hidden vector has the shape it should — binary, summing to one, selecting
the right key — while the mask hides the values themselves.

## Binding, hiding, opening

A commitment scheme has three algorithms:

- **commit**$(m; r) \to C$: lock message $m$ with randomness $r$ and publish $C$;
- **open**: reveal $(m, r)$, which anybody can check against $C$;
- **verify**: recompute the commitment from the opening and compare.

Two properties define correctness:

| Property | What it says | What breaks without it |
|---|---|---|
| **Binding** | there is no efficient way to open $C$ to two different messages | equivocation: the spender changes a value after it is committed, e.g. mints |
| **Hiding** | $C$ alone reveals nothing about $m$ | privacy loss; in a ring signature, the index leaks |

The two are independent, and both are assumptions about hardness, not theorems about the code. A scheme can be perfectly
binding and not hiding (commit by publishing $m$), or hiding and not binding (commit to $H(m)$ with no salt, when $m$ is
guessable from a small set).

## The hash commitment: the simple model

Take a hash $H$ and a uniformly random **salt** $r$ of, say, 16 bytes:

$$C = H(r \,\|\, m).$$

- **Hiding** comes from the salt: without $r$, an attacker who guesses $m$ cannot check the guess.
- **Binding** comes from collision resistance: finding $(r,m) \neq (r',m')$ with the same hash is a collision.

For example, with salt `00112233445566778899aabbccddeeff` and $m = 42$ encoded as 8 little-endian bytes,

```
C = 10f0237ac94c4fb0bbca9757d2513fdbdd3f9e0c0cb2d498c13a5e27bc430819
```

while $m = 43$ gives `b2841c2d5dc0d95fbdea299853db70cbff18fd257a279729e265b45d46d5a0d5` and a one-byte change to the
salt changes $C$ completely. This commitment is small and simple, but it is useless for SMILE: the verifier cannot
check any *relation* between two hash outputs, and it cannot add them. The proof needs a commitment that is
**algebraically friendly** — linear in the message.

## The BDLOP commitment

The scheme used here is the BDLOP commitment (Baum, Damgård, Lyubashevsky, Oechsner, Peikert), the base layer of SMILE.
Publish a matrix $B$ of ring elements and a row vector $b$; for a message $m \in R_q$ and a short random opening
$r \in R_q^{\ell}$:

$$t = B\,r, \qquad u = \langle b, r\rangle + m.$$

The commitment is the pair $(t,u)$. To open, reveal $(m, r)$; anyone recomputes both halves. The real paper's dimensions
are $B$ of shape $k \times \ell = 4 \times 13$ over $R_q$; the set-membership proof commits to more messages at once
under one wider $B$ (see below).

Two properties are inherited from the two lattice problems in Lesson 09:

- **Hiding** is Module-LWE (assumption A2): $B r$ and $\langle b, r\rangle$ look uniform to someone who does not know
  $r$, because $r$ is short and secret.
- **Binding** is Module-SIS (assumption A1): two openings of the same commitment would give a short vector in the kernel
  of the matrix — a short solution to SIS, which is believed hard at these parameters.

Neither sentence is a proof of the scheme; they are the two hardness assumptions the scheme reduces to, and the project
records them as **A1** and **A2** in `docs/SOUNDNESS-PROOFS.md` §2. The binding estimate is the "B0" relation in Lesson
15: dimension 3,968, determinant $q^{1280}$, target $2^{27.81}$, priced at **2^153.9** classical under generic attacks
only, with a ±15-bit band.

### One randomness, many messages

The proof cannot afford one commitment per value. SMILE commits to a whole vector under **one** opening $r$: one row of
$B$ per committed message, so

$$t_i = \langle B_i, r\rangle + m_i.$$

The proof's commitment vector has κ + rows + $2m$ + 1 components, where κ = 10 is the hidden commitment block, `rows` is
the height of the proved matrix and $m = 2$ is the recursion depth. The opening $r$ has width
$W = \kappa + \lambda + \text{rows} + 2m + 1$ ($\lambda = 10$ is slack), so $W = 29$ for the plain proof and $W = 31$ for
the shipped tagged proof (6 proved rows). One masked response $z = y + c\,r$ then opens all rows at once, which is what
keeps the proof near 23 KB instead of one commitment per value.

The verifier never sees $m_i$. It sees, for each row, the masked value

$$f_i = \langle B_i, z\rangle - c\,t_i = \langle B_i, y\rangle - c\,m_i,$$

and the randomness cancels. That is the same identity as the vault note's "masked opening"
([[Commitments and Zero Knowledge]]). The mask $y$ is what keeps $m_i$ hidden; Lesson 13 explains why $y$ must be
Gaussian and rejection-sampled rather than merely small.

### Why binding rests on M-SIS

Suppose a prover opens the same $t$ rows to two different message vectors, with openings $r$ and $r'$. Subtracting the
$t$-row equations gives

$$B\,(r - r') = 0,$$

and subtracting the message rows gives $\langle B_i, r - r'\rangle = m_i' - m_i$. If the messages differ and the
openings are short, then $r - r'$ is a **short nonzero kernel vector**: exactly a Module-SIS solution. So the binding
argument reduces to M-SIS, which is what the B0 estimate prices. The reduction direction matters for the security claim,
and the lesson deliberately does not claim the full scheme proof — it says which assumption each property rests on and
where the project records it.

## The quadratic relation trick

This is the part that makes SMILE more than a commitment scheme. The proof commits to a vector $v$ that encodes the
ring index as a **one-hot** vector: exactly one 1, everywhere else 0. The verifier must be convinced of

$$v_i(v_i - 1) = 0 \quad\text{for each } i, \qquad \sum_i v_i = 1,$$

without seeing $v$. Both are polynomial identities in $R_q$, and ring multiplication is slot-wise, so in each of the 32
slots the equation $v_i(v_i-1)=0$ forces $v_i \in \{0,1\}$ (the slots are fields — Lesson 08). That is the **quadratic
relation**.

How does the verifier check it without opening? The prover's masked values $f_i$ are linear in the messages *and* in
the challenge $c$. SMILE forms a polynomial expression $F(c)$ built from products of two masked values plus a
$c$-multiple of a third. Expanded, it is a quadratic in $c$:

$$F(c) = F(0) + c\,F(1) + c^2\,F(2).$$

The $c^2$ coefficient is exactly the **quadratic value** $y_1 = v_1 x_2 - \gamma x_1$ from the paper's equation (20),
which the prover committed to as one more message; the $c^0$ and $c^1$ terms are fixed by commitments made before the
challenge. The verifier checks one $R_q$ equation at the derived challenge, and the identity holds iff the committed
quadratic value matches the coefficient. The second divided difference

$$\frac{F(2) - 2F(1) + F(0)}{2},$$

returns the $c^2$ coefficient for any quadratic, and that is how the project checks this algebra
(`quadratic.quadratic_coefficient`).

Why is this powerful? One equation over $R_q$ simultaneously constrains 32 independent slots, can encode linear relations
(such as "the selected key is the one $v$ points at") and quadratic ones (binaryness, $\sum v = 1$), and costs the
verifier one polynomial computation. It is why the whole 1,024-key membership statement is a few dozen ring operations
rather than a bit-by-bit proof.

> [!warning] The assumption under this step
> The claim "an accepted proof means the committed vector really is one-hot" is the scheme's **knowledge soundness** —
> SMILE's extraction theorem, which is assumption **A3** in `docs/SOUNDNESS-PROOFS.md`. It is external to this
> repository and not mechanised: no extractor is implemented, and the paper's proof was checked by reviewers but not
> re-derived here. Everything below that reasons "the verifier's equation forces X about the committed values" is
> conditional on A3. The quadratic algebra itself is checked exactly; the jump from "proof accepted" to "witness exists"
> is the assumption.

## What the commitments do not do here

- They do not hide the **amounts**: amounts are public by decision D9 (see [[Amount Confidentiality]]). The commitment
  layer hides the index and the intermediate witnesses, not the money.
- They do not bind an amount message to a coin. The slot-amount layer is implemented but not wired, and its missing
  piece is the paper's auxiliary-commitment layer (Fig. 12) — a protocol change, not a relation
  (`docs/SOUNDNESS-PROOFS.md` §6).
- They are not a general-purpose proof system: the statements provable are exactly the $R_q$ identities this commitment
  and the SMILE recursion support (`docs/ZK-CONSTRAINTS.md`).

## Worked example

**(a) A hash commitment.** With the salt above and $m = 42$, $C$ is
`10f0237ac94c4fb0bbca9757d2513fdbdd3f9e0c0cb2d498c13a5e27bc430819`. Change $m$ to 43 and $C$ becomes
`b2841c2d...d5a0d5`; change the salt to `ffeeddcc...221100` and $C$ becomes `42fc7a0c...8ae77d3`. Nobody can produce
two openings of the same $C$ without a SHA-256 collision.

**(b) A toy BDLOP commitment.** Work modulo $q = 17$ with one matrix row $B_0 = (1, 2, 4)$, one message row
$b = (3, 1, 1)$, and opening $r = (1, 0, 0)$:

$$t = B_0 \cdot r = 1, \qquad u = \langle b, r\rangle + m = 3 + 5 = 8,$$

so $C = (1, 8)$ commits to $m = 5$ with opening $(1,0,0)$.

Now the toy is **not binding**: take $r' = (1, 2, -1)$ and $m' = 4$. Then
$t' = 1 \cdot 1 + 2 \cdot 2 + 4 \cdot (-1) = 1$, and $\langle b, r'\rangle = 3 + 2 - 1 = 4$, so $u' = 4 + 4 = 8$.
The same $(t,u)$ opens to $m=5$ and to $m=4$, with both openings short. The difference $\delta = r - r' = (0,-2,1)$
satisfies $B_0 \cdot \delta = 0$ and $\langle b, \delta\rangle = -1 = m' - m$: a short kernel vector, found by hand
because the toy matrix is tiny and wide.

At the real parameters, $B_0$ is a $10 \times 31$ matrix over $R_q$, which is $1{,}280 \times 3{,}968$ integers, and
finding a short kernel vector of the required size is the B0 M-SIS instance priced in Lesson 15. The toy is not a
counterexample to the real scheme; it is a reminder that "binding" is never a property of the formula alone.

**(c) The second divided difference.** Modulo 17, let $F(0) = 5$, $F(1) = 8$, $F(2) = 14$. The $c^2$ coefficient is

$$\frac{14 - 2\cdot 8 + 5}{2} = \frac{3}{2} \equiv 3 \cdot 9 = 27 \equiv 10 \pmod{17},$$

because $2^{-1} \equiv 9 \pmod{17}$. If $F(c) = k c^2$ then this computation returns exactly $k$: check
$F(0)=0$, $F(1)=k$, $F(2)=4k$, so $(4k-2k+0)/2 = k$. That is the algebra by which the verifier obtains the committed
quadratic value without seeing the messages.

## Exercises

1. **By hand.** Which property fails in each case: (i) commit to $H(m)$ with no salt, where $m$ is one of ten possible
   values; (ii) commit by publishing $m$; (iii) let the committer open with a different $r'$ that produces the same $C$?
2. **Command.** Reproduce the hash commitment $C$ for $m = 42$ above, then verify that $m = 43$ gives a different $C$
   and that the same $m$ with a different salt also gives a different $C$.
3. **By hand.** In the toy BDLOP example, find a different short $r'$ and $m'$ that open the same $(t,u) = (1,8)$.
   Confirm $B_0(r - r') = 0$.
4. **By hand.** Let $F(0) = 2$, $F(1) = 6$, $F(2) = 18$ modulo 17. Compute the $c^2$ coefficient with the second
   divided difference.
5. **Explain.** Why does one randomness $r$ for all message rows make the masked opening $z = y + c\,r$ cheaper than one
   independent randomness per row? What would the verifier have to check in that alternative?
6. **Explain.** "Binding rests on M-SIS, hiding rests on M-LWE." Which assumption is needed for soundness, which for
   privacy, and where does the quadratic-relation argument additionally need A3?
7. **Harder.** The matrix $B_0$ in the toy has more columns than rows, so short kernel vectors exist. Explain why the
   real scheme's $B_0$ is chosen wide too, and what makes the wide case hard rather than easy.

## Answers

1. (i) Hiding fails: a guesser can hash all ten messages and compare. (ii) Hiding fails completely; binding holds
   trivially. (iii) Binding fails: two openings of one commitment to different messages is exactly equivocation — the
   hash analogue needs a SHA-256 collision.
2. `hashlib.sha256(bytes.fromhex("00112233445566778899aabbccddeeff") + (42).to_bytes(8, "little")).hexdigest()` gives
   `10f0237a...bc430819`. Use 43 instead and it differs; use the other salt and it differs. One changed byte changes
   everything.
3. Add $\delta = (0,2,-1)$ to the opening: $r' = r + \delta = (1,2,-1)$, and set
   $m' = m - \langle b,\delta\rangle = 5 - 1 = 4$. Then $t' = B_0 \cdot r' = 1 \cdot 1 + 2 \cdot 2 + 4 \cdot (-1) = 1 = t$,
   and $u' = \langle b,r'\rangle + m' = 4 + 4 = 8 = u$, so $(1,8)$ opens to $m' = 4$ with opening $(1,2,-1)$ as well as to
   $m = 5$. The kernel condition is $B_0 \cdot \delta = 2\cdot 2 + 4\cdot(-1) = 0$; any multiple of $\delta$ works
   modulo 17.
4. $(18 - 2\cdot 6 + 2)/2 = 8/2 = 4$ modulo 17 (and $2^{-1} = 9$, so $8 \cdot 9 = 72 \equiv 4$). So the $c^2$
   coefficient is 4.
5. One $r$ means one response $z = y + c r$ covers every row, so the proof carries one response of width $W$ rather
   than a response per row; with independent randomness the verifier would need a separate masked opening per row (and a
   consistency check linking them), increasing proof size by a factor of the row count. The point of the vector
   commitment is that one short secret opens an entire committed vector.
6. Binding (M-SIS, A1) is needed for soundness: without it, two openings would let a prover equivocate. Hiding (M-LWE,
   A2) is needed for privacy, not for soundness. A3 is needed on top: it is the bridge from "an accepting proof exists" to
   "a witness (the committed values) exists", and the quadratic-relation argument uses that bridge.
7. The commitment must commit to more messages than the matrix has rows, so the kernel is nonzero and the opening is
   not uniquely determined. Hardness is about finding a **short** kernel vector. At the real parameters the lattice has
   dimension 3,968 and determinant $q^{1280}$; a kernel vector of the target norm is expected to exist, but finding one
   without lattice reduction is believed hard, and the estimator prices the reduction at 2^153.9 classical for generic
   attacks, with a ±15-bit band. A wide matrix is therefore not automatically weak — short solutions are the hard part.

## Where this lives in the code

- `radix_core/candidate_b/lattice/bdlop.py` — `CommitmentKey`, `commit`, `verify`, `commit_vector`, `add_commitments`,
  `add_openings`: the BDLOP layer, its shapes and its additive homomorphism.
- `radix_core/candidate_b/lattice/quadratic.py` — `masked_response`, `product_form`, `quadratic_coefficient`,
  `expected_quadratic_coefficient`: the quadratic algebra and the second divided difference.
- `radix_core/candidate_b/lattice/setmembership.py` — `masking_width` (the width $W$), the commitment construction in
  `_prove_once`, and `_response_bound`/`response_bound_infinity` for the response bounds.
- `radix_core/candidate_b/lattice/ring_signature.py` — `Parameters.extended` ($M = [A; A'; 0]$) and `_members`: where
  the value-class components enter the committed members.
- `radix_core/candidate_b/lattice/params.py` — `CHALLENGE_DIM = 10` (κ), `MASKING_DIM = 10` (λ), `MATRIX_COLS = 13`.
- `tests/test_candidate_b_bdlop_vector.py`, `tests/test_candidate_b_quadratic.py`, `tests/test_candidate_b_sigma.py`,
  `tests/test_candidate_b_setmembership.py`.
- `docs/SOUNDNESS-PROOFS.md` §2 (A1–A5) and §6 (what the slot layer lacks); `docs/ESTIMATOR.md` for the B0 price.

## Checkpoint

1. State binding and hiding in one sentence each, and give a scheme that has one but not the other.
2. Write down the BDLOP commitment and say what each of $B$, $r$, $m$ is.
3. Why is the proof's commitment to a vector of messages more useful than a separate hash commitment per message?
4. What is the second divided difference used for, and why does it recover the $c^2$ coefficient?
5. Which assumption carries binding, and where does the quadratic-relation argument additionally depend on A3?
