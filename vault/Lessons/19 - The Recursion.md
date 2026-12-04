---
title: The Recursion
tags: [lesson, module-3]
---

# 19 - The Recursion

## What you will be able to do

- Explain why $1{,}024 = 32^2$, and why the proof does not need a 1,024-column object in its bytes.
- Write an index in base 32, build the tensor one-hot vector $v = e_{i_1} \otimes e_{i_2}$, and recover the flat
  index with $32\,i_1 + i_2$.
- Explain the fold: split the set matrix into 32 column blocks, combine each block with a challenge $\gamma$, and
  turn a 1,024-key statement into a 32-key statement — then a single value.
- Say what is committed to at each level and why the final $x$-value is public rather than committed.
- State the port rule this project imposes — a port must reproduce the reference exactly — and give the three
  bugs that rule caught.
- Explain why $m = 1$ is refused: not a size limit, a soundness failure.

## Before you start

- [[18 - Prover and Verifier, Step by Step]] — the commitment schedule, the challenges and the verifier's
  equation. This lesson zooms in on lines 06–09 of Figure 9.
- [[03 - Vectors, Matrices and Norms]] — the Kronecker product is just "every pair of entries".
- [[08 - Splitting the Ring into 32 Slots]] — where the number 32 comes from: the ring factors into 32 quartic
  slots.
- [[17 - The Statement, the Tag and the Class Row]] — the proved matrix has six rows in the shipped
  configuration.
- Reference notes: [[The Recursion]], [[The Set Membership Proof]], [[How the Port Was Verified]],
  [[Fiat-Shamir and the Transcript]].

## Why this matters

A naive ring signature for 1,024 keys would put 1,024 public keys and 1,024 responses into the signature. That is
megabytes and minutes; it is also unnecessary, because SMILE's set-membership relation has a tensor structure
that lets the prover fold 1,024 columns down to 32, then to 1, during the interaction. The proof carries a
constant number of commitments per level, not one per key. This is the difference between a design that can run
on a phone and one that cannot — and the project measures **227.8 ms to prove and 60.4 ms to verify** in Rust
for the shipped depth-2 configuration. The single largest computation in the verifier is building the
$192 \times 1{,}024$ set matrix.

The recursion is also where "a port is not done because it compiles" was learned the hard way. Byte-for-byte
ordering of the transcript, the exact meaning of the flat index, and the difference between coefficients and
slots all had to match. [[How the Port Was Verified]] records the method and the bugs; this lesson explains the
structure that made the bugs possible.

## The idea in one paragraph

Write the index as two base-32 digits. Each digit is encoded as a vector of 32 entries with exactly one 1, and
the pair is combined into one 1,024-entry vector that still has exactly one 1 — the tensor product. The key
relation then has a special shape: multiplying by that vector selects one 32-column block of the big matrix and
one column inside it. So instead of proving anything about 1,024 keys at once, the prover commits to the first
one-hot block, gets a random challenge, folds the big matrix with it, and proves a 32-key statement about the
second block — then folds again. The challenges are hashed into the transcript like every other challenge, so
the prover cannot choose a fold that hides a lie.

## $32$ and $32$

The ring has $n = \ell^m$ members, where $\ell = 32$ — the number of quartic slots, i.e. the number of
irreducible factors of $X^{128}+1$ over $F_q$ — and $m = 2$ is the recursion depth. So

$$
n = 32^2 = 1{,}024 .
$$

The proof attains $n$ with $m$ levels, not $n$ columns of transmitted data. In the shipped configuration
$m = 2$ is also the minimum depth the implementations accept, for a reason in the last section.

## Writing the index in base 32

Let the secret index be $\iota \in \{0, \dots, 1023\}$. Write it in base 32:

$$
\iota = 32\,i_1 + i_2, \qquad i_1, i_2 \in \{0, 1, \dots, 31\}.
$$

The first digit $i_1$ is the more significant one. The code's `tensor.flat_index` implements exactly this
convention: `flat_index((i_1, i_2), 32) = 32*i_1 + i_2`, and the Rust port agrees. Examples:

| $\iota$ | digits $(i_1, i_2)$ | check $32 i_1 + i_2$ |
|---|---|---|
| 0 | $(0,0)$ | $0$ |
| 34 | $(1,2)$ | $32 + 2 = 34$ |
| 1,023 | $(31,31)$ | $992 + 31 = 1{,}023$ |

### The one-hot tensor vector

Let $e_i \in \{0,1\}^{32}$ be the vector with a single 1 in position $i$. The index vector is the Kronecker
product

$$
v = e_{i_1} \otimes e_{i_2} \in \{0,1\}^{1{,}024},
$$

with the convention that the **right** factor varies fastest:

$$
v[32\,j_1 + j_2] = e_{i_1}[j_1] \cdot e_{i_2}[j_2] .
$$

So $v$ has a single 1, at position $32\,i_1 + i_2 = \iota$. For $\iota = 34$ the digits are $(1,2)$, so the 1
sits at index $34$: block 1 (entries 32–63) and position 2 inside that block.

The prover does not commit to the 1,024-entry $v$ directly. It commits to the two factors $v_1 = e_{i_1}$ and
$v_2 = e_{i_2}$, each a ring element with 32 binary slots, in the commitment rows $t_1$ and $t_2$. The tensor
relation between the factors and the 1,024-column set matrix is what the recursion enforces.

## The fold

### The set matrix and its block structure

From the challenge $c'$ and the public keys, the verifier builds the **set matrix** $P$: its $j$-th column is
$\mathrm{NTT}(-c' \cdot pk_j)$, a vector of $k \cdot 32$ slots for the paper's $k$-row relation, or
$\text{rows} \cdot 32$ slots in the shipped six-row statement. The membership statement is

$$
P \, (v_1 \otimes v_2) = x_1 ,
$$

where $x_1 = \vec w - M \cdot z'$ was introduced in lesson 18.

Split the columns into 32 blocks of 32:

$$
P = \big[\, P_0 \;\big|\; P_1 \;\big|\; \cdots \;\big|\; P_{31} \,\big].
$$

Then

$$
P \, (e_{i_1} \otimes e_{i_2}) = P_{i_1} \cdot e_{i_2},
$$

because only the $i_1$-th block has a nonzero weight. The right-hand side is exactly one column of $P_{i_1}$:
column $32\,i_1 + i_2$ of the full matrix. For index 34, that is column 2 of block 1, which is column 34
overall.

### One level of the fold

The verifier sends a challenge vector $\gamma_1$ (in the code, `rows` ring elements, drawn from the transcript
with the label `gamma`). The prover forms the next matrix

$$
P' = \begin{bmatrix} \gamma_1^T P_0 \\ \gamma_1^T P_1 \\ \vdots \\ \gamma_1^T P_{31} \end{bmatrix},
$$

which has 32 rows and 32 columns for $m = 2$. The new statement is

$$
x_2 = P' \cdot v_2 \in M_q^{32},
$$

one ring element — 32 quartic slot entries. The prover commits to $x_2$ using one more commitment row (the
`t-level` commitment absorbed into the transcript at this point).

The verifier cannot check this equation directly, because it does not know $v_2$. Instead, the *quadratic
identity* of lesson 18 ties the committed $x_2$, the committed $v_1$ and the values $x_1$ together: the
coefficient of $c^2$ in $F_1$ is exactly $v_1 \cdot x_2 - \sum_i x_{1,i} \gamma_{1,i}$, which is the defining
relation of the fold. If the fold is inconsistent, that coefficient is nonzero and the proof fails.

### The final fold

After $m - 1 = 1$ folds, the verifier sends $\gamma_m = (\gamma_{m,0}, \dots, \gamma_{m,m})$ — in the code,
`depth + 1` ring elements with label `gamma-m`. The last value $x_{m+1}$ (here $x_3$) is computed **publicly**
from the folded matrix and $\gamma_m$:

$$
x_{m+1} = \tilde P_m^T \gamma_m .
$$

It is not committed, because it is a deterministic function of data the verifier already has. The prover then
forms

$$
y_m = \left( \sum_{i=1}^{m} v_i \circ x_{m+1,i} \right) - x_m \circ \gamma_{m,1} - e_1 \circ \sum_{i=1}^{m} \gamma_{m,i},
$$

and $h = g + y_1 + \dots + y_m$. The $h$-prefix check picks up the fold's correctness: the first $d/\ell = 4$
coefficients of every $y_j$ vanish when the folded relation holds, so the first four coefficients of $h$ must
vanish too — and the verifier can check that without seeing any $y_j$.

### The $B^T\gamma$ trick, in one paragraph

The vector of ones is encoded by the commitment's first row $B$: its entries are all 1. Hence
$(B^T\gamma)_i = \gamma_0$ for every slot $i$ — a **constant** vector. Paired with a one-hot $v_i$, it selects
$\gamma_0$, which is exactly the $\langle e_1, \gamma\rangle$ term that the $e_1$ contribution must cancel. That
is what proves $\langle \mathbf{1}, v_i\rangle = 1$: the one-hot factors sum to one in the slot that matters.
The code implements it as `setmembership._b_transpose`, and the Rust port is tested against the property "every
slot equals $\gamma$'s first slot", not just against a digest — because the property is the reason the function
exists.

## What the prover sends, and what the size means

At depth 2 the prover sends:

- the head commitments: $t_0$ (10 polynomials), $t_1, t_2$ for the two one-hot factors, six rows for $w'$, and
  $t_g$ — 19 polynomials;
- one level commitment for $x_2$;
- the final $\psi$ commitment;
- $h$, $\omega$, $z'$ (13 polynomials), $z$ (31 polynomials), and the two challenges.

That is 21 commitment polynomials, 2 polynomials $h, \omega$, 13 + 31 bounded response polynomials, and two
128-coefficient challenges — $23{,}296$ bytes in total, exactly as counted in lesson 18. One more level adds
two commitment polynomials and two to the response width, not 32 times anything. That is what "logarithmic in
the size of the set" means in practice.

## The port rule: reproduce the reference exactly

A second implementation of this scheme is not "another implementation of the same idea". It is a second
implementation of the same **bytes**. The Fiat–Shamir challenges are hashes of the transcript, so any difference
in ordering, label, encoding, or index convention produces a proof that fails — or, worse, a pair of
implementations that accept different languages. The project's rule is therefore: **a port must reproduce the
reference exactly, byte for byte**, and each module gets a known-answer test taken from Python before the next
module starts.

That rule is why [[How the Port Was Verified]] is a lesson in its own right. Three bugs were found, each in a
different layer:

1. **Commitment arity.** The port's width formula was $\kappa + \lambda + m + 1$; the truth is
   $\kappa + \text{rows} + 2m + 1$. The two agree when $\text{rows} = 8$, the tagged shape of that revision, so
   every test that used tags passed — and the same wrong formula sat in `radix_testnet/codec.py`.
2. **A sign error** in the final $\omega$ term, found because `verify_traced` records the name of every stage it
   enters; every stage passed except `omega`, so the transcript, the descent and `final_x` were already right.
3. **`g`'s prefix.** Python zeroes the first $d/\ell$ **coefficients** of $g$; the port zeroed the first
   $d/\ell$ **slots** and lifted. Every other stage passed — commitments, both challenges, the whole descent are
   consistent because none of them constrains $g$ — and only the $h$-prefix check caught it.

Independently computed digests pin the recursion itself: the pairing digest `3a917ee9…` matches between the
implementations, and the $128 \times 1{,}024$ set matrix digest is `7fdce86f…` (four-row relation; the shipped
six-row statement is $192 \times 1{,}024$). The tensor layer's known answer is
`flat_index((2,1,3), 32) = 2083`, which is the same index convention this lesson teaches.

## Why $m = 1$ is refused

Depth 1 would mean a ring of just 32 keys and, more importantly, **no fold at all**. The constraint
$\langle \mathbf{1}, v\rangle = 1$ is proved through the $B^T\gamma$ term and the $e_1$ correction that appear in
the final-fold equation. With $m = 1$ there is no $B$ block to pair with, so the "exactly one 1" condition is
never checked: a vector that is binary but all zero would pass the binaryness constraint and the relation would
be unsound, not merely differently shaped. Both the Python reference and the Rust port refuse $m = 1$
explicitly. The 2026-11-08 review sharpened the original docstring's reason to exactly this one.

## Worked example

**Step 1 — index 34.** In base 32, $34 = 1 \cdot 32 + 2$, so $(i_1, i_2) = (1,2)$. The one-hot factors are
$e_1 = (0,1,0,\dots,0)$ and $e_2 = (0,0,1,0,\dots,0)$, each of length 32. Their Kronecker product has a 1 at
position $32 \cdot 1 + 2 = 34$:

$$
v = e_1 \otimes e_2, \qquad v[34] = 1, \qquad \text{all other entries } 0.
$$

Block 0 of $v$ covers indices 0–31, block 1 covers 32–63, and index 34 is position 2 of block 1.
`tensor.flat_index((1,2), 32)` returns 34; `flat_index((31,31), 32)` returns 1,023.

**Step 2 — which column is selected.** Write $P = [P_0 | \dots | P_{31}]$. Then

$$
P \, v = P_1 \, e_2 = \text{column 2 of } P_1 = \text{column } 34 \text{ of } P .
$$

So the statement "the ring member is index 34" is, in matrix terms, "the product picks column 34". The verifier
cannot see which block or column was picked, because $v_1$ and $v_2$ are hidden in commitments.

**Step 3 — one fold, concretely.** The matrix $P$ has $6 \cdot 32 = 192$ rows and $32^2 = 1{,}024$ columns for
the shipped statement ($4 \cdot 32 = 128$ rows for the paper's four-row relation). Split it into 32 blocks of
192 rows × 32 columns. With the challenge $\gamma_1$ (192 quartic entries — one for each row-slot pair), each
block becomes a row of 32 entries:

$$
P' = \begin{bmatrix} \gamma_1^T P_0 \\ \vdots \\ \gamma_1^T P_{31} \end{bmatrix} \quad\text{is } 32 \times 32 .
$$

Then $x_2 = P' e_2$ is column 2 of $P'$ — 32 quartic entries, one ring element — which the prover commits to.
The remaining statement is a 32-key statement about $v_2$, and the final fold with $\gamma_m$ turns it into a
public value the verifier can check. A proof over 32 inner keys has become a proof over 1,024 keys.

**Step 4 — the cost.** The set matrix is the largest single object the verifier builds: $192 \times 1{,}024$
quartic entries, built from $1{,}024$ keys and the challenge $c'$. Everything after it is a descent over
$32 \times 32$ matrices and a handful of polynomial multiplications. That is why the measured verify time is
$60.4$ ms in Rust rather than the milliseconds a plain signature costs — and why it is still tractable on a
laptop.

## Exercises

1. Write 34, 100 and 1,023 in base 32 as pairs $(i_1, i_2)$, and check $32 i_1 + i_2$ each time.
2. For a toy ring of $2^2 = 4$ keys ($\ell = 2$, $m = 2$), list the four index pairs and the flat index for
   each. Which tensor vector corresponds to flat index 2? Write it out.
3. Compute `flat_index((2,1,3), 32)` by hand. What ring size is that convention addressing?
4. Explain why $P (e_{i_1} \otimes e_{i_2})$ selects a single column of $P$, and state which column.
5. Why is $x_{m+1}$ public while $x_2, \dots, x_m$ are committed? Which property of the transcript makes the
   public value safe to compute?
6. Run from the repository root:
   `python -c "from radix_core.candidate_b.lattice import recursion as R; v = R.one_hot_tensor((1,2)); print(len(v), v[34], sum(e[0] for e in v))"`
   Read the three outputs and say what they tell you about the tensor one-hot vector.
7. Why is $m = 1$ refused, and what exactly would be missing from the proof if it were allowed?
8. Read [[How the Port Was Verified]] and name the three bugs the layered method found. For each, say which
   layer's test caught it.

## Answers

1. $34 = (1,2)$; $100 = 3 \cdot 32 + 4 = (3,4)$; $1{,}023 = (31,31)$. The checks are
   $32 \cdot 1 + 2 = 34$, $32 \cdot 3 + 4 = 100$, $32 \cdot 31 + 31 = 1{,}023$.
2. The pairs are $(0,0), (0,1), (1,0), (1,1)$ with flat indices $0, 1, 2, 3$. Flat index 2 is $(1,0)$, so
   $v = e_1 \otimes e_0 = (0,0,1,0)$: the 1 sits at position $2 \cdot 1 + 0 = 2$, with the right factor varying
   fastest.
3. $2 \cdot 32^2 + 1 \cdot 32 + 3 = 2{,}048 + 32 + 3 = 2{,}083$. The convention addresses $32^3 = 32{,}768$
   members, so it is what a depth-3 ring of 32,768 keys would use.
4. Because $v_1 \otimes v_2$ has a 1 only in the $i_1$-th block (at the $i_2$-th position of that block).
   Multiplying by $P$ sums the columns with the entries of $v$ as weights, so all blocks except block $i_1$
   contribute zero, and within block $i_1$ all columns except column $i_2$ contribute zero. The result is
   column $32 i_1 + i_2$ of $P$.
5. $x_{m+1} = \tilde P_m^T \gamma_m$ is a deterministic function of the folded matrix (public, because
   $\gamma$ challenges and $c'$ are in the transcript) and $\gamma_m$ (derived from the transcript). Nothing
   secret is needed to compute it, so committing to it would be redundant. The challenges are drawn from the
   transcript after the previous commitments are absorbed, so the prover cannot choose $x_{m+1}$ after seeing
   $\gamma_m$.
6. The output is `1024 (1, 0, 0, 0) 1`: the tensor vector has 1,024 entries; the entry at index 34 is the
   quartic $(1,0,0,0)$, which represents the constant 1; and the slot sum is 1 — it is one-hot, which is
   exactly what the binaryness and $\langle \mathbf{1}, v\rangle = 1$ constraints must force.
7. Depth 1 has no fold, hence no $B^T\gamma$ pairing and no $e_1$ correction, so the constraint "the vector has
   exactly one 1" is never proved. A binary all-zero vector could then satisfy the relation: unsound, not
   merely smaller. Both implementations refuse it.
8. (1) Commitment arity, caught by a length mismatch (expected 34,560, got 32,512) and by the formula
   $\kappa + \lambda + m + 1$ agreeing with the truth only at the tagged shape; (2) a sign error in the final
   $\omega$ term, caught by `verify_traced` (all stages passed except `omega`); (3) `g`'s zero prefix, caught
   by the $h$-prefix check, because the port zeroed slots instead of coefficients.

## Where this lives in the code

- `radix_core/candidate_b/lattice/tensor.py` — `one_hot`, `kron`, `tensor`, `flat_index` (the
  `32 i_1 + i_2` convention), `select_columns`.
- `radix_core/candidate_b/lattice/recursion.py` — `split` (the 32 column blocks), `challenge_block`,
  `reduce_matrix` (the fold), `matrix_vector`, `tensor`, `one_hot_tensor`, `pairing`.
- `radix_core/candidate_b/lattice/setmembership.py` — `_index_vectors` (base-32 digits to one-hot factors),
  `_set_matrix` (the $P$ matrix), `_b_transpose` (the $B^T\gamma$ trick), `_final_x` (the public $x_{m+1}$).
- `proof_rust/src/recursion.rs` — `split`, `reduce_matrix`, `challenge_block`, `pairing`.
- `proof_rust/src/verifier.rs` — `set_matrix`, the `descent` / `gamma-m` / `final_x` stages; `verify_traced`
  names them.
- `tests/test_candidate_b_tensor.py`, `tests/test_candidate_b_recursion.py`,
  `tests/test_candidate_b_slot_set_matrix.py` — index arithmetic, fold shapes and the set-matrix values.
- [[How the Port Was Verified]] — the known-answer method and the three bugs; [[The Recursion]] — the reference
  note with the digest prefixes.

## Checkpoint

1. Why is the ring size $32^2$, and how do you get the two one-hot factors from a flat index?
2. What does one fold do to the matrix, and why does the proof not pay for 1,024 columns?
3. What is committed at each recursion level, and why is the last $x$-value not committed?
4. What is the port rule, and what does the three-bug story show about testing "the proof verifies"?
5. Why is $m = 1$ refused?
