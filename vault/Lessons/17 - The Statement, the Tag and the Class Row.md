---
title: The Statement, the Tag and the Class Row
tags: [lesson, module-3]
---

# 17 - The Statement, the Tag and the Class Row

## What you will be able to do

- Write down the shipped proved matrix $M = [A; A'; 0]$ and say what each block does: $A$ is $4 \times 13$,
  $A'$ is $1 \times 13$, and the last block is one **identically zero** row.
- Say what a ring member is in the shipped statement: not just a public key, but $(pk_j, T, b_j)$.
- Derive the class component $b_j$ from the anchor ledger and explain why it is $0$ for "the ledger records the
  declared value under this key" and $1$ otherwise.
- Explain why class components must be *constants* (the constant polynomial $0$ or $1$) and what a non-constant
  component would break.
- Separate the two roles: what the **prover claims** and what the **verifier derives**, and say how the
  transcript forces them to agree.
- Explain why the class row is this project's one original construction and why it is *conditional on SMILE's
  extraction* rather than assumption-free.

## Before you start

- [[16 - One-of-Many Without Saying Which]] — the ring-signature problem and why a tag is needed. This lesson
  assumes it.
- [[09 - Modules, Matrices and Lattice Problems]] — matrices whose entries are ring elements, and the M-SIS
  problem.
- [[12 - Commitments]] — the proof commits to messages; the class row is a *message* on a row, not a commitment
  trick.
- [[14 - Challenge Spaces]] — units and zero divisors are used in the "why constant" argument; lesson 21 does it
  in full.
- Reference notes: [[The Set Membership Proof]], [[Linkable Tags]],
  [[The Parameters and Where Every Number Comes From]], [[The NTT and the Quartic Decomposition]].
- The 2026-12-04 review's correction is summarised in [[26 - The Fourth Review|the fourth review]]; this lesson
  states the construction and its precise conditional.

## Why this matters

This is the lesson where the project's money story becomes an algebra statement. A private spend says "I own
one of these keys", but the balance check is over numbers the *spender* writes down: `sum(input_values) ==
sum(outputs) + fee`. Nothing in a plain ring signature connects a declared `input_value` to the note behind the
key that gets opened. So a spender could declare 1,000,000,000 atoms against a 4,000-atom note, sign the lie
(their declared value is inside the signed message), and the arithmetic would balance perfectly. That is
inflation with a valid signature.

The class row is the fix: it makes the declared value part of the *statement* the proof opens, not merely part
of the message the spender signs. It is the reason the shipped proved matrix is six rows tall rather than five,
and it is the piece of this module that is genuinely this project's own rather than a transcription. It is also
the piece whose soundness is most carefully qualified, so the last two sections of this lesson are as important
as the first two.

## The idea in one paragraph

Stack three kinds of rows into one matrix: four rows that define public keys, one row that defines the tag, and
one row that is all zeros. A witness that opens the stack must satisfy all of them: it produces the public key
on the key rows, the tag on the tag row, and **zero** on the zero row. A ring member is the triple (public key,
tag, class bit), and the class bit is $0$ exactly when the ledger says that key held the declared value. A
member carrying $1$ has no witness at all — the zero row can never output $1$ — so only value-holding members
are openable. The spender cannot choose the class bits: the verifier rebuilds them from the ledger, and a
mismatch changes the hashed transcript, so the proof fails.

## The matrices

All entries are elements of $R_q = \mathbb{Z}_q[X]/(X^{128}+1)$, with $q = 4{,}294{,}966{,}337$. The parameters
are $k = 4$ key rows, $\ell = 13$ columns, $k' = 1$ tag row and `class_rows = 1`.

### $A$, the key rows ($4 \times 13$)

$A$ is public, deterministic, and generated from the testnet's public parameter seed. A secret is a vector
$s = (s_1, \dots, s_{13})$ with coefficients in $[-\mu, \mu] = [-5, 5]$; a public key is

$$
pk = A \cdot s \in R_q^{4}.
$$

Because $A$ is just 4 rows of 13 polynomials, $pk$ is four polynomials. `keygen` samples a short secret and
multiplies. The problem "find a short $s$ with $A \cdot s = pk$" is an inhomogeneous module-SIS instance; the
"one of 1,024" proof is built on that being hard ([[15 - Hardness and the Estimator]]).

### $A'$, the tag row ($1 \times 13$)

$A'$ is one more public row of 13 polynomials, sampled the same way. The tag is

$$
T = A' \cdot s \in R_q,
$$

one polynomial — 512 bytes on the wire. With $k' = 1$ the tag is exactly one ring element. (Older
revisions of this vault used $k' = 4$, 2,048-byte tags and a 33-wide response; the shipped testnet parameters
are `TAG_ROWS = 1` in `radix_testnet/params.py`, and the numbers in this course are the shipped ones.)

### The zero row

The third block is one row of thirteen **zero** polynomials:

$$
M = \begin{bmatrix} A \\ A' \\ 0 \end{bmatrix}
\quad (4 + 1 + 1 = 6 \text{ rows}). 
$$

For every vector $w \in R_q^{13}$, the last component of $M \cdot w$ is $\sum_{j=1}^{13} 0 \cdot w_j = 0$. The
zero row is not a commitment, not a hash and not a hardness assumption: it is an algebraic statement that the
last coordinate of the output is exactly zero.

## The ring members: $(pk_j, T, b_j)$

The proved statement's ring has, as always, $1{,}024 = 32^2$ members. In the shipped configuration every member
is made from three parts, in the order $A; A'; 0$:

$$
E_j = (pk_j,\; T,\; b_j), \qquad j = 0, \dots, 1023.
$$

- $pk_j$ is the $j$-th public key: four polynomials, the output of the $A$ block.
- $T$ is the **same** tag in every member. It is the tag of the spend being verified. Each member says: "if I
  am the one being opened, then the key is $pk_j$ and the tag is this $T$." One of the members is honest, and
  its secret $s$ satisfies both $A \cdot s = pk_\iota$ and $A' \cdot s = T$. The decoys need no secret; they
  only need to be well-formed.
- $b_j$ is the class component: one polynomial on the zero row.

So a member is six polynomials long, and the whole ring is $1{,}024 \times 6 = 6{,}144$ polynomials. The
verifier's statement is the ordered list $E_0, \dots, E_{1023}$ and the matrix $M$. The proof proves "some
member of this list has a short preimage under $M$", without saying which.

### Where $b_j$ comes from

The class component is derived from the **anchor ledger**, never from the spend:

$$
b_j = \begin{cases}
0 & \text{if the ledger records a note of the declared value } V \text{ under } pk_j,\\
1 & \text{otherwise.}
\end{cases}
$$

Concretely, `Chain.note_values()` builds a map from each key to the set of values of the notes ever paid to it,
and `value_binding.holds(key, V, note_values)` is the membership test. "Anchor ledger" means the state the
block is being applied to: `Chain._apply` snapshots the value classes before the block's first transaction, so
every transaction in a block is judged against the same ledger. A spend cannot count on an output created
earlier in the same block.

Because a key can be spent only once (the tag), "held a note of value $V$ at the anchor" means "holds an
unspent note of value $V$". That is why a set of historical values is enough: the registry has already
prevented a second spend of the same key.

### Why $1$ means "cannot be opened"

The zero row does all the work. Suppose a member carries $b_j = 1$. A witness $w$ for that member would need

$$
M \cdot w = \begin{bmatrix} A \cdot w \\ A' \cdot w \\ 0 \end{bmatrix}
= \begin{bmatrix} pk_j \\ T \\ 1 \end{bmatrix},
$$

which requires $0 = 1$ in $R_q$. There is no such $w$, short or long: the member is not in the image of $M$ at
all. Members with $b_j = 0$ are not automatically openable either — they need a real secret — but they are at
least *possible*. So the class bits act as a filter: the proof can only open a member the ledger records as
holding the declared value.

## Why class components must be constants

A **constant** here means the constant polynomial: $b = 0$ (every coefficient zero) or $b = 1$ (coefficient 0
is 1, all other coefficients 0). The verifier refuses anything else — `ring_signature._members` compares each
component against exactly those two tuples and raises otherwise. This is not fussiness. It is the difference
between a filter and a suggestion, and the argument only works with constants.

The reason lives one lesson ahead (extraction, [[20 - The Extraction Theorem]]) but the shape is simple. The
extractor does **not** give $M \cdot w = E_\iota$. It gives the *relaxed* relation

$$
M \cdot s^* = c^* \cdot E_\iota,
$$

where $c^* = c' - \tilde{c}'$ is a difference of two first challenges. Look at the zero row of that relation:

$$
0 = c^* \cdot b_\iota .
$$

- If $b_\iota$ is the constant $1$, then $c^* \cdot 1 = c^*$, so $0 = c^*$: the two challenge draws were equal,
  an event the extractor excludes. So $b_\iota$ cannot be $1$, hence $b_\iota = 0$.
- If $b_\iota$ is allowed to be a non-constant polynomial, then $c^*$ need only lie in the annihilator of
  $b_\iota$. A **zero divisor** — a nonzero ring element that is zero in some of the 32 slots — can make
  $c^* \cdot b_\iota = 0$ without either factor being zero. Then the zero row no longer forces $b_\iota = 0$, and
  the filter stops being exact.

A one-line example in $R_5 = \mathbb{F}_5[X]/(X^2+1)$: let $c^* = X - 2$ and $b = X + 2$. Both are nonzero, but
$(X-2)(X+2) = X^2 - 4 \equiv X^2 + 1 = 0$. With $b = 1$, the same $c^*$ gives $X - 2 \ne 0$. Constants make the
product-zero equation force a factor to be zero; arbitrary polynomials do not. Lesson 21 develops units and zero
divisors properly, and the toy calculation above is its worked example.

The boundary matters in practice because the verifier API is a trust boundary. The **chain** always derives
constants from the ledger, so for on-chain spends the check costs nothing. A direct caller — a test, a tool, an
alternative verifier — could otherwise hand `verify_tagged` a non-constant component and make the statement
meaningless. The fix after the 2026-12-03 review was to **fail closed**: refuse anything that is not the
constant $0$ or $1$. The raw Rust verifier has no class-row concept and does not enforce this itself (audit
finding F5(d)); the Rust *wrappers* used by the chain do.

## What the verifier derives, and what the prover claims

This distinction is the whole security posture of the construction, so it is worth a table.

| Item | Where it comes from | Can the prover choose it? |
|---|---|---|
| $M = [A; A'; 0]$ | public parameters (deterministic from the parameter seed) | No |
| ring keys $pk_j$ | the wire names keys by hash; the verifier resolves them against its **own** ring pool | The references are in the transaction, but the verifier only accepts keys its pool holds |
| tag $T$ | published in the transaction | Nominal, but the proof only verifies for the tag the witness actually produces; a wrong tag means no member opens |
| class bits $b_j$ | re-derived by the verifier from the anchor ledger | No — the chain calls `TaggedSpend.value_bound`, which **discards** the spend's own `class_bits` and recomputes them |
| declared value $V$ | in the signed message | Yes as a claim — but the balance check and the class filter together make the claim cost real value |
| proof bytes | the transaction | It can send anything; the verifier accepts or rejects |

The mechanism that stops a prover from substituting its own statement is the transcript. `ring_digest` hashes
the modulus, ring degree, depth, the rows of $M$, and every member in order — including the tag and each class
component. The head of the proof absorbs that digest before the first challenge $c'$ is drawn. So a prover that
computes the proof over different class bits derives a different $c'$ and a different final $c$; the verifier,
using its own statement, computes different challenges and the proof fails. There is no need for the verifier to
trust a statement the prover sends, because the prover that lies simply cannot produce a proof the verifier
accepts.

The prover's own class bits still exist for a local reason: an offline wallet building a proof needs to know the
statement it is proving, and `build_tagged_spend` refuses before computing a proof if its own note does not hold
the value it is declaring (`value_binding.holds`). On-chain, that local claim is thrown away.

## The project's one original construction

The tag rows are the project's reading of a same-witness extension (an idea recommended in review, written down
in [[Linkable Tags]]). The **class row is different: it is this project's own construction**, not a transcription
of SMILE. The paper has no notion of a value class, no zero row, and no ledger-derived component. The
2026-12-04 reviewer confirmed that the extension is row-wise faithful but **not printed in the paper** (audit
finding F4): the extraction proof never uses "the public key is in the image of $A$" or "the rows are nonzero",
so stacking a zero row and a class component follows formally — but it is an extension, and the project must say
so. The full record is `docs/AUDITS/2026-12-04-independent-cryptographer.md`, summarised in
[[26 - The Fourth Review|the fourth review]].

It is also **conditional on SMILE's extraction**, which is assumption A3 in `docs/SOUNDNESS-PROOFS.md` §2 and is
*not proven in this repository*. The class row adds no new hardness assumption; the bridge from "the verifier
accepted" to "there is a witness relation $M \cdot s^* = c^* \cdot E_\iota$" is the SMILE knowledge-soundness
theorem, which is assumed. That sentence is the most important one in the lesson. An earlier write-up claimed
the stronger $M \cdot w = E_\iota$ and concluded that the class row needed "no hardness assumption"; that was
wrong and was corrected on 2026-12-03 (the correction is recorded in `docs/SOUNDNESS-PROOFS.md` §3 and
`docs/REVIEWS-2026-12-03.md` §3). The conclusion survives; the claim about what it rests on was reduced.

Finally, the class row replaced an earlier attempt. The retired **public-shift** construction adjusted each ring
key by a public multiple of the declared value and needed an inhomogeneous module-SIS assumption; an independent
review broke it, and it was replaced by the zero row on 2026-12-03. [[23 - The Shift That Failed]] tells that
story. The shipped construction is the one described here.

## Worked example

**Step 1 — the shape.** $M$ has $4 + 1 + 1 = 6$ rows and $\ell = 13$ columns. Each row is 13 polynomials, each
polynomial is 128 coefficients, so a matrix row is $13 \times 128 = 1{,}664$ coefficients. The masking width of
the response is

$$
W = \kappa + \lambda + \text{rows} + 2m + 1 = 10 + 10 + 6 + 4 + 1 = 31,
$$

where $\kappa = 10$ commitment rows, $\lambda = 10$ mask components and $m = 2$ recursion depth. The encoded
tagged proof is $23{,}296$ bytes and, with the 512-byte tag published beside it, $23{,}808$ bytes. (The five-row
statement without the class row would be $22{,}528 + 512 = 23{,}040$ bytes; the class row adds 768 bytes —
one commitment polynomial and one wider response component.)

**Step 2 — class bits for a toy ledger.** Let the declared value be $V = 100$ and the ring have four members
with keys $K_0, K_1, K_2, K_3$. Suppose the anchor ledger records notes of values $\{100, 7\}$ under $K_0$,
$\{50\}$ under $K_1$, $\{100\}$ under $K_2$, and nothing under $K_3$. Then

$$
(b_0, b_1, b_2, b_3) = (0, 1, 0, 1).
$$

Only $K_0$ and $K_2$ are openable for a spend declaring 100. If the ring contains no member with $b_j = 0$, the
spend cannot be proved at all — which is exactly the intended refusal: the declared value is not in the ring's
reach.

**Step 3 — the zero-divisor toy.** In $R_5 = \mathbb{F}_5[X]/(X^2+1)$:

- with $b = 1$: $c^* \cdot b = (X - 2) \ne 0$, so the zero-row equation $0 = c^* b$ forces $c^* = 0$;
- with $b = X + 2$: $(X - 2)(X + 2) = X^2 - 4 \equiv X^2 + 1 = 0$, so the zero-row equation is satisfied with
  $c^* = X - 2 \ne 0$ and $b \ne 0$.

Evaluated at the two slots ($X = 2$ and $X = -2 \equiv 3$): $X - 2$ is $(0, 1)$ and $X + 2$ is $(4, 0)$, so the
pointwise product is $(0 \cdot 4, 1 \cdot 0) = (0,0)$. Two nonzero objects, zero product: the filter would be
vacuous. This is why the verifier insists on constants.

**Step 4 — the size of the statement.** Each of the $1{,}024$ members carries $4 + 1 + 1 = 6$ polynomials. The
class row therefore contributes $1{,}024$ polynomials (one per member) to the hashed statement, which the ring
digest absorbs before $c'$; nothing about it is transmitted as a separate field.

## Exercises

1. Write out the block structure of $M$ with its heights. How many rows does the proved matrix have, and how many
   polynomials does one ring member carry?
2. A spend declares $V = 250$. The anchor ledger records values $\{250\}$ under $K_0$, $\{250, 3\}$ under
   $K_1$, $\{2\}$ under $K_2$, and nothing under $K_3$. Write down the class components.
3. In $R_5 = \mathbb{F}_5[X]/(X^2+1)$, compute $(X-2)(X+2)$ and say why it is zero. Then explain in one sentence
   why this is bad news if class components may be arbitrary polynomials.
4. Run from the repository root:
   `python -c "from radix_testnet import params; p=params.parameters(); print(len(p.matrix), p.tag_rows, p.class_rows, p.keys.count)"`
   What do the four numbers mean?
5. A prover builds a spend declaring a value its own note does not hold, and fills in `class_bits` itself with
   all zeros. Explain step by step what happens (a) on-chain, and (b) to a direct verifier handed a locally
   built spend. Which of the two is a consensus path?
6. Why can a member with $b_j = 1$ never be opened, regardless of how much computing power the prover has?
7. The class row is described as "adding no new assumption but not assumption-free". Explain both halves of that
   sentence using A3 and the relaxed relation.

## Answers

1. $M = [A; A'; 0]$ with $A$ four rows, $A'$ one row and the zero block one row: six rows, thirteen columns. A
   member is $(pk_j, T, b_j)$: four polynomials of key, one tag, one class component, so six polynomials.
2. $V = 250$, so $K_0$ and $K_1$ hold it: $(b_0,b_1,b_2,b_3) = (0,0,1,1)$.
3. $(X-2)(X+2) = X^2 - 4$. Over $\mathbb{F}_5$, $-4 \equiv 1$, so $X^2 - 4 \equiv X^2 + 1 \equiv 0$ in the
   quotient. If $b$ may be an arbitrary polynomial, the zero-row equation $0 = c^* b$ can be satisfied by a
   zero-divisor $c^*$ and a nonzero $b$, so it does not force the class component to be zero.
4. `4 1 1 6`: $k = 4$ key rows, $k' = 1$ tag row, one class row, and therefore six polynomials per ring member
   (the height of the proved matrix).
5. (a) On-chain: the verifier ignores the spend's `class_bits`, calls `value_bound` to re-derive them from the
   anchor ledger, and the prover's note has $b = 1$ in the derived statement. The proof was made over different
   members, so the ring digest differs, the challenges differ, and verification fails. (b) A direct verifier
   handed a locally built spend may fall back to the builder's statement, which is why `TaggedSpend` marks
   `proof_rings`/`class_bits` as derived state and the chain always re-derives. Only (a) is consensus; the
   local path is a testing convenience and is documented as such.
6. A witness $w$ would have to satisfy $M \cdot w = E_j$, whose last component is $0 = 1$. The zero row is zero
   for *every* possible $w$, so no preimage exists — short, long, or with unlimited computation.
7. "No new assumption": the class row uses only algebra that is already in the statement; it does not introduce
   a new hardness assumption such as the retired shift's inhomogeneous module-SIS. "Not assumption-free": the
   step from an accepted proof to the existence of the relaxed relation $M \cdot s^* = c^* \cdot E_\iota$ is
   SMILE's knowledge soundness, assumption A3, which is not proven in this repository. Without A3, acceptance
   does not certify that *any* witness relation holds.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring_signature.py` — `Parameters` (`tag_matrix`, `class_rows`), the
  `extended` property that builds $M = [A; A'; 0]$, `tag_of` ($T = A' s$), `_members` (builds
  $(pk_j, T, b_j)$ and **refuses any class component that is not the constant 0 or 1**), `sign_tagged`,
  `verify_tagged`.
- `radix_core/candidate_b/lattice/value_binding.py` — `class_component`, `class_components`, `class_rings`,
  `holds`, `value_classes`; the P0-1b section near the bottom is the shipped construction. The shift described
  at the top of the same file is **retired** (lesson 23).
- `radix_testnet/tagged.py` — `TaggedSpend.class_bits` (derived state, never serialised),
  `build_tagged_spend` (derives bits from `note_values` when supplied and refuses if the spender's own note does
  not hold the declared value), `value_bound` (the chain's re-derivation), `verify_tagged_spend`.
- `radix_testnet/chain.py` — `note_values()` snapshots the key→values map; `_check_spend` calls
  `T.value_bound(spend, note_values)` before verifying.
- `radix_testnet/params.py` — `TAG_ROWS = 1`, `CLASS_ROWS = 1`.
- `radix_core/candidate_b/lattice/setmembership.py` — `ring_digest` (binds $M$ and every member into the
  transcript) and `Statement` (the matrix, the ordered member list and the depth).
- `docs/CONSENSUS-SPEC.md` §8.2 — the normative value-class rule; `docs/SOUNDNESS-PROOFS.md` §4 — lemma L2;
  §2 — the assumption table (A3).
- `docs/AUDITS/2026-12-04-independent-cryptographer.md` — finding F4 (the M-relation is an extension, not
  printed in the paper).
- `tests/test_soundness_class_component_boundary.py` — the constant-component boundary;
  `tests/test_value_binding_is_fixed.py` and `tests/test_testnet_value_binding.py` — the value-binding behaviour
  end to end.

## Checkpoint

1. What exactly is a ring member in the shipped statement, and which part of it is the same for all members?
2. How is a class component derived, and what does $0$ mean versus $1$?
3. Why must class components be constants? Give the zero-divisor answer, not just "the code checks it".
4. What does the verifier derive that the prover does not get to choose, and what mechanism makes a
   substituted statement fail?
5. Why is the class row called the project's one original construction, and what assumption is it conditional
   on?
