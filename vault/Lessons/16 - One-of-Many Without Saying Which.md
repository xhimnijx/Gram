---
title: One-of-Many Without Saying Which
tags: [lesson, module-3]
---

# 16 - One-of-Many Without Saying Which

## What you will be able to do

- Explain, in plain English, what a **ring signature** proves and what it must hide.
- Say precisely why the obvious proofs — "this is my key" and "here is a signature per member" — destroy the
  anonymity the signature exists to provide.
- Define **linkability** and explain why a private payment system cannot do without it.
- State the two properties the design needs and explain why they must be proved with **one witness**.
- Describe, at a conceptual level only, how Monero combines a ring signature with a key image, and where this
  project's tag plays the same role.
- State honestly what the tag does **not** prove.

## Before you start

- [[03 - Vectors, Matrices and Norms]] — you need to be comfortable with matrices and with "a vector of
  polynomials" as one object.
- [[09 - Modules, Matrices and Lattice Problems]] — $A$ is a matrix over the ring $R_q$; this lesson uses that
  language without doing the algebra.
- [[11 - Hashing and Transcripts]] and [[12 - Commitments]] — referenced below; you do not need the details
  yet, because this lesson is the *why*, not the *how*.
- Reference notes: [[The Problem]], [[The Set Membership Proof]], [[Linkable Tags]].
- You need no cryptography background. Every symbol used here is defined in the text.

## Why this matters

A private payment has to answer two questions that pull in opposite directions:

1. **Who authorised this spend?** It must be someone entitled to the note — so there must be a proof tied to a
   key. But if the proof says *which* key, the payment is fully traceable: every spend names itself and links
   to the address's whole history.
2. **Has this note been spent already?** The ledger must be able to refuse a second spend. But if the ledger
   cannot tell which note was spent, how can it know it has seen it before?

The first requirement pushes towards revealing; the second pushes towards a marker that is stable per note.
Everything in this module exists to satisfy both at once, and to do it in a way that is still believed hard for
a quantum computer. This lesson sets up the problem; [[17 - The Statement, the Tag and the Class Row]] states it
precisely; [[18 - Prover and Verifier, Step by Step]] and [[19 - The Recursion]] build the proof;
[[20 - The Extraction Theorem]] explains what "proof" buys; and [[21 - Tags, Units and Zero Divisors]] finishes
the tag argument.

## The idea in one paragraph

Imagine 1,024 sealed boxes in a row, each with a public label. Exactly one box is yours and you can open it,
but you must convince a clerk that *one of these boxes is yours* without opening it in front of them or
pointing at it. That is the ring signature. Now you also have to make sure you cannot come back tomorrow and
spend "your box" again: so you publish a fingerprint that is computed from the box's secret itself. It looks
like a random object to the clerk, it does not say which box it came from, but it is always the same
fingerprint for the same box. The clerk writes it in a book. If the fingerprint appears twice, the second
spend is refused. That is the linkable tag.

## One signature for a whole ring

A **ring** is an ordered list of public keys,

$$
(pk_0,\; pk_1,\; \dots,\; pk_{1023}),
$$

where each $pk_j$ is a public key of the same kind. In this project each key is a vector of $k = 4$ ring
elements, $pk_j = A \cdot s_j$, where $A$ is a public $4 \times 13$ matrix over the ring $R_q$ and $s_j$ is a
secret vector with small coefficients — the exact shapes wait until lesson 17.

A spender who owns the note behind $pk_\iota$ (for some secret index $\iota$) puts their own key in the ring
alongside 1,023 keys belonging to other people, and produces **one** signature over the transaction message.
The verifier's question is:

> Does a short secret $s$ exist with $A \cdot s = pk_j$ for at least one $j$ in this ring?

The verifier must conclude "yes" and must learn **nothing else**: not $j$, not $s$, not which key paid whom.
Formally the signature is *zero-knowledge* about the witness $(s, j)$ and *sound* in the sense that no
accepted signature exists without such a witness — the second word is what lesson 20 is about, and the reason
it is harder than it sounds.

### The anonymity set, and how big it really is

The **anonymity set** is the set of ring members whose ownership would be consistent with the signature you
see. If the proof hides the index perfectly, the nominal anonymity set is all $1{,}024$ keys, or
$\log_2 1{,}024 = 10$ bits of "which one". If the proof leaks the index, the set is a single key: zero bits.

The honest number is smaller than 1,024. This project adds a value filter (lesson 17): a member is only
openable if the ledger records a note of the *declared value* under that key. So the effective anonymity set
is the number of ring members holding the declared value, written $n_V$ in the project's documents. If a spend
declares 4,000 atoms and only 40 members of the ring ever held a note of 4,000 atoms, the effective anonymity
set is 40, not 1,024. That is a deliberate product decision, not a bug; [[26 - The Fourth Review]] and
[[31 - Amounts Public, Recipients Private]] discuss the trade.

## Why the obvious attempts fail

### Attempt 1: name the key, or sign with it

The simplest "proof I own one of these" is to reveal $j$ and sign with $s_j$. It is perfectly sound and
completely useless: $\iota$ is now public, so the anonymity set is one and the spend links to the key's entire
history. The whole point of the ring is that the verifier cannot ask "which one?", and a proof that answers it
has solved the wrong problem.

### Attempt 2: prove knowledge of every key

Since only one secret exists, you cannot prove knowledge of all of them. You could prove knowledge of each key
*except* the false ones by simulation — that is what an "OR-proof" does — but the verifier must not be able to
tell which disjunct is real. Naively, the real one stands out: for every decoy, something about the response
is missing or simulated, and a verifier that compares the members sees the difference.

This is why a ring signature is not "1,024 little signatures stapled together". The proof must treat the
members symmetrically: one challenge shared by the whole ring, and a verification equation in which every
member's key enters in the same way. In SMILE that is the *set matrix* built from the challenge, which mixes
all 1,024 keys into one object, and the recursion of lesson 19, which folds it down without ever selecting a
member.

### Attempt 3: a commitment to the index

"Commit to $j$" does not help. If the commitment is binding and hiding, the verifier has learned a random
value and nothing about $j$ — but binding and hiding are commitments, not proofs: they do not show that the
committed index is a valid one-hot position, nor that the corresponding key is really yours. Getting from a
hidden index to the key relation is the hard part, and it is exactly what the tensor one-hot vector and the
quadratic constraint $v(v-1) = 0$ do in lessons 18–19.

### What the failure has in common

Every attempt either reveals the index, or lets the verifier locate the real member, or proves something too
weak to force the key relation. The design answer has three parts: a **one-hot index vector** hidden inside
commitments, a **single challenge** derived from a hash of the whole transcript, and **masked responses** that
are statistically independent of the secret. That last part is not decoration: an unmasked response leaks the
secret outright, as [[13 - Zero-Knowledge and Rejection Sampling]] explains.

## Linkability: catching a repeat without an identity

### The double-spend problem

Suppose a spend proves "one of these keys is mine" and hides everything else. A node accepts it. Tomorrow the
same person spends the same note again with a different ring. The two proofs are, from the verifier's point of
view, unrelated random-looking objects. The ledger sees two valid spends and has no idea that they consume the
same money. That is not a privacy feature; it is inflation.

The three ways out are: reveal the key (destroys the ring), trust the spender not to repeat (absurd), or make
the spend carry a **stable per-note marker** that reveals nothing else.

### The tag

The marker is a **tag**. In this project it is one ring element computed from the same secret that opens the
key:

$$
T = A' \cdot s,
$$

where $A'$ is a public $1 \times 13$ matrix over $R_q$ (the exact shape and why there is only one row are
lesson 17's business). The tag has the two properties the ledger needs:

- **Deterministic in the secret.** The same secret always gives the same $T$, so a second spend of the same
  note carries the same tag. The ledger keeps the set of tags it has seen (`Chain.spent_tags`) and refuses a
  repeat, exactly as it refuses a known transaction id.
- **Uninformative about the note's owner.** The tag is a lattice point, not a name. It is published beside the
  proof; it does not say which ring member was opened.

The tag turns *double-spend detection* into *set membership on tags*: a node does not need to know which key
was spent, only whether this exact tag has been recorded. A second spend of the same note is refused even
though nobody can tell whose note it was. It also makes the second spend **linkable to the first** — that is
the word for it. The chain deliberately learns "these two spends are the same note" and nothing more.

### What the tag is not

- It is not an identity. It does not name a person, an address, or a public key.
- It is not an account balance. It marks one note (one key) being spent once.
- It does not prevent the double spend by itself; the **ledger's registry** does. The proof gives the tag
  property (the same secret produces one tag); the chain gives the "spend once" property by remembering tags.
  Section 5 of `docs/SOUNDNESS-PROOFS.md` calls this a hybrid statement, and that is the honest description.
- It does not hide the fact that two spends are related. That is the entire point.

## Two requirements, one witness

Write the two requirements as statements a proof must deliver.

- **R1 — set membership.** There exists an index $j$ and a short secret $s$ with $A \cdot s = pk_j$, and the
  proof reveals neither.
- **R2 — linkable tag.** There is a tag $T = A' \cdot s$ computed from that **same** $s$, and the proof binds
  $T$ to the key it opens.

The tempting way to get R2 is to bolt on a small second proof: "I know $s$ with $A' \cdot s = T$." This project
did exactly that first, and it was broken: a reviewer showed that the separate proof bound only a derived row,
not the individual components, so an attacker could supply an unrelated witness and an arbitrary tag. The
withdrawn design and its forgery are kept as a record (`experiments/tag_forgery_repro.py`,
`archive/tag-withdrawn/`). The lesson is the general one: **R2 must be proved with the same witness as R1**, or
the two proofs can be satisfied by different secrets.

The sound construction stacks the matrices:

$$
A_{\text{ext}} = \begin{bmatrix} A \\ A' \end{bmatrix},
$$

and every ring member becomes $(pk_j, T)$ — the key *and* the tag. One short witness $s$ satisfying
$A_{\text{ext}} \cdot s = (pk_\iota, T)$ now proves both requirements simultaneously. There is no second proof
to forge, no free response, and no way to pair a real key proof with a stolen tag. This is the construction the
testnet uses, and [[17 - The Statement, the Tag and the Class Row]] shows the shipped matrix, which appends one
further zero row for value binding.

## Monero in one page (no curve maths)

The most famous privacy cryptocurrency, Monero, solves the same pair of problems with the same conceptual
tools. Its transactions use **ring signatures** so that a spend is signed on behalf of a set of possible keys
without revealing which; and each spend publishes a **key image**, a value derived deterministically from the
secret key of the note being spent. The key image plays the role of this project's tag: it looks unrelated to
the key, it is stable for one note, and the ledger refuses a second spend that publishes a key image it has
already recorded.

The difference that matters for this course is the hardness premise, not the shape of the idea. Monero's
constructions are built on elliptic-curve discrete logarithms; a large quantum computer running Shor's
algorithm would break them. This project builds the same conceptual pair — ring membership plus a linkable
tag — on **module-lattice** problems, which have no known efficient quantum algorithm. A second difference is
a design choice, not a limitation of lattices: Monero hides amounts, while this project ships with **public
amounts** (decision D9). The privacy layer here is about *which key*, not *how much*; lesson 31 is honest about
the consequences.

## Worked example

**Step 1 — the anonymity bits.** A nominal ring of $1{,}024 = 2^{10}$ keys hides the index with at most
$\log_2 1{,}024 = 10$ bits of uncertainty. Revealing the index leaves $0$ bits. Now apply the value filter:
suppose only $40$ members of the ring ever held the declared value. Then the effective anonymity set is $40$,
which is $\log_2 40 \approx 5.32$ bits. The spend still hides *which of those 40*, but it has lost about
$10 - 5.32 = 4.68$ bits compared with the nominal ring. That is the product trade recorded as $n_V$.

**Step 2 — the tag.** Take a toy version to see the idea without lattice algebra. Suppose the tag were the
scalar $T = a \cdot s$ in $\mathbb{Z}_{17}$ with public $a = 3$ and secret $s = 5$: then $T = 15$. The same
$s$ always gives $15$; a different secret $s = 6$ gives $18 \equiv 1$, a different tag. A ledger that records
$15$ refuses a second $15$ and so catches a second spend of the first note. (The real tag is not a scalar and
the toy says nothing about security; lesson 21 does the real argument.)

**Step 3 — the real sizes.** In the shipped configuration a tag is one ring element: $128$ coefficients of
$4$ bytes, so $512$ bytes. A tagged proof over the six-row proved matrix is $23{,}296$ bytes, and the published
tag brings the signature to $23{,}808$ bytes. A full 2-input/2-output spend is $111{,}070$ bytes on the wire.
Linkability is not free: the ledger keeps every spent tag forever (it must, to refuse repeats), which is
$512$ bytes per spend. A million spends means about $512{,}000{,}000$ bytes, or roughly half a gigabyte, of
tags — arithmetic you can check on a calculator, and a real cost of linkability with no way around it in this
design.

## Exercises

1. A ring has 1,024 keys. How many bits of anonymity does the spender have if the proof hides the index
   perfectly? How many if the proof leaks the index? What does the value filter do to the number if only 256
   members hold the declared value?
2. Explain, in two or three sentences, why "prove knowledge of each key in the ring" cannot work, and what
   property an OR-proof must have instead.
3. Suppose a spender could choose the tag freely — any random ring element — on each spend. Describe exactly
   how a double spend would work, and which two parts of the design (the proof and the ledger) each stop it.
4. Run this from the repository root and write down what the four numbers are:
   `python -c "from radix_testnet import params; p=params.parameters(); print(p.ring_size, len(p.matrix), p.tag_rows, p.class_rows)"`
5. The shipped tagged signature is 23,808 bytes and the proof alone is 23,296 bytes. How big is the tag? Does
   that match one ring element of 128 coefficients at 4 bytes each?
6. Using the 512-byte tag figure, compute the tag storage after 10,000 spends and after 1,000,000 spends. Why
   can the chain not simply forget older tags?
7. In the vault note [[Linkable Tags]], find the description of the first tag construction and the reason it was
   withdrawn. In your own words: why does proving the tag with a *separate* proof allow a forgery, while the
   same-witness extension does not?

## Answers

1. Perfect hiding gives $\log_2 1{,}024 = 10$ bits; leaking the index gives $0$. With 256 members holding the
   declared value the effective set is 256, so $\log_2 256 = 8$ bits — about two bits fewer than nominal.
2. Only one secret exists, so for the other keys the prover cannot produce a real witness. An OR-proof has to
   *simulate* the false branches so that a verifier cannot tell which branch is real; if the real branch is
   distinguishable, the anonymity set collapses to it.
3. The spender publishes the same real key answer but random tags $T_1 \ne T_2$ on the two spends. The ledger
   sees two different tags, so its "have I seen this tag?" test passes both times — a double spend. The fix is
   twofold: the tag must be a deterministic function of the secret (so the honest spender *cannot* produce two
   values; lesson 21), and the proof must bind that function to the opened key with the same witness, so a
   forger cannot decouple them. The ledger's registry then refuses the repeated tag.
4. `1024 4 1 1`: ring size 1,024, $k = 4$ key rows, $k' = 1$ tag row, and one class row. The proved matrix
   therefore has $4 + 1 + 1 = 6$ rows (lesson 17).
5. $23{,}808 - 23{,}296 = 512$ bytes. One ring element is $128$ coefficients $\times\ 4$ bytes $= 512$ bytes, so
   the tag is exactly one ring element — consistent with $k' = 1$.
6. $10{,}000 \times 512 = 5{,}120{,}000$ bytes (about 5 MB); $1{,}000{,}000 \times 512 = 512{,}000{,}000$ bytes
   (about 512 MB). The chain cannot forget old tags because a spend can name any ring member from the pool at
   any time; a forgotten tag would make an old double spend invisible. The set is therefore consensus state
   that only grows (see `docs/CONSENSUS-SPEC.md` and `docs/S-5-PRUNING.md`).
7. In the withdrawn construction the tag was proved by a separate sigma protocol that bound a *derived* row
   rather than the individual components, so a cheater could make the verifier accept a tag with no secret.
   A separate proof can be satisfied by a different witness from the one that opens the key. In the
   same-witness extension the tag row is appended to the *same* matrix and every ring member carries the *same*
   tag, so the one witness that opens the key also determines the tag; there is no second statement to satisfy.

## Where this lives in the code

- `radix_core/candidate_b/lattice/setmembership.py` — the set-membership proof: `Statement`, `_set_matrix`,
  `prove`, `verify`; the module docstring summarises Figures 7–9.
- `radix_core/candidate_b/lattice/ring_signature.py` — `tag_of` ($T = A' s$), `sign_tagged`, `verify_tagged`,
  `_members` (which builds $(pk_j, T, b_j)$ members), and the `Parameters` dataclass carrying `tag_rows` and
  `class_rows`.
- `radix_testnet/tagged.py` — `TaggedSpend`, `build_tagged_spend`, `verify_tagged_spend`; the module docstring
  is the shortest written statement of the value-binding problem this module serves.
- `radix_testnet/chain.py` — `spent_tags`, the spent-tag registry and the duplicate-tag check in `_check_spend`;
  `payload_tags` is the single tag encoder.
- `radix_testnet/params.py` — `TAG_ROWS = 1` and `CLASS_ROWS = 1`, the shipped shape.
- `tests/test_candidate_b_tagged_ring.py` and `tests/test_candidate_b_tagged_spend.py` — the tagged signature
  and tagged-spend behaviour; `tests/test_tag_is_withdrawn.py` pins the withdrawn construction.
- `experiments/tag_forgery_repro.py` — the reproduced forgery against the withdrawn separate tag proof.
- `docs/SOUNDNESS-PROOFS.md` — claims S1 (spend authority) and S2 (one spend per key); the tag argument is
  lemma L3 in §5.

## Checkpoint

1. What exactly does a ring signature hide, and from whom?
2. Why can a node not detect a double spend by looking at a plain ring signature?
3. What are the two properties every spend must prove, and why must they share one witness?
4. What does the tag prove, and what does it deliberately **not** prove?
5. Monero and this project solve the same conceptual pair of problems. What is the difference that this course
   cares about, and what is a difference that is simply a design decision?
