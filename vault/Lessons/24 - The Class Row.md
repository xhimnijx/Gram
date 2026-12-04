---
title: The Class Row
tags: [lesson, module-4]
---

# 24 - The Class Row

## What you will be able to do

- Write the shipped proved matrix $M = [A; A'; 0]$ and the shipped member $(pk_j, T, b_j)$, and say what each block is.
- Explain why a member stamped with $b_j = 1$ is not in the image of $M$ — no witness exists, not "hard to find".
- Derive the class filter from the **relaxed** extraction relation $M\cdot s^* = c^*\cdot E_\iota$.
- Show why the *constant* requirement on $b_j$ is load-bearing, using a small zero-divisor counterexample.
- Explain where the class bits come from (the pre-block anchor snapshot) and why the chain discards anything the prover supplies.
- State exactly what P0-1b adds and what it is conditional on (A3), and name the Python boundary, the chain derivation and the latent Rust gap.

## Before you start

- [[20 - The Extraction Theorem]] (the reduced extraction relation) and [[21 - Tags, Units and Zero Divisors]] (units and zero divisors).
- [[22 - What Value Binding Means]] (the problem) and [[23 - The Shift That Failed]] (the retired construction).
- [[The Set Membership Proof]] and [[The NTT and the Quartic Decomposition]] — the ring and its 32 quartic slots, where zero divisors come from.

## Why this matters

This is the fix the chain actually runs. Everything else in the module is context: Lesson 22 is why a value binding is needed, Lesson 23 is the construction that failed, and this lesson is the replacement. Its shape is small — one extra row of zeros and one constant per ring member — but it is the difference between a spend that can invent value and one that cannot.

It is also a lesson in what "fixed" means. The zero row is exact algebra: a statement stamped $1$ has no witness, so no proof can exist for it. But turning "a proof was accepted" into "a witness exists and was opened" is SMILE's extraction theorem, which this project assumes rather than proves. So the honest sentence is not "value binding is assumption-free"; it is "value binding adds no new assumption beyond the extraction theorem the scheme already relies on." [[25 - The Soundness Proof Tour]] puts that sentence in the full proof; this lesson builds the mechanism.

## The idea in one paragraph

Add one row of zeros to the matrix the proof is made over. Each ring member gets a stamp on that row, computed by the verifier from the ledger: zero if the ledger records a note of the declared value under that member, one if it does not. A row of zeros always multiplies to zero, so a member stamped one has a component that can never appear in anything the proof can produce — it is outside the image, and no witness opens it. The proof opens exactly one member. Therefore the opened member must be stamped zero, which means it is a member the ledger records at the declared value. The declared value has become part of what the proof opens.

## One row, and what it does

The retired construction changed the keys; this one changes the matrix. The shipped proved matrix is

$$M \;=\; \begin{bmatrix} A \\ A' \\ 0 \end{bmatrix},$$

with $A$ the $k = 4$ key rows, $A'$ the $k' = 1$ tag row, and one identically zero row. A ring member is no longer just a key: it is

$$E_j \;=\; (\,pk_j,\ T,\ b_j\,),$$

the key, the published tag, and the member's **class component** $b_j$ — a constant polynomial, $0$ or $1$. There are 1,024 such members at depth $2 = 32^2$.

The image argument is one line. For *every* witness vector $w$,

$$(M\cdot w)_{\text{last}} \;=\; 0,$$

because the last row is zero. A member with $b_j = 1$ has last component $1 \ne 0$, so $E_j$ is not in the image of $M$: **no witness exists for it, short or long**. This is stronger than "finding one is hard"; it is the algebra of a zero row. That is why the class row is sometimes introduced as "exact algebra rather than a hardness assumption" — a statement about whether one fixed statement is satisfiable. The link to *accepted proofs* still goes through extraction, which is where A3 enters.

The shipped numbers: with 6 proved rows the masking width is $W = \kappa + \lambda + (k + k' + 1) + 2m + 1 = 10 + 10 + 6 + 4 + 1 = 31$, and an encoded proof is **23,296 bytes**. The published 512-byte tag brings a tagged proof to **23,808 bytes**; the class row's contribution to the proof is the $W$ step from 30 to 31, i.e. **768 bytes** (22,528 → 23,296).

## The statement the verifier derives

For each input with declared value $V$ and referenced ring $(P_1,\dots,P_{1,024})$, the verifier derives one component per member:

$$b_j \;=\; \begin{cases} 0 & \text{if the anchor ledger records a note of value } V \text{ under } P_j,\\ 1 & \text{otherwise,}\end{cases}$$

and checks that input's signature against the ordered member sequence $E_j = (P_j, T, b_j)$ under $M$. Two details make this a consensus rule rather than a suggestion:

- **The anchor snapshot is taken before the block.** `Chain._apply` calls `note_values()` once, before the first transaction, and passes that same map to every transaction's `_check_spend`. A block's earlier outputs cannot change the statement a later transaction in the same block is verified against, so every transaction is judged against the state it was anchored to. The map itself is a projection of the ledger's `outputs` (Lesson 22); it is derived state, not a persisted claim.
- **The verifier never accepts a statement from the spend.** `tagged.value_bound(spend, note_values)` rebuilds `class_bits` from the referenced rings, the declared `input_values` and the ledger, and sets `proof_rings` to `None`. `_check_spend` verifies that object, not the one the builder recorded. The wire envelope carries ring references, values, outputs, fee, signatures and tags — never class bits and never `proof_rings` — so a peer has nothing to supply even if it wanted to.

Several inputs are bound independently: each input's components come from *its own* declared value and the same anchor snapshot. The "tags within one transaction must be distinct" rule keeps one key from being counted twice.

## The extraction argument, on the zero row

[[20 - The Extraction Theorem]] gave SMILE's extraction result: a rewinding extractor turns an accepted proof into a witness $s^*$ satisfying the **relaxed** relation

$$M\cdot s^* \;=\; c^*\cdot E_\iota,$$

where $\iota$ is the opened index and $c^* = c' - \tilde c'$ is the difference of two distinct first-challenge draws. The relation is scaled by $c^*$; it is not $M\cdot w = E_\iota$.

Write that block-wise. The zero block of $M$ multiplies $s^*$ to zero, and the right-hand side's last block is $c^*\cdot b_\iota$, so

$$0 \;=\; c^*\cdot b_\iota.$$

Now use the two facts about $b_\iota$: it is a **constant**, and it is $0$ or $1$. In $R_q \cong \prod_{i=1}^{32} F_{q^4}$, the constant $1$ is the identity, hence a unit; so $c^*\cdot 1 = 0$ forces $c^* = 0$. The extractor excludes $c^* = 0$ (the project quotes $\approx 2^{-181}$ from the challenge-space size). Therefore $c^* \ne 0$ and $b_\iota \ne 1$, so $b_\iota = 0$: the ledger records the opened member at the declared value.

That is the whole filter. Note what it does **not** need: $c^*$ does not have to be a unit for this step. It only has to be non-zero, and the constant $1$ is a unit on its own. The unit condition on $c^*$ becomes load-bearing for the tag in [[25 - The Soundness Proof Tour]], not here.

**The prior error, recorded.** An earlier write-up of this project asserted the stronger relation $M\cdot w = E_\iota$ and concluded that the class row needed "no hardness assumption". Both were wrong (review, 2026-12-03). The relaxation is real, and the bridge from "a proof verifies" to "a witness relation exists" is knowledge soundness — assumption A3, which the scheme already relies on for the ring signature itself. The conclusion survived; the claim about assumptions was reduced. That correction is why this lesson keeps saying "no *new* assumption" rather than "no assumption".

## Why constant is load-bearing

Drop the constant requirement and the filter breaks. Suppose $b_\iota$ could be an arbitrary polynomial. The ring decomposes as a product of 32 fields, and $R_q$ has zero divisors: polynomials that vanish in some slots and not others. Pick $c^*$ that is zero in slots 1 and 2 but non-zero elsewhere, and $b_\iota$ that is non-zero in slots 1 and 2 but zero elsewhere. Their product is zero in every slot, so

$$0 = c^*\cdot b_\iota$$

holds while $b_\iota \ne 0$ — the equation no longer forces the stamp. A member whose class should have been $1$ could pass the relaxed check with the right zero-divisor challenge.

A **constant** $b_\iota$ cannot do this. The only constants are $0$ and $1$; $0$ is the legitimate answer and $1$ is a unit, so $c^*\cdot 1 = 0$ forces $c^* = 0$, which the extractor excludes. The constant requirement is exactly what converts "a product is zero" into "one factor is zero". [[21 - Tags, Units and Zero Divisors]] covers units and zero divisors in more depth; the toy example below makes the counterexample concrete.

Because of this, the Python API refuses any class component that is not the constant $0$ or $1$ (`ring_signature._members`), and the encoding matters: in coefficient order the constant $1$ is $(1,0,\dots,0)$, **not** the all-ones vector $(1,1,\dots,1)$, which is the polynomial $1 + X + \dots + X^{127}$ and is refused. The chain derives only constants, so the rule costs it nothing.

## What it adds, and what it is conditional on

**What it adds: nothing new to the assumption list.** The class row is a statement-level linear constraint on a row that is identically zero. L2 (this lesson's argument) uses A3 for extraction and A1 to exclude the extractor's M-SIS branch — both already needed for the ring signature and the tag. There is no new lattice problem, no new hardness estimate, no new parameter. The zero row is free algebra.

**What it is conditional on:**

- **A3, SMILE knowledge soundness.** The algebra says "no witness for a member stamped $1$". Turning that into "an accepted spend must have opened a member stamped $0$" requires the extractor. If A3 failed, P0-1b would fail — and so would the ring signature itself, which is a larger failure.
- **The constant and derivation invariants.** $b_\iota$ must be a constant (enforced at the API boundary and by the chain's derivation) and the bits must come from the anchor snapshot, not from the spend. These are implementation invariants, not cryptographic assumptions, but they are load-bearing in the same way.
- **The ledger's value classes being correct.** They are derived from `outputs`; the audit's F8 finding records that this derivation and the checkpoint/reorg paths were checked clean. A state-only checkpoint restore is a documented trust anchor, not a proof.

**What it does not do:** it does not hide amounts (D9: amounts are public); it does not enlarge the effective anonymity set beyond $n_V$ (the holders of the declared value); it does not bind outputs to inputs beyond the balance identity; and it does not make the ledger's value class secret.

## Three boundaries: Python, the chain, and Rust

The mechanism is only as good as the three places that enforce it.

1. **Python, the API.** `ring_signature._members` builds the proved member list from `(key, tag, class_bits)` and rejects any component that is not the constant $0$ or $1$, with an error naming `docs/CONSENSUS-SPEC.md` §8.2. `verify_tagged` calls `_members`, so a non-constant statement is refused by the verifier, wrapped as a `False`. This is the boundary the 2026-12-03 review found open.
2. **The chain, the derivation.** As above: `tagged.value_bound` discards the spender's `class_bits` and `proof_rings` and rebuilds them from the anchor ledger; `_check_spend` verifies the rebuilt object. `TaggedSpend.class_bits` is never serialised. `verify_tagged_spend` returns `False` if class rows exist and no components were derived, so there is no fall-back to a caller-supplied statement.
3. **Rust, the latent gap.** The Python wrapper around the Rust backend checks constancy (`rust_backend._class_components_are_constants`) and fails closed, and the Rust prover entry point rejects non-constants. But the **raw** Rust verifier binary has no class-row concept at all: it receives ring members as plain vectors of polynomials and cannot tell which component is a class component. The 2026-12-04 review reproduced this: a genuine Rust proof over a decoy whose class component was $X$ was accepted by the raw verifier, while the Python wrappers rejected it. The chain is safe because it always derives the bits and goes through the wrapper; the gap is latent, and `docs/SOUNDNESS-PROOFS.md` §8 item 10 records it. Fixing it belongs in the Rust entry points.

## Worked example

**(a) The zero row in a toy ring.** Take $q = 17$ and the ring $R = \mathbb{F}_{17}[X]/(X^2+1)$. Since $17 \equiv 1 \pmod 4$, $X^2 + 1$ splits: $4^2 \equiv -1$ and $13^2 \equiv -1 \pmod{17}$, so by the Chinese remainder theorem

$$R \;\cong\; \mathbb{F}_{17}\times\mathbb{F}_{17}, \qquad f \mapsto (f(4), f(13)).$$

A constant is a pair $(c,c)$: constant $0$ is $(0,0)$, constant $1$ is $(1,1)$. Here is a non-constant idempotent: the polynomial $e = 15X + 9$ evaluates to $15\cdot 4 + 9 = 69 \equiv 1 \pmod{17}$ at $4$, and to $15\cdot 13 + 9 = 204 \equiv 0 \pmod{17}$ at $13$, so $e \leftrightarrow (1,0)$.

Now choose the challenge difference $c^* = (0,3)$ — a zero divisor, zero in the second slot — and the stamp $b = e = (1,0)$. Then

$$c^*\cdot b = (0,3)\cdot(1,0) = (0,0) = 0,$$

even though neither factor is zero. That is the failure mode the constant requirement excludes. If instead $b$ is the constant $1 = (1,1)$, then $c^*\cdot b = (0,3) \ne 0$, so $b = 1$ really does force $c^* = 0$. **This is exactly why the filter needs constants**: a non-constant stamp can be hidden by a zero-divisor challenge, a constant one cannot.

**(b) A derived statement on the real ledger.** Suppose the attacker's key holds 1 atom, the spend declares $V = 1{,}000{,}000{,}000$, and the ring is the attacker's key plus 1,023 decoys. The chain derives $b = 1$ for the attacker's key and $b = 1$ for every decoy that has never been paid 1,000,000,000 atoms. If no ring member holds $V$, every component is $1$: the statement has no openable member, and the prover refuses. If some member does hold $V$, its component is $0$ — but the attacker does not know its secret, so it cannot open it either.

**(c) The attacker's best move still fails.** The attacker can build a proof over a statement they choose, e.g. all-zero class components ("the ledger says every member holds $V$"). That statement *is* satisfiable by their own witness, so the prover produces a genuine proof. The chain derives the honest statement (the attacker's member gets $b=1$), and the real verifier rejects: this is the `tests/test_testnet_inflation_regression.py` scenario. The attacker cannot produce a proof for the statement the chain will check.

**(d) The sizes.** At $k = 4$, $k' = 1$, class rows $1$ and depth $2$: 6 proved rows, $W = 31$, proof 23,296 bytes, tagged proof + 512-byte tag = 23,808 bytes. The class row itself adds 768 bytes of proof — a small price for a binding that does not rest on a new hardness assumption.

## Exercises

1. Write $M$ and $E_j$ from memory, and count the rows at the shipped parameters. Which block is identically zero, and why does that matter?
2. Show that $(M\cdot w)_{\text{last}} = 0$ for every $w$. Then explain why a member with $b_j = 1$ has no witness — and why that argument does not, by itself, say anything about an *accepted proof*.
3. In the toy ring $R = \mathbb{F}_{17}[X]/(X^2+1)$, verify that $15X+9 \leftrightarrow (1,0)$ and $2X+9 \leftrightarrow (0,1)$ under evaluation at $4$ and $13$. Find another pair $(c^*, b)$ with $c^*\cdot b = 0$ and $b$ non-constant, and show $b = 1$ forces $c^* = 0$.
4. Suppose a chain derived class bits from the live ledger *during* a block, so a transaction's output could change a later transaction's statement. What could a miner do with a block of two transactions, and why is the pre-block snapshot the fix?
5. Run `python -m pytest -q tests/test_soundness_class_component_boundary.py`. Report what each test pins. Which test would catch a non-constant component in the raw Rust verifier, and why can the Python tests not catch it?
6. Explain the difference between "the zero row is exact algebra" and "value binding is assumption-free". Where does A3 enter, and what fails if it is false?
7. A peer sends a `TaggedSpend` carrying its own `class_bits`. Trace what the chain does with them. What property of the statement derivation prevents the peer from choosing the statement its proof is checked against?

## Answers

1. $M = [A; A'; 0]$: $4 + 1 + 1 = 6$ rows at the shipped parameters. $E_j = (pk_j, T, b_j)$: 4 key polynomials, the 1 tag polynomial, and 1 class polynomial — 6 in all. The last block is identically zero, so any member whose class component is non-zero on it is outside the image of $M$.
2. The last row of $M$ is zero, so the last component of $M\cdot w$ is $\sum_i 0\cdot w_i = 0$ for every $w$. A member with $b_j = 1$ has last component 1, so it cannot equal $M\cdot w$ for any $w$: no witness. That is a statement about satisfiability of a fixed statement. To go from "the verifier accepted a proof" to "some witness was used", one needs knowledge soundness (A3), because a proof is not a witness; extraction is what produces one.
3. $(15X+9)(4) = 60+9 = 69 \equiv 1$, $(15X+9)(13) = 195+9 = 204 = 12\cdot 17 \equiv 0$; so $(1,0)$. $(2X+9)(4) = 17 \equiv 0$, $(2X+9)(13) = 26+9 = 35 \equiv 1$; so $(0,1)$. For another pair: $c^* = (0,5)$ and $b = (1,0)$ give $(0,0)$ with $b$ non-constant. If $b = 1 = (1,1)$, then $c^*\cdot b = (0,5) \ne 0$, so $c^*\cdot 1 = 0$ implies $c^* = 0$.
4. The miner could put transaction 1's output to a planted key and transaction 2's spend of that key in one block. Judged against a live ledger, transaction 2's value class would include transaction 1's output, so the derivation would stamp the planted member 0 and hand the attacker an openable member — a one-block inflation. The pre-block snapshot means both transactions are judged against the same anchor state, so an earlier output cannot rewrite a later statement. (The mempool refuses the second transaction at the tip, but a miner building a block directly is the threat.)
5. The tests pin: a constant $0$ or $1$ is accepted; the all-ones vector is **not** the constant encoding and is refused; any higher coefficient, a value outside $\{0,1\}$, a wrong length, and `None` are refused; the prover refuses a non-constant component before any work. None of them can catch the raw Rust verifier because the Python tests never cross that boundary; the review did, by building a genuine Rust proof over $b = X$ and asking the raw binary. The wrapper test catches the wrapper; the raw binary has no class concept to test.
6. "The zero row is exact algebra" means: for a *given statement*, a member stamped 1 is unsatisfiable — no witness of any length exists. "Value binding is assumption-free" would mean: no cryptographic assumption is needed to conclude that an accepted spend opened a 0-stamped member. That is false: the conclusion needs the extractor (A3), which is not proven in this repository. The class row adds no *new* assumption, but it inherits the existing one.
7. `tagged.value_bound(spend, note_values)` ignores the supplied `class_bits`: it recomputes them from `spend.rings`, `spend.input_values` and the anchor `note_values`, and clears `proof_rings`. The chain then verifies the rebuilt spend. The statement derivation is a function of the ledger and the spend's *references and declared values*, never of a prover-supplied statement, so the peer cannot choose the statement its proof is checked against — it can only choose what it signs, which is what the signature is for.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring_signature.py` — `Parameters.extended` builds $[A; A'; 0]$; `_members` builds $(pk_j, T, b_j)$ and rejects non-constant class components; `sign_tagged` / `verify_tagged` are the tagged API.
- `radix_core/candidate_b/lattice/value_binding.py` — `class_component`, `class_components`, `class_rings` (the derivation); the retired shift above the divider is history.
- `radix_testnet/params.py` — `CLASS_ROWS = 1`, `TAG_ROWS = 1`.
- `radix_testnet/tagged.py` — `build_tagged_spend` (prover side, with the ledger), `value_bound` (the chain-side derivation, discarding the spend's own bits), `verify_tagged_spend`.
- `radix_testnet/chain.py` — `note_values()`; `_check_spend` (calls `T.value_bound` then verifies, line ~2022); `_apply` (the pre-block snapshot, line ~2795).
- `radix_testnet/rust_backend.py` — `_class_components_are_constants`, `verify_tagged_spend`, `prove_tagged`; the raw `proof_rust/src/bin/verify_request.rs` has no class-row concept (the latent gap).
- `docs/CONSENSUS-SPEC.md` §8.2 — the normative rule; `docs/SOUNDNESS-PROOFS.md` §4 (L2) and §8 item 10; `docs/DECISIONS.md` D14.
- Tests: `tests/test_soundness_class_component_boundary.py`, `tests/test_value_binding_is_fixed.py`, `tests/test_testnet_inflation_regression.py`, `tests/test_candidate_b_tagged_ring.py`.

## Checkpoint

1. What are the three blocks of $M$, and what are the three parts of a member? How many rows at the shipped parameters?
2. Why is a member stamped $1$ unsatisfiable, and why is that not yet the full soundness statement?
3. Derive $0 = c^*\cdot b_\iota$ from the relaxed relation, and finish the argument for $b_\iota = 0$.
4. Give the zero-divisor counterexample that shows why $b_\iota$ must be constant.
5. Where do the class bits come from, and why does the chain not accept them from the spend?
6. Why does P0-1b claim "no new assumption", and what is that claim conditional on?
