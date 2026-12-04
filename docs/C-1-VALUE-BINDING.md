# C-1 — value binding and the range proof: the research question, resolved negatively

> **CORRECTED 2026-12-03.** This note's negative result is real for what it actually studies -- **confidential**
> amounts: hiding a value and proving a relation over committed messages is outside this proof system's
> expressible class, because every provable relation there is a product of per-slot constraint sets.
>
> It was read as proving something stronger, that *any* value binding needs the C-1 coin-binding layer. That
> was a non sequitur, and P0-1b is the counter-example: with **public** amounts the condition is a
> statement-level, per-slot-linear one, and a single identically-zero row in the proved matrix enforces it with
> no new assumption. See [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) section 8.2 and [`DECISIONS.md`](DECISIONS.md)
> D14. What this note rules out -- hidden amounts, and C-1 itself -- stands.

**Status: research closed with a negative result and a measured boundary. Nothing here
is wired into consensus, and PLAN.md is unchanged (it is outside this task's write
scope). This document is the C-1 report; `PLAN.md` C-1's "done when" clause — *a written
construction, a soundness argument, and a working proof in both languages* — is **not
met**, and this document says why it cannot be met in this proof system at acceptable
cost, which is the item's research question.**

Outcome reached: **2 (demonstrated impossibility in the current proof system) + 3 (a
proof-of-concept of the only sound variant the system admits, with the gap located)**.
No candidate construction was wired into `chain.py`; no test was weakened or marked
xfail to reach this.

A note on the reading list: `docs/VALUE-BINDING.md` was **not present in the working
tree** when this task started (its P0-1 module and test survive only as
`__pycache__` artefacts), so §1 works from the records that do exist. P0-1's value
binding is a **plaintext-amount** mechanism — a public value-shifted ring so a declared
input value must be a value the opened note actually holds — and it does not hide
amounts. Amounts confidentiality is the C-1 half, and the obstacle below is unchanged by
it.

---

> **Written argument.** [`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) states the reduction chain and its assumptions; this document remains the research question and the obstruction.

**Attack brief.** [`ZK-CONSTRAINTS.md`](ZK-CONSTRAINTS.md) restates this document's obstruction for someone who has not read the repository: what "zero knowledge" means in five different senses here, the five constraints that block confidential amounts, the five routes that could overturn them, and ten falsifiable questions. This document remains the argument; that one is the briefing.

## 1. What the records say, and what they get right

Five documents state the obstacle consistently, and the reader should not have to
re-derive it:

* `docs/PAPER.md` §8 says the range constraint proves a statement about *slot-constant,
  slot-binary* messages while the paper's `ǎ` is a *coefficient-domain* polynomial, and
  that "both are sound; they do not compose"; the two escapes it names are a
  coefficient-wise range proof (a quartic membership condition the quadratic machinery
  does not express) or a link from the committed digit polynomial to its paired value
  that is `Z_q`-linear but not `R`-linear.
* `STATUS.md` "Where the amount path actually stands" (2026-11-10, ninth pass) says both
  reviewers agreed the encoding is coefficient-domain and the slot-constant layer should
  be *retired* rather than extended, and names the bridge as the remaining piece.
* `REVIEW-FINDINGS.md`, ninth pass and the following two sections, contains the measurements: C2's
  trace-pairing identity is exact at the statement level, and its scalar form does not
  survive the challenge (`Tr(c·k) ≠ c·Tr(k)`); the trace code was reverted rather than
  shipped.
* `docs/CONFIDENTIAL-TRANSACTIONS.md` is the paper plan, and already records the two
  routes: carrier/base-4 digit membership, or [25]'s vector layer (Lyubashevsky–Nguyen–
  Seiler, ePrint 2020/1183).
* `docs/ALPHA-SLOTS.md` is the slot-constant layer's specification and states the
  soundness gap it does not answer: "a range proof with an unwritten soundness argument
  is not shippable."
* `audit/AUDIT-1-PROOF.md` F1 (range/carry commitments not in the transcript) was fixed;
  F3 records that `balance.build` cannot produce a witness for **any** balanced spend,
  and that its carry planes mix the coefficient and slot domains. Its own suggestion —
  "keep slot-constant messages and prove the carry slot-wise" — is exactly the
  construction prototyped in §4. The auditor also names what they could not check: the
  SMILE extraction argument itself (`AUDIT-1-PROOF.md` "What I could not check"), which
  is a dependency this document inherits and states.

The records describe the obstacle correctly. What they do not contain is a proof that it
is **not an encoding problem**, and that is the main new content here: §2 proves that no
choice of amount encoding can close the bridge in this proof system, and §3 checks every
premise of that proof numerically at the real parameters.

---

## 2. The theorem: this proof system only proves slot-wise statements

### 2.1 The algebra

`R_q = Z_q[X]/(X^128+1)` at the prototype modulus `q = 4,294,966,337`, with
`ord_256(q) = 4`, splits as

```
R_q  ≅  ∏_{s=1..32} F_{q^4}
```

into 32 irreducible quartic slots (verified in `experiments/value_binding_obstruction.py`;
`docs/C-17-STRUCTURAL.md` established the same decomposition for the automorphism
analysis). Ring addition and multiplication are the **slot-wise** operations, and a
public ring element acts in slot `s` as multiplication by its slot value.

A committed message is an `R_q` element. What can the verifier enforce about committed
messages? Read `setmembership.verify`: every check that mentions a committed message is
one of

1. an `R_q` polynomial identity — a sum of products of committed messages, public ring
   elements and challenges equals a public ring element (the `LinearRelation` primitive
   at `setmembership.py` is multiplication by a public ring element, the α/β terms are a
   quadratic identity, the ring-membership equations are polynomial identities);
2. a slot-local predicate on a *challenge* (the unit checks: `c` and `c'` must be
   non-zero in every slot);
3. an integer bound on **transmitted** elements or on the prover's response `z`
   (l2/infinity norms), and the coefficient-prefix check on the transmitted `h`.

Checks of type 1 decompose: in each slot `s`, the identity becomes a polynomial equation
`P_s` among the slot values of the messages and of the public objects. The public
objects' slot values may differ per slot (a relation's weights are ring elements), so
the per-slot constraint sets need not be equal — but they are **independent**: no
equation contains two different slots. Type 2 is slot-wise by definition. Type 3 constrains the prover's own masking/randomness
choices (and the extracted witness's size), not the committed messages: a transmitted
element pinned by a polynomial identity is a polynomial function of the committed
messages (and if that function is invertible, it reveals them); an element that hides
them is not pinned, so a bound on it constrains nothing hidden.

The class boundary matters and is worth stating: a proof system that can impose a
**Z_q-linear** check directly on the message coordinates — rather than a polynomial
identity — is outside this class. That is not a loophole but exactly the missing
primitive named in §2.4: [15]'s unstructured linear proof. Anything else that checks
hidden messages without a ring identity either reveals them (useless for confidentiality)
or does not bind them (useless for soundness).

**Lemma (decomposition).** Within the SMILE/[2] commit-and-prove family — proof systems
whose verifier checks only `R_q` polynomial identities on committed messages, plus
challenge and norm checks of the kind above — the set of message tuples for which an
accepting proof exists is a product `∏_s S_s` of per-slot constraint sets.

**Proof sketch.** The verification equations are the polynomial identities above and each
decomposes slot by slot. Conversely, the prover's masks, randomness and transcript work
are independent of the committed messages (the response is `y + c·r`, not a function of
the messages), so the honest prover algorithm can be run on any message tuple that
satisfies the per-slot equations; it commits the messages, computes the same `psi`/`omega`
terms, and every ring identity holds because it holds in every slot. The extraction step
that turns an accepting proof back into messages is the one outside this document: it is
C1's unwritten argument, recorded as a limitation in `docs/PAPER.md` §8 and unverified by
`AUDIT-1-PROOF.md`. The constructive direction the corollary below uses does not need it.

### 2.2 Corollary: the paper's amount statement is not a product set

The statement "this committed polynomial `ǎ` is a coefficient-domain base-4 digit
polynomial" has witness set `H = {ǎ = Σ d_i X^i : d_i ∈ {0,1,2,3}, i < 32}`. `H` is
**not** a product of per-slot sets: take two digit polynomials, and for each slot copy
the slot residue from one or the other ("splice"). Because the CRT map is linear and
injective, the spliced tuple is a genuine `R_q` message; its coefficients are not digits
(measured: 200/200 splices are not digit polynomials, and 200/200 pass every per-slot
test — every slot value is one a real digit polynomial has).

Now let `W = ∏_s S_s` be any product set containing `H`. Then `S_s ⊇ projection_s(H)`, so
`W ⊇ ∏_s projection_s(H) ∋` the splice: **every** slot-wise constraint set that accepts
the honest witnesses also accepts a message the range statement must reject. Since the
prover algorithm runs on spliced messages (the proof sketch above is constructive), this
is not merely "a slot-wise test is not enough": it is a soundness break for any extension
of this proof system, however many polynomial identities it adds.

The same splice refutes the integer balance equation. Take two honestly balanced output
pairs `(o1, o2)`, `(o1', o2')` with the same total, and splice **one mask shared by the
pair** into `(o1'', o2'')`: in every slot the pair of slot values comes from one balanced
witness, so the pair is in `∏ projection_s(H_bal)`, while 200/200 spliced pairs are
unbalanced.

So no constraint set in this class can be sound *and* complete for either half of the
paper's statement. This is not a property of base 4, of the digit count, or of the current
parameters: **no encoding whose semantics couples slots can be enforced** by a proof
system of this class, and any encoding whose semantics does not couple slots cannot
enforce one scalar amount across slots (see §4: it gives one amount per slot, i.e. 32
parallel asset units, with no proof that they are equal).

A shorter way to say the same thing, which is the sentence the record already had: the
required relations are `Z_q`-linear, the verifier's relations are `R_q`-algebraic, and
`R_q`-algebraic relations are diagonal in the slot basis. "Z_q-linear but not R-linear"
is exactly "couples slots".

### 2.3 The trace functional does not escape

C2's trace pairing is correct as mathematics: there is a public polynomial `w4` with
`P(w4, m) = Σ 4^i d_i` on slot-domain digits, and it recovers the amount modulo `q`
(C2 recorded this; `experiments/value_binding_obstruction.py` reproduces it 5/5). It
cannot be checked for the same structural reason, in two different ways:

* `P` is a **scalar** `Z_q`-bilinear form. The verifier only ever learns the committed
  message multiplied by the challenge, `c·m`, and `P(w4, c·m)` is a *different* linear
  functional of `m` than `P(w4, m)` for every non-scalar challenge: measured — the two
  functionals are not proportional. That is the recorded failure ("the trace pairing
  does not survive being turned into a scalar check"), independently reproduced here.
* Even the plain evaluation at 4, `ǎ ↦ ǎ(4)`, *is* one coefficient of a public ring
  product: there is a public `a` with `(a·ǎ)_0 = ǎ(4)` for every `ǎ` (checked). But the
  verifier checks whole ring elements, and a ring identity is stronger than a coefficient
  condition: for any non-zero public `w` there is a message with `ǎ(4) = 0` and
  `w·ǎ ≠ 0` (measured for a random `w`; the rank argument below proves it in general).
  The one coefficient-wise check in the protocol, `h[0:4] = 0`, applies to a
  **transmitted** element pinned by the equations, and cannot be steered at a coefficient
  of a hidden message.

### 2.4 What the bridge would have to be

The missing primitive is a proof of **Z_q-linear relations over committed message
coordinates**: given a public matrix `M`, prove `v_1 = M v_2` over `Z_q`, where `v_i` are
the slot-coordinate vectors of the committed messages. Multiplication by a public ring
element is the special case `M` diagonal in the slot basis; the coefficient/NTT transform
is Vandermonde and therefore not of that form. This primitive exists: it is the
*unstructured linear proof* of Esgin–Nguyen–Seiler (ePrint 2020/518, reference [15] in
[25]), and it is what [25] uses to relate coefficient-bit vectors to NTT coordinates.
SMILE, whose Fig. 9 this repository transcribes, is built on [2] and [4] and does not
include it — which is why the bridge is open here and not in [25].

---

## 3. The evidence is executable

`python experiments/value_binding_obstruction.py` prints a JSON report; the normal test
gate runs the same checks at reduced trial counts in
`tests/test_value_binding_obstruction.py` (2.4 s, no proofs). Measured at the prototype
parameters (`q = 4,294,966,337`, `d = 128`, 32 quartic slots):

| Check | Result |
|---|---|
| CRT inverse and slot-wise multiplication | verified on random pairs |
| Digit-polynomial splice: passes every per-slot test | 200 / 200 |
| Digit-polynomial splice: is a coefficient-digit polynomial | 0 / 200 |
| Balanced-pair splice: is unbalanced | 200 / 200 |
| `P(w4, digits) = amount (mod q)` | 5 / 5 exact |
| Challenge-scaled trace is the same functional | **no** (not proportional) |
| `(a·ǎ)_0 = ǎ(4)` for a public `a` | verified |
| Non-zero `w` with `w·ǎ = 0` for every `ǎ(4)=0` | none found; impossible by rank (below) |

The rank fact behind the last row: left multiplication by `w` on `R_q ≅ ∏ F_{q^4}` has
rank `4 · #{slots with w_s ≠ 0}` (a multiple of 4, and 0 only for `w = 0`), so its kernel
has dimension `128 − rank`; the kernel of "evaluation at 4" has dimension 127. A
non-zero `w` would need kernel dimension 127, i.e. rank 1, which is impossible, so no
ring identity has zero set exactly `{ǎ : ǎ(4) = 0}`; `w = 0` makes the identity vacuous,
which is not a check.

The proof-level consequences are pinned in `tests/test_candidate_b_relation_soundness.py`
and `tests/test_candidate_b_slot_amounts.py` (marked slow; real proofs).

---

## 4. The only sound construction this proof system admits (prototype + measured cost)

The corollary leaves exactly one shape: each amount lives in **one slot**. The prototype
is `radix_core/candidate_b/lattice/slot_amounts.py`.

### 4.1 Construction

An amount `a_j ∈ [0, 2^K)` is the slot-0 component of a committed amount message `A_j`
(the other 31 slots are unused padding; nothing reads them). Then:

1. **Range.** `K` committed messages `b_{j,i}` are proven slot-wise binary by the
   existing `b(b-1)=0` constraint (one beta challenge each, no new mechanism). One
   relation, weighted by the CRT idempotent `e` of slot 0,
   `e * (A_j - Σ_i 2^i b_{j,i}) = 0`, makes the slot-0 components agree, so
   `a_j = Σ_i 2^i β_{j,i} ∈ [0, 2^K)`. The idempotent weight is what makes a linear
   relation read one slot: `e*x` vanishes outside slot 0, so `e * (...) = 0` is exactly
   "the slot-0 components agree".
2. **Balance.** One `e`-weighted relation over the amount messages,
   `e * (Σ_in A - Σ_out A - fee * 1) = 0`. In slot 0 this is
   `Σ_in a - Σ_out a ≡ fee (mod q)`; with all amounts below `2^K ≤ q/2` and the supply
   below `q/2`, it is an integer equality, not a wrap. (The fee is public; it is paid per
   amount because it is subtracted in the same slot.)

The relations use the new independent-challenge mode of `setmembership` (§4.4): one
challenge per relation, drawn from the transcript after the commitments and before
`psi`, so a relation's residual cannot cancel another's. There are `n_amounts + 1`
relations, so the legacy shared-challenge mode would be unsound here.

### 4.2 Soundness argument, and what it rests on

Let an accepting proof exist. The SMILE extraction argument returns the committed
messages `A_j`, `b_{j,i}` and commitments' randomness. The `b(b-1)=0` α/β identity then
forces every slot value of every `b_{j,i}` to be 0 or 1 (in a field, `b(b-1)=0` iff
`b ∈ {0,1}`), and the independent-challenge relations force

```
e * (A_j - Σ_i 2^i b_{j,i}) = 0,     e * (Σ_in A - Σ_out A - fee) = 0
```

as `R_q` identities. In slot 0 these are `a_j = Σ_i 2^i β_{j,i}` with `β ∈ {0,1}`, hence
`0 ≤ a_j < 2^K`, and the integer balance equation. The commitment is binding under
M-SIS, so the extracted `A_j` are the committed amounts. The honest direction is
constructive and is built.

This argument rests on, and does not itself supply:

1. **the SMILE extraction argument** (C1's; `docs/PAPER.md` §8 lists it as unwritten, and
   `AUDIT-1-PROOF.md` says it was not checked). Without it the argument establishes an
   equation, not a proof of knowledge;
2. **M-SIS binding** of the BDLOP commitment at the declared parameters (`C-2`);
3. **the α-slot accounting** (C2's per-constraint argument, `docs/ALPHA-SLOTS.md` says it
   is written down but not yet shipped as a soundness proof);
4. **no-wrap**: `2^K ≤ q/2` and a consensus supply cap. The emission schedule totals
   570,093,820 < 2^30 and `q/2 = 2,147,483,168`, so `K = 30` covers every amount once
   (also `docs/PROOF-BUDGET.md` and C2's supply-cap work);
5. **the independent-challenge relation mode** (§4.4), Python-only as yet.

### 4.3 What it is not

* It does not bind the amount messages to the input/output **coins**. The paper does that
  with the auxiliary commitment `t'` and the `c*β_i` recommitment equations (Fig. 12);
  that is a second layer of protocol, not a linear relation, and it is the next piece of
  work if this route is ever taken seriously.
* It cannot prove that one amount is shared by all slots — §2 forbids that. Amount `j`
  is the slot-0 component of `A_j`; the other 31 slots are non-semantic padding. A
  wallet must read the amount from slot 0 and must not attribute meaning to other slots.
* It proves the range of **both** inputs and outputs. If input ranges are induced at note
  creation (every coin's output was range-proven when it was made), the spend proof could
  range-prove outputs only and halve the cost; that induction needs the coin-binding
  layer above, so the measured figures below are the self-contained ones.

### 4.4 A soundness defect found on the way: relations cancelling

The multi-relation soundness gap is worth its own paragraph because *any* future
confidential transaction needs several relations (a decomposition per amount and a
balance equation), and the primitive as implemented checks only their **sum**:

* prover sends `psi_lin = Σ_k Σ_j w_{k,j} a_{k,j}`;
* verifier adds `c * Σ_k (Σ_j w_{k,j} (a - c m) + c*const_k)` to the equation;
* the survivors are `-c² * Σ_k rho_k`, where `rho_k` is relation `k`'s residual.

So `rho_1 = -rho_2 ≠ 0` verifies. `tests/test_candidate_b_relation_soundness.py`
demonstrates this **positively** (the attack test asserts acceptance; flipping it into a
passing rejection would hide the defect), and demonstrates the repair: one challenge
`eta_k` per relation, drawn from the transcript after the commitments and before `psi`,
in the same place the α/β challenges are drawn. The survivors become
`-c² Σ_k eta_k rho_k`, and random `eta_k` force each `rho_k = 0`: for each slot, a
non-zero residual gives one linear equation in the random slot values of the `eta_k`, so
the probability of accidental cancellation is `q^-4` per slot (`~2^-123` by the 32-slot
union bound, the same band as C2's α accounting — this argument is written to the same
depth as that accounting, not audited). The change is opt-in
(`independent_relation_challenges=True`) so every existing caller and the Rust verifier
keep their byte-identical challenge stream; no wire bytes are added. `proof_rust` still
has the sum semantics and would need the same change plus cross-language fixtures before
anything could be wired.

The paper's own construction does the same thing with its `c·β_i` recomitment
challenges: independent random coefficients per equation. This is a known requirement
that the implementation did not yet meet.

### 4.4b Corrections from the 2026-12-04 audit

**The budget denominator was wrong.** The tables and the summary compare against **8,296 B**, but D7 (recorded
2026-12-02 03:24, *before* D9) **withdrew** the 8.3 KB target: its operative row is **≤ 120 KB wire per 2-in/2-out
spend** (`docs/DECISIONS.md:227,235`). Against the operative budget the prototype is
`213,120 / 120,000 = ` **1.78x**, not 25.7x -- and the paper's own confidential transaction (~66 KB wire) is **0.55x**
of it, i.e. *under* the budget, not "8x over" as D9 says. D11 already records that the shipped 2-in/2-out envelope is
2.05x the 120 KB row before any confidential layer, so the honest cost claim is: *the prototype is under 2x the
operative budget on wire, and the current baseline is already 2.05x it*. The 8,296-B comparisons are retained below as
the withdrawn target's arithmetic, not as the decision's basis.

**"Unreachable" is stronger than the evidence.** What is supported is: the paper's coefficient-domain encoding is
inexpressible in the current relation class (a scope-and-cost claim, conditional on SMILE extraction), and the in-system
slot-0 layer exists but is conditional, has no coin binding, is Python-only for its independent-challenge mode, and is
1.78x the operative wire budget. Confidential amounts are *not reached today*, by decision -- they are not proved
impossible for this system.

**The product-set lemma is a sketch, not a theorem.** The universal claim ("every provable relation is a product of
per-slot sets") ignores the coefficient-domain checks the verifier does make (`h[0:4] = 0`,
`setmembership.py:1295`, and the global l2/l-infinity norms, `:1018`), and its constructive half -- "an honest prover
runs on any per-slot tuple" -- is asserted rather than tested. The auditor proposed a counterexample candidate: the
structural committed v-messages of two honest indices are in the product of per-slot projections but have no witness
opening the spliced key. The negative result does **not** depend on the universal form: it depends on the specific
encodings, which is what the experiments measure. `docs/ZK-CONSTRAINTS.md` section 6.1 already records this lemma as
the load-bearing open question; this document overstated it as proved.

**D9's first premise was false when recorded.** D9 says "P0-1 binds every declared value", but P0-1 was broken by
`docs/VALUE-BINDING-REVIEW.md` the next day and fixed as P0-1b (D14). The decision was annotated with that correction in
`docs/DECISIONS.md` on 2026-12-04; the *decision* (amounts stay public) is unchanged because its other two reasons --
recipient unlinkability delivered, and a partial layer being worse than none -- do not depend on the premise.

### 4.5 Measured cost

Each extra committed message is one full `R_q` element in the proof encoding, 512 bytes
at these parameters. The construction adds `K` range messages and one amount message per
amount, so `(K+1)·512` bytes per amount on top of the 21,760-byte baseline proof.
`slot_amounts.cost()` states it, and the slow test asserts the increment on a real proof
is exactly `(range_count + carry_count) * 512`.

| Statement | `K` | added components | added proof bytes | proof bytes | wire bytes (×2.5) | vs 8,296 B (withdrawn target; see 4.4b) |
|---|---|---|---|---|---|---|
| 1-in/1-out (2 amounts) | 30 | 62 | 31,744 | 53,504 | 133,760 | 16.1× |
| **2-in/2-out (4 amounts)** | **30** | **124** | **63,488** | **85,248** | **213,120** | **25.7×** |
| 2-in/2-out, outputs only (range induction) | 30 | 62 | 31,744 | 53,504 | 133,760 | 16.1× |

The `×2.5` is `docs/PROOF-BUDGET.md`'s measured JSON/hex envelope growth (it reports
2.5-2.7×; the lower end is used here so the estimate is not inflated). That document's 8,296-byte target was **withdrawn by D7 before D9 was recorded**; see 4.4b for the operative budget (120 KB), against which the 2-in/2-out prototype is **1.78x**. The 25.7x figure is correct arithmetic against a dead target, which is why it is no longer the decision's basis.

For comparison, the paper's own (2,2) confidential transaction is a 26.49 KB proof
(`docs/CONFIDENTIAL-TRANSACTIONS.md` §6) — roughly 66 KB on the wire, which **fits inside** D7's operative 120 KB row (it is over only the withdrawn 8.3 KB target) — and SMILE's own payment design is not reachable at this repository's
8.3 KB wire figure. The number above is the *only* encoding this proof system admits, and
it is more than an order of magnitude over budget on the wire; that is the honest cost
answer.

The prototype is exercised by real proofs in `tests/test_candidate_b_slot_amounts.py`
(4 tests, measured 129 s with `-n 2`): an honest hidden-amount spend verifies and its
size is exactly the formula; an unbalanced spend is refused; and an amount that is
`q-1` (i.e. `-1`) is refused by the range relation even though
`3 = (q-1) + 4 (mod q)` balances — the test asserts that congruence directly, which is
what isolates the range layer's job from arithmetic that looks balanced mod `q`.

---

## 5. What closing C-1 for real would take, and what it costs

The construction that would give the paper's CT — one scalar amount per coin, digit-range
proven coefficient-wise, balance as a polynomial identity — needs two things this tree
does not have, in this order:

1. **A proof of Z_q-linear relations over committed messages** (the "unstructured linear
   proof" of [15], Esgin–Nguyen–Seiler ePrint 2020/518). With it, the coefficient bits
   are committed as messages, the NTT/Vandermonde relation between the coefficient vector
   and the committed polynomial becomes a provable Z_q-linear relation, and [25]'s
   integer machinery applies: componentwise binaryness, integer addition with carries,
   relaxed range proofs, and `ǎ(4)` as a row of the linear relation.
2. **A fully-splitting modulus** (`q ≡ 1 mod 256` for `d = 128`), because the [15]/[25]
   proofs are stated for fully-splitting rings. This is a **parameter and soundness
   change, not a free addition**: the prototype's `ord_256(q) = 4` was chosen precisely
   so a challenge difference `c - c'` vanishes in a slot with probability `q^-4`
   (`params.py:25-33`, C-17); with 128 scalar slots the extraction soundness figure
   becomes `~q^-1 ≈ 2^-32` unless amplified with Galois automorphisms, which is exactly
   what [15]/[25] do. A new modulus, a re-run of the estimator (C-2), a fresh C-17-style
   structural check for the fully split ring, and a rewritten extraction argument all
   follow.

Measured costs from [25] itself, at its own parameters (`d = 128`, fully split,
`q ≈ 2^30`–`2^32`, target ~128-bit): 11.8 KB for a 32-bit range proof (its Fig. 6), 11.0 KB
for a 32-bit integer-addition proof (Fig. 4), 24.8 KB for a 128-bit addition. A (2,2)
transaction with four range proofs plus the balance additions therefore lands in the
tens of kilobytes of proof — the same order as the paper's 26.49 KB, and several times
the 8.3 KB **wire** target in `docs/PROOF-BUDGET.md` before the 2.5× wire envelope is
applied.

The alternative — keep the current proof system and accept slot-per-amount semantics —
is §4, at ~26× the wire size budget and with a wallet-side amount semantics that is not
the paper's. There is no third option in this architecture: §2 says no encoding trick closes
the bridge, and §3 measures the premises.

**A recommendation for whoever owns the plan:** C-1 should not be scheduled as a
construction task inside the current protocol. The two honest endings are (a) narrow D2
to ring anonymity with public amounts — which P0-1's shifted-ring binding already makes
forgery-proof for public amounts — and record confidential amounts as a separate,
larger research programme that starts with [15]/[25], a fully-splitting parameter set,
and an estimator/structural re-run; or (b) renegotiate `docs/PROOF-BUDGET.md` upward by
at least 3–8× and accept the fully-splitting/ULP work as a multi-month, both-languages,
audited change. Keeping the 8.3 KB budget **and** pursuing the paper's CT is not
achievable with anything reviewed in this tree or in the papers it cites.

A C-1 replacement the plan's owner can paste (this file is outside `PLAN.md`'s write
scope for this task):

> **C-1 (XL) Value-binding / range-proof research — RESOLVED NEGATIVELY.**
> The coefficient-domain bridge cannot be closed in the current SMILE proof system:
> every check it can make on committed messages decomposes over the 32 CRT slots, while
> coefficient-domain digit membership and integer balance couple slots
> (`docs/C-1-VALUE-BINDING.md`). The only in-system construction — slot-0 amounts with
> K binary planes per amount — is sound at statement level and costs an 85,248-byte
> proof for 2-in/2-out, ≈213 KB on the wire: **1.78x** D7's operative 120 KB row (and 25.7x the 8,296-byte target D7 had already withdrawn). The
> paper's construction needs [15]'s unstructured linear proof plus a fully-splitting
> modulus (new modulus, new extraction argument, estimator and structural re-runs;
> ~50–70 KB of proof under [25]'s own measurements). *Decision required:* narrow D2 to
> public amounts and re-scope confidential amounts as a separate programme, or
> renegotiate the proof budget by 3–8× and schedule the [15]/[25] work. No code from
> this item is wired into consensus.

### What a future attempt would need, concretely

1. A decision on D2 and on the proof-size budget *before* any code: the paper's own CT
   does not fit the current budget.
2. A Python statement-level prototype of the [15] unstructured linear proof and [25]'s
   integer-relation framework, over a fully-splitting modulus, against [25]'s published
   sizes; written soundness for the ULP (its extraction uses the weak opening and the
   Galois automorphisms).
3. New parameters: search a prime `q ≈ 2^32` with `q ≡ 1 mod 256`; estimator run (C-2);
   C-17-style automorphism analysis for the fully-split ring (the HAWK lesson applies
   with more force here, because the ring becomes more structured).
4. The paper's Fig. 12 layer: the auxiliary commitment, the recommitment equations,
   and the `c·β_i` products — this is the coin-binding half, and it is a protocol change,
   not a relation.
5. Only then the Rust port and cross-language fixtures; and none of it wired into
   `chain.py` until the extraction argument (C1's), the α/ULP soundness accounting, and
   an independent audit (C-3) exist.

---

## 6. What this document does not claim

* It does not prove the SMILE extraction argument; the decomposition lemma is
  conditional on it, as stated.
* It does not claim the per-slot construction (§4) is shippable: it has no coin binding,
  its wallet semantics differs, it is ~26× over the wire budget, and its soundness
  depends on unwritten arguments that predate this work.
* It does not update `proof_rust`; the independent-challenge mode exists in Python only,
  and no wire format changed. Nothing in this document is consensus-wired.
* It does not modify `PLAN.md`; the suggested C-1 wording is above, for the plan's owner.

## 7. Reproduction

```powershell
python experiments/value_binding_obstruction.py        # §3 report, measured ~22 s, no proofs
python -m pytest -q tests/test_value_binding_obstruction.py   # same, measured 2.6 s
python -m pytest -q tests/test_candidate_b_relation_soundness.py   # real proofs, measured 96 s
python -m pytest -q tests/test_candidate_b_slot_amounts.py         # real proofs, measured 129 s with -n 2
```

Files: `experiments/value_binding_obstruction.py`,
`radix_core/candidate_b/lattice/slot_amounts.py`,
`tests/test_value_binding_obstruction.py`,
`tests/test_candidate_b_relation_soundness.py`,
`tests/test_candidate_b_slot_amounts.py`, and the opt-in mode in
`radix_core/candidate_b/lattice/setmembership.py`.
