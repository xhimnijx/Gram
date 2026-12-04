# Soundness proofs: what is proven, what is assumed, and what is still open

**Status: written, not reviewed.** PLAN item C-5 asks for *written* soundness proofs *reviewed by an external
cryptographer*. This document is the writing. The review has not happened, so nothing here is an audit and no wording
on the site or in `STATUS.md` may call it one. Every claim below names its assumption and every gap is listed in §8
rather than left to be discovered.

**Scope.** This covers the shipped spend path — ring membership, the spent tag, and the value-class row (P0-1b) — plus
the slot-amount range/balance layer, which is **implemented but not wired into consensus**. The retired shift-based
construction is not discussed; it is broken and its record is [`VALUE-BINDING-REVIEW.md`](VALUE-BINDING-REVIEW.md).

**Relationship to the other documents.** [`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md) is the research argument about
what this proof system cannot express; [`REVIEWS-2026-12-03.md`](REVIEWS-2026-12-03.md) §3 is the correction of the
extraction argument; [`FORMAL-ARITHMETIC.md`](FORMAL-ARITHMETIC.md) is the machine-checked arithmetic. This document is
the reduction chain: **assumption → lemma → lemma → theorem**, with the exact step that uses each assumption.

---

## 0. The three claims being proven

| | Claim | What would break it |
|---|---|---|
| **S1** | **Spend authority (conditional on A1 and A3).** An accepted spend either implies a short secret for the opened member, or yields a solution to the binding relations (the extractor's M-SIS branch, which A1 rules out); conditioned on that, the member opened is one the anchor ledger records at the declared value. The extracted relation is the **relaxed** one (`A_ext·s* = c*·E_ι`), not `A·s = pk_ι`: see L1 and the correction recorded there. | A proof accepted for a statement where neither the witness relation nor the M-SIS branch can hold (a forgery). |
| **S2** | **One spend per key.** The tag is a function of that same secret, so a second spend of the same key produces the same tag; the chain refuses a tag it has already recorded. | Two accepted spends of one key with different tags, or a tag decoupled from the opened key. |
| **S3** | **Conservation** (committed-message layer only, unwired). A transaction's *committed* input amounts equal its committed output amounts plus the fee, as integers. There is no coin binding (§6): the messages are not tied to the notes they claim to spend. | A spend whose amounts balance modulo `q` but not as integers — the "mint" case. |

S1 is what P0-1b is about. S2 is the tag. S3 exists only in the unwired layer and is stated for completeness.

**The general shape of the argument.** In each case: *if a proof verifies, then an extractor that can rewind the
prover outputs a witness for the statement; the verifier's extra algebraic checks constrain that witness; the constraints
have no solution outside the legitimate set except with negligible probability.* The first clause is SMILE's knowledge
soundness and is **not proven in this repository**; it is assumption **A3**. Everything this document adds is the second
and third clauses.

---

## 1. The system, precisely

**Ring.** `R_q = Z_q[X]/(X^128 + 1)` with `q = 4,294,966,337`, a prime. `ord_256(q) = 4`, so `R_q ≅ ∏_{s=1..32} F_{q^4}`
— 32 quartic slots. Ring multiplication is slot-wise. Verified by `FORMAL-ARITHMETIC.md` checks M1–M2, F1–F4.

**Matrices.** `A ∈ R_q^{k0 × ℓ}` (the key rows), `A' ∈ R_q^{k' × ℓ}` (the tag rows), and for the class-row
configuration the proved matrix is

```
A_ext = [ A ; A' ; 0 ]        (k0 + k' + class_rows rows, class_rows = 1)
```

The third block is **identically zero**. This is the whole point of P0-1b: a member stamped with a non-zero component
there is not in the image of `A_ext` at all.

**Statements.** A `Statement` is `(matrix, keys, depth)` where `keys` are the ring members, each member being the
concatenation `pk_j ‖ T ‖ b_j` — the key, the anchor's tag, and the class component (a constant 0 or 1). The ring has
`1,024 = 32^depth` members at `depth = 2`.

**Commitment.** The BDLOP commitment `(t; u) = (B; b)·s + (0; m)`, hiding under Module-LWE and binding under Module-SIS
(`bdlop.py`). It commits to the **message block of the relation** — the per-slot amount and bit messages, the
quotient/carry messages and the mask images -- not to the ring secret `s`, which is the witness used to form responses.
The earlier version of this paragraph said the proof commits `s` and the masks; the review showed the committed
messages are the statement's, and the masks are only transmitted as responses.

**Proof.** `Proof(commitment t, response z' and z, h, omega, challenges c and c')` — SMILE Fig. 9, with the
transcript also absorbing the prover's `w`, and with the transcript
absorbing the statement digest, the message, the commitment head, and (when present) the range and carry commitments
**before** `c'` is drawn.

**What `verify` checks.** `setmembership.verify`, in order:

* **V1 shapes** — dimensions of every vector match the parameters.
* **V2 norms** — l2 and l∞ bounds on both responses (`response_bound_infinity`, `_response_bound`).
* **V3 units** — `c` and `c'` are units in every slot (`_is_unit`). Without this, a slot where `c` is a zero divisor
  makes a constraint vacuous (an earlier review finding).
* **V4 challenge derivation** — every challenge is drawn from a SHAKE256 transcript over the statement digest, the
  message, the commitment head, and the range/carry commitments in the prover's exact order.
* **V5 the polynomial identity** (Fig. 9 lines 10–13) — one `R_q` equation among the transmitted `f` values, the
  challenges, and the matrix.
* **V6 α/β slot checks** — for the range configuration, each committed bit `b` satisfies `b(b−1) = 0` in the slot the
  α challenge names.
* **V7 relations** — the `LinearRelation` primitive, either in the legacy summed mode or with one independent challenge
  per relation (`independent_relation_challenges=True`).
* **V8 tag** — **not in this list.** `verify_tagged` folds the tag `T` into each member of the statement and calls
  `setmembership.verify`; the tag equation is checked there, not by a `tag_keys` argument (which raises by design). The
  earlier version listed a V8 inside `verify` that does not exist.

**Machine-checked arithmetic.** The slot map, CRT inverse, NTT and the parameter identities are covered by
`FORMAL-ARITHMETIC.md` (checks M1–M2, F1–F4, C1–C5, N1–N5, R1–R4, S1–S3). This document *uses* that; it does not
re-derive it. The one defect that document recorded (D1) is **fixed** and lives in `balance.py` (coefficient-domain
carry), not in the slot-amount layer; `python experiments/formal_arith/verify_arithmetic.py` reports all selected checks
passing. An earlier version of this paragraph described D1 as an open slot-amount-layer defect.

---

## 2. The assumptions, and exactly where each is used

| | Assumption | Used by | Breaks if |
|---|---|---|---|
| **A1** | **M-SIS binding**, at two *different* instances: the key rows `A` (512×1664, **2^158.0** classical) for opening uniqueness (L3), and the BDLOP commitment relation B0 (1280×3968, **2^153.9** classical) for commitment binding (L1's M-SIS branch). They are not interchangeable; the review found an earlier version of this table quoting the B0 figure for both. | L1 → L2, L3 | Both figures are generic-attack estimates (±15-bit band); a structural attack would void them (C-17 is the study of that risk). Evidence: `vectors/estimator-sis.json` (labels `A` and `B0`), `ESTIMATOR`. |
| **A2** | **M-LWE hiding** (needed for the ZK claim, not for soundness). | Not used below | — |
| **A3** | **SMILE knowledge soundness**: a rewinding extractor yields `s*` with `M·s* = c*·E_ι`. **Not proven in this repository** (`docs/PAPER.md` §8). | L1 | Anything that breaks the paper's extraction. This is the load-bearing external assumption. |
| **A4** | **Fiat–Shamir in the random-oracle model** (SHAKE256). | V4, and the extraction's challenge differences | A transcript collision, or a mismatch between prover and verifier absorptions. |
| **A5** | **Rejection sampling** hides the abort distribution (the paper's lemma). It is a **prover-side** device: the verifier is deterministic and never samples, so soundness does **not** use A5 — only ZK does. | ZK only | A leak of the abort distribution (a ZK break). Measured mean 4.25 attempts; `C-10` shows the timing channel is negligible for honest keys. |
| **A6** | **α-slot accounting** — the per-constraint probability argument for the range rows. **Not written** (`docs/ALPHA-SLOTS.md` says the argument is unwritten; the 2026-12-04 V2 review, finding C1, corrected an earlier 'written but not audited' status). | L4 | A defect in the accounting. |
| **A7** | **No-wrap arithmetic for the unwired slot layer** — `K = 30`, every amount `< 2^30`, and every per-transaction sum of committed amounts stays below `q/2`; the supply cap `570,100,000` is a consensus check. **What consensus enforces today is weaker:** `MAX_ATOM = q//2 = 2,147,483,168` per output, and there is no per-transaction sum bound — so A7 is a caller invariant of the slot layer (it refuses ≥`2^30`), not a consensus fact. The review found an earlier version claiming all of it as "checked by consensus". | L4 | A committed amount or sum reaching `q/2`; then a congruence is not an integer equality. The layer is not wired, so no shipped path relies on it. |

**A3 is the honest weak point.** Every claim below is conditional on it, and it is exactly the thing an external
cryptographer would have to write or refute. This document does not reduce it to anything smaller.

---

## 3. Lemma L1 — extraction yields a witness relation (corrected form)

**Statement (as the paper states it).** SMILE's Theorem B.1 is a forking lemma over pairs of accepting transcripts
that **share the first challenge `c'` and differ in the final challenge `c`**; the relation is scaled by the
*first*-challenge difference `c* = c' − c~'`, and the extractor also has to handle the invertibility of the
final-challenge difference `c − c~` (pp. 37-38) and its heavy-row events. It outputs **either** the relation below
**or** a solution to M-SIS for the commitment B0. This document uses the relation branch, and A1 excludes the
M-SIS branch; the repository does not re-prove either. Extending the argument to the extended statement
`[A; A'; 0]` is a row-wise extension of the paper, not a printed theorem; the added unit checks on `c`/`c'`, the
ring digest inside the `c'` hash, and the extra l-infinity checks are the project's additions and sit outside
the paper's theorems. (This paragraph corrects an earlier description that had the forking pairs backwards.)

```
A_ext · s* = c* · E_ι
```

where `E_ι` is the `ι`-th proved member (`pk_ι ‖ T ‖ b_ι`). This is the **relaxed** relation: the right-hand side is
scaled by `c*`, not equal to `E_ι`.

**Proof.** This is SMILE's extraction theorem (ePrint 2021/564); the repository transcribes its verifier and its
challenge spaces, and the extraction is not re-proven here. What this document adds is the *use* of the relation and the
handling of the relaxation.

**Prior error, recorded.** An earlier write-up of this project asserted the stronger `A_ext·w = E_ι` and concluded that
the class row needed "no hardness assumption". Both were wrong (review, 2026-12-03): the relaxation is real, and the
bridge from "a proof verifies" to "a witness relation exists" is knowledge soundness, which needs A1. The spec and the
code comments were corrected. **The conclusion survives; the claim about assumptions was reduced.** This is the single
most important correction in this document's history and it is why §2 exists.

---

## 4. Lemma L2 — the class row binds the declared value (P0-1b)

**Statement.** Suppose L1 holds for an accepting spend whose statement is built over `A_ext = [A; A'; 0]` with one class
row, and whose members carry class components that `_members` has validated to be the **constants** 0 or 1. Let `b_ι` be
the component of the extracted index. Then `b_ι ≠ 1` except with probability at most the extractor's `c* = 0` event.

**Proof.**

1. Write the extracted relation block-wise. The zero row block of `A_ext` multiplies `s*` to zero, so the class block of
   the relation reads

   ```
   0 = c* · b_ι .
   ```

2. `b_ι` is a **constant** polynomial — `0` or `1` — because `_members` refuses any other component (and the chain
   derives the component from the ledger as a constant). In `R_q ≅ ∏ F_{q^4}`, a constant is a unit iff it is non-zero
   in every slot; `1` is a unit. So `c* · b_ι = 0` with `b_ι = 1` forces `c* = 0`.
3. `c* = 0` means two identical `c'` draws. For this challenge distribution the extractor excludes that event; the
   review quotes ≈2^-181. Conditioned on `c* ≠ 0`, therefore, `b_ι = 0`.

**Why the constant requirement is load-bearing.** If `b_ι` were an arbitrary polynomial, a **zero-divisor** `c*` could
satisfy `c*·b_ι = 0` in a slot without forcing `b_ι = 0` there — the relaxation would hide the stamp. `verify_tagged`
accepted any polynomial as a class component until the review found it; it now refuses anything but the constant 0 or 1
(`_members`). The chain always passes constants, so the change costs nothing and closes a stated trust boundary.

**What L2 gives, and what it does not.** It gives: *the member the spender opened is one the anchor ledger records as
holding the declared value.* It does **not** give that the value is the note's value in some other sense — with public
amounts there is nothing else for it to be. It does not give anonymity (`n_V` is what it is), and it does not make the
ledger's value secret.

---

## 5. Lemma L3 -- the tag binds the spend to the opened key (S2), corrected 2026-12-03

**Statement (corrected).** For an accepted tagged spend, the extracted witness `s*` satisfies `A·s* = c*·pk_ι` and
`A'·s* = c*·T_ι` for the same `ι` and the same `c*`. **Conditioned on `c*` being a unit in every slot**, the tag is a
function of the opened key and the chain's spent-tag registry refuses a second spend. If `c*` is a zero divisor -- zero in
some slot -- the tag can differ in those slots, and the earlier version of this lemma did not say so.

**Proof.**

1. The tag rows are appended to the matrix (`A'`), and every member carries `T` in the same position. L1 gives one `s*`
   satisfying the whole block, so the same `s*` satisfies both the `A` block and the `A'` block (relaxed by the same
   `c*`).
2. **The tag is determined only where `c*` is invertible; a differing tag has two shapes.** Suppose a second accepted
   spend opens the same `pk_ι` with a different tag `T' ≠ T`. Subtracting the two relations gives
   `A'·(s* − c*·s) = c*·(T' − T)`, where `s` is the honest secret (`pk_ι = A·s`). This is *inhomogeneous*, so it is not
   an M-SIS instance in that form, and `A'` alone is a weak 1×13 instance. The two cases:
   * **against an honest tag:** `y = s* − c*·s ∈ ker A` with
     `‖y‖ ≤ ‖s*‖ + ‖c*·s‖ ≤ 2β' + 128·mu·sqrt(ell·d) ≈ 2^17.72`. The priced A instance was computed for
     `2β' = 2^17.56`, so it covers this to within ~0.16 bits -- a bound, not an exact instance;
   * **both spends forged** (no honest tag to compare against): `x = c2·s1 − c1·s2 ∈ ker A` with
     `‖x‖ ≤ 128(‖s1‖+‖s2‖) ≤ 128·2β' = 2^7·2^17.56 ≈ 2^24.56` worst case (typical challenge spectral radius gives ~2^22-2^23). The
     committed instance was priced at `2β'`, so extrapolating the estimator's sensitivity (~0.3 bits of cost per bit
     of target) this is up to ~2.4 bits lower (≈2^155.6) -- still far above 128, but **not covered by the exact
     priced instance**. The earlier text said "M-SIS on the tag rows"; that was the wrong matrix and it was too
     strong.
3. **Opening uniqueness needs the `A` instance, not B0.** A second opening of `pk_ι` with a *different short secret*
   is `A·(s − s') = 0`: an M-SIS solution for the key rows `A` (512×1664, **2^158.0**), not for the BDLOP commitment
   B0 (1280×3968, **2^153.9**). The earlier version quoted the B0 figure for both.
4. The registry is **state**, not proof: `chain.py` refuses a spend whose tag it has already recorded. So S2 is a
   hybrid statement -- proof soundness gives that the tag is key-determined (under the condition above); the ledger gives
   that it is spend-once.

**The error term the earlier version smoothed over.** `c*` is a challenge *difference*, and the extracted relation is
relaxed by it. Two events must be excluded, not one:

* `c* = 0` as a ring element -- the event L2's class row uses, quoted there as ≈`2^-181` from the challenge-space size;
* `c* ≠ 0` but a **zero divisor** -- it vanishes in at least one of the 32 slots, and the tag is unconstrained there.
  The exact probability depends on SMILE's challenge-space marginal, which the project has **not derived**. Under the
  uniform-slot heuristic the union bound is `32/q^4 ≈ 2^-123` -- the same accounting this project already uses for
  class-component unit checks (`REVIEW-FINDINGS.md:263`, `docs/C-1-VALUE-BINDING.md:327`). The 2026-12-04 review
  found the paper's own knowledge-error floor at these parameters is `32·p^{d/ell} ≈ 2^-120.6` (with `p ≈ 2^-31.4`),
  so a `2^-123` figure is slightly optimistic and the relevant floor is ~`2^-120` to `2^-124`. Either way this is an
  estimate, not a proof, and it is open item 9 in §8.

**What this does not give.** It does not hide *which* key was spent from the ledger (the tag is public); it makes the
repeat detectable without revealing the spender, which is the design, and the effective anonymity set is `n_V`
(`ANONYMITY.md`).

## 6. Lemma L4 — the slot-amount layer's range and balance (S3, unwired)

The only encoding this proof system admits is **one amount per slot**
([`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md) §4): amount `a_j` is the slot-0 component of a committed message `A_j`,
and `K = 30` committed bit messages `b_{j,i}` carry its binary expansion. Verification forces, as `R_q` identities,

```
e · (A_j − Σ_i 2^i b_{j,i}) = 0        e · (Σ_in A − Σ_out A − fee) = 0        b_{j,i}(b_{j,i} − 1) = 0
```

where `e` is the CRT idempotent of slot 0, so `e·x = 0` means "the slot-0 components agree".

**Range.** `b(b−1) = 0` in a field forces `b ∈ {0,1}` in every slot (the `alpha`/`beta` slot checks in V6). In slot 0,
`a_j = Σ 2^i β_{j,i}` with binary `β`, so `0 ≤ a_j < 2^K`.

**Balance.** `e·(Σ_in A − Σ_out A − fee) = 0` in slot 0 is `Σ_in a − Σ_out a ≡ fee (mod q)`. With A7
(`K = 30`, supply `< q/2`), that congruence is an integer equality.

**The defect that had to be repaired.** The relation primitive originally checked only the **sum** of the relations'
residuals: the survivors were `−c²·Σ_k ρ_k`, so `ρ_1 = −ρ_2 ≠ 0` verified. The repair gives each relation its own
transcript challenge `η_k`, so the survivors are `−c²·Σ_k η_k ρ_k` and random `η_k` force each `ρ_k = 0` — per slot,
one linear equation in random slot values, `q^-4` failure probability, ≈2^-123 over 32 slots by a union bound (the same
band as A6, to the same depth of argument, not audited). `tests/test_candidate_b_relation_soundness.py` demonstrates the
attack **positively** (the test asserts the broken mode accepts) and then the repair.

**What this layer does not have.** No coin binding: it does not bind an amount message to the input/output coin. That is
the paper's auxiliary-commitment layer (Fig. 12), a protocol change, not a relation — and it is why this layer is not
wired.

---

## 7. The theorem, for the shipped configuration

**Theorem.** Let A1, A3 and A4 hold. Then an accepted spend satisfies S1 and (with the ledger's registry) S2, up to
the extractor's `c* = 0` event (≈2^-181, used by L2's class row), the event that `c*` is a non-unit (≈2^-123 under the
uniform-slot heuristic; the exact value needs the challenge-space marginal -- open item 9 below), the forging
probability of M-SIS at the two declared instances (`A` 2^158.0, B0 2^153.9; generic-attack estimates only, with a
±15-bit band), and **the proof system's own knowledge-error floor**, `32·p^{d/ell} ≈ 2^-120.6` with a per-challenge
soundness term of about `2·p^{d/ell} + q^{-d/ell} ≈ 2^-124 .. 2^-123`. **The earlier version of this theorem omitted
that floor.** A5 is not used: soundness has no rejection sampling.

**The floor, honestly (2026-12-04 audit, finding F1).** SMILE's extraction needs the prover's advantage to exceed
`32·p^{d/ell}`; at the paper's `p ≈ 2^-31.4` (Lemma A.1, for `q ≈ 2^32`) and `d/ell = 4`, that is
`32·(2^-31.4)^4 ≈ 2^-120.6`. So the **proven** soundness of this proof system is on the order of **121-124 bits, not
128**, and `SECURITY_BITS = 128` / the "128-bit" phrasing are not supported by the paper's analysis as it stands.
Whether this caps practical security or is looseness in the paper's proof cannot be settled without the
Fiat-Shamir loss accounting, which neither the paper's sketch nor this repository does -- that absence is itself
part of the open item. The resolution is an owner decision: restate the claim, or change the parameters (a hard
fork that reopens C-2 and C-17).

**Proof.** L1 gives the relaxed relation. L2 forces the class component of the extracted member to be 0, hence the
member to be one the ledger records at the declared value — S1 (given A1 excludes the extractor's M-SIS branch). L3
ties the tag to the same opening **when `c*` is a unit**, and the registry enforces one spend — S2. ∎

**And for the unwired layer:** if A6 and A7 hold, L4 gives S3 for a spend using the slot-amount layer, which the chain
does not call.

---

## 8. What is not proven — the list a reviewer should start from

1. **A3 itself.** SMILE's extraction is not proven here. Everything is conditional on it. This is the largest single gap
   and it is external.
2. **A6, the α-slot accounting.** Recorded in `ALPHA-SLOTS.md` as **not written** (the 2026-12-04 V2 review,
   finding C1, corrected an earlier 'written but not audited' status), and it is what turns V6 into a
   per-slot soundness claim.
3. **The relation-challenge mode is Python-only.** `proof_rust` still has the summed semantics; nothing is wired until
   both agree. The mode is opt-in precisely so the byte streams stay identical in the meantime. The range/carry
   transcript absorption is also Python-only today (2026-12-04 audit, F5c).
4. **No-wrap depends on consensus state** (supply cap, `MAX_ATOM`). It is proven for the shipped parameters, not for an
   arbitrary future emission schedule.
5. **L4 has no coin binding**, so it is a range/balance layer, not a confidential transaction.
6. **The extraction is not implemented.** Nothing in the repository *runs* an extractor; the lemmas reason about what
   one would output. A mechanised extraction test would be a strong addition.
7. **Zero knowledge is not proven here** (that is the simulation argument for Z1, not soundness). It is believed and
   unwritten; `ZK-CONSTRAINTS.md` §1 says so.
8. **The proof system's error floor (F1).** The theorem now quotes it, but the claim-level decision it forces --
   restate the security level as ~121-124 bits or change parameters -- is open and belongs to the owner.
9. **The `c*`-unit distribution in L3.** The tag-uniqueness error term depends on the probability that a SMILE challenge
   difference vanishes in some of the 32 slots. The project has only the uniform-slot heuristic (`32/q^4 ≈ 2^-123`),
   which the 2026-12-04 review showed is slightly optimistic against the paper's own floor; the true marginal for the
   paper's challenge space is an audit item, not a theorem here.
10. **Class-component constancy at the Rust boundary.** The Python wrapper (`rust_backend.verify_tagged_spend`) and the
    Python verifier reject non-constant class components, and the chain re-derives the bits from the ledger. The **raw
    Rust verifier** has no class-row concept and accepts arbitrary components (the 2026-12-04 review reproduced this);
    the wrapper is the only defence, so the raw binary must not be exposed to untrusted input. (This corrects an
    earlier statement that the Rust entry points accept arbitrary components: the wrappers do enforce constancy; the
    raw binary cannot.)
11. **Confidential V2 is a different statement, and none of this covers it.** Owner decision D15 replaces
    the class-row value binding with commitment-based binding and unfiltered rings; that construction has
    its own assumptions (CB-1/A8, A9, A10, A11) and its own unproven steps, recorded in
    `docs/CONFIDENTIAL-V2-ASSUMPTIONS.md`. The shipped protocol described by this document remains P0-1b with
    public amounts until V2 is designed, reviewed and activated; do not extend these lemmas to V2 by analogy.
    The 2026-12-04 independent V2 design review is recorded
    (`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`); it found the V2 value-binding chain does not close
    as written (A11) and that A6 is unwritten, so no V2 claim follows from this document or that design today.
12. **This document has been reviewed once, not audited.** An independent cryptographer reviewed it on 2026-12-04
    (Scope A/B), could not break S1/S2, and filed findings F1-F8 (`docs/AUDITS/2026-12-04-independent-cryptographer.md`);
    F1/F2/F4 are corrected in place above. C-5's done-when (a written-soundness review by an external cryptographer)
    is met by that review; certification is not, and C-3/C-14 remain open.

---

## 9. How to attack this document

In rough order of expected value:

1. **Find a step that uses A3 but claims not to.** The class row's value is that it adds no assumption; check that claim
   in every place it is repeated.
2. **Break the constant requirement.** L2 step 2 needs `b_ι` to be a constant. Find any caller that can reach
   `verify_tagged` with a non-constant component, or a path that bypasses `_members`.
3. **Attack the relaxation.** Is there a challenge difference `c*` that is a zero divisor *and* reachable by the
   extractor, with `b_ι = 0` derivable from the zero row but the other rows unconstrained?
4. **Attack the tag separation.** Can two different secrets produce the same `(pk, T)` pair without an M-SIS solution?
5. **Attack A7.** Find a consensus-reachable amount or sum that reaches `q/2` (a fee, a treasury mint, an emission
   edge).
6. **Attack the relation repair.** Does the independent-challenge mode actually give one equation per relation in every
   slot, with the challenges independent of the residual?
7. **Check the transcript.** Does the verifier absorb exactly what the prover absorbed, in the same order, including
   range and carry commitments, in both languages?

A finding that survives reproduction here should be filed as a `docs/REVIEWS-*` record and a regression test, as the
three reviews of 2026-12-03 were.

---

## 10. Reproduce the premises

```powershell
python -m pytest -q tests/test_value_binding_is_fixed.py          # S1: the forgery is refused
python -m pytest -q tests/test_testnet_inflation_regression.py     # S1 end to end, both backends
python -m pytest -q tests/test_candidate_b_relation_soundness.py   # L4's defect, positively, and the repair
python -m pytest -q tests/test_candidate_b_slot_amounts.py         # L4's range and balance with real proofs
python -m pytest -q tests/test_candidate_b_formal_arithmetic.py                # the machine-checked arithmetic this uses
python scripts/check_docs_truth.py                                 # the figures this document quotes
```

The claims about *what is assumed* cannot be tested; they can only be read, which is why they are in a table with the
step that uses each one.
