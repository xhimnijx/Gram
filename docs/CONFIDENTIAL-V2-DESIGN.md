# Confidential V2 — construction design (slot-0 route)

> **Independent design review (2026-12-04): status unproven.** A fresh external review of this design found the
> issues recorded in [`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md);
> the decisive ones are that the amount messages are not forced to be slot-0 only, that the pad can be chosen to
> reveal the index, and that the `c*`-scaled extraction cannot close inside the stated CB-1 margin. No coin-binding,
> value-binding, confidentiality or anonymity claim is supported by this document as it stands. Findings are
> tracked as PLAN C-25..C-33.


**Status: design only. Nothing here is implemented, activated, reviewed or claimed.** This is workstream
B of `docs/CONFIDENTIAL-V2.md`. It chooses between the two routes left open, specifies the note format,
the proved statement, the matrix blocks and equations, the hard cases, the fork, and the open list. No
protocol change follows, and no confidentiality claim is made until an independent review records one
(D15). The executable companion is `experiments/confidential_v2/statement_sketch.py`; every number it
prints is formula arithmetic and is labelled an estimate, not a measurement.

---

## 1. Route decision

**Decision: route (i), slot-0 amounts, with a new coin-binding layer.** Route (ii) — a fully-splitting
modulus plus the `Z_q`-linear-relation proof (ULP) of Esgin–Nguyen–Seiler — is rejected for this
programme.

Why (i):

1. **It moves no parameter the current soundness rests on.** `q`, `d`, the 32 irreducible quartic slots,
   the `q^-4` extraction term, the M-SIS instances `A` (2^158.0) and `B0` (2^153.9) — generic-attack
   estimates only, in the project's ±15-bit band, not a soundness proof — and the project's
   knowledge-error floor (≈2^-120.6, `docs/SOUNDNESS-PROOFS.md` §7) are unchanged. Route (ii) changes the
   modulus to a fully-splitting one, re-opening C-2 and C-17, and needs a new extraction argument (weak
   opening plus Galois amplification) and two new implementations. That is a larger unproven surface, not
   a smaller one.
2. **The amount layer already exists and is measured.** `radix_core/candidate_b/lattice/slot_amounts.py`
   implements the range and balance relations this design needs, with real proofs and negative tests, and
   reuses the existing range/carry row machinery unchanged. Its measured cost (85,248-byte proof for
   2-in/2-out) is affordable now that size is withdrawn.
3. **Coin binding is a statement-layer problem in both routes.** The per-opened-member selection that
   makes it hard is answered here by extra matrix rows with per-member components, the tag's device.
   Route (ii) does not remove the problem; it re-prices it.
4. **The wallet wart is bounded:** slot-0 semantics means one amount per amount message and 31
   non-semantic padding slots — a wallet rule, written down in §2.

What would falsify the choice:

- **F1.** A reviewer shows the coin-binding lemma of §5.2 cannot be closed at these parameters — the
  c*-relaxed recommit equations admit a message difference with non-negligible probability. The slot-0
  route is then dead as specified and route (ii) becomes mandatory.
- **F2.** The note-commitment parameter search cannot find `(κ_c, λ_c)` meeting both the binding and
  hiding margins at the final witness width; the feedback loop (wider witness ⇒ larger β' ⇒ stronger
  binding needed ⇒ more coin rows ⇒ wider witness) may have no fixed point.
- **F3.** Verification exceeds ~2 s desktop, or the fork's caps cannot be raised safely. (Estimate: ≈1.0 s.)
- **F4.** The α-slot accounting cannot be extended to 60 β checks and 9 relation challenges at ≈120 bits — and
  the argument is not written yet (`docs/ALPHA-SLOTS-V2.md` is the draft; review C1).

**Reused unchanged:** the BDLOP commitment and its M-SIS binding; SMILE Fig. 7/8/9 prover and verifier;
the set-matrix recursion and ring digest; the same-witness tag rows; the α/β `b(b−1)=0` slot checks; the
range/carry rows and `LinearRelation` with independent challenges; the Gaussian sampler and rejection
step; the Fiat–Shamir transcript discipline (and its Python/Rust parity requirement).

**Changed shape (same code, new parameters):** matrix height 6 → 24 per input relation (48 for the
2-in/2-out composition); base masking width `W_0 = 78` (two descents, four pads included), so `z = 162`
(1-in/1-out: `W_0 = 49`, `z = 91`); commitment response `z' = 68`; commitment components 21 → **264
(268 with the four carries)** under the D18-mandated range-all-four shape (output-only 204/208 is
comparison-only). This is C-1, adopted in DECISIONS D18 and pinned by
`radix_core/candidate_b/lattice/v2_statement.py`.

**New:** the two-ring composition (one proof, two set-matrix relations, one shared witness); the note
value commitment and its parameters; the 19 coin rows per relation (18 `B_c` + 1 `b_c`; the class row is
retired); the coin-binding lemma; the "output coin is the proof's commitment bytes" rule; the ledger
note record, wallet scanning, and the parameter/fork changes.

---

## 2. The note, the ledger, the wallet

```
note = ( P, C, hint )
P   = A · s                key; 4 polynomials, 2,048 B; s in R_q^13, ||s||_inf <= 5
C   = ( t_0, u )           value commitment; 19 polynomials, 9,728 B
      t_0 = B_c · rho_coin 18 polynomials
      u   = <b_c, rho_coin> + A,  A = v * e,  v in [0, 2^30)
      rho_coin in R_q^21, Gaussian, e = slot-0 CRT idempotent
hint = ML-KEM-768 ct (1,088 B) + AES-256-GCM seal of (v, note salt)   <= 2,048 B
```

`rho_coin` is not transmitted: it is `KDF(shared_secret, note salt)` from the ML-KEM secret, so sender and
recipient derive the same opening and the hint's size is unchanged from C-8. What is committed is a
*value*, not a bit decomposition: `A = v·e` is the same slot-0 amount message the range and balance
relations consume, which makes the coin and the amount layer one object, not two needing a bridge.
The 31 padding slots are never read; a wallet MUST take an amount from slot 0 only.

**Ledger.** Per note: `(id, P, C, hint)`, with `id = SHA256(SPEND_TAG || u16(2048) || P || u16(9728) || C
|| u16(len(hint)) || hint)`— the value is absent, which is the point. Per key: the coin `C` (a key
receives at most one note, ever: the ledger refuses an output whose key has **ever** had a note (spent keys
included; MINT-3, review F5), a new consensus rule that makes "the coin under key P" well defined). Ring pool and spent-tag registry unchanged; no
`note_values`, no `class_bits`. Cost: 13,824 B per note (2,048 key + 9,728 coin + ≤2,048 hint) ≈ 27.6 KB
of new state per 2-in/2-out transaction.

**Opening and scanning.** Decapsulate the hint with the view key (C-8, unchanged), derive `rho_coin`,
seal-open `v`, then verify `C` against the ledger: `B_c·rho_coin == t_0` and `<b_c, rho_coin> + v·e == u`.
A note whose `C` does not verify is a burn, not something the chain can detect. The spender keeps
`(s, rho_coin, v)`; that is the whole coin-side witness.

---

## 3. The proved statement

> **Layout reconciliation (2026-12-04).** This section's first pass listed a **27-row** statement. That
> first pass is **superseded and retired**; the retired figures are catalogued in
> [`docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`](CONFIDENTIAL-V2-FIGURE-LEDGER.md). The adopted layout — here,
> in the executable prototype (`experiments/confidential_v2/statement.py`) and in the coin-binding layer —
> is a **24-row per-input relation** (4 `A` + 1 `A'` + 18 `B_c` + 1 `b_c`, witness 34 components), which
> is 48 rows and witness 68 for the 2-in/2-out composition. No figure in this document is quoted from the
> retired first pass.

One proof per transaction, not per input: property (4) is about the transaction's amounts, so two
independent proofs would need a cross-proof equality rule. This is a deliberate change from today's shape
and matches the paper's confidential transaction (`docs/CONFIDENTIAL-TRANSACTIONS.md` §2).

### 3.1 Public data

`anchor`; two ordered rings of 1,024 keys, resolved from the wire references; for every ring member `j`
the ledger coin head `t_{0,j}` and coin message part `u_j`; the tags `T_1, T_2`; the two output keys; the
fee; the message (unchanged frame plus the proof commitment it already carries). Output coins are **not**
on the wire: the verifier derives each from the proof itself (`t_{0,out}` = the 18 commitment components
on the `B_c` rows, `u_out` = the component on its amount carry row) and the ledger stores exactly those
bytes. This new rule is what makes an output's committed amount and its coin the same message.

### 3.2 Matrix blocks and rows

24 rows per relation, one block list shared by both rings; each relation's key, tag and coin rows act
only on that input's witness block (the shared zero-pad blocks keep the two input openings separate;
coin-binding §4.5).

| Block | Rows | Member component (public, ledger × proof) | Witness | Role |
|---|---:|---|---|---|
| `A` | 4 | `P_j` | `s` | ring membership over keys only |
| `A'` | 1 | `T` (same for all) | `s` | linkable tag, same witness |
| `B_c` | 18 | `t_{0,j} − T_0,in` | `rho_w` | opened coin head bound to the opening |
| `b_c` | 1 | `u_j − t'_in` | `rho_w` | coin message, one amount row |

24 rows per relation (48 rows for the 2-in/2-out composition). Witness `w = (s_1, rho_w1, s_2, rho_w2)`,
34 components per relation and 68 for the transaction; with two descents and the four pad blocks the base
masking width is `W_0 = 78`, so the response width is 162 and the commitment response `z'` is 68 (C-1,
adopted in DECISIONS D18). There is deliberately **no** row
carrying `u_j` alone: it enters only through the amount row's shifted member component, because
`b_c·rho = u_j` would fail honestly (the amount is a committed message, not a witness coordinate) — the
(E4)/(E5) cancellation replaces it.

### 3.3 The relations

Let `e` be the CRT idempotent of slot 0. For each input `i` with ring `E^(i)` prove

```
M_i · w = E^(i)_{iota_i}        (honest)      extracted:  M_i · w* = c_i* · E^(i)_{iota_i}
```

`M_1` and `M_2` share the **24-row block list** (adopted; the earlier `R_in`/`R_out` numbering is the
superseded first pass — see the reconciliation note at the top of §3) and differ in the member
vectors. **Corrected 2026-12-04 (round-2 review S2, superseding the first-pass wording):** a single SMILE
instance has one `c'`, hence **one shared `c*`**, and the two relations use **two descents** (one per input).
Independent `c_1*, c_2*` was unimplementable in one instance; it is the D2 fallback only. The witness is
shared, which is what ties the two key secrets, the coin openings and `r_comm` together; the single `c*`
must be a unit. The composition C-1 is specified in `docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` and adopted
as the design record by DECISIONS D18 (still unproven). The **two-ring composition is new**: SMILE's
Fig. 8 recursion proves one relation, and running it twice on a shared witness is a row-wise composition
the paper does not state (assumption A9).

The equations behind the five properties:

```
(E1)  A   · s_i = P_{iota_i}                                   ring membership, keys only
(E2)  A'  · s_i = T_i                                          tag, same witness
(E3)  B_c · rho_w_i = t_{0,iota_i} - T_{0,i}                   opened coin head (adopted four-block form)
(E4)  <b_c, rho_w_i> = u_{iota_i} - t'_i                       input coin binding (rho_w = rho_iota - rho_tilde)
(E5)  output coin binding is by derivation (output coins are proof bytes; coin-binding §3.5)
(E6)  e · (A_in,1 + A_in,2 - A_out,1 - A_out,2 - fee) = 0      balance
(E7)  A_out,j - sum_i 2^i b_{j,i} = 0;  b_{j,i}(b_{j,i}-1) = 0     range per output (canonical)
(E8)  (1 - e) · A_in,1 = 0                                      canonical input amounts
(E9)  (1 - e) · A_in,2 = 0                                      (review A3; 7 relations -> 9)
# The earlier E3-E5 `r_comm`/recommit form is the superseded first pass; the adopted relation is in
# `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3.3 and `experiments/confidential_v2/statement.py` (E8/E9 executable).
```

`t'_a` is the proof commitment's component on the amount message's carry row. In (E4)/(E5) the committed
amount cancels between `t'` and `u`, so the survivor is exactly "the proof's committed amount equals the
ledger coin's message". No second commitment and no extra proof are needed: that cancellation is the
design's key observation and the one place it had to invent something.

### 3.4 The five properties

1. **Ring membership over keys only.** Rows `A` (+ `A'`); nothing in the statement is a function of a
   value. `class_rows = 0`: the filter is deleted, not weakened. The plausible set is the ring, subject to
   pool and maturity rules.
2. **Linkable tag.** `T_i = A'·s_i` transmitted and folded into every member, unchanged from
   `ring_signature.sign_tagged`. One witness gives one tag; the registry gives spend-once.
3. **Coin binding.** (E3) binds the opened head to `rho_in_i`; (E4) binds the committed amount to the
   ledger coin's message. Outputs are byte identity (§3.1).
4. **Balance.** (E6), a `LinearRelation` with public constant `fee·e`, independent-challenge mode. At most
   4 amounts each `< 2^30`, so `|Σ_in − Σ_out − fee| ≤ 3·2^30 = 3,221,225,472 < q`: the congruence is an
   integer equality, not a wrap.
5. **Range per output.** (E7) plus the existing `b(b−1)=0` β checks. Inputs are range-bounded by
   induction: every input coin was an output of an earlier proof and was range-proven then (A10). The
   conservative variant range-proves all four amounts for +30,720 B.

---

## 4. The hard cases

**Relaxed extraction and the `c*` unit event.** All of §3 is stated for `M·w = E`; extraction gives
`M·w* = c*·E_ι` (`docs/SOUNDNESS-PROOFS.md` L1). For the shipped class row the `c*` factor was harmless
because the member component was a constant. Here (E4)/(E5) are homogeneous and the conclusion is an
equality of two ring elements; it is exact iff `c*` is a unit in every slot. `c* = 0` is excluded by the
extractor; `c*` a zero divisor is the event that already bounds the tag argument (heuristic
`32/q^4 ≈ 2^-123`, floor ≈2^-120.6). The design keeps `_is_unit(c)` and `_is_unit(c')` for both
relations; the lemma is only as strong as that event.

**A zero-divisor `c*`.** Where `c*` vanishes every row is vacuous in that slot, so committed amount and
coin message may disagree there. A value is a slot-0 quantity, so disagreement confined to other slots is
semantically harmless; a zero divisor vanishing in slot 0 is what would matter, and it is the same
32-slot union-bound event. An argument at the depth of the existing α accounting, not a proof.

**Class-row constant requirement.** Retired with the class row and absent here: nothing uses "`0 = c*·b`
forces `b = 0`". The new exactness device is the cancellation in (E4)/(E5), which needs no
member-component constancy (the components are arbitrary coins). What survives is that the constants
`t'_a` and `u_out` are public and identical for all members, so a prover without the challenge cannot
steer them.

**Commitment binding (M-SIS instances).** Existing: `A` (512×1664, 2^158.0) and `B0` (1280×3968,
2^153.9) — generic-attack estimates only, ±15-bit band. `B0` **changes**: the commitment is now 10×157
(2-in/2-out) or 10×91 (1-in/1-out), so the instance is 1280×20096 or 1280×11648 and must be re-priced
(C-2; review G1). New: the note coin key `[B_c; b_c]` is (18+1)×21 ring = 2432×2688 integers, not in the
estimator. Its binding argument is not the standard BDLOP reduction: the message `A = v·e` is a full-size
ring element, so binding concerns the opening only — no short `h` in `ker B_c` with a non-zero functional
value within the admissible response bound. The sketch's Gaussian-heuristic margin (λ₁ ≈ 2^27.4 against
2β' ≈ 2^19.95 at the 68-component transaction witness, ≈7.5 bits) is a check on the parameter arithmetic,
not a security estimate.

**`MAX_ATOM` / supply-cap no-wrap.** `MAX_ATOM_V2 = 2^30` (a tightening from `q//2`). The shape must be
bounded in consensus, and the earlier "at most 4 amounts, 3·2^30 < q" sentence was **not sufficient**:
it omitted the fee term. The exact condition (derived in `docs/CONFIDENTIAL-V2-MINT.md` section 4) is
`n_in·(M-1) < q` **and** `(n_out+1)·(M-1) < q` with `M = 2^30`, i.e. `n_in <= 3` and `n_out <= 2`;
the recommended shape is 2-in/2-out (`RECOMMENDED_INPUTS = 2` in `radix_testnet/v2_conservation.py`), with
the hard bound `n_in <= 3` / `n_out <= 2`. Withdrawing the old size cap makes this a consensus bound rather
than a size side-effect. The supply arithmetic is consistent once the **minted path** is counted: heights
1..1,000,103 sum to exactly the cap, so the chain reaches the cap on its last tail block; the earlier D16
'2,000 excess / early halt' claim was retracted on 2026-12-04 (it counted the unminted genesis emission), and
no fork change is needed for it.

**Range soundness and alpha-slot accounting (A6).** **Range-all-four is mandatory until A10 is proved**
(DECISIONS D18, +30,720 B), so the shape is 120 β checks plus **11 relation challenges** after the
canonicalisation relations E8/E9 and the fourth range relation (7 before; the earlier "3 relations / 63
pairs" counted the amount layer only). With the round-2 zero-sum correction the A6 count is **203 roots**
and the honest budget is ≈2^-119.46 — no 2^-120 claim (`docs/ALPHA-SLOTS-V2.md`). The A6
argument itself is **not written** — `docs/ALPHA-SLOTS.md` says so (review C1); the earlier sentence here
claiming it was written for the 2-per-amount layout was wrong. `docs/ALPHA-SLOTS-V2.md` is the draft for the
69-pair count (60 β + 9 η), and it does not preserve a 2^-120 claim (review C2).

**Witness and index binding.** Two relations share a witness, so the two index vectors must be
independent one-hots and extraction must not mix them (A9). The ring digest must cover the coins: the
statement data per input grows from 2.6 MB to 12.0 MiB (12,582,912 B), and prover, verifier and Rust must hash identical
bytes or the implementations silently verify different statements — the F1/F5c defect class.

**Fee.** Public, subtracted as `fee·e` in (E6). A public fee plus hidden amounts leaks an upper bound on
size and, with change, some structure.

---

## 5. The invented layer

**5.1 What is invented, precisely.** The blocker in `docs/C-1-VALUE-BINDING.md` is that the verifier
cannot relate a public commitment's message to a committed message, nor range-prove a witness value. The
answer here: keep the amount a committed message (so range and balance are the existing machinery) and
bind it to the ledger coin with the recommit rows (E4)/(E5), whose member constants are public and whose
witness terms cancel. The cancellation is exact algebra; the extraction step is the gap.

**5.2 Coin-binding lemma and its gap.** *Claim (C1):* if a proof verifies, `c*` is a unit, and `A_in,i`
is the amount message extracted from the proof's carry row, then
`u_{iota_i} = <b_c, rho_in_i> + A_in,i` for the opened member, except with the extractor's
challenge-difference probability. *Plausible because:* honestly `t'_a = <b_Δ, r_comm> + A` and
`u = <b_c, rho> + A`, so (E4) holds identically; an adversary committing `A' ≠ A` must satisfy
`c*·(A' − A) = <b_Δ, h>` for a short `h` from the extracted witness blocks, and `c*` is drawn after the
adversary commits (it is a fork difference), so the right side must hit a specific ring element. *The
gap:* the reduction is not to M-SIS but to an inhomogeneous "short preimage of a random target under a
linear functional" problem whose kernel is large (≈20 ring elements), so the counting argument must be
over the adversary's commitment order, not over solution existence. This is assumption **A8**, the single
load-bearing unproven step. If it fails, falsifier F1 fires. The layer costs the 19 coin rows per relation
(18 coin-head + 1 amount row; the class row is retired), a 34-column witness per relation (68 for
2-in/2-out), a **162-component response** (`z`; `z'` 68), and **two new verifier rules**: the canonical
amount rows (E7 e-weighted digits, E8/E9) and the zero-component rejection (`docs/CONFIDENTIAL-V2-PAD-RULE.md`
§3), and it forces the one-proof-per-transaction shape.

---

## 6. Size and performance estimate (2-in/2-out, ESTIMATE)

> **Formula arithmetic, not measurement.** These figures are the **adopted C-1 statement** (one SMILE
> instance, two descents, one `c'`, one shared `c*`; `docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` §2-§3) on the
> 24-row per-input / 48-row 2-in/2-out composition, computed by
> `radix_core/candidate_b/lattice/v2_statement.py`, with the review's G4 carry caveat stated. **Range-all-four
> is mandatory (DECISIONS D18)**, so the consensus-required figure is the mandated shape below; the
> output-only arithmetic is kept for comparison only and **is not permitted in consensus**.

```
# Mandated range-all-four shape (DECISIONS D18; consensus-required)
components = 10 head + 2*29 descent messages + 76 anchor (4 coins x 19) + 120 range = 264
  (268 / 198,400 B if the design's four carry components are kept; review G4)
z' = 68 x 256 B,  z = 162 x 256 B,  h + omega = 4 x 512 B,  challenges = 2 x 128 B
proof = 264*512 + 230*256 + 2,048 + 256 = 196,352 B          (~191.8 KiB)
wire  = 196,352*2.5 = 490,880 B                              (~479.4 KiB)
  (198,400 B proof / 496,000 B wire if the design's four carry components are kept; review G4)

# Output-only shape: comparison only, NOT permitted in consensus while the D18 mandate stands
components = 10 head + 58 descent + 76 anchor + 60 range = 204  (208 with carries)
proof = 204*512 + 230*256 + 2,048 + 256 = 165,632 B          (~161.8 KiB)
wire  = 165,632*2.5 = 414,080 B                              (~404.4 KiB)
# Adopted C-1 figures, formula arithmetic, not measurements; 264 (mandated) is a lower bound. The 2.5x is the
# measured whole-envelope/proof ratio (docs/PROOF-BUDGET.md §2.3): the ring references and the base64url
# keys/tags/hints are inside it, not added again (review S4). Provenance:
# radix_core/candidate_b/lattice/v2_statement.py and docs/CONFIDENTIAL-V2-A9-COMPOSITION.md §2.
```
> **Composition — C-1 is adopted; range-all-four is mandatory (2026-12-04).** The block above is the C-1
> arithmetic: one instance, two descents, one `c'`, one shared `c*` (`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`
> §2). The two descent message families make `W_0 = kappa + lambda + 2(k + 2m + 1) = 78` and `z = 162`; the
> range rows are commitment components, so mandating range-all-four adds 60 rows and **+30,720 B** without
> changing the witness, `z` or `z'`. The **consensus-required** figure is therefore **196,352 B / 490,880 B**
> (198,400 / 496,000 B with the four carries; figure ledger §1; DECISIONS D18); the output-only
> 165,632 B / 414,080 B is comparison-only and **not permitted in consensus**. The retired single-descent D0
> arithmetic (`W_0 = 73`, `z = 157`, 163,328 B / 408,320 B) mixed a two-descent component count with a
> one-descent `W_0` and is not a current figure (figure ledger §2). The D2 fallback — two `c'` draws — is
> 165,760 B and is not the statement. `MAX_PROOF_BYTES = 262,144` still fits the mandated proof
> (191.8 KiB < 256 KiB).


Reasoning: the 2.5× is `docs/PROOF-BUDGET.md`'s measured whole-envelope/proof growth (2.5-2.7×, lower
end), so it already contains the two ring-reference vectors (12-byte hashes as 16 base64url characters =
32,768 B for two rings) and the base64url keys/tags/hints; adding those to the product would double-count
them, which is why the earlier wire line could not sum (review S4). The mandated proof is **8.43× the current
tagged proof** (23,296 B, measured) and **2.30× the slot-0 prototype** (85,248 B, measured); the wire row
is **4.09× D7's operative 120 KB wire row** and ~59× the withdrawn 8,296 B target, which is why that
target is not used. Verification: 2 × 1,024 × 24 = 49,152 set-matrix ring multiplications at the
repo-measured 19.5 µs plus ~24 MiB of ring digest at ~370 MB/s → **≈1.03 s desktop per spend** (no phone
claim; D7's phone row is withdrawn).

Consequences: `MAX_PROOF_BYTES` must rise from 65,536 to at least **262,144** (the mandated proof is
**196,352 B**; the earlier 131,072 proposal rejects it — review G5; 191.8 KiB < 256 KiB). At 1 MB blocks the
envelope allows 2 transactions (the adopted wire row is ~414 KB; review G5), so `MAX_BLOCK_BYTES` must
rise (proposal 4,000,000 → ~8 tx/block). Both are fork changes.

---

## 7. Fork plan

- **Version:** protocol 4 (from 3), envelope 7 (from 6). Fields: `v`, `anchor`, `ring_key_hashes`,
  `outputs` = `{key, hint}` only (no value, no coin — derived), `fee`, `signatures` (one per transaction),
  `tags` (two). `input_values` is deleted; a decoder that sees it refuses by name.
- **New genesis:** seed domain `radix-{network}-genesis-v2`, network magic `radix-{network}-v2` in the signed
  message (per-network family — `docs/CONFIDENTIAL-V2-FORK-PLAN.md` §2), new vectors pinned. The allocation stays burned/unspendable (hash-to-key, no secret), so its
  coins are deterministic and its notes unspendable by construction.
- **Hard break, no migration.** Old notes are not spendable on the new chain; old transactions cannot
  replay because network magic and genesis anchor differ and the envelope version is refused by name. No
  in-place activation of private amounts on the old chain.
- **Activation gate:** an explicit activation record JSON plus a preflight; `ACTIVATIONS` is a feature-to-height
  map and **cannot** encode a review citation, so the earlier "record cites the D15 review" wording is
  withdrawn — the record format and its can/cannot limits are in `docs/CONFIDENTIAL-V2-FORK-PLAN.md` §1.
- **Same-fork parameters:** `MAX_ATOM = 2^30`; `MAX_PROOF_BYTES ≥ 262,144`; `MAX_BLOCK_BYTES` raised;
  `CLASS_ROWS = 0`; `DECOYS = 1,024` unchanged. `CONSENSUS-SPEC.md` §8.2 is deleted; §12.1's value-class
  snapshot becomes a coin-ring snapshot (each ring member's coin from the anchor state).
- **Wallet:** new note format, KDF-derived openings, scan from hints, decoy selection over all eligible
  notes with no value filter (workstream A).

---

## 8. What would falsify this design

> **Label note.** The `F1`-`F4` labels below are local to this document; they are not the 2026-12-04
> audit's findings F1-F8 (`docs/AUDITS/2026-12-04-independent-cryptographer.md`). Where a cross-reference
> says "design F2" it means the falsifier here; the audit's F2 is the tag reduction.

1. **F1** (§1): the coin-binding lemma fails — the c*-relaxed recommit equation admits a message
   difference. The decisive one.
2. **F2** (§1): no `(κ_c, λ_c)` meets both margins at the final witness width.
3. **F3** (§1): verification cost or the caps make the chain unusable.
4. **F4** (§1): α-slot accounting cannot cover 63 constraint challenges at ≈120 bits.
5. **F5** (§1): the two-ring composition breaks the extraction argument.
6. **An attack re-opening a coin within the admissible bound** would mint; the §4 margin is the target.
7. **Anonymity:** if the measured effective set is not the ring — pool maturity, decoy policy, or a new
   value-correlated leak (coin sizes are uniform; fee and change are not) — the goal is unmet.

## 9. What is not yet proven

1. **A8, the coin-binding lemma** (§5.2): the core gap and the reason no claim may be made.
2. **A9, the two-ring composition:** one proof, two relations, one shared witness, two relaxation
   factors, and that extraction yields the same witness for both.
3. **A10, range induction:** every input coin was range-proven at creation and no edge path (genesis,
   rewards, future emission) can inject an unproven coin.
4. **The note commitment's parameters:** M-SIS and M-LWE estimates for `[B_c; b_c]` and the revised `B0`;
   the C-2 estimator re-run has not been done.
5. **The re-derived extraction argument** for the adopted 24-row per-input (48-row) two-relation
   statement; the paper's theorem is
   for one ring and every row-wise extension is an argument, not a printed theorem.
6. **A6 extended** to 60 β checks and **9** relation challenges (+2 canonical relations); the draft is
   `docs/ALPHA-SLOTS-V2.md`, and no 2^-120-level claim survives it yet.
7. **No-wrap for all reachable configurations**, including fee and any future emission change.
8. **Zero knowledge** of the extended witness (the `r_comm` block and the coin openings are new secret
   coordinates) and of the shared-witness two-relation proof; unwritten, as ZK is today.
9. **The `c*`-unit distribution** for the new equations (existing open item 9, now used twice).
10. **Python/Rust parity** for the two-ring transcript, the digest over coins and the new verifier rule.
11. **Anonymity measurement**, decoy policy, fee/change leakage (workstream A).
12. **The wallet rule:** no wallet reads amount semantics from slot 0 yet; reading the padding slots is
    wrong.

---

## 10. Reproduction

```
python experiments/confidential_v2/statement_sketch.py
```

prints the block/row layout, commitment and witness widths, relation symbols, all 20 arithmetic checks,
the estimate table and the risk flags. It builds no proof and measures nothing; a green run means the
layout is dimensionally self-consistent. **Caveat (review G7):** this script still prints a superseded
first-pass layout, so its component and byte figures must **not** be quoted; the adopted arithmetic is
`radix_core/candidate_b/lattice/v2_statement.py` (24/48 rows, `z'` 68 / `z` 162, `W_0` 78, 204 components,
165,632 B), which §6 and the figure ledger quote. It quotes four measured anchors — 23,296 B
(`docs/PROOF-BUDGET.md` §2.2), 85,248 B (`docs/C-1-VALUE-BINDING.md` §4.5), 19.5 µs and 370 MB/s
(`docs/PROOF-BUDGET.md` §2.4) — each with provenance, and cross-checks its constants against
`radix_core/candidate_b/lattice/params.py` and `docs/CONSENSUS-SPEC.md`.
