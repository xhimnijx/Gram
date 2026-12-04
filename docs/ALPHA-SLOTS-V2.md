# The α-slot accounting for Confidential V2 — a draft to be attacked

> **Status: DRAFT, 2026-12-04, written to answer finding C1 of the independent V2 design review. It is not a
> proof, it has not been audited, and no number here may be quoted as a security level or a claim.** The review
> found that A6 was recorded as "written, unaudited" but was written nowhere: `docs/ALPHA-SLOTS.md` says the
> per-constraint accounting came from external reviewer "C2" and is not in the tree. This writes the argument as
> far as the tree supports, marks every assumption, and hands over the arithmetic in
> `experiments/confidential_v2/alpha_slots_v2.py`. C2's own accounting is still not in the repository (§5 says
> what is missing). **This is the draft the review asked for, not the proof it asked for — attack it (§6).**

## 0. What A6 is, and what this document can and cannot do

A6 (`docs/SOUNDNESS-PROOFS.md` §2) is the per-constraint probability argument that turns the verifier's single
`R_q` identity, checked in `R_q ≅ ∏_{s=1..32} F_{q^4}`, into a per-slot soundness claim. Three mechanisms share
one probability space. **The α slots** are the inherited ring-selector index-digit checks (`α_1..α_depth`,
`setmembership.py:815`). **The β slots** are the range bit-plane checks, one per committed bit polynomial
(`β_1..β_60`, `setmembership.py:819`). **The η relation challenges** are one per `LinearRelation`
(`setmembership.py:828-831`), which V2's relations use (`slot_amounts.py:186-222`), plus four transcript-drawn
ω weights the zero-sum relation needs and that no implementation has (finding C3).

C1 is "the argument does not exist"; C2 is "the counts and the zero-sum term are wrong, and the design's
≈120-bit statement has no margin". This document fixes the first as far as it can and reproduces the second's
arithmetic. It does **not** re-derive C2's per-constraint argument, because that note is not in the tree.

## 1. The probability space for one constraint

### 1.1 The challenge order that makes the constraints useful

The prover's first phase fixes the statement, the commitment vector (204 components in the V2 estimate: 60 range
rows, 76 anchor components = 4 coin groups × 19 including the 4 amount messages, plus ψ and the ordinary
components), the witness and the mask. Then: `h` is absorbed and α drawn (`setmembership.py:814-815`); β and the
relation ηs are drawn at the same point (lines 819, 828-831); ψ is computed and absorbed (line 963); the `omega`
polynomial is absorbed (line 964); the final challenge `c` is drawn (line 965). The verifier mirrors every
absorption in order (`setmembership.py:1180-1220`).

Two draw primitives must not be conflated. `_draw` (`setmembership.py:113-114`) reads 512 transcript bytes,
reduces mod `q`: a **full-uniform `R_q` element**, whose 32 slot components are independent uniform elements of
`F_{q^4}`. `_draw_ternary` (lines 117-119) maps bytes to `{0,+1,−1}` and is used only for the final challenge `c`
and the first challenge `c'`. Everything below is written for the full-uniform draws α, β, η (and a correctly
built ω). It is **not** available for the ternary stream: a ternary challenge has a zero slot value with
probability `2^-4`, a different probability space with different consequences (§3.3).

### 1.2 One constraint, one residual, one bad value

A **constraint** is one committed message that must vanish in every slot: a range bit `b_j` must satisfy
`b_j(b_j−1)=0`; a relation residual `ρ_k = Σ_j w_{k,j} m_j − constant` must be `0`; an anchor zero-sum residual
`ρ_c(ω_c) = Σ_{r=1..18} ω_c^r m_{c,r}` must be `0`. **A forged residual** is an extracted message vector for which
the residual is non-zero in at least one slot. Substantively: a forged range bit lets the slot-0 amount be a
non-binary sum (range unproven); a forged balance residual lets input and output amounts differ mod `q` (a mint);
a forged anchor zero-sum leaves a non-zero message in the 18 coin-head rows, so `T_0,c = B_c·ρ̃_c` is not tied to
the commitment opening and the extraction chain of `CONFIDENTIAL-V2-COIN-BINDING.md` §3.6 no longer attaches the
amount to the coin.

The model A6 needs — an **assumption of this draft**, not a derived lemma — is:

> **Per-slot non-degeneracy (U1).** Fix the prover's entire first-phase message. For a constraint violated in slot
> `s`, the verifier's slot-`s` identity is a non-degenerate polynomial in that constraint's own challenge slot
> value of degree `R` (at most `R` roots), so it holds in slot `s` with probability at most `R/q^4` over that
> challenge. Distinct constraints' challenges are independent draws.

Two consequences fix a common mis-reading. **Conjunction over the 32 slots, not a union:** the verifier needs
the identity in every slot, so a violation in one slot contributes `R/q^4`, the others at most 1, and the product
is at most `R/q^4` — not `32R/q^4`. (That is finding C2's "conjunction over slots, not ×32".) **Union over
constraints:** each `β_j` and each `η_k` is its own independent `_draw`, so `N` violated constraints give at most
`Σ_i R_i/q^4`.

**Event decomposition.** For an accepting proof: `E0` extraction supplies the messages (A3/A11 — outside this
accounting); `E1` one or more of the 60 β violations is undetected (`≤60/q^4`); `E2` one of the 5 ordinary η
violations is undetected (`≤5/q^4`); `E3` one of the 4 zero-sum violations is undetected (`≤72/q^4`, §3); `E4`
the `c*`-unit event (`32/q^4` heuristic, outside, §1.3 U7); `E5` Fiat–Shamir loss (unquantified). A6 bounds
`E1∪E2∪E3`; the budget in §4 unions them with the `2^-120.6` floor that stands for `E0`.

### 1.3 The usage assumptions, explicitly

* **U1** the per-slot non-degeneracy model above — **not derived** (§5.1).
* **U2** extraction supplies the messages (A3 extended by A11); A6 bounds the probability that a *violated
  extracted witness* verifies, not that an extracted witness exists.
* **U3** A1/CB-1 make the extracted messages the committed ones; A6 does not reprice either.
* **U4** challenges are drawn after the commitments they constrain, each counted challenge is an independent
  `_draw`. The V2 absorb schedule does not exist yet; parity is finding C3 / audit F5c.
* **U5** the final-challenge root event is **not counted**: the identity is quadratic in `c` (`f² + c f`), and the
  paper's per-challenge term `2p^{d/ell} + q^{-d/ell}` carries it. It can only be added on top.
* **U6** the marginal. `q^-4` is the exact per-slot collision probability for a full-uniform `R_q` draw; the
  paper's Lemma A.1 marginal `p ≈ 2^-31.4` gives `p^4 = 2^-125.6`, 2.4 bits worse. Neither is derived for the
  V2 transcript (open item 9 of `SOUNDNESS-PROOFS.md` §8); §4 gives totals under both.
* **U7** this is not the `c*`-unit event (`32/q^4 ≈ 2^-123` heuristic, load-bearing for value per
  `COIN-BINDING.md` §4.1). It is outside the 137 roots; adding it worsens the total.
* **U8** counts are per *constraint*, not per slot: each β challenge covers all 32 slots through the conjunction.

The honest summary: `q^-4` per constraint is a modelling assumption plus an arithmetic table, not a proven
per-slot theorem. **A6 remains, in the strict sense, a draft.**

## 2. The V2 constraint set and its counts

The design's earlier "3 relations / 63 pairs" counted the amount layer only (60 β + 2 range + 1 balance) and
mixed per-amount and per-transaction units; it is superseded by the review's C2.

| class | count | provenance |
|---|---:|---|
| β range checks | **60** = 2 outputs × 30 bit planes | `CONFIDENTIAL-V2-DESIGN.md` §4; `v2_statement.py:50,210-212` |
| β, conservative range-all-four variant | **120** = 4 amounts × 30 | `CONFIDENTIAL-V2-DESIGN.md` §4 (+30,720 B) |
| η relation challenges, pre-canonicalisation | **7** = 2 range + 1 balance + 4 anchor zero-sum | `COIN-BINDING.md` §3.4/§3.7 |
| η relation challenges, after canonicalisation | **9** = 7 + E8/E9 (`(1−e)·A_in = 0` ×2) | `CONFIDENTIAL-V2-DESIGN.md` §3.3, §4 (7→9) |
| ω weight draws | **4**, one per coin group (2 in, 2 out) | `COIN-BINDING.md` §3.4 eq (11); review C2's "+4" |
| α index checks (inherited) | 2 binary checks + 1 tensor term (depth 2) | `setmembership.py:815` |

The units matter: **67** pairs = 60 β + 7 η (the review's C2 number); **69** = 60 + 9 after canonicalisation;
**137** roots = 60 + 5 ordinary η + 4×18 zero-sum (§3). The two inherited α binary checks would add
`2/q^4 = 2^-127`, invisible here. V1's relaxed-carry challenge matrix `R` (`ALPHA-SLOTS.md`, "The relaxed carry
bound") has a separate `2^-n` term and is not part of this V2 count; if the carry row is adopted it must be booked
separately.

## 3. The zero-sum relation, and the transcript hook it needs

### 3.1 The relation and its degree

`COIN-BINDING.md` §3.4 eq (11), one relation per coin group `c`:

```
(11)   Σ_{r=1..18} ω_c^r · m_{c,r} = 0
```

The 18 messages are the head-anchor rows; they must be zero or `T_0,c` is not tied to the commitment opening.
As a polynomial `P_c(X) = Σ_{r=1..18} X^r m_{c,r}`: if the message vector is not identically zero then `P_c` is
non-zero of degree at most 18, and `P_c(0) = 0` because the sum starts at `r = 1`. In a slot where the residual is
non-zero there are therefore at most **18** roots: the always-present `ω = 0` plus at most 17 roots of `P_c/X`.
The doc's "degree 17 … times 17" silently assumes a unit check on `ω` that is not specified; the honest count is
**18**. The zero root is harmless under a full-uniform draw (`P(ω = 0) = q^-128 = 2^-4096` for the ring element),
but it must be counted, and if a unit check were added the count would be 17.

### 3.2 The bound

Per relation `18/q^4 = 2^-123.83` (one violated slot bounds the 32-slot conjunction). Union over the four
relations: `72/q^4 = 2^-121.83`. Under the paper's marginal: `18p^4 = 2^-121.43` per relation, `72p^4 =
2^-119.43` for the union. This is the single largest new term in the budget.

### 3.3 The transcript hook (finding C3)

The relation cannot be expressed with the primitive as it stands: `LinearRelation` takes fixed public weights
passed to `prove`/`verify` before the transcript runs (`setmembership.py:428-449`), and `Keys` has no anchor rows
or positions (lines 251-283). "Same code, new parameters" is false. The hook needs:

1. **A draw point after the commitments and before ψ.** `ω_c` must be derived after the whole commitment vector —
   anchor components, range rows, amount rows — has been absorbed, and before ψ (`ψ_lin` contains
   `Σ_j ω_c^r·a_j`). **The order is load-bearing:** if `ω` were known at commitment time, a prover satisfies (11)
   with non-zero messages — e.g. `m_1 = −ω, m_2 = 1` gives `ω(−ω) + ω²·1 = 0` — and the head rows are never forced
   to zero.
2. **A full-uniform `R_q` draw, not the ternary stream.** One `_draw` per coin group, own label (e.g.
   `b"omega-anchor-c"`), pinned group order. `_draw_ternary` would be a ~124-bit regression: `P(ω_s = 0) = 2^-4`
   per slot and that slot's relation is vacuous.
3. **Powers as ring powers** `ω_c^1..ω_c^18`, no constant term (so the zero root is real and counted), 18 positions
   pinned to the group's 18 anchor head rows.
4. **A separate η.** The relation remains one of the 9 η-scaled relations; ω is a weight generator, η the
   de-synchroniser, different streams.
5. **Python/Rust parity.** Same label, byte length, absorb index, group order, power convention; a fixture pinning
   the four ω vectors and a differential corpus. A mismatch is a consensus fork, not a bug (`COIN-BINDING.md` §6
   falsifier 4).

None of this is implemented, and none of it is in a toy: the zero-sum relation is **specified**, not built.

## 4. The per-constraint table and the total budget

The arithmetic is reproduced by `experiments/confidential_v2/alpha_slots_v2.py`; the numbers are its output.
`q = 4,294,966,337`, `q^4 = 2^127.999999`, `q^-4 = 2^-128.00`; the optimistic marginal is `q^-4`, the paper's is
`p^4 = 2^-125.60` (2.40 bits worse).

| constraint class | count | roots `R` | per constraint, `q^-4` | per constraint, `p^4` | union, `q^-4` | union, `p^4` |
|---|---:|---:|---:|---:|---:|---:|
| β range checks | 60 | 1 | 2^-128.00 | 2^-125.60 | **2^-122.09** | **2^-119.69** |
| ordinary η (2 range + 1 balance + 2 canonicalisation) | 5 | 1 | 2^-128.00 | 2^-125.60 | **2^-125.68** | **2^-123.28** |
| zero-sum η | 4 | 18 | 2^-123.83 | 2^-121.43 | **2^-121.83** | **2^-119.43** |
| **V2 subtotal** | 69 β+η, 137 roots | | | | **2^-120.90** | **2^-118.50** |
| **knowledge-error floor (F1)** | — | — | | | **2^-120.60** | **2^-120.60** |
| **total (union)** | | | | | **2^-119.74** | **2^-118.20** |

* **Optimistic.** `137/q^4 = 2^-120.90`; adding the `2^-120.60` floor by union gives **2^-119.74**. The α-slot
  accounting alone adds **0.86 bits** above the floor, so a `2^-120` total claim fails by **0.26 bits**; the
  α-slot term would have to fall to about `2^-121.55` (≈87 roots) for the total to reach `2^-120`.
* **Paper's marginal.** `137p^4 = 2^-118.50`, total **2^-118.20**: a `2^-120` claim fails by **1.80 bits**, and
  the accounting sits **2.40 bits** above the floor.
* **Conservative range-all-four.** 120 β + 5 + 72 = 197 roots: `2^-120.38`, total **2^-119.48**; paper
  **2^-117.76**. The +30,720 B buys a worse number because the extra 60 β are new constraints.
* **The review's split.** `67/q^4 = 2^-121.93` and `72/q^4 = 2^-121.83` with the floor give **2^-119.73**
  optimistic and **2^-118.18** paper — 0.01 bit from the canonicalised figures: the 67 is pre-canonicalisation,
  adding 72 roots on top over-counts the 4 zero-sum η inside the 67 by `4/q^4 = 2^-126`, and the 2
  canonicalisation η are omitted. The reproduction confirms the review's ≈2^-119.7 / ≈2^-118.

**Does a `2^-120`-level claim survive? No.** Review C2 says "no, with margin", and the arithmetic reproduces it:
optimistically the total is `2^-119.74` (above `2^-120`), and under the paper's marginal `2^-118.20` (1.8 bits
above). The design's "≈120 bits" has no margin before the terms §1.3 excludes: the `c*`-unit heuristic adds
`32/q^4 = 2^-123` (not included), the Fiat–Shamir loss is unquantified, and A9/A11/CB-1 are separate assumptions.
**The best case this constraint set supports is ≈2^-119.7; the paper's marginal puts it at ≈2^-118. A `2^-120`
claim is not established and, with these counts, cannot be.**

## 5. What is not derivable here, and what a reviewer should be given

This draft does not close C2's dispute, because C2's note is still not in the tree; the review itself records
that it could not resolve A6 beyond "not written here". What is missing:

1. **The per-constraint accounting.** U1's non-degeneracy claim is assumed, not derived. The derivation needs the
   V2 verifier equation written out as a polynomial in `c` with its slot coefficients, and the final-challenge
   root count made explicit (1 vs 2 roots per slot changes the table by up to 1 bit).
2. **The marginal.** Neither `q^-4` nor `p^4` is derived for the V2 transcript: `q^-4` is exact only for the
   full-uniform draws this code makes, `p^4` is the paper's own marginal, and the actual V2 marginal is open item 9
   of `SOUNDNESS-PROOFS.md` §8. The ternary stream cannot be reused for A6 (`P(slot value = 0) = 2^-4`).
3. **The zero-sum relation.** §3.3's hook, positions, power convention and parity are specified but not
   implemented; no toy, no cross-language fixture, falsifier 4 unexercised.
4. **The terms outside the table.** The `c*`-unit event (`32/q^4`, load-bearing for value), Fiat–Shamir loss,
   A3/A11 extraction, CB-1 and A9 are all outside the 137 roots. They are non-negative, so adding them can only
   worsen the total.
5. **The counts are contested in the documents** (7 vs 9 relations, 60 vs 120 β, per-amount vs per-transaction
   units). This draft uses 9-after-canonicalisation and states every number's provenance; if the adopted statement
   changes, the table must be regenerated, not scaled.

What a reviewer should be given, in the order that makes an audit cheap: (i) the external C2 note, or the same
derivation written out — the single missing source; (ii) one pinned V2 statement and transcript schedule: every
matrix row, commitment position, challenge label and byte length, absorb index, group order and the ω hook;
(iii) the verifier identity for one constraint, per slot, with coefficients — the derivation of U1; (iv) the actual
challenge marginal, or a proof that full-uniform `R_q` draws are covered by SMILE's extraction at these parameters;
(v) `alpha_slots_v2.py` and an executable negative per constraint in both languages, including a zero-sum relation
that a non-zero message vector passes only with probability ≤18/q^4. Until then the correct status is the review's:
**A6 is not written; this document is a draft of it.**

## 6. Reproduction, and how to attack this document

```
python experiments/confidential_v2/alpha_slots_v2.py
```

prints constants and provenance, the counts, the zero-sum bound, both marginals, the totals above, and
`RESULT: all 13 expected checks behaved as stated` with the V2 total `2^-119.74` optimistic / `2^-118.20` under the
paper's marginal and `NO 2^-120-level claim survives`. Exit code 0. The script is arithmetic over transcribed
constants, not a proof.

Cheapest attacks, in the order this draft expects to fall: **(1)** kill U1 — find a constraint whose per-slot
coefficient is challenge-independent in some slot, or a strategy making the violated slot's coefficient zero;
**(2)** kill the marginal — exhibit the real V2 marginal, or show the full-uniform α/β/η draws are not covered by
extraction at all, so the optimistic column is inadmissible; **(3)** kill the final-challenge step — count the `c`
roots per slot and check whether the table's omission of that term hides another `q^-4`-sized addend; **(4)**
attack the counts — a 10th relation, or a β stream that is per-transaction rather than per-output; **(5)** attack
the hook — an absorb point where the anchor commitments are not yet covered, or a Python/Rust parity gap, either
of which turns the zero-sum relation into a free pass; **(6)** attack the zero root — bias the ω draw and exploit
the 18-root window.

A finding that survives reproduction should become a review record and a regression test, as the 2026-12-03
reviews did. This document is the draft those findings are supposed to be filed against.
