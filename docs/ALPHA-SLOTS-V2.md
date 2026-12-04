# The α-slot accounting for Confidential V2 — a draft to be attacked

> **Status: DRAFT, 2026-12-04, written to answer finding C1 of the independent V2 design review. It is not a
> proof, it has not been audited, and no number here may be quoted as a security level or a claim.** The review
> found that A6 was recorded as "written, unaudited" but was written nowhere: `docs/ALPHA-SLOTS.md` says the
> per-constraint accounting came from external reviewer "C2" and is not in the tree. This writes the argument as
> far as the tree supports, marks every assumption, and hands over the arithmetic in
> `experiments/confidential_v2/alpha_slots_v2.py`. C2's own accounting is still not in the repository (§5 says
> what is missing). **This is the draft the review asked for, not the proof it asked for — attack it (§6).**
>
> **Round-2 corrections (2026-12-04, independent round 2, finding A6-1/Q3).** The second review found this
> draft's arithmetic wrong in both directions; every corrected number below is marked **(round-2 correction)**.
> (i) Each zero-sum relation has **two** challenge dependencies — the ω draw (18 roots) **and the
> de-synchronising η** (one root) — so it is bounded by 19 roots, not 18: **141** roots output-only and **203**
> under the mandatory range-all-four shape, not the previous 137/197 (round-2 correction). (ii) The previous
> draft's "paper-marginal `p^4`" column was a **category error**: α, β and η are full-uniform `_draw` challenges
> with exact `q^-4 = 2^-128`, while `p^4` belongs to the ternary `c`/`c'`/`c*` streams and is already inside the
> `2^-120.6` knowledge-error floor; the honest totals are ≈`2^-119.72` (output-only base) and ≈`2^-119.46`
> (mandatory shape), and no `2^-120` claim survives (round-2 correction). (iii) The previous draft's "a ternary
> ω makes the slot vanish with probability `2^-4`" claim was wrong: a ternary slot vanishes with `p^4`, not
> `2^-4`; `_draw` is still required, but for the exact marginal and one consistent probability space
> (round-2 correction). U1 and the `LinearRelation`/ω-hook gaps below are unchanged, and so is the no-`2^-120`
> conclusion.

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
built ω). It is **not** available for the ternary stream: the previous draft said a ternary challenge has a zero
slot value with probability `2^-4`; that is wrong (round-2 correction) — a ternary **slot** vanishes with `p^4`,
and the ternary streams `c`/`c'`/`c*` are carried by the paper's per-challenge term and the `2^-120.6`
knowledge-error floor (§1.3 U6), not by this table. A ternary ω would still be the wrong choice, but for the
marginal reason in §3.3 item 2.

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
accounting); `E1` one or more of the 60 β violations is undetected (`≤60/q^4`; `≤120/q^4` under the mandatory
range-all-four shape); `E2` one of the 5 ordinary η violations is undetected (`≤5/q^4`; 7 under the mandatory
shape — round-2 correction); `E3` one of the 4 zero-sum violations is undetected (`≤76/q^4`, §3 — round-2
correction); `E4` the `c*`-unit event (`32/q^4` heuristic, outside, §1.3 U7); `E5` Fiat–Shamir loss
(unquantified). A6 bounds `E1∪E2∪E3`; the budget in §4 unions them with the `2^-120.6` floor that stands for
`E0`.

### 1.3 The usage assumptions, explicitly

* **U1** the per-slot non-degeneracy model above — **not derived** (§5 item 1).
* **U2** extraction supplies the messages (A3 extended by A11); A6 bounds the probability that a *violated
  extracted witness* verifies, not that an extracted witness exists.
* **U3** A1/CB-1 make the extracted messages the committed ones; A6 does not reprice either.
* **U4** challenges are drawn after the commitments they constrain, each counted challenge is an independent
  `_draw`. The V2 absorb schedule does not exist yet; parity is finding C3 / audit F5c.
* **U5** the final-challenge root event is **not counted**: the identity is quadratic in `c` (`f² + c f`), and
  the paper's per-challenge term `2p^{d/ell} + q^{-d/ell}` carries it. It can only be added on top.
* **U6** **the marginal (round-2 correction).** Every counted challenge (α, β, η and a correctly built ω) is a
  full-uniform `_draw`: a prescribed slot value has probability exactly `q^-4 = 2^-128`, and that is the marginal
  this table uses. The paper's `p ≈ 2^-31.4` / `p^4 = 2^-125.6` is **not** this marginal: it is the paper's
  per-challenge marginal for the **ternary** streams (`c`, `c'`, `c*`), and `32·p^4 = 2^-120.6` is already the
  knowledge-error floor. Applying `p^4` to α/β/η was a category error in the previous draft; there is no
  separate pessimistic column, and pessimistic = optimistic. (The per-slot *model* is still U1, and the draws
  must be the full-uniform ones U4 requires — that is what remains open, not the marginal's value.)
* **U7** this is not the `c*`-unit event (`32/q^4 ≈ 2^-123` heuristic, load-bearing for value per
  `COIN-BINDING.md` §4.1). It is outside the 141/203 roots (round-2 correction); adding it worsens the total.
* **U8** counts are per *constraint*, not per slot: each β challenge covers all 32 slots through the conjunction.

The honest summary: `q^-4` per constraint is a modelling assumption plus an arithmetic table, not a proven
per-slot theorem. **A6 remains, in the strict sense, a draft.**

## 2. The V2 constraint set and its counts

The design's earlier "3 relations / 63 pairs" counted the amount layer only (60 β + 2 range + 1 balance) and
mixed per-amount and per-transaction units; it is superseded by the review's C2.

| class | count | provenance |
|---|---:|---|
| β range checks | **60** = 2 outputs × 30 bit planes | `CONFIDENTIAL-V2-DESIGN.md` §4; `v2_statement.py:50,210-212` |
| β, range-all-four (mandatory under MINT §4; previously the "conservative variant") | **120** = 4 amounts × 30 | round-2 correction; `CONFIDENTIAL-V2-DESIGN.md` §4 (+30,720 B); `CONFIDENTIAL-V2-MINT.md` §4 |
| η relation challenges, pre-canonicalisation | **7** = 2 range + 1 balance + 4 anchor zero-sum | `COIN-BINDING.md` §3.4/§3.7 |
| η relation challenges, after canonicalisation | **9** = 7 + E8/E9 (`(1−e)·A_in = 0` ×2) | `CONFIDENTIAL-V2-DESIGN.md` §3.3, §4 (7→9) |
| η relation challenges, mandatory range-all-four | **11** = 9 + 2 extra range relations | round-2 correction; `CONFIDENTIAL-V2-MINT.md` §4 (range-all-four mandatory) |
| ω weight draws | **4**, one per coin group (2 in, 2 out) | `COIN-BINDING.md` §3.4 eq (11); review C2's "+4" |
| α index checks (inherited) | 2 binary checks + 1 tensor term (depth 2) | `setmembership.py:815` |

The units matter: **67** pairs = 60 β + 7 η (the review's C2 number, pre-canonicalisation); **69** = 60 + 9
after canonicalisation. The **root counts** are (round-2 correction): **141** output-only = 60 β + 5 ordinary η
+ 4×19 zero-sum, and **203** under the mandatory range-all-four shape = 120 β + 7 ordinary η + 4×19. The 19 is
18 ω-roots plus 1 de-synchronising η root (§3.2); the mandatory shape doubles the range β rows and takes the
relation count from 9 to 11, so the ordinary η go from 5 to 7. The previous draft's 137 = 60 + 5 + 4×18 and
197 = 120 + 5 + 72 are withdrawn (round-2 correction): both omitted each zero-sum relation's de-synchronising η
(4 roots), and 197 also omitted the mandatory shape's two extra range η. The two inherited α binary checks would
add `2/q^4 = 2^-127`, invisible here. V1's relaxed-carry challenge matrix `R` (`ALPHA-SLOTS.md`, "The relaxed
carry bound") has a separate `2^-n` term and is not part of this V2 count; §4.1 treats the relaxed range/carry
route as the only visible way to cut roots.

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

### 3.2 Two challenge dependencies, and the bound (round-2 correction)

The relation has **two** challenge dependencies, not one.

1. **The ω dependency.** The residual is a polynomial in ω of degree at most 18, so a violated relation survives
   an ω draw only on one of its at most 18 roots (§3.1) — probability `18/q^4`.
2. **The de-synchronising η dependency.** The relation is one of the independent η-scaled relations (hook item
   4), so the verifier sees its residual only premultiplied by its own relation challenge `η`. In the
   independent-challenge mode the survivors are `c²·Σ_k η_k·ρ_k` (`setmembership.py:820-924`), so a violated
   zero-sum residual is also invisible when **η = 0**: one root, probability `q^-4`. This is the same
   de-synchronising role the ordinary η relations have.

ω and η are independent full-uniform `_draw`s with different labels, so the per-relation bound is their union:
`18/q^4 + 1/q^4 = 19/q^4 = 2^-123.75` (round-2 correction). One violated slot bounds the 32-slot conjunction, as
for every other constraint. Union over the four relations: `4 × 19 = 76` roots, `76/q^4 = 2^-121.75`
(round-2 correction). The previous draft's `18/q^4 = 2^-123.83` per relation and `72/q^4 = 2^-121.83` union
counted only the ω dependency (round-2 correction). This is the single largest new term in the budget.

### 3.3 The transcript hook (finding C3)

The relation cannot be expressed with the primitive as it stands: `LinearRelation` takes fixed public weights
passed to `prove`/`verify` before the transcript runs (`setmembership.py:428-449`), and `Keys` has no anchor rows
or positions (lines 251-283). "Same code, new parameters" is false. The hook needs:

1. **A draw point after the commitments and before ψ.** `ω_c` must be derived after the whole commitment vector —
   anchor components, range rows, amount rows — has been absorbed, and before ψ (`ψ_lin` contains
   `Σ_j ω_c^r·a_j`). **The order is load-bearing:** if `ω` were known at commitment time, a prover satisfies (11)
   with non-zero messages — e.g. `m_1 = −ω, m_2 = 1` gives `ω(−ω) + ω²·1 = 0` — and the head rows are never
   forced to zero.
2. **A full-uniform `R_q` draw, not the ternary stream** (round-2 correction to the reason, not the
   recommendation). One `_draw` per coin group, own label (e.g. `b"omega-anchor-c"`), pinned group order. The
   reason is the **exact marginal and one consistent probability space**: the per-slot model uses the exact
   `q^-4 = 2^-128` of a full-uniform `R_q` draw, whereas a ternary challenge slot vanishes with the paper's
   `p^4 = 2^-125.6` — a marginal that belongs to the `c`/`c'`/`c*` streams and is already inside the `2^-120.6`
   floor. (The previous draft claimed a ternary ω would make a slot vacuous with probability `2^-4` and cost
   ~124 bits; that claim is wrong and withdrawn. The 2.4-bit difference between `q^-4` and `p^4` is already
   priced in the floor, not avoided by `_draw`.)
3. **Powers as ring powers** `ω_c^1..ω_c^18`, no constant term (so the zero root is real and counted), 18 positions
   pinned to the group's 18 anchor head rows.
4. **A separate η.** The relation remains one of the 9 (11 under the mandatory shape) η-scaled relations; ω is a
   weight generator, η the de-synchroniser, different streams — and §3.2 counts both: 18 ω-roots plus the one
   η = 0 root per relation.
5. **Python/Rust parity.** Same label, byte length, absorb index, group order, power convention; a fixture pinning
   the four ω vectors and a differential corpus. A mismatch is a consensus fork, not a bug (`COIN-BINDING.md` §6
   falsifier 4).

None of this is implemented, and none of it is in a toy: the zero-sum relation is **specified**, not built.

## 4. The per-constraint table and the total budget

The arithmetic is reproduced by `experiments/confidential_v2/alpha_slots_v2.py`; the numbers are its output.
`q = 4,294,966,337`, `q^4 = 2^127.999999`, `q^-4 = 2^-128.00`. There is **one** marginal for α/β/η/ω — the
exact full-uniform `_draw` marginal `q^-4`. The previous draft's second column, the paper's
`p^4 = 2^-125.60`, is **not applicable** (round-2 correction): it is the ternary streams' marginal and is
already inside the `2^-120.6` knowledge-error floor, so a `p^4` column here is a category error. There is no
pessimistic total separate from the optimistic one.

| constraint class | count | roots `R` | per constraint, `q^-4` | union, `q^-4` |
|---|---:|---:|---:|---:|
| β range checks (output-only default) | 60 | 1 | 2^-128.00 | **2^-122.09** |
| ordinary η (2 range + 1 balance + 2 canonicalisation) | 5 | 1 | 2^-128.00 | **2^-125.68** |
| zero-sum η, both dependencies (ω + de-synchronising η) | 4 | 19 | 2^-123.75 | **2^-121.75** |
| **V2 subtotal, output-only** | **141 roots** = 60 + 5 + 4×19 (round-2 correction) | | | **2^-120.86** |
| **V2 subtotal, mandatory range-all-four** | **203 roots** = 120 + 7 + 4×19 (round-2 correction) | | | **2^-120.33** |
| **knowledge-error floor (F1)** | — | — | | **2^-120.60** |
| **total (union), output-only** | | | | **2^-119.72** |
| **total (union), mandatory** | | | | **2^-119.46** |

The corrected cells — the 19-root row, the 141/203-root subtotals and both totals — are round-2 corrections
(round-2 correction).

* **Output-only default (round-2 correction).** 141 roots; the α-slot term is `141/q^4 = 2^-120.86`; unioned
  with the `2^-120.60` floor it gives **2^-119.72**. The α-slot accounting adds 0.87 bits above the floor, so a
  `2^-120` total claim fails by 0.28 bits.
* **Mandatory range-all-four (round-2 correction).** 203 roots = 120 β + 7 ordinary η + 76; the α-slot term is
  `2^-120.33`, total **2^-119.46**, so a `2^-120` claim fails by 0.54 bits. The extra 60 β are new constraints,
  so the mandatory shape is 0.26 bits worse than the output-only default.
* **The review's split (round-2 correction).** `67/q^4 = 2^-121.93` and the corrected zero-sum union
  `76/q^4 = 2^-121.75`, unioned with the floor, give ≈`2^-119.72` (0.01 bit from the corrected total). That
  split is not a separate total: `67 + 76` double-counts the 4 zero-sum η inside the 67 and omits the 2
  canonicalisation η, so the correct book is `67 + 76 − 4 + 2 = 141` roots → `2^-119.72`.
* **No pessimistic column (round-2 correction).** The previous draft's `p^4` totals (`2^-118.50`, `2^-118.20`,
  `2^-117.76`) are withdrawn as a category error; see U6. Under the exact full-uniform marginal, pessimistic =
  optimistic, and there is no second total.

**Does a `2^-120`-level claim survive? No.** The arithmetic reproduces the review's corrected conclusion: the
best case this constraint set supports is ≈`2^-119.72` output-only (round-2 correction) and ≈`2^-119.46` on the
mandatory shape (round-2 correction). The terms §1.3 excludes can only worsen it: the `c*`-unit heuristic adds
`32/q^4 = 2^-123` (not included), the Fiat–Shamir loss is unquantified, and A9/A11/CB-1 are separate assumptions.
**No `2^-120` claim is established and, with these counts, cannot be.**

### 4.1 What would make a `2^-120` line defensible (round-2 correction)

The total is the union of the floor `2^-120.60` with the α-slot term `S/q^4`. To reach `2^-120`, the α-slot term
must be at most `2^-121.55`, i.e. **S ≤ 87 roots** (87.10 by the arithmetic; 87 roots gives `2^-120.0006`, 88
gives `2^-119.995` and fails). With 141 or 203 bit-plane roots the threshold is unreachable by 0.7–1.2 bits.

The only visible route the round-2 review identifies is to replace the bit-plane range rows with the **relaxed
range/carry proof** of the paper's reference [25] (`radix_core/candidate_b/lattice/relaxed.py` exists; its
linear proof is unimplemented). Removing the 60 (or 120) bit-plane β roots and adding the relaxed layer's own 2–4
challenge dependencies leaves **≈83–85 roots** (round-2 correction: 141 − 60 = 81, plus 2–4), which is under the
87-root threshold; at 83–85 roots the union total is ≈`2^-120.02`–`2^-120.01`, i.e. 0.01–0.02 bits *inside* the
`2^-120` line. But the `2^-120.60` floor still dominates: the best the relaxed route can do is *touch* `2^-120`
(with no margin), and most of the remaining 0.6-bit gap to the floor is already spent. It is also a **different
range layer**: its carry challenge matrix `R` carries a separate `2^-n` term booked apart from this table
(`ALPHA-SLOTS.md`, "The relaxed carry bound"), the linear proof is unimplemented, and the range/carry wire format
changes. So a `2^-120` line is not reachable with the current bit-plane range relation set; it would have to be
re-derived on the relaxed layer, and the floor still caps it.

## 5. What is not derivable here, and what a reviewer should be given

This draft does not close C2's dispute, because C2's note is still not in the tree; the review itself records
that it could not resolve A6 beyond "not written here". What is missing:

1. **The per-constraint accounting.** U1's non-degeneracy claim is assumed, not derived. The derivation needs the
   V2 verifier equation written out as a polynomial in `c` with its slot coefficients, and the final-challenge
   root count made explicit (1 vs 2 roots per slot changes the table by up to 1 bit).
2. **The marginal and the model (round-2 correction).** `q^-4` is exact *for the full-uniform draws this code
   makes* (U4/U6); the open item is whether the V2 transcript's counted challenges are those draws and whether
   U1's per-slot polynomial is non-degenerate. Neither `p^4` nor a `2^-118` total belongs in this table: `p^4`
   is the paper's ternary-stream marginal and `32·p^4` is the floor.
3. **The zero-sum relation.** §3.3's hook, positions, power convention and parity are specified but not
   implemented; no toy, no cross-language fixture, falsifier 4 unexercised. §3.2's second dependency (the
   de-synchronising η) is only bookkept; whether the two challenges are truly independent streams is part of the
   hook.
4. **The terms outside the table.** The `c*`-unit event (`32/q^4`, load-bearing for value), Fiat–Shamir loss,
   A3/A11 extraction, CB-1 and A9 are all outside the 141/203 roots (round-2 correction). They are non-negative,
   so adding them can only worsen the total.
5. **The counts are contested in the documents** (7 vs 9 vs 11 relations, 60 vs 120 β, per-amount vs
   per-transaction units). This draft uses 9-after-canonicalisation for the output-only default and 11 for the
   mandatory range-all-four shape, and states every number's provenance; if the adopted statement changes, the
   table must be regenerated, not scaled.

What a reviewer should be given, in the order that makes an audit cheap: (i) the external C2 note, or the same
derivation written out — the single missing source; (ii) one pinned V2 statement and transcript schedule: every
matrix row, commitment position, challenge label and byte length, absorb index, group order and the ω hook;
(iii) the verifier identity for one constraint, per slot, with coefficients — the derivation of U1; (iv) the actual
challenge transcript, or a proof that the counted challenges are full-uniform `_draw`s and that the `η` and `ω`
streams are independent; (v) `alpha_slots_v2.py` and an executable negative per constraint in both languages,
including a zero-sum relation that a non-zero message vector passes only with probability ≤19/q^4. Until then the
correct status is the review's: **A6 is not written; this document is a draft of it.**

## 6. Reproduction, and how to attack this document

```
python experiments/confidential_v2/alpha_slots_v2.py
```

prints constants and provenance, the counts, the zero-sum bound, the marginal (with the `p^4` column explicitly
marked "not applicable" — round-2 correction), the totals, and `RESULT: all 17 expected checks behaved as stated`
with the V2 total `2^-119.72` (141 roots, output-only) / `2^-119.46` (203 roots, mandatory range-all-four) and
`NO 2^-120-level claim survives`. Exit code 0. The script is arithmetic over transcribed constants, not a proof.

Cheapest attacks, in the order this draft expects to fall: **(1)** kill U1 — find a constraint whose per-slot
coefficient is challenge-independent in some slot, or a strategy making the violated slot's coefficient zero;
**(2)** kill the marginal — exhibit a V2 transcript in which the counted α/β/η/ω challenges are not full-uniform
`_draw`s, or a per-slot coefficient not covered by the model, so the exact `q^-4` column is inadmissible (the
ternary marginal is not a route here: it is already the floor — round-2 correction); **(2b)** attack the 19-root
bookkeeping — show the de-synchronising η is not independent of ω, or that the two dependencies do not union as
they appear to; **(3)** kill the final-challenge step — count the `c` roots per slot and check whether the table's
omission of that term hides another `q^-4`-sized addend; **(4)** attack the counts — a 12th relation, or a β
stream that is per-transaction rather than per-output; the mandatory shape is already 203 roots, so this is the
difference between `2^-119.46` and a worse number; **(5)** attack the hook — an absorb point where the anchor
commitments are not yet covered, or a Python/Rust parity gap, either of which turns the zero-sum relation into a
free pass; **(6)** attack the zero root — bias the ω draw and exploit the 18-root window; **(7)** attack the
relaxed-route claim of §4.1 — show the relaxed layer does not actually remove the bit-plane β roots, or that its
carry/`R` term cannot be booked separately.

A finding that survives reproduction should become a review record and a regression test, as the 2026-12-03
reviews did. This document is the draft those findings are supposed to be filed against.

## U1 draft (2026-12-04)

The non-degeneracy claim U1 now has a draft: `docs/ALPHA-SLOTS-V2-U1.md` + `alpha_u1_model.py`. It proves the
single-check reduction and per-constraint root counts at toy scale (F1–F5) and books the inherited α family as
additive, giving **147/209 roots** and totals **2^-119.70 / 2^-119.44** (0.02 bit worse than this document's
141/203). It leaves open **F6**: under U1′ as stated the composition over constraints is worst-case, giving 19
roots and 2^-120.45; resolving F6 is the reviewer's highest-value question. No 2^-120 claim.