# Confidential V2 — figure ledger (2026-12-04)

**Status: design only, unproven; this ledger is not evidence.** Nothing in Confidential V2 is implemented,
activated, reviewed or claimed (owner decision D15; `docs/CONFIDENTIAL-V2.md` §7). This page exists so a
reviewer can tell a current V2 figure from a retired one: it lists the adopted statement and size numbers,
their source or derivation, and the historical figures they replaced. Every number here is **formula
arithmetic**, not a measurement; the adopted arithmetic is implemented in
`radix_core/candidate_b/lattice/v2_statement.py`.

**One statement: C-1.** The adopted composition is one SMILE instance, **two descents**, one `c'`, one
shared `c*` (`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` §2), adopted on the round-2 review's findings
S1/S3/A9-1 (2026-12-04). **No document may quote the retired single-descent D0 figures (`W_0 = 73`,
`z = 157`, 163,328 B / 408,320 B) or the D2 fallback (165,760 B) as the current statement**; they may
appear only where the text marks them retired, superseded or historical.

**Range-all-four is mandatory (DECISIONS D18).** Until A10 is proved, every transaction range-proves **all
four amounts** (two inputs, two outputs), not only the outputs. The **consensus-required** 2-in/2-out shape
is therefore the mandated one: **120 range rows in 4 range relations, 264 components, 196,352 B proof /
490,880 B wire** (268 / 198,400 B / 496,000 B with the four carries). Range rows are commitment components,
so they do not change the witness, `W_0`, `z`, `z'` or `B0`. The output-only shape — 60 rows in 2 relations,
204 components, **165,632 B / 414,080 B** (208 / 167,680 B / 419,200 B with carries) — is retained **for
arithmetic comparison only and is not permitted in consensus**; quoting it as the statement is incomplete.

**Scope.** The ledger covers the V2 construction documents: [design](CONFIDENTIAL-V2-DESIGN.md),
[assumptions](CONFIDENTIAL-V2-ASSUMPTIONS.md), [coin-binding](CONFIDENTIAL-V2-COIN-BINDING.md),
[ZK plan](CONFIDENTIAL-V2-ZK.md) and the [A9 composition specification](CONFIDENTIAL-V2-A9-COMPOSITION.md).
A retired figure may appear only where the text marks it retired — the DESIGN §6 composition note (which also
carries the output-only comparison arithmetic, explicitly labelled comparison-only), A9's historical option
table and the cross-references to this ledger. An unmarked occurrence anywhere is a defect. The audits, the
layout review and `PLAN.md` C-33 name the retired set on purpose: they are findings and records, not current
claims.

## 1. Current figures (one C-1 statement; the mandated range shape is the statement)

| Figure | Adopted value | Source / derivation |
|---|---|---|
| Per-input relation | **24 rows × 34 columns** = 4 `A` + 1 `A'` + 18 `B_c` + 1 `b_c`; witness 34; one-descent messages `k + 2m + 1 = 29`; base masking width `W_0 = 49` | `v2_statement.py` `relation_layout()`; coin-binding §3.3; A9 §2 |
| 2-in/2-out transaction geometry (both range shapes) | **48 rows × 68 columns**; witness 68; **two descents** → messages 58, `W_0 = 78`; pads 84; response **`z` = 162**; commitment response **`z'` = 68**; `h + ω` = 4 × 512 B = 2,048 B; range rows are commitment components, so they do not change these | `v2_statement.py` `transaction_layout()`; A9 §2.2-§3 |
| Range rows / relations — **mandated (D18)** | **120 rows in 4 range relations** = 4 amounts (2 in, 2 out) × 30 binary planes; one range relation per amount | `v2_statement.py` `with_range_all_four()`; DECISIONS D18; design §3.4/§4 |
| Range rows — output-only (comparison only) | 60 rows in 2 relations = 2 outputs × 30 planes; **not permitted in consensus** while the D18 mandate stands | `transaction_layout(range_all_four=False)`; D18 |
| Commitment components | **264 mandated** = 10 head + 2 × 29 descent messages + 76 anchor (4 coins × 19) + 120 range; **268** with the four carries; output-only **204** = same with 60 range (208 with carries) | `v2_statement.py`; A9 §2.3; review G4 |
| Proof bytes | **196,352 B mandated** = 264·512 + 230·256 + 4·512 + 2·128; **198,400 B** with carries; output-only **165,632 B** (167,680 B with carries) is comparison-only | `v2_statement.py` `size_estimate()["shapes"]`; A9 §3 (one `h` and one `ω` per descent); review G4 |
| Wire bytes (2.5× whole-envelope convention) | **490,880 B mandated** = 196,352 × 2.5; **496,000 B** with carries; output-only 414,080 B (419,200 B with carries) is comparison-only | `v2_statement.py`; `PROOF-BUDGET.md` §2.3; review S4; D18 |
| 1-in/1-out transaction (same C-1 formulas) | 24 rows; 34 columns/witness; messages 29; pads 42; `W_0 = 49`; `z` = 91; `z'` = 34; output-only **107** components / **88,064 B** / 220,160 B wire; **mandated 137 / 103,424 B / 258,560 B** | `v2_statement.py`; C-1 formulas; round-2 S3; D18 |
| 3-in/2-out transaction (arithmetic maximum, same C-1 formulas) | 72 rows; 102 columns/witness; messages 87; pads 105; `W_0 = 107`; `z` = 212; `z'` = 102; output-only **252** components / **212,736 B** / 531,840 B wire; **mandated 342 / 258,816 B / 647,040 B** | `v2_statement.py`; C-1 formulas; round-2 S3; D18 |
| BDLOP `B0` | **1280×20736** (2-in/2-out, 10×162 ring), length-bound target `8·d·β′(162)` = 1,231,552,512 = **2^30.20**; **1280×11648** (1-in/1-out, 10×91 ring), target 2^29.37 — not in the estimator; unchanged by the range shape | `v2_statement.py` `b0_layout()`; round-2 S1; pricing plan §2 |
| Note coin key | `[B_c; b_c]` = 2432×2688 integers (`B_c` alone 2304×2688) — not in the estimator | design §4; coin-binding §4.3 |
| Ring statement per input | **12.0 MiB** = 12,582,912 B = 1,024 × 24 × 512; two-input digest ≈24 MiB | `v2_statement.py`; A9 §3 |
| Verification time | **≈1.03 s** desktop = 49,152 ring multiplications at 19.5 µs plus ≈24 MiB at 370 MB/s | A9 §3; `PROOF-BUDGET.md` §2.4; design §6 |
| Binding margin | `2β′ = 2·464·68·16 ≈ 2^19.95`, ≈7.5 bits at the 68-component witness | coin-binding §4.2; a parameter check, **not** a security estimate |

The **mandated** statement figure is **196,352 B proof / 490,880 B wire** (D18); the 165,632 B output-only
row is present only so the comparison can be reproduced, not as an alternative statement — a document that
quotes it as *the* size is incomplete, not current. The key matrix `A` is **unchanged** at 512×1664; the
proved relation's key block is `A` followed by zero coin columns (34 columns per relation, 68 per
transaction). The wire row is the 2.5× whole-envelope convention: the measured transaction/proof ratio
already contains the two ring-reference vectors (2 × 1,024 × 16 B = 32,768 B as base64url) and the base64url
keys/tags/hints, so adding them to the product would double-count them — that was the earlier line's
arithmetic error (review S4). The V2 `B0`, `[B_c; b_c]` and margin are formula arithmetic and are **not
priced** — the estimator has not been re-run for these instances (C-2/C-32), and the shipped estimator
figures may not be quoted for them. `2^30.20` / `2^29.37` are formula-arithmetic length-bound targets, not
estimates.

## 2. Retired figures (do not quote as current)

| Retired figure | Replaced by | Retired because |
|---|---|---|
| **D0 single descent: `W_0 = 73`, `z` = 157, `z'` = 68, 204 components, 163,328 B proof / 408,320 B wire** | **C-1 mandated range-all-four: `W_0 = 78`, `z` = 162, `z'` = 68, 264 components, 196,352 B / 490,880 B** (output-only C-1: 204 components, 165,632 B / 414,080 B, comparison-only) | round-2 S1/S3/A9-1: D0 mixed a two-descent component count with a one-descent `W_0` (A9 §1) |
| **C-1 output-only as *the* statement: 204 components, 165,632 B / 414,080 B (167,680 / 419,200 B with carries)** | **C-1 mandated range-all-four: 264 components, 196,352 B / 490,880 B (268 / 198,400 B / 496,000 B with carries)** | DECISIONS D18: range-all-four is mandatory until A10 is proved; output-only is comparison-only and not permitted in consensus |
| **D2 fallback: 165,760 B proof (two `c'` draws, two `c*`)** | C-1 mandated range-all-four 196,352 B with one `c'` and one shared `c*` | A9 §5; round-2 Q2: +128 B, a new Fiat–Shamir variant and a joint fork theorem for no soundness gain; not adopted |
| **112 components / 90,624 B for 1-in/1-out** | output-only 107 components / 88,064 B; **mandated 137 / 103,424 B** | round-2 S3: the retired formula charged a fixed two-descent auxiliary count; C-1 counts one descent's 29 messages; D18 adds the input range rows |
| **266 components / 220,672 B for 3-in/2-out** | output-only 252 components / 212,736 B; **mandated 342 / 258,816 B** | round-2 S3: the retired formula charged a fixed auxiliary count and 38 anchor components per *input* rather than 19 per *coin*; D18 adds the input range rows |
| 27-row per-input statement with `R_in`/`R_out` rows | 24-row per-input relation; 48 rows for 2-in/2-out | review E1, §5 item 1 |
| 111 commitment components | 264 mandated (268 with carries); 204 output-only comparison (208 with carries) | review G4/G7; different layout; D18 |
| 112,896 B proof / 110.2 KiB | 196,352 B mandated (198,400 B with carries) / ≈191.8 KiB (≈193.8 KiB); output-only comparison 165,632 B | review G4/G7; round-2 S1; D18 |
| `W = 52`, `z` = 52, `z'` = 162 (162 responded secrets) | `W_0 = 78` → `z` = 162; `z'` = 68 (pads live in `z`) | review E1; A9 §3 |
| `B0` = 1280×6656 (10×52) | 1280×20736 (10×162) / 1280×11648 (10×91) | review G1; round-2 S1 |
| 14.2 MB per-input ring statement | 12.0 MiB (12,582,912 B) | review G1/G7 |
| 27 polynomials per member | 24 polynomials per member (24 rows × 512 B) | review G7; follows the row count |
| 6.2/6.23-bit margin at `2β′ ≈ 2^21.2` (the 162-width witness) | ≈7.5 bits at 68 components, `2β′ ≈ 2^19.95` | review G2/G7 |
| 1.15 s desktop verification | ≈1.03 s | review G7; A9 §3 |
| 3 tx/1 MB, 0.025 tx/s, ~12 tx at 4 MB | 2 tx/1 MB, ~8 tx at 4 MB (mandated wire ≈490.9 KB; output-only comparison ≈414 KB) | review G5; D18 |
| 570,093,820 supply comments (D16 residue) | 570,100,000 = the supply cap, reached on the minted path (heights 1..1,000,103) | D16 retracted; not a V2 statement figure, and absent from these V2 documents (product comments are C-31's) |

One formula correction is recorded here because A9's §3 block is internally inconsistent (round-2 S3):
`h/ω bytes = 2·n_in·512` — one full `R_q` element for `h` and one for `ω` per descent, so 4 elements =
2,048 B at 2-in/2-out. A9's printed `4·n_in·512` would give 167,680 B and collide with the output-only
with-carries figure (and, at the mandated shape, 198,400 B, colliding with the mandated with-carries
figure); its own table rows use the `2·n_in·512` arithmetic, which this ledger pins.

The `statement_sketch.py` reproduction still prints the retired first-pass layout, components and byte
figures; its output must not be quoted (review G7). The adopted arithmetic is `v2_statement.py`, quoted in
design §6 and this ledger, with the C-1 specification in A9 §2-§3.

## 3. How to check a quote

1. Locate it in §1: current, with its derivation. The mandated statement figure is the range-all-four one
   (196,352 B / 490,880 B; 198,400 / 496,000 B with carries); the output-only 165,632 B row is comparison-only.
2. In §2, the sentence must itself say `retired`/`superseded`/`historical`; otherwise it is a defect.
3. Reproduce it from `v2_statement.py` (`size_estimate()["shapes"]`, `transaction_layout(range_all_four=...)`,
   `with_range_all_four()`, `b0_layout()`); a figure that does not reproduce is stale.
4. Distinguish register: statement/layout figures are 24/48 rows, 78/162 widths and **264/196,352 B mandated**
   (with carries 268/198,400 B), with the output-only 204/165,632 B (208/167,680 B) explicitly comparison-only;
   binding-instance figures are `A` (unchanged), `B0` (20736/11648, targets 2^30.20/2^29.37) and `[B_c; b_c]`;
   margin figures are formula arithmetic only, never a security level.

Deliberately not fixed here: the relation-challenge count (9 in design §4 after E8/E9, 7 in coin-binding
§7.4 — 11 under the mandatory shape, review A6-1) is review C2's to re-derive; A6 is unwritten; and the V2
instances are not yet estimator-priced (C-29, C-32). Documents still quoting D0 are being converged under
the round-2 remediation (S1/S3): an unmarked D0/D2 occurrence anywhere is a defect, not an alternative
statement, and so is an unlabelled output-only 165,632 B. None of these changes the statement or size
figures above.
