# Confidential V2 — figure ledger (2026-12-04)

**Status: design only, unproven; this ledger is not evidence.** Nothing in Confidential V2 is implemented,
activated, reviewed or claimed (owner decision D15; `docs/CONFIDENTIAL-V2.md` §7). This page exists so a
reviewer can tell a current V2 figure from a retired one: it lists the adopted statement and size numbers,
their source or derivation, and the historical figures they replaced. Every number here is **formula
arithmetic**, not a measurement; the adopted arithmetic is implemented in
`radix_core/candidate_b/lattice/v2_statement.py`.

**Scope.** The ledger covers the four construction documents: [design](CONFIDENTIAL-V2-DESIGN.md),
[assumptions](CONFIDENTIAL-V2-ASSUMPTIONS.md), [coin-binding](CONFIDENTIAL-V2-COIN-BINDING.md) and
[ZK plan](CONFIDENTIAL-V2-ZK.md). A retired figure may appear only where the text marks it retired — the
DESIGN §3 reconciliation note and the cross-references to this ledger. An unmarked occurrence in any of the
four is a defect. The audit, the layout review and `PLAN.md` C-33 name the retired set on purpose: they are
findings and records, not current claims.

## 1. Current figures (one statement, no alternative)

| Figure | Adopted value | Source / derivation |
|---|---|---|
| Per-input relation | **24 rows × 34 columns** = 4 `A` + 1 `A'` + 18 `B_c` + 1 `b_c`; witness 34; base masking width `W_0 = 49` | `v2_statement.py` `relation_layout()`; coin-binding §3.3, §3.7 |
| 2-in/2-out transaction | **48 rows × 68 columns**; witness 68; pads 84; `W_0 = 73`; response **`z` = 157**; commitment response **`z'` = 68** | `v2_statement.py` `transaction_layout()`; coin-binding §3.7 |
| 1-in/1-out transaction | 24 rows; witness 34; pads 42; `z` = 91; `z'` = 34; 112 components; 90,624 B | `v2_statement.py` (same formulas; review G3) |
| Range rows | 60 for two outputs (2 × 30 binary planes); 120 in the conservative range-all-four variant | `v2_statement.py` `RANGE_PLANES`; design §3.4 |
| Commitment components | **204** = 10 head + 48 matrix + 5 descent/aux + 4 second-ring + 76 anchor + 60 range + 1 psi; **208** with the four carries | `v2_statement.py`; coin-binding §3.7; review G4 |
| Proof bytes | **163,328 B** = 204·512 + 225·256 + 2·512 + 2·128; **165,376 B** with carries | `v2_statement.py`; coin-binding §3.7; review G4 |
| Wire bytes (2.5× envelope) | **408,320 B**; **413,440 B** with carries | `v2_statement.py`; coin-binding §3.7 |
| BDLOP `B0` | **1280×20096** (2-in/2-out, 10×157 ring) / **1280×11648** (1-in/1-out, 10×91 ring) — not in the estimator | review G1; design §4; ZK §2.3, §4.6 |
| Note coin key | `[B_c; b_c]` = 2432×2688 integers (`B_c` alone 2304×2688) — not in the estimator | design §4; coin-binding §4.3 |
| Ring statement per input | **12.0 MiB** = 12,582,912 B = 1,024 × 24 × 512; two-input digest ≈24 MiB | `v2_statement.py`; coin-binding §3.7 |
| Verification time | **≈1.0 s** desktop = 49,152 ring multiplications at 19.5 µs plus ≈24 MiB at 370 MB/s | coin-binding §3.7; design §6 |
| Binding margin | `2β′ = 2·464·68·16 ≈ 2^19.95`, ≈7.5 bits at the 68-component witness | coin-binding §4.2; a parameter check, **not** a security estimate |

The key matrix `A` is **unchanged** at 512×1664; the proved relation's key block is `A` followed by zero
coin columns (34 columns per relation, 68 per transaction). The V2 `B0`, `[B_c; b_c]` and margin are
formula arithmetic and are **not priced** — the estimator has not been re-run for these instances
(C-2/C-32), and the shipped estimator figures may not be quoted for them.

## 2. Retired figures (do not quote as current)

| Retired figure | Replaced by | Retired because |
|---|---|---|
| 27-row per-input statement with `R_in`/`R_out` rows | 24-row per-input relation; 48 rows for 2-in/2-out | review E1, §5 item 1 |
| 111 commitment components | 204 (208 with carries) | review G4/G7; different layout |
| 112,896 B proof / 110.2 KiB | 163,328 B (165,376 B with carries) / ≈159.5 KiB (≈161.5 KiB) | review G4/G7 |
| `W = 52`, `z` = 52, `z'` = 162 (162 responded secrets) | `W_0 = 73` → `z` = 157; `z'` = 68 (pads live in `z`) | review E1; coin-binding §3.7 |
| `B0` = 1280×6656 (10×52) | 1280×20096 / 1280×11648 | review G1 |
| 14.2 MB per-input ring statement | 12.0 MiB (12,582,912 B) | review G1/G7 |
| 27 polynomials per member | 24 polynomials per member (24 rows × 512 B) | review G7; follows the row count |
| 6.2/6.23-bit margin at `2β′ ≈ 2^21.2` (the 162-width witness) | ≈7.5 bits at 68 components, `2β′ ≈ 2^19.95` | review G2/G7 |
| 1.15 s desktop verification | ≈1.0 s | review G7 |
| 3 tx/1 MB, 0.025 tx/s, ~12 tx at 4 MB | 2 tx/1 MB, ~8 tx at 4 MB (wire ≈408 KB) | review G5 |
| 570,093,820 supply comments (D16 residue) | 570,100,000 = the supply cap, reached on the minted path (heights 1..1,000,103) | D16 retracted; not a V2 statement figure, and absent from these four documents (product comments are C-31's) |

The `statement_sketch.py` reproduction still prints the retired first-pass layout, components and
byte figures; its output must not be quoted (review G7). The adopted arithmetic is
`v2_statement.py`, quoted in design §6, coin-binding §3.7 and this ledger.

## 3. How to check a quote

1. Locate it in §1: current, with its derivation.
2. In §2, the sentence must itself say `retired`/`superseded`/`historical`; otherwise it is a defect.
3. Reproduce it from `v2_statement.py` (`size_estimate()`, `transaction_layout()`) or coin-binding §3.7; a
   figure that does not reproduce is stale.
4. Distinguish register: statement/layout figures are 24/48 rows, 68/157 widths and 204/163,328 B;
   binding-instance figures are `A` (unchanged), `B0` (20096/11648) and `[B_c; b_c]`; margin figures are
   formula arithmetic only, never a security level.

Deliberately not fixed here: the relation-challenge count (9 in design §4 after E8/E9, 7 in coin-binding
§7.4) is review C2's to re-derive; A6 is unwritten; and the V2 instances are not yet estimator-priced
(C-29, C-32). None changes the statement or size figures above.
