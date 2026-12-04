# Confidential V2 statement layout — adversarial review

**Scope.** `v2_statement.py` and its 8 tests, checked against `docs/CONFIDENTIAL-V2-DESIGN.md` §3 (including
the 24-row reconciliation), `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3.2-§3.7, the mint no-wrap rule, the
`experiments/confidential_v2/` toys and the real helpers (`params.SMILE`, `setmembership.masking_width`).
Not modified.

**Verdict.** Block/row/witness counts are correct and the 27-row sketch is correctly rejected, but both
response-width fields are wrong and the tests pin them. **7 findings (2 high, 3 medium, 2 low).** Tests:
`python -m pytest tests/test_v2_statement_layout.py -q` → **8 passed**.

## Findings

### F1 (High) — `z'` is not "inherited at 13"; it is 34 per relation / 68 per transaction
- **Where:** `v2_statement.py:141` `z_prime_width_inherited=parameters.matrix_cols`; field at `:73`; docstring
  `:12-13` calls the width "open"; `tests/test_v2_statement_layout.py:48` asserts `... == SMILE.matrix_cols == 13`.
- **Quoted doc value:** coin-binding §3.3 (`:107-108`) "witness is `w = (s, rho_w)` ... (34 components; for two
  inputs, 68). The proved matrix `M` is 24 rows by 34 columns"; §3.7 (`:215`) "`ell` 13 -> 34 (one relation) /
  68 (transaction)". `experiments/confidential_v2/coin_binding.py:70` `TX_WITNESS = ... # 68`.
- **Why wrong:** in SMILE `z'` is the response over the **proved matrix's witness** (`mask_prime` has
  `sm.matrix_cols` width at `setmembership.py:687` only because the shipped witness is the 13-key secret). The
  V2 matrix has 34 columns, so `z'` must cover 34 (68 for two inputs). The module simultaneously states
  `witness_per_input=34` and masks only 13 of those 34 coordinates — internally inconsistent.
- **Reproduction:** `python -c "from radix_core.candidate_b.lattice import v2_statement as V2; print(V2.statement_layout().witness_total, V2.statement_layout().z_prime_width_inherited)"` → `68 13`.
- **Correct:** `z'_width = inputs * (SMILE.matrix_cols + COIN_WIDTH)` = 34 / 68 (coin-binding §3.7).

### F2 (High) — `z_width=49` is the one-relation base `W_0` without the pad blocks, not the response `z`
- **Where:** `v2_statement.py:140` `z_width=masking_width(2, parameters, relation_rows)`; `:120-121` says
  "`W' = 157` is the coin-opening/witness width, not this response width"; `test...py:44-45` asserts 49.
- **Quoted doc value:** coin-binding §3.7 (`:201-203`) "For one relation: ... masking width `W_0 = ... = 49`.
  For 2-in/2-out ... matrix rows 48, witness 68, `W_0 = 73`, four pad blocks add 84, so `W' = 157`"; `:215-216`
  "`W` 31 -> 91 (1-in/1-out, pads included) / 157 (2-in/2-out)"; `:257` "B0 changes with the masking width
  (10 x 91 or 10 x 157 ring)". Coins' pads live inside `r_comm` (§3.2, `:91-95`).
- **Why wrong:** 49 is only `W_0` for **one** relation and no pads. `z` masks `r_comm`, which grows with the
  second relation's 24 rows and 4 coins x 21 pad coordinates. The note also reverses the mapping: 157 is `z`,
  34/68 is `z'`. `z_width` does not change with `inputs` (3 inputs → still 49), so this is not the 2-in/2-out
  transaction it reports (`witness_total=68`).
- **Reproduction:** `python -c "from radix_core.candidate_b.lattice.setmembership import masking_width as m; from radix_core.candidate_b.lattice.params import SMILE; print(m(2,SMILE,48)+4*21)"` → `157`.
- **Correct:** `z = masking_width(2, SMILE, inputs*24) + (inputs+outputs)*21` = **157** (2-in/2-out), **91**
  (1-in/1-out, coin-binding §3.7); `z'` = **68** / **34**. Conditional on A9's "masked image committed
  separately" assumption (mark it), not on the superseded design §6 figures (`z'=162, z=52`).

### F3 (Medium) — the layout mixes per-input and transaction levels
- **Where:** `v2_statement.py:134` `matrix_height=relation_rows` (24) while `witness_total` (`:77-79`) is 68 for
  the default two inputs; `describe()` returns both under one object.
- **Why wrong:** the adopted 24-row relation is *per input* (design `:97-102`); the transaction matrix is 48x68
  under A9 (coin-binding `:202-203`). Whether `matrix_height` is per-relation or per-spend is unclear;
  `statement_layout(inputs=3)` gives `matrix_height=24` with `witness_total=102`.
- **Correct:** expose `relation_matrix_shape=(24, 34)` and `transaction_matrix_shape=(inputs*24, inputs*34)`
  = (48, 68) for 2-in/2-out, with A9 stamped.

### F4 (Medium) — `check_layout` does not catch tampered block counts or widths
- **Where:** `v2_statement.py:152-168`: only the block **sum**, block count, `matrix_height`, witness,
  amount_slots and range_planes are checked; individual block rows and both widths are never validated.
- **Reproduction:** move one row from `b_c` to `A` (`[5,1,18,0]`, sum still 24) and call `check_layout` → returns
  silently; `dataclasses.replace(layout, z_width=999)` and `z_prime_width_inherited=999` also pass. The tamper
  test (`test...py:57-67`) never tamper a block count that preserves the sum.
- **Correct:** pin each block (name/order: `A=parameters.matrix_rows`, `A'=tag_rows`, `B_c=18`, `b_c=1`), and
  assert `z_width`/`z_prime_width` equal the F1/F2 formulas; "check_layout raises when a count is tampered" is
  currently false for block counts.

### F5 (Medium) — amount / anchor / output-coin layout is incomplete and has two sources of truth
- **Where:** `v2_statement.py:42` `AMOUNT_SLOTS = 4` and `:171-179` `amount_layout()` is a fixed dict;
  `statement_layout` computes `amount_slots=inputs+outputs` (`:138`). `statement_layout(inputs=1, outputs=1)`
  reports 2 while `amount_layout()["amount_slots"]` reports 4.
- **Missing vs docs:** the four carry rows (one amount row per coin), the 60 range rows (120 conservative),
  the 76 anchor components (4 x (18 zero-message `B_c` rows + 1 amount row), coin-binding §3.2 `:91-99`;
  §3.7 `:204`), the 84 pad blocks, and output-coin derivation (18+1 from proof bytes, never wire: design §3.1
  `:112-115`; coin-binding §3.5 `:160-167`).
- **Label error:** docstring `:7` calls the 24-row matrix blocks "18 zero-message coin-head rows + 1 amount
  row". §3.2's zero-message rows are separate per-coin commitment anchors; §3.3 (`:114-115`) gives the matrix
  `B_c` member component as `t_{0,j}-T_0,in`, not zero. Do not zero those messages.
- **Correct:** parameterized slots (inputs first, slot 0, outputs range-proven by default), `carry_rows=4`,
  `range_rows=60` (conservative 120), `anchor_components=76`, `pad_blocks=84`, output coin 19 polynomials.

### F6 (Low) — `tag_rows=0` is accepted, producing a 23-row layout
- **Where:** `v2_statement.py:123` rejects only `tag_rows < 0`.
- **Reproduction:** `V2.statement_layout(tag_rows=0)` returns `relation_rows=23`, `z_width=48`, blocks
  `[4,0,18,1]`, and `check_layout` passes. The adopted layout fixes `k'=1` (design `:99`; coin-binding
  `:113`), and a zero-row tag removes linkability.
- **Correct:** require `tag_rows == 1` (or >= 1 with a named non-adopted variant).

### F7 (Low) — `parameters` is half-used, and the docstring contradicts the import
- **Where/Repro:** `statement_layout(SmileParameters(matrix_rows=5)).blocks[0].rows` is still 4 (A rows use the
  module constant `KEY_ROWS`, `:24`/`:99-105`), while `SmileParameters(matrix_cols=17)` raises `LayoutError`
  because `check_layout` compares against `KEY_WIDTH + COIN_WIDTH` constants. Docstring `:10-12` says it
  "deliberately does not touch `setmembership.py`", but `:21` imports `masking_width` from it.
- **Correct:** derive all widths from the passed `parameters`, or drop the parameter and name the fixed real-
  parameter layout; fix the docstring sentence.

## What matches
- **24 rows = 4 `A` + 1 `A'` + 18 `B_c` + 1 `b_c`**, correct block names/order: matches coin-binding §3.3
  (`:107-116`), the design reconciliation note (`:97-102`) and toy `statement.py:119-120, 489-496`.
- **27-row sketch correctly not used:** design `:97-102` supersedes it; coin-binding `:209-210` drops
  `R_in`/`R_out`; the module has no such blocks.
- **Witness 34 per input = 13 + 21** and matrix width 34 match coin-binding `:107-108` and toy
  `statement.py:120, 503-504`; the 18/21/4/1 constants match the real `SMILE`/toy values.
- `masking_width(2, SMILE, 24) = 49` is the right one-relation `W_0` (coin-binding `:201`); only the label and
  the omission of pads/relation 2 are wrong (F2).
- 30 planes, slot 0 and the not-activated status are stated correctly.

## Proposed patch (review only; not applied)
1. Split per-relation numbers (`24 x 34`, `z'=34`, `W_0=49`) from transaction numbers (`48 x 68`, `z'=68`,
   `W_0=73`, pads 84, `z=157`) and mark A9 conditional (coin-binding §3.7).
2. Set `z_width` by the F2 formula; set `z_prime_width = inputs*(matrix_cols+COIN_WIDTH)`.
3. `_blocks` take `parameters.matrix_rows`; reject `tag_rows != 1`.
4. `check_layout`: pin each block's rows/name and both widths; add the F4/F6 negatives to the test file.
5. Replace the static `amount_layout()` with a parameterized builder including carries, range rows (60/120),
   anchors (76), pads (84) and output-coin derivation.
6. Change `test...py:45,48` to the corrected widths (per-relation 49/34; transaction 157/68).
