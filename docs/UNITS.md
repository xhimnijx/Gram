# Units and decimals: the standard, and the surfaces that implement it

**Item:** E-8. **Status:** published; the wallet, the explorer, the CLI, the API and the three SDKs
were checked against it, and every surface that renders an amount now uses one formatter.

**Public name:** the project is **Gram**. The internal identifiers stay `radix_*` / `RADIX_*` by
decision ([`NAMING.md`](NAMING.md)); nothing in this document renames them.

> **Research prototype. No value, no audit, no security claim, not a currency.**
> Nothing in this document is a monetary promise; it describes how a number is written down.

---

## 1. The answer, in one table

| Question | Answer | Where it is defined |
|---|---|---|
| What is the smallest unit? | The **atom**. Amounts in consensus, on the wire, in the API and in the SDKs are integer atoms. There is nothing smaller. | [`../radix_testnet/units.py`](../radix_testnet/units.py), [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) §2 |
| What is the display unit? | The **unit**. One unit is `100` atoms. **"Unit" is the word; no ticker or symbol has been decided** (a ticker is a naming decision, and `NAMING.md` deliberately covers the project name only). | `ATOMS_PER_UNIT = 100` in `units.py` |
| How many decimals? | **2**. `DECIMALS = 2`, and `ATOMS_PER_UNIT == 10 ** DECIMALS` is asserted by a test. | `units.py` |
| How is a value rendered? | Integer atoms → the canonical decimal string: optional `-`, the integer part with no leading zeros, `.`, **exactly two** fraction digits. `0` → `"0.00"`, `1` → `"0.01"`, `100` → `"1.00"`, `12345` → `"123.45"`, `-12345` → `"-123.45"`. No grouping, no exponent, no trailing dot. | `units.format_atoms`; the identical browser copy inlined in both pages (`radix_testnet/static/index.html`, `explorer.html`) |
| How is a value parsed? | Canonical text → integer atoms, exactly: optional `-`, no leading zeros, **at most** two fraction digits, nothing else. It **refuses** rather than rounds: `"1.234"`, `"01.00"`, `"1,000.00"`, `"+1.00"`, `"1e3"`, `" 1.00"`, `""` and a float argument are all errors. | `units.parse_units`; `GramUnits.parseAtoms` |
| What rounding is permitted? | **None in formatting or parsing.** A whole atom cannot be divided, and text with more precision than a whole atom is refused. Integer arithmetic (floor divisions used by consensus) is not "rounding a display value" and is outside this standard. | §5 below |

The chain's numbers, all verified in code rather than copied from a plan:

| Constant | Value | Meaning |
|---|---:|---|
| `ATOMS_PER_UNIT` | **100** | atoms in one display unit |
| `DECIMALS` | **2** | fraction digits in the canonical rendering |
| `SUPPLY_CAP_ATOMS` | **570,100,000** atoms (= 5,701,000 units) | cumulative **emission** cap; the schedule sums to it exactly |
| `MAX_SOUND_ATOMS` | **2,147,483,168** atoms | `q // 2` for `q = 4,294,966,337`; the balance argument is only sound below it |
| `MAX_ATOM` | **2,147,483,168** atoms | the largest note or declared input value; derived from the same bound (`radix_core/.../value_binding.py`) |
| `MIN_FEE_ATOMS` | **1** atom (= 0.01 units) | the flat minimum; there is no fee market |
| `INITIAL_REWARD_ATOMS` | **2,000** atoms (= 20 units) | reward for the first mined block (height 1); genesis has no coinbase |
| `TAIL_REWARD_ATOMS` | **60** atoms (= 0.6 units) | reward after the linear decay (`DECAY_BLOCKS = 525,600`) |
| `TAIL_END_BLOCKS` | **1,000,104** | at this height emission becomes `0`; miners are paid fees only |

Three nuances that a reader will otherwise get wrong, each verified:

* **`SUPPLY_CAP_ATOMS` bounds emission, not the `genesis` allocation.** `chain.check_supply` is
  called on `minted`, and the genesis allocation (`GENESIS_NOTES × GENESIS_VALUE = 4 × 1,000 =
  4,000` atoms, all burned) is accounted under `supply.genesis`. So `supply.notes_ever` can be
  up to 4,000 atoms above the emission cap, and the cap's headroom under `q/2` (3.77×) is what
  makes that irrelevant to the proof.
* **The tail is not perpetual.** It runs at 60 atoms/block from `DECAY_BLOCKS` to
  `TAIL_END_BLOCKS`, then stops at the cap — the schedule totals exactly 570,100,000 atoms. See
  §7: two documents still say "forever", which is wrong.
* **`emission(0)` is 2,000 but block 0 is genesis and carries no coinbase.** The first reward is
  paid at height 1. Tests sum heights `1 .. TAIL_END_BLOCKS-1`, not from 0.

---

## 2. The one implementation

[`radix_testnet/units.py`](../radix_testnet/units.py) is the source of truth, and it says so. It
holds the atoms-per-unit scale, the decimals, the cap and the two render/parse primitives. The
chain re-exports the cap (`chain.SUPPLY_CAP_ATOMS = units.SUPPLY_CAP_ATOMS`) and a test asserts the
two are the same object value, so a second copy cannot drift. `chain.ATOMS_PER_UNIT` still exists
as a local restatement used to build the reward constants; §8 pins it equal to `units.ATOMS_PER_UNIT`
so the two cannot diverge silently either.

Two helpers in the same module are **not** formatting paths and must not be used as one:

* `units_of(atoms) -> float` and `atoms_of(units: float) -> int` exist for float arithmetic where
  a float is acceptable. They are documented as such: binary floating point cannot represent every
  hundredth, and `0.29 * 100` is `28.999999999999996`, so any float path needs an epsilon and a
  rounding decision. `parse_units` has neither.
* Everything that displays, persists as text, or is fed back into a payment must go through
  `format_atoms` / `parse_units` (Python) or `GramUnits.formatAtoms` / `GramUnits.parseAtoms`
  (browser). Both are integer-only.

`radix_core/monetary.py` is **not** the chain's unit system. It is Candidate A's illustrative
emission proposal at `10^12` "base units per RAD", explicitly described in its own docstring as
"not selected consensus policy". The shipped node does not use it for amounts: importing
`radix_testnet` does not even load the module. It must never be used to convert or render a Gram
amount. See §7.

---

## 3. Rendering, exactly

The renderer is a pure function of an integer. Its specification:

```
render(atoms):
    if atoms is not an integer: refuse                # a float has already lost an atom
    sign     = "-" if atoms < 0 else ""
    magnitude = abs(atoms)
    whole, fraction = divmod(magnitude, 100)
    return sign + decimal(whole) + "." + fraction zero-padded to 2 digits
```

Consequences, each pinned by a test:

| atoms | rendered |
|---:|---|
| `0` | `0.00` |
| `1` | `0.01` |
| `99` | `0.99` |
| `100` | `1.00` |
| `101` | `1.01` |
| `12_345` | `123.45` |
| `-12_345` | `-123.45` |
| `570_100_000` | `5701000.00` |

* **No thousands separators.** `5701000.00`, never `5,701,000.00`. A separator is
  locale-dependent and makes the string ambiguous to re-parse, and the canonical form is the only
  form.
* **No exponent and no rounding.** `format_atoms` cannot round, because it never divides an atom:
  `divmod` keeps the remainder as the fraction.
* **Large values are exact.** Atoms are Python integers and JavaScript safe integers are well
  above any amount this chain can hold; the renderer never goes through a float, so the
  2^53-precision cliff does not exist here. (The largest representable value is bounded by
  `MAX_ATOM = q/2 ≈ 2.1 × 10^9` atoms.)
* **Negative values** are rendered with the sign on the whole amount (`-0.01`), because they occur
  in accounting deltas (a replacement's fee difference, a reorg compensation). A *payment* amount
  must be positive; the API refuses `amount <= 0`.

## 4. Parsing, exactly

`parse_units` accepts only the canonical spelling. It is a strict parser, not a tolerant one:

| text | result |
|---|---|
| `"0"` | `0` |
| `"1"` | `100` |
| `"1.2"` | `120` |
| `"1.23"` | `123` |
| `"-0.01"` | `-1` |
| `"01.00"` | **refused** — leading zero |
| `"1.234"` | **refused** — more than `DECIMALS` digits; not rounded |
| `"1,000.00"` | **refused** — grouping |
| `"+1.00"` | **refused** — explicit sign |
| `"1e3"` | **refused** — exponent |
| `" 1.00"` / `""` | **refused** — whitespace / empty |
| `1.0` (a float) | **refused** — already lost precision on the way in |

The refusal is deliberate: a value that parses two ways is two amounts, and a payment amount must
have exactly one spelling. The wallet's Send and Replace forms use this parser, so a user typing
`1.005` is told to fix it rather than having a hundredth silently chosen for them.

## 5. Rounding: permitted and forbidden

**Permitted:** integer arithmetic that never produces a fractional atom. Consensus uses integer
floor division in the emission schedule (`span * height // DECAY_BLOCKS`) — that is a consensus
rule producing a whole number of atoms, not a display rounding, and it is untouched by this
standard.

**Forbidden, in every surface that displays or parses an amount:**

* dividing atoms by 100 into a binary float and formatting the float (`%.2f`, `toFixed`);
* locale formatting (`toLocaleString`) for money — it inserts grouping and may use a decimal comma;
* `parseFloat` / `float()` / `Decimal` rounding on user input, or `round()` to force a value to
  two decimals;
* half-up, half-even or truncation of a sub-atom remainder. There is no sub-atom remainder in a
  valid amount: a value that would produce one is a bug or a refusal, never a rounded payment;
* persisting or transporting a rendered string where an atom count is expected. The wire, the
  ledger, the transaction id, the state root and the block hash all see **integer atoms only**.

## 6. The surfaces, and what each was verified to do

Every row was checked against the code, not inferred from a document. The test that keeps them
together is [`../tests/test_units_standard.py`](../tests/test_units_standard.py).

| Surface | What it renders / accepts | Verified in |
|---|---|---|
| Consensus / wire / ledger | integer atoms only; no float and no formatted string anywhere in a signed message, txid, state root or block hash | `radix_testnet/chain.py`, `radix_core/.../spend.py`, `docs/CONSENSUS-SPEC.md` §2 |
| API (`/api` and `/rpc/v1`) | money fields are **integer atoms**; the one rendered field, `burned.units`, is the canonical **string** from `format_atoms` — previously it was `burned / 100`, a binary float, and is now exact; `fees` reports `atoms_per_unit: 100` **and** `decimals: 2` so a client does not hard-code them | `radix_testnet/node.py` (`_burned_report`, `fee_policy`), `docs/API-REFERENCE.md` §7.2 |
| CLI | operator output is integer atoms and labels them (`atom(s)`, `balance(atom)`); the one place a human-facing unit is shown (the fee floor) uses `format_atoms`, replacing a float `:.2f` formatting | `radix_testnet/cli.py` |
| Wallet browser page | amounts are entered and displayed in **units**, two decimals, using the shared `formatAtoms` / `parseAtoms`; the form parses text to atoms before calling `/api/send`, so the node still receives integers. Before E-8 this page showed raw atom counts under the label "testnet units" — a 100× error, now fixed | [`../radix_testnet/static/index.html`](../radix_testnet/static/index.html) |
| Block explorer | fees, supply figures and the local wallet balance are shown in **units**, two decimals, by the same shared formatter; header labels say `(units)`. Before E-8 it showed atom counts labelled "atoms" — internally consistent, but a second rendering rule from the wallet's | [`../radix_testnet/static/explorer.html`](../radix_testnet/static/explorer.html) |
| Browser formatter | the same inline block appears in both pages (both pages are deliberately self-contained — a test refuses an external `<script src>` — so the formatter is duplicated, not shared). The two copies must be **byte-identical**, and the block is executed under Node and compared with the Python renderer | `radix_testnet/static/index.html`, `explorer.html` |
| SDKs (Python, JS, Rust) | all three carry amounts as **integer atoms** and export `ATOMS_PER_UNIT = 100`; none converts for display, rounds, or accepts a fractional atom | `sdk/python/radix_sdk/client.py`, `sdk/js/src/index.js`, `sdk/rust/src/client.rs` |
| Other documents | `CONSENSUS-SPEC.md` §2 states "atoms are the atomic unit, 100 atoms = 1 unit, `DECIMALS = 2`"; `EXCHANGE-INTEGRATION.md` and `WEBHOOKS.md` say amounts are integer atoms | those files |

No surface disagrees on the *scale*. The disagreements that existed were all rendering:
the wallet called atoms "units", the API rendered one field through a float, and the CLI formatted
the fee floor through a float. All three are fixed; the CLI and API keep integer atoms as their
machine format, which is a different but compatible rule (machine fields are named in atoms;
human-facing renderings use units).

## 7. Known documentation conflicts (recorded, not silently rewritten)

These are **wrong numbers in other documents**, found while verifying this standard against the
code. They do not change the standard above; they need an owner correction because a decision
record is not a document this change may overwrite.

| Where | What it says | What the code and the normative spec say |
|---|---|---|
| [`DECISIONS.md`](DECISIONS.md) §D8 table | supply cap **570,100,000 units** = **57,010,000,000 atoms**; block reward **1.0 unit** per block; tail **perpetual** 0.6 unit/block after the cap | `SUPPLY_CAP_ATOMS = 570,100,000` **atoms** (5,701,000 units); reward **20 units** initially, decaying linearly to **0.6**; the tail **ends** at `TAIL_END_BLOCKS = 1,000,104` (`emission` returns 0, fees only). §D4 in the same file has the correct unit and cap, and `CONSENSUS-SPEC.md` §13.1 has the correct schedule |
| [`PLAN.md`](../PLAN.md) E-1 (quoted from D8) | the same three figures | as above. PLAN.md is out of this change's write scope, so it is recorded here rather than edited |
| [`CONSENSUS.md`](CONSENSUS.md) §5 | "Tail emission **0.6 units/block, forever**" | the normative [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) §13.1 and `chain.emission` end the tail at `TAIL_END_BLOCKS`; this is not a perpetual tail |
| [`EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md) §1 table | "block reward **1.0 unit/block**", sourced to D8/D10 | reward is `emission(height)`, 20 units at the first mined block decaying to 0.6 units, per `chain.py` and the spec |
| [`../radix_core/monetary.py`](../radix_core/monetary.py) | an illustrative schedule at `10^12` base units per RAD | Candidate A's proposal, described by its own docstring as not selected consensus policy; not imported by the launch path's amount code and not the Gram unit |

The rule this table applies: **the code and the normative spec are the answer**; a document that
contradicts them is a defect in the document, and it is reported at the place it was found rather
than patched into a decision record.

## 8. What keeps this true

| Test | What it pins |
|---|---|
| [`../tests/test_testnet_units.py`](../tests/test_testnet_units.py) | the scale, the cap's headroom under `q/2`, the exact emission total, and `format_atoms`' own table |
| [`../tests/test_units_standard.py`](../tests/test_units_standard.py) | the renderer/parser agreement, cross-surface constants (chain ↔ units ↔ SDKs), the real `/api/status` and `/api/accounts` shapes, the wallet/explorer carrying byte-identical formatter blocks, the JS renderer run under Node, and this document's own claims against the code |
| [`../tests/test_testnet_burned_treasury.py`](../tests/test_testnet_burned_treasury.py) | `burned.units` is `format_atoms(burned.atoms)` and is a string, not a float |
| [`../tests/test_sdk_python.py`](../tests/test_sdk_python.py) etc. | the SDKs carry integer atoms (existing contract tests) |

If a future change wants a different scale, it is a change to **this document first**, then
`units.py`, then every surface in §6 in one commit — and the cross-surface test will fail until
they agree, which is the point.
