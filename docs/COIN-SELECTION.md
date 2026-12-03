# Coin selection: which notes a spend spends (PLAN W-1)

**Status:** implemented and tested. The policy lives in `Wallet.select_notes`
(`radix_testnet/wallet.py`); the input bound lives in `chain.max_inputs`; the tests are
`tests/test_testnet_multi_input.py` (fast rules plus real prover/verifier in both backends) and
`tests/test_testnet_rbf.py` (multi-input replacements).

Before W-1 the wallet built **one** input: one note, one ring, one proof. A wallet like that cannot
pay more than its largest note and cannot consolidate, which is what this note (and W-1) fixes. This
document states the policy the code implements, the bound it obeys, and what it deliberately does not
do.

## 1. The bound: at most two inputs today, and why it is a derivation

A tagged spend carries **one ring signature per input**, and each encoded proof is **23,296 bytes** at
this revision's parameters (`spend.encoded_proof_bytes`). `check_limits` refuses a transaction whose
proof bytes exceed `MAX_PROOF_BYTES = 65,536`. Therefore

    MAX_INPUTS = MAX_PROOF_BYTES // encoded_proof_bytes = 65,536 // 23,296 = 2

Two inputs fit (46,592 proof bytes); three do not (67,584). `chain.max_inputs(parameters)` computes
this from the encoder rather than restating it, `Chain._check_spend` refuses a transaction over it by
name, and the wallet refuses to build one. Nothing is tuned: change the proof shape or the budget and
the limit moves with it.

What an input costs on the wire (measured from a real Rust-proven wallet spend; the second number
includes a stealth hint on each output). The figures are the **version 5** envelope (PLAN F-2); the
retired version 4 numbers were about 131 KB / 246 KB, dominated by 64-hex-character ring
references:

| | 1 input | 2 inputs |
|---|---|---|
| proof bytes (sum of encoded proofs) | 23,296 | 46,592 |
| ring references (`ring_key_hashes`, 16 base64url chars each) | 16,384 bytes raw / 19,459 B JSON | 32,768 / 38,917 |
| canonical transaction payload | **58,832 bytes** | **111,070 bytes** |

`MAX_BLOCK_BYTES` is 1,000,000, so a two-input transaction uses about 11% of a block and nine of
them fit; the proof budget, not the block size, is the binding limit. A second input costs about
50 KB of wire -- it is dominated by its own 1,024 ring references (about 39 KB of JSON) and its
proof (30 KB of base64url), both of which one input already pays for. Multi-input is not a size
regression per input; it is the price of spending that input at all. `docs/WIRE-V5.md` has the full
breakdown and `docs/DECISIONS.md` D11 the renegotiated budget.

**Consequence, stated rather than hidden:** a payment larger than the sum of two coverable notes must
be **consolidated first** (section 4). With the current constants a wallet can spend two notes per
transaction, so paying across three notes is two transactions.

## 2. The policy

`Wallet.select_notes(amount, fee)` chooses the notes for a spend of `amount + fee`. Over the
**spendable notes** (unspent, at most one per tag — section 3), in this order:

1. **One note that matches the target exactly.** Fewest inputs and no change output. Among several
   exact matches, the **oldest** note.
2. **The smallest single note that covers the target.** One input and the least change; ties go to
   the older note. A single covering note beats any two-note combination, even one that would sum
   exactly, because fewer inputs means one proof less.
3. **The two-note combination with the least change** (an exact sum has zero change); among equal
   change, the **older pair**. Selection is `O(n log n)` (sort by value, then `bisect` for the
   partner), not `O(n²)`, so a wallet with many notes still selects quickly.
4. **Otherwise refuse** with `WalletError`, naming the input limit, the balance and how to proceed
   (consolidate). The wallet never builds a transaction the chain would not mine.

"Oldest" is `OwnedNote.order`: the position of the note's output in the chain, recorded by the scan.
It is derived from the ledger, not persisted by the wallet, so two wallets restoring the same chain
agree on it.

Inputs are ordered **oldest first** in the transaction. That makes the input order — and with it the
tag order and the signed message — a deterministic function of the ledger rather than of dictionary
iteration.

### Determinism

Selection uses **no randomness at all**. The `rng` a caller passes to `Wallet.build_spend` /
`build_replacement` chooses ring decoys only; it never changes what is spent. The same wallet and the
same chain therefore always produce the same selection, which is what lets the tests assert exact
inputs (`select_notes` is called twice in the tests and compared, and two different generators are
shown to select the same notes).

### Refusal examples

* `no selection of at most 2 note(s) covers 2490 + 10 = 2500 atoms: balance 3000 across 3 spendable
  note(s). ... pay a larger amount by consolidating first ...`
* `no unspent notes to spend ... from (balance 0)`
* `the amount 6000 plus the fee 10 is more than the inputs' value 5000` (never reached through
  `select_notes`; a defensive check in `_outputs_for`)

## 3. One note per tag

The tag is `A'·secret`: it belongs to the **key**, not to the note, and the chain records it in a set.
Two notes paid to the same pre-C-8 static key therefore share one tag, and only one of them can ever
be spent — the first spend publishes the tag, and every later note under that key is unclaimable.

Selection reflects that honestly:

* at most one note per tag is ever a candidate (the chain refuses a transaction that publishes one tag
  twice, so combining two would be refused);
* the note kept is the **largest** value under the tag, because that is the value a single spend of
  that key can declare; the smaller notes are lost either way.

One-time-addressed notes (C-8) each have their own fresh key and tag, so this only affects legacy
static-address payments that were paid more than once. It is also why "distinct tags within a spend"
is a soundness rule (PLAN P0-1) and not housekeeping: without it one key's value could be claimed
twice while the spent-tag set recorded it once.

## 4. Change rules

* **Meta-address recipient (C-8):** the payment and the change each pay a **fresh one-time key**; the
  change goes to the oldest input's account meta-address and carries that account's viewing hint, so
  the account keeps a spendable note. A fresh key is safe even when that account's static tag is
  spent by this transaction, because the one-time secret (and so the tag) is different.
* **Plain-address recipient (pre-C-8):** the payment pays the address directly and change cycles to
  the next account — **skipping every account whose static tag this transaction burns**. Paying
  change to a spent key would create a note nobody can spend. If no free account remains, the spend
  is refused; an explicitly requested `change_account` that is spent is refused by name.
* **Cancellation (W-8):** pays the whole input value (the sum of all inputs for a multi-input spend)
  back to the oldest input's account meta-address, less the higher fee.

The change amount is `sum(input_values) - amount - fee`, over **all** inputs, which is what makes the
balance relation hold across a multi-input spend.

## 5. Consolidation workflow

A payment larger than two notes can cover is built in two steps. To merge, say, three 1,000-atom
notes into one:

1. `wallet --plan 1990 --fee 10` shows which two notes would be spent (e.g. `2 input(s) 1000 + 1000
   atoms (oldest first), amount 1990, fee 10, change 0`) without signing anything.
2. `send --to <one of your own addresses> --amount 1990 --fee 10` spends those two notes and pays the
   value to yourself in one note (less the fee). For a meta-address payment the result is a fresh
   one-time note; for a plain address it lands as a static note, which is spendable once.
3. The wallet now holds the consolidated note plus the third; the original payment can be made.

`wallet --plan AMOUNT` (with optional `--fee`) is the observable half of selection: it runs the same
`select_notes` against the local chain and wallet and prints the inputs, their accounts and chain
order, the change, the spendable balance and the input limit. It signs nothing and needs no node.
`--json` prints the same plan as JSON for scripts.

## 6. What is not claimed

* **No fee-aware selection.** This chain has no fee market: every pending transaction is included in
  the next block the node mines and ordering is by transaction id, not fee (`docs/FEES-AND-REPLACEMENT.md`).
  There is nothing for selection to optimise against, so "older notes" is a deterministic tie-break,
  not a longevity policy.
* **No partial spend.** A note is spent whole; the remainder comes back as change. The wallet cannot
  spend part of a note, and amounts are public on this revision (C-1 is the design for hidden
  amounts).
* **No consolidation above two inputs in one transaction.** See section 1; the bound is the proof
  budget, and raising it would be a consensus change to `MAX_PROOF_BYTES`, not a wallet preference.
* **No value-class merging across duplicate tags.** A legacy static key paid twice loses the smaller
  note when it is spent; that is a property of per-key tags (P0-1's distinct-tag rule), not something
  selection can repair.

## 7. Code and tests

* `radix_testnet/wallet.py`: `CoinSelection`, `_spendable_notes`, `_cheapest_pair`, `select_notes`,
  `_outputs_for`, `_static_accounts_spent`, `build_spend`, `build_replacement`, `cancel_spend`.
* `radix_testnet/chain.py`: `max_inputs`, the input-count refusal in `_check_spend`.
* `radix_core/candidate_b/lattice/spend.py`: `encoded_proof_bytes` (measured from the encoder).
* `tests/test_testnet_multi_input.py`: 23 fast tests (policy, per-input value binding, distinct tags,
  limits, wire cost, CLI plan) and 4 slow real-crypto runs (built, proven and verified in both
  backends; the honest-input-plus-forged-input refusal).
* `tests/test_testnet_rbf.py`: multi-input replacement and cancellation.
