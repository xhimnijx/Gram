# E-2 — The security budget, and what a 51% attack costs

**Done-when:** *the model is published and the assumed attacker cost is stated.* Both are below. The model is computed
from the chain's own constants by `experiments/e2_security_budget.py`, with results committed at
`experiments/e2-results/security-budget.json`; nothing in it is typed by hand except the stated assumptions.

## The finding that made this dangerous to get wrong

`chain.block_work(target)` returns `2**256 / target` and its docstring called that *"the expected number of hashes
this block is worth"*. **It is not.** `Block.meets_power` compares only the first **8 bytes** of the block hash
against the target, so the expected number of hashes for a block is `2**64 / target`. At the genesis target (2^50)
the function returns **2^206** where the truth is **2^14** — a factor of 2^192.

Fork choice is unaffected: both are monotone in `1/target`, so ordering and ratios are identical and no consensus rule
changes. But **any** attack-cost or security-budget number built on `block_work` would have been absurd by 2^192, and
absurd in the reassuring direction. The docstring is corrected and `chain.expected_hashes_per_block()` now exists for
the real quantity.

## The model

| | derived from the code |
|---|---|
| block interval | 120 s |
| blocks per year | 262,800 |
| expected hashes per block at genesis (target 2^50) | **2^14 = 16,384** |
| expected hashes per block at the hardest target (2^32) | 2^32 |
| imputed network hashrate at genesis difficulty | **136 H/s** |
| imputed network hashrate at the hardest difficulty | **35.8 MH/s** |
| finality depth | 100 blocks ≈ **3.3 hours** |
| miner reward at height 0 | **1,800 atoms = 18 units** (90% of emission) |
| miner reward at the last reward block (1,000,103) | 54 atoms |
| **miner revenue, first 12 months** | **358,564,752 atoms = 3,585,648 units** |
| emission ends | block 1,000,104, ≈3.8 years, then fees only |

## The attacker cost, stated

The security budget **is** the miners' revenue: an attacker who must out-hash the network pays about that much, per
unit of time they hold a majority. So the cost of a 51% attack is the honest hashrate's cost, and the model's job is
to say what that is.

**Assumed marginal cost of one SHA-256 hash** — and this is the assumption to argue with:

- 25 J/TH (a mid-range published figure for current-generation SHA-256 ASICs; the model is linear in it),
- $0.05/kWh electricity,
- giving **$3.47e-19 per hash**, plus $6.34e-19 per hash-second of amortised hardware at $20/TH over one year.

**The 51% attack cost, by coin price** — because price has no market here, a table is the honest form of the answer
rather than a point estimate:

| price $/unit | annual security budget | 1 hour | 1 day | finality window (3.3 h) |
|---:|---:|---:|---:|---:|
| 0.001 | 3,586 | 0 | 10 | 1 |
| 0.01 | 35,856 | 4 | 98 | 14 |
| 0.1 | 358,565 | 41 | 982 | 136 |
| **1** | **3,585,648** | **409** | **9,824** | **1,364** |
| 10 | 35,856,475 | 4,093 | 98,237 | 13,644 |
| 100 | 358,564,752 | 40,932 | 982,369 | 136,440 |

Read the way it should be read: **at $1 per unit, buying a majority of this chain's hashrate for one finality window
costs about $1,400.** That number moves linearly with coin price, and it is the number a launch decision actually
turns on.

## What this model does NOT say

- It does **not** bound double-spend exposure. That is bounded by what can be reversed inside the attack window, and
  by exchange depth — neither of which exists yet.
- It does **not** model acquiring enough ASICs to reach 51% (a real constraint at any scale this chain could reach),
  hashrate rental markets, or self-interested miners defending the chain.
- It does **not** claim the network has any hashrate at all. The "imputed hashrate" is what the *difficulty* implies,
  for a chain producing blocks at the target interval.
- The price is the owner's assumption to make. **This document deliberately does not pick one.**
- It says nothing about the 3.8-year horizon after which fees are the entire security budget. That is the fact most
  worth staring at, and it is E-4's problem as much as this one's.

## Reproducing

```
python experiments/e2_security_budget.py
```

Every derived figure comes from `radix_testnet.chain` at run time — the emission schedule, the treasury split, the
finality depth, the targets — so if a constant changes, this document's numbers change with it rather than drifting.
The assumptions above are the only inputs a reader has to trust, and they are linear and stated.
