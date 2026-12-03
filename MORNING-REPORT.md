# Morning report — 2026-12-03, 05:30

You went to bed at **58 of 160**. It is now **101 of 160**, and the first milestone — **M0 "Safe to demo"** — is
signed off with evidence rather than assertion.

| | when you slept | now |
|---|---|---|
| PLAN items closed | 58 | **101** |
| Half done | 6 | 26 |
| Milestones | 0 | **1 (M0)** |
| Test suite | ~1,530 | **2,336 passing, 0 failing** |
| Commits pushed | — | **~45** |
| Project name | Radix | **Gram** |

Everything is on `agent/d10-treasury`, PR #11, at `xhimnijx/Gram`.

---

## The five things that matter

### 1. A consensus vulnerability was found and fixed before launch — in the SPEC, not the code

The difficulty rule could be collapsed by **legal timestamps**: every sixth block at `real_now + drift`, the rest at
`median_time_past + 1`, the target went to `MAX_TARGET` in **14 blocks**. A 10% miner could then hold it there and
mine at **~112x the honest block rate**.

The implementation was a **faithful** implementation of the specification — 9,201 block-histories, zero
disagreements. The rule itself was wrong.

Fixed as a hard fork (**D13**) with two guards, and **both were necessary**: sanitise-only still collapses on another
sequence, clamp-only still collapses on this one. Now a 10% attacker gets 30 blocks instead of 6,712, and a solo
attacker's trick makes mining *harder* for them. **Every block hash and the genesis changed** — free now, impossible
later.

### 2. A one-message denial of service

One peer message could make the node build an object graph **25x its wire size** — a 16 MiB message peaked at 400
MiB, a 64 MiB one at ~1.6 GiB, reachable after an ordinary handshake. Now bounded at a stated 64 MiB, proved by
sampling a child process's RSS around the attacks (**43.92 MiB worst**), not by reading code.

### 3. Four real security defects in secret handling, all fixed

| | was |
|---|---|
| **F1** | data directory created **0755** — every secret group/world reachable despite 0600 files |
| **F2** | the Rust prover child **inherited the whole environment**, including `RADIX_WALLET_PASSPHRASE` |
| **F3** | the prove request — which contains the spend secret — written **0644** |
| **F4** | a world-readable passphrase file only **warned**, where every other secret input refuses |

All four now have pinned tests, verified on Linux where POSIX modes are real.

### 4. Scale is proven, not asserted

- **100 real nodes with 100 real listeners**: fork, partition, reorg and restart all pass, and every assertion
  compares the full ledger — outputs, spent tags, state root, supply, block hashes, txids — across all hundred.
  **No defects were found in the consensus, fork-choice or ledger code.**
- **Disk-full now stops mining** instead of losing blocks: a block that cannot be persisted must not enter memory and
  vanish on restart, which would manufacture a fork. Reads keep working; the flag clears without a restart.
- **Monitoring exists**: tip lag (which required building peer-height tracking — it did not exist), peer count,
  mempool depth, disk pressure, with alerts that name the runbook section for each.

### 5. Six claims were **copied rather than derived**, and every one is now corrected

This is the pattern of the two days, and it is the thing I would want you to know:

| claim | was |
|---|---|
| chain-growth table | 3x understated — built on the *proof* size, not the *transaction* size |
| proof-size formula | billed packed responses at 4 bytes/coefficient |
| `PERFORMANCE.md` | 496 ms / 110 ms after the optimiser made it 228 / 60 |
| **D8 — your own signed decision** | described a *different monetary policy* from the one it ratified: cap in units not atoms, flat reward vs decaying, **perpetual tail vs one that ends** |
| `HARDWARE.md` | "not viable for a year, ~97 days" — the database work made it ~0.95 year, so the doc understated the system by 3.5x |
| release smoke test | asserts a positive faucet balance; since the genesis burn a fresh node has **0**, so it cannot pass at HEAD |

The rule now written into `STATUS.md`: **a number in a document must name the command that produced it, or it is a
rumour.**

---

## The rename

It is **Gram** now — `xhimnijx/Gram`, `gram1…` addresses, `gramw1…` watch keys, GRAM display name, base unit still
**atom**. Internal identifiers deliberately stay `radix_core`/`radix_testnet`/`RADIX_*`/`NETWORK_MAGIC`/`radix/...`
tags, per your "public identity only" choice, and `docs/NAMING.md` records every one with what it is so nobody thinks
it was left half done.

**I caused one drift doing it:** I updated the node's prefix table and missed three SDKs, so two implementations
disagreed about what an address is and nothing caught it. All four now agree, and
`tests/test_address_format_agreement.py` reads the tables out of node/Python/JS/Rust and requires them identical.

---

## Decisions only you can make

1. **D11's written trigger has FIRED.** The Rust optimisation re-priced verification to **132-198 ms projected on a
   phone**, inside D11's interim ≤400 ms row and at the edge of the original ≤200 ms. Needs your signature.
2. **D12** — pruning: no ring window, no note expiry. Signed off in the plan, needs your review.
3. **P0-7 / M1** — P0-7's `10⁹` conservation clause is **deliberately unsatisfiable** (an accounting identity cannot
   catch a balanced lie, which is why value binding exists). It permanently blocks **M1**. Either amend the clause or
   make M1 depend on P0-1.
4. **D13's signature** — the difficulty hard fork is recorded as *outstanding* in `FORK-POLICY.md`, not ratified.
5. **W-7** — treasury multisig. "2-of-3 with the third key offline" is enough for me to build from.
6. **Section G owners** — I can draft criteria; I cannot name people.

## What I need from you — [WHAT-I-NEED.md](docs/WHAT-I-NEED.md)

**Tier 1, in order:** a **cryptographer for two days** (the value binding is a construction invented for this project
and **nobody has reviewed it** — it is where the whole anti-inflation property lives), a **second machine** (every
network test here is loopback in one process), and a **phone** (the only thing keeping F-1 open).

**Tier 4:** the 24-hour soak and the four-week soak need an uninterrupted machine and nothing else. Say the word and
I start them.

## Honest limits of tonight

- **CI is GREEN on PR #11** (run `47040134801`, 12m06s) after five rounds. Every failure it took to get there was a real test-design or documentation defect, not a product regression, and each is fixed with the reason written down: Every failure was a real test-design or documentation
  defect, not a product regression, and each is fixed with the reason written down:
  - a **relay queue test that raced its own three workers** — it set capacity 1 and expected four jobs to be
    accepted, which only holds if a worker drains between submissions;
  - a **chaos partition assertion that relied on socket-close semantics** — `Server.stop()` closes the listening
    socket without joining the accept thread, so on Linux the peer was still reachable; it now asserts against an
    address nothing listens on, which is the protocol's actual notion of unreachable;
  - a **time-based budget that a slow runner refills mid-test** (two failures, one cause): 8 units over 20 s means a
    token returns every 2.5 s, and the CI loop was slower than that, so a ninth verification was admitted;
  - the **N-7 after-close measurement raced the honest `hello`'s own 40-byte reservation**;
  - and my own new **`docs` job caught five dead links** in `RELEASING.md` pointing into the gitignored
    `_github-setup/`, which no reader can open.
  A gate that only checked "new modules are mentioned" would have let all of these through; each guard found real
  breakage in a document or a test's own logic.
- **Nothing here is reviewed.** The suite passing means the code does what its tests say; nine times out of ten when
  I measured against an independent reference, the reference disagreed with something.
- **Every phone figure is a projection.** No phone has run the prover.
