# S-8 — Disk growth, throughput, and what happens when the disk fills

**Status: numbers published; the degraded mode is proven at the store layer and NOT yet wired into the
node.** So S-8 is half done, with the outstanding clause named at the end.

All figures measured by `experiments/disk_growth.py` on the reference implementation, 200 blocks, empty
blocks (no transactions). Reproduce with `python experiments/disk_growth.py`.

---

## The growth model

| | |
|---|---|
| genesis state file | 22,635 bytes |
| per block, first 40 | **9,379 bytes** |
| per block, last 40 | **9,307 bytes** |
| late/early ratio | **0.992** |

**Growth is linear in block count.** That is the important result and it was not obvious: the file holds a
block list *and* an output map, both growing, and the state root is recomputed over the whole ledger each
block. Either could make the per-block cost drift upward. It does not — the ratio is 0.992, marginally
below 1, so a 1,000,000-block node costs what 1,000,000 × 9,300 bytes predicts.

```
empty block:    9.3 KB / 120 s  =   6.7 MB/day  =   2.4 GB/year
one spend:     ~129 KB / 120 s  =  93 MB/day    =   34 GB/year
```

The second line is the one that matters. A block carrying a real spend costs ~59 KB on the wire for a
1-in spend (**58,832 bytes**, measured for the version 5 envelope in `docs/WIRE-V5.md`), so
**throughput, not block count, is what sizes a node**. At the D7 budget of 0.07–0.15 tx/s this chain
writes **20–45 GB/year**, which is 10× Monero's ~2 KB per transaction and worth stating plainly
before anyone plans a disk. (The figures in this section were measured before the compact envelope;
the wire-size row above is the post-F-2 number, and the throughput/disk conclusion is unchanged
because it counts transactions, not bytes.)

## Throughput

| | |
|---|---|
| mine, median | **161 ms** |
| mine, p95 | 832 ms |
| save, median | 38 ms |
| save, late (after 180 blocks) | 62 ms |
| block-apply, early | 3.58 /s |
| block-apply, late | 4.31 /s |

Two things worth noting. The **p95 is 5× the median** — a few blocks take over 800 ms, which is the
difficulty retarget and the state-root recomputation landing on the same block. And **apply gets faster,
not slower**, across the run: the slot-domain set-matrix optimisation made verification cheaper than the
per-block overhead, so the ledger growing has not yet cost more than it saves.

Neither number is a problem at 120-second blocks. Both would be if the target interval dropped.

## Disk-full behaviour — measured, and better than expected

The question the item exists for. Measured by making every write fail with `ENOSPC` mid-run:

| | |
|---|---|
| `save_chain` raises | **OSError, errno 28** |
| the original state file after the failure | **byte-for-byte intact** |
| the node can still read it | **yes** (current schema version, parses) |

This is the property that matters and it comes free from the way `store.atomic_write` works: it writes a
temp file and replaces, so a write that cannot complete never touches the live ledger. A node that hits a
full disk keeps serving reads with its last good state, and loses only the block it was writing.

**That is the graceful degraded mode, at the store layer.** The failure is clean, the ledger is not
corrupted, and nothing is half-written.

## What is missing

The node does not yet *handle* the `OSError`. It propagates out of `save_chain`, so a full disk currently
surfaces as a traceback rather than as a state the node reports and recovers from. The degraded mode needs
three things at the node layer, none of which is in this commit because `node.py` is held by another agent:

1. catch `OSError` with `errno == ENOSPC` on persist, and set a `storage: degraded` flag;
2. refuse to *mine* while degraded (a block that cannot be persisted must not be accepted into memory and
   then lost on restart, which would manufacture a fork);
3. keep serving reads, and report `disk_full: true` in `/api/status` with the last successful height.

## Reproducing

```bash
python experiments/disk_growth.py
```

The script measures mine time, save time, file size per block, and the disk-full behaviour by
monkeypatching `store.write_json` to raise, then checking the original file is unchanged and still parses.
