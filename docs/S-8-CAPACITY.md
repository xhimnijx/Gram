# S-8 — Disk growth, throughput, and what happens when the disk fills

**Status: complete.** The numbers are published below, the disk-full failure is measured at the
store, and the **degraded mode is implemented at the node**: a full disk no longer surfaces as a
traceback. The node reports it in `/api/status`, keeps serving reads, refuses to mine (so a block
that cannot be persisted can never be lost after being announced), and clears the flag on the
first later save that succeeds — no restart needed. `tests/test_s8_disk_full.py` covers each of
those behaviours; this file is the reference for the numbers and the semantics.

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

This is the property that matters and it comes free from the way the store writes. The measurement
above was taken with the pre-S-1 document writer (the retained `save_chain_document`, which writes a
temporary file and replaces it), hence "byte-for-byte". The current canonical store is a SQLite
database and a save is one transaction (`BEGIN IMMEDIATE` … `COMMIT`), so a save that cannot commit
leaves the previous committed state and its schema intact — the WAL may hold an uncommitted tail,
which SQLite's own recovery discards on the next open (`docs/S-1-DATABASE.md`). In both cases the
`Store` fails with `OSError(ENOSPC)` and the chain's ledger journal keeps the delta owed for the
retry. A node that hits a full disk keeps serving reads with its last good state, and loses only the
state change it was writing.

That clean failure is the *enabler* for the node-level degraded mode below; the store finding is
deliberately not papered over — the node does not catch the `OSError` to make it disappear, it
turns it into a reported state.

## The degraded mode at the node

Implemented in `radix_testnet/node.py` (`Node._persist`, `Node.storage_report`,
`Node._refuse_write_if_degraded`, `Node.mine`). The node treats an `OSError` with
`errno == ENOSPC` as "storage degraded" and does six things:

1. **No crash, no silent loss.** `Node._persist` is the node's one save seam. On `ENOSPC` it records
   the failure and **re-raises it** — never swallows it — so every caller knows the write did not
   happen. The store has already left the previous committed state on disk and the chain's ledger
   journal keeps the delta owed.
2. **Mining is refused while degraded** (`StorageDegradedError`, a `StateError`). This is a safety
   property, not an outage: a block that cannot be persisted must not be accepted into memory and
   then vanish on a restart, because peers build on a block once it is announced and a node that
   forgets its own block manufactures a fork. A block whose save fails **on the mining call itself**
   is retained in memory with its delta owed and is deliberately **not announced**; the first later
   save that succeeds persists it and announces it then. If that block is lost to a restart before
   the disk recovers, it was never announced, so the network never saw it — a lost private block,
   never a fork.
3. **Other persisted writes are refused too.** Sending/submitting/replacing a transaction, accepting
   a peer block, and adopting a peer chain are all writes that must be durable; they are refused
   rather than allowed to mutate memory that cannot be saved.
4. **Reads keep being served.** Status, accounts, history and serving the existing chain/proof data
   to peers (`getchain`, `getheaders`, `getdata`) all work while degraded. A node that cannot write
   is not a node that must stop answering.
5. **It is reported.** `/api/status` always carries a machine-readable `disk` field, and the
   transition is a log event at `error` level with the stable name **`storage.disk_full`**:

   ```json
   "disk": {
     "persisted": true,
     "full": true,
     "degraded": true,
     "errno": 28,
     "mining": "refused",
     "last_persisted_height": 1841,
     "recoveries": 0,
     "since": 1790000000.0,
     "last_attempt": 1790000060.0,
     "failed_saves": 2,
     "reason": "[Errno 28] the state database at .../chain.json could not be written: database or disk is full",
     "memory_height": 1842,
     "unannounced_blocks": 1,
     "what_to_do": "free space on the filesystem holding this node's data directory. ..."
   }
   ```

   While healthy the same field is present with `full: false`, `errno: null`,
   `mining: "allowed"` and the last persisted height, so a client can branch on `full` without
   guessing. Repeated failures are counted in `failed_saves` rather than logged again — a full disk
   would otherwise flood `node.log` and bury the one line that matters.

6. **Recovery needs no restart.** The first save that succeeds updates the persisted height, clears
   the flag, logs **`storage.recovered`** (with the degraded duration, the number of failed saves and
   the number of held blocks) and announces any block that was waiting. A degraded node also
   **retries the owed save at the start of its next write attempt** — the operator's mine/send, the
   auto-miner, or ordinary peer traffic — so fixing the disk is all that is required.

### Nothing persisted changed

The degraded mode adds runtime state and response/log fields only. There is **no change to the state
format, schema version, block encoding, status version or consensus rule**; a database written by a
degraded-then-recovered node is an ordinary database, and `chain.json` still has the same name and
schema. The new API surface is the `disk` field in `/api/status` (also in `/rpc/v1/status`) and, on
the versioned RPC, a `503 storage_degraded` error code. The legacy `/api` surface answers a refused
write with `503` and the same `disk` object. `docs/RPC.md` and `docs/API-REFERENCE.md` list the code.

### Tests, and how ENOSPC is injected

`tests/test_s8_disk_full.py`. A small filesystem is not available in this environment, so the
injection replaces the store's delta writer (`store._write_delta`) with a function that raises
**`sqlite3.OperationalError("database or disk is full")`** — exactly the exception SQLite's VFS
raises when a write cannot allocate a page. Everything after that is the real path: `save_chain`
catches the sqlite error, `_translate_database_error` maps it to `OSError(errno.ENOSPC)` (the same
mapping `tests/test_chaos.py` exercises against a real `PRAGMA max_page_count` limit), and the node
handles that. The node's handler, its degraded state, the log events and the retry are **not**
stubbed. The tests assert, with the flag injected this way:

* the node does not crash; mining raises `StorageDegradedError` with a clear reason and does not
  advance the chain;
* reads still work (`status`, `accounts`, `history`, `getchain`, `getheaders`, `getdata`, `hello`);
* `/api/status` reports `disk.full`, `errno`, `last_persisted_height` and `memory_height`, and
  `node.log` has exactly one `storage.disk_full` event at `error` level;
* a mined block whose save fails is **not announced**, and is announced exactly once after the
  recovery save makes it durable;
* a later successful save clears the flag, logs `storage.recovered`, and a restart loads the tip;
* `/api/mine` answers `503` with the disk report while degraded, and returns to its ordinary `400`
  afterwards;
* a **non-ENOSPC** `OSError` (`errno.EIO`, from SQLite's "disk I/O error" and from a raw store
  failure) is **not** swallowed and does **not** set the degraded flag. Treating I/O corruption as
  "disk full, retry later" would hide exactly the failure an operator must see.

### What this deliberately does not do

* **No background retry timer.** Recovery is triggered by the next write attempt (which includes
  the auto-miner and ordinary peer traffic), not by a thread that polls the disk. A node with no
  traffic and no operator does stay degraded, but it also has nothing to persist; the flag and the
  report make that visible.
* **No degraded startup.** A node whose data directory is full or read-only still refuses to start:
  the wallet keystore, the node key and `config.json` are all written during boot, so "start served
  by a node that cannot write anything" is a bigger change than this clause. The degraded mode is
  for a node that was running.
* **The address book and settings files are outside the flag.** They are separate small JSON files,
  not chain state; their write failures are ordinary 4xx/5xx errors, not a degraded-mode transition.
* **No consensus work is queued while degraded.** Refusing peer blocks and chain adoption costs a
  catch-up later, which is the correct trade: keeping unpersistable consensus state is worse.
* **A transaction admitted by the call whose save failed stays in the mempool with its delta
  owed.** The write itself still fails (the client sees `503`), and a restart before the retry
  loses the pending transaction — but the mempool is not consensus state: losing it cannot
  manufacture a fork, and the sender can re-submit.

## Reproducing

```bash
python experiments/disk_growth.py                     # the numbers above
python -m pytest tests/test_s8_disk_full.py -q        # the degraded mode
```

`experiments/disk_growth.py` measures mine time, save time, file size per block, and the disk-full
behaviour by monkeypatching `store.write_json` to raise, then checking the original file is unchanged
and still parses. (The script predates the S-1 database and is kept as the record of the measurement
it took; the node-level degraded mode is covered by the pytest module above, which injects the
failure through the current store.)
