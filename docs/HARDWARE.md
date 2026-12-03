# F-5 — Annual storage growth and the minimum full-node hardware

**Status: measured and published, and CORRECTED on 2026-12-03 because two of its conclusions were overtaken by
later work.** The original text below measured the JSON whole-file writer and found a hard viability wall at ~97 days.
**S-1 replaced that writer with an incremental SQLite one** -- per-block persist is 11.0-12.4 ms FLAT across a 20x
chain-size range, and 244 MB/day instead of 17.76 TiB/day -- so **the 97-day write wall no longer exists**, and
**N-10** replaced the whole-chain `getchain` cap that this document also called a limit. What remains is the startup
**load**: peak RSS still scales with chain size (S-1 measures 82.2 / 143.3 / 257.9 / 455.0 MiB at 100 / 400 / 1,000
/ 2,000 blocks), which fits **0.1962 MiB per block** on those endpoints and gives, at 120 s blocks:

| RAM | chain that fits at startup | at 262,800 blocks/year |
|---|---|---|
| 16 GB | ~82,900 blocks | ~0.32 year |
| 32 GB | ~166,000 blocks | ~0.63 year |
| **48 GB** | **~250,000 blocks** | **~0.95 year** |

So a 48 GB machine now reaches about a year instead of 97 days -- roughly a **3.5x extension** -- and the wall is
**load RAM, not the writer**. That is a projection from S-1's measured table, not a fresh year-size run, and it is
labelled as one. The proper fix is S-1 section 7.1's lazy load model, which is not built.

The original measurement follows, kept because it is the record of what was true of the JSON writer. Everything below is one transaction per
120-second block — the *low* end of the 1–3 transactions-per-block design target in
`docs/CONSENSUS.md` §1, so the storage figures here are a floor rather than the expected load.

Every number is from `experiments/f5_hardware.py`, whose results are committed at
`experiments/f5-results/hardware_profile.json` (and a second, busier-machine run at
`experiments/f5-results/hardware_profile_rerun_loaded.json`). Reproduce with:

```bash
python experiments/f5_hardware.py profile
```

> **S-1 update, after this measurement.** PLAN S-1 replaced the whole-file JSON writer measured
> here with an incremental SQLite state database at the same path (state version 9: WAL, one
> transaction per block, rows instead of a document). **The numbers below are the pre-S-1
> baseline** and remain the right description of what the old writer did; they are not what the
> current tree does. Re-running the command above now measures the database store (its
> `state_file_bytes` is the database's size), so its figures will not reproduce this document.
> The before/after measurement is `docs/S-1-DATABASE.md`: at 1,000 blocks the per-block persist
> falls from **103.9 MB written in 1.55 s** to **0.37 MB written in 11.4 ms**, startup (load +
> committed-root check + the node's post-load persist, excluding the constant wallet unlock)
> from **2.96 s to 1.63 s**, and peak RSS from **635 MiB to 258 MiB**. The ~97-day whole-file
> rewrite wall no longer exists and the state root is hash-for-hash unchanged. What S-1 did *not*
> fix -- the in-memory ledger, the O(n log n) state root and the quadratic replay -- is listed
> there as remaining work.

The measurement machine is a **Ryzen 5 5500GT desktop with 15.9 GiB of RAM, Windows 11 and
CPython 3.12**, and the state repository is on an **Intel SSDPEKNU512GZH NVMe SSD**. A laptop's
spec is a laptop's spec; §7 says where a slower disk or busier machine would move the numbers.

---

## 0. The answer, up front

**What a node stores and does per block** (measured, one 1-in/2-out transaction, envelope v5;
2000 blocks generated):

| | measured |
|---|---|
| transaction, on the wire | **55,860 bytes** |
| state file growth per block, as written | **103,741 bytes** |
| same state as compact JSON | **79,578 bytes** |
| at 720 blocks/day | **25.4 GiB/year as written** (27.3 GB), 20.9 GB compact, 14.7 GB of it block bodies |
| resident memory after startup | **238 KB per block** (fitted; 58.2 GiB after a year, estimated) |
| peak memory during startup | **5.81× the state file** (74.8 MB + 5.81·file; 147.6 GiB for a year, estimated) |
| startup at that size | **11.9 min** (estimated from measured phases) |
| whole-state rewrite, once per startup and once per block | **7.5 min per save at year size** (estimated; measured 60.2 MB/s) |
| full replay from genesis after a year | **1,749 CPU-hours** (estimated: 73 CPU-days; the state root is 94 % of it) |
| cost of appending one new block | 189 ms at 100 blocks → 48 s at one year (component model; placeholder proofs) |
| idle CPU, caught up | **0.00–0.13 % of one core** (measured) |

**Minimum viable full node today — a hardware spec (§6):** a 4-core CPU, **48 GB RAM**, a
≥250 GB **NVMe SSD with high endurance**, and ≥10 Mbit/s. That is what the current
implementation needs to start, validate and persist **continuously, from genesis**, and it is
viable for **at most ~97 days** at 1 tx/block. A 16 GB machine gets 39 days and a 32 GB machine
79 days, limited by the startup peak-RSS fit, not by disk. After ~97 days the whole-file rewrite
alone exceeds the 120 s block interval, and no hardware upgrade fixes a quadratic file writer.

> **CORRECTED 2026-12-03:** the 97-day figure and the sentence above describe the JSON writer that no longer
> ships. With the incremental writer the 48 GB machine reaches **~0.95 year** (see the status note at the top), and
> the limit is startup RAM rather than write time. The 16/32 GB figures scale the same way: ~0.32 and ~0.63 year.

**The first limit is not even the machine.** `handle_p2p` answers `getchain` with the **whole
chain in one p2p message**, capped at `p2p.MAX_MESSAGE` = 64 MiB. At the measured 55.9 KB per
transaction that is **1,201 blocks — 1.67 days of chain**. A new node cannot sync a chain older
than that today, whatever hardware it owns. That is N-10/N-11, and it makes "minimum full node"
a protocol question before it is a hardware question.

> **N-10 update (after this measurement): this cap is gone.** `PROTOCOL_VERSION` 5 replaced the
> whole-chain `getchain` path with headers-first sync: headers and bodies are fetched in
> bounded batches (256 headers / ~1.2 MiB per reply, 4 MiB of bodies per pull), and `getchain`
> now refuses by name above 256 blocks / 512 KiB. No message carries the chain, so the 1,201-block
> ceiling above is a record of the implementation this document measured, not a current limit.
> Measured on the redesigned path: a 300-block chain syncs with a **1.16 MiB peak frame** in
> 3.1 s, and the 1,000,000-block projection is **~19,534 requests / 56 GiB / 13.4 h at 10 Mbit/s**
> — bandwidth and replay cost now bind, not message size. See `docs/N-10-SYNC.md` and
> `experiments/n10_sync.py`.

**The recommended machine (§7)** for the chain this protocol actually intends to run (a year of
1 tx/block, and 3 tx/block after that) is a 4–8 core CPU, **32 GB RAM**, **1 TB NVMe**, 100 Mbit
— **conditional on S-1** (incremental state / database instead of whole-file JSON), **S-5**
(pruning modes) and **N-10** (checkpoint sync). Without those changes the recommended spec does
not exist: the costs below are not a machine-shopping problem.

**What changed while this was measured, and why the old growth figure is not the current one.**
S-3 and `docs/CONSENSUS.md` §1 measured the **version-4** envelope: 186,994 bytes/block,
45.8 GiB/year, ~126 KB per transaction. During this work, PLAN **F-2** landed the compact
**version-5** envelope (base64url blobs, 12-byte ring references, no redundant `params` object).
The tree under measurement now writes **103,741 bytes/block and 25.4 GiB/year**, with a
55,860-byte transaction: **1.80× less disk and 2.26× less wire per transaction**. Both sets of
numbers are published in §3, because a reader will find the v4 figure in S-3 and needs to know
it is not a contradiction. The compact envelope shrinks bytes; it does not change any of the
structural limits that set the machine requirement — each of those is a whole-chain operation
whose cost is driven by block count, not by block size.

---

## 1. The machine, the method, and what is synthetic

### 1.1 The machine

| | |
|---|---|
| CPU | **AMD Ryzen 5 5500GT**, 6 cores / 12 threads, 3.6 GHz |
| RAM | **15.9 GiB** (15.87 GiB reported) |
| OS | **Windows 11 Pro 10.0.26300** |
| Python | **CPython 3.12.10** |
| Data disk | **Intel SSDPEKNU512GZH 512 GB NVMe SSD** (`C:`, where the data directory lives) |
| Topology | one process per startup measurement; every chain generated in one process; no network |
| Machine state | shared with other agents: **CPU load sampled 1–45 %** during runs, recorded per size |

The machine was **shared** while measuring — other agents were running tests on the same
desktop. CPU load at the start of each chain size is recorded in the result file
(`machine_load_per_size`): 1.0/10.1/25.8/30.2 % for the 100/400/1000/2000-block rows in the
primary run. This inflates wall-clock and some CPU-bound times; the second run at 21.6–45.5 %
load measured the same structural slopes within ~10 % and is committed as evidence rather than
discarded. All absolute times below are therefore this desktop's numbers under moderate load;
a quiet machine would be 10–30 % faster, which changes no conclusion here by a factor of two.

### 1.2 What is measured, and what is synthetic

The chain generator produces **structurally real blocks**: a real `chain.Block` with a real
header (protocol version, linkage, target, timestamp, coinbase), real transaction payloads built
by the node's own `chain.spend_to_wire`, a real transaction Merkle root, and — for the final
block — a real `Chain.state_root()` over the final outputs and tags. Startup then runs the real
`Node(data_dir=...)` path: real `store.load_chain`, real migration check, real
`chain_from_state_root` validation, real wallet-keystore unlock, real `Node._persist` rewrite.

Three things are synthetic or lifted, and they are the honest part of this document:

1. **The proof is a placeholder**: 23,296 zero bytes, the measured tagged-proof size. Proof
   bytes are fixed-size, so disk, memory and wire bytes are the real ones. What is missing is
   proof *verification* time — it is stubbed in the replay measurement and quoted separately
   from F-4/C-13 (roughly 323 ms per transaction on the same machine, `docs/LATENCY.md`;
   130.9 ms for the Rust verifier process in `docs/PROOF-BUDGET.md`). §5 never presents a
   placeholder-proof CPU number as if it were the whole cost.
2. **No coinbase output**, matching S-3's growth run exactly (`docs/S-3-INDEXING.md` §4), which
   is why the per-block figures are directly comparable. A real block also pays a miner reward:
   estimate **+~3 KB/block, +~0.8 GiB/year** of ledger state from the store's encoded output
   shape; it does not change any limit in this document by more than a few percent.
3. **Difficulty targets are lifted to `MAX_TARGET`** (exactly as S-3 and F-4 do). A block's
   target is a header field; it does not change block size, ledger work or memory.

A fourth limitation: the synthetic blocks are not mined through the real proof-of-work loop for
the non-replay chain — the header hash and linkage are real and consistent, but the target is
easy. Nothing measured here depends on block hashes being expensive.

### 1.3 Pinned to one revision, because the tree was moving

PLAN F-2 (the compact envelope) was landing **while this measurement ran**. The first profile
attempt failed halfway with `the transaction envelope does not carry exactly the version 5
fields` — the parent process had imported version 4 and the worker spawned against version 5.
Rather than publish numbers from two revisions, the measurement was run against an immutable
copy of `radix_core/` + `radix_testnet/` pinned by SHA-256, and the result file records those
hashes (`provenance` and `machine.modules`). The pinned revision is:

```
chain.py   cf49f323de3d0ebb827488f26ff7e1d73209f80165ac7cf3860794d8e586ce89
node.py    2393514fae195101ad7daa20331a93ad419bc77db3d69ba78f324f1189dfa6ca
store.py   ea6a3ec27399f0c6647c76a2330bfe22e56647825c4b8a9de2f62a4f76979016
tagged.py  0068d8ac317fb0ece20d55aece4f5f5553dd3565afc001c76da1733fbd2259f5
wallet.py  deea9b77595e162497f3f9a6e25e58ca65495960f4cc4edfeab1e7fed4cf32aa
p2p.py     9ef5eec47c274e734416d042dd83ff0eadaaa829d01876300a45464d368952aa
```

The only change to `chain.py` in the live tree between the measured revision and the moment these
results were written was an added public alias (`ENVELOPE_FIELDS = _ENVELOPE_FIELDS`), so these
numbers describe the shipped behaviour. Any later change by another agent is not covered by this
measurement: re-run the script, which records the revision it actually measured. The generator
builds payloads through `spend_to_wire` rather than a hardcoded field list, so a future envelope
change is caught by the worker rather than silently mis-measured — as it was.

### 1.4 Measured versus estimated

| measured | estimated |
|---|---|
| bytes per block on disk and compact (four sizes) | annual growth (linear extension, 262,800 blocks/year) |
| startup wall time and per-phase times, RSS, peak RSS, I/O counters (four sizes) | startup at year size (phase fits) |
| idle CPU over 12 s with HTTP+p2p listeners up | memory at year size (linear fits over four points) |
| block append through the real `Chain.append(..., verify_transactions=True)` at each size | full replay from genesis (integral of the component fits) |
| `state_root`, `note_values`, value-binding and resolution costs separately | per-block append beyond the measured sizes, and the block at which it crosses 120 s |
| save throughput for the whole-state rewrite (live-node path) | save time at year size, and the file size at which a save exceeds 120 s |
| wire bytes per transaction (55,860) | sync data volume at year size |
| largest single allocations (whole-file load/save strings) | the 48 GB / 32 GB / 16 GB RAM thresholds (from the measured peak-RSS fit) |
| — | **real proof verification cost** (F-4: ~323 ms/tx; C-13: 130.9 ms process) |
| — | **hinted (stealth) wallet scan** at startup; not part of this profile (see §8) |

---

## 2. The measured profile at each chain size

One transaction per block, envelope v5, state version 7. "Startup" is a fresh process running
`Node(data_dir=...)` against a real state file, with the wallet keystore unlocked. Replay append
is the real `Chain.append(block, verify_transactions=True)` — the path `Chain.rebuild` uses while
syncing — with the placeholder-proof verifier stubbed.

| blocks | state file as written | compact JSON | startup (wall) | load | startup rewrite | RSS after | peak RSS | append per block | idle CPU |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100 | 10.4 MB | 8.0 MB | 2.03 s | 366 ms | 166 ms | 96 MB | 134 MB | 189 ms | 0.00 % |
| 400 | 41.5 MB | 31.8 MB | 3.37 s | 760 ms | 754 ms | 177 MB | 319 MB | 253 ms | 0.13 % |
| 1,000 | 103.7 MB | 79.6 MB | 4.76 s | 1,121 ms | 1,811 ms | 328 MB | 674 MB | 293 ms | 0.00 % |
| 2,000 | 207.4 MB | 159.1 MB | 7.76 s | 1,954 ms | 3,413 ms | 550 MB | 1,281 MB | 636 ms* | 0.00 % |

\* The 2,000-block row ran while the machine was 30 % busy; the clean replay slope comes from
the component model in §5 (the raw per-block numbers are in the result file).

**Growth is linear.** As-written growth is 103,937 / 103,758 / 103,724 / 103,710 bytes per block
across the four sizes — flat to 0.2 %. The file is flat because both parts of it are: block
bodies (55,860 B/tx) and ledger state (outputs, ring pool, spent tags ≈ 23.9 KB/block) each grow
by a constant per transaction. There is no superlinear term in storage.

**Startup is dominated by the whole-state rewrite and by memory, not by parsing.** Measured
phases at 2,000 blocks: load 1.95 s, committed-state-root validation 305 ms, wallet unlock and
derive ~1.21 s, and the unconditional `Node._persist` rewrite **3.41 s**. The rewrite is
discarded work in the sense that the file it writes is the file it just read — but it is real
I/O and real CPU on every start. §3 prices it.

**The node does not replay transactions at startup.** `store.py` says so in its module docstring:
blocks are not re-verified on load (re-verifying every proof would cost ~100 ms/tx and is
deliberately not done on a locally-owned file). The startup "replay-equivalent" cost is the
**committed state root**, recomputed over the whole ledger once: 13 ms at 100 blocks, 45 ms at
400, 124 ms at 1,000, 305 ms at 2,000. Transaction replay exists in `Node.sync_from` /
`Chain.rebuild`; it is measured in §5.

**The largest single allocation is the whole state file, twice.** Measured directly, not
inferred: `store.read_json` hands `json.load` an entire file's worth of text as one Python `str`,
and `atomic_write` builds the whole new document as one `str` before writing it. At the 100-block
size the in-memory document is **10,075,892 bytes** and the on-disk file is 10,393,678 bytes
(the difference is Windows `\r\n` translation, measured at 317,786 bytes). Under
`tracemalloc`, the `json` decoder is the single biggest allocation site (16.9 MB across 311,072
allocations at 100 blocks) and the Python heap peaks at **3.00× the file size** just for load.
The process peak RSS is larger still because it also holds the rebuilt ledger and the save
document: **5.81× the file size**, fitted over four sizes (`r² = 0.99997`).

**I/O pattern: read the whole file once, write the whole file once, on every start.** Process
I/O counters (bytes actually transferred, not file size) confirm it:

| blocks | bytes read during startup | bytes written during startup |
|---:|---:|---:|
| 100 | 10,641,005 | 10,394,260 |
| 400 | 41,750,647 | 41,503,902 |
| 1,000 | 103,970,931 | 103,724,186 |
| 2,000 | 207,668,012 | 207,421,267 |

So a restart of a year-sized node reads 27.3 GB and writes 27.3 GB, then every subsequent block
writes the whole file again (§3). There is no journal, no append path and no incremental state
(S-1).

**Memory per block is ~238 KB, and ~96 % of it is the chain itself.** Fit over the four sizes:
`resident = 44.8 MB + 237.8 KB·blocks` (`r² = 0.998`), where resident is RSS after startup minus
a process that only imports the modules. The components are the retained block bodies (each
transaction is ~100 KB of Python objects: 1,024 ring references as separate `str` objects, the
proof as one 30 KB `str`, output blobs) plus the ledger, which keeps every output **and** the
same key again in the ring pool: ~20 KB per key as tuples of Python ints against 2,048 bytes
encoded (measured per entry in `docs/S-3-INDEXING.md` §4). This is the same defect S-3 recorded,
now priced for a whole node.

---

## 3. Disk: annual growth, and the write pattern that matters more

### 3.1 Growth, measured and projected

One transaction per 120-second block = 262,800 blocks/year.

| | measured per block | per year (projected) |
|---|---:|---:|
| transaction on the wire | 55,860 B | 14.7 GB |
| state file, compact JSON | 79,578 B | 20.9 GB |
| state file **as written** (`indent=1`, `\r\n`) | **103,741 B** | **25.4 GiB (27.3 GB)** |

Split of the compact state: block bodies 14.7 GB/year (70 %), ledger state 6.2 GB/year (30 %:
outputs are never removed and cannot be, S-3 §5; spent tags cannot be pruned; the ring pool
cannot lose a key without a consensus rule). **Nothing here is prunable under the current
consensus policy**, and `docs/S-3-INDEXING.md` §5 gives the argument. PLAN S-5 has since made
the one reduction available without a consensus change and rejected the rest: a **pruned mode**
drops block bodies below a retention horizon while keeping every header and the whole ledger.
Measured with a real coinbase (which this generator omits, see §3.1's estimate), that moves a
one-transaction node from **28.7 GiB/year to 12.7 GiB/year as written**; the retained 12.7 GiB is
the ledger term above, and it cannot be pruned without making idle notes unspendable. See
`docs/S-5-PRUNING.md`.

**The version-4 comparison, because the documents still carry it.** Measured on the same
generator before F-2 landed: 126,303 bytes per transaction on the wire, 186,973 bytes per block
as written (S-3 measured 186,994 on its own run — a 0.01 % cross-check of the generator), i.e.
**45.8 GiB/year** and 33.2 GB/year of block bodies. The compact envelope therefore improves:

| | v4 (S-3, before F-2) | v5 (this measurement) | factor |
|---|---:|---:|---:|
| transaction on the wire | 126,303 B | 55,860 B | **2.26×** |
| state file per block | 186,973 B | 103,741 B | **1.80×** |
| state file per year | 45.8 GiB | 25.4 GiB | **1.80×** |

`docs/CONSENSUS.md` §1's growth table (32 GB/year at 1 tx/block, 159 GB/year at 5) is the v4
wire figure; the v5 equivalent at the same throughput is 14.7 GB/year of block bodies at 1
tx/block. **The difference changes the size of the disk you buy and not the hardware conclusion**,
because the limits that decide viability are whole-chain operations (§5).

**Per transaction-per-block.** The one-transaction block is essentially all variable cost: the
fixed per-block part (header, counters) is under 1 KB. So adding a transaction per block adds
≈ **103.7 KB per block**, i.e. **+25.4 GiB/year as written** (or +14.7 GB/year on the wire).
At the design target of 1–3 tx/block (`docs/CONSENSUS.md` §1) that is **25–76 GiB/year**. Two
outputs per transaction, 720 blocks/day, 120 s blocks is assumed throughout; halving the block
time doubles the block count and the state-file growth for the same throughput.

A real chain also pays one coinbase output per block: **measured since, in this same file format, at
+13.5 KB/block and +3.3 GiB/year** (`docs/S-5-PRUNING.md` §2.3, which includes a real reward output
and the coinbase key hex in the header). The **+~3 KB/block, +~0.8 GiB/year** figure originally
estimated here was low by about 4.5×; both figures are kept because the original generator omitted
the reward entirely. Wallet growth, address book and logs are negligible against this.

### 3.2 The write pattern is the expensive part

`Node._persist` calls `store.save_chain`, which serialises **the entire chain and ledger** and
atomically replaces `chain.json`. That happens:

* once on every startup (measured above: 166 ms–3.4 s at the four sizes; it is a function of the
  whole file, not of the change), and
* **once per mined block**, and once per block accepted from a peer.

Measured live-node rewrite throughput on this machine: **60.2 MB/s** (fit from four sizes,
`r² = 0.998`; the busier rerun measured 55.4 MB/s). At one transaction per block the node writes
`file size` bytes every 120 s. The consequences, as estimates from that fit:

| | at one year (25.4 GiB file) |
|---|---:|
| time for one whole-state rewrite | **452.6 s** (7.5 min) |
| rewrites per day | 720 |
| bytes written per day | **18,281 GiB (17.9 TiB)** |
| file size at which a rewrite exceeds the 120 s block interval | **7.23 GB** |
| block at which that happens | **69,702 blocks ≈ 96.8 days** |
| cumulative bytes written to reach that point | ≈ **252 TB** |

Two different limits hide in that table. **Throughput**: once a save takes longer than the block
interval the node cannot keep up with the chain; that happens at ~97 days at 1 tx/block. **Disk
endurance**: 252 TB of writes to reach 97 days is within a 600 TBW consumer SSD but leaves under
2.4× margin, and the daily rate at year size (17.9 TiB/day) would wear out any consumer drive in
about five weeks. Neither is a "buy a bigger machine" problem: a faster CPU buys perhaps 2–3×,
which moves the limit from 97 days to five or six months, and then it crosses again. **S-1 is
the fix.**

The same rewrite is why a restart of a year-sized node takes 11.9 minutes (§5), and why a full
disk is survivable at the store layer — and, since PLAN S-8's degraded mode, at the node layer
as well: the node reports it in `/api/status` (`disk.full`), refuses writes, keeps serving reads,
and clears the flag on the first later save that succeeds (see `docs/S-8-CAPACITY.md`).

---

## 4. Memory: why a year does not fit

Measured resident cost after startup, fitted over four sizes:

```
resident = 44.8 MB + 237.8 KB × blocks          (r² = 0.998)
```

Projected at 262,800 blocks: **58.2 GiB resident** (the 100-block point is inflated by fixed
startup objects — the fit intercept is the constant part). Peak RSS during startup is worse
because a load holds, at once, the whole-file text, its parsed object graph, the rebuilt ledger
and the save document:

```
peak = 74.8 MB + 5.81 × file bytes              (r² = 0.99997)
```

Projected for a year file: **147.6 GiB peak**. Both are estimates — the largest chain actually
measured is 2,000 blocks (207 MB, 1.28 GB peak) — but they are linear fits over a 20× range with
residuals of 3 %.

**The measured threshold table for a machine that must load its own file** (from those two fits,
against standard RAM sizes; this is a projection from the measured curve, not a measurement on a
16/32/64 GB machine):

| RAM | blocks before startup peak exceeds it | days of chain at 1 tx/block |
|---:|---:|---:|
| 16 GiB | 28,378 | **39 days** |
| 32 GiB | 56,880 | **79 days** |
| 64 GiB | 113,885 | **158 days** |

If the node could start with more RAM than the peak, the *steady-state* resident fit would allow
longer — 72,056 blocks (100 days) on 16 GiB, 288,790 (401 days) on 64 GiB — but **a node that
cannot start is not a node**, so the peak column is the binding one.

The memory is not a leak, an allocator artefact, or a measurement error: it is the design. Block
bodies are retained for `getchain` and for reorg rebuilds from genesis (P0-4); the ledger retains
every output ever created plus a second copy of every key in the ring pool; Python represents a
2 KB key as ~20 KB of tuples; and the whole-state JSON writer materialises the document twice.
S-1 (a real database with incremental state), S-5 (pruning) and a compact in-memory key
representation are what change this.

---

## 5. CPU: idle, startup, replay, and where the time goes

**Idle: effectively zero.** With the HTTP and p2p listeners up, no peers configured and
auto-mining off, the process used **0.00–0.13 % of one core** over 12 s windows at every chain
size. Following a chain costs nothing between blocks; the work is in startup and in re-validating
history.

**A caught-up node re-validates every received block.** Measured append (structure only, proof
verifier stubbed) and its measured components at each size:

| blocks | append | ring resolution | value-bound ring | `note_values` rebuild | state root |
|---:|---:|---:|---:|---:|---:|
| 100 | 189 ms | 2.4 ms | 165 ms | 0.7 ms | 10 ms |
| 400 | 253 ms | 2.7 ms | 175 ms | 2.6 ms | 40 ms |
| 1,000 | 293 ms | 2.8 ms | 207 ms | 8.5 ms | 135 ms |
| 2,000 | 636 ms* | 3.1 ms | 279 ms* | 19.4 ms* | 331 ms* |

\* 30 % machine load. The value-binding ring adjustment varies 165–295 ms between runs
(load-dependent) and is constant in chain size; the state-root and `note_values` terms are the
**real growth**.

The component model used for the scaling rule — the least-loaded measured constants
(value-binding ring adjustment + ring resolution + ledger checks = 107.3 ms) plus the two
fitted size-dependent terms, whose intercepts are small and negative:

```
state_root_ms   = -21.4 + 0.0572 × ledger_entries    (r² = 0.991)
note_values_ms  =  -1.0 + 0.0100 × blocks           (r² = 0.995)
append_ms(h)    ≈  85 + 0.1817 × h                  (fixed = 107.3 - 21.4 - 1.0)
```

Note what dominates: **the state root is 94 % of per-block replay cost at year size**, because
`Chain.state_root()` is O(n log n) over every output and tag and is recomputed for every block.
That single implementation choice is why replay does not scale.

| | at one year (estimate) |
|---|---:|
| append/validation per new block, structure only | **47.8 s** (component model; 44.6 s on the busier rerun) |
| + real proof verification per transaction (F-4: ~323 ms) | +0.3 s — negligible next to the state root |
| CPU duty cycle of a caught-up node, one core | **~40 %** of one core at year 1 (structure) |
| block at which append exceeds the 120 s interval | 660,006 blocks ≈ **2.5 years** |
| **full replay from genesis**, one CPU | **1,749 CPU-hours ≈ 73 CPU-days** (1,634 h on the rerun) |
| + real proof verification for a year of transactions | +23.6 CPU-hours |

**Replay is the sync cost, and it is quadratic.** `Chain.rebuild` replays every block from
genesis through `append(..., verify_transactions=True)` — re-verifying every transaction — and
the per-block cost grows with the state root's ledger size. Integrating the measured curve over
a year of history is **73 CPU-days on one core** even with placeholder proofs. In other words:
syncing a year-old chain costs ~7 weeks of uninterruptible CPU, and a node that is one week
behind is not faster than one that is a year behind, because both replay from genesis. There is
no checkpoint path that avoids it for a node without a checkpoint (`_replay_from_checkpoint`
needs `refresh_checkpoint`, which happens only every 100 mined blocks and dies with the
process). This is why N-10's checkpoint sync is a hardware requirement, not a nicety.

**Startup at year size, phase by phase (estimate from measured per-phase fits):**

| phase | one year |
|---|---:|
| interpreter + imports | 0.5 s |
| wallet keystore unlock + derivation | 1.1 s |
| read + parse + rebuild the chain | **211.6 s** |
| committed state-root validation over the ledger | **45.1 s** |
| unconditional whole-state rewrite | **452.6 s** |
| **total** | **711 s ≈ 11.9 min** |

The two constants (~1.6 s for imports and wallet) are part of the minimum: a cold first start
also creates the keystore, measured at **1.74 s**.

**The sync transport cap.** `getchain` serialises the whole chain into one message and
`p2p._encode_body` refuses anything over 64 MiB: at 55,860 B/tx that is **1,201 blocks = 1.67
days of chain**. Beyond that, a new node cannot sync at all, and the cap is independent of the
machine. (Before F-2 it was 531 blocks = 0.74 days; the compact envelope improved it by 2.26×,
not enough to change the category.) A year of block bodies is 14.7 GB; at 10 Mbit/s that is
3.3 h of transfer *if the protocol could carry it in pieces*, which it currently cannot.

---

## 6. The minimum viable full node, component by component

**Definition used here**: a machine that can run this node from genesis, load its own state on
every restart, and validate and persist **every** block at the target rate (1 tx per 120 s), for
as long as this implementation is capable of doing so. The machine is sized from the measured
curves, not from the annual table: the annual disk figure is not the binding constraint.

| component | minimum | the measurement behind it |
|---|---|---|
| **CPU** | **4 cores, any modern x86-64** (2 would run it by measurement) | validation is single-threaded: 189 ms append at 100 blocks growing to ~12.7 s at the 69,702-block limit (§5) = ~11 % of one core; startup uses one core. Four is headroom for RPC, p2p, wallet and the operating system, not a measured need. |
| **RAM** | **48 GB minimum** | The chain size at which the rewrite limit is reached is 69,702 blocks (7.23 GB file). Peak RSS at that size, from the measured `peak = 74.8 MB + 5.81·file` fit, is **42.1 GB**; 32 GB fails at 56,880 blocks (79 days) and 16 GB at 28,378 (39 days). 48 GB is the smallest standard size that survives to the limit. **This is a projection from the measured peak-RSS fit** — no 48 GB machine was available; its correctness rests on the four-point fit, and the 32 GB and 64 GB estimates are given above so the reader can re-price a different box. |
| **disk** | **≥250 GB NVMe SSD**, high endurance | 7.23 GB of state at the limit + its rewrite temp copy + a snapshot export; 250 GB is ≥10× headroom over that, and covers 25.4 GiB/year of growth. Endurance: ~252 TB written to reach the limit (§3.2) — a 600 TBW consumer drive is enough, but do not build a "year node" on one; see §7. A SATA SSD or HDD would lower the 60 MB/s rewrite throughput and pull the 97-day limit in. |
| **bandwidth** | **≥10 Mbit/s** | one block is 56.2 KB per 120 s = 3.7 kbit/s average, 14.7 GB/year. 10 Mbit/s moves a year of body data in 3.3 h. A node that serves peers should have more: each peer syncing a year pulls 14.7 GB. |
| **operating system** | 64-bit OS with CPython 3.12 | the whole measurement; Windows 11 here, no reason to expect materially different behaviour on Linux beyond I/O sizes. |

**How long that machine is viable: at most ~97 days** at 1 tx/block, and *only if* it never has
to sync from a peer older than 1.67 days (it cannot). At 3 tx/block the same machine is viable
for ~32 days. This is the honest headline: **the minimum today is not a modest server, and it is
not enough for the network the protocol designs for.**

A cheaper machine is not a smaller full node — it is a node that stops being able to load its
own file, which is why the RAM line is so large. And below this line no hardware makes the
whole-file rewrite or the O(n log n) state root scale, so the spec is a *window*, not a
recommendation.

---

## 7. Recommended spec, and the rules by which the numbers grow

### 7.1 Recommended machine

Conditional on the software items named below landing, this is the machine for the chain as the
protocol intends to run it (1–3 tx/block, 120 s blocks, years of history):

| component | recommended | derived from |
|---|---|---|
| CPU | **4–8 cores** (8 if F-3's parallel verification lands) | ~0.4–0.5 s per transaction of verified work measured here (0.18 s structure + ~0.18–0.32 s proof); at 3 tx/block that is ~1.2–1.5 s per 120 s = ~1.3 % of one core. CPU is not the constraint; a 4-core box is a commodity part. |
| RAM | **32 GB** | with S-1, the ledger is read from disk, not retained per transaction; compact per-key storage (2,048 B/key vs the measured ~20 KB Python object) puts one year of ledger at ~5.6 GB (525,600 keys) and the tag set at 0.27 GB; block bodies need not be resident if S-5/ N-10 exist. 32 GB leaves 8–16 GB for the database cache, OS and the wallet. Without S-1, no RAM size works: the measured resident fit is **238 KB/block → 58 GiB/year**. |
| disk | **1 TB NVMe (or 2 TB if the node also serves history)** | 25.4 GiB/year as written today (20.9 GB compact, 14.7 GB of it block bodies). 1 TB is ~47 years of total state at 1 tx/block (20.9 GB/year compact) or ~16 years at 3 tx/block (~62.7 GB/year compact). The block bodies (14.7 GB/year at 1 tx, 44 GB at 3) are the term S-5 should make optional. A consumer 1 TB drive is only acceptable **after S-1 removes the per-block whole-file rewrite** (§3.2). |
| bandwidth | **100 Mbit/s symmetric** | 14.7 GB/year of blocks at 1 tx (44 GB at 3); each syncing peer pulls the full history; 100 Mbit moves a year in ~20 min. 10 Mbit is the measured minimum. |
| availability | checkpoint sync (N-10), pruning modes (S-5, now implemented for block bodies -- `docs/S-5-PRUNING.md`), a database (S-1) | without them the recommended machine fails exactly where the minimum does: at the rewrite and the quadratic state root. |

### 7.2 The scaling rules

* **Per year (linear).** Disk: +25.4 GiB/year as written, +20.9 GB compact, +14.7 GB block
  bodies, +6.2 GB ledger, per 1 tx/block. Doubling the chain doubles the file; the second year
  costs the same as the first. Nothing about storage is superlinear.
* **Per transaction per block (linear).** +103.7 KB per block and **+25.4 GiB/year** as written
  for each additional transaction in every block (the fixed per-block cost is under 1 KB). At
  the design target of 1–3 tx/block: 25–76 GiB/year. The wire cost is +14.7 GB/year per tx/block.
* **Per year of age (superlinear for time costs).** Startup, restart and per-block save cost are
  proportional to the *file*, so each year of history doubles restart time (measured: 2.0 s at
  100 blocks, 7.8 s at 2,000; estimated 711 s at one year). Per-block validation is proportional
  to the *ledger*, so a caught-up node's CPU duty grows by ~40 percentage points of one core per
  year of chain age (estimated: 40 % at year 1, 80 % at year 2); after 2.5 years it can no longer
  validate a block within its interval. Full replay from genesis grows with the *square* of age:
  73 CPU-days for year 1, ~292 CPU-days for year 2.
* **Where a commodity machine stops being enough.** In this implementation, in this order:
  1. **a new node cannot join a chain older than 1.67 days** (64 MiB `getchain` cap) — protocol,
     not hardware;
  2. **16 GB RAM stops at 39 days**, 32 GB at 79, 64 GB at 158 (startup peak fit);
  3. **the whole-state rewrite exceeds the 120 s block interval at 97 days** — and needs 48 GB of
     RAM to get there;
  4. disk **capacity** stops mattering for a long time: 100 GB covers ~4 years at 1 tx/block
     (25.4 GiB/year), while disk **endurance** becomes the disk limit at 97 days;
  5. a caught-up node's validation crosses the block interval at **~2.5 years** of chain age
     (measured component model, placeholder proofs);
  6. a year-sized restart takes ~12 min and a year-sized replay ~73 CPU-days.

So the ordering is the finding: **transport, then RAM, then the rewrite, then CPU**. Disk
capacity — the number F-5's headline is about — is the last thing that runs out.

---

## 8. What makes the honest minimum worse than the headline

1. **The headline is disk; disk is not the binding constraint.** A year is 25.4 GiB. The RAM to
   load it is 148 GiB peak, the restart is 12 min, and the rewrite is 7.5 min per block.
2. **The whole state is rewritten on every save.** 17.9 TiB/day at year size, and the rewrite
   crosses the block interval at 97 days even on this NVMe. This is measured on the live-node
   path; a slower disk makes it worse, not better.
3. **The startup memory multiplier is 5.8× the file.** `json.load` materialises the whole file
   and the save path materialises the whole document; peak RSS is the file several times over,
   and it is *that* number a machine must hold, not the resident one.
4. **Every block body is retained in memory forever** for `getchain` and reorg rebuilds, so block
   bodies are paid twice: 14.7 GB/year on disk and ~100 KB/block in RAM.
5. **The state root is O(n log n) and recomputed per block**, which makes validation cost grow
   with chain age and replay from genesis quadratic. F-2's byte reduction does not touch it.
6. **The key representation is 10× its encoding.** 20 KB of Python objects per 2,048-byte key;
   ~20 GiB of the year projection is this ratio alone (S-3 measured it; §4 prices it).
7. **A new node cannot sync a chain older than 1.67 days.** 64 MiB single-message `getchain`
   (N-11) plus no checkpoint sync (N-10). No hardware purchase fixes it. **N-10 update:** both
   halves are now addressed in the code — the whole-chain message is gone (bounded headers-first
   batches; see the update under §5) and the node uses signed checkpoints to skip prefix replay.
   The transfer is still the full body history on a first join, so bandwidth (not the 64 MiB
   message) is the sync limit; replay/state costs remain S-1/S-5. `docs/N-10-SYNC.md`.
8. **The ledger is not prunable under current policy**: spent tags are forever by design, outputs
   cannot be linked to spends by design, and the ring pool cannot lose a key without a consensus
   rule (S-3 §5). PLAN S-5 shipped the one reduction that needs no consensus change -- **pruned
   mode** drops block bodies below a horizon -- which moves a real one-transaction node from
   **28.7 to 12.7 GiB/year as written**, and deliberately rejected a ring-window / note-expiry rule
   for the remaining ledger term (which would make idle notes unspendable). So the annual figures
   are reducible by an operator, but bounded below by the ledger: see `docs/S-5-PRUNING.md`.
9. **Validation is single-threaded**, so cores do not raise throughput; F-3 is not done.
10. **Not measured here:** real proof verification cost (quoted from F-4/C-13; ~0.3 s/tx on this
    machine, small against the state root at year scale); stealth-hinted wallet scans at startup
    (the generator's outputs carry no hints, so the measured wallet scan is 0.1–2.4 ms; a real
    chain's hinted outputs cost ~0.07 ms each for the cheap filter and ~130 ms once per owned
    note, per W-5/C-8, and are an additional unprofiled startup term); WAN latency, packet loss
    and multi-host behaviour (every measurement here is one process on one desktop).
11. **The machine was shared.** CPU load is recorded per size (1–45 % across the two committed
    runs); absolute times are this desktop's. The structural slopes agree within ~10 % between
    the two runs, and the second run is committed so the reader can see that spread rather than
    trust one run.

---

## 9. Reproducing

```bash
# ~3 minutes on the reference machine; writes experiments/f5-results/hardware_profile.json
python experiments/f5_hardware.py profile --sizes 100 400 1000 2000 --startup-repeats 2 --replay-blocks 3

# projection only, from the committed measurements (no re-measurement)
python experiments/f5_hardware.py recompute
```

Files:

| file | contents |
|---|---|
| `experiments/f5_hardware.py` | generator + measurement; `--worker` modes are the per-size child processes (`startup`, `idle`, `replay`, `alloc`, `prepare`, `noop`) |
| `experiments/f5-results/hardware_profile.json` | primary run: four sizes, per-phase timings, RSS/peak, I/O counters, replay components, allocation data, projections, provenance |
| `experiments/f5-results/hardware_profile_rerun_loaded.json` | second run on the same pinned revision, machine 22–45 % busy; supports the run-to-run ranges quoted above |

The result file records the module SHA-256s, the Python version, the envelope and state versions,
and the machine load at each size, so a number cannot be quoted without its machine and revision.
This measurement was taken from a pinned copy of the tree (§1.3) because F-2 was changing
`chain.py`/`store.py` during the work; that is stated in the evidence rather than hidden in prose.
