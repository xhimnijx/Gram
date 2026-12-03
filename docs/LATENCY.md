# F-4 — Block propagation latency and mempool throughput: targets, derivations, measurements

**Status: the targets exist for the first time, and they are being missed.** Block propagation
misses every target that covers a block carrying a spend; mempool admission misses its target on
the peer-relayed path and passes it on the operator's own path. F-4 remains open, and so does
N-5: its 469 ms measurement is now *measured against something*, and a block with a transaction
is **~75× to ~720×** slower than the number that was quoted.

This document is the F-4 deliverable. It does three things, in order:

1. **States the targets and derives them** from `TARGET_INTERVAL`, `MAX_BLOCK_BYTES`,
   `MEMPOOL_MAX`, the measured wire sizes and the D7 budget — not from round numbers.
2. **Measures them honestly** on this machine, in a way that says what the machine is.
3. **Names the bottleneck with evidence**, and derives what the design would need to change if
   the targets are to be hit.

Everything below is reproducible with `experiments/f4_latency.py`; the raw result files are
committed under `experiments/f4-results/` and the module hashes are in each file.

---

## 0. The answer, up front

| target | definition | measured | verdict |
|---|---|---|---|
| **T-1 block propagation** | p95 ≤ **6 s** (5 % of `TARGET_INTERVAL`) from the miner's broadcast to the last of 50 nodes having appended the block, for any block up to the current wire capacity (8 one-input spends, ~1 MB) | empty block **0.47–0.75 s**; 1-spend block **35.1–35.8 s**; 8-spend block **337 s** (49 edges) | **MISSED** for 1- and 8-spend blocks; met for empty blocks |
| **T-2 mempool throughput** | ≥ **0.667 tx/s** sustained admission per node (a block-equivalent batch of 8 within 12 s), including mempool resync of all `MEMPOOL_MAX` = 64 within one interval | owner path **1.03 tx/s** (loaded run); peer-relayed path **0.256 tx/s**; mempool sync **0.276 tx/s** and only 2 of 8 on the first call; Python verifier **0.084 tx/s** | **MET** on the owner path, **MISSED** on every peer path |
| **T-3 transaction propagation** | p95 ≤ **12 s** (10 % of `TARGET_INTERVAL`) for a transaction accepted at one node to be in every node's mempool | **7.2 s** across a 10-node line; **54.6 s** across a 50-node line | **MISSED** at 50 nodes (4.6× over) |


The three numbers that matter:

* **A block with one transaction costs ~0.69 s of validation per hop** (p50; p95 0.85–0.94 s).
  `Chain.append` re-verifies every transaction at every hop, and with the shipped synchronous
  relay the 49 edges of a 50-node line are traversed **serially**, so propagation is
  ≈ 49 × 0.69 s ≈ **35 s**, 29 % of the block interval.
* **A full block costs ~7.0 s per hop**, so a 50-node line takes **337 s** — 2.8 block intervals.
  The chain cannot carry its own design-throughput block within its own interval. The miner is
  blocked in `broadcast_block` for the full 120 s gossip timeout while the flood is still
  spreading (the call returns `unreachable: timed out`, and the block keeps travelling).
* **The expensive part is not the lattice verifier.** Of the 0.69 s append, the proof-verification
  stage (Rust subprocess plus the Python-side request around it) is **0.239 s (35 %)**; wire
  decode and ring resolution 0.073 s,
  value-binding ring adjustment 0.161 s, and ring-membership/tag/bookkeeping ≈ 0.21 s are Python
  glue (quiet-machine components run, §4.1). N-5's "~110–160 ms of validation per hop" measured
  the verifier call, not the block path; the block path is ~4× larger.

The target is not reframed to match the measurement. At 5 % tolerance the serial relay would
need ≤ 122 ms per hop; it costs 0.66–0.70 s for one spend and ~7 s for a full block. The
verdict is robust to the tolerance choice: even at a **10 %** stale-block tolerance (12.6 s
budget) the one-spend and full-block numbers miss, and on a line they miss by more than the
`synchronous depth-first relay` design can recover (§7).

---

## 1. Why this document exists

N-5 closed with a real measurement: a block crossed a 50-node line in **469 ms**, 49 relay
hops, on this machine. That number was quoted in `docs/GOSSIP.md` with the honest caveat that it
is "not the same as a 50-node testnet on real machines", but it had no **target** to be measured
against.
The plan's N-5 done-when says "under the target latency"; the target did not exist anywhere in
the repository. A number with no target is a number that can only be reported, never judged.

F-4 is the item that supplies the target. Two things follow immediately:

* the 469 ms number is an **empty-block** number, and empty blocks are the easy case. Once a
  block carries a transaction the per-hop cost is dominated by re-validation, and the measured
  propagation becomes tens of seconds, not hundreds of milliseconds;
* a target derived from a **120 s** block interval is strict enough that the shipped synchronous
  relay cannot meet it with real transactions. That is the finding, not a problem with the
  target: a chain that takes more than its block interval to propagate a block cannot keep up
  with itself.

---

## 2. The parameters the targets are derived from

| parameter | value | source |
|---|---|---|
| block interval | **120 s** | `radix_testnet/chain.py::TARGET_INTERVAL` |
| max block bytes | **1,000,000 B** | `chain.py::MAX_BLOCK_BYTES` |
| max transactions per block | **256** | `chain.py::MAX_TRANSACTIONS` |
| max proof bytes per transaction | **65,536 B** | `chain.py::MAX_PROOF_BYTES` |
| mempool capacity | **64** | `chain.py::MEMPOOL_MAX` |
| ring size | **1,024** | `chain.py::DECOYS` |
| D7 stated throughput | **0.07–0.15 tx/s** | `docs/DECISIONS.md` §D7 |
| D7 wire budget | **≤ 120 KB per 2-in/2-out spend** (≤ 60 KB binary) | `docs/DECISIONS.md` §D7 |

Measured sizes (quiet components run, §4.1; module hash recorded in the result file):

| object | wire bytes (JSON, hex) | canonical / encoded |
|---|---|---|
| empty block | 350 | 162 |
| one-input spend transaction | **122,988** | — |
| one-transaction block | **123,353** | 123,162 |
| eight-transaction block (1-in each) | **984,376** | 984,178 |
| one encoded tagged proof | (hex on wire: 46,592 characters) | 23,296 B |

> **Update 2026-12-02 (PLAN F-2).** These wire sizes are the version 4 envelope and are kept as the
> measured basis of the F-4 verdicts. Since the compact version 5 envelope (`docs/WIRE-V5.md`), a
> one-input spend is **58,832 B** and a two-input spend **111,070 B**, so a 1 MB block now carries
> ~16 one-input spends (~0.13 tx/s at 120 s blocks) rather than 8. The F-4 measurements and verdicts
> below were taken against the old wire and are not re-stated here; what the change alters is the
> block's *capacity*, not the measured per-hop validation cost.

Two consequences are fixed by arithmetic before any measurement:

* **`MAX_TRANSACTIONS` never binds; bytes do.** One 1-input spend is ~123 KB, so a 1 MB block
  holds `1,000,000 // 123,162 = 8` transactions. The chain's current wire format therefore caps
  at 8 transactions per 120 s = **0.067 tx/s**, which is exactly D7's lower bound and half its
  upper bound. D7's 0.15 tx/s needs the promised 60 KB binary wire (16 tx/MB); that wire is not
  implemented and is out of F-4's scope, but the throughput targets must be stated against the
  wire the chain has.
* **A full block is ~8 proofs**, whatever the transaction shape: 8 × 1-input spends, or 4 ×
  2-input spends, are both ~1 MB and ~8 proof verifications. Propagation cost is linear in
  proofs, so the byte cap and the validation cost agree on "8 proofs per block".

Measured proof-verification cost through the node path (§4.1) is **0.239 s per proof**. That
stage is the whole seam -- building and writing a multi-megabyte verification request in Python,
one subprocess start, and the Rust verification -- not the lattice arithmetic alone; §4.1
separates it from the rest of the append by measurement, and §7.1 explains why the distinction
matters for the fix. The Python reference verifier is **11.85 s per transaction**, i.e.
0.084 tx/s.

---

## 3. The targets, and how each was derived

### T-1 — Block propagation: p95 ≤ 6 s

**Statement.** From the moment a miner calls `broadcast_block`, until the last of 50 nodes has
finished appending the block: **p95 ≤ 6 s**, for any block up to the chain's current wire
capacity (8 one-input spends, ~1 MB). Measured end-to-end, not modelled.

**Derivation.** Three angles, and the tolerance that satisfies all of them is τ ≈ 5 % of T.

1. **Stale-block waste.** Blocks arrive as a Poisson process at rate 1/T. If a block is still
   propagating for τ seconds, a node that has not received it mines on a stale tip for τ; a
   competing block found in that window loses the race with probability ≈ 1 − e^(−τ/T) ≈ τ/T for
   small τ/T. A chain that wastes more than **5 %** of its blocks to propagation is burning a
   twentieth of its security budget (and of its miners' rewards) on latency. Solving
   `1 − e^(−τ/120) = 0.05` gives **τ = 6.16 s**, rounded down to **6 s = 5 % of T**.
2. **Miner busy time.** The shipped relay is synchronous: `broadcast_block` blocks the mining
   node until the flood completes (or a peer times out). That node cannot mine the next block
   while it broadcasts, so its own expected loss is also ≥ τ/T. At τ = 6 s it loses 5 % of its
   expected blocks; at τ = 337 s (measured full block) it would spend **2.8 block intervals**
   broadcasting one block.
3. **User experience.** A confirmation means a block; the network's view of "the chain" lags
   the miner by τ. 5 % added to a 120 s expected wait is invisible; a full interval is not.

**Per-hop budget this implies.** On a 50-node line there are 49 edges and the shipped relay
serialises them, so the budget is `6000 / 49 = **122.4 ms per hop**`. That is the number the
implementation is judged against in §5/§7.

**What breaks if missed.** At τ ≈ 0.29 T (one-spend block measured) about 29 % of hash time is
spent mining on a tip the network may already have replaced: stale races, reorgs, lost rewards,
and an explorer that disagrees with a wallet for tens of seconds. At τ > T the network
physically cannot keep up: every new block starts propagating before the previous one has
finished, the next miner is still blocked in `broadcast_block`, and the chain's effective
throughput collapses below its designed one. The full-block measurement is already there:
**337 s per block against a 120 s interval.**

### T-2 — Mempool throughput: ≥ 0.667 tx/s sustained

**Statement.** A node must admit transactions at **≥ 0.667 tx/s sustained** (1 transaction per
1.5 s), on both the operator path and the peer-relayed path, and must sync its whole mempool
(`MEMPOOL_MAX` = 64 transactions) within one block interval.

**Derivation.** Two constraints, take the stricter:

* **Block-equivalent batch.** The chain's block capacity is 8 transactions and a block arrives
  every 120 s. A batch of transactions that a peer sees and wants mined must be admissible
  within **10 % of the interval (12 s)** so it is eligible for the next block; every second over
  that is extra probability of missing the block after next. `8 / 12 s = **0.667 tx/s**`.
* **Restart/resync.** A node that restarts has an empty mempool and pulls up to 64 pending
  transactions (`MEMPOOL_MAX`). It should be competitive again within one interval, or it mines
  blocks that omit transactions every other node has: `64 / 120 s = 0.533 tx/s`.

The stricter is 0.667 tx/s. It is ≈ 10× the chain's current wire capacity of 0.067 tx/s, which is
deliberate headroom: the mempool is 8 blocks deep and admission must absorb bursts, replacement
traffic and a re-sync without becoming the bottleneck that decides what gets mined.

**What breaks if missed.** A node whose admission rate is below the network's transaction
arrival rate accumulates a permanent backlog; at the currently measured peer rate (0.256 tx/s)
a single full block of peer transactions takes ~31 s to enter a node's mempool, and a restarting
node needs ~5 minutes per 64-transaction pool. Miners either mine stale/empty blocks or build
from a queue that excludes transactions a peer already had. Users see "accepted by my node" and
then wait extra blocks.

### T-3 — Transaction propagation: p95 ≤ 12 s

**Statement.** From one node accepting a transaction until every one of 50 nodes has it in its
mempool: **p95 ≤ 12 s** (10 % of `TARGET_INTERVAL`).

**Derivation.** The target exists so that a transaction accepted anywhere is visible to every
miner before the *next* block is due, no matter which node wins the race. Adding 10 % to the user's
expected confirmation time is the tolerable amount; adding a whole interval doubles it. The
same 5 %-style logic as T-1 would give 6 s; 12 s is used because a transaction has no
proof-of-work race, only inclusion latency, so it can be twice as lenient.

**What breaks if missed.** A user whose wallet connects to the far end of a line-shaped network
has their transaction reach the miners **45 % of an interval late** (54.6 s measured), so they
lose the next block about 45 % of the time and pay an extra 120 s ~45 % of the time. On the
operator path it is worse than a confirmation delay: `/api/send` waits for `relay_tx` to finish,
so the HTTP call is open for the whole 55 s.

---

## 4. What was measured, and on what machine

### 4.0 The machine and the discipline

| | |
|---|---|
| CPU | **AMD Ryzen 5 5500GT**, 6 cores / 12 threads, 3.6 GHz |
| RAM | 15.9 GiB |
| OS | Windows 11, 10.0.26300 |
| Python | CPython **3.12.10** |
| Rust backend | `proof_rust` release build, 2026-12-02 14:11 (prove 839,168 B, verify 275,456 B), current (not stale) |
| topology | **one Python process; every node is an object, every link a loopback TCP socket** |
| block source | real mined/constructed blocks with **real tagged proofs** built by the Rust prover; receivers use the real `Chain.append` verifier |

**Every number is therefore a property of one process on one desktop, and the document says so
wherever it is quoted.** In particular: there is no cross-host latency, no packet loss, no NAT,
no scheduling separation between nodes, and no CPU contention between machines. What a WAN
testnet would add is discussed in §8. CPU utilisation was sampled at the start of each run
because this machine is shared: components **1.6 %**, mempool **57.3 %** (another workload ran
during it — its owner-path number is inflated by ~40 %), propagation line 10 nodes **43.4 %**,
line 50 nodes **34.4 %**, star 50 **51.3 %**, tree 50 **24.8 %**. A loaded machine makes the
measured times *worse*, so a MISS verdict is not an artefact of load; a MET verdict on a loaded
run would need care.

**Module provenance is pinned in every result file** (`SHA-256` of `chain.py`, `node.py`,
`p2p.py`, `prover.py`, `rust_backend.py`, `tagged.py`). While this work was in progress another
agent changed `node.py`: the 10-node line run used `403cc9…`, every 50-node run used `ab5546…`.
`chain.py` was unchanged throughout (`9bb232…`). The measurements are of the relay/append code
as it was at those hashes; the two 50-node one-spend trials (both on `ab5546…`) agree within 2 %,
and the 10-node run on the older revision is used only as the edge-scaling anchor, where its
per-hop append (715 ms) matches the 50-node per-hop numbers (661–699 ms) within run noise.

**Percentiles are nearest-rank** over the recorded samples, and `n` is reported for every
distribution. End-to-end propagation is reported per trial; the per-hop distribution is over
every receiver in every trial.

### 4.1 The per-hop cost, decomposed (quiet run: CPU 1.6 %)

The append path is `Chain.append` on a receiver: decode the transaction, resolve 1,024 ring
references, recompute the value-adjusted ring statement from the anchor ledger, check the tag and
membership rules, verify the proof (a subprocess per proof with the Rust backend), apply, and
recompute the state root. Measured on one real 1-input spend, 4 samples per stage, plus the real
append path (4 samples) with the verifier stubbed to isolate glue from verification:

| stage | p50 | p95 |
|---|---|---|
| wire decode + 1,024 ring-reference resolution | 72.7 ms | 81.0 ms |
| value-binding ring adjustment (1,024 keys) | 160.5 ms | 167.5 ms |
| proof verification (Rust subprocess; request serialisation included) | **239.1 ms** | 283.3 ms |
| `_check_admission` total (tag, membership, value bound, verify, bookkeeping) | 611.4 ms | 696.2 ms |
| `Chain.submit` total | 614.7 ms | 773.0 ms |
| **`Chain.append`, 1-tx block, real verifier** | **684.6 ms** | **850.3 ms** |
| `Chain.append`, 1-tx block, verifier stubbed | 361.5 ms | 366.5 ms |
| **verification share of append** | **323.1 ms** | — |
| `Chain.append`, empty block | 0.1 ms | 0.2 ms |

Transport floor, measured on the same quiet run: session handshake (X25519 + ML-KEM-768 +
Ed25519) **2.3 ms p50**; seal+open one 123 KB block body **1.1 ms p50**; an empty-block frame is
below 0.1 ms.

The decomposition is the first correction to the record: **the Rust verifier stage is ~35 % of
the per-hop cost, and the other ~65 % is Python glue** (decode, value-binding, two full ring-pool
passes for membership, re-serialisation). N-5 quoted "~110 ms plus ~50 ms of process start per
input"; the verification *stage* measured here is 0.239 s because it includes the Python-side
request construction and file I/O around the binary, and the append is 0.69 s because it
includes the rest of the block path.

The Python reference backend was measured through the same node path: **11,885 ms per
transaction** (one sample; the repository's own records say 20–38 s per input on other runs — the
number has moved with the verifier optimisation, so quote this run's figure against this
document and re-measure if the verifier changes). That is 0.084 tx/s, and one 8-transaction
block would spend 8 × 11.885 s = **95 s**, 79 % of the interval, verifying one block.

### 4.2 Empty-block propagation by topology (the relay floor)

Empty blocks exercise the relay with no verification: host `broadcast_block` on node 0, time
until every node has appended. 50 nodes, 49 edges in every topology; 10-node line for scale.

| topology | trials | last-node arrival p50 (min–max) | per-hop append p50 |
|---|---|---|---|
| line, 50 nodes | 6 | **543 ms** (468–746) | 2.6–8.7 ms (first trial cold: 8.7) |
| star (hub + 49 leaves), 50 nodes | 2 | **234 ms** (221–247) | 0.3 ms |
| balanced binary tree, 50 nodes | 6 | **243 ms** (231–257) | 0.3 ms |
| line, 10 nodes | 3 | 47 ms (46–83) | 1.1–5.1 ms |

Two things this shows. First, N-5's 469 ms line figure reproduces in range (468–746 ms across six
trials; the spread is the harness's scheduling noise on a loaded desktop). Second, **topology
does matter for the empty relay**: the line is uniquely bad because every node both answers its
parent's echo and serves its child *serially*, while in a star or tree the echoes are answered by
parent server threads concurrently, cutting the serial exchanges per edge roughly in half.

This is the floor only. The moment a block carries a spend, per-hop validation is
0.66–0.70 s, forty times the empty-block exchange cost, and topology stops being the story.

### 4.3 Propagation with real transactions — the target measurement

Line topology (worst shape for the shipped depth-first relay), 49 edges at 50 nodes and 9 edges
at 10 nodes. Blocks carry real tagged spends (real Rust proofs) and every receiver runs
`Chain.append` with the real verifier. `last arrival` is the miner's broadcast start to the last
receiver's append completing.

| topology | block | edges | per-hop append p50 | per-hop p95 | **last arrival** | broadcast call returned |
|---|---|---|---|---|---|---|
| line 10 | empty | 9 | 1.1 ms | 1.3 ms | 46–83 ms | after the flood, `ok` |
| line 10 | 1 spend | 9 | 714.8 ms | 944.3 ms | **6,652 ms** | 6,665 ms, `ok` |
| line 50 | 1 spend (trial 1) | 49 | **698.9 ms** | 886.0 ms | **35,776 ms** | 35,827 ms, `ok` |
| line 50 | 1 spend (trial 2) | 49 | **660.6 ms** | 939.4 ms | **35,144 ms** | 35,201 ms, `ok` |
| line 10 | 8 spends (984,302 B) | 9 | **5,565 ms** | 5,941 ms | **49,676 ms** | 49,749 ms, `ok` |
| line 50 | 8 spends (984,376 B) | 49 | **6,995 ms** | 7,876 ms | **337,075 ms** | **120,106 ms, `unreachable: timed out`** |
| star 50 | 1 spend | 49 | **806.9 ms** | 1,000.4 ms | **40,625 ms** | 40,636 ms, `ok` |

Every one of the 49 receivers appended each block **exactly once**, all 50 nodes ended on the
same tip, in every trial. (The result files contain the per-node append counts and arrival times.)

Five results are worth their own sentence:
* **One spend, 50-node line: 35.1–35.8 s, p50 per hop 661–699 ms.** The 469 ms N-5 number was
  empty-block; a block carrying one ordinary transaction is **~75× slower**. Per-hop cost models
  the whole thing: 49 × 0.69 s + handshake/exchange overhead ≈ 34 s.
* **Line scaling is linear in edges**: 9 edges = 6.65 s, 49 edges = 35.1–35.8 s; per-hop
  append is the same number at both sizes (715 ms vs 661–699 ms). This is the signature of a
  relay that serialises every edge, and it means the 50-node figure is not a harness artefact —
  it is 49/9 of the 10-node measurement.
* **A full 8-spend block takes 337 s on a 50-node line.** The 10-node run predicts
  `49/9 × 49.7 s = 270 s`; the 50-node measurement is 25 % higher (both runs shared a loaded
  machine and the per-hop cost under load was 6,995 ms against the quiet machine's extrapolated
  5,592 ms). Both are far beyond the 120 s interval. Per-hop cost is ≈ 8 × one-spend cost
  (6,995 ms vs 8 × 699 = 5,592 ms), i.e. **linear in the number of proofs**, with the difference
  stated rather than averaged away.
* **The announcing node is told the flood failed while it is still going, and then it finishes
  anyway.** The 50-node full-block call returned after **120.1 s** with
  `unreachable: the peer connection failed: timed out` — the shipped `GOSSIP_VERIFY_TIMEOUT` is
  120 s — and the last node still appended the block at **337 s**. A timeout in the synchronous
  relay does not cancel the downstream flood; it only tells the miner something it cannot act
  on. So the miner is blocked for a full interval *and* believes it failed.
* **Topology is not a rescue once a block has a spend.** The star 50-node network with one spend
  took **40.6 s** (per-hop p50 807 ms) — slightly *worse* than the line, not better. This is
  partly a single-process artefact (the 49 concurrent echo threads compete for the GIL while the
  hub serves the next leaf) and partly real: with validation at ~0.7 s per hop and exchange cost
  at ~5 ms, the serial count of validations dominates regardless of shape. Only the *async*
  design changes the class (§7).

### 4.4 Mempool admission and sync

Real 1-input spends, real verifier. (This run was at 57 % CPU load; the owner path is
therefore ~40 % slower than the quiet components run. The token-bucket timings that drive the
peer-path verdict are policy constants and are not load-sensitive.)

| path | measurement | rate | target 0.667 tx/s |
|---|---|---|---|
| owner path (`Node.submit_raw`, Rust) | 12 submissions, p50 **973 ms** (inference from the quiet components run: one-tx append 685 ms) | **1.03 tx/s** | **MET** (1.5×) |
| peer-relayed path (`_accept_relayed_transaction`) | first batch: **2 of 8 admitted**, 6 refused; retried to completion: **31.2 s** for 8 | **0.256 tx/s** | **MISSED** (0.38×) |
| mempool sync (`sync_mempool`) | first call fetched **2 of 8** in 1.9 s; full 8 took **29.0 s**, 114 rounds, **98 refused rounds** | **0.276 tx/s** | **MISSED** (0.41×) |
| Python reference backend | one tx admitted through the node path in **11.9 s** | **0.084 tx/s** | **MISSED** (0.13×) |

The peer path's shape is the shipped token bucket: `PEER_VERIFY_BURST = 2` per
`PEER_VERIFY_INTERVAL = 10 s` = **0.2 tx/s sustained**, so 8 transactions take
`(8−2)/0.2 = 30 s` by design; the measurement (31.2 s) matches the constant, not the hardware.
The sync path is additionally throttled by `PEER_DATA_BURST = 4` `getdata` replies per 10 s,
which is why the retrying syncer saw 98 refusals. Extrapolating the same constants to a full
mempool, 64 transactions take `(64−2)/0.2 = **310 s**` — 2.6 block intervals — against the 120 s
resync target.

The important half of this table is the *contrast*: the owner path, with no policy throttle and
the same verifier, admits at **1.03 tx/s** on this loaded run (0.667 target = 1.5× headroom).
Verification is not what stops the peer path; **the DoS budget is**.
That budget was added for a good reason (AUDIT-3 H-2: an open-enrollment peer could burn CPU
under the chain lock), but it is now the throughput ceiling.

**The throughput ceiling implied by proof cost, stated separately.** One node, one thread,
Rust backend: the measured one-input append is 0.685 s, so the pure verification ceiling is
`1 / 0.685 = **1.46 tx/s**` — 22× the chain's design rate of 0.067 tx/s and 2.2× the T-2 target.
Eight one-input transactions per block at that append cost is `8 × 0.685 = 5.5 s` of CPU,
4.6 % of one core per 120 s block. **Proof verification is therefore not the throughput limit on
this machine**; the
limits measured are (a) relay serialisation, which multiplies the per-hop cost by the edge count,
and (b) the peer-path token buckets. The Python backend is the exception: 0.084 tx/s is *below*
the design rate, so its verification cost is a genuine ceiling.

### 4.5 Transaction propagation across the network

One real spend announced at one end of a line; every node must admit it into its mempool.
Measured until all nodes have it (no block includes it).

| topology | last node arrival | per-hop |
|---|---|---|
| line, 10 nodes (9 edges) | **7,174 ms** | 0.80 s |
| line, 50 nodes (49 edges) | **54,639 ms** | 1.11 s |

The 50-node number is 4.6× the T-3 target and — the point of T-3 — it is 45 % of the block
interval, so a transaction accepted at the far end of the line misses the next block nearly half
the time. The announcing call blocks for the whole relay (`relay_tx` is synchronous), so the
user-facing `send` path is open for 55 s.

---

## 5. The bottleneck, with evidence

**1. `Chain.append` re-verifies every transaction at every hop, and the per-hop cost is ~0.69 s
for one spend and ~7.0 s for eight.** Measured directly on the append path, on real blocks, and
consistent across a 10-node and a 50-node line (per-hop p50 699/661 ms; 8-spend per-hop p50
5,565/6,995 ms). The relay cannot avoid this without a validation architecture; a block is
untrusted input at every node, so the verification itself is not optional — what is optional is
paying it *serially in the relay path*.

**2. Half of the per-hop cost is Python glue around the verifier, not the lattice arithmetic.**
Per one-input spend: 0.073 s decode/ring resolution + 0.161 s value-binding adjustment + 0.239 s
verification stage (Python-side request construction, file I/O, one Rust subprocess) + ≈0.21 s
membership/tag/bookkeeping ≈ 0.69 s. The verification stage is 35 %. This matters for the fix:
an async relay alone would
turn 49 serial validations into a pipeline, but a full 8-spend block still needs 5.5 s of
per-node validation in the best case, and 8 × 0.24 s = 1.9 s of that is verification work that
can be batched into one process and parallelised.

**3. The relay is synchronous and depth-first, so propagation is `edges × (validation + 5 ms)`,
not `diameter × link latency`.** `Node.handle_p2p` for a block appends under the chain lock,
releases it, then calls `broadcast_block`, which opens a session to each peer and **waits for
each peer's whole downstream flood** before returning; only then does it reply `ok` upstream.
Every node does the same, so the total is a serial walk over a spanning tree of the peer graph.
The evidence is the linear edge scaling above and the exact arithmetic: 49 edges × 0.69 s
≈ 34 s ≈ measured 35.1–35.8 s; 49 × 7.0 s ≈ 337 s = measured. The empty-block measurements
(49 × ~5–10 ms = 0.47–0.75 s) show the transport is not the problem; the per-hop validation
is.

**4. The 50-node network cannot carry a full block inside its own block interval.** 337 s
measured; 120 s interval; the mining node is blocked for 120 s by the shipped gossip timeout
before it can even learn that the call failed, and other nodes are busy relaying for similar
windows. At the chain's own design capacity (8 transactions per block at 0.067 tx/s) the
network as shipped has a hard throughput ceiling far below its design — the CPU is affordable
(one node spends 5.5 s validating a full block = 4.6 % of an interval; network-wide the 49
receivers together spend 49 × 5.5 s ≈ 270 s of CPU per block = 2.25 core-intervals, or ~0.05 core
per node, spread over the interval) but the serialisation is not.

**5. The mempool's bottleneck is policy, not CPU.** `PEER_VERIFY_BURST=2 / 10 s` gives
0.2 tx/s = 3.3× the design transaction rate but only 0.3× the T-2 target, and it is byte-for-byte
what the 31.2 s / 8-tx measurement shows. `PEER_DATA_BURST=4 / 10 s` throttles sync on top.
The operator path shows the hardware does 1.03 tx/s with the same verifier even on a 57 % loaded
machine.

**6. The Python backend is not a running configuration.** 11.9 s per transaction through the
same path, 8 transactions = 95 s = 79 % of an interval for one block. The CLI defaults to the
Rust backend and refuses to start if the binary is missing, so this is a reference/oracle path;
it must not be counted as available throughput, and a node started with `--backend python` would
be unable to follow a chain with real blocks.

---

## 6. Verdicts

**T-1 block propagation — MISSED for any block with a spend; MET for an empty block.**

| case | target | measured (50 nodes) | verdict |
|---|---|---|---|
| empty block | p95 ≤ 6 s | p95 746 ms, median 543 ms (6 trials, 468–746 ms; n=6 is small, so the maximum is quoted) | **MET** — even the 1 % stretch (1.2 s) passes with the slowest trial |
| 1-spend block | p95 ≤ 6 s | 35.1–35.8 s (2 trials); per-hop p50 661–699 ms vs 122.4 ms budget | **MISSED** (5.9–6.0×) |
| 8-spend block | p95 ≤ 6 s | 337 s, one trial; per-hop p50 6,995 ms | **MISSED** (56×); 2.8× the block interval |

**T-2 mempool throughput — MET on the owner path, MISSED on every peer path.**

| path | target | measured | verdict |
|---|---|---|---|
| owner (`submit_raw`, Rust) | ≥ 0.667 tx/s | 1.03 tx/s (loaded run; the quiet-run one-tx append cost implies ~1.4 but is not a measured submit rate) | **MET** |
| peer-relayed admission | ≥ 0.667 tx/s | 0.256 tx/s; 8-tx batch takes 31.2 s (target 12 s) | **MISSED** (2.6×) |
| mempool sync, 64 tx | ≤ 120 s | first call 2 of 8; full 8 in 29.0 s; constants imply 310 s for 64 | **MISSED** (2.6×) |
| Python reference backend | ≥ 0.667 tx/s | 0.084 tx/s | **MISSED** (7.9×) |

**T-3 transaction propagation — MISSED at 50 nodes.**

| case | target | measured | verdict |
|---|---|---|---|
| one tx across 50-node line | p95 ≤ 12 s | 54.6 s (49 edges, 1.11 s/hop) | **MISSED** (4.6×) |
| one tx across 10-node line | p95 ≤ 12 s | 7.2 s | MET (control) |

**F-4 itself.** The item's done-when is "measured on the 50-node testnet". The targets are now
stated, derived and measured on a **50-node loopback harness**, which is not a wide-area testnet
(§8). More importantly, the targets are missed by the shipped relay, so F-4 stays open on the
result, not only on the topology. **N-5 stays open too**: its done-when cites "the target
latency", the target now exists, and a block with a transaction is 75–720× the 469 ms figure the
item reported.

---

## 7. What the design would need to hit the targets

Every item below is a change to code or architecture. The projections are labelled as
projections: they combine **measured** component costs, and a projection is not a measurement.

### 7.1 T-1: take validation out of the relay's critical path, then make it cheaper

**Required change — asynchronous, pipelined relay.** The shipped synchronous DFS gives
`time = edges × (exchange + validation)`. A real gossip loop gives
`time ≈ diameter × exchange + validation-at-the-last-node + queuing` because a node forwards the
block to its peers *before* it finishes verifying it (or forwards the inventory/header
immediately and serves the body concurrently). Concretely:

* an inbound relay queue and an outbound per-peer queue, so a server thread never blocks on a
  downstream flood and the mining loop never blocks on `broadcast_block`;
* `Chain.append` runs in a verification worker; the `ok` reply means "queued", not "the flood
  finished"; the chain lock is held for the state transition only (it already is, but the
  relay currently holds the *thread* for the whole flood);
* the optimistic-forward path must stay fail-closed: the block hash and header link are checked
  cheaply before forwarding, `Chain.append` still refuses an invalid block, and the existing
  per-peer size caps bound the wasted bandwidth. (This is the N-5 "no asynchronous gossip loop"
  limitation, and N-8's verification queue with backpressure.)

**Projection from measured components.** With a balanced 50-node tree (depth ≈ 6): empty
propagation measured 243 ms over 49 edges ⇒ ~5 ms per exchange; the same edges traversed
pipelined are ~depth × 5 ms ≈ 30 ms, and each hop forwards 123 KB in 1.1 ms (seal+open measured)
for a one-spend block. The last node still validates in **0.69 s**. Projected one-spend T-1
≈ **0.75 s** on loopback, inside the 6 s target (WAN transfer and RTT add to this; §7.4).
For a full 8-spend block the projection is layered:

| change landed | last-node validation | projected T-1 (full block) |
|---|---|---|
| async relay only (glue unchanged) | 8 × 0.685 s = 5.5 s | **~5.6 s** — inside 6 s on loopback, no margin |
| async relay + glue reduction (§ below) | 8 × 0.25–0.35 s = 2.0–2.8 s | **~2.1–2.9 s** |
| + batch/parallel verification (F-3) | ~0.7–1.0 s | **~0.8–1.1 s** |

So an async relay is necessary for T-1 but not sufficient with margin: the per-hop glue must
come down as well, and F-3's batch/parallel verification is what turns a thin pass into a robust
one.

**Measured, not projected: F-3's row.** `docs/BATCH-VERIFICATION.md` measures the batch/parallel
verification change on its own, on this machine's tagged proofs. There is **no algebraic batching
available** in SMILE as implemented — the descent is 84.9% of a verification and the only step a
random-linear-combination batch check could amortise is 0.13% — so F-3 is *setup batching plus
parallel proofs*: one Rust process per block, the keys and matrix encoded once, the proofs verified
across cores. On an eight-spend block the **verification stage falls from 1,912.8 ms to 316.8 ms
(6.04×)** — 1.76× from batching at one thread and 3.44× more from parallelising — and a measured
`Chain.append` for that block is projected from **3,611.4 ms to 1,763.2 ms (2.05×)** with every
other glue cost unchanged. The remaining 1.41 s of that append is the decode/value-binding/membership
glue this section's other bullets address; the 0.8–1.1 s row above is not reached by F-3 alone.
Verification throughput scales 8.02 → 58.08 proofs/s over 1–12 threads on 6 cores/12 threads. The
same document
also reproduces this section's mempool verdict with the counterfactual: the peer path's 0.263 tx/s
(on the same `node.py` revision §4.0 measured) is the token bucket, and the same code admits
2.355 tx/s with the bucket lifted. `node.py` has since moved — a later change adds a verification
queue and raises the peer burst — so that number is the revision measured, not the current tree.

**Required change — reduce the per-hop cost, because the projection is thin.**
* Compute ring-member key hashes once when a key enters the pool and keep the index on the pool,
  instead of re-deriving 1,024 hashes twice per append (≈ 0.06–0.10 s per ring in this
  measurement).
* Move the value-binding ring adjustment into the Rust verifier: it already receives the
  statement; computing the 1,024 adjusted keys in Python costs 0.16 s per input, zero security
  benefit.
* Batch the proof verifications of one block into one Rust invocation: one process start and one
  request instead of one per proof (the measured verification *stage* is 0.239 s per proof,
  including process start and Python-side request construction; batching removes the per-proof
  overhead and the Rust side can parallelise). With these, per-transaction append is projected
  at ~0.25–0.35 s (dominated by the Rust verify) and a full block at ~0.8–2 s.
* Binary wire (D7's −52 %) does not help on loopback (transfer is 1.1 ms vs 690 ms
  validation) but does matter at WAN bandwidth (§8).

**What does NOT need to change:** the proof, the parameters, the ring size, the block/gas
limits. The measured components show the cost is in glue and serialisation, not in the lattice
arithmetic or the wire.

### 7.2 T-2: replace the per-message token buckets with capacity-scaled budgets

* **Peer verification budget:** burst ≥ one block's worth (8) and refill ≥ one block per 10 s
  (0.8 tx/s, so a block-equivalent burst clears inside the 12 s T-2 budget), not 2 per 10 s. The
  CPU cost is affordable by the measurement: 8 × 0.685 s = 5.5 s = 4.6 % of an interval. If the
  DoS concern is CPU, make the budget a CPU-time/byte budget (it already bounds work before
  verification) rather than a per-message count unrelated to the block capacity.
* **Mempool sync:** serve `getdata` bodies under `GETDATA_MAX_BYTES` (already enforced) and a
  byte budget, not 4 replies per 10 s; a joining node needs one request of up to
  `MEMPOOL_SYNC_MAX` = 256 ids and the corresponding bodies.
* **Backend:** the Python reference verifier cannot meet T-2 (0.084 tx/s); a node must not run
  on it, and `/api/status` should report a throughput class so an operator cannot accidentally
  operate one.

These two changes together are projected to bring the peer path to the owner path's measured
1.03 tx/s (same verifier, same lock), i.e. ≥ 0.667 tx/s with the measured CPU cost — no protocol
change.

### 7.3 T-3: same async relay, plus do not hold the caller for the flood

The transaction relay is the same synchronous DFS shape as blocks (measured 1.11 s/hop at 50
nodes: 0.9–1.0 s of it is the receiving node's real verification under the lock, plus exchange).
Asynchronous relaying plus the per-hop glue reduction above gives projection
≈ depth × 5 ms + last-node verification 0.25–0.35 s ≈ 0.4 s across a 50-node tree, and even a
fully serialised 49 × 0.25 s = 12.2 s sits at the target boundary — so the two changes together
are required, not either one. Separately, `relay_tx` must not be awaited by the HTTP/send path:
the operator's call should return once the transaction is locally admitted, with relaying in the
background. That is also a correctness/availability property (a slow peer must not hold the
wallet request open).

### 7.4 Ordering, and what should be measured next

1. ~~Async relay queue + non-blocking `broadcast_block`/`relay_tx` (N-5 follow-up, N-8).~~
   **Delivered by N-8**, together with capacity-scaled budgets (item 3 below): see
   `docs/N-8-DOS-HARDENING.md` for the design, the safety invariant and the before/after
   measurement. The short version, because it changes how this document's projections must be
   read: the relay is now an asynchronous bounded queue, the announcing node no longer blocks
   (35.8 s → 2 ms for a one-spend block; 120.1 s → 20 ms for a full one), and the peer-path
   mempool budget no longer caps T-2 (0.256 → 1.975 tx/s; mempool sync 0.276 → 1.868 tx/s — both
   now MET). **It does not remove validation from a line's critical path**, and by the safety
   rule N-8 adopts (a node never relays a block it would itself reject) it cannot: each hop on a
   line must verify before forwarding, so a 50-node line remains `49 x per-hop validation`
   whatever the relay scheduling. The §7.1 projection of ~0.75 s assumed optimistic forwarding
   (relay before verify); N-8 rejects that, and the measured one-spend line after this work is
   26.3–26.8 s, of which the relay's own overhead is under 1 s (the rest is the per-hop append
   cost this document decomposes in §4.1, now cheaper for reasons outside N-8 — see
   `N-8-DOS-HARDENING.md` §6.0).
2. Batch/parallel proof verification and the ring-index/value-binding glue removal (F-3 and
   the concrete costs above).
3. ~~Capacity-scaled peer budgets and a bulk mempool-sync path.~~ Delivered by N-8 (the peer
   path and mempool sync now meet T-2; see `docs/N-8-DOS-HARDENING.md`).
4. **Re-measure on a real 50-host testnet** — the projection in §7.1 is a projection; WAN
   latency and bandwidth are the things this harness cannot measure. At a 10 Mbit/s uplink a
   1 MB block is ~0.8 s per edge to transfer, which changes the balance: binary wire and
   compact blocks (N-5's sketch, measured as saving only 0.6 ms/hop on loopback) become worth
   implementing, and the target should be re-derived with the measured RTT in hand.

---

## 8. What this measurement cannot claim, stated plainly

* **It is not a 50-node testnet.** It is 50 node objects in one Python process with real
  loopback sockets. The sockets are real; the machines are not. There is no inter-host latency,
  no packet loss, no NAT, no clock skew, no heterogeneous hardware, no process scheduling
  separation, and every node shares one GIL and one filesystem.
* **The absolute times are this laptop's.** An Intel/AMD server core differs by tens of percent
  and a phone by 2–3× (`docs/PROOF-BUDGET.md` §1.2). The *ratios* and the *structure* (linear
  in edges, linear in proofs, serial relay, verification share) are the transferable results.
* **No WAN numbers exist for this chain.** Bandwidth per edge and RTT are unmeasured. The
  loopback measurement deliberately separates them out: transfer is 1.1 ms while validation is
  690 ms, so on a LAN the verdict would be unchanged; on a WAN with 100 ms RTT and 10 Mbit/s
  links, the transfer and RTT terms grow by orders of magnitude and the async design's margin
  narrows.
* **The machine was not idle.** CPU load per run is recorded in each result file (1.6 %–57 %);
  a loaded run inflates measured times. All MISS verdicts are against a loaded machine, and the
  quiet components run is the low-water mark; T-1's misses are 6×–56×, far outside load noise.
* **The code moved during the work.** `node.py` changed hash between runs (§4.0). The result
  files pin the hash each number was measured at; a future change to the relay invalidates these
  numbers and the reproduction command is the way to re-derive them.
* **The Python verifier number moves with the verifier's own optimisations** (the repository's
  records quote 20–38 s per input; this run measured 11.9 s). Quote the run, not the number
  from another document.
* **One full-block trial.** The 337 s and 49.7 s full-block points are one trial each; the
  per-hop distribution has n = 49 receivers, which is what makes the mechanism clear, but a
  second end-to-end run would strengthen it and is cheap.
* **End-to-end trial counts are small and the targets are p95.** T-1 has two 50-node one-spend
  trials and one full-block trial; T-3 has one trial per size. Those are point comparisons
  against a p95 target, not p95 estimates. What carries the mechanism is the per-hop
  distribution over every receiver (n = 49 per trial), the exact per-node arrival times, and
  the fact that the misses are 4.6×–56× the target rather than a percentile apart.
* **`Chain.mine` for a full block is itself slow** (observed while preparing blocks: the real
  `Chain.mine` recomputes the transaction Merkle root on every nonce attempt, so mining a 1 MB
  block through it costs minutes; the propagation blocks used a fast nonce search that is
  byte-identical for a given nonce, and the receiver path under measurement is the real
  `Chain.append`). Block production cost is S-1's item, not F-4's, but it is recorded here
  because it was observed.

---

## 9. Reproducing

```bash
# per-hop decomposition, transport floor, Python/Rust contrast  (~30 s)
python experiments/f4_latency.py components

# admission: owner path, peer-relayed path, mempool sync, Python backend  (~2 min)
python experiments/f4_latency.py mempool

# 50-node line: empty, one-spend and full 8-spend blocks + tx relay  (~10.5 min measured)
python experiments/f4_latency.py propagation --topology line --nodes 50 \
    --empty-trials 6 --one-tx-trials 2 --full-trials 1 --tx-relay-trials 1

# 10-node line (scaling anchor)                                       (~2 min)
python experiments/f4_latency.py propagation --topology line --nodes 10 \
    --empty-trials 3 --one-tx-trials 1 --full-trials 1 --tx-relay-trials 1

# topologies, empty blocks + one real transaction on the star  (~50 s / ~10 s)
python experiments/f4_latency.py propagation --topology star --nodes 50 \
    --empty-trials 2 --one-tx-trials 1
python experiments/f4_latency.py propagation --topology tree --nodes 50 --empty-trials 6
```

Results land in `experiments/f4-results/`, one file per command, each carrying the machine
report, the module `SHA-256`s, the CPU load at the start of the run, every trial's per-node
arrival times and per-hop append times, the exact append counts, and the broadcast return value:

| result file | what it backs |
|---|---|
| `components.json` | per-hop decomposition, transport floor, block sizes, Python verifier, derived capacities (the current script also records the verifier-stage split, which the committed quiet run predates) |
| `mempool.json` | owner-path admission rate, peer-relayed rate, mempool sync, Python backend |
| `propagation_line_10.json` | 9-edge line with empty, 1-spend, 8-spend blocks and one transaction relay |
| `propagation_line_50.json` | 49-edge line with the same set — the T-1 and T-3 target measurements |
| `propagation_star_50.json` | 49-edge star, empty blocks and one 1-spend block — topology against validation |
| `propagation_tree_50.json` | 49-edge balanced tree, empty blocks |

The `--one-tx-trials` and `--full-trials` flags build real Rust proofs, so they are the slow
ones; the empty-block runs are seconds. `tests/test_f4_latency_targets.py` fails if a committed
result file stops supporting a verdict in this document, so a re-measurement that changes a
verdict is forced to update the document in the same change.

Reproduction runtime on this machine: components 30 s, mempool 116 s, line-50 628 s, line-10
~2 min, star (with one real proof) ~50 s, tree ~7 s. All timings are as measured on a shared
desktop; on an idle machine they can be 20–40 % lower (see §4.0).
