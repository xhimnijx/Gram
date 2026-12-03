# N-8 — DoS hardening: a verification queue, backpressure, CPU accounting, non-blocking relay

**Status: implemented, with a measurement that says where it helps and where it cannot.** The
item's done-when — *"a flood test degrades gracefully instead of stalling the node"* — is
demonstrated by `tests/test_testnet_dos_hardening.py` and quantified by
`experiments/n8_flood.py`. The F-4 targets are re-measured here; the peer-path mempool target
is now **met**, the miner's blocking send is **fixed**, and block/transaction propagation on a
**line** topology is improved but still misses its target — for a reason this document states
plainly rather than hides (§6.2).

This document is the N-8 deliverable. `radix_testnet/p2p.py` and `radix_testnet/node.py` carry
the implementation; the protocol is unchanged (no version bump — see §5).

---

## 0. The answer, up front

| question | answer |
|---|---|
| Where does a peer block/tx go? | A bounded **verification queue**. One worker applies it, in arrival order, under `node.lock`. |
| When is it relayed? | **After** that worker accepted it. Never before. The relay is a bounded queue submission, so the accepting thread never waits for the flood (§1). |
| What is the ordering decision? | **Verify-then-relay**, with the verification and the relay each moved off the network thread. `relay-then-verify-with-rollback` was considered and rejected: it would break the non-negotiable property (§1.2). |
| Why not the 0.75 s projection F-4 derived? | That projection needs a node to forward a block **before** it verifies it (§7.1 of `LATENCY.md` says so). N-8's safety rule forbids exactly that. On a line topology the dominant term is therefore still per-hop validation, and an async relay cannot remove it (§6.2). |
| What did it buy? | The miner/wallet no longer blocks on the flood (`broadcast_block` 35.8 s → **2 ms** for a one-spend block; 120.1 s `unreachable: timed out` → **20 ms** for a full block); the peer-relayed mempool path goes from 0.256 tx/s to **1.975 tx/s** and mempool sync from 0.276 to **1.868 tx/s** — both **T-2 met**, where both previously missed by 2.6×; a flooded node starts 14 of 76 crafted verifications, keeps answering the operator, and recovers on the first attempt (§6.6). |
| What did it not buy? | The 50-node line's one-spend block is still 26.3–26.8 s against a 6 s target, and 4 of the ~8 s improvement measured there is **not** N-8's (see §6.2/§6.0); the full block is 200 s. Verify-then-relay cannot remove the 49 verifications a line topology imposes, and the after run also included an independent wire-format change by another change in flight. |
| What got worse? | Relay is best-effort with counted drops; `broadcast_block`/`relay_tx` report `queued` unless asked to wait; a back-to-back empty block can pay a 1–4 s retry backoff while a drained budget refills; and the peer verification/data budget constants changed (2 units / 10 s → 8 units / 10 s; 4 replies / 10 s → bytes), which changes every "shipped budget" number quoted elsewhere. All in §7. |

---

## 1. The verification queue, and the safety property

### 1.1 What it is

`p2p.WorkQueue` is a bounded FIFO with lazy daemon workers (`radix_testnet/p2p.py`). The node
creates three instances (`radix_testnet/node.py`):

| queue | workers | bound | overflow policy | purpose |
|---|---|---|---|---|
| `verify_queue` | **1** (the node's single writer for peer-supplied state) | 64 items, 16 MiB, ≤4 in flight per peer | **refuse the arriving item** (`QueueFull`, cheap) | apply peer blocks / admit peer transactions |
| `block_relay_queue` | 3 | 32 jobs | **drop the arriving job** (counted, logged, best-effort) | announce accepted blocks |
| `tx_relay_queue` | 4 | 128 jobs | **drop the arriving job** (counted, logged, best-effort) | announce admitted transactions |

A peer request (a block body or a transaction body) does four things in order, and the expensive
one is last:

1. **Cheap checks on the requesting thread.** Shape, declared limits, hash agreement, dedup, and
   the *work-budget* charge. None of these touches the chain.
2. **Queue submission.** A `p2p.Job` is created and submitted; two concurrent offers of the same
   item share one job (`_pending_blocks` / `_pending_txs` under `_pending_lock`), and if the
   queue cannot take it the sender gets an immediate `error` saying "retry shortly".
3. **One verification worker** runs `_verify_block_work` / `_verify_tx_work`: takes `node.lock`,
   calls `Chain.append(..., verify_transactions=True)` or the same `_admit_transaction_locked`
   the operator path uses, persists, and only then enqueues the relay.
4. The requesting thread **waits for the job's outcome** and replies — `ok` when applied, the
   named error when refused, exactly as the synchronous protocol always has.

Why one worker and a wait for the outcome, rather than an immediate `queued` acknowledgement:

* **Ordering.** Block application is a sequence (height, parent link, state root). Two worker
  threads applying two blocks would need a second ordering mechanism; one worker in FIFO order
  is the whole mechanism. A block that arrives while an earlier one is being applied waits in
  the queue instead of racing for the lock.
* **Acknowledgement fidelity.** ``ok`` has always meant "applied". The byzantine-peer tests in
  `tests/test_chaos.py` assert the *reason* a block is refused, and that reason comes from
  `Chain.append`. An async ack would turn every refusal into "we'll get back to you", which is
  not a reply the protocol has.
* **The non-blocking part of N-8 is the RELAY**, and that is where F-4 measured the blocking
  (the downstream flood). It is fixed: no thread that receives a peer's item ever runs another
  node's flood.

### 1.2 The ordering decision, and why relay-before-verify is rejected

Three orderings were on the table:

1. **verify-then-relay** — the shipped choice. A block is announced only after the node has
   itself appended it.
2. **relay-then-verify-with-rollback** — forward immediately, verify in parallel, retract/refuse
   later. This is what makes F-4's 0.75 s figure reachable on a line: propagation becomes
   `diameter x transfer + last-node validation` instead of `edges x validation`.
3. **a pipelined middle** — forward cheap-but-insufficient facts (hash, header) early and serve
   bodies only after full verification. On a line this is identical to (2): the body must cross
   an edge before the next node can verify, so the next node's body is gated on the previous
   node's verification unless the previous node forwards it unverified.

**Decision: (1), verify-then-relay. (2) violates the non-negotiable property, and (3) is (2) in
a different costume.** The property is:

> **A node never relays a block (or transaction) it would itself reject.**

It is enforced structurally, not by a check that could be forgotten:

* `Node._run_verification` is the only caller of `_verify_block_work` / `_verify_tx_work`.
* `_verify_block_work` calls `broadcast_block(block)` **after** `Chain.append` returned without
  raising, in the same function, with the refusal paths returning before that line. A contract
  test asserts the source order (`tests/test_testnet_dos_hardening.py::test_a_rejected_peer_block_is_never_relayed`
  also tests it behaviourally: a competing PoW-valid block is pushed over a real socket, is
  refused by the byzantine rule, and a real downstream listener receives **no** announcement;
  then the valid block is pushed and **is** announced).
* `_verify_tx_work` calls `relay_tx(payload)` only after `_admit_transaction_locked` returned
  without raising. Same behavioural test for a transaction.
* Nothing on the socket thread calls `broadcast_block`/`relay_tx` for an item received from a
  peer. The source-inspection test in `tests/test_testnet_concurrency.py` asserts the block and
  tx branches of `handle_p2p` contain no `chain.append` and no `self.lock`, and that the worker
  paths do.

The consequence is stated in §6.2: **the safety property costs propagation time on a line, and
there is no scheduling trick that gets it back.** A block's body must cross edge *i* before node
*i+1* can verify it; if node *i* may not forward before verifying, then each hop contains one
verification. 49 edges = 49 verifications, whatever the relay does.

### 1.3 What is deliberately NOT in the queue

* **The operator's own work.** `submit_raw`, `send`, `mine` do not go through the verification
  queue: the queue exists to bound *remote* work. They do contend for `node.lock`, so under a
  flood they can wait for at most the one verification in flight — a bound, not a stall (§6.4).
* **`sync_from`'s chain adoption.** It is one operator/machine-initiated request with its own
  bounded shape (`getchain`/`hello`); N-10 owns the sync redesign.
* **Orphan blocks.** A block whose parent is missing is still refused, not buffered (N-5's
  stated gap). The queue does not change that; it does retry a relay hop the *receiver* refused
  transiently (§2.5), which removes the common way a receiver would otherwise fall permanently
  behind.

---

## 2. Backpressure: bounded work, and what is dropped when the bound is hit

Every bound below is checked **before** the work it protects, and every refusal is cheap for
the node (a dict lookup, a token-bucket take, a small error frame).

### 2.1 The verification queue

* Count: **64 items** (one per inbound connection at `MAX_PEER_CONNECTIONS = 64`, so a
  conforming peer is never refused for lack of a slot while a flood cannot grow the queue).
* Bytes: **16 MiB** counted over queued *and in-flight* items (a 1 MB block is the largest
  legal item; the byte bound is what stops a peer choosing a size).
* Per peer: **4 items in flight**. This is the fairness bound: a flood from one identity stops
  at four queued items instead of filling all 64, so another peer always has a slot.
* Overflow policy: **refuse the arriving item**, reply `error` with "retry shortly", count it,
  and do **not** mark the id as seen — the sender's retry is accepted later. Nothing that was
  accepted is ever silently dropped, because nothing is acknowledged before it is applied.

### 2.2 Verification work budgets (`PEER_VERIFY_*`)

The unit is a **transaction-equivalent proof**: a transaction costs 1 unit, a block costs one
unit per transaction (F-4 measured append cost as linear in proofs; an empty block costs 1).
Two buckets, both charged before the item is queued:

* Node-wide: burst **8 units** (one maximum-size block), refill 8 per **10 s** (0.8 units/s).
* Per peer: burst **8 units**, refill 8 per **20 s** (0.4 units/s) — half the node-wide rate, so
  one peer cannot consume the node's sustained verification capacity, while a single peer can
  still deliver a whole block in one burst.

`sync_mempool` charges the node-wide bucket only: those bodies were requested by this node under
`GETDATA_MAX_BYTES`, and charging them against a one-peer share would cap a legitimate
single-peer resync at 0.4 tx/s (F-4 T-2).

### 2.3 Inventory byte budget (`PEER_DATA_*`)

Node-wide burst **8 MiB** (one full 64-transaction mempool at the measured ~123 KB/transaction),
refill **2 MiB/s**; per peer burst **4 MiB**, refill **1 MiB/s**. A request larger than the
remaining budget is refused with a retryable error rather than served piecemeal, so a big
request cannot jump the queue. The old bound was 4 *replies* per 10 s, which is what throttled
T-2's mempool sync to 0.276 tx/s.

### 2.4 Inbound message count (`PEER_MESSAGE_*`)

Per peer burst **128 messages** per 10 s; node-wide burst **512** per 10 s. Checked by the
transport (`p2p.Server` calls `Node.allow_peer_message`) **before** the message reaches
`handle_p2p`, so even a flood of cheap messages is bounded before parsing. A protocol-limit
violation still refuses by name; a message-rate violation closes the connection — a peer the
node has stopped listening to cannot be helped by keeping the socket open.

### 2.5 Relay queues: lossy on purpose

Relay is best effort. A full queue **drops the arriving job** and counts it
(`queue.stats()["refused"]`), and `broadcast_block`/`relay_tx` report `"dropped: ..."` for that
peer if asked to wait. This is the opposite policy to the verification queue, and deliberately
so: blocking the thread that just accepted a block is exactly the F-4 defect. Blocks and
transactions have separate queues and workers so a transaction flood cannot delay the next
block.

**One exception, measured and fixed:** a block announcement refused by the *receiver's*
transient backpressure ("retry shortly" from its queue or budget) is retried with bounded
backoff (1 s, 3 s, 8 s; `BLOCK_RELAY_RETRY_DELAYS`). Not retrying would be worse than a lost
announcement: later blocks link to it, so the receiver would sit permanently behind and refuse
every successor as "does not follow our tip" until a sync. The F-4 harness found this: a full
8-spend block drains the tail node's per-peer budget, the next empty block arrives 0.3 s later,
and without the retry the far end of the line stopped at that height. Transaction announcements
are **not** retried: a lost mempool announcement costs a mempool sync, and retrying every tx
under load would amplify a flood.

### 2.6 Abuse escalation: a flood is disconnected, a burst is refused

A single refusal is backpressure: the peer gets an `error` frame and may retry. A **run of 16
consecutive refusals** from one authenticated peer (`PEER_REFUSAL_LIMIT`) is a flood: the node
raises `p2p.PeerAbuse`, the transport sends one last encrypted refusal ("refusing the
connection: N consecutive messages ... This is a flood, not a burst") and closes the session.
The streak resets on any admitted item, so an honest peer that was briefly throttled is never
disconnected. The accounting table itself is bounded (`PEER_BUDGETS_MAX = 256`, oldest-first
eviction), so the defence cannot be turned into a memory leak.

### 2.7 What is still unbounded, and where it belongs

`getchain` still serialises the whole chain behind no budget but the message-rate limit
(N-11 owns the 64 MiB single-message path and the whole-chain-in-memory serialisation), and
there is no per-identity *connection* cap — `MAX_PEER_CONNECTIONS` is listener-wide (N-7 owns
connection limits and peer scoring). Both are recorded in §7 rather than claimed here.
**Closed by N-7** (`docs/N-7-PEER-SCORING.md`): inbound connections are now also capped per
node key (4) and per network prefix (8), the aggregate in-flight inbound bytes are capped
node-wide (64 MiB) and per identity (16 MiB), and a misbehaving identity accumulates a decaying
score and is banned (1 hour, persisted) at the threshold — its next handshake is refused.

---

## 3. CPU accounting

The queue measures the **wall-clock time of each handler** (`perf_counter` around it) and keeps
per-peer counters: `processed`, `failed`, `cpu_ms`, bounded to the 128 busiest peers. The
verification queue's stats include `cpu_ms_total`, `cpu_ms_mean`, `peak_depth`, `peak_bytes`,
`refused`, and `top_peers_by_cpu`; `Node.status()["p2p"]["queues"]` exposes all three queues live.

Why wall clock is the right proxy here, and what it is not:

* The measured cost is dominated by work that **cannot** be parallelised in this process anyway
  (the handler is a single worker) and by a subprocess (`verify_request`) whose wall time is what
  the node actually pays. Per-item wall time is therefore the figure an operator needs.
* It is **not** OS CPU time: waiting for the subprocess is included, and another process's CPU
  starves the node without appearing in it. The F-4 decomposition in `docs/LATENCY.md` §4.1 is
  where CPU is separated from I/O; this accounting is for live operation, alerting and the
  per-peer table, not for benchmarking.
* The budgets are in **units**, not milliseconds, because a unit (one transaction-equivalent
  proof) is the thing F-4 measured as linear in cost and the thing the chain's own block capacity
  is expressed in (8 units per block). This is also the "capacity-scaled budget" F-4 §7.2 asked
  for; the alternative — a CPU-time budget — would need a calibration constant that changes with
  the machine and the backend.

---

## 4. Non-blocking send

F-4 measured `relay_tx` holding the user-facing `send` path open for 54.6 s across a 50-node
line, and `broadcast_block` holding `mine()` for 120 s on a full block. Both are gone:

| call | before | after |
|---|---|---|
| `Node.mine()` | `broadcast_block` walked every peer and waited for each peer's whole downstream flood | enqueues bounded relay jobs; returns after the block is in the chain and the jobs are queued |
| `Node.send` / `send_from` (HTTP `/api/send`, RPC, CLI) | `relay_tx` walked every peer synchronously | enqueues; returns once the transaction is locally admitted |
| `Node.broadcast_block(block)` | blocking; return value = per-peer flood result | **non-blocking**; returns `{peer: "queued"}` (or `"dropped: ..."`) |
| `Node.relay_tx(payload)` | blocking | **non-blocking**, same shape |
| `broadcast_block(block, wait=True)` / `relay_tx(payload, wait=True)` | — | the explicit blocking form for tests and tooling: waits for THIS call's jobs, bounded by `RELAY_WAIT_TIMEOUT = 120 s`, and reports the real per-peer outcome |

Measured in the F-4 harness with a peer that accepts and never answers its handshake:
`mine()`'s relay step returns in milliseconds, `broadcast_block`/`relay_tx` under 1 ms; the
worker dies with the peer's timeout, so nothing accumulates. `tests/test_testnet_dos_hardening.py`
pins both (`test_mining_does_not_block_on_a_stalled_peer`,
`test_broadcasting_does_not_block_on_a_stalled_peer`).

**The acknowledgement is not non-blocking.** A peer still receives `ok` only after its item was
applied (or its named refusal), because that is what the protocol's `ok` means. The waiting is
on a bounded queue with a bounded outcome (`VERIFY_WAIT_TIMEOUT = 300 s`, sized for a maximum
block on the pure-Python reference backend); if the bound is ever hit the reply says "still
queued, retry" and the work is not cancelled.

---

## 5. Protocol: N-8 adds no wire change

N-8 changes no framing, no handshake and no message type. The relay was already inventory-based
(`inv`/`getdata`/`block`/`tx`); N-8 changes *when and where* those messages are sent from inside
the node, not what is on the wire. A peer talking to an upgraded node sees the same frames and the
same replies; a v4-era node that predates N-5 still works (the pre-N-5 fallback path is preserved
and tested).

**On `PROTOCOL_VERSION`:** this tree is at **5** at the time of writing, but that number comes
from a separate change in flight (the headers-first sync work), not from N-8. N-8 adds no bytes
that a version number would have to describe, so it neither requires nor forbids a bump — had it
landed alone, the version would be unchanged. The N-8 rule from the task ("bump and refuse the old
one by name if framing or the handshake changes") is satisfied vacuously: nothing N-8 introduced
is on the wire.

Two behaviour changes are visible to a client and are stated rather than discovered:

* **Duplicate acknowledgement stays idempotent.** A block/tx already held is answered
  `ok`/`known` exactly as before; concurrent duplicates now share one queued job, so the count
  of verifications and relays for one item is still exactly one
  (`test_concurrent_duplicate_*` in `tests/test_testnet_gossip.py`).
* **Relay is no longer synchronous with the sender's call.** `broadcast_block`/`relay_tx` return
  `queued` (the shipped API) and delivery happens on the bounded relay queues. Tooling that used
  the return value as a delivery report must pass `wait=True`; the test suite does exactly that
  where it asserts an end state.

The transport contract is unchanged and is worth restating because N-8 introduces concurrency
around it: **AES-256-GCM with the sequence number as nonce and strict in-order receipt.** Each
`Session` is used by exactly one thread for its lifetime — the inbound server thread owns the
inbound session, and every outbound relay job opens its own connection/session. There is no
concurrent use of one session, no reordering within a session, and no rekeying change; the
sequence counter is untouched. A relay worker may hold several independent sessions (one per job)
exactly as several client processes would.

---

## 6. Measurements: before/after against the F-4 targets

### 6.0 What was measured, on what, and what changed underneath it

The "before" numbers are the committed evidence in `experiments/f4-results/` that `docs/LATENCY.md`
§4 reports (`chain.py` SHA-256 `9bb232…`, `node.py` `ab5546…`). The after numbers were produced by
the same `experiments/f4_latency.py` commands, written to `experiments/f4-results/n8/` and
`experiments/f4-results/n8-txrelay/`, each result file carrying the machine report and the module
hashes it measured.

**Read this before comparing the propagation numbers.** Two independent changes landed in the
tree while N-8 was being measured, and neither is N-8's:

* `chain.py` changed from the hex/positional v3 wire to the base64url/`ring_key_reference` v5 wire
  (`chain.py` SHA-256 `3b7444…`, PLAN F-2's work, by another change in flight): a one-spend
  transaction body went from **122,988 B to 54,592 B** and the per-hop append cost fell with it.
* the machine was less loaded during the after run (34.4 % CPU at the start of the before
  propagation run; 22.1 % for the after run), and `node.py` was also being edited by an unrelated
  sync change (the after runs' `node.py` hashes differ from each other: `01e9653…` for the main
  propagation run, `4af3a66…` for the mempool run).

The line-propagation improvement below is therefore **not attributable to N-8**, and §6.2
decomposes it to show that. What N-8 owns unambiguously is the non-blocking send (§6.3), the
mempool budget (§6.4), and the flood behaviour (§6.5).

### 6.1 The targets (unchanged, from `docs/LATENCY.md`)

| target | definition |
|---|---|
| **T-1** | p95 ≤ **6 s** from the miner's broadcast to the last of 50 nodes having appended the block, for any block up to the wire capacity |
| **T-2** | ≥ **0.667 tx/s** sustained peer admission per node (8-transaction batch within 12 s), and a full `MEMPOOL_MAX = 64` resync within one 120 s interval |
| **T-3** | p95 ≤ **12 s** for a transaction accepted at one node to be in every other node's mempool |

### 6.2 T-1 block propagation, 50-node line (49 edges) — still missed, and why

| case | before | after | target | verdict |
|---|---|---|---|---|
| empty block | 468–746 ms (6 trials, max quoted) | **441 / 1418 / 4305 ms** (3 trials) | ≤ 6 s | **MET**, but the later trials paid the retry backoff (see below) |
| 1-spend block | **35.1 s / 35.8 s**; per-hop append p50 661–699 ms | **26.27 s / 26.80 s**; per-hop append p50 **535.4 ms**; broadcast call **1.9 / 2.6 ms** | ≤ 6 s | **MISSED** (4.4×) |
| 8-spend block | **337.1 s**; broadcast call **120.1 s, `unreachable: timed out`** | **200.4 s**; broadcast call **20.0 ms** | ≤ 6 s | **MISSED** (33×) |

The per-hop arithmetic says where the time went:

* 1-spend: 49 × 535.4 ms append = 26.23 s, against a measured 26.27 s. The relay's own overhead
  is now **≈ 0.8 ms per hop** (`broadcast_call = 2 ms` for the enqueue of the whole line). Before,
  the same arithmetic was 49 × 0.69 s ≈ 34 s against 35.1 s: ≈ 20–50 ms/hop of relay overhead.
  **N-8 removed the relay overhead; it did not touch the 535 ms that dominates.**
* 8-spend: 49 × 4117.8 ms = 201.8 s against a measured 200.4 s. Same conclusion.

So the after/before improvement (~8 s for one spend, ~137 s for a full block) is the *chain's*
per-hop append becoming cheaper (wire format, machine load); N-8's contribution to line
propagation is under a second. That is not a failure of the implementation — it is what §1.2
says must happen: **on a line, a verify-then-relay node adds one verification per edge no matter
how the relay is scheduled**, and 49 × 535 ms is 26 s however little relay overhead remains. To
hit 6 s on this topology the per-hop validation itself must fall below 122 ms (F-3's batch
verification and the glue removal are the items for that), or the topology must not be a line
(a realistic mesh has diameter ≪ 49; `docs/LATENCY.md` §4.2 already measured the empty-block tree
and star shapes at ~240 ms).

The later empty-block trials are worth their own sentence because they are **N-8's cost**:
trial 2 arrived at 1.42 s and trial 3 at 4.31 s, because the preceding full block drained the
tail node's per-peer verification budget and the next empty block was refused and retried at 1 s
/ 3 s / 8 s. On the real chain blocks are 120 s apart, so the budget is full and this cannot
happen; the F-4 harness relays blocks back-to-back, which is exactly the situation the backoff is
sized for. It is a real, bounded cost of budgeting, not a hidden one: empty-block T-1 still
passes (4.3 s < 6 s), with less margin than the unbudgeted relay had.

### 6.3 Non-blocking send — fixed, measured, and unambiguously N-8

| call | before | after |
|---|---|---|
| miner's `broadcast_block` for a one-spend block | 35,827 ms (waits for the whole line) | **1.9–2.6 ms** (enqueued) |
| miner's `broadcast_block` for a full block | **120,106 ms, then reports `unreachable: timed out` while the flood continues** | **20.0 ms** |
| `relay_tx` from the transaction-relay trial | **54,638 ms** blocking | **0.6 ms** |
| stalled peer (accepts, never answers) | up to `GOSSIP_TIMEOUT` per peer | `mine()` relay step and `broadcast_block`/`relay_tx` under 1 s; tested in `test_mining_does_not_block_on_a_stalled_peer` / `test_broadcasting_does_not_block_on_a_stalled_peer` |

### 6.4 T-2 mempool throughput — **MET** (was missed by 2.6×)

Machine: same record as `experiments/f4-results/n8/mempool.json` (CPU 19.4 % sampled, `chain.py`
`3b7444…`, `node.py` `4af3a66…`). The peer-path and sync numbers below are governed by N-8's
budget constants, so they are attributable to it; the owner path also benefited from the cheaper
chain.

| path | before | after | target | verdict |
|---|---|---|---|---|
| owner path (`Node.submit_raw`) | 1.03 tx/s (loaded run) | **1.737 tx/s** (p50 576 ms) | ≥ 0.667 | **MET** |
| peer-relayed path (`_accept_relayed_transaction`) | **0.256 tx/s**; 2 of 8 first batch; 31.2 s to 8 | **1.975 tx/s**; **8 of 8 first batch in 4.05 s**; 0 refusals | ≥ 0.667 | **MET** (2.96×) |
| mempool sync (`sync_mempool`, 8 tx) | first call fetched **2 of 8**; full 8 in 29.0 s = 0.276 tx/s | first call fetched **8 of 8 in 4.28 s** = **1.868 tx/s**; 0 refused rounds | ≥ 0.667 | **MET** (2.8×) |
| full 64-transaction resync (derived from the shipped budget) | ~310 s (old 0.2 tx/s policy) | **70.0 s** at 0.8 units/s after the 8-unit burst | ≤ 120 s | **MET** |
| Python reference backend | 0.084 tx/s | **0.095 tx/s** | ≥ 0.667 | **MISSED** (unchanged; not a running configuration, see §7) |

### 6.5 T-3 transaction propagation — improved 2×, still missed

| case | before | after | target | verdict |
|---|---|---|---|---|
| one tx across a 50-node line | 54,639 ms (49 receivers) | **26,377 ms** (main run), **25,193 / 30,172 ms** (supplementary run) — 49 receivers each | ≤ 12 s | **MISSED** (2.1–2.5×) |
| `relay_call_ms` (the sending call) | 54,638 ms | **0.6 ms** | — | non-blocking |
| one tx across a 10-node line (control) | 7,174 ms | not re-measured | ≤ 12 s | (was MET) |

Decomposition, same honesty as §6.2: after = 49 × (per-hop append + ~0.6 ms relay enqueue; the
per-hop append is ~0.5 s after the wire change and was ~0.9–1.0 s before), so roughly 7 s of the
~28 s improvement is N-8 removing the synchronous per-hop relay wait and the remaining ~21 s is the
cheaper chain. The target is still missed because the line still pays one verification per edge.

### 6.6 The done-when: a flood degrades gracefully (`experiments/n8_flood.py`)

Four peers each send 20 pre-built crafted spends (76 messages delivered) at a node whose verifier
is a 200 ms wall-time stub (the wall time of one Rust subprocess invocation):

| measurement | result |
|---|---|
| messages the flood delivered | 76 |
| **real verifications the node started** | **14** (5.4 messages per verification) — the node-wide budget capped the work |
| relay/verification queue peak depth | 3 items / 2 MiB (bounds: 64 items / 16 MiB) |
| queue refusals / failures | 0 / 0 (the refusals happened at the budget, before the queue) |
| peers disconnected for abuse | 4 (each hit `PEER_REFUSAL_LIMIT` refusals — the flood was stopped, not served forever) |
| operator `status()` latency during the flood | p50 **0.2 ms**, p95 **0.3 ms**, max 209.5 ms (one verification holding the chain lock) |
| operator `submit_raw` during the flood | **529 ms** (one chain-lock wait), succeeded |
| recovery after the flood | honest transaction admitted on the **first** attempt (485.7 ms), then the node mined the backlog (1.76 s) |
| supply identity | consistent |

The same properties are asserted, not just measured, in
`tests/test_testnet_dos_hardening.py::test_a_flood_of_crafted_work_degrades_gracefully`
(80 messages from 4 connections; the node keeps answering `hello`, the queue bounds hold, the
verification count is below the budget envelope, and an honest block is accepted afterwards).
The stubbed verifier is the measurement's limitation and is stated: the experiment measures the
control loop (queue, budget, lock, recovery), not the lattice arithmetic, which F-4 measured at
0.239 s per proof on the real backend.

---

## 7. What got worse, and what remains open

Stated plainly, because a hardening item that only lists wins is not a measurement:

* **Relay is lossy and reported as such.** A full relay queue drops the announcement (counted,
  logged) and `broadcast_block`/`relay_tx` return `queued`/`dropped`, not `delivered`. Tooling
  that read the old synchronous return value as delivery must pass `wait=True`. This is the price
  of not blocking the accepting thread.
* **An empty block can arrive 1–4 s later than before on a back-to-back harness schedule**,
  because a preceding full block drains the receiver's peer budget and the relay retries with
  backoff (§6.2). At the real 120 s block interval the budget is full; under an actual flood this
  is the correct behaviour (slow down and retry), but it is a change from the unbounded relay.
* **The budget constants changed**, and every number elsewhere that quotes the old ones is now
  stale: `PEER_VERIFY_BURST` 2 → **8 units / 10 s** (node-wide), plus a new per-peer 8 units / 20 s;
  `peer_data_budget` 4 replies / 10 s → **8 MiB burst, 2 MiB/s**. `docs/LATENCY.md`'s T-2 section
  and F-4's result files remain the "before" record and are marked as such where the old values
  appear; F-3's counterfactual harness (`experiments/f3_parallel.py`) patches
  `peer_verify_budget.take` and still works, but its "as shipped" baseline numbers describe the
  old policy until re-run.
* **The acknowledgement is still synchronous.** A peer's `ok` waits for its own item's
  verification (bounded by `VERIFY_WAIT_TIMEOUT = 300 s`); if that bound is hit the reply says
  "still queued, retry" and the work is not cancelled. This was a deliberate choice (§1.1), not an
  oversight: it preserves refusal reasons and ordering. An async ack would be a protocol change
  with its own version question.
* **A line still cannot meet T-1/T-3**; verified-relay propagation on 49 edges is inherently
  `49 × per-hop validation`. The only design that meets F-4's projection on a line is
  relay-before-verify, which N-8 rejects for the safety property (§1.2). The ways forward that
  preserve the property are cheaper validation (F-3, glue removal) and realistic topology
  (mesh/tree), not a smarter queue.
* **The pure-Python verifier remains below T-2** (0.095 tx/s): it is a reference/oracle backend,
  a node must not run on it, and that is unchanged from F-4.
* **Still unbounded, owned by other items:** `getchain` serialises the chain behind only the
  message-rate limit (N-11), there is no orphan pool so a permanently missed parent still needs
  a sync (N-5's stated gap; the relay retry removes the common transient cause), and relay is
  not re-announced on a timer for a peer that was down.
  (The per-identity connection cap is **closed by N-7**, `docs/N-7-PEER-SCORING.md`: total 64 /
  per-identity 4 / per-prefix 8 connections, a 64 MiB node-wide in-flight inbound byte budget,
  and a decaying peer score that bans at 100 points for one hour, persisted across restarts.)
* **Inbound block decode happens on the socket thread** before queueing (shape/hash checks), so a
  peer can spend the node's JSON-decode CPU with an oversized-but-legal block body up to the
  `MAX_MESSAGE` cap. The queue bounds what reaches *verification*; N-11 owns the single-message
  allocation bound.

---

## 8. Test map

`tests/test_testnet_dos_hardening.py` (17 tests):

* **queue mechanics:** full-queue refusal before work, byte bound independent of item count,
  per-peer in-flight cap, FIFO order, CPU/per-peer accounting, handler failure does not kill the
  worker;
* **budgets:** one peer cannot consume the verification capacity, the node-wide budget caps the
  total, a repeated exceeder is disconnected, message count closes a chatty connection;
* **safety:** a rejected peer block is never relayed (real downstream listener; a valid block IS
  relayed as the control), a rejected transaction is never relayed;
* **non-blocking:** `mine()` relay step and `broadcast_block`/`relay_tx` do not block on a peer
  that accepts and never answers; a full relay queue drops rather than blocks;
* **retry:** a block/transaction refused by transient backpressure is retried and lands;
* **the done-when:** the flood test above.

Updated for N-8 (not weakened): `tests/test_testnet_peer_dos.py` (budget is now units + a
per-peer share; exact-start counts still asserted), `tests/test_testnet_concurrency.py` and
`tests/test_testnet_integrity.py` (the lock/verification invariants now point at the verification
worker, and the socket thread is asserted to hold neither the lock nor the chain),
`tests/test_testnet_gossip.py` (waits for the now-asynchronous relay end state; exact per-node
append/relay counts unchanged), and the `wait=True` call sites in the p2p/transport/chaos tests.

---

## 9. Reproducing

```bash
# the queue/budget tests (fast, no real proofs)
python -m pytest tests/test_testnet_dos_hardening.py -q

# flood control-loop measurement (~60 s)
python experiments/n8_flood.py --seconds 10
python experiments/n8_flood.py --seconds 10 --json > experiments/n8-flood.json

# F-4 propagation: 50-node line, empty + 1-spend + full 8-spend + tx relay (~8 min)
python experiments/f4_latency.py propagation --topology line --nodes 50 \
    --empty-trials 3 --one-tx-trials 2 --full-trials 1 --tx-relay-trials 1 \
    --out experiments/f4-results/n8

# F-4 tx relay alone (no block preparation, ~6 min at 50 nodes)
python experiments/f4_latency.py propagation --topology line --nodes 50 \
    --empty-trials 1 --one-tx-trials 0 --full-trials 0 --tx-relay-trials 2 \
    --out experiments/f4-results/n8-txrelay

# F-4 mempool: owner path, peer path, sync, Python backend (~1 min)
python experiments/f4_latency.py mempool --out experiments/f4-results/n8
```

Each result file records the machine, the CPU load at the start, and the SHA-256 of every module
it measured; §6.0 records which of those changes are not N-8's.

