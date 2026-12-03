# Inventory gossip (PLAN N-5)

**Status: implemented, tested, not independently audited.** All of the relay below travels in
the v5 session frames described in `docs/TRANSPORT-ENCRYPTION.md` -- there is one framing and
one authentication path, and N-5 added message *types*, not bytes on the wire. The relay
mechanics below were introduced at protocol 4 and are unchanged at **protocol 5**; PLAN N-10
bumped the version number and every domain separator for the headers-first sync redesign (see
`docs/N-10-SYNC.md`). The code is `radix_testnet/p2p.py` (caps, wire
codec) and `radix_testnet/node.py` (relay decisions, dedup, budgets); the tests are
`tests/test_testnet_gossip.py` with the multi-hop transaction path covered in
`tests/test_testnet_relay.py`.

## The gap this closes

Before N-5 a block or transaction was pushed to every **configured** peer, in full. A node one
hop from the miner got it; a node two hops away never did unless it was also configured with
the miner. Nothing fetched what it was missing, a mempool could not be synchronised at all,
and a block or transaction that arrived twice from two peers was handled by "let `Chain.append`
refuse it", which is both noisy and work.

## What changed on the wire

Five message types were added at N-5. No frame byte, handshake step or domain separator
changed *then*; `Session.send`/`Session.receive` remain the only path a message may take.
(PLAN N-10 later bumped the protocol number to 5 and moved the domain separators for the
chain-sync redesign; the inventory relay itself is unchanged.)

| message | direction | payload | reply | purpose |
|---|---|---|---|---|
| `inv` | announcer → receiver | `blocks`: block hashes (hex), `txs`: transaction ids (hex) | `getdata` | "here is what I have" |
| `getdata` | receiver → announcer (as the reply to `inv`) | `blocks`, `txs` | -- | "send me these; the rest I have" |
| `getdata` | requester → peer (a pull) | `txs`; `blocks` may name **heights** for a bounded body pull (N-10), not hashes | `data` | fetch transaction bodies (mempool sync) or block bodies after headers |
| `data` | peer → requester | `txs`: wire payloads, `missing`: ids it does not have | -- | the pulled bodies |
| `getmempool` | requester → peer | -- | `mempool` | "what is pending at your node?" |
| `mempool` | peer → requester | `txs`: pending ids, `truncated`, `height` | -- | the pending inventory |
| `block` | announcer → receiver | `block` (wire dict), optional `hash` | `ok` (+`known: true`) / `error` | one block body |
| `tx` | announcer → receiver | `payload` (wire dict) | `ok` (+`known: true`) / `error` | one transaction body |

The relay flow is one **session**, i.e. one handshake, per peer exchange:

```
A (has a new block)                                   B
  ├── inv   [hash] ────────────────────────────────►
  │                                                  checks its dedup window
  ◄───────────────────────────── getdata [hash] ─────┤ (empty if B already has it)
  ├── block {wire, hash} ───────────────────────────►
  │                                                  Chain.append(verify_transactions=True)
  ◄───────────────────────────── ok / ok+known ──────┤
  │                                                  B then relays to its own peers (one hop
  │                                                  more), after releasing the chain lock
```

* **Blocks** are announced with `inv` and pushed by the announcer. PLAN N-10 later lifted the
  "blocks are push-only" rule for **sync** only: a `getdata` naming block *heights* is a
  bounded block-body pull (`Node.sync_from` uses it after fetching and verifying headers), and
  the whole-chain `getchain` catch-up path was replaced by headers-first sync. The relay itself
  is still announce-then-push: a `getdata` reply to an `inv` names what the receiver lacks, and
  the announcer pushes those bodies. See `docs/N-10-SYNC.md`.
* **Transactions** are announced by id; a peer that lacks one asks for the body, so a
  transaction accepted at one node reaches every node in the connected graph, each edge once.
* **Mempool sync** (`Node.sync_mempool(peer)`) is `getmempool` for the id list, then `getdata`
  for the bodies this node lacks, in request-sized chunks. A joining or restarted node does not
  wait for the next announcement.
* **Mixed network, and why the fallback is unreachable today.** At N-5, a pre-N-5 peer
  (protocol 4) answered `inv` with an `error` ("unknown message type 'inv'"), so the announcer
  fell back to the direct `block`/`tx` push. In a **protocol 5** network that peer cannot
  connect at all: the handshake refuses protocol 4 by number before any message is parsed
  (`docs/WIRE-PROTOCOL.md` §4). The fallback is retained as a defensive path, is logged
  (`p2p.inv_unsupported`) and is exercised against a simulated error reply in
  `tests/test_testnet_gossip.py`; it cannot be reached by a real v4 peer. **What is
  invalidated by N-5 itself:** nothing in the handshake, the framing, the AEAD rules or the
  on-disk formats. Tooling that pushed `block`/`tx` directly keeps working; a *duplicate* push
  of a block returns `ok` with `known: true` instead of an error (the safety property is
  unchanged -- see dedup, below).

## Bounds, and why they are before any work

A peer is authenticated as an identity, but `TrustPolicy` empty is **open enrollment**, so
every bound has to hold for an arbitrary (but authenticated) key. All limits are checked on
the incoming message before any lookup, serialisation or allocation whose size the peer chose.

### Protocol limits (`radix_testnet/p2p.py`)

| constant | value | bounds |
|---|---|---|
| `INV_MAX_BLOCKS` | 64 | block hashes in one `inv` |
| `INV_MAX_TXS` | 256 | transaction ids in one `inv` |
| `GETDATA_MAX_BLOCKS` | 64 | block heights one `getdata` body pull may name (N-5 was 16; N-10 lifted it to 64) |
| `GETDATA_MAX_TXS` | 128 | transaction ids in one `getdata`, and bodies in one `data` |
| `GETDATA_MAX_BYTES` | 4 MiB | body bytes served for one `getdata`; the rest is reported `missing` |
| `MEMPOOL_SYNC_MAX` | 256 | pending ids in one `mempool` reply |
| `GOSSIP_TIMEOUT` | 10 s | client wait on a cheap inventory reply |
| `GOSSIP_VERIFY_TIMEOUT` | 120 s | client wait on a pushed body's reply (which waits on validation) |

An over-limit message is **refused by name** (`PeerError`, so the peer gets an `error` frame),
never silently truncated: a node that has more to announce sends more messages. The entry caps
alone are not enough for bodies -- a single transaction is dominated by a ~22-28 KiB proof and
1,024 ring references -- which is why `getdata` also has a byte cap.

### Node limits (`radix_testnet/node.py`)

* **Dedup windows are bounded.** `seen_blocks` and `seen_txs` are `_BoundedSet`s of
  `SEEN_BLOCKS_MAX = 4096` and `SEEN_TXS_MAX = 4096` entries, evicting oldest-first, and both
  are seeded with this node's own last `SEEN_BLOCKS_SEED = 64` blocks (and their transactions)
  at startup and after a chain adoption. 4,096 strings of 64 hex characters is a few hundred
  KiB per window -- fixed, not a function of what peers send. The trade-off is stated where it
  is made: an item older than the window that a peer re-announces costs one bounded re-fetch,
  and the ledger then refuses it as already-applied/already-pending. It can never be applied
  twice.
* **Peer-triggered proof work is bounded, in work units, per peer and node-wide** (AUDIT-3
  H-2's bound, rebuilt by N-8): one verified transaction costs 1 unit and a block costs one unit
  per transaction. The node-wide budget is a burst of `PEER_VERIFY_BURST = 8` units (one
  maximum-size block) with a refill of 8 per 10 s; each peer additionally gets 8 units per 20 s,
  so a single peer can burst a whole block but cannot consume all of the node's verification
  capacity. The dedup id is recorded *before* verification, so repeating an invalid transaction
  costs one check, not one per retry; the refill rates are what replaced N-5's 2-per-10 s count
  that F-4 measured as the T-2 ceiling. `docs/N-8-DOS-HARDENING.md` is the full policy.
* **Serving inventory is bounded in BYTES**, node-wide and per peer (`peer_data_budget`,
  8 MiB burst at 2 MiB/s node-wide, half that per peer): without it a peer could ask one
  connection to re-serialise the mempool forever, and the old count-of-replies bound throttled a
  legitimate mempool resync (F-4 T-2).
* **Verification work runs on one bounded queue** (N-8): 64 items / 16 MiB / at most 4 in
  flight per peer, refusal before any proof work, and the only thread that applies peer state.
  See `docs/N-8-DOS-HARDENING.md`.
* **No relay state is kept pending a body.** The receiver of an `inv` answers with the list of
  what it lacks and keeps nothing; if the announcer never sends the body there is no wait, no
  timer and no allocation. A peer that announces forever costs one bounded reply per message and
  grows nothing.
* `MAX_PEER_CONNECTIONS` (64, shipped listener) already bounds concurrent sessions, so a peer
  cannot hold an unbounded number of idle "announce then hang" connections.

### Bad peers, as tests

`tests/test_testnet_gossip.py` covers: over-limit `inv`/`getdata` refused; malformed entries
refused by name; an announcement that never delivers a body (ten announcements on a held-open
session, then another peer is served and the dedup window is unchanged); a lying peer that
advertises 256 ids but serves none (one capped `getdata` batch per call, `more: true`); a peer
advertising over the protocol cap (refused before any fetch); a peer that refuses
`getmempool`; malformed `data` replies. None of these can hang the node, and each asserts the
bound rather than just the absence of a crash.

## Dedup: exactly-once as a count, not a hope

* **Blocks:** the hash is recorded when the block is accepted (and when it is mined) and checked
  *inside the chain lock* as well, so two peers announcing the same block concurrently produce
  one `Chain.append` and one relay. A duplicate push returns `ok`/`known` and never re-applies.
* **Transactions:** the id is recorded under the chain lock before verification; a relayed
  transaction is verified once, admitted once and relayed once, and every other offer (from the
  echo of its own announcement or from three other peers) is answered `known`.
* The tests assert the counts: `test_a_block_offered_by_three_peers_is_admitted_and_relayed_once`,
  `test_concurrent_duplicate_block_pushes_admit_the_block_once`,
  `test_a_transaction_offered_by_three_peers_is_admitted_and_relayed_once`,
  `test_concurrent_duplicate_transaction_pushes_are_verified_and_relayed_once`, and the
  50-node test's exact per-node append/relay counts.

## Propagation, measured

PLAN N-5 shipped the relay **synchronous and depth-first**: a node announced to its peers in
order and waited for each exchange, so when `broadcast_block` returned, the flood it started had
finished (or a peer timed out). F-4 then measured the cost: 35.1 s for a one-spend block across
a 50-node line and 337 s for a full block, because each hop pays full validation and the flood
is walked serially.

**PLAN N-8 changed the relay to bounded queues (see `docs/N-8-DOS-HARDENING.md`).** A node
verifies a peer item on its single verification worker and only then queues the announcement on
a bounded per-purpose relay queue; `broadcast_block`/`relay_tx` return as soon as the jobs are
queued. The measured propagation effect is written up there against F-4's targets; the shipped
test now asserts the end state explicitly (`wait_until`) rather than relying on the call being
synchronous. The N-5 measurement is reproduced below unchanged as the "before" record.

Measured on the development machine (Windows, CPython 3.12), as the test's own assertion
message from `test_a_block_propagates_across_fifty_relayed_nodes_and_is_admitted_once_each`
**before N-8's async relay**:

* **50 nodes in a line, 49 relay hops, 50 listeners: 469 ms** for a mined block to reach the far
  end. Every one of the 49 receivers appended it exactly once; all 50 nodes announced it
  exactly once; all 50 agree on the tip. The test builds the 50 nodes from one genesis (each
  node's ring pool is shared immutable data) and starts 50 real loopback listeners, so it is a
  fast test (~5 s including construction, of which the relay is the 469 ms).
* A star with one hub and 8 leaves (leaves never speak to each other) also passes; the hub is
  what carries the block across.

That is not the same as a 50-process testnet on real machines over a WAN -- it is 50 nodes and
50 real sockets in one process on loopback. The plan's phrase "a 50-node network" is
demonstrated at that scale; cross-process, cross-machine and lossy-network propagation is F-4's
item. The asynchronous relay loop that a real deployment wants now exists (N-8) and its measured
effect is in `docs/N-8-DOS-HARDENING.md`; a WAN testnet is still open.

## Compact blocks: measured, then skipped

The item says to measure the block size first and skip compact blocks if they do not earn their
complexity here. Measured (`test_the_measured_block_size_and_the_compact_block_decision`):

* an **empty block is 349 bytes** of wire JSON;
* a **one-transaction block is 120,044 bytes**, of which **99.7 %** is the transaction body
  (1,024 ring-member hashes, one 23,296-byte encoded proof, tags, outputs). With a real proof
  the transaction is ~120 KB on the wire because the payload is hex-encoded JSON;
* moving that body on the wire path costs **0.62 ms** (AES-GCM seal + open of a 120 KB frame);
* validating it costs **~110 ms plus ~50 ms of process start** per input with the shipped Rust
  backend (`radix_testnet/prover.py`), and 20-38 s per input with the pure-Python reference
  verifier. `chain.append` verifies transactions on every peer block, so **every relay hop pays
  the verification cost again**, and every hop also hashes the header (whose
  `transaction_root` commits to the transaction bodies) regardless of how the bodies arrived.

A compact (BIP-152-style) block would cut the 120 KB to something near the 349-byte empty block
-- a real bandwidth saving -- but it saves ~0.6 ms out of a per-hop cost dominated by
~9.6 ms of handshake/round-trip plus ~110-160 ms of validation, and it would add a second way
to *assemble* a block (receiver rebuilds the transaction list from its mempool, with a fallback
request when its claim is stale). That is exactly the kind of consensus-adjacent path this
prototype should not add for <1 % of the measured hop cost, on a testnet where the item's
done-when is propagation, not bandwidth. **Decision: not implemented in N-5.** Revisit when
F-4 has measured a wide-area 50-node run: if per-hop transfer starts to dominate the per-hop
cost (e.g. a 120 KB block costs >100 ms at one hop), the design sketch is:

1. the receiver's `getdata` reply additionally carries the transaction ids it already has
   (bounded by `MEMPOOL_SYNC_MAX`);
2. the `block` body omits those transaction payloads and carries the full ordered txid list;
3. the receiver rebuilds the exact list by id (a txid is `SHA-256` of the canonical payload, so
   a matching id means matching bytes) and `Chain.append` still fails closed on any mismatch --
   `transaction_root` and `state_root` are in the header, so a rebuilt block that is not the
   block is refused, not accepted;
4. a stale/incorrect claim falls back to one full-block resend.

## What is not done (stated, not hidden)

* **No orphan pool / block buffering.** A block whose parent this node lacks is refused
  (`does not follow our tip`), not held; catch-up is `sync_from`'s `hello`/`getchain` path.
  The asynchronous relay still applies items in arrival order (one verification worker), and a
  node that is behind when a block is relayed needs a `sync_from`.
* **No per-peer inventory/bloom filters.** Every accepted item is announced to every configured
  peer; a peer that already has it costs one round trip to say so. Fine at testnet scale; a
  real network wants per-peer state.
* **No compact blocks** (measured above). Address gossip and the persisted peer store are
  **not** part of inventory relay: PLAN N-6 added them on the same `getpeers`/`peers` message
  pair (additive `addrs` records), with the eclipse defence and its measurements in
  `docs/N-6-DISCOVERY.md`. This document covers blocks and transactions only.
* **No block bodies over a `getdata` pull (push-only)** for relay (N-10 lifted this for bounded
  sync pulls only), no relay of `getmempool` results (a syncing node pulls), no orphan pool.
* **Relay is best effort, and N-8 made that explicit.** A full relay queue drops the
  announcement (counted, logged) rather than blocking the thread that just accepted the item;
  the peer then needs the next announcement or a sync. Similarly, `broadcast_block(wait=False)`
  reports `queued`, not `delivered`.
* **Still open, other items:** no per-identity inbound connection cap (N-7 owns connection
  limits; `MAX_PEER_CONNECTIONS` is the listener-wide cap). The old note here -- "`getchain`
  still serialises the whole chain with only the message-count budget in front of it" -- was
  N-11's 64 MiB single-message path and is **fixed by N-10**: `getchain` is bounded to 256
  blocks / 512 KiB and refuses by name beyond that, and a chain catch-up uses the batched
  headers-first sync (`docs/N-10-SYNC.md`).
* The 50-node demonstration is one process and loopback sockets, not 50 machines (above).

## Test map

`tests/test_testnet_gossip.py` (31 tests) and `tests/test_testnet_dos_hardening.py` (15 tests,
PLAN N-8's queue/budget/safety/flood properties; see `docs/N-8-DOS-HARDENING.md`):

* inventory bounds and malformed input: over-limit `inv`, over-limit `getdata`, malformed
  entries, announcement caps, `getdata` byte cap, `getmempool` shape;
* bad peers: silent announcer, lying peer, over-advertising peer, refusing peer, malformed
  `data`;
* block relay/dedup: three offers, eight concurrent offers, already-held block not re-fetched,
  duplicate push acknowledged not re-applied, claimed-hash mismatch refused, fork still
  refused, orphan refused and not remembered, unreachable peer reported, pre-N-5 fallback;
* transaction relay/dedup: three offers, eight concurrent offers, invalid transaction verified
  once, five-node line relay, mempool sync (fetch missing, no re-fetch, empty peer), bounded
  dedup windows;
* propagation: 50-node line and hub/star topologies;
* compact-block measurement and decision.

Also updated: `tests/test_chaos.py::test_a_replayed_block_is_acknowledged_but_never_reapplied`
(the old test asserted a duplicate push was refused; N-5 makes it an idempotent acknowledgement
and the test now asserts the stronger property -- nothing reaches `Chain.append` again).

## Re-measurement, 2026-12-03

The propagation numbers in this document were taken before the class-row proof-size change and before the
relay became asynchronous. A re-run of `experiments/f4_latency.py` on the current tree, 20-node line, quiet
machine:

| block | wire bytes | last arrival (19 edges) | per-hop append |
|---|---|---|---|
| empty | 352 | **102 ms** | 0.8 ms |
| one transaction | 55,969 | **5,327.8 ms** | 269 ms (p95 303 ms) |

Extrapolated to F-4's 50-node line: ~13.7 s against the 6 s target -- **2.3x over**, improved from 35.1 s but
still a miss. The cost is per-hop re-verification, not transfer: the empty block crosses the same 19 hops in
0.1 s. `PLAN.md` N-5 records the two candidate fixes (mempool fast path; relay-before-validate with its own
review) and neither is implemented yet.

## Relay before validation (PLAN N-5, 2026-12-03)

**What changed.** The relay used to be strictly relay-after-verify: a node announced a block only after
`Chain.append` had accepted it, so an invalid block could never be passed on. F-4 measured what that costs on a line:
one transaction block, 19 hops, **5.33 s** -- 269 ms of append per hop, serialised.

**The new rule.** A peer block is announced to our peers after the **cheap** checks and before proof verification:

* the announced hash matches the block;
* the block is our tip height + 1 and links to our tip;
* its target is the one the chain requires and its proof of work meets it;
* its version is one this node knows.

Everything expensive -- proofs, tags, value classes, the state root -- is verified afterwards, in parallel, on the
existing verification worker. The worker no longer announces the block a second time.

**The safety property this trades, stated in writing.** The old claim was *never relay a block this node would
reject*. The new claim is *never relay a block whose header, target or proof of work is invalid, or whose parent we do
not hold*. An invalid-*transaction* block can therefore cross the network before every node rejects it: the cost is
bandwidth, bounded by `MAX_BLOCK_BYTES` and the per-peer rate limits, and every honest node rejects it on its own
verification. When local verification fails for a block this node announced early, it logs
`block.relayed_before_verification_failed` rather than hiding the event.

**Why not just verify faster?** Because the arithmetic does not reach the target: the append is ~270 ms and the
50-node budget at 5% of a 120 s interval is 122 ms per hop. Skipping a proof here and there does not close a 2.2x gap;
not serialising verification behind the relay does.

**Measured, 20-node line, one-transaction block (55,968 B):**

| relay policy | last arrival (19 edges) | projected at 49 edges | vs 6 s target |
|---|---|---|---|
| relay after verification (before this change) | **5,327.8 ms** | ~13.7 s | 2.3x over |
| relay before verification (this change) | **3,098.4 ms** | ~8.0 s | 1.3x over |

1.7x better, and still short of the target on a line. The remaining cost is visible in the harness's per-hop append:
it rose from ~269 ms to ~337 ms because verification now runs *concurrently* with the next hop's relay on the same six
cores, so the 20 nodes contend for CPU. That contention is an artefact of a single-machine line test and would not
appear across 50 real machines -- but this document does not get to assume that, so the honest statement is: the relay
policy fixed a 2.3x miss to a 1.3x miss, and the remaining 1.3x is now CPU contention on the test rig rather than
serialisation in the protocol.
