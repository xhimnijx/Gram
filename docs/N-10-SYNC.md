# Sync redesign: headers-first, verified checkpoint sync (PLAN N-10)

**Status: implemented, tested, not independently audited.** The code is
`radix_testnet/node.py` (`Node.sync_from` and its helpers, `handle_p2p`'s new branches) and
`radix_testnet/p2p.py` (protocol version, caps, header codec); the tests are
`tests/test_testnet_sync_redesign.py` (19 tests) plus the existing checkpoint/audit modules,
which are unchanged in what they assert. The measurement is
`experiments/n10_sync.py` â†’ `experiments/n10-results/sync.json`.

## The showstopper this fixes

`handle_p2p` answered `getchain` with the **whole chain in one p2p message**. That message was
capped only by `p2p.MAX_MESSAGE` (64 MiB), and at the measured 55,860 wire bytes per
one-transaction block that is **1,201 blocks = 1.67 days of chain** (`docs/HARDWARE.md` Â§5).
Beyond that a new node could not sync at all: one oversized frame is transport-terminal, and no
machine purchase fixes a protocol limit. That was the first limit in the hardware analysis, and
it made "minimum full node" a protocol question before a hardware question.

N-10 removes the whole-chain message. A catch-up is now **headers first, then bodies, each in
bounded batches**, with several messages per session. The largest frame measured for a 300-block
sync is **1,156,876 bytes (1.16 MiB)** -- a bounded header batch -- against the 64 MiB single
message that used to be the only path.

## Protocol 5: what changed on the wire

`PROTOCOL_VERSION` is **5** (was 4). The transport framing, cipher, nonce rule and handshake
shape are unchanged from N-3, but every domain separator is bumped to `v5`, so no v4 frame,
signature or transcript can be reinterpreted as v5.

| message | direction | payload | reply | purpose |
|---|---|---|---|---|
| `getheaders` | syncer â†’ peer | `start` (height), `count` | `headers` | bounded batch of headers |
| `headers` | peer â†’ syncer | `headers`: header dicts, `height`, `more` | -- | the peer's headers and chain height |
| `getcheckpoint` | syncer â†’ peer | -- | `checkpoint` | the peer's latest checkpoint (state snapshot) |
| `checkpoint` | peer â†’ syncer | `checkpoint` (state or null), `height`, `reason`/`size_bytes` | -- | signed snapshot for checkpoint sync |
| `getdata` | syncer â†’ peer | `blocks`: **heights** | `data` | bounded block-body pull (PLAN N-10 lifted the old "push-only" refusal) |
| `data` | peer â†’ syncer | `blocks`: block dicts, `missing`: heights not served | -- | the bodies, bounded by bytes |
| `getchain` | syncer â†’ peer | -- | `chain` | **bounded** small-chain convenience only |

`hello`, `inv`, `getdata`/`data` for transactions, `getmempool`/`mempool`, `getpeers`/`peers`,
`block`, `tx` and `error` are unchanged from N-5.

A **header** is the block header as its own message. It is not `Block.to_wire()`: a block's
hash commits to a transaction root *derived from its transaction list*, so a receiver without
the bodies cannot compute it. The header therefore carries the usual fields plus
`transaction_root` and `state_root`:

```
version, height, previous, anchor, nonce, timestamp, target, coinbase,
transaction_root, state_root
```

and its hash is `SHA-256(versionâ€–heightâ€–previousâ€–anchorâ€–nonceâ€–timestampâ€–targetâ€–coinbaseâ€–
transaction_rootâ€–state_root)`, byte-for-byte what `chain.Block.header()` hashes. That equality
is pinned by a test on really mined blocks, because the duplicate encoding is the one place a
desync between `p2p.py` and `chain.py` could make an honest header unverifiable.

### Protocol caps (all checked before any work)

| constant | value | bounds |
|---|---|---|
| `SYNC_HEADER_MAX` | 256 | headers per `headers` reply / per `getheaders` request |
| `SYNC_MAX_HEADERS` | 1,000,000 | headers one `sync_from` call will fetch; a larger advertised height is refused before reading one |
| `SYNC_MAX_HEADER_BATCHES` | 3,908 | batches per call, for a peer that never stops sending |
| `SYNC_MAX_BODY_ROUNDS` | 15,689 | body pulls per call, for a peer that never serves what it advertised |
| `GETDATA_MAX_BLOCKS` | 64 (was 16) | block heights in one body pull; 16 was the arbitrary limit that made a pull unusable |
| `GETDATA_MAX_BYTES` | 4 MiB | body bytes served for one pull; the rest is reported `missing` |
| `GETCHAIN_MAX_BLOCKS` | 256 | a `getchain` reply may carry at most this many blocks |
| `GETCHAIN_MAX_BYTES` | 512 KiB | and at most this much wire; over either bound it **refuses by name**, naming `getheaders` |
| `CHECKPOINT_MAX_BYTES` | 8 MiB | a `checkpoint` reply; a larger state is refused by name and the sync proceeds without it |

Serving headers, bodies and checkpoints is charged to the same N-8 inventory byte budget as
every other peer-triggered serialisation (8 MiB node-wide burst, 2 MiB/s refill; half that per
peer), so a sync request cannot jump the queue.

## The sync algorithm

`Node.sync_from(peer)` keeps its signature and return shape (the adoption keys plus a `sync`
report: path, requests, headers, body rounds, checkpoint usage, suffix length, elapsed ms).

1. **hello.** Refuse a different genesis. The peer's advertised work is only a hint used to
   skip an obviously short chain -- a peer that claims `10^100` work cannot make this node
   adopt a short chain (H-1); the decision is made on measured work below.
2. **checkpoint (optional).** If this node has a configured signer set, it asks for the peer's
   checkpoint and **verifies its signatures immediately**. An unsigned snapshot is refused here,
   before its height or state is read; a bad signature is refused; either way the sync falls
   back to the full validated replay. Nothing from the snapshot is used until step 4.
3. **headers first.** Fetch headers in `SYNC_HEADER_MAX` batches from this node's own tip + 1.
   If the peer does not extend our tip (it is shorter, or on another branch), fetch its headers
   from genesis instead. Verify in the chain's own rule order -- version, height/parent link,
   required target, proof of work, median-time-past floor, future drift -- so a lying peer is
   detected **before any body is fetched**. Finality against this node's own history is checked
   before the consensus rules, exactly as before (it is a rule about our history, not theirs).
4. **bodies.** Ask for exactly the blocks whose headers verified, in bounded `getdata` pulls;
   each returned body must **hash to the header it was fetched for**. A peer that substitutes a
   block, serves one for another height, or never serves one is refused rather than retried
   forever (at most three empty rounds).
5. **decide and adopt.** Work is recomputed from the delivered blocks (never the advertised
   figure). A shorter or equal-work chain is refused, with the tie broken on the measured tip.
   Then, in order: finality check, checkpoint replay if one applies, otherwise
   `Chain.rebuild(..., verify_transactions=True)`. A checkpoint path failure falls back to the
   full replay; a chain that fails either way raises and the node's own chain is untouched.

The incremental case is the common one: a node one block behind fetches **one header and one
body** (`requests == 3`: hello, getheaders, getdata), not the chain it already has. That is
also what stops a lying peer from making the node re-download history: bodies are asked for by
header height, and only for heights this node lacks.

### Bounded, or refused by name -- never waited on

* an advertised height above `SYNC_MAX_HEADERS` is refused before the first header;
* a `headers` reply over `SYNC_HEADER_MAX` entries is refused; a `getheaders` asking for more
  is refused; nothing is silently truncated (ask again for the rest);
* headers that do not link, or do not build on our genesis/tip, end the sync before any body
  request;
* a peer with valid headers that never serves bodies gets at most three empty rounds;
* every loop has a count bound, so even a peer that mines valid headers forever cannot make one
  call run unbounded.

## Checkpoint sync, and what a state snapshot may and may not do

PLAN S-7 built signed, verifiable checkpoints; N-10 makes the node **use** them, and only in the
one way that is safe.

A **state snapshot is safe exactly when the receiving node can verify it against something it
already trusts**. Here that is two independent things, and both are required:

1. **A signature policy the node configured.** `RADIX_CHECKPOINT_SIGNERS` (hex Ed25519 node
   keys) and `RADIX_CHECKPOINT_THRESHOLD` (or the `checkpoint_signers=`/`checkpoint_threshold=`
   constructor arguments) name the keys whose signature makes a snapshot a trust anchor. The
   default threshold is unanimity; a threshold that can never be met, or one without a signer
   set, is a startup error, never clamped. Unset means **no peer snapshot is ever adopted**.
2. **A proof-of-work header chain from this node's own genesis.** The header chain pins the
   snapshot's block hash at its height, and the snapshot's recorded state root is the tip
   header's commitment. The headers are where the suffix's difficulty and timestamp rules come
   from, so they are not optional even with a signature.

Why the signature is not optional even though headers are verified: the tip's `state_root`
commits to the notes and spent tags only. It does **not** commit to the treasury, the immature
rewards, the ring-pool tail or the four supply counters (AUDIT-2 I-1). An unsigned snapshot can
be edited in those fields -- e.g. omit immature rewards so a coinbase looks spendable early --
and every local check `checkpoint.restore` performs would still pass. Signatures are over the
**whole** state digest (S-7), which is what closes that gap. So the honest answer to "state
snapshots with proofs" is: **with a configured signer set, yes; without one, no.** An unsigned
snapshot is not adopted, ever; the sync silently falls back to the full validated replay.

What uses the snapshot:

* `checkpoint.replay_from` (S-7/AUDIT-2 H-2's fixed path), unchanged and reused: it verifies
  the signatures again, restores the state, recomputes the state root from the restored ledger
  and compares it to the tip, checks the supply accounting, and routes **every suffix block
  through `Chain.append`** -- proof of work, target, parent link, median timestamp, state root
  and every transaction proof. There is no "apply the suffix on trust" path.
* The prefix below the checkpoint is **not replayed**. Its state comes from the verified
  snapshot; its blocks are still downloaded and hash-checked against the verified header chain,
  because a node that persists must hold a complete, coherent block history (the store's format
  needs the blocks, and later finality/difficulty checks need them).
* A checkpoint is used only when its height is a gain (beyond this node's current tip) and its
  block hash equals the verified header at that height. Otherwise the sync replays normally.
* The checkpoint path is **not used for a `getchain` prefix**: that path's blocks are not
  header-verified, so its history is not trusted for suffix validation.

The node takes its own snapshot at every `CHECKPOINT_INTERVAL` (100) blocks when it mines or
accepts a block, signs it with its p2p key when that key is in the configured signer set, and
persists it to `checkpoint.json` (best effort -- it is a sync accelerator, not the state). A
stored snapshot is discarded at startup if it is not a statement about the loaded chain (height
beyond the chain, or a block hash that is not ours) or if a signed one no longer verifies.

### The win is replay CPU, not download

The snapshot avoids replaying the prefix through `Chain.append`, which is the dominant sync
cost in this implementation: `Chain.state_root()` is O(n log n) and recomputed per block, and
`docs/HARDWARE.md` measures a one-year replay at **73 CPU-days**. On the 300-block measurement a
signed checkpoint at height 200 cut the sync from 3.1 s (full replay) to 2.1 s (suffix only);
the ratio grows superlinearly with history, which is the point. Download volume is not reduced:
the prefix bodies are still fetched because a complete history is what the node persists. That
is stated rather than implied -- a snapshot that skipped the download would be a different
feature (pruning, S-5).

## Measured (real chain, 300 really mined blocks, checkpoint at 200)

Machine: the shared Windows/CPython 3.12.10 reference desktop used by the rest of the
measurements in this repository. The chain is 300 empty blocks (real proof of work, real state
roots, real coinbase rewards); the wire numbers are the REAL encrypted frame sizes
(`p2p._seal_frame` recorded around each sync). `experiments/n10_sync.py` reproduces this in
~2.5 min, most of it mining.

| run | path | requests | peak frame | total frame bytes | wall time | result |
|---|---|---|---|---|---|---|
| full headers-first sync, 300 blocks | headers | 8 | **1,156,876 B (1.16 MiB)** | 2,693,217 B | **3.10 s** | identical tip / state root / supply / every block hash |
| checkpoint sync (signed, height 200) | headers | 9 | 1,156,876 B | 3,554,467 B | **2.05 s** (suffix 100 replayed) | identical, `from_checkpoint=True` |
| incremental sync (one block behind) | headers | **3** | 4,603 B | 9,579 B | 3.40 s | identical; fetched 1 header + 1 body |

Header wire cost measured on those blocks: **4,518 B/block** (4,096 of it the hex coinbase key);
an empty block body is 4,450 B of wire. The peak frame is a 256-header batch: bounded by
`SYNC_HEADER_MAX`, independent of chain length. A one-transaction block's body is ~56 KB of
wire (HARDWARE), so a body batch is bounded by `GETDATA_MAX_BYTES` (4 MiB) and needs several
rounds -- each frame bounded.

**The old ceiling, for comparison:** 64 MiB / 55,860 B = **1,201 blocks = 1.67 days**.

**Projection to a node 1,000,000 blocks behind** (estimated, arithmetic on the measured header
size and the documented one-transaction block size; see the JSON's `projection_1m_blocks`):
3,907 header batches + 15,625 body batches â‰ˆ **19,534 requests, 56.2 GiB (4.5 GiB headers,
55.9 GiB bodies), 13.4 h on a 10 Mbit/s link or 16.0 h at the 8 MiB/2 MiB/s node-wide serving
budget's per-peer share**. The protocol no longer stops at a block count; bandwidth does.

**What that projection does NOT claim.** A 1,000,000-block chain is not demonstrable in this
implementation, and N-10 does not make it so: replaying it is superlinear because the state root
is recomputed per block (HARDWARE measures 73 CPU-days for one year, 262,800 blocks), the node
holds every block body in memory, and the whole-file store rewrites itself per save. N-10 fixes
the **transport** showstopper; the remaining blockers are S-1 (incremental state/database), S-5
(pruning) and the in-memory block model. A checkpoint sync moves the replay boundary rather than
removing it: a node with a fresh signed checkpoint replays only the suffix, but it still needs a
complete body history to persist, so the transfer is the full chain on a first join.

## Verification is not skipped on any synced block

The audit history here is AUDIT-2 H-2: a checkpoint once applied suffix blocks with no proof of
work, and a fabricated suffix paid its author three block rewards. N-10 adds no new trust path;
it reuses the fixed one and applies the ordinary rules to the batch protocol:

* every **header** is checked for version, height/parent link, required target, proof of work,
  median-time-past and future drift, in the same order `Chain.append` uses; a header that fails
  is refused and no body for it is fetched;
* every **body** must hash to the header it was fetched for (substitution refused) and is then
  validated by the same code a pushed block goes through -- `Chain.append(verify_transactions=
  True)` in the rebuild, or `checkpoint.replay_from` for a checkpoint suffix;
* **work and finality** are decided on the delivered blocks, checked before adoption;
* **the checkpoint itself** is verified (signatures + state root + conservation) before any of
  its state is used, and its block hash must be the verified header's at that height;
* a failure at any point leaves `self.chain` untouched -- adoption is one assignment at the end.

`tests/test_testnet_sync_redesign.py` includes the adversarial case a signature cannot cover:
a suffix block with a **valid** parent, target, timestamp and re-mined proof of work whose
header commits to a state root the block does not produce. It is refused in the checkpoint path,
refused again by the full-replay fallback, and the node adopts nothing. The existing checkpoint
suite (`tests/test_consensus_audit2_checkpoint.py`) is unchanged and still passes.

## What is invalidated by protocol 5

* **v4 nodes cannot talk to v5 nodes at all.** The handshake refuses the version by name before
  any signed session frame, and there is no downgrade path. This includes N-5's mixed-network
  relay fallback: both ends must be upgraded together.
* **The whole-chain `getchain` sync path is gone.** `getchain` survives only as a bounded
  small-chain convenience (â‰¤256 blocks, â‰¤512 KiB) that refuses by name beyond that, naming
  `getheaders`. `sync_from` uses it only when the peer advertises a chain that fits.
* **Block bodies are no longer push-only.** A `getdata` with `blocks` (heights) fetches bodies;
  a message mixing block and transaction bodies is refused.
* **Domain separators are v5**, so no v4 frame, transcript or signature can be reinterpreted.
* Unchanged: the frame format itself, `HANDSHAKE_MAX`/`MAX_MESSAGE`, the handshake shape, node
  keys/allowlists, the on-disk formats, and the N-5 inventory/relay messages. A v4 node's
  `getchain`/`sync_from` still works against another v4 node; only the version boundary moved.

## What is not done (stated, not hidden)

* **Checkpoint transfer is one message, bounded at 8 MiB.** A state snapshot is the whole ledger
  (every output key is 2 KB, hex on the wire), so a large chain's snapshot does not fit; the peer
  refuses by name and the syncer does a full replay. Chunked snapshot transfer is **not**
  implemented -- it needs the state to be readable incrementally, which is S-1's database work.
  For a 300-block empty chain the snapshot was ~1.28 MB.
* **The prefix bodies below a checkpoint are still downloaded.** As above: replay is skipped,
  download is not. Pruning (S-5) is what removes download.
* **No checkpoint freshness/rollback protection.** An old checkpoint that was validly signed is
  still valid (S-7's stated gap); N-10 does not add a height watermark. "Who the signers are" is
  operator policy.
* **No automatic sync loop or CLI wiring.** `Node.sync_from(peer)` remains an explicit call (the
  item's scope is the sync mechanism); the checkpoint refresh is automatic but the catch-up is
  not. A node operator/automation still chooses when and whom to sync from.
* **1,000,000 blocks is not demonstrated**, for the reasons in the projection section; the
  measured chain is 300 blocks.
* **Header memory is O(headers fetched) during one call** (despite the batching), and the final
  chain is O(chain) in memory -- this implementation keeps block bodies resident. Bounded per
  message, not bounded overall; S-1 is the item for that.
* **The 50-node/one-process testnet is still the test environment.** WAN loss/latency, a peer
  that reconnects mid-sync and resumption across calls are untested; the protocol supports
  resuming (an incremental fetch from our tip) but nothing drives it automatically.
* **`Chain.rebuild` is still a full from-genesis replay.** A checkpoint avoids the prefix, but a
  node without one (or with a refused one) pays the measured quadratic replay. That is the
  honest remaining cost of "verify everything".

## Test map

`tests/test_testnet_sync_redesign.py` (19 tests, ~3 min, most of it really mining the fixture):

* wire codec: header hash equals the mined block hash; malformed header/batch/request fields
  refused by name;
* **the far-behind node**: 300-block sync, identical tip/state root/supply/every block hash,
  batched path, peak frame measured and bounded;
* incremental: a node that has the history fetches one header and one body (3 requests);
* lying peers: implausible height refused before any fetch; unlinked headers refused before any
  body; never-served bodies refused after a bounded number of rounds; substituted body refused;
  the node's chain is untouched in every case;
* `getchain` bounded by blocks and bytes and refusing by name, naming `getheaders`;
  `getheaders` served in bounded batches and over-limit requests refused;
* checkpoint sync: signed snapshot used and suffix replayed (`from_checkpoint=True`, suffix
  length), unsigned snapshot refused, snapshot signed by an unconfigured key refused, tampered
  suffix with valid proof of work refused (state root), node unchanged;
* protocol 4 refused by name at the handshake.

Updated existing test: `tests/test_testnet_gossip.py`'s getdata test now asserts the lifted
block pull (a height pull is served; an over-limit one is refused by name; mixing kinds is
refused) instead of the old push-only refusal. `tests/test_testnet_transport_encryption.py` pins
the current protocol number (5). The audit regression modules for H-1 (advertised work) and
AUDIT-2 H-2 (checkpoint replay) are **unchanged** and still pass: the bounded `getchain` path is
what they exercise, and the new path keeps the same measured-work and finality ordering.

