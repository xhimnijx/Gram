# S-3 — Indexed note set and spent-tag set

**Status: the indexes are built and measured; the storage-growth clause is NOT met, and this
document says why rather than inventing a policy that does not hold.** The honest summary in one
paragraph: a ring lookup used to cost a digest pass over the whole pool, twice per transaction, at
~61 µs per key — ~124 ms per transaction against today's 1,025-key pool and growing linearly with
it. That is now a dict lookup: **62–124 ms → 2.5–5.1 ms** per resolution and **61–115 ms → 2.1–4.2
ms** per membership at 1,025 keys across runs (the spread is machine load), and **2.7–3.0 s → 2.5–5.1
ms** per resolution at 32,768 keys (measured, §2). The same pass also built a second list of
first-positions, so the old figure is a floor. What is *not* delivered is bounded storage: spent
tags cannot be pruned (double-spend safety), spent outputs cannot be identified (the tag does not
reveal the key), and the ring pool cannot lose a key without a consensus rule that makes old notes
unspendable or their spends linkable. Those are protocol decisions for S-5/mainnet, not an
implementation detail; §5 states the argument and the categories.

All figures are reproducible with `python experiments/s3_index.py all` (results committed to
`experiments/s3-results/index_measurements.json`). The machine is the one `docs/LATENCY.md` §4.0
describes; it was **shared while measuring** (other agents were running tests), so individual
timings in §2 vary by up to ~30 % between runs. The ratios and the structure are the transferable
results, and the before/after paths are timed on the same pools in the same run so the comparison
is like-for-like.

> **S-1 update.** The persisted format moved from the state-version-6 JSON document to the
> state-version-9 SQLite database (PLAN S-1). This item's *storage* decisions are intact: the pool
> is still persisted de-duplicated by ring reference, in the same `key` + `reference` shape, now as
> binary rows (`docs/S-1-DATABASE.md`); the load no longer pays a per-key digest pass, which is the
> property §6 established. The JSON document survives as the migration/export format. The index
> design, the order-independence argument and the measured lookup wins are unaffected.

---

## 1. What was measured first: where the cost is

The task's hypothesis was that `spend_from_wire`'s key-hash resolution is O(pool) per reference.
It is O(1) per reference but **O(pool) per transaction**, and it happens twice:

1. `spend_from_wire` → `pool_key_index(self.pool)` — one digest pass over the whole pool;
2. `_check_spend` → another `pool_key_index(self.pool)` **plus** `ring_key_hash(key)` for every one
   of the 1,024 members for the membership rule.

The unit cost is not small. `ring_key_hash` is `SHA256(domain || encode(key))`, and `encode` is a
pure-Python `int.to_bytes` join over 4·128 coefficients: **~58 µs per key**, so ~61 µs per
`ring_key_hash`. Measured directly:

| N keys | `pool_key_index` | per key |
|---:|---:|---:|
| 1,024 | 61.7 ms | 60.3 µs |
| 8,192 | 499.2 ms | 60.9 µs |
| 32,768 | 1,990.7 ms | 60.8 µs |
| 131,072 | 7,987.9 ms | 60.9 µs |

That matches `docs/LATENCY.md` §4.1's "wire decode + 1,024 ring-reference resolution: 72.7 ms":
almost all of that stage is `pool_key_index`, not JSON decoding. It also confirms the direction:
the per-key constant is flat, so the per-transaction cost **grows linearly with the pool** and the
two passes are ~124 ms at today's 1,025 keys — ~18 % of the measured 685 ms one-transaction append,
before any growth.

**Projection from the measured slope (0.061 ms/key, two passes):**

| pool size | cost per transaction today, if unindexed |
|---:|---:|
| 1,025 (today) | ~0.12 s |
| 10,000 | ~1.2 s |
| 100,000 | ~12 s |
| 525,600 (one year at 1 tx/block × 2 outputs) | ~64 s |
| 1,000,000 | ~2 minutes |

The pool grows by ~2 keys per transaction and never shrinks (§5), so the unindexed path would have
made a single transaction cost more than a block interval within a year of operation. This is the
real bottleneck the item asked to find.

---

## 2. The index: structure and measured effect

`radix_testnet/chain.py::KeyPool` is still a `list` — positions are local and no consensus rule
reads one (PLAN S-4) — with two dicts:

| structure | content | purpose |
|---|---|---|
| `_by_hash` | `ring_key_hash(key) → key` | what a wire reference resolves against |
| `_by_key` | `key → (first position, digest)` | membership, position lookup, serialisation |

Each is derived, never persisted as a cache: it is built lazily on first use, updated in place by
`append`, and invalidated by every bulk mutation (slice assignment, sort, insert, pop, clear, …).
`Chain.__setattr__` coerces any `chain.pool = [...]` assignment into a `KeyPool`, so the wholesale
replacement the checkpoint path and the tests do cannot leave a stale index behind. Resolution reads
the pool's **contents**, never its order: the index is keyed by a hash of the key, so two pools with
the same keys in different orders get identical `_by_hash` maps (asserted in
`tests/test_s3_index.py`).

The deterministic 1,024 decoys are now generated **once per process** and shared, with their digests
precomputed. Before, every `Chain()` sampled 1,024 uniform keys and every later lookup re-hashed
them.

### Measured, same pools, both paths, one run

Legacy = `spend_from_wire` with a plain list (which runs `pool_key_index` and the first-position
scan); indexed = the same payload against a `KeyPool` whose index is built. Membership legacy =
1,024 × `ring_key_hash` + a dict lookup; indexed = 1,024 × `key in pool`.

| pool keys | resolution legacy | resolution indexed | no-positions | membership legacy | membership indexed |
|---:|---:|---:|---:|---:|---:|
| 1,025 | **124.1 ms** | **5.1 ms** | 0.66 ms | 103.7 ms | 4.2 ms |
| 4,096 | 326.6 ms | 4.7 ms | 0.67 ms | 115.4 ms | 3.9 ms |
| 16,384 | 1,643.0 ms | 4.7 ms | 0.78 ms | 60.5 ms | 2.1 ms |
| 32,768 | **2,989.9 ms** | **2.5 ms** | 0.37 ms | 70.9 ms | 3.6 ms |

Read the 1,025-key row for today and the right edge for the trend: the indexed cost is constant
(it is 1,024 dict lookups) while the legacy cost is linear in the pool. The "no-positions" column
shows that most of the remaining constant is the *local* position tuple the node uses for display;
the `_apply` block path skips it (`with_positions=False`), so a block append pays ~0.7 ms rather
than ~4 ms for resolution at any pool size. The absolute numbers are load-dependent: this table is
one run on a shared machine, and another run of the identical build measured 67.5 ms → 3.3 ms per
resolution at 1,025 keys; the order of magnitude and the direction are stable, the second digit is
not. The membership-legacy column should read ~62 ms (1,024 × 61 µs) but varies with load because
it is pure CPU; it is included to show what the index replaces, not as a precise constant.

`_check_spend` membership is a second, independent win of the same kind: it used to re-encode 1,024
keys per ring, which is `tests/test_s3_index.py::test_membership_is_the_pool_index_not_a_hash_of_every_key`
pins by counting `ring.encode` calls (<64 instead of ~2,049).

**Index memory:** 137–193 B per key measured (`tracemalloc` around building `_by_hash` for a
128-key sample; the range is allocator noise on a shared machine). That is 0.7–1 % of the
~20 KB a key already costs as Python objects (§4), so the index is not a memory problem; the key
material is.

**What is NOT included in the claim:** `docs/LATENCY.md` §4.1's value-binding ring adjustment
(160 ms/ring) and proof verification (239 ms) are untouched by S-3. The measured 65 % "Python glue"
was a sum; this item lands the first of §7.1's three reductions ("compute ring-member key hashes
once when a key enters the pool and keep the index on the pool") and removes the ring-pool share of
the glue (~124 ms of the ~685 ms append today at the current pool, more as the pool grows — a ~18 %
cut today, and the part that would otherwise grow without bound). The second reduction (moving the
value-binding adjustment into the Rust verifier) and the third (batching proof verification) remain
LATENCY's/F-3's.

---

## 3. The note-set index (`note_values`)

`Chain.note_values()` produced `key → {note values}` by scanning **every output** on every block and
every mempool admission. That is the "indexed UTXO/note set" half of the item: outputs were already
a dict by `output_id`, but the projection the value binding needs was re-derived from scratch.

It is now cached and guarded by an outputs-dict fingerprint (`id(outputs), len(outputs)`), so:

* admissions between blocks get the cached map (O(1) instead of O(ledger));
* a block invalidates it (`_apply` adds outputs), and the next caller rebuilds it in one pass — the
  same O(outputs) the old code paid *per admission*, now paid once per block;
* a caller that replaces `chain.outputs` wholesale (the store, the checkpoint path, a test forging
  a ledger) gets a rebuild, not a stale statement. A stale statement would be a consensus bug: the
  verifier would derive a different value-adjusted ring from the prover's and reject a valid spend.
  `tests/test_s3_index.py` pins the cache fresh after a block, after a speculative apply and its
  rollback, and after `chain.outputs` is replaced.

Cost still paid per block: one O(outputs) rebuild (unchanged from before this item; making it fully
incremental belongs with S-1's incremental state root). The admission path — the measured T-2
ceiling in `docs/LATENCY.md` §4.4 — drops from O(ledger) to O(1) for this term.

---

## 4. Growth, measured on the real paths

One 1-in/2-out transaction per block, real `Chain.submit` / `Chain.mine` / `store.save_chain` /
`store.load_chain`; the only synthetic part is the proof blob, a correctly-sized 22,528-byte
placeholder (`SIGNATURE_ENCODER`), so the transaction is the same size on the wire as a real one.
24 blocks, measured with `experiments/s3_index.py growth`:

| | measured |
|---|---|
| wire bytes per transaction | **126,309 B** (same class as the 121,357 B wire figure in `docs/CONSENSUS.md` §1; the difference is a second output key and the tag encoding) |
| `chain.json` growth per block, as written (`indent=1`) | **186,994 B** |
| compact-JSON state per block | **144,697 B** |
| growth ratio late/early | **1.000** |

Compact per-block split (`store.chain_to_dict`, one transaction block):

| category | bytes/block | share |
|---|---:|---:|
| block bodies (`blocks`) | 126,662 | 87.5 % |
| outputs (note keys, values, ids) | 11,438 | 7.9 % |
| ring pool (`extra_pool`, key + reference) | 11,419 | 7.9 % |
| spent tags | 1,027 | 0.7 % |
| everything else (counters, allocations, mempool) | ~150 | 0.1 % |

Projected to 720 one-transaction blocks/day:

| | per year |
|---|---:|
| file as written (`indent=1`, whole state rewritten each save) | **45.8 GiB** |
| compact JSON state | **38.0 GB** |
| — of which block bodies | **33.3 GB** (31.0 GiB) |
| — of which ledger state (outputs + pool + tags) | **6.3 GB** (5.9 GiB) |

The block-body figure agrees with `docs/CONSENSUS.md` §1's 32 GB/year — the wire is the dominant
disk cost, as that document says — and this item's contribution is the +6.3 GB/year of ledger state
plus the fact that `save_chain` rewrites all of both every block (S-1's problem; measured save:
31–36 ms median and 44–66 ms late at only 24 blocks across runs, growing with the file).

**In memory the picture is different, and worse.** Measured with a recursive `sys.getsizeof`
(shared objects counted once), per entry:

| object | resident bytes |
|---|---:|
| one ring-pool key (4 × 128 Python ints) | **20,210** (encoded size: 2,048) |
| one output note (key + value + id) | **20,389** |
| one spent tag (512-byte tag + set slot) | **611** |
| index overhead per pool key | **137–193** |
| spent-tag lookup | 0.03–0.06 µs |

A year of two-output blocks (525,600 keys and notes, 262,800 tags) therefore retains roughly
**9.9 GiB of ring pool + 10.0 GiB of notes + 0.15 GiB of tags ≈ 20 GiB of RAM**, before any
application overhead. The Python key representation is ~10× its 2,048-byte encoding; that ratio is
inherent to representing the key as tuples of ints and is what a compact in-memory key store would
have to change (out of scope here).

**Chain construction.** Measured before this item on the same tree: **166 ms and 24 MB per
`Chain()`** (50-node harness: ~8 s and ~1.2 GB of duplicated decoys). After the shared decoy cache:
a one-time **388 ms** to sample and hash the 1,024 decoys (first chain only), then **0.10 ms and
0.08 MiB per chain**, with the decoy key objects shared (immutable tuples). This is why the index
does not make the test harness slower: it makes it cheaper by two orders of magnitude in both time
and memory.

---

## 5. What is actually prunable — and why almost nothing is

The item's done-when asks for storage growth bounded by a pruning policy. Three structures already
are bounded and need no policy: the deterministic decoys (1,024 keys, generated from a seed), the
immature-reward map (entries are deleted once `COINBASE_MATURITY = 100` blocks deep) and the
mempool (`MEMPOOL_MAX = 64`, with its derived `pending_tags`). The three that grow without bound
are the output map, the spent-tag set and the ring pool; they are the categories below, in order of
size, with the argument.

### 5.1 Spent tags — not prunable

A tag is the only thing preventing a second spend of a note, and the tag set is *checked forever*
(`_check_spend` refuses a tag already in `spent_tags`). Deleting an old tag re-opens its note for a
double spend. There is no time window in which the rule stops applying: a note spends once, ever.
Growth: 1 tag per input, 1,027 bytes/block on disk (hex) and 611 B in memory — the smallest problem
in the table. It can be made smaller only by committing to a digest in the state root, which is a
consensus change that belongs to S-1's state-root replacement, not to a pruning policy.

### 5.2 Outputs — not prunable, because a spent note cannot be identified

Spent outputs are still in `outputs` because the chain **cannot tell which output a spend spent**:
the tag is linkable (it stops a second spend) but not tied to the key in public. There is no
`spent_notes` mapping to delete from. They are also still needed for two other things: the value
binding reads the value classes of the key set (`note_values`), and the state root commits every
note's key. Removing an output would change the state root and break the value binding. Any
"prune spent outputs" policy presupposes a link between tag and output key that the protocol
deliberately does not have.

### 5.3 Ring pool — not prunable without a consensus rule

`docs/CONSENSUS-SPEC.md` §12.1 step 2.4: every output key is added to the ring pool; §7.3: a ring
MAY name any key the pool holds as a decoy. So a key that was removed from one node's pool is a key
that node will refuse the moment a peer — correctly, under the spec — references it as a decoy.
Pruning the pool therefore splits the network on the first transaction that names an old key. The
only ways to bound it are protocol decisions:

* a **ring window** (a ring may only reference keys added within the last N blocks) plus a rule for
  the note whose own key has fallen out of the window: either it becomes **unspendable** (note
  expiry — a real user-visible consensus change), or it may be named from outside the window, which
  marks it as the real member and **destroys the anonymity of exactly the old notes the pruning was
  meant to accommodate**;
* one-time-address the rewards so the pool stops accumulating the miner's repeated key (that is W-2,
  a duplicate growth, not the unbounded one);
* keep the pool and accept it — which is what the spec currently does.

Each of these is a change to what a transaction may name and what a note is worth over time. That
belongs to S-5's "pruning policy and archival-vs-pruned node modes" and to a protocol decision, not
to an indexing item. **This item did not invent one.**

### 5.4 Block bodies — prunable only with a different trust/serving model

Block bodies are 87.5 % of the state file (33.3 GB/year at one tx/block). They are needed because
`Node.sync_from` serves and replays the whole chain (`getchain` serialises every block, and a peer
replays from genesis), and because the chain's difficulty/target rules need the last ~91 headers.
`radix_testnet/checkpoint.py` already restores from a state-only snapshot and `Chain._recent_blocks`
already tolerates `None` for absent history — but the node still serves the full chain, so dropping
bodies is a **node/p2p and trust-anchor change** (S-5), not something `chain.py` can do alone. The
category split above is what S-5 needs to design that: 33.3 GB/year of bodies is worth a window;
6.3 GB/year of ledger state is not recoverable by any window, because §5.1–5.3.

**Delivered by PLAN S-5** (`docs/S-5-PRUNING.md`): archival-vs-pruned node modes prune exactly this
category — transaction bodies below a retention horizon, with every header (including the
transaction root, so historical block hashes are unchanged) and the complete ledger retained. Both
modes validate identically (`tests/test_s5_pruning.py`). The ledger categories above were confirmed
unpruneable by the protocol decision recorded there, and the serving change S-3 anticipated is
PLAN N-10's sync redesign, which is why a pruned node refuses `getchain` rather than serving a
short chain.

### 5.5 The one reduction that DID hold: duplicate positions

Before S-3 every transaction output appended its key to the pool *even when the key was already
there*, and the loader silently dropped those duplicates
(`store.chain_from_dict`: `if key not in chain.pool`), so the in-memory pool and its own reloaded
form disagreed. After S-4 a duplicate position can never be named by a valid ring (a ring must carry
1,024 **distinct** keys, and both positions resolve to the same reference), so the duplicate is dead
weight. The pool is now de-duplicated on derivation and on write (measured: pool length == distinct
keys over the 24-block run; `tests/test_s3_index.py` pins it). This bounds the *duplicate* term, not
the unbounded "one new key per output" term.

**Conclusion on the done-when.** Index lookups are now O(1) (strictly better than the O(log n) the
item asked for). Storage growth is **not** bounded by a policy that holds: the honest statement is
that at one 1-in/2-out transaction per block this chain writes ~38 GB/year compact (46 GiB/year as
its own file) and retains ~20 GiB/year in memory, and the only path to a bound is a consensus
change (ring window / note expiry) plus S-5's pruned-node mode. The item's "storage growth is
bounded by the pruning policy" cannot be marked done from the chain/store scope; what can be done
here — index everything, remove provably-unreferencable state, persist the index cheaply — is done
and measured.

---

## 6. Persisted format: state version 6

`store.STATE_VERSION` is now **6**. What moved:

* `extra_pool` entries were a key as JSON int arrays; they are now `{"key": [...], "hash": "<hex
  digest>"}` — each key's ring reference (a pure function of the key) is stored beside it, and the
  pool is written **de-duplicated by reference**.
* Nothing else in the file changed: blocks, outputs, spent tags, counters and the state root are
  byte-for-byte what they were.

Why store a derived value? Because re-deriving it costs ~61 µs per key, and a restart with a
year-sized pool would otherwise spend ~32 s just hashing key encodings before the node can resolve
the first ring. Measured on the 1,073-key chain: load **27.2 ms** with the persisted references,
while one `pool_key_index` pass over the same pool is **65.6 ms** — so the format will matter more,
not less, as the pool grows (525,600 keys/year → ~32 s of hashing per load avoided).

**What is invalidated: nothing.** The change is additive; `_migrate_v5_to_v6` reads a v5 key list,
computes the reference once and writes the v6 shape. There is no consensus change: no transaction,
block, state root or proof changes. A **v5 build** cannot read a v6 file (the entry shape is new),
so the version moves to make it refuse by number rather than mis-read a pool — the established
`store.migrate` behaviour. This is deliberately *not* the v3→v4 / v4→v5 pattern of refusing at load:
those migrations refuse because the old data cannot be made valid (a signature over a different
statement cannot be repaired), while this one is lossless. `tests/test_s3_index.py` and
`tests/test_store_migrations.py` cover the migration, its idempotence and the v5-with-duplicates
case.

**Residual trust, stated:** the reference is read back without being re-derived. A local
`chain.json` is trusted on load already (blocks are not re-verified — see `store`'s module
docstring), and the pool is not covered by the state root. A corrupted reference can only make a
valid transaction fail to resolve (fail closed), never make an invalid proof verify. A future
`chain_tool check` could re-derive the references as an integrity check; it is not done here.

---

## 7. The rule S-4 fixed, tested against the index

The requirement: resolution must not depend on insertion order. The index is keyed by
`ring_key_hash(key)` — a function of the key, never a position — so this is structural, but it is
also pinned:

* `test_the_index_is_equal_for_two_pools_holding_the_same_keys_in_different_orders` — same key set,
  reversed genesis order: the `_by_hash` maps are equal and the genesis block hashes are equal.
* `test_a_payload_built_on_one_pool_order_resolves_identically_on_the_other` — a payload built on
  pool A resolves to the same ring on pool B, and re-serialises byte-identically.
* `test_a_reordering_invalidates_positions_but_not_resolution` — `pool.reverse()` moves positions
  (which are local) and does not change what a reference resolves to.
* The pre-existing S-4 suite (`tests/test_testnet_ring_key_references.py`, including the slow
  real-proof reordering test) still passes unchanged.

`pool_key_index`, the pure full-pass function, is deliberately kept as-is: it is the reference
implementation the index is compared against, and the differential tests that force a digest
collision and expect an "ambiguous reference" refusal go through it.

---

## 8. What changed where

| file | change |
|---|---|
| `radix_testnet/chain.py` | `KeyPool` (list + hash index, lazy/incremental, invalidation on bulk mutation), shared deterministic decoys, `Chain.pool` attribute coercion, pool de-duplication on derivation, indexed resolution/membership/`ring_for`/`_mature_coinbase`/`_freeze_immature_keys`, cached `note_values()`, `spend_to_wire(..., pool=)` and `spend_from_wire(..., with_positions=)` fast paths |
| `radix_testnet/store.py` | `STATE_VERSION = 6`; `extra_pool` records `{key, hash}`; pool written de-duplicated; `_migrate_v5_to_v6` (lossless); loader rebuilds the index from the stored references |
| `tests/test_s3_index.py` | 21 tests: equivalence, order independence, staleness (assign/append/reorder/slice/replaced hash function), membership call count, dedupe, rebuild, speculative rollback, note-values freshness, store round trip and migration |
| `experiments/s3_index.py` | the measurements above: `resolve`, `growth`, `memory`, `construct` |
| `experiments/s3-results/index_measurements.json` | the committed result file |

## 9. What this item could not do

1. **Bound storage.** §5: it needs a consensus change (ring window/note expiry) and S-5's pruned
   mode. This is the item's done-when, and it is not met; the argument above is the deliverable.
2. **Speed up the block-append path by the full paper figure.** S-3 removes the ring-pool passes
   (~124 ms of the current ~685 ms one-transaction append, ~18 %, and the only term that grows
   linearly with the chain). The remaining glue — the value-binding ring adjustment (~160 ms/ring)
   and proof verification (~239 ms) — is `docs/LATENCY.md` §7.1's other two items.
3. **Make the state root incremental.** `Chain.state_root()` is still O(n log n) per block
   (`docs/HEADER-COMMITMENTS.md` §2 says so); that is S-1 and it becomes the dominant per-block cost
   as the ledger grows, long before the pool does.
4. **Make the note-values rebuild incremental.** One O(outputs) rebuild per block remains; the
   admission path is O(1). Doing better wants the same incremental-structure work as S-1.
5. **A compact in-memory key representation.** Keys cost ~20 KB each as tuples of Python ints vs
   2,048 bytes encoded; that is the 20 GiB/year figure in §4. Changing it touches the wallet, the
   proof interface and the store together and is out of this item's write scope.
6. **Re-measure the end-to-end append with a real Rust proof.** Doing that honestly means rerunning
   `docs/LATENCY.md`'s harness; instead this document measures exactly the component S-3 changed
   (resolution and membership, both paths, same pool) and cites LATENCY's decomposition for the
   rest.
