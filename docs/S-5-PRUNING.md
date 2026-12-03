# S-5 — Pruning policy and archival-vs-pruned node modes

**Status: the protocol decision is made and both modes ship. Pruning is limited to block bodies,
because nothing in the ledger is pruneable under the current consensus rules; a pruned node keeps
every header and the complete ledger, drops transaction bodies below a retention horizon, runs
**exactly** the same validation as an archival node, and reports what it stores. The state schema is
**9** since PLAN S-1; the *pruning* schema and decision are unchanged from the version 8 measurement
below. No consensus rule, transaction, block hash, proof or genesis block changes.**

> **S-1 update.** The byte figures below measure the v8 **JSON document** (`save_chain` used to
> write the whole state as one document). Since PLAN S-1 the state is a SQLite database at the same
> path and a pruned save also updates a pruned record's row in place (body set to NULL) instead of
> re-serialising the document, so the *absolute* file sizes here are not the current ones. The
> decision, the mode selection, the stickiness rules and the validation-equality evidence are
> unchanged and still tested; a pruned record in the database is a row with `body IS NULL` and the
> committed `tx_root` kept, which is the same information the JSON record carried. Database sizes
> and per-block writes are in `docs/S-1-DATABASE.md`.

Measured on the real paths (`experiments/s5_storage_profile.py`, results committed at
`experiments/s5-results/storage_profile.json`), one 1-in/2-out transaction per block:

| | archival | pruned (depth 12) |
|---|---:|---:|
| steady-state state-file growth per block, as written on Windows | **117,208 B** | **51,982 B** |
| the same, encoder only (no CRLF translation, for Linux) | 113,513 B | 49,339 B |
| projected per year at 720 blocks/day | **28.69 GiB** | **12.72 GiB** |
| state file at 60 blocks + genesis | 7,056,185 B | 3,925,336 B (**44.4 % smaller**) |
| block bodies in the file at that height | 3,856,524 B | 771,323 B (only the retained window) |
| outputs / ring pool / spent tags in the file | 1,581,456 / 1,055,599 / 61,803 B | **identical** |
| validation verdicts on a 10-block adversarial battery | 10/10 | **10/10 identical** |
| block hashes, state root, supply after load | — | **identical** |

The honest summary in one paragraph: pruning removes the *unbounded* term (block bodies, 65,226
B/block = **55.6 % of growth**) and leaves the *bounded-but-large* one (the ledger: 44,773 B/block
as written, 12.72 GiB/year). The ledger cannot be pruned without making old notes unspendable — a
consensus rule this item considered and rejected — and the decisive reason is that bodies are the
only part whose loss changes nothing a proof or a validation rule reads. §1 is the decision and its
cost; §2 the category arithmetic; §3 the modes; §4 the identical-validation evidence; §5 what a
pruned node cannot do; §6 how the profile is reported; §7 the format change and what it invalidates.

---

## 1. The protocol question S-3 deferred, and the decision

S-3 (`docs/S-3-INDEXING.md` §5) traced every growing structure and concluded that the only path to a
storage bound was a consensus rule: a **ring window** (a ring may name only keys created in the last
`W` blocks) or **note expiry** (a note becomes unspendable after `E` blocks). It also named the trap
that makes this hard: **a policy that depends on local pruning state is a consensus split.**

### 1.1 Why the referenceable set is consensus, and must stay identical on every node

The current rules make the set of keys a ring may name a property of consensus state:

* `docs/CONSENSUS-SPEC.md` §7.3: a ring MAY name **any key the ring pool holds**; `_check_spend`
  enforces membership against the pool's *contents*, never positions (S-4).
* A ring member's value class — the shift that binds its note's value (P0-1, spec §8.2) — is derived
  from **every output the ledger has ever created** (`Chain.note_values()` asks "which notes of
  value V were paid to this key?"). A key's value class is therefore consensus input.
* The block header commits to a state root over **every output and every spent tag** (spec §9), and
  the next block is validated against the root its parent committed to.

So deleting an old output, an old pool key or an old spent tag from one node changes the statement
it verifies and the root it computes. That node rejects a block every other node accepts: a fork.
Any pruning that touches these sets must first change what the sets *mean*, on every node, by
consensus. That is the question S-3 stopped at.

### 1.2 Candidate A: a ring window (which is note expiry by another name)

Define: a valid ring may name only keys added within the last `W` blocks (plus the deterministic
decoys). Then the referenceable set is bounded and well-defined by consensus: every node computes it
from headers, no local state involved.

The consequence is not optional. A note whose key has fallen out of the window **cannot be spent and
cannot be recovered** — a ring can only contain window keys, so there is no way to prove ownership of
an older note. `W` is therefore a note-expiry rule, not merely a storage rule. The cost is a
currency whose notes expire: any holder who does not transact within `W` loses their money, which
turns cold storage, inheritance, long vesting and any idle user into a loss. The alternatives a
protocol could bolt on (a "refresh" transaction, a grace service) are just spending under a deadline,
and they cost fees and attention for the privilege of keeping what you own.

The bound is also poor for a defensible `W`. At two outputs per block and 720 blocks/day, one year of
outputs is 525,600 keys: for `W = 1 year` the pruned node still retains the same order of ledger
state that is the 12.72 GiB/year above, so the policy bounds the term only by choosing a deadline
long enough that the bound is not a bound. For `W` small enough to matter (< 1 year), the loss
window is one a user can hit by forgetting a wallet for a season.

### 1.3 Candidate B: note expiry alone

Does not prune anything. Old output keys remain referenceable as **decoys** — the pool deliberately
lets a ring name any key, including keys whose notes are spent — so the pool and the state root still
need every output. It only becomes useful combined with A's window, and then it adds nothing A does
not already do. It is strictly dominated.

### 1.4 What about pruning the spent-tag set or the output map with a commitment?

A node could keep only a digest of the spent-tag set and check double spends against it — but a
digest cannot answer "is *this tag* in the set", which is the rule. Answering it needs either the set
or a non-membership proof carried by each spend, and the latter is a new proof statement plus a
wallet/prover change: a larger consensus change than either candidate, and it still does not touch
outputs (value binding) or the pool. Recorded as a possible future design, not adopted here.

### 1.5 Decision

**Neither a ring window nor note expiry is adopted. Pruning is limited to non-consensus data: block
bodies below a node-chosen horizon. The ledger — every output, every spent tag, the ring pool — is
retained in full by every node, in both modes.** The referenceable set stays exactly what it is
today: every key the ledger has ever created. Because that set is a function of consensus state
alone, every node agrees on it with no new rule, and no node's local storage policy can change what
it accepts.

Why this is the right trade, in order of weight:

1. **Bodies are the only term that can go without changing what a proof means.** They are 56.4 % of
   the encoded state file at 60 blocks and 55.6 % of marginal growth. Dropping them removes the
   unbounded term entirely, which is what S-3 could not do.
2. **The measured binding constraints are not disk capacity** (`docs/HARDWARE.md` §7.2): a new node
   cannot sync a chain older than 1.67 days (transport), 32 GB of RAM stops at 79 days, and the
   whole-file rewrite crosses the 120 s block interval at 97 days. A note-expiry hard fork does not
   move any of them; S-1 and N-10 do.
3. **The cost is not symmetric.** An archival node that never prunes is merely expensive. A node
   running a note-expiry chain silently destroys funds, cannot be un-adopted once users rely on it,
   changes every block hash and state root (a new chain identity), and requires regenerating every
   consensus vector, genesis commitment and wallet. That is not a storage policy; it is a different
   currency, and this item is not the place to launch it.
4. **The sound policy is the one that needs no new rule.** The referenceable set is already
   consensus state — total, deterministic, and identical on every node. The only thing this item had
   to establish is that *no validation rule reads an old block body*, and that is what §4 proves.

The resulting growth rate is therefore: **block bodies bounded by the retention window, ledger
unbounded at the measured 44,773 B/block as written (12.72 GiB/year at 1 tx/block)**. That is the
honest bound, and it is 55.6 % lower than the archival rate.

---

## 2. What is prunable: the category arithmetic

`store.measure_storage` serialises one history twice with the store's own encoder — the same blocks,
the same ledger, one variable — so the split below is measured, not modelled. 60 one-transaction
blocks plus genesis, one 1-in/2-out transaction per block (wire size 55,861 B), prune depth 12.

### 2.1 The file at 60 blocks

| category | archival | pruned | why |
|---|---:|---:|---|
| block records | 4,124,844 B | 1,044,491 B | bodies dropped below the horizon; headers and `tx_root` kept |
| — of which transaction bodies | 3,856,524 B | 771,323 B | only the last 12 blocks' bodies remain |
| — of which header records | 268,320 B | 273,168 B | +4,848 B for the 48 `pruned`/`tx_root` markers |
| outputs (keys, values, ids) | 1,581,456 B | **identical** | consensus: value binding + state root read every note |
| ring pool (`{key, hash}`) | 1,055,599 B | **identical** | consensus: a ring MAY name any pool key |
| spent tags | 61,803 B | **identical** | consensus: checked forever against double spends |
| everything else (counters, allocation, treasury, immature, framing) | 9,689 B | **identical** | consensus accounting |
| **total** | **6,833,391 B** | **3,753,038 B** | **45.1 % smaller** |

### 2.2 Marginal growth in the steady state (the number that matters for a running node)

Measured as `(file at 2N) − (file at N)` through the real save path, with the retention window full
at both points. As written on this Windows machine; the encoder-only column removes the CRLF
translation (one byte per line, ~3 %) for a Linux comparison.

| per block | as written | encoder only |
|---|---:|---:|
| archival growth | 117,208 B | 113,513 B |
| pruned growth | 51,982 B | 49,339 B |
| **bodies removed** | **65,226 B (55.6 %)** | **64,174 B (56.5 %)** |

Where the pruned node's 49,339 B/block goes (encoder): **outputs 26,209 B** (three outputs per block
— two transaction outputs plus a real coinbase reward), **ring pool 17,445 B** (two new keys, each
~8.7 KB as an indented JSON integer array), **block header records 4,568 B** (including the 4,096
characters of coinbase key hex), **spent tags 1,030 B**, **other 87 B**. The two key-bearing
categories are 88 % of it, and each key is written twice — once in `outputs`, once in `extra_pool`.
**That duplication and the decimal-int JSON encoding are the largest remaining non-consensus lever**
(see §9.4); they are a store encoding change, not a pruning policy, and belong with S-1's database
rewrite. Pruning cannot touch them.

### 2.3 Comparison with `docs/HARDWARE.md`

F-5 measured 103,741 B/block (25.4 GiB/year) for a one-transaction block with **no coinbase
output**, and estimated +~3 KB/block for a real reward. This measurement includes a real coinbase
payment to a literal key every block and lands at 117,208 B/block, **+13,467 B/block over F-5**:
~8.7 KB is the reward output's own encoding and ~4.1 KB is the coinbase key hex in the header (plus
~0.1 KB of immature/treasury entries), i.e. **+3.3 GiB/year**. F-5's estimate is low by about 4.5×;
that is a refinement of its table, not a contradiction of its conclusions, and pruned mode removes
the body term F-5 priced at 14.7 GB/year.

The state file still rewrites in full on every save in both modes (S-1), so the file a pruned node
rewrites is 44 % smaller but not incremental. The 97-day rewrite wall F-5 measured moves out roughly
in proportion (≈ 2.2× at this ratio); it does not disappear.

---

## 3. The two modes

| | archival | pruned |
|---|---|---|
| block headers, all heights (link, target, timestamp, coinbase, state root, **transaction root**) | stored | stored |
| transaction bodies | all | the most recent `prune_depth` blocks; older ones replaced by header records |
| outputs, spent tags, ring pool, counters, treasury, immature rewards | all | **all** (consensus state; §1) |
| validation | all rules | **exactly the same** (§4) |
| can serve `getchain` / replay from genesis | yes | **no** — refuses by name (§5) |
| mode selected by | default | `config.json` `node_mode`, `RADIX_NODE_MODE`, or `policy=` in code |

`prune_depth` defaults to **100**, tied to `FINALITY_DEPTH`: the bodies kept are the ones inside the
weak-subjectivity window, and an operator may keep more or fewer without affecting consensus. The
horizon is `tip.height − prune_depth`; a block with **no transactions** (genesis, empty blocks) has
no body to drop and keeps its ordinary record in both modes.

### 3.1 Selecting the mode

`store.resolve_storage_policy` is the one place the setting is read, in this precedence:
explicit argument → `RADIX_NODE_MODE` / `RADIX_PRUNE_DEPTH` → `config.json` `node_mode` /
`prune_depth` → default `archival`. An invalid mode name, a non-integer or non-positive depth, and a
depth configured alongside archival mode are all **refused by name**, never ignored — a node that
silently keeps every body after being asked to prune is a surprise, not a default.

### 3.2 The mode is sticky, and un-pruning is refused

Pruning is one-way. A data directory that has pruned bodies records `storage.mode = "pruned"` in the
state file, and:

* a later save with **no mode configured at all** stays pruned (so a restart that loses the
  environment variable neither refuses to start nor silently becomes an archive it cannot be);
* a later save with an **explicit** archival request is refused with `StorageModeError` naming the
  horizon and the reason — the bodies do not exist on this node, and pretending otherwise is a
  silent data-loss trap. Returning to archival requires a fresh data directory and a resync;
* a smaller `prune_depth` prunes more and is applied; a larger one cannot bring bodies back, so the
  profile reports the real retained window rather than the requested one.

---

## 4. Both modes run the same validation — the evidence

### 4.1 The argument

List every rule `Chain.append` applies and what it reads:

| rule | reads | pruned away? |
|---|---|---|
| protocol version, size/transaction/proof limits | the block being validated | no |
| height, parent link, required target, proof of work | header fields + the last 91 headers | no |
| median-time-past, future drift | the last 11 timestamps | no |
| double spend | the **spent-tag set** (current ledger) | no |
| ring membership, distinctness, maturity | the **ring pool** (current ledger) | no |
| balance, value bounds, tags distinct | the transaction itself | no |
| proof verification | the value-adjusted statement from the anchor ledger (`note_values`) | no |
| state root | outputs + spent tags after applying the block | no |
| fork choice, finality | header targets/timestamps | no |

No validation rule reads an **old block body**. Bodies were only ever read by `Chain.rebuild`
(replay from genesis), `Node.sync_from` (which rebuilds), `getchain` (serving) and history queries —
capabilities, not validation. That is why a pruned node can validate every new block exactly as an
archival one does.

### 4.2 The direct test

`tests/test_s5_pruning.py::test_both_modes_accept_and_reject_exactly_the_same_blocks` builds one
history, persists it in both modes, loads both, and feeds the **same** candidate blocks to both
through the real `Chain.append`:

* a valid next block (control),
* one mutation per refusal rule: bad state root, no state root, stale timestamp, future timestamp,
  wrong target, retired protocol version, wrong parent link, over-limit transaction count, duplicate
  transaction,
* and a block whose **proof** fails, which is the path that derives the value-adjusted ring
  statement from the ledger the pruned node retains.

Every verdict is compared as `(accepted/rejected, the full error string)`. All 10 are identical, and
the valid append leaves both modes with the same tip hash, state root, supply, output count,
spent-tag count and pool. A second test shows both modes **build the same next block** from the same
history. The committed experiment repeats the battery end to end: **10/10 identical**, block hashes
identical, ledger fingerprint identical (`experiments/s5-results/storage_profile.json`).

A pruned block record itself is never a block: `Block.to_wire` refuses on it, `Chain.append` and
`Chain._apply` refuse it, and `Chain.rebuild` refuses a chain that contains one. Four tests pin those
refusals. Dropping a body can therefore only ever cost *history access*, never a changed verdict.

### 4.3 What "same validation" does not claim

Identical *validation* is not identical *capability*. A pruned node cannot serve or replay the bodies
it dropped (§5). That is a serving/sync difference, and it is visible in the profile rather than
hidden: `bodies_pruned` and `pruned_through` say exactly what is missing.

---

## 5. What a pruned node cannot do

These are deliberate refusals, not crashes, and every one of them is a **serving** limit:

| capability | behaviour on a pruned node | why / what fixes it |
|---|---|---|
| `getchain` (whole-chain sync source) | `Block.to_wire` raises `ChainError` naming the pruned block; the p2p session answers with an error | the wire has no header-only block type; headers-first/checkpoint sync (N-10) is the fix, and `docs/HARDWARE.md` already lists it as required for any node |
| replay from genesis (`Chain.rebuild`, `Node.sync_from` fork adoption) | `Chain.rebuild` refuses by name; `sync_from` fails closed (no adoption) | replay needs every body; the node can still *follow* new blocks. Fork adoption on a pruned node needs a checkpoint/undo path (P0-4/N-10) |
| block explorer / `/api/blocks` bodies for pruned heights | transaction lists are empty there, so counts read 0; history and transaction-id lookups cannot see those transactions | a transaction index would fix it without bodies; recorded, not built |
| being a bootstrap peer for a new node | same as `getchain` | N-10 |

What it **can** do, tested: start, load, verify its tip's state root, mine, accept and validate new
blocks, rebuild the ledger from its own store, answer `hello` (height/work/tip), and answer every
profile question. `cumulative_work()`, `next_target()`, `median_time_past()`, `finalized_height()`
and `Block.block_hash()` all work because every header is retained.

One consequence worth stating: a pruned node is **not** a light client. It keeps the entire ledger
and validates everything; it is a full validating node that has chosen not to be an archive.

---

## 6. Reporting the storage profile

Two functions, one shape:

* `Chain.storage_profile()` — mode, validation statement, height, blocks, bodies retained/pruned,
  `prune_depth`, `pruned_through`, the ledger counts, `consensus_state_pruned: false`, and a
  `policy` block that says what is stored and *why the ledger cannot be pruned*. O(1), no file I/O.
* `store.storage_profile(chain, state_file=None, measure=False)` — the same dict plus
  `state_file_bytes` (real `stat`) and, with `measure=True`, the serialised category split from §2.
* `store.describe_storage(profile)` renders it for a log or an operator request.

Example (pruned, from the committed measurement):

```json
{
  "mode": "pruned",
  "validation": "identical to archival mode; only historical body availability differs",
  "height": 60,
  "blocks": 61,
  "bodies_retained": 13,
  "bodies_pruned": 48,
  "prune_depth": 12,
  "pruned_through": 48,
  "ledger": {"outputs": 181, "spent_tags": 60, "ring_pool_keys": 1145,
             "immature_rewards": 60},
  "consensus_state_pruned": false,
  "policy": {
    "block_headers": "all (link, target, timestamp, coinbase, state root, tx root)",
    "block_bodies": "the 12 most recent blocks; older bodies are dropped",
    "outputs": "all (consensus: value binding and the state root read every note)",
    "spent_tags": "all (consensus: a tag is checked forever against double spends)",
    "ring_pool": "all distinct keys (consensus: a ring MAY name any key the pool holds, ...)",
    "why": "removing an output or a pool key changes the value-adjusted ring statement and the ..."
  }
}
```

### 6.1 Wiring it into the node's status

`Node.status()` is in `radix_testnet/node.py`, which this item must not edit (another agent holds it).
The profile is therefore fully implemented, tested and reportable, and the one-line integration is:

```python
# radix_testnet/node.py, in Node.status()'s returned dict, beside "supply"/"pool":
"storage": store.storage_profile(self.chain, self.data_dir / store.STATE_FILE),
```

Until that line lands, `/api/status` does not carry a `storage` section; the profile is available
from the library, from `tests/test_s5_pruning.py` and from `experiments/s5_storage_profile.py`. This
is stated as a gap rather than glossed over; the data and the tests are complete, only the HTTP
surface is blocked.

---

## 7. Persisted format: state schema 8, and exactly what is invalidated

### 7.1 What changed in the file

* A top-level `"storage"` section on every write:
  `{"mode": "archival"|"pruned", "prune_depth": N, "pruned_through": H, "bodies_pruned": C}`.
* A pruned block record carries its transactions' committed root instead of the bodies:
  `{"height", "previous", "anchor", "nonce", "timestamp", "target", "coinbase", "state_root",
  "pruned": true, "tx_root": "<hex>"}`. The transaction root is what the header hashed, so
  `block_hash()` and `header()` reproduce the historical values exactly.
* Every other record shape, and every ledger field, is unchanged.

### 7.2 Migration

`_migrate_v7_to_v8` is **lossless**: a v7 file has no modes and therefore every body, so it becomes
an archival v8 database with nothing lost. `chain_from_dict` validates the metadata against the
records it actually carries (count, horizon, mode) and refuses a file that lies about its own
contents. A pruned record is also link-checked: its header is cheap to hash (the body is gone), so
the loader verifies that it still hashes to the parent its successor records. That is the one
integrity property the state root cannot give — the root covers the ledger, not transaction
identities — and it turns a silently edited `tx_root` into a load failure instead of a node whose
historical hashes disagree with every other node's. The tip's body is never pruned, and a file that
prunes it is refused. A v7 build cannot read a pruned v8 record — it would look for a
`transactions` list that was deliberately not written — so the version moves and an old build
**refuses a v8 file by number**, which is the designed behaviour of `store.migrate`.

### 7.3 What is invalidated

* **No consensus rule changed.** No transaction, block hash, proof byte, state root, signed message
  or genesis block changes; `python experiments/consensus_vectors.py --check` reports the committed
  vectors current, unchanged.
* **No archival data is invalidated**: a v7 `chain.json` is migrated and keeps every block hash.
* **A pruned data directory cannot become archival again** without a resync (by construction, and
  refused by name).
* **A v7 (or earlier) build cannot read a v8 file**, pruned or archival, because the schema version
  moved. That is the intended refusal, not a loss: the data is forward-migratable, the build is not
  backward-compatible.
* A checkpoint taken from a pruned node is unaffected: `checkpoint.snapshot` serialises the tip's
  body, and the tip's body is never pruned (`prune_depth >= 1`).

### 7.4 New refusals, all by name

| situation | error |
|---|---|
| mode not `archival`/`pruned` | `StorageModeError` naming the value and the allowed set |
| prune depth not a positive integer (0, negative, bool, text) | `StorageModeError` naming the value |
| prune depth configured with archival mode | `StorageModeError` ("a node that keeps every block body has no pruning window") |
| explicit archival request on a pruned directory | `StorageModeError` naming the horizon; the directory cannot be what was asked |
| pruned file whose metadata disagrees with its records | `StateVersionError` naming the counts |
| pruned record that also carries a transaction list, or a bad `tx_root` | `StateVersionError` |
| pruned record that no longer hashes to its successor's recorded parent | `StateVersionError` naming the height |
| file that prunes the tip block's body | `StateVersionError` (a checkpoint snapshot needs it) |
| newer state schema | `StateVersionError` naming both versions (existing behaviour) |
| `to_wire` / `append` / `_apply` / `rebuild` on a pruned record | `ChainError` naming the pruned body and, where relevant, N-10 |

---

## 8. Reproducing

```bash
python experiments/s5_storage_profile.py               # ~22 s, writes the JSON result
python experiments/s5_storage_profile.py --blocks 60 --depth 12
python -m pytest tests/test_s5_pruning.py -q           # 27 tests, ~13 s
```

The measurement uses the real `Chain.submit` / `Chain.mine` / `store.save_chain` / `store.load_chain`
paths. Two things are synthetic, exactly as in `docs/S-3-INDEXING.md` and `docs/HARDWARE.md`: the
proof blob is a correctly-sized 23,296-byte placeholder (bytes are real, proving time is not), and
mining difficulty is lifted to `MAX_TARGET` so block size is measured rather than proof of work. The
result file records the SHA-256 of `chain.py`, `store.py` and the experiment, the Python version, the
state and envelope versions, so a number cannot be quoted without its revision.

---

## 9. What this item could not do

1. **Put the profile in `/api/status`.** `node.py` is held by another agent; the exact one-line
   patch is §6.1. Everything behind it — the profile, the mode resolution, the tests — is done.
2. **Prune any consensus state.** That is §1's decision, made deliberately: a ring window is note
   expiry, note expiry alone prunes nothing, and both are hard forks that risk users' funds while
   not fixing the measured binding limits (transport, RAM, the whole-file rewrite).
3. **Serve or sync from a pruned node.** `getchain`/rebuild are the node and p2p layers (also held);
   the chain-level behaviour is fail-closed and tested, and the fix is N-10's headers-first /
   checkpoint sync, which `docs/HARDWARE.md` already requires independently.
4. **Halve the retained ledger by encoding keys compactly.** The dominant remaining cost is the
   decimal-integer JSON representation of a 2 KB key (~8.7 KB written, twice per key). Storing the
   encoded key as base64url (as the v5 wire already does) plus dropping the derivable `extra_pool`
   copies would cut pruned growth from ~49 KB to ~25 KB/block, at the cost of a much larger store
   format change and the load-time re-derivation S-3 deliberately removed. That belongs with S-1,
   not with a pruning policy, and is recorded rather than snuck in.
5. **A real-proof pruned-mode end-to-end test.** The validation battery uses the standard stubbed
   verifier for speed and covers the proof-failure path; the real-crypto end-to-end tests still run
   in archival mode. A pruned-mode real-proof test would cost minutes per proof and adds nothing to
   the property being shown (`_check_spend` never reads a body), but it is the natural next test when
   a slow lane exists.
6. **Re-measure the F-5 hardware profile in pruned mode.** The bytes here are the real bytes and the
   growth rate is measured; the RAM/startup/rewrite projections in `docs/HARDWARE.md` are not rerun.
   The pruned node holds the same ledger in memory (plus headers), so its RAM bound is unchanged;
   its file is smaller, which moves the rewrite wall out but does not remove it (S-1 does).
