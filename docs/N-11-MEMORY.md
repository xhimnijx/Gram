# N-11 — One peer message is bounded, and the whole-state save is streamed

**Status: implemented and measured. The done-when is proved by an RSS measurement, not by a
code reading.** A real node process, attacked over a real authenticated p2p session, peaks at
**43.9 MiB above its baseline** for the worst message a peer can send; the stated bound is
**64 MiB** (`p2p.MAX_MESSAGE_MEMORY_BOUND`). The historical 64 MiB single-message frame now
costs the node **zero bytes**: it is refused at its 4-byte length prefix, before a payload byte is
read. Before this item the same class of message decoded into a Python object graph **25x its
wire size** — a 16 MiB message became ~400 MiB and a 64 MiB one ~1.6 GiB — from one frame.

Everything below is measured by `experiments/n11_memory.py`, whose results are committed at
`experiments/n11-results/memory.json` (fresh processes, per-run machine load, module SHA-256s).
Reproduce with:

```bash
python experiments/n11_memory.py profile
```

The machine is the shared reference desktop used by F-5 and S-1 (Ryzen 5 5500GT, 15.87 GiB,
Windows 11, CPython 3.12.10). It was shared and **4.31 GiB of RAM was free at the start of the
committed run**, so absolute times are this desktop's under load; the structural numbers are
the point.

---

## 0. The answer, up front

| question | measured answer |
|---|---|
| Worst peak RSS a peer can force with one message | **43.92 MiB** (a hostile `tx` body that reaches the verification queue) |
| Stated bound, asserted by test | **64 MiB** per message (`p2p.MAX_MESSAGE_MEMORY_BOUND`) |
| A declared 64 MiB frame (the old `MAX_MESSAGE` path) | refused at the length prefix; **0.00 MiB** measured |
| A 15 MiB message built to maximise the decoded graph | refused by token budget; **30.88 MiB** |
| A 16 MiB message that is accepted (one huge string) | served; **32.87 MiB** |
| Decode amplification before / after | **25.0x** (400.3 MiB from 16 MiB) → **2.0x** (32.0 MiB) |
| Old transport copies on one 16 MiB frame | **5.0x** → **2.0x** (and a stalled peer pins only what it sent) |
| `getcheckpoint` of a ~20 MiB snapshot | **0.14 MiB** — streamed size, refused by name (was 21.1 MiB `json.dumps`) |
| `getchain` on a 1,000,000-block chain | **0.00 MiB** — bounded slice (was an 8.0 MB list copy) |
| Whole-state **load** peak (SQLite store) | **2.74–3.71x the state file** (60.0/96.2/132.7 MiB at 200/400/600 blocks) |
| Whole-state **Node startup** peak RSS delta | **3.68–6.54x the state file** (105.8/134.7/178.3 MiB) |
| Incremental per-block **save** | **0.18 MiB** peak (S-1's delta path; see §5.3) |
| Checkpoint **refresh** (whole-ledger snapshot) | old: **3.10–3.44x** the encoded state; now **1.03x**, and skipped above the 8 MiB transfer bound |
| Remaining unbounded | the **aggregate** across concurrent connections (N-7), and the **in-memory chain model** on load (S-1 §7.1) — see §7 |

---

## 1. Method: what was measured, and how

The experiment never infers an allocation from the code. It measures in fresh processes:

1. **A node under attack.** `--worker serve` starts a real `Node` with a real `p2p.Server`
   listener. The parent process completes the **real hybrid handshake** as a peer, then sends
   hostile requests and samples the child's RSS every **2 ms** with `psutil`; the reported figure
   is `peak_rss - RSS_just_before_the_request`. The baseline is taken *after* the handshake, so
   connection setup is not charged to the attack.
2. **The controls.** `--worker decode` measures, in an isolated process, what the *pre-N-11*
   code would have allocated from the identical bytes: unconditional `json.loads` of the hostile
   payload, the old transport's chunk-list/join/slice/plaintext/text copies, the old
   `list(chain.blocks)` copy, and the old `json.dumps` of a whole checkpoint. These are labelled
   as controls in the result file; they are not the shipped behaviour.
3. **The whole-state paths.** `--worker build/load/node-startup/save/checkpoint` run in separate
   processes and measure `tracemalloc` peaks and Windows process peaks around `store.save_chain`,
   `store.load_chain`, a real `Node(data_dir=...)` startup, and `refresh_checkpoint()`. The
   workload is `experiments/f5_hardware.py::build_chain` imported rather than copied (one
   1-in/2-out transaction per block, envelope v5, placeholder proofs of the real size), so the
   bytes are directly comparable to `docs/HARDWARE.md` and `docs/S-1-DATABASE.md`.

The workload's numbers cross-check F-5: 55,860 wire bytes per transaction, ~84.6 KB of state per
block. 200/400/600 blocks are 16.2/32.3/48.4 MiB of state, and the checkpoint snapshot encoded
size is exactly 17.7 KB per block — the same ledger F-5 and S-1 measured.

**Classification.** A measured allocation is classified by *who chooses the input*:

* **peer-triggerable** — the peer chooses the bytes, the message shape, and the rate. Each of
  these is a DoS vector even though the code around it is correct: message decode,
  `getcheckpoint` serving, `getchain` serving, the per-`hello` chain walk, and the retained
  transaction payload in the verification queue.
* **self-inflicted** — the node's own chain decides the size. The load/startup/checkpoint costs
  are performance problems (and, before this item, multi-GB spikes on a big ledger), not
  leverage a peer has.

---

## 2. The peer-triggerable allocations

### 2.1 Message decode: the 25x amplifier (the real find)

`_decode_body` used to call `json.loads` on every peer frame up to the 64 MiB framing ceiling,
before any type or shape was checked. A JSON object graph is bounded by the number of *values*,
not by the number of bytes, so a peer chooses the multiplier. Measured, and committed in
`controls`:

| message | unguarded `json.loads` peak | multiplier | shipped receive peak | shipped result |
|---:|---:|---:|---:|---|
| 1 MiB of `{"a":1},` | 25.1 MiB | 25.09x | 2.1 MiB | refused (token budget) |
| 8 MiB | 200.1 MiB | 25.01x | 16.4 MiB | refused |
| 16 MiB | **400.3 MiB** | **25.02x** | **32.0 MiB** | refused |
| 64 MiB (historical cap) | ~1.6 GiB | 25.05x | — | refused at the length prefix |

The 16 MiB case also cost **4.34 s of CPU** in `json.loads` — a CPU DoS next to the memory one.
The 64 MiB figure is extrapolated from the measured multiplier in the committed run (the
experiment does not allocate 1.6 GiB on the shared desktop); an earlier direct probe of one
64 MiB message measured a 1,603 MiB `tracemalloc` peak and 13.0 s.

**What was bounded.** `Session.receive` now refuses a frame above `MAX_SESSION_MESSAGE`
(16 MiB) at the length prefix, and `_decode_body` counts the four JSON characters that can
introduce a value (`,`, `:`, `[`, `{`) in C-speed `count` passes and refuses a message above
`MAX_DECODE_TOKENS` (250,000) **before** `json.loads`. Both are receiver policy, exactly like
the N-8 budgets: a conforming peer never sees them because the largest legal protocol-5 message
is a full `GETDATA_MAX_BYTES` body reply, measured at **3.96 MiB / 79,628 structural tokens** on
this chain — 4x the frame headroom, 3.1x the token headroom.

**The transport copies were halved too.** `_read_exactly` reads into one `bytearray` in
`READ_CHUNK` (256 KiB) steps instead of building a chunk list and `b"".join`-ing it;
`Session.receive` decrypts from a `memoryview` of that buffer, drops the received frame before
the UTF-8 text exists, and drops the plaintext before the graph is built. Measured on a
16 MiB frame: the old copy chain held **83.9 MiB (5.0x)** at once; the shipped one holds
**2.0x** (frame + plaintext, or text + graph — they no longer overlap). The old code also called
`recv(remaining)`, and CPython allocates the full requested size of `recv(n)` before the kernel
fills it, so a peer that announced 64 MiB and stalled pinned 64 MiB with nothing received; the
256 KiB step means a stalled peer pins only what it actually sent.

### 2.2 `getcheckpoint`: the whole ledger `json.dumps` per request

The serving path serialised **the whole checkpoint state** (`json.dumps`) only to compare its
length against `CHECKPOINT_MAX_BYTES`. A peer could send `getcheckpoint` at the message-rate
limit and make the node allocate its ledger again and again — and the refusal did not even touch
the serving budget. Measured: a 20.3 MiB state cost a **21.1 MiB** `json.dumps` peak
(22,108,921 bytes) per request.

**What was bounded.** The encoded size is now learned while the snapshot is **streamed** to
disk (`refresh_checkpoint`) or from the file's own size (`_load_checkpoint`); the serving path
compares that cached number, so a refusal is O(1). The fallback for a checkpoint set outside
those paths streams the encoder with the cap as a stop (`p2p.json_encoded_size_within`), which
measured **16,163 bytes** of peak for the same 20.3 MiB state. A snapshot larger than the
transfer bound is now **never taken** (see §5.4), so in steady state the retained object is
bounded by the same 8 MiB a peer could be served.

### 2.3 `getchain`: the whole chain copied before refusing

`list(self.chain.blocks)` copied the entire block list on every request, then the height rule
threw the copy away. At 1,000,000 blocks that is **8,000,056 bytes of pointers** per request;
at year size it grows with the chain. The shipped path copies only
`GETCHAIN_MAX_BLOCKS + 1` entries (**4,176 bytes** measured at 1,000,000 blocks) and sizes each
block with `block_byte_size` *before* building its wire dict, where the old order built the
whole wire reply and checked the byte cap afterwards.

### 2.4 `hello`: an O(chain) walk per tiny peer message

`hello` reported `Chain.cumulative_work()`, which slices the block list and sums a big-integer
division per block — on every `hello`. A peer could ask at the message-rate limit and make a
long-chain node walk its whole chain dozens of times a second (O(chain) CPU **and** an O(chain)
list allocation per message). The answer is a pure function of the tip, so it is cached under
`(height, tip hash)`; a test counts the walks and asserts two hellos cause one walk, while a
changed tip recomputes.

### 2.5 A hostile transaction body retained by the queue

The verification queue charged every transaction job a constant **512 KiB**
(`TX_QUEUE_ACCOUNTED_BYTES`) even though the job retains the *decoded Python graph* of a
peer-chosen payload. With a 16 MiB queue bound that made the byte bound fiction: a job charged
as 512 KiB could hold tens of MiB. The job is now charged
`max(TX_QUEUE_ACCOUNTED_BYTES, len(canonical_payload(payload)))` — the same canonical encoding
`transaction_key` already hashes — so the 16 MiB queue bound bounds peer memory again. The
measured worst instance of this path is the **43.92 MiB** row in §4.

---

## 3. What changed in the code

`radix_testnet/p2p.py` (the transport):

| change | purpose |
|---|---|
| `MAX_SESSION_MESSAGE = 16 MiB`, used by `Session.receive` and `_seal_frame` | refuse an over-sized frame at the length prefix, before allocation; also cap a node-side bug that would emit one |
| `MAX_DECODE_TOKENS = 250_000` + `_check_decode_budget` before `json.loads` | bound the decoded object graph whatever the wire bytes say |
| `READ_CHUNK = 256 KiB` in `_read_exactly`, one `bytearray` | no chunk-list+join copy; a stalled peer pins only what it sent |
| `Session.receive` decrypts from a `memoryview`, then frees frame → plaintext → text in order | the frame, ciphertext, plaintext, text and graph are never all live: 5.0x → 2.0x |
| `_seal_frame` drops the plaintext before framing, and caps outbound at `MAX_SESSION_MESSAGE` | the reply path peaks at 2 copies, not 3 |
| `json_encoded_size_within(value, limit)` | measure a document while encoding it, stop at the cap; used by both checkpoint paths |
| `MAX_MESSAGE_MEMORY_BOUND = 64 MiB` | the stated bound the RSS test asserts |

`MAX_MESSAGE` itself is **unchanged at 64 MiB**: it is the protocol-5 framing ceiling and part of
`docs/vectors/wire-v5.json`. The receiver simply refuses what no protocol-5 message can be.

`radix_testnet/node.py` (the node):

| change | purpose |
|---|---|
| `getchain`: bounded slice + `block_byte_size` before `to_wire` | stop the O(chain) copy and the oversized reply |
| `getcheckpoint`: cached/streamed encoded size, charged before serialising | no whole-state `json.dumps` per peer request |
| `hello`: `_cumulative_work()` cache keyed by `(height, tip hash)` | no O(chain) walk per peer message |
| queue accounting by real encoded transaction size | the queue's byte bound bounds peer memory |
| `refresh_checkpoint`: estimate-gated, streamed save, size cached, no second `json.dumps` for the log | a snapshot over the transfer bound is not taken; a taken one is bounded by 8 MiB; the save never holds the document |
| `_load_checkpoint`: refuse a file over the transfer bound by name | never hold a whole-ledger object no peer could be served |
| `status()["checkpoint"]` reports `bytes`, `max_bytes`, `refresh_skipped` | the policy is operator-visible, not silent |

---

## 4. The done-when: a stated bound, proved by an RSS test

**Statement** (`p2p.MAX_MESSAGE_MEMORY_BOUND`): a peer cannot make this node allocate more than
**64 MiB** for one message. The bound is the sum of the bounded stages (2×16 MiB frame/plaintext,
16 MiB JSON text, ≤250k-token graph, one re-encoding by our own handlers), rounded above the
measurement so the test asserts a bound rather than a regression pin.

**Proof**: `tests/test_n11_memory_bounds.py::test_a_peer_cannot_make_the_node_allocate_over_the_bound`
runs a real node with a real listener in a child process, handshakes as a peer, and samples the
child's RSS every 2 ms around three requests. Committed run:

| hostile request | node's answer | peak RSS delta |
|---|---|---:|
| 4-byte length prefix claiming 67,108,864 bytes, no body (the old single-message path) | refused at the prefix | **0.00 MiB** |
| 15.0 MiB of `{"a":1},` (5,898,231 structural tokens) | refused by the token budget | **30.88 MiB** |
| 16.0 MiB message that is accepted (one string value) | `hello` reply | **32.87 MiB** |
| 14.7 MiB `tx` body that reaches (and is rejected by) the verification queue | `error` | **43.92 MiB** |
| `getcheckpoint` with a ~20 MiB snapshot | refused by name | **0.14 MiB** |
| `getchain` on a 1,000,000-block chain | refused by height | **0.00 MiB** |

Worst **43.92 MiB** against the 64 MiB bound; the test asserts `delta <= bound` for every attack
and prints the measured figures. The bound is deliberately per **message**: see §7 for the
aggregate across concurrent connections.

---

## 5. Whole-state load and save (classified: self-inflicted)

These are the node's own chain size, not a peer's request. Measured on a real SQLite store built
from F-5's generator:

| blocks | state file | load peak (`tracemalloc`) | load peak / file | Node startup peak RSS delta | startup / file | per-block save peak |
|---:|---:|---:|---:|---:|---:|---:|
| 200 | 16.17 MiB | 60.04 MiB | **3.71x** | 105.8 MiB | **6.54x** | 0.18 MiB |
| 400 | 32.28 MiB | 96.18 MiB | **2.98x** | 134.7 MiB | **4.17x** | 0.18 MiB |
| 600 | 48.40 MiB | 132.65 MiB | **2.74x** | 178.3 MiB | **3.68x** | 0.18 MiB |

### 5.1 What could be streamed, and was

* **The checkpoint save is streamed.** It used to be `write_text(json.dumps(state))`: one whole
  string for the document plus a second encoded copy. It is now
  `JSONEncoder.iterencode` written chunk by chunk, and the bytes are **byte-identical** to the
  old output (pinned by a test). The same walk learns the size that serving uses, so the old
  extra `json.dumps` purely to log the length is gone too. Measured on the same ledger, the old
  refresh held **3.10–3.44x** the encoded state; the shipped one **1.03x**.
* **The checkpoint is bounded before it is taken.** `CP.snapshot` builds the whole ledger as one
  dict. The refresh path estimates the encoded size from the ledger's shape (an upper-bound
  estimate: 4,400 B per output row, 4,100 B per pool row, 72 B per tag, 96 B per small row) and
  **skips** the snapshot when it would exceed `p2p.CHECKPOINT_MAX_BYTES` (8 MiB, the same bound
  a peer could be served under). The previous snapshot stays in memory and on disk, and
  `status()` reports `refresh_skipped` with the reason. In the committed run a 600-block ledger
  (10.12 MiB snapshot) is skipped: the measured refresh peak is **0.1 MiB** instead of the
  ~31.5 MiB the old refresh would have held.
* **The checkpoint load is bounded by refusing.** A `checkpoint.json` over the transfer bound is
  not loaded at all (logged and left for the operator), so the one whole-ledger object the node
  keeps cannot exceed what it could serve.

### 5.2 What cannot be streamed, and why

* **`store.load_chain` / `Node` startup.** The node's model is an in-memory `Chain` with every
  block and every note; `store.load_chain` builds it row by row but the result must be resident.
  Streaming the *reader* would not remove the resident ledger or the peak, because
  `Chain.__init__` / `state_root()` / the wallet scan need the whole object. This is S-1 §7.1's
  stated gap (the store's lazy `StateStore` API exists; wiring the node's query path to it is a
  separate change to the in-memory model). The peak is **2.74–3.71x the file** for the load and
  **3.68–6.54x** for a whole `Node` startup (which adds the wallet, the p2p identity and the
  committed-root check). It grows linearly with the chain, exactly as F-5 projected; N-11 bounds
  what one message costs, not how much state a node holds.
* **`CP.snapshot` itself** still allocates the whole snapshot dict when a snapshot is taken. It
  is bounded by the 8 MiB gate (~1.03x peak), but removing even that needs a checkpoint format
  that can be produced incrementally — `checkpoint.py` is not in this item's write scope.
* **`sync_from`'s delivered-chain list.** N-10's sync holds the headers and bodies it may adopt;
  the *operator* starts the sync and the protocol caps bound its size (`SYNC_MAX_HEADERS`). N-10
  documents the O(headers) memory; bounding it further is the in-memory block model work.

### 5.3 The per-block save

The database store writes one atomic delta per block (S-1): the workload here appends a block
with F-5's synthetic ledger update, which bypasses `Chain._apply`'s journal, so the store
correctly falls back to its full reconcile for that one save. The **memory** figure is
unaffected and is what this item needs: **0.18 MiB** peak on every save at every size — the S-1
delta path is 0.37 MB written, and both paths are bounded by the state, not by the chain.

### 5.4 Why the checkpoint trade is stated rather than hidden

Bounding the snapshot at the transfer bound costs something: a chain far past ~470 one-transaction
blocks can never produce a *fresh* transferable checkpoint, so it keeps the last one that fit,
and N-10's replay saving shrinks as the chain grows (a peer still starts from that older
snapshot; a full replay is the fallback). The alternative — a multi-GB snapshot retained in RAM
on a big ledger — is the memory defect this item exists to remove. A chunked snapshot format is
the clean fix, and it needs S-1's incremental state, so it is named as remaining work rather
than half-built here.

---

## 6. Protocol: no version bump, and why

`PROTOCOL_VERSION` stays **5** and every v5 domain separator and wire vector is unchanged.
N-11 makes the **receiver stricter**, not the wire different:

* `MAX_MESSAGE` (the framing ceiling, in `docs/vectors/wire-v5.json`) is unchanged;
* `MAX_SESSION_MESSAGE` refuses frames that no protocol-5 message can be: the largest legal
  inbound frame is a `checkpoint` reply (8 MiB, `CHECKPOINT_MAX_BYTES`) or a `data` body reply
  (~8 MiB of wire; **measured 3.96 MiB** for a full `GETDATA_MAX_BYTES` reply), and 16 MiB is
  2x the largest of those. No conforming peer can observe the limit;
* the token budget is a resource policy in the same family as the N-8 message-count and byte
  budgets, which also needed no version bump: a peer that sends a legal message is never
  refused, and a peer that sends a structure no legal message has is refused by name;
* the extra `error` reply for an over-budget frame is an existing message type.

A sender that did send an over-limit frame would see a named refusal, not a silent truncation.
No message needed chunking, so no framing change and no version bump.

---

## 7. What remains unbounded (stated, not hidden)

1. **The aggregate across concurrent connections.** `MAX_MESSAGE_MEMORY_BOUND` is per message
   per connection. The listener's cap is `MAX_PEER_CONNECTIONS` (64), so the theoretical
   aggregate is **64 x 64 MiB**, reachable only with 64 concurrently hostile connections (open
   enrollment permits one identity to hold them; there is no per-identity connection cap). A
   node-wide in-flight **inbound-byte budget** is the fix; it belongs with the connection and
   identity limits (PLAN N-7) and the N-8 budget family, and it is not built here.
   **Closed by N-7** (`docs/N-7-PEER-SCORING.md` §1): `p2p.InboundByteBudget` bounds the
   aggregate declared inbound bytes at `p2p.NODE_INBOUND_INFLIGHT_BYTES` (64 MiB) node-wide and
   `p2p.PEER_INBOUND_INFLIGHT_BYTES` (16 MiB) per identity, held from the length prefix until
   the reply; the measured 64-connection attack peaks at ~70 MiB RSS against the stated
   `p2p.NODE_INBOUND_MEMORY_BOUND` of 192 MiB, versus ~305 MiB with the budget disabled.
2. **The in-memory chain on load/startup.** Measured 2.74–3.71x the file for the load and
   3.68–6.54x for a whole `Node` startup; linear in chain size. Streaming needs the in-memory
   model/incremental-state work (S-1 §7.1), not a transport change.
3. **`CP.snapshot`** allocates the whole snapshot dict for a ledger under the 8 MiB gate
   (~1.03x the encoded state, ~8 MiB maximum). A streamed/incremental checkpoint format would
   remove it; that is a checkpoint format change (§5.2).
4. **`sync_from`'s delivered chain** (operator-triggered; N-10 documents O(headers)).
5. **Outbound replies** are bounded by protocol caps rather than by a node budget: the largest
   legal reply (~8 MiB of wire) is serialised, encrypted and framed, peaking at ~2–3 copies
   (~16–24 MiB) inside `_seal_frame`/the JSON encode. That is bounded and not peer-scalable
   beyond the N-8 serving budget, but it is not part of the stated per-message bound above.
6. **`getheaders`** still computes `json.dumps(reply)` (a bounded ~1.2 MiB batch) before the
   N-8 serving budget is charged; bounded work, but a peer can pay ~1.2 MiB per request while
   its budget is exhausted. N-11 does not reorder that path.

---

## 8. Test map

`tests/test_n11_memory_bounds.py` (13 tests, ~7 s):

* **the done-when**: a real node in a child process, real handshake, 2 ms RSS sampling around
  the three worst requests; asserts every peak delta ≤ `MAX_MESSAGE_MEMORY_BOUND` and prints the
  measured numbers;
* **the single-message path**: a declared length over `MAX_SESSION_MESSAGE` (including exactly
  64 MiB) is refused after a 4-byte header read with no payload allocation (`recv_sizes`
  asserted, `tracemalloc` peak < 64 KiB);
* **the decode graph**: the 25x amplifier is refused by token count; the control `json.loads`
  is measured in the same test and the shipped path must be more than 3x cheaper;
* **not weakened**: a real maximum `GETDATA_MAX_BYTES` body reply from a real chain decodes
  under the token budget;
* **`getcheckpoint`**: an over-bound snapshot is refused by name with < 1 MiB of allocation; a
  small checkpoint is still served;
* **`getchain`**: on a 200,000-block list, only the bounded prefix is sliced (tracked) and the
  refusal allocates < 64 KiB;
* **`hello`**: two hellos cause one `cumulative_work()` walk; a changed tip recomputes;
* **the checkpoint path**: a refresh over the bound is skipped and logged; the streamed save is
  byte-identical to `json.dumps`; a too-large checkpoint file is not loaded; the streamed size
  helper stops before the cap.

Related suites still passing (N-11 re-ran them): `test_testnet_p2p.py`,
`test_testnet_listener.py`, `test_testnet_transport_encryption.py`,
`test_testnet_peer_dos.py`, `test_testnet_dos_hardening.py` (17),
`test_testnet_gossip.py`, `test_testnet_relay.py`, `test_testnet_two_nodes.py`,
`test_testnet_peer_block_verification.py`, `test_testnet_sync_redesign.py` (19),
`test_chaos.py` (16), `test_io_fuzz.py`, `test_testnet_concurrency.py`,
`test_testnet_integrity.py`, `test_testnet_mempool.py`, `test_wire_protocol.py`,
`test_testnet_checkpoint*.py`, `test_consensus_audit2_checkpoint.py`.

---

## 9. Reproducing

```bash
# ~3 minutes; writes experiments/n11-results/memory.json
python experiments/n11_memory.py profile

# the done-when alone (~5 s, prints the measured MiB)
python -m pytest tests/test_n11_memory_bounds.py -q -s -n 0 \
    -k test_a_peer_cannot_make_the_node_allocate_over_the_bound
```

Files:

| file | contents |
|---|---|
| `experiments/n11_memory.py` | the measurement: peer attacks with RSS sampling, unguarded controls, whole-state workers, projections |
| `experiments/n11-results/memory.json` | every raw figure, the machine's free RAM at the start, module SHA-256s, the bound and the remaining-work list |
| `radix_testnet/p2p.py` | session/frame bounds, decode budget, transport memory order, `json_encoded_size_within`, `MAX_MESSAGE_MEMORY_BOUND` |
| `radix_testnet/node.py` | bounded `getchain`, cached/streamed checkpoints, `hello` cache, queue accounting |
| `tests/test_n11_memory_bounds.py` | the RSS done-when and the individual guards |

The result file records the SHA-256 of `p2p.py`, `node.py`, `store.py`, `chain.py`,
`checkpoint.py`, `f5_hardware.py` and this experiment, plus the Python version and the machine,
so no number can be quoted without its revision. Those hashes are checked to match the tree at
the time of writing (`p2p.py` `594fdd61…`, `node.py` `f11f5734…`, `experiments/n11_memory.py`
`64046591…`). The measurement uses **no dependency outside the repository's pinned set**: the
Windows/Linux process-memory reading is done with the platform API, not `psutil`.
