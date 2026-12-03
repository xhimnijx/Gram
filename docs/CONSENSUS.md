# Consensus specification

**Status: draft, unimplemented.** This is a specification of what a mainnet would have
to do, written down so the parameters can be argued about with numbers rather than
intuition. Nothing here runs: `radix_testnet` mines a placeholder block with no
difficulty target and, until recently, no peers. Both now exist; the sections that said
otherwise are corrected in place.

Normative words follow RFC 2119.

> Research prototype. No value, no security claim.

---

## 1. The constraint that sets everything else

A 1-in-2-out transaction is **121,357 bytes on the wire**, measured from the current envelope. Only
23,296 of that is the proof: the ring references are **1,024 key hashes per input** (64 hex characters
each, 65,536 bytes) and the signature is 46,592 bytes once hex-encoded. **The proof is about a
quarter of the transaction; the ring references are the larger half.** Earlier revisions of this table used
the proof size (or an older, position-indexed envelope) and understated the real cost by roughly three times.

That single number bounds throughput, block size, and chain growth together:

| throughput | blocks/day at 120 s | bytes/day | stored per year |
|---|---|---|---|
| 1 tx per block | 720 | 87 MB | **32 GB** |
| 5 tx per block | 720 | 437 MB | **159 GB** |
| 10 tx per block | 720 | 874 MB | **319 GB** |
| 10 tx per block, 30 s blocks | 2,880 | 3,495 MB | **1,276 GB** |

For comparison, the paper's own confidential-transaction proof (2-in/2-out, SMILE §4.5) is 26.49 KB of
proof — but this chain's transaction is dominated by its ring references, not by its proof, so a
confidential design would ADD to these figures rather than shrink them unless the ring encoding changes
first.

A chain people are expected to download has a practical ceiling around 100–300 GB, so
the design target is **0.026–0.079 transactions per second** — that is, **between one and three
transactions per 120-second block** — until the ring encoding shrinks or proofs are aggregated. At
121,357 bytes per transaction those bounds follow arithmetically: 100 GB/year is 2,257 transactions a day
and 300 GB/year is 6,772.

**What a node actually stores is larger than the wire figure, and it was measured.** The table is
wire bytes; the state file also carries every block body *plus* the ledger (each output's key, the
ring pool, the spent tags) and rewrites all of it on every save. Measured over 24 one-transaction
blocks: **187 KB/block as written (45.8 GiB/year)**, **145 KB/block compact (38.0 GB/year)**, of
which 33.3 GB is block bodies and 6.3 GB is ledger state — see
[`S-3-INDEXING.md`](S-3-INDEXING.md) §4. The block-body term agrees with the table; the extra
~6 GB/year is state, and the rewrite-per-save is S-1's problem. In memory the same year retains
~20 GiB (ring pool 9.9 GiB + notes 10.0 GiB + tags 0.15 GiB), because a key is ~20 KiB as tuples
of Python ints against 2,048 bytes encoded.

The target was previously stated as 0.05–0.5 tx/s. It is lowered here because the previous figure was
derived from the proof size rather than the measured transaction size, and 0.5 tx/s would write about
1.9 TB a year.

The last two rows matter: the paper's own confidential-transaction proof (2 inputs,
2 outputs, ring size 1024, amounts hidden) is **26.49 KB**, against our current
121,357 B on the wire for one input and two outputs with visible amounts -- and a confidential version would add to that, not shrink it. So hidden amounts do not threaten the size
budget — our unimplemented compression does. See `vault/Amount Confidentiality.md`. Monero reaches ~20 tx/s because its proofs are ~2.5 KB per input; ours are
fifteen times larger. This is a property of the proof system, not of the parameters, and
no block-time choice can fix it.

---

## 2. Block time

**AUTHORITATIVE: 120 seconds.**

Rationale, in order of weight:

1. **Block time is not the throughput knob.** Throughput is `block size / block time`,
   and chain growth is `block size × blocks per day`. Halving the block time doubles
   growth for the same throughput.
2. **Block time is only the latency knob for *first inclusion*.** A user waits on
   average 60 s at a 120 s target. Confirmation *confidence* does not improve with
   faster blocks; every confirmation halves the reorganisation probability regardless.
   Most of the perceived speed of a modern wallet comes from showing a pending
   transaction immediately, which is a UI property.
3. **Larger losses.** A stale block wastes its full size. At 61,704 B per transaction,
   orphans are expensive, so the orphan rate matters more than in Bitcoin.
4. 120 s gives roughly a 1% orphan rate at realistic propagation delays — but **that
   figure is an assumption until there is a peer-to-peer layer to measure it against.**

**MUST NOT** be changed to increase throughput. If more capacity is needed, raise the
block size.

---

## 3. Difficulty adjustment

**AUTHORITATIVE: LWMA over 90 blocks, adjusted every block, clamped to 2× either
direction.**

### 3.1 Target

`T = 120` seconds per block.

### 3.2 Formula

Let `t_i` be the timestamp of block `i` and `n = 90`. For the block at height `h`,
first **sanitise the timestamps monotonically** -- `u_i = max(t_i, u_{i−1} + 1)`, starting from
the oldest timestamp in the window -- then take the sanitised solve times
`s_i = min(u_i − u_{i−1}, 6·T)` (each in `[1, 720]` seconds):

```
LWMA = Σ_{i=h−n+1}^{h} ( i − (h−n) ) · s_i  /  Σ_{i=h−n+1}^{h} ( i − (h−n) )

next_difficulty = previous_difficulty · T / LWMA,   clamped to [previous/2, previous·2]
```

The linear weighting means the newest solve time counts `n`× the oldest, which is what
makes the adjustment respond within an hour of a hashrate change instead of a day.

**Both input guards are consensus, and both are required (D13).** They were added after an
independent review measured a time-warp: legal forward-dated timestamps, every sixth block at
`now + 7200` and the rest at `median + 1`, drove the difficulty to the easiest target in 14 blocks
(`docs/LWMA-REVIEW.md` §4.5). Sanitising first means a forward jump is charged once as real elapsed
time instead of once per block; clamping each solve to 6·T bounds the one charged jump. Removing
either guard resurrects an attack (the review and `tests/test_testnet_difficulty_review.py` measure
which). The **base is still the previous difficulty** (the tip target); the review's separate
finding that this base is unstable under ordinary mining noise (D2) is deliberately left open, and
`docs/DECISIONS.md` D13 records that decision.

### 3.3 Why not the Bitcoin rule

Bitcoin adjusts every 2,016 blocks. At a 120 s target that is 28 hours, and the clamp is
4×. A network with a hashrate near zero — which is where any new coin starts — can be
swept by one participant joining or leaving. The adjustment MUST be per-block and MUST
be clamped.

### 3.4 Timestamp rules

A block's timestamp `t` MUST satisfy:

1. `t > median(t_{h−11}, …, t_{h−1})` — the median time past rule,
2. `t ≤ now + 7200` seconds.

Rule 1 is not optional: without it a miner can lie forwards, drag the LWMA up, and then
mine cheaply when difficulty collapses back. Rule 2 bounds the lie in the other
direction.

There is deliberately **no `t > parent.timestamp` rule**. A block may be timestamped below its
parent while still above the median, and the difficulty rule (§3.2) absorbs that by sanitising its
input rather than by rejecting the block. Until D13 the difficulty rule read the raw difference
instead, which is exactly the time-warp the review found; the fix is in the DAA, not in the block
rules. Honest limitation: **a majority of hashrate can still manipulate both.** No timestamp
rule fixes that, and it belongs in `SECURITY-NOTES.md` rather than in a parameter.

### 3.5 The bootstrap problem

The genesis difficulty must be chosen from an assumed hashrate. If it is too hard, the
coin stalls until the clamp relaxes it; if it is too soft, thousands of blocks are mined
in minutes by whoever starts first — an instamine in everything but name.

**DECIDED 2026-11-10: a low genesis target with a mandatory slow start.**

For the first `BOOTSTRAP_BLOCKS = 4000` blocks the target follows a fixed schedule --
halving every `BOOTSTRAP_STEP = 100` blocks from `GENESIS_TARGET` (2^50) down to the
hardest the chain allows (2^32) -- rather than the measured interval. The schedule is a
**ceiling on easiness, not on hardness**: a measured target may be harder than the schedule
and never easier, so an early miner who is honest and slow is not punished, while an early
miner who arrives first gets no reward for arriving first.

Measured: 2^50 at height 1, halving per 100 blocks, reaching the 2^32 floor after about
1,800 blocks, and the schedule ending at 4,000. Four tests in
`tests/test_testnet_difficulty.py`: the schedule halves, it never asks for less than the
floor, a fast miner cannot outrun it, and the measured target takes over once the window
closes.

This was the parameter most likely to be got wrong, and the answer is that a fresh chain
cannot be mined flat in minutes.

---

## 4. Block size

**AUTHORITATIVE: dynamic, on Monero's model.**

```
free_limit   = median(block sizes over the last 100 blocks)
penalty(b)   = max(0, (b / free_limit) − 1)²
reward(b)    = base_reward / (1 + penalty(b))
```

A miner may exceed `free_limit`, but pays for it in forgone reward, which is a market
price on block size rather than a hard cap. At 61,704 B per transaction, `free_limit` starts
at roughly 300 KB and floats.

**MUST** reject any block above `50 · free_limit`, so one miner cannot make the chain
un-downloadable.

---

## 5. Reward

**AUTHORITATIVE: tail emission, a treasury slice, and no premine.**

| Parameter | Value | Note |
|---|---|---|
| Initial block reward | 20 units | placeholder; see 5.1 |
| Emission curve | smooth decrease over ~2 years | no halving cliffs |
| **Tail emission** | **60 atoms/block from block 525,600 until block 1,000,104, then zero** | a flat minimum while the schedule completes; after it, fees are the whole security budget |
| Treasury slice | 10% of every block | funds the "useful work" programme |
| Coinbase maturity | **100 blocks** | a reward from a reorged-out block is not spendable |
| Premine | **none** | |

### 5.1 The number is not the decision

`reward × blocks/year × price` is the annual security budget. For a coin with no users
that product is zero, so any figure is arbitrary at launch. What matters is the **shape**:

- **Tail emission is mandatory.** A fixed cap means the security budget decays to zero as
  fees fail to replace it, and a privacy coin's fees will be small. Monero added tail
  emission for exactly this reason.
- **No premine.** There is no technical justification for one here, and it is the single
  most damaging thing that can be done to a new coin's legitimacy.
- **The treasury slice is how the "useful contribution" gets funded** — a fraction of
  every block, auditable on-chain, rather than hidden in an allocation.

---

## 6. Fork choice

**AUTHORITATIVE: cumulative work, not height.**

- The tip is the block with the greatest sum of `difficulty` over its ancestry.
- Ties are broken by the hash with the lower numeric value, which is arbitrary but
  deterministic.
- A node MUST NOT reorganise deeper than `100` blocks without operator intervention, since
  that exceeds coinbase maturity and is a symptom rather than an event.
- The mempool MUST be re-admitted after a reorg, with transactions already in the new
  chain removed.

Height is not work. Two chains of equal height can have different total work, and a
height rule lets an attacker mine a low-difficulty fork cheaply.

---

## 7. What this specification does NOT decide

A first peer-to-peer layer now exists (`radix_testnet/p2p.py`): framed messages over TCP, a
hello carrying height and cumulative work, whole-chain sync from a peer that is ahead, and
inventory gossip -- `inv`/`getdata` block and transaction relay with dedup, plus mempool sync
(N-5; see [GOSSIP.md](GOSSIP.md)). Peers are Ed25519 node identities that can be allowlisted
(N-2), and post-handshake traffic is AES-256-GCM encrypted under a hybrid
X25519 + ML-KEM-768 session key with per-direction replay counters (N-3; see
[TRANSPORT-ENCRYPTION.md](TRANSPORT-ENCRYPTION.md)). What it deliberately is not is listed
below. It has no address discovery, trusts whoever it connects to, and **refuses a fork
rather than reconciling one**, because the chain cannot undo an applied block.

Every item here needs a peer-to-peer layer that does not exist. Writing parameters for
them now would be fiction.

| Item | Why it is blocked |
|---|---|
| Propagation delay, orphan rate | gossip reaches 50 nodes over loopback (`docs/GOSSIP.md`), but 50 machines over a lossy WAN is not measured; that is F-4 |
| Whether 120 s survives measurement | depends on propagation |
| Mempool policy, fee market | needs competing miners |
| Peer discovery, eclipse resistance | PLAN N-6: DNS/static seeds, a persisted peer store with liveness, bucket-diverse outbound selection, operator anchor slots, one-hop address gossip; measured with/without the defence in `docs/N-6-DISCOVERY.md` (no launched network, so no real seed domain) |
| Difficulty bootstrap (§3.5) | needs a launch decision, not a measurement |
| Consensus among *validating* nodes | implemented in the minimal form: a node with more work wins, ties break on the lower tip hash, and a diverged chain is replaced by replaying the winner from genesis. What is missing is the cost discipline -- a full replay is fine at testnet size and would need checkpoints at mainnet size |
| Checkpointing / weak subjectivity | depends on the above |

---

## 8. What would change this document

1. **A measured orphan rate.** If 120 s produces more than ~2% orphans at realistic
   propagation, the block time should rise, not fall.
2. **Proof size reduction or aggregation.** If a transaction drops below 5 KB, the
   throughput ceiling moves by an order of magnitude and §1 stops binding.
3. **A decision on amounts.** Range proofs add bytes to every transaction, which feeds
   straight back into §1.
4. **Audit findings.** Any of the above numbers is a starting position, not a result.

---

## Related

- [`PERFORMANCE.md`](../PERFORMANCE.md) — where the per-transaction figures come from
- [`SECURITY-NOTES.md`](SECURITY-NOTES.md) — what the security numbers do and do not mean
- `vault/Amount Confidentiality.md` — the other thing that adds bytes to a transaction
- `vault/Status and Honest Limitations.md` — the wider gap list
