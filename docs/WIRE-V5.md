# WIRE-V5 — the compact transaction envelope (PLAN F-2)

> **Dated record: v5 is retired.** This document specifies transaction envelope **version 5**, which the
> class-row hard fork retired (protocol version 3, envelope version 6). Version 6 has the *same* payload fields;
> the only wire change is that each spend proof grew from 22,528 to 23,296 bytes, so a 2-in/2-out spend is
> 111,070 bytes rather than the 109,022 measured here. Every number below is a v5 measurement and is true of v5.
> The current envelope is [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) section 7 and
> [`WIRE-PROTOCOL.md`](WIRE-PROTOCOL.md).

**Status:** implementation note for PLAN F-2, 2026-12-02. Normative rules are in
`docs/CONSENSUS-SPEC.md` §7; this documents the measurement, the security argument behind the
reference truncation, and the budget verdict. Every number below is produced by
`experiments/f2_wire_size.py` on a **real** spend (real wallet, real tagged proofs from the Rust
prover, real outputs), and the committed result file is
`experiments/f2-results/wire-size.json`.

---

## 1. What changed, and why

PLAN F-2 asks whether the transaction size fits `docs/DECISIONS.md` §D7: **wire ≤ 120 KB per
2-in/2-out spend**, of which **≤ 60 KB when the wire moves off hex-in-JSON**.

The answer inherited from S-4 was *no*: ring references changed from pool positions (a few hundred
bytes) to **1,024 full 32-byte key hashes per input, carried as 64 hex characters**. On a real
2-in/2-out spend that is 245,787 bytes -- **2.05x the 120 KB ceiling** -- and the renegotiated budget
was itself exceeded. Nothing about the proof had changed; 131,072 of those bytes were ring
references.

Envelope **version 5** changes the *encoding*, not the fields or their meaning:

| field | version 4 | version 5 |
|---|---|---|
| `anchor` | 64 lowercase hex chars | unchanged (still hex; see §2) |
| `ring_key_hashes[i][j]` | 64 hex chars (32-byte hash) | 16 base64url chars (**first 12 bytes** of the hash) |
| `outputs[k].key` | `k × d` decimal integers | 2,731 base64url chars of the 2,048 raw bytes |
| `outputs[k].hint` | hex | base64url |
| `signatures[i]` | 45,056 hex chars | 30,038 base64url chars of the 22,528 raw bytes |
| `tags[i]` | `k' × d` decimal integers | base64url of the raw tag bytes |
| `params` | `{"ring_degree": 128}` | **removed** (a consensus constant of the envelope version) |

Every blob field is **canonical unpadded base64url** and the decoder refuses every other spelling:
the payload is what a transaction id commits to, so two spellings would be two ids for one spend
and the relay dedupe (by id) would be defeated. The field set is exact -- an extra field is refused,
not ignored, for the same reason. This also closes the last known id-malleability tooth: a v4
payload could carry `params` as a byte-identical decoration and still change the id.

**What is invalidated.** The payload is what `transaction_id` hashes and what a block's transaction
root hashes, so every version 4 transaction has a different id in version 5 and every block carrying
one has a different hash. *Every transaction written before this revision, and every `chain.json`
containing one, is invalid.* `store.STATE_VERSION` moved to 7 for this change (8 at this HEAD, after
PLAN S-5 added storage modes) and a v6 file carrying a v4 transaction is refused at load by name.
There is no migration that keeps the old block hashes.

**What is NOT changed.** The signed message (§8), the proof format and **every proof byte**. The
envelope only *names* the statement; the Rust prover and verifier need no change, which is why this
could be done without a second proving backend. The genesis block, the genesis allocation and block
zero are unchanged.

---

## 2. Measured sizes

`python experiments/f2_wire_size.py` builds the spend with the real wallet and proves it with the
Rust prover (2.3 s for the pair), then measures the canonical JSON of the real payload and the byte
count of a real binary encoder (`encode_binary`, same fields, raw bytes, fixed layout). The v4 column
is produced by `legacy_v4_wire`, a frozen copy of the pre-F-2 encoder, so the before/after is on the
*same* spend.

| case | v4 wire (hex/decimal JSON) | **v5 wire (base64url JSON)** | **v5 binary** (12-byte refs) |
|---|---:|---:|---:|
| 2-in/2-out, stealth outputs (wallet default) | 245,787 B | **109,022 B** | **77,049 B** |
| 2-in/2-out, plain outputs | 241,367 B | **106,054 B** | **74,839 B** |
| 1-in/2-out, stealth outputs | 130,761 B | **58,832 B** | 41,713 B |

The v5 wire is **2.25x smaller** than v4 on the same spend. The anchor stays hex on purpose: it is
32 bytes, and `radix_testnet/node.py` compares it as *text* when it reports whether a pending
transaction is replaceable, so changing its spelling would be a caller change for a 21-byte gain.

The v5 and binary columns are **byte-stable** across runs: the spend is built from fixed seeds and
every v5 field has a fixed encoded width. The v4 column can move by tens of bytes between runs
(245,787-245,819 B in the runs recorded here), because the one-time output keys are randomised and
v4 spells their coefficients as decimal JSON integers, whose character count varies with the value;
the committed run is the one in `experiments/f2-results/wire-size.json`.

**Where the v5 2-in/2-out bytes are** (stealth case, 109,022 B):

| field | bytes | share |
|---|---:|---:|
| `signatures` (2 proofs) | 60,083 | 55.1% |
| `ring_key_hashes` (2 × 1,024 refs) | 38,917 | 35.7% |
| `outputs` (2 keys + 2 hints) | 8,478 | 7.8% |
| `tags` | 1,373 | 1.3% |
| anchor, counts, structure | 171 | 0.2% |

**Binary floor, 12-byte references** (stealth, 77,049 B): proofs 45,056 (58.5%), references 24,576
(31.9%), output keys 4,096, output hints 2,210, tags 1,024, header/counts 87. The binary encoding
exists to answer the "≤ 60 KB binary" column honestly; it is **not shipped** (the p2p body is JSON
and a binary body codec is a separate protocol change). Its size is fully determined by the fields
the envelope already carries.

**Throughput consequence.** At 109,022 B a 1 MB block carries `1,000,000 // 109,022 = 9` two-input
transactions, i.e. **0.075 tx/s** at the 120 s interval -- inside D7's 0.07-0.15 band, at its lower
end. (The hypothetical binary wire would carry 12, 0.10 tx/s.)

---

## 3. Why the ring reference is 12 bytes

The reference is a **name for a pool key**, not a commitment to it: the proof binds the resolved
keys themselves (§8), so a reference collision can only make resolution ambiguous -- which the node
**refuses** (`chain.pool_reference_index`, and the `KeyPool` index refuses at insertion) -- and can
never let a spend verify against a key its signer did not choose. The relevant bounds are therefore
liveness bounds, and two of them matter.

**Birthday bound.** With `b`-bit references and `N` keys in the pool, the probability that two
distinct keys share one reference is `≈ N(N−1) / 2^(b+1)`. The pool size is not invented; it is
derived from this chain's own limits (`pool_growth` in the experiment):

* at most **19 keys per block**: 1 coinbase key + 2 output keys × 9 two-input transactions
  (the measured v5 size admits 9 per 1 MB block);
* 570 keys/hour, **4.99M keys/year, 49.9M keys/decade** at that maximum.

| reference width | birthday, N=10^6 | N=10^7 | N=5×10^7 (a decade at max) | directed search (2^b) |
|---|---:|---:|---:|---:|
| 6 bytes (48-bit) | 1.8e-3 | 0.16 | 1.00 | 2^48 |
| 8 bytes (64-bit) | 2.7e-8 | 2.7e-6 | **6.8e-5** | 2^64 |
| **12 bytes (96-bit)** | 1.6e-13 | **6.3e-16** | **6.3e-14** | **2^96** |
| 16 bytes (128-bit) | 1.6e-23 | 1.3e-25 | 1.3e-23 | 2^128 |

**The choice: 12 bytes.** A 64-bit reference (8 bytes) would save 8 KB of binary / 12 KB of JSON and
still fit the 120 KB wire budget, but at the pool size this chain's own throughput target reaches in
a decade its birthday probability is **6.8e-5** -- about one chance in 15,000 that some key becomes
unreceivable over ten years at full load, and the failure is not repairable in place (the block that
would pay the colliding key is invalid). 96 bits move that to **6.3e-14** and a directed
second-preimage search to 2^96 for 12 KB. That trade is worth stating rather than hiding; it is the
same reason the budget's 60 KB column is missed (see §5).

**What a collision actually does.** Fail closed: the pool index refuses to build (`two distinct ring
keys share one key reference`), so the block that would introduce the second key is invalid and no
valid chain state can contain an ambiguous reference. This is the same behaviour 32-byte references
had for a SHA-256 collision; the difference is only the probability.

---

## 4. Referencing the ring by a commitment: investigated, and impossible today

F-2 asked whether the 1,024 references could be replaced by one commitment (a root over the
membership set) and the ring derived by the verifier. The honest answer is **no**, for two
independent reasons:

1. **The ring is not derivable from public data.** `Chain.ring_for` samples 1,023 decoys with a
   caller-supplied `random.Random`, then shuffles the real key in, and the ring's *order* is
   consensus (the proof binds an ordered sequence). The signer's RNG is not on the wire, and there is
   no public function from (pool, key) to ring.
2. **Even a deterministic derivation would need a historical pool.** Suppose the protocol *defined*
   the ring as a deterministic function of a seed and the ring-pool contents (e.g. sample decoys by
   hashing into the canonically sorted pool). The signer builds against its tip; the verifier resolves
   against the pool it holds when the block arrives. A transaction may sit in a mempool while other
   blocks add keys, and a stale anchor is legal, so the verifier's pool and the signer's pool differ
   by up to thousands of keys. The verifier would have to reconstruct the pool **at the anchor** --
   which the chain does not retain as a snapshot (the pool is a single derived list, rebuilt forward
   from genesis). Re-deriving it from block history is O(chain) per transaction.

A commitment would also have to *hide which member is real*: naming the real key beside a seed
destroys the anonymity set, and deriving a ring that always contains it requires grinding the seed.
So the wire keeps the ordered member references, shortened. **Saying this is the result**, not a
failure: the commitment route is impossible without a new pool-state commitment and a deterministic
ring rule, which is a consensus redesign (and would cost the signer's ability to pick fresh decoys).

---

## 5. Verdict against D7, and the numbers that are actually defensible

### 5.1 The 120 KB wire budget: **MET**

A real 2-in/2-out spend is **109,022 B** (stealth addresses, the wallet default) or **106,054 B**
(plain addresses), against **120,000 B**: 9-12% headroom, and the 9% does not shrink with pool growth
because the ring size and the proof shape are fixed. Throughput lands at 0.075 tx/s, inside D7's
band. The 1-in/2-out case is 58,832 B. `block_byte_size`/`check_limits` measure the real serialised
payload, so the block-level and per-transaction limits cannot disagree.

### 5.2 The 60 KB binary column: **MISSED, and not reachable at this proof size**

The binary floor at the shipped 12-byte references is **77,049 B** (stealth) / **74,839 B** (plain).
Even with the references deleted entirely, the non-reference fields are **52,473 / 50,263 B** (two
22,528-byte proofs alone are 45,056). Holding 60,000 B would leave **≤ 7,527 / ≤ 9,737 bytes for
2,048 references -- 3.7 / 4.8 bytes per reference**, i.e. a 30-38-bit identifier. At the target pool
size that is a certain collision (birthday probability ~1) and a directed search of hours on one GPU.
The only remaining levers are on the proof bytes themselves (commitment compression and entropy
coding, `docs/COMPRESSION.md`), which are a proof-format change and cannot be done without the Rust
implementation and a new soundness review.

**So the binary column must be formally renegotiated, again -- this time to a number the scheme
meets.** The defensible statements are:

| quantity | defensible bound | measured |
|---|---:|---:|
| wire, 2-in/2-out, current encoding | **≤ 120,000 B** (D7's own ceiling, unchanged) | 109,022 B (9.1% headroom) |
| binary envelope at the same fields | **≤ 80,000 B** (replaces D7's 60 KB column) | 77,049 B (3.7% headroom) |
| throughput | 0.07-0.15 tx/s, 2-in spends | 0.075 tx/s |

(These are the numbers proposed in the D7 amendment; the 60 KB column is withdrawn as an
anticipation, exactly as the 8.3 KB figure was withdrawn in D7 itself.)

### 5.3 The verification row is **also not met at HEAD**, and this change does not affect it

D7 states verification **≤ 200 ms per input, phone-class**. The shipped Rust verifier is
**118.7 ms/input on this desktop** (`docs/BATCH-VERIFICATION.md`), i.e. **237-356 ms** at the
documented 2-3x phone penalty. The scheduled *slot-domain set matrix* lever (no security cost,
measured 3.63x in the Python reference) would land at ~100-180 ms phone, but it is **not in the Rust
verifier yet** (`docs/PROOF-BUDGET.md` §5.7). F-2's size work neither helps nor hurts that number.

The honest renegotiation therefore covers both rows, and the D11 proposal is phased rather than
permanent: **≤ 400 ms per input on a phone now** (the measured desktop number times the upper 3x
penalty), returning to D7's **≤ 200 ms** when the slot-domain lever is implemented in `proof_rust`
and re-measured. This note does not claim the 200 ms target is met; it claims the numeric budget is
re-stated to what the shipped code does, with a written trigger for tightening it.

> **Update 2026-12-03: the lever has landed.** `proof_rust/src/proof.rs` now builds the set
> matrix in the slot domain; on a captured real spend it measures **2.88x** on that stage and
> **~1.9x** on verification (in-process 117.9 -> 58.4 ms; 75.4 ms through `verify_request.exe`).
> Re-pricing D7's 130.9 ms figure gives **~65.9 ms desktop per input**, i.e. **132-198 ms** at
> the documented 2-3x phone penalty. The D11 trigger has therefore fired; whether the row is
> formally returned to ≤ 200 ms is the owner's call (`docs/DECISIONS.md` D11 update), and no
> phone has been measured (`docs/PROOF-BUDGET.md` §3.1).

---

## 6. Reproducing

```
python experiments/f2_wire_size.py                 # real proofs via the Rust prover (2.3 s)
python experiments/f2_wire_size.py --prover python # reference prover (~4 min)
python experiments/f2_wire_size.py --json experiments/f2-results/wire-size.json
```

The spend is built from fixed seeds, so the byte counts are stable. `legacy_v4_wire` is a frozen
copy of the pre-change encoder: when `chain.spend_to_wire` changes again, the before/after stays
comparable instead of silently comparing the new encoder with itself.
