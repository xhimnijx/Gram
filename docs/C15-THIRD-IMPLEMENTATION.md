# C-15: a third implementation of the consensus hashing layer

**PLAN item:** C-15. **Code:** [`tools/spec/hash_vectors.mjs`](../tools/spec/hash_vectors.mjs). **Tests:**
[`tests/test_c15_mechanised_spec.py`](../tests/test_c15_mechanised_spec.py).

C-15's finding was that the Python and Rust implementations share one author and one mental model, so a differential
test can agree while both are wrong about the same rule -- and the 2026-12-03 review showed the differential suite
hands *both* sides a statement built in Python, which is exactly that failure shape. The item asks for a third
implementation or a mechanised specification. This document describes what was built:

**Why this exists.** C-15's finding was that the Python and Rust implementations share one author and one mental model,
so a differential test can agree while both are wrong about the same rule -- and the 2026-12-03 review showed the
differential suite handed *both* sides a statement built in Python, which is exactly that failure shape.

**What it is.** `tools/spec/hash_vectors.mjs` is an independent implementation, in a different language with a
different hash library (Node's `crypto`), of:

* the canonical transaction encoding (`JSON` with sorted keys and no whitespace) and the transaction id
  (`SHA-256("radix/txid/v1" ‖ canonical)`);
* the sorted-leaf Merkle roots, with the leaf/node/empty domain prefixes and odd-node promotion;
* the block header bytes (version, height, previous, anchor, nonce, timestamp, target, coinbase, transaction root,
  state root) and the block hash.

It reads `docs/vectors/consensus-v1.json` and checks every committed vector: **15 checks -- 4 canonical encodings,
4 transaction ids, 5 Merkle roots, 2 block hashes -- all agree.** A negative test mutates a root and requires the
checker to fail, because a checker that has never failed is indistinguishable from one that cannot.

**What it does not cover, and why that is stated rather than implied:**

* **the lattice proof** -- there is no JavaScript implementation of SMILE, so proof bytes and statements are still
  covered only by the Python/Rust differential suite and the cross-language proof tests;
* **the wire format** (`wire-v5.json`) -- the JS reader is the JSON subset the id is derived from, not the envelope
  codec;
* **the state root's contents** -- it is hashed as an opaque 32-byte field in the header, which is what the block hash
  commits to; the ledger structures inside it are not re-derived in JavaScript;
* **header fields above 2^53** -- JavaScript numbers are exact only to 2^53, and the encoder **refuses** rather than
  rounds (tested). A future vector with such a field must be checked in Python/Rust.

So C-15 is *partly* closed: the layer where hashing and encoding mistakes are cheapest to make and hardest to see now
has a third implementation that agrees. The item stays open for the proof statement and the wire codec.
