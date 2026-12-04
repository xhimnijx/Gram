---
title: The Node, Miner and Transport
tags: [lesson, module-5]
---

# 29 - The Node, Miner and Transport

## What you will be able to do

- Describe the node: its two HTTP surfaces, single-writer lock, mempool, verification queue and persistence.
- State the order in which a peer block is checked, and why cheap checks precede expensive ones.
- Explain optimistic block relay and the risk it deliberately accepts.
- Trace a headers-first sync from `hello` to a chain-adoption decision.
- Read the p2p envelope: cleartext hybrid handshake, HKDF session keys, AES-256-GCM frames and counter nonces.
- Describe DoS hardening in terms of budgets and bounded queues, and state honestly that the transport is implemented and tested but **not independently audited** (C-14).

## Before you start

Read [[28 - The Chain]] first: this lesson assumes blocks, targets, cumulative work and validation order. The reference notes [[The Node and Miner]] and [[The Wire Format]] summarise this material. You do not need AES-GCM's internals; you need to know what a nonce is and why reuse is fatal ([[11 - Hashing and Transcripts]]).

## Why this matters

A ledger kept by one machine is a database. A ledger kept by many machines, with hostile peers between them, needs a **node** that decides what enters its state and a **transport** that keeps an observer from reading or altering what peers send. This lesson is also where the project's honesty has a sharp edge: the transport makes a real, testable post-quantum confidentiality claim, and it has still not been independently audited. You will learn the claim exactly, so you never repeat it more strongly than the evidence.

## The idea in one paragraph

The node is one process with an HTTP server in front of a chain object. It verifies transactions before admitting them to a small mempool, mines when asked, and keeps a lock so a long proof cannot interleave with a block application. Peers talk over TCP: a cleartext three-message handshake authenticates both node identities and derives a session key from X25519 *and* ML-KEM-768, then every message is sealed in an AES-256-GCM frame under a counter nonce. Blocks are announced optimistically, synced headers-first, and the node bounds how much work any peer can make it do before verification.

## The node and its mempool

The node (`radix_testnet/node.py`) serves two surfaces. **`/api`** is the unauthenticated local GUI surface; its signing routes are disabled when the node is bound to a non-loopback address, because they can spend the node's wallet. **`/rpc/v1`** is the authenticated contract used by SDKs and exchanges (Lesson 32): one bearer token, and one token is the wallet — there is no read-only token.

State lives behind a single `threading.Lock`, so a one-to-two-minute Python proof cannot interleave with a block application, and the miner cannot race an API call. Logging is JSON lines to `node.log`. Persistence is atomic, and a corrupt chain file refuses to start rather than silently resetting. A **verification queue** — bounded, with one worker — is the only thread that applies peer-supplied blocks or admits peer transactions.

The mempool is a small dictionary of verified-but-unmined transactions, keyed by transaction id:

- **verify first, admit second** — a transaction is checked with the real proof verifier before entering;
- **dedupe by id**, and refuse a tag already pending in another entry (the replacement path may reuse the tags of the transaction it replaces);
- **floor fee 1 atom** — a free transaction is a denial-of-service with extra steps;
- **capacity 64** — when full, evict the worst fee rate (fee divided by canonical size) and accept the newcomer only if its rate is strictly better. This is a capacity rule, not a market: inclusion is decided by mining, not fee.

`Chain.mine` (`miner.py`) takes the mempool, finds a nonce meeting the target, applies the block and reconciles the pool. It refuses an empty mempool.

## Block acceptance order

A peer block goes through `Chain.append`, with checks ordered so the cheapest, most specific refusal wins:

1. **Protocol version** — must be 3; retired versions (1, 2) are refused by name. Genesis is exempt.
2. **Limits** — at most 256 transactions, 1,000,000 serialised bytes, no duplicate ids, no coinbase on genesis, a coinbase either empty or exactly 2,048 bytes, and no transaction over 65,536 proof bytes.
3. **Height** — exactly `tip.height + 1`.
4. **Parent** — `previous` must equal the tip hash; anything else is a fork and is refused here.
5. **Target** — must equal the chain's own `next_target()`.
6. **Proof of work** — first 8 hash bytes, big-endian, below the target.
7. **Timestamp** — above median-time-past, at most `now + 7,200`.
8. **Apply** — transactions in order, recompute the state root and compare; on failure the ledger is restored from a snapshot.

**Why this order?** A hostile peer must not make the node do expensive work for a block that was always going to be refused. Version and limits are byte-level; height, parent, target and PoW are header-level; proof verification is roughly half a second per input and comes last. Which error fires first is observable and pinned by the consensus vectors.

## Gossip: announce optimistically, verify before accepting

Peers exchange inventory rather than pushing bodies blindly: `inv` advertises hashes or ids, the peer replies with a `getdata` want-list, and bodies are pulled. A pushed body is answered `ok` (accepted) or `error` (refused; session stays open).

The deliberate deviation is **optimistic block relay**: a block whose header, parent, target and PoW check out is announced to our peers **before** its transactions are verified. The measurement that forced it: relay-after-verify made a 50-node line take about 13.7 s for a one-transaction block against a 6 s target, because every hop serialises a ~270 ms append. Invalid headers or work are still never relayed; the accepted risk is that a block with invalid transactions can cross the network before every node rejects it, bounded by block-size and per-peer rate limits, and the sender is penalised when verification fails. Transient receiver backpressure ("retry shortly") is retried with a short backoff, because dropping a relay hop would leave the receiver permanently one block behind.

## Headers-first sync

A node that is behind uses one session (`Node.sync_from`):

1. `hello` — peer sends height, work, tip and genesis. **A different genesis means a different network**, and the sync stops. Advertised work is only a hint.
2. `getcheckpoint` — an optional signed state snapshot. It is adopted only if the node has configured signer keys and the signatures verify; unset means **no peer snapshot is ever adopted**, and an unsigned one is refused.
3. `getheaders` — batches of up to 256 headers, up to 1,000,000 headers (3,908 batches at the cap); each is verified for parent link, target, proof of work and timestamps.
4. Bodies by height, up to 64 per batch (15,689 rounds at the cap); each body must hash to the header already verified for that height.
5. Decide on **delivered** work (never the advertised figure), check finality against local history, replay the suffix through the ordinary append rules, adopt only a strictly heavier chain.

Headers-first exists because headers are 2,210 bytes and cheap to verify while bodies are megabytes of proofs. A peer that lies about height, serves unlinked headers or substitutes a body is refused, not retried forever. A node with pruned bodies refuses whole-chain `getchain` by name.

## The p2p envelope

The peer protocol is version 5 — not TLS, not Noise. Two phases, one TCP connection, each frame starting with a 4-byte big-endian length:

```
cleartext (handshake only):  u32be N || JSON                     max N = 8,192
session (everything after):  u32be N || u64be seq || AES-256-GCM ciphertext || 16-byte tag
```

In the session codec `N = 8 + len(plaintext) + 16`, so each frame costs 24 bytes over its body. The sequence number is **cleartext but authenticated** (it is in the associated data), and the whole body — including its message type — is encrypted. `MAX_MESSAGE` is 64 MiB, and a larger frame is refused from its length prefix alone.

### The hybrid handshake

Three cleartext messages carrying only public material:

1. **`p2p.client`** — Ed25519 identity, ephemeral X25519 public key, ML-KEM-768 encapsulation key (1,184 bytes), a 32-byte nonce, `proto: 5`, `kex: "x25519-mlkem768"`.
2. **`p2p.server`** — its identity, ephemeral X25519 public key, the ML-KEM ciphertext (1,088 bytes), a nonce and an Ed25519 signature.
3. **`p2p.finish`** — the client's Ed25519 signature.

Both signatures cover one **transcript**: a SHA-256 over a domain-separated, length-prefixed concatenation of the suite name, both identities, both ephemeral keys, both nonces and both ML-KEM values — ten parts in fixed order. Role-specific labels (`client-auth` / `server-auth`) make the signatures non-interchangeable. The client verifies the server signature **before** using its key material.

Then the session keys:

```
x25519_shared = X25519(client_ephemeral_secret, server_ephemeral_public)
mlkem_shared  = ML-KEM-768.Decapsulate(client_private, server_ciphertext)
hybrid_secret = x25519_shared || mlkem_shared                        # 64 bytes, fixed order

c2s_key = HKDF-SHA256(IKM = hybrid_secret, salt = transcript, info = "radix/p2p/c2s/v5", L = 32)
s2c_key = HKDF-SHA256(IKM = hybrid_secret, salt = transcript, info = "radix/p2p/s2c/v5", L = 32)
```

HKDF is a standard key-derivation function: it takes secret key material and a salt and expands them into independent-looking keys. The transcript salt binds the keys to *this* handshake, so they are bound to both identities and both nonces as well as to the key exchange.

### AEAD frames

Each direction has its own key and its own 64-bit counter. The nonce is the counter zero-extended to 12 bytes; the associated data is

```
AAD = "radix/p2p/frame/v5\0" || transcript || u64be(sequence)        # 19 + 32 + 8 = 59 bytes
```

Sequence is in both nonce and AAD, so replay, reordering and tampering fail; the receiver accepts only the exact expected sequence and checks it **before** decryption. Nonce uniqueness is structural — fresh ephemerals and a fresh key pair per connection, one key per direction, a counter starting at 1 — so a repeated nonce would be a counter bug, not bad luck. Domain separators are versioned, so no v4 frame can be reinterpreted as v5, and a peer not speaking exactly version 5 is refused by number before any crypto runs.

**Why hybrid?** X25519 will fall to a large quantum computer; ML-KEM-768 (FIPS 203) is post-quantum but young and could be broken by ordinary cryptanalysis. The concatenated secret is secret as long as **either** primitive holds, and there is no downgrade path: the suite is mandatory, the server refuses a non-hybrid hello before signing, the client refuses a non-hybrid reply before decapsulating. One nuance: the **identity signatures are Ed25519**, which is classical; the hybrid property protects session keys and recorded traffic confidentiality, not the long-term authentication key. "Post-quantum transport" is a statement about the key agreement, not every byte.

## DoS hardening, at a high level

Every budget exists because some operation is cheap to send and expensive to handle. Verification is the expensive one — about 0.69 s of append work per one-input spend — so:

- **Verification budget:** 1 work unit per transaction; node-wide burst 8 units per 10 s (0.8 units/s); per peer 8 units per 20 s (0.4 units/s), so one peer can burst a whole block but not consume the node.
- **Message budget:** 128 messages per 10 s per peer, 512 per 10 s node-wide — bounds floods of small legal messages.
- **Serving byte budget:** 8 MiB burst at 2 MiB/s node-wide, half per peer — serving bodies is proportional to bytes.
- **Verification queue:** 64 items, 16 MiB, at most 4 in flight per peer; the queue's single worker is the node's only writer for peer state.
- **Bounded dedupe sets:** 4,096 block hashes and 4,096 transaction ids, oldest-first eviction.
- **Connection caps** (64) and identity-based consequences: a peer that burns its *own* budget repeatedly is scored and banned; node-wide exhaustion gets backpressure, not punishment.

The principle: **bound the work before the expensive step, and keep fairness a separate bound from capacity.**

## What the transport claim is — and is not

What it provides, demonstrated by tests: mutual authentication of node identities; confidentiality with a hybrid key (a passive observer cannot read a body or even its type); AEAD integrity; replay resistance across sessions, directions and sequences; refusal safety (a pre-handshake refusal is unsigned cleartext; the node never signs an error for a stranger).

What it does **not** provide: it is **not audited** — C-14's done-when includes *audited with the transport*, which has not happened, which is why C-14 is reopened in `PLAN.md`. It has **no traffic-analysis resistance**: frame lengths, timings, direction, frame counts and the cleartext handshake leak who talks to whom and roughly how much; there is no padding and no cover traffic. There is no rekeying, sessions are strict in-order, and it protects traffic on the wire between directly connected nodes — not against the node you connect to, and not what the chain stores.

## Worked example

**(a) Handshake sizes.** The measured hello grew from 267 bytes (classical X25519 only) to **2,670 bytes** when ML-KEM-768 was added; the server welcome from 410 to **2,630 bytes**; `finish` is unchanged. The arithmetic is mostly hex: a 1,184-byte ML-KEM key is 2,368 hex characters, a 1,088-byte ciphertext 2,176, and each 32-byte key or nonce 64. `HANDSHAKE_MAX` stays 8,192, leaving about 5.5 KB headroom.

**(b) One session frame.** A 59-byte JSON body at sequence 1: payload length $8 + 59 + 16 = 83$; with the 4-byte prefix the frame is 87 bytes. Nonce $= \texttt{00000000} \,\|\, \texttt{0000000000000001}$. AAD $= 19 + 32 + 8 = 59$ bytes. Without the key, the body and even the string `"type"` are not recoverable — the claim is exactly as strong as "the attacker does not have the session key".

**(c) Budget arithmetic.** An 8-transaction block costs 8 units and fits the node-wide burst of 8 units per 10 s; a second block in the same 10 s is throttled with "retry shortly", and 8 units recover in 10 s at 0.8 units/s. Six 8-unit blocks per minute is the node-wide ceiling; a single peer gets half that rate.

## Exercises

1. List the eight block checks in order and say which need a proof verification.
2. A block at target $2^{50}$ arrives with the wrong parent hash. At which step is it refused, and how much CPU did it cost?
3. Explain optimistic relay in two sentences, including one harm it accepts.
4. Construct the nonce and AAD for sequence 5, with byte lengths. Why is the sequence in both?
5. How many 8-transaction blocks can one peer get verified per minute, given its 8-unit burst per 20 s and 0.4 units/s refill? (Ignore the node-wide budget.)
6. Run `python -m pytest -q -o addopts="" tests/test_testnet_transport_encryption.py tests/test_testnet_pq_transport.py` and then `python -m pytest -q -o addopts="" tests/test_testnet_sync_redesign.py` from `C:\Radix`. Report the counts and name one property each suite demonstrates.

## Answers

1. Version, limits, height, parent, target, proof of work, timestamp, apply+state root. The first seven are header-only; only step 8 decodes proofs and verifies signatures, which is why it is last.
2. Step 4, the parent check: 32 bytes compared, no transaction or proof decoded.
3. Relaying after verify cost about 13.7 s per hop on a 50-node line against a 6 s block target, so a block whose cheap header/target/PoW/parent checks pass is announced before its transactions are verified. Harm accepted: a block with invalid transactions can propagate before every node rejects it, bounded by size and rate limits and with the sender penalised.
4. Nonce = 4 zero bytes + `u64be(5)` = 12 bytes; AAD = 19-byte label + 32-byte transcript + 8-byte sequence = 59 bytes. The sequence is in the nonce for keystream uniqueness under the key and in the AAD so the cleartext counter cannot be altered without failing the tag.
5. Burst 8 units per 20 s and refill 0.4 units/s = 24 units per 60 s; total 32 units per minute, i.e. 4 blocks of 8 units (the initial burst covers 8 and the minute's refill 24).
6. The transport suite should report 9 passes, the PQ suite 15, and the sync-redesign suite its own count. Properties: a passive observer cannot read a body or its type; a captured frame is refused in another session; headers-first sync verifies headers before fetching bodies and decides on delivered work.

## Where this lives in the code

- `radix_testnet/node.py` — `Node`, HTTP handler, `/api` and `/rpc/v1` route tables, `verify_queue`, budgets (`PEER_VERIFY_BURST`, `PEER_MESSAGE_BURST`, `PEER_DATA_BURST_BYTES`, `VERIFY_QUEUE_MAX`, `SEEN_TXS_MAX`), `sync_from`, `broadcast_block`.
- `radix_testnet/p2p.py` — `handshake_client`, `handshake_server`, `Session` send/receive, `PROTOCOL_VERSION = 5`, the hybrid handshake and AEAD frame codec.
- `radix_testnet/miner.py` — `mine_once`, `mine_forever`.
- `radix_testnet/chain.py` — `append`, `submit`, `admit`, `next_target`.
- Docs: `docs/WIRE-PROTOCOL.md`, `docs/TRANSPORT-ENCRYPTION.md`, `docs/GOSSIP.md`, `docs/N-10-SYNC.md`, `docs/N-8-DOS-HARDENING.md`, `docs/vectors/wire-v5.json`.
- Tests: `tests/test_testnet_transport_encryption.py`, `tests/test_testnet_pq_transport.py`, `tests/test_io_fuzz.py`, `tests/test_testnet_gossip.py`, `tests/test_testnet_sync_redesign.py`, `tests/test_testnet_dos_hardening.py`, `tests/test_testnet_peer_dos.py`.

## Checkpoint

1. Why is the payload of a block checked after its header, and which check is the expensive boundary?
2. What does an optimistically relayed block already prove before announcement, and what does it not?
3. Name the three handshake messages, the two shared secrets behind the hybrid key, and the two inputs HKDF gets besides the secret.
4. Why is there no downgrade path, and what would go wrong if there were?
5. State the strongest honest claim you can make about the transport, and the C-14 reason you cannot make it stronger.
