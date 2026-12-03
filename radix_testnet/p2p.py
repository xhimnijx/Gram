"""A deliberately minimal peer-to-peer layer: make two nodes agree, over an encrypted channel.

What this is
------------
Framed, length-prefixed messages over TCP. Before any business message is exchanged the two
nodes run a signed handshake in which each side proves possession of its long-term Ed25519
**node key** and they agree an ephemeral **hybrid X25519 + ML-KEM-768** session key. Every
message after the handshake is sealed with **AES-256-GCM** under a direction-specific key
derived from that hybrid secret, so it is attributable to the peer whose handshake produced
the session and *unreadable to anyone else*: a passive observer sees a length, a cleartext
sequence number and ciphertext, not the message type, a block or a transaction. Each
ciphertext is bound to its sequence number and to its session, so a captured frame cannot be
replayed -- neither later in the same session nor into another one. A node is identified by
its public key; when the node is configured with an allowlist of keys, a peer key that is
not on it is refused.

Why the key exchange is hybrid (PLAN C-14)
------------------------------------------
The chain's signatures are post-quantum (module-lattice ring signatures), but before C-14
the transport's session key came from X25519 alone. An adversary who recorded a handshake
could recover that session key with a future quantum computer. The hybrid handshake
therefore combines two independent key exchanges and derives the session key from both:

* **X25519** -- cheap, classical and conservative: secure unless elliptic-curve discrete
  logarithm becomes practical;
* **ML-KEM-768** (FIPS 203) -- a module-lattice key-encapsulation mechanism, believed
  secure against a quantum adversary.

The session keys are HKDF-SHA256 over the *concatenation* of both shared secrets, salted
with the signed transcript, so they are secret as long as **either** primitive holds. That
is the standard hybrid construction: it does not assume the new KEM is sound and it does
not drop the classical assumption, it removes the single point of failure. The ML-KEM
public key and ciphertext are part of the transcript both Ed25519 signatures cover, so an
on-path attacker who alters either one invalidates a signature instead of silently
steering the session key; and because a peer that does not offer the hybrid suite is
refused, the property cannot be negotiated away. The AEAD keys of N-3 are derived from the
same hybrid secret with the same HKDF (one per direction), so the confidentiality of the
traffic inherits the same property: an observer who records a handshake cannot read it
later unless *both* X25519 and ML-KEM-768 fall.

What this is NOT
----------------
- **Not a network with mature discovery.** PLAN N-5 added inventory relay (a block or a
  transaction is announced, a peer asks for what it lacks, and the body is pushed, so a
  chain of nodes propagates without every node talking to every other one). PLAN N-6 adds
  the *address* layer: DNS/static seeds, a persisted peer store and one-hop address gossip,
  with bucket-diverse outbound selection as the eclipse defence. What it still is not: a
  DHT, a mature peer-exchange with per-peer state, or a network with a launched seed -- the
  DNS seed list in this build is empty because there is no launched network, and the
  mechanism is exercised with an injected resolver and loopback listeners. See the
  "Address discovery" section below and `docs/N-6-DISCOVERY.md`. A node still trusts whoever
  it connects to *as an identity* and adopts their chain only if the chain carries more
  work; discovery changes which peers a node sees, never what a peer must prove.
- **Not TLS, not Noise, and not traffic-analysis resistant.** The session is encrypted with
  AES-256-GCM using a hand-rolled frame format: a handful of standard primitives used
  correctly and explained below, not a standard protocol with a decade of interoperability
  testing and side-channel analysis. Frame *lengths*, their timing and their direction stay
  visible, there is no padding, and the handshake itself is cleartext JSON (it carries only
  public keys, nonces and signatures). See `docs/TRANSPORT-ENCRYPTION.md` for the precise
  claim and its limits.
- **Not rekeyed.** The session keys live exactly as long as one connection. Connections here
  are request/response and short-lived; a long-lived streaming session would need a rekey
  rule, which this protocol does not have.
- **Not fork resolution.** A genuine fork (two chains of equal or greater work that
  diverge below the tip) is detected and refused, not reconciled. Reconciliation needs
  an undo journal that the chain does not have. `docs/CONSENSUS.md` §6 specifies fork
  choice by cumulative work; this implements the comparison and the linear case, and the
  divergence case fails loudly.
- **Not a consensus change.** Difficulty is constant, so "cumulative work" is exactly
  the height today. The comparison is written in the general form so that adding a
  difficulty target later does not need this file rewritten.
- **Not the old shared-password model.** Until N-2, "authentication" was one HMAC key
  shared by every node: any holder could speak as any peer, the bytes were replayable
  across nodes, the server signed error replies for unauthenticated peers, and a captured
  message was a ~150k-guesses/s/core offline dictionary target. That model is gone; see
  the protocol section below for what replaced it and why the old attacks fail.

Transport encryption, protocol version 5 (PLAN N-3; renumbered by PLAN N-10)
-----------------------------------------------------------------------------
The frame format, cipher, nonce rule and handshake below are the ones PLAN N-3 introduced as
protocol 4, unchanged. PLAN N-10 renamed the whole protocol to **5** because it replaced the
chain-catch-up messages (see "Chain sync, protocol 5" below); a v4 node is refused by number in
the handshake. The `v4` domain separators were bumped to `v5` with the number, so no v4 frame,
signature or transcript can be reinterpreted as v5.
Handshake frames are cleartext JSON: they carry only public keys, nonces and signatures, and
they are what *creates* the session. Everything after the handshake uses this frame:

    4-byte big-endian length | 8-byte big-endian sequence | AES-256-GCM ciphertext | 16-byte tag

The length prefix counts the sequence field and the ciphertext, so the framing of v1-v3 is
still readable and a peer can still tell where one frame ends; everything inside it is not.
The whole body -- including its ``type`` -- is encrypted, which is what N-3 asks for: an
observer cannot even see which message kinds are flowing.

**Why AES-256-GCM.** It is the AEAD with the widest independent review, it has a 128-bit tag
and a 128-bit key, and the platforms this prototype targets accelerate it in hardware (AES-NI
on x86-64, the ARMv8 crypto extensions), so the confidentiality is cheap enough to be the
default rather than an option. ChaCha20-Poly1305 is the right choice for platforms without
AES hardware, but this codebase already uses AES-256-GCM for note-hint sealing
(`radix_testnet/stealth.py`), so picking it keeps one cipher, one dependency and one set of
timing assumptions instead of two.

**Nonce rule.** The 12-byte AES-GCM nonce is the 8-byte big-endian sequence number,
zero-extended, so it is the 12-byte big-endian encoding of the counter. It cannot repeat
under a key: each key is used for exactly one direction of exactly one connection (fresh
ephemerals per connection, HKDF info ``c2s``/``s2c``), the counter starts at 1 and increases
by exactly one, and the receiver refuses any sequence number that is not exactly the next
one. Nothing is random, so there is no collision to bound; a repeated nonce would be a
counter bug.

**Associated data.** ``"radix/p2p/frame/v5\\x00" || transcript || sequence``. The transcript
is the SHA-256 both handshake signatures cover, so the ciphertext is bound to this session
(and through it to both identities, both ephemeral keys, both nonces and both KEM values);
the sequence number is bound too, so the cleartext counter in the header cannot be altered
without failing the tag. A captured frame replayed into another session fails the AEAD check
(no plaintext is released before the tag verifies), and a captured frame replayed within the
same session is refused by the counter check **before any decryption is attempted**.

**What the version bumps invalidate.** A v5 node cannot talk to a v1, v2, v3 or v4 node, and the
handshake refuses the wrong version **by number, before it signs or parses any session
frame** -- v1 and v2 (the shared-password transport and the classical X25519-only handshake),
v3 (authenticated but unencrypted frames with a MAC) and v4 (the N-3/N-5 era) are all refused,
with no downgrade path: a fallback would be a way for an on-path attacker to strip either the
post-quantum key exchange (C-14) or the encryption (N-3). Both nodes must be upgraded together.
Tooling that read v3 session frames as ``{"type": ..., "seq": ..., "mac": ...}`` is invalidated:
after the handshake the wire is no longer JSON, and `encode_frame`/`read_frame` are now only the
handshake codec. **PLAN N-10 additionally invalidates** the whole-chain `getchain` message (now
bounded to a small chain, see below), block bodies being push-only, and the v4 sync flow: a v4
node cannot sync from a v5 node at all, by version. What is *not* invalidated: the length-prefix
framing, `HANDSHAKE_MAX`, `MAX_MESSAGE`, the handshake's shape, node keys and allowlists, the
on-disk formats, and the inventory/relay messages N-5 introduced. A session frame costs 24 bytes
more than the v3 one (8-byte sequence, 16-byte tag).

Wire protocol, version 5 (***breaking change***)
------------------------------------------------
The handshake is the v3 hybrid handshake with the version number and every domain separator
bumped (so no v3 or v4 signature, transcript or key can be reinterpreted as v5). A v5 node
refuses a peer that does not offer the hybrid key exchange, and there is no downgrade path: a
protocol with a fallback to classical X25519 or to plaintext frames would be a protocol whose
post-quantum or confidentiality property an on-path attacker could strip. As with every
earlier wire change, both nodes must be upgraded together.

Handshake (all frames are cleartext JSON, capped at `HANDSHAKE_MAX` because a stranger cannot
make this node read a 64 MiB body before it has proved anything). The client's ML-KEM public
key and the server's ML-KEM ciphertext are part of the signed transcript, and the
ciphertext's exact 1,088-byte length is checked on arrival:

    client -> server  {"type": "p2p.client", "proto": 5, "kex": "x25519-mlkem768",
                       "identity": <hex 32>, "ephemeral": <hex 32>,
                       "mlkem": <hex 1184>, "nonce": <hex 32>}
    server -> client  {"type": "p2p.server", "proto": 5, "kex": "x25519-mlkem768",
                       "identity": <hex 32>, "ephemeral": <hex 32>,
                       "kem_ciphertext": <hex 1088>, "nonce": <hex 32>,
                       "signature": <hex 64>}
    client -> server  {"type": "p2p.finish", "signature": <hex 64>}

The transcript is `SHA-256(protocol || kex suite || identities || ephemeral keys ||
nonces || ML-KEM public key || ML-KEM ciphertext)`; each signature is Ed25519 over a
role-labelled transcript. The server signs its own hello only *after* it has checked the
client key against its allowlist and encapsulated to the client's ML-KEM public key; the
client verifies that signature (which is what authenticates the ciphertext) before sending
its own. A failed handshake is answered with an **unsigned cleartext** `p2p.refused` frame --
this node never signs a reply to a peer it has not authenticated (the old code signed errors
for strangers, which handed an on-path attacker valid node-signed bytes to replay). A
refusal *after* the handshake is encrypted under the session like any other frame.

The receiver refuses, in order: a frame too short to be an encrypted frame, a sequence
number that is not exactly the next one, a tag that does not verify, a decrypted refusal
(raised, never returned to business code as if it were the peer's answer), a handshake type
on an established session, and a body that is not a JSON object with a string type. `mac` is
gone: the AEAD tag is the one and only authentication check on a session frame, so there are
not two authentication paths that could disagree.

Gossip relay (PLAN N-5; protocol 5 since N-10)
----------------------------------------------
The transport above is **unchanged**: every message below is a session frame sealed by
`Session.send` and opened by `Session.receive`, under the same AEAD key, nonce rule,
sequence check and refusal contract. There is one framing and one authentication path, and
this section adds message *types*, not bytes on the wire. N-5 introduced these as v4 message
types without changing the transport; N-10's protocol bump moved the number to 5 for the sync
change below. A node that does not understand a type answers with a transport-level `error`;
the announcer falls back to the direct `block`/`tx` push it sent before N-5. **What a v4 node
cannot do with a v5 node:** connect at all (the version is refused), so the mixed-network
fallback N-5 described no longer applies across the v5 boundary.

The relay is inventory-based, because pushing every block and transaction to every peer does
not extend past one hop and duplicates work on a network:

    inv         blocks: [block hash hex], txs: [txid hex]     (announce what we have)
                -> getdata  (the receiver's list of what it lacks, empty when it has it all)
    getdata     blocks: [], txs: [txid hex]                   (ask a peer for transaction bodies)
                -> data     (the bodies it has; missing names the rest)
    getmempool  (empty)                                       (what is pending at the peer?)
                -> mempool  (pending tx ids, capped)
    block       block: wire dict                              (push one block body)
                -> ok (+ known: true when it was already held) / error
    tx          payload: wire dict                            (push one transaction body)
                -> ok (+ known: true) / error

A node announces inventory once, for a block or transaction it has just accepted; the peer
answers with a `getdata` naming only what it lacks, and the announcer pushes exactly those
bodies over the same session (a connection carries more than one request, which is what the
per-direction sequence counter was built to count). A node that already holds an item does not
ask for it again and does not re-announce it, so a flood carries each item across each edge at
most once and the person in the middle admits it once.

Every field a peer can make this node act on is bounded **before** the work, by a protocol
constant rather than by what the message claims: at most `INV_MAX_BLOCKS` hashes and
`INV_MAX_TXS` ids per announcement, at most `GETDATA_MAX_BLOCKS` block hashes and
`GETDATA_MAX_TXS` ids in one `getdata`, at most `GETDATA_MAX_BYTES` of bodies served per
request, and at most `MEMPOOL_SYNC_MAX` ids in a `mempool` reply. An over-limit message is
refused by name; it is not truncated silently. Blocks are announced and pushed for relay, and
a **sync pull** may also fetch block bodies by height over `getdata` (PLAN N-10, below), which
is what makes a bounded incremental chain sync possible. The receiver of an `inv` keeps no
state pending a body (a peer that announces and then sends nothing simply costs one `getdata`
reply), so a peer cannot make this node wait for a body it never sends. Serving inventory is
metered by the node (a token bucket for `getdata`, bounded seen-sets for dedup); the exact
bounds live in `radix_testnet/node.py` and `docs/GOSSIP.md`.

The **transport itself** is bounded too (PLAN N-11). `MAX_MESSAGE` is the protocol-5 framing
ceiling, but no protocol-5 message can legitimately be near it: `Session.receive` refuses any
frame over `MAX_SESSION_MESSAGE` (16 MiB) at its length prefix, before one payload byte is
allocated, and refuses a message whose JSON structure would decode to more than
`MAX_DECODE_TOKENS` values before `json.loads` builds the object graph. One peer message
therefore cannot make this node allocate more than `MAX_MESSAGE_MEMORY_BOUND` (measured, not
assumed -- see `docs/N-11-MEMORY.md` and `experiments/n11_memory.py`). The 64 MiB single-message
path that `getchain` used before N-10 is gone twice: the whole chain is no longer a message, and
a frame that size is now refused by the receiver.

Chain sync, protocol 5 (PLAN N-10)
----------------------------------
The old way to catch up was one `getchain` message carrying the whole chain. A chain is capped
at `MAX_MESSAGE` (64 MiB) and a one-transaction block is ~56 KB of wire, so a new node could not
sync a chain older than ~1,201 blocks -- a measured showstopper (`docs/HARDWARE.md`). N-10
replaced that path with two primitives used in sequence, each bounded per message:

    getheaders  start: <height>, count: <n>     (ask for up to n headers from `start`)
                -> headers  headers: [header wire dict], height: <peer height>, more: bool
    getcheckpoint  (empty)                      (ask for the peer's signed checkpoint)
                -> checkpoint  checkpoint: <state dict or null>, height: int, reason: str
    getdata     blocks: [<height>, ...]         (ask for block bodies by height)
                -> data     blocks: [block wire dict], missing: [<height>, ...]
    getchain    (empty)                         (bounded: a small chain, one round trip)

A **header** is the block header as its own message: `version`, `height`, `previous`, `anchor`,
`nonce`, `timestamp`, `target`, `coinbase`, `transaction_root`, `state_root`. It carries the
transaction root explicitly (a block header commits to it, and the node's `Block.header()`
derives it from the transaction list), so a peer can verify the header's hash, proof of work,
target and timestamps without any body. `getheaders` is answered for at most
`SYNC_HEADER_MAX` headers per message, each `getdata` for at most `GETDATA_MAX_BLOCKS` heights
and `GETDATA_MAX_BYTES` of bodies. A node that has more to send is asked again; nothing is
silently truncated (an over-limit request is refused by name).

The sync is **headers first**: fetch headers, verify the chain (parent links, version, required
target, proof of work, median timestamp, future drift), and only then fetch bodies for the
blocks whose headers were verified. A peer that lies about its height, serves headers that do
not link, or serves fewer than it advertised is detected before any body is fetched, and the
amount fetched is bounded by the advertised height and by a per-call cap. Bodies served for a
pull are verified against the header hash they must have, so a peer cannot substitute a
different block; the bodies are then validated through `Chain.append` exactly like a pushed
block.

**`getchain` is no longer a whole-chain message.** It survives only as a bounded small-chain
convenience (at most `GETCHAIN_MAX_BLOCKS` blocks and `GETCHAIN_MAX_BYTES` of wire), and it
refuses by name, naming `getheaders`, rather than serving a big chain. The sync uses it only
when the peer's advertised chain fits in that bound; otherwise it uses the batched messages
above. The 64 MiB single-message path, and with it the ~1,201-block sync ceiling, is gone.

**Checkpoint sync.** A peer may serve its latest checkpoint (`getcheckpoint`) and the receiver
may start from it instead of replaying from genesis -- but only through `checkpoint.replay_from`,
which re-verifies the checkpoint (signatures, state root, supply accounting), rejects a suffix
block that fails any ordinary rule, and validates every suffix block through `Chain.append`.
An **unsigned** snapshot is never adopted: the tip's `state_root` commits to the notes and spent
tags but not to the treasury, immature rewards, ring-pool tail or the supply counters
(AUDIT-2 I-1), so an unsigned snapshot is a claim a receiver cannot verify. A signed checkpoint
whose signatures do not verify against the receiver's configured signer set is refused, and the
sync falls back to the full validated replay. The header chain is still fetched and verified, so
the checkpoint's block hash is pinned to a proof-of-work chain from the receiver's own genesis;
the signature authenticates the state that hash commits to, and the header chain is what makes
the suffix's difficulty and timestamp rules checkable. See `docs/N-10-SYNC.md`.

Key material
------------
The node key is long-term and stored in the node's data directory (`node.key`, written
0600 where the platform has POSIX modes). The session keys -- one AES-256-GCM key per
direction -- are ephemeral and live only as long as one connection: every connection
generates a fresh X25519 key pair *and* a fresh ML-KEM-768 key pair, neither of which is
persisted or reused. See `NodeKey` for the on-disk format and `radix_testnet/node.py` for
where the file is created.

The honest summary: two nodes can reach the same tip over a **confidential, replay-resistant**
post-quantum-hybrid session; a chain that *forks* is rejected rather than resolved; a peer is
an identity rather than a password; and the traffic is encrypted with a standard AEAD but not
with a standard protocol -- frame lengths and timing are still visible, there is no rekeying,
and the composition has not been independently audited.
"""

from __future__ import annotations

import collections
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import tempfile
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .permissions import ensure_private_directory

#: A frame is a 4-byte big-endian length followed by that many bytes. In protocol 5 those
#: bytes are UTF-8 JSON for a handshake frame and ``sequence || AEAD ciphertext`` for a
#: post-handshake ``Session`` frame.
#:
#: `MAX_MESSAGE` is the **protocol 5 framing ceiling** and is part of the v5 wire contract
#: (`docs/vectors/wire-v5.json`); a length prefix above it is refused before any payload is
#: read. It is not the bound a node applies to its own memory: PLAN N-11 added
#: `MAX_SESSION_MESSAGE` (16 MiB), which `Session.receive` uses because no protocol 5 message
#: can legitimately be larger than roughly 8 MiB. See the "one session frame's memory"
#: section below.
HEADER = struct.Struct(">I")
MAX_MESSAGE = 64 * 1024 * 1024

#: A session frame's cleartext sequence number and its AES-GCM tag. The length prefix counts
#: both, so the framing survives in cleartext while the body does not.
SEQUENCE = struct.Struct(">Q")
SEQUENCE_BYTES = SEQUENCE.size

#: AES-256-GCM (NIST SP 800-38D): 12-byte nonce, 16-byte tag, 32-byte key. The tag is the only
#: authentication check on a session frame; there is no second MAC.
AEAD_NONCE_BYTES = 12
AEAD_TAG_BYTES = 16
AEAD_KEY_BYTES = 32

#: Per-frame wire overhead over the plaintext body: sequence number plus tag.
FRAME_OVERHEAD = SEQUENCE_BYTES + AEAD_TAG_BYTES

#: Nothing before the handshake completes may exceed this. Authentication belongs before
#: the first large read, not after it: the audit measured a 64 MiB body read and parsed
#: before the HMAC was checked (H-2).
#:
#: The hybrid exchange has to fit: the largest pre-authentication frame is the client
#: hello (2 * 1,184 hex chars for the ML-KEM public key plus ~300 bytes of identities,
#: X25519 key, nonce and envelope, about 2.7 KiB), and the welcome adds the 1,088-byte
#: ciphertext (2,176 hex chars) instead of the public key, also about 2.6 KiB. Both are
#: well under this cap, and the 128-hex-character Ed25519 signatures travel in the same
#: frames (the server's in the welcome, the client's in the small finish frame).
HANDSHAKE_MAX = 8 * 1024

#: The protocol version. Bumping it is a breaking wire change: a node of a different
#: version must be refused rather than guessed at. Version 4 added AES-256-GCM to the
#: post-handshake frame (PLAN N-3). Version 5 (PLAN N-10) replaced the whole-chain `getchain`
#: catch-up path with bounded headers-first sync: `getheaders`/`headers`, block bodies over a
#: `getdata` pull, `getcheckpoint`/`checkpoint`, and a bounded `getchain`. Every domain
#: separator below is bumped with it, so no v4 frame, signature or transcript is reinterpreted.
PROTOCOL_VERSION = 5

#: The only key-exchange suite in protocol 5: X25519 combined with ML-KEM-768. The field
#: exists so a peer can *state* its offer and be refused explicitly; it is never
#: negotiated. See the module docstring and `_require_hybrid_kex`.
HYBRID_KEX = "x25519-mlkem768"

# --------------------------------------------------- gossip inventory (PLAN N-5)
#
# These are **protocol** limits, not node policy: they bound what one message can make the
# receiver do, they are checked before any work on peer input, and exceeding one is a
# refusal by name (never a silent truncation). The dedup-memory bounds (seen sets) are node
# policy and live in `radix_testnet/node.py`; see `docs/GOSSIP.md` for both and for why the
# transport itself did not need a version bump.

#: A block hash or transaction id is 32 bytes, carried on the wire as 64 lowercase hex
#: characters. The inventory messages name items by hash/id rather than by index or height,
#: so an announcement cannot be confused with a different chain's block.
INVENTORY_HASH_BYTES = 32

#: How many inventory entries one `inv` announcement may carry, per category. A node that
#: wants to announce more sends more announcements; a single message cannot make the
#: receiver hash-check, look up or remember an unbounded list.
INV_MAX_BLOCKS = 64
INV_MAX_TXS = 256

#: How many items a node will ask for in one `getdata` request (and therefore how many it
#: will accept back in one `data` reply). A peer that announces more than this is asked for
#: the rest on a later exchange, so one announcement cannot trigger an unbounded fetch.
#:
#: PLAN N-10 lifted this from 16 for the block-body pull: a chain sync asks for block bodies
#: by height in batches, and 16 was an arbitrary ceiling that made a catch-up need one round
#: trip per 16 blocks. The count cap alone still does not bound a reply -- `GETDATA_MAX_BYTES`
#: is the real bound for bodies -- so a larger batch cannot make one message unbounded.
GETDATA_MAX_BLOCKS = 64
GETDATA_MAX_TXS = 128

#: The largest number of body bytes one `getdata` request may be answered with. Entry caps
#: alone are not enough: a block body is allowed to be `MAX_BLOCK_BYTES` and a transaction
#: payload is dominated by its ~30,000-character base64url proof and 1,024 ring references
#: (about 109 KB for a 2-in/2-out spend), so a count bound
#: still permits a multi-megabyte reply. The rest is reported as `missing`; the requester
#: asks again for it.
GETDATA_MAX_BYTES = 4 * 1024 * 1024

#: How many pending transaction ids a `mempool` reply may carry. The chain's own mempool cap
#: is `chain.MEMPOOL_MAX` (64) today, so this is well above what an honest peer returns; it
#: exists so the bound is the protocol's and not an assumption about the peer's policy.
MEMPOOL_SYNC_MAX = 256

# --------------------------------------------------------------- chain sync (PLAN N-10)
#
# These bound the catch-up messages added by N-10. Like every other protocol cap they are
# checked on the incoming message BEFORE any lookup, serialisation or allocation whose size
# the peer chose, and an over-limit request is refused by name (never truncated silently).

#: How many headers one `headers` reply may carry. A header is ~4.6 KB of wire JSON (the
#: coinbase key is 2,048 bytes, hex-encoded), so 256 is about 1.2 MB: well under a block
#: body's 64 MiB-class message and small enough that a peer cannot make one reply enormous.
SYNC_HEADER_MAX = 256

#: The largest block count a single `sync_from` call will fetch headers for. It is the
#: per-call bound on a peer that advertises an implausible chain: the advertised height is
#: refused above this before a single header is read. At 720 blocks/day that is 1,000,000
#: blocks -- nearly four years of chain -- and it is a policy bound on one call, not a claim
#: that this implementation can hold a chain that large (it cannot; see docs/HARDWARE.md).
SYNC_MAX_HEADERS = 1_000_000

#: How many header batches one sync may make. Redundant with the height cap on an honest
#: peer, but it is the bound that holds for a peer that keeps sending valid batches forever:
#: without it a lying peer that mines headers could make the sync loop run without end.
SYNC_MAX_HEADER_BATCHES = (SYNC_MAX_HEADERS // SYNC_HEADER_MAX) + 2

#: How many body rounds (one `getdata` request each) one sync may make before naming the peer
#: broken. A real chain needs `blocks / GETDATA_MAX_BLOCKS` rounds; the slack covers a peer
#: that reports a few bodies `missing` on each pass.
SYNC_MAX_BODY_ROUNDS = (SYNC_MAX_HEADERS // GETDATA_MAX_BLOCKS) + 64

#: How long one sync request may wait for a reply. A body reply is up to `GETDATA_MAX_BYTES`
#: (4 MiB), which is ~4 s on a 10 Mbit/s link and well under this; a peer that has not
#: answered by then is treated as broken, not slow. The sync reuses ONE session for all
#: messages, so the socket timeout applies to each frame, not to the whole catch-up.
SYNC_TIMEOUT = 60.0

#: The bounded `getchain` convenience. It used to serve the whole chain, capped only by the
#: 64 MiB `MAX_MESSAGE` -- the measured showstopper (1,201 blocks max). It now serves a small
#: chain and refuses by name beyond the bound, naming `getheaders`. Blocks AND wire bytes are
#: both bounded: a 256-block chain of one-transaction blocks is ~30 MB of wire, so the byte
#: cap is what actually stops it.
GETCHAIN_MAX_BLOCKS = 256
GETCHAIN_MAX_BYTES = 512 * 1024

#: The largest checkpoint state one `checkpoint` reply may carry. A checkpoint is the whole
#: ledger state (every output key is 2 KB, hex on the wire), so this is a real bound on what a
#: peer will serve in one message; a larger state is refused by name and the sync falls back
#: to a full validated replay. Chunked snapshot transfer is NOT implemented -- see
#: docs/N-10-SYNC.md, "what is not done".
CHECKPOINT_MAX_BYTES = 8 * 1024 * 1024

#: The checkpoint state's signature field covers the checkpoint digest, so a `checkpoint`
#: message is the same JSON object the checkpoint file holds. That is why the cap above is
#: compared against the encoded size BEFORE the reply is sent.
#
#: PLAN N-11 also uses it as the **memory** bound for the node's own checkpoint: a snapshot
#: larger than this can never be served to a peer, so the node refuses to take one (the
#: snapshot path is a whole-ledger serialisation) and never holds more than this much encoded
#: state in the checkpoint slot. See `radix_testnet/node.py` and `docs/N-11-MEMORY.md`.

# --------------------------------------- one session frame's memory (PLAN N-11)
#
# `MAX_MESSAGE` above is the protocol-5 **framing** ceiling: a length prefix above it is
# refused before any payload is read. It is not a bound on what one message costs in memory,
# and no protocol-5 message can legitimately be anywhere near it. The three constants below
# are the receiver's memory bounds -- policy, not a wire change, exactly like the N-8 budgets:
# a peer that sends a conforming message never sees them, and a peer that sends something no
# v5 message shape can be is refused by name before the memory is allocated.

#: The largest frame this node will read or write after the handshake.
#:
#: Derived, not guessed: the two largest legal messages are a `checkpoint`
#: (`CHECKPOINT_MAX_BYTES` = 8 MiB, the whole ledger state in one message) and a `data` body
#: reply (`GETDATA_MAX_BYTES` = 4 MiB of decoded bodies, up to ~2x that on the wire because a
#: block's 2,048-byte coinbase key is hex). **16 MiB is 2x the largest frame the protocol can
#: actually produce.** The measured largest legitimate frame in N-11 was a full `data` reply at
#: 3.96 MiB of wire on a real one-transaction-per-block chain.
#:
#: A peer that announces a bigger frame is refused at the length prefix, before one byte of
#: payload is read -- so the historical 64 MiB `MAX_MESSAGE` path now costs a node **nothing**
#: to refuse (N-11's done-when). The framing constant is unchanged because it is part of the
#: v5 wire contract (`docs/vectors/wire-v5.json`); this is the tighter limit the receiver
#: applies to frames, and it refuses no honest v5 peer.
MAX_SESSION_MESSAGE = 16 * 1024 * 1024

#: The most JSON structural bytes one message may contain, checked **before** `json.loads`.
#:
#: This is the bound that makes a maximum-size message safe. `json.loads` builds a Python
#: object graph whose size is bounded by the number of JSON *values*, not by the number of
#: bytes: N-11 measured a 64 MiB message of `{"a":1},` tokens decoding to **1,539 MiB** of
#: Python objects (25x), and a 16 MiB one to 400 MiB (25x). A peer could trigger that with one
#: frame. A cheap pre-scan counts the four characters that can introduce a value (`:`, `,`,
#: `[`, `{`) with C-speed `count` passes and refuses the message before the graph exists.
#: Each counted character bounds at most one list entry or object entry, whose worst-case
#: Python cost is about 112 bytes, so an accepted message's graph is bounded by roughly
#: `MAX_DECODE_TOKENS x 112` bytes whatever its wire bytes say.
#:
#: Set from the largest legitimate message: a full `GETDATA_MAX_BYTES` body reply measured
#: 79,628 structural bytes on a real chain (3.96 MiB of wire), so this is 3.1x that. A message
#: over it is refused by name; it is not truncated.
MAX_DECODE_TOKENS = 250_000

#: The largest `recv` this transport asks the socket for at once.
#:
#: CPython allocates the full requested size of `recv(n)` before the kernel fills it, so
#: `recv(64 MiB)` on a peer that then stalls would pin that much process memory for one
#: connection with nothing received. Reading in `READ_CHUNK` steps means a stalled peer can
#: pin only the bytes it actually sent, while a completed frame is still one contiguous buffer.
READ_CHUNK = 256 * 1024

#: The four JSON characters that can each introduce at most one value / list entry / object entry.
_STRUCTURAL_BYTES = (b",", b":", b"[", b"{")

#: The most memory **one received message** can make this node allocate, as a stated bound.
#:
#: This is what PLAN N-11's done-when is asserted against, by measuring a node's RSS around a
#: hostile request rather than by reading the code
#: (`tests/test_n11_memory_bounds.py::test_a_peer_cannot_make_the_node_allocate_over_the_bound`).
#: It bounds the three stages, none of which are live at the same time for the same bytes:
#:
#: * the received frame and its decrypted plaintext: at most ``2 * MAX_SESSION_MESSAGE``.
#:   N-11's `Session.receive` drops the frame before the UTF-8 text exists;
#: * the decoded Python object graph: at most ``MAX_DECODE_TOKENS`` values, worst case about
#:   112 bytes each (a one-key dict measured 184 bytes for the dict plus its slot, ~64-96 bytes
#:   per counted structural character);
#: * one copy of the JSON text the parser reads: at most ``MAX_SESSION_MESSAGE``;
#: * one re-encoding of an accepted body by the node's own code (`Block.from_wire` /
#:   `transaction_key` / the queue's byte accounting), bounded by the frame it came from.
#:
#: ``2*16 + 16 + 16 = 64 MiB`` is above the sum of the stages that can overlap, and **43.6 MiB
#: is the measured worst** (a hostile `tx` body that reaches the verification queue, in
#: `experiments/n11-results/memory.json`). The statement is deliberately above the measurement
#: so the test asserts a bound rather than a regression pin that has to be edited whenever an
#: allocator changes.
MAX_MESSAGE_MEMORY_BOUND = 64 * 1024 * 1024

# ------------------------------------- peer scoring, bans and limits (PLAN N-7)
#
# N-8 bounded what ONE message costs and how much WORK one peer may ask for; N-11 bounded what
# one message makes the node ALLOCATE. Two holes were left open, and both are named in the N-8
# and N-11 documents: (a) the aggregate across concurrent connections -- 64 connections x one
# 64 MiB per-message bound is unbounded in aggregate -- and (b) identity-based consequences: a
# peer that misbehaves is refused per message but is not remembered as bad.
#
# This section closes both. The numbers, and what each prevents, are stated here rather than
# only in the doc:
#
# * `NODE_INBOUND_INFLIGHT_BYTES` -- the node-wide cap on inbound bytes a peer has DECLARED and
#   the node has charged before reading them. Sum over every live connection of "frame size
#   already announced" <= this. A connection may not read a frame unless it can reserve the
#   whole declared size, and the reservation is held until the reply to that message has been
#   sent (the decode graph and the handler's view of it live inside the charge). 64 MiB is one
#   `MAX_MESSAGE_MEMORY_BOUND`, so the guaranteed aggregate is "the node never holds more
#   declared inbound bytes than the stated per-message bound" -- N-11's 64 x 64 MiB gap, closed.
# * `PEER_INBOUND_INFLIGHT_BYTES` -- one identity's share: a single key (or a single compromised
#   key, or one buggy peer) cannot reserve the node-wide budget and starve every other peer.
#   16 MiB is one maximum frame, so an honest peer can still send the largest legal message.
# * `NODE_INBOUND_MEMORY_BOUND` -- the stated RSS bound the test asserts against. The measured
#   per-message cost of an ACCEPTED message was 2.05x its frame (N-11: 32.87 MiB for 16 MiB),
#   and the inbound charge is the declared frame, so 3x the byte budget is above any measured
#   peak; it is a bound with margin, not a regression pin (same convention as N-11's 64 MiB).
# * `INBOUND_MAX_PER_IDENTITY` / `INBOUND_MAX_PER_PREFIX` -- the per-identity and per-prefix
#   slices of the listener's total connection cap (`node.MAX_PEER_CONNECTIONS`). Per identity
#   prevents "one attacker key takes every slot"; per prefix uses the N-6 `address_bucket`
#   (/16 for IPv4, /32 for IPv6) so a single hosting prefix cannot either. The prefix rule can
#   deny an honest peer that shares a prefix with an attacker -- that is the cost, stated in
#   the doc -- but it cannot deny peers OUTSIDE that prefix, which is the property that matters.
#
# The scoring rules live at the bottom of this file (`PeerScoring` / `BanStore`); `docs/N-7-
# PEER-SCORING.md` states, for every rule, WHO controls its evidence.

#: Inbound frames in flight (declared bytes, summed over all connections). N-11's §7 gap.
NODE_INBOUND_INFLIGHT_BYTES = MAX_MESSAGE_MEMORY_BOUND

#: One identity's share of the inbound in-flight budget (one maximum session frame).
PEER_INBOUND_INFLIGHT_BYTES = MAX_SESSION_MESSAGE

#: The stated aggregate RSS bound for the inbound path, asserted by an RSS measurement in
#: `tests/test_testnet_peer_scoring.py` and produced by `experiments/n7_adversarial.py`.
NODE_INBOUND_MEMORY_BOUND = 3 * NODE_INBOUND_INFLIGHT_BYTES

#: Concurrent inbound connections from ONE node key. 4 of the listener's 64 slots: an attacker
#: that owns one key can hold at most 1/16 of the connection table, so it cannot deny service
#: merely by reconnecting. An honest node makes short request/response connections; a handful
#: covers a relay acting on several items at once.
INBOUND_MAX_PER_IDENTITY = 4

#: Concurrent inbound connections from ONE network prefix (`address_bucket`: /16 IPv4, /32
#: IPv6). 8 of 64 slots. The N-6 eclipse work measured that few-prefix adversaries are the
#: realistic shape; this is the inbound version of the same bound.
INBOUND_MAX_PER_PREFIX = 8

#: Peer misbehaviour score at which the peer is banned (PLAN N-7). The units are "points", the
#: weights below are points per event, and the score decays linearly so a single glitch cannot
#: accumulate into a ban -- see `PeerScoring`.
PEER_SCORE_BAN_THRESHOLD = 100.0

#: Score points lost per second of good behaviour. A single 20-point frame violation is gone in
#: 200 s; a peer that sends one malformed frame after a network glitch is never close to a ban,
#: while a peer that keeps doing it reaches the threshold at a rate the doc states.
PEER_SCORE_DECAY_PER_SECOND = 0.1

#: Points per misbehaviour event. The categories are deliberately narrow, and the doc states
#: who controls the evidence for each:
#:
#: * ``frame`` -- a frame the peer itself sealed that violates the transport (bad AEAD tag,
#:   replay/reorder, over-limit declared length, unparseable JSON, decode-token flood, a
#:   handshake frame on a session). Evidence: bytes only that peer's session key can produce.
#: * ``message`` -- a well-sealed message whose own FIELDS violate the protocol (over-limit
#:   inventory list, non-hex hash, hash/body mismatch, unknown message type, ...). Evidence:
#:   the message's own contents; a third party cannot put them in the peer's sealed frame.
#: * ``budget`` -- the peer exhausted its OWN per-peer rate/work budget. Evidence: only that
#:   peer's own messages consume its own share; node-wide and queue-full refusals are NOT
#:   scored because other peers influence those (see `docs/N-7-PEER-SCORING.md`).
#:
#: Consensus/policy refusals (a block that does not extend our tip, a transaction the mempool
#: rejects, a proof that does not verify) are deliberately NOT scored: an honest peer on a
#: fork or with a different mempool view produces exactly those, so scoring them would let an
#: attacker who controls our view get honest peers banned.
PEER_SCORE_WEIGHTS = {
    "frame": 20.0,
    "message": 10.0,
    "budget": 2.0,
}

#: Bounded score table. Like every other per-peer table (N-6/N-8), an identity-keyed dict would
#: be a memory leak without a cap; oldest-updated entries are evicted first.
PEER_SCORES_MAX = 1024

#: How long a ban lasts. 1 hour, stated rather than "forever": a buggy or briefly hostile peer
#: recovers without operator action, and the ban survives a restart (see `BanStore`).
PEER_BAN_SECONDS = 3600.0

#: The persisted ban list: bounded, versioned, atomically written. It contains node public keys
#: and ban metadata only -- no address, no consensus state, no secret.
BAN_STORE_FILE = "bans.json"
BAN_STORE_VERSION = 1
BAN_STORE_CAPACITY = 1024

#: How long the client side waits on one *inventory* request (announce, mempool ids, body
#: fetch) before treating the peer as gone. The replies are cheap -- id lists and serialised
#: bodies -- so a peer that does not answer within this is not slow, it is broken. Deliberately
#: shorter than the 30 s default for an operator-triggered call: one stalled peer must not hold
#: a block's propagation for half a minute.
GOSSIP_TIMEOUT = 10.0

#: How long the client side waits for a peer's answer to a pushed **body** (`block` or `tx`).
#: This is longer than `GOSSIP_TIMEOUT` on purpose: the reply is sent only after the peer has
#: validated the body, and validation is a real proof check per transaction -- ~100-200 ms in
#: the shipped Rust backend, seconds in the pure-Python reference verifier, and a block may
#: carry several transactions. Bounding it at the server's own 120 s socket timeout keeps a
#: stalled peer bounded without failing an honest one that is simply slow.
GOSSIP_VERIFY_TIMEOUT = 120.0

#: The environment variable naming the node keys this node will talk to.
#:
#: A comma- or whitespace-separated list of 32-byte public keys in hex. When it is empty
#: or unset, the node runs in **open enrollment**: see `TrustPolicy`.
ALLOWED_KEYS_ENV = "RADIX_P2P_ALLOWED_KEYS"

#: The retired shared-secret variable. Read only to warn that it no longer does anything.
LEGACY_SECRET_ENV = "RADIX_P2P_SECRET"

ED25519_PUBLIC_BYTES = 32
ED25519_SIGNATURE_BYTES = 64
X25519_PUBLIC_BYTES = 32
NONCE_BYTES = 32
KEY_FILE_HEADER = "radix-testnet-node-key/1"

#: ML-KEM-768 (FIPS 203) wire sizes. The public key and ciphertext lengths are protocol
#: constants checked exactly on arrival -- the ciphertext is *not* sized by whatever the
#: peer's length prefix happens to say.
MLKEM_PUBLIC_BYTES = 1184
MLKEM_CIPHERTEXT_BYTES = 1088
MLKEM_SHARED_SECRET_BYTES = 32
X25519_SHARED_SECRET_BYTES = 32

#: The hybrid secret fed to HKDF: fixed 32-byte X25519 share then fixed 32-byte ML-KEM
#: share. The order is part of the protocol (both ends use this function).
HYBRID_SHARED_SECRET_BYTES = X25519_SHARED_SECRET_BYTES + MLKEM_SHARED_SECRET_BYTES

# v5 tags. Every domain separator is versioned so bytes made by one protocol version can
# never be reinterpreted by another.
_HANDSHAKE_TAG = b"radix/p2p/transcript/v5\x00"
_CLIENT_AUTH_LABEL = b"radix/p2p/client-auth/v5\x00"
_SERVER_AUTH_LABEL = b"radix/p2p/server-auth/v5\x00"
_SESSION_INFO_CLIENT = b"radix/p2p/c2s/v5"
_SESSION_INFO_SERVER = b"radix/p2p/s2c/v5"
_FRAME_AAD_TAG = b"radix/p2p/frame/v5\x00"


class PeerError(RuntimeError):
    """A peer was unreachable, or sent something this node will not accept."""


class PeerGone(PeerError):
    """The peer closed the connection at a frame boundary.

    A subclass rather than a plain message check, because "the peer hung up" and "the peer
    sent a frame that failed authentication" are different events: the first is how every
    successful one-shot `Peer.call` ends, the second is a refusal and must be visible.
    """


class QueueFull(PeerError):
    """Bounded work was refused before any work was done (PLAN N-8 backpressure).

    This is the *cheap* refusal: it is raised by a full queue, a byte bound, or the per-peer
    in-flight cap, before the expensive operation starts. The caller (the peer-reply path)
    turns it into an immediate ``error`` reply. It is not a ban: the item was not marked seen,
    so a later retry is accepted when the node has capacity again.
    """


class QueueTimeout(PeerError):
    """Queued work did not finish within the caller's bound.

    Kept distinct from a validation refusal: the work may still complete on the worker (the
    caller gave up waiting, it did not cancel anything), so the reply says "still queued,
    retry" rather than pretending the item was rejected.
    """


class PeerAbuse(PeerError):
    """A peer kept exceeding a bound after being refused; the transport drops the session.

    The difference from `QueueFull` matters. A single refusal is backpressure and is answered
    with an error frame; repetition at the same peer is a flood, and the honest answer to a
    flood is to stop talking to it (`p2p.Server` closes the connection after the refusal is
    sent). It is deliberately an exception the *node* raises from `handle_p2p`, because the
    node is what knows the budget history; the transport only knows how to close.
    """


class PeerViolation(PeerError):
    """The peer's own bytes violated the transport protocol (PLAN N-7).

    A subclass rather than a plain `PeerError` because the transport now keeps a SCORE, and a
    score must only be charged for evidence that is intrinsic to the peer. This exception is
    raised for exactly the class of event where that is true: a **successfully authenticated**
    plaintext frame whose contents violate the protocol -- unparseable JSON, invalid UTF-8, a
    decode-token flood, a message with no type, a handshake frame on an established session.

    Everything detected BEFORE the AEAD tag verifies stays a plain `PeerError` and is NOT
    scored, even though it is refused and disconnects: the length prefix, the cleartext
    sequence number and the ciphertext itself are bytes a third party on the path (or a
    corrupted TCP stream) can produce without the peer's session key, so they are not this
    peer's own evidence.

    It is still a `PeerError`, so every existing caller keeps working; `p2p.Server` catches it
    separately and reports it to the node's scoreboard. `kind` names the scoring category
    (``frame`` today; the attribute exists so a later transport rule can name its own).
    """

    def __init__(self, message: str, *, kind: str = "frame") -> None:
        super().__init__(message)
        self.kind = kind


# --------------------------------------------------------------------------- keys


def _raw_public(private_key) -> bytes:
    """The raw 32-byte public key of an Ed25519 or X25519 private key object."""
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Ed25519 verification as a verdict rather than an exception."""
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


class NodeKey:
    """A node's long-term Ed25519 identity: the thing an allowlist names.

    The public key is what a peer is identified by, in the handshake, in the allowlist and
    in the audit log. The private half never leaves the process; it proves possession of
    the identity and nothing else, so a compromised session cannot be used to sign new
    handshakes on another connection.

    On disk the file is a one-line format header and the hex seed::

        radix-testnet-node-key/1
        3f1c...  (64 hex characters)

    It is written with `os.replace` so a crash cannot truncate it, and 0600 where the
    platform has POSIX modes (on Windows the mode bits are a no-op; the data directory's
    ACL is what protects it). **Copying a data directory copies the identity**: two nodes
    that share a data directory are, as far as this protocol is concerned, the same peer.
    ``RADIX_P2P_ALLOWED_KEYS`` names public keys, not addresses, so the file to back up is
    the private one and the file to publish is the public one.
    """

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private = private_key

    # -------------------------------------------------------------- constructors

    @classmethod
    def generate(cls) -> "NodeKey":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "NodeKey":
        """Rebuild a key from its 32-byte seed (deterministic; used by tests/tooling)."""
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError(f"an Ed25519 seed is 32 bytes, not {len(seed)}")
        return cls(Ed25519PrivateKey.from_private_bytes(bytes(seed)))

    @classmethod
    def load(cls, path: Path) -> "NodeKey":
        """Read a key file, raising ValueError if it is not one."""
        text = Path(path).read_text(encoding="utf-8")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) != 2 or lines[0] != KEY_FILE_HEADER:
            raise ValueError(
                f"{path} is not a node key file (expected {KEY_FILE_HEADER!r} and one seed line)"
            )
        try:
            seed = bytes.fromhex(lines[1])
        except ValueError:
            raise ValueError(f"{path} contains a seed that is not hex") from None
        if len(seed) != 32:
            raise ValueError(f"{path} contains a {len(seed)}-byte seed, not 32 bytes")
        return cls.from_seed(seed)

    # ------------------------------------------------------------------ properties

    @property
    def seed(self) -> bytes:
        return self._private.private_bytes_raw()

    @property
    def public(self) -> bytes:
        return _raw_public(self._private)

    @property
    def public_hex(self) -> str:
        return self.public.hex()

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)

    # ------------------------------------------------------------------- persistence

    def save(self, path: Path) -> None:
        """Write the key atomically. It is a secret: the file is 0600 where possible."""
        path = Path(path)
        # PLAN O-3 F1: the directory this private seed is written into is created owner-only.
        ensure_private_directory(path.parent)
        handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", text=True)
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(f"{KEY_FILE_HEADER}\n{self.seed.hex()}\n")
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                # Windows has no POSIX mode bits; the directory's ACL applies instead.
                pass
            os.replace(temporary, path)
        except BaseException:
            leftover = Path(temporary)
            if leftover.exists():
                leftover.unlink()
            raise


def _key_bytes(entry) -> bytes:
    """Accept a NodeKey, raw 32-byte public key, or 64-character hex string."""
    if isinstance(entry, NodeKey):
        return entry.public
    if isinstance(entry, (bytes, bytearray)):
        raw = bytes(entry)
        if len(raw) != ED25519_PUBLIC_BYTES:
            raise ValueError(f"a node public key is {ED25519_PUBLIC_BYTES} bytes, not {len(raw)}")
        return raw
    if isinstance(entry, str):
        text = entry.strip()
        if text.startswith("0x"):
            text = text[2:]
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raise ValueError(f"node key {entry!r} is not hex") from None
        if len(raw) != ED25519_PUBLIC_BYTES:
            raise ValueError(
                f"node key {entry!r} is {len(raw)} bytes, not {ED25519_PUBLIC_BYTES}"
            )
        return raw
    raise TypeError(f"a node key must be bytes, hex or NodeKey, not {type(entry).__name__}")


class TrustPolicy:
    """Which peer node keys this node is willing to talk to.

    **The empty policy is OPEN ENROLLMENT, stated here rather than left implicit:** with no
    allowed keys a node still *authenticates* every peer (the handshake proves which key
    it holds, and that identity appears in the log), but it *authorises* everyone. That is
    the testnet default -- two nodes with no configuration must still sync -- and it is not
    a security boundary. It is also not silent: `Node` logs the policy at startup as
    ``open-enrollment`` and the same word appears in ``/api/status``.

    An operator who wants a real boundary sets ``RADIX_P2P_ALLOWED_KEYS`` (or the
    ``allowed_node_keys=`` constructor argument) on every node to the other nodes' public
    keys. Then an unknown key is refused **before** the handshake reply is signed and
    before any body is read, and the refusal names the offending key in the log.
    """

    def __init__(self, allowed=()) -> None:
        self.allowed: frozenset[bytes] = frozenset(_key_bytes(entry) for entry in allowed)

    @property
    def is_open(self) -> bool:
        return not self.allowed

    def permits(self, public_key: bytes) -> bool:
        return self.is_open or bytes(public_key) in self.allowed

    def describe(self) -> str:
        """The policy in one word, for logs and status: a silent policy is a bad policy."""
        return "open-enrollment" if self.is_open else "allowlist"

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"TrustPolicy({sorted(key.hex() for key in self.allowed)!r})"


#: The testnet default: authenticate everyone, authorise everyone. See `TrustPolicy`.
OPEN = TrustPolicy()


def parse_allowlist(text: str) -> TrustPolicy:
    """Parse the ``RADIX_P2P_ALLOWED_KEYS`` value. Malformed input fails closed (raises)."""
    return TrustPolicy(str(text).replace(",", " ").split())


def trust_from_environment() -> TrustPolicy:
    """The configured allowlist, or OPEN when the variable is unset or empty."""
    return parse_allowlist(os.environ.get(ALLOWED_KEYS_ENV, ""))


# ------------------------------------- framing (handshake frames: cleartext JSON)


def _encode_body(message: dict, limit: int) -> bytes:
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(payload) > limit:
        raise PeerError(f"message too large: {len(payload)} bytes")
    return payload


def json_encoded_size_within(value, limit: int) -> int | None:
    """The compact-JSON encoded size of `value`, or None when it exceeds `limit`.

    Streams `json.JSONEncoder.iterencode`: a document that is too large is **measured and
    refused as it is encoded** instead of being materialised first. N-11 uses this where a
    whole state document used to be `json.dumps`-ed only to compare its length against a
    protocol cap -- `dumps` allocates the whole string before the comparison can refuse it,
    which made the cap a bound on the peer's data rather than on the node's memory.

    The chunks are yielded per value (the encoder's `ensure_ascii=True` default means a
    chunk's character length is its UTF-8 byte length), so the largest temporary is one
    encoded string, never the document. The comparison is `> limit`, the same rule the
    `json.dumps` + `len` sites used, so a value that used to be accepted at the cap is still
    accepted.
    """
    encoder = json.JSONEncoder(separators=(",", ":"))
    total = 0
    for chunk in encoder.iterencode(value):
        total += len(chunk)
        if total > limit:
            return None
    return total


def _structural_tokens(payload) -> int:
    """How many JSON structural bytes one message carries -- without parsing it.

    A cheap pre-scan, not a validator: `json.loads` still does the real work. It counts the
    four characters that can each introduce a value, a list entry or an object entry, so the
    result is an upper bound on the number of entries in the decoded graph. Each `count` is a
    C memchr pass (~0.5 GiB/s measured), so the scan is not a CPU lever a peer can turn.

    `str` is accepted because the encrypted path decodes UTF-8 before parsing (so it can free
    the frame first) and still wants the bound checked on the text.
    """
    if isinstance(payload, str):
        return (
            payload.count(",")
            + payload.count(":")
            + payload.count("[")
            + payload.count("{")
        )
    if isinstance(payload, memoryview):
        payload = payload.tobytes()
    return sum(payload.count(char) for char in _STRUCTURAL_BYTES)


def _check_decode_budget(payload) -> None:
    """Refuse a message whose decoded graph could be much larger than its wire bytes.

    Checked BEFORE `json.loads`, because after it runs the graph already exists -- this is the
    one place the allocation can be stopped rather than measured. See `MAX_DECODE_TOKENS` for
    the measured 25x amplification and why an over-limit message is refused by name.
    """
    tokens = _structural_tokens(payload)
    if tokens > MAX_DECODE_TOKENS:
        raise PeerViolation(
            f"peer sent a JSON message with {tokens} structural tokens, over this node's "
            f"maximum of {MAX_DECODE_TOKENS} per message. A message is bounded by what it "
            "decodes to, not only by its byte length; send it in more messages"
        )


def _parse_json_body(text: str) -> dict:
    """Decode one JSON text body, translating every peer-input failure into PeerError."""
    try:
        message = json.loads(text)
    except json.JSONDecodeError as error:
        raise PeerViolation(f"peer sent malformed JSON: {error}") from None
    except RecursionError:
        # Shape-valid but deeply nested. `json.loads` recurses, so this is peer input reaching the
        # interpreter's stack limit. It must become a PeerError like every other bad frame, because
        # the CLIENT-side callers (sync_from, broadcast_block, relay_tx) catch only
        # (PeerError, OSError) -- a RecursionError escaping here reaches them as a crash. The
        # server's broad handler contains it, so only the client paths were exposed. Found by T-3.
        raise PeerViolation("peer sent JSON nested too deeply to decode") from None
    except ValueError as error:
        # `json.loads` raises plain ValueError -- NOT JSONDecodeError -- for an integer over
        # CPython's 4300-digit limit and a few other shapes. Found by T-3.
        raise PeerViolation(f"peer sent malformed JSON: {error}") from None
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        raise PeerViolation("peer sent a message with no type")
    return message


def _decode_body(payload) -> dict:
    """Decode one JSON message body, translating every peer-input failure into PeerError.

    The decode budget is charged **before** `json.loads`: see `_check_decode_budget`. The input
    may be `bytes`, `bytearray`, `memoryview` or `str`; the encrypted path uses the `str` form
    so it can drop its last frame buffer before the object graph is built.
    """
    _check_decode_budget(payload)
    if isinstance(payload, str):
        return _parse_json_body(payload)
    if isinstance(payload, memoryview):
        payload = payload.tobytes()
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PeerViolation(f"peer sent malformed JSON: {error}") from None
    return _parse_json_body(text)



def decode_inventory(message: dict, field: str, limit: int) -> list[bytes]:
    """Decode one bounded list of 32-byte ids from an ``inv``/``getdata``/``mempool`` message.

    Peer input, so every failure is a `PeerError` naming the field and what was wrong rather
    than an exception escaping to a caller. The order is preserved and duplicates are
    **kept**: a message that names the same hash twice is legal but pointless, and making the
    codec silently dedupe it would hide a peer's sloppy or hostile behaviour from the test
    that counts what was asked for. The *node* dedupes when it acts (it looks up each name
    once), and the per-message limit is enforced on the list as sent.

    The limit is a protocol constant from this module; it is checked before the bodies are
    parsed, so an over-limit announcement cannot make the receiver read an unbounded list.
    """
    value = message.get(field, [])
    if value is None:
        value = []
    if not isinstance(value, (list, tuple)):
        raise PeerError(f"the peer sent {field!r} as {type(value).__name__}, not a list")
    if len(value) > limit:
        raise PeerError(
            f"the peer sent {len(value)} entries in {field!r}, over the limit of {limit} "
            "per message; a node that has more to announce sends more messages"
        )
    out: list[bytes] = []
    for position, item in enumerate(value):
        if not isinstance(item, str):
            raise PeerError(
                f"entry {position} of {field!r} is {type(item).__name__}, not a hex string"
            )
        try:
            raw = bytes.fromhex(item)
        except ValueError:
            raise PeerError(f"entry {position} of {field!r} is not hex") from None
        if len(raw) != INVENTORY_HASH_BYTES:
            raise PeerError(
                f"entry {position} of {field!r} is {len(raw)} bytes, not "
                f"{INVENTORY_HASH_BYTES} (a block hash or transaction id)"
            )
        out.append(raw)
    return out


def encode_inventory(items) -> list[str]:
    """The wire form of an id list: lowercase hex, one 32-byte name per entry.

    Accepts either raw 32-byte ids or the hex strings the rest of the relay already holds
    (the dedup sets and the per-announcement lookups are keyed by hex), because converting a
    name back to bytes only to hex it again would be a place for the two forms to disagree.
    """
    return [item if isinstance(item, str) else bytes(item).hex() for item in items]


# --------------------------------------------------- chain-sync wire codec (PLAN N-10)
#
# A header is a block header on its own: the block's own `to_wire` needs the transaction list
# (the header commits to a root OF that list), so a header-only message has to carry the root
# explicitly. `header_hash` below is the consensus hash of those fields, byte for byte what
# `chain.Block.header()` hashes; it is duplicated HERE because `p2p.py` must not import the
# chain (the dependency runs chain -> nothing, node -> chain, node -> p2p). The equality is
# not left as a comment: `tests/test_testnet_sync_redesign.py` asserts, on really mined blocks,
# that `header_hash(encode_header(block)) == block.block_hash()`.

#: The fields of one header. `transaction_root` is the block's `transaction_root()`, carried
#: because a receiver without the bodies cannot compute it.
HEADER_FIELDS = (
    "version",
    "height",
    "previous",
    "anchor",
    "nonce",
    "timestamp",
    "target",
    "coinbase",
    "transaction_root",
    "state_root",
)

#: The largest coinbase a header decoder will accept. The consensus rule is "empty or exactly
#: one encoded key" (2,048 bytes); this codec does not know the parameter set, so it allows up
#: to twice that and leaves the exact rule to the node's header verification. The bound exists
#: so a peer-chosen coinbase cannot make one header arbitrarily large before the message cap
#: would have stopped it anyway.
MAX_HEADER_COINBASE_BYTES = 4096


def _header_integer(payload: dict, name: str, width: int) -> int:
    """One unsigned integer header field, refused by name if it is not an exact ``width`` fit."""
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise PeerError(f"header field {name!r} is {type(value).__name__}, not an integer")
    if value < 0 or value >= (1 << (8 * width)):
        raise PeerError(
            f"header field {name!r} is {value}, outside the {width}-byte range this protocol "
            "encodes"
        )
    return value


def _header_bytes(payload: dict, name: str, *, length: int) -> bytes:
    value = payload.get(name)
    if not isinstance(value, str):
        raise PeerError(f"header field {name!r} is {type(value).__name__}, not a hex string")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise PeerError(f"header field {name!r} is not hex") from None
    if len(raw) != length:
        raise PeerError(
            f"header field {name!r} is {len(raw)} bytes, not {length}"
        )
    return raw


def encode_header(block) -> dict:
    """One block's header as the wire dict `getheaders`/`headers` carry."""
    return {
        "version": block.version,
        "height": block.height,
        "previous": block.previous.hex(),
        "anchor": block.anchor.hex(),
        "nonce": block.nonce,
        "timestamp": block.timestamp,
        "target": block.target,
        "coinbase": block.coinbase.hex(),
        "transaction_root": block.transaction_root().hex(),
        "state_root": block.state_root.hex(),
    }


def decode_header(payload, position: int = 0) -> dict:
    """Decode one header wire dict into typed fields, refusing malformed input by name.

    The fields are returned with `previous`, `anchor`, `coinbase`, `transaction_root` and
    `state_root` as bytes and the rest as integers. Every length and type is checked here,
    before any hashing or arithmetic on peer-chosen values.
    """
    where = f"header {position}" if position else "the header"
    if not isinstance(payload, dict):
        raise PeerError(f"{where} is {type(payload).__name__}, not an object")
    coinbase = payload.get("coinbase", "")
    if not isinstance(coinbase, str):
        raise PeerError(f"{where}: field 'coinbase' is {type(coinbase).__name__}, not a hex string")
    try:
        coinbase_bytes = bytes.fromhex(coinbase)
    except ValueError:
        raise PeerError(f"{where}: field 'coinbase' is not hex") from None
    if len(coinbase_bytes) > MAX_HEADER_COINBASE_BYTES:
        raise PeerError(
            f"{where}: field 'coinbase' is {len(coinbase_bytes)} bytes, over the header "
            f"limit of {MAX_HEADER_COINBASE_BYTES}"
        )
    state_root = _header_bytes(payload, "state_root", length=32) if payload.get("state_root") else b""
    if state_root and len(state_root) != 32:  # _header_bytes already checked, kept for clarity
        raise PeerError(f"{where}: field 'state_root' is not 32 bytes")
    return {
        "version": _header_integer(payload, "version", 2),
        "height": _header_integer(payload, "height", 8),
        "previous": _header_bytes(payload, "previous", length=32),
        "anchor": _header_bytes(payload, "anchor", length=32),
        "nonce": _header_integer(payload, "nonce", 8),
        "timestamp": _header_integer(payload, "timestamp", 8),
        "target": _header_integer(payload, "target", 8),
        "coinbase": coinbase_bytes,
        "transaction_root": _header_bytes(payload, "transaction_root", length=32),
        "state_root": state_root,
    }


def header_hash(fields: dict) -> bytes:
    """The consensus block hash of one decoded header.

    Byte-for-byte the layout of `chain.Block.header()` with its `transaction_root()` supplied:
    little-endian version (2), height (8), previous (32), anchor (32), nonce (8), timestamp (8),
    target (8), coinbase, transaction root (32), state root (32). A wrong encoding here would
    reject honest blocks or -- worse -- accept headers whose hash the chain never committed to,
    which is why the test suite pins it against `Block.block_hash()` on mined blocks.
    """
    return hashlib.sha256(
        fields["version"].to_bytes(2, "little")
        + fields["height"].to_bytes(8, "little")
        + fields["previous"]
        + fields["anchor"]
        + fields["nonce"].to_bytes(8, "little")
        + fields["timestamp"].to_bytes(8, "little")
        + fields["target"].to_bytes(8, "little")
        + fields["coinbase"]
        + fields["transaction_root"]
        + fields["state_root"]
    ).digest()


def decode_header_batch(message: dict) -> list[dict]:
    """Decode a `headers` reply: bounded list of headers plus the peer's tip height.

    Returns ``(headers, height, more)``. The list length is capped by `SYNC_HEADER_MAX` and
    each header is decoded by `decode_header`; `height` is the peer's chain height (a hint the
    caller bounds and never trusts for a decision -- it only stops the loop) and `more` says
    whether the peer had more headers after this batch.
    """
    headers = message.get("headers")
    if headers is None:
        headers = []
    if not isinstance(headers, (list, tuple)):
        raise PeerError(
            f"the peer sent 'headers' as {type(headers).__name__}, not a list"
        )
    if len(headers) > SYNC_HEADER_MAX:
        raise PeerError(
            f"the peer sent {len(headers)} headers in one reply, over the limit of "
            f"{SYNC_HEADER_MAX}; a node that has more sends another batch"
        )
    height = message.get("height")
    if isinstance(height, bool) or not isinstance(height, int) or height < 0:
        raise PeerError(f"the peer sent 'height' as {height!r}, not a non-negative integer")
    more = message.get("more", False)
    if not isinstance(more, bool):
        raise PeerError(f"the peer sent 'more' as {more!r}, not a boolean")
    return [decode_header(item, position + 1) for position, item in enumerate(headers)], height, more


def decode_getheaders(message: dict) -> tuple[int, int]:
    """Decode a `getheaders` request into ``(start, count)``; both bounded before any work."""
    start = message.get("start")
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise PeerError(f"a getheaders request needs a non-negative integer 'start', not {start!r}")
    count = message.get("count", SYNC_HEADER_MAX)
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise PeerError(f"a getheaders request needs a positive integer 'count', not {count!r}")
    if count > SYNC_HEADER_MAX:
        raise PeerError(
            f"a getheaders request asks for {count} headers, over the limit of "
            f"{SYNC_HEADER_MAX} per message; ask again for the rest"
        )
    return start, count


def decode_block_pull(message: dict) -> list[int]:
    """Decode the `blocks` half of a `getdata` pull: bounded block **heights**.

    A sync pull already holds verified headers, so it names the blocks it wants by height and
    checks the returned body's block hash against the header it verified. Naming by height is
    what makes serving O(1) for the peer (a hash lookup would mean hashing the chain, or an
    unbounded index); the hash check on the client is what stops a peer substituting a
    different block. The relay's `inv` reply still names hashes -- those are answered by the
    announcer pushing the body, not by this pull, so the two shapes never mix on one message.
    """
    entries = message.get("blocks")
    if entries is None:
        entries = []
    if not isinstance(entries, (list, tuple)):
        raise PeerError(f"the peer sent 'blocks' as {type(entries).__name__}, not a list")
    if len(entries) > GETDATA_MAX_BLOCKS:
        raise PeerError(
            f"the peer asked for {len(entries)} block bodies in one getdata, over the limit "
            f"of {GETDATA_MAX_BLOCKS}; ask again for the rest"
        )
    heights: list[int] = []
    for position, item in enumerate(entries):
        if isinstance(item, bool) or not isinstance(item, int):
            raise PeerError(
                f"entry {position} of 'blocks' is {type(item).__name__}, not a block height; "
                "a block pull names the height of each body it wants"
            )
        if item < 0:
            raise PeerError(f"entry {position} of 'blocks' is a negative height {item}")
        heights.append(item)
    return heights


def encode_header_batch(blocks, *, height: int, more: bool) -> dict:
    """The `headers` reply for the slice a node was asked for."""
    return {
        "type": "headers",
        "headers": [encode_header(block) for block in blocks],
        "height": height,
        "more": bool(more),
    }


def encode_frame(message: dict, limit: int = MAX_MESSAGE) -> bytes:
    """Frame one **cleartext** JSON message: a handshake frame or an unsigned refusal.

    This is the pre-session codec. A protocol-4 session frame is not JSON on the wire --
    `Session.seal` encrypts the body -- so using this function after the handshake would send
    plaintext, which is exactly what N-3 removed. Both codecs share the 4-byte length prefix.
    """
    payload = _encode_body(message, limit)
    return HEADER.pack(len(payload)) + payload


def read_frame_length(connection: socket.socket, limit: int) -> int:
    """Read and validate the 4-byte length prefix; return the declared payload length.

    The limit is checked on the **declared** length, so a claim above it costs one 4-byte
    header read and no payload allocation at all (PLAN N-11). It is refused, but it is NOT
    scored against the peer (PLAN N-7): the length prefix is cleartext and comes before the
    AEAD tag, so a third party on the path can produce an over-limit claim without the peer's
    session key. Only violations found in *authenticated* plaintext are ban evidence.
    """
    header = _read_exactly(connection, HEADER.size)
    (length,) = HEADER.unpack(header)
    if length > limit:
        # A plain PeerError, deliberately NOT a PeerViolation (PLAN N-7): the length prefix is
        # cleartext and unauthenticated, so an on-path attacker (or a corrupted stream) can
        # produce this without the peer's session key. It is refused and disconnected, but it
        # is not ban evidence against the identity.
        raise PeerError(
            f"peer announced an absurd message: {length} bytes, over this node's limit of "
            f"{limit} bytes per message"
        )
    return length


def _read_payload(connection: socket.socket, limit: int) -> bytearray:
    """Read the length prefix and exactly that many payload bytes, refusing an absurd claim.

    Kept as the handshake/cleartext-frame path. The post-handshake path (`Session.receive`)
    uses `read_frame_length` directly so it can charge the node-wide in-flight byte budget on
    the DECLARED size BEFORE reading it (PLAN N-7).
    """
    length = read_frame_length(connection, limit)
    return _read_exactly(connection, length)


def read_frame(connection: socket.socket, limit: int = MAX_MESSAGE) -> dict:
    """Read exactly one cleartext JSON frame: a handshake frame or an unsigned refusal."""
    return _decode_body(_read_payload(connection, limit))


def _read_exactly(connection: socket.socket, count: int) -> bytearray:
    """Read exactly `count` bytes into one buffer, a bounded chunk at a time.

    A `bytearray` rather than a list of chunks plus `b"".join` (PLAN N-11): the join is a
    second full copy of the frame held at the same moment as the first, and the encrypted
    inbound path needs a bytes-like it can hand to AES-GCM without another copy. `recv` is
    requested in `READ_CHUNK` steps for the reason given there, so a peer that announces a
    large frame and then stops sending pins only the bytes it actually sent.
    """
    buffer = bytearray()
    remaining = count
    while remaining:
        try:
            chunk = connection.recv(min(remaining, READ_CHUNK))
        except OSError as error:
            # A reset mid-frame is a peer failure, not a caller bug: keep it in the one
            # exception type callers already handle (Windows raises ConnectionAborted
            # here, POSIX often an empty recv, so the counter below catches that case).
            raise PeerError(f"the peer connection failed: {error}") from None
        if not chunk:
            raise PeerGone("peer closed the connection")
        buffer.extend(chunk)
        remaining -= len(chunk)
    return buffer


def _send_exactly(connection: socket.socket, data: bytes) -> None:
    """Send a whole frame, translating a dead connection into `PeerError`."""
    try:
        connection.sendall(data)
    except OSError as error:
        raise PeerError(f"the peer connection failed: {error}") from None


# ------------------------------------------------------------------- handshake math


def new_ephemeral() -> X25519PrivateKey:
    """A throwaway X25519 key for exactly one handshake (never stored, never reused)."""
    return X25519PrivateKey.generate()


def ephemeral_public(private_key: X25519PrivateKey) -> bytes:
    return _raw_public(private_key)


def new_kem_ephemeral() -> MLKEM768PrivateKey:
    """A throwaway ML-KEM-768 key for exactly one handshake (never stored, never reused)."""
    return MLKEM768PrivateKey.generate()


def kem_ephemeral_public(private_key: MLKEM768PrivateKey) -> bytes:
    """The raw public key of an ML-KEM-768 private key (1,184 bytes, FIPS 203)."""
    return private_key.public_key().public_bytes_raw()


def kem_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Return ``(shared secret, ciphertext)`` for a raw ML-KEM-768 public key.

    The tuple order is what this ``cryptography`` version returns -- shared secret first,
    then the 1,088-byte ciphertext -- so it is stated once here rather than guessed at each
    call site. The ciphertext is the half that travels to the peer.
    """
    try:
        parsed = MLKEM768PublicKey.from_public_bytes(public_key)
    except ValueError:
        raise PeerError(
            f"the peer sent an invalid ML-KEM-768 public key ({len(public_key)} bytes)"
        ) from None
    return parsed.encapsulate()


def kem_decapsulate(private_key: MLKEM768PrivateKey, ciphertext: bytes) -> bytes:
    """The shared secret for our ephemeral ML-KEM key and the peer's ciphertext."""
    try:
        return private_key.decapsulate(ciphertext)
    except ValueError:
        raise PeerError(
            f"the peer sent an invalid ML-KEM-768 ciphertext ({len(ciphertext)} bytes)"
        ) from None


def hybrid_shared_secret(x25519_shared: bytes, mlkem_shared: bytes) -> bytes:
    """Combine the two 32-byte shared secrets into the hybrid input for HKDF.

    Fixed lengths make the concatenation unambiguous, and both ends concatenate in this
    order. HKDF-SHA256 with the full transcript as salt turns it into the session keys, so
    the session is secret if *either* X25519 or ML-KEM-768 holds. Both primitives always
    produce 32 bytes; anything else is a bug, not peer input, and is refused loudly.
    """
    if (
        len(x25519_shared) != X25519_SHARED_SECRET_BYTES
        or len(mlkem_shared) != MLKEM_SHARED_SECRET_BYTES
    ):
        raise PeerError("the hybrid key exchange produced a malformed shared secret")
    return x25519_shared + mlkem_shared


def _length_prefixed(part: bytes) -> bytes:
    if len(part) > 0xFFFF:  # pragma: no cover - all protocol fields are far smaller
        raise PeerError("handshake field is too long")
    return len(part).to_bytes(2, "big") + part


def handshake_transcript(
    *,
    client_identity: bytes,
    server_identity: bytes,
    client_ephemeral: bytes,
    server_ephemeral: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    client_mlkem_public: bytes,
    server_mlkem_ciphertext: bytes,
) -> bytes:
    """The hash both sides sign. Public so the protocol is testable without a server.

    It binds both identities, both ephemeral keys and both nonces, so a signature made for
    one session cannot be presented in another (no replay), and a key-substitution attack
    changes the transcript and invalidates the signature. It also binds the hybrid key
    exchange: the client's ML-KEM-768 public key and the server's ML-KEM-768 ciphertext are
    in the hashed input, so an on-path attacker who alters either one changes the transcript
    and the Ed25519 signature check fails rather than a different session key being derived.
    It is direction- and role-labelled so a client signature can never be used as a server
    signature.
    """
    parts = (
        f"radix-p2p/{PROTOCOL_VERSION}".encode("ascii"),
        HYBRID_KEX.encode("ascii"),
        client_identity,
        server_identity,
        client_ephemeral,
        server_ephemeral,
        client_nonce,
        server_nonce,
        client_mlkem_public,
        server_mlkem_ciphertext,
    )
    return hashlib.sha256(_HANDSHAKE_TAG + b"".join(_length_prefixed(p) for p in parts)).digest()


def client_auth_message(transcript: bytes) -> bytes:
    """What the client signs: its own role label over the shared transcript."""
    return _CLIENT_AUTH_LABEL + transcript


def server_auth_message(transcript: bytes) -> bytes:
    """What the server signs: its own role label over the shared transcript."""
    return _SERVER_AUTH_LABEL + transcript


def _session_keys(shared: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    """Two 32-byte AES-256-GCM keys from the 64-byte hybrid secret: one per direction.

    ``shared`` is X25519 secret || ML-KEM-768 secret (see `hybrid_shared_secret`); the
    transcript is the HKDF salt, so the keys are bound to both identities, both nonces and
    both KEM values as well as to both key-exchange secrets. Fresh ephemeral keys per
    connection are what make cross-session replay fail; the direction split means the two
    directions can never share a nonce space, which is what makes the per-frame nonce derived
    from a counter safe.
    """
    def derive(info: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=transcript, info=info
        ).derive(shared)

    return derive(_SESSION_INFO_CLIENT), derive(_SESSION_INFO_SERVER)


def _handshake_field(frame: dict, name: str, length: int | None = None) -> bytes:
    value = frame.get(name)
    if not isinstance(value, str):
        raise PeerError(f"handshake frame has no {name!r} field")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise PeerError(f"handshake field {name!r} is not hex") from None
    if length is not None and len(raw) != length:
        raise PeerError(f"handshake field {name!r} is {len(raw)} bytes, not {length}")
    return raw


def _require_hybrid_kex(frame: dict, role: str) -> None:
    """Refuse anything but the one hybrid suite. Checked at the earliest stage.

    There is deliberately no negotiation: ``kex`` states the peer's offer, and only the
    hybrid suite is accepted. A peer that offers classical X25519 (or no suite at all)
    is refused *before* any signature is verified or any session key is derived, so a
    classical-only handshake can never complete against this node.
    """
    offered = frame.get("kex")
    if offered == HYBRID_KEX:
        return
    raise PeerError(
        f"the peer offered key exchange {offered!r} in its {role}; this node speaks only "
        f"{HYBRID_KEX!r} (X25519 + ML-KEM-768). There is no downgrade path: a "
        "classical-only peer is refused rather than negotiated down, because a classical "
        "session key is not post-quantum."
    )


def _wire_identity(frame: dict) -> bytes:
    identity = _handshake_field(frame, "identity", ED25519_PUBLIC_BYTES)
    return identity


def _check_identity(identity: bytes, trust: TrustPolicy, role: str, handshake: str) -> None:
    if trust.permits(identity):
        return
    raise PeerError(
        f"refusing {role} {handshake} from node key {identity.hex()}: it is not in this "
        f"node's allowlist ({ALLOWED_KEYS_ENV}). Add the key to both nodes' allowlists, "
        "or leave the allowlist empty for open enrollment."
    )


# ------------------------------------------------------------------------- AEAD


def _frame_nonce(sequence: int) -> bytes:
    """The 12-byte AES-GCM nonce for one frame: the sequence number, zero-extended.

    Uniqueness is structural, not probabilistic. Each key is used for exactly one direction
    of exactly one connection (the HKDF info labels and fresh per-connection ephemerals make
    that so), the counter starts at 1 and increases by exactly one, and the receiver refuses
    any frame whose sequence is not the next one -- so one key can never encrypt two frames
    with the same nonce. There is no random nonce to collide and therefore no birthday bound
    to argue about; a repeat would be a counter bug, not bad luck.
    """
    if not 0 < sequence <= 0xFFFFFFFFFFFFFFFF:
        raise PeerError(f"frame sequence number {sequence} is out of range")
    return sequence.to_bytes(AEAD_NONCE_BYTES, "big")


def _frame_aad(transcript: bytes, sequence: int) -> bytes:
    """The AEAD associated data: this session's transcript and the cleartext sequence.

    ``transcript`` is the SHA-256 both handshake signatures cover, so the ciphertext is
    cryptographically bound to this session -- and through it to both peers' identities, both
    ephemeral keys, both nonces and both KEM values. Binding the sequence number as well
    means the cleartext counter in the frame header cannot be altered without failing the
    tag.
    """
    return _FRAME_AAD_TAG + transcript + SEQUENCE.pack(sequence)


def _seal_frame(key: bytes, transcript: bytes, sequence: int, message) -> bytes:
    """One encrypted session frame: length prefix, cleartext sequence, ciphertext and tag.

    ``message`` is any JSON-serialisable value. `Session.seal` additionally requires a dict
    with a string ``type``; keeping that check at the session boundary lets a test seal a
    valid ciphertext that decrypts to a badly shaped body and prove the receiver still
    refuses it.

    PLAN N-11: the outbound bound is `MAX_SESSION_MESSAGE`, not the 64 MiB framing ceiling --
    a reply that big is a bug in the node, not a message a peer should have to receive. The
    plaintext is dropped before the framed copy is built, so the peak is two copies of the
    message (plaintext + ciphertext, then ciphertext + frame) rather than three.
    """
    plaintext = _encode_body(message, MAX_SESSION_MESSAGE - FRAME_OVERHEAD)
    ciphertext = AESGCM(key).encrypt(
        _frame_nonce(sequence), plaintext, _frame_aad(transcript, sequence)
    )
    del plaintext
    payload = SEQUENCE.pack(sequence) + ciphertext
    return HEADER.pack(len(payload)) + payload


def _decrypt_frame(key: bytes, transcript: bytes, sequence: int, ciphertext) -> bytes:
    """Verify and decrypt one session frame body; return the plaintext bytes."""
    if len(ciphertext) < AEAD_TAG_BYTES:
        raise PeerError("the peer sent a session frame shorter than the AES-GCM tag")
    try:
        return AESGCM(key).decrypt(
            _frame_nonce(sequence), ciphertext, _frame_aad(transcript, sequence)
        )
    except InvalidTag:
        raise PeerError(
            "message authentication failed: this frame was not produced by this "
            "session's peer (a replay from another session or direction, a forgery, or a "
            "v3 plaintext frame)"
        ) from None


def _open_frame(key: bytes, transcript: bytes, sequence: int, ciphertext) -> dict:
    """Verify and decrypt one session frame body (the cleartext sequence already stripped)."""
    return _decode_body(_decrypt_frame(key, transcript, sequence, ciphertext))



# ------------------------------------------------------------------ session frames


class Session:
    """One encrypted, replay-resistant connection: AEAD keys, a peer and two counters.

    Created only by `handshake_client` / `handshake_server`. The object owns both
    directions' keys and counters; `seal` is public because a test (or a future streaming
    sync) may want the exact bytes a frame would occupy, but ordinary callers should use
    `send` / `receive` / `request`.

    Wire format per frame: ``4-byte length | 8-byte big-endian sequence | AES-GCM ciphertext
    and 16-byte tag``. The length counts the sequence and the ciphertext; the nonce and the
    associated data are derived from the sequence and the session transcript, so nothing
    else is transmitted. The plaintext is the JSON body -- the whole body, including its
    ``type``.

    `receive` refuses, in order: a declared frame length over `MAX_SESSION_MESSAGE` (before
    one payload byte is read), a frame too short to be an encrypted frame, a sequence
    number that is not exactly the next one (before any decryption -- the same-session
    replay defence), a tag that does not verify (another session's frame, a forgery, or an
    old plaintext frame), a JSON body over `MAX_DECODE_TOKENS` structural tokens (before the
    object graph exists), a refusal frame (raised, never returned as an answer), a handshake
    frame on an established session, and a body with no string type.
    """

    def __init__(
        self,
        connection: socket.socket,
        *,
        local_identity: NodeKey,
        peer_identity: bytes,
        send_key: bytes,
        receive_key: bytes,
        transcript: bytes,
        inbound_budget: "InboundByteBudget | None" = None,
    ) -> None:
        self._connection = connection
        self.local_identity = local_identity
        self.peer_identity = peer_identity
        self.session_id = transcript.hex()
        self._transcript = transcript
        self._send_key = send_key
        self._receive_key = receive_key
        self._send_seq = 0
        self._receive_seq = 0
        #: PLAN N-7: the node-wide inbound in-flight byte budget, when this session belongs to
        #: an inbound listener (the client side passes None: it charges nobody else's memory).
        #: `_inbound_reserved` is the DECLARED size of the frame this session is currently
        #: holding: reserved before the first payload byte is read and released only after the
        #: caller has finished with the message (`release_received`).
        self._inbound_budget = inbound_budget
        self._inbound_reserved = 0

    # ------------------------------------------------------------------- outgoing

    def seal(self, message: dict) -> bytes:
        """Encrypt and frame one message, consuming the next sequence number."""
        if not isinstance(message, dict) or not isinstance(message.get("type"), str):
            raise PeerError("a peer message must be a dict with a type")
        for reserved in ("seq", "mac"):
            if reserved in message:
                raise PeerError(
                    f"a peer message may not set the retired transport field {reserved!r}"
                )
        self._send_seq += 1
        return _seal_frame(self._send_key, self._transcript, self._send_seq, message)

    def send(self, message: dict) -> None:
        try:
            self._connection.sendall(self.seal(message))
        except OSError as error:
            raise PeerError(f"the peer connection failed: {error}") from None

    def send_refusal(self, reason: str) -> None:
        """Refuse over the established session, encrypted like every other frame.

        A refusal sent *before* the handshake is deliberately unsigned and cleartext (see
        the module-level `send_refusal`); once a session exists it can and must be
        encrypted, because this node is talking to an authenticated peer and a cleartext
        frame would be both readable and trivially forgeable. Sending is best-effort: the
        caller is about to drop the connection anyway.
        """
        try:
            self.send({"type": "p2p.refused", "reason": reason})
        except (OSError, PeerError):
            pass

    # ------------------------------------------------------------------- incoming

    def receive(self) -> dict:
        """Read, authenticate and decode exactly one session frame.

        PLAN N-7: the frame is charged to the node's inbound in-flight byte budget on its
        **declared** length, BEFORE any payload byte is read, and the charge is held until the
        caller calls `release_received()` -- which the server does after it has replied. The
        reservation covers the bytes, the decrypted copy and the decoded graph, so a peer that
        opens many connections and announces a large frame on each cannot multiply the memory
        bound by the number of connections; the aggregate is `NODE_INBOUND_INFLIGHT_BYTES`.
        A budget refusal is a plain `PeerError` (retryable backpressure), not a
        `PeerViolation`: the node-wide budget can be exhausted by other peers, so it is not
        evidence against this one.
        """
        # Defensive: a caller that forgot `release_received` must not leak the budget.
        self._release_inbound()
        length = read_frame_length(self._connection, MAX_SESSION_MESSAGE)
        if self._inbound_budget is not None:
            # Reserving the DECLARED length is deliberate: the peer chose it, and it bounds the
            # buffer this read will allocate. If the peer then sends less and stalls, the held
            # charge is released when the connection dies (the socket timeout bounds that).
            self._inbound_budget.reserve(self.peer_identity, length)
            self._inbound_reserved = length
        try:
            payload = _read_exactly(self._connection, length)
            if len(payload) < FRAME_OVERHEAD:
                # Pre-authentication, so refused but NOT scored (see `read_frame_length`).
                # The (tiny) body is read first so the socket has no unread data when the
                # refusal is sent and the connection closes: closing with unread bytes makes
                # the platform send RST, which can discard the refusal before the peer reads it.
                raise PeerError(
                    f"the peer sent a {len(payload)}-byte frame: a protocol v5 session frame "
                    f"needs at least {FRAME_OVERHEAD} bytes (an 8-byte sequence number and a "
                    "16-byte AEAD tag), so a cleartext v3 frame or any unauthenticated frame "
                    "is refused"
                )
            if payload[:1] == b"{":
                # A v3 session frame was cleartext JSON, which always starts with '{'. A v5
                # sequence number is never that large, so this is a certain protocol mismatch,
                # not a guess -- and the version bump is supposed to fail loudly, not feed
                # v3 bytes to the AES-GCM verifier and report a generic tag failure.
                # Pre-authentication: refused, not scored (see `read_frame_length`).
                raise PeerError(
                    "the peer sent a cleartext JSON frame: protocol v3 session frames are "
                    "unencrypted and refused by a v5 node. Both nodes must be upgraded "
                    "together; a v5 session frame is AES-256-GCM encrypted and starts with an "
                    "8-byte sequence number, never with '{'"
                )
            (sequence,) = SEQUENCE.unpack(payload[:SEQUENCE_BYTES])
            expected = self._receive_seq + 1
            if sequence != expected:
                # The cleartext sequence is checked before the tag, so a third party on the
                # path could alter it: refused and disconnected, but not scored.
                raise PeerError(
                    f"refusing a replayed or reordered frame: sequence {sequence} arrived "
                    f"where {expected} was expected"
                )
            # PLAN N-11: the memory order below is deliberate. Decrypt from a memoryview of the
            # received buffer (no second copy of the ciphertext), then drop the received frame
            # before the UTF-8 text exists, and drop the plaintext before `json.loads` builds the
            # object graph. Peak memory is therefore one copy of the frame plus the graph, not
            # the frame, a ciphertext slice, a plaintext, a text and the graph at once.
            plaintext = _decrypt_frame(
                self._receive_key,
                self._transcript,
                sequence,
                memoryview(payload)[SEQUENCE_BYTES:],
            )
            del payload
            try:
                text = plaintext.decode("utf-8")
            except UnicodeDecodeError as error:
                raise PeerViolation(f"peer sent malformed JSON: {error}") from None
            del plaintext
            frame = _decode_body(text)
            # The decode budget and `json.loads` both ran on `text`; the frame owns its own
            # strings now, so the text buffer can go before the caller uses the message.
            del text
            kind = frame["type"]
            if kind == "p2p.refused":
                # A refusal is a transport-level answer. It is raised, never returned to
                # business code as if it were the peer's authentic reply (H-1 item 4).
                raise PeerError(
                    f"the peer refused the message: {frame.get('reason', 'no reason given')}"
                )
            if kind in ("p2p.client", "p2p.server", "p2p.finish"):
                raise PeerViolation("the peer sent a handshake frame on an established session")
            self._receive_seq = sequence
            return frame
        except BaseException:
            self._release_inbound()
            raise

    def release_received(self) -> None:
        """Release this session's inbound in-flight charge for the message just received.

        Called by `p2p.Server` AFTER it has replied to the message, because the decoded message
        (and whatever the handler built from it) is what the charge covers. Harmless when the
        session has no budget (the client side) or when nothing is outstanding.
        """
        self._release_inbound()

    def _release_inbound(self) -> None:
        reserved, self._inbound_reserved = self._inbound_reserved, 0
        if reserved and self._inbound_budget is not None:
            self._inbound_budget.release(self.peer_identity, reserved)

    def request(self, message: dict) -> dict:
        self.send(message)
        return self.receive()


# ----------------------------------------------------------------------- handshakes


def send_refusal(connection: socket.socket, reason: str) -> None:
    """Send an **unsigned cleartext** refusal, for the pre-handshake path only.

    Once a session exists, use `Session.send_refusal`: after the handshake a cleartext frame
    would be readable and trivially forgeable. Never sign an error for an unauthenticated
    peer.

    This is deliberately a distinct type from the business ``error`` envelope: a client
    must be able to tell "the peer said it will not talk to me" from "the authenticated
    peer rejected my message", and the old protocol's failure mode was exactly that a
    replayed signed error looked like an authentic answer.
    """
    try:
        connection.sendall(
            encode_frame({"type": "p2p.refused", "reason": reason}, limit=HANDSHAKE_MAX)
        )
    except OSError:
        pass


def handshake_client(
    connection: socket.socket, key: NodeKey, trust: TrustPolicy | None = None
) -> Session:
    """Prove our key to the server, verify its key, and return the established session.

    Raises `PeerError` if the server is not a v5 node, does not offer the hybrid key
    exchange, refuses us, is not on our allowlist, or cannot prove the identity it claimed.
    """
    trust = trust or OPEN
    client_ephemeral = new_ephemeral()
    client_kem = new_kem_ephemeral()
    client_nonce = secrets.token_bytes(NONCE_BYTES)
    client_kem_public = kem_ephemeral_public(client_kem)

    hello = {
        "type": "p2p.client",
        "proto": PROTOCOL_VERSION,
        "kex": HYBRID_KEX,
        "identity": key.public_hex,
        "ephemeral": ephemeral_public(client_ephemeral).hex(),
        "mlkem": client_kem_public.hex(),
        "nonce": client_nonce.hex(),
    }
    _send_exactly(connection, encode_frame(hello, HANDSHAKE_MAX))
    reply = read_frame(connection, HANDSHAKE_MAX)
    kind = reply["type"]

    if kind == "p2p.refused":
        raise PeerError(
            f"the peer refused the handshake: {reply.get('reason', 'no reason given')}"
        )
    if kind != "p2p.server":
        raise PeerError(
            f"the peer does not speak Gram p2p protocol {PROTOCOL_VERSION} "
            f"(expected a signed p2p.server handshake, got {kind!r}). The handshake is a "
            "breaking wire change: both nodes must run the same protocol version."
        )
    if reply.get("proto") != PROTOCOL_VERSION:
        raise PeerError(
            f"the peer speaks p2p protocol {reply.get('proto')!r}; this node speaks "
            f"protocol {PROTOCOL_VERSION}. There is no downgrade path: v1 and v2 (the "
            "classical X25519-only handshake), v3 (authenticated but unencrypted frames) "
            "and v4 (the N-3/N-5 era) are refused; upgrade both nodes."
        )
    # The suite is not negotiated: refuse a classical-only offer before looking at any
    # signature, so a downgrade is never even half a handshake.
    _require_hybrid_kex(reply, "hello reply")

    server_identity = _wire_identity(reply)
    server_ephemeral = _handshake_field(reply, "ephemeral", X25519_PUBLIC_BYTES)
    server_nonce = _handshake_field(reply, "nonce", NONCE_BYTES)
    server_kem_ciphertext = _handshake_field(
        reply, "kem_ciphertext", MLKEM_CIPHERTEXT_BYTES
    )
    _check_identity(server_identity, trust, "a handshake", "reply")

    transcript = handshake_transcript(
        client_identity=key.public,
        server_identity=server_identity,
        client_ephemeral=ephemeral_public(client_ephemeral),
        server_ephemeral=server_ephemeral,
        client_nonce=client_nonce,
        server_nonce=server_nonce,
        client_mlkem_public=client_kem_public,
        server_mlkem_ciphertext=server_kem_ciphertext,
    )
    signature = _handshake_field(reply, "signature", ED25519_SIGNATURE_BYTES)
    if not _verify(server_identity, signature, server_auth_message(transcript)):
        raise PeerError(
            f"the peer claimed node key {server_identity.hex()} but did not prove "
            "possession of it; the claimed identity and the signing key do not match"
        )

    try:
        x25519_shared = client_ephemeral.exchange(
            X25519PublicKey.from_public_bytes(server_ephemeral)
        )
    except ValueError:
        raise PeerError("the peer sent an invalid ephemeral key") from None
    mlkem_shared = kem_decapsulate(client_kem, server_kem_ciphertext)
    client_to_server, server_to_client = _session_keys(
        hybrid_shared_secret(x25519_shared, mlkem_shared), transcript
    )

    _send_exactly(
        connection,
        encode_frame(
            {
                "type": "p2p.finish",
                "signature": key.sign(client_auth_message(transcript)).hex(),
            },
            HANDSHAKE_MAX,
        ),
    )
    return Session(
        connection,
        local_identity=key,
        peer_identity=server_identity,
        send_key=client_to_server,
        receive_key=server_to_client,
        transcript=transcript,
    )


def handshake_server(
    connection: socket.socket,
    key: NodeKey,
    trust: TrustPolicy | None = None,
    *,
    allow_identity=None,
    inbound_budget: "InboundByteBudget | None" = None,
) -> Session:
    """Verify the client's key against our allowlist and its possession proof; return session.

    The refusal checks run **before** this node signs anything, so an unknown peer cannot
    make this node a signing oracle (H-1 item 4).

    PLAN N-7 adds one more refusal at the same point, ``allow_identity``: a callable taking the
    client's 32-byte node key and returning a reason string to refuse (or None to admit). The
    listener uses it for the ban list and for the per-identity connection cap. It runs after
    the identity has been parsed and BEFORE this node encapsulates, signs or generates an
    ephemeral -- so a banned key costs this node one 8 KiB frame read plus a dictionary lookup,
    and a refused identity learns why in the same unsigned `p2p.refused` frame an allowlist
    refusal has always used. It is a policy hook, not a wire change: the handshake bytes are
    identical, so the protocol version does not move (see `docs/N-7-PEER-SCORING.md`).

    ``inbound_budget`` is the node-wide in-flight inbound byte budget (PLAN N-7); when given,
    the returned session charges it for every frame it receives.
    """
    trust = trust or OPEN
    hello = read_frame(connection, HANDSHAKE_MAX)
    kind = hello["type"]
    if kind != "p2p.client":
        raise PeerError(
            f"the peer does not speak Gram p2p protocol {PROTOCOL_VERSION} (expected a "
            f"p2p.client handshake as the first frame, got {kind!r}). The handshake is a "
            "breaking wire change: both nodes must run the same protocol version."
        )
    if hello.get("proto") != PROTOCOL_VERSION:
        raise PeerError(
            f"the peer speaks p2p protocol {hello.get('proto')!r}; this node speaks "
            f"protocol {PROTOCOL_VERSION}. There is no downgrade path: v1 and v2 (the "
            "classical X25519-only handshake), v3 (authenticated but unencrypted frames) "
            "and v4 (the N-3/N-5 era) are refused; upgrade both nodes."
        )
    # Refuse a classical-only offer before parsing the rest of the hello or signing
    # anything: there is no downgrade path, and the earliest refusal is the clearest one.
    _require_hybrid_kex(hello, "hello request")

    client_identity = _wire_identity(hello)
    client_ephemeral = _handshake_field(hello, "ephemeral", X25519_PUBLIC_BYTES)
    client_nonce = _handshake_field(hello, "nonce", NONCE_BYTES)
    client_kem_public = _handshake_field(hello, "mlkem", MLKEM_PUBLIC_BYTES)
    _check_identity(client_identity, trust, "a handshake", "request")
    # PLAN N-7: ban / connection-cap policy, before any signing or expensive KEM work. The
    # identity is proven only later (the p2p.finish signature), which is why this hook may
    # REFUSE but must never add score: an attacker could otherwise claim a victim's key and
    # get it banned. Score is charged only by `p2p.Server` after the handshake completed.
    if allow_identity is not None:
        refusal = allow_identity(client_identity)
        if refusal:
            raise PeerError(str(refusal))

    server_ephemeral = new_ephemeral()
    server_nonce = secrets.token_bytes(NONCE_BYTES)
    mlkem_shared, kem_ciphertext = kem_encapsulate(client_kem_public)
    transcript = handshake_transcript(
        client_identity=client_identity,
        server_identity=key.public,
        client_ephemeral=client_ephemeral,
        server_ephemeral=ephemeral_public(server_ephemeral),
        client_nonce=client_nonce,
        server_nonce=server_nonce,
        client_mlkem_public=client_kem_public,
        server_mlkem_ciphertext=kem_ciphertext,
    )
    welcome = {
        "type": "p2p.server",
        "proto": PROTOCOL_VERSION,
        "kex": HYBRID_KEX,
        "identity": key.public_hex,
        "ephemeral": ephemeral_public(server_ephemeral).hex(),
        "kem_ciphertext": kem_ciphertext.hex(),
        "nonce": server_nonce.hex(),
        "signature": key.sign(server_auth_message(transcript)).hex(),
    }
    _send_exactly(connection, encode_frame(welcome, HANDSHAKE_MAX))

    finish = read_frame(connection, HANDSHAKE_MAX)
    if finish.get("type") != "p2p.finish":
        raise PeerError(f"expected a p2p.finish handshake frame, got {finish['type']!r}")
    signature = _handshake_field(finish, "signature", ED25519_SIGNATURE_BYTES)
    if not _verify(client_identity, signature, client_auth_message(transcript)):
        raise PeerError(
            f"the peer claimed node key {client_identity.hex()} but did not prove "
            "possession of it; the claimed identity and the signing key do not match"
        )

    try:
        x25519_shared = server_ephemeral.exchange(
            X25519PublicKey.from_public_bytes(client_ephemeral)
        )
    except ValueError:
        raise PeerError("the peer sent an invalid ephemeral key") from None
    client_to_server, server_to_client = _session_keys(
        hybrid_shared_secret(x25519_shared, mlkem_shared), transcript
    )
    return Session(
        connection,
        local_identity=key,
        peer_identity=client_identity,
        # This side receives c2s frames and sends s2c frames: the two keys are what stop
        # a captured request from being reflected back as an authentic reply.
        send_key=server_to_client,
        receive_key=client_to_server,
        transcript=transcript,
        inbound_budget=inbound_budget,
    )


# ============================================================================
# Address discovery: seeds, a persisted peer store, and eclipse resistance (PLAN N-6)
# ============================================================================
#
# Before N-6 this module knew addresses only as a list of strings supplied by the operator
# (`Node.peers`). `discover()` asked one peer for its list and appended whatever came back,
# with no bound, no liveness and no memory across restarts. That is enough to wire two
# machines together and not enough to join a network: a node with an empty list had to be
# configured by hand, and an operator who filled the list once paid to do it again after
# every restart.
#
# **Trust model, stated before the mechanism.** There is no launched network, so the DNS
# seed list in this build is EMPTY (`DEFAULT_DNS_SEEDS`) and a "seed" is a name an operator
# configures or a test injects. When a domain does exist, the same code resolves it. The
# trust model is then:
#
#   * **No seed is trusted for consensus.** A seed chooses which peers a node *sees*; it
#     cannot change what a peer must prove. A peer's chain is adopted only after a genesis
#     hash comparison, headers-first verification (proof of work, target, links), body
#     hash checks and (optionally) a signed checkpoint -- all in `Node.sync_from`, none of
#     it in discovery. A malicious seed can delay or censor; it cannot mint a valid block.
#   * **A DNS seed can eclipse a brand-new node.** If the only addresses a fresh node ever
#     sees come from one compromised DNS answer, it sees only that adversary's view. This
#     is inherent to any seed-based bootstrap and is why the operator override matters.
#   * **Operator static seeds are the override and they are tried first.** A node started
#     with `--peer`, `Node(peers=...)`, `RADIX_P2P_SEEDS` or `seeds.json` treats those
#     addresses as *anchors*: they are dialled before any DNS answer, they occupy reserved
#     outbound slots that learned addresses cannot take, and they are never evicted from
#     the store. Configuring a static seed therefore **disables DNS seeding entirely**
#     (unless a caller asks for `refresh_dns=True`): the operator has made the choice.
#   * **A DNS address is advisory input, never a slot.** A DNS-resolved or gossiped
#     address becomes an outbound peer only after this node has completed an authenticated
#     handshake to it *and* its genesis matched, and it still competes under the bucket cap
#     below. Address poisoning therefore cannot fill outbound slots; the adversary must
#     run reachable nodes.
#   * **Persistence breaks the bootstrap loop.** Peers that answered are saved and
#     restored on restart, anchors first, so a normal restart dials known peers and does
#     not ask DNS again. A DNS compromise at time T therefore cannot remove peers learned
#     before T from a node that restarts.
#
# **The eclipse defence, and why this combination.** The attack is: an adversary that can
# fill every outbound slot with its own nodes makes the victim see only its view of the
# chain. Four cheap, deterministic rules are used, because each closes one way to fill a
# slot and none of them is sufficient alone:
#
#   1. **A bounded outbound set** (`DISCOVERY_OUTBOUND_SLOTS`). The old code appended every
#      address it heard; an unbounded set is not a defence at all. This is the enabling fix.
#   2. **Network-prefix bucketing** (`DISCOVERY_BUCKET_CAP`): at most 2 learned outbound
#      slots per IPv4 /16, per IPv6 /32, or per registrable-looking hostname suffix. An
#      adversary with many addresses in few prefixes cannot take more than its share of
#      the slots, whatever order addresses arrive in. Bucketing is chosen over a fuzzy
#      "diversity score" because it is deterministic, testable and cannot be gamed by
#      one extra address.
#   3. **Operator anchors with reserved slots** (`DISCOVERY_ANCHOR_SLOTS`): static seeds and
#      configured peers are selected before learned addresses and are exempt from the
#      bucket cap. This is the trust-model counterpart to DNS: a compromised DNS seed
#      cannot evict the operator's own entry.
#   4. **Inbound is not outbound.** A peer that dials us, or advertises a listening address
#      in `hello`, is recorded as an inbound candidate and never enters the outbound set.
#      Only a successful outbound dial (an authenticated handshake *we* initiated) can
#      occupy an outbound slot, so an attacker cannot fill the dial set by connecting.
#
# What the rules do NOT do is stated in `docs/N-6-DISCOVERY.md`: an adversary that controls
# DNS *and* can run nodes from many distinct prefixes can still take every non-anchor slot,
# and a node whose only seed is DNS has no anchor. The measured simulation with and without
# the defence, and its limits, are there.

DISCOVERY_DEFAULT_PORT = 8643

#: Resolving seeds must never block a node for an unbounded time: one daemon thread per
#: name, abandoned after this many seconds, so the caller's wait is bounded even when the
#: system resolver is not.
DISCOVERY_DNS_TIMEOUT = 3.0
DISCOVERY_MAX_DNS_SEEDS = 8
DISCOVERY_MAX_ADDRESSES_PER_SEED = 16
DISCOVERY_MAX_STATIC_SEEDS = 64

#: One `getpeers` reply carries at most this many address records and one `getpeers`
#: request may carry many more than a node will accept. This is a hard wire bound, checked
#: before any parsing of the rest of the reply.
DISCOVERY_MAX_ADDRESSES = 64

#: The longest address string accepted (a hostname can be 253 characters plus ":65535").
DISCOVERY_MAX_ADDRESS_TEXT = 260

#: How many addresses one `discover()` call will *dial*. Gossip is untrusted input; the
#: number of handshakes one reply can make this node perform has to be bounded.
DISCOVERY_DIALS_PER_CALL = 8

#: The address table's capacity. This is a cache, not consensus state: bounded, oldest and
#: worst-first eviction, and a full table refuses a new candidate rather than growing.
DISCOVERY_STORE_CAPACITY = 512

#: How many inbound-advertised candidates are kept. An attacker can make this node accept
#: connections and send `listen` on each of them; that must not be able to flush the store.
DISCOVERY_INBOUND_MAX = 64

#: Outbound slots. This is the number the eclipse test saturates: learned outbound peers
#: (operator-configured peers are additional and always kept). Eight is the same order as
#: the peers this codebase's tests already use per node, and small enough that a bucket cap
#: of two is a meaningful fraction rather than a rounding error.
DISCOVERY_OUTBOUND_SLOTS = 8
DISCOVERY_BUCKET_CAP = 2

#: Reserved operator slots. Static seeds / configured peers are selected first, so this
#: many of the outbound slots are effectively unavailable to learned addresses.
DISCOVERY_ANCHOR_SLOTS = 2

#: A peer is not removed for being offline once: it is deprioritised after this many
#: consecutive failed attempts and can be revived by one success. Eviction never removes an
#: anchor.
DISCOVERY_DEAD_AFTER = 3

#: Bounds for one `Node.bootstrap()` call: how many candidates are dialled, how long each
#: dial may take, and how many reachable peers is "done". A seed node that is down must
#: cost a bounded number of seconds, not minutes.
DISCOVERY_BOOTSTRAP_ATTEMPTS = 12
DISCOVERY_BOOTSTRAP_TIMEOUT = 3.0
DISCOVERY_BOOTSTRAP_TARGET = 2

#: How many reachable peers a bootstrap asks for their address view.
DISCOVERY_BOOTSTRAP_GOSSIP = 3

#: The on-disk peer store and the operator seed override.
PEER_STORE_FILE = "peers.json"
PEER_STORE_VERSION = 1
SEEDS_FILE = "seeds.json"
SEED_STATIC_ENV = "RADIX_P2P_SEEDS"
SEED_DNS_ENV = "RADIX_P2P_DNS_SEEDS"

#: There is no launched network, so no DNS name is published here. These constants are
#: deliberately empty and the mechanism is exercised with an injected resolver. An
#: operator points `RADIX_P2P_DNS_SEEDS` or `seeds.json` at real names when one exists;
#: nothing in this file claims a real seed domain resolves.
DEFAULT_STATIC_SEEDS: tuple[str, ...] = ()
DEFAULT_DNS_SEEDS: tuple[str, ...] = ()

_HOST_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

#: How strongly a source is trusted as a *label* (not as a chain). Used only to avoid
#: downgrading an operator entry when a gossip record for the same address arrives.
_SOURCE_PRIORITY = {
    "inbound": 0,
    "hello": 1,
    "dns": 2,
    "gossip": 2,
    "dialed": 3,
    "static": 4,
    "operator": 5,
}


def _now_value(now: float | None = None) -> float:
    return time.time() if now is None else float(now)


def _valid_host(host: str) -> bool:
    """Whether `host` is an IP literal or a syntactically valid DNS name.

    Deliberately strict, because this string is about to be handed to `socket`. Rejecting
    whitespace, control characters, an empty label and an over-long name is what stops a
    peer from smuggling something that is not an address into the store.
    """
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return all(_HOST_LABEL.match(label) for label in host.rstrip(".").split("."))


def _format_host_port(host: str, port: int) -> str:
    """Canonical `host:port`, bracketing an IPv6 literal so `host:port` stays parseable."""
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return f"{host.lower().rstrip('.')}:{port}"
    if parsed.version == 6:
        return f"[{parsed.compressed}]:{port}"
    return f"{parsed.compressed}:{port}"


def parse_peer_address(text) -> str:
    """Normalise one dialable `host:port`, or raise `PeerError` naming why not.

    This is the ONLY constructor of an address that may enter the peer store, the wire or
    the dial set. It accepts IPv4, bracketed IPv6 and DNS hostnames; it refuses an empty or
    over-long string, whitespace/control characters, a missing or non-numeric port, a port
    outside 1..65535, a malformed hostname and a bracketed non-IP. Normalisation lowercases
    the name and compresses IP literals, so `EXAMPLE.com:8643` and `example.com:08643` are
    one store entry, not two.
    """
    if not isinstance(text, str):
        raise PeerError(f"a peer address must be a string, not {type(text).__name__}")
    candidate = text.strip()
    if not candidate:
        raise PeerError("an empty string is not a peer address")
    if len(candidate) > DISCOVERY_MAX_ADDRESS_TEXT:
        raise PeerError(
            f"a peer address of {len(candidate)} characters is over the bound of "
            f"{DISCOVERY_MAX_ADDRESS_TEXT}"
        )
    if any(character.isspace() or ord(character) < 32 for character in candidate):
        raise PeerError(f"{text!r} contains whitespace or a control character")
    bracketed = candidate.startswith("[")
    if bracketed:
        host, separator, rest = candidate[1:].partition("]")
        if not separator or not rest.startswith(":"):
            raise PeerError(f"{text!r} is not a bracketed IPv6 address and port")
        port_text = rest[1:]
    else:
        host, separator, port_text = candidate.rpartition(":")
        if not separator:
            raise PeerError(f"a peer address must look like host:port, not {text!r}")
    if not host:
        raise PeerError(f"{text!r} has no host")
    if not port_text.isdigit():
        raise PeerError(f"{text!r} does not have a numeric port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise PeerError(f"{text!r} has port {port}, outside 1..65535")
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        parsed = None
    if parsed is not None:
        return _format_host_port(str(parsed), port)
    if bracketed:
        raise PeerError(f"{text!r} brackets a host that is not an IP address")
    lowered = host.rstrip(".").lower()
    if not _valid_host(lowered):
        raise PeerError(f"{text!r} is not host:port with a valid hostname")
    return f"{lowered}:{port}"


def split_peer_address(address: str) -> tuple[str, int]:
    """Split a normalised address into `(host, port)`, unbracketing IPv6."""
    host, _, port = address.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


def address_bucket(address: str) -> str:
    """The eclipse-defence bucket of one address.

    IPv4: the /16 network. IPv6: the /32 network. Hostname: the last two labels, which is a
    best-effort stand-in for the registrable domain (there is no public-suffix list in this
    tree). Two addresses in one bucket are treated as likely to be the same operator for
    outbound-selection purposes -- which is exactly the assumption an eclipse attacker
    breaks if it owns few prefixes, and exactly why a /16 bucket is the right granularity
    for the attack the plan names.
    """
    host, _port = split_peer_address(parse_peer_address(address))
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        labels = host.rstrip(".").split(".")
        return "name:" + ".".join(labels[-2:])
    prefix = 16 if parsed.version == 4 else 32
    return str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))


def parse_seed_name(text, *, default_port: int = DISCOVERY_DEFAULT_PORT) -> str:
    """Normalise one DNS seed name (or a seed address) to a dialable `host:port`.

    A seed name may be given bare (`seed.example`) or with an explicit port
    (`seed.example:9643`); a bare name takes `DISCOVERY_DEFAULT_PORT`, which is the
    shipped `--p2p-port` default. A bare IP is accepted for operator convenience.
    """
    if not isinstance(text, str):
        raise PeerError(f"a DNS seed must be a string, not {type(text).__name__}")
    candidate = text.strip()
    if not candidate or len(candidate) > DISCOVERY_MAX_ADDRESS_TEXT:
        raise PeerError(f"{text!r} is not a usable DNS seed name")
    if candidate.startswith("["):
        return parse_peer_address(candidate)
    host, separator, port_text = candidate.rpartition(":")
    if separator and port_text.isdigit():
        return parse_peer_address(candidate)
    if separator:
        raise PeerError(f"{text!r} is not a hostname or hostname:port")
    return parse_peer_address(f"{candidate.rstrip('.').lower()}:{int(default_port)}")


def diverse_addresses(
    addresses,
    limit: int = DISCOVERY_MAX_ADDRESSES,
    bucket_cap: int | None = DISCOVERY_BUCKET_CAP,
) -> list[str]:
    """Order addresses round-robin by bucket, with at most `bucket_cap` per bucket.

    Used both to choose which gossiped addresses to dial and to answer `getpeers`: a list
    that is 64 records from one /16 is an eclipse weapon, not an address view, so a node
    never produces one by accident. `bucket_cap=None` disables the cap (used only by the
    measurement script to reproduce the pre-N-6 policy).
    """
    limit = max(0, int(limit))
    buckets: "collections.OrderedDict[str, list[str]]" = collections.OrderedDict()
    for address in addresses:
        try:
            bucket = address_bucket(address)
        except PeerError:
            continue
        buckets.setdefault(bucket, []).append(address)
    ordered: list[str] = []
    counts: dict[str, int] = {}
    while len(ordered) < limit:
        progressed = False
        for bucket, items in buckets.items():
            if bucket_cap is not None and counts.get(bucket, 0) >= bucket_cap:
                continue
            if not items:
                continue
            ordered.append(items.pop(0))
            counts[bucket] = counts.get(bucket, 0) + 1
            progressed = True
            if len(ordered) >= limit:
                break
        if not progressed:
            break
    return ordered


# ----------------------------------------------------------------- DNS seed resolution


def _default_dns_resolver(name: str, port: int, timeout: float | None = None) -> list[str]:
    """Resolve one DNS seed with the system resolver, keeping only public addresses.

    The filter matters: a DNS answer that points at loopback, link-local, private or
    otherwise non-global space would let a compromised seed steer a node at services that
    are not peers (including its own localhost). `tests/` inject a resolver instead, which
    is how the mechanism is exercised without caring about DNS.
    """
    found: list[str] = []
    for info in socket.getaddrinfo(name, port, type=socket.SOCK_STREAM):
        sockaddr = info[4]
        if not sockaddr:
            continue
        host = str(sockaddr[0]).split("%", 1)[0]
        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            continue
        if not parsed.is_global:
            continue
        found.append(_format_host_port(str(parsed), int(sockaddr[1] or port)))
    return found


def resolve_dns_seeds(
    names,
    *,
    resolver=None,
    timeout: float = DISCOVERY_DNS_TIMEOUT,
    port: int = DISCOVERY_DEFAULT_PORT,
) -> dict:
    """Resolve DNS seed names, bounded in count, per-seed results and wall-clock time.

    Returns `{"addresses": [...], "queries": n, "errors": {name: reason}, "refused": n}`.
    A resolver that hangs is abandoned after `timeout` seconds (a daemon thread), so one
    bad seed cannot stop a node starting; the caller still learns that it happened. An
    over-limit name list, or a name that is not a syntactically valid seed, is a
    `PeerError` -- operator configuration errors are refused by name, not silently dropped.
    """
    names = list(names or ())
    if len(names) > DISCOVERY_MAX_DNS_SEEDS:
        raise PeerError(
            f"{len(names)} DNS seeds configured, over the bound of "
            f"{DISCOVERY_MAX_DNS_SEEDS}"
        )
    resolver = resolver or _default_dns_resolver
    addresses: list[str] = []
    seen: set[str] = set()
    errors: dict[str, str] = {}
    queries = 0
    refused = 0
    for name in names:
        target = parse_seed_name(name, default_port=port)
        host, target_port = split_peer_address(target)
        label = str(name)
        queries += 1
        box: dict[str, object] = {}

        def run(host=host, target_port=target_port):
            try:
                box["found"] = resolver(host, target_port)
            except BaseException as error:  # noqa: BLE001 - reported, never raised here
                box["error"] = f"{type(error).__name__}: {error}"

        thread = threading.Thread(target=run, name=f"dns-seed-{queries}", daemon=True)
        thread.start()
        thread.join(max(0.05, float(timeout)))
        if thread.is_alive():
            errors[label] = f"no answer within {timeout:g}s"
            continue
        if "error" in box:
            errors[label] = str(box["error"])
            continue
        found = box.get("found") or []
        if not isinstance(found, (list, tuple)):
            errors[label] = "the resolver did not return a list of addresses"
            continue
        for raw in list(found)[:DISCOVERY_MAX_ADDRESSES_PER_SEED]:
            text = str(raw).strip()
            try:
                address = parse_peer_address(text)
            except PeerError:
                try:
                    address = parse_peer_address(f"{text}:{target_port}")
                except PeerError:
                    refused += 1
                    continue
            if address in seen:
                continue
            seen.add(address)
            addresses.append(address)
    return {
        "addresses": addresses,
        "queries": queries,
        "errors": errors,
        "refused": refused,
    }


# ------------------------------------------------------- operator seed configuration


def _split_seed_text(value) -> list[str]:
    if isinstance(value, str):
        return [part for part in re.split(r"[,;\s]+", value) if part]
    if isinstance(value, (list, tuple)):
        return [str(part) for part in value]
    raise PeerError(f"a seed list must be a string or a list, not {type(value).__name__}")


def _validate_static_seeds(values) -> list[str]:
    items = _split_seed_text(values)
    if len(items) > DISCOVERY_MAX_STATIC_SEEDS:
        raise PeerError(
            f"{len(items)} static seeds configured, over the bound of "
            f"{DISCOVERY_MAX_STATIC_SEEDS}"
        )
    validated: list[str] = []
    for item in items:
        address = parse_peer_address(item)
        if address not in validated:
            validated.append(address)
    return validated


def _validate_dns_seeds(values) -> list[str]:
    items = _split_seed_text(values)
    if len(items) > DISCOVERY_MAX_DNS_SEEDS:
        raise PeerError(
            f"{len(items)} DNS seeds configured, over the bound of "
            f"{DISCOVERY_MAX_DNS_SEEDS}"
        )
    validated: list[str] = []
    for item in items:
        name = parse_seed_name(item)
        if name not in validated:
            validated.append(name)
    return validated


def seed_config_from_environment(environ=None) -> tuple[list[str] | None, list[str] | None]:
    """The operator's environment override for seeds, already validated.

    `RADIX_P2P_SEEDS` is a comma/whitespace-separated list of `host:port` addresses this
    node will dial; setting it **replaces** DNS seeding, because an operator who names
    peers has made the choice. `RADIX_P2P_DNS_SEEDS` names DNS seeds used only when no
    static seed is configured. Both are validated here so a typo is refused by name at
    start-up instead of becoming one more unreachable address.
    """
    environment = os.environ if environ is None else environ
    static = environment.get(SEED_STATIC_ENV)
    dns = environment.get(SEED_DNS_ENV)
    return (
        _validate_static_seeds(static) if static else None,
        _validate_dns_seeds(dns) if dns else None,
    )


def _load_seed_file(data_dir) -> tuple[list[str], list[str]]:
    path = Path(data_dir) / SEEDS_FILE
    if not path.exists():
        return [], []
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise PeerError(f"{path} could not be read: {error}") from None
    if not isinstance(payload, dict):
        raise PeerError(f"{path} must contain a JSON object, not {type(payload).__name__}")
    return (
        _validate_static_seeds(payload.get("static", [])),
        _validate_dns_seeds(payload.get("dns", [])),
    )


class SeedConfig:
    """The operator's seed settings, resolved once and reported in `/api/status`.

    Precedence per source: explicit constructor argument, then environment variable, then
    `seeds.json` in the data directory, then the (empty) defaults. There is no merging
    between levels: a level that is set is the whole answer for that source, which makes
    "which seeds is this node using" answerable from `discover`'s report.
    """

    __slots__ = ("static", "dns", "sources")

    def __init__(self, static=(), dns=(), sources=None) -> None:
        self.static = list(static)
        self.dns = list(dns)
        self.sources = dict(sources or {})

    @classmethod
    def load(cls, data_dir=None, *, static=None, dns=None) -> "SeedConfig":
        file_static, file_dns = _load_seed_file(data_dir) if data_dir is not None else ([], [])
        env_static, env_dns = seed_config_from_environment()
        if static is not None:
            chosen_static = _validate_static_seeds(static)
            static_source = "argument"
        elif env_static is not None:
            chosen_static = env_static
            static_source = "environment"
        elif file_static:
            chosen_static = file_static
            static_source = "file"
        else:
            chosen_static = list(DEFAULT_STATIC_SEEDS)
            static_source = "default"
        if dns is not None:
            chosen_dns = _validate_dns_seeds(dns)
            dns_source = "argument"
        elif env_dns is not None:
            chosen_dns = env_dns
            dns_source = "environment"
        elif file_dns:
            chosen_dns = file_dns
            dns_source = "file"
        else:
            chosen_dns = list(DEFAULT_DNS_SEEDS)
            dns_source = "default"
        return cls(chosen_static, chosen_dns, {"static": static_source, "dns": dns_source})

    def resolved(self, *, static=None, dns=None) -> tuple[list[str], list[str], dict]:
        """This call's effective seeds, with a one-shot override replacing a source."""
        use_static = _validate_static_seeds(static) if static is not None else list(self.static)
        use_dns = _validate_dns_seeds(dns) if dns is not None else list(self.dns)
        sources = dict(self.sources)
        if static is not None:
            sources["static"] = "argument"
        if dns is not None:
            sources["dns"] = "argument"
        return use_static, use_dns, sources

    def describe(self) -> dict:
        return {
            "static": list(self.static),
            "dns": list(self.dns),
            "sources": dict(self.sources),
        }


# ---------------------------------------------------------------- persisted peer store


def _atomic_write_text(path: Path, text: str) -> None:
    """Write a small local file atomically (same contract as `store.atomic_write`).

    Duplicated rather than imported because `p2p` is imported by `store`'s dependants and
    must not gain a dependency on the ledger module; the pattern is three lines. (The one
    exception is the leaf module `.permissions`, which cannot create a cycle.)
    """
    ensure_private_directory(path.parent)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-peers-", text=True)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        leftover = Path(temporary)
        if leftover.exists():
            leftover.unlink()
        raise


class PeerStore:
    """A persisted, bounded address table with liveness and eclipse-resistant selection.

    Entries are candidates, not connections: an address becomes an *outbound* peer only
    after this node dialled it successfully (see `note_success`), and `select_outbound`
    is the single function that decides which learned candidates occupy the bounded
    outbound slots. That split is the security property: untrusted input (DNS answers,
    `getpeers` records, `hello` announcements) can only ever become a candidate, so the
    number of handshakes it can force and the number of slots it can occupy are both
    bounded and both independent of how many addresses it sends.

    Anchors (operator-configured peers and static seeds after a successful hello) are
    never evicted and are selected before anything learned. The file is a cache: a corrupt
    or unreadable `peers.json` is reported and ignored, never a start-up refusal, because
    losing a cache must not brick a node.

    Thread-safe: the listener records inbound announcements while discovery runs.
    """

    def __init__(
        self,
        path=None,
        *,
        persist: bool = True,
        capacity: int = DISCOVERY_STORE_CAPACITY,
        log=None,
    ) -> None:
        self.path = Path(path) if path is not None else None
        self.persist = bool(persist and self.path is not None)
        self.capacity = max(1, int(capacity))
        self._log = log
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}
        self._last_evicted: list[str] = []
        self._refused = {"invalid": 0, "capacity": 0, "inbound": 0, "bucket": 0}
        self._invalid_on_load = 0

    # ------------------------------------------------------------------ loading

    @classmethod
    def load(
        cls,
        data_dir=None,
        *,
        persist: bool = True,
        capacity: int = DISCOVERY_STORE_CAPACITY,
        log=None,
    ) -> "PeerStore":
        path = Path(data_dir) / PEER_STORE_FILE if (persist and data_dir is not None) else None
        store = cls(path, persist=persist, capacity=capacity, log=log)
        store._load_from_disk()
        return store

    def _log_event(self, event: str, level: str = "info", **fields) -> None:
        log = self._log
        if log is None:
            return
        try:
            log.event(event, level=level, **fields)
        except Exception:  # noqa: BLE001 - a cache must never break the node
            pass

    @staticmethod
    def _entry_from_record(record: dict) -> dict | None:
        if not isinstance(record, dict):
            return None
        try:
            address = parse_peer_address(record.get("address"))
        except PeerError:
            return None

        def number(name: str, default=0) -> int:
            value = record.get(name, default)
            if value is None:
                return default
            try:
                return max(0, min(int(value), 2**53))
            except (TypeError, ValueError):
                return default

        def optional_number(name: str) -> int | None:
            value = record.get(name)
            if value is None:
                return None
            try:
                return max(0, min(int(value), 2**53))
            except (TypeError, ValueError):
                return None

        source = str(record.get("source") or "gossip")
        if source not in _SOURCE_PRIORITY:
            source = "gossip"
        direction = "inbound" if record.get("direction") == "inbound" else "outbound"
        return {
            "address": address,
            "source": source,
            "direction": direction,
            "anchor": bool(record.get("anchor")),
            "first_seen": number("first_seen"),
            "last_seen": optional_number("last_seen"),
            "last_attempt": optional_number("last_attempt"),
            "last_success": optional_number("last_success"),
            "last_failure": optional_number("last_failure"),
            "successes": number("successes"),
            "failures": number("failures"),
            "consecutive_failures": number("consecutive_failures"),
            "last_error": (str(record.get("last_error") or "")[:120] or None),
        }

    def _load_from_disk(self) -> None:
        if not self.persist or self.path is None or not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8-sig"))
            if not isinstance(payload, dict):
                raise ValueError(f"top-level value is {type(payload).__name__}, not an object")
            version = payload.get("version")
            if version != PEER_STORE_VERSION:
                raise ValueError(
                    f"version {version!r} is not {PEER_STORE_VERSION}"
                )
            records = payload.get("peers")
            if not isinstance(records, list):
                raise ValueError("`peers` is not a list")
        except (OSError, ValueError) as error:
            self._log_event(
                "peers.store_unreadable", level="warn", path=str(self.path), reason=str(error)
            )
            return
        for record in records[: self.capacity]:
            entry = self._entry_from_record(record)
            if entry is None:
                self._invalid_on_load += 1
                continue
            self._entries[entry["address"]] = entry
        if self._invalid_on_load:
            self._log_event(
                "peers.store_partial", level="warn", invalid=self._invalid_on_load
            )

    # ------------------------------------------------------------------ writing

    def save(self) -> None:
        """Atomically persist the table. A failure is raised for the caller to report."""
        if not self.persist or self.path is None:
            return
        with self._lock:
            records = [dict(entry) for entry in self._entries.values()]
        records.sort(key=lambda entry: (not entry["anchor"], entry["first_seen"], entry["address"]))
        payload = {
            "version": PEER_STORE_VERSION,
            "updated_at": int(time.time()),
            "peers": records,
        }
        _atomic_write_text(self.path, json.dumps(payload, indent=1, sort_keys=True))

    # ------------------------------------------------------------------ mutation

    def _merge_locked(self, entry: dict, *, source: str, direction: str, anchor: bool, moment: float) -> None:
        if anchor:
            entry["anchor"] = True
            if _SOURCE_PRIORITY.get("operator", 0) > _SOURCE_PRIORITY.get(entry["source"], 0):
                entry["source"] = "operator"
        elif _SOURCE_PRIORITY.get(source, 0) > _SOURCE_PRIORITY.get(entry["source"], 0):
            entry["source"] = source
        if direction == "outbound":
            entry["direction"] = "outbound"
        if source == "inbound" and entry["last_seen"] is None:
            entry["last_seen"] = moment

    def _ensure_locked(self, address: str, *, source: str, moment: float) -> dict:
        entry = self._entries.get(address)
        if entry is not None:
            return entry
        entry = {
            "address": address,
            "source": source,
            "direction": "outbound",
            "anchor": False,
            "first_seen": moment,
            "last_seen": None,
            "last_attempt": None,
            "last_success": None,
            "last_failure": None,
            "successes": 0,
            "failures": 0,
            "consecutive_failures": 0,
            "last_error": None,
        }
        self._entries[address] = entry
        return entry

    def add(
        self,
        address,
        *,
        source: str = "gossip",
        direction: str = "outbound",
        anchor: bool = False,
        now: float | None = None,
    ) -> bool:
        """Record a candidate address. Returns False when the table refused it.

        Refusal reasons are counted (`report()["refused"]`): an invalid address, the
        capacity bound with only anchors left to evict, or too many inbound candidates.
        A candidate is NOT a peer; see `note_success` and `select_outbound`.
        """
        try:
            normalised = parse_peer_address(address)
        except PeerError:
            with self._lock:
                self._refused["invalid"] += 1
            return False
        moment = _now_value(now)
        with self._lock:
            existing = self._entries.get(normalised)
            if existing is not None:
                self._merge_locked(
                    existing, source=source, direction=direction, anchor=anchor, moment=moment
                )
                return True
            if source == "inbound" and sum(
                1 for entry in self._entries.values() if entry["source"] == "inbound"
            ) >= DISCOVERY_INBOUND_MAX:
                self._refused["inbound"] += 1
                return False
            if len(self._entries) >= self.capacity and not self._evict_one_locked():
                self._refused["capacity"] += 1
                return False
            entry = self._ensure_locked(normalised, source=source, moment=moment)
            if anchor:
                entry["anchor"] = True
                entry["source"] = "operator"
            if direction == "inbound":
                entry["direction"] = "inbound"
                entry["last_seen"] = moment
            return True

    def note_success(
        self,
        address,
        *,
        latency_ms: float | None = None,
        now: float | None = None,
    ) -> bool:
        """Record a completed authenticated handshake to `address` that this node started.

        This is the only transition from candidate to *tried*, and `select_outbound` only
        considers tried entries, so nothing a peer says about an address can occupy a slot.
        """
        try:
            normalised = parse_peer_address(address)
        except PeerError:
            with self._lock:
                self._refused["invalid"] += 1
            return False
        moment = _now_value(now)
        with self._lock:
            entry = self._entries.get(normalised)
            if entry is None:
                if len(self._entries) >= self.capacity and not self._evict_one_locked():
                    self._refused["capacity"] += 1
                    return False
                entry = self._ensure_locked(normalised, source="dialed", moment=moment)
            entry["successes"] = min(entry["successes"] + 1, 2**31)
            entry["consecutive_failures"] = 0
            entry["last_seen"] = moment
            entry["last_success"] = moment
            entry["last_attempt"] = moment
            entry["last_error"] = None
            entry["direction"] = "outbound"
            if entry["source"] == "inbound":
                entry["source"] = "dialed"
            return True

    def note_failure(
        self,
        address,
        *,
        reason: str = "",
        now: float | None = None,
    ) -> bool:
        """Record a failed dial. Enough consecutive failures deprioritise, never delete."""
        try:
            normalised = parse_peer_address(address)
        except PeerError:
            with self._lock:
                self._refused["invalid"] += 1
            return False
        moment = _now_value(now)
        with self._lock:
            entry = self._entries.get(normalised)
            if entry is None:
                if len(self._entries) >= self.capacity and not self._evict_one_locked():
                    self._refused["capacity"] += 1
                    return False
                entry = self._ensure_locked(normalised, source="dialed", moment=moment)
            entry["failures"] = min(entry["failures"] + 1, 2**31)
            entry["consecutive_failures"] = min(entry["consecutive_failures"] + 1, 2**31)
            entry["last_failure"] = moment
            entry["last_attempt"] = moment
            entry["last_error"] = (str(reason)[:120] or None)
            return True

    def mark_anchor(self, address, *, now: float | None = None) -> bool:
        """Promote a verified operator seed to an anchor (never evicted, always selected)."""
        try:
            normalised = parse_peer_address(address)
        except PeerError:
            return False
        moment = _now_value(now)
        with self._lock:
            entry = self._entries.get(normalised)
            if entry is None:
                return False
            entry["anchor"] = True
            if _SOURCE_PRIORITY.get("operator", 0) > _SOURCE_PRIORITY.get(entry["source"], 0):
                entry["source"] = "operator"
            entry["last_seen"] = entry["last_seen"] or moment
        return True

    def _evict_one_locked(self) -> bool:
        """Evict the worst non-anchor entry. Anchors are never evicted."""
        candidates = [entry for entry in self._entries.values() if not entry["anchor"]]
        if not candidates:
            return False
        worst = min(
            candidates,
            key=lambda entry: (
                entry["successes"] > 0,
                entry["source"] != "inbound",
                -entry["consecutive_failures"],
                entry["last_seen"] or 0,
                entry["address"],
            ),
        )
        del self._entries[worst["address"]]
        self._last_evicted.append(worst["address"])
        self._last_evicted = self._last_evicted[-8:]
        return True

    # ------------------------------------------------------------------ queries

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __contains__(self, address) -> bool:
        try:
            normalised = parse_peer_address(address)
        except PeerError:
            return False
        with self._lock:
            return normalised in self._entries

    def get(self, address) -> dict | None:
        try:
            normalised = parse_peer_address(address)
        except PeerError:
            return None
        with self._lock:
            entry = self._entries.get(normalised)
            return dict(entry) if entry is not None else None

    def is_anchor(self, address) -> bool:
        entry = self.get(address)
        return bool(entry and entry["anchor"])

    def _snapshot_locked(self) -> list[dict]:
        return [dict(entry) for entry in self._entries.values()]

    def _dead(self, entry: dict, now: float) -> bool:
        if entry["anchor"]:
            return False
        if entry["successes"] <= 0:
            return False
        return entry["consecutive_failures"] >= DISCOVERY_DEAD_AFTER

    def anchors(self) -> list[str]:
        with self._lock:
            entries = self._snapshot_locked()
        return [
            entry["address"]
            for entry in sorted(entries, key=lambda item: (item["first_seen"], item["address"]))
            if entry["anchor"]
        ]

    def tried(self, *, live_only: bool = False, now: float | None = None) -> list[str]:
        moment = _now_value(now)
        with self._lock:
            entries = self._snapshot_locked()
        chosen = [
            entry
            for entry in entries
            if entry["successes"] > 0 and entry["direction"] == "outbound"
            and not (live_only and self._dead(entry, moment))
        ]
        chosen.sort(key=lambda entry: (-entry["successes"], -(entry["last_success"] or 0), entry["address"]))
        return [entry["address"] for entry in chosen]

    def candidates(self, *, limit: int = DISCOVERY_BOOTSTRAP_ATTEMPTS, now: float | None = None) -> list[str]:
        """Untried, non-inbound, non-dead candidates in bucket-diverse order."""
        moment = _now_value(now)
        with self._lock:
            entries = self._snapshot_locked()
        usable = [
            entry
            for entry in entries
            if entry["successes"] == 0
            and entry["direction"] == "outbound"
            and entry["source"] != "inbound"
            and entry["consecutive_failures"] < DISCOVERY_DEAD_AFTER
        ]
        usable.sort(key=lambda entry: (entry["consecutive_failures"], entry["first_seen"], entry["address"]))
        return diverse_addresses(
            [entry["address"] for entry in usable], limit=max(0, int(limit))
        )

    def select_outbound(
        self,
        *,
        slots: int = DISCOVERY_OUTBOUND_SLOTS,
        bucket_cap: int | None = DISCOVERY_BUCKET_CAP,
        now: float | None = None,
    ) -> list[str]:
        """Choose the learned outbound peers for the bounded slot set.

        Anchors first (reserved, exempt from the bucket cap), then tried peers by liveness,
        each bucket capped at `bucket_cap`. `bucket_cap=None` exists for the N-6
        measurement script, which compares this policy against the pre-N-6 one; the node
        never passes it. The result is deterministic for a given table.
        """
        moment = _now_value(now)
        slots = max(0, int(slots))
        with self._lock:
            entries = self._snapshot_locked()
        anchors = sorted(
            (entry for entry in entries if entry["anchor"]),
            key=lambda entry: (entry["first_seen"], entry["address"]),
        )
        chosen: list[str] = []
        counts: dict[str, int] = {}
        for entry in anchors:
            if len(chosen) >= slots:
                break
            # Anchors are exempt from the bucket cap: they are the operator's trust input,
            # not something the adversary's addresses compete with. They are also not counted
            # toward a bucket, so a learned candidate in the same prefix still gets its share.
            chosen.append(entry["address"])
        learned = [
            entry
            for entry in entries
            if not entry["anchor"]
            and entry["successes"] > 0
            and entry["direction"] == "outbound"
            and not self._dead(entry, moment)
        ]
        learned.sort(
            key=lambda entry: (
                -entry["successes"],
                -(entry["last_success"] or 0),
                entry["address"],
            )
        )
        for entry in learned:
            if len(chosen) >= slots:
                break
            bucket = address_bucket(entry["address"])
            if bucket_cap is not None and counts.get(bucket, 0) >= bucket_cap:
                continue
            chosen.append(entry["address"])
            counts[bucket] = counts.get(bucket, 0) + 1
        return chosen

    def gossip_entries(
        self,
        *,
        exclude=(),
        limit: int = DISCOVERY_MAX_ADDRESSES,
        now: float | None = None,
    ) -> list[dict]:
        """Records this node is willing to hand a peer.

        Anchors and tried-live peers only: a node does not gossip an address it has never
        verified, so an attacker cannot use an honest node to launder its address list. The
        reply is also bucket-diverse, capped at two per bucket (`diverse_addresses`), so a
        node cannot hand out an eclipse-shaped list either. `last_seen`/`last_success` are
        included so a receiver can prefer addresses someone actually reached -- never
        trusted, but cheap to use.
        """
        moment = _now_value(now)
        excluded = set()
        for address in exclude:
            try:
                excluded.add(parse_peer_address(address))
            except PeerError:
                continue
        with self._lock:
            entries = self._snapshot_locked()
        ordered: list[dict] = []
        seen: set[str] = set()
        anchors = sorted(
            (entry for entry in entries if entry["anchor"]),
            key=lambda entry: (entry["first_seen"], entry["address"]),
        )
        tried = [
            entry
            for entry in entries
            if not entry["anchor"]
            and entry["successes"] > 0
            and not self._dead(entry, moment)
        ]
        tried.sort(key=lambda entry: (-entry["successes"], -(entry["last_success"] or 0), entry["address"]))
        for entry in anchors + tried:
            address = entry["address"]
            if address in excluded or address in seen:
                continue
            seen.add(address)
            ordered.append(
                {
                    "address": address,
                    "last_seen": int(entry["last_seen"]) if entry["last_seen"] else None,
                    "last_success": int(entry["last_success"]) if entry["last_success"] else None,
                }
            )
        diverse = diverse_addresses([item["address"] for item in ordered], limit=limit)
        by_address = {item["address"]: item for item in ordered}
        return [by_address[address] for address in diverse]

    def report(self, *, now: float | None = None) -> dict:
        moment = _now_value(now)
        with self._lock:
            entries = self._snapshot_locked()
            refused = dict(self._refused)
            evicted = list(self._last_evicted)
        tried = [entry for entry in entries if entry["successes"] > 0]
        dead = [entry for entry in tried if self._dead(entry, moment)]
        inbound = [entry for entry in entries if entry["direction"] == "inbound"]
        buckets = {address_bucket(entry["address"]) for entry in tried}
        return {
            "file": self.path.name if self.path is not None else None,
            "persisted": self.persist,
            "addresses": len(entries),
            "capacity": self.capacity,
            "anchors": sum(1 for entry in entries if entry["anchor"]),
            "tried": len(tried),
            "live": sum(1 for entry in tried if not self._dead(entry, moment)),
            "dead": len(dead),
            "inbound": len(inbound),
            "tried_buckets": len(buckets),
            "outbound_slots": DISCOVERY_OUTBOUND_SLOTS,
            "bucket_cap": DISCOVERY_BUCKET_CAP,
            "anchor_slots": DISCOVERY_ANCHOR_SLOTS,
            "selected": self.select_outbound(now=moment),
            "refused": refused,
            "last_evicted": evicted,
        }


# ------------------------------------------------------------- address wire records


def decode_peer_reply(reply) -> list[dict]:
    """Parse a `peers` reply into bounded address records.

    Two accepted shapes, so address gossip is additive on a protocol-5 message instead of
    a version bump:

    * `addrs`: the N-6 records, a list of `{"address": "host:port", "last_seen": int|null,
      "last_success": int|null}`. Over the bound, or a malformed record, refuses the whole
      reply by name: a peer that cannot encode an address within the documented shape is
      not one this node should be dialling from.
    * `peers`: the pre-N-6 list of `host:port` strings, tolerated and deduplicated. Junk in
      this legacy field is skipped rather than refusing, because it is what old nodes send
      and a v5 node must still learn from them.

    Records are candidates. Parsing a reply never dials or admits anything.
    """
    if not isinstance(reply, dict):
        raise PeerError(f"a peers reply must be an object, not {type(reply).__name__}")
    kind = reply.get("type")
    if kind not in ("peers", None):
        raise PeerError(f"expected a 'peers' reply, got {kind!r}")
    records: list[dict] = []
    seen: set[str] = set()

    raw_records = reply.get("addrs", [])
    if raw_records is None:
        raw_records = []
    if not isinstance(raw_records, list):
        raise PeerError("a peers reply's `addrs` is not a list")
    if len(raw_records) > DISCOVERY_MAX_ADDRESSES:
        raise PeerError(
            f"a peers reply carries {len(raw_records)} addresses, over the bound of "
            f"{DISCOVERY_MAX_ADDRESSES}"
        )
    for item in raw_records:
        candidate = item.get("address") if isinstance(item, dict) else item
        if not isinstance(candidate, str):
            raise PeerError("a peers reply has an address record without an address")
        address = parse_peer_address(candidate)
        if address in seen:
            continue
        seen.add(address)

        def optional(value) -> int | None:
            if value is None:
                return None
            try:
                return max(0, int(value))
            except (TypeError, ValueError):
                raise PeerError(
                    "a peers reply has a non-integer timestamp in an address record"
                ) from None

        last_seen = optional(item.get("last_seen")) if isinstance(item, dict) else None
        last_success = optional(item.get("last_success")) if isinstance(item, dict) else None
        records.append(
            {"address": address, "last_seen": last_seen, "last_success": last_success}
        )

    raw_peers = reply.get("peers", [])
    if raw_peers is None:
        raw_peers = []
    if not isinstance(raw_peers, list):
        raise PeerError("a peers reply's `peers` is not a list")
    for item in raw_peers[:DISCOVERY_MAX_ADDRESSES]:
        if not isinstance(item, str):
            continue
        try:
            address = parse_peer_address(item)
        except PeerError:
            continue
        if address in seen:
            continue
        seen.add(address)
        records.append({"address": address, "last_seen": None, "last_success": None})
    return records


# ============================================================================
# Peer scoring, bans and the aggregate inbound byte budget (PLAN N-7)
# ============================================================================
#
# READ THIS BEFORE ADDING A SCORING RULE. The trap is a scoring system that can be used
# AGAINST an honest peer: an adversary who can get a victim banned has a censorship primitive
# that is worse than no scoring at all. Every rule in `PeerScoring` therefore answers ONE
# question: **who controls the evidence?**
#
#   * `frame`  -- bytes the peer itself sealed under a session key only it holds. A third
#                 party cannot inject a bad AEAD tag, a replay or unparseable JSON into
#                 someone else's session, so the evidence is the peer's own. A *single* bad
#                 frame can be a network glitch or a bug, which is why the rule is
#                 threshold + decay and not "one strike".
#   * `message` -- a well-sealed message whose own fields are malformed (an over-limit list,
#                 a non-hex hash, a hash that does not match the body it arrived with, an
#                 unknown message type). Same argument: the frame is authenticated, so the
#                 content is the sender's.
#   * `budget` -- the peer exhausted its OWN per-peer rate/work share. Only that peer's
#                 messages consume that share.
#
# DELIBERATELY NOT SCORED, and each would be an attack if it were:
#
#   * **Consensus / policy refusals.** "block does not follow our tip", "invalid proof",
#     "double spend", "already in the mempool", "spend is anchored to a different block" --
#     an honest peer on a competing fork, a partitioned view, or with a different mempool
#     policy produces exactly those. An attacker who can feed us a fork or flood the node
#     could otherwise get honest peers banned, and a partition would become self-amplifying.
#   * **Node-wide budget and full-queue refusals.** Those are caused by OTHER peers' load as
#     much as by this one's. N-8 still disconnects a peer on a 16-refusal streak (a liveness
#     choice), but that streak is not ban evidence.
#   * **Anything before identity possession is proven.** A peer claims an identity in the
#     handshake hello; it proves possession only in the `p2p.finish` signature. Banning on
#     the claimed key would let anyone claim a victim's key and get the victim banned.
#
# The two consequences together are what make the ban "real" without making it a weapon:
# by the time a score can be charged the evidence is this peer's own authenticated output,
# the threshold is reachable only by repeated behaviour, and the score decays so one glitch
# is forgotten.

#: The longest ban reason stored/logged. A reason string is peer-influenced text, so it is
#: bounded like every other peer-influenced string in this module.
BAN_REASON_MAX = 200


def _identity_key(identity) -> str | None:
    """Normalise a node identity to lowercase hex, or None if it is not a 32-byte node key.

    The scoreboard and ban list are keyed by the raw Ed25519 public key -- the same identity
    the handshake proves -- so a peer cannot change its identity by reconnecting. Anything
    that is not exactly 32 bytes (a connection label, ``None``, ``"unknown"``) is not an
    authenticated identity and is never scored or banned.
    """
    if isinstance(identity, (bytes, bytearray)):
        raw = bytes(identity)
        return raw.hex() if len(raw) == ED25519_PUBLIC_BYTES else None
    if isinstance(identity, str):
        text = identity.strip().lower()
        if len(text) == 2 * ED25519_PUBLIC_BYTES and all(
            character in "0123456789abcdef" for character in text
        ):
            return text
    return None


class InboundByteBudget:
    """A node-wide reservation on inbound bytes that peers have DECLARED (PLAN N-7).

    N-11 bounded one message per connection. It stated the aggregate gap explicitly: the
    listener caps connections at `MAX_PEER_CONNECTIONS` (64) and a message at
    `MAX_SESSION_MESSAGE` (16 MiB), so 64 connections could theoretically hold 64 x 64 MiB.
    This class closes that gap with a reservation on the *declared* frame size, made BEFORE
    the payload is read:

    * a session may read a frame only after `reserve()` succeeded for its declared length;
    * `capacity` bounds the SUM over all connections (`NODE_INBOUND_INFLIGHT_BYTES` = 64 MiB,
      one `MAX_MESSAGE_MEMORY_BOUND`);
    * `per_identity` bounds one node key's sum (`PEER_INBOUND_INFLIGHT_BYTES` = one maximum
      frame), so one key cannot reserve the whole budget and starve every other peer;
    * the reservation is held until the caller has replied to the message, so it covers the
      frame, the decrypted copy and the decoded object graph -- the three stages N-11
      measured -- and is released exactly once (`InboundByteBudget.release`).

    Thread-safe: dozens of server threads reserve and release concurrently.
    """

    def __init__(
        self,
        capacity: int = NODE_INBOUND_INFLIGHT_BYTES,
        per_identity: int = PEER_INBOUND_INFLIGHT_BYTES,
        *,
        log=None,
    ) -> None:
        self.capacity = max(1, int(capacity))
        self.per_identity = max(1, int(per_identity))
        self._log = log
        self._lock = threading.Lock()
        self._total = 0
        self._by_identity: dict[str, int] = {}
        self._refused = 0
        self._peak = 0

    def reserve(self, identity, size: int) -> None:
        """Reserve `size` bytes for one frame; raise `PeerError` (retryable) when over budget.

        The reservation is all-or-nothing and per-identity: a refusal here is deliberately a
        plain `PeerError`, NOT a `PeerViolation`, because the node-wide budget can be full
        because of other peers. It must never become ban evidence.
        """
        size = max(0, int(size))
        key = _identity_key(identity) or "unauthenticated"
        with self._lock:
            used = self._by_identity.get(key, 0)
            if self._total + size > self.capacity or used + size > self.per_identity:
                self._refused += 1
                reason = (
                    "this node is already holding as many inbound bytes as it will hold; "
                    "retry shortly"
                )
                self._log_event("p2p.inbound_budget_refused", identity=key, size=size,
                                held=self._total)
                raise PeerError(reason)
            self._total += size
            self._by_identity[key] = used + size
            self._peak = max(self._peak, self._total)

    def release(self, identity, size: int) -> None:
        """Release a reservation made by `reserve` (idempotent per reservation, not global)."""
        size = max(0, int(size))
        key = _identity_key(identity) or "unauthenticated"
        with self._lock:
            used = self._by_identity.get(key, 0)
            self._total = max(0, self._total - size)
            remaining = used - size
            if remaining > 0:
                self._by_identity[key] = remaining
            else:
                self._by_identity.pop(key, None)

    def describe(self) -> dict:
        with self._lock:
            return {
                "capacity_bytes": self.capacity,
                "per_identity_bytes": self.per_identity,
                "used_bytes": self._total,
                "peak_bytes": self._peak,
                "identities": len(self._by_identity),
                "refused": self._refused,
                "memory_bound_bytes": NODE_INBOUND_MEMORY_BOUND,
            }

    def _log_event(self, event: str, **fields) -> None:
        log = self._log
        if log is None:
            return
        try:
            log.event(event, level="warn", **fields)
        except Exception:  # noqa: BLE001 - accounting must never break the node
            pass


class BanStore:
    """Persisted, bounded, time-limited bans keyed by node identity (PLAN N-7).

    A ban is a fact about an IDENTITY (the proved Ed25519 node key), not about an address: an
    attacker reconnecting from another port, another address or another ISP is still banned.
    It is persisted to ``<data-dir>/bans.json`` (versioned, atomically written) so a restart
    does not lift it, and it has a fixed duration (`PEER_BAN_SECONDS` = 1 hour) so a buggy
    peer or a bad network day is not a permanent exclusion. The list is bounded and expired
    entries are dropped; a burst of distinct identities cannot grow it without limit.

    **The file is a cache of decisions, not consensus state.** A corrupt or unreadable
    `bans.json` is logged and ignored and replaced on the next save (same policy as N-6's
    `peers.json`): a node whose ban list is damaged must still start, and the only thing lost
    is accumulated evidence -- the peer has to misbehave again to be banned again. Nothing a
    REMOTE peer can send can corrupt it; only local disk access can.
    """

    def __init__(
        self,
        path=None,
        *,
        persist: bool = True,
        capacity: int = BAN_STORE_CAPACITY,
        log=None,
    ) -> None:
        self.path = Path(path) if path is not None else None
        self.persist = bool(persist and self.path is not None)
        self.capacity = max(1, int(capacity))
        self._log = log
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}
        self._invalid_on_load = 0
        self._evicted = 0

    # ------------------------------------------------------------------ loading
    @classmethod
    def load(
        cls,
        data_dir=None,
        *,
        persist: bool = True,
        capacity: int = BAN_STORE_CAPACITY,
        log=None,
    ) -> "BanStore":
        path = Path(data_dir) / BAN_STORE_FILE if (persist and data_dir is not None) else None
        store = cls(path, persist=persist, capacity=capacity, log=log)
        store._load_from_disk()
        return store

    def _log_event(self, event: str, level: str = "info", **fields) -> None:
        log = self._log
        if log is None:
            return
        try:
            log.event(event, level=level, **fields)
        except Exception:  # noqa: BLE001 - a cache must never break the node
            pass

    @staticmethod
    def _record(identity, record: dict) -> dict | None:
        try:
            key = _identity_key(identity)
            if key is None:
                return None
            until = int(float(record.get("until", 0)))
            banned_at = int(float(record.get("banned_at", 0)))
            score = float(record.get("score", 0.0))
            reason = str(record.get("reason") or "")[:BAN_REASON_MAX]
        except (TypeError, ValueError):
            return None
        if until <= 0:
            return None
        return {
            "identity": key,
            "banned_at": max(0, banned_at),
            "until": max(0, until),
            "score": max(0.0, min(score, 1e9)),
            "reason": reason or "misbehaviour threshold reached",
        }

    def _load_from_disk(self) -> None:
        if not self.persist or self.path is None or not self.path.exists():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8-sig"))
            if not isinstance(payload, dict):
                raise ValueError(f"top-level value is {type(payload).__name__}, not an object")
            version = payload.get("version")
            if version != BAN_STORE_VERSION:
                raise ValueError(f"version {version!r} is not {BAN_STORE_VERSION}")
            records = payload.get("bans")
            if not isinstance(records, list):
                raise ValueError("`bans` is not a list")
        except (OSError, ValueError) as error:
            self._log_event(
                "peers.bans_unreadable", level="warn", path=str(self.path), reason=str(error)
            )
            return
        now = time.time()
        loaded = 0
        for raw in records[: self.capacity]:
            if not isinstance(raw, dict):
                self._invalid_on_load += 1
                continue
            entry = self._record(raw.get("identity"), raw)
            if entry is None:
                self._invalid_on_load += 1
                continue
            if entry["until"] <= now:
                continue  # expired while the node was down
            self._entries[entry["identity"]] = entry
            loaded += 1
        if self._invalid_on_load:
            self._log_event("peers.bans_partial", level="warn", invalid=self._invalid_on_load)
        self._log_event("peers.bans_loaded", count=loaded, file=str(self.path))

    # ------------------------------------------------------------------ writing
    def save(self) -> None:
        """Atomically persist the active bans. A failure is raised for the caller to report."""
        if not self.persist or self.path is None:
            return
        with self._lock:
            self._write_locked()

    def _write_locked(self) -> None:
        if not self.persist or self.path is None:
            return
        records = [dict(entry) for entry in self._entries.values()]
        records.sort(key=lambda entry: (entry["until"], entry["identity"]))
        payload = {
            "version": BAN_STORE_VERSION,
            "updated_at": int(time.time()),
            "bans": records,
        }
        try:
            _atomic_write_text(
                self.path, json.dumps(payload, indent=1, sort_keys=True)
            )
        except OSError as error:
            self._log_event(
                "peers.bans_save_failed", level="warn", path=str(self.path), reason=str(error)
            )

    # ------------------------------------------------------------------ queries
    def is_banned(self, identity, *, now: float | None = None) -> dict | None:
        key = _identity_key(identity)
        if key is None:
            return None
        moment = _now_value(now)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if entry["until"] <= moment:
                # An injected clock is for tests/reporting and must not mutate the table (a
                # future instant would otherwise delete a live ban); against the real clock
                # the expired entry is dropped here.
                if now is None:
                    del self._entries[key]
                return None
            return dict(entry)

    def __len__(self) -> int:
        moment = time.time()
        with self._lock:
            return sum(1 for entry in self._entries.values() if entry["until"] > moment)

    # ------------------------------------------------------------------ mutation
    def ban(
        self,
        identity,
        *,
        reason: str = "",
        duration: float = PEER_BAN_SECONDS,
        score: float = 0.0,
        now: float | None = None,
    ) -> dict | None:
        """Ban (or extend the ban on) one identity; returns the stored record.

        Extending never shortens: a second offence while an earlier ban is still active moves
        the end out to ``now + duration`` if that is later. The record is saved before it is
        returned, so a ban that is reported to a caller survives a restart.
        """
        key = _identity_key(identity)
        if key is None:
            return None
        moment = _now_value(now)
        until = int(moment + max(1.0, float(duration)))
        entry = {
            "identity": key,
            "banned_at": int(moment),
            "until": until,
            "score": max(0.0, float(score)),
            "reason": (str(reason) or "misbehaviour threshold reached")[:BAN_REASON_MAX],
        }
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None:
                entry["banned_at"] = existing.get("banned_at", entry["banned_at"])
                entry["until"] = max(int(existing.get("until", 0)), entry["until"])
            else:
                self._make_room_locked(moment)
            self._entries[key] = entry
            self._write_locked()
        self._log_event(
            "peers.banned",
            level="warn",
            identity=key,
            until=entry["until"],
            seconds=int(entry["until"] - moment),
            reason=entry["reason"],
        )
        return dict(entry)

    def _make_room_locked(self, moment: float) -> None:
        expired = [key for key, entry in self._entries.items() if entry["until"] <= moment]
        for key in expired:
            del self._entries[key]
        if len(self._entries) < self.capacity:
            return
        # The table is full of live bans: evict the one that expires soonest, then the oldest.
        victim = min(
            self._entries, key=lambda key: (self._entries[key]["until"],
                                            self._entries[key]["banned_at"], key)
        )
        del self._entries[victim]
        self._evicted += 1
        self._log_event("peers.ban_evicted", level="warn", identity=victim, capacity=self.capacity)

    def lift(self, identity) -> bool:
        """Remove a ban (the operator's override). Returns whether one was removed."""
        key = _identity_key(identity)
        if key is None:
            return False
        with self._lock:
            removed = self._entries.pop(key, None) is not None
            if removed:
                self._write_locked()
        if removed:
            self._log_event("peers.ban_lifted", level="warn", identity=key)
        return removed

    def expire(self, *, now: float | None = None) -> int:
        """Drop expired bans; returns how many were removed."""
        moment = _now_value(now)
        with self._lock:
            expired = [key for key, entry in self._entries.items() if entry["until"] <= moment]
            for key in expired:
                del self._entries[key]
            if expired:
                self._write_locked()
        return len(expired)

    def report(self, limit: int = 8) -> dict:
        moment = time.time()
        with self._lock:
            active = [
                dict(entry) for entry in self._entries.values() if entry["until"] > moment
            ]
        active.sort(key=lambda entry: (-entry["until"], entry["identity"]))
        return {
            "file": self.path.name if self.path is not None else None,
            "persisted": self.persist,
            "active": len(active),
            "capacity": self.capacity,
            "duration_seconds": PEER_BAN_SECONDS,
            "evicted": self._evicted,
            "bans": [
                {
                    "identity": entry["identity"],
                    "banned_at": entry["banned_at"],
                    "until": entry["until"],
                    "remaining_seconds": int(max(0.0, entry["until"] - moment)),
                    "score": round(entry["score"], 1),
                    "reason": entry["reason"],
                }
                for entry in active[:limit]
            ],
        }


class PeerScoring:
    """Per-identity misbehaviour score with a ban threshold and time decay (PLAN N-7).

    The score is in points (`PEER_SCORE_WEIGHTS`), decays linearly at
    `PEER_SCORE_DECAY_PER_SECOND`, and the peer is banned -- via the `BanStore` -- when it
    reaches `PEER_SCORE_BAN_THRESHOLD`. The shape is chosen for the "broken peer, not hostile
    peer" requirement: one malformed frame after a network glitch scores 20 and is gone in
    200 s of good behaviour, while repeated misbehaviour within that window accumulates to a
    ban. Who controls the evidence for each kind is stated at the top of this section and in
    `docs/N-7-PEER-SCORING.md`; the rules that would let an attacker ban an honest peer are
    not implemented, and are listed there.

    The table is bounded (`PEER_SCORES_MAX`, oldest-updated evicted first): an attacker that
    presents many identities cannot turn the scoreboard into a memory leak. Identities are
    keys of 32-byte public keys, so a fresh identity needs a real key -- which is itself the
    cost of evading a ban (reconnecting with a new key is possible, but every key starts at
    zero and must misbehave again to be banned).
    """

    def __init__(
        self,
        ban_store: BanStore | None = None,
        *,
        threshold: float = PEER_SCORE_BAN_THRESHOLD,
        decay_per_second: float = PEER_SCORE_DECAY_PER_SECOND,
        weights: dict | None = None,
        maximum: int = PEER_SCORES_MAX,
        ban_seconds: float = PEER_BAN_SECONDS,
        log=None,
    ) -> None:
        self.ban_store = ban_store if ban_store is not None else BanStore(None, persist=False)
        self.threshold = max(1.0, float(threshold))
        self.decay_per_second = max(0.0, float(decay_per_second))
        self.weights = dict(PEER_SCORE_WEIGHTS if weights is None else weights)
        self.maximum = max(1, int(maximum))
        self.ban_seconds = max(1.0, float(ban_seconds))
        self._log = log
        self._lock = threading.Lock()
        self._scores: collections.OrderedDict = collections.OrderedDict()
        self._bans = 0

    # ------------------------------------------------------------------ scoring
    def _decayed_locked(self, entry: dict, moment: float) -> float:
        elapsed = max(0.0, moment - float(entry["updated"]))
        return max(0.0, float(entry["score"]) - elapsed * self.decay_per_second)

    def score(self, identity, *, now: float | None = None) -> float:
        """The identity's current (decayed) score; 0 for an unknown or invalid identity."""
        key = _identity_key(identity)
        if key is None:
            return 0.0
        moment = time.monotonic() if now is None else float(now)
        with self._lock:
            entry = self._scores.get(key)
            if entry is None:
                return 0.0
            return self._decayed_locked(entry, moment)

    def record(
        self, identity, kind: str, *, detail: str = "", now: float | None = None
    ) -> dict | None:
        """Charge one misbehaviour event; return the ban record if it crossed the threshold.

        Returns None for a non-event: an invalid identity (not an authenticated 32-byte key),
        an unknown ``kind`` (only the documented evidence-controlled kinds score), or a score
        still under the threshold. A returned dict means the peer IS banned, persisted before
        this call returns.
        """
        key = _identity_key(identity)
        if key is None:
            return None
        weight = self.weights.get(kind)
        if weight is None:
            return None
        moment = time.monotonic() if now is None else float(now)
        with self._lock:
            entry = self._scores.get(key)
            if entry is None:
                entry = {"score": 0.0, "updated": moment, "events": 0, "last_kind": kind}
                self._scores[key] = entry
            else:
                self._scores.move_to_end(key)
            entry["score"] = self._decayed_locked(entry, moment) + float(weight)
            entry["updated"] = moment
            entry["events"] = int(entry.get("events", 0)) + 1
            entry["last_kind"] = kind
            while len(self._scores) > self.maximum:
                self._scores.popitem(last=False)
            if entry["score"] < self.threshold:
                self._log_event(
                    "p2p.peer_scored",
                    level="warn",
                    identity=key,
                    kind=kind,
                    points=round(float(weight), 1),
                    score=round(entry["score"], 1),
                    threshold=self.threshold,
                )
                return None
            score = entry["score"]
            events = entry["events"]
            del self._scores[key]
        reason = f"{kind} x{events}: {str(detail)[:BAN_REASON_MAX - 32]}"
        record = self.ban_store.ban(
            key, reason=reason, duration=self.ban_seconds, score=score
        )
        self._bans += 1
        self._log_event(
            "p2p.peer_banned",
            level="warn",
            identity=key,
            score=round(score, 1),
            threshold=self.threshold,
            reason=reason,
            seconds=int(self.ban_seconds),
        )
        return record if record is not None else {
            "identity": key, "score": score, "reason": reason,
            "until": int(time.time() + self.ban_seconds),
        }

    # ------------------------------------------------------------------ bans
    def is_banned(self, identity, *, now: float | None = None) -> dict | None:
        return self.ban_store.is_banned(identity, now=now)

    def refusal_reason(self, identity, *, now: float | None = None) -> str | None:
        """The `p2p.refused` reason for a banned identity, or None when it may connect."""
        record = self.ban_store.is_banned(identity, now=now)
        if record is None:
            return None
        moment = _now_value(now)
        remaining = max(0, int(record["until"] - moment))
        return (
            f"this node has banned node key {record['identity']} for {remaining}s more: "
            f"{record['reason']}. A ban is per identity and lasts "
            f"{int(PEER_BAN_SECONDS / 60)} minutes; fix the behaviour or use another key"
        )

    def lift(self, identity) -> bool:
        return self.ban_store.lift(identity)

    # ------------------------------------------------------------------ reporting
    def report(self, limit: int = 8) -> dict:
        moment = time.monotonic()
        with self._lock:
            rows = [
                (key, self._decayed_locked(entry, moment), entry)
                for key, entry in self._scores.items()
            ]
        rows.sort(key=lambda row: -row[1])
        return {
            "threshold": self.threshold,
            "decay_per_second": self.decay_per_second,
            "weights": dict(self.weights),
            "tracked": len(rows),
            "banned_total": self._bans,
            "scores": [
                {
                    "identity": key,
                    "score": round(score, 1),
                    "events": int(entry.get("events", 0)),
                    "last_kind": entry.get("last_kind"),
                }
                for key, score, entry in rows[:limit]
            ],
        }

    def _log_event(self, event: str, level: str = "warn", **fields) -> None:
        log = self._log
        if log is None:
            return
        try:
            log.event(event, level=level, **fields)
        except Exception:  # noqa: BLE001 - scoring must never break the node
            pass


# ----------------------------------------------------------------------- client side


class Peer:
    """One configured peer, for the client side of the protocol."""

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float = 30.0,
        key: NodeKey | None = None,
        trust: TrustPolicy | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        #: This node's identity for the handshake. A caller that does not care which key
        #: it presents gets a fresh ephemeral one; `Node` always passes its stored key so
        #: a server-side allowlist can recognise it.
        self.key = key
        self.trust = trust

    @classmethod
    def parse(
        cls,
        text: str,
        timeout: float = 30.0,
        key: NodeKey | None = None,
        trust: TrustPolicy | None = None,
    ) -> "Peer":
        # PLAN N-6: addresses are normalised through the one parser the discovery layer
        # uses, and an IPv6 literal is unbracketed for `socket` (`[::1]:8643` -> `::1`).
        try:
            address = parse_peer_address(text)
        except PeerError:
            host, _, port = text.rpartition(":")
            if not host or not port.isdigit():
                raise PeerError(f"a peer must look like host:port, not {text!r}") from None
            return cls(host=host, port=int(port), timeout=timeout, key=key, trust=trust)
        host, port = split_peer_address(address)
        return cls(host=host, port=port, timeout=timeout, key=key, trust=trust)

    def connect(self) -> socket.socket:
        try:
            connection = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as error:
            raise PeerError(f"cannot reach {self.host}:{self.port}: {error}") from None
        connection.settimeout(self.timeout)
        return connection

    def session(self) -> tuple[socket.socket, Session]:
        """Open a connection, complete the handshake, and return it for multi-message use.

        The caller owns the socket: closing it is how a session ends. `call` is the
        one-message convenience.
        """
        connection = self.connect()
        try:
            return connection, handshake_client(
                connection, self.key or NodeKey.generate(), self.trust
            )
        except BaseException:
            try:
                connection.close()
            except OSError:
                pass
            raise

    def call(self, message: dict) -> dict:
        """Authenticate, send one request, read and authenticate one reply.

        An `error` reply is raised rather than returned: a caller that had to check the
        type on every reply would eventually forget.
        """
        connection, session = self.session()
        with connection:
            reply = session.request(message)
        if reply.get("type") == "error":
            raise PeerError(reply.get("reason", "the peer reported an error"))
        return reply


# ------------------------------------------------------- bounded work queues (PLAN N-8)
#
# N-8's requirements are two queues with different obligations, so they are two instances of
# ONE class rather than two ad-hoc mechanisms:
#
# * the **verification queue** is a *lossless-priority* queue: its worker is the only thread
#   that applies peer blocks and admits peer transactions, so chain order is preserved; a
#   submission that cannot be queued is refused to its sender immediately (`QueueFull`) rather
#   than silently dropped, because the sender has not been acknowledged yet;
# * the **relay queues** are *lossy* queues: relaying is best effort and an item that cannot
#   be queued is dropped and counted, because blocking the thread that just accepted a block
#   would let a slow downstream peer stall the whole node (the shipped depth-first relay's
#   defect, measured by F-4).
#
# Both are bounded by an item count AND a byte count, both cap how many items ONE peer may
# have in flight (fairness: a single peer cannot fill the node's queue), and both start their
# daemon workers lazily and let them exit after an idle timeout, so a fleet of short-lived test
# nodes does not accumulate threads. `Job` carries the result a waiting caller blocks on; the
# verification path uses that to keep the protocol's synchronous acknowledgement
# ("ok" means applied, and a rejection still names its reason), while the relay path does not
# wait at all unless a caller explicitly asks.

class Job:
    """One unit of queued work, with a result a waiting thread can block on.

    ``data`` is whatever the queue's handler needs; ``run`` is the alternative shape (used by
    the relay queues, where the unit of work is a closure that announces to one peer). ``size``
    is charged against the queue's byte bound, ``units`` against the caller's work budget.
    """

    __slots__ = (
        "kind",
        "label",
        "peer",
        "size",
        "units",
        "data",
        "run",
        "queue",
        "submitted_at",
        "started_at",
        "finished_at",
        "outcome",
        "error",
        "_event",
        "_callbacks",
    )

    def __init__(
        self,
        kind: str,
        *,
        label: str = "",
        peer=None,
        size: int = 0,
        units: float = 1.0,
        data=None,
        run=None,
        on_complete=None,
    ) -> None:
        self.kind = kind
        self.label = label
        self.peer = peer
        self.size = max(0, int(size))
        self.units = max(0.0, float(units))
        self.data = data
        self.run = run
        self.queue = None
        self.submitted_at = 0.0
        self.started_at = 0.0
        self.finished_at = 0.0
        self.outcome = None
        self.error = None
        self._event = threading.Event()
        self._callbacks = []
        if on_complete is not None:
            self._callbacks.append(on_complete)

    @property
    def done(self) -> bool:
        return self._event.is_set()

    @property
    def cpu_ms(self) -> float:
        if not self.finished_at or not self.started_at:
            return 0.0
        return (self.finished_at - self.started_at) * 1000.0

    def wait(self, timeout: float | None = None):
        """Block until the handler finished; return its outcome or re-raise its failure.

        A timeout raises `QueueTimeout` and does NOT cancel the queued work: the node's
        decision was never "reject", so the caller must not report one.
        """
        if not self._event.wait(timeout):
            raise QueueTimeout(
                f"the {self.kind} work item was still queued or in flight after "
                f"{timeout if timeout is not None else 0:g} s"
            )
        if self.error is not None:
            raise self.error
        return self.outcome

    # Internal: completed exactly once by the worker. Callbacks run on the worker thread, so
    # they must stay cheap (the node uses one to drop the pending-dedup entry).
    def _complete(self, outcome, error) -> None:
        self.outcome = outcome
        self.error = error
        self.finished_at = time.perf_counter()
        self._event.set()
        for callback in self._callbacks:
            try:
                callback(self)
            except Exception:  # noqa: BLE001 - a callback must not kill the worker
                pass


class WorkQueue:
    """A bounded FIFO work queue with lazy daemon workers and per-peer fairness.

    Two policies are the whole point (PLAN N-8):

    * **Admission is bounded before the work.** A full item count, a full byte count, or a peer
      with too many items already in flight raises `QueueFull` at `submit` time, cheaply. The
      expensive operation never starts, so a flood costs a dict lookup and a refusal.
    * **Workers are in order and leave when idle.** The verification queue uses one worker, so
      chain state is mutated by exactly one thread in arrival order. Workers exit after
      `idle_timeout` with an empty queue and are respawned by the next `submit`, so the queue
      does not pin a thread per node for the life of the process.

    `stats()` is the CPU accounting: submitted/processed/failed/refused counts, queue depth and
    high-water marks, total and mean wall-clock cost of the handler (which is the CPU-time
    proxy for work that releases the GIL around its own subprocess), and a bounded per-peer
    table. The node reports it in `/api/status`.
    """

    def __init__(
        self,
        handler,
        *,
        name: str,
        capacity: int,
        workers: int = 1,
        byte_capacity: int | None = None,
        max_per_peer: int | None = None,
        idle_timeout: float = 2.0,
        log=None,
    ) -> None:
        self.handler = handler
        self.name = name
        self.capacity = max(1, int(capacity))
        self.workers = max(1, int(workers))
        self.byte_capacity = max(1, int(byte_capacity)) if byte_capacity else None
        self.max_per_peer = max(1, int(max_per_peer)) if max_per_peer else None
        self.idle_timeout = max(0.05, float(idle_timeout))
        self._log_sink = log
        self._cond = threading.Condition(threading.Lock())
        self._items: collections.deque[Job] = collections.deque()
        self._bytes = 0
        self._active = 0
        self._live_workers = 0
        self._threads: set[threading.Thread] = set()
        self._closed = False
        self._per_peer_pending: dict = {}
        #: Counters. `refused` is the backpressure count: work the node declined cheaply.
        self.submitted = 0
        self.processed = 0
        self.failed = 0
        self.refused = 0
        self.total_cpu_ms = 0.0
        self.peak_depth = 0
        self.peak_bytes = 0
        #: Bounded per-peer table; eviction is oldest-first like `_BoundedSet`, so an attacker
        #: sending from many identities cannot grow the accounting structure.
        self.peer_stats: collections.OrderedDict = collections.OrderedDict()
        self.peer_stats_max = 128

    # ------------------------------------------------------------------ admission

    def submit(self, job: Job) -> Job:
        """Queue one item. Raises `QueueFull` (cheaply) when a bound is reached."""
        with self._cond:
            if self._closed:
                self.refused += 1
                raise QueueFull(f"the {self.name} queue is closed")
            if len(self._items) >= self.capacity:
                self.refused += 1
                raise QueueFull(
                    f"the {self.name} queue is full ({self.capacity} items); retry shortly"
                )
            if self.byte_capacity and self._bytes + job.size > self.byte_capacity:
                self.refused += 1
                raise QueueFull(
                    f"the {self.name} queue is holding {self._bytes} bytes of work (bound "
                    f"{self.byte_capacity}); retry shortly"
                )
            if self.max_per_peer:
                pending = self._per_peer_pending.get(job.peer, 0)
                if pending >= self.max_per_peer:
                    self.refused += 1
                    raise QueueFull(
                        f"peer already has {pending} items queued for {self.name}; at most "
                        f"{self.max_per_peer} per peer so one peer cannot fill the queue"
                    )
                self._per_peer_pending[job.peer] = pending + 1
            job.queue = self
            job.submitted_at = time.perf_counter()
            self._items.append(job)
            self._bytes += job.size
            self.submitted += 1
            self.peak_depth = max(self.peak_depth, len(self._items))
            self.peak_bytes = max(self.peak_bytes, self._bytes)
            if self._live_workers < self.workers:
                self._spawn_locked()
            self._cond.notify()
        return job

    def _spawn_locked(self) -> None:
        thread = threading.Thread(
            target=self._run, name=f"radix-{self.name}", daemon=True
        )
        self._live_workers += 1
        self._threads.add(thread)
        thread.start()

    # --------------------------------------------------------------------- worker

    def _run(self) -> None:
        current = threading.current_thread()
        while True:
            with self._cond:
                while not self._items:
                    if self._closed:
                        self._live_workers -= 1
                        self._threads.discard(current)
                        return
                    if not self._cond.wait(self.idle_timeout):
                        if not self._items:
                            self._live_workers -= 1
                            self._threads.discard(current)
                            return
                job = self._items.popleft()
                self._active += 1
                job.started_at = time.perf_counter()
            error = None
            outcome = None
            try:
                outcome = self.handler(job)
            except Exception as exc:  # noqa: BLE001 - one bad item must not kill the worker
                error = exc
            elapsed_ms = (time.perf_counter() - job.started_at) * 1000.0
            job.finished_at = time.perf_counter()
            job._complete(outcome, error)
            with self._cond:
                # The item's bytes are held until the work finishes, not merely until it is
                # popped: an in-flight item is still peer-chosen data in the process, and the
                # byte bound's job is to bound that memory.
                self._bytes -= job.size
                self._active -= 1
                self.processed += 1
                self.total_cpu_ms += elapsed_ms
                if error is not None:
                    self.failed += 1
                pending = self._per_peer_pending.get(job.peer, 1) - 1
                if pending <= 0:
                    self._per_peer_pending.pop(job.peer, None)
                else:
                    self._per_peer_pending[job.peer] = pending
                self._note_peer_locked(job.peer, elapsed_ms, error is not None)
                self._cond.notify_all()
            if error is not None:
                self._log(
                    "queue.failed",
                    level="warn",
                    queue=self.name,
                    kind=job.kind,
                    peer=_peer_label(job.peer),
                    reason=f"{type(error).__name__}: {error}",
                )

    def _note_peer_locked(self, peer, elapsed_ms: float, failed: bool) -> None:
        key = _peer_label(peer)
        stats = self.peer_stats.get(key)
        if stats is None:
            stats = {"processed": 0, "failed": 0, "cpu_ms": 0.0, "refused": 0}
            self.peer_stats[key] = stats
            while len(self.peer_stats) > self.peer_stats_max:
                self.peer_stats.popitem(last=False)
        else:
            self.peer_stats.move_to_end(key)
        stats["processed"] += 1
        stats["cpu_ms"] += elapsed_ms
        if failed:
            stats["failed"] += 1

    def _log(self, event: str, level: str = "info", **fields) -> None:
        if self._log_sink is not None:
            self._log_sink.event(event, level=level, **fields)

    # -------------------------------------------------------------------- lifecycle

    def wait_idle(self, timeout: float | None = None) -> bool:
        """Wait until nothing is queued or in flight. Returns False on timeout."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cond:
            while self._items or self._active:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return False
                self._cond.wait(remaining if remaining is not None else 0.1)
            return True

    def close(self, timeout: float = 2.0) -> None:
        """Stop accepting work and let the workers exit (used by tests and teardown)."""
        with self._cond:
            self._closed = True
            self._cond.notify_all()
            threads = list(self._threads)
        deadline = time.monotonic() + max(0.0, timeout)
        for thread in threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))

    @property
    def depth(self) -> int:
        with self._cond:
            return len(self._items)

    @property
    def closed(self) -> bool:
        with self._cond:
            return self._closed

    def stats(self, peers: int = 8) -> dict:
        """The queue's accounting, JSON-safe, bounded in size."""
        with self._cond:
            depth = len(self._items)
            active = self._active
            submitted = self.submitted
            processed = self.processed
            failed = self.failed
            refused = self.refused
            total_cpu_ms = self.total_cpu_ms
            peak_depth = self.peak_depth
            peak_bytes = self.peak_bytes
            held_bytes = self._bytes
            workers = self._live_workers
            per_peer = sorted(
                self.peer_stats.items(), key=lambda item: -item[1]["cpu_ms"]
            )[:peers]
            peer_table = [
                {
                    "peer": key,
                    "processed": value["processed"],
                    "failed": value["failed"],
                    "cpu_ms": round(value["cpu_ms"], 1),
                }
                for key, value in per_peer
            ]
        return {
            "name": self.name,
            "capacity": self.capacity,
            "byte_capacity": self.byte_capacity,
            "max_per_peer": self.max_per_peer,
            "workers": self.workers,
            "worker_threads": workers,
            "depth": depth,
            "active": active,
            "held_bytes": held_bytes,
            "peak_depth": peak_depth,
            "peak_bytes": peak_bytes,
            "submitted": submitted,
            "processed": processed,
            "failed": failed,
            "refused": refused,
            "cpu_ms_total": round(total_cpu_ms, 1),
            "cpu_ms_mean": (
                round(total_cpu_ms / processed, 1) if processed else None
            ),
            "top_peers_by_cpu": peer_table,
        }


def _peer_label(peer) -> str:
    """A JSON/log-safe name for a peer key (bytes id, string label, or None)."""
    if isinstance(peer, (bytes, bytearray)):
        return bytes(peer).hex()
    if peer is None:
        return "unknown"
    return str(peer)


# ----------------------------------------------------------------------- server side



class Server:
    """Accept connections, authenticate the peer, and answer its requests.

    Deliberately request/response rather than a long-lived gossip state machine: it is
    trivial to reason about and a node that crashes mid-sync loses nothing. The one
    concession to the identity model is that a connection may carry more than one request
    after its handshake -- that is what gives the per-direction sequence counter something
    to count, and therefore replay protection something to enforce.

    PLAN N-7 adds three bounds at this layer, each stated where it is enforced:

    * the **total** concurrent-connection cap (`max_connections`, unchanged);
    * a **per-identity** cap and a **per-prefix** cap, slices of the total: one key (or one
      hosting prefix) cannot take every slot. The identity cap is checked during the
      handshake, once the identity is known and before this node signs anything; the prefix
      cap is checked at accept time, before a byte is read;
    * the node-wide **in-flight inbound byte budget** (`InboundByteBudget`), charged on every
      received frame and held until its reply is sent. N-11's "64 connections x 64 MiB"
      aggregate gap is closed here, not by the per-message bound.

    It also reports the peer's own transport violations to the node's scoreboard (`frame`
    events), which is the only place a sealed-frame violation can be observed. Everything
    else that can be scored (malformed message fields, per-peer budget abuse) is observed by
    the node, where the evidence is available; see `docs/N-7-PEER-SCORING.md`.
    """

    def __init__(
        self,
        node,
        host: str = "127.0.0.1",
        port: int = 0,
        key: NodeKey | None = None,
        trust: TrustPolicy | None = None,
        max_connections: int | None = None,
        max_per_identity: int | None = None,
        max_per_prefix: int | None = None,
        inbound_budget: "InboundByteBudget | None" = None,
    ) -> None:
        self.node = node
        self.host = host
        self.port = port
        #: Explicit overrides for tests; by default the node's own identity and policy are
        #: read on every connection, so configuring a node after its listener starts works.
        self.key = key
        self.trust = trust
        #: How many connections may be in flight at once. ``None``/0 keeps the historical
        #: behaviour (unlimited); a positive cap closes the excess before reading a single
        #: byte, so a stranger cannot hold a thread just by connecting (AUDIT-3 H-2). This
        #: is a bound on the *listener*, not an authentication decision: it refuses before
        #: the handshake, which is deliberate -- unauthenticated resource use is what is
        #: being bounded.
        self.max_connections = max_connections if max_connections else None
        #: PLAN N-7: the per-identity and per-prefix slices of that total. ``None`` means "use
        #: the shipped default if a total cap is configured, else no cap"; an explicit ``0``
        #: disables the dimension (tests and the worst-case experiment do that on purpose).
        self.max_per_identity = _positive_cap(max_per_identity)
        self.max_per_prefix = _positive_cap(max_per_prefix)
        if self.max_connections is not None:
            if max_per_identity is None:
                self.max_per_identity = INBOUND_MAX_PER_IDENTITY
            if max_per_prefix is None:
                self.max_per_prefix = INBOUND_MAX_PER_PREFIX
        #: PLAN N-7: the node-wide inbound in-flight byte budget. Taken from the node by
        #: default (the node owns the number and reports it in `status()`); a caller may pass
        #: one explicitly, which is how the experiment measures the unguarded control.
        self.inbound_budget = (
            inbound_budget
            if inbound_budget is not None
            else getattr(node, "inbound_budget", None)
        )
        self._limits_lock = threading.Lock()
        self._identity_counts: dict[str, int] = {}
        self._prefix_counts: dict[str, int] = {}
        self._stats = {
            "accepted": 0,
            "handshakes": 0,
            "violations": 0,
            "refused_total": 0,
            "refused_identity": 0,
            "refused_prefix": 0,
            "refused_banned": 0,
        }
        self._slots = None
        if self.max_connections is not None:
            self._slots = threading.BoundedSemaphore(self.max_connections)
        self._socket: socket.socket | None = None
        self._thread = None

    # ------------------------------------------------------------------ plumbing

    def _identity(self) -> NodeKey:
        key = self.key if self.key is not None else getattr(self.node, "p2p_key", None)
        if key is None:
            raise PeerError(
                "this node has no p2p identity key: create one before starting a listener"
            )
        return key

    def _trust(self) -> TrustPolicy:
        if self.trust is not None:
            return self.trust
        return getattr(self.node, "p2p_trust", None) or OPEN

    def _log(self, event: str, level: str = "info", **fields) -> None:
        log = getattr(self.node, "log", None)
        if log is not None:
            log.event(event, level=level, **fields)

    def _count(self, field: str, amount: int = 1) -> None:
        with self._limits_lock:
            self._stats[field] = self._stats.get(field, 0) + amount

    def start(self) -> int:
        """Bind and listen, returning the port (useful when 0 was requested)."""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # `self.host` defaults to 127.0.0.1. Binding all interfaces is an EXPLICIT operator choice
        # (`--p2p-host 0.0.0.0`), and it is the whole point of a peer listener: a node nobody can
        # dial is not on a network. CodeQL flags this call as `bind-socket-all-network-interfaces`
        # because the address is a parameter; the mitigation is not to change the bind but to keep
        # the default loopback and to keep the RPC/HTTP surface -- which CAN move wallet funds --
        # loopback-only and authenticated. See docs/RPC.md and the A-2 rule in node.py.
        # codeql[py/bind-socket-all-network-interfaces]  (reason: the block above)
        server.bind((self.host, self.port))
        server.listen(16)
        self._socket = server
        self.port = server.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

    # ------------------------------------------------- per-connection limit bookkeeping

    def _prefix_key(self, address) -> str:
        """The `address_bucket` of a socket peer address, for the per-prefix connection cap.

        /16 for IPv4 and /32 for IPv6 (PLAN N-6's bucket, reused deliberately so inbound and
        outbound agree on what "one network prefix" means). A malformed address (possible
        only on a platform that reports something odd) falls back to its own string, which
        is still a bounded key and can only over-restrict one connection, never admit one.
        """
        try:
            host = str(address[0])
            port = int(address[1])
            return address_bucket(_format_host_port(host, port))
        except (IndexError, TypeError, ValueError, PeerError):
            return "raw:" + str(address)[:60]

    def _reserve_prefix(self, key: str) -> bool:
        if self.max_per_prefix is None:
            return True
        with self._limits_lock:
            used = self._prefix_counts.get(key, 0)
            if used >= self.max_per_prefix:
                self._stats["refused_total"] += 1
                self._stats["refused_prefix"] += 1
                return False
            self._prefix_counts[key] = used + 1
            return True

    def _release_prefix(self, key) -> None:
        if key is None or self.max_per_prefix is None:
            return
        with self._limits_lock:
            used = self._prefix_counts.get(key, 0)
            if used <= 1:
                self._prefix_counts.pop(key, None)
            else:
                self._prefix_counts[key] = used - 1

    def _admit_identity(self, identity: bytes, holder: dict) -> str | None:
        """The handshake hook: refuse a banned key or one that is over its connection share.

        Called from `handshake_server` after the hello's identity is parsed and BEFORE this
        node signs or encapsulates anything. It may REFUSE but it never adds score: the
        `p2p.finish` signature has not verified yet, so an attacker could otherwise claim a
        victim's key to get it banned. A non-None return is the refusal reason the peer sees.
        """
        key = _identity_key(identity)
        if key is None:  # pragma: no cover - handshake_server validates the length already
            return "the handshake did not carry a 32-byte node key"
        checker = getattr(self.node, "peer_identity_allowed", None)
        if checker is not None:
            try:
                reason = checker(identity)
            except Exception:  # noqa: BLE001 - a broken policy must not admit a banned peer
                reason = "this node's peer policy could not decide; refusing the connection"
            if reason:
                self._count("refused_total")
                self._count("refused_banned")
                self._log(
                    "p2p.connection_refused",
                    level="warn",
                    identity=key,
                    reason=str(reason),
                )
                return str(reason)
        with self._limits_lock:
            if self.max_per_identity is not None:
                used = self._identity_counts.get(key, 0)
                if used >= self.max_per_identity:
                    self._stats["refused_total"] += 1
                    self._stats["refused_identity"] += 1
                    self._log(
                        "p2p.connection_refused",
                        level="warn",
                        identity=key,
                        reason=(
                            f"concurrent inbound connection cap of "
                            f"{self.max_per_identity} for this node key reached"
                        ),
                    )
                    return (
                        f"this node already has {self.max_per_identity} inbound connections "
                        f"from node key {key}; close one and retry"
                    )
            self._identity_counts[key] = self._identity_counts.get(key, 0) + 1
            holder["identity"] = key
        return None

    def _release_identity(self, key) -> None:
        if key is None:
            return
        with self._limits_lock:
            used = self._identity_counts.get(key, 0)
            if used <= 1:
                self._identity_counts.pop(key, None)
            else:
                self._identity_counts[key] = used - 1

    def stats(self) -> dict:
        """Live listener limits and counters, for `status()` and measurements."""
        with self._limits_lock:
            active_identities = len(self._identity_counts)
            active_identity_connections = sum(self._identity_counts.values())
            active_prefixes = len(self._prefix_counts)
            stats = dict(self._stats)
        return {
            "limits": {
                "max_connections": self.max_connections,
                "max_per_identity": self.max_per_identity,
                "max_per_prefix": self.max_per_prefix,
                "inbound_inflight_bytes": (
                    self.inbound_budget.capacity if self.inbound_budget is not None else None
                ),
                "inbound_inflight_per_identity": (
                    self.inbound_budget.per_identity
                    if self.inbound_budget is not None
                    else None
                ),
            },
            "counters": stats,
            "active_identities": active_identities,
            "active_identity_connections": active_identity_connections,
            "active_prefixes": active_prefixes,
            "inbound_bytes": (
                self.inbound_budget.describe() if self.inbound_budget is not None else None
            ),
        }

    # ------------------------------------------------------------------ serving

    def _serve(self) -> None:
        while self._socket is not None:
            try:
                connection, address = self._socket.accept()
            except OSError:
                return
            remote = f"{address[0]}:{address[1]}" if address else "unknown"
            if self._slots is not None and not self._slots.acquire(blocking=False):
                # Refuse by closing: the peer is not authenticated and has sent nothing,
                # so there is no unsigned-frame conversation worth starting with it.
                self._count("refused_total")
                self._log(
                    "p2p.connection_refused",
                    level="warn",
                    peer=remote,
                    reason=f"concurrent connection cap of {self.max_connections} reached",
                )
                try:
                    connection.close()
                except OSError:
                    pass
                continue
            prefix_key = self._prefix_key(address)
            if not self._reserve_prefix(prefix_key):
                self._log(
                    "p2p.connection_refused",
                    level="warn",
                    peer=remote,
                    reason=(
                        f"concurrent inbound connection cap of {self.max_per_prefix} for "
                        f"prefix {prefix_key} reached"
                    ),
                )
                try:
                    connection.close()
                except OSError:
                    pass
                if self._slots is not None:
                    self._slots.release()
                continue
            threading.Thread(
                target=self._handle_in_slot,
                args=(connection, address, prefix_key),
                daemon=True,
            ).start()

    def _handle_in_slot(self, connection: socket.socket, address=None, prefix_key: str | None = None) -> None:
        try:
            self._handle(connection, address)
        finally:
            self._release_prefix(prefix_key)
            if self._slots is not None:
                self._slots.release()

    # ------------------------------------------------------------------ per connection

    def _note_peer_violation(
        self, identity: bytes, kind: str, remote: str, detail: str
    ) -> dict | None:
        """Report a sealed-frame violation to the node's scoreboard; return a ban if crossed.

        Only `p2p.Session` raises `PeerViolation`, and only for bytes this peer sealed, so
        this is evidence-controlled scoring (the doc's `frame` rule). The node owns the score
        and the ban store; the transport only observes.
        """
        self._count("violations")
        detail = str(detail)[:BAN_REASON_MAX]
        recorder = getattr(self.node, "note_peer_violation", None)
        record = None
        if recorder is not None:
            try:
                record = recorder(identity, kind, detail=detail)
            except Exception:  # noqa: BLE001 - a broken scoreboard must not kill the server
                record = None
        self._log(
            "p2p.peer_violation",
            level="warn",
            peer=remote,
            identity=bytes(identity).hex() if identity else None,
            kind=kind,
            reason=detail,
            banned=record is not None,
        )
        return record

    def _handle(self, connection: socket.socket, address=None) -> None:
        remote = f"{address[0]}:{address[1]}" if address else "unknown"
        holder: dict = {"identity": None}
        try:
            with connection:
                connection.settimeout(120.0)
                try:
                    session = handshake_server(
                        connection,
                        self._identity(),
                        self._trust(),
                        allow_identity=lambda identity: self._admit_identity(
                            identity, holder
                        ),
                        inbound_budget=self.inbound_budget,
                    )
                except PeerGone:
                    return
                except PeerError as error:
                    # Unsigned, and sent only after the handshake layer already said no.
                    self._log("p2p.refused", level="warn", peer=remote, reason=str(error))
                    send_refusal(connection, str(error))
                    return
                except Exception as error:  # noqa: BLE001 - a peer must not kill the server
                    self._log("p2p.refused", level="warn", peer=remote,
                              reason=f"{type(error).__name__}: {error}")
                    send_refusal(connection, f"{type(error).__name__}: {error}")
                    return

                identity = session.peer_identity.hex()
                self._count("handshakes")
                self._count("accepted")
                self._log(
                    "p2p.handshake", level="debug", peer=remote, identity=identity
                )
                while True:
                    try:
                        message = session.receive()
                    except PeerGone:
                        return
                    except PeerViolation as error:
                        # PLAN N-7: a frame the peer itself sealed and that violates the
                        # transport is scored against ITS identity. It is still a PeerError
                        # for every caller; this branch exists only to record evidence.
                        self._note_peer_violation(
                            session.peer_identity, error.kind, remote, str(error)
                        )
                        self._log(
                            "p2p.refused", level="warn", peer=remote,
                            identity=identity, reason=str(error),
                        )
                        session.send_refusal(str(error))
                        return
                    except PeerError as error:
                        # The frame failed authentication, or was a replay. The refusal is
                        # encrypted under the established session like every other frame: a
                        # cleartext one would be readable, forgeable, and framed like ciphertext.
                        self._log("p2p.refused", level="warn", peer=remote,
                                  identity=identity, reason=str(error))
                        session.send_refusal(str(error))
                        return
                    except Exception as error:  # noqa: BLE001
                        self._log("p2p.refused", level="warn", peer=remote,
                                  reason=f"{type(error).__name__}: {error}")
                        session.send_refusal(f"{type(error).__name__}: {error}")
                        return
                    try:
                        # PLAN N-8: the transport enforces the per-peer MESSAGE-COUNT bound the
                        # node computes, so even a flood of cheap messages cannot be free. It is
                        # checked before the handler, not inside it: an over-rate peer is refused
                        # and the connection is closed, because a peer the node has stopped
                        # listening to cannot be helped by keeping the socket open. (PLAN N-10's
                        # sync is many small requests by design; it fits inside this budget --
                        # the bound that limits a large catch-up is the byte budget on the
                        # bodies, not the message count.)
                        admitted = getattr(self.node, "allow_peer_message", None)
                        if admitted is not None:
                            problem = admitted(session.peer_identity)
                            if problem:
                                self._log(
                                    "p2p.message_throttled",
                                    level="warn",
                                    peer=remote,
                                    identity=identity,
                                    reason=problem,
                                )
                                session.send_refusal(problem)
                                return
                        try:
                            reply = self.node.handle_p2p(
                                message, peer=session.peer_identity
                            )
                        except PeerAbuse as error:
                            # A repeated bound violation is a flood, not backpressure: say why
                            # and close. The refusal is encrypted under the session like every
                            # other frame.
                            self._log(
                                "p2p.abuse",
                                level="warn",
                                peer=remote,
                                identity=identity,
                                reason=str(error),
                            )
                            session.send_refusal(str(error))
                            return
                        except PeerError as error:
                            reply = {"type": "error", "reason": str(error)}
                        except Exception as error:  # noqa: BLE001
                            reply = {
                                "type": "error",
                                "reason": f"{type(error).__name__}: {error}",
                            }
                        try:
                            session.send(reply)
                        except (OSError, PeerError) as error:
                            self._log("p2p.send_failed", level="warn", peer=remote,
                                      identity=identity, reason=str(error))
                            return
                    finally:
                        # PLAN N-7: release the inbound in-flight charge only after the reply,
                        # so the charge covers the decoded message the handler just used.
                        session.release_received()
        finally:
            self._release_identity(holder.get("identity"))


def _positive_cap(value) -> int | None:
    """Normalise a connection-cap parameter: a positive int, or None for "no cap"."""
    if value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None
