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
- **Not a network with discovery.** There is inventory relay (PLAN N-5, below): a block or
  transaction is announced, a peer asks for what it lacks, and the body is pushed, so a
  chain of nodes propagates without every node talking to every other one. But there is no
  address discovery, no peer store and no gossip of *addresses*: a node still has to be
  configured with at least one peer (PLAN N-6). A node trusts whoever it connects to *as an
  identity* and adopts their chain only if the chain carries more work. That is fine for two
  machines on a LAN and unacceptable anywhere else.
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

Transport encryption, protocol version 4 (PLAN N-3)
----------------------------------------------------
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

**Associated data.** ``"radix/p2p/frame/v4\\x00" || transcript || sequence``. The transcript
is the SHA-256 both handshake signatures cover, so the ciphertext is bound to this session
(and through it to both identities, both ephemeral keys, both nonces and both KEM values);
the sequence number is bound too, so the cleartext counter in the header cannot be altered
without failing the tag. A captured frame replayed into another session fails the AEAD check
(no plaintext is released before the tag verifies), and a captured frame replayed within the
same session is refused by the counter check **before any decryption is attempted**.

**What the version bump invalidates.** A v4 node cannot talk to a v1, v2 or v3 node, and the
handshake refuses the wrong version **by number, before it signs or parses any session
frame** -- v1 and v2 (the shared-password transport and the classical X25519-only handshake)
and v3 (authenticated but unencrypted frames with a MAC) are all refused, with no downgrade
path: a fallback would be a way for an on-path attacker to strip either the post-quantum key
exchange (C-14) or the encryption (N-3). Both nodes must be upgraded together. Tooling that
read v3 session frames as ``{"type": ..., "seq": ..., "mac": ...}`` is invalidated: after the
handshake the wire is no longer JSON, and `encode_frame`/`read_frame` are now only the
handshake codec. What is *not* invalidated: the length-prefix framing, `HANDSHAKE_MAX`,
`MAX_MESSAGE`, the handshake's shape, node keys and allowlists, and the on-disk formats. A
session frame costs 24 bytes more than the v3 one (8-byte sequence, 16-byte tag).

Wire protocol, version 4 (***breaking change***)
------------------------------------------------
The handshake is the v3 hybrid handshake with the version number and every domain separator
bumped (so no v3 signature, transcript or key can be reinterpreted as v4). A v4 node refuses
a peer that does not offer the hybrid key exchange, and there is no downgrade path: a
protocol with a fallback to classical X25519 or to plaintext frames would be a protocol whose
post-quantum or confidentiality property an on-path attacker could strip. As with every
earlier wire change, both nodes must be upgraded together.

Handshake (all frames are cleartext JSON, capped at `HANDSHAKE_MAX` because a stranger cannot
make this node read a 64 MiB body before it has proved anything). The client's ML-KEM public
key and the server's ML-KEM ciphertext are part of the signed transcript, and the
ciphertext's exact 1,088-byte length is checked on arrival:

    client -> server  {"type": "p2p.client", "proto": 4, "kex": "x25519-mlkem768",
                       "identity": <hex 32>, "ephemeral": <hex 32>,
                       "mlkem": <hex 1184>, "nonce": <hex 32>}
    server -> client  {"type": "p2p.server", "proto": 4, "kex": "x25519-mlkem768",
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

Gossip relay, still protocol 4 (PLAN N-5)
-----------------------------------------
The transport above is **unchanged**: every message below is a session frame sealed by
`Session.send` and opened by `Session.receive`, under the same AEAD key, nonce rule,
sequence check and refusal contract. There is one framing and one authentication path, and
this section adds message *types*, not bytes on the wire. `PROTOCOL_VERSION` therefore stays
4: a v4 node that predates this item answers an unknown type with a transport-level `error`,
and the announcer falls back to the direct `block`/`tx` push it sent before N-5 -- a mixed
network still moves blocks and transactions, it just does not get multi-hop relay until both
ends are upgraded. **What a v4 node without N-5 cannot do:** understand `inv`, `getdata`,
`getmempool`, `mempool` or `data`; fetch a mempool; or forward a block it did not receive.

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
refused by name; it is not truncated silently. Blocks are push-only bodies -- `getdata`
serves transactions, which is what mempool sync needs; catching up a *chain* stays
`getchain`/`sync_from`'s job. The receiver of an `inv` keeps no state pending a body (a peer
that announces and then sends nothing simply costs one `getdata` reply), so a peer cannot
make this node wait for a body it never sends. Serving inventory is metered by the node (a
token bucket for `getdata`, bounded seen-sets for dedup); the exact bounds live in
`radix_testnet/node.py` and `docs/GOSSIP.md`.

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

import hashlib
import json
import os
import secrets
import socket
import struct
import tempfile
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

#: A frame is a 4-byte big-endian length followed by that many bytes. In protocol 4 those
#: bytes are UTF-8 JSON for a handshake frame and ``sequence || AEAD ciphertext`` for a
#: post-handshake ``Session`` frame.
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
#: version must be refused rather than guessed at. Version 4 adds AES-256-GCM to the
#: post-handshake frame (PLAN N-3); see the module docstring.
PROTOCOL_VERSION = 4

#: The only key-exchange suite in protocol 4: X25519 combined with ML-KEM-768. The field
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
GETDATA_MAX_BLOCKS = 16
GETDATA_MAX_TXS = 128

#: The largest number of body bytes one `getdata` request may be answered with. Entry caps
#: alone are not enough: a block body is allowed to be `MAX_BLOCK_BYTES` and a transaction
#: payload is dominated by its ~22-32 KiB proof and 1,024 ring references, so a count bound
#: still permits a multi-megabyte reply. The rest is reported as `missing`; the requester
#: asks again for it.
GETDATA_MAX_BYTES = 4 * 1024 * 1024

#: How many pending transaction ids a `mempool` reply may carry. The chain's own mempool cap
#: is `chain.MEMPOOL_MAX` (64) today, so this is well above what an honest peer returns; it
#: exists so the bound is the protocol's and not an assumption about the peer's policy.
MEMPOOL_SYNC_MAX = 256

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

# v4 tags. Every domain separator is versioned so bytes made by one protocol version can
# never be reinterpreted by another.
_HANDSHAKE_TAG = b"radix/p2p/transcript/v4\x00"
_CLIENT_AUTH_LABEL = b"radix/p2p/client-auth/v4\x00"
_SERVER_AUTH_LABEL = b"radix/p2p/server-auth/v4\x00"
_SESSION_INFO_CLIENT = b"radix/p2p/c2s/v4"
_SESSION_INFO_SERVER = b"radix/p2p/s2c/v4"
_FRAME_AAD_TAG = b"radix/p2p/frame/v4\x00"


class PeerError(RuntimeError):
    """A peer was unreachable, or sent something this node will not accept."""


class PeerGone(PeerError):
    """The peer closed the connection at a frame boundary.

    A subclass rather than a plain message check, because "the peer hung up" and "the peer
    sent a frame that failed authentication" are different events: the first is how every
    successful one-shot `Peer.call` ends, the second is a refusal and must be visible.
    """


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
        path.parent.mkdir(parents=True, exist_ok=True)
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


def _decode_body(payload: bytes) -> dict:
    """Decode one JSON message body, translating every peer-input failure into PeerError."""
    try:
        message = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PeerError(f"peer sent malformed JSON: {error}") from None
    except RecursionError:
        # Shape-valid but deeply nested. `json.loads` recurses, so this is peer input reaching the
        # interpreter's stack limit. It must become a PeerError like every other bad frame, because
        # the CLIENT-side callers (sync_from, broadcast_block, relay_tx) catch only
        # (PeerError, OSError) -- a RecursionError escaping here reaches them as a crash. The
        # server's broad handler contains it, so only the client paths were exposed. Found by T-3.
        raise PeerError("peer sent JSON nested too deeply to decode") from None
    except ValueError as error:
        # `json.loads` raises plain ValueError -- NOT JSONDecodeError -- for an integer over
        # CPython's 4300-digit limit and a few other shapes. Found by T-3.
        raise PeerError(f"peer sent malformed JSON: {error}") from None
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        raise PeerError("peer sent a message with no type")
    return message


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


def encode_frame(message: dict, limit: int = MAX_MESSAGE) -> bytes:
    """Frame one **cleartext** JSON message: a handshake frame or an unsigned refusal.

    This is the pre-session codec. A protocol-4 session frame is not JSON on the wire --
    `Session.seal` encrypts the body -- so using this function after the handshake would send
    plaintext, which is exactly what N-3 removed. Both codecs share the 4-byte length prefix.
    """
    payload = _encode_body(message, limit)
    return HEADER.pack(len(payload)) + payload


def _read_payload(connection: socket.socket, limit: int) -> bytes:
    """Read the length prefix and exactly that many payload bytes, refusing an absurd claim."""
    header = _read_exactly(connection, HEADER.size)
    (length,) = HEADER.unpack(header)
    if length > limit:
        raise PeerError(f"peer announced an absurd message: {length} bytes")
    return _read_exactly(connection, length)


def read_frame(connection: socket.socket, limit: int = MAX_MESSAGE) -> dict:
    """Read exactly one cleartext JSON frame: a handshake frame or an unsigned refusal."""
    return _decode_body(_read_payload(connection, limit))


def _read_exactly(connection: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        try:
            chunk = connection.recv(remaining)
        except OSError as error:
            # A reset mid-frame is a peer failure, not a caller bug: keep it in the one
            # exception type callers already handle (Windows raises ConnectionAborted
            # here, POSIX often an empty recv, so the counter below catches that case).
            raise PeerError(f"the peer connection failed: {error}") from None
        if not chunk:
            raise PeerGone("peer closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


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
    """
    plaintext = _encode_body(message, MAX_MESSAGE - FRAME_OVERHEAD)
    ciphertext = AESGCM(key).encrypt(
        _frame_nonce(sequence), plaintext, _frame_aad(transcript, sequence)
    )
    payload = SEQUENCE.pack(sequence) + ciphertext
    return HEADER.pack(len(payload)) + payload


def _open_frame(key: bytes, transcript: bytes, sequence: int, ciphertext: bytes) -> dict:
    """Verify and decrypt one session frame body (the cleartext sequence already stripped)."""
    if len(ciphertext) < AEAD_TAG_BYTES:
        raise PeerError("the peer sent a session frame shorter than the AES-GCM tag")
    try:
        plaintext = AESGCM(key).decrypt(
            _frame_nonce(sequence), ciphertext, _frame_aad(transcript, sequence)
        )
    except InvalidTag:
        raise PeerError(
            "message authentication failed: this frame was not produced by this "
            "session's peer (a replay from another session or direction, a forgery, or a "
            "v3 plaintext frame)"
        ) from None
    return _decode_body(plaintext)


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

    `receive` refuses, in order: a frame too short to be an encrypted frame, a sequence
    number that is not exactly the next one (before any decryption -- the same-session
    replay defence), a tag that does not verify (another session's frame, a forgery, or an
    old plaintext frame), a refusal frame (raised, never returned as an answer), a
    handshake frame on an established session, and a body with no string type.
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
        payload = _read_payload(self._connection, MAX_MESSAGE)
        if len(payload) < FRAME_OVERHEAD:
            raise PeerError(
                f"the peer sent a {len(payload)}-byte frame: a protocol v4 session frame "
                f"needs at least {FRAME_OVERHEAD} bytes (an 8-byte sequence number and a "
                "16-byte AEAD tag), so a cleartext v3 frame or any unauthenticated frame "
                "is refused"
            )
        if payload[:1] == b"{":
            # A v3 session frame was cleartext JSON, which always starts with '{'. A v4
            # sequence number is never that large, so this is a certain protocol mismatch,
            # not a guess -- and the version bump is supposed to fail loudly, not feed
            # v3 bytes to the AES-GCM verifier and report a generic tag failure.
            raise PeerError(
                "the peer sent a cleartext JSON frame: protocol v3 session frames are "
                "unencrypted and refused by a v4 node. Both nodes must be upgraded "
                "together; a v4 session frame is AES-256-GCM encrypted and starts with an "
                "8-byte sequence number, never with '{'"
            )
        (sequence,) = SEQUENCE.unpack(payload[:SEQUENCE_BYTES])
        expected = self._receive_seq + 1
        if sequence != expected:
            raise PeerError(
                f"refusing a replayed or reordered frame: sequence {sequence} arrived "
                f"where {expected} was expected"
            )
        frame = _open_frame(
            self._receive_key, self._transcript, sequence, payload[SEQUENCE_BYTES:]
        )
        kind = frame["type"]
        if kind == "p2p.refused":
            # A refusal is a transport-level answer. It is raised, never returned to
            # business code as if it were the peer's authentic reply (H-1 item 4).
            raise PeerError(
                f"the peer refused the message: {frame.get('reason', 'no reason given')}"
            )
        if kind in ("p2p.client", "p2p.server", "p2p.finish"):
            raise PeerError("the peer sent a handshake frame on an established session")
        self._receive_seq = sequence
        return frame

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

    Raises `PeerError` if the server is not a v4 node, does not offer the hybrid key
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
            f"the peer does not speak Radix p2p protocol {PROTOCOL_VERSION} "
            f"(expected a signed p2p.server handshake, got {kind!r}). The handshake is a "
            "breaking wire change: both nodes must run the same protocol version."
        )
    if reply.get("proto") != PROTOCOL_VERSION:
        raise PeerError(
            f"the peer speaks p2p protocol {reply.get('proto')!r}; this node speaks "
            f"protocol {PROTOCOL_VERSION}. There is no downgrade path: v1 and v2 (the "
            "classical X25519-only handshake) and v3 (authenticated but unencrypted "
            "frames) are refused; upgrade both nodes."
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
    connection: socket.socket, key: NodeKey, trust: TrustPolicy | None = None
) -> Session:
    """Verify the client's key against our allowlist and its possession proof; return session.

    The refusal checks run **before** this node signs anything, so an unknown peer cannot
    make this node a signing oracle (H-1 item 4).
    """
    trust = trust or OPEN
    hello = read_frame(connection, HANDSHAKE_MAX)
    kind = hello["type"]
    if kind != "p2p.client":
        raise PeerError(
            f"the peer does not speak Radix p2p protocol {PROTOCOL_VERSION} (expected a "
            f"p2p.client handshake as the first frame, got {kind!r}). The handshake is a "
            "breaking wire change: both nodes must run the same protocol version."
        )
    if hello.get("proto") != PROTOCOL_VERSION:
        raise PeerError(
            f"the peer speaks p2p protocol {hello.get('proto')!r}; this node speaks "
            f"protocol {PROTOCOL_VERSION}. There is no downgrade path: v1 and v2 (the "
            "classical X25519-only handshake) and v3 (authenticated but unencrypted "
            "frames) are refused; upgrade both nodes."
        )
    # Refuse a classical-only offer before parsing the rest of the hello or signing
    # anything: there is no downgrade path, and the earliest refusal is the clearest one.
    _require_hybrid_kex(hello, "hello request")

    client_identity = _wire_identity(hello)
    client_ephemeral = _handshake_field(hello, "ephemeral", X25519_PUBLIC_BYTES)
    client_nonce = _handshake_field(hello, "nonce", NONCE_BYTES)
    client_kem_public = _handshake_field(hello, "mlkem", MLKEM_PUBLIC_BYTES)
    _check_identity(client_identity, trust, "a handshake", "request")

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
    )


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
        host, _, port = text.rpartition(":")
        if not host or not port.isdigit():
            raise PeerError(f"a peer must look like host:port, not {text!r}")
        return cls(host=host, port=int(port), timeout=timeout, key=key, trust=trust)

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


# ----------------------------------------------------------------------- server side


class Server:
    """Accept connections, authenticate the peer, and answer its requests.

    Deliberately request/response rather than a long-lived gossip state machine: it is
    trivial to reason about and a node that crashes mid-sync loses nothing. The one
    concession to the identity model is that a connection may carry more than one request
    after its handshake -- that is what gives the per-direction sequence counter something
    to count, and therefore replay protection something to enforce.
    """

    def __init__(
        self,
        node,
        host: str = "127.0.0.1",
        port: int = 0,
        key: NodeKey | None = None,
        trust: TrustPolicy | None = None,
        max_connections: int | None = None,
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
        self._slots = None
        if self.max_connections is not None:
            import threading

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

    def start(self) -> int:
        """Bind and listen, returning the port (useful when 0 was requested)."""
        import threading

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # `self.host` defaults to 127.0.0.1. Binding all interfaces is an EXPLICIT operator choice
        # (`--p2p-host 0.0.0.0`), and it is the whole point of a peer listener: a node nobody can
        # dial is not on a network. CodeQL flags this call as `bind-socket-all-network-interfaces`
        # because the address is a parameter; the mitigation is not to change the bind but to keep
        # the default loopback and to keep the RPC/HTTP surface -- which CAN move wallet funds --
        # loopback-only and authenticated. See docs/RPC.md and the A-2 rule in node.py.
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

    def _serve(self) -> None:
        import threading

        while self._socket is not None:
            try:
                connection, address = self._socket.accept()
            except OSError:
                return
            remote = f"{address[0]}:{address[1]}" if address else "unknown"
            if self._slots is not None and not self._slots.acquire(blocking=False):
                # Refuse by closing: the peer is not authenticated and has sent nothing,
                # so there is no unsigned-frame conversation worth starting with it.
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
            threading.Thread(
                target=self._handle_in_slot, args=(connection, address), daemon=True
            ).start()

    def _handle_in_slot(self, connection: socket.socket, address=None) -> None:
        try:
            self._handle(connection, address)
        finally:
            if self._slots is not None:
                self._slots.release()

    # ------------------------------------------------------------------ per connection

    def _handle(self, connection: socket.socket, address=None) -> None:
        remote = f"{address[0]}:{address[1]}" if address else "unknown"
        with connection:
            connection.settimeout(120.0)
            try:
                session = handshake_server(connection, self._identity(), self._trust())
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
            self._log("p2p.handshake", level="debug", peer=remote, identity=identity)
            while True:
                try:
                    message = session.receive()
                except PeerGone:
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
                    reply = self.node.handle_p2p(
                        message, peer=session.peer_identity
                    )
                except PeerError as error:
                    reply = {"type": "error", "reason": str(error)}
                except Exception as error:  # noqa: BLE001
                    reply = {"type": "error", "reason": f"{type(error).__name__}: {error}"}
                try:
                    session.send(reply)
                except (OSError, PeerError) as error:
                    self._log("p2p.send_failed", level="warn", peer=remote,
                              identity=identity, reason=str(error))
                    return
