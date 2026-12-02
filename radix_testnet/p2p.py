"""A deliberately minimal peer-to-peer layer: make two nodes agree, over an authenticated channel.

What this is
------------
Framed, length-prefixed JSON messages over TCP. Before any business message is exchanged
the two nodes run a signed handshake in which each side proves possession of its long-term
Ed25519 **node key** and they agree an ephemeral **hybrid X25519 + ML-KEM-768** session
key. Every message after the handshake carries a per-direction sequence number and a MAC
under that session key, so it is attributable to the peer whose handshake produced the
session, and a captured frame cannot be replayed. A node is identified by its public key;
when the node is configured with an allowlist of keys, a peer key that is not on it is
refused.

Why the key exchange is hybrid (PLAN C-14)
------------------------------------------
The chain's signatures are post-quantum (module-lattice ring signatures), but before C-14
the transport's session key came from X25519 alone. An adversary who recorded a handshake
could recover that session key with a future quantum computer. The v3 handshake therefore
combines two independent key exchanges and derives the session key from both:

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
refused, the property cannot be negotiated away.

What this is NOT
----------------
- **Not a network.** There is no discovery, no gossip, no address book. A node trusts
  whoever it connects to *as an identity* and adopts their chain only if the chain carries
  more work. That is fine for two machines on a LAN and unacceptable anywhere else.
- **Not encrypted.** The session authenticates messages and binds them to a session; it
  does not hide their content. The hybrid key exchange gives the session a post-quantum
  secret to encrypt under, but adding an AEAD to the frame is a separate decision (and a
  separate item), so the bytes on the wire remain readable.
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

Wire protocol, version 3 (***breaking change***)
------------------------------------------------
The length-prefix framing is unchanged: 4-byte big-endian length, then that many bytes of
UTF-8 JSON. What changed is the handshake: **a v3 node cannot talk to a v1 or a v2 node**,
and a v3 node refuses a peer that does not offer the hybrid key exchange. There is no
downgrade path. A protocol with a fallback to classical X25519 would be a protocol whose
post-quantum property an on-path attacker could strip -- exactly the record-now,
decrypt-later attack C-14 removes -- so anything other than ``x25519-mlkem768`` is
refused, not negotiated. As with the earlier v1 -> v2 change, both nodes must be upgraded
together.

Handshake (all frames are JSON, capped at `HANDSHAKE_MAX` because none of it is
authenticated yet -- a stranger cannot make this node read a 64 MiB body before it has
proved anything). The client's ML-KEM public key and the server's ML-KEM ciphertext are
part of the signed transcript, and the ciphertext's exact 1,088-byte length is checked on
arrival:

    client -> server  {"type": "p2p.client", "proto": 3, "kex": "x25519-mlkem768",
                       "identity": <hex 32>, "ephemeral": <hex 32>,
                       "mlkem": <hex 1184>, "nonce": <hex 32>}
    server -> client  {"type": "p2p.server", "proto": 3, "kex": "x25519-mlkem768",
                       "identity": <hex 32>, "ephemeral": <hex 32>,
                       "kem_ciphertext": <hex 1088>, "nonce": <hex 32>,
                       "signature": <hex 64>}
    client -> server  {"type": "p2p.finish", "signature": <hex 64>}

The transcript is `SHA-256(protocol || kex suite || identities || ephemeral keys ||
nonces || ML-KEM public key || ML-KEM ciphertext)`; each signature is Ed25519 over a
role-labelled transcript. The server signs its own hello only *after* it has checked the
client key against its allowlist and encapsulated to the client's ML-KEM public key; the
client verifies that signature (which is what authenticates the ciphertext) before sending
its own. A failed handshake is answered with an **unsigned** `p2p.refused` frame -- this
node never signs a reply to a peer it has not authenticated (the old code signed errors
for strangers, which handed an on-path attacker valid node-signed bytes to replay).

Post-handshake frames are the old business envelope plus exactly two transport fields:

    {"type": <business type>, ..., "seq": 1, "mac": "<hex hmac>"}

`mac` is HMAC-SHA256 under a direction-specific key derived from the hybrid shared secret
(X25519 secret || ML-KEM-768 secret) with HKDF (salt = transcript, info = "c2s"/"s2c").
`seq` starts at 1 per direction and must increase by exactly one; a duplicate or
out-of-order frame is refused. Because the session keys are derived from fresh ephemeral
keys on *every connection*, a frame captured from one session does not verify in any other
session, which is what makes the audit's "replay the same bytes three times, and into a
second node" reproduction fail.

Key material
------------
The node key is long-term and stored in the node's data directory (`node.key`, written
0600 where the platform has POSIX modes). The session keys are ephemeral and live only as
long as one connection: every connection generates a fresh X25519 key pair *and* a fresh
ML-KEM-768 key pair, neither of which is persisted or reused. See `NodeKey` for the
on-disk format and `radix_testnet/node.py` for where the file is created.

The honest summary: two nodes can reach the same tip, a chain that *forks* is rejected
rather than resolved, a peer is an identity rather than a password, and the session key is
post-quantum hybrid -- secret if either X25519 or ML-KEM-768 holds.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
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
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

#: A message is a 4-byte big-endian length followed by that many bytes of JSON.
HEADER = struct.Struct(">I")
MAX_MESSAGE = 64 * 1024 * 1024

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
#: version must be refused rather than guessed at. See the module docstring.
PROTOCOL_VERSION = 3

#: The only key-exchange suite in protocol 3: X25519 combined with ML-KEM-768. The field
#: exists so a peer can *state* its offer and be refused explicitly; it is never
#: negotiated. See the module docstring and `_require_hybrid_kex`.
HYBRID_KEX = "x25519-mlkem768"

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

# v3 tags. Every domain separator is versioned so bytes made by one protocol version can
# never be reinterpreted by another.
_HANDSHAKE_TAG = b"radix/p2p/transcript/v3\x00"
_CLIENT_AUTH_LABEL = b"radix/p2p/client-auth/v3\x00"
_SERVER_AUTH_LABEL = b"radix/p2p/server-auth/v3\x00"
_SESSION_INFO_CLIENT = b"radix/p2p/c2s/v3"
_SESSION_INFO_SERVER = b"radix/p2p/s2c/v3"
_FRAME_TAG = b"radix/p2p/frame/v3\x00"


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
    allowed keys a v3 node still *authenticates* every peer (the handshake proves which key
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


# ----------------------------------------------------------------- framing (unchanged)


def encode_frame(message: dict, limit: int = MAX_MESSAGE) -> bytes:
    """Frame one JSON message. The envelope and length prefix are unchanged from v1."""
    payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(payload) > limit:
        raise PeerError(f"message too large: {len(payload)} bytes")
    return HEADER.pack(len(payload)) + payload


def read_frame(connection: socket.socket, limit: int = MAX_MESSAGE) -> dict:
    """Read exactly one framed JSON message."""
    header = _read_exactly(connection, HEADER.size)
    (length,) = HEADER.unpack(header)
    if length > limit:
        raise PeerError(f"peer announced an absurd message: {length} bytes")
    payload = _read_exactly(connection, length)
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
    """Two 32-byte HMAC keys from the 64-byte hybrid secret: one per direction.

    ``shared`` is X25519 secret || ML-KEM-768 secret (see `hybrid_shared_secret`); the
    transcript is the HKDF salt, so the keys are bound to both identities, both nonces and
    both KEM values as well as to both key-exchange secrets. Fresh ephemeral keys per
    connection are what make cross-session replay fail; the direction split is what stops
    a captured request from being reflected as a reply.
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
    hybrid suite is accepted. A v3 peer that offers classical X25519 (or no suite at all)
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


# ------------------------------------------------------------------------- MAC


def _canonical(message: dict) -> bytes:
    return json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _frame_mac(key: bytes, body: dict) -> str:
    """HMAC over the canonical frame body (the `mac` field itself excluded)."""
    return hmac.new(key, _FRAME_TAG + _canonical(body), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ session frames


class Session:
    """One authenticated connection: a session key, a peer identity and a sequence counter.

    Created only by `handshake_client` / `handshake_server`. The object owns both
    directions' keys and counters; `seal` is public because a test (or a future streaming
    sync) may want the exact bytes a frame would occupy, but ordinary callers should use
    `send` / `receive` / `request`.

    `receive` refuses, in order: an unsigned refusal frame (raised, never returned as an
    answer), a handshake frame on an established session, a frame with no sequence number
    or MAC, a frame whose MAC does not verify under this session's key, and a frame whose
    sequence number is not exactly the next one. The last two are the replay defences: a
    captured frame fails the MAC in every other session, and a duplicate within the same
    session fails the counter.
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
        self._send_key = send_key
        self._receive_key = receive_key
        self._send_seq = 0
        self._receive_seq = 0

    # ------------------------------------------------------------------- outgoing

    def seal(self, message: dict) -> bytes:
        """Authenticate and frame one message, consuming the next sequence number."""
        if not isinstance(message, dict) or not isinstance(message.get("type"), str):
            raise PeerError("a peer message must be a dict with a type")
        for reserved in ("mac", "seq"):
            if reserved in message:
                raise PeerError(f"a peer message may not set the transport field {reserved!r}")
        self._send_seq += 1
        body = dict(message)
        body["seq"] = self._send_seq
        body["mac"] = _frame_mac(self._send_key, body)
        return encode_frame(body, MAX_MESSAGE)

    def send(self, message: dict) -> None:
        try:
            self._connection.sendall(self.seal(message))
        except OSError as error:
            raise PeerError(f"the peer connection failed: {error}") from None

    # ------------------------------------------------------------------- incoming

    def receive(self) -> dict:
        frame = read_frame(self._connection, MAX_MESSAGE)
        kind = frame["type"]

        # An unsigned refusal is a transport-level answer from a peer that did not
        # authenticate this frame. It is never returned to business code as if it were
        # the peer's authentic reply (H-1 item 4).
        if kind == "p2p.refused":
            raise PeerError(
                f"the peer refused the message: {frame.get('reason', 'no reason given')}"
            )
        if kind in ("p2p.client", "p2p.server", "p2p.finish"):
            raise PeerError("the peer sent a handshake frame on an established session")

        mac = frame.get("mac")
        seq = frame.get("seq")
        if not isinstance(mac, str):
            raise PeerError(
                "the peer sent an unauthenticated message: every post-handshake frame "
                "needs a MAC"
            )
        if isinstance(seq, bool) or not isinstance(seq, int):
            raise PeerError(
                "the peer sent a message with no sequence number: replay protection is "
                "not optional"
            )
        body = {key: value for key, value in frame.items() if key != "mac"}
        if not hmac.compare_digest(mac, _frame_mac(self._receive_key, body)):
            raise PeerError(
                "message authentication failed: this frame was not produced by this "
                "session's peer (a replay from another session, or a forgery)"
            )
        expected = self._receive_seq + 1
        if seq != expected:
            raise PeerError(
                f"refusing a replayed or reordered frame: sequence {seq} arrived where "
                f"{expected} was expected"
            )
        self._receive_seq = seq
        body.pop("seq")
        return body

    def request(self, message: dict) -> dict:
        self.send(message)
        return self.receive()


# ----------------------------------------------------------------------- handshakes


def send_refusal(connection: socket.socket, reason: str) -> None:
    """Send an **unsigned** refusal. Never sign an error for an unauthenticated peer.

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

    Raises `PeerError` if the server is not a v3 node, does not offer the hybrid key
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
            f"{PROTOCOL_VERSION}. There is no downgrade path: v1 and v2 (the classical "
            "X25519-only handshake) are refused; upgrade both nodes."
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
            f"{PROTOCOL_VERSION}. There is no downgrade path: v1 and v2 (the classical "
            "X25519-only handshake) are refused; upgrade both nodes."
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
                    # The frame failed authentication, or was a replay. Nothing this
                    # connection sends from here is signed: refuse and drop it.
                    self._log("p2p.refused", level="warn", peer=remote,
                              identity=identity, reason=str(error))
                    send_refusal(connection, str(error))
                    return
                except Exception as error:  # noqa: BLE001
                    self._log("p2p.refused", level="warn", peer=remote,
                              reason=f"{type(error).__name__}: {error}")
                    send_refusal(connection, f"{type(error).__name__}: {error}")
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
