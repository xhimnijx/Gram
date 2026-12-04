"""A local chain: blocks, mempool, ring pool, and tag-based double-spend rejection.

This is a harness, not a consensus protocol. One process, one chain, no peers, no
fork choice beyond "the longest chain I have", and a proof of work whose only job
is to make a block hash look like a block hash.

What it does do properly: every transaction is checked by the real Candidate-B
verifier before it enters the mempool, and a tag that has already been spent is
refused. That is the whole point of running a node at all -- it exercises the
proof, not a placeholder for it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import random
import re
import time
from dataclasses import dataclass, field, replace

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters
from radix_core.candidate_b.lattice.spend import Output, encoded_proof_bytes

from . import merkle
from . import units as U
from . import tagged as T

GENESIS_PREVIOUS = b"\x00" * 32
#: The first 8 bytes of a block hash, read as an integer, must be below the target.
#: Difficulty is the reciprocal of that probability, so `work = 2^64 // target`.
GENESIS_TARGET = 1 << 50
MIN_TARGET = 1 << 32  #: hardest the chain will ever ask for
MAX_TARGET = (1 << 64) - 1  #: easiest, and the width of the field
#: Target spacing, and the LWMA window, from docs/CONSENSUS.md section 3.
TARGET_INTERVAL = 120
#: Slow start: for the first BOOTSTRAP_BLOCKS the target follows a fixed schedule
#: rather than the measured interval, halving every BOOTSTRAP_STEP blocks. Without
#: it a chain that starts with an easy target is mined flat in minutes by whoever
#: starts first -- an instamine in everything but name, which the 2x clamp only
#: bounds rather than prevents.
BOOTSTRAP_BLOCKS = 4000
BOOTSTRAP_STEP = 100
LWMA_WINDOW = 90
#: Per-solve clamp factor N (D13): the difficulty rule weights at most
#: `SOLVE_CLAMP * TARGET_INTERVAL` seconds for one solve time, and that is the
#: published-LWMA-1 value (6 x 120 s = a 12-minute ceiling). Together with the
#: monotone timestamp sanitisation below it is what stops the repeated-forward-dating
#: time-warp attack: sanitisation charges a forward jump once (as real elapsed time)
#: instead of once per block, and the clamp bounds the single jump that is charged.
#: `docs/LWMA-REVIEW.md` D1 and `docs/DECISIONS.md` D13 record the measured attack
#: and the fix. Changing this number is a consensus change.
SOLVE_CLAMP = 6
MEDIAN_WINDOW = 11
FUTURE_DRIFT = 7200

#: Emission, from docs/CONSENSUS.md section 5. Amounts are integer atoms with 100
#: atoms to a unit, so the tail of 0.6 units is representable at all.
ATOMS_PER_UNIT = 100
INITIAL_REWARD_ATOMS = 20 * ATOMS_PER_UNIT  # 20 units
TAIL_REWARD_ATOMS = 60  # 0.6 units, forever
DECAY_BLOCKS = 525_600  # two years at a 120-second block
TREASURY_BPS = 1000  # 10% of every reward
COINBASE_MATURITY = 100  # blocks before a reward can be spent

#: Mempool policy. A fee of zero is not a transaction, it is a denial of service with
#: extra steps, so the minimum is one atom. The cap bounds memory; the eviction rule
#: is by fee rate so a large cheap transaction cannot push out a small expensive one.
MIN_FEE_ATOMS = 1
MEMPOOL_MAX = 64
#: Fixed, so two nodes can agree on the genesis block. `int(time.time())` made every
#: node's genesis unique, which made a shared chain impossible.
GENESIS_TIME = 1_700_000_000
DECOYS = 1024
HASH_BYTES = 32

#: PLAN S-5 storage modes. **Not consensus rules.** Both modes run exactly the same validation;
#: they differ only in how much historical block-body data a node keeps.
#:
#: A *pruned* node keeps every block header (height, link, target, timestamp, coinbase, state root
#: and the committed transaction root, so every historical block hash is still reproducible) and
#: the complete ledger state, and drops the transaction lists of blocks more than `prune_depth`
#: below its tip. An *archival* node keeps every body.
#:
#: Nothing consensus-visible is pruned, ever, under the current protocol. The ledger state that
#: validation reads -- every output, every spent tag, and the ring pool -- is retained because a
#: ring MAY name any key in the pool (so removing a pool key would make a valid proof
#: unverifiable) and the value binding derives every ring member's value class from the outputs
#: (so removing an output would change what a proof means). Making old outputs prunable needs a
#: ring window or note expiry, a consensus change that PLAN S-5 considered and rejected; see
#: `docs/S-5-PRUNING.md`.
ARCHIVAL = "archival"
PRUNED = "pruned"
STORAGE_MODES = frozenset({ARCHIVAL, PRUNED})

Poly = tuple[int, ...]


class ChainError(ValueError):
    """A block or transaction the chain refuses."""


def canonical_payload(payload: dict) -> bytes:
    """The one serialisation a transaction id is derived from.

    `submit` hashed `str(payload)` and `transaction_key` hashed canonical JSON, so the same
    transaction had two identities depending on which path asked. `str` of a dict depends on
    insertion order, so even one path was unstable across processes. This is the single encoder;
    the mempool, the id, the size and the relay dedupe all use it.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def transaction_id(payload: dict) -> bytes:
    """The canonical id of a transaction payload."""
    return _hash(b"radix/txid/v1" + canonical_payload(payload))


def _hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


#: Domain separation for a ring member's key hash (PLAN S-4).
#:
#: A spend references each ring member by `SHA256(RING_KEY_HASH_DOMAIN || encode(key))`, never by
#: its position in `Chain.pool`. A position is a property of a *mutable list*, not of the key: two
#: nodes can hold the same key set in different orders while agreeing on every block -- the genesis
#: anchor is a digest in canonical sorted order, but the pool is built by appending in caller order
#: -- and a positional reference then resolves to a different key set and invalidates a proof that
#: was valid when it was made. The hash depends on the key alone, so pool order cannot enter into
#: validation. A second 32-byte hash in this protocol (tag, output id, transaction id, block hash)
#: means the domain is not optional: without it a key hash could be confused with one of those.
RING_KEY_HASH_DOMAIN = b"radix/ring-key/v1"


def encode_key(key: tuple[Poly, ...], p: SmileParameters = SMILE) -> bytes:
    """One ring key as the bytes a reference is taken over: `k · d · 4 = 2048` bytes."""
    return b"".join(ring.encode(poly, p) for poly in key)


def ring_key_hash(key: tuple[Poly, ...], p: SmileParameters = SMILE) -> bytes:
    """The stable, order-independent reference to one ring member (PLAN S-4).

    This is what a transaction carries for every ring member. Two nodes that hold the same key
    in their ring pools derive the same reference no matter where in the pool it sits, which is
    the property a positional index lacks.

    The *wire* carries only a truncation of this digest (envelope version 5, PLAN F-2); the full
    32 bytes stay the pool's identity and the persisted index. See `ring_key_reference`.
    """
    return _hash(RING_KEY_HASH_DOMAIN + encode_key(key, p))


#: Bytes of a ring reference carried on the wire by envelope version 5 (PLAN F-2).
#:
#: A wire reference is the first `RING_REFERENCE_BYTES` of `ring_key_hash`. The truncation is a
#: **wire-size** decision and it is the only place the protocol uses anything shorter than 256
#: bits for a hash: 1,024 members at 32 bytes is 32 KiB of raw references per input, which is the
#: single largest field in the envelope. 96 bits is the chosen width because the *birthday* bound
#: over the pool the chain is designed to grow (D7's 0.07-0.15 tx/s implies up to ~10^8 keys in a
#: decade) is 6.3e-14, and a directed second-preimage to strip one existing key out of the pool
#: costs 2^96 hashes. The full arithmetic, including the 64-bit option that was rejected, is in
#: docs/WIRE-V5.md. The reference names a key; it is not a commitment to it -- the proof binds the
#: resolved keys themselves, and a collision can only make a reference ambiguous (refused), never
#: let a spend verify against a key its signer did not choose.
RING_REFERENCE_BYTES = 12


def ring_key_reference(key: tuple[Poly, ...], p: SmileParameters = SMILE) -> bytes:
    """The wire reference to one ring member: the truncated key hash envelope v5 carries."""
    return ring_key_hash(key, p)[:RING_REFERENCE_BYTES]


_B64URL_TEXT = re.compile(r"[A-Za-z0-9_-]*")


def b64url_encode(blob: bytes) -> str:
    """Canonical unpadded base64url: the one spelling a v5 envelope blob may carry."""
    return base64.urlsafe_b64encode(bytes(blob)).decode("ascii").rstrip("=")


def b64url_decode(text, name: str, *, length: int | None = None) -> bytes:
    """Decode one canonical unpadded base64url field of a v5 envelope, or refuse by name.

    Strict for the same reason the retired hex fields were strict: a decoder that accepts more
    than one spelling of the same bytes lets one spend have two transaction ids, and relay dedupe
    is by id. `base64` alone accepts padding and non-zero trailing bits, so this checks that the
    canonical re-encoding equals the text, not merely that it decodes.
    """
    if not isinstance(text, str):
        raise ChainError(f"{name} must be base64url text")
    if not _B64URL_TEXT.fullmatch(text):
        raise ChainError(f"{name} is not valid base64url")
    try:
        blob = base64.b64decode(
            (text + "=" * (-len(text) % 4)).encode("ascii"), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError):
        raise ChainError(f"{name} is not valid base64url") from None
    if b64url_encode(blob) != text:
        raise ChainError(f"{name} is not canonical unpadded base64url")
    if length is not None and len(blob) != length:
        raise ChainError(f"{name} must be {length} bytes, not {len(blob)}")
    return blob


def hex_decode(text, name: str, *, length: int | None = None) -> bytes:
    """Decode one canonical lowercase-hex field, or refuse by name.

    `bytes.fromhex` alone accepts upper case and embedded whitespace, so the same bytes have
    several spellings and one spend would have several transaction ids. The `anchor` is the one
    field v5 still carries as hex: it is 32 bytes and `radix_testnet/node.py` compares it as text
    to report a pending replacement's `replaceable` flag, so changing its spelling is a caller
    change rather than a wire saving (21 bytes on a ~100 KB envelope).
    """
    if not isinstance(text, str):
        raise ChainError(f"{name} must be hex text")
    try:
        blob = bytes.fromhex(text)
    except ValueError:
        raise ChainError(f"{name} is not valid hex") from None
    if blob.hex() != text:
        raise ChainError(f"{name} is not canonical lowercase hex")
    if length is not None and len(blob) != length:
        raise ChainError(f"{name} must be {length} bytes, not {len(blob)}")
    return blob


def pool_reference_index(pool: list, p: SmileParameters = SMILE) -> dict[bytes, tuple]:
    """Resolve a wire ring reference to the key it names, for every key the pool holds.

    The v5 counterpart of `pool_key_index`: same contract -- only the pool's **contents** are
    read, never its order -- but keyed by the truncated reference the envelope carries. Two
    distinct keys with one reference would make resolution ambiguous, so that is refused rather
    than resolved arbitrarily; the probability is bounded in docs/WIRE-V5.md and a chain that
    somehow reached it must fail closed, because a guessed resolution would let two nodes verify
    different rings for the same transaction.
    """
    index: dict[bytes, tuple] = {}
    for key in pool:
        reference = ring_key_reference(key, p)
        previous = index.get(reference)
        if previous is not None and previous != key:
            raise ChainError(
                "two distinct ring keys share one key reference, so a ring reference is ambiguous"
            )
        index[reference] = key
    return index


def pool_key_index(pool: list, p: SmileParameters = SMILE) -> dict[bytes, tuple]:
    """Resolve a ring reference to the key it names, for every key the pool holds.

    Only the *contents* of the pool are read, never their order, so this map is the same for two
    nodes whose pools hold the same keys in different orders. Two distinct keys with the same
    reference would make resolution ambiguous, so that is refused rather than resolved
    arbitrarily; 256-bit collision resistance makes the branch unreachable, which is why it is
    cheap insurance rather than a security control of its own.
    """
    index: dict[bytes, tuple] = {}
    for key in pool:
        digest = ring_key_hash(key, p)
        previous = index.get(digest)
        if previous is not None and previous != key:
            raise ChainError(
                "two distinct ring keys share one key hash, so a ring reference is ambiguous"
            )
        index[digest] = key
    return index


#: The deterministic decoys, generated once per process and shared by every chain.
#:
#: `Chain.__post_init__` used to sample 1,024 uniform keys per chain: measured at ~166 ms and
#: ~24 MB per chain, which a 50-node harness pays fifty times over for byte-identical key
#: material. The keys are immutable tuples, so sharing them is safe, and their key hashes are
#: the most expensive part of the pool index to recompute (`ring_key_hash` is ~61 us/key before
#: any cache), so the shared index is built once too.
#:
#: `(keys, by_hash, by_key, hash_function)`: `by_hash` is the digest -> key map and `by_key` the
#: key -> (first position, digest) map whose first 1,024 entries are exactly `keys`.
_DECOY_STATE: tuple | None = None


def deterministic_decoys() -> tuple[tuple[Poly, ...], ...]:
    """The 1,024 deterministic decoys every chain starts with, generated once."""
    return _decoy_state()[0]


def _decoy_state() -> tuple:
    global _DECOY_STATE
    if _DECOY_STATE is None:
        rng = random.Random(1024)
        keys = tuple(
            tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_rows))
            for _ in range(DECOYS)
        )
        by_hash: dict[bytes, tuple] = {}
        by_key: dict[tuple, tuple[int, bytes]] = {}
        hash_function = ring_key_hash
        for position, key in enumerate(keys):
            digest = hash_function(key)
            by_hash[digest] = key
            by_key[key] = (position, digest)
        _DECOY_STATE = (keys, by_hash, by_key, hash_function)
    return _DECOY_STATE


class KeyPool(list):
    """The ring pool: keys in insertion order, plus a key-hash index (PLAN S-3).

    The ring pool used to be a plain list, and every ring lookup rebuilt a digest map over the
    whole pool: `pool_key_index` costs ~61 us per key, so two passes over the 1,024 deterministic
    decoys cost ~123 ms per transaction before the chain has grown at all, and the cost grows
    linearly with the pool. The list stays the public interface -- positions are how the wallet
    and `ring_for` name members locally, and no consensus rule reads a position (PLAN S-4) -- but
    the key hashes are computed when a key enters the pool and kept in two dicts:

    * ``_by_hash``: ``ring_key_hash(key) -> key``. This is what a wire reference resolves against.
    * ``_by_key``: ``key -> (first position, digest)``. This is what membership, position lookup
      and the pool's own serialisation use, and it is why a duplicate position costs nothing: the
      second position of a key is not a second member of the set a ring must be drawn from.

    Resolution still reads the pool's **contents**, never its order (PLAN S-4). Two pools holding
    the same keys in different orders produce the same ``_by_hash`` mapping; the test for that is
    `tests/test_testnet_ring_key_references.py`, and `tests/test_s3_index.py` pins the index
    itself. A ring reference that resolves through the index therefore cannot become
    insertion-order-dependent: the index is keyed by a hash of the key.

    Consistency: the index is *derived*, never persisted. Any bulk mutation (slice assignment,
    sort, insert, ...) invalidates it and it is rebuilt lazily; appends maintain it in place. The
    one assumption worth naming: if `ring_key_hash` itself is replaced (a test forces a digest
    collision to prove resolution refuses an ambiguous reference), the cached digests belong to
    the old function, so the index is rebuilt with the new one before it is used -- otherwise the
    substitution would be silently invisible.
    """

    __slots__ = ("_by_hash", "_by_key", "_by_reference", "_ready", "_hash_function")

    def __init__(self, keys=(), *, digests=None):
        super().__init__()
        self._by_hash: dict[bytes, tuple] = {}
        self._by_key: dict[tuple, tuple[int, bytes]] = {}
        self._by_reference: dict[bytes, tuple] = {}
        self._ready = False
        self._hash_function = ring_key_hash
        if digests is not None:
            # Paired material must be readable twice; a one-shot iterator would silently produce
            # an empty index over a non-empty list.
            keys = tuple(keys)
        if isinstance(keys, KeyPool) and keys._ready:
            # Same keys in the same order: the index is a copy, not a re-derivation. This is the
            # clone path used by the 50-node harness.
            list.extend(self, keys)
            self._by_hash = dict(keys._by_hash)
            self._by_key = dict(keys._by_key)
            self._by_reference = dict(keys._by_reference)
            self._ready = True
            self._hash_function = keys._hash_function
            return
        list.extend(self, keys)
        if digests is not None:
            for position, (key, digest) in enumerate(zip(keys, digests)):
                self._record(key, digest, position)
            self._ready = True

    # -- construction helpers ------------------------------------------------
    @classmethod
    def from_index(cls, keys, by_hash: dict, by_key: dict, hash_function=None) -> "KeyPool":
        """A pool whose index is already known (the shared deterministic decoys)."""
        pool = cls()
        list.extend(pool, keys)
        pool._by_hash = dict(by_hash)
        pool._by_key = dict(by_key)
        pool._by_reference = {}
        pool._ready = True
        pool._hash_function = ring_key_hash if hash_function is None else hash_function
        for digest, key in pool._by_hash.items():
            pool._record_reference(digest, key)
        return pool

    def _record_reference(self, digest: bytes, key) -> None:
        """Add one (full digest, key) pair to the truncated-reference index, refusing ambiguity."""
        reference = digest[:RING_REFERENCE_BYTES]
        previous = self._by_reference.get(reference)
        if previous is not None and previous != key:
            raise ChainError(
                "two distinct ring keys share one key reference, so a ring reference is ambiguous"
            )
        self._by_reference[reference] = key

    def _record(self, key, digest: bytes, position: int) -> None:
        previous = self._by_hash.get(digest)
        if previous is not None and previous != key:
            raise ChainError(
                "two distinct ring keys share one key hash, so a ring reference is ambiguous"
            )
        self._by_hash[digest] = key
        self._record_reference(digest, key)
        # A duplicate position is not a second member of the set: keep the first position.
        self._by_key.setdefault(key, (position, digest))

    def _invalidate(self) -> None:
        self._by_hash = {}
        self._by_key = {}
        self._by_reference = {}
        self._ready = False

    def _ensure(self) -> None:
        """Build (or rebuild) the index if it is missing or was invalidated."""
        if self._ready and self._hash_function is ring_key_hash:
            return
        hash_function = ring_key_hash
        decoy_keys, _, decoy_by_key, decoy_function = _decoy_state()
        decoys = decoy_by_key if decoy_function is hash_function else None
        by_hash: dict[bytes, tuple] = {}
        by_key: dict[tuple, tuple[int, bytes]] = {}
        by_reference: dict[bytes, tuple] = {}
        for position, key in enumerate(self):
            if decoys is not None:
                known = decoys.get(key)
                digest = known[1] if known is not None else hash_function(key)
            else:
                digest = hash_function(key)
            previous = by_hash.get(digest)
            if previous is not None and previous != key:
                raise ChainError(
                    "two distinct ring keys share one key hash, so a ring reference is ambiguous"
                )
            by_hash[digest] = key
            reference = digest[:RING_REFERENCE_BYTES]
            previous = by_reference.get(reference)
            if previous is not None and previous != key:
                raise ChainError(
                    "two distinct ring keys share one key reference, so a ring reference is ambiguous"
                )
            by_reference[reference] = key
            by_key.setdefault(key, (position, digest))
        self._by_hash = by_hash
        self._by_key = by_key
        self._by_reference = by_reference
        self._ready = True
        self._hash_function = hash_function

    # -- the index -----------------------------------------------------------
    @property
    def by_hash(self) -> dict[bytes, tuple]:
        """The full 32-byte digest -> key map (identity and persistence)."""
        self._ensure()
        return self._by_hash

    @property
    def by_reference(self) -> dict[bytes, tuple]:
        """The truncated reference -> key map a v5 wire reference resolves against."""
        self._ensure()
        if len(self._by_reference) != len(self._by_hash):
            # A path that installed `_by_hash` without `_by_reference` (a hand-built pool from
            # `from_index` before this revision, a test double). Rebuild it rather than resolve
            # against a partial index.
            by_reference: dict[bytes, tuple] = {}
            for digest, key in self._by_hash.items():
                reference = digest[:RING_REFERENCE_BYTES]
                previous = by_reference.get(reference)
                if previous is not None and previous != key:
                    raise ChainError(
                        "two distinct ring keys share one key reference, so a ring reference is "
                        "ambiguous"
                    )
                by_reference[reference] = key
            self._by_reference = by_reference
        return self._by_reference

    def hash_of(self, key) -> bytes:
        """The pool's full key hash for one key it holds."""
        self._ensure()
        return self._by_key[key][1]

    def reference_of(self, key) -> bytes:
        """The pool's wire reference (truncated key hash) for one key it holds."""
        return self.hash_of(key)[:RING_REFERENCE_BYTES]

    def position_of(self, key) -> int:
        """The first position of one key the pool holds (local, never consensus)."""
        self._ensure()
        return self._by_key[key][0]

    def iter_positions(self):
        """``(key, first position)`` for every *distinct* key, in first-insertion order."""
        self._ensure()
        return ((key, value[0]) for key, value in self._by_key.items())

    def filtered(self, keep) -> "KeyPool":
        """A new pool with only the keys ``keep(key)`` accepts, preserving order and duplicates."""
        self._ensure()
        kept = KeyPool()
        kept._ready = True
        kept._hash_function = self._hash_function
        for key in self:
            if not keep(key):
                continue
            list.append(kept, key)
            known = self._by_key[key]
            kept._record(key, known[1], len(kept) - 1)
        return kept

    # -- list interface ------------------------------------------------------
    def __contains__(self, item):
        self._ensure()
        try:
            return item in self._by_key
        except TypeError:  # an unhashable object can still be list-equal to something
            return list.__contains__(self, item)

    def append(self, key, digest: bytes | None = None) -> None:
        position = len(self)
        list.append(self, key)
        if self._ready:
            if digest is None:
                digest = self._hash_function(key)
            self._record(key, digest, position)

    def extend(self, keys) -> None:
        for key in keys:
            self.append(key)

    def copy(self) -> "KeyPool":
        return KeyPool(self)

    def insert(self, index, key) -> None:
        list.insert(self, index, key)
        self._invalidate()

    def pop(self, index=-1):
        value = list.pop(self, index)
        self._invalidate()
        return value

    def remove(self, value) -> None:
        list.remove(self, value)
        self._invalidate()

    def clear(self) -> None:
        list.clear(self)
        self._invalidate()

    def sort(self, *args, **kwargs) -> None:
        list.sort(self, *args, **kwargs)
        self._invalidate()

    def reverse(self) -> None:
        list.reverse(self)
        self._invalidate()

    def __setitem__(self, index, value) -> None:
        list.__setitem__(self, index, value)
        self._invalidate()

    def __delitem__(self, index) -> None:
        list.__delitem__(self, index)
        self._invalidate()

    def __iadd__(self, other):
        self.extend(list(self) if other is self else other)
        return self

    def __imul__(self, count):
        list.__imul__(self, count)
        self._invalidate()
        return self


def tag_to_bytes(tag, p: SmileParameters = SMILE) -> bytes:
    """One wire tag (a tuple of polynomials) as the bytes the tag sets hold.

    The single encoder for tags: `payload_tags`, `_sync_pending_tags` and the double-spend sets all
    go through it, so a tag cannot be pending in one spelling and spent in another. A tag is
    public data -- it is carried in the transaction envelope -- so this is an encoding, not a
    secret-handling step.
    """
    return b"".join(ring.encode(tuple(poly), p) for poly in tag)


def payload_tags(payload: dict, p: SmileParameters = SMILE) -> tuple[bytes, ...]:
    """The double-spend tags one wire transaction carries, in input order.

    Envelope version 5 carries each tag as one canonical unpadded base64url blob of exactly the
    bytes the spent-tag set holds, so this is a decode rather than a re-encode. The polynomial
    form is still accepted because some callers hold a spend-shaped dict that never went through
    the wire (the wallet's replacement path and several unit tests); `spend_from_wire` itself
    accepts only the v5 form, so a peer cannot choose the spelling of a tag on the wire.

    Kept as a tuple, not a set, because a replacement must match the ORIGINAL transaction's tag
    list exactly -- including a duplicate tag if one ever appears -- and because the order is what
    pairs a tag with its input when a caller inspects a mismatch. `_sync_pending_tags` takes the
    union of these when it derives the pending set.
    """
    tags = []
    for tag in payload.get("tags", ()) or ():
        if isinstance(tag, str):
            tags.append(b64url_decode(tag, "a tag"))
        else:
            tags.append(tag_to_bytes(tag, p))
    return tuple(tags)


#: The protocol version a block declares. A node refuses a block whose version it does not know,
#: in EITHER direction: a newer block may carry rules this node would silently misapply, and an
#: older one may be missing a rule this node depends on. Refusing is the only safe response, because
#: a block that is misparsed is a consensus split.
#:
#: **2 (D13):** the difficulty rule now sanitises timestamps monotonically and clamps each solve
#: time to `SOLVE_CLAMP * TARGET_INTERVAL` before weighting (`Chain.next_target`). Version 1 block
#: hashes are not reproducible under version 2 for two independent reasons: the version field is
#: the first bytes of the header, so every block hash changes on every chain, and the measured
#: target differs on any chain whose difficulty window contained an out-of-order timestamp step or
#: a solve time longer than 12 minutes. There is no migration, and version 1 is refused **by name**
#: below rather than only by the numeric range, so an operator sees the reason and not just "older
#: than the minimum". See `docs/DECISIONS.md` D13 and `docs/CONSENSUS-SPEC.md` section 15.
PROTOCOL_VERSION = 3
MIN_PROTOCOL_VERSION = 3
#: Protocol versions this build refuses by name, with the reason. The numeric range check below
#: would already refuse version 1; naming it is the difference between "upgrade" and "the reason".
RETIRED_PROTOCOL_VERSIONS: dict[int, str] = {
    2: (
        "it predates P0-1b, the value-class filter: version 2 spends carry a value-bound proof over "
        "the retired linkable shift, whose soundness argument was refuted (docs/VALUE-BINDING-REVIEW.md). "
        "Version 3 proves the statement over [A; A'; 0] with one class component per ring member, which "
        "changes every spend proof's length from 22,528 to 23,296 bytes and therefore every transaction "
        "id and block hash. There is no migration: start a new chain with a fresh data directory."
    ),
    1: (
        "it predates the D13 difficulty fix: version 1 weights raw out-of-order timestamp "
        "differences, so legal forward-dated timestamps collapse the target to MAX_TARGET "
        f"(docs/LWMA-REVIEW.md D1). Version 2 sanitises timestamps monotonically and clamps each "
        f"solve time to {SOLVE_CLAMP} * {TARGET_INTERVAL} s before weighting. The version field is "
        "the first field of the block header, and the measured target also changes on any chain "
        "whose difficulty window held an out-of-order step or a solve over 12 minutes, so version "
        "1 block hashes are not reproducible under version 2. There is no migration: start a new "
        "chain with a fresh data directory."
    ),
}

#: Height-based activation. A feature listed here is inactive before its height and active from it.
#:
#: `stealth-output` is C-8's one-time-addressing hint: from the first block that can carry a
#: transaction, a note may carry a per-payment hint sealed to the recipient's view key. Genesis is
#: height 0 and carries no transactions, so the rule is live for every block that can use it while
#: the schedule stays data rather than a flag day. A note that carries a hint below the activation
#: height is refused by name (`_check_spend`), and a build that predates the rule computes a
#: different signed message and state root for such a block and refuses it -- there is no state in
#: which a node accepts a note whose hint it would ignore.
ACTIVATIONS: dict[str, int] = {"stealth-output": 1}
#: The name `ACTIVATIONS` uses for one-time addressing. Spelled once so a rename cannot drift.
STEALTH_OUTPUT_FEATURE = "stealth-output"


def is_active(feature: str, height: int) -> bool:
    """Whether `feature` is active at `height`. Unknown features are inactive, never active."""
    at = ACTIVATIONS.get(feature)
    return at is not None and height >= at


@dataclass(frozen=True)
class Block:
    height: int
    previous: bytes
    anchor: bytes
    transactions: tuple[dict, ...]
    nonce: int
    timestamp: int
    #: The difficulty this block was mined against, in the first 8 bytes of its hash.
    target: int = GENESIS_TARGET
    #: Encoded public key that receives the block reward, empty for genesis.
    coinbase: bytes = b""
    #: The ledger state after this block, as a Merkle root. Consensus: a mismatch rejects the block.
    state_root: bytes = b""
    #: The protocol version this block was produced under. A node refuses a version it does not
    #: know, in either direction; see PROTOCOL_VERSION.
    version: int = PROTOCOL_VERSION
    #: The transaction root this block's header committed to, present **only** on a pruned body
    #: record (PLAN S-5). A pruned node still has to reproduce the historical block hash, and the
    #: hash is taken over the header, which includes the transaction root -- so the root is kept
    #: when the transactions themselves are dropped. Empty on every block that carries its
    #: transactions, where the root is computed from them. This can never be set on a block that
    #: arrived from a peer: `from_wire` does not read it, and `Chain.append` refuses a block that
    #: carries it.
    pruned_transaction_root: bytes = b""

    @property
    def bodies_pruned(self) -> bool:
        """Whether this block is a header-only record whose transaction list was pruned."""
        return bool(self.pruned_transaction_root)

    def transaction_root(self) -> bytes:
        """A digest over every transaction this block carries.

        The header used to commit only to `len(transactions)`, which meant two blocks with
        completely different spends and the same count had the same hash. Proof of work then
        secured an ordering of block hashes rather than a ledger: a miner could publish a block,
        then publish a different one with the same hash and the same work, and every peer would
        accept it as the same block. Found by an independent review, 2026-11-10.

        Candidates reference every ring member by key hash, so a root commits to *which* notes
        were spent, not merely how many.

        On a pruned body record the transactions are gone and the root that was committed at the
        time is returned instead (PLAN S-5): the block hash must not change just because a node
        stopped storing the body, or every pruned node would disagree with every archival one
        about history.
        """
        if self.pruned_transaction_root:
            return self.pruned_transaction_root
        return merkle.root_of_payloads(
            [
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                for payload in self.transactions
            ]
        )

    def header(self) -> bytes:
        return b"".join(
            [
                self.version.to_bytes(2, "little"),
                self.height.to_bytes(8, "little"),
                self.previous,
                self.anchor,
                self.nonce.to_bytes(8, "little"),
                self.timestamp.to_bytes(8, "little"),
                self.target.to_bytes(8, "little"),
                self.coinbase,
                self.transaction_root(),
                self.state_root,
            ]
        )

    def block_hash(self) -> bytes:
        return _hash(self.header())

    def to_wire(self) -> dict:
        if self.pruned_transaction_root:
            # Fail closed rather than serve a block with an empty transaction list and a header
            # hash no peer would accept: a pruned node may not claim to have a body it does not
            # hold. Serving history from a pruned node needs the headers-first/checkpoint sync of
            # PLAN N-10; until then `getchain` refuses by name (PLAN S-5).
            raise ChainError(
                "this block's transaction body was pruned (PLAN S-5): this node can validate the "
                f"chain but cannot serve block {self.height}'s body, so it cannot answer a "
                "whole-chain request. Sync from an archival node, or use checkpoint sync (N-10)."
            )
        return {
            "version": self.version,
            "height": self.height,
            "previous": self.previous.hex(),
            "anchor": self.anchor.hex(),
            "transactions": list(self.transactions),
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "target": self.target,
            "coinbase": self.coinbase.hex(),
            "state_root": self.state_root.hex(),
        }

    @classmethod
    def from_wire(cls, payload: dict) -> "Block":
        try:
            return cls(
                # A missing version means the block came from a node that predates versioning.
                # Default to 0 so the version rule refuses it explicitly; defaulting to the current
                # version would silently accept a block whose rules this node cannot know.
                version=int(payload.get("version", 0)),
                height=int(payload["height"]),
                previous=bytes.fromhex(payload["previous"]),
                anchor=bytes.fromhex(payload["anchor"]),
                transactions=tuple(payload["transactions"]),
                nonce=int(payload["nonce"]),
                timestamp=int(payload["timestamp"]),
                target=int(payload.get("target", GENESIS_TARGET)),
                coinbase=bytes.fromhex(payload.get("coinbase", "")),
                state_root=bytes.fromhex(payload.get("state_root", "")),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ChainError(f"malformed block: {error}") from None

    def work(self) -> int:
        """Expected number of hashes this block is worth. Difficulty, in one number.

        Delegates to `block_work`, which is what fork choice actually sums. This method used to
        compute `ceil(2**64 / target)` -- a different scale entirely -- so an implementation that
        took difficulty from `Block.work()` and one that used `cumulative_work()` disagreed about
        which chain was heavier.
        """
        return block_work(self.target)

    def meets_power(self) -> bool:
        """The first 8 bytes of the hash must be below the target.

        Comparing a fixed prefix keeps the check exact and cheap; the whole 256-bit
        hash would only make low targets marginally more precise.
        """
        return int.from_bytes(self.block_hash()[:8], "big") < self.target


#: The supply cap, and it is a **consensus rule rather than a document**.
#:
#: The balance argument needs it. `Tr(w4*m_in) = Tr(w4*m_out) + fee` holds modulo `q`, so the
#: integer difference is a multiple of `q`; it is zero only if both totals stay below `q/2`.
#: With `q = 2^32`, that means the whole supply must be under 2^31 atoms.
#:
#: The minted schedule reaches 570,100,000 atoms (genesis mints nothing; the emission function's total
#: including height 0 is 570,102,000), which is 2^29.1 --
#: a factor of 7.5 below `q/2`, so the argument is comfortable rather than marginal. A documented
#: cap that the chain does not enforce is not a proof, which is why `check_supply` exists and is
#: called on every block.
#: Re-exported from `units`, which is the one place supply arithmetic lives. A second copy is
#: a second thing to forget to change.
SUPPLY_CAP_ATOMS = U.SUPPLY_CAP_ATOMS

def check_supply(minted_atoms: int) -> None:
    """Refuse a chain whose cumulative emission has passed the cap.

    This is the invariant the balance argument rests on. If it ever fails, the trace pairing
    stops being sound, so it raises rather than returning a verdict: a chain in this state
    should not keep running.
    """
    if minted_atoms < 0:
        raise ChainError("minted atoms must not be negative")
    if minted_atoms > SUPPLY_CAP_ATOMS:
        raise ChainError(
            f"supply cap exceeded: {minted_atoms} atoms minted against a cap of "
            f"{SUPPLY_CAP_ATOMS}; the trace-paired balance argument is only sound below it"
        )


#: The hash space a target is a fraction of, for turning a target into work.
WORK_UNIT = 1 << 256


def block_work(target: int) -> int:
    """A block's weight on a RELATIVE scale, `2**256 / target`. **Not a hash count.**

    Fork choice sums this, and ratios and ordering are exactly right because it is monotone in
    `1 / target`. But the value is not "expected hashes": `Block.meets_power` compares only the
    first **8 bytes** of the hash against the target, so the expected number of hashes for a
    block is `2**64 / target`, not `2**256 / target`. At the genesis target (2**50) this function
    returns 2**206 while the real figure is 2**14.

    The discrepancy is harmless for consensus and load-bearing for anything that reasons about
    MONEY OR ATTACK COST. Use `expected_hashes_per_block()` for those -- a security-budget model
    built on this number would be wrong by 2**192.

    A guard rather than an exception for a non-positive target: a block decoded from a peer
    with a zero target should be rejected by `append`'s validation, and this function should
    not be the thing that crashes a node before it gets there.
    """
    if target <= 0:
        return 0
    return WORK_UNIT // target


#: `Block.meets_power` compares this many bytes of the block hash against the target.
POW_COMPARE_BITS = 64


def expected_hashes_per_block(target: int) -> int:
    """Expected hashes a miner must try to find a block at `target` -- the real number.

    This is the quantity a security-budget or attack-cost calculation must use. It is
    `2**64 / target` because the proof-of-work check compares an 8-byte prefix, NOT the whole
    256-bit hash. `block_work` is a different (relative) scale; see its docstring.
    """
    if target <= 0:
        return 0
    return (1 << POW_COMPARE_BITS) // target


#: The height at which the tail stops, chosen so the cumulative emission lands exactly on
#: `SUPPLY_CAP_ATOMS` and never exceeds it.
#:
#: This is a correctness constraint, not a preference. The tail emits `TAIL_REWARD_ATOMS` per block
#: forever, so total supply would be unbounded -- and the supply cap is a *soundness* bound, because
#: the balance argument is a congruence modulo `q` that only yields integer balance below `q/2`.
#: A perpetual tail and a hard cap cannot both hold: with the original schedule the cap was reached
#: at height 1,000,104 (about 3.8 years at 120-second blocks) and `check_supply` would have *halted
#: the chain* there. Ending the tail at exactly the cap makes supply bounded, the cap exact, and the
#: chain immortal. After this height, block rewards are fees only.
TAIL_END_BLOCKS = 1_000_104


#: How deep a block must be buried before this node treats it as final.
#:
#: Weak subjectivity, not absolute finality: most-work fork choice has no finality of its own, so a
#: sufficiently long competing branch always wins. This is a *policy* -- a node refuses a chain that
#: disagrees with its own history below this depth, and the operator is expected to have obtained
#: its chain from somewhere trustworthy within the window. It is the weakest useful form of finality
#: and the plan asks for exactly that (L-7).
FINALITY_DEPTH = 100

#: Consensus limits. These are refusal thresholds, not tuning knobs: a block that breaks one is
#: invalid, and the error says which one. `MAX_PROOF_BYTES` is set above the measured proof sizes
#: (~22-32 KB tagged) with room for the largest shape the parameters can produce, so a valid proof
#: is never refused for being close to the line.
MAX_BLOCK_BYTES = 1_000_000
MAX_TRANSACTIONS = 256
MAX_PROOF_BYTES = 64 * 1024

#: The largest value any note may hold, or any input may declare, in atoms (PLAN P0-1b).
#:
#: ``q/2``, imported rather than restated so the chain and the proof cannot disagree. The value
#: binding decides "does this key hold a note worth V" by integer equality against the anchor
#: ledger, and the class component it writes into the statement is ``0`` or ``1``; the bound keeps
#: every legal value a plain integer that a canonical 8-byte frame can carry, and keeps it far
#: below any range where a modular coincidence could make two different declared values compare
#: equal. The emission cap (about 2^29.1) is two orders of magnitude below this bound, so no
#: honest note is anywhere near it.
MAX_ATOM = VB.MAX_ATOM


#: Cache for `max_inputs`, keyed by the shape the proof size depends on. The function is pure and
#: called once per transaction on the block path, where rebuilding a 22,528-byte dummy proof just
#: to divide a constant would be paid for no reason.
_MAX_INPUTS_CACHE: dict = {}


def max_inputs(parameters, params: SmileParameters = SMILE) -> int:
    """The most inputs one transaction may carry: the proof budget divided by one proof.

    A tagged spend is **one encoded proof per input** (``radix_testnet.tagged``), and
    ``check_limits`` refuses a transaction whose proof bytes exceed ``MAX_PROOF_BYTES``, so the
    number of inputs a transaction can carry is not a policy choice -- it is the budget divided
    by the encoded proof size. At this revision that is
    ``65536 // 23296 == 2`` proofs: two inputs fit (46,592 bytes), three do not (69,888).

    Derived from the encoder rather than restated (``spend.encoded_proof_bytes``), so changing
    the proof shape or the budget moves the limit with it. The bound is enforced in
    ``_check_spend`` as well as by the block-level proof-size limit: without it, ``submit``
    would admit a transaction into the mempool that this node could never mine into a block any
    peer accepts. It is also the bound the wallet's coin selection obeys, so a wallet never
    builds something unminable (PLAN W-1).
    """
    key = (
        parameters.depth,
        len(parameters.matrix),
        parameters.tag_rows,
        params.modulus,
        params.ring_degree,
        params.matrix_cols,
        params.matrix_rows,
        params.challenge_dim,
        params.masking_dim,
    )
    limit = _MAX_INPUTS_CACHE.get(key)
    if limit is None:
        per_input = encoded_proof_bytes(parameters, params)
        limit = max(1, MAX_PROOF_BYTES // per_input)
        _MAX_INPUTS_CACHE[key] = limit
    return limit



def transaction_proof_bytes(payload: dict) -> int:
    """The encoded proof bytes a transaction payload carries.

    Envelope version 5 carries each proof as canonical unpadded base64url, so a character costs
    three quarters of a byte: `len(text) * 3 // 4` is the decoded length for a canonical unpadded
    spelling (4 characters -> 3 bytes; the 2- and 3-character tails round down correctly). A
    non-canonical or malformed blob may understate here by at most one byte, which cannot let a
    transaction through the limit: `spend_from_wire` refuses it before any proof is verified, and
    `check_limits` is a bound, not a decoder.
    """
    total = 0
    for blob in payload.get("signatures", ()) or ():
        total += len(blob) * 3 // 4 if isinstance(blob, str) else len(blob)
    return total


def block_byte_size(block: "Block") -> int:
    """A block's serialised size, header included."""
    return len(block.header()) + sum(
        len(canonical_payload(payload)) for payload in block.transactions
    )


def check_version(block: "Block") -> None:
    """Refuse a block whose protocol version this node does not know.

    Both directions matter. A newer block may carry rules this node would silently misapply; an
    older one may predate a rule this node depends on. Either way the safe response is refusal: a
    block that is misparsed is a consensus split, and a split is worse than a stalled peer.

    A version this build has explicitly retired is refused **by name**, before the numeric range
    check, so the message carries the reason (D13) rather than only the two numbers. The numeric
    check still covers every other old version, including a block with no version field at all
    (`Block.from_wire` defaults it to 0).
    """
    if block.height == 0:
        # Genesis is the anchor everything else is compared against, so it is exempt: refusing it
        # would leave a node unable to start at all.
        return
    retired = RETIRED_PROTOCOL_VERSIONS.get(block.version)
    if retired is not None:
        raise ChainError(
            f"block declares protocol version {block.version}, which this build has retired: "
            f"{retired}"
        )
    if block.version > PROTOCOL_VERSION:
        raise ChainError(
            f"block declares protocol version {block.version}, newer than this node's "
            f"{PROTOCOL_VERSION}; upgrade to follow this chain"
        )
    if block.version < MIN_PROTOCOL_VERSION:
        raise ChainError(
            f"block declares protocol version {block.version}, older than the minimum this node "
            f"accepts ({MIN_PROTOCOL_VERSION})"
        )


def check_limits(block: "Block") -> None:
    """Refuse a block that exceeds a consensus limit, naming the limit that was broken.

    Checked before anything expensive: a hostile peer should not be able to make this node verify
    a proof inside a block it was always going to refuse.
    """
    if len(block.transactions) > MAX_TRANSACTIONS:
        raise ChainError(
            f"block carries {len(block.transactions)} transactions, over the limit of "
            f"{MAX_TRANSACTIONS}"
        )
    size = block_byte_size(block)
    if size > MAX_BLOCK_BYTES:
        raise ChainError(
            f"block is {size} bytes, over the limit of {MAX_BLOCK_BYTES}"
        )
    # Duplicate transaction ids: the same spend twice in one block is either a double spend
    # attempt or a malformed block, and either way it must not be applied twice.
    identifiers = [transaction_id(payload) for payload in block.transactions]
    if len(set(identifiers)) != len(identifiers):
        raise ChainError("block contains the same transaction twice")

    if block.height == 0 and block.coinbase:
        raise ChainError("the genesis block must not carry a coinbase recipient")
    if block.coinbase:
        # A coinbase is either empty or exactly one encoded key -- not a whole number of
        # polynomials, one key. A 512-byte (one-polynomial) coinbase is a multiple of 512, so the
        # old `% (ring_degree * 4)` test passed it and `_decode_key` refused it after `_apply` had
        # verified every transaction in the block: a cheap refusal made expensive (AUDIT-2 M-2).
        expected = SMILE.matrix_rows * SMILE.ring_degree * 4
        if len(block.coinbase) != expected:
            raise ChainError(
                f"the coinbase key must be empty or {expected} bytes (one encoded key), not "
                f"{len(block.coinbase)}"
            )

    for index, payload in enumerate(block.transactions):
        proof = transaction_proof_bytes(payload)
        if proof > MAX_PROOF_BYTES:
            raise ChainError(
                f"transaction {index} carries {proof} proof bytes, over the limit of "
                f"{MAX_PROOF_BYTES}"
            )


def emission(height: int) -> int:
    """The total reward for a block at `height`, in atoms.

    Linear decay from the initial reward to the tail over `DECAY_BLOCKS`, then the tail
    forever. Linear rather than a halving schedule because a halving cliff is a sudden
    change in the security budget and this chain is small enough that smoothness
    matters more than the Bitcoin resemblance.
    """
    if height < 0:
        raise ChainError("height must not be negative")
    if height >= TAIL_END_BLOCKS:
        return 0
    if height >= DECAY_BLOCKS:
        return TAIL_REWARD_ATOMS
    span = INITIAL_REWARD_ATOMS - TAIL_REWARD_ATOMS
    return INITIAL_REWARD_ATOMS - span * height // DECAY_BLOCKS


def fee_rate(fee: int, size: int) -> float:
    """Atoms per byte. The eviction order, and the only thing a miner should rank by."""
    return fee / max(1, size)


def admit(mempool: dict, identifier: bytes, payload: dict, fee: int, size: int,
          maximum: int = MEMPOOL_MAX) -> bytes | None:
    """Apply the mempool policy. Returns the evicted id, or None.

    Pure apart from the `mempool` it is given, so the policy can be tested without
    producing a proof -- which costs about a minute each and would make the rule
    untestable in practice.
    """
    if fee < MIN_FEE_ATOMS:
        raise ChainError(f"fee {fee} is below the minimum of {MIN_FEE_ATOMS} atom")
    if identifier in mempool:
        raise ChainError("this transaction is already in the mempool")
    if len(mempool) < maximum:
        mempool[identifier] = payload
        return None

    # Size the existing entries with the SAME measure the caller used for the incoming one
    # (`len(canonical_payload(payload))`). `len(str(payload))` was a different, Python-repr-
    # dependent number, so the comparison ranked a wire payload against a debug string. Found
    # by audit A3-LOW.
    cheapest = min(mempool, key=lambda key: fee_rate(int(mempool[key].get("fee", 0)),
                                                     len(canonical_payload(mempool[key]))))
    existing_rate = fee_rate(int(mempool[cheapest].get("fee", 0)),
                            len(canonical_payload(mempool[cheapest])))
    if fee_rate(fee, size) <= existing_rate:
        raise ChainError(
            f"mempool is full and this fee rate is not better than the cheapest "
            f"({fee_rate(fee, size):.6f} <= {existing_rate:.6f} atoms/byte)"
        )
    del mempool[cheapest]
    mempool[identifier] = payload
    return cheapest


#: Replacement (RBF) policy, and the honest statement of what it is for.
#:
#: **Inclusion in this chain is not decided by the fee.** `mine` takes every transaction in the
#: mempool and `pending_transactions` orders them by transaction id (L-2), so the next block this
#: node mines contains the transaction regardless of whether it pays the minimum fee or a hundred
#: times it. There is no auction: a bigger fee cannot push a transaction past another one, because
#: there is no queue to move in. The fee is a floor (`MIN_FEE_ATOMS`, so a free transaction is a
#: DoS with extra steps) and a mempool admission ratio only when the pool is full, where the worst
#: fee *rate* is evicted (`admit`).
#:
#: A replacement therefore **replaces the payload, it does not outbid anyone.** It exists so that a
#: pending spend can be corrected (a different recipient, a different change amount, a higher fee
#: reducing the change) or cancelled back to its owner while no block has consumed its tag. It
#: cannot make a stuck transaction confirm sooner -- only mining a block can do that -- and the
#: documentation says so rather than implying a fee market that does not exist
#: (docs/FEES-AND-REPLACEMENT.md).
#:
#: The tag is the double-spend key. A replacement must carry **exactly the same tags** as the
#: transaction it replaces: spending the same note again is the only thing that makes it a
#: replacement rather than a second, unrelated spend. Both payloads name the same tags, so at most
#: one of them can ever be applied to the ledger -- the replacement is not a second spend.


@dataclass(frozen=True)
class ReplacementTerms:
    """What it would take to replace one transaction, and whether that is still possible.

    `status` is `"pending"` (replaceable now), `"confirmed"` (mined; too late) or `"unknown"` (not
    in this node's mempool, so there is nothing to replace). `detail` is the sentence the node
    refuses with, phrased for the operator and naming what happened; `fee` is the pending
    transaction's fee, which a replacement must strictly exceed.
    """

    status: str
    #: The height that mined it, for `"confirmed"`.
    height: int | None
    #: The pending transaction's fee, for `"pending"`.
    fee: int | None
    #: The number of tags the pending transaction spends (one per input).
    tag_count: int
    detail: str

    @property
    def replaceable(self) -> bool:
        return self.status == "pending"


def block_reward(height: int, total_fees: int) -> tuple[int, int]:
    """`(miner_atoms, treasury_atoms)` including fees.

    The treasury takes its slice of the *emission* only. Fees go entirely to the miner:
    they are payment for including a transaction, and splitting them would make a miner
    indifferent between including one and leaving it.
    """
    miner_atoms, treasury_atoms = split_reward(height)
    return miner_atoms + max(0, int(total_fees)), treasury_atoms


def split_reward(height: int) -> tuple[int, int]:
    """`(miner_atoms, treasury_atoms)` for a block at `height`."""
    total = emission(height)
    treasury = total * TREASURY_BPS // 10000
    return total - treasury, treasury


def output_id(note: Output, p: SmileParameters = SMILE) -> bytes:
    return _hash(note.encode(p))


def coinbase_output_id(note: Output, height: int, p: SmileParameters = SMILE) -> bytes:
    """The identity of a block reward, scoped to its block.

    A reward note is `(key, amount)`, and two blocks paying the same key the same amount encode
    identically -- so the second reward OVERWROTE the first in `outputs` and the chain paid a miner
    once for two blocks. The conservation identity did not catch it because it counts value created
    (`created_atoms`) rather than dictionary entries, which is exactly the right way to keep the
    accounting honest and exactly why the collision survived.

    Scoping the id by height makes every reward distinct. It does not weaken note identity: the chain
    cannot tell which note a ring signature spent anyway, which is the whole point of the ring.
    """
    return _hash(note.encode(p) + b"coinbase" + height.to_bytes(8, "little"))


class LedgerJournal:
    """The ledger rows one in-memory transition added or removed, in order.

    **This is a storage accelerator, not consensus state.** A block apply adds a handful of
    outputs, tags, pool keys, immature rewards and treasury entries; a whole-file store has to
    rediscover them by serialising the entire ledger, which is the defect PLAN S-1 exists to
    remove. Recording the delta as it happens is what lets the database writer persist one block
    in one transaction whose size is O(block) instead of O(chain).

    The journal is *derived*: every entry corresponds to a mutation that already happened to
    `Chain.outputs`/`spent_tags`/`pool`/`immature`/`treasury`, and the store's writer checks the
    recorded deltas against the live counts before trusting them. When the two disagree (a caller
    replaced a mapping wholesale, a checkpoint restored a state-only ledger, a test forged the
    ledger) the writer does a full reconcile instead of writing a wrong delta. A journal that is
    wrong can therefore only make a save slower, never make the persisted ledger diverge.

    Rollback: `append` and `_with_prospective_state_root` snapshot the ledger before an `_apply`
    and restore it on failure. They take `mark()` first and call `rollback(mark)` with it, so a
    speculative or refused block leaves no entries behind. `save_chain` calls `clear()` **only
    after the database transaction commits**, so a failed write keeps the delta for the retry.

    Mempool changes are not journalled: it is bounded by `MEMPOOL_MAX` (64), so the store
    diffs it by transaction id on every save instead.
    """

    __slots__ = (
        "outputs",
        "tags",
        "pool_changes",
        "immature_changes",
        "treasury_added",
    )

    #: `pool_changes` entries are `(added, key)` in mutation order. Order is not cosmetic: a key
    #: can be removed from the pool when a reward to it is immature and re-admitted when that
    #: reward matures, and within one uncommitted save window both can happen. A writer that
    #: replayed all inserts before all deletes would leave the key present when the ledger says it
    #: is absent (or the reverse), so the journal records the sequence, not two sets.
    #: `immature_changes` is the same shape: `(added, (identifier, height) | identifier)`.

    def __init__(self) -> None:
        self.outputs: list[tuple[bytes, Output]] = []
        self.tags: list[bytes] = []
        self.pool_changes: list[tuple[bool, tuple]] = []
        self.immature_changes: list[tuple[bool, object]] = []
        self.treasury_added: list[tuple[int, int]] = []

    # -- recording ----------------------------------------------------------
    def add_output(self, identifier: bytes, note: Output) -> None:
        self.outputs.append((identifier, note))

    def add_tag(self, tag: bytes) -> None:
        self.tags.append(tag)

    def add_pool_key(self, key) -> None:
        self.pool_changes.append((True, key))

    def remove_pool_key(self, key) -> None:
        self.pool_changes.append((False, key))

    def add_immature(self, identifier: bytes, height: int) -> None:
        self.immature_changes.append((True, (identifier, height)))

    def remove_immature(self, identifier: bytes) -> None:
        self.immature_changes.append((False, identifier))

    def add_treasury(self, height: int, amount: int) -> None:
        self.treasury_added.append((height, amount))

    # -- lifecycle ----------------------------------------------------------
    def mark(self) -> tuple[int, int, int, int, int]:
        """Lengths of every list, for `rollback` after a speculative apply."""
        return (
            len(self.outputs),
            len(self.tags),
            len(self.pool_changes),
            len(self.immature_changes),
            len(self.treasury_added),
        )

    def rollback(self, mark) -> None:
        """Truncate back to `mark`, discarding everything a failed `_apply` recorded."""
        del self.outputs[mark[0] :]
        del self.tags[mark[1] :]
        del self.pool_changes[mark[2] :]
        del self.immature_changes[mark[3] :]
        del self.treasury_added[mark[4] :]

    def clear(self) -> None:
        """A committed save consumed the delta; forget it."""
        self.outputs.clear()
        self.tags.clear()
        self.pool_changes.clear()
        self.immature_changes.clear()
        self.treasury_added.clear()

    @property
    def pool_added(self) -> int:
        return sum(1 for added, _key in self.pool_changes if added)

    @property
    def pool_removed(self) -> int:
        return sum(1 for added, _key in self.pool_changes if not added)

    @property
    def immature_added(self) -> int:
        return sum(1 for added, _payload in self.immature_changes if added)

    @property
    def immature_removed(self) -> int:
        return sum(1 for added, _payload in self.immature_changes if not added)

    def __bool__(self) -> bool:
        return bool(
            self.outputs
            or self.tags
            or self.pool_changes
            or self.immature_changes
            or self.treasury_added
        )

    def summary(self) -> dict:
        """Counts only, for a log line or a test; never the key material."""
        return {
            "outputs": len(self.outputs),
            "tags": len(self.tags),
            "pool_added": self.pool_added,
            "pool_removed": self.pool_removed,
            "immature_added": self.immature_added,
            "immature_removed": self.immature_removed,
            "treasury_added": len(self.treasury_added),
        }


@dataclass
class Chain:
    parameters: RS.Parameters
    depth: int
    verify: object = None
    blocks: list[Block] = field(default_factory=list)
    #: Every output ever created. The chain cannot remove a spent one: a ring
    #: signature hides which output it spends, so pruning is impossible without
    #: revealing the link. Double spends are prevented by tags, not by removal.
    outputs: dict[bytes, Output] = field(default_factory=dict)
    spent_tags: set[bytes] = field(default_factory=set)
    pending_tags: set[bytes] = field(default_factory=set)
    mempool: dict[bytes, dict] = field(default_factory=dict)
    #: The ring pool: the keys a ring reference may name (PLAN S-3). A `KeyPool`, not a plain
    #: list, so resolution and membership are dict lookups instead of a digest pass over the
    #: whole pool per transaction. Positions in it are local and never consensus (PLAN S-4).
    pool: list[tuple[Poly, ...]] = field(default_factory=KeyPool)
    allocations: dict[bytes, int] = field(default_factory=dict)
    #: The genesis allocation, kept so a replica can be rebuilt from it.
    genesis_allocations: list = field(default_factory=list)
    #: Treasury atoms by the height that credited them. Auditable, unspendable.
    treasury: dict = field(default_factory=dict)
    #: Coinbase outputs that exist but cannot be spent yet: id -> creating height.
    immature: dict = field(default_factory=dict)
    #: The key this node mines to. A foreign block names its own recipient.
    miner_key: tuple | None = None
    #: PLAN S-5 storage mode: ``ARCHIVAL`` or ``PRUNED``. **Not consensus** -- both modes run the
    #: same validation. It says how much historical block-body data this node keeps; nothing else.
    storage_mode: str = ARCHIVAL
    #: In pruned mode, how many of the tip's block bodies are retained. 0 in archival mode.
    prune_depth: int = 0
    #: The highest height whose transaction body this chain does not hold, or -1 if it holds every
    #: body. Blocks below it are header-only records (`Block.bodies_pruned`); blocks without
    #: transactions have no body to drop and are kept as ordinary records.
    pruned_through: int = -1
    #: How many block bodies were dropped. Cached so `storage_profile()` is O(1) and so a load can
    #: check the persisted count against the records it actually contains.
    pruned_bodies: int = 0
    #: Cached `note_values()` index (PLAN S-3), with the outputs-dict fingerprint it was derived
    #: from. Derived state: invalidated whenever `outputs` is mutated and rebuilt on demand.
    _value_classes: dict | None = field(default=None, repr=False, compare=False, init=False)
    _value_classes_key: tuple | None = field(
        default=None, repr=False, compare=False, init=False
    )
    #: The delta a database-backed store persists per save (PLAN S-1). Derived state: the store
    #: verifies it against the live counts and falls back to a full reconcile when they disagree.
    _ledger_journal: LedgerJournal = field(
        default_factory=LedgerJournal, repr=False, compare=False, init=False
    )

    # Every write of `pool` goes through the attribute setter, so a caller that replaces the
    # pool wholesale (`chain.pool = [...]`, which the checkpoint, the tests and older code do)
    # gets a pool whose index is derived from what it assigned -- never a stale one.
    #
    # A wholesale `blocks` replacement (the checkpoint's state-only restore, a test forging a
    # history) re-derives the pruning counters from the blocks actually present. Without that, a
    # chain whose blocks were replaced with pruned records would serialise contradictory metadata
    # ("archival" with pruned records) and refuse to load on the next restart.
    def __setattr__(self, name, value) -> None:
        if name == "pool" and not isinstance(value, KeyPool):
            value = KeyPool(value)
        object.__setattr__(self, name, value)
        if name == "blocks" and "pruned_bodies" in self.__dict__:
            self._recompute_pruning()

    def _recompute_pruning(self) -> None:
        """Re-derive the pruning counters from `blocks`. Local/cached, never consensus."""
        pruned = [
            block.height
            for block in self.blocks
            if block is not None and block.bodies_pruned
        ]
        # Assign with `object.__setattr__` so this cannot recurse through the hook above.
        object.__setattr__(self, "pruned_bodies", len(pruned))
        object.__setattr__(self, "pruned_through", max(pruned) if pruned else -1)
        if pruned:
            object.__setattr__(self, "storage_mode", PRUNED)

    # ---------------------------------------------------------------- genesis
    def __post_init__(self) -> None:
        if self.verify is None:
            from . import prover

            self.verify = prover.verify_tagged
        if not self.pool:
            keys, by_hash, by_key, hash_function = _decoy_state()
            self.pool = KeyPool.from_index(keys, by_hash, by_key, hash_function)
        self._recompute_pruning()

    @property
    def decoy_count(self) -> int:
        """The deterministic decoys, which the store does not need to write out."""
        return DECOYS

    minted: int = 0
    #: Sum of `input_values` over every accepted spend. The chain cannot tell WHICH note was
    #: spent -- that is what the ring hides -- so spent notes are never removed from `outputs`
    #: and conservation has to be stated over notes ever created minus the declared inputs.
    spent_atoms: int = 0
    #: Value placed into outputs, ever. A COUNTER, not a sum over `outputs`, because two outputs
    #: with the same key and value share an `output_id` and the later one overwrites the earlier.
    #: That collision is a real defect in note identity (recorded in PLAN.md under W-2), but it
    #: must not make the conservation accounting lie, so the accounting counts what was created
    #: rather than what survived in a dictionary.
    created_atoms: int = 0
    #: Fees that were destroyed rather than paid. A block with transactions but no coinbase
    #: recipient -- which `mine` produces when no miner key is set -- collects fees and has
    #: nowhere to put them, so they are burned. Recorded rather than ignored: without it the
    #: conservation identity is off by exactly the fees of every such block.
    burned_atoms: int = 0

    def genesis(self, allocations: list[tuple[tuple[Poly, ...], int]]) -> None:
        """The first block: no transactions, one block hash to anchor against.

        The block's `anchor` field commits to the allocation. Without that, the genesis
        hash depends only on the height, the fixed timestamp and the link value -- so
        two chains whose initial ownership differs completely would share a genesis
        hash, and the network identifier would not determine who owns what at height 0.
        """
        if self.blocks:
            raise ChainError("the chain already has a genesis block")
        for key, value in allocations:
            # PLAN P0-1: genesis notes are bound by the same value rule as mined ones, so an
            # allocation that could not be spent (or could be confused with V + q) is refused
            # at the anchor rather than at the first spend.
            if type(value) is not int or not 0 <= value < MAX_ATOM:
                raise ChainError(
                    f"a genesis allocation of {value!r} atoms is outside [0, MAX_ATOM): the "
                    "value binding is only sound below q/2 (PLAN P0-1)"
                )
            note = Output(key=key, value=value)
            # Identical outputs hash identically, so only the first survives. The
            # pool must likewise not admit the same key twice: a ring of 1024
            # *distinct* members is a soundness condition, not a preference.
            identifier = output_id(note)
            self.outputs[identifier] = note
            self._ledger_journal.add_output(identifier, note)
            if key not in self.pool:
                self.pool.append(key)
                self._ledger_journal.add_pool_key(key)
        self._invalidate_value_classes()
        # Canonical order, so the digest does not depend on how the caller listed them.
        canonical = sorted(
            (
                b"".join(ring.encode(poly, SMILE) for poly in key),
                int(value),
            )
            for key, value in allocations
        )
        digest = _hash(
            b"radix/genesis/v1"
            + b"".join(
                key_bytes + int(value).to_bytes(8, "little") for key_bytes, value in canonical
            )
        )
        block = Block(
            height=0,
            previous=GENESIS_PREVIOUS,
            anchor=digest,
            transactions=(),
            nonce=0,
            timestamp=GENESIS_TIME,
            target=GENESIS_TARGET,
        )
        self.blocks.append(block)
        self.allocations[block.block_hash()] = sum(value for _key, value in allocations)
        self.created_atoms += sum(value for _key, value in allocations)
        self.genesis_allocations = list(allocations)

    # ---------------------------------------------------------------- queries
    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    @property
    def rows(self) -> int:
        """The height of the proved matrix: k, plus k' tag rows and the zero class rows."""
        return (
            len(self.parameters.matrix)
            + self.parameters.tag_rows
            + self.parameters.class_rows
        )

    @property
    def anchor(self) -> bytes:
        return self.tip.block_hash()

    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    def note_values(self) -> dict:
        """The value classes the value binding needs: ``key -> {values of notes paid to it}``.

        Derived state, never persisted: it is a projection of `outputs`, which *is* the ledger.
        A key can be spent at most once (the anti-double-spend tag is per key), so if a key has
        a note of a value then that note is unspent at any state where the key is still
        spendable -- a key whose tag is already recorded is refused before the proof is even
        consulted. That is what lets "this key holds a note worth V" be read from the set of
        notes ever paid to the key without tracking spends per note (which the ring cannot do).

        **Indexed (PLAN S-3).** This used to be one pass over the whole output map per block
        *and per mempool admission*, so the cost of admitting a transaction grew with the ledger.
        It is now derived once per output-set change and reused: the returned dict is the cached
        index and callers MUST treat it as read-only (the verifier only looks values up). The
        cache is invalidated by every path in this file that adds to `outputs`; it is also
        guarded by an outputs-dict fingerprint, so a caller that replaces the whole `outputs`
        mapping (the store, the checkpoint path, a test forging a ledger) gets a rebuild rather
        than a stale statement. A stale statement would be a consensus bug -- the verifier would
        derive a different value-adjusted ring from the prover's and reject a valid spend. The
        fingerprint is `(id(outputs), len(outputs))`, which covers every supported mutation: the
        chain only ever *adds* notes, and a caller replaces the mapping rather than editing it in
        place. (Overwriting an existing entry at the same length is not a supported path and would
        not be observed.)
        """
        fingerprint = (id(self.outputs), len(self.outputs))
        cached = self._value_classes
        if cached is not None and self._value_classes_key == fingerprint:
            return cached
        classes = VB.value_classes((note.key, note.value) for note in self.outputs.values())
        self._value_classes = classes
        self._value_classes_key = fingerprint
        return classes

    def _invalidate_value_classes(self) -> None:
        """Drop the `note_values()` index because `outputs` changed."""
        self._value_classes = None
        self._value_classes_key = None

    def pool_key_hash(self, key) -> bytes:
        """The ring reference for one pool key, from the pool's index (PLAN S-3)."""
        if isinstance(self.pool, KeyPool):
            return self.pool.hash_of(key)
        return ring_key_hash(key)

    def _first_pool_positions(self) -> dict:
        """The first pool position of every distinct key, keyed by the key.

        A *local* convenience only. Positions are how this node indexes its own list while it
        builds a ring; they are never transmitted, and no rule in this file validates them
        (PLAN S-4). Before S-4 a spend carried them and a validator had to require that each be
        the first position of its key, because the proof binds the resolved *keys*: two position
        tuples resolving to one key sequence let a relay change the transaction id without
        invalidating the proof. The wire now carries a key hash per member, so there is nothing to
        canonicalise and nothing that pool order can change.

        The `KeyPool` keeps this map directly (PLAN S-3), so this is no longer a pass over the
        pool.
        """
        if isinstance(self.pool, KeyPool):
            return dict(self.pool.iter_positions())
        first: dict = {}
        for position, key in enumerate(self.pool):
            first.setdefault(key, position)
        return first

    def _immature_keys(self) -> set:
        """The keys of block rewards that cannot be spent yet.

        Maturity is a property of the KEY, not merely of the reward note's identity. A ring hides
        which member is real, so a key that has any immature reward must not be in the ring pool at
        all; keying maturity on the reward note let an ordinary output paying that key put it in
        the pool immediately and bypass the 100-block rule (AUDIT-2 M-3).
        """
        return {
            note.key
            for identifier in self.immature
            if (note := self.outputs.get(identifier)) is not None
        }

    def _freeze_immature_keys(self) -> None:
        """Remove every key with an immature reward from the ring pool.

        The deterministic decoys are never removed: no key material for them is known to an
        attacker, and dropping one could take the pool below `DECOYS`.

        This used to rebuild the pool on every block in which *any* reward was immature -- which
        is most blocks -- at a cost linear in the pool. The index (PLAN S-3) makes the common
        case a membership test over the immature keys only: a blocked key that is not in the pool
        cannot be removed from it.
        """
        blocked = self._immature_keys()
        if not blocked:
            return
        if isinstance(self.pool, KeyPool):
            removed = [key for key in blocked if key in self.pool]
            if not removed:
                return
            self.pool = self.pool.filtered(lambda candidate: candidate not in blocked)
            # The store needs to know which pool rows to delete; a key leaves the pool when a
            # reward to it is immature (AUDIT-2 M-3) and comes back when `_mature_coinbase`
            # re-admits it (PLAN S-1's incremental write).
            for key in removed:
                self._ledger_journal.remove_pool_key(key)
            return
        removed = [key for key in self.pool if key in blocked]
        self.pool = [
            *self.pool[: self.decoy_count],
            *(key for key in self.pool[self.decoy_count:] if key not in blocked),
        ]
        for key in removed:
            self._ledger_journal.remove_pool_key(key)

    def ring_for(self, key: tuple[Poly, ...], rng: random.Random) -> tuple[int, ...]:
        """1024 distinct *pool positions* whose keys form a ring including `key`.

        Positions are local to this node and never leave it (PLAN S-4): the returned tuple is how
        the caller resolves the keys to sign over, and the transaction that results references
        them by key hash. It is not consensus data and a validator does not see it. Ties are
        broken by taking the first position of a key so a duplicate pool entry cannot make this
        node sample the same key twice.

        A key with an immature reward is not eligible at all (AUDIT-2 M-3), so asking for it here
        is an error rather than a ring a validator would refuse.
        """
        if isinstance(self.pool, KeyPool):
            try:
                mine = self.pool.position_of(key)
            except KeyError:
                raise ChainError("the key is not in the ring pool") from None
        else:
            try:
                mine = self._first_pool_positions()[key]
            except KeyError:
                raise ChainError("the key is not in the ring pool") from None
        blocked = self._immature_keys()
        if key in blocked:
            raise ChainError(
                "the key's block reward is still immature, so it is not in the ring pool"
            )
        if isinstance(self.pool, KeyPool):
            candidates = [
                position
                for candidate, position in self.pool.iter_positions()
                if position != mine and candidate not in blocked
            ]
        else:
            candidates = [
                position
                for candidate, position in self._first_pool_positions().items()
                if position != mine and candidate not in blocked
            ]
        if len(candidates) < DECOYS - 1:
            raise ChainError("the ring pool does not contain enough eligible decoys")
        rng.shuffle(candidates)
        # Shuffle the SPENDER in too. The first version returned `[mine, *decoys]`, so the real key
        # sat at position 0 of every ring ever built -- which defeats the point of having decoys,
        # whatever the proof itself hides. Found by asserting the property rather than assuming it.
        ring = [mine, *candidates[: DECOYS - 1]]
        rng.shuffle(ring)
        return tuple(ring)

    # ---------------------------------------------------------------- mempool
    def submit(self, spend: T.TaggedSpend, indices=None) -> bytes:
        """Validate and admit a transaction. Returns its id.

        This is the only place where this node's own queue is consensus-relevant: holding a
        pending tag means a second spend of the same note is refused *here*. A block is a
        different question, and `_check_spend` answers it against the ledger alone -- conflating
        the two made a node refuse the peer block that confirmed its own relayed transaction
        (AUDIT-2 C-1).

        `indices` is the caller's local pool-position tuple and is non-consensus: `spend_to_wire`
        ignores it and derives the wire references from the ring the proof actually binds, so a
        transaction's payload cannot disagree with its proof (PLAN S-4).
        """
        self._check_admission(spend, indices)
        payload = spend_to_wire(spend, indices, pool=self.pool)
        identifier = transaction_id(payload)
        payload = dict(payload, fee=int(getattr(spend, "fee", 0)))
        admit(self.mempool, identifier, payload, int(getattr(spend, "fee", 0)),
              len(canonical_payload(payload)))
        # `pending_tags` is derived from the mempool, never appended to as a second bookkeeping
        # structure: an evicted transaction used to leave its tag behind, and that single leaked
        # tag refused every later block carrying the transaction and blocked re-admission for the
        # life of the process (AUDIT-2 C-1).
        self._sync_pending_tags()
        return identifier

    # ------------------------------------------------------ replacement (W-8)
    def transaction_status(self, identifier: bytes) -> tuple[str, int | None]:
        """Where one transaction is: `("pending", None)`, `("confirmed", height)`, `("unknown", None)`.

        "Unknown" is not proof that a transaction never existed: the mempool is not a journal, so a
        transaction evicted from a full pool, or dropped when the tip moved and its signed anchor
        went stale, leaves no record here. `replacement_terms` turns that into a refusal that names
        the possibilities instead of pretending to know which one happened.
        """
        if identifier in self.mempool:
            return ("pending", None)
        for block in reversed(self.blocks):
            for payload in block.transactions:
                if transaction_id(payload) == identifier:
                    return ("confirmed", block.height)
        return ("unknown", None)

    def replacement_terms(self, identifier: bytes) -> ReplacementTerms:
        """What a replacement for this transaction must satisfy, or why it is too late.

        This is the one place the three outcomes are worded, so the chain's refusal, the node's
        refusal and the tests cannot disagree about what "too late" means.
        """
        status, height = self.transaction_status(identifier)
        if status == "pending":
            payload = self.mempool[identifier]
            return ReplacementTerms(
                status="pending",
                height=None,
                fee=int(payload.get("fee", 0)),
                tag_count=len(payload_tags(payload)),
                detail=(
                    "this transaction is pending; a replacement must pay a strictly higher fee "
                    "and spend exactly the same tags and declared input values"
                ),
            )
        if status == "confirmed":
            return ReplacementTerms(
                status="confirmed",
                height=height,
                fee=None,
                tag_count=0,
                detail=(
                    f"too late to replace this transaction: it was already mined in block {height}. "
                    "It is part of the chain now; spending its tag again would be a double spend "
                    "against the block that confirmed it, and nothing here can un-mine a block."
                ),
            )
        return ReplacementTerms(
            status="unknown",
            height=None,
            fee=None,
            tag_count=0,
            detail=(
                "there is no pending transaction with that id, so there is nothing to replace: it "
                "was never accepted by this node, it was evicted when the mempool was full, or it "
                "was dropped when the chain tip moved and its signed anchor went stale (AUDIT-2 "
                "C-2). A dropped transaction's tag is free again, so submitting a newly built "
                "spend is accepted -- no replacement is needed for that case."
            ),
        )

    def payload_replaceable(self, payload: dict) -> bool:
        """Whether a queued payload can still be mined -- and therefore still replaced.

        A replacement carries the same signed anchor as the transaction it replaces, so a payload
        anchored to an older tip can be neither mined nor replaced: the wallet has to re-create it.
        Read defensively because this is also used on listings built from state this node did not
        produce (a hand-edited file, a test double).
        """
        tip = self.blocks[-1] if self.blocks else None
        block_hash = getattr(tip, "block_hash", None)
        if block_hash is None:
            return False
        try:
            anchor = hex_decode(payload.get("anchor"), "the anchor", length=HASH_BYTES)
        except (TypeError, ValueError):
            return False
        return anchor == block_hash()

    def replace(self, identifier: bytes, spend: T.TaggedSpend, indices=None) -> bytes:
        """Replace one pending transaction with a new one that spends the same tags at a higher fee.

        This chain has no fee market, so a replacement does not outbid anything and cannot make
        inclusion happen sooner -- the next block this node mines contains every pending
        transaction anyway (`pending_transactions`, L-2). What a replacement changes is the
        PAYLOAD: the fee and the outputs (and therefore the change), the recipient, or a
        cancellation back to the sender. The old payload is evicted and only the new one can be
        mined; both carry the same tags, so at most one of them can ever reach the ledger.

        Rules, all enforced here rather than by convention:

        * the id must be pending in **this** node's mempool -- one already mined is refused as too
          late, by name, because a replacement for it would be a double spend;
        * the replacement pays a strictly higher fee;
        * it spends exactly the same tags as the original (same inputs; a different tag set is a
          different spend, and while the original is pending one of its tags spent elsewhere is a
          double spend);
        * its declared `input_values` are unchanged (so the extra fee comes out of the outputs, not
          out of what is claimed to be spent);
        * every ordinary admission rule still applies (balance, anchor, ring membership, proof).

        Returns the replacement's transaction id. Raises `ChainError`, leaving the mempool
        byte-identical, when any rule fails.
        """
        old = self.mempool.get(identifier)
        if old is None:
            raise ChainError(self.replacement_terms(identifier).detail)
        old_fee = int(old.get("fee", 0))
        new_fee = int(getattr(spend, "fee", 0))
        if new_fee <= old_fee:
            raise ChainError(
                "a replacement must pay a strictly higher fee than the transaction it replaces; "
                f"that one pays {old_fee} atom(s) and this one pays {new_fee}"
            )
        old_tags = payload_tags(old)
        new_tags = spend.tag_bytes()
        # Compare the tag LISTS, not sets: a shorter spend that happens to share the one tag of a
        # longer one is not the same spend, and would otherwise slip through this rule.
        if sorted(old_tags) != sorted(new_tags):
            raise ChainError(
                "a replacement must spend exactly the same tags as the transaction it replaces; "
                f"that one spends {len(old_tags)} and this one spends {len(new_tags)}. A "
                "different tag set is a different spend: while the original is pending, another "
                "transaction spending one of its tags is a double spend, and a transaction "
                "spending none of them is simply a new transaction, not a replacement"
            )
        old_inputs = tuple(int(value) for value in old.get("input_values", ()) or ())
        new_inputs = tuple(int(value) for value in spend.input_values)
        if old_inputs != new_inputs:
            raise ChainError(
                "a replacement must spend the same inputs: the declared input values differ "
                f"({old_inputs} vs {new_inputs}). A replacement pays a higher fee out of the "
                "same inputs, so its outputs are smaller; it does not change what is spent"
            )
        self._check_admission(spend, indices, replacing=identifier)
        payload = dict(spend_to_wire(spend, indices, pool=self.pool), fee=new_fee)
        new_identifier = transaction_id(payload)
        if new_identifier == identifier:
            raise ChainError(
                "the replacement serialises to the same transaction as the one it replaces"
            )
        if new_identifier in self.mempool:
            raise ChainError("the replacement is already in the mempool")
        # Evict and admit in one checked step. Removing the predecessor first means the pool is
        # one below its cap, so `admit` cannot evict some third transaction to make room for the
        # replacement; if it ever raises anyway, the old payload is put back.
        del self.mempool[identifier]
        try:
            admit(self.mempool, new_identifier, payload, new_fee,
                  len(canonical_payload(payload)))
        except ChainError:
            self.mempool[identifier] = old
            self._sync_pending_tags()
            raise
        self._sync_pending_tags()
        return new_identifier

    def _check_admission(self, spend: T.TaggedSpend, indices=None, *,
                         replacing: bytes | None = None) -> None:
        """Mempool admission: the ledger rules, plus no conflict with what is already pending.

        `replacing` names the pending transaction this spend would replace (W-8). That
        transaction's tags are pending *because of it*, so they are the only pending tags the
        replacement may reuse; every other pending tag is still a double spend. Keeping this
        exception narrow is the point: a replacement consumes its predecessor's claim, it does not
        inherit permission to spend somebody else's note.
        """
        superseded: frozenset[bytes] = frozenset()
        if replacing is not None:
            predecessor = self.mempool.get(replacing)
            if predecessor is None:
                raise ChainError("there is no pending transaction with that id to replace")
            superseded = frozenset(payload_tags(predecessor))
        for tag in spend.tag_bytes():
            if tag in self.pending_tags and tag not in superseded:
                raise ChainError("double spend: this tag is already pending in the mempool")
        # The block this transaction would be mined into is the next height, so that is the
        # height the activation rule is asked about. The value classes are this tip's: the
        # transaction is anchored to it, so they cannot move before the block it can enter.
        self._check_spend(
            spend, indices, height=self.height + 1, note_values=self.note_values()
        )

    def _check_spend(self, spend: T.TaggedSpend, indices=None,
                     *, height: int | None = None, note_values=None) -> None:
        """The ledger's rules for one spend, independent of this node's mempool.

        Used by admission (through `_check_admission`) and by block validation (`_apply`). Block
        validation must not consult `pending_tags`: a block from a peer is judged against
        `spent_tags` and its parent, never against our local queue (AUDIT-2 C-1).

        `height` is the height the spend would be applied at, when the caller knows it. It is what
        the one-time-addressing activation rule needs: before the scheduled height a note carrying
        a hint is refused by name rather than by a confusing state-root mismatch.

        `note_values` is the anchor-state value classes (``key -> {note values}``, from
        ``note_values()``). It is required: it is what turns the declared input values into the
        value-adjusted ring statement the proof must satisfy (PLAN P0-1). Callers pass the value
        classes of the state the spend is anchored to -- for block validation that is the state
        *before* the block, snapshotted in `_apply`, so every transaction in one block is judged
        against the same anchor rather than against its predecessors' outputs.

        `indices` is the caller's local pool-position tuple. It is accepted for call compatibility
        and **deliberately ignored**: positions are not consensus data any more (PLAN S-4). The
        rules that used to be stated over positions -- bounds, canonicalisation, "resolved equals
        the declared ring" -- have no meaning once a spend references its ring members by key hash,
        and validating them would reintroduce exactly the pool-order dependence S-4 removes.

        What replaces them is membership: every key a ring names MUST be in this node's ring pool,
        because that is the set a peer resolves references against. That is a property of the pool's
        *contents*, so two nodes with the same keys in different orders agree on it.
        """
        if height is not None:
            self._check_output_activation(spend, height)
        # Tags first: a double spend is the more specific complaint, and a stale
        # anchor would otherwise mask it on a spend that was already mined.
        tags = spend.tag_bytes()
        for tag in tags:
            if tag in self.spent_tags:
                raise ChainError("double spend: this tag has already been used")
        # The same note cannot be claimed twice inside one spend. Two inputs with one key
        # publish one tag; applying both would spend the key's value twice while the
        # double-spend set (a set) recorded it once. The accounting identity would still
        # balance, because the same lie moves both of its sides -- so this is checked,
        # not assumed.
        if len(set(tags)) != len(tags):
            raise ChainError("the spend uses the same tag twice, spending one key twice")
        # Bound the input count by the per-transaction proof budget (PLAN W-1). Each input
        # carries one encoded tagged proof, and `check_limits` refuses a transaction whose
        # proof bytes exceed MAX_PROOF_BYTES, so a spend over this limit could never be mined.
        # Refusing it here too means `submit`/`replace` cannot admit a transaction this node
        # would then be unable to put in a valid block; the two checks derive from the same
        # constants (`max_inputs`), so they cannot disagree.
        input_limit = max_inputs(self.parameters)
        if len(spend.input_values) > input_limit:
            raise ChainError(
                f"the spend has {len(spend.input_values)} inputs, over the limit of "
                f"{input_limit}: each input carries a "
                f"{encoded_proof_bytes(self.parameters)}-byte proof and MAX_PROOF_BYTES is "
                f"{MAX_PROOF_BYTES}"
            )
        if spend.anchor != self.anchor:
            raise ChainError("the spend is anchored to a different block")
        if not spend.balanced:
            raise ChainError("the spend does not balance")
        if note_values is None:
            # Direct callers (tests, tooling) get the current state. `_apply` never relies on
            # this default: it passes the anchor snapshot explicitly so one block's earlier
            # transactions cannot change the statement a later one is checked against.
            note_values = self.note_values()
        if not 0 <= spend.fee < MAX_ATOM:
            raise ChainError(
                f"a fee of {spend.fee} atoms is outside [0, MAX_ATOM); a fee that large is "
                "either a typo or an attempt to move value out of the range the value "
                "binding is sound in (PLAN P0-1)"
            )
        # Value bounds (PLAN P0-1). An input value must be positive: at `V = 0` the value
        # shift is the identity, so every key -- not only one holding a zero-atom note --
        # would open. Above MAX_ATOM the integer value class test and the field arithmetic
        # can be made to disagree. Output values are bounded so that a later spend cannot
        # claim a value that could never be a note under this rule.
        for value in spend.input_values:
            if type(value) is not int or not 0 < value < MAX_ATOM:
                raise ChainError(
                    f"an input value of {value!r} atoms is outside (0, MAX_ATOM); value "
                    "binding is only sound below q/2 and needs a positive claim (PLAN P0-1)"
                )
        for note in spend.outputs:
            if type(note.value) is not int or not 0 <= note.value < MAX_ATOM:
                raise ChainError(
                    f"an output value of {note.value!r} atoms is outside [0, MAX_ATOM); "
                    "value binding is only sound below q/2 (PLAN P0-1)"
                )
        # Membership is a dict lookup on the pool's own key-hash index (PLAN S-3): the pool
        # already holds every key's reference, so this neither re-derives 1,024 digests per ring
        # nor builds a map over the pool. A reference that resolves must be in the pool, and an
        # unhashable or unknown object is simply not (the index is keyed by keys it holds).
        blocked = self._immature_keys()
        for ring_keys in spend.rings:
            if len(ring_keys) != DECOYS:
                raise ChainError(f"a ring must have exactly {DECOYS} keys")
            # Distinctness is a property of the KEYS, and both the soundness and the anonymity
            # arguments assume a set. Duplicate REFERENCES are also caught here: if two names
            # resolved to one key the ring would be short a member (AUDIT-2 M-4's rule, restated
            # on keys now that positions are gone).
            if len(set(ring_keys)) != DECOYS:
                raise ChainError("a ring must contain 1024 distinct keys")
            # Maturity is enforced on the KEY (AUDIT-2 M-3), explicitly and not only by the pool's
            # derivation, so a legacy or restored pool cannot restore the bypass. Checked before
            # membership so an immature key gets the specific refusal rather than a generic one.
            if any(key in blocked for key in ring_keys):
                raise ChainError(
                    "a ring contains a key whose block reward is still immature"
                )
            for key in ring_keys:
                if key not in self.pool:
                    raise ChainError(
                        "a ring references a key that is not in the ring pool"
                    )
        # The proof is checked against the *value-adjusted* statement, derived here from the
        # ledger. `spend.proof_rings` (a builder's copy) is deliberately discarded: a peer
        # must not be able to choose the statement its own signature is checked against.
        if not bool(self.verify(self.parameters, T.value_bound(spend, note_values))):
            raise ChainError("the ring signature does not verify")

    def _check_output_activation(self, spend: T.TaggedSpend, height: int) -> None:
        """Refuse a note that carries a C-8 hint before the rule is active at `height`.

        A height gate rather than a protocol-version bump: `PROTOCOL_VERSION` and the genesis format
        are pinned by `docs/CONSENSUS-SPEC.md` and its vectors, and bumping them would change block
        zero. The gate is the mechanism the plan's L-9 added for exactly this and keeps the change
        to one scheduled feature. It is called on every path that can apply a spend, including a
        locally mined block (where `verify_transactions` is False).
        """
        if is_active(STEALTH_OUTPUT_FEATURE, height):
            return
        for note in spend.outputs:
            if note.hint:
                raise ChainError(
                    f"this transaction creates a note with a stealth-address hint, but that "
                    f"rule activates at height {ACTIVATIONS[STEALTH_OUTPUT_FEATURE]} and this "
                    f"is height {height}"
                )

    @staticmethod
    def _tag_bytes(tag) -> bytes:
        """A wire tag (a list of polynomials) as the bytes used in the tag sets."""
        return tag_to_bytes(tag)

    def _sync_pending_tags(self) -> None:
        """Rebuild `pending_tags` as the union of the mempool transactions' tags.

        The set is *derived* state: every pending transaction contributes its tags and nothing
        else does. Maintaining it by hand alongside the mempool is what let an eviction leak a
        tag forever (AUDIT-2 C-1); recomputing it is O(MEMPOOL_MAX).
        """
        pending: set[bytes] = set()
        for payload in self.mempool.values():
            pending.update(payload_tags(payload))
        self.pending_tags = pending

    def _mempool_entry_is_mineable(self, payload: dict) -> bool:
        """Whether a queued payload may still go into the next block.

        Two things can invalidate a queued transaction: the tip moves, which makes its signed
        anchor stale and the block it would produce unacceptable to every peer (AUDIT-2 C-2), or
        the ledger gains one of its tags, which makes it a double spend. A payload this node
        cannot read is also not mineable.
        """
        try:
            if hex_decode(payload.get("anchor"), "the anchor", length=HASH_BYTES) != self.anchor:
                return False
            return not any(tag in self.spent_tags for tag in payload_tags(payload))
        except (KeyError, TypeError, ValueError):
            return False

    def _reconcile_mempool(self) -> list[bytes]:
        """Drop mempool entries the current ledger invalidates; return their ids.

        Called whenever the tip advances or this node builds a block. An entry is dropped when
        the ledger has spent one of its tags (a block confirmed it, or a conflicting spend won) or
        when its anchor is no longer the tip.

        A stale entry cannot be repaired here: the anchor is inside the signed message, so
        re-anchoring means re-signing, which only the wallet can do. Dropping it is the honest
        choice -- keeping it is what made this node mine a block every peer refuses (AUDIT-2 C-2).
        The wallet must re-create the transaction against the current tip.
        """
        dropped = []
        for identifier, payload in list(self.mempool.items()):
            if not self._mempool_entry_is_mineable(payload):
                del self.mempool[identifier]
                dropped.append(identifier)
        self._sync_pending_tags()
        return dropped

    # ---------------------------------------------------------------- mining
    def _recent_blocks(self, count: int) -> list[Block]:
        """The last `count` blocks, or a refusal if this chain has no history there.

        A chain restored from a state-only checkpoint has `None` in place of the blocks below its
        tip. Every rule that needs history (difficulty, median timestamp, cumulative work) must
        refuse explicitly rather than fail with an `AttributeError` on `None`, and no caller should
        be able to mistake such a chain for one that can validate a successor (AUDIT-2 H-2).
        """
        window = self.blocks[-count:]
        if any(block is None for block in window):
            raise ChainError(
                "this chain has no block history below its tip (it was restored from a state-only "
                "checkpoint), so it cannot compute a difficulty target, a median timestamp or its "
                "cumulative work; replay the chain from genesis instead"
            )
        return window

    def median_time_past(self) -> int:
        """Median of the last 11 timestamps; the floor for a new block's time.

        A chain with no blocks has no history to constrain it, so there is no floor. Returning 0
        rather than raising matters because the FIRST block of a chain is mined through this path:
        `mine()` calls here before constructing the block, and an IndexError on an empty list made
        `Chain.mine(allow_empty=True)` unusable on a fresh chain -- the one case a new node is in.
        """
        recent = [block.timestamp for block in self._recent_blocks(MEDIAN_WINDOW)]
        if not recent:
            return 0
        ordered = sorted(recent)
        return ordered[len(ordered) // 2]

    def bootstrap_target(self, height: int) -> int | None:
        """The scheduled target during slow start, or None once it is over.

        Halves every `BOOTSTRAP_STEP` blocks from the genesis target down to the hardest
        the chain allows, which reaches the floor in about 1,800 blocks. During this
        window the measured interval is ignored: a miner who arrives early gets the
        schedule, not the reward for arriving early.
        """
        if height >= BOOTSTRAP_BLOCKS:
            return None
        halvings = height // BOOTSTRAP_STEP
        return max(MIN_TARGET, GENESIS_TARGET >> halvings)

    def next_target(self) -> int:
        """LWMA over the last 90 solve times, sanitised, clamped, then bounded to a factor of two.

        `docs/CONSENSUS.md` section 3. Linear weighting means the newest solve time
        counts 90 times the oldest, which is what lets the chain absorb a hashrate
        change within the window instead of after it.

        The two guards on the INPUT are the fix for the time-warp attack
        (`docs/LWMA-REVIEW.md` D1, `docs/DECISIONS.md` D13). They are both required and
        they are not interchangeable:

        * **Monotone sanitisation.** A timestamp at or before its predecessor is replaced
          by `predecessor + 1` BEFORE the interval is taken. A miner who forward-dates a
          block (legal: `FUTURE_DRIFT` is 7200 s) and then timestamps the following blocks
          backwards below the median (also legal) used to make every forward jump read as
          a fresh ~7200 s solve. Under sanitisation the successor's timestamp is raised to
          `previous + 1`, so the borrowed future is charged ONCE and subsequent blocks
          advance by real elapsed time: five 1 s solves and one 720 s solve per six
          blocks, which averages back to the target.
        * **Per-solve clamp.** Sanitisation alone still lets that one charged jump be
          ~7200 s and the newest solve carries weight 90, so a single borrowed jump would
          still move the target by more than 2x-worth of weighted time on every block
          until it slid out of the window. Clamping each solve to
          `SOLVE_CLAMP * TARGET_INTERVAL` (720 s) bounds it: one lie is worth 1.11x, not
          a collapse. The clamp alone is not enough either -- alternating a forward-dated
          block with a median-time-past block repeats the borrow under the clamp.

        Both guards only change the result for a history that contains an out-of-order
        timestamp step or a solve time longer than `SOLVE_CLAMP * TARGET_INTERVAL`; on an
        honest chain whose timestamps are monotone and whose blocks are at most 12 minutes
        apart this function returns exactly what the pre-D13 rule returned.

        What remains: the 2x per-block clamp (bounds the target, not the timestamp graph)
        and the slow-start ceiling. `base` is still the tip target; the review measures the
        instability that choice costs (`docs/LWMA-REVIEW.md` D2) and D13 records that the
        base change is deliberately NOT part of this fix.
        """
        if len(self.blocks) < 2:
            return GENESIS_TARGET

        window = min(LWMA_WINDOW, len(self.blocks) - 1)
        history = self._recent_blocks(window + 1)
        weighted = 0
        weights = 0
        # The oldest block in the window is the sanitisation baseline: there is no earlier
        # block whose timestamp could raise it, and raising it would change the first solve
        # for no reason.
        previous = history[0].timestamp
        for position in range(1, window + 1):
            # `position` counts solve times, so it must index the *earlier* block at
            # `position - 1`. Getting this off by one reverses every interval, which
            # clamps them all to 1 second and tightens the target by the maximum factor
            # on every block -- the chain becomes unmineable within about twenty.
            #
            # MONOTONE SANITISATION (D13), in the published LWMA-1 form: a timestamp that
            # is not strictly after its predecessor becomes `previous + 1`. Deriving the
            # solve time from the sanitised sequence is what makes the DAA a function of
            # real elapsed time rather than of where a miner chose to place timestamp lies.
            current = max(history[position].timestamp, previous + 1)
            # Solve times are bounded to [1, SOLVE_CLAMP * TARGET_INTERVAL]. The floor is
            # redundant after sanitisation (the interval is at least 1 by construction)
            # and is stated for a reader implementing from the specification; the ceiling
            # is the per-solve clamp.
            solve = min(SOLVE_CLAMP * TARGET_INTERVAL, current - previous)
            weighted += position * solve
            weights += position
            previous = current
        base = self.tip.target
        # Blocks arriving faster than TARGET_INTERVAL mean the work per block must go
        # UP, which means the target goes DOWN. The ratio is average / interval, not
        # the other way round -- getting this backwards makes a rush of blocks make
        # the chain easier, which is the opposite of a difficulty adjustment.
        #
        # INTEGER arithmetic, deliberately. The spec's formula is `int(base * average / 120)`
        # while the code used `int(base * (average / 120))`; IEEE-754 rounds those two
        # expressions differently, and on ~35% of realistic inputs they produce targets one
        # atom apart. Target equality is consensus, so two implementations that followed the
        # two spellings would refuse each other's blocks permanently (AUDIT-2 M-5). Computing
        # `floor(base * weighted / (weights * interval))` with integers is the exact value of
        # the spec's formula with no floating-point path at all.
        scaled = (
            base * weighted // (weights * TARGET_INTERVAL) if weights else base // 2
        )
        # A single block may move the target by at most 2x, so one bad timestamp
        # cannot collapse the difficulty.
        clamped = max(base // 2, min(base * 2, scaled))
        result = max(MIN_TARGET, min(MAX_TARGET, clamped))

        # During slow start the schedule is a hard ceiling: the measured target may be
        # harder than the schedule, never easier. That keeps an early miner from
        # outrunning the schedule without also punishing one who is honest and slow.
        schedule = self.bootstrap_target(self.height + 1)
        if schedule is not None:
            result = min(result, schedule)
        return result

    def _with_prospective_state_root(self, block: Block) -> Block:
        """Apply `block` to a snapshot, read the resulting state root, and roll back.

        The cost is one extra apply per mined block, which at testnet scale is the price of
        committing the header to the ledger. A real implementation would maintain the root
        incrementally (S-1) and this would be free.

        The snapshot does not include `pending_tags` because `_apply` no longer touches them: it
        reports which tags the *ledger* has spent, and the mempool is reconciled by the caller
        that owns the transition. (A rollback that silently forgot them was AUDIT-2 L-3.)

        `pool` is snapshotted with `.copy()`, which keeps the `KeyPool` index (PLAN S-3) instead
        of forcing a rebuild of it on every rollback. The cached value-class index is restored
        alongside the output map it was derived from, so a speculative apply leaves no stale
        statement behind.
        """
        saved_outputs = dict(self.outputs)
        saved_pool = self.pool.copy() if isinstance(self.pool, KeyPool) else list(self.pool)
        saved_tags = set(self.spent_tags)
        saved_immature = dict(self.immature)
        saved_treasury = dict(self.treasury)
        saved_minted = self.minted
        saved_spent = self.spent_atoms
        saved_created = self.created_atoms
        saved_burned = self.burned_atoms
        saved_classes = self._value_classes
        saved_blocks = len(self.blocks)
        saved_journal = self._ledger_journal.mark()
        try:
            self._apply(block, verify_transactions=False)
            computed = self.state_root()
        finally:
            del self.blocks[saved_blocks:]
            self.outputs = saved_outputs
            self.pool = saved_pool
            self.spent_tags = saved_tags
            self.immature = saved_immature
            self.treasury = saved_treasury
            self.minted = saved_minted
            self.spent_atoms = saved_spent
            self.created_atoms = saved_created
            self.burned_atoms = saved_burned
            # A speculative apply's ledger delta is rolled back with the ledger itself: only the
            # real apply that follows (PLAN S-1's writer) may leave rows owed to the store.
            self._ledger_journal.rollback(saved_journal)
            # The saved outputs are a copy of the pre-apply mapping, so the pre-apply value-class
            # index still describes them; point its fingerprint at the restored object instead of
            # forcing an O(outputs) rebuild after every speculative apply.
            self._value_classes = saved_classes
            self._value_classes_key = (
                (id(self.outputs), len(self.outputs)) if saved_classes is not None else None
            )
        return Block(
            height=block.height,
            previous=block.previous,
            anchor=block.anchor,
            transactions=block.transactions,
            nonce=block.nonce,
            timestamp=block.timestamp,
            target=block.target,
            coinbase=block.coinbase,
            state_root=computed,
        )

    def pending_transactions(self) -> tuple:
        """The transactions a block would include, in consensus order.

        Sorted by transaction id, not by arrival. The mempool is a dict keyed by the canonical id,
        and insertion order was consensus: two nodes that received the same transactions in
        different orders built different blocks from the same mempool, and therefore different
        transaction roots. Sorting makes a block a function of its contents.

        Extracted from `mine` so the ordering can be tested without building real spends, which is
        why the defect survived as long as it did -- every existing test used one transaction.
        """
        return tuple(payload for _identifier, payload in sorted(self.mempool.items()))

    def mine(self, timestamp: int | None = None, allow_empty: bool = False) -> Block:
        """Take the mempool, find a nonce, append the block.

        Empty blocks are refused by default because the wallet's mine button should
        not manufacture them, but a real chain must permit them -- a miner with
        nothing to include still has to produce a block, or the chain stalls.
        `allow_empty` is that path, used by the consensus tests.

        The queue is revalidated against the current tip before a block is built. A transaction was
        anchor-checked when it was submitted; if the tip has moved since (a peer block landed), the
        block it produces is refused by `Chain.rebuild` and by every peer -- a permanent split out
        of a stale queue entry (AUDIT-2 C-2). Stale entries are dropped and reported by refusing to
        mine an empty block: the anchor is signed, so only the wallet can re-create the spend.
        """
        dropped = self._reconcile_mempool()
        if not self.mempool and not allow_empty:
            if dropped:
                raise ChainError(
                    "nothing to mine: every pending transaction was dropped as stale -- anchored "
                    "to a block that is no longer our tip, or already spent by the ledger; the "
                    "wallet must re-create the transaction against the current tip"
                )
            raise ChainError("nothing to mine")
        target = self.next_target()
        when = int(time.time()) if timestamp is None else timestamp
        floor = self.median_time_past()
        if when <= floor:
            when = floor + 1
        block = Block(
            height=self.height + 1,
            previous=self.anchor,
            anchor=self.anchor,
            transactions=self.pending_transactions(),
            nonce=0,
            timestamp=when,
            target=target,
            coinbase=(
                b"".join(ring.encode(poly, SMILE) for poly in self.miner_key)
                if self.miner_key is not None
                else b""
            ),
        )
        # The header commits to the state this block leaves behind, so the root must be known
        # BEFORE the nonce is mined -- it is part of the hashed header. Compute it by applying the
        # block to a snapshot, then roll back and build the real block with the root in place.
        block = self._with_prospective_state_root(block)
        # Mine against the target, not a fixed number of bits. The nonce bound is a
        # sanity limit rather than a difficulty: at a realistic target the loop exits
        # in thousands of attempts, and a target this chain would never set is the
        # only way to reach it.
        while not block.meets_power():
            block = Block(
                height=block.height,
                previous=block.previous,
                anchor=block.anchor,
                transactions=block.transactions,
                nonce=block.nonce + 1,
                timestamp=block.timestamp,
                target=block.target,
                coinbase=block.coinbase,
                # Carried through: the nonce loop rebuilds the block on every attempt, and
                # dropping this field made every mined block carry an EMPTY state root -- so the
                # enforcement in `append` never fired, because it skips an empty root.
                state_root=block.state_root,
            )
            if block.nonce > 1 << 32:
                raise ChainError("no nonce found")
        # Mining: the transactions were verified at submission and revalidated against the current
        # tip just above, so this is not a trust boundary.
        self._apply(block, verify_transactions=False)
        # Reconcile rather than blindly clear: the same bookkeeping path drops the entries the
        # block confirmed (their tags are now in `spent_tags`) and releases their pending tags
        # (AUDIT-2 C-1).
        self._reconcile_mempool()
        return block

    def total_supply(self) -> dict:
        """Exact ledger accounting, for the RPC and the conservation invariant.

        `notes_ever` is every note the chain has created; notes are never deleted because the
        chain cannot identify which one a ring signature spent. `spent_atoms` is the sum of the
        inputs those spends *declared*. Conservation therefore reads:

            notes_ever + treasury - spent_atoms == genesis + minted

        which is an identity of the accounting, not of the value: a spend that lies about its
        input value keeps the identity true, because it moves the same lie on both sides. That
        is the P0-1 gap, and `test_testnet_conservation.py` says so.
        """
        notes_ever = self.created_atoms
        treasury = sum(self.treasury.values())
        genesis = sum(value for _key, value in self.getattr_genesis_allocations())
        return {
            "notes_ever": notes_ever,
            "treasury": treasury,
            "spent": self.spent_atoms,
            "burned": self.burned_atoms,
            "minted": self.minted,
            "genesis": genesis,
            "circulating": notes_ever + treasury - self.spent_atoms,
            "consistent": (
                notes_ever + treasury + self.burned_atoms - self.spent_atoms
                == genesis + self.minted
            ),
        }

    def getattr_genesis_allocations(self):
        return self.genesis_allocations

    def assert_conservation(self) -> None:
        """Raise if the ledger's accounting does not balance.

        Called per block. This catches minting bugs, a reward that is created twice, and the
        spent-note leak -- but NOT a spend that fabricates its input value, because such a spend
        is internally balanced. See `total_supply`.
        """
        report = self.total_supply()
        if not report["consistent"]:
            raise ChainError(
                "conservation violated: notes_ever "
                f"{report['notes_ever']} + treasury {report['treasury']} - spent "
                f"{report['spent']} != genesis {report['genesis']} + minted {report['minted']}"
            )

    def finalized_height(self) -> int:
        """The highest block this node treats as final: `height - FINALITY_DEPTH`, floored.

        Genesis is always final. `sync_from` refuses a chain that conflicts at or below this, which
        is what makes a deep reorg an explicit refusal rather than a silent rewrite of history.
        """
        return max(0, self.height - FINALITY_DEPTH)

    def state_root(self) -> bytes:
        """A Merkle root over the unspent notes and the spent tags.

        One tree over both sets, so adding a note and spending one cannot cancel. See
        `docs/HEADER-COMMITMENTS.md` §2; the encoding rules there are consensus, so any change
        here is a format change.

        Cost is O(n log n) per call, which is wrong for a real ledger and acceptable only because
        this chain is small. S-1 replaces it with an incremental structure -- which will produce a
        different root, so it is a format change when it lands rather than a drop-in.
        """
        payloads: list[bytes] = []
        for identifier, note in sorted(self.outputs.items()):
            payloads.append(
                b"note\x00"
                + bytes(identifier)
                + note.value.to_bytes(8, "little")
                + b"".join(
                    coefficient.to_bytes(4, "little") for poly in note.key for coefficient in poly
                )
            )
        for tag in sorted(self.spent_tags):
            payloads.append(b"tag\x00" + tag)
        return merkle.root_of_payloads(payloads)

    # -------------------------------------------------------- storage (PLAN S-5)
    def prune_bodies(self, keep_depth: int) -> int:
        """Drop transaction bodies below `keep_depth` blocks from the tip, in place.

        Returns how many bodies were dropped. **This is not a consensus operation**: it removes no
        data that any validation rule reads. A block's hash is taken over its header, and the
        header's transaction root is kept on the pruned record, so every historical block hash is
        unchanged; the ledger (outputs, spent tags, ring pool, counters) is untouched; difficulty,
        median-time-past and cumulative work are functions of the headers, which are all kept.

        What a pruned node loses is the ability to *serve* or *replay* the pruned bodies: `to_wire`
        on a pruned block refuses, and `rebuild` refuses a chain containing one. A node can
        therefore validate every new block and follow the chain, but it cannot be a peer's
        whole-chain sync source and cannot adopt a fork by replaying from genesis. Those are
        `docs/S-5-PRUNING.md` §5's stated limits (PLAN N-10 is the fix for sync).

        The tip's own body is never dropped: `keep_depth` must be at least 1, so a checkpoint
        snapshot of the tip (`checkpoint.snapshot` serialises `tip.to_wire()`) still works.
        """
        if type(keep_depth) is not int or keep_depth < 1:
            raise ChainError(
                f"a prune depth of {keep_depth!r} is not a positive integer; a pruned node must "
                "keep at least the tip block's own body, because a checkpoint snapshot of the tip "
                "serialises it"
            )
        if any(block is None for block in self.blocks):
            raise ChainError(
                "cannot prune a chain that has no block history below its tip (it was restored "
                "from a state-only checkpoint); only a complete chain can be pruned"
            )
        horizon = self.height - keep_depth
        if horizon <= self.pruned_through:
            # Nothing new to drop: bodies between this horizon and the existing one are already
            # gone. Record the *actual* retention window, not the requested one, so a profile
            # never claims to hold a body that was pruned by an earlier, shallower request.
            object.__setattr__(self, "storage_mode", PRUNED)
            object.__setattr__(self, "prune_depth", self.height - self.pruned_through)
            return 0
        dropped = 0
        for position, block in enumerate(self.blocks):
            if block.height > horizon:
                break
            if block.bodies_pruned:
                continue
            if block.transactions:
                # `Block` is frozen and its hash must not change, so the replacement carries the
                # transaction root the header already committed to.
                self.blocks[position] = replace(
                    block,
                    transactions=(),
                    pruned_transaction_root=block.transaction_root(),
                )
                dropped += 1
        object.__setattr__(self, "storage_mode", PRUNED)
        object.__setattr__(self, "prune_depth", keep_depth)
        object.__setattr__(self, "pruned_through", horizon)
        object.__setattr__(self, "pruned_bodies", self.pruned_bodies + dropped)
        return dropped

    def storage_profile(self) -> dict:
        """What this node stores, and what it deliberately does not (PLAN S-5).

        The shape is what `/api/status` should carry under `storage`; `store.storage_profile` adds
        the measured size of the state file. Every value here is derived from chain state, so both
        modes report it and neither can report a storage claim that contradicts what it holds.

        The point of the `policy` block is to make the *decision* visible at runtime: a pruned
        node's ledger is as complete as an archival node's, because none of it is pruneable under
        the current consensus rules. An operator reading this should not conclude that "pruned"
        means "less ledger".
        """
        mode = self.storage_mode if self.storage_mode in STORAGE_MODES else ARCHIVAL
        retained = len(self.blocks) - self.pruned_bodies
        return {
            "mode": mode,
            # PLAN S-5 done-when: state it, do not imply it.
            "validation": "identical to archival mode; only historical body availability differs",
            "height": self.height,
            "blocks": len(self.blocks),
            "bodies_retained": retained,
            "bodies_pruned": self.pruned_bodies,
            "prune_depth": self.prune_depth,
            "pruned_through": self.pruned_through,
            "ledger": {
                "outputs": len(self.outputs),
                "spent_tags": len(self.spent_tags),
                "ring_pool_keys": len(self.pool),
                "immature_rewards": len(self.immature),
            },
            # False until a consensus rule makes part of the ledger pruneable; see `policy.why`.
            "consensus_state_pruned": False,
            "policy": {
                "block_headers": "all (link, target, timestamp, coinbase, state root, tx root)",
                "block_bodies": (
                    "all"
                    if mode == ARCHIVAL
                    else f"the {self.prune_depth} most recent blocks; older bodies are dropped"
                ),
                "outputs": "all (consensus: value binding and the state root read every note)",
                "spent_tags": "all (consensus: a tag is checked forever against double spends)",
                "ring_pool": (
                    "all distinct keys (consensus: a ring MAY name any key the pool holds, and a "
                    "pruned key would make a valid proof unverifiable)"
                ),
                "why": (
                    "removing an output or a pool key changes the value-adjusted ring statement and "
                    "the state root, so a node that pruned one would reject a proof the rest of the "
                    "network accepts and fork off. Bounding that needs a ring window or note expiry "
                    "-- a consensus change PLAN S-5 considered and rejected because it makes idle "
                    "notes unspendable. Pruning is therefore limited to non-consensus block bodies."
                ),
            },
        }

    def append(self, block: Block, verify_transactions: bool = True) -> None:
        """Validate a block that came from somewhere else, then apply it.

        This is the only entry point for foreign blocks, and it refuses anything that
        is not the direct successor of our tip. A fork is reported as a fork rather
        than silently applied -- the chain has no undo journal, so applying a block
        from a competing branch would corrupt state irrecoverably.
        """
        if block.bodies_pruned:
            # A pruned body is a local record, never a block. Its transaction list is empty, so
            # applying it would advance the tip without its transactions and the ledger it leaves
            # behind would not be the one its header committed to. Defence in depth: `from_wire`
            # cannot set the field and `to_wire` will not emit it, but a caller can construct one.
            raise ChainError(
                f"block {block.height} is a pruned body record (its transactions were dropped by "
                "this node's storage policy); a pruned record is not a block and cannot be "
                "applied or accepted from a peer (PLAN S-5)"
            )
        check_version(block)
        check_limits(block)
        if block.height != self.height + 1:
            raise ChainError(
                f"block height {block.height} does not follow our tip {self.height}"
            )
        if block.previous != self.anchor:
            raise ChainError(
                "block does not build on our tip; this is a fork. Fork resolution happens at "
                "the node level -- Node.sync_from adopts the heavier chain by cumulative work "
                "and rebuilds the ledger -- not by applying a stray block here."
            )
        expected = self.next_target()
        if block.target != expected:
            raise ChainError(
                f"block claims target {block.target} but the chain requires {expected}"
            )
        if not block.meets_power():
            raise ChainError("block does not meet the proof-of-work target")
        floor = self.median_time_past()
        if block.timestamp <= floor:
            raise ChainError(
                f"block timestamp {block.timestamp} is not after the median {floor}"
            )
        if block.timestamp > int(time.time()) + FUTURE_DRIFT:
            raise ChainError("block timestamp is too far in the future")

        # The state root is consensus (docs/HEADER-COMMITMENTS.md §2): the header commits to the
        # ledger the block claims to leave behind. Applied and then checked, because the only way
        # to know the resulting state is to compute it -- so the state is snapshotted first and
        # restored if the header lied, rather than leaving the chain mutated.
        saved_outputs = dict(self.outputs)
        saved_pool = self.pool.copy() if isinstance(self.pool, KeyPool) else list(self.pool)
        saved_tags = set(self.spent_tags)
        saved_immature = dict(self.immature)
        saved_treasury = dict(self.treasury)
        saved_minted = self.minted
        saved_spent = self.spent_atoms
        saved_created = self.created_atoms
        saved_burned = self.burned_atoms
        saved_classes = self._value_classes
        saved_blocks = len(self.blocks)
        saved_journal = self._ledger_journal.mark()
        try:
            self._apply(block, verify_transactions=verify_transactions)
            computed = self.state_root()
            # An empty root MUST NOT bypass the commitment. It used to: `if block.state_root
            # and ...` skipped the check whenever the root was empty, so a peer could omit the
            # commitment entirely and still have the block accepted.
            if block.height > 0 and not block.state_root:
                raise ChainError("the block carries no state root")
            if block.state_root != computed:
                raise ChainError(
                    "the block's state root does not match the ledger it produces"
                )
        except Exception:
            del self.blocks[saved_blocks:]
            self.outputs = saved_outputs
            self.pool = saved_pool
            self.spent_tags = saved_tags
            self.immature = saved_immature
            self.treasury = saved_treasury
            self.minted = saved_minted
            self.spent_atoms = saved_spent
            self.created_atoms = saved_created
            self.burned_atoms = saved_burned
            # The ledger was restored, so the delta a database store would persist must be
            # discarded with it (PLAN S-1): a refused block must not leave rows owed to the
            # writer, and a later save must not append a spend the chain never accepted.
            self._ledger_journal.rollback(saved_journal)
            # The saved outputs are a copy of the pre-apply mapping, so the pre-apply value-class
            # index still describes them (see `_with_prospective_state_root`).
            self._value_classes = saved_classes
            self._value_classes_key = (
                (id(self.outputs), len(self.outputs)) if saved_classes is not None else None
            )
            raise
        # The block is part of our chain now, so the queue must be re-checked against the ledger it
        # produced: entries it confirmed are spent (their tags are on-chain) and entries anchored
        # to the old tip can never be mined into a valid successor (AUDIT-2 C-1, C-2).
        self._reconcile_mempool()

    def allocations_wire(self) -> list:
        """The genesis allocation, as hex, so a replica can rebuild from it."""
        return [
            [b"".join(ring.encode(poly, SMILE) for poly in key).hex(), value]
            for key, value in self.genesis_allocations
        ]

    @staticmethod
    def allocations_from_wire(payload: list) -> list:
        """Decode the hex allocation list back to keys."""
        chunk = SMILE.ring_degree * 4
        out = []
        for key_hex, value in payload:
            blob = bytes.fromhex(key_hex)
            if len(blob) % chunk:
                raise ChainError("allocation key has the wrong length")
            key = tuple(
                ring.decode(blob[offset : offset + chunk], SMILE)
                for offset in range(0, len(blob), chunk)
            )
            out.append((key, int(value)))
        return out

    def cumulative_work(self) -> int:
        """Sum of the work each block proves: `2^256 / target` per block.

        This used to return `len(self.blocks)`, which meant a chain of easy blocks beat a
        chain of hard ones -- so the "most work" rule was really "most blocks", and a miner
        who lowered the difficulty could outrun everyone by producing more headers. Found by
        an independent review, 2026-11-10.

        Work is measured against a full 256-bit hash space: a block whose target is `t`
        represents `2^256 / t` expected hashes. Summing those is the quantity Bitcoin's
        "most cumulative work" rule compares, and it makes a chain of hard blocks beat a
        longer chain of easy ones.
        """
        return sum(block_work(block.target) for block in self._recent_blocks(len(self.blocks)))

    @classmethod
    def rebuild(
        cls,
        parameters: RS.Parameters,
        depth: int,
        allocations: list[tuple[tuple[Poly, ...], int]],
        blocks: list[Block],
        verify=None,
        verify_transactions: bool = True,
    ) -> "Chain":
        """Replay a whole chain from genesis, from another node's view.

        A replica cannot reconstruct the genesis allocation from the blocks, because
        blocks do not carry it; the caller passes the peer's allocation list. On a real
        network that allocation would be fixed by the protocol rather than transmitted,
        and this parameter is the honest marker of the shortcut.
        """
        missing = next(
            (block for block in blocks if block is None or block.bodies_pruned), None
        )
        if missing is not None:
            # Replaying from genesis needs every body: the ledger state after each block is what
            # the next block's proofs are checked against. A pruned node cannot be a sync source
            # for itself either, so it must not silently replay a history it does not hold
            # (PLAN S-5). Adopting a fork on a pruned node needs checkpoint sync (N-10).
            height = getattr(missing, "height", "?")
            raise ChainError(
                f"cannot replay this chain from genesis: block {height} has no transaction body "
                "here (this node prunes bodies below a horizon, PLAN S-5). A pruned node can "
                "validate the tip and follow new blocks, but replaying history needs an archival "
                "node or checkpoint sync (N-10)."
            )
        fresh = cls(parameters=parameters, depth=depth, verify=verify)
        fresh.genesis(allocations)
        for block in blocks[1:]:
            fresh.append(block, verify_transactions=verify_transactions)
        return fresh

    def _apply(self, block: Block, verify_transactions: bool = True) -> None:
        """Apply a block's transactions and its coinbase.

        `verify_transactions` is False only for blocks this node mined or already
        validated on submission, and True for a chain adopted from a peer. With False,
        `_apply` still checks the activation rule and the spent-tag registry, but it
        skips **every per-spend consensus check**: balance, anchor freshness, ring
        membership, value bounds, the class-row statement derivation and the proof
        itself. It is a fast path for data this node already validated, never for a
        stranger's block; `node.py` always passes True for peer data. (The 2026-12-04
        audit found this docstring said only "never the signatures", which undersold
        how much the flag skips -- F6. A call with False on untrusted data is a
        ledger-corruption bug, not a performance choice.)
        """
        if block.bodies_pruned:
            # Applying a header-only record would append the block without its transactions: the
            # ledger would silently disagree with the block's committed state root and every peer
            # would reject everything this node produced afterwards. Unreachable from `append`
            # (which refuses first) and from `mine` (which builds a real block); a guard because
            # the cost of being wrong here is a corrupted ledger, not an error message.
            raise ChainError(
                f"cannot apply block {block.height}: its transaction body was pruned (PLAN S-5), "
                "so the ledger it leaves behind cannot be reconstructed"
            )
        # The transactions are applied first so the block's fees are known before the
        # coinbase is built: the miner is paid for the block AND for the transactions it
        # chose to include.
        #
        # A key with an already-immature reward is not eligible for the pool, so a transaction
        # output paying it must not insert it: otherwise the reward's key becomes ring-eligible
        # before its 100 blocks (AUDIT-2 M-3). The key is added back when it matures.
        immature_keys = self._immature_keys()
        total_fees = 0
        # The value classes of the ANCHOR state, snapshotted before the first transaction is
        # applied. Every transaction in this block is judged against the same classes, so a
        # block's earlier outputs cannot change the statement a later transaction is verified
        # against -- that would make the verdict depend on transaction order inside the block
        # in a way no prover could predict when it built the proof (PLAN P0-1).
        anchor_value_classes = self.note_values() if verify_transactions else None
        for payload in block.transactions:
            spend, indices = spend_from_wire(
                payload, self.pool, self.depth, self.rows, with_positions=False
            )
            # The activation rule is consensus, so it is checked even for a block this node mined
            # or already validated for its signatures.
            self._check_output_activation(spend, block.height)
            if verify_transactions:
                # Raises on a bad proof, a bad tag, a stale anchor or a double spend.
                self._check_spend(
                    spend, indices, height=block.height, note_values=anchor_value_classes
                )
            for tag in spend.tag_bytes():
                if tag in self.spent_tags:
                    raise ChainError("double spend: this tag has already been used")
            for note in spend.outputs:
                identifier = output_id(note)
                self.outputs[identifier] = note
                self._ledger_journal.add_output(identifier, note)
                self.created_atoms += note.value
                # A key joins the pool **once** (PLAN S-3). Repeating it at a second position
                # was the historical derivation, but under key-hash references (PLAN S-4) a
                # duplicate position can never be a distinct member of a valid ring -- a ring
                # must name 1,024 distinct keys -- and the loader already dropped duplicates
                # (`store.chain_from_dict` checks membership), so the in-memory pool and its own
                # reloaded form disagreed. One position per key makes them agree.
                if note.key not in immature_keys and note.key not in self.pool:
                    self.pool.append(note.key)
                    self._ledger_journal.add_pool_key(note.key)
            for tag in spend.tag_bytes():
                self.spent_tags.add(tag)
                self._ledger_journal.add_tag(tag)
            # `pending_tags` is deliberately NOT touched here. Applying a block answers a question
            # about the ledger; whether the transaction was in *our* queue is a separate question,
            # and the caller that owns the transition reconciles the queue once (`_reconcile_mempool`
            # in `append`/`mine`). Mutating it here is what both made block validation depend on this
            # node's mempool (AUDIT-2 C-1) and leaked the tag when a speculative apply was rolled
            # back (AUDIT-2 L-3).
            total_fees += int(getattr(spend, "fee", 0))
            self.spent_atoms += sum(int(value) for value in spend.input_values)

        # Genesis carries no recipient and mints nothing, so it cannot burn anything.
        if block.height > 0 and not block.coinbase and total_fees:
            self.burned_atoms += total_fees

        # Coinbase last, now that the fees are summed. Genesis carries no recipient, so
        # it pays nobody.
        if block.coinbase and block.height > 0:
            miner_atoms, treasury_atoms = block_reward(block.height, total_fees)
            # The supply cap is enforced here, on every block, rather than documented. The
            # trace-paired balance argument is only sound below `q/2`, so a chain that
            # exceeded this would have silently lost the property the balance rests on.
            self.minted = getattr(self, "minted", 0) + emission(block.height)
            check_supply(self.minted)
            if treasury_atoms:
                self.treasury[block.height] = treasury_atoms
                self._ledger_journal.add_treasury(block.height, treasury_atoms)
            if miner_atoms:
                note = Output(key=self._decode_key(block.coinbase), value=miner_atoms)
                identifier = coinbase_output_id(note, block.height)
                self.outputs[identifier] = note
                self._ledger_journal.add_output(identifier, note)
                self.created_atoms += note.value
                # A reward is not spendable until COINBASE_MATURITY blocks later, so a
                # chain that reorgs the block out cannot be spent into the new chain.
                self.immature[identifier] = block.height
                self._ledger_journal.add_immature(identifier, block.height)

        self.blocks.append(block)
        # The outputs changed, so the `note_values()` index no longer describes the ledger. It is
        # dropped here rather than maintained incrementally: the next caller rebuilds it from
        # `outputs` in one pass, and the anchor snapshot this block was checked against is a
        # separate object that nothing below mutates (PLAN S-3).
        self._invalidate_value_classes()
        # A reward freezes its key: every pool position holding it is removed, however it got
        # there, so a key with any immature reward cannot be named by a ring (AUDIT-2 M-3). Then
        # rewards that are now deep enough mature and re-admit their keys if nothing is still
        # immature for them.
        self._freeze_immature_keys()
        self._mature_coinbase()
        # The ledger must balance after every block. Cheap at this scale; S-1 makes it O(1).
        self.assert_conservation()

    def _decode_key(self, blob: bytes) -> tuple:
        chunk = SMILE.ring_degree * 4
        if len(blob) != SMILE.matrix_rows * chunk:
            raise ChainError("coinbase key has the wrong length")
        return tuple(
            ring.decode(blob[offset : offset + chunk], SMILE)
            for offset in range(0, len(blob), chunk)
        )

    def _mature_coinbase(self) -> None:
        """Move coinbase outputs into the ring pool once they are deep enough.

        Maturity is a property of the KEY, not just of the reward note. An immature key is kept
        out of `pool`, and a ring can only reference the pool (and `_check_spend` refuses an
        immature key explicitly, so a legacy pool cannot restore the bypass). A ring proof hides
        which member is real, so per-output age checks are impossible; a key re-enters the pool
        only when *none* of the rewards paid to it is immature (AUDIT-2 M-3).
        """
        tip = self.height
        ready = [
            identifier
            for identifier, created in self.immature.items()
            if tip - created >= COINBASE_MATURITY
        ]
        for identifier in ready:
            del self.immature[identifier]
            self._ledger_journal.remove_immature(identifier)
        still_immature = self._immature_keys()
        for identifier in ready:
            note = self.outputs[identifier]
            if note.key not in still_immature and note.key not in self.pool:
                self.pool.append(note.key)
                self._ledger_journal.add_pool_key(note.key)


#: Signature codec, as a pair of callables so tests can substitute a stub.
#: The real ones are `codec.encode_proof` and `codec.decode_proof`.
SIGNATURE_ENCODER = None
SIGNATURE_DECODER = None


def _encode_signature(signature) -> bytes:
    if SIGNATURE_ENCODER is not None:
        return SIGNATURE_ENCODER(signature)
    from .codec import encode_proof

    return encode_proof(signature)


def _decode_signature(blob: bytes, depth: int, rows: int):
    if SIGNATURE_DECODER is not None:
        return SIGNATURE_DECODER(blob, depth, rows)
    from .codec import decode_proof

    return decode_proof(blob, depth=depth, rows=rows)


#: The transaction envelope versions this node reads.
#:
#: Version 1 is the pre-C-8 envelope and version 2 added the C-8 one-time-addressing hint; both
#: referenced ring members **by their position in the validator's ring pool** (PLAN S-4 retired
#: them). Version 3 referenced each member by `ring_key_hash`; version 4 kept version 3's fields
#: byte for byte and changed what a spend *means*, checking each signature against the
#: value-adjusted ring statement derived from the anchor state (PLAN P0-1).
#:
#: Version 5 (PLAN F-2) is the **compact** envelope and the only one this node reads. It carries
#: the same fields and the same meaning as version 4, but spells every large value as canonical
#: unpadded base64url of raw bytes instead of hex or a decimal JSON array, shortens each ring
#: reference to the first `RING_REFERENCE_BYTES` of its key hash, and drops the redundant `params`
#: object (the ring degree is a consensus constant of this envelope version).
#:
#: **Version 5 invalidates every version 4 transaction, and every `chain.json` containing one.**
#: The payload bytes are what a transaction id commits to, and the payload is what a block's
#: transaction root and therefore its header hash commit to, so the same logical spend has a
#: different id and a different block hash in version 5. There is no migration that preserves the
#: old hashes. A node refuses a retired payload by name rather than silently re-encoding it.
ENVELOPE_V1 = 1  # retired: position-referenced rings, no output hints
ENVELOPE_V2 = 2  # retired: position-referenced rings, one-time-addressing hints
ENVELOPE_V3 = 3  # retired: key-hash-referenced rings, but no value binding (PLAN S-4)
ENVELOPE_V4 = 4  # retired: key-hash-referenced rings, value-bound proofs, hex/decimal JSON (P0-1)
ENVELOPE_V5 = 5  # retired: same fields, but the spend proof was over the retired value shift
ENVELOPE_V6 = 6  # P0-1b: the proof is over [A; A'; 0] with a class component per ring member
ENVELOPE_VERSION = ENVELOPE_V6
SUPPORTED_ENVELOPES = frozenset({ENVELOPE_V6})
RETIRED_ENVELOPES = frozenset({ENVELOPE_V1, ENVELOPE_V2, ENVELOPE_V3, ENVELOPE_V4, ENVELOPE_V5})

#: The exact fields a version 5 envelope carries. A payload with any other field is refused
#: rather than ignored: an ignored field is a second spelling of one spend, and two spellings
#: mean two transaction ids for the same transaction (the relay dedupe is by id).
_ENVELOPE_FIELDS = frozenset(
    {"v", "anchor", "input_values", "ring_key_hashes", "outputs", "fee", "signatures", "tags"}
)
#: Public name for the version 5 field set, for the specification's vector generator.
ENVELOPE_FIELDS = _ENVELOPE_FIELDS

#: Decode-allocation bounds. These are **not** consensus rules: the consensus input limit is
#: `max_inputs` (checked by `_check_spend` with its own named refusal) and the output count is
#: bounded in practice by `MAX_BLOCK_BYTES`. They exist so a 64 MiB peer message cannot ask a
#: decoder to build an unbounded Python structure before any consensus rule runs.
MAX_DECODED_INPUTS = 16
MAX_DECODED_OUTPUTS = 256


def _output_to_wire(note: Output) -> dict:
    """One output as wire data.

    The key is the 2,048-byte encoded public key, not an array of 512 decimal integers; the hint
    is the raw sealed hint, not its hex. The `hint` key is emitted only when there is a hint, so a
    transaction that does not use one-time addressing carries no bytes for it.
    """
    payload = {"key": b64url_encode(encode_key(note.key)), "value": note.value}
    if note.hint:
        payload["hint"] = b64url_encode(note.hint)
    return payload


def _decode_output_key(text) -> tuple:
    """Decode one output public key: exactly `k` canonical ring elements."""
    blob = b64url_decode(
        text, "an output key", length=SMILE.matrix_rows * SMILE.full_element_bytes
    )
    chunk = SMILE.full_element_bytes
    try:
        return tuple(ring.decode(blob[offset : offset + chunk], SMILE) for offset in range(0, len(blob), chunk))
    except ValueError as error:
        raise ChainError(f"an output key is not canonical: {error}") from None


def _output_from_wire(note: dict) -> Output:
    """Decode one output, including the C-8 hint when present.

    Every field is strict: the key and the hint must be canonical unpadded base64url, the value
    must be a JSON INTEGER (`_wire_integer`), and the field set must be exactly `key, value` plus
    `hint` when present. T-4 finding F2 is the reason: `int()` would accept `"1"`, `1.0` and
    `True`, and an ignored extra field would let one spend be written two ways -- either way, two
    transaction ids for one transaction and relay dedupe defeated.
    """
    if not isinstance(note, dict):
        raise ChainError("an output must be a JSON object")
    fields = set(note)
    if fields not in ({"key", "value"}, {"key", "value", "hint"}):
        raise ChainError(
            f"an output must carry exactly key and value, plus hint when there is one; got "
            f"{sorted(fields)}"
        )
    key = _decode_output_key(note["key"])
    value = _wire_integer(note.get("value"), "an output value")
    # PLAN P0-1: refuse at the decoder anything the value binding cannot be sound about. The
    # chain also checks this after a spend is rebuilt; doing it here means a hostile payload is
    # rejected before it reaches the ring lookup.
    if not 0 <= value < MAX_ATOM:
        raise ChainError(
            f"an output value of {value} atoms is outside [0, MAX_ATOM); value binding is "
            "only sound below q/2 (PLAN P0-1)"
        )
    hint = b"" if "hint" not in note else b64url_decode(note["hint"], "an output hint")
    return Output(key=key, value=value, hint=hint)


def _tag_from_wire(text) -> tuple:
    """Decode one tag: canonical base64url of `tag_rows` full ring elements.

    The polynomial count is not enforced here -- `verify_tagged` requires exactly
    `parameters.tag_rows` and a spend with any other count cannot verify, so no *accepted*
    transaction has two tag spellings. The bound below only stops an unbounded allocation.
    """
    blob = b64url_decode(text, "a tag")
    chunk = SMILE.full_element_bytes
    if not blob:
        return ()
    if len(blob) % chunk or len(blob) > 8 * chunk:
        raise ChainError(f"a tag must be a small multiple of {chunk} bytes, not {len(blob)}")
    try:
        return tuple(ring.decode(blob[offset : offset + chunk], SMILE) for offset in range(0, len(blob), chunk))
    except ValueError as error:
        raise ChainError(f"a tag is not canonical: {error}") from None


def _ring_reference_key(reference, index: dict, p: SmileParameters = SMILE) -> tuple:
    """Resolve one wire ring reference to the key it names.

    The reference is canonical unpadded base64url of `RING_REFERENCE_BYTES` bytes (the truncation
    is PLAN F-2's wire-size change; the arithmetic is in docs/WIRE-V5.md). Strict for the same
    reason every envelope field is strict: a second spelling of one reference would give one
    spend two transaction ids and defeat relay dedupe.
    """
    digest = b64url_decode(reference, "a ring reference", length=RING_REFERENCE_BYTES)
    try:
        return index[digest]
    except KeyError:
        raise ChainError(
            "a ring references a key that is not in the ring pool (it may be frozen by an "
            "immature block reward, or the transaction may have been built against a pool with "
            "a different key set)"
        ) from None


def spend_to_wire(spend: T.TaggedSpend, indices=None, pool=None) -> dict:
    """One transaction as version 5 wire data.

    `indices` is the caller's local pool-position tuple. It is accepted for call compatibility and
    **deliberately ignored**: the payload is derived from `spend.rings`, the keys the proof binds,
    so the wire and the proof cannot name different rings and the payload cannot depend on pool
    order. Two nodes holding the same key set in different orders therefore serialise one spend to
    byte-identical wire data -- the same transaction id and the same transaction root (PLAN S-4).

    `pool`, when given, is a `KeyPool` the ring members are known to be in; its reference index is
    used instead of re-encoding 1,024 keys per input (PLAN S-3). It is an optimisation only: the
    payload is identical either way, and a key the pool does not hold falls back to the pure
    derivation.

    Every large field is canonical unpadded base64url of raw bytes: each `ring_key_hashes` entry
    (`RING_REFERENCE_BYTES` = 12 bytes), each output `key` and `hint`, each `signatures` entry
    (the encoded proof) and each `tags` entry (the tag bytes). The 32-byte `anchor` stays
    canonical lowercase hex: it is small, and `radix_testnet/node.py` compares it as text when it
    reports whether a pending transaction is replaceable, so changing its spelling is a caller
    change rather than a wire saving. That is the whole of PLAN F-2's wire change; the signed
    message, the proof format and every proof byte are unchanged.

    Like every envelope field, `ring_key_hashes` is part of the canonical payload and therefore of
    the transaction id. It is not part of the **signed message** (section 8): the proof binds the
    resolved ring keys, and resolution goes through the key's reference instead of a pool
    position, so the proof format and the signed bytes are unchanged.
    """
    sm = SMILE
    return {
        "v": ENVELOPE_VERSION,
        "anchor": spend.anchor.hex(),
        "input_values": list(spend.input_values),
        "ring_key_hashes": [
            [b64url_encode(_key_reference(key, pool, sm)) for key in ring_keys]
            for ring_keys in spend.rings
        ],
        "outputs": [_output_to_wire(note) for note in spend.outputs],
        "fee": spend.fee,
        "signatures": [
            b64url_encode(_encode_signature(signature)) for signature in spend.signatures
        ],
        "tags": [b64url_encode(tag_to_bytes(tag, sm)) for tag in spend.tags],
    }


def _key_reference(key, pool, p: SmileParameters = SMILE) -> bytes:
    """One ring reference, through the pool's index when it has one."""
    if isinstance(pool, KeyPool):
        try:
            return pool.reference_of(key)
        except KeyError:
            pass
    return ring_key_reference(key, p)


def _wire_integer(value, name: str) -> int:
    """An integer from the wire, refusing every JSON value that merely coerces to one.

    T-4 finding F2. `int()` accepts `"1"`, `1.0`, `1.5` and `True`, and a JSON `4.0` compares equal to a
    version `4`, so a payload could be re-spelled into a different transaction id while decoding to the
    same spend. A transaction id must be a function of the transaction, not of its JSON spelling.

    `type(value) is int` rather than `isinstance`, because `bool` is a subclass of `int` and `True` would
    otherwise pass as 1.
    """
    if type(value) is not int:
        raise ChainError(
            f"{name} must be a JSON integer, not {type(value).__name__} ({value!r}); a wire number that "
            "merely coerces to an integer would let one spend be written two ways with two different "
            "transaction ids"
        )
    return value


def spend_from_wire(
    payload: dict, pool: list, depth: int, rows: int, *, with_positions: bool = True
) -> tuple[T.TaggedSpend, tuple[tuple[int, ...], ...] | None]:
    """Rebuild a spend from version 5 wire data, resolving its ring references against `pool`.

    Resolution reads only the pool's **contents**. Its order is not consumed anywhere, which is the
    property PLAN S-4 exists for: a pool rebuilt or held in a different order still resolves the
    same references to the same keys. The returned `indices` are this node's local canonical
    positions, for callers that want them; they are derived state and are never written back into
    the transaction.

    When `pool` is a `KeyPool` its reference index is used (PLAN S-3), so resolution costs 1,024
    dict lookups instead of a digest pass over the whole pool. That is an optimisation with no
    effect on what resolves: the index is keyed by `ring_key_reference` of the key, never by a
    position, so a different pool *order* produces the same mapping and the same ring. A plain
    list is accepted too and is resolved by `pool_reference_index`.

    Version 6 only. Retired versions are refused **by name**, and a payload whose field set is not
    exactly the v6 field set is refused rather than decoded: an ignored field is a second spelling
    of one spend and therefore a second transaction id.

    `with_positions=False` skips deriving the local position tuple, which no consensus rule reads;
    the `_apply` path takes it because it hands the positions nowhere. Callers that show the
    positions (the node, the wallet) keep the default.
    """
    sm = SMILE
    try:
        if not isinstance(payload, dict):
            raise ChainError("a transaction payload must be a JSON object")
        version = _wire_integer(payload.get("v"), "the envelope version")
        if version in RETIRED_ENVELOPES:
            if version == ENVELOPE_V4:
                raise ChainError(
                    f"transaction envelope version {version} is retired: it is the hex/decimal "
                    f"JSON envelope, and version {ENVELOPE_VERSION} is the compact one. The "
                    "transaction id commits to the payload bytes, so the same spend has a "
                    f"different id -- and every block a different hash -- in version "
                    f"{ENVELOPE_VERSION}. Every version {version} transaction, and every "
                    "chain.json containing one, is invalid and must be rebuilt (PLAN F-2)"
                )
            if version == ENVELOPE_V3:
                raise ChainError(
                    f"transaction envelope version {version} is retired: its signatures were "
                    f"made over the unadjusted ring statement, so no version {version} "
                    f"transaction can prove what it spends (PLAN P0-1). Version "
                    f"{ENVELOPE_VERSION} is the first envelope whose spend proofs bind the "
                    f"declared input values to real notes; every transaction written before it, "
                    f"and every chain.json containing one, is invalid and must be rebuilt"
                )
            if version == ENVELOPE_V5:
                raise ChainError(
                    f"transaction envelope version {version} is retired: it carries a spend proof "
                    "over the retired value shift, whose soundness argument was refuted "
                    f"(docs/VALUE-BINDING-REVIEW.md). Version {ENVELOPE_VERSION} (P0-1b) carries no "
                    "shift: the proof is over [A; A'; 0], so every spend proof is 23,296 bytes "
                    "instead of 22,528, and every transaction id and block hash differs. There is "
                    "no migration: rebuild the chain"
                )
            raise ChainError(
                f"transaction envelope version {version} is retired: it references ring members "
                f"by their position in the ring pool, and a position depends on pool order; "
                f"version {ENVELOPE_VERSION} references them by key hash instead (PLAN S-4). Every "
                f"transaction written before version {ENVELOPE_VERSION}, and every chain.json "
                f"containing one, is invalid"
            )
        if version not in SUPPORTED_ENVELOPES:
            raise ChainError(
                f"unknown transaction envelope version {version!r}; this node reads versions "
                f"{sorted(SUPPORTED_ENVELOPES)}"
            )
        fields = set(payload)
        if fields != _ENVELOPE_FIELDS:
            missing = sorted(_ENVELOPE_FIELDS - fields)
            unknown = sorted(fields - _ENVELOPE_FIELDS)
            detail = []
            if missing:
                detail.append(f"missing {missing}")
            if unknown:
                detail.append(f"unknown {unknown}")
            raise ChainError(
                f"the transaction envelope does not carry exactly the version "
                f"{ENVELOPE_VERSION} fields ({' and '.join(detail)}); every envelope field is "
                "part of the transaction id, so an extra or missing one is a different "
                "transaction rather than an ignorable decoration"
            )
        references = payload["ring_key_hashes"]
        if not isinstance(references, list):
            raise ChainError("ring_key_hashes must be a list of one reference list per input")
        raw_input_values = payload["input_values"]
        if not isinstance(raw_input_values, list):
            raise ChainError("input_values must be a list of declared input values")
        input_values = tuple(
            _wire_integer(value, "an input value") for value in raw_input_values
        )
        if not 1 <= len(input_values) <= MAX_DECODED_INPUTS:
            raise ChainError(
                f"the envelope carries {len(input_values)} inputs; a spend must carry 1.."
                f"{MAX_DECODED_INPUTS}, and the consensus limit is derived from the proof budget "
                "and checked before any proof is verified"
            )
        for value in input_values:
            if not 0 < value < MAX_ATOM:
                raise ChainError(
                    f"an input value of {value} atoms is outside (0, MAX_ATOM); value binding "
                    "is only sound below q/2 and needs a positive claim (PLAN P0-1)"
                )
        if len(references) != len(input_values):
            raise ChainError(
                "ring_key_hashes must carry one reference list per input: "
                f"{len(references)} list(s) for {len(input_values)} input(s)"
            )
        if isinstance(pool, KeyPool):
            index = pool.by_reference
        else:
            index = pool_reference_index(pool, sm)
        rings = []
        for ring_references in references:
            if not isinstance(ring_references, list):
                raise ChainError("each ring in ring_key_hashes must be a list of key references")
            if not 1 <= len(ring_references) <= DECOYS:
                raise ChainError(
                    f"a ring in ring_key_hashes must carry 1..{DECOYS} references; a valid ring "
                    f"carries exactly {DECOYS}"
                )
            rings.append(
                tuple(_ring_reference_key(reference, index, sm) for reference in ring_references)
            )
        rings = tuple(rings)
        # Local pool positions for the keys just resolved. Non-consensus: a convenience for the
        # caller, never re-derived into a transaction.
        indices = None
        if with_positions:
            if isinstance(pool, KeyPool):
                indices = tuple(
                    tuple(pool.position_of(key) for key in ring_keys) for ring_keys in rings
                )
            else:
                first: dict = {}
                for position, key in enumerate(pool):
                    first.setdefault(key, position)
                indices = tuple(tuple(first[key] for key in ring_keys) for ring_keys in rings)
        raw_outputs = payload["outputs"]
        if not isinstance(raw_outputs, list) or not 1 <= len(raw_outputs) <= MAX_DECODED_OUTPUTS:
            raise ChainError(
                f"the envelope must carry 1..{MAX_DECODED_OUTPUTS} outputs, not "
                f"{len(raw_outputs) if isinstance(raw_outputs, list) else type(raw_outputs).__name__}"
            )
        outputs = tuple(_output_from_wire(note) for note in raw_outputs)
        raw_signatures = payload["signatures"]
        if not isinstance(raw_signatures, list) or len(raw_signatures) != len(input_values):
            raise ChainError(
                "signatures must carry one encoded proof per input: "
                f"{len(raw_signatures) if isinstance(raw_signatures, list) else type(raw_signatures).__name__} "
                f"for {len(input_values)} input(s)"
            )
        signatures = tuple(
            _decode_signature(b64url_decode(blob, "a signature"), depth, rows)
            for blob in raw_signatures
        )
        raw_tags = payload["tags"]
        if not isinstance(raw_tags, list) or len(raw_tags) != len(input_values):
            raise ChainError(
                "tags must carry one tag per input: "
                f"{len(raw_tags) if isinstance(raw_tags, list) else type(raw_tags).__name__} "
                f"for {len(input_values)} input(s)"
            )
        tags = tuple(_tag_from_wire(tag) for tag in raw_tags)
        spend = T.TaggedSpend(
            anchor=hex_decode(payload["anchor"], "the anchor", length=HASH_BYTES),
            input_values=input_values,
            rings=rings,
            outputs=outputs,
            fee=_wire_integer(payload["fee"], "the fee"),
            signatures=signatures,
            tags=tags,
        )
    except (KeyError, TypeError, ValueError) as error:
        raise ChainError(str(error)) from None
    return spend, indices
