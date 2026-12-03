"""One-time addressing for the testnet wallet (C-8 / B2): the meta-address, the view key, the scan.

WHAT THIS ADDS, AND WHY IT IS NOT IN `radix_core/candidate_b/lattice/stealth.py`
----------------------------------------------------------------------------------
PLAN.md C-8 named `stealth.py` as "tested but unused", and the derivation it refers to lives in
`radix_core/candidate_b/lattice/stealth.py`::

    p = k + XOF(S)          the stealth secret
    P = A·p                 the stealth public key
    T = A'·p = T_K + A'·XOF(S)

That construction is correct and stays the one this module uses. What it does **not** provide is a
usable, published meta-address, and the interface it does provide is worse than no interface:

**THE DEFECT, STATED PLAINLY.** `radix_core...stealth.meta_address(spend_key)` returns
`{"spend": tuple(spend_key), "tag": tag_of(spend_key)}` -- it stores the **secret spend key `k`**
under the key named `"spend"`, and `sender_derive` then treats that value as a secret when it
computes `A·k`. So the object that module calls a "meta-address" is a secret-key record, not a
publishable address: anyone who receives it can derive `p = k + XOF(S)` from the same message the
sender already holds `S` in, and spend the note. Its test
`test_the_sender_never_holds_the_stealth_secret` only checks that the returned dict has no `"secret"`
key -- it never checks that the sender cannot compute the secret, and with `k` handed to it the
sender trivially can. Seven green tests therefore certify the algebra while the interface hands out
the spend key. That is worse than no module at all, because it looks finished.

This module fixes the interface rather than the algebra:

1. A **meta-address** publishes only public data: the spend public key `K = A·k`, the tag image
   `T_K = A'·k`, and an ML-KEM-768 viewing public key. No secret is in it, and there is no function
   here that accepts a spend secret from a sender.
2. The shared secret `S` is a **real KEM shared secret**, not a caller-supplied guess: the sender
   encapsulates to the recipient's viewing key. `S` is secret, so `p = k + XOF(S)` is secret, and
   a chain observer who sees `P` and the hint cannot derive it. That is the part
   `radix_core...stealth` explicitly left to a caller ("the KEM itself is not here").
3. The one-time key must be **findable** by the recipient. The sender therefore seals
   `S` to the viewing key and puts the sealed hint in the note (the `Output.hint` field). Detection
   is one ML-KEM decapsulation per (hinted note, account) and one authenticated decryption; the
   expensive ownership check -- one matrix-vector product -- runs once per claimed note and is
   cached. No proof, and no lattice multiplication, is involved in the scan itself. Numbers are in
   `SCAN COST` below and are measured by `tests/test_testnet_stealth.py`.

THE WIRE, AND WHAT IT PROMISES
------------------------------
The hint is committed to the note: `Output.encode` includes it, so the signed message,
`output_id`, the transaction id and the state root all cover it. A relay cannot strip or replace a
hint without invalidating the proof and the state root, and a node that does not understand it
computes a different message and refuses the block. See `radix_core/candidate_b/lattice/spend.py`.

WATCH-ONLY WALLETS AND WHAT A VIEW KEY IS (W-5)
-----------------------------------------------
A full wallet exports a **watch key** (`WatchKey`): the meta-address plus the ML-KEM viewing
secret, and nothing else. That pair is the smallest thing that can follow the payments to one
address. The viewing **secret alone is not enough**, and the reason is the scan itself:

* detection is `P == K + A·XOF(S)`, so the holder needs the published spend public key `K`;
* the spent check needs this note's tag `A'·(k + XOF(S))`, which is `T_K + A'·XOF(S)` -- the
  published tag image plus public arithmetic;
* without `K` and `T_K`, a holder of the viewing secret alone cannot distinguish its own notes
  from a hint that **anyone who knows the published viewing public key** can seal onto an output
  it creates. Detection without the ownership check is a balance a hostile payer can inflate.

So a watch key carries three public values and one secret, never the spend secret `k`, never the
wallet seed, and never `p = k + XOF(S)`. What it can do, and why:

* open a hint and check ownership against `K` -- the sender's own arithmetic, replayed;
* derive a received note's tag with `received_tag` as `T_K + A'·XOF(S)`. A tag is **public data**:
  it is the nullifier the spend publishes, and tag images are additive, so
  `A'·(k + delta) = A'·k + A'·delta`. This is what lets a watch-only wallet report spent and
  unspent notes exactly as the full wallet does, without ever forming `p`;
* nothing that produces a signature: a spend needs `p`, and knowing `A·p` and `A'·p` does not
  yield it without solving module-SIS. The watch key is a scanning capability (the leakage
  `PRIVACY-MODEL.md` records as G3), not a spending one.

The watch-only wallet built on this is `wallet.WatchOnlyWallet`. It is a **separate type**, not a
`Wallet` subclass: a subclass would inherit the signing methods, and a method that refuses is a
weaker guarantee than no way to hold the secret at all. `tests/test_testnet_watch_only.py` walks
the exported object graph and asserts no spend secret is reachable -- the check the earlier
`radix_core...stealth` "meta-address" never made.

WHY A WATCH-ONLY WALLET IS NOT A LIGHT CLIENT
---------------------------------------------
Detection tests every output's hint with the viewing secret, so a wallet has to see every output.
The chain never prunes outputs (ring decoys need them), and this node serves no note data to a
party that has not downloaded the ledger: there is no hint index, and no inclusion proof for
"the outputs addressed to me". A server-side scan would need the view key -- exactly the G3
disclosure. Light-client mode for *detection* therefore needs a different address scheme (a
publicly queryable filter such as a view tag, or PIR/notification) or a server that sees the view
key; neither is built. `docs/W-5-VIEW-KEYS.md` records that analysis with the measurements.

SCAN COST (measured, `tests/test_testnet_stealth.py` and `tests/bench_watch_only_scan.py`)
-------------------------------------------------------------------------------------------
* per output, no hint: one tuple comparison (legacy path), <1 us;
* per output with a hint, per account: one ML-KEM-768 **decapsulation** (0.059 ms) plus one
  AES-GCM open (0.007 ms), and -- before W-5 -- one re-derivation of the decapsulation key from
  its 64-byte seed on **every** call (0.155 ms). That derivation was 71% of a 0.221 ms filter;
  `decapsulation_key` now lets the wallet derive it once per account, making the filter 0.07 ms;
* per output with a hint that authenticates (one account): one ownership check, one
  matrix-vector product `A·delta` (~135 ms in CPython), and one tag (~33 ms). These are cached
  per note id, so a wallet scan pays them once per received note, not once per scan. A watch-only
  wallet pays the same two operations, computing the tag from public data instead of from `p`.
* A hostile party who knows the published viewing *public* key can seal bogus hints onto outputs
  it creates, which costs the recipient one ownership check each (and the attacker a transaction
  fee each). That is a liveness nuisance, not a loss of funds: the check fails, the note is
  discarded, and the failure is cached.

WHAT THIS DOES NOT HIDE
-----------------------
Amounts are public (C-1 is open). A chain observer sees that *a* stealth payment happened (the
note carries a hint) and sees the amount, the fee and the ring; it does not see which address the
note belongs to. A payer sees the address it paid, exactly as in Monero. The tag image `T_K` is
published, as `docs/DECISIONS.md` D5 specifies; the chain does not consume it today, and it does
give an observer one linear equation about a shift (`T - T_K = A'·delta`) that an unpublished
`T_K` would not. Neither this equation nor `P - K = A·delta` yields the short shift without
solving SIS, but the point is recorded rather than smoothed over.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import stealth as LATTICE
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters

from . import address as A

__all__ = [
    "CHECKSUM_BYTES",
    "HINT_BYTES",
    "HINT_VERSION",
    "META_VERSION",
    "MLKEM768_CIPHERTEXT_BYTES",
    "MLKEM768_PRIVATE_SEED_BYTES",
    "MLKEM768_PUBLIC_KEY_BYTES",
    "MetaAddress",
    "Payment",
    "StealthError",
    "WATCHKEY_VERSION",
    "WATCH_PREFIXES",
    "WatchKey",
    "claim",
    "decapsulation_key",
    "derive_view_secret",
    "is_meta_address",
    "is_watch_key",
    "make_payment",
    "meta_for",
    "open_hint",
    "open_hint_shared_secret",
    "open_hint_with_key",
    "received_tag",
    "seal_hint",
    "spend_secret",
    "tag_image",
    "view_public_key",
]


class StealthError(ValueError):
    """A meta-address, a view key or a payment is malformed.

    A `ValueError` subclass for the same reason `AddressError` is one: callers already treat
    malformed payment data as a value error, and `wallet.WalletError` re-raises this type.
    """


# ---------------------------------------------------------------- format constants
#: The meta-address format version this build writes and the only one it reads.
META_VERSION = 1
#: Every meta-address starts with a four-character network token. The three-letter network
#: prefixes are the ones `address.py` uses, plus ``m`` for "meta", so a meta-address and a plain
#: address are never confusable and a foreign-network meta-address is refused by name.
META_PREFIXES = {
    "testnet": "gramm",
    "devnet": "grmdm",
    "stagenet": "grmsm",
    "mainnet": "grmnm",
}
DEFAULT_NETWORK = A.DEFAULT_NETWORK
#: The one-character field separator, kept from the address format.
SEPARATOR = A.SEPARATOR
#: 72 bits of SHA-256, rendered as 12 unpadded base64url characters -- the same budget
#: `address.py` uses, for the same reason: a mistyped character must be caught before a payment
#: is built, and the checksum covers the network token, the version and the payload text.
CHECKSUM_BYTES = 9
_CHECKSUM_DOMAIN = b"radix/meta-address/checksum/v1"
_VERSION_CHARS = 1

#: The watch-key text format version this build writes and the only one it reads. A watch key is
#: a *different* format from a meta-address (it carries a secret), so it has its own prefix,
#: version and checksum domain: the two must never be confusable, and a bump here invalidates no
#: meta-address and no wallet file.
WATCHKEY_VERSION = 1
#: The network token for a watch key: the meta-address token with ``m`` replaced by ``w``
#: (``gramw`` for the testnet), so a watch key pasted where an address belongs is refused by name.
WATCH_PREFIXES = {
    "testnet": "gramw",
    "devnet": "grmdw",
    "stagenet": "grmsw",
    "mainnet": "grmnw",
}
_WATCH_CHECKSUM_DOMAIN = b"radix/watch-key/checksum/v1"
#: Two bytes of account index in the watch-key payload: enough for `wallet.MAX_ACCOUNTS` (1024)
#: with room, and it keeps `WatchKey.index` after a round trip so a delegated view reports the
#: same account numbers as the full wallet it came from.
_WATCH_INDEX_BYTES = 2

#: ML-KEM-768 sizes, from FIPS 203 (the values `radix_core.providers` records).
MLKEM768_PUBLIC_KEY_BYTES = 1184
MLKEM768_CIPHERTEXT_BYTES = 1088
MLKEM768_PRIVATE_SEED_BYTES = 64

#: Domain separation for the deterministic viewing-key derivation from the wallet seed.
VIEW_KEY_DOMAIN = b"radix/wallet/view-key/v1"
#: Domain separation for the hint's key/nonce derivation and authenticated encryption.
_HINT_DOMAIN = b"radix/stealth/hint/v1"
#: Version of the sealed hint layout. Bumping it is a format change; a note carrying another
#: version is not ours and is skipped by the scan rather than aborting it.
HINT_VERSION = 1
#: ``mlkem ciphertext || AES-GCM(version byte)``: 1088 + 1 + 16.
HINT_BYTES = MLKEM768_CIPHERTEXT_BYTES + 1 + 16

#: Instrumentation, in the same spirit as `ring.MUL_COUNT`: what the scan actually costs.
DECAPSULATIONS = 0


def reset_counters() -> None:
    """Reset the scan-cost counters. Instrumentation only; never used by the protocol."""
    global DECAPSULATIONS
    DECAPSULATIONS = 0


def _sm(parameters) -> SmileParameters:
    """The ring algebra for whatever parameter object the caller has.

    Mirrors `radix_core...stealth._ring`: three modules in this tree have confused
    `Parameters` (matrices) with `SmileParameters` (modulus and degree). One helper, used
    everywhere here, is the fix for that class of error rather than one instance of it.
    """
    if parameters is None:
        return SMILE
    if isinstance(parameters, SmileParameters):
        return parameters
    smile = getattr(parameters, "smile", None)
    return smile if isinstance(smile, SmileParameters) else SMILE


def _tag_rows(parameters) -> int:
    tag_matrix = getattr(parameters, "tag_matrix", ()) or ()
    return len(tag_matrix)


def _key_bytes(p: SmileParameters) -> int:
    return p.matrix_rows * p.ring_degree * 4


def _tag_bytes(p: SmileParameters, tag_rows: int) -> int:
    return tag_rows * p.ring_degree * 4


# ------------------------------------------------------------------- view keys
def derive_view_secret(seed: bytes, index: int) -> bytes:
    """The viewing secret for account `index`, derived deterministically from the wallet seed.

    Determinism is a requirement, not a convenience: a wallet restored from its mnemonic must
    derive the same viewing key, or the notes paid to it become undetectable and therefore
    unspendable. FIPS 203 defines key generation from a 64-byte seed, so the derivation is a
    domain-separated SHAKE256 expansion of the wallet seed and the account index.
    """
    if not isinstance(seed, bytes) or not seed:
        raise StealthError("a wallet seed is required to derive a viewing key")
    if type(index) is not int or index < 0:
        raise StealthError("an account index must be a non-negative integer")
    return hashlib.shake_256(
        VIEW_KEY_DOMAIN + seed + index.to_bytes(4, "little")
    ).digest(MLKEM768_PRIVATE_SEED_BYTES)


def view_public_key(secret: bytes) -> bytes:
    """The ML-KEM-768 viewing public key for a 64-byte FIPS 203 seed."""
    if not isinstance(secret, bytes) or len(secret) != MLKEM768_PRIVATE_SEED_BYTES:
        raise StealthError(
            f"a viewing secret must be the {MLKEM768_PRIVATE_SEED_BYTES}-byte FIPS 203 seed"
        )
    try:
        return MLKEM768PrivateKey.from_seed_bytes(secret).public_key().public_bytes_raw()
    except ValueError:
        raise StealthError("the viewing secret is rejected by the ML-KEM-768 backend") from None


def view_public_key(secret: bytes) -> bytes:
    """The ML-KEM-768 viewing public key for a 64-byte FIPS 203 seed."""
    return decapsulation_key(secret).public_key().public_bytes_raw()


def decapsulation_key(view_secret: bytes) -> MLKEM768PrivateKey:
    """The ML-KEM-768 decapsulation key for a viewing secret, or raise `StealthError`.

    Why this is a public step and not a detail inside `open_hint`: deriving the key from its
    64-byte seed costs **0.155 ms measured**, against 0.059 ms to decapsulate and 0.007 ms to open
    the sealed hint. A scan calls the filter once per (hinted output, account), so re-deriving it
    each time was 71% of a 0.221 ms filter. `wallet.Account.view_key` derives it once per account
    and calls `open_hint_with_key`, which measures 0.07 ms per hinted output per account.

    Holding this object is exactly the capability of holding the viewing secret -- nothing more.
    It cannot spend, and it is what a watch-only wallet keeps instead of `view_secret`+re-derive.
    """
    if not isinstance(view_secret, bytes) or len(view_secret) != MLKEM768_PRIVATE_SEED_BYTES:
        raise StealthError(
            f"a viewing secret must be the {MLKEM768_PRIVATE_SEED_BYTES}-byte FIPS 203 seed"
        )
    try:
        return MLKEM768PrivateKey.from_seed_bytes(view_secret)
    except ValueError:
        raise StealthError("the viewing secret is rejected by the ML-KEM-768 backend") from None


# ----------------------------------------------------------------- meta-address
def is_meta_address(text: object) -> bool:
    """Whether `text` claims to be a meta-address rather than a plain address.

    A prefix test only: `MetaAddress.parse` validates everything else. It exists so the wallet can
    choose the payment path without guessing, and it is deliberately cheap because it is on the
    send path before any expensive work.
    """
    if not isinstance(text, str):
        return False
    for prefix in META_PREFIXES.values():
        if text.startswith(prefix + SEPARATOR):
            return True
    return False


def is_watch_key(text: object) -> bool:
    """Whether `text` claims to be a watch-key export rather than an address (prefix only).

    The counterpart of `is_meta_address` for the W-5 format. A caller that accepts either -- a CLI
    `--watch-only <text-or-file>`, say -- can route on this instead of guessing from the parse
    error. The two prefix sets are disjoint, so a meta-address is never mistaken for a watch key
    or the reverse; `WatchKey.parse` still validates version, length and checksum.
    """
    if not isinstance(text, str):
        return False
    for prefix in WATCH_PREFIXES.values():
        if text.startswith(prefix + SEPARATOR):
            return True
    return False


def _checksum_text(domain: bytes, prefix: str, version: int, payload_text: str) -> str:
    """The trailing checksum for a text key format, over domain, prefix, version and payload.

    The domain separates a meta-address from a watch key: the two formats carry different
    payloads, and a checksum that ignored the domain would let a string from one be mistaken for
    the other for long enough to try to parse it.
    """
    material = (
        domain
        + b"\x00"
        + prefix.encode("ascii")
        + b"\x00"
        + bytes((version,))
        + payload_text.encode("ascii")
    )
    return A.encode_body(hashlib.sha256(material).digest()[:CHECKSUM_BYTES])


def _meta_checksum_text(network: str, version: int, payload_text: str) -> str:
    return _checksum_text(_CHECKSUM_DOMAIN, META_PREFIXES[network], version, payload_text)


def _watch_checksum_text(network: str, version: int, payload_text: str) -> str:
    return _checksum_text(_WATCH_CHECKSUM_DOMAIN, WATCH_PREFIXES[network], version, payload_text)


def _canonical_body_length(byte_length: int) -> int:
    """Characters in the unpadded base64url encoding of `byte_length` bytes.

    Same rule as `address._canonical_body_length`; restated here because that helper is private
    to the address module and this module must not depend on a private name.
    """
    return (byte_length * 4 + 2) // 3


def _meta_length(p: SmileParameters, tag_rows: int) -> int:
    payload = _key_bytes(p) + _tag_bytes(p, tag_rows) + MLKEM768_PUBLIC_KEY_BYTES
    return (
        len("gramm")
        + len(SEPARATOR)
        + _VERSION_CHARS
        + _canonical_body_length(payload)
        + A.CHECKSUM_CHARS
    )


def _keys_blob(spend_public, tag_image, p: SmileParameters, tag_rows: int, what: str) -> bytes:
    """The encoded key material a meta-address (and a watch key) carries: `K || T_K`.

    One encoder for both formats, so a meta-address and the watch key exported from it cannot
    disagree about how a public key is spelled.
    """
    if not isinstance(spend_public, tuple) or not spend_public:
        raise StealthError(f"a {what} needs a spend public key")
    if not isinstance(tag_image, tuple) or not tag_image:
        raise StealthError(f"a {what} needs a tag image")
    try:
        blob = b"".join(ring.encode(poly, p) for poly in spend_public)
        blob += b"".join(ring.encode(poly, p) for poly in tag_image)
    except (TypeError, ValueError) as error:
        raise StealthError(f"cannot encode that {what}: {error}") from None
    if len(blob) != _key_bytes(p) + _tag_bytes(p, tag_rows):
        raise StealthError(f"the {what} key material has the wrong length")
    return blob


def _watch_length(p: SmileParameters, tag_rows: int) -> int:
    payload = (
        _WATCH_INDEX_BYTES
        + _key_bytes(p)
        + _tag_bytes(p, tag_rows)
        + MLKEM768_PUBLIC_KEY_BYTES
        + MLKEM768_PRIVATE_SEED_BYTES
    )
    return (
        len("gramw")
        + len(SEPARATOR)
        + _VERSION_CHARS
        + _canonical_body_length(payload)
        + A.CHECKSUM_CHARS
    )


@dataclass(frozen=True)
class MetaAddress:
    """What a recipient publishes: the spend public key, its tag image and a viewing public key.

    Public data only. `spend_public` is `K = A·k` -- NOT `k`; the difference from
    `radix_core...stealth.meta_address` is the entire point of this module.
    """

    spend_public: tuple
    tag_image: tuple
    view_public: bytes
    network: str = DEFAULT_NETWORK
    version: int = META_VERSION

    def __post_init__(self) -> None:
        if self.network not in META_PREFIXES:
            raise StealthError(
                f"unknown network {self.network!r}; known networks are "
                + ", ".join(sorted(META_PREFIXES))
            )
        if self.version != META_VERSION:
            raise StealthError(f"unsupported meta-address version {self.version}")
        if not isinstance(self.spend_public, tuple) or not self.spend_public:
            raise StealthError("a meta-address needs a spend public key")
        if not isinstance(self.tag_image, tuple) or not self.tag_image:
            raise StealthError("a meta-address needs a tag image")
        if (
            not isinstance(self.view_public, bytes)
            or len(self.view_public) != MLKEM768_PUBLIC_KEY_BYTES
        ):
            raise StealthError(
                f"a viewing public key must be exactly {MLKEM768_PUBLIC_KEY_BYTES} bytes"
            )

    def encode(self, parameters=None) -> str:
        """The canonical string: network token, version, base64url payload, checksum."""
        p = _sm(parameters)
        tag_rows = len(self.tag_image)
        if tag_rows < 1:
            raise StealthError("a meta-address needs at least one tag-image row")
        blob = _keys_blob(self.spend_public, self.tag_image, p, tag_rows, "meta-address")
        if not isinstance(self.view_public, bytes) or len(self.view_public) != MLKEM768_PUBLIC_KEY_BYTES:
            raise StealthError(
                f"a viewing public key must be exactly {MLKEM768_PUBLIC_KEY_BYTES} bytes"
            )
        blob += self.view_public
        payload = A.encode_body(blob)
        return (
            META_PREFIXES[self.network]
            + SEPARATOR
            + str(self.version)
            + payload
            + _meta_checksum_text(self.network, self.version, payload)
        )

    @classmethod
    def parse(cls, text: str, parameters=None, network: str | None = None) -> "MetaAddress":
        """Validate a meta-address and return it, or raise `StealthError`.

        Validation order is deliberate, because the message is part of the feature: network token,
        strict total length, version byte, checksum, canonical payload, key encoding. A mistyped
        character is caught by the checksum before any key is decoded, exactly as `address.py`
        does for plain addresses.
        """
        p = _sm(parameters)
        tag_rows = _tag_rows(parameters)
        if tag_rows < 1:
            raise StealthError("these parameters have no tag matrix, so they define no meta-address")
        expected_network = DEFAULT_NETWORK if network is None else network
        if expected_network not in META_PREFIXES:
            raise StealthError(f"unknown network {expected_network!r}")
        if not isinstance(text, str):
            raise StealthError(f"a meta-address must be a string, not {type(text).__name__}")
        if not text:
            raise StealthError("a meta-address must not be empty")
        if not text.isascii():
            raise StealthError("a meta-address must be ASCII")

        separator_at = text.find(SEPARATOR)
        if separator_at < 0:
            raise StealthError("not a meta-address: it has no '<network>1' prefix")
        prefix = text[:separator_at]
        if prefix not in META_PREFIXES.values():
            raise StealthError(
                f"not a meta-address: unknown network token {prefix!r}; known tokens are "
                + ", ".join(sorted(prefix + SEPARATOR for prefix in META_PREFIXES.values()))
            )
        address_network = next(
            name for name, value in META_PREFIXES.items() if value == prefix
        )
        if address_network != expected_network:
            raise StealthError(
                f"this is a {address_network} meta-address; this wallet is on {expected_network}"
            )

        expected_total = _meta_length(p, tag_rows)
        if len(text) != expected_total:
            raise StealthError(
                f"a meta-address must be exactly {expected_total} characters, but this one is "
                f"{len(text)}; it is not truncated or padded, so this is a copy error"
            )

        rest = text[separator_at + 1 :]
        version_text = rest[:_VERSION_CHARS]
        if not version_text.isdigit():
            raise StealthError("a meta-address's version must be one decimal digit")
        version = int(version_text)
        if version != META_VERSION:
            raise StealthError(
                f"unsupported meta-address version {version}; this build reads version "
                f"{META_VERSION}"
            )

        payload_chars = _canonical_body_length(
            _key_bytes(p) + _tag_bytes(p, tag_rows) + MLKEM768_PUBLIC_KEY_BYTES
        )
        payload_text = rest[_VERSION_CHARS : _VERSION_CHARS + payload_chars]
        supplied = rest[_VERSION_CHARS + payload_chars :]
        if supplied != _meta_checksum_text(expected_network, version, payload_text):
            raise StealthError(
                "meta-address checksum mismatch: a character was mistyped or the address is "
                "corrupted. Ask the recipient to send it again"
            )

        blob = A.decode_body(payload_text)
        key_bytes = _key_bytes(p)
        tag_bytes = _tag_bytes(p, tag_rows)
        if len(blob) != key_bytes + tag_bytes + MLKEM768_PUBLIC_KEY_BYTES:
            raise StealthError("a meta-address payload has the wrong length")
        try:
            spend_public = tuple(
                ring.decode(blob[index * p.ring_degree * 4 : (index + 1) * p.ring_degree * 4], p)
                for index in range(p.matrix_rows)
            )
            tag_blob = blob[key_bytes : key_bytes + tag_bytes]
            tag_image = tuple(
                ring.decode(tag_blob[index * p.ring_degree * 4 : (index + 1) * p.ring_degree * 4], p)
                for index in range(tag_rows)
            )
        except (TypeError, ValueError) as error:
            raise StealthError(f"a meta-address does not encode valid keys: {error}") from None
        view_public = blob[key_bytes + tag_bytes :]
        try:
            MLKEM768PublicKey.from_public_bytes(view_public)
        except ValueError:
            raise StealthError(
                "a meta-address does not carry a valid ML-KEM-768 viewing public key"
            ) from None
        return cls(
            spend_public=spend_public,
            tag_image=tag_image,
            view_public=view_public,
            network=expected_network,
            version=version,
        )


@dataclass(frozen=True, slots=True)
class WatchKey:
    """A full wallet's **viewing capability** for one account: meta-address + viewing secret.

    This is what `wallet.Wallet.export_watch_key` hands out, and it is deliberately the *smallest*
    pair that can follow one address's payments:

    * `meta` -- public data only (`K = A·k`, `T_K = A'·k`, the ML-KEM viewing public key);
    * `view_secret` -- the 64-byte FIPS 203 seed of the ML-KEM viewing keypair.

    There is no field that can hold `k`, the wallet seed, or `p = k + XOF(S)`, and `slots=True`
    means no attribute can be attached to the object later. The class has no `sign`, no
    `spend_secret`, and no conversion back to a `Wallet`; the boundary is the type, not a flag.

    What it reveals: every payment ever made to this address, and its value (amounts are public,
    C-1). That is `PRIVACY-MODEL.md` G3, the same leakage Monero accepts for a view key. What it
    does not reveal: who can spend, because it cannot spend.

    `encode` renders this as a text key (``gramw1...``) so an operator can hand a view key to an
    accountant. **That string IS the capability** -- it can identify and link every payment to the
    address -- so it must be stored and transmitted as a secret. The ML-KEM *private* half is in
    it; the spend key is not.
    """

    meta: MetaAddress
    view_secret: bytes = field(repr=False)
    index: int = 0
    version: int = WATCHKEY_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.meta, MetaAddress):
            raise StealthError("a watch key needs a parsed meta-address")
        if not isinstance(self.view_secret, bytes) or len(
            self.view_secret
        ) != MLKEM768_PRIVATE_SEED_BYTES:
            raise StealthError(
                f"a viewing secret must be the {MLKEM768_PRIVATE_SEED_BYTES}-byte FIPS 203 seed"
            )
        if type(self.index) is not int or not 0 <= self.index < (1 << (8 * _WATCH_INDEX_BYTES)):
            raise StealthError(
                f"a watch key's account index must be an integer in "
                f"[0, {1 << (8 * _WATCH_INDEX_BYTES)}), not {self.index!r}"
            )
        if self.version != WATCHKEY_VERSION:
            raise StealthError(f"unsupported watch-key version {self.version}")
        # The pairing check is not cosmetic: a watch key whose viewing secret does not open the
        # meta-address's viewing key would scan forever and find nothing, which is the wrong-phrase
        # failure mode W-6 rebuilt the restore path to refuse. It costs one ML-KEM key derivation
        # (~0.24 ms measured) and turns a silent empty wallet into a named error.
        if view_public_key(self.view_secret) != self.meta.view_public:
            raise StealthError(
                "this viewing secret does not match the meta-address's viewing public key, so "
                "this watch key could never open its own payments; it was not exported from that "
                "address"
            )

    @property
    def network(self) -> str:
        return self.meta.network

    @property
    def spend_public(self) -> tuple:
        """`K = A·k`: the public spend key. Present so the ownership check can be made."""
        return self.meta.spend_public

    @property
    def tag_image(self) -> tuple:
        """`T_K = A'·k`: public, and what makes a received note's tag derivable without `k`."""
        return self.meta.tag_image

    @property
    def view_public(self) -> bytes:
        return self.meta.view_public

    def receiving_address(self, parameters=None) -> str:
        """The meta-address to publish for this account (the address being watched)."""
        return self.meta.encode(parameters)

    def encode(self, parameters=None) -> str:
        """The canonical watch-key string: ``gramw1<payload><checksum>``.

        Payload: 2-byte account index, then `K || T_K || ML-KEM viewing public key`, then the
        64-byte viewing secret. The format is versioned and checksummed separately from a
        meta-address, so a watch key can never be mistaken for an address (or vice versa) and a
        mistyped character is refused before any key is decoded.
        """
        p = _sm(parameters)
        tag_rows = len(self.meta.tag_image)
        if tag_rows < 1:
            raise StealthError("a watch key needs at least one tag-image row")
        if not isinstance(self.meta.view_public, bytes) or len(
            self.meta.view_public
        ) != MLKEM768_PUBLIC_KEY_BYTES:
            raise StealthError(
                f"a viewing public key must be exactly {MLKEM768_PUBLIC_KEY_BYTES} bytes"
            )
        blob = (
            self.index.to_bytes(_WATCH_INDEX_BYTES, "little")
            + _keys_blob(self.meta.spend_public, self.meta.tag_image, p, tag_rows, "watch key")
            + self.meta.view_public
            + self.view_secret
        )
        expected_bytes = (
            _WATCH_INDEX_BYTES
            + _key_bytes(p)
            + _tag_bytes(p, tag_rows)
            + MLKEM768_PUBLIC_KEY_BYTES
            + MLKEM768_PRIVATE_SEED_BYTES
        )
        if len(blob) != expected_bytes:
            raise StealthError("the watch-key payload has the wrong length")
        payload = A.encode_body(blob)
        return (
            WATCH_PREFIXES[self.network]
            + SEPARATOR
            + str(self.version)
            + payload
            + _watch_checksum_text(self.network, self.version, payload)
        )

    @classmethod
    def parse(cls, text: str, parameters=None, network: str | None = None) -> "WatchKey":
        """Validate a watch-key string and return it, or raise `StealthError`.

        Same validation order as `MetaAddress.parse` -- network token, exact total length, version,
        checksum, canonical payload, key encodings -- plus the pairing check in `__post_init__`
        that the viewing secret really opens the published viewing public key.
        """
        p = _sm(parameters)
        tag_rows = _tag_rows(parameters)
        if tag_rows < 1:
            raise StealthError("these parameters have no tag matrix, so they define no watch key")
        expected_network = DEFAULT_NETWORK if network is None else network
        if expected_network not in WATCH_PREFIXES:
            raise StealthError(f"unknown network {expected_network!r}")
        if not isinstance(text, str):
            raise StealthError(f"a watch key must be a string, not {type(text).__name__}")
        if not text:
            raise StealthError("a watch key must not be empty")
        if not text.isascii():
            raise StealthError("a watch key must be ASCII")

        separator_at = text.find(SEPARATOR)
        if separator_at < 0:
            raise StealthError("not a watch key: it has no '<network>1' prefix")
        prefix = text[:separator_at]
        if prefix not in WATCH_PREFIXES.values():
            raise StealthError(
                f"not a watch key: unknown network token {prefix!r}; known tokens are "
                + ", ".join(sorted(token + SEPARATOR for token in WATCH_PREFIXES.values()))
            )
        key_network = next(name for name, token in WATCH_PREFIXES.items() if token == prefix)
        if key_network != expected_network:
            raise StealthError(
                f"this is a {key_network} watch key; this wallet is on {expected_network}"
            )

        expected_total = _watch_length(p, tag_rows)
        if len(text) != expected_total:
            raise StealthError(
                f"a watch key must be exactly {expected_total} characters, but this one is "
                f"{len(text)}; it is not truncated or padded, so this is a copy error"
            )

        rest = text[separator_at + 1 :]
        version_text = rest[:_VERSION_CHARS]
        if not version_text.isdigit():
            raise StealthError("a watch key's version must be one decimal digit")
        version = int(version_text)
        if version != WATCHKEY_VERSION:
            raise StealthError(
                f"unsupported watch-key version {version}; this build reads version "
                f"{WATCHKEY_VERSION}"
            )

        key_bytes = _key_bytes(p)
        tag_bytes = _tag_bytes(p, tag_rows)
        payload_bytes = (
            _WATCH_INDEX_BYTES
            + key_bytes
            + tag_bytes
            + MLKEM768_PUBLIC_KEY_BYTES
            + MLKEM768_PRIVATE_SEED_BYTES
        )
        payload_chars = _canonical_body_length(payload_bytes)
        payload_text = rest[_VERSION_CHARS : _VERSION_CHARS + payload_chars]
        supplied = rest[_VERSION_CHARS + payload_chars :]
        if supplied != _watch_checksum_text(expected_network, version, payload_text):
            raise StealthError(
                "watch-key checksum mismatch: a character was mistyped or the key is corrupted. "
                "Ask for the export again"
            )

        try:
            blob = A.decode_body(payload_text)
        except A.AddressError as error:
            raise StealthError(f"a watch key payload is not valid base64url: {error}") from None
        if len(blob) != payload_bytes:
            raise StealthError("a watch-key payload has the wrong length")
        index = int.from_bytes(blob[:_WATCH_INDEX_BYTES], "little")
        keys_end = _WATCH_INDEX_BYTES + key_bytes + tag_bytes
        keys_blob = blob[_WATCH_INDEX_BYTES:keys_end]
        try:
            spend_public = tuple(
                ring.decode(
                    keys_blob[position * p.ring_degree * 4 : (position + 1) * p.ring_degree * 4], p
                )
                for position in range(p.matrix_rows)
            )
            tag_blob = keys_blob[key_bytes:]
            tag_image = tuple(
                ring.decode(
                    tag_blob[position * p.ring_degree * 4 : (position + 1) * p.ring_degree * 4], p
                )
                for position in range(tag_rows)
            )
        except (TypeError, ValueError) as error:
            raise StealthError(f"a watch key does not encode valid keys: {error}") from None
        view_public = blob[keys_end : keys_end + MLKEM768_PUBLIC_KEY_BYTES]
        view_secret = blob[keys_end + MLKEM768_PUBLIC_KEY_BYTES :]
        if len(view_public) != MLKEM768_PUBLIC_KEY_BYTES or len(view_secret) != (
            MLKEM768_PRIVATE_SEED_BYTES
        ):
            raise StealthError("a watch-key payload has the wrong length")
        try:
            MLKEM768PublicKey.from_public_bytes(view_public)
        except ValueError:
            raise StealthError(
                "a watch key does not carry a valid ML-KEM-768 viewing public key"
            ) from None
        return cls(
            meta=MetaAddress(
                spend_public=spend_public,
                tag_image=tag_image,
                view_public=view_public,
                network=expected_network,
                version=META_VERSION,
            ),
            view_secret=view_secret,
            index=index,
            version=version,
        )


def tag_image(spend_secret: tuple, parameters=None) -> tuple:
    """`T_K = A'·k`, the tag image a meta-address publishes."""
    lattice = _lattice_parameters(parameters)
    return LATTICE.tag_of(spend_secret, lattice)


def meta_for(
    spend_secret: tuple,
    view_public: bytes,
    parameters=None,
    network: str = DEFAULT_NETWORK,
    spend_public: tuple | None = None,
) -> MetaAddress:
    """Build the meta-address for a spend keypair and a viewing public key.

    The spend **public** key is derived here unless the caller already holds it (`spend_public`),
    which a wallet does: `A·k` is its account key, and recomputing it is a matrix-vector product
    (~130 ms). The spend secret never leaves this function either way.
    """
    lattice = _lattice_parameters(parameters)
    p = _sm(parameters)
    public = LATTICE.public_of(spend_secret, lattice) if spend_public is None else tuple(spend_public)
    if len(public) != p.matrix_rows:
        raise StealthError("the spend public key has the wrong number of polynomials")
    return MetaAddress(
        spend_public=public,
        tag_image=LATTICE.tag_of(spend_secret, lattice),
        view_public=view_public,
        network=network,
    )


def _lattice_parameters(parameters):
    """The parameter object `radix_core...stealth` wants: `A` and `A'` live on `Parameters`."""
    if parameters is None:
        raise StealthError("ring parameters (with A and A') are required")
    if _tag_rows(parameters) < 1:
        raise StealthError("these parameters have no tag matrix, so they define no stealth keys")
    return parameters


# --------------------------------------------------------------------- hint
def seal_hint(ciphertext: bytes, shared_secret: bytes) -> bytes:
    """Seal the shared secret to the recipient as ``ct || AEAD(version byte)``.

    The key and nonce are derived from the KEM shared secret and the ciphertext, so they are
    unique per encapsulation without a nonce registry: `S` is fresh for every payment and is
    never reused. The AEAD is the scan's cheap filter -- a note encrypted to someone else's
    viewing key fails it instead of costing a matrix-vector product.
    """
    if not isinstance(ciphertext, bytes) or len(ciphertext) != MLKEM768_CIPHERTEXT_BYTES:
        raise StealthError("an ML-KEM-768 ciphertext must be exactly 1088 bytes")
    if not isinstance(shared_secret, bytes) or not shared_secret:
        raise StealthError("a shared secret is required")
    key = hashlib.shake_256(
        _HINT_DOMAIN + b"/key" + shared_secret + ciphertext
    ).digest(32)
    nonce = hashlib.shake_256(
        _HINT_DOMAIN + b"/nonce" + shared_secret + ciphertext
    ).digest(12)
    sealed = AESGCM(key).encrypt(nonce, bytes((HINT_VERSION,)), ciphertext + _HINT_DOMAIN)
    return ciphertext + sealed


def open_hint_with_key(private_key: MLKEM768PrivateKey, hint: bytes) -> bytes | None:
    """`open_hint_shared_secret` for a decapsulation key that has already been derived.

    This is the scan's cheap filter in its reusable form: the wallet derives the ML-KEM key once
    per account (`decapsulation_key`) and calls this per hinted output, which measures 0.07 ms
    instead of 0.221 ms because the 0.155 ms seed-to-key derivation is not repeated.

    A wrong key, a foreign hint version, a malformed length or a bad tag are all "not ours" and
    return `None`; only a wrong argument type is an error, because that is a caller defect and
    not hostile note data.
    """
    global DECAPSULATIONS
    if not isinstance(private_key, MLKEM768PrivateKey):
        raise StealthError(
            "open_hint_with_key needs an ML-KEM-768 decapsulation key; derive it with "
            "decapsulation_key(view_secret)"
        )
    if not isinstance(hint, bytes) or len(hint) != HINT_BYTES:
        return None
    ciphertext = hint[:MLKEM768_CIPHERTEXT_BYTES]
    sealed = hint[MLKEM768_CIPHERTEXT_BYTES:]
    DECAPSULATIONS += 1
    try:
        shared = private_key.decapsulate(ciphertext)
    except ValueError:
        # A ciphertext the backend refuses is attacker-supplied note data, not an infrastructure
        # fault: it is simply not ours, and a scan must not abort because of it.
        return None
    key = hashlib.shake_256(_HINT_DOMAIN + b"/key" + shared + ciphertext).digest(32)
    nonce = hashlib.shake_256(_HINT_DOMAIN + b"/nonce" + shared + ciphertext).digest(12)
    try:
        plaintext = AESGCM(key).decrypt(nonce, sealed, ciphertext + _HINT_DOMAIN)
    except InvalidTag:
        return None
    if plaintext != bytes((HINT_VERSION,)):
        return None
    return shared


def open_hint_shared_secret(view_secret: bytes, hint: bytes) -> bytes | None:
    """The shared secret sealed in `hint`, or `None` if this hint is not for this viewing key.

    Never raises on hostile note data: a wrong viewing key (ML-KEM implicit rejection), a foreign
    hint version, a malformed length or a bad tag are all "not ours". `None` is the expected scan
    result for a non-recipient, and treating it as an error would let any payer halt a wallet.

    One-shot form: it derives the decapsulation key from the seed every call. A scan loops over
    (hinted output, account), so it derives the key once per account and calls
    `open_hint_with_key` instead; this function is the convenient, correct entry point for a
    caller that holds only the seed, and it is the one the tests pin.
    """
    return open_hint_with_key(decapsulation_key(view_secret), hint)


def open_hint(view_secret: bytes, hint: bytes) -> bytes | None:
    """Alias kept for readability at scan sites: the shared secret, or `None`."""
    return open_hint_shared_secret(view_secret, hint)


# -------------------------------------------------------------------- payment
@dataclass(frozen=True)
class Payment:
    """One fresh one-time key, its future tag, and the hint that makes it findable.

    `public` is the note key; `hint` goes in `Output.hint`; `tag` is what the recipient will
    reveal when spending, computed from public data plus the shift (it is not used by this chain
    yet -- the recipient's signature produces the tag from the same witness).
    """

    public: tuple
    tag: tuple
    hint: bytes
    #: The KEM shared secret. The sender needs it to derive the shift; it is secret material and
    #: is kept out of `repr` so a log line cannot leak it.
    shared_secret: bytes = field(default=b"", repr=False)


def make_payment(meta: MetaAddress, parameters=None) -> Payment:
    """Derive one one-time key for `meta`.

    The sender does exactly what the construction says and no more: encapsulate to the viewing
    key, derive the short shift from the shared secret, add the shift's public image to the spend
    public key, and add its tag image to the published tag image. It never holds `k`, so it cannot
    form `p = k + XOF(S)`; only `S` is transmitted, sealed, to the recipient.
    """
    if not isinstance(meta, MetaAddress):
        raise StealthError("a payment needs a parsed meta-address")
    lattice = _lattice_parameters(parameters)
    p = _sm(parameters)
    if len(meta.spend_public) != p.matrix_rows or len(meta.tag_image) != _tag_rows(parameters):
        raise StealthError("the meta-address key material does not match these parameters")
    try:
        imported = MLKEM768PublicKey.from_public_bytes(meta.view_public)
        shared_secret, ciphertext = imported.encapsulate()
    except ValueError:
        raise StealthError("the meta-address's viewing public key is invalid") from None
    shift = LATTICE.short_shift(shared_secret, lattice)
    shift_public = LATTICE.public_of(shift, lattice)
    shift_tag = LATTICE.tag_of(shift, lattice)
    public = tuple(ring.add(a, b, p) for a, b in zip(meta.spend_public, shift_public))
    tag = tuple(ring.add(a, b, p) for a, b in zip(meta.tag_image, shift_tag))
    return Payment(
        public=public,
        tag=tag,
        hint=seal_hint(ciphertext, shared_secret),
        shared_secret=shared_secret,
    )


# ------------------------------------------------------------------ recipient
def claim(account_public: tuple, payment_public: tuple, shared_secret: bytes, parameters=None) -> bool:
    """Whether `payment_public` is `account_public + A·XOF(S)` for the sealed secret `S`.

    This is the ownership check, and it is the only lattice arithmetic in a scan: one
    matrix-vector product (~130 ms in CPython). It is needed because anyone who knows a published
    viewing *public* key can seal a hint onto an output it creates; without this check the wallet
    would show a note it cannot spend. It runs once per claimed note and is cached by the wallet.
    """
    lattice = _lattice_parameters(parameters)
    p = _sm(parameters)
    if len(account_public) != p.matrix_rows or len(payment_public) != p.matrix_rows:
        return False
    try:
        shift = LATTICE.short_shift(shared_secret, lattice)
        shift_public = LATTICE.public_of(shift, lattice)
    except (LATTICE.StealthError, TypeError, ValueError):
        return False
    if len(shift_public) != len(payment_public):
        return False
    expected = tuple(ring.add(a, b, p) for a, b in zip(account_public, shift_public))
    return expected == tuple(payment_public)


def spend_secret(account_secret: tuple, shared_secret: bytes, parameters=None) -> tuple:
    """`p = k + XOF(S)`, the one-time secret the recipient signs with."""
    lattice = _lattice_parameters(parameters)
    return LATTICE.recipient_derive(account_secret, shared_secret, lattice)


def received_tag(tag_image: tuple, shared_secret: bytes, parameters=None) -> tuple:
    """`A'·p` without `p`: the tag of a received note, from published data plus the shift.

    This is the fact that makes a watch-only wallet possible, and it is pure public arithmetic:

        A'·(k + XOF(S)) = A'·k + A'·XOF(S) = T_K + A'·delta

    `T_K` is published in the meta-address and `delta` comes from the shared secret the hint
    already delivered, so nothing here needs the spend key. It is **not a capability**: a tag is
    the nullifier a spend publishes (it is in the transaction envelope and in `chain.spent_tags`),
    so deriving it reveals nothing a chain observer does not get when the note is spent. What it
    DOES do is let a watch-only wallet tell a received note from a spent one, so its balance is
    the real unspent balance rather than a lifetime total of incoming payments.

    It does not produce `p`: that needs `k`, and `A'·p` together with `A·p` does not determine it
    without solving module-SIS for the shift.
    """
    lattice = _lattice_parameters(parameters)
    p = _sm(parameters)
    tag_rows = _tag_rows(parameters)
    if not isinstance(tag_image, tuple) or len(tag_image) != tag_rows:
        raise StealthError(f"a tag image must be exactly {tag_rows} polynomial(s) for these parameters")
    if not isinstance(shared_secret, bytes) or not shared_secret:
        raise StealthError("a shared secret is required to derive a note's tag")
    shift = LATTICE.short_shift(shared_secret, lattice)
    shift_tag = LATTICE.tag_of(shift, lattice)
    return tuple(ring.add(a, b, p) for a, b in zip(tag_image, shift_tag))
