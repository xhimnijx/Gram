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

SCAN COST (measured, `tests/test_testnet_stealth.py`)
-----------------------------------------------------
* per output, no hint: one tuple comparison (legacy path), ~1 us;
* per output with a hint, per account: one ML-KEM-768 decapsulation (~0.2 ms) plus one AES-GCM
  open (~5 us) -- the authenticated hint is a cheap filter;
* per output with a hint that authenticates (one account): one ownership check, one
  matrix-vector product `A·delta` (~130 ms in CPython), and one tag `A'·p` (~32 ms). These are
  cached per note id, so a wallet scan pays them once per received note, not once per scan.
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
    "claim",
    "derive_view_secret",
    "is_meta_address",
    "make_payment",
    "meta_for",
    "open_hint",
    "open_hint_shared_secret",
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
    "testnet": "rtxm",
    "devnet": "rdvm",
    "stagenet": "rstm",
    "mainnet": "rmnm",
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


def _meta_checksum_text(network: str, version: int, payload_text: str) -> str:
    prefix = META_PREFIXES[network]
    material = (
        _CHECKSUM_DOMAIN
        + b"\x00"
        + prefix.encode("ascii")
        + b"\x00"
        + bytes((version,))
        + payload_text.encode("ascii")
    )
    return A.encode_body(hashlib.sha256(material).digest()[:CHECKSUM_BYTES])


def _canonical_body_length(byte_length: int) -> int:
    """Characters in the unpadded base64url encoding of `byte_length` bytes.

    Same rule as `address._canonical_body_length`; restated here because that helper is private
    to the address module and this module must not depend on a private name.
    """
    return (byte_length * 4 + 2) // 3


def _meta_length(p: SmileParameters, tag_rows: int) -> int:
    payload = _key_bytes(p) + _tag_bytes(p, tag_rows) + MLKEM768_PUBLIC_KEY_BYTES
    return (
        len("rtxm")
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
        try:
            blob = b"".join(ring.encode(poly, p) for poly in self.spend_public)
            blob += b"".join(ring.encode(poly, p) for poly in self.tag_image)
        except (TypeError, ValueError) as error:
            raise StealthError(f"cannot encode that meta-address: {error}") from None
        if len(blob) != _key_bytes(p) + _tag_bytes(p, tag_rows):
            raise StealthError("the meta-address key material has the wrong length")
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


def open_hint_shared_secret(view_secret: bytes, hint: bytes) -> bytes | None:
    """The shared secret sealed in `hint`, or `None` if this hint is not for this viewing key.

    Never raises on hostile note data: a wrong viewing key (ML-KEM implicit rejection), a foreign
    hint version, a malformed length or a bad tag are all "not ours". `None` is the expected scan
    result for a non-recipient, and treating it as an error would let any payer halt a wallet.
    """
    global DECAPSULATIONS
    if not isinstance(view_secret, bytes) or len(view_secret) != MLKEM768_PRIVATE_SEED_BYTES:
        raise StealthError(
            f"a viewing secret must be the {MLKEM768_PRIVATE_SEED_BYTES}-byte FIPS 203 seed"
        )
    if not isinstance(hint, bytes) or len(hint) != HINT_BYTES:
        return None
    ciphertext = hint[:MLKEM768_CIPHERTEXT_BYTES]
    sealed = hint[MLKEM768_CIPHERTEXT_BYTES:]
    try:
        private = MLKEM768PrivateKey.from_seed_bytes(view_secret)
    except ValueError:
        raise StealthError("the viewing secret is rejected by the ML-KEM-768 backend") from None
    DECAPSULATIONS += 1
    try:
        shared = private.decapsulate(ciphertext)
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
