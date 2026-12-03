"""Client-side verification of Gram payment addresses.

The SDK does **not** derive addresses: deriving one needs the lattice keypair and,
for a meta-address, a freshly generated ML-KEM viewing key. That is the node's
wallet operation (``GET /rpc/v1/accounts`` returns the addresses it publishes).
What the SDK can and should do is verify an address **before** it is handed to
``POST /rpc/v1/send``, so a mistyped character is a fast local error instead of a
minute of signing followed by a refusal.

Two address formats exist, and they are not interchangeable:

``gram1...`` (payment address, 2748 characters)
    <network prefix> "1" <version digit> <payload> <checksum>, where the payload is
    2048 bytes (4 x 128 ring coefficients, 4 bytes each) rendered as 2731
    canonical unpadded base64url characters. Paying it works and is linkable:
    every payment to it is attributable on-chain.

``gramm1...`` (meta-address, 5010 characters)
    The address a wallet publishes. The 3744-byte payload is the spend public key
    (2048 bytes) + the tag image (512 bytes) + an ML-KEM-768 viewing public key
    (1184 bytes). A payer derives a fresh one-time key from it, so two payments to
    the same meta-address are not linkable to each other on-chain.

Both checksums are 9 bytes (72 bits) of SHA-256 over a domain-separated frame -- it
is a corruption check, not authentication, and it cannot make a hostile address
safe. Verification here is structural and covers the checksum; it does **not**
decode the lattice keys, because this SDK deliberately does not depend on the
lattice implementation. ``POST /rpc/v1/send`` performs the full key validation on
the node before it spends anything. That division is stated here because "the SDK
verified the address" must not be read as "the key is well formed".
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from dataclasses import dataclass

__all__ = [
    "ADDRESS_VERSION",
    "CHECKSUM_BYTES",
    "CHECKSUM_CHARS",
    "META_PAYLOAD_BYTES",
    "META_PREFIXES",
    "NETWORK_PREFIXES",
    "PAYLOAD_BYTES",
    "AddressFormatError",
    "ValidatedAddress",
    "address_kind",
    "checksum",
    "expected_length",
    "is_meta_address",
    "verify_address",
]

#: The address format version this SDK reads (``radix_testnet/address.py``).
ADDRESS_VERSION = 1
#: Network name -> the three-letter prefix of a plain payment address.
NETWORK_PREFIXES = {
    "testnet": "gram",
    "devnet": "grmd",
    "stagenet": "grms",
    "mainnet": "grmn",
}
#: Network name -> the four-letter prefix of a meta-address.
META_PREFIXES = {
    "testnet": "gramm",
    "devnet": "grmdm",
    "stagenet": "grmsm",
    "mainnet": "grmnm",
}
SEPARATOR = "1"
#: Bytes of key material in a plain payment address: 4 polynomials x 128 x 4.
PAYLOAD_BYTES = 2048
#: Bytes of key material in a meta-address: spend key + tag image + ML-KEM-768 view key.
META_PAYLOAD_BYTES = 2048 + 512 + 1184
#: 9 bytes of SHA-256 rendered as 12 unpadded base64url characters.
CHECKSUM_BYTES = 9
CHECKSUM_CHARS = 12
#: Domain separation. The plain and meta formats use different domains, so a byte
#: string cannot be relabelled from one format to the other without breaking the
#: checksum.
_PLAIN_DOMAIN = b"radix/address/checksum/v1"
_META_DOMAIN = b"radix/meta-address/checksum/v1"


class AddressFormatError(ValueError):
    """An address is not a well-formed, correctly-checksummed address of this network.

    A ``ValueError`` so callers that already treat malformed payment data as a
    value error keep working. The message says what is wrong in the same terms the
    node would use, because a developer reads exactly one of the two messages.
    """


@dataclass(frozen=True, slots=True)
class ValidatedAddress:
    """A locally verified address. It is valid *text*, not proof of a well-formed key."""

    text: str
    #: ``"payment"`` for ``gram1...``, ``"meta"`` for ``gramm1...``.
    kind: str
    network: str
    version: int
    payload_bytes: int

    @property
    def is_meta(self) -> bool:
        """Whether this is a one-time-addressing meta-address (the format to publish)."""
        return self.kind == "meta"


def _canonical_chars(byte_length: int) -> int:
    """Characters in the unpadded base64url encoding of ``byte_length`` bytes."""
    return (byte_length * 4 + 2) // 3


def expected_length(kind: str, network: str = "testnet") -> int:
    """The exact length of an address of ``kind`` on ``network``.

    Every other length is refused. The length is not a nicety: it is what makes a
    truncated paste a clear error rather than a different (valid-looking) key.
    """
    if kind == "payment":
        prefix = _prefix(network, NETWORK_PREFIXES)
        payload = PAYLOAD_BYTES
    elif kind == "meta":
        prefix = _prefix(network, META_PREFIXES)
        payload = META_PAYLOAD_BYTES
    else:
        raise ValueError(f"kind must be 'payment' or 'meta', not {kind!r}")
    return len(prefix) + len(SEPARATOR) + 1 + _canonical_chars(payload) + CHECKSUM_CHARS


def _prefix(network: str, table: dict[str, str]) -> str:
    try:
        return table[network]
    except KeyError:
        known = ", ".join(f"{name} ({prefix})" for name, prefix in table.items())
        raise AddressFormatError(
            f"unknown network {network!r}; known networks are {known}"
        ) from None


def _decode_body(text: str) -> bytes:
    """Strict canonical unpadded base64url -> bytes, or ``AddressFormatError``."""
    if not text.isascii():
        raise AddressFormatError("an address payload must be ASCII")
    if "=" in text:
        raise AddressFormatError("an address payload must be unpadded base64url")
    padded = text + "=" * (-len(text) % 4)
    try:
        blob = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise AddressFormatError("an address payload is not valid base64url") from None
    if _encode_body(blob) != text:
        raise AddressFormatError(
            "an address payload is not canonical base64url (its final character is not the "
            "unique spelling of its bytes)"
        )
    return blob


def _encode_body(blob: bytes) -> str:
    return base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")


def checksum(kind: str, network: str, version: int, payload_text: str) -> str:
    """The 12-character checksum of one address, as the node computes it."""
    if kind == "payment":
        prefix = _prefix(network, NETWORK_PREFIXES)
        domain = _PLAIN_DOMAIN
    elif kind == "meta":
        prefix = _prefix(network, META_PREFIXES)
        domain = _META_DOMAIN
    else:
        raise ValueError(f"kind must be 'payment' or 'meta', not {kind!r}")
    material = (
        domain
        + b"\x00"
        + prefix.encode("ascii")
        + b"\x00"
        + bytes((version,))
        + payload_text.encode("ascii")
    )
    return _encode_body(hashlib.sha256(material).digest()[:CHECKSUM_BYTES])


def address_kind(text: object) -> str | None:
    """``"payment"``/``"meta"`` by prefix only, or ``None``. Cheap; validates nothing."""
    if not isinstance(text, str):
        return None
    for prefix in META_PREFIXES.values():
        if text.startswith(prefix + SEPARATOR):
            return "meta"
    for prefix in NETWORK_PREFIXES.values():
        if text.startswith(prefix + SEPARATOR):
            return "payment"
    return None


def is_meta_address(text: object) -> bool:
    """Whether ``text`` claims to be a meta-address. A prefix test, not validation."""
    return address_kind(text) == "meta"


def verify_address(text: str, *, network: str = "testnet") -> ValidatedAddress:
    """Verify ``text`` as a payment address or meta-address of ``network``.

    Raises:
        AddressFormatError: with a reason in the same terms the node uses. The
            checks include the closed network set, the exact length, the version
            digit, the 72-bit checksum, and the canonical payload encoding.

    Note:
        A meta-address is the one to publish; a payment address is the pre-C-8
        form and is linkable by design. ``send`` accepts both and the node picks
        the path; this SDK verifies both.
    """
    if not isinstance(text, str):
        raise AddressFormatError(f"an address must be a string, not {type(text).__name__}")
    if not text:
        raise AddressFormatError("an address must not be empty")
    if not text.isascii():
        position = next(index for index, char in enumerate(text) if not char.isascii())
        raise AddressFormatError(
            f"an address must be ASCII; found a non-ASCII character at position {position} "
            "(a look-alike character from another alphabet?)"
        )

    kind = address_kind(text)
    if kind is None:
        raise AddressFormatError(
            "not a wallet address: it has no '<network>1' prefix; expected "
            + _known_prefixes()
        )
    if kind == "meta":
        prefix_table, domain, payload_bytes = META_PREFIXES, _META_DOMAIN, META_PAYLOAD_BYTES
    else:
        prefix_table, domain, payload_bytes = NETWORK_PREFIXES, _PLAIN_DOMAIN, PAYLOAD_BYTES

    separator_at = text.find(SEPARATOR)
    token = text[:separator_at]
    supplied_prefix = token + SEPARATOR
    network_from_prefix = next(
        (name for name, prefix in prefix_table.items() if prefix == token), None
    )
    if network_from_prefix is None:  # pragma: no cover - address_kind found the token
        raise AddressFormatError(f"unknown network prefix {supplied_prefix!r}")
    if network_from_prefix != network:
        raise AddressFormatError(
            f"this is a {network_from_prefix} address; this node is on {network}. An address "
            "from another network cannot receive funds here"
        )

    expected_total = len(token) + len(SEPARATOR) + 1 + _canonical_chars(payload_bytes) + CHECKSUM_CHARS
    if len(text) != expected_total:
        hint = ""
        if kind == "payment" and 16 <= len(text) <= 24:
            hint = (
                " A 16-character transaction id (the `id` field of history/mempool) is not an "
                "address; use the full `address` of a wallet account."
            )
        raise AddressFormatError(
            f"a {kind} address of {network} is exactly {expected_total} characters, but this one "
            f"is {len(text)}. It is not truncated, padded or upgraded silently; a longer or "
            f"shorter address is a different format or a copy error.{hint}"
        )

    rest = text[separator_at + 1 :]
    version_text = rest[:1]
    if not version_text.isdigit():
        raise AddressFormatError(
            f"an address's version must be one decimal digit; found {version_text!r}"
        )
    version = int(version_text)
    if version != ADDRESS_VERSION:
        raise AddressFormatError(
            f"unsupported address version {version}; this SDK reads version {ADDRESS_VERSION}"
        )

    payload_chars = _canonical_chars(payload_bytes)
    payload_text = rest[1 : 1 + payload_chars]
    supplied_checksum = rest[1 + payload_chars :]
    expected_checksum = _encode_body(
        hashlib.sha256(
            domain
            + b"\x00"
            + token.encode("ascii")
            + b"\x00"
            + bytes((version,))
            + payload_text.encode("ascii")
        ).digest()[:CHECKSUM_BYTES]
    )
    if not hmac.compare_digest(supplied_checksum, expected_checksum):
        raise AddressFormatError(
            "address checksum mismatch: a character was mistyped or the address is corrupted, "
            "so it cannot be used. Ask the recipient to send it again"
        )

    blob = _decode_body(payload_text)
    if len(blob) != payload_bytes:
        raise AddressFormatError(
            f"an address payload must be {payload_bytes} bytes, not {len(blob)}"
        )
    return ValidatedAddress(
        text=text, kind=kind, network=network, version=version, payload_bytes=len(blob)
    )


def _known_prefixes() -> str:
    tokens = sorted(
        [prefix + SEPARATOR for prefix in NETWORK_PREFIXES.values()]
        + [prefix + SEPARATOR for prefix in META_PREFIXES.values()]
    )
    return ", ".join(repr(token) for token in tokens)
