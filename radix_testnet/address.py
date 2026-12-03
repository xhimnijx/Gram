"""Self-validating payment addresses: version byte, network prefix, checksum, strict length.

C-9 of PLAN.md. The address format used to be the old project prefix followed by the bare base64url of
the 2048-byte public key, with no version, no network identity and no checksum. A single
mistyped character therefore did one of three things: decoded to a *different, valid*
key (funds were sent to a key nobody holds), failed late inside a polynomial decoder
with a message that did not say what was wrong, or -- for the final character, whose
low two bits are base64 padding bits -- decoded to the *same* key while looking wrong.

An address is now::

    <network prefix> 1 <version> <payload> <checksum>
         gram         1     1      AAAA...     XXXX

Fields, in order:

``<network prefix>``
    Four lowercase ASCII letters naming the network: ``gram`` (testnet), ``grmd``
    (devnet), ``grms`` (stagenet), ``grmn`` (mainnet). The separator ``1`` follows. The
    set is closed: an unknown prefix is an error that lists the known networks, and a
    *known* but wrong prefix is an error that names both networks, so an address from
    another network is never a decode error.

``1``
    Separator. It is part of the prefix match, so ``gramm1`` (a meta-address) can never be mistaken for ``gram1``.

``<version>``
    A **version byte**, rendered as one decimal digit ``0``-``9``. Only version 1 is
    supported; any other version is refused with a message naming the version and the
    supported one. The version byte is part of the checksummed material, so a version
    change cannot be silent. Ten display values are enough for the lifetime of a format
    whose payload is fixed at 2 KiB; the alternative (a two-character version) buys
    versions 10+ at the cost of ambiguity in a field that is read by humans.

``<payload>``
    The key material, still canonical unpadded base64url: 4 512-byte polynomials,
    2048 bytes, 2731 characters. The **strict length** rule is then applied to the whole
    address: the encoder has exactly one length and the decoder refuses every other one.
    It does not truncate, pad, strip whitespace, case-fold or normalise. Decoding is
    additionally canonical: a base64url string that decodes to the right bytes but is
    not the unique encoding of them (for example the final character's padding bits
    changed) is refused rather than re-encoded. Without that rule a mutation of the last
    payload character would decode to the *same* key, because Python's strict base64
    decoder accepts non-zero padding bits -- measured, not assumed.

``<checksum>``
    72 bits (9 bytes) of SHA-256 over a domain-separated frame of the network prefix, the
    version byte and the payload text, rendered as 12 base64url characters::

        SHA-256("radix/address/checksum/v1" || 0x00 || prefix || 0x00
                || version_byte || payload_text)[:9]

    This is a cryptographic hash, **not** a CRC/Luhn/checksum-digit: a one-bit change in
    the payload changes about half of the 72 checksum bits (the test suite measures the
    avalanche and checks that the change pattern is not constant, which a linear
    checksum's would be). SHA-256 is used -- as it already is for transaction ids and the
    genesis commitment -- because this is a public commitment over public data, not key
    material; 72 bits of it bounds an accidental false accept at 2**-72. It covers the
    prefix and the version as well as the payload, so relabelling a mainnet address as
    testnet breaks it rather than being accepted as testnet. It also covers the payload
    *text*, so every single-character typo -- even one that leaves the decoded bytes
    unchanged -- changes the checksummed material. The canonical-decode rule below is the
    second line of defence and the reason the decoder cannot be made to accept a
    non-canonical spelling of a valid key.

WHAT THE CHECKSUM IS NOT
    It is not secret, and it is not authentication. Every address checksum in existence
    is publicly computable; anyone can mint a valid address for any key, and a keyed MAC
    would be wrong here because a recipient has to be able to publish an address. Its
    job is to reject accidental corruption before a payment is built, at a false-accept
    rate of at most 2**-72 per random mutation under the random-oracle model, and the
    suite measures the actual rate exhaustively for this address rather than trusting
    the model.

FORMAT CHANGE
    Every address produced before this change is invalid: it has no version, no network
    identity and no checksum, and it is 13 characters shorter. Old addresses are refused
    with a length error that says the address may have been truncated or that it predates
    the versioned format -- they are never silently upgraded by prepending a version and
    computing a checksum, because a missing checksum cannot be inferred.

The helpers that `wallet.py` used to own (``_encode_body``/``_decode_body``,
``address_of``/``parse_address``) now delegate here, so there is one encoder and one
decoder rather than two.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters

__all__ = [
    "AddressError",
    "CHECKSUM_BYTES",
    "CHECKSUM_CHARS",
    "DEFAULT_NETWORK",
    "NETWORK_PREFIXES",
    "SEPARATOR",
    "SUPPORTED_VERSIONS",
    "VERSION",
    "address_length",
    "address_of",
    "checksum_bytes",
    "checksum_material",
    "checksum_text",
    "decode_body",
    "encode_body",
    "network_prefix",
    "parse_address",
    "payload_byte_length",
]

#: Field separator, kept from the old format so a testnet address starts `gram1`.
SEPARATOR = "1"

#: The address format version this build writes and the only one it reads.
VERSION = 1
SUPPORTED_VERSIONS = frozenset({VERSION})

#: Network name -> network prefix. Closed set: unknown prefixes are refused.
NETWORK_PREFIXES = {
    "testnet": "gram",
    "devnet": "grmd",
    "stagenet": "grms",
    "mainnet": "grmn",
}

#: The network this process is on. `radix_testnet` is the testnet.
DEFAULT_NETWORK = "testnet"

#: The checksum construction's own version, distinct from the address version.
_CHECKSUM_DOMAIN = b"radix/address/checksum/v1"

#: 72 bits: a random mistyped character survives with probability at most 2**-72.
CHECKSUM_BYTES = 9
#: 9 bytes encode to exactly 12 unpadded base64url characters.
CHECKSUM_CHARS = 12

#: The version byte is displayed as one decimal digit.
_VERSION_CHAR_COUNT = 1


class AddressError(ValueError):
    """An address was not a valid, correctly-checksummed address of this network.

    A `ValueError` subclass so callers that already treat malformed payment data as a
    value error keep working; `wallet.WalletError` is also a `ValueError` and the wallet
    helpers re-raise this type as that one.
    """


# --------------------------------------------------------------------- base64url
def _canonical_body_length(byte_length: int) -> int:
    """Characters in the unpadded base64url encoding of `byte_length` bytes."""
    if byte_length < 0:
        raise ValueError("a payload cannot have a negative length")
    # 4 characters per 3 bytes, rounded up, without the trailing '=' padding.
    return (byte_length * 4 + 2) // 3


def encode_body(blob: bytes) -> str:
    """Encode bytes as canonical unpadded base64url."""
    if not isinstance(blob, (bytes, bytearray)):
        raise AddressError("an address payload must be bytes")
    return base64.urlsafe_b64encode(bytes(blob)).decode("ascii").rstrip("=")


def decode_body(body: str) -> bytes:
    """Decode canonical unpadded base64url, or raise `AddressError`.

    Strict in three ways that a plain `urlsafe_b64decode` is not:

    1. `validate=True` rejects characters outside the alphabet instead of silently
       *discarding* them (the stdlib default drops an inserted '!' and keeps decoding,
       which is exactly how a one-character typo can be accepted).
    2. Padding is reconstructed internally only; a '=' in the input is refused.
    3. The decoded bytes are re-encoded and compared with the input, so an encoding whose
       only difference is non-zero padding bits -- which Python's strict decoder accepts
       -- is refused instead of being silently canonicalised.
    """
    if not isinstance(body, str):
        raise AddressError("an address payload must be a string")
    if not body.isascii():
        raise AddressError("an address payload must be ASCII")
    if "=" in body:
        raise AddressError("an address payload must be unpadded base64url")
    padded = body + "=" * (-len(body) % 4)
    try:
        blob = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise AddressError("an address payload is not valid base64url") from None
    if encode_body(blob) != body:
        raise AddressError(
            "an address payload is not canonical base64url (its final character is not "
            "the unique spelling of its bytes)"
        )
    return blob


# ---------------------------------------------------------------------- checksum
def network_prefix(network: str) -> str:
    """The three-letter prefix for `network`, or an `AddressError` naming the options."""
    try:
        return NETWORK_PREFIXES[network]
    except (KeyError, TypeError):
        known = ", ".join(f"{name} ({prefix})" for name, prefix in NETWORK_PREFIXES.items())
        raise AddressError(
            f"unknown network {network!r}; known networks are {known}"
        ) from None


def _known_prefixes() -> str:
    return ", ".join(repr(prefix + SEPARATOR) for prefix in NETWORK_PREFIXES.values())


def checksum_material(network: str, version: int, payload_text: str) -> bytes:
    """The exact bytes the checksum commits to.

    Domain-separated and length-unambiguous without counting: the prefix is a fixed
    3-letter ASCII token, the version is exactly one byte, and 0x00 cannot occur in
    either or in the payload text.
    """
    prefix = network_prefix(network)
    if type(version) is not int or not 0 <= version <= 0xFF:
        raise AddressError("an address version must be a byte")
    if not isinstance(payload_text, str):
        raise AddressError("an address payload must be a string")
    if not payload_text.isascii():
        raise AddressError("an address payload must be ASCII")
    return (
        _CHECKSUM_DOMAIN
        + b"\x00"
        + prefix.encode("ascii")
        + b"\x00"
        + bytes((version,))
        + payload_text.encode("ascii")
    )


def checksum_bytes(network: str, version: int, payload_text: str) -> bytes:
    """The 9-byte checksum: truncated SHA-256 of `checksum_material`."""
    return hashlib.sha256(checksum_material(network, version, payload_text)).digest()[
        :CHECKSUM_BYTES
    ]


def checksum_text(network: str, version: int, payload_text: str) -> str:
    """The checksum as it appears in an address: 12 unpadded base64url characters."""
    return encode_body(checksum_bytes(network, version, payload_text))


# ----------------------------------------------------------------------- lengths
def payload_byte_length(p: SmileParameters = SMILE) -> int:
    """Bytes of public key an address carries: k' polynomials x d coefficients x 4."""
    return p.matrix_rows * p.ring_degree * 4


def address_length(p: SmileParameters = SMILE, network: str = DEFAULT_NETWORK) -> int:
    """The one length an address of this format can have. Any other length is refused."""
    return (
        len(network_prefix(network))
        + len(SEPARATOR)
        + _VERSION_CHAR_COUNT
        + _canonical_body_length(payload_byte_length(p))
        + CHECKSUM_CHARS
    )


# ------------------------------------------------------------------------ encode
def address_of(
    public: tuple, p: SmileParameters = SMILE, *, network: str = DEFAULT_NETWORK
) -> str:
    """The payment address for a public key on `network`."""
    prefix = network_prefix(network)
    expected = payload_byte_length(p)
    try:
        blob = b"".join(ring.encode(poly, p) for poly in public)
    except (TypeError, ValueError, OverflowError) as error:
        raise AddressError(f"cannot encode that public key as an address: {error}") from None
    if len(blob) != expected:
        raise AddressError(
            f"a public key for this network is {expected} bytes ({p.matrix_rows} "
            f"polynomials); got {len(blob)}"
        )
    payload = encode_body(blob)
    return (
        prefix
        + SEPARATOR
        + str(VERSION)
        + payload
        + checksum_text(network, VERSION, payload)
    )


# ------------------------------------------------------------------------ decode
def _short(value: object, limit: int = 40) -> str:
    """A bounded representation, so a garbage prefix cannot fill an error message."""
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def parse_address(
    address: str, p: SmileParameters = SMILE, *, network: str = DEFAULT_NETWORK
) -> tuple:
    """Validate an address and return its public key, or raise `AddressError`.

    Validation order is deliberate, because the message is part of the feature:

    1. type, ASCII, no whitespace games;
    2. versioned network prefix -- unknown prefix names the known networks, a known but
       wrong prefix names *both* networks;
    3. strict total length -- no truncation, extension or padding is ever accepted;
    4. version byte -- any version but this build's is refused, never guessed;
    5. checksum -- computed over prefix + version + payload text, compared in constant
       time; a mismatch says the address was mistyped or corrupted;
    6. canonical payload decode and key decode -- only reachable by an address that is
       already checksum-valid, so an error here means a deliberately bad encoding.
    """
    expected_prefix = network_prefix(network)

    if not isinstance(address, str):
        raise AddressError(
            f"an address must be a string, not {type(address).__name__}"
        )
    if not address:
        raise AddressError("an address must not be empty")
    if not address.isascii():
        position = next(index for index, char in enumerate(address) if not char.isascii())
        raise AddressError(
            f"an address must be ASCII; found {_short(address[position], 10)} at "
            f"character {position} (a look-alike character from another alphabet?)"
        )

    separator_at = address.find(SEPARATOR)
    if separator_at < 0:
        raise AddressError(
            "not a wallet address: it has no '<network>1' prefix; expected one of "
            + _known_prefixes()
        )
    prefix = address[:separator_at]
    if prefix not in NETWORK_PREFIXES.values():
        raise AddressError(
            f"not a wallet address: unknown network prefix {_short(prefix)}; known "
            "prefixes are " + _known_prefixes()
        )
    address_network = next(
        name for name, value in NETWORK_PREFIXES.items() if value == prefix
    )
    if address_network != network:
        raise AddressError(
            f"this is a {address_network} address (prefix {prefix + SEPARATOR!r}); this "
            f"wallet is on {network} (prefix {expected_prefix + SEPARATOR!r}). An address "
            "from another network cannot receive funds here"
        )

    expected_total = address_length(p, network)
    if len(address) != expected_total:
        raise AddressError(
            f"an address must be exactly {expected_total} characters, but this one is "
            f"{len(address)}. It is not truncated, padded or upgraded silently; a "
            "longer or shorter address is a different format or a copy error"
        )

    rest = address[separator_at + 1 :]
    version_text = rest[:_VERSION_CHAR_COUNT]
    if not version_text.isdigit():
        raise AddressError(
            f"an address's version must be one decimal digit; found {_short(version_text)}"
        )
    version = int(version_text)
    if version not in SUPPORTED_VERSIONS:
        supported = ", ".join(str(value) for value in sorted(SUPPORTED_VERSIONS))
        raise AddressError(
            f"unsupported address version {version} (this address format is version "
            f"{VERSION} and this build reads version(s) {supported})"
        )

    payload_chars = _canonical_body_length(payload_byte_length(p))
    payload_start = _VERSION_CHAR_COUNT
    payload_text = rest[payload_start : payload_start + payload_chars]
    supplied_checksum = rest[payload_start + payload_chars :]
    expected_checksum = checksum_text(network, version, payload_text)
    if not hmac.compare_digest(supplied_checksum, expected_checksum):
        raise AddressError(
            "address checksum mismatch: a character was mistyped or the address is "
            "corrupted, so it cannot be used. Ask the recipient to send it again"
        )

    blob = decode_body(payload_text)
    if len(blob) != payload_byte_length(p):
        raise AddressError(
            f"an address payload must be {payload_byte_length(p)} bytes, not {len(blob)}"
        )
    poly_bytes = p.ring_degree * 4
    try:
        return tuple(
            ring.decode(blob[index * poly_bytes : (index + 1) * poly_bytes], p)
            for index in range(p.matrix_rows)
        )
    except (TypeError, ValueError) as error:
        raise AddressError(
            f"address payload does not encode a valid public key: {error}"
        ) from None
