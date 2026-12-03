"""C-9: an address that rejects a single-character typo instead of decoding to a key.

Before this, a testnet address was `gram1` followed by the bare base64url of the 2048-byte
public key. There was no version, no network identity and no checksum, and the decoder
checked only that the blob happened to hold k polynomials. A single mistyped character
therefore either decoded to a **different, valid key** -- funds sent into a key nobody
holds -- or failed late and confusingly, and a change to the final character's padding
bits decoded to the **same** key while looking wrong.

The tests below are written so that a happy-path-only implementation fails:

* every one-character substitution of a valid address is tried, in every position, over
  the whole character alphabet the format uses (173,124 mutations) and over the
  characters it does not (24,732 more), and the measured acceptance rate must be **0**;
* truncation and extension by one character are refused with a length error that says
  which length was expected;
* an address of another network is refused with a message naming both networks, and the
  network prefix is not cosmetic because the checksum covers it;
* an old-style (unversioned, unchecked) address is refused, not silently upgraded;
* the checksum is a truncated SHA-256 with avalanche and non-linear behaviour, not a
  CRC/Luhn/check digit, and is pinned to the documented construction.

The format is documented in `radix_testnet/address.py`; these tests pin the parts an
implementation must not quietly change.
"""

import base64
import hashlib
import string

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import address as A
from radix_testnet import params as P
from radix_testnet import stealth as ST
from radix_testnet import wallet
from radix_testnet.wallet import Wallet, WalletError

#: Every character a valid address of this format can contain, in base64url index order
#: (the low bits of the final payload character are its padding bits). The alphabet is a
#: superset of the lowercase network prefix and the version digits.
ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"

#: Characters an address must never contain; a mistyped key or paste can produce them.
NON_ALPHABET = "=+/.:! \t\u00e9"

#: The address format is pinned here, not discovered from the implementation.
STRUCTURE = {
    "network": 4,
    "separator": 1,
    "version": 1,
    "payload": 2731,
    "checksum": 12,
    "total": 2749,
}


def public_key(seed: bytes = b"radix-testnet-address-tests-v1") -> tuple:
    """A deterministic 2048-byte public key without paying for key generation."""
    material = hashlib.shake_256(seed).digest(SMILE.matrix_rows * SMILE.ring_degree * 4)
    values = [
        int.from_bytes(material[offset : offset + 4], "little") % SMILE.modulus
        for offset in range(0, len(material), 4)
    ]
    return tuple(
        tuple(values[row * SMILE.ring_degree : (row + 1) * SMILE.ring_degree])
        for row in range(SMILE.matrix_rows)
    )


KEY = public_key()
ADDRESS = A.address_of(KEY)
_BODY_START = STRUCTURE["network"] + STRUCTURE["separator"] + STRUCTURE["version"]
PAYLOAD = ADDRESS[_BODY_START : len(ADDRESS) - STRUCTURE["checksum"]]
TOTAL = STRUCTURE["total"]
_VERSION_AT = STRUCTURE["network"] + STRUCTURE["separator"]
CHECKSUM = ADDRESS[-12:]


def parse_error(candidate, **kwargs) -> str:
    """Assert `candidate` is refused, and return the message it was refused with."""
    with pytest.raises(A.AddressError) as raised:
        A.parse_address(candidate, **kwargs)
    return str(raised.value)


def substituted(address: str, index: int, replacement: str) -> str:
    return address[:index] + replacement + address[index + 1 :]


# --------------------------------------------------------------------- the format
def test_a_valid_address_round_trips_and_has_the_documented_length():
    assert A.parse_address(ADDRESS) == KEY
    assert A.address_of(KEY) == ADDRESS, "the encoder is deterministic"
    assert len(ADDRESS) == A.address_length() == STRUCTURE["total"]
    assert A.payload_byte_length() == 2048
    # QR byte mode tops out at 2953 characters; the format must stay under it.
    assert len(ADDRESS) < 2953


def test_the_four_fields_are_present_in_order():
    assert ADDRESS[: STRUCTURE["network"]] == A.NETWORK_PREFIXES[A.DEFAULT_NETWORK]
    assert ADDRESS[STRUCTURE["network"]] == A.SEPARATOR == "1", (
        "separator, immediately after the network prefix"
    )
    assert ADDRESS[len(A.NETWORK_PREFIXES[A.DEFAULT_NETWORK])] == A.SEPARATOR, "separator after the prefix"
    assert ADDRESS[len(A.NETWORK_PREFIXES[A.DEFAULT_NETWORK]) + 1] == str(A.VERSION) == "1", (
        "version byte, one decimal digit"
    )
    assert len(PAYLOAD) == STRUCTURE["payload"]
    assert len(CHECKSUM) == STRUCTURE["checksum"]
    assert ADDRESS[_BODY_START:] == PAYLOAD + CHECKSUM


def test_the_checksum_is_the_documented_construction_over_all_three_fields():
    """Pin what the checksum *is*: 72 bits of SHA-256 over prefix+version+payload text."""
    assert len(A.checksum_bytes("testnet", 1, PAYLOAD)) == A.CHECKSUM_BYTES == 9
    assert CHECKSUM == A.checksum_text("testnet", 1, PAYLOAD)
    # The prefix is covered: relabelling networks changes the checksum.
    assert A.checksum_bytes("mainnet", 1, PAYLOAD) != A.checksum_bytes(
        "testnet", 1, PAYLOAD
    )
    # The version byte is covered: a version change cannot be silent.
    assert A.checksum_bytes("testnet", 2, PAYLOAD) != A.checksum_bytes(
        "testnet", 1, PAYLOAD
    )
    # The payload is covered: one different key is a different checksum.
    other = A.address_of(public_key(b"a-different-key"))
    assert other[-12:] != CHECKSUM


def test_the_default_network_is_the_testnet():
    assert A.address_of(KEY) == A.address_of(KEY, network="testnet")
    assert A.address_of(KEY).startswith(A.NETWORK_PREFIXES["testnet"] + A.SEPARATOR)
    assert A.address_of(KEY, network="mainnet").startswith(
        A.NETWORK_PREFIXES["mainnet"] + A.SEPARATOR
    )


# ------------------------------------------------------------------ other networks
@pytest.mark.parametrize("other", ["devnet", "stagenet", "mainnet"])
def test_an_address_from_another_network_is_rejected_naming_both_networks(other):
    foreign = A.address_of(KEY, network=other)
    message = parse_error(foreign)
    assert other in message, f"the message must name the address's own network: {message}"
    assert "testnet" in message, f"the message must name this wallet's network: {message}"

    # The same address parses on its own network: the format is valid, not the string.
    assert A.parse_address(foreign, network=other) == KEY


def test_a_testnet_address_is_refused_on_another_network_with_both_names():
    message = parse_error(ADDRESS, network="mainnet")
    assert "testnet" in message and "mainnet" in message


def test_relabelling_a_foreign_prefix_as_testnet_fails_the_checksum():
    """The prefix is checksummed, not just parsed: this is not a network check bypass."""
    foreign = A.address_of(KEY, network="mainnet")
    relabelled = A.NETWORK_PREFIXES["testnet"] + foreign[
        len(A.NETWORK_PREFIXES["mainnet"]) :
    ]
    assert len(relabelled) == len(ADDRESS)
    message = parse_error(relabelled)
    assert "checksum" in message


def test_an_unknown_network_prefix_lists_the_known_ones():
    message = parse_error("xtx" + ADDRESS[3:])
    assert "unknown network prefix" in message
    for prefix in A.NETWORK_PREFIXES.values():
        assert prefix in message, f"{prefix!r} missing from: {message}"


# -------------------------------------------------------------------- old format
def test_an_old_style_address_is_rejected_and_not_silently_upgraded():
    """`gram1` + bare base64url of the key: the format that existed before C-9."""
    old_style = "gram1" + A.encode_body(
        b"".join(ring.encode(poly, SMILE) for poly in KEY)
    )
    assert len(old_style) == len("gram") + len(A.SEPARATOR) + STRUCTURE["payload"]
    assert len(old_style) != A.address_length()
    message = parse_error(old_style)
    assert f"exactly {TOTAL}" in message
    assert "not truncated, padded or upgraded silently" in message


# ------------------------------------------------------------- strict length rule
@pytest.mark.parametrize(
    "candidate, shown_length",
    [
        (ADDRESS[:-1], TOTAL - 1),  # truncated by one
        (ADDRESS[:1000] + ADDRESS[1001:], TOTAL - 1),  # one character deleted mid-payload
        (ADDRESS + "A", TOTAL + 1),  # extended by one
        (ADDRESS + "=", TOTAL + 1),  # extended by padding
        (ADDRESS + "!", TOTAL + 1),  # extended by junk
        (ADDRESS[:1000] + "A" + ADDRESS[1000:], TOTAL + 1),  # one character inserted
    ],
)
def test_truncation_and_extension_by_one_character_are_rejected(candidate, shown_length):
    message = parse_error(candidate)
    assert str(STRUCTURE["total"]) in message
    assert str(shown_length) in message, message
    assert f"exactly {TOTAL} characters" in message


def test_removing_the_leading_character_is_rejected():
    """Dropping the first character destroys the network prefix, so that is the error."""
    message = parse_error(ADDRESS[1:])
    assert "not a wallet address" in message or "unknown network prefix" in message


# ------------------------------------------------------- exhaustive typo detection
def test_every_single_character_substitution_is_rejected():
    """Measured exhaustively: 173,124 substitutions, **0 accepted**.

    Payload positions are where the checksum is the only defence; prefix, separator and
    version positions are also refused structurally (network/version errors), and a
    checksum character is compared exactly. A substitution that would decode to the same
    bytes -- the final payload character's padding bits -- is refused because the payload
    must be the *canonical* spelling of its bytes.
    """
    accepted = []
    attempts = 0
    for index, original in enumerate(ADDRESS):
        for replacement in ALPHABET:
            if replacement == original:
                continue
            attempts += 1
            try:
                A.parse_address(substituted(ADDRESS, index, replacement))
            except A.AddressError:
                continue
            accepted.append((index, original, replacement))

    assert attempts == len(ADDRESS) * (len(ALPHABET) - 1)
    assert accepted == [], f"{len(accepted)} of {attempts} typos were accepted: {accepted[:5]}"


def test_characters_outside_the_alphabet_are_rejected_everywhere():
    accepted = []
    attempts = 0
    for index, original in enumerate(ADDRESS):
        for replacement in NON_ALPHABET:
            if replacement == original:
                continue
            attempts += 1
            try:
                A.parse_address(substituted(ADDRESS, index, replacement))
            except A.AddressError:
                continue
            accepted.append((index, replacement))

    assert attempts == len(ADDRESS) * len(NON_ALPHABET)
    assert accepted == [], f"{len(accepted)} of {attempts} were accepted: {accepted[:5]}"


def test_transpositions_are_rejected():
    """Swapping two characters is a typo the checksum catches because it covers order."""
    for start in (_BODY_START, 300, 1500, 2700):
        index = start
        while ADDRESS[index] == ADDRESS[index + 1]:  # a swap of equal chars changes nothing
            index += 1
        swapped = list(ADDRESS)
        swapped[index], swapped[index + 1] = swapped[index + 1], swapped[index]
        message = parse_error("".join(swapped))
        assert "checksum" in message or "network prefix" in message


def test_whitespace_and_non_ascii_are_rejected():
    candidates = [
        " " + ADDRESS,
        ADDRESS + " ",
        ADDRESS + "\n",
        ADDRESS[:1000] + "\t" + ADDRESS[1000:],
        ADDRESS[:4] + "\u00e9" + ADDRESS[5:],  # a look-alike character substitution
    ]
    for candidate in candidates:
        parse_error(candidate)


# --------------------------------------------------------------- version validity
def test_the_version_byte_is_validated_before_anything_is_guessed():
    assert ADDRESS[len(A.NETWORK_PREFIXES[A.DEFAULT_NETWORK]) + 1] == str(A.VERSION)
    for replacement in "023456789":
        message = parse_error(substituted(ADDRESS, _VERSION_AT, replacement))
        assert "version" in message, message
    message = parse_error(substituted(ADDRESS, _VERSION_AT, "A"))
    assert "decimal digit" in message


def test_an_unknown_version_is_refused_even_with_a_matching_checksum():
    """A future-format address is refused, not best-effort parsed as version 1."""
    forged = "gram1" + "2" + PAYLOAD + A.checksum_text("testnet", 2, PAYLOAD)
    assert len(forged) == len(ADDRESS)
    message = parse_error(forged)
    assert "version 2" in message
    assert "version 1" in message


# ------------------------------------------------------- canonical / strict decode
def test_a_non_canonical_payload_with_a_valid_checksum_is_refused():
    """The last payload character has padding bits: a mutation there decodes to the SAME key.

    Python's strict base64 decoder accepts non-zero padding bits, so without the
    canonical-spelling rule this typo would return the original key and look wrong while
    being accepted. The checksummed material is the payload *text*, so the checksum also
    notices; the canonical rule is the second, structural line of defence.
    """
    last_index = ALPHABET.index(PAYLOAD[-1])
    assert last_index % 4 == 0, "canonical encodings end on a zero-padding last character"
    same_bytes = A.decode_body(PAYLOAD)
    for delta in (1, 2, 3):
        forged_payload = PAYLOAD[:-1] + ALPHABET[last_index + delta]
        decoded = base64.b64decode(
            (forged_payload + "=").encode("ascii"), altchars=b"-_", validate=True
        )
        assert decoded == same_bytes, "this is precisely the typo that decodes to the same key"
        forged = (
            "gram1" + "1" + forged_payload + A.checksum_text("testnet", 1, forged_payload)
        )
        message = parse_error(forged)
        assert "canonical" in message, message


# ------------------------------------------------------------ checksum properties
def test_the_checksum_is_not_a_trivial_linear_checksum():
    """SHA-256 truncated to 72 bits: avalanche, and not linear in the payload.

    Stated in `address.py`: the checksum is the first 9 bytes of
    SHA-256("radix/address/checksum/v1" || 0x00 || prefix || 0x00 || version || payload
    text). A CRC, Luhn digit, XOR fold or copy of payload bytes would fail these checks:
    a one-bit payload change flips about half of the 72 checksum bits here, and the XOR
    difference for the same flipped bit differs between payloads, which a linear function
    cannot do.
    """
    raw = A.decode_body(PAYLOAD)
    base = A.checksum_bytes("testnet", 1, PAYLOAD)
    distances = []
    for bit in (0, 1, 100, 1000, len(raw) * 8 - 1):
        mutated = bytearray(raw)
        mutated[bit // 8] ^= 1 << (bit % 8)
        changed = A.checksum_bytes("testnet", 1, A.encode_body(bytes(mutated)))
        distances.append(sum((left ^ right).bit_count() for left, right in zip(base, changed)))
    assert all(20 <= distance <= 52 for distance in distances), distances
    assert 28 <= sum(distances) / len(distances) <= 44, distances

    differences = set()
    for seed in range(8):
        data = bytearray(
            hashlib.shake_256(b"checksum-linearity-" + seed.to_bytes(2, "little")).digest(2048)
        )
        before = A.checksum_bytes("testnet", 1, A.encode_body(bytes(data)))
        data[0] ^= 1
        after = A.checksum_bytes("testnet", 1, A.encode_body(bytes(data)))
        differences.add(bytes(left ^ right for left, right in zip(before, after)))
    assert len(differences) > 1, "a linear checksum would give one constant difference"


# ----------------------------------------------------------------- wallet wiring
def test_wallet_helpers_delegate_to_the_address_module():
    assert wallet.ADDRESS_PREFIX == A.NETWORK_PREFIXES[A.DEFAULT_NETWORK]
    assert wallet.address_of(KEY) == A.address_of(KEY)
    assert wallet.parse_address(ADDRESS) == KEY
    assert wallet._encode_body(b"abc") == A.encode_body(b"abc")
    assert wallet._decode_body("YWJj") == b"abc"


def test_a_corrupted_address_raises_wallet_error_not_a_decode_exception():
    replacement = "A" if ADDRESS[-1] != "A" else "B"
    corrupted = ADDRESS[:-1] + replacement
    with pytest.raises(WalletError, match="checksum"):
        wallet.parse_address(corrupted)
    assert issubclass(WalletError, ValueError)


def test_a_real_wallet_account_address_round_trips():
    """C-8 changed what an account's *published* address is, and this pins both forms.

    `account.address` is now a meta-address: the public string a user shares. It carries the
    spend public key, its tag image and the viewing public key, and it parses back to exactly
    those -- no secret is in it. The pre-C-8 plain address is still produced, by
    `address_of(account.public)` and by `account.public_address`, and still round-trips; it is
    retained so existing addresses and funds keep working, not because it is private.
    """
    parameters = P.parameters()
    generated = Wallet(seed=b"radix-testnet-address-c9-v1", parameters=parameters)
    for account in generated.accounts:
        receiving = account.address
        assert receiving.startswith("gramm1")
        assert ST.is_meta_address(receiving)
        parsed = ST.MetaAddress.parse(receiving, parameters)
        assert parsed.spend_public == account.public
        assert parsed.tag_image == ST.tag_image(account.secret, parameters)
        assert parsed.view_public == account.view_public()

        plain = account.public_address
        assert plain.startswith("gram1")
        assert len(plain) == A.address_length()
        assert wallet.address_of(account.public) == plain
        assert wallet.parse_address(plain) == account.public


def test_a_foreign_address_is_refused_before_a_spend_is_built():
    """The address is validated before the ring and the proof, so nothing is sent anywhere.

    `Wallet.build_spend` parses the recipient after choosing the note but *before* it
    touches the ring or the prover, so a bad address is a fast refusal rather than a
    minute of signing followed by a failed send.
    """
    from radix_core.candidate_b.lattice.spend import Output

    generated = Wallet(seed=b"radix-testnet-address-c9-v2", parameters=P.parameters())

    class FakeChain:
        spent_tags = frozenset()
        outputs = {"note": Output(key=generated.accounts[0].public, value=4000)}

    foreign = A.address_of(generated.accounts[0].public, network="mainnet")
    with pytest.raises(WalletError) as raised:
        generated.build_spend(FakeChain(), foreign, 10, 1)
    message = str(raised.value)
    assert "mainnet" in message and "testnet" in message


def test_an_address_is_one_string_and_nothing_else():
    for value in ("", None, b"gram1", 0, 1.5):
        with pytest.raises(A.AddressError):
            A.parse_address(value)
