"""Offline tests for the Python SDK: no node, no network.

These cover the parts of the SDK that must be right *before* a request is made or
*after* a reply arrives: address verification (both formats, checksum, canonical
base64url), the error-envelope mapping, pagination metadata, URL/transport
safety, and the JSON-to-model parsers.

The live tests are `tests/test_sdk_python.py`, which starts a real node in-process.
"""

from __future__ import annotations

import base64
import hashlib
import pathlib
import sys

import pytest

# The SDK is a standalone package (`sdk/python/pyproject.toml`), not installed by
# the repository's own editable install, so make it importable when pytest is run
# from the repository root.
SDK_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from radix_sdk import (  # noqa: E402 - after the path setup above
    AddressFormatError,
    AuthenticationError,
    BadRequestError,
    OperationRejectedError,
    RadixClient,
    RadixError,
    RateLimitedError,
    StaleCursorError,
    verify_address,
)
from radix_sdk.addresses import META_PAYLOAD_BYTES, PAYLOAD_BYTES, checksum, expected_length
from radix_sdk.client import Page, _page_params  # noqa: F401 - the page helpers are part of the contract
from radix_sdk.errors import error_from_response
from radix_sdk.models import Account, HistoryEntry, MempoolEntry


def build_address(kind: str, *, network: str = "testnet", payload: bytes | None = None) -> str:
    """Construct a syntactically valid address for the verifier (no lattice keys)."""
    from radix_sdk.addresses import META_PREFIXES, NETWORK_PREFIXES, SEPARATOR

    prefix = (META_PREFIXES if kind == "meta" else NETWORK_PREFIXES)[network]
    size = META_PAYLOAD_BYTES if kind == "meta" else PAYLOAD_BYTES
    blob = payload if payload is not None else bytes(index % 251 for index in range(size))
    assert len(blob) == size
    payload_text = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
    return f"{prefix}{SEPARATOR}1{payload_text}{checksum(kind, network, 1, payload_text)}"


# ----------------------------------------------------------------- address checks


def test_a_synthetic_meta_address_verifies():
    address = build_address("meta")
    verified = verify_address(address)
    assert verified.kind == "meta"
    assert verified.payload_bytes == META_PAYLOAD_BYTES
    assert len(address) == expected_length("meta")


def test_a_synthetic_payment_address_verifies():
    address = build_address("payment")
    verified = verify_address(address)
    assert verified.kind == "payment"
    assert len(address) == expected_length("payment")


def test_a_single_character_typo_fails_the_checksum():
    address = build_address("meta")
    mutated = address[:-1] + ("A" if address[-1] != "A" else "B")
    with pytest.raises(AddressFormatError, match="checksum"):
        verify_address(mutated)


def test_a_short_transaction_id_is_not_an_address():
    with pytest.raises(AddressFormatError, match=str(expected_length("payment"))):
        verify_address("gram18e69fc339405fbe3")


def test_a_non_ascii_lookalike_is_refused():
    with pytest.raises(AddressFormatError, match="ASCII"):
        verify_address("gramm1" + "\u0430" * 10)


def test_another_network_is_named():
    with pytest.raises(AddressFormatError, match="devnet"):
        verify_address(build_address("payment", network="devnet"))


# ----------------------------------------------------------------- error mapping


def envelope(code: str, message: str = "nope") -> dict:
    return {"error": {"code": code, "message": message, "contract": 1}}


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (400, "invalid_cursor", StaleCursorError),
        (400, "rejected", OperationRejectedError),
        (400, "unknown_parameter", BadRequestError),
        (401, "invalid_token", AuthenticationError),
        (429, "rate_limited", RateLimitedError),
    ],
)
def test_error_envelopes_become_typed_errors(status, code, expected):
    error = error_from_response(
        status,
        envelope(code),
        {"X-Request-Id": "abc123", "Retry-After": "7"} if status == 429 else {"X-Request-Id": "abc123"},
        "",
    )
    assert isinstance(error, expected)
    assert error.status == status
    assert error.code == code
    assert error.request_id == "abc123"
    if status == 429:
        assert error.retry_after == 7


def test_a_non_json_error_body_is_still_typed():
    error = error_from_response(502, "<html>bad gateway</html>", {}, "<html>bad gateway</html>")
    assert isinstance(error, RadixError)
    assert error.status == 502
    assert "bad gateway" in str(error)


# --------------------------------------------------------------------- the client


def test_a_base_url_with_a_path_is_refused():
    with pytest.raises(ValueError):
        RadixClient("http://127.0.0.1:8642/rpc/v1", "token")


def test_a_non_http_scheme_is_refused():
    with pytest.raises(ValueError):
        RadixClient("ftp://127.0.0.1:8642", "token")


def test_a_token_over_cleartext_to_a_remote_host_is_refused_before_any_request():
    client = RadixClient("http://192.0.2.10:8642", "a" * 43)
    with pytest.raises(RadixError, match="cleartext"):
        client.status()


def test_a_token_from_a_file_uses_the_first_non_blank_line(tmp_path):
    token_file = tmp_path / "rpc-token"
    token_file.write_text("\n   \nfirst-token\nsecond-token\n", encoding="utf-8")
    client = RadixClient.from_token_file(str(token_file), "http://127.0.0.1:8642")
    assert client.token == "first-token"


def test_an_empty_token_file_is_refused(tmp_path):
    token_file = tmp_path / "empty"
    token_file.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        RadixClient.from_token_file(str(token_file), "http://127.0.0.1:8642")


# ------------------------------------------------------------- page and models


def test_page_parsing_keeps_the_metadata_and_stops_at_the_last_page():
    payload = {
        "blocks": [{"height": 2, "hash": "aa", "nonce": 1, "transactions": 0, "timestamp": 1}],
        "page": {"limit": 2, "count": 1, "has_more": False, "next_cursor": "ignored", "max_limit": 200},
    }
    page = Page.from_payload(payload, "blocks", lambda entry: entry["height"])
    assert list(page) == [2]
    assert page.limit == 2
    assert page.count == 1
    assert page.has_more is False
    assert page.next_cursor is None, "a cursor is only meaningful when has_more is true"
    assert page.max_limit == 200


def test_page_size_validation_is_the_contract_not_a_clamp():
    assert _page_params(1, None) == {"limit": 1, "cursor": None}
    assert _page_params(200, "abc") == {"limit": 200, "cursor": "abc"}
    for bad in (0, 201, -1):
        with pytest.raises(ValueError, match="between 1 and 200"):
            _page_params(bad, None)
    with pytest.raises(TypeError):
        _page_params(True, None)


def test_history_and_mempool_models_parse_the_documented_fields():
    entry = HistoryEntry.from_json(
        {
            "status": "pending",
            "height": None,
            "timestamp": None,
            "fee": 10,
            "value": 100,
            "outputs": 2,
            "id": "1f3c",
            "txid": "1f3c" + "0" * 60,
            "confirmations": 0,
            "label": "rent",
            "replaceable": True,
        }
    )
    assert entry.confirmed is False
    assert entry.label == "rent"
    assert entry.replaceable is True
    mempool = MempoolEntry.from_json(
        {"id": "aa", "txid": "aa" + "0" * 62, "fee": 1, "outputs": 1, "value": 9, "replaceable": False}
    )
    assert (mempool.id, mempool.txid, mempool.value) == ("aa", "aa" + "0" * 62, 9)
    account = Account.from_json(
        {"index": 0, "name": "Account 1", "short": "s", "address": "a", "balance": 1, "notes": 1, "spent": False}
    )
    assert account.index == 0


def test_the_checksum_construction_matches_the_documented_domain_separation():
    """The checksum covers prefix, version and payload text; not just the payload."""
    payload = base64.urlsafe_b64encode(b"\x00" * PAYLOAD_BYTES).decode().rstrip("=")
    plain = checksum("payment", "testnet", 1, payload)
    meta = checksum("meta", "testnet", 1, payload)
    assert plain != meta, "the two formats use different domain strings"
    # the testnet network token, as the node and the SDK both define it
    token = b"gram"
    assert hashlib.sha256(
        b"radix/address/checksum/v1\x00" + token + b"\x00\x01" + payload.encode()
    ).digest()[:9] == (
        base64.urlsafe_b64decode(plain + "=")
    )
