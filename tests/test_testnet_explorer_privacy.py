"""PLAN A-3, the negative contract: what the explorer must never serve, and why.

This file is the executable form of `docs/EXPLORER.md` §2–§6. It asserts the *absences*: no
amount, no output key, no hint, no ring member reference, no tag, no signature, no coinbase key, and — the
one that matters most — no chain-side balance for an address. The API is allowed exactly one
balance in its whole surface: the **local wallet view** of this node's own address, labelled as
local state, on a loopback listener only.

A pattern worth naming: every test here would pass on an explorer that served nothing at all. So
they are paired with `tests/test_testnet_explorer.py`, which proves the same routes answer real
queries and resolve real blocks and transactions. The pair is the contract.
"""

from __future__ import annotations

import json

import pytest

from radix_testnet import explorer as E

import explorer_support as S


@pytest.fixture
def served(tmp_path, monkeypatch):
    with S.stubbed_codec(monkeypatch):
        node = S.node_with_stubs(tmp_path)
        with S.served(node) as (server, base):
            yield base, node, server


@pytest.fixture
def wildcard(tmp_path, monkeypatch):
    with S.stubbed_codec(monkeypatch):
        node = S.node_with_stubs(tmp_path)
        with S.served(node, host="0.0.0.0") as (server, _base):
            yield server, node


# ------------------------------------------------------------------ the walker
def flatten(payload, path=()):
    """Yield `(path, key)` for every object key in a JSON-shaped response."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            yield path + (key,), key
            yield from flatten(value, path + (key,))
    elif isinstance(payload, list):
        for item in payload:
            yield from flatten(item, path)


def never_served_paths(payload, *, allow_wallet_balance: bool = False):
    """The paths where a NEVER_SERVED field name appears in a response."""
    offenders = []
    for path, key in flatten(payload):
        if key not in E.NEVER_SERVED:
            continue
        # The single sanctioned exception: the local wallet view of the node's own address.
        if allow_wallet_balance and "wallet" in path:
            continue
        offenders.append("/".join(path))
    return offenders


#: The exact transaction-envelope schema. Anything added here must be a deliberate policy change
#: in `docs/EXPLORER.md`, not an accident of returning the wire payload.
TRANSACTION_FIELDS = frozenset(
    {
        "id",
        "fee",
        "input_count",
        "output_count",
        "signature_count",
        "ring_size",
        "envelope",
        "hinted_outputs",
        "proof_bytes",
        "size_bytes",
    }
)

#: Fields a transaction summary gains inside a block page, and as a standalone detail.
IN_BLOCK_FIELDS = TRANSACTION_FIELDS | {"position"}
DETAIL_FIELDS = TRANSACTION_FIELDS | {"status", "block", "confirmations"}

BLOCK_FIELDS = frozenset(
    {
        "height",
        "hash",
        "previous",
        "anchor",
        "timestamp",
        "version",
        "nonce",
        "target",
        "target_hex",
        "transaction_count",
        "fees",
        "proof_bytes",
        "size_bytes",
        "has_coinbase",
        "genesis",
        "final",
        "transaction_root",
        "state_root",
    }
)


def explorer_responses(base, node):
    """Every successful explorer response for a chain with one confirmed transaction."""
    block, _payload, identifier = S.confirmed_transaction(node)
    S.mine_empty(node, 3)
    _status, blocks = S.get(base, "/api/explorer/blocks?limit=5")
    _status, block_detail = S.get(base, f"/api/explorer/block?height={block.height}")
    _status, transaction = S.get(base, f"/api/explorer/tx?id={identifier}")
    _status, search_height = S.get(base, "/api/explorer/search?q=1")
    _status, search_hash = S.get(base, f"/api/explorer/search?q={block.block_hash().hex()}")
    _status, search_tx = S.get(base, f"/api/explorer/search?q={identifier}")
    _status, address = S.get(base, f"/api/explorer/address?address={S.foreign_meta_address(node)}")
    return {
        "blocks": blocks,
        "block": block_detail,
        "transaction": transaction,
        "search_height": search_height,
        "search_hash": search_hash,
        "search_tx": search_tx,
        "address": address,
    }


# --------------------------------------------------------- no forbidden fields
def test_no_explorer_response_contains_a_never_served_field(served):
    base, node, _server = served
    responses = explorer_responses(base, node)

    offenders = {
        name: never_served_paths(payload) for name, payload in responses.items()
    }
    offenders = {name: paths for name, paths in offenders.items() if paths}
    assert not offenders, (
        "the explorer served a field that docs/EXPLORER.md says it never serves: "
        f"{offenders}"
    )


def test_the_never_served_list_covers_the_policy():
    """A sanity check that the executable list is the one the document describes."""
    for name in (
        "value",
        "amount",
        "balance",
        "input_values",
        "ring_indices",
        "ring_key_hashes",
        "tags",
        "signatures",
        "key",
        "hint",
    ):
        assert name in E.NEVER_SERVED, f"NEVER_SERVED no longer covers {name!r}"


def test_a_transaction_page_is_exactly_the_envelope_schema(served):
    base, node, _server = served
    block, _payload, identifier = S.confirmed_transaction(node)

    _status, body = S.get(base, f"/api/explorer/tx?id={identifier}")
    assert set(body["transaction"]) == DETAIL_FIELDS

    _status, block_body = S.get(base, f"/api/explorer/block?height={block.height}")
    assert set(block_body["block"]) == BLOCK_FIELDS | {"transactions"}
    entry = block_body["block"]["transactions"][0]
    assert set(entry) == IN_BLOCK_FIELDS


def test_a_transaction_page_carries_no_wire_value_or_key(served):
    """The distinctive wire values of the test spend must not appear in the response."""
    base, node, _server = served
    _block, _payload, identifier = S.confirmed_transaction(node)

    _status, body = S.get(base, f"/api/explorer/tx?id={identifier}")
    text = json.dumps(body)

    # The spend declares input 1000, outputs 990 and a fee 10. Only the fee is public metadata.
    assert '"1000"' not in text, "the input value leaked into the transaction page"
    assert '"990"' not in text, "the output value leaked into the transaction page"
    assert '"input_values"' not in text
    assert '"ring_indices"' not in text
    assert '"ring_key_hashes"' not in text
    assert '"signatures"' not in text
    assert '"tags"' not in text
    assert '"key"' not in text
    assert '"hint"' not in text


def test_the_block_list_carries_no_transaction_contents(served):
    base, node, _server = served
    block, _payload, _identifier = S.confirmed_transaction(node)

    _status, body = S.get(base, "/api/explorer/blocks")
    listed = next(entry for entry in body["blocks"] if entry["height"] == block.height)

    assert set(listed) == BLOCK_FIELDS
    assert never_served_paths(body) == []


# --------------------------------------------------------- the address decision
def test_an_address_query_returns_not_computable_and_no_balance(served):
    """THE negative case A-3 asks for: a chain-side address balance must not exist."""
    base, node, _server = served
    address = S.foreign_meta_address(node)

    status, body = S.get(base, f"/api/explorer/address?address={address}")

    assert status == 200
    report = body
    chain = report["chain"]
    assert chain["answer"] == E.ADDRESS_ANSWER
    assert chain["computable"] is False
    # No balance field at all -- not null, not zero, not "unknown": absent. The substring check
    # is on the JSON *key* form, so the prose in `reason` (which says the word "balance") is not
    # mistaken for a field.
    assert "balance" not in chain
    assert '"balance":' not in json.dumps({"chain": chain})
    assert '"balance":' not in json.dumps(body), (
        "an address that this node does not own must not get any balance field, not even null"
    )
    assert report["wallet"]["available"] is False
    assert "viewing key" in chain["reason"]


def test_a_plain_address_query_returns_not_computable_and_no_balance(served):
    base, _node, _server = served

    status, body = S.get(base, f"/api/explorer/address?address={S.foreign_plain_address()}")

    assert status == 200
    report = body
    assert report["format"]["kind"] == "plain-address"
    assert report["chain"]["computable"] is False
    assert '"balance":' not in json.dumps(body)
    # The reason must distinguish "received" from "spendable": the chain can see the former.
    assert "received" in report["chain"]["reason"]
    assert "spent" in report["chain"]["reason"]


# --------------------------------------------------------- the sanctioned exception
def test_the_local_wallet_view_is_labelled_and_loopback_only(served):
    base, node, _server = served
    address = S.own_meta_address(node)
    account = node.accounts()[0]

    status, body = S.get(base, f"/api/explorer/address?address={address}")

    assert status == 200
    wallet = body["wallet"]
    assert wallet["available"] is True
    assert "wallet" in wallet["source"].lower()
    assert "not the chain" in wallet["source"].lower()
    assert wallet["account"]["balance"] == account["balance"]
    assert wallet["account"]["notes"] == account["notes"]

    # The only NEVER_SERVED-named field in the response is this labelled local balance.
    assert never_served_paths(body, allow_wallet_balance=True) == []
    assert never_served_paths(body, allow_wallet_balance=False) == [
        "wallet/account/balance"
    ]


def test_the_wallet_view_is_withheld_on_a_network_bind(wildcard):
    """The A-2 rule, extended to the explorer: local wallet state is loopback-only."""
    server, node = wildcard
    port = server.server_address[1]
    for address in (
        S.own_meta_address(node),
        S.own_plain_address(node),
        S.foreign_meta_address(node),
    ):
        status, reply = S.raw_get(port, f"/api/explorer/address?address={address}",
                                  host=f"127.0.0.1:{port}")
        assert status == 200, reply[:200]
        body = json.loads(reply.split(b"\r\n\r\n", 1)[1])
        report = body
        assert report["wallet"]["available"] is False
        assert "loopback" in report["wallet"]["reason"]
        assert '"balance":' not in reply.decode(), (
            "a network bind served the node wallet's balance through the explorer"
        )
        # The chain answer is public metadata and is unaffected by the bind.
        assert report["chain"]["computable"] is False


def test_the_wallet_view_is_not_presented_as_chain_data(served):
    base, node, _server = served
    _status, body = S.get(
        base, f"/api/explorer/address?address={S.own_meta_address(node)}"
    )
    wallet = body["wallet"]
    assert wallet["source"] != "the chain"
    assert wallet["available"] is True
    assert body["chain"]["computable"] is False
    assert body["chain"]["answer"] == E.ADDRESS_ANSWER


# --------------------------------------------------------- the page tells the truth
def test_the_page_states_that_amounts_are_public_today(served):
    """Omitting amounts must not be presented as a privacy guarantee."""
    base, _node, _server = served
    _status, page, _headers = S.get_text(base, "/explorer")

    assert "public-amounts" in page
    assert "C-1" in page
    assert "not a privacy guarantee" in page
    assert "viewing key" in page
    assert "NEVER" not in page  # a raw constant name is not user-facing text
