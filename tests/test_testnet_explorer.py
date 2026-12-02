"""PLAN A-3: the block explorer API, through the real socket.

What is tested here: the page is served and self-contained; blocks are browsable newest-first
with a continuation page; a block is reachable by height and by hash; a confirmed transaction is
reachable by id; search resolves the three things it promises (height, block hash, transaction id
including the 16-character prefix the rest of the API prints); malformed, missing and unknown
values are `400`/`404`/`409` rather than a silent answer; and the routes are `GET`-only, behind
the Host guard, and present in the A-5 endpoint inventory.

What is *not* tested here: the negative privacy contract. That is
`tests/test_testnet_explorer_privacy.py`, which walks every response for the fields this explorer
must never serve and asserts the address endpoint has no chain-side balance.
"""

from __future__ import annotations

import types

import pytest

from radix_testnet import chain as C
from radix_testnet import explorer as E
from radix_testnet import node as N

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


# ------------------------------------------------------------------ the page
def test_the_explorer_page_is_served_and_self_contained(served):
    base, _node, _server = served
    status, page, headers = S.get_text(base, "/explorer")

    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    lowered = page.lower()
    for banner in ("testnet", "no value", "no security claim"):
        assert banner in lowered
    # Self-contained: no build step, no bundler, no external asset can break it offline.
    assert "<script src" not in lowered
    assert "<link " not in lowered
    assert "http://" not in page and "https://" not in page
    for route in ("/api/explorer/blocks", "/api/explorer/address"):
        assert route in page
    # The page must say what it is: metadata only, and amounts are not hidden today.
    assert "C-1" in page
    assert "not a privacy guarantee" in page


def test_the_page_does_not_read_the_wallet_routes(served):
    """Opening the explorer must not render the node's wallet through an unrelated route."""
    base, _node, _server = served
    _status, page, _headers = S.get_text(base, "/explorer")
    assert 'api.get("/api/status")' not in page
    assert 'api.get("/api/accounts")' not in page
    assert 'api.get("/api/explorer/blocks' in page


# ------------------------------------------------------------------ blocks
def test_blocks_are_listed_newest_first_and_paged(served):
    base, node, _server = served
    S.mine_empty(node, 5)

    status, body = S.get(base, "/api/explorer/blocks?limit=3")

    assert status == 200
    assert [block["height"] for block in body["blocks"]] == [5, 4, 3]
    assert body["chain"]["height"] == 5
    assert body["chain"]["blocks"] == 6
    assert body["page"]["total_blocks"] == 6
    assert body["page"]["next_before"] == 3
    for block in body["blocks"]:
        assert block["hash"] == node.chain.blocks[block["height"]].block_hash().hex()
        assert block["transaction_count"] == 0
        assert block["size_bytes"] > 0
        assert block["target_hex"].startswith("0x")


def test_the_continuation_page_reaches_genesis(served):
    base, node, _server = served
    S.mine_empty(node, 5)

    _status, first = S.get(base, "/api/explorer/blocks?limit=3")
    _status, second = S.get(
        base, f"/api/explorer/blocks?limit=3&before={first['page']['next_before']}"
    )

    assert [block["height"] for block in second["blocks"]] == [2, 1, 0]
    assert second["page"]["next_before"] is None
    assert second["blocks"][-1]["genesis"] is True
    assert second["blocks"][-1]["transaction_count"] == 0


def test_a_before_past_the_tip_is_clamped(served):
    base, node, _server = served
    S.mine_empty(node, 2)

    status, body = S.get(base, "/api/explorer/blocks?before=9999&limit=2")

    assert status == 200
    assert [block["height"] for block in body["blocks"]] == [2, 1]
    assert body["page"]["before"] == node.chain.height + 1


@pytest.mark.parametrize(
    "query",
    ["limit=0", "limit=101", "limit=abc", "limit=-1", "before=-1", "before=abc", "limit="],
)
def test_bad_paging_parameters_are_400(served, query):
    base, _node, _server = served
    status, body = S.get(base, f"/api/explorer/blocks?{query}")
    assert status == 400, body
    assert "error" in body


def test_a_block_is_browsable_by_height_and_by_hash(served):
    base, node, _server = served
    S.mine_empty(node, 4)
    block = node.chain.blocks[2]

    status, by_height = S.get(base, "/api/explorer/block?height=2")
    assert status == 200
    detail = by_height["block"]
    assert detail["height"] == 2
    assert detail["hash"] == block.block_hash().hex()
    assert detail["previous"] == block.previous.hex()
    assert detail["transaction_root"] == block.transaction_root().hex()
    assert detail["state_root"] == block.state_root.hex()
    assert detail["version"] == block.version
    assert detail["nonce"] == block.nonce
    assert detail["target"] == block.target

    status, by_hash = S.get(base, f"/api/explorer/block?hash={detail['hash']}")
    assert status == 200
    assert by_hash["block"]["height"] == 2

    # Genesis is browsable too, and is the one block without a parent in the chain.
    status, genesis = S.get(base, "/api/explorer/block?height=0")
    assert status == 200
    assert genesis["block"]["genesis"] is True
    assert genesis["block"]["previous"] == "00" * 32


def test_a_block_selector_must_be_exactly_one_valid_selector(served):
    base, node, _server = served
    S.mine_empty(node, 2)
    height = node.chain.tip.height

    for query in ("", "?height=1&hash=" + "aa" * 32, "?height=abc", "?hash=nothex"):
        status, body = S.get(base, f"/api/explorer/block{query}")
        assert status == 400, (query, body)
        assert "error" in body

    status, body = S.get(base, "/api/explorer/block?height=999")
    assert status == 404, body
    assert "no block at height 999" in body["error"]

    status, body = S.get(base, f"/api/explorer/block?hash={'bb' * 32}")
    assert status == 404, body


# ------------------------------------------------------------------ transactions
def test_a_confirmed_transaction_is_browsable_by_id(served):
    base, node, _server = served
    block, _payload, identifier = S.confirmed_transaction(node)

    status, body = S.get(base, f"/api/explorer/tx?id={identifier}")
    assert status == 200, body
    transaction = body["transaction"]
    assert transaction["id"] == identifier
    assert transaction["status"] == "confirmed"
    assert transaction["block"]["height"] == block.height
    assert transaction["block"]["hash"] == block.block_hash().hex()
    assert transaction["fee"] == 10
    assert transaction["input_count"] == 1
    assert transaction["output_count"] == 1
    assert transaction["signature_count"] == 1
    assert transaction["ring_size"] == C.DECOYS
    assert transaction["envelope"] == C.ENVELOPE_VERSION
    assert transaction["hinted_outputs"] == 0
    assert transaction["confirmations"] == node.chain.height - block.height

    # And the block lights the same id, with a position, so the two pages agree.
    status, block_body = S.get(base, f"/api/explorer/block?height={block.height}")
    assert status == 200
    entries = block_body["block"]["transactions"]
    assert [entry["id"] for entry in entries] == [identifier]
    assert entries[0]["position"] == 0
    assert block_body["block"]["transaction_count"] == 1
    assert block_body["block"]["fees"] == 10


def test_a_pending_transaction_is_not_browsed(served):
    """The explorer is the confirmed chain; the mempool is node-local and not published."""
    base, node, _server = served
    tagged, indices = S.spend(node, __import__("random").Random(5))
    identifier = node.chain.submit(tagged, indices)

    status, body = S.get(base, f"/api/explorer/tx?id={identifier.hex()}")

    assert status == 404, body
    assert "confirmed" in body["error"] or "pending" in body["error"]
    assert node.chain.mempool, "the transaction was submitted; only its visibility is refused"


def test_a_transaction_id_must_be_a_full_64_hex_id(served):
    base, node, _server = served
    block, _payload, identifier = S.confirmed_transaction(node)

    for query in ("", "?id=", "?id=abcd", "?id=zz", "?id=nothex"):
        status, body = S.get(base, f"/api/explorer/tx{query}")
        assert status == 400, (query, body)

    status, body = S.get(base, f"/api/explorer/tx?id={'ff' * 32}")
    assert status == 404, body
    assert "confirmed" in body["error"]


# ------------------------------------------------------------------ search
def test_search_resolves_a_height(served):
    base, node, _server = served
    S.mine_empty(node, 3)

    status, body = S.get(base, "/api/explorer/search?q=2")

    assert status == 200
    assert body["kind"] == "block"
    assert body["match"] == "height"
    assert body["block"]["height"] == 2


def test_search_resolves_a_block_hash_and_its_prefix(served):
    base, node, _server = served
    S.mine_empty(node, 2)
    block_hash = node.chain.blocks[2].block_hash().hex()

    status, body = S.get(base, f"/api/explorer/search?q={block_hash}")
    assert status == 200
    assert body["kind"] == "block" and body["block"]["height"] == 2

    # 16 hex characters is the shortest prefix, matching the ids the rest of the API prints.
    status, body = S.get(base, f"/api/explorer/search?q={block_hash[:16]}")
    assert status == 200
    assert body["kind"] == "block" and body["block"]["height"] == 2


def test_search_resolves_a_transaction_id_and_its_prefix(served):
    base, node, _server = served
    _block, _payload, identifier = S.confirmed_transaction(node)
    S.mine_empty(node, 2)

    status, body = S.get(base, f"/api/explorer/search?q={identifier}")
    assert status == 200
    assert body["kind"] == "transaction"
    assert body["transaction"]["id"] == identifier

    # `/api/history` prints `id[:16]`; search must resolve that prefix or the GUI's own ids are
    # unusable in the explorer.
    status, body = S.get(base, f"/api/explorer/search?q={identifier[:16]}")
    assert status == 200
    assert body["kind"] == "transaction"
    assert body["transaction"]["id"] == identifier


def test_search_errors_are_named(served):
    base, node, _server = served
    S.mine_empty(node, 1)

    status, body = S.get(base, "/api/explorer/search")
    assert status == 400
    status, body = S.get(base, "/api/explorer/search?q=")
    assert status == 400
    status, body = S.get(base, "/api/explorer/search?q=not-a-hash")
    assert status == 400
    status, body = S.get(base, "/api/explorer/search?q=12345678901")  # 11 digits
    assert status == 400
    status, body = S.get(base, "/api/explorer/search?q=" + "cd" * 32)  # unknown 64-hex
    assert status == 404
    status, body = S.get(base, "/api/explorer/search?q=99")  # beyond the tip
    assert status == 404


def test_an_ambiguous_prefix_is_refused_rather_than_guessed(monkeypatch):
    """A 64-bit prefix collision is improbable; guessing between the matches is unacceptable.

    No real chain can be made to collide on demand, so this drives `search_report` with a
    block-shaped stub whose hash and transaction id share a prefix. It is the only way to
    exercise the `409 candidates` branch, and the branch exists so a collision cannot silently
    resolve to the wrong object.
    """

    class FakeBlock:
        def __init__(self, height, payload):
            self.height = height
            self.transactions = (payload,)

        def block_hash(self):
            return b"\xaa" * 32

    chain = types.SimpleNamespace(
        blocks=[FakeBlock(0, {"fee": 1})], height=0, pool=[], depth=2, rows=1
    )
    identifier = b"\xaa" * 32
    monkeypatch.setattr(E.C, "transaction_id", lambda payload: identifier)

    with pytest.raises(E.ExplorerAmbiguous) as caught:
        E.search_report(chain, {"q": "aa" * 8})

    assert caught.value.status == 409
    kinds = {candidate["kind"] for candidate in caught.value.extra["candidates"]}
    assert kinds == {"block", "transaction"}
    assert "matches 2 items" in str(caught.value)


# ------------------------------------------------------------------ addresses
def test_the_address_page_validates_a_meta_address_without_a_chain_balance(served):
    base, node, _server = served
    address = S.own_meta_address(node)

    status, body = S.get(base, f"/api/explorer/address?address={address}")

    assert status == 200, body
    report = body
    assert report["address"] == address
    assert report["format"]["kind"] == "meta-address"
    assert report["format"]["network"] == "testnet"
    assert report["format"]["version"] == 1
    assert report["format"]["checksum"] == "valid"
    assert report["chain"]["answer"] == E.ADDRESS_ANSWER
    assert report["chain"]["computable"] is False
    assert report["chain"]["linkable_only_with"] == "the viewing key"
    assert "viewing key" in report["chain"]["reason"]


def test_the_address_page_validates_a_plain_address_without_a_balance(served):
    base, _node, _server = served
    address = S.foreign_plain_address()

    status, body = S.get(base, f"/api/explorer/address?address={address}")

    assert status == 200, body
    report = body
    assert report["format"]["kind"] == "plain-address"
    assert report["chain"]["computable"] is False
    assert "received" in report["chain"]["reason"]
    assert report["wallet"]["available"] is False


def test_a_malformed_address_is_a_400_naming_the_problem(served):
    base, node, _server = served
    address = S.own_meta_address(node)
    # Corrupt one payload character; the checksum is what catches a mistyped address.
    index = len(address) // 2
    replacement = "A" if address[index] != "A" else "B"
    corrupted = address[:index] + replacement + address[index + 1 :]

    status, body = S.get(base, f"/api/explorer/address?address={corrupted}")

    assert status == 400, body
    assert "checksum" in body["error"].lower()

    status, body = S.get(base, "/api/explorer/address")
    assert status == 400
    status, body = S.get(base, "/api/explorer/address?address=not-an-address")
    assert status == 400


def test_a_mainnet_address_is_refused_by_name(served):
    base, node, _server = served
    from radix_testnet import stealth as ST

    reference = node.faucet.accounts[0].meta()
    mainnet = ST.MetaAddress(
        spend_public=node.faucet.accounts[1].public,
        tag_image=reference.tag_image,
        view_public=reference.view_public,
        network="mainnet",
    )

    status, body = S.get(
        base, f"/api/explorer/address?address={mainnet.encode()}"
    )

    assert status == 400, body
    assert "mainnet" in body["error"] or "network" in body["error"]


# ------------------------------------------------------------------ route inventory
def test_the_explorer_routes_are_in_the_endpoint_inventory():
    for path in S.EXPLORER_ROUTES:
        assert path in N.RPC_ENDPOINTS, f"{path} is served but not in RPC_ENDPOINTS"
        endpoint = N.RPC_ENDPOINTS[path]
        assert endpoint["methods"] == ("GET",), path
        assert endpoint["cli"] is None, path
        assert endpoint.get("why"), f"{path} is GUI-only but does not say why"
        assert endpoint.get("purpose"), path
        assert path not in N.STATE_CHANGING_ROUTES


def test_the_explorer_routes_are_get_only(served):
    base, _node, _server = served
    for path in S.EXPLORER_ROUTES:
        status, _body = S.post(base, path, {})
        assert status == 404, (path, status)


# ------------------------------------------------------------------ HTTP guards
def test_a_rebinding_host_header_cannot_read_the_explorer(served):
    base, _node, server = served
    port = server.server_address[1]
    for path in ("/explorer", "/api/explorer/blocks"):
        status, reply = S.raw_get(port, path, host="evil.example")
        assert status == 403, (path, reply[:200])


def test_a_loopback_host_name_can_read_the_explorer(served):
    base, _node, server = served
    port = server.server_address[1]
    status, reply = S.raw_get(port, "/api/explorer/blocks", host=f"localhost:{port}")
    assert status == 200, reply[:200]


# ------------------------------------------------------------------ chain summary
def test_the_chain_summary_reuses_the_public_aggregates(served):
    base, node, _server = served
    S.mine_empty(node, 2)

    status, body = S.get(base, "/api/explorer/blocks?limit=1")
    assert status == 200
    chain = body["chain"]

    assert chain["supply"] == node.chain.total_supply()
    assert chain["height"] == node.chain.height
    assert chain["tip"] == node.chain.tip.block_hash().hex()
    assert chain["finality"]["finalized_height"] == node.chain.finalized_height()
    # The D2 claim is copied from /api/status, so the page cannot advertise confidentiality the
    # proof does not provide.
    assert chain["privacy"] == node.status()["privacy"]
    assert chain["privacy"]["confidential"] is False
    assert chain["privacy"]["mode"] == "public-amounts"


def test_the_explorer_chain_metadata_is_readable_on_a_network_bind(wildcard):
    """Read-only public chain data is served on any bind; the wallet view is what is gated."""
    server, _node = wildcard
    port = server.server_address[1]
    status, reply = S.raw_get(port, "/api/explorer/blocks", host=f"127.0.0.1:{port}")
    assert status == 200, reply[:200]
    status, reply = S.raw_get(port, "/explorer", host=f"127.0.0.1:{port}")
    assert status == 200, reply[:200]
