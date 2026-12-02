"""PLAN A-1: `limit`/`cursor` pagination with a documented maximum.

The contract (docs/RPC.md section 7): `blocks`, `history` and `mempool` take `limit`
(1..200, default 50) and an opaque `cursor`; the reply carries a `page` object with
`next_cursor`, and a cursor that no longer names an entry is refused with `400
invalid_cursor` rather than silently returning a shifted page.

History and mempool list entries are built here from a fake block/transaction shape. The
list logic is what the contract is about; real tagged spends cost a proof and belong in the
end-to-end tests (they are already covered by `tests/test_testnet_node.py`).
"""

import re

import pytest

import rpc_support
from radix_testnet import node as N


@pytest.fixture
def client(tmp_path):
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


def get(server, path, node=None):
    """An authenticated GET; `path` is relative to /rpc/v1."""
    return rpc_support.call(server, path, token=rpc_support.TOKEN)


def page_of(body: dict) -> dict:
    assert "page" in body, body
    return body["page"]


def heights(body: dict) -> list[int]:
    return [block["height"] for block in body["blocks"]]


def error_code(body) -> str:
    assert isinstance(body.get("error"), dict), body
    return body["error"]["code"]


# ------------------------------------------------------------------- block pages


def test_the_default_page_is_the_documented_default(client):
    server, node = client
    rpc_support.mine_blocks(node, 3)
    status, body, _headers = get(server, "/rpc/v1/blocks")
    page = page_of(body)
    assert status == 200, body
    assert page["limit"] == N.RPC_DEFAULT_LIMIT
    assert page["max_limit"] == N.RPC_MAX_LIMIT
    assert page["count"] == len(body["blocks"]) == 4  # 3 mined + genesis
    assert page["has_more"] is False
    assert page["next_cursor"] is None


def test_a_cursor_continues_where_the_page_ended(client):
    server, node = client
    rpc_support.mine_blocks(node, 5)
    seen = []
    cursor = None
    for _page_number in range(10):
        path = "/rpc/v1/blocks?limit=2" + (f"&cursor={cursor}" if cursor else "")
        status, body, _headers = get(server, path)
        assert status == 200, body
        seen.extend(heights(body))
        cursor = page_of(body)["next_cursor"]
        if cursor is None:
            break
    assert seen == [5, 4, 3, 2, 1, 0], "the pages did not enumerate the chain once, newest first"
    assert len(seen) == len(set(seen))


def test_the_second_page_does_not_shift_when_a_block_is_mined(client):
    """The cursor names the last entry, not an offset: new blocks do not duplicate it."""
    server, node = client
    rpc_support.mine_blocks(node, 4)  # heights 0..4
    _status, first, _headers = get(server, "/rpc/v1/blocks?limit=2")
    assert heights(first) == [4, 3]
    cursor = page_of(first)["next_cursor"]

    rpc_support.mine_blocks(node, 1)  # hmm: block 5 appears at the FRONT of the list

    status, second, _headers = get(server, f"/rpc/v1/blocks?limit=2&cursor={cursor}")
    assert status == 200, second
    assert heights(second) == [2, 1], second


def test_the_last_page_has_no_cursor(client):
    server, node = client
    rpc_support.mine_blocks(node, 1)  # heights 0 and 1
    status, first, _headers = get(server, "/rpc/v1/blocks?limit=1")
    assert status == 200
    assert heights(first) == [1]
    page = page_of(first)
    assert page["has_more"] is True and page["next_cursor"]

    status, second, _headers = get(
        server, f"/rpc/v1/blocks?limit=1&cursor={page['next_cursor']}"
    )
    assert status == 200
    assert heights(second) == [0]
    last = page_of(second)
    assert last["has_more"] is False
    assert last["next_cursor"] is None


def test_the_documented_maximum_is_enforced_not_clamped(client):
    server, _node = client
    status, body, _headers = get(server, f"/rpc/v1/blocks?limit={N.RPC_MAX_LIMIT + 1}")
    assert status == 400, body
    assert error_code(body) == "bad_request"
    assert str(N.RPC_MAX_LIMIT) in body["error"]["message"]


def test_a_limit_of_zero_or_a_negative_limit_is_refused(client):
    server, _node = client
    for limit in ("0", "-1"):
        status, body, _headers = get(server, f"/rpc/v1/blocks?limit={limit}")
        assert status == 400, (limit, body)
        assert error_code(body) == "bad_request"


def test_a_non_numeric_limit_is_refused(client):
    server, _node = client
    status, body, _headers = get(server, "/rpc/v1/blocks?limit=ten")
    assert status == 400
    assert error_code(body) == "bad_request"


def test_an_unknown_query_parameter_is_refused_not_ignored(client):
    """A typo must not silently return the default page as if pagination had worked."""
    server, _node = client
    status, body, _headers = get(server, "/rpc/v1/blocks?limt=2")
    assert status == 400, body
    assert error_code(body) == "unknown_parameter"
    assert "limt" in body["error"]["message"]


# ------------------------------------------------------------- cursor validation


def test_a_made_up_cursor_is_refused(client):
    server, _node = client
    for cursor in ("not-a-cursor", "!!!!", "e30"):  # e30 is base64 for "{}"
        status, body, _headers = get(server, f"/rpc/v1/blocks?cursor={cursor}")
        assert status == 400, (cursor, body)
        assert error_code(body) == "invalid_cursor"


def test_a_cursor_from_another_list_is_refused(client):
    server, _node = client
    cursor = N.encode_cursor("history", ["p", "00"])
    status, body, _headers = get(server, f"/rpc/v1/blocks?cursor={cursor}")
    assert status == 400, body
    assert error_code(body) == "invalid_cursor"


def test_a_cursor_naming_a_block_the_chain_does_not_have_is_refused(client):
    server, _node = client
    cursor = N.encode_cursor("blocks", 999)
    status, body, _headers = get(server, f"/rpc/v1/blocks?cursor={cursor}")
    assert status == 400, body
    assert error_code(body) == "invalid_cursor"


def test_an_oversized_cursor_is_refused_before_it_is_decoded(client):
    server, _node = client
    status, body, _headers = get(server, "/rpc/v1/blocks?cursor=" + "A" * 600)
    assert status == 400, body
    assert error_code(body) == "invalid_cursor"


def test_the_cursor_is_url_safe_base64(client):
    server, node = client
    rpc_support.mine_blocks(node, 2)
    _status, body, _headers = get(server, "/rpc/v1/blocks?limit=1")
    cursor = page_of(body)["next_cursor"]
    assert re.fullmatch(r"[A-Za-z0-9_-]+", cursor), cursor


def test_cursor_helpers_round_trip():
    assert N.decode_cursor(N.encode_cursor("blocks", 7), "blocks") == 7
    assert N.decode_cursor(N.encode_cursor("history", ["c", 3, 0]), "history") == ["c", 3, 0]
    with pytest.raises(N.CursorError):
        N.decode_cursor(N.encode_cursor("blocks", 7), "history")
    with pytest.raises(N.CursorError):
        N.decode_cursor("garbage!!", "blocks")


# ----------------------------------------------------------------- the page object


def test_the_page_envelope_is_the_documented_shape(client):
    server, _node = client
    _status, body, _headers = get(server, "/rpc/v1/history")
    assert set(page_of(body)) == {
        "limit",
        "count",
        "has_more",
        "next_cursor",
        "max_limit",
    }


def test_an_empty_list_is_an_empty_page_not_an_error(client):
    server, _node = client
    status, body, _headers = get(server, "/rpc/v1/history")
    assert status == 200
    assert body["history"] == []
    page = page_of(body)
    assert page["count"] == 0
    assert page["has_more"] is False
    assert page["next_cursor"] is None


# ------------------------------------------------------------------- history pages


def add_confirmed_history(node):
    """Two blocks with transactions, plus two pending entries.

    Order (per the contract): confirmed newest-first by (height, transaction index),
    then pending from the mempool.
    """
    node.chain.blocks.append(
        rpc_support.FakeBlock(1, (rpc_support.fake_transaction(10), rpc_support.fake_transaction(11)))
    )
    node.chain.blocks.append(rpc_support.FakeBlock(2, (rpc_support.fake_transaction(12),)))
    rpc_support.add_pending(node, 2, fee=5)


def test_history_is_confirmed_newest_first_then_pending(client):
    server, node = client
    add_confirmed_history(node)
    _status, body, _headers = get(server, "/rpc/v1/history")
    entries = body["history"]
    assert [entry["status"] for entry in entries] == [
        "confirmed",
        "confirmed",
        "confirmed",
        "pending",
        "pending",
    ]
    assert [entry["height"] for entry in entries[:3]] == [2, 1, 1]


def test_history_pages_across_the_confirmed_pending_boundary(client):
    server, node = client
    add_confirmed_history(node)
    _status, first, _headers = get(server, "/rpc/v1/history?limit=2")
    assert len(first["history"]) == 2
    assert first["page"]["has_more"] is True

    status, second, _headers = get(
        server, f"/rpc/v1/history?limit=2&cursor={first['page']['next_cursor']}"
    )
    assert status == 200, second
    assert len(second["history"]) == 2
    assert [entry["status"] for entry in second["history"]] == ["confirmed", "pending"]

    status, third, _headers = get(
        server, f"/rpc/v1/history?limit=2&cursor={second['page']['next_cursor']}"
    )
    assert status == 200, third
    assert [entry["status"] for entry in third["history"]] == ["pending"]
    assert third["page"]["has_more"] is False
    assert third["page"]["next_cursor"] is None


def test_a_history_cursor_into_a_mined_transaction_is_refused(client):
    """The pending section is live: a cursor that named a mined entry cannot shift silently."""
    server, node = client
    rpc_support.add_pending(node, 2)
    _status, first, _headers = get(server, "/rpc/v1/history?limit=1")
    cursor = first["page"]["next_cursor"]
    # The transaction the cursor names disappears from the mempool (mined or evicted).
    node.chain.mempool.clear()
    status, body, _headers = get(server, f"/rpc/v1/history?limit=1&cursor={cursor}")
    assert status == 400, body
    assert error_code(body) == "invalid_cursor"


# ------------------------------------------------------------------- mempool pages


def test_mempool_pagination(client):
    server, node = client
    identifiers = rpc_support.add_pending(node, 3)
    _status, first, _headers = get(server, "/rpc/v1/mempool?limit=2")
    assert [entry["id"] for entry in first["mempool"]] == [
        identifiers[0].hex()[:16],
        identifiers[1].hex()[:16],
    ]
    assert first["page"]["has_more"] is True

    status, second, _headers = get(
        server, f"/rpc/v1/mempool?limit=2&cursor={first['page']['next_cursor']}"
    )
    assert status == 200, second
    assert [entry["id"] for entry in second["mempool"]] == [identifiers[2].hex()[:16]]
    assert second["page"]["has_more"] is False


def test_a_mempool_cursor_into_a_removed_transaction_is_refused(client):
    server, node = client
    identifiers = rpc_support.add_pending(node, 2)
    _status, first, _headers = get(server, "/rpc/v1/mempool?limit=1")
    cursor = first["page"]["next_cursor"]
    del node.chain.mempool[identifiers[0]]
    status, body, _headers = get(server, f"/rpc/v1/mempool?limit=1&cursor={cursor}")
    assert status == 400, body
    assert error_code(body) == "invalid_cursor"
