"""Helpers for the PLAN A-3 block-explorer tests.

Kept out of `support.py` on purpose: that module is the wallet/genesis helper the rest of the
suite imports, and A-3 should not grow a dependency surface in it. These helpers are only for
`tests/test_testnet_explorer.py` and `tests/test_testnet_explorer_privacy.py`.

The ledger is built with the same fast stubs the node tests use (a stubbed verifier and
signature codec), so a block with a real-shaped transaction can be produced in seconds instead
of minutes. The real-crypto path is `tests/test_testnet_end_to_end.py`; these tests are about
what the explorer serves, not about the proof.
"""

from __future__ import annotations

import contextlib
import json
import random
import socket
import threading
import urllib.error
import urllib.request

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output

from radix_testnet import address as A
from radix_testnet import chain as C
from radix_testnet import node as N
from radix_testnet import stealth as ST
from radix_testnet.tagged import TaggedSpend

from support import fund_node

#: The explorer routes the endpoint table must declare, with the page first.
EXPLORER_ROUTES = (
    "/explorer",
    "/api/explorer/blocks",
    "/api/explorer/block",
    "/api/explorer/tx",
    "/api/explorer/search",
    "/api/explorer/address",
)


# ------------------------------------------------------------------ the node
def node_with_stubs(tmp_path) -> N.Node:
    """A funded node whose verifier and signature codec are stubs, so mining is fast."""
    node = N.Node(data_dir=tmp_path, persist=False, peers=[])
    node.chain.verify = lambda parameters, spend: True
    # The shipped genesis is burned (docs/GENESIS.md), so the faucet starts empty; these tests
    # need a spendable note and use the explicit test-only allocation.
    return fund_node(node)


@contextlib.contextmanager
def stubbed_codec(monkeypatch):
    """The same codec stubs `tests/test_testnet_node.py` installs around its fixture."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)
    yield


@contextlib.contextmanager
def served(node: N.Node, host: str = "127.0.0.1"):
    """Run the real HTTP server for `node` on an ephemeral port."""
    server, node = N.make_server(host, 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------ the wire
def get(base: str, path: str):
    """GET and decode JSON, returning `(status, body)` even for an HTTP error."""
    try:
        with urllib.request.urlopen(base + path, timeout=20) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            return error.code, json.loads(raw)
        except ValueError:  # pragma: no cover - the explorer always answers JSON
            return error.code, raw


def get_text(base: str, path: str):
    with urllib.request.urlopen(base + path, timeout=20) as response:
        return response.status, response.read().decode(), response.headers


def post(base: str, path: str, payload: dict | None = None):
    data = json.dumps(payload or {}).encode()
    request = urllib.request.Request(
        base + path, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def raw_get(port: int, path: str, host: str) -> tuple[int | None, bytes]:
    """A raw GET with an arbitrary Host header, for the DNS-rebinding guard."""
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    ).encode()
    with socket.create_connection(("127.0.0.1", port), timeout=20) as connection:
        connection.sendall(request)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    reply = b"".join(chunks)
    if not reply:
        return None, reply
    return int(reply.split(b" ", 2)[1]), reply


# ------------------------------------------------------------------ ledger
def mine_empty(node: N.Node, count: int) -> None:
    """Append empty blocks directly: these tests are about listing, not about mining."""
    for _ in range(count):
        node.chain.mine(
            timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
        )


def spend(node: N.Node, rng: random.Random) -> tuple[TaggedSpend, tuple]:
    """A balanced one-input, one-output spend paying account 2 from account 1.

    `input_values=(1000,)`, output 990, fee 10: distinctive numbers that a leak test can look
    for without them colliding with heights or sizes.
    """
    account = node.faucet.accounts[0]
    indices = node.chain.ring_for(account.public, rng)
    ring_keys = tuple(node.chain.pool[index] for index in indices)
    note = Output(key=node.faucet.accounts[1].public, value=990)
    tagged = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(1000,),
        rings=(ring_keys,),
        outputs=(note,),
        fee=10,
        signatures=(None,),
        tags=((ring.constant(1),),),
    )
    return tagged, (indices,)


def confirmed_transaction(node: N.Node) -> tuple[C.Block, dict, str]:
    """Submit one spend, mine it, and return `(block, payload, full txid)`."""
    tagged, indices = spend(node, random.Random(3))
    identifier = node.chain.submit(tagged, indices)
    node.mine()
    block = node.chain.blocks[1]
    payload = block.transactions[0]
    return block, payload, identifier.hex()


# ------------------------------------------------------------------ addresses
def own_meta_address(node: N.Node, index: int = 0) -> str:
    return node.faucet.accounts[index].address


def own_plain_address(node: N.Node, index: int = 0) -> str:
    return node.faucet.accounts[index].public_address


def foreign_meta_address(node: N.Node) -> str:
    """A checksum-valid meta-address that is not any account of `node`.

    Built from account 1's spend public key and account 0's viewing public key: both are valid
    public values, the encoding parses, and no keypair here owns it. Cheaper than deriving a
    second wallet.
    """
    reference = node.faucet.accounts[0].meta()
    foreign = ST.MetaAddress(
        spend_public=node.faucet.accounts[1].public,
        tag_image=reference.tag_image,
        view_public=reference.view_public,
    )
    return foreign.encode()


def foreign_plain_address() -> str:
    """A checksum-valid plain address for a key no wallet on this node holds."""
    key = tuple(ring.constant(index + 1) for index in range(SMILE.matrix_rows))
    return A.address_of(key)
