"""Shared helpers for the PLAN A-1 versioned-RPC tests.

These tests are the executable form of ``docs/RPC.md``: the same route names, headers,
status codes and limits. Everything here is deliberately small and explicit so a reader
can compare a test with the document without a layer of testing framework in between.

The server helpers always build the node with ``persist=False`` unless a test says
otherwise: what is under test is the HTTP contract, not the persisted ledger, and the
unpersisted path keeps the suite fast. Tests that inspect ``node.log`` ask for
``persist=True`` explicitly.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from radix_testnet import node as N

#: A valid token: visible ASCII, comfortably over the 32-character minimum.
TOKEN = "rpc-test-token-0123456789abcdefghijklmnop"
#: A second valid token, for rotation and independent-budget tests.
TOKEN_2 = "rpc-test-token-zyxwvutsrqponmlkjihgfedcba"

TOKEN_FILE = "rpc-token"


# ------------------------------------------------------------------ config files


def write_token_file(
    data_dir: Path, *tokens: str, name: str = TOKEN_FILE, mode: int = 0o600
) -> Path:
    """Write a token file the way an operator would: one token per line, mode 0600."""
    path = Path(data_dir) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(tokens) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, mode)
    return path


def write_rpc_config(data_dir: Path, payload: dict) -> Path:
    path = Path(data_dir) / "rpc.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def configure_token(data_dir: Path, *tokens: str) -> Path:
    """The normal deployment: `rpc.json` names a 0600 token file."""
    write_token_file(data_dir, *(tokens or (TOKEN,)))
    return write_rpc_config(data_dir, {"token_file": TOKEN_FILE})


def node_in(data_dir: Path, *, persist: bool = False, **kwargs) -> N.Node:
    """A node that reads `data_dir/rpc.json` (and the chain, when persisting)."""
    return N.Node(data_dir=Path(data_dir), persist=persist, peers=[], **kwargs)


# ----------------------------------------------------------------------- serving


@contextlib.contextmanager
def served(node: N.Node, host: str = "127.0.0.1", **kwargs):
    """Run a real HTTP server for `node` on an ephemeral port."""
    server, node = N.make_server(host, 0, node=node, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, node
    finally:
        server.shutdown()
        server.server_close()


def base_url(server, scheme: str = "http", host: str = "127.0.0.1") -> str:
    return f"{scheme}://{host}:{server.server_address[1]}"


def call(
    server,
    path: str,
    *,
    method: str = "GET",
    body=None,
    token: str | None = None,
    headers: dict | None = None,
    scheme: str = "http",
    context=None,
    timeout: float = 10.0,
):
    """One request, returning ``(status, decoded_body, response_headers)``.

    A refusal is returned, not raised: the status code and the error envelope are the
    point of most of these tests.
    """
    data = None if body is None else json.dumps(body).encode()
    sent = {}
    if data is not None:
        sent["Content-Type"] = "application/json"
    if token is not None:
        sent["Authorization"] = f"Bearer {token}"
    sent.update(headers or {})
    request = urllib.request.Request(
        base_url(server, scheme) + path, data=data, headers=sent, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, _decode(response.read()), response.headers
    except urllib.error.HTTPError as error:
        return error.code, _decode(error.read()), error.headers


def _decode(raw: bytes):
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        return raw


def raw_exchange(server, request: bytes, timeout: float = 10.0, tls=None) -> bytes:
    """Send raw bytes and read until the server closes (HTTP/1.0 replies close).

    A TLS listener answers a cleartext request by failing the handshake and closing; on
    some platforms that surfaces as a reset rather than a clean EOF, which is the case this
    helper is used for, so a connection error returns whatever bytes arrived.
    """
    connection = socket.create_connection(
        ("127.0.0.1", server.server_address[1]), timeout=timeout
    )
    if tls is not None:
        connection = tls.wrap_socket(connection, server_hostname="127.0.0.1")
    chunks = []
    try:
        connection.sendall(request)
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    except (ConnectionError, OSError):
        pass
    finally:
        connection.close()
    return b"".join(chunks)


def raw_head(server, method: str, path: str, headers: dict | None = None) -> bytes:
    port = server.server_address[1]
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", "Connection: close"]
    for name, value in (headers or {}).items():
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def status_of(reply: bytes) -> int | None:
    if not reply:
        return None
    try:
        return int(reply.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return None


def query(path: str) -> dict:
    """The query string of a URL or path, as a dict of decoded values."""
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(path).query))


def path_of(url: str) -> str:
    return urllib.parse.urlsplit(url).path


# ----------------------------------------------------------------------- ledgers


def mine_blocks(node: N.Node, count: int) -> None:
    """Append empty blocks without the wallet: pagination is about block lists."""
    from radix_testnet import chain as C

    for _ in range(count):
        node.chain.mine(timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)


class FakeBlock:
    """A block-shaped object for history tests.

    `Node.history` reads exactly three attributes from a block (height, timestamp,
    transactions), so a fake block is an honest unit under test for the LIST logic. Real
    blocks with real transactions need the real proof system and belong in the end-to-end
    tests; the A-1 contract only concerns how the list is ordered, sliced and paged.
    """

    def __init__(self, height: int, transactions=(), timestamp: int = 1_700_000_000):
        self.height = height
        self.timestamp = timestamp
        self.transactions = tuple(transactions)


def fake_transaction(value: int = 100, fee: int = 1, outputs: int = 1) -> dict:
    return {"fee": fee, "outputs": [{"value": value}] * outputs}


def add_pending(node: N.Node, count: int, *, fee: int = 1) -> list[bytes]:
    """Add `count` identifiable mempool entries; returns their ids."""
    identifiers = []
    for index in range(count):
        identifier = bytes([index + 1]).ljust(32, b"\x00")
        node.chain.mempool[identifier] = {
            "fee": fee + index,
            "outputs": [{"value": 10 + index, "key": []}],
        }
        identifiers.append(identifier)
    return identifiers
