"""PLAN N-12: the second implementation interoperates with the real node.

This is the "two implementations interoperate from the spec" proof. `wire/js/` is a Node.js
client written from `docs/WIRE-PROTOCOL.md` (it never imports `radix_testnet`). This test starts
a real `radix_testnet.node.Node` and `p2p.Server` in-process, runs that client as a separate
process against the listener, and asserts that it:

- completed the hybrid X25519 + ML-KEM-768 handshake and authenticated the server's Ed25519
  signature (the identity it reports as authenticated is compared to the node's real key);
- decrypted the real replies over the sealed session;
- exchanged **several** messages on one session (hello, getmempool, an unknown type answered
  with `error`, and hello again) — so the sequence counters and the request/reply contract are
  exercised;
- is subject to the server's allowlist, and reports the cleartext refusal when it is not on it.

The offline half of the conformance proof (Node recomputing every committed vector) is
`tests/test_wire_protocol.py`.
"""

from __future__ import annotations

import json
import math
import pathlib
import shutil
import subprocess

import pytest

from radix_testnet import p2p as P2P
from radix_testnet.node import Node

ROOT = pathlib.Path(__file__).resolve().parent.parent
INTEROP = ROOT / "wire" / "js" / "interop.mjs"

#: A fixed Ed25519 seed so the allowlist tests can name the client key in advance. The JS client
#: derives the same key pair from it (`identityFromSeed`).
CLIENT_SEED = "99" * 32


def node_available() -> bool:
    executable = shutil.which("node")
    if not executable:
        return False
    probe = subprocess.run(
        [executable, "-e", "require('node:crypto').generateKeyPairSync('ml-kem-768')"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return probe.returncode == 0


pytestmark = pytest.mark.skipif(
    not node_available(), reason="Node.js >= 24 with FIPS 203 ML-KEM-768 is required"
)


def start_node(tmp_path, name="node", trust=None):
    node = Node(data_dir=tmp_path / name, persist=True, peers=[])
    server = P2P.Server(node, host="127.0.0.1", port=0, trust=trust)
    port = server.start()
    return node, server, f"127.0.0.1:{port}"


def run_client(address: str, *, seed: str | None = CLIENT_SEED, trust: list[str] | None = None):
    arguments = ["node", str(INTEROP), address, "--timeout", "20000"]
    if seed is not None:
        arguments += ["--identity-seed", seed]
    if trust:
        arguments += ["--trust", ",".join(trust)]
    return subprocess.run(arguments, capture_output=True, text=True, cwd=ROOT, timeout=180)


def client_identity(seed_hex: str) -> bytes:
    return P2P.NodeKey.from_seed(bytes.fromhex(seed_hex)).public


def test_the_nodejs_client_completes_a_handshake_and_exchanges_messages_with_a_real_node(tmp_path):
    node, server, address = start_node(tmp_path)
    try:
        result = run_client(address)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout.strip().splitlines()[-1])

        # 1. Authentication: the client reports the identity whose Ed25519 signature it checked,
        # and that is the node's real key (not a key it invented for itself).
        assert report["protocol"] == P2P.PROTOCOL_VERSION == 5
        assert report["server_identity"] == node.p2p_key.public_hex
        assert report["transcript"] == report["transcript"].lower()
        assert len(report["transcript"]) == 64

        # 2. Several decrypted replies on ONE sealed session.
        names = [entry["name"] for entry in report["messages"]]
        assert names == ["hello", "getmempool", "unknown-type-is-an-error", "hello-again"]

        first = report["messages"][0]["reply"]
        assert first["type"] == "hello"
        assert first["height"] == node.chain.height == 0
        assert first["tip"] == node.chain.tip.block_hash().hex()
        assert first["genesis"] == node.chain.blocks[0].block_hash().hex()
        # `work` is an integer larger than 2^53; the JS client parses it as an IEEE double, which
        # is exactly the portability caveat the spec records (§1, §17). Compare it approximately.
        assert math.isclose(float(first["work"]), float(node.chain.cumulative_work()), rel_tol=1e-12)

        mempool = report["messages"][1]["reply"]
        assert mempool["type"] == "mempool"
        assert mempool["height"] == node.chain.height
        assert mempool["txs"] == []
        assert mempool["truncated"] is False

        unknown = report["messages"][2]["reply"]
        assert unknown["type"] == "error"
        assert "unknown message type" in unknown["reason"]
        assert "this-type-does-not-exist" in unknown["reason"]

        # The session survived a business error: the same connection still answers.
        assert report["messages"][3]["reply"] == first

        # 3. The client's own identity was a real Ed25519 key it proved possession of.
        assert report["client_identity"] == client_identity(CLIENT_SEED).hex()
    finally:
        server.stop()


def test_the_nodejs_client_is_authenticated_by_the_server_allowlist(tmp_path):
    """A non-empty allowlist authenticates the Node client's key like any other peer."""
    expected = client_identity(CLIENT_SEED)
    node, server, address = start_node(
        tmp_path, trust=P2P.TrustPolicy([expected])
    )
    try:
        result = run_client(address)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout.strip().splitlines()[-1])
        assert report["server_identity"] == node.p2p_key.public_hex
        assert report["messages"][0]["reply"]["type"] == "hello"
    finally:
        server.stop()


def test_the_nodejs_client_surfaces_the_allowlist_refusal_readably(tmp_path):
    """Off the allowlist, the refusal is a cleartext `p2p.refused` the client can report."""
    other = P2P.NodeKey.generate().public
    node, server, address = start_node(tmp_path, trust=P2P.TrustPolicy([other]))
    try:
        result = run_client(address)
        assert result.returncode != 0
        combined = result.stderr + result.stdout
        assert "refused the handshake" in combined, combined
        assert "allowlist" in combined, combined
        assert client_identity(CLIENT_SEED).hex() in combined, combined
    finally:
        server.stop()
