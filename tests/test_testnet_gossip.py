"""Inventory gossip (PLAN N-5): inv/getdata relay, dedup, bounds, mempool sync.

Before this item a block or transaction was pushed to every configured peer and nowhere
else: a node one hop away from the miner received it, a node two hops away never did.
These tests pin the replacement -- announce inventory, let the peer ask for what it lacks,
push only that -- and, just as important, the **bounds** that keep it from being a way to
make a node do unbounded work or grow unbounded memory:

* the ``inv``/``getdata``/``mempool`` caps are refused by name when a peer exceeds them, and
  a peer that announces data it never sends costs this node one reply and no state;
* dedup is asserted as an **exact count** -- one admission and one relay for an item that
  three peers all offer, not merely a correct end state -- and the dedup windows have fixed
  maximum sizes (``SEEN_BLOCKS_MAX`` / ``SEEN_TXS_MAX``) rather than growing per peer message;
* a block propagates across a **50-node line** where every node has exactly two neighbours,
  so no node talks to every other node, and a node in the middle admits it exactly once.

The proof codec is stubbed for the transaction tests (see ``stubbed_proof_codec``), the same
seam ``test_chaos.py`` and ``test_testnet_peer_dos.py`` use: the properties under test are
the relay's admission counting and bounds, and a real tagged proof costs about a minute to
produce. The block tests use empty blocks mined through ``Chain.mine`` -- real blocks with
real proofs are the slow T-1 suite's and F-4's business.

Why there is no compact-block test beyond the size measurement at the bottom: see
``test_the_measured_block_size_and_the_compact_block_decision`` and docs/GOSSIP.md.
"""

import copy
import io
import json
import pathlib
import random
import time

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import p2p
from radix_testnet.log import Log
from radix_testnet.node import SEEN_BLOCKS_MAX, SEEN_TXS_MAX, Node, _BoundedSet, _TokenBucket
from radix_testnet.tagged import TaggedSpend

from support import fund_node

#: A verifier that accepts everything: these tests are about the relay, not the proof system.
ACCEPT_EVERYTHING = lambda parameters, spend: True  # noqa: E731 - a test seam, not style


@pytest.fixture(autouse=True)
def stubbed_proof_codec(monkeypatch):
    """No proof is produced or decoded (same seam as test_chaos / test_testnet_peer_dos)."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


# ----------------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def wallet():
    """The protocol's deterministic wallet, derived once (it costs ~1 s)."""
    return P.genesis_wallet(P.parameters())


@pytest.fixture(scope="module")
def genesis_chain():
    """Block zero on the protocol's (burned) genesis, shared by every block-relay test.

    Cloned per node with `clone_chain`: an independent chain object with the same ledger, so
    two nodes in a test are on the same network in exactly the way two real nodes are.
    """
    chain = C.Chain(parameters=P.parameters(), depth=P.DEPTH, verify=ACCEPT_EVERYTHING)
    chain.genesis(P.genesis_allocations(P.parameters()))
    return chain


@pytest.fixture(scope="module")
def funded_chain(tmp_path_factory, wallet):
    """Block zero whose own faucet holds spendable coins, so a transaction can be admitted."""
    template = Node(
        data_dir=tmp_path_factory.mktemp("funded-template"),
        persist=False,
        peers=[],
        faucet=copy.deepcopy(wallet),
    )
    fund_node(template)
    return template.chain


# ------------------------------------------------------------------------------ helpers
def clone_chain(chain):
    """An independent chain object with the same ledger as `chain`.

    ``Chain`` is a dataclass of immutable keys plus mutable containers, so a copy of the
    object with its own containers is a real second node's state (the same trick
    ``test_chaos.py::clone_chain`` performs through the store, but fast enough to build 50
    of them: every key in the ring pool is an immutable tuple and is shared, not copied).
    The state-root assertion is the guard that the copy is really the same ledger.
    """
    clone = copy.copy(chain)
    clone.blocks = list(chain.blocks)
    clone.outputs = dict(chain.outputs)
    clone.allocations = dict(chain.allocations)
    clone.spent_tags = set(chain.spent_tags)
    clone.pending_tags = set(chain.pending_tags)
    clone.mempool = dict(chain.mempool)
    clone.pool = list(chain.pool)
    clone.treasury = dict(chain.treasury)
    clone.immature = dict(chain.immature)
    clone.genesis_allocations = list(chain.genesis_allocations)
    assert clone.state_root() == chain.state_root(), "the clone does not have the same ledger"
    return clone


def make_node(tmp_path, name, chain, wallet):
    """A non-persistent node on a clone of `chain`, with its own wallet copy and p2p key.

    The clone is built *before* the node so `Node` never mines a genesis of its own: the
    expensive part of node construction is the ring-pool sampling that a clone shares, which
    is what makes a 50-node network cheap enough to be a fast test.
    """
    node = Node(
        data_dir=pathlib.Path(tmp_path) / name,
        persist=False,
        peers=[],
        faucet=copy.deepcopy(wallet),
        chain=clone_chain(chain),
    )
    return node


def remember_own_chain(node):
    """Seed a node's dedup window from its chain, as a real node does on startup.

    The nodes in these tests are built from a cloned chain rather than loaded from disk, so
    this is the explicit equivalent of `Node.__init__`'s `_note_chain_tail()` for the state a
    fixture pre-mined before the node existed.
    """
    node._note_chain_tail()


def watch_append(chain, successes):
    """Record every block that actually reaches `chain.append` *and succeeds*."""
    original = chain.append

    def watched(block, *args, **kwargs):
        result = original(block, *args, **kwargs)
        successes.append(block.block_hash().hex())
        return result

    chain.append = watched


def watch_method(owner, name, calls):
    """Wrap `owner.name` so each call is recorded, then delegated to the real method."""
    original = getattr(owner, name)

    def watched(*args, **kwargs):
        calls.append(args[0] if args else None)
        return original(*args, **kwargs)

    setattr(owner, name, watched)


def wait_until(predicate, timeout=60.0, interval=0.01):
    """Poll until `predicate()` is true. Returns elapsed seconds, or None on timeout.

    PLAN N-8 made relaying asynchronous by default: the call returns when the item is queued
    for relay, not when the flood has finished. A test that asserts an end state after a call
    therefore waits for that state explicitly instead of relying on the old blocking call.
    """
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if predicate():
            return time.monotonic() - started
        time.sleep(interval)
    return None


def start_servers(nodes):
    """One real socket listener per node; returns (servers, "host:port" addresses)."""
    servers, addresses = [], []
    for node in nodes:
        server = p2p.Server(node, host="127.0.0.1", port=0)
        addresses.append(f"127.0.0.1:{server.start()}")
        servers.append(server)
    return servers, addresses


def start_server(node):
    """One listener for one node; returns (server, address)."""
    servers, addresses = start_servers([node])
    return servers[0], addresses[0]


def stop_servers(servers):
    for server in servers:
        server.stop()


def wire_line(nodes, addresses):
    """Each node knows only its immediate neighbours: the network is a chain, not a mesh."""
    for index, node in enumerate(nodes):
        node.peers = [
            address
            for address in (
                addresses[index - 1] if index else None,
                addresses[index + 1] if index + 1 < len(nodes) else None,
            )
            if address
        ]


def crafted_payload(node, tag_value=1, fee=100):
    """A balanced, structurally valid wire spend built from this node's own faucet.

    The proof codec is stubbed, so this costs milliseconds instead of a minute; every cheap
    admission rule (tags, anchor, ring membership, balance) is still exercised, which is what
    the relay tests need in order to count a real admission.
    """
    account = node.faucet.accounts[0]
    indices = node.chain.ring_for(account.public, random.Random(3))
    ring_keys = tuple(node.chain.pool[index] for index in indices)
    spend = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(1000,),
        rings=(ring_keys,),
        outputs=(Output(key=node.faucet.accounts[1].public, value=1000 - fee),),
        fee=fee,
        signatures=(None,),
        tags=((ring.constant(tag_value),),),
    )
    return C.spend_to_wire(spend, (indices,))


class ScriptedPeer:
    """A p2p node double: a scripted `handle_p2p` plus a record of what it was asked.

    Used for the peers that are the *subject* of a test -- one that lies about inventory, one
    that only answers the pre-N-5 message set, one that drops a session mid-exchange. It is a
    real listener with a real handshake, so our node's client path runs exactly as it would
    against a bad peer on the network; only the business answers are scripted.
    """

    def __init__(self, handler):
        self.p2p_key = p2p.NodeKey.generate()
        self.p2p_trust = p2p.OPEN
        self.log = Log(None, level="error", stream=io.StringIO())
        self.requests = []
        self._handler = handler

    def handle_p2p(self, message, peer=None):
        self.requests.append(message)
        return self._handler(message)


def serve_scripted(handler):
    """Serve a `ScriptedPeer`; returns (server, address, peer) with a fixed error handler."""
    scripted = ScriptedPeer(handler)
    server = p2p.Server(scripted, host="127.0.0.1", port=0)
    address = f"127.0.0.1:{server.start()}"
    return server, address, scripted


def announced_types(scripted):
    return [message.get("type") for message in scripted.requests]


# =====================================================================================
# 1. Inventory bounds: a peer cannot make the node hash, remember or fetch the unbounded
# =====================================================================================
def test_an_inv_over_the_block_limit_is_refused(tmp_path, genesis_chain, wallet):
    node = make_node(tmp_path, "observer", genesis_chain, wallet)
    server, address = start_server(node)
    try:
        peer = p2p.Peer.parse(address)
        at_limit = [f"{index:064x}" for index in range(p2p.INV_MAX_BLOCKS)]
        reply = peer.call({"type": "inv", "blocks": at_limit, "txs": []})
        assert reply["type"] == "getdata"
        # The reply is itself bounded: an announcement may name more than we will ask for.
        assert len(reply["blocks"]) == p2p.GETDATA_MAX_BLOCKS, reply

        over = [f"{index:064x}" for index in range(p2p.INV_MAX_BLOCKS + 1)]
        with pytest.raises(p2p.PeerError, match="over the limit"):
            peer.call({"type": "inv", "blocks": over, "txs": []})
        with pytest.raises(p2p.PeerError, match="over the limit"):
            peer.call({"type": "inv", "blocks": [], "txs": [f"{i:064x}" for i in range(p2p.INV_MAX_TXS + 1)]})
        # The listener survived every refusal and still reports its chain.
        assert peer.call({"type": "hello"})["type"] == "hello"
    finally:
        stop_servers([server])


def test_an_inv_with_a_malformed_entry_is_refused_by_name(tmp_path, genesis_chain, wallet):
    node = make_node(tmp_path, "observer", genesis_chain, wallet)
    server, address = start_server(node)
    try:
        peer = p2p.Peer.parse(address)
        with pytest.raises(p2p.PeerError, match="not hex"):
            peer.call({"type": "inv", "blocks": ["zz"], "txs": []})
        with pytest.raises(p2p.PeerError, match="not 32"):
            peer.call({"type": "inv", "blocks": [], "txs": ["00"]})
        with pytest.raises(p2p.PeerError, match="not a list"):
            peer.call({"type": "inv", "blocks": 7, "txs": []})
        assert peer.call({"type": "hello"})["type"] == "hello"
    finally:
        stop_servers([server])


def test_an_announcement_never_makes_the_node_request_more_than_the_caps(
    tmp_path, genesis_chain, wallet
):
    """64 unknown blocks and 256 unknown transactions: the reply still names one capped batch."""
    node = make_node(tmp_path, "observer", genesis_chain, wallet)
    server, address = start_server(node)
    try:
        blocks = [f"{index + 1000:064x}" for index in range(p2p.INV_MAX_BLOCKS)]
        txs = [f"{index + 2000:064x}" for index in range(p2p.INV_MAX_TXS)]
        reply = p2p.Peer.parse(address).call({"type": "inv", "blocks": blocks, "txs": txs})
        assert reply["type"] == "getdata"
        assert len(reply["blocks"]) == p2p.GETDATA_MAX_BLOCKS
        assert len(reply["txs"]) == p2p.GETDATA_MAX_TXS
        # Nothing was remembered about an announcement whose bodies never arrived.
        assert len(node.seen_blocks) == 1, "an announcement without a body grew the dedup window"
        assert len(node.seen_txs) == 0
    finally:
        stop_servers([server])


def test_a_getdata_request_over_the_limit_is_refused(tmp_path, genesis_chain, wallet):
    node = make_node(tmp_path, "server", genesis_chain, wallet)
    server, address = start_server(node)
    try:
        peer = p2p.Peer.parse(address)
        over = [f"{index:064x}" for index in range(p2p.GETDATA_MAX_TXS + 1)]
        with pytest.raises(p2p.PeerError, match="over the limit"):
            peer.call({"type": "getdata", "txs": over})
        # PLAN N-10 lifted the old block-pull refusal: a sync receiver asks for block bodies
        # by height, and this node serves the ones it has. The pull is still bounded -- more
        # heights than one message may name is refused by name, not truncated.
        reply = peer.call({"type": "getdata", "blocks": [0], "txs": []})
        assert reply["type"] == "data"
        assert [item["height"] for item in reply["blocks"]] == [0]
        with pytest.raises(p2p.PeerError, match="over the limit"):
            peer.call(
                {"type": "getdata", "blocks": list(range(p2p.GETDATA_MAX_BLOCKS + 1))}
            )
        # Bodies of two kinds in one request are still refused: one message, one meaning.
        with pytest.raises(p2p.PeerError, match="not both"):
            peer.call({"type": "getdata", "blocks": [0], "txs": [f"{1:064x}"]})
        assert peer.call({"type": "hello"})["type"] == "hello"
    finally:
        stop_servers([server])


def test_getdata_serves_pending_bodies_and_names_the_missing_ones(
    tmp_path, genesis_chain, wallet
):
    node = make_node(tmp_path, "server", genesis_chain, wallet)
    wanted = [bytes([index]) * 32 for index in range(3)]
    for identifier in wanted:
        node.chain.mempool[identifier] = {"v": C.ENVELOPE_VERSION, "marker": identifier.hex()}
    server, address = start_server(node)
    try:
        reply = p2p.Peer.parse(address).call(
            {"type": "getdata", "txs": [identifier.hex() for identifier in wanted] + ["ff" * 32]}
        )
        assert reply["type"] == "data"
        assert [payload["marker"] for payload in reply["txs"]] == [
            identifier.hex() for identifier in wanted
        ]
        assert reply["missing"] == ["ff" * 32], (
            "an id the node does not have must be named as missing, not silently dropped"
        )
    finally:
        stop_servers([server])


def test_getdata_is_bounded_by_bytes_not_only_by_entry_count(tmp_path, genesis_chain, wallet):
    """A count bound alone still allows megabytes: the byte cap is what bounds the reply."""
    node = make_node(tmp_path, "server", genesis_chain, wallet)
    blob = "x" * 1_000_000
    identifiers = [bytes([index]) * 32 for index in range(1, 7)]
    for identifier in identifiers:
        node.chain.mempool[identifier] = {"v": C.ENVELOPE_VERSION, "blob": blob}
    server, address = start_server(node)
    try:
        reply = p2p.Peer.parse(address).call(
            {"type": "getdata", "txs": [identifier.hex() for identifier in identifiers]}
        )
        assert reply["type"] == "data"
        served = sum(len(C.canonical_payload(payload)) for payload in reply["txs"])
        assert served <= p2p.GETDATA_MAX_BYTES
        assert reply["txs"], "the request fit nothing even though 4 MiB is the cap"
        assert len(reply["missing"]) == len(identifiers) - len(reply["txs"])
    finally:
        stop_servers([server])


def test_a_getmempool_reply_is_bounded_and_lists_pending_ids(tmp_path, genesis_chain, wallet):
    node = make_node(tmp_path, "server", genesis_chain, wallet)
    identifiers = [bytes([index]) * 32 for index in range(2)]
    for identifier in identifiers:
        node.chain.mempool[identifier] = {"v": C.ENVELOPE_VERSION}
    server, address = start_server(node)
    try:
        reply = p2p.Peer.parse(address).call({"type": "getmempool"})
        assert reply["type"] == "mempool"
        assert reply["txs"] == [identifier.hex() for identifier in identifiers]
        assert reply["truncated"] is False
        assert reply["height"] == node.chain.height
    finally:
        stop_servers([server])


# =====================================================================================
# 2. Bad peers: lying, silent, or pushing garbage must cost a bound, never a hang
# =====================================================================================
def test_a_peer_that_announces_and_never_sends_does_not_hang_the_node(
    tmp_path, genesis_chain, wallet
):
    """The receiver keeps no state pending a body, so a silent announcer costs one reply."""
    node = make_node(tmp_path, "observer", genesis_chain, wallet)
    server, address = start_server(node)
    ghost = p2p.Peer.parse(address, key=p2p.NodeKey.generate(), trust=p2p.OPEN, timeout=5)
    connection, session = ghost.session()
    try:
        fake = "ab" * 32
        for _ in range(10):
            reply = session.request({"type": "inv", "blocks": [fake], "txs": [fake]})
            assert reply == {"type": "getdata", "blocks": [fake], "txs": [fake]}
        # The silent announcer holds its session open. Another peer must still be served, and
        # the node must not have accumulated anything for the bodies that never arrived.
        started = time.monotonic()
        hello = p2p.Peer.parse(address, timeout=5).call({"type": "hello"})
        handled_in = time.monotonic() - started
        assert hello["type"] == "hello"
        assert handled_in < 5.0, f"the node did not answer while a silent announcer held a session"
        assert len(node.seen_blocks) == 1, "an unsent body grew the dedup window"
    finally:
        connection.close()
        stop_servers([server])


def test_a_malformed_peer_reply_does_not_hang_mempool_sync(tmp_path, genesis_chain, wallet):
    node = make_node(tmp_path, "syncer", genesis_chain, wallet)

    def handler(message):
        if message["type"] == "getmempool":
            return {"type": "mempool", "height": 0, "txs": [], "truncated": False}
        return {"type": "data", "txs": "not a list", "missing": []}

    server, address, _scripted = serve_scripted(handler)
    try:
        outcome = node.sync_mempool(address)
        assert outcome["fetched"] == 0
        assert outcome["advertised"] == 0
    finally:
        server.stop()


def test_a_lying_peer_cannot_make_the_node_fetch_more_than_one_capped_batch(
    tmp_path, genesis_chain, wallet
):
    """The peer advertises 256 unknown ids; the node asks for `GETDATA_MAX_TXS` of them."""
    node = make_node(tmp_path, "syncer", genesis_chain, wallet)
    advertised = [bytes([index % 251, index // 251]) + b"\x00" * 30 for index in range(256)]

    def handler(message):
        if message["type"] == "getmempool":
            return {"type": "mempool", "height": 0, "txs": [item.hex() for item in advertised],
                    "truncated": False}
        if message["type"] == "getdata":
            return {"type": "data", "txs": [], "missing": message["txs"]}
        return {"type": "error", "reason": "unknown"}

    server, address, scripted = serve_scripted(handler)
    try:
        first = node.sync_mempool(address)
        requests = [message for message in scripted.requests if message["type"] == "getdata"]
        assert len(requests) == 1, "one call fetched more than one batch"
        assert len(requests[0]["txs"]) == p2p.GETDATA_MAX_TXS
        assert first["more"] is True, "the caller must be told a capped fetch was truncated"

        second = node.sync_mempool(address)
        assert second["advertised"] == len(advertised)
        requests = [message for message in scripted.requests if message["type"] == "getdata"]
        assert len(requests) == 2
        assert all(len(request["txs"]) == p2p.GETDATA_MAX_TXS for request in requests)
    finally:
        server.stop()


def test_a_peer_advertising_more_ids_than_the_protocol_cap_is_refused(
    tmp_path, genesis_chain, wallet
):
    node = make_node(tmp_path, "syncer", genesis_chain, wallet)
    over = [f"{index:064x}" for index in range(p2p.MEMPOOL_SYNC_MAX + 1)]

    def handler(message):
        if message["type"] == "getmempool":
            return {"type": "mempool", "height": 0, "txs": over, "truncated": False}
        return {"type": "data", "txs": [], "missing": []}

    server, address, scripted = serve_scripted(handler)
    try:
        with pytest.raises(p2p.PeerError, match="over the limit"):
            node.sync_mempool(address)
        assert "getdata" not in announced_types(scripted), (
            "an over-limit advertisement made the node start fetching"
        )
    finally:
        server.stop()


def test_a_peer_that_refuses_the_mempool_request_is_an_error_not_a_hang(
    tmp_path, genesis_chain, wallet
):
    node = make_node(tmp_path, "syncer", genesis_chain, wallet)

    def handler(message):
        return {"type": "error", "reason": "unknown message type 'getmempool'"}

    server, address, _scripted = serve_scripted(handler)
    try:
        with pytest.raises(p2p.PeerError, match="refused the mempool request"):
            node.sync_mempool(address)
    finally:
        server.stop()


# =====================================================================================
# 3. Block relay: one admission and one relay per block, no fetch of what is held
# =====================================================================================
def test_a_block_offered_by_three_peers_is_admitted_and_relayed_once(
    tmp_path, genesis_chain, wallet
):
    """The exact-count dedup claim: three offers, one append, one relay."""
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    observer = make_node(tmp_path, "observer", genesis_chain, wallet)
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    block_hash = block.block_hash().hex()

    appends, broadcasts = [], []
    watch_append(observer.chain, appends)
    watch_method(observer, "broadcast_block", broadcasts)

    replies = [
        observer.handle_p2p(
            {"type": "block", "block": block.to_wire(), "hash": block_hash},
            peer=bytes([index]) * 32,
        )
        for index in (1, 2, 3)
    ]

    assert replies[0] == {"type": "ok", "height": 1}
    assert [reply.get("known") for reply in replies[1:]] == [True, True], replies
    assert appends == [block_hash], f"the block was appended {len(appends)} times, not once"
    assert broadcasts == [block], f"the block was relayed {len(broadcasts)} times, not once"
    assert observer.chain.height == 1
    assert block_hash in observer.seen_blocks


def test_concurrent_duplicate_block_pushes_admit_the_block_once(
    tmp_path, genesis_chain, wallet
):
    """Eight peers pushing the same block at once: the lock makes exactly one of them the winner.

    The sequential three-offer test would pass even if the check-then-append were racy. This
    one starts every offer from a barrier, which is what makes the in-lock re-check earned:
    without it two threads can both pass the "unknown" test and the loser gets a fork error
    instead of ``known``.
    """
    import threading

    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    observer = make_node(tmp_path, "observer", genesis_chain, wallet)
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    appends = []
    watch_append(observer.chain, appends)
    barrier = threading.Barrier(8)
    replies = []

    def offer(index):
        barrier.wait()
        try:
            replies.append(
                observer.handle_p2p(
                    {"type": "block", "block": block.to_wire()},
                    peer=bytes([index]) * 32,
                )
            )
        except Exception as error:  # noqa: BLE001 - the assertion below is the finding
            replies.append(error)

    threads = [threading.Thread(target=offer, args=(index,)) for index in range(1, 9)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(replies) == 8, "a concurrent offer did not complete"
    assert not any(isinstance(reply, Exception) for reply in replies), replies
    assert all(reply.get("type") == "ok" for reply in replies), replies
    assert sum(1 for reply in replies if not reply.get("known")) == 1, (
        replies,
        "exactly one of the concurrent offers must apply the block, the rest must see it known",
    )
    assert appends == [block.block_hash().hex()]
    assert observer.chain.height == 1


def test_concurrent_duplicate_transaction_pushes_are_verified_and_relayed_once(
    tmp_path, funded_chain, wallet
):
    """Same claim for a transaction: one proof check and one relay for eight simultaneous offers."""
    import threading

    node = make_node(tmp_path, "receiver", funded_chain, wallet)
    payload = crafted_payload(node)
    verifications = []
    node.chain.verify = lambda parameters, spend: verifications.append(spend) or True
    relays = []
    watch_method(node, "relay_tx", relays)
    downstream_server, downstream_address, downstream = serve_scripted(
        lambda message: {"type": "getdata", "blocks": [], "txs": []}
    )
    node.peers = [downstream_address]
    barrier = threading.Barrier(8)
    replies = []

    def offer(index):
        barrier.wait()
        try:
            replies.append(
                node.handle_p2p({"type": "tx", "payload": payload}, peer=bytes([index]) * 32)
            )
        except Exception as error:  # noqa: BLE001
            replies.append(error)

    threads = [threading.Thread(target=offer, args=(index,)) for index in range(1, 9)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    # PLAN N-8: the relay runs on a bounded queue, so wait for it to drain before counting
    # what the downstream peer was sent.
    assert node.wait_for_relay(30), "the relay queue did not drain"
    downstream_server.stop()

    assert not any(isinstance(reply, Exception) for reply in replies), replies
    assert len(verifications) == 1, (
        f"{len(verifications)} proof checks for eight simultaneous offers of one transaction"
    )
    assert len(relays) == 1, f"{len(relays)} relay calls for one admission"
    assert announced_types(downstream) == ["inv"], "the transaction was announced twice"
    assert len(node.chain.mempool) == 1


def test_a_block_this_node_holds_is_not_fetched_again(tmp_path, genesis_chain, wallet):
    """Announce a block back to the node that has it: the answer names nothing to fetch."""
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    observer = make_node(tmp_path, "observer", genesis_chain, wallet)
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    reply = observer.handle_p2p({"type": "block", "block": block.to_wire()})
    assert reply["type"] == "ok"

    server, address = start_server(observer)
    try:
        answer = p2p.Peer.parse(address).call(
            {"type": "inv", "blocks": [block.block_hash().hex()], "txs": []}
        )
        assert answer == {"type": "getdata", "blocks": [], "txs": []}
    finally:
        stop_servers([server])


def test_a_duplicate_block_push_is_acknowledged_not_reapplied(
    tmp_path, genesis_chain, wallet
):
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    observer = make_node(tmp_path, "observer", genesis_chain, wallet)
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    appends = []
    watch_append(observer.chain, appends)
    first = observer.handle_p2p({"type": "block", "block": block.to_wire()})
    second = observer.handle_p2p({"type": "block", "block": block.to_wire()})
    assert first == {"type": "ok", "height": 1}
    assert second == {"type": "ok", "height": 1, "known": True}
    assert appends == [block.block_hash().hex()], "a duplicated block reached the chain twice"


def test_a_claimed_hash_that_does_not_match_the_body_is_refused(
    tmp_path, genesis_chain, wallet
):
    """The optional hash is a dedup shortcut; it may never be believed over the block."""
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    observer = make_node(tmp_path, "observer", genesis_chain, wallet)
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    wrong = "11" * 32
    reply = observer.handle_p2p(
        {"type": "block", "block": block.to_wire(), "hash": wrong}
    )
    assert reply["type"] == "error"
    assert "does not match" in reply["reason"]
    assert observer.chain.height == 0, "a mislabelled block was applied"


def test_dedup_does_not_hide_a_fork_refusal(tmp_path, genesis_chain, wallet):
    """A competing block is a different hash, so it reaches the fork rules and is refused."""
    first = make_node(tmp_path, "first", genesis_chain, wallet)
    second = make_node(tmp_path, "second", genesis_chain, wallet)
    first_block = first.chain.mine(
        timestamp=first.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    second.chain.mine(
        timestamp=second.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    reply = second.handle_p2p({"type": "block", "block": first_block.to_wire()})
    assert reply["type"] == "error", reply
    assert "does not follow our tip" in reply["reason"] or "fork" in reply["reason"], reply
    assert second.chain.height == 1
    assert first_block.block_hash().hex() not in second.seen_blocks


def test_an_orphan_block_is_refused_and_is_not_remembered_as_known(
    tmp_path, genesis_chain, wallet
):
    """Out-of-order delivery is refused (not buffered) and the refusal does not poison dedup."""
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    observer = make_node(tmp_path, "observer", genesis_chain, wallet)
    first_block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    second_block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + 2 * C.TARGET_INTERVAL, allow_empty=True
    )
    refused = observer.handle_p2p({"type": "block", "block": second_block.to_wire()})
    assert refused["type"] == "error"
    assert "does not follow our tip" in refused["reason"]
    assert second_block.block_hash().hex() not in observer.seen_blocks, (
        "a refused block was marked as known, so a later valid delivery would be ignored"
    )

    assert observer.handle_p2p({"type": "block", "block": first_block.to_wire()})["type"] == "ok"
    assert observer.handle_p2p({"type": "block", "block": second_block.to_wire()})["type"] == "ok"
    assert observer.chain.height == 2


def test_an_unreachable_peer_is_reported_and_does_not_fail_the_announcement(
    tmp_path, genesis_chain, wallet
):
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    miner.peers = ["127.0.0.1:1"]
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    # PLAN N-8: relaying is asynchronous by default; this test reads the outcome, so it asks
    # for the blocking form.
    results = miner.broadcast_block(block, wait=True)
    assert "unreachable" in results["127.0.0.1:1"], results
    assert miner.chain.height == 1, "a dead peer changed the miner's own state"


def test_a_pre_n5_peer_still_receives_a_block_and_a_transaction(
    tmp_path, genesis_chain, wallet
):
    """Mixed v4 network: an old node refuses `inv` and the announcer falls back to direct push.

    Adding message types is additive by design, so this case has a defined behaviour rather
    than a silent loss: the announcement is retried in the pre-N-5 shape. It is one hop and
    has no inventory dedup, which is exactly the old behaviour.
    """
    miner = make_node(tmp_path, "miner", genesis_chain, wallet)
    block = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    payload = {"v": 1, "anchor": "00", "signatures": []}

    def old_node(message):
        if message["type"] == "inv":
            return {"type": "error", "reason": "unknown message type 'inv'"}
        if message["type"] == "block":
            return {"type": "ok", "height": 1}
        if message["type"] == "tx":
            return {"type": "ok", "id": "ab" * 8}
        return {"type": "error", "reason": f"unknown message type {message['type']!r}"}

    server, address, scripted = serve_scripted(old_node)
    try:
        miner.peers = [address]
        block_results = miner.broadcast_block(block, wait=True)
        assert block_results == {address: "ok"}, block_results
        tx_results = miner.relay_tx(payload, wait=True)
        assert tx_results == {address: "ok"}, tx_results
        assert announced_types(scripted) == ["inv", "block", "inv", "tx"], announced_types(
            scripted
        )
    finally:
        server.stop()


# =====================================================================================
# 4. Transaction relay and mempool sync
# =====================================================================================
def test_a_transaction_offered_by_three_peers_is_admitted_and_relayed_once(
    tmp_path, funded_chain, wallet
):
    """The same transaction from three peers: one proof check, one relay, one mempool entry."""
    node = make_node(tmp_path, "receiver", funded_chain, wallet)
    payload = crafted_payload(node)
    verifications = []
    node.chain.verify = lambda parameters, spend: verifications.append(spend) or True
    relays = []
    watch_method(node, "relay_tx", relays)

    # A downstream peer that already has the transaction: its answer is an empty want-list, so
    # "relayed once" is counted on the relay call *and* on the one announcement it made.
    downstream_server, downstream_address, downstream = serve_scripted(
        lambda message: {"type": "getdata", "blocks": [], "txs": []}
    )
    node.peers = [downstream_address]
    try:
        replies = [
            node.handle_p2p({"type": "tx", "payload": payload}, peer=bytes([index]) * 32)
            for index in (1, 2, 3)
        ]
        # PLAN N-8: the admission is synchronous, the relay is queued; wait for it to drain so
        # "relayed once" is counted against the downstream peer rather than a race.
        assert node.wait_for_relay(30), "the relay queue did not drain"
    finally:
        downstream_server.stop()

    assert replies[0]["type"] == "ok" and "id" in replies[0], replies[0]
    assert [reply.get("known") for reply in replies[1:]] == [True, True], replies
    assert len(verifications) == 1, (
        f"the proof was checked {len(verifications)} times for three offers; it must be once"
    )
    assert len(relays) == 1, (
        f"the transaction was relayed {len(relays)} times for three offers; it must be once"
    )
    assert announced_types(downstream) == ["inv"], (
        "the transaction was announced more than once downstream"
    )
    assert len(node.chain.mempool) == 1
    assert node.transaction_key(payload) in node.seen_txs


def test_an_invalid_transaction_is_verified_once_not_once_per_retry(
    tmp_path, funded_chain, wallet
):
    node = make_node(tmp_path, "receiver", funded_chain, wallet)
    payload = crafted_payload(node)
    verifications = []
    node.chain.verify = lambda parameters, spend: verifications.append(spend) or False
    relays = []
    watch_method(node, "relay_tx", relays)

    first = node.handle_p2p({"type": "tx", "payload": payload})
    second = node.handle_p2p({"type": "tx", "payload": payload})

    assert first["type"] == "error"
    assert second.get("known") is True, second
    assert len(verifications) == 1, "a repeated invalid transaction was verified again"
    assert relays == [], "a transaction that was never admitted was relayed"
    assert node.chain.mempool == {}


def test_a_transaction_relays_across_a_line_of_nodes(tmp_path, funded_chain, wallet):
    """Five nodes, each wired only to its neighbours: the transaction reaches the far end."""
    nodes = [
        make_node(tmp_path, f"node{index}", funded_chain, wallet) for index in range(5)
    ]
    for node in nodes:
        node.peer_verify_budget = _TokenBucket(8, 1.0)
    verifications = []
    relays = []
    for node in nodes:
        node.chain.verify = lambda parameters, spend, sink=verifications: (
            sink.append(spend) or True
        )
        watch_method(node, "relay_tx", relays)
    servers, addresses = start_servers(nodes)
    try:
        wire_line(nodes, addresses)
        payload = crafted_payload(nodes[0])
        transaction_id = nodes[0].transaction_key(payload)
        nodes[0].submit_raw(payload)

        # PLAN N-8: the relay is asynchronous now, so wait for the end state explicitly: every
        # node has the transaction in its mempool, exactly one proof check and one relay call
        # per node (the source's own submit included).
        settled = wait_until(
            lambda: all(len(node.chain.mempool) == 1 for node in nodes)
            and len(verifications) == len(nodes)
            and len(relays) == len(nodes),
            60,
        )
        assert settled is not None, (
            [len(node.chain.mempool) for node in nodes],
            len(verifications),
            len(relays),
            "the transaction did not reach every node in the line",
        )

        assert all(len(node.chain.mempool) == 1 for node in nodes), (
            [len(node.chain.mempool) for node in nodes],
            "the transaction did not reach every node in the line",
        )
        assert all(
            transaction_id in {identifier.hex() for identifier in node.chain.mempool}
            for node in nodes
        )
        # One proof check per node: the relay hop advertises first, so the body is only sent
        # to a peer that lacks it and an echo is answered from the dedup window.
        assert len(verifications) == len(nodes), (
            f"{len(verifications)} verifications for {len(nodes)} nodes"
        )
        # One relay call per node: the source's own submit, then one per newly admitted hop.
        assert len(relays) == len(nodes), f"{len(relays)} relay calls for {len(nodes)} nodes"
    finally:
        stop_servers(servers)


def test_mempool_sync_fetches_only_what_is_missing(tmp_path, funded_chain, wallet):
    source = make_node(tmp_path, "source", funded_chain, wallet)
    syncer = make_node(tmp_path, "syncer", funded_chain, wallet)
    verifications = []
    source.chain.verify = lambda parameters, spend: True
    syncer.chain.verify = lambda parameters, spend: verifications.append(spend) or True
    source.peer_verify_budget = _TokenBucket(8, 1.0)
    syncer.peer_verify_budget = _TokenBucket(8, 1.0)

    first_payload = crafted_payload(source, tag_value=1)
    second_payload = crafted_payload(source, tag_value=2)
    source.submit_raw(first_payload)
    source.submit_raw(second_payload)
    assert len(source.chain.mempool) == 2

    server, address = start_server(source)
    try:
        outcome = syncer.sync_mempool(address)
        assert outcome["fetched"] == 2, outcome
        assert outcome["advertised"] == 2
        assert len(syncer.chain.mempool) == 2
        assert set(syncer.chain.mempool) == set(source.chain.mempool)
        assert len(verifications) == 2, "a fetched transaction was verified more than once"

        again = syncer.sync_mempool(address)
        assert again["fetched"] == 0, "a synced transaction was fetched again"
        assert again["known"] == 2
        assert len(verifications) == 2, "a known transaction was verified again"
    finally:
        stop_servers([server])


def test_mempool_sync_of_an_empty_peer_is_a_no_op(tmp_path, funded_chain, wallet):
    node = make_node(tmp_path, "syncer", funded_chain, wallet)
    server, address = start_server(node)
    try:
        outcome = node.sync_mempool(address)
        assert outcome["fetched"] == 0
        assert outcome["known"] == 0
        assert outcome["advertised"] == 0
        assert outcome["more"] is False
    finally:
        stop_servers([server])


def test_the_dedup_windows_are_bounded_and_evict_oldest_first(
    tmp_path, genesis_chain, wallet
):
    """The memory claim: the windows cannot grow past their caps, and evict the oldest item."""
    window = _BoundedSet(3)
    assert window.add("a") is True
    assert window.add("b") is True
    assert window.add("a") is False, "add must report duplicates, not just remember them"
    assert window.add("c") is True
    assert window.add("d") is True
    assert len(window) == 3
    assert "a" not in window, "the oldest entry was not evicted"
    assert [item for item in ("b", "c", "d") if item in window] == ["b", "c", "d"]

    node = make_node(tmp_path, "bounded", genesis_chain, wallet)
    assert node.seen_blocks.maximum == SEEN_BLOCKS_MAX
    assert node.seen_txs.maximum == SEEN_TXS_MAX


# =====================================================================================
# 5. The multi-node propagation claim: a block crosses a network that is not a mesh
# =====================================================================================
def test_a_block_propagates_across_fifty_relayed_nodes_and_is_admitted_once_each(
    tmp_path, genesis_chain, wallet
):
    """PLAN N-5's done-when, at the size the plan names: 50 nodes, line topology.

    Node 0 mines an empty block. Every node is wired only to its immediate neighbours, so the
    block can only reach node 49 by 49 relay hops -- there is no node that talks to every other
    node. The assertions are exact: every one of the 49 receivers appends the block exactly
    once and every one of the 50 nodes announces it exactly once, which is the "a node in the
    middle does not receive it twice" claim counted rather than eyeballed.

    This is measured as a fast test on purpose. PLAN N-8 made the relay asynchronous, so
    `broadcast_block` no longer returns after the whole flood: this test asks for the blocking
    first hop and then waits for the end state explicitly. The measured wall time is reported
    in the assertion message; the bound is a hang guard, not a latency target (F-4 is the item
    that measures propagation latency on a real testnet).
    """
    node_count = 50
    nodes = [
        make_node(tmp_path, f"node{index}", genesis_chain, wallet)
        for index in range(node_count)
    ]
    servers, addresses = start_servers(nodes)
    try:
        wire_line(nodes, addresses)
        miner = nodes[0]
        block = miner.chain.mine(
            timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
        )
        block_hash = block.block_hash().hex()

        appends = [[] for _ in range(node_count)]
        broadcasts = [[] for _ in range(node_count)]
        for index, node in enumerate(nodes):
            watch_append(node.chain, appends[index])
            watch_method(node, "broadcast_block", broadcasts[index])

        started = time.monotonic()
        results = miner.broadcast_block(block, wait=True)
        assert list(results.values()) == ["ok"], results
        # The first hop is acknowledged; the rest of the line is asynchronous. Wait for the two
        # end states the synchronous form used to guarantee on return: every node appended the
        # block, and every node relayed it exactly once.
        reached = wait_until(lambda: all(node.chain.height == 1 for node in nodes), 60)
        relayed = wait_until(lambda: all(len(entries) == 1 for entries in broadcasts), 60)
        elapsed = time.monotonic() - started
        assert reached is not None, (
            [node.chain.height for node in nodes],
            "the block did not reach every node",
        )
        assert relayed is not None, (
            [len(entries) for entries in broadcasts],
            "a node did not relay the block",
        )

        assert all(node.chain.height == 1 for node in nodes), (
            [node.chain.height for node in nodes],
            "the block did not reach every node",
        )
        assert len({node.chain.tip.block_hash() for node in nodes}) == 1
        assert nodes[-1].chain.tip.block_hash() == block.block_hash()
        assert appends[0] == [], "the miner re-appended its own block"
        assert all(entries == [block_hash] for entries in appends[1:]), (
            [len(entries) for entries in appends[1:]],
            "a node in the middle admitted the block a number of times other than once",
        )
        assert all(entries == [block] for entries in broadcasts), (
            [len(entries) for entries in broadcasts],
            "a node relayed the block a number of times other than once",
        )
        assert elapsed < 60.0, f"50-hop relay took {elapsed:.1f}s, which is a hang, not a test"
        # The measured figure is the evidence; it is also why this is not a slow test.
        print(
            f"\n50-node line: block {block_hash[:16]} relayed to all 50 nodes "
            f"in {elapsed * 1000:.0f} ms ({len(nodes)} listeners, 49 relay hops)"
        )
        assert elapsed >= 0.0
    finally:
        stop_servers(servers)


def test_a_block_crosses_a_hub_to_nodes_that_never_talk_to_each_other(
    tmp_path, genesis_chain, wallet
):
    """Star topology: the leaves have exactly one peer (the hub) and never speak to each other.

    This is the other shape of the same claim. It also exercises the hub's fan-out: one
    accepted block is announced to every leaf, and each leaf's echo is answered from the
    dedup window instead of causing a second exchange.
    """
    hub = make_node(tmp_path, "hub", genesis_chain, wallet)
    leaves = [make_node(tmp_path, f"leaf{index}", genesis_chain, wallet) for index in range(8)]
    servers, addresses = start_servers([hub, *leaves])
    try:
        hub_address, leaf_addresses = addresses[0], addresses[1:]
        hub.peers = list(leaf_addresses)
        for leaf in leaves:
            assert leaf.peers == []
            leaf.peers = [hub_address]

        leaf = leaves[0]
        block = leaf.chain.mine(
            timestamp=leaf.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
        )
        results = leaf.broadcast_block(block, wait=True)
        assert results == {hub_address: "ok"}, results
        assert hub.chain.height == 1
        # The hub announces on to the leaves asynchronously (PLAN N-8): wait for the star to
        # converge instead of assuming the call walked it.
        arrived = wait_until(
            lambda: all(node.chain.height == 1 for node in leaves), 60
        )
        assert arrived is not None, (
            [node.chain.height for node in [hub, *leaves]],
            "the block did not reach every leaf",
        )
        assert all(node.chain.height == 1 for node in leaves)
        assert len({node.chain.tip.block_hash() for node in [hub, *leaves]}) == 1
        # The leaves only ever spoke to the hub; the hub is what carried the block across.
        assert all(leaf.peers == [hub_address] for leaf in leaves)
    finally:
        stop_servers(servers)


# =====================================================================================
# 6. The compact-block decision, measured rather than assumed
# =====================================================================================
def test_the_measured_block_size_and_the_compact_block_decision(tmp_path, monkeypatch):
    """Measure first, then decide: what a block costs, and what a compact block would save.

    A compact (BIP-152-style) block replaces the transaction bodies with short ids and lets the
    receiver rebuild them from its mempool. Here a transaction is ~1,024 ring references plus
    one encoded proof, so a block is dominated by transaction bytes and a compact scheme would
    remove almost all of them when the receiver already has the transactions. The measurement
    below is what the decision is based on, and the decision itself is in docs/GOSSIP.md:
    **compact blocks are not implemented in N-5**, because the bytes a compact block would save
    are not the dominant cost of a relay hop here (the per-hop proof verification is, and a
    compact block does not avoid it), while the reconstruction-and-fallback path is a second
    way to assemble a block -- exactly the kind of code a prototype should not add without a
    latency target that needs it (that target is F-4's, on a wide-area 50-node testnet).
    """
    # A realistic proof: one encoded proof per input, as the real encoder produces.
    proof_bytes = C.encoded_proof_bytes(P.parameters())
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"\x00" * proof_bytes)

    template = Node(
        data_dir=pathlib.Path(tmp_path) / "measure",
        persist=False,
        peers=[],
        faucet=copy.deepcopy(P.genesis_wallet(P.parameters())),
    )
    fund_node(template)
    template.chain.verify = ACCEPT_EVERYTHING
    node = template
    payload = crafted_payload(node)

    empty_block = C.Block(
        height=1,
        previous=node.chain.anchor,
        anchor=node.chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL,
        target=node.chain.next_target(),
        state_root=node.chain.state_root(),
    )
    transaction_block = C.Block(
        height=1,
        previous=node.chain.anchor,
        anchor=node.chain.anchor,
        transactions=(payload,),
        nonce=0,
        timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL,
        target=node.chain.next_target(),
        state_root=node.chain.state_root(),
    )
    empty_wire = len(json.dumps(empty_block.to_wire(), separators=(",", ":")))
    full_wire = len(json.dumps(transaction_block.to_wire(), separators=(",", ":")))
    transaction_wire = len(json.dumps(payload, separators=(",", ":")))
    # A version 5 one-input spend with a real proof is ~53 KB: 30,038 characters of proof, 19,456
    # of ring references, one 2,731-character output key and one 683-character tag. The N-5
    # decision still holds -- the transaction is nearly the whole block -- but the absolute number
    # is the compact envelope's, not version 4's ~233 KB (PLAN F-2).
    assert transaction_wire > 50_000, (
        f"the transaction is {transaction_wire} bytes; the N-5 decision assumed a block is "
        "dominated by transaction bytes"
    )
    assert transaction_wire / full_wire > 0.95, (
        "a compact block would only help if the transactions dominate the block"
    )
    assert full_wire > 100 * empty_wire, (
        f"one-transaction block {full_wire} B vs empty block {empty_wire} B"
    )

    # What the bytes cost on the actual wire path: seal + open one block body. The relay's
    # per-hop cost is dominated by validating transactions against that body, not by moving it.
    frame_key = b"k" * 32
    transcript = b"t" * 32
    message = {"type": "block", "block": transaction_block.to_wire()}
    started = time.monotonic()
    for sequence in range(1, 6):
        sealed = p2p._seal_frame(frame_key, transcript, sequence, message)
        opened = p2p._open_frame(frame_key, transcript, sequence, sealed[p2p.HEADER.size + p2p.SEQUENCE_BYTES :])
        assert opened["type"] == "block"
    per_frame = (time.monotonic() - started) / 5
    # The repo's own audit figure for one real proof verification is 100-200 ms (AUDIT-3 H-2,
    # `PEER_VERIFY_BURST`); a body of this size is orders of magnitude cheaper to move.
    assert per_frame < 0.5, f"sealing+opening a {full_wire}-byte body took {per_frame:.3f}s"
    assert proof_bytes == 22_528, (
        "the measured decision is tied to the encoded proof size; re-measure if it changes"
    )
    print(
        f"\ncompact-block measurement: empty block {empty_wire} B wire, "
        f"one-transaction block {full_wire} B wire "
        f"({transaction_wire / full_wire:.1%} of it transaction bodies), "
        f"seal+open of the full body {per_frame * 1000:.2f} ms"
    )
