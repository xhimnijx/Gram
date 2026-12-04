"""PLAN N-8: bounded work, backpressure, CPU accounting and graceful degradation.

The item's done-when is "a flood test degrades gracefully instead of stalling the node". Three
separate properties make that true, and each is tested here rather than inferred from the
absence of a crash:

1. **The verification queue is bounded before the work.** A block or transaction from a peer is
   queued for verification; a full queue, a full byte bound, or too many items from one peer is
   refused CHEAPLY (`QueueFull`) before any proof is decoded. The queue itself is unit-tested
   for capacity, byte bound, per-peer fairness, strict arrival order and CPU accounting.
2. **Work is budgeted per peer and node-wide.** The existing `peer_verify_budget` was a
   per-message count unrelated to block capacity (F-4 measured it as the T-2 ceiling); N-8
   makes the unit a transaction-equivalent proof, keeps the node-wide cap, and adds a per-peer
   share so one peer cannot consume the node's verification capacity. Inventory serving is
   budgeted in BYTES for the same reason.
3. **Relaying never blocks the item's own acceptance path, and never forwards what the node
   would reject.** `broadcast_block`/`relay_tx` are queue submissions by default; the relay is
   enqueued ONLY from the verification worker, after `Chain.append`/`Chain.submit` succeeded,
   which is the safety property this file tests directly: a rejected peer item produces a
   rejection and zero relay work.

The proof codec is stubbed (same seam as `test_testnet_peer_dos.py` / `test_testnet_gossip.py`);
these tests are about how much work starts, not about the lattice arithmetic.
"""

import io
import pathlib
import random
import threading
import time

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import p2p
from radix_testnet.log import Log
from radix_testnet.node import (
    PEER_MESSAGE_BURST,
    PEER_REFUSAL_LIMIT,
    PEER_VERIFY_BURST,
    PEER_VERIFY_INTERVAL,
    PEER_VERIFY_PER_PEER_BURST,
    Node,
    _PeerBudgets,
    _TokenBucket,
)
from radix_testnet.tagged import TaggedSpend

from support import fund_node

ACCEPT_EVERYTHING = lambda parameters, spend: True  # noqa: E731 - a test seam, not style


@pytest.fixture(autouse=True)
def stubbed_proof_codec(monkeypatch):
    """No proof is produced or decoded; the bounds under test are checked before that work."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def make_node(tmp_path, name="node", peers=None):
    node = Node(
        data_dir=pathlib.Path(tmp_path) / name,
        persist=False,
        peers=list(peers or []),
    )
    return fund_node(node)


def crafted_payload(node, tag_value=1, fee=100):
    """A balanced, structurally valid wire spend (milliseconds, thanks to the stub)."""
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


def crafted_payloads(node, count):
    """`count` distinct payloads that reach the verifier (different ids, different tags)."""
    return [crafted_payload(node, tag_value=1 + index) for index in range(count)]


class ScriptedPeer:
    """A listener that records what the node announces to it and answers nothing to fetch."""

    def __init__(self):
        self.p2p_key = p2p.NodeKey.generate()
        self.p2p_trust = p2p.OPEN
        self.log = Log(None, level="error", stream=io.StringIO())
        self.requests = []

    def handle_p2p(self, message, peer=None):
        self.requests.append(message)
        if message.get("type") == "inv":
            return {"type": "getdata", "blocks": [], "txs": []}
        return {"type": "error", "reason": "this test only records announcements"}

    @property
    def announced_types(self):
        return [message.get("type") for message in self.requests]


def serve_scripted():
    scripted = ScriptedPeer()
    server = p2p.Server(scripted, host="127.0.0.1", port=0)
    address = f"127.0.0.1:{server.start()}"
    return server, address, scripted


def stop(server):
    try:
        server.stop()
    except Exception:  # noqa: BLE001 - teardown must not fail a test
        pass


def wait_until(predicate, timeout=30.0, interval=0.01):
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if predicate():
            return time.monotonic() - started
        time.sleep(interval)
    return None


# =====================================================================================
# 1. The queue itself: bounds before work, arrival order, per-peer fairness, accounting
# =====================================================================================
def test_the_queue_refuses_a_full_queue_before_any_work_starts():
    """Capacity is checked at submit; the handler is never entered for a refused item."""
    release = threading.Event()
    calls = []

    def handler(job):
        calls.append(job.kind)
        release.wait(5)

    queue = p2p.WorkQueue(handler, name="test", capacity=1, workers=1, idle_timeout=0.2)
    first = queue.submit(p2p.Job("first"))
    started = time.monotonic()
    while not calls:  # wait for the worker to be inside the handler (queue now empty)
        assert time.monotonic() - started < 5
        time.sleep(0.005)
    second = queue.submit(p2p.Job("second"))  # fills the queue behind the running item
    with pytest.raises(p2p.QueueFull, match="full"):
        queue.submit(p2p.Job("third"))
    assert queue.stats()["refused"] == 1
    release.set()
    assert first.wait(5) is None and second.wait(5) is None
    assert queue.wait_idle(5)
    assert calls == ["first", "second"]
    queue.close()


def test_the_queue_byte_bound_is_enforced_independently_of_the_item_count():
    """A giant item cannot ride past the byte cap just because the count has room."""
    release = threading.Event()

    def handler(job):
        release.wait(5)

    queue = p2p.WorkQueue(
        handler, name="test", capacity=10, byte_capacity=100, workers=1, idle_timeout=0.2
    )
    queue.submit(p2p.Job("big", size=100))
    with pytest.raises(p2p.QueueFull, match="bytes"):
        queue.submit(p2p.Job("also-big", size=1))
    release.set()
    assert queue.wait_idle(5)
    queue.close()


def test_the_queue_caps_one_peers_in_flight_items_so_it_cannot_fill_the_node():
    """Two peers, one slow worker: peer A's second item is refused, peer B's is accepted."""
    release = threading.Event()

    def handler(job):
        release.wait(5)

    queue = p2p.WorkQueue(
        handler, name="test", capacity=4, workers=1, max_per_peer=1, idle_timeout=0.2
    )
    queue.submit(p2p.Job("a1", peer=b"a"))
    with pytest.raises(p2p.QueueFull, match="per peer"):
        queue.submit(p2p.Job("a2", peer=b"a"))
    queue.submit(p2p.Job("b1", peer=b"b"))
    release.set()
    assert queue.wait_idle(5)
    queue.close()


def test_the_queue_applies_items_in_arrival_order():
    """Chain state is sequential, so the single verification worker must be FIFO."""
    order = []

    def handler(job):
        time.sleep(random.random() / 1000.0)
        order.append(job.kind)

    queue = p2p.WorkQueue(handler, name="test", capacity=16, workers=1, idle_timeout=0.2)
    jobs = [queue.submit(p2p.Job(f"item-{index}")) for index in range(12)]
    for job in jobs:
        job.wait(5)
    assert order == [f"item-{index}" for index in range(12)]
    queue.close()


def test_the_queue_reports_cpu_time_and_a_bounded_per_peer_table():
    """CPU accounting is measured, not estimated: the handler is timed per item."""
    queue = p2p.WorkQueue(
        lambda job: time.sleep(0.01), name="test", capacity=8, workers=1, idle_timeout=0.2
    )
    job = queue.submit(p2p.Job("slow", peer=b"p" * 32))
    job.wait(5)
    queue.wait_idle(5)
    stats = queue.stats()
    assert stats["processed"] == 1
    assert stats["cpu_ms_total"] >= 10.0, stats
    assert stats["cpu_ms_mean"] >= 10.0, stats
    assert stats["top_peers_by_cpu"][0]["peer"] == (b"p" * 32).hex()
    assert stats["top_peers_by_cpu"][0]["processed"] == 1
    # A handler failure is reported, and does not kill the worker for the next item.
    failing = p2p.WorkQueue(
        lambda job: (_ for _ in ()).throw(RuntimeError("handler bug")),
        name="test", capacity=4, workers=1, idle_timeout=0.2,
    )
    bad = failing.submit(p2p.Job("bad"))
    with pytest.raises(RuntimeError, match="handler bug"):
        bad.wait(5)
    assert failing.stats()["failed"] == 1
    failing.close()
    queue.close()


# =====================================================================================
# 2. Node budgets: one peer cannot consume the node's verification capacity
# =====================================================================================
def test_one_peer_cannot_consume_all_verification_capacity(tmp_path):
    """Peer A drains its share; peer B is still verified. That is what the share is for."""
    node = make_node(tmp_path, "receiver")
    node.chain.verify = ACCEPT_EVERYTHING
    node.peer_verify_budget = _TokenBucket(4 * PEER_VERIFY_BURST, 10.0)
    node.peer_budgets = _PeerBudgets()

    peer_a = b"a" * 32
    # Freeze refill for the duration: the test asserts an EXACT count, and a slow machine must
    # not hand the peer extra units back mid-loop (the shipped interval refills 0.4 units/s).
    node.peer_budgets.get(peer_a).verify = _TokenBucket(
        PEER_VERIFY_PER_PEER_BURST, 10**9
    )
    payloads_a = crafted_payloads(node, PEER_VERIFY_PER_PEER_BURST + 2)
    replies_a = [
        node.handle_p2p({"type": "tx", "payload": payload}, peer=peer_a)
        for payload in payloads_a
    ]
    admitted_a = sum(1 for reply in replies_a if reply.get("type") == "ok")
    assert admitted_a == PEER_VERIFY_PER_PEER_BURST, (admitted_a, replies_a)
    assert any("one peer is allowed" in reply.get("reason", "") for reply in replies_a), (
        "peer A's excess was not refused by the per-peer share"
    )

    peer_b = b"b" * 32
    payload_b = crafted_payload(node, tag_value=999)
    reply_b = node.handle_p2p({"type": "tx", "payload": payload_b}, peer=peer_b)
    assert reply_b.get("type") == "ok", (
        reply_b,
        "a second peer was refused because the first consumed the node's capacity",
    )


def test_the_node_wide_budget_caps_total_verification_work(tmp_path):
    """The per-peer shares do not add up to more than the node can afford."""
    node = make_node(tmp_path, "receiver")
    node.chain.verify = ACCEPT_EVERYTHING
    node.peer_budgets = _PeerBudgets()
    # No refill during the loop: the assertion is an exact count, not a rate estimate.
    node.peer_verify_budget = _TokenBucket(3, 10**9)

    payloads = crafted_payloads(node, 6)
    replies = [
        node.handle_p2p({"type": "tx", "payload": payload}, peer=bytes([index]) * 32)
        for index, payload in enumerate(payloads)
    ]
    assert sum(1 for reply in replies if reply.get("type") == "ok") == 3
    assert sum(1 for reply in replies if "retry shortly" in reply.get("reason", "")) == 3
    assert len(node.chain.mempool) == 3


def test_a_peer_that_keeps_exceeding_its_budget_is_disconnected(tmp_path):
    """Backpressure answers one refusal; `PEER_REFUSAL_LIMIT` in a row is a flood, and the
    transport closes the session with a reason the peer can read."""
    node = make_node(tmp_path, "receiver")
    node.chain.verify = ACCEPT_EVERYTHING
    node.peer_budgets = _PeerBudgets()
    node.peer_verify_budget = _TokenBucket(1, 1000.0)  # exhausted by the first item

    server = p2p.Server(node, host="127.0.0.1", port=0)
    address = f"127.0.0.1:{server.start()}"
    client = p2p.NodeKey.generate()
    peer = p2p.Peer.parse(address, key=client)
    try:
        connection, session = peer.session()
        reasons = []
        with connection:
            for index in range(PEER_REFUSAL_LIMIT + 4):
                payload = crafted_payload(node, tag_value=100 + index)
                try:
                    reply = session.request({"type": "tx", "payload": payload})
                except p2p.PeerError as error:
                    reasons.append(str(error))
                    break
                reasons.append(reply.get("reason", ""))
        combined = " ".join(reasons)
        assert "consecutive messages" in combined or "refusing the connection" in combined, (
            reasons,
            "the peer was refused forever instead of being disconnected",
        )
    finally:
        try:
            connection.close()
        except Exception:  # noqa: BLE001
            pass
        server.stop()


# =====================================================================================
# 3. The safety property: a rejected peer item is never relayed
# =====================================================================================
def test_a_rejected_peer_block_is_never_relayed(tmp_path):
    """The non-negotiable N-8 property, tested with a real downstream listener.

    Two competing height-1 blocks are mined on two branches: both have valid proof of work, and
    the node adopts one. The other is a genuine rejection (it does not build on this node's tip),
    so the node must answer with the refusal -- the byzantine-peer tests' contract -- and must
    NOT announce it to any peer. Then the adopted block is pushed and IS announced, which is what
    makes the negative check meaningful.
    """
    first = make_node(tmp_path, "first")
    second = make_node(tmp_path, "second")
    victim = make_node(tmp_path, "victim")
    downstream_server, downstream_address, downstream = serve_scripted()

    # Distinct deterministic miner keys are what make the two height-1 blocks different (two
    # nodes with the same key and clock would produce the same block, which is not a fork).
    first.chain.miner_key = tuple(tuple([1] * 128) for _ in range(4))
    second.chain.miner_key = tuple(tuple([2] * 128) for _ in range(4))
    accepted_block = first.chain.mine(
        timestamp=first.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    rejected_block = second.chain.mine(
        timestamp=second.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    assert accepted_block.block_hash() != rejected_block.block_hash()

    victim.peers = [downstream_address]
    try:
        # A height-1 block on the victim's genesis is VALID and must be accepted and relayed.
        accepted = victim.handle_p2p(
            {"type": "block", "block": accepted_block.to_wire()}, peer=b"l" * 32
        )
        assert accepted.get("type") == "ok", accepted
        assert victim.chain.height == 1
        assert victim.wait_for_relay(15)
        assert downstream.announced_types[0] == "inv"
        announced = len(downstream.requests)

        # The competing height-1 block: valid proof of work, but it does not build on the tip
        # this node now holds. It IS a rejection, and it must not be relayed.
        before = victim.block_relay_queue.stats()["submitted"]
        reply = victim.handle_p2p(
            {"type": "block", "block": rejected_block.to_wire()}, peer=b"l" * 32
        )
        assert reply.get("type") == "error", reply
        assert "does not follow our tip" in reply["reason"] or "fork" in reply["reason"], reply
        assert victim.block_relay_queue.stats()["submitted"] == before, (
            "a block the node rejected was queued for relay"
        )
        assert len(downstream.requests) == announced, (
            "a block the node rejected was announced to a peer"
        )
        assert victim.chain.height == 1, "the rejected block was applied anyway"
        assert victim.chain.tip.block_hash() == accepted_block.block_hash()
    finally:
        downstream_server.stop()


def test_a_rejected_transaction_is_never_relayed(tmp_path):
    """Same property for the transaction path: refusal produces zero relay work."""
    node = make_node(tmp_path, "receiver")
    node.chain.verify = lambda parameters, spend: False
    downstream_server, downstream_address, downstream = serve_scripted()
    node.peers = [downstream_address]
    try:
        payload = crafted_payload(node)
        before = node.tx_relay_queue.stats()["submitted"]
        reply = node.handle_p2p({"type": "tx", "payload": payload}, peer=b"t" * 32)
        assert reply.get("type") == "error", reply
        assert node.tx_relay_queue.stats()["submitted"] == before
        assert downstream.announced_types == [], downstream.announced_types

        # A transaction this node does admit IS relayed (control for the check above).
        node.chain.verify = ACCEPT_EVERYTHING
        accepted = node.handle_p2p(
            {"type": "tx", "payload": crafted_payload(node, tag_value=77)}, peer=b"t" * 32
        )
        assert accepted.get("type") == "ok", accepted
        assert node.wait_for_relay(15)
        assert downstream.announced_types == ["inv"]
    finally:
        downstream_server.stop()


# =====================================================================================
# 4. Non-blocking send: a stalled or dead peer cannot hold the miner / sender
# =====================================================================================
class StalledListener:
    """A TCP listener that accepts and then never completes a handshake."""

    def __init__(self):
        import socket

        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(4)
        self.port = self._socket.getsockname()[1]
        self.address = f"127.0.0.1:{self.port}"
        self._connection = None
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        try:
            connection, _ = self._socket.accept()
            self._connection = connection
            connection.recv(1024)  # read the hello, never answer it
            time.sleep(30)
        except OSError:
            return

    def close(self):
        try:
            if self._connection is not None:
                self._connection.close()
        except OSError:
            pass
        try:
            self._socket.close()
        except OSError:
            pass


def test_mining_does_not_block_on_a_stalled_peer(tmp_path, monkeypatch):
    """The F-4 defect: `mine()` held the caller for the whole synchronous flood.

    The block is prepared (and mined) before the measurement and `Chain.mine` is replaced by a
    stub that returns it, so the number below is the RELAY step only. Mining cost is chain work
    under other items' measurements (F-4 decomposed it); the property here is that producing a
    block does not wait for any peer.
    """
    node = make_node(tmp_path, "miner")
    block = node.chain.mine(
        timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    monkeypatch.setattr(node.chain, "mine", lambda *args, **kwargs: block)
    stalled = StalledListener()
    node.peers = [stalled.address]
    try:
        started = time.monotonic()
        result = node.mine()
        elapsed = time.monotonic() - started
        assert result["height"] == 1
        assert elapsed < 5.0, (
            f"the relay step of mine() blocked for {elapsed:.1f}s on a peer that never "
            "answered its handshake; the relay must be a queue submission, not a sync walk"
        )
    finally:
        stalled.close()
        node.peers = []
        node.wait_for_relay(15)


def test_broadcasting_does_not_block_on_a_stalled_peer(tmp_path):
    """`broadcast_block` and `relay_tx` return before any peer answers."""
    node = make_node(tmp_path, "sender")
    node.chain.verify = ACCEPT_EVERYTHING
    stalled = StalledListener()
    node.peers = [stalled.address]
    try:
        block = node.chain.mine(
            timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
        )
        started = time.monotonic()
        results = node.broadcast_block(block)
        block_ms = (time.monotonic() - started) * 1000
        assert list(results.values()) == ["queued"], results
        assert block_ms < 1000, f"broadcast_block blocked for {block_ms:.0f} ms"

        started = time.monotonic()
        tx_results = node.relay_tx(crafted_payload(node))
        tx_ms = (time.monotonic() - started) * 1000
        assert list(tx_results.values()) == ["queued"], tx_results
        assert tx_ms < 1000, f"relay_tx blocked for {tx_ms:.0f} ms"
    finally:
        stalled.close()
        node.peers = []
        node.wait_for_relay(15)


# =====================================================================================
# 4b. A block refused by the receiver's TRANSIENT backpressure is retried, not lost
# =====================================================================================
def test_a_block_refused_by_transient_backpressure_is_retried_not_lost(tmp_path):
    """Consensus-critical relay must survive a moment of the receiver's backpressure.

    A full block can drain a receiver's per-peer verification budget; the next block arriving
    moments later is then refused with "retry shortly". Dropping that hop is not a missed
    announcement: every later block builds on it, so the receiver would sit behind and reject
    each successor until a sync. N-8 retries a block announcement with bounded backoff; this
    test drains the receiver's peer budget, pushes a block, and asserts the retry lands.
    """
    sender = make_node(tmp_path, "sender")
    receiver = make_node(tmp_path, "receiver")
    server = p2p.Server(receiver, host="127.0.0.1", port=0)
    address = f"127.0.0.1:{server.start()}"
    sender.peers = [address]
    block = sender.chain.mine(
        timestamp=sender.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    announcements = []
    original_announce = sender._announce

    def counting_announce(peer, **kwargs):
        announcements.append(kwargs.get("blocks") and kwargs["blocks"][0].height)
        return original_announce(peer, **kwargs)

    sender._announce = counting_announce
    # Drain the receiver's per-peer bucket for the sender's identity: the first push is refused
    # cheaply, and the shipped 20 s refill at 0.4 units/s needs ~2.5 s for one unit.
    receiver.peer_budgets.get(sender.p2p_key.public).verify = _TokenBucket(8, 20.0)
    bucket = receiver.peer_budgets.get(sender.p2p_key.public).verify
    while bucket.take():
        pass
    try:
        sender.broadcast_block(block)
        arrived = wait_until(lambda: receiver.chain.height == 1, timeout=30)
        assert arrived is not None, (
            receiver.chain.height,
            sender.block_relay_queue.stats(),
            "a block refused by transient backpressure was never retried",
        )
        assert len(announcements) >= 2, (
            announcements, "the announcement was not retried after the refusal"
        )
        assert receiver.chain.tip.block_hash() == block.block_hash()
    finally:
        server.stop()
        sender.wait_for_relay(15)


def test_a_transaction_refused_by_transient_backpressure_is_retried_once(tmp_path):
    """The T-3 contract is "in every node's mempool": one throttled hop must not lose a tx."""
    sender = make_node(tmp_path, "sender")
    receiver = make_node(tmp_path, "receiver")
    receiver.chain.verify = ACCEPT_EVERYTHING
    server = p2p.Server(receiver, host="127.0.0.1", port=0)
    address = f"127.0.0.1:{server.start()}"
    sender.peers = [address]
    payload = crafted_payload(sender)
    txid = C.transaction_id(payload)
    receiver.peer_budgets.get(sender.p2p_key.public).verify = _TokenBucket(8, 20.0)
    bucket = receiver.peer_budgets.get(sender.p2p_key.public).verify
    while bucket.take():
        pass
    try:
        sender.relay_tx(payload)
        arrived = wait_until(lambda: txid in receiver.chain.mempool, timeout=30)
        assert arrived is not None, (
            len(receiver.chain.mempool),
            "a transaction refused by transient backpressure was never retried",
        )
    finally:
        server.stop()
        sender.wait_for_relay(15)


# =====================================================================================
# 5. The done-when: a flood degrades gracefully instead of stalling the node
# =====================================================================================
def test_a_flood_of_crafted_work_degrades_gracefully(tmp_path):
    """Several peers flood crafted spends while the node must stay responsive and bounded.

    The assertions are the definition of "graceful" for this item:

    * the node keeps answering (`hello` and `status()` complete during/after the flood);
    * the verification queue never exceeds its configured bounds (count, bytes, per peer);
    * the work budgets cap the number of real verifications -- the flood cannot make the node
      burn unbounded CPU (asserted by counting the verifier calls);
    * an honest block offered after the flood is still accepted (degradation, not a stall).
    """
    node = make_node(tmp_path, "victim")
    verifications = []
    node.chain.verify = lambda parameters, spend: verifications.append(spend) or False

    server = p2p.Server(node, host="127.0.0.1", port=0, max_connections=16)
    address = f"127.0.0.1:{server.start()}"
    stop_flag = threading.Event()
    errors = []
    sent = []

    def flood(index):
        peer = p2p.Peer.parse(address, key=p2p.NodeKey.generate())
        try:
            connection, session = peer.session()
            with connection:
                for count in range(20):
                    if stop_flag.is_set():
                        return
                    payload = crafted_payload(node, tag_value=1000 + index * 100 + count)
                    sent.append(index)
                    try:
                        session.request({"type": "tx", "payload": payload})
                    except p2p.PeerError:
                        return  # refused or disconnected: that is the graceful answer
        except Exception as error:  # noqa: BLE001 - the assertions are the finding
            errors.append(error)

    threads = [threading.Thread(target=flood, args=(index,)) for index in range(4)]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    try:
        # While the flood runs, the node must keep serving reads over the same listener.
        for _ in range(10):
            assert errors == [], f"a flooding client crashed: {errors[0]!r}"
            assert p2p.Peer.parse(address).call({"type": "hello"})["type"] == "hello"
            time.sleep(0.02)
        # Let the flood reach its end so the refusal counts are settled before asserting them
        # (each peer sends 20 messages; the budgets are what stop most of them).
        for thread in threads:
            thread.join(timeout=60)
    finally:
        stop_flag.set()
        for thread in threads:
            thread.join(timeout=30)
    elapsed = time.monotonic() - started
    assert not errors, f"a flooding client crashed: {errors[0]!r}"
    assert len(sent) >= PEER_VERIFY_BURST, (
        len(sent), "the flood did not send enough messages to exercise the limits"
    )

    # Bounds held: the queue never exceeded its own limits, and the queue's byte accounting did
    # not include more than its bound even with work in flight.
    stats = node.verify_queue.stats()
    assert stats["peak_depth"] <= stats["capacity"]
    assert stats["held_bytes"] <= stats["byte_capacity"]
    assert stats["peak_bytes"] <= stats["byte_capacity"]
    # Backpressure fired: either the queue refused a submission or the per-peer/node-wide
    # budgets refused before queueing. Both are "refused cheaply", which is the property.
    budget_refusals = sum(row["refusals"] for row in node.peer_budgets.report(limit=16))
    assert stats["refused"] + budget_refusals > 0, (
        stats,
        "a flood of crafted spends was queued without ever hitting backpressure",
    )
    # Budgets capped the real verification work: 4 peers x 20 messages is 80 payloads. The cap
    # is the node-wide burst plus what refilled during the flood, plus each peer's burst; the
    # point is that it is far below the 80 messages the peers sent.
    allowed = (
        PEER_VERIFY_BURST
        + int(elapsed * PEER_VERIFY_BURST / PEER_VERIFY_INTERVAL)
        + 4 * PEER_VERIFY_PER_PEER_BURST
    )
    assert len(verifications) <= allowed, (
        len(verifications),
        allowed,
        "the flood made the node start more verifications than the budgets allow",
    )
    # The node is still usable: status() answers and reports the accounting.
    status = node.status()
    assert status["p2p"]["queues"]["verification"]["refused"] >= stats["refused"]
    assert status["p2p"]["budgets"]["peers_accounted"] >= 1

    # After the flood: clear the budgets (the test's contract is "degrade, then recover") and
    # offer the honest block. It is accepted and the chain advances.
    node.peer_budgets = _PeerBudgets()
    node.peer_verify_budget = _TokenBucket(PEER_VERIFY_BURST, 10.0)
    miner = make_node(tmp_path, "miner")
    honest = miner.chain.mine(
        timestamp=miner.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    reply = node.handle_p2p({"type": "block", "block": honest.to_wire()}, peer=b"h" * 32)
    assert reply.get("type") == "ok", reply
    assert node.chain.height == 1
    server.stop()


def test_a_full_relay_queue_drops_relay_work_without_blocking_acceptance(tmp_path):
    """Relay is best effort: overflow is a counted drop, never a stall in the accepting path."""
    node = make_node(tmp_path, "sender")
    node.chain.verify = ACCEPT_EVERYTHING
    release = threading.Event()
    started_count = 0
    started_lock = threading.Lock()
    worker_started = threading.Event()

    def blocked_job():
        nonlocal started_count
        with started_lock:
            started_count += 1
            if started_count >= workers:
                worker_started.set()
        release.wait(30)

    workers = getattr(node.block_relay_queue, "workers", 1)
    node.block_relay_queue.capacity = 1

    held = []
    # Occupy every worker, waiting for each job to be RUNNING before submitting the next. A job that
    # is only queued may be taken by a free worker, which is exactly the race that made this test
    # platform-dependent; waiting for the start event removes the ambiguity.
    for index in range(1, workers + 1):
        # Wait for the previous job to be RUNNING before submitting, so the queue slot is free
        # again and this submission cannot be refused for the wrong reason.
        deadline = time.monotonic() + 10.0
        while started_count < index - 1 and time.monotonic() < deadline:
            time.sleep(0.005)
        job = node._queue_relay(
            node.block_relay_queue, f"127.0.0.1:{index}", blocked_job, kind="block"
        )
        assert job is not None, (
            f"the queue refused worker-holding job {index} "
            f"(started {started_count} of {workers}, capacity {node.block_relay_queue.capacity})"
        )
        held.append(job)
    assert worker_started.wait(10.0), (
        f"only {started_count} of {workers} workers started"
    )

    # Every worker is now busy, so the single queue slot fills and STAYS full.
    refused = 0
    for index in range(workers + 1, workers + 12):
        job = node._queue_relay(
            node.block_relay_queue, f"127.0.0.1:{index}", blocked_job, kind="block"
        )
        if job is None:
            refused += 1
            break
        held.append(job)
    assert refused == 1, "the queue never refused, so it is not bounded"

    block = node.chain.mine(
        timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True
    )
    node.peers = ["127.0.0.1:9"]
    started = time.monotonic()
    results = node.broadcast_block(block)
    elapsed = time.monotonic() - started
    try:
        assert elapsed < 1.0, "a full relay queue blocked the accepting path"
        assert results["127.0.0.1:9"].startswith("dropped"), results
        assert node.block_relay_queue.stats()["refused"] >= 1
    finally:
        release.set()
        node.block_relay_queue.capacity = 32
        node.wait_for_relay(15)


def test_message_count_is_bounded_per_connection(tmp_path):
    """A chatty connection is closed by the transport after its message budget is spent.

    This is the "message count" half of N-8's budget clause: the protocol caps each message's
    SIZE, and this bounds how many messages a peer can make the node process before any parsing.
    """
    node = make_node(tmp_path, "server")
    server = p2p.Server(node, host="127.0.0.1", port=0)
    address = f"127.0.0.1:{server.start()}"
    client_key = p2p.NodeKey.generate()
    try:
        peer = p2p.Peer.parse(address, key=client_key)
        connection, session = peer.session()
        # Make the peer's allowance exactly one message; the message after that must close the
        # session. The allowance is replaced AFTER its first consume so the next request uses
        # the fresh bucket.
        node.peer_budgets.get(client_key.public).messages = _TokenBucket(1, 1000.0)
        with connection:
            assert session.request({"type": "hello"})["type"] == "hello"
            with pytest.raises(p2p.PeerError, match="message rate|refused"):
                session.request({"type": "hello"})
    finally:
        server.stop()
