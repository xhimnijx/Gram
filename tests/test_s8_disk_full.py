"""PLAN S-8: the node's disk-full degraded mode.

`docs/S-8-CAPACITY.md` publishes the measured side: `save_chain` raises `OSError(ENOSPC)` on a
full disk and the previously committed state is byte-for-byte intact, because the store writes a
transaction and commits or rolls back. This module covers the node side, which is the S-8 clause
that was missing: a full disk must become a *reported state*

* the node does not crash and does not silently lose the block,
* mining is refused with a clear reason (a block that cannot be persisted must not enter memory
  and then vanish on restart -- that is how a node manufactures a fork),
* reads keep being served (status, accounts, history, peer chain/header serving),
* `/api/status` publishes it as a machine-readable `disk` field and `node.log` carries a stable
  `storage.disk_full` error event,
* a later successful save clears the flag without a restart, and
* a non-ENOSPC `OSError` is **not** mistaken for a full disk and is not swallowed.

**How ENOSPC is injected, and why it is honest.** A small filesystem is not available here, so the
injection replaces the store's delta writer (`store._write_delta`) with a function that raises
`sqlite3.OperationalError("database or disk is full")` -- *exactly the exception SQLite's VFS
raises when a write cannot allocate a page*. Everything after that point is the real code path:
`store.save_chain` catches the sqlite error, `store._translate_database_error` maps it to
`OSError(errno.ENOSPC)` (the same mapping `tests/test_chaos.py` exercises against a real
`PRAGMA max_page_count` limit), and the node handles that OSError. The test does not raise
`OSError(ENOSPC)` at the node's door and does not stub the node's handler: the only simulated step
is SQLite's page allocator returning "full". The non-ENOSPC case is injected the same way with
`"disk I/O error"`, which the store translates to `errno.EIO`.
"""

from __future__ import annotations

import errno
import json
import random
import sqlite3
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import store
from radix_testnet.chain import TARGET_INTERVAL
from radix_testnet.node import (
    STORAGE_DISK_FULL_EVENT,
    STORAGE_RECOVERED_EVENT,
    Handler,
    Node,
    StorageDegradedError,
)
from radix_testnet.tagged import TaggedSpend

from support import fund_node

#: A deterministic miner key: `matrix_rows` polynomials of `ring_degree` coefficients each.
MINER = tuple(tuple([5] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))

#: Every transaction in these tests is structurally real and cryptographically stubbed, the same
#: seam `tests/test_testnet_node.py` uses: producing a real tagged proof costs 40-90 s and this
#: module is about the storage layer, not about the proof system. The tag/anchor/ring/output set
#: is still real and goes through `spend_to_wire`/`spend_from_wire`.
_ACCEPT_EVERYTHING = lambda *args, **kwargs: True  # noqa: E731 - a test seam


def mine_empty_into_memory(node: Node):
    """Mine one empty block into the node's chain WITHOUT persisting it."""
    node.chain.miner_key = MINER
    return node.chain.mine(
        timestamp=node.chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True
    )


def log_events(node: Node) -> list[dict]:
    """Every structured event in this node's `node.log`, oldest first."""
    path = node.data_dir / "node.log"
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def events_named(node: Node, name: str) -> list[dict]:
    return [entry for entry in log_events(node) if entry["event"] == name]


def load_from_disk(node: Node):
    """The state a restart would see: loaded through the store, not from memory."""
    return store.load_chain(node.data_dir, node.parameters, _ACCEPT_EVERYTHING)


@pytest.fixture
def failing_writes(monkeypatch):
    """Make the store's delta write fail the way a full (or broken) disk does.

    The raised exception is SQLite's own "database or disk is full"/"disk I/O error" message;
    the store's real translation layer turns it into `OSError(errno.ENOSPC)` / `OSError(ENOSPC
    ... EIO)`. Set ``state["full"] = False`` to restore the real writer, which is how the
    recovery tests feed a "later save" that succeeds. ``state["message"]`` selects the failure.
    """
    real_write_delta = store._write_delta
    state = {"full": True, "calls": 0, "message": "database or disk is full"}

    def write_delta(connection, chain, meta):
        state["calls"] += 1
        if state["full"]:
            raise sqlite3.OperationalError(state["message"])
        return real_write_delta(connection, chain, meta)

    monkeypatch.setattr(store, "_write_delta", write_delta)
    return state


def _spend(node: Node, rng):
    """A structurally real one-input spend from account 0 to account 1, signature stubbed."""
    account = node.faucet.accounts[0]
    indices = node.chain.ring_for(account.public, rng)
    ring_keys = tuple(node.chain.pool[index] for index in indices)
    note = Output(key=node.faucet.accounts[1].public, value=990)
    spend = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(1000,),
        rings=(ring_keys,),
        outputs=(note,),
        fee=10,
        signatures=(None,),
        tags=((ring.constant(1),),),
    )
    return spend, (indices,)


# =====================================================================================
# 1. ENOSPC -> degraded mode; reads keep working; a later save recovers
# =====================================================================================


def test_enospc_enters_degraded_mode_reports_it_and_keeps_serving_reads(
    tmp_path, failing_writes
):
    """The five behaviours in one flow: no crash, mining refused, reads served, reported, recovered."""
    node = Node(data_dir=tmp_path / "data", persist=True, peers=[])

    # A durable baseline, then one more block in memory whose save will be the failing one.
    failing_writes["full"] = False  # the baseline save is real
    mine_empty_into_memory(node)
    node._persist()
    durable_height = node.chain.height
    assert durable_height == 1
    failing_writes["full"] = True
    mine_empty_into_memory(node)
    owed_height = node.chain.height
    assert owed_height == 2

    # (a) The ENOSPC save raises (the store contract) but the node records it: it does not crash.
    with pytest.raises(OSError) as caught:
        node._persist()
    assert caught.value.errno == errno.ENOSPC, caught.value
    assert node.degraded is True, "an ENOSPC save must put the node into degraded mode"

    # (d) machine-readable report, with the last height the disk actually holds.
    report = node.storage_report()
    assert report["persisted"] is True
    assert report["full"] is True
    assert report["degraded"] is True
    assert report["errno"] == errno.ENOSPC
    assert report["mining"] == "refused"
    assert report["last_persisted_height"] == durable_height
    assert report["memory_height"] == owed_height
    assert report["unannounced_blocks"] == 0  # no block was applied by the failing call
    assert "disk is full" in report["reason"]
    assert "free space" in report["what_to_do"]

    # (d) exactly one error-level log event with the stable name, carrying the evidence.
    degraded_events = events_named(node, STORAGE_DISK_FULL_EVENT)
    assert len(degraded_events) == 1, degraded_events
    assert degraded_events[0]["level"] == "error"
    assert degraded_events[0]["errno"] == errno.ENOSPC
    assert degraded_events[0]["last_persisted_height"] == durable_height
    assert degraded_events[0]["memory_height"] == owed_height
    assert "disk is full" in degraded_events[0]["reason"]
    assert degraded_events[0]["mining"] == "refused"

    # Repeated failures are counted, not logged again (a full disk would otherwise flood the log).
    assert failing_writes["calls"] >= 1
    with pytest.raises(OSError):
        node._persist()
    assert node.storage_report()["failed_saves"] >= 2
    assert len(events_named(node, STORAGE_DISK_FULL_EVENT)) == 1

    # (b) Mining is refused with a clear reason, BEFORE it touches the chain.
    height_before = node.chain.height
    with pytest.raises(StorageDegradedError) as refusal:
        node.mine()
    assert node.chain.height == height_before, "a refused mine must not advance the chain"
    assert refusal.value.action == "mining"
    assert "mining is refused" in str(refusal.value)
    assert "storage-degraded mode" in str(refusal.value)
    assert refusal.value.report["full"] is True
    assert "disk is full" in refusal.value.report["reason"]

    # (c) Reads are a different question from writes: they all keep working.
    status = node.status()
    assert status["height"] == owed_height
    assert status["tip"] == node.chain.tip.block_hash().hex()
    assert status["disk"]["full"] is True
    assert status["disk"]["errno"] == errno.ENOSPC
    assert len(node.accounts()) == 4
    assert node.history() == []
    served_chain = node.handle_p2p({"type": "getchain"})
    assert served_chain["type"] == "chain"
    assert len(served_chain["blocks"]) == owed_height + 1
    served_headers = node.handle_p2p({"type": "getheaders", "start": 0, "count": 10})
    assert served_headers["type"] == "headers"
    # A block-body pull is the proof-carrying read (a relayed/synced block): it must also work.
    served_body = node.handle_p2p({"type": "getdata", "blocks": [owed_height]})
    assert served_body["type"] == "data"
    assert served_body["blocks"][0]["height"] == owed_height
    assert node.handle_p2p({"type": "hello"})["type"] == "hello"

    # (e) A later save that succeeds clears the flag: no restart needed.
    failing_writes["full"] = False
    node._persist()
    assert node.degraded is False
    recovered = node.storage_report()
    assert recovered["full"] is False
    assert recovered["errno"] is None
    assert recovered["mining"] == "allowed"
    assert recovered["last_persisted_height"] == owed_height
    assert recovered["recoveries"] == 1

    recovered_events = events_named(node, STORAGE_RECOVERED_EVENT)
    assert len(recovered_events) == 1, recovered_events
    assert recovered_events[0]["level"] == "info"
    assert recovered_events[0]["height"] == owed_height
    assert recovered_events[0]["failed_saves"] >= 2

    # The block that was waiting in memory is now actually on disk and a restart sees it.
    on_disk = load_from_disk(node)
    assert on_disk is not None
    assert on_disk.height == owed_height
    assert on_disk.tip.block_hash() == node.chain.tip.block_hash()

    # The degraded gate is gone: an empty mempool is now the only reason mine() refuses.
    with pytest.raises(C.ChainError) as empty:
        node.mine()
    assert not isinstance(empty.value, StorageDegradedError)
    assert "nothing to mine" in str(empty.value)


# =====================================================================================
# 2. A mined block whose save fails is held unannounced until it is durable
# =====================================================================================


def test_a_mined_block_that_cannot_be_persisted_is_not_announced_until_it_is_durable(
    tmp_path, monkeypatch, failing_writes
):
    """The fork-avoidance argument, exercised end to end with a real mempool block."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)
    node = Node(data_dir=tmp_path / "data", persist=True, peers=[])
    node.chain.verify = _ACCEPT_EVERYTHING
    fund_node(node)

    spend, indices = _spend(node, random.Random(3))
    wire = C.spend_to_wire(spend, indices)
    announced = []
    # Record announcements instead of dialling: the assertion is about WHEN a block is announced.
    monkeypatch.setattr(
        node, "broadcast_block", lambda block, **kwargs: announced.append(block) or {}
    )
    node.submit_raw(wire)
    durable_height = node.chain.height
    assert durable_height == 0
    assert len(node.chain.mempool) == 1

    # The mine itself succeeds; the SAVE of its block is what fails.
    with pytest.raises(StorageDegradedError) as failure:
        node.mine()
    assert failure.value.action == "mining"
    assert "NOT announced" in str(failure.value)
    assert node.degraded is True

    # The block was applied in memory (that is what mine() does before persisting) ...
    assert node.chain.height == durable_height + 1
    assert failure.value.report["last_persisted_height"] == durable_height
    assert failure.value.report["memory_height"] == node.chain.height
    assert node.storage_report()["unannounced_blocks"] == 1
    # ... but it was deliberately NOT announced: nobody can build on a block this node may lose.
    assert announced == []

    # While degraded, another mine is refused without advancing the chain ...
    height_before = node.chain.height
    with pytest.raises(StorageDegradedError):
        node.mine()
    assert node.chain.height == height_before
    # ... and a transaction submission (also a persisted write) is refused too.
    with pytest.raises(StorageDegradedError):
        node.submit_raw(wire)
    # ... while reads, including full peer serving of the in-memory chain, still work.
    assert len(node.handle_p2p({"type": "getchain"})["blocks"]) == node.chain.height + 1
    assert len(node.accounts()) == 4

    # Recovery: the first successful save persists the held block AND announces it exactly once.
    failing_writes["full"] = False
    node._persist()
    assert node.degraded is False
    assert [block.height for block in announced] == [node.chain.height]
    assert node.storage_report().get("unannounced_blocks", 0) == 0
    on_disk = load_from_disk(node)
    assert on_disk is not None
    assert on_disk.height == node.chain.height
    assert on_disk.tip.block_hash() == node.chain.tip.block_hash()
    # The recovered block is servable to a peer that missed it.
    served = node.handle_p2p({"type": "getchain"})
    assert served["blocks"][-1]["height"] == node.chain.height


# =====================================================================================
# 3. Non-ENOSPC write failures are a different thing, and must not be swallowed
# =====================================================================================


def test_a_non_enospc_write_failure_is_not_swallowed_and_does_not_degrade(
    tmp_path, monkeypatch, failing_writes
):
    """EIO is not "disk full": it propagates untouched and never sets the degraded flag.

    The store translates SQLite's "disk I/O error" to `OSError(EIO)`. Treating that as the
    restartable full-disk case would hide a damaged or unreadable state database -- exactly the
    failure an operator must see -- so the node must not catch it into degraded mode.
    """
    node = Node(data_dir=tmp_path / "data", persist=True, peers=[])
    mine_empty_into_memory(node)  # an owed delta, so the save really has work to do

    failing_writes["message"] = "disk I/O error"
    with pytest.raises(OSError) as caught:
        node._persist()
    assert caught.value.errno == errno.EIO, caught.value
    assert node.degraded is False, "a non-ENOSPC OSError must not be treated as a full disk"
    report = node.storage_report()
    assert report["full"] is False
    assert report["errno"] is None
    assert events_named(node, STORAGE_DISK_FULL_EVENT) == []

    # And a raw non-ENOSPC OSError from the store's save entry point is re-raised unchanged too
    # (no translation layer involved, no swallowing, no degraded flag).
    def broken_save(*args, **kwargs):
        raise OSError(errno.EIO, "simulated read failure from the state store")

    monkeypatch.setattr(store, "save_chain", broken_save)
    with pytest.raises(OSError) as raw:
        node._persist()
    assert raw.value.errno == errno.EIO
    assert "simulated read failure" in str(raw.value)
    assert node.degraded is False
    assert node.storage_report()["full"] is False


# =====================================================================================
# 4. HTTP: /api/status and /api/mine are machine-readable while degraded
# =====================================================================================


def _get(base, path):
    try:
        with urllib.request.urlopen(base + path, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def _post(base, path, payload):
    data = json.dumps(payload).encode()
    request = urllib.request.Request(
        base + path, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


@pytest.fixture
def served(tmp_path):
    node = Node(data_dir=tmp_path / "data", persist=True, peers=[])
    handler = type("BoundHandler", (Handler,), {"node": node})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", node
    finally:
        server.shutdown()
        server.server_close()


def test_the_status_route_publishes_disk_full_and_mine_answers_503(served, failing_writes):
    base, node = served

    # Healthy nodes publish the field too, so a client can branch on `full` without guessing.
    status_code, healthy = _get(base, "/api/status")
    assert status_code == 200
    assert healthy["disk"]["full"] is False
    assert healthy["disk"]["mining"] == "allowed"
    assert healthy["disk"]["persisted"] is True

    # Put the node into degraded mode through the real store seam (a delta must be owed).
    mine_empty_into_memory(node)
    with pytest.raises(OSError) as caught:
        node._persist()
    assert caught.value.errno == errno.ENOSPC
    assert node.degraded is True

    # (d) /api/status reports it as a machine-readable field.
    status_code, status = _get(base, "/api/status")
    assert status_code == 200
    disk = status["disk"]
    assert disk["full"] is True
    assert disk["degraded"] is True
    assert disk["errno"] == errno.ENOSPC
    assert disk["mining"] == "refused"
    assert disk["last_persisted_height"] == 0
    assert disk["memory_height"] == node.chain.height
    assert "disk is full" in disk["reason"]

    # (c) Read routes keep answering 200 while the node cannot write.
    for route in ("/api/accounts", "/api/history", "/api/blocks", "/api/mempool"):
        code, body = _get(base, route)
        assert code == 200, (route, body)

    # (b)/(a) Mining over HTTP is a clean 503 with the disk report -- not a 500 traceback,
    # and not a silent 200.
    code, refusal = _post(base, "/api/mine", {})
    assert code == 503, refusal
    assert "mining is refused" in refusal["error"]
    assert refusal["disk"]["full"] is True
    assert refusal["disk"]["errno"] == errno.ENOSPC
    assert node.chain.height == status["height"]

    # (e) After a successful save the same route goes back to its ordinary rejection.
    failing_writes["full"] = False
    node._persist()
    assert node.degraded is False
    code, after = _get(base, "/api/status")
    assert code == 200
    assert after["disk"]["full"] is False
    code, ordinary = _post(base, "/api/mine", {})
    assert code == 400, ordinary
    assert "nothing to mine" in ordinary["error"]
