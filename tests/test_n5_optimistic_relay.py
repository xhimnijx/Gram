"""N-5: pin the optimistic-relay behaviour.

The design's whole point is an ordering: the announcement must happen before the verification result, and only for a
block whose header/target/PoW checks pass. These tests pin the ordering with an event handshake rather than a clock, so
they are deterministic on a loaded machine and cannot pass by luck.

They also pin the cost: a block that fails verification is still announced (that is accepted), and a block whose header
is wrong is not announced at all (that is the boundary).
"""

from __future__ import annotations

import threading

import pytest

from radix_testnet import chain as C
from radix_testnet import node as N

import rpc_support


def _peer_block(tmp_path):
    """A real block from a SECOND node, for the receiver to accept.

    Mining on the receiver itself would advance its chain and make the block ineligible; two nodes with the same
    (deterministic) genesis is what a peer block actually is.
    """
    receiver = rpc_support.node_in(tmp_path / "receiver")
    sender = rpc_support.node_in(tmp_path / "sender")
    sender.chain.miner_key = sender.faucet.accounts[0].public
    block = sender.chain.mine(allow_empty=True)
    return receiver, block


def test_the_announcement_happens_before_verification_finishes(tmp_path, monkeypatch):
    """The property the whole change exists for: order, not timing.

    `broadcast_block` sets an event; the append path waits for it. If the implementation ever goes back to
    relay-after-verify, the wait times out and the test fails rather than merely getting slower.
    """
    node, block = _peer_block(tmp_path)
    announced = threading.Event()
    order: list[str] = []

    def announce(block_arg, **kwargs):
        order.append("announce")
        announced.set()
        return {}

    original_append = node.chain.append

    def append(block_arg, verify_transactions: bool = True):  # noqa: ARG001 - signature mirror
        if not announced.wait(timeout=5):
            raise AssertionError("Chain.append ran before the block was announced (relay-after-verify again)")
        order.append("append")
        return original_append(block_arg, verify_transactions=verify_transactions)

    monkeypatch.setattr(node, "broadcast_block", announce)
    monkeypatch.setattr(node.chain, "append", append)
    # The optimistic path only runs when the node has peers to announce to.
    monkeypatch.setattr(node, "peers", ["peer-a"], raising=False)

    result = node._accept_peer_block(block, block.block_hash().hex(), "peer-a")  # noqa: SLF001
    assert result.get("type") == "ok", result
    assert order[:2] == ["announce", "append"], order


def test_a_block_with_bad_work_is_not_announced(tmp_path, monkeypatch):
    node, block = _peer_block(tmp_path)
    calls: list[bool] = []

    monkeypatch.setattr(node, "broadcast_block", lambda *args, **kwargs: calls.append(True) or {})
    monkeypatch.setattr(node, "peers", ["peer-a"], raising=False)

    # Break the proof of work: the cheap checks must refuse to announce, and the verification must refuse to append.
    broken = C.Block(
        version=block.version,
        height=block.height,
        previous=block.previous,
        anchor=block.anchor,
        transactions=block.transactions,
        nonce=block.nonce + 1,
        timestamp=block.timestamp,
        target=block.target,
        coinbase=block.coinbase,
        state_root=block.state_root,
    )
    assert not broken.meets_power() or broken.block_hash() != block.block_hash()
    if broken.meets_power():
        pytest.skip("the incremented nonce still met the target on this machine; nothing to test")

    result = node._accept_peer_block(broken, broken.block_hash().hex(), "peer-a")  # noqa: SLF001
    assert result.get("type") == "error", result
    assert calls == [], "a block whose proof of work fails was announced to peers"
    assert node.chain.height == 0


def test_a_block_that_fails_verification_is_announced_and_refused(tmp_path, monkeypatch):
    """The accepted cost: the announcement happened, the node refused the block, and it says so."""
    node, block = _peer_block(tmp_path)
    calls: list[bool] = []
    events: list[str] = []

    monkeypatch.setattr(node, "broadcast_block", lambda *args, **kwargs: calls.append(True) or {})
    monkeypatch.setattr(node, "peers", ["peer-a"], raising=False)
    original_log = node.log.event

    def record(name, *args, **kwargs):
        events.append(name)
        return original_log(name, *args, **kwargs)

    monkeypatch.setattr(node.log, "event", record)

    # Tamper with the body: a transaction that keeps the header valid is hard to build, so tamper with the coinbase
    # key instead -- the hash changes, so re-sign the hash agreement by using the new hash everywhere.
    broken = C.Block(
        version=block.version,
        height=block.height,
        previous=block.previous,
        anchor=block.anchor,
        transactions=block.transactions,
        nonce=block.nonce,
        timestamp=block.timestamp,
        target=block.target,
        coinbase=block.coinbase[:-1] + bytes([block.coinbase[-1] ^ 1]),
        state_root=block.state_root,
    )
    # Re-mine the tampered block so its proof of work is valid: the cheap checks must pass, verification must fail.
    for nonce in range(0, 20_000):
        candidate = C.Block(
            version=broken.version,
            height=broken.height,
            previous=broken.previous,
            anchor=broken.anchor,
            transactions=broken.transactions,
            nonce=nonce,
            timestamp=broken.timestamp,
            target=broken.target,
            coinbase=broken.coinbase,
            state_root=broken.state_root,
        )
        if candidate.meets_power():
            broken = candidate
            break

    result = node._accept_peer_block(broken, broken.block_hash().hex(), "peer-a")  # noqa: SLF001
    assert result.get("type") == "error", result
    assert calls, "the block was not announced even though its cheap checks passed"
    assert "block.relayed_before_verification" in events
    assert "block.relayed_before_verification_failed" in events
