"""H-1, the consensus audit finding: adoption trusted the peer's CLAIMED work.

`sync_from` read `hello["work"]` and decided on it. A peer that advertised 10^100 work made a
120-block node adopt a 2-block fork -- rewriting history the node had already treated as settled.

The fix recomputes the work from the blocks the peer actually delivers. The advertised figure is now
only a hint used to skip an obviously short chain.

The test stubs the peer rather than starting one, because the point is the decision, not the socket.
"""

import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import node as N
from radix_testnet import p2p
from radix_testnet import params as P
from radix_testnet.chain import Block, Chain


def built_chain(count, salt=0):
    """A chain of `count` fabricated blocks. Fast: no proofs, no state roots."""
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))

    target = C.GENESIS_TARGET
    stamp = C.GENESIS_TIME
    previous = chain.tip.block_hash()
    for index in range(count):
        stamp += C.TARGET_INTERVAL
        block = Block(
            height=index + 1,
            previous=previous,
            anchor=chain.anchor,
            transactions=(),
            nonce=salt,
            timestamp=stamp,
            target=target,
            coinbase=b"",
            state_root=chain.state_root(),
        )
        chain.blocks.append(block)
        previous = block.block_hash()
    return chain


class LyingPeer:
    """Advertises enormous work, delivers a short chain."""

    def __init__(self, chain, advertised=None):
        self.chain = chain
        self.advertised = advertised

    def call(self, request):
        if request["type"] == "hello":
            work = self.advertised
            if work is None:
                work = self.chain.cumulative_work()
            return {
                "genesis": self.chain.blocks[0].block_hash().hex(),
                "work": work,
                "tip": self.chain.tip.block_hash().hex(),
            }
        if request["type"] == "getchain":
            return {"blocks": [block.to_wire() for block in self.chain.blocks]}
        raise AssertionError(f"unexpected request {request}")


def node_with(chain):
    node = N.Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain = chain
    return node


def test_a_peer_claiming_enormous_work_cannot_rewrite_a_longer_chain(monkeypatch):
    """THE ATTACK. The node has 120 blocks; the peer delivers 2 and claims 10^100 work."""
    honest = built_chain(120)
    liar = built_chain(2, salt=9)

    peer = LyingPeer(liar, advertised=10 ** 100)
    monkeypatch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: peer))

    node = node_with(honest)
    before = node.chain.tip.block_hash()

    result = node.sync_from("127.0.0.1:1")

    assert result["adopted"] is False, "the node adopted a 2-block fork because the peer claimed work"
    assert node.chain.tip.block_hash() == before, "the node's chain was replaced"
    assert node.chain.height == 120


def test_an_honest_peer_with_more_work_passes_the_work_check(monkeypatch):
    """The control: the new check must not refuse a chain that genuinely has more work.

    Adoption itself then fails further down, because these blocks are fabricated and carry no real
    proof of work -- `rebuild` verifies it. That refusal is for a different reason, and this test
    asserts the distinction, because "refused" without "refused at which step" would hide a fix that
    blocked all syncing.
    """
    short = built_chain(10)
    longer = built_chain(40)

    peer = LyingPeer(longer)
    monkeypatch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: peer))

    node = node_with(short)
    with pytest.raises(Exception) as caught:
        node.sync_from("127.0.0.1:1")

    message = str(caught.value)
    assert "does not carry more work" not in message, (
        f"a genuinely longer chain was refused for work reasons: {message}"
    )


def test_the_reported_work_is_the_measured_one(monkeypatch):
    """The refusal should report what the peer delivered, not what it claimed."""
    honest = built_chain(60)
    liar = built_chain(3, salt=7)

    peer = LyingPeer(liar, advertised=10 ** 100)
    monkeypatch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: peer))

    result = node_with(honest).sync_from("127.0.0.1:1")

    assert result["adopted"] is False
    assert result["remote_work"] == liar.cumulative_work(), (
        "the reported work is the peer's claim, not the delivered chain's measurement"
    )
    assert result["advertised_work"] == 10 ** 100
