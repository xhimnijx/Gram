"""L-7: the finality policy is specified, implemented and visible in the RPC.

Most-work fork choice has no finality, which `tests/test_adversarial_consensus.py` demonstrates by
winning a long-range attack. This is the policy that bounds it: a block buried `FINALITY_DEPTH`
blocks deep is final for this node, and a chain that conflicts at or below that height is refused
rather than adopted.

It is weak subjectivity, not proof-of-work finality, and `docs/FINALITY.md` says so. The tests here
pin the three things the done-when asks for: that it is implemented, that it refuses, and that the
RPC reports it.
"""

import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import FINALITY_DEPTH, Block, Chain
from radix_testnet.node import Node


def fabricated_chain(blocks, fork_at=None, salt=0):
    """A chain of `blocks` empty blocks built by appending directly.

    Fabricated rather than mined because mining now pays a state root over the whole ledger; a
    hundred real blocks cost minutes and this policy is about height, not about proof of work.
    """
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))

    target = C.GENESIS_TARGET
    stamp = C.GENESIS_TIME
    previous = chain.tip.block_hash()
    base = list(chain.blocks)
    for index in range(blocks):
        if fork_at is not None and index >= fork_at:
            # A different history from here on.
            previous = base[fork_at].previous if False else previous
        stamp += C.TARGET_INTERVAL
        block = Block(
            height=index + 1,
            previous=previous,
            anchor=chain.anchor,
            transactions=({"v": 1, "salt": salt, "n": index},) if salt else (),
            nonce=salt,
            timestamp=stamp,
            target=target,
            coinbase=b"",
            state_root=b"",
        )
        chain.blocks.append(block)
        previous = block.block_hash()
    return chain


def test_finalized_height_is_the_depth_behind_the_tip():
    chain = fabricated_chain(30)
    assert chain.height == 30
    assert chain.finalized_height() == 0, "below the depth, genesis is the only final block"

    long_chain = fabricated_chain(FINALITY_DEPTH + 7)
    assert long_chain.finalized_height() == 7


def test_finalized_height_never_goes_negative():
    chain = fabricated_chain(3)
    assert chain.finalized_height() >= 0
    assert chain.finalized_height() == 0


def test_the_rpc_reports_the_policy():
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    finality = node.status()["finality"]

    assert finality["depth"] == FINALITY_DEPTH
    assert finality["finalized_height"] == 0
    assert len(finality["finalized_hash"]) == 64
    assert "weak subjectivity" in finality["policy"], (
        "the RPC does not say what kind of finality this is, which is the misleading part"
    )


def test_the_policy_is_visible_at_height():
    """The reported height must track the chain, not be a constant."""
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain = fabricated_chain(FINALITY_DEPTH + 25)
    assert node.status()["finality"]["finalized_height"] == 25


def test_a_chain_conflicting_below_finality_is_refused():
    """The refusal itself: this is what turns a silent rewrite into an error."""
    from radix_testnet import p2p

    honest = fabricated_chain(FINALITY_DEPTH + 20)
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain = honest

    # A competing chain that shares the genesis but differs at height 5 -- below finality.
    rival = fabricated_chain(FINALITY_DEPTH + 40, salt=99)
    server = p2p.Server(_node_for(rival), host="127.0.0.1", port=0)
    port = server.start()
    try:
        with pytest.raises(p2p.PeerError, match="below the finality depth"):
            node.sync_from(f"127.0.0.1:{port}")
        assert node.chain.tip.block_hash() == honest.tip.block_hash(), (
            "the refused chain was adopted anyway"
        )
    finally:
        server.stop()


def test_a_chain_agreeing_below_finality_passes_the_guard():
    """The guard must not block ordinary sync, or the network stops converging.

    Tested against `check_finality` directly rather than through `sync_from`: a fabricated chain
    cannot pass the proof-of-work check that `sync_from` applies before adopting, and mining 140
    valid blocks to prove a height rule is minutes of work for no extra coverage.
    """
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain = fabricated_chain(FINALITY_DEPTH + 10)

    longer = fabricated_chain(FINALITY_DEPTH + 40)      # shares every block with `node.chain`
    node.check_finality(longer.blocks)                  # must not raise

    # A SHORT chain that is a prefix of ours also passes: it conflicts nowhere. (A short chain that
    # is *not* a prefix is refused -- see the test below and AUDIT-2 M-1.)
    node.check_finality(fabricated_chain(3).blocks)


def test_a_short_conflicting_chain_is_refused():
    """AUDIT-2 M-1: a chain shorter than the finalized height is not thereby exempt.

    The old guard returned without comparing anything whenever `len(blocks) <= finalized_height`,
    so a three-block chain that shares only the genesis with a 120-block node bypassed the rule.
    A short chain that is not a prefix of ours conflicts below finality by definition.
    """
    from radix_testnet import p2p

    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain = fabricated_chain(FINALITY_DEPTH + 20)

    with pytest.raises(p2p.PeerError, match="below the finality depth"):
        node.check_finality(fabricated_chain(3, salt=77).blocks)


def _node_for(chain):
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain = chain
    return node
