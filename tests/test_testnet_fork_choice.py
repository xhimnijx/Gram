"""P0-4: fork choice by cumulative work, and a reorg that actually converges.

`append` still refuses any block that is not the direct successor of our tip — that is correct, and
it is why a fork is resolved by *syncing* rather than by applying a stray block. The chain-level
choice is in `Node.sync_from`: adopt a peer's chain when it has strictly more cumulative work, break
an exact tie by the lower tip hash so both sides reach the same answer, and rebuild the ledger from
the adopted chain.

The reorg is a rebuild rather than an undo journal. That is O(n) instead of O(depth), which is wrong
for a real chain and acceptable here; S-1 replaces the store and gives the journal somewhere to live.
What matters for this item is that the *outcome* is correct and tested, and the cost is recorded
rather than hidden.

Two tests: a 100-block fork where one branch carries more work, and a deep reorg where a node gives
up 50 blocks of its own chain for a 60-block competitor.
"""

import pathlib
import tempfile

from radix_testnet import params as P
from radix_testnet.chain import TARGET_INTERVAL, Chain
from radix_testnet.node import Node


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def mine_chain(chain, count, salt):
    stamp = chain.tip.timestamp
    for index in range(count):
        stamp += TARGET_INTERVAL
        chain.miner_key = tuple(tuple([(salt + index) % 250 + 1] * 128) for _ in range(4))
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def node_with(chain):
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=False, peers=[])
    node.chain = chain
    return node


def test_a_hundred_block_fork_converges_on_the_higher_work_branch():
    """Two branches of different length: more blocks is more work at the same target."""
    shared = fresh_chain()

    short = mine_chain(_copy(shared), 100, salt=11)
    long = mine_chain(_copy(shared), 120, salt=71)

    short_work = short.cumulative_work()
    long_work = long.cumulative_work()
    assert long_work > short_work, "the longer branch must carry more work at equal target"

    short_node = node_with(short)
    long_node = node_with(long)

    # The short node asks the long one: it must adopt.
    result = short_node.sync_from(_serve(long_node))
    assert result["adopted"] is True
    assert short_node.chain.cumulative_work() == long_work
    assert short_node.chain.tip.block_hash() == long.tip.block_hash()

    # The long node asks the short one: it must refuse, and keep its own chain.
    result = long_node.sync_from(_serve(short_node))
    assert result["adopted"] is False
    assert long_node.chain.tip.block_hash() == long.tip.block_hash()


def test_a_deep_reorg_replaces_fifty_blocks_with_sixty():
    """The node gives up a branch it mined and takes the heavier one."""
    shared = fresh_chain()
    mine_chain(_copy(shared), 5, salt=3)      # advance the shared base a little

    mine_chain(_copy(shared), 5, salt=3)

    abandoned = mine_chain(_copy(shared), 50, salt=21)
    winner = mine_chain(_copy(shared), 60, salt=91)

    abandoned_tip = abandoned.tip.block_hash()
    abandoned_node = node_with(abandoned)
    winner_node = node_with(winner)

    assert abandoned.cumulative_work() < winner.cumulative_work()

    result = abandoned_node.sync_from(_serve(winner_node))

    assert result["adopted"] is True
    assert abandoned_node.chain.tip.block_hash() == winner.tip.block_hash()
    assert abandoned_node.chain.tip.block_hash() != abandoned_tip, "the node kept its own branch"
    assert len(abandoned_node.chain.blocks) == len(winner.blocks)
    assert abandoned_node.chain.cumulative_work() == winner.cumulative_work()


def test_equal_work_ties_break_the_same_way_on_both_nodes():
    """A tie must be deterministic, or two nodes each keep their own chain forever."""
    shared = fresh_chain()
    a = mine_chain(_copy(shared), 10, salt=31)
    b = mine_chain(_copy(shared), 10, salt=61)

    assert a.cumulative_work() == b.cumulative_work(), "this test needs an exact tie"

    a_node = node_with(a)
    b_node = node_with(b)

    a_result = a_node.sync_from(_serve(b_node))
    b_result = b_node.sync_from(_serve(a_node))

    # At least one must adopt, and afterwards they must agree.
    assert a_result["adopted"] or b_result["adopted"]
    assert a_node.chain.tip.block_hash() == b_node.chain.tip.block_hash(), (
        "the two nodes broke the tie differently and will never converge"
    )


# ----------------------------------------------------------------- helpers


def _copy(chain):
    """A chain with the same genesis but independent state, for building two branches."""
    fresh = fresh_chain()
    assert fresh.tip.block_hash() == chain.tip.block_hash()
    return fresh


def _serve(node):
    """Start a real listener for `node` and return its address."""
    from radix_testnet import p2p

    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    _SERVERS.append(server)
    return f"127.0.0.1:{port}"


_SERVERS = []


def teardown_module(module):
    while _SERVERS:
        _SERVERS.pop().stop()
