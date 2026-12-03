"""Regression tests added by the P0 audit (`docs/P0-REGRESSION-AUDIT.md`) for gaps it found.

Each test here exists because the audit's mutation experiment showed that an evidence
clause of a closed P0 item was not actually gated by any test:

* **P0-4** -- `PLAN.md` cites `tests/test_testnet_fork_choice.py` as P0-4's evidence, but every
  chain in that module mines at the *same* target, so "more work" and "more blocks" order the
  branches identically: reverting `Chain.cumulative_work` to `len(self.blocks)` leaves the whole
  module green. The work-vs-count rule was gated only by
  `tests/test_testnet_consensus_work.py::test_cumulative_work_sums_over_blocks_and_targets`,
  which is an arithmetic assertion and never exercises `Node.sync_from`. The first test here is
  the node-level case the item's own text describes: a chain of *fewer* blocks that carry *more*
  work must be adopted. The mutant is not subtle -- under `len(blocks)` the heavier peer
  advertises 10 against our 20 and the node refuses before fetching anything, so the test
  fails at the first assertion.

  The fourth clause of P0-4 is the tie-break, and the existing tie test has the same shape of
  hole: it syncs sequentially, so the second node compares against a chain the first has already
  adopted, and "both nodes always adopt each other" still converges it to one tip. The second
  test here compares each node against an independent copy of the other's unchanged branch and
  asserts the direction explicitly, which is what "the tie must break the same way on both
  sides" actually means.

* **P0-6** -- `PLAN.md`'s evidence says the lock covers "peer append, `getchain`, mining and
  submission", but `tests/test_testnet_concurrency.py` asserts the lock only on
  `_verify_block_work`, `_verify_tx_work`, `submit_raw` and `mine`. `handle_p2p`'s `getchain`
  branch does take `node.lock` today (it copies the block slice under it), and nothing in the
  suite would notice if that `with self.lock:` were deleted. The source assertion below is the
  same kind the existing module uses, for the same reason: the defect is an omission at a call
  site, and a race is not a deterministic outcome a behavioural test can be trusted to hit.

Each test is fast (`pytest -m "not slow"`) and each was checked to fail under the matching
mutation and pass unmutated; see the audit document for the commands and results.
"""

from __future__ import annotations

import inspect
import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import TARGET_INTERVAL, Chain
from radix_testnet.node import Node

_SERVERS = []


@pytest.fixture(autouse=True)
def regtest_difficulty(monkeypatch):
    """Mine at `MAX_TARGET` for this module only.

    The two P0-4 tests below are about *which* chain wins and *how* a tie breaks, not about
    hashing. At the real `GENESIS_TARGET` a 20-block branch costs ~2^14 hashes a block and the
    module would spend minutes in `meets_power()`. Raising the genesis target makes each hash
    trivially valid; the difficulty *adjustment* is untouched, so a branch mined 1 s apart still
    has a target that halves every block and therefore carries far more work than a long branch
    mined at the 120 s interval -- which is the property under test. Same seam and same reason
    as `tests/test_testnet_consensus_real_proofs.py`.
    """
    monkeypatch.setattr(C, "GENESIS_TARGET", C.MAX_TARGET, raising=True)


def teardown_module(module):
    while _SERVERS:
        _SERVERS.pop().stop()


def fresh_chain():
    chain = Chain(parameters=P.parameters(), depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(P.parameters()))
    return chain


def mine_chain(chain, count, step, salt):
    """Mine `count` empty blocks `step` seconds apart.

    Proof of work is trivial at depth 2, so the cost here is the ledger work, not hashing.
    The step is the knob that moves difficulty: blocks arriving faster than `TARGET_INTERVAL`
    make `next_target()` smaller, so a short chain mined 1 s apart carries far more work per
    block than a long chain mined 120 s apart.
    """
    stamp = chain.tip.timestamp
    for index in range(count):
        stamp += step
        chain.miner_key = tuple(
            tuple([(salt + index) % 250 + 1] * 128) for _ in range(4)
        )
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def node_with(chain):
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=False, peers=[])
    node.chain = chain
    return node


def serve(node):
    from radix_testnet import p2p

    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    _SERVERS.append(server)
    return f"127.0.0.1:{port}"


def test_a_shorter_chain_with_more_work_is_adopted():
    """P0-4 at the node level: more WORK wins, not more blocks.

    Reverting `cumulative_work` to `len(self.blocks)` makes this test fail at the first
    assertion: the heavier peer advertises 10 blocks against the recipient's 20, so
    `sync_from` returns `adopted: False` before it fetches anything.
    """
    heavier = mine_chain(fresh_chain(), 10, step=1, salt=11)
    longer = mine_chain(fresh_chain(), 20, step=TARGET_INTERVAL, salt=71)

    # The premise, asserted rather than assumed: fewer blocks, strictly more work.
    assert heavier.height == 10 and longer.height == 20
    assert heavier.cumulative_work() > longer.cumulative_work(), (
        "the fixture no longer distinguishes work from block count"
    )

    longer_node = node_with(longer)
    heavier_node = node_with(heavier)

    result = longer_node.sync_from(serve(heavier_node))
    assert result["adopted"] is True, (
        f"a node on a longer, easier chain refused a shorter, heavier one: {result}"
    )
    assert longer_node.chain.tip.block_hash() == heavier.tip.block_hash()
    assert longer_node.chain.cumulative_work() == heavier.cumulative_work()

    # The other direction: the heavier node must keep its chain.
    result = heavier_node.sync_from(serve(longer_node))
    assert result["adopted"] is False
    assert heavier_node.chain.tip.block_hash() == heavier.tip.block_hash()


def test_a_tie_breaks_the_same_way_when_each_node_sees_the_other_unmodified():
    """P0-4: an exact-work tie is broken by the tip hash, and both sides make the same choice.

    The existing tie test (`test_equal_work_ties_break_the_same_way_on_both_nodes`) syncs
    sequentially: after the first node adopts, the second node compares against a chain the
    first has already adopted, so "both nodes adopt each other" still converges to one tip and
    the test passes. That mutation is dangerous in reality -- two nodes on a tie that adopt each
    other concurrently end up on each other's chain and stay split -- so this test compares each
    node against an *independent copy* of the other's unchanged branch and asserts the direction
    explicitly: only the node on the higher tip adopts, and both end on the lower tip.
    """
    a = mine_chain(fresh_chain(), 10, step=TARGET_INTERVAL, salt=31)
    b = mine_chain(fresh_chain(), 10, step=TARGET_INTERVAL, salt=61)
    assert a.cumulative_work() == b.cumulative_work(), "this test needs an exact work tie"
    a_tip, b_tip = a.tip.block_hash(), b.tip.block_hash()
    assert a_tip != b_tip, "an identical tip would not exercise the tie-break"
    lower_tip = min(a_tip, b_tip)

    # Independent copies: re-mine each branch deterministically so neither comparison sees the
    # other's adoption.
    a_copy = mine_chain(fresh_chain(), 10, step=TARGET_INTERVAL, salt=31)
    b_copy = mine_chain(fresh_chain(), 10, step=TARGET_INTERVAL, salt=61)
    assert a_copy.tip.block_hash() == a_tip and b_copy.tip.block_hash() == b_tip

    a_node = node_with(a)
    b_node = node_with(b)
    a_result = a_node.sync_from(serve(node_with(b_copy)))
    b_result = b_node.sync_from(serve(node_with(a_copy)))

    assert a_result["adopted"] is (a_tip > b_tip), (
        f"the node on the higher tip must adopt the lower one and no other way: {a_result}"
    )
    assert b_result["adopted"] is (b_tip > a_tip), (
        f"the two sides broke the tie differently and would never converge: {b_result}"
    )
    assert a_node.chain.tip.block_hash() == lower_tip
    assert b_node.chain.tip.block_hash() == lower_tip


def test_getchain_snapshots_the_chain_under_the_lock():
    """P0-6's fourth clause: `getchain` serialises a snapshot taken under `node.lock`.

    The evidence line for P0-6 names `getchain`; no test asserted it. Deleting the
    `with self.lock:` in that branch leaves every other test green.
    """
    source = inspect.getsource(Node.handle_p2p)
    start = source.index('if kind == "getchain":')
    end = source.index('if kind == "getheaders":', start)
    branch = source[start:end]
    assert "with self.lock:" in branch, (
        "the getchain branch reads the chain without node.lock; a concurrent miner can "
        "mutate the block list while it is being copied for a peer"
    )
    # A copy taken outside the lock would still be torn, so assert the copy is inside it.
    lock_at = branch.index("with self.lock:")
    snapshot_at = branch.index("snapshot = list(")
    assert lock_at < snapshot_at, (
        "the chain slice is copied before the lock is taken, so the copy is not protected"
    )
