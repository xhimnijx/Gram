"""AUDIT-2 C-1 / C-2 regressions: the mempool is not the ledger.

C-1: a node validated a *foreign block* against its **own mempool's** `pending_tags`, so it
refused the peer block that confirmed a transaction it had relayed -- the exact block it should
accept -- with "double spend: this tag has already been used". A second conflation made the
damage permanent: evicting a transaction from the mempool left its tag in `pending_tags` forever,
so the node refused every later block carrying that transaction.

C-2: `Chain.mine` never re-checked anchor freshness. A transaction admitted when the anchor was
current stayed in the mempool after the tip moved, and was mined into a block that `Chain.rebuild`
and every peer refuse ("the spend is anchored to a different block") -- a permanent split caused
by a stale queue entry.

The rules under test (tag bookkeeping, anchor freshness) run before the signature check, so the
signature codec and the verifier are stubbed, exactly as the repo's other fast tests do; the
real-crypto path is covered by `tests/test_testnet_end_to_end.py`.
"""

import random

import pytest

from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import GENESIS_TIME, TARGET_INTERVAL, Chain, ChainError
from radix_testnet.tagged import TaggedSpend

SOURCE = tuple(tuple([7] * 128) for _ in range(4))
MINER = tuple(tuple([9] * 128) for _ in range(4))
DEST = tuple(tuple([11] * 128) for _ in range(4))


@pytest.fixture(autouse=True)
def stub_signature_codec(monkeypatch):
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def funded_chain():
    """A chain whose genesis pays SOURCE, so a stub-verified spend can be built."""
    chain = Chain(parameters=P.parameters(), depth=2, verify=lambda *a, **k: True)
    chain.genesis([(SOURCE, 4000)])
    return chain


def a_spend(chain, *, salt=3, fee=10, value=1000):
    """One tagged spend of SOURCE's note, anchored to the chain's current tip."""
    indices = (tuple(chain.ring_for(SOURCE, random.Random(5))),)
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(value,),
        rings=tuple(tuple(chain.pool[index] for index in ring_) for ring_ in indices),
        outputs=(Output(key=DEST, value=value - fee),),
        fee=fee,
        signatures=("SIG",),
        tags=((tuple([salt] * 128),),),
    )
    return spend, indices


def next_timestamp(chain):
    return chain.tip.timestamp + TARGET_INTERVAL


# ------------------------------------------------------------------ C-1 relay


def test_a_node_accepts_the_peer_block_that_confirms_its_own_relayed_transaction():
    """The normal relay/mine flow: A submits, B mines, A must accept B's block.

    Before the fix this raised ChainError("double spend: this tag has already been used"),
    because `_check_spend` consulted A's `pending_tags` while validating a block produced by
    somebody else. The control chain (empty mempool) accepted the same block, which is the
    divergence: two honest nodes disagreed about the same block.
    """
    sender = funded_chain()
    spend, indices = a_spend(sender)
    sender.submit(spend, indices)
    assert set(spend.tag_bytes()) <= sender.pending_tags, "the setup needs the tag to be pending"

    peer = funded_chain()
    peer.miner_key = MINER
    peer.submit(spend, indices)
    block = peer.mine(timestamp=next_timestamp(peer))

    control = funded_chain()
    control.append(block, verify_transactions=True)
    assert control.height == 1

    sender.append(block, verify_transactions=True)

    assert sender.height == 1
    assert sender.tip.block_hash() == control.tip.block_hash()
    assert sender.state_root() == control.state_root()
    # Reconciled: the confirmed transaction left the mempool and its tag is no longer pending.
    assert sender.mempool == {}
    assert sender.pending_tags == set()
    assert spend.tag_bytes()[0] in sender.spent_tags


def test_an_evicted_transaction_does_not_poison_the_pending_tags_forever():
    """One eviction used to leak the evicted tag, which poisoned the node permanently.

    Observed before the fix: mempool 64, pending_tags 65. The evicted transaction's tag stayed
    pending for the life of the process, so a peer block containing it was refused as a double
    spend and the transaction could not be re-admitted either.
    """
    chain = funded_chain()
    evicted, evicted_indices = a_spend(chain, salt=1, fee=1)
    chain.submit(evicted, evicted_indices)
    for index in range(C.MEMPOOL_MAX):
        spend, indices = a_spend(chain, salt=10 + index, fee=10 + index)
        chain.submit(spend, indices)

    assert len(chain.mempool) == C.MEMPOOL_MAX
    assert len(chain.pending_tags) == len(chain.mempool), (
        "the pending tags are not the tags of the mempool's transactions"
    )
    assert not (set(evicted.tag_bytes()) & chain.pending_tags), (
        "the evicted transaction's tag is still pending"
    )

    peer = funded_chain()
    peer.miner_key = MINER
    peer.submit(evicted, evicted_indices)
    block = peer.mine(timestamp=next_timestamp(peer))

    chain.append(block, verify_transactions=True)
    assert chain.height == 1
    assert chain.mempool == {}


def test_admission_still_refuses_a_double_spend_while_the_first_is_pending():
    """The distinguishing half of the fix: our OWN queue still refuses a second spend.

    Separating block validation from admission must not weaken admission. Two different
    transactions with the same tag are a double spend, and the second must be refused while the
    first is still pending.
    """
    chain = funded_chain()
    first, first_indices = a_spend(chain, salt=1, fee=10)
    chain.submit(first, first_indices)

    second, second_indices = a_spend(chain, salt=1, fee=5)  # same tag, different fee: distinct tx
    with pytest.raises(ChainError, match="double spend"):
        chain.submit(second, second_indices)


# ------------------------------------------------------------- C-2 stale anchor


def test_following_a_peer_block_drops_mempool_entries_anchored_to_the_old_tip():
    """A queued spend is best-effort: when the tip moves, its signed anchor is stale forever.

    The anchor is part of the signed message, so re-anchoring needs a new signature -- only the
    wallet can do that. Keeping the entry is what made `mine` produce a block every peer refuses,
    so it is dropped and its tag released.
    """
    local = funded_chain()
    spend, indices = a_spend(local, salt=4)
    local.submit(spend, indices)

    peer = funded_chain()
    peer.miner_key = MINER
    peer_block = peer.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
    local.append(peer_block, verify_transactions=True)

    assert local.mempool == {}, "a transaction anchored to the old tip survived the tip change"
    assert local.pending_tags == set()
    assert spend.tag_bytes()[0] not in local.spent_tags, "it was dropped, not confirmed"

    with pytest.raises(ChainError, match="nothing to mine"):
        local.mine(timestamp=GENESIS_TIME + 2 * TARGET_INTERVAL)


def test_a_mined_block_never_carries_a_transaction_anchored_to_an_older_tip():
    """The C-2 reproduction: mine after following a peer block, then replay the chain.

    Before the fix the mined block carried the stale transaction and `Chain.rebuild` -- what a
    peer and a restarting node do -- refused the node's own chain with "the spend is anchored to
    a different block".
    """
    local = funded_chain()
    stale, stale_indices = a_spend(local, salt=20)
    local.submit(stale, stale_indices)

    peer = funded_chain()
    peer.miner_key = MINER
    peer_block = peer.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
    local.append(peer_block, verify_transactions=True)  # the tip moves; the queued spend is stale

    fresh, fresh_indices = a_spend(local, salt=21)
    assert fresh.anchor == local.anchor, "the replacement spend must be anchored to the new tip"
    local.submit(fresh, fresh_indices)

    local.miner_key = MINER
    block = local.mine(timestamp=local.tip.timestamp + TARGET_INTERVAL)

    assert len(block.transactions) == 1, "only the fresh transaction is mineable"
    assert block.transactions[0]["anchor"] == local.blocks[-2].block_hash().hex()
    assert local.mempool == {}

    # What every peer and every restart does with the node's own chain.
    rebuilt = Chain.rebuild(
        P.parameters(),
        2,
        [(SOURCE, 4000)],
        list(local.blocks),
        verify=lambda *a, **k: True,
        verify_transactions=True,
    )
    assert rebuilt.height == local.height
    assert rebuilt.tip.block_hash() == local.tip.block_hash()
    assert rebuilt.state_root() == local.state_root()
    assert rebuilt.total_supply() == local.total_supply()


def test_a_mined_block_with_no_unstale_transaction_still_allows_empty_blocks():
    """Dropping stale entries must not stop a miner from producing a block when it must."""
    chain = funded_chain()
    chain.miner_key = MINER
    block = chain.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
    assert block.height == 1
    assert block.transactions == ()
