"""P0-3: the header commits to its transactions and to the ledger it leaves behind.

The defect this closes: the header carried `str(len(transactions))`, so two blocks with different
spends hashed identically and proof of work secured an ordering of hashes rather than a ledger.

The tests that matter are the negative ones — a block whose declared state root does not match the
state it produces must be **rejected**, and the chain must be left untouched when that happens.
"""

import dataclasses
import pathlib
import tempfile

import pytest

from radix_testnet import merkle
from radix_testnet import params as P
from radix_testnet.chain import TARGET_INTERVAL, Block, Chain, ChainError


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def mine_one(chain, allow_empty=True):
    chain.miner_key = tuple(tuple([7] * 128) for _ in range(4))
    return chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=allow_empty)


def test_a_mined_block_carries_both_roots():
    chain = fresh_chain()
    block = mine_one(chain)
    assert len(block.state_root) == 32, "a mined block must commit to its resulting state"
    assert block.transaction_root() == merkle.root_of_payloads(
        [__import__("json").dumps(p, sort_keys=True, separators=(",", ":")).encode()
         for p in block.transactions]
    )


def test_the_state_root_matches_the_state_the_block_produces():
    chain = fresh_chain()
    block = mine_one(chain)
    assert chain.state_root() == block.state_root


def test_two_blocks_with_different_spends_never_share_a_hash():
    """Built directly, because mining a block with transactions costs a real proof."""
    chain = fresh_chain()
    tip = chain.tip
    fields = dict(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        nonce=0,
        timestamp=tip.timestamp + TARGET_INTERVAL,
        target=tip.target,
        coinbase=tip.coinbase,
        state_root=b"\x11" * 32,
    )
    first = Block(transactions=({"v": 1, "a": 1},), **fields)
    second = Block(transactions=({"v": 1, "a": 2},), **fields)
    empty = Block(transactions=(), **fields)

    assert first.block_hash() != second.block_hash(), (
        "two blocks with different spends share a hash, so proof of work secures nothing "
        "about the ledger"
    )
    assert first.block_hash() != empty.block_hash()
    # Same spends, same block: the root depends on the set, not on identity.
    assert first.block_hash() == Block(transactions=({"v": 1, "a": 1},), **fields).block_hash()


def test_the_state_root_changes_when_the_ledger_changes():
    chain = fresh_chain()
    before = chain.state_root()
    mine_one(chain)
    after = chain.state_root()
    assert before != after, (
        "mining a block changes the note set, so the state root must change; if it does not, the "
        "commitment is not committing to the ledger"
    )


def mine_next(chain, state_root):
    """A valid successor block with a chosen state root, nonce mined.

    Built by hand rather than by `mine` because the point is to hand the chain a block whose
    header lies about the state it produces.
    """
    tip = chain.tip
    fields = dict(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=(),
        timestamp=tip.timestamp + TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=tip.coinbase,
        state_root=state_root,
    )
    block = Block(nonce=0, **fields)
    while not block.meets_power():
        block = Block(nonce=block.nonce + 1, **fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


def test_a_block_with_a_wrong_state_root_is_rejected_and_the_chain_is_unchanged():
    """The negative test. This is what makes the root consensus rather than decoration."""
    chain = fresh_chain()
    mine_one(chain)
    liar = mine_next(chain, b"\x00" * 32)

    height_before = chain.height
    minted_before = chain.minted
    outputs_before = dict(chain.outputs)

    with pytest.raises(ChainError, match="state root does not match"):
        chain.append(liar)

    assert chain.height == height_before, "the rejected block was left applied"
    assert chain.minted == minted_before, "the rejected block's reward was left minted"
    assert chain.outputs == outputs_before, "the rejected block's outputs were left in the ledger"


def test_an_inclusion_proof_verifies_against_the_header():
    """P0-3's clause: an inclusion proof must verify."""
    import json

    chain = fresh_chain()
    # Put a transaction in the mempool by mining a block whose payload we can name.
    payload = {"v": 1, "probe": "inclusion", "fee": 3}
    block = Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(payload,),
        nonce=0,
        timestamp=chain.tip.timestamp + TARGET_INTERVAL,
        target=chain.next_target(),
    )
    # Do not append: this test is about the root and the proof, not about applying the spend.
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    leaf = merkle.leaf_hash(canonical)
    path = merkle.proof([leaf], leaf)
    assert merkle.verify_proof(leaf, path, block.transaction_root())


def test_restarting_and_replaying_preserves_the_state_root():
    """Two nodes applying the same blocks must compute the same root, or they cannot agree."""
    chain = fresh_chain()
    for _ in range(3):
        mine_one(chain)
    root = chain.state_root()

    from radix_testnet import store

    work = pathlib.Path(tempfile.mkdtemp())
    store.save_chain(chain, work)
    reloaded = store.load_chain(work, P.parameters(), lambda *a, **k: True)

    assert reloaded.state_root() == root, (
        "a restarted node computes a different state root, so it would reject every peer's blocks"
    )
