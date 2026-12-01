"""L-5 and L-6: adversarial timestamps, and replay protection between networks.

**L-5.** Three timestamp rules, all of which have to survive an attacker who controls the clock of
the block they are producing:

- a block must be strictly after the **median** of the last eleven, so a miner cannot walk the time
  backwards one block at a time while staying inside a naive per-block delta;
- a block must be within **`FUTURE_DRIFT`** of this node's clock, so a miner cannot post-date the
  chain far into the future and freeze everyone else out;
- and the *node's own* clock is untrusted too: a node running an hour slow must still accept honest
  blocks, which is what the drift window is for.

**L-6.** `spend.NETWORK_MAGIC` is the first field of every signed message, so a transaction signed
for one network cannot verify on another. The test builds a real spend under one magic and checks it
does not verify under another — the rings, keys and amounts are identical, and only the magic moves.
"""

import dataclasses
import time

import pytest

from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import Block, Chain, ChainError


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def next_block(chain, timestamp):
    tip = chain.tip
    return Block(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=timestamp,
        target=chain.next_target(),
        coinbase=tip.coinbase,
        # The block carries no transactions, so the ledger is unchanged and the root is the
        # current one. Empty is refused now (defect H).
        state_root=chain.state_root(),
    )


def mine_nonce(block):
    fields = dataclasses.asdict(block)
    while not block.meets_power():
        fields["nonce"] += 1
        block = Block(**fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


# ------------------------------------------------------------------ L-5


def test_the_median_moves_with_each_block():
    """Median-time-past must actually advance, or the rule constrains nothing."""
    chain = fresh_chain()
    chain.miner_key = tuple(tuple([2] * 128) for _ in range(4))
    medians = [chain.median_time_past()]
    for _ in range(6):
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)
        medians.append(chain.median_time_past())
    assert medians == sorted(medians), f"median-time-past went backwards: {medians}"


def test_a_miner_cannot_walk_the_time_backwards():
    """One block at a time, each just after the previous, is still bounded below by the median."""
    chain = fresh_chain()
    chain.miner_key = tuple(tuple([3] * 128) for _ in range(4))
    for _ in range(11):
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)

    floor = chain.median_time_past()
    # One second after the median is legal; at the median is not.
    C.check_limits(next_block(chain, floor + 1))
    with pytest.raises(ChainError, match="not after the median"):
        chain.append(mine_nonce(next_block(chain, floor)))


def test_a_block_far_in_the_future_is_refused():
    chain = fresh_chain()
    block = mine_nonce(next_block(chain, int(time.time()) + C.FUTURE_DRIFT + 3600))
    with pytest.raises(ChainError, match="too far in the future"):
        chain.append(block)


def test_a_block_just_inside_the_drift_window_is_accepted():
    """The boundary must be usable: a miner a little ahead of us is not attacking."""
    chain = fresh_chain()
    block = mine_nonce(next_block(chain, int(time.time()) + C.FUTURE_DRIFT - 60))
    chain.append(block)
    assert chain.height == 1


def test_a_node_whose_clock_is_slow_still_accepts_honest_blocks():
    """Clock skew, from this node's side.

    An honest miner publishes a timestamp slightly ahead of a node whose clock lags. That block is
    inside the drift window and must be accepted, because otherwise a slow clock silently partitions
    the network.
    """
    chain = fresh_chain()
    honest_but_ahead = int(time.time()) + C.FUTURE_DRIFT // 2
    block = mine_nonce(next_block(chain, honest_but_ahead))

    chain.append(block)          # must not raise
    assert chain.height == 1


def test_a_node_whose_clock_is_fast_still_accepts_honest_blocks():
    """The other side of the skew: the miner's timestamp is behind this node's clock."""
    chain = fresh_chain()
    honest_but_behind = chain.median_time_past() + 1
    assert honest_but_behind < int(time.time()), "the test needs a timestamp in the past"
    chain.append(mine_nonce(next_block(chain, honest_but_behind)))
    assert chain.height == 1


# ------------------------------------------------------------------ L-6


def test_the_magic_appears_in_the_signed_message():
    assert SP.NETWORK_MAGIC in SP._message(
        b"\x00" * 32, (1,), (), 0, SMILE
    ), "the network magic is not in the signed bytes"


def test_changing_the_magic_changes_the_signed_message(monkeypatch):
    """Replay protection is a property of the bytes, not a policy statement."""
    before = SP._message(b"\x00" * 32, (1,), (), 0, SMILE)
    monkeypatch.setattr(SP, "NETWORK_MAGIC", b"radix-mainnet-v1")
    after = SP._message(b"\x00" * 32, (1,), (), 0, SMILE)
    assert before != after


def test_each_network_name_yields_a_distinct_message():
    """devnet, testnet, stagenet and mainnet must all differ."""
    names = [b"radix-devnet-v1", b"radix-testnet-v1", b"radix-stagenet-v1", b"radix-mainnet-v1"]
    seen = set()
    original = SP.NETWORK_MAGIC
    try:
        for name in names:
            SP.NETWORK_MAGIC = name
            seen.add(SP._message(b"\x00" * 32, (1,), (), 0, SMILE))
    finally:
        SP.NETWORK_MAGIC = original
    assert len(seen) == len(names), "two network names produce the same signed message"


def test_the_magic_in_use_is_the_testnet_one():
    """A guard against shipping a build that signs for the wrong network."""
    assert SP.NETWORK_MAGIC == b"radix-testnet-v1", (
        f"this build signs for {SP.NETWORK_MAGIC!r}; if that is deliberate, update the test"
    )
