"""L-3: block validation completeness, one negative test per rule.

Five rules, each of which refuses a block for its own reason and says which:

1. **Duplicate transaction ids.** The same spend twice in one block is a double spend attempt or a
   malformed block; either way it must not be applied twice.
2. **Coinbase bounds.** Genesis carries no recipient, and a coinbase key must be empty or exactly
   one encoded key (`k * d * 4 = 2048` bytes). A key that is merely a whole number of polynomials
   (e.g. 512 bytes) cannot be decoded and used to be refused only after every transaction proof in
   the block had been verified (AUDIT-2 M-2); it is refused cheaply now.
3. **Transaction count.** Covered by `check_limits` (L-1); the boundary is asserted here too.
4. **Timestamp bounds.** Median-time-past and future drift, both already enforced, both with a
   negative test here.
5. **Network magic.** Every signed message now begins with `spend.NETWORK_MAGIC`, so a transaction
   signed for one network cannot be replayed on another. This is the rule that makes devnet,
   testnet, stagenet and mainnet distinct at the signature level rather than by convention.
"""

import dataclasses
import pathlib
import tempfile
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


def next_block(chain, transactions=(), *, nonce=0, timestamp=None, coinbase=None):
    tip = chain.tip
    return Block(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=tuple(transactions),
        nonce=nonce,
        timestamp=tip.timestamp + C.TARGET_INTERVAL if timestamp is None else timestamp,
        target=chain.next_target(),
        coinbase=tip.coinbase if coinbase is None else coinbase,
        state_root=b"",
    )


def mine_nonce(block):
    """Mine the nonce so `append` gets past the proof-of-work check.

    `append` validates the proof of work BEFORE the timestamp, so a block built by hand with
    nonce 0 never reaches the rule under test.
    """
    fields = dataclasses.asdict(block)
    while not block.meets_power():
        fields["nonce"] += 1
        block = Block(**fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


# ---------------------------------------------------------------- 1. duplicates


def test_a_block_with_the_same_transaction_twice_is_refused():
    chain = fresh_chain()
    payload = {"v": 1, "fee": 3, "tag": "only-once"}
    block = next_block(chain, [payload, dict(payload)])

    with pytest.raises(ChainError, match="same transaction twice"):
        C.check_limits(block)
    with pytest.raises(ChainError, match="same transaction twice"):
        chain.append(block)


def test_two_different_transactions_are_fine():
    chain = fresh_chain()
    block = next_block(chain, [{"v": 1, "tag": "a"}, {"v": 1, "tag": "b"}])
    C.check_limits(block)


# ------------------------------------------------------------------ 2. coinbase


def test_genesis_must_not_carry_a_coinbase_recipient():
    chain = fresh_chain()
    genesis = chain.blocks[0]
    with pytest.raises(ChainError, match="genesis block must not carry a coinbase"):
        C.check_limits(dataclasses.replace(genesis, coinbase=b"\x01" * 16))


def test_a_misaligned_coinbase_key_is_refused():
    """A key that is not exactly one encoded key cannot be decoded."""
    chain = fresh_chain()
    block = next_block(chain, coinbase=b"\x01" * 7)      # 7 bytes: not any valid length
    with pytest.raises(ChainError, match="coinbase key must be empty"):
        C.check_limits(block)


def test_a_one_polynomial_coinbase_is_refused():
    """A 512-byte coinbase is a multiple of 512 but not a key: it used to pass `check_limits`.

    This test replaces `test_an_aligned_coinbase_key_is_accepted`, which asserted the partial
    behaviour: 512 bytes is one polynomial, not one key, so it could never be decoded. Accepting it
    in the limits step made the refusal expensive instead of cheap (AUDIT-2 M-2).
    """
    chain = fresh_chain()
    one_polynomial = b"\x01" * (SMILE.ring_degree * 4)
    with pytest.raises(ChainError, match="coinbase key must be empty"):
        C.check_limits(next_block(chain, coinbase=one_polynomial))


def test_a_full_coinbase_key_is_accepted():
    """The one well-formed non-empty length must still pass the limits step."""
    chain = fresh_chain()
    full = b"\x01" * (SMILE.matrix_rows * SMILE.ring_degree * 4)
    C.check_limits(next_block(chain, coinbase=full))


# ------------------------------------------------------------------ 3. tx count


def test_the_transaction_count_boundary_is_exact():
    chain = fresh_chain()
    at_limit = next_block(chain, [{"v": 1, "n": i} for i in range(C.MAX_TRANSACTIONS)])
    C.check_limits(at_limit)
    over = next_block(chain, [{"v": 1, "n": i} for i in range(C.MAX_TRANSACTIONS + 1)])
    with pytest.raises(ChainError, match="over the limit"):
        C.check_limits(over)


# ---------------------------------------------------------------- 4. timestamps


def test_a_block_timestamped_before_the_median_is_refused():
    chain = fresh_chain()
    chain.miner_key = tuple(tuple([2] * 128) for _ in range(4))
    for _ in range(4):
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)

    floor = chain.median_time_past()
    block = mine_nonce(next_block(chain, timestamp=floor))   # must be strictly after
    with pytest.raises(ChainError, match="not after the median"):
        chain.append(block)


def test_a_block_timestamped_far_in_the_future_is_refused():
    chain = fresh_chain()
    block = mine_nonce(next_block(chain, timestamp=int(time.time()) + C.FUTURE_DRIFT + 600))
    with pytest.raises(ChainError, match="too far in the future"):
        chain.append(block)


def test_a_block_timestamped_normally_is_accepted():
    chain = fresh_chain()
    chain.miner_key = tuple(tuple([3] * 128) for _ in range(4))
    chain.mine(timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL, allow_empty=True)
    assert chain.height == 1


# ------------------------------------------------------------ 5. network magic


def test_the_signed_message_carries_the_network_magic(monkeypatch):
    """The rule that makes two networks distinct at the signature level.

    Asserted by building the same message under two magics and requiring them to differ: the frame
    prefixes a tag and each part with its length, so a prefix match would be testing the framing
    rather than the binding.
    """
    from radix_core.candidate_b.lattice.spend import Output

    # `_message` takes the ring parameters, not the statement parameters.
    note = Output(key=tuple(tuple([0] * 128) for _ in range(4)), value=10)
    message = SP._message(b"\x00" * 32, (10,), (note,), 1, SMILE)

    assert SP.NETWORK_MAGIC in message, "the magic is not in the signed bytes at all"

    monkeypatch.setattr(SP, "NETWORK_MAGIC", b"radix-mainnet-v1")
    other = SP._message(b"\x00" * 32, (10,), (note,), 1, SMILE)
    assert message != other, (
        "the network magic does not change the signed message, so a signature from one network "
        "is valid on another"
    )


def test_the_spend_signs_the_message_that_carries_the_magic():
    """The binding that makes replay protection real rather than nominal.

    `TaggedSpend.message()` delegates to the same `_message`, and `build_tagged_spend` signs that
    returned value -- so the magic is inside the signed bytes by construction, not by convention.
    A full proof-level replay test would cost a real proof (minutes); the property it would test is
    that the message changes, which is asserted above.
    """
    import inspect

    from radix_testnet import tagged

    source = inspect.getsource(tagged.TaggedSpend.message)
    assert "SP._message" in source

    build = inspect.getsource(tagged.build_tagged_spend)
    assert "SP._message" in build, "the spend does not sign the message built by _message"
