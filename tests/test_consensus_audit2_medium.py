"""AUDIT-2 MEDIUM regressions: ring indices, coinbase maturity, coinbase length, difficulty,
finality.

Each test here started life as the audit's reproduction, run before the fix and required to fail
for the reason the audit gave. They are deliberately cheap: the signature codec and the verifier
are stubbed everywhere, because every rule under test fires before the proof check and a real
tagged proof costs ~40-90 s.

The findings, mapped to the audit's numbering (the audit report's M-numbers differ from the
fix-list numbering, so both are given):

* M-1 (audit M-4): ring distinctness was counted on index integers, and indices were not bound to
  the transaction: 1024 distinct INTEGERS could resolve to 512 distinct KEYS, and replacing every
  index with its negative alias kept the proof valid while changing the transaction id.
* M-2 (audit M-3): coinbase maturity was keyed on the reward note's identity; an ordinary output
  paying the reward key put it in the ring pool immediately, bypassing the 100-block rule.
* M-3 (audit M-2): a 512-byte coinbase passed `check_limits` (it is a multiple of 512) and was
  refused only after every transaction proof had been verified.
* M-4 (audit M-5): difficulty used `int(base * (average / 120))` while the specification said
  `int(base * average / 120)`; the two differ by one target atom on a large fraction of inputs.
* M-5 (audit M-1): `check_finality` returned without comparing anything when the peer's chain was
  shorter than the finalized height, so a short conflicting chain bypassed the rule.
"""

import dataclasses
import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import p2p
from radix_testnet.chain import (
    GENESIS_TIME,
    TARGET_INTERVAL,
    Block,
    Chain,
    ChainError,
)
from radix_testnet.node import Node
from radix_testnet.tagged import TaggedSpend

SOURCE = tuple(tuple([7] * 128) for _ in range(4))
MINER = tuple(tuple([9] * 128) for _ in range(4))
DEST = tuple(tuple([11] * 128) for _ in range(4))


@pytest.fixture(autouse=True)
def stub_signature_codec(monkeypatch):
    """No proof is produced or decoded: every rule here runs before the verifier."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def funded_chain(verify=lambda *a, **k: True):
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=verify)
    chain.genesis([(SOURCE, 4000)])
    return chain


def a_spend(chain, *, key=SOURCE, output_key=DEST, outputs=None, tag_fill=1,
            value_in=1000, fee=10):
    """A tagged spend with a real ring from this chain's pool, and the indices it used."""
    indices = (tuple(chain.ring_for(key, random.Random(5))),)
    rings = tuple(tuple(chain.pool[index] for index in ring_) for ring_ in indices)
    if outputs is None:
        outputs = (Output(key=output_key, value=value_in - fee),)
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(value_in,),
        rings=rings,
        outputs=tuple(outputs),
        fee=fee,
        signatures=(None,),
        tags=((ring.constant(tag_fill),),),
    )
    return spend, indices


def spend_over(chain, indices, *, tag_fill=1, value_in=1000, fee=10,
               output_key=DEST):
    """A balanced spend whose rings are exactly the keys these indices resolve to."""
    rings = tuple(tuple(chain.pool[index] for index in ring_) for ring_ in indices)
    return TaggedSpend(
        anchor=chain.anchor,
        input_values=(value_in,),
        rings=rings,
        outputs=(Output(key=output_key, value=value_in - fee),),
        fee=fee,
        signatures=(None,),
        tags=((ring.constant(tag_fill),),),
    )


def mine_nonce(block):
    """Mine a hand-built block's nonce so `append` reaches the rule under test."""
    fields = dataclasses.asdict(block)
    while not block.meets_power():
        fields["nonce"] += 1
        block = Block(**fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


# --------------------------------------------------------------------------- M-1


def test_ring_distinctness_is_counted_on_keys_not_on_index_integers():
    """The audit's 1024-integers / 512-keys ring: distinct indices, duplicate keys.

    A pool that contains the same key twice (which the pre-fix code happily built from transaction
    outputs) let a signer choose 1024 distinct positive indices whose resolved ring has only 512
    distinct members. The soundness and anonymity claims both assume a set, so this must be
    refused on the keys.
    """
    chain = funded_chain()
    # Simulate a pool the old insertion rule could produce: every key twice, 512 distinct keys.
    chain.pool = [chain.pool[index] for index in range(512) for _ in range(2)]
    indices = tuple(range(C.DECOYS))
    assert len(set(indices)) == C.DECOYS
    assert len({chain.pool[index] for index in indices}) == 512

    spend = spend_over(chain, (indices,))
    with pytest.raises(ChainError, match="distinct keys"):
        chain._check_spend(spend, (indices,))


def test_negative_ring_indices_are_refused_before_they_alias_the_pool():
    """A negative index used to resolve through Python's wraparound indexing.

    `[0..511] + [-L..-L+511]` is 1024 distinct integers resolving to 512 keys in a clean pool, and
    the all-negative re-index of a valid ring resolved to exactly the same key sequence -- so the
    proof stayed valid while the transaction id changed. Indices must be non-negative.
    """
    chain = funded_chain()
    good = list(chain.ring_for(SOURCE, random.Random(11)))
    length = len(chain.pool)
    aliased = tuple(good[:512] + [index - length for index in good[:512]])
    assert len(set(aliased)) == C.DECOYS
    assert len({chain.pool[index] for index in aliased}) == 512

    spend = spend_over(chain, (aliased,))
    with pytest.raises(ChainError, match="outside the ring pool"):
        chain._check_spend(spend, (aliased,))


def test_ring_indices_must_be_the_canonical_pool_position_of_their_key():
    """Binding indices to identity: only one index tuple may resolve to a given key sequence.

    The proof binds the *resolved keys in order*, not the indices. If two index tuples resolve to
    the same key sequence, a relay can swap one for the other without invalidating the proof --
    changing the transaction id while leaving the transaction valid. The rule that closes that is
    canonicalisation: each index must be the first pool position holding its key, which makes the
    index tuple a function of the ring. Here a pool with one legacy duplicate key proves the alias
    is refused while the canonical ring is accepted.
    """
    chain = funded_chain()
    first = {}
    for position, key in enumerate(chain.pool):
        first.setdefault(key, position)
    canonical = tuple(list(first.values())[:1023] + [first[SOURCE]])
    assert len(set(canonical)) == C.DECOYS

    duplicate_position = len(chain.pool)
    chain.pool = [*chain.pool, SOURCE]           # a legacy second position for the same key
    aliased = tuple(list(canonical[:-1]) + [duplicate_position])
    assert len(set(aliased)) == C.DECOYS
    assert {chain.pool[index] for index in canonical} == {
        chain.pool[index] for index in aliased
    }, "the alias must resolve to exactly the same key sequence, or this proves nothing"

    canonical_spend = spend_over(chain, (canonical,), tag_fill=2)
    aliased_spend = spend_over(chain, (aliased,), tag_fill=2)

    chain._check_spend(canonical_spend, (canonical,))        # the canonical form is valid

    with pytest.raises(ChainError, match="canonical"):
        chain._check_spend(aliased_spend, (aliased,))


def test_re_indexing_changes_the_transaction_id_and_the_alias_is_invalid():
    """The two halves of the audit's malleability claim, after the fix.

    The id still changes when the indices change (indices are in the canonical payload, which is
    the id), but the re-indexed transaction is now invalid because its indices are not canonical.
    """
    chain = funded_chain()
    good = tuple(chain.ring_for(SOURCE, random.Random(11)))
    first = {}
    for position, key in enumerate(chain.pool):
        first.setdefault(key, position)
    # Re-index by moving one member to a later duplicate position.
    duplicate_position = len(chain.pool)
    chain.pool = [*chain.pool, chain.pool[good[0]]]
    aliased = tuple([duplicate_position, *good[1:]])
    assert {chain.pool[index] for index in good} == {chain.pool[index] for index in aliased}

    good_payload = C.spend_to_wire(spend_over(chain, (good,)), (good,))
    alias_payload = C.spend_to_wire(spend_over(chain, (aliased,)), (aliased,))
    assert C.transaction_id(good_payload) != C.transaction_id(alias_payload), (
        "the indices are already part of the transaction identity"
    )

    with pytest.raises(ChainError, match="canonical"):
        chain._check_spend(spend_over(chain, (aliased,)), (aliased,))


def test_the_wallet_never_builds_a_non_canonical_ring():
    """`ring_for` must sample positions a validator accepts, even with a legacy duplicate pool."""
    chain = funded_chain()
    chain.pool = [*chain.pool, SOURCE]
    indices = chain.ring_for(SOURCE, random.Random(3))
    first = {}
    for position, key in enumerate(chain.pool):
        first.setdefault(key, position)
    for index in indices:
        assert first[chain.pool[index]] == index, "ring_for sampled a non-canonical position"
    assert len({chain.pool[index] for index in indices}) == C.DECOYS


# --------------------------------------------------------------------------- M-2


def test_an_ordinary_output_cannot_unfreeze_an_immature_reward_key():
    """The audit's bypass: pay yourself the immature reward key in a normal output.

    The old rule was structural only through the reward note's identity: the key was out of the
    ring pool, but any transaction output paying that key inserted it immediately. Then a ring
    containing the key could spend the reward before its 100 blocks.
    """
    chain = funded_chain()
    chain.miner_key = MINER
    chain.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)

    reward = Output(key=MINER, value=C.split_reward(1)[0])
    reward_id = C.coinbase_output_id(reward, 1)
    assert reward_id in chain.immature
    assert MINER not in chain.pool

    # A perfectly ordinary spend paying the reward key a small amount.
    spend, indices = a_spend(
        chain, outputs=(Output(key=MINER, value=100), Output(key=DEST, value=890))
    )
    chain.submit(spend, indices)
    chain.miner_key = None
    chain.mine(timestamp=GENESIS_TIME + 2 * TARGET_INTERVAL)

    assert reward_id in chain.immature, "this test needs the reward to still be immature"
    assert MINER not in chain.pool, (
        "an ordinary output inserted an immature reward key into the ring pool: maturity applies "
        "to the reward note, not to the key"
    )
    with pytest.raises(ChainError, match="ring pool"):
        chain.ring_for(MINER, random.Random(9))


def test_a_same_block_output_and_coinbase_do_not_unfreeze_the_reward_key():
    """The other order: the block pays the key in a transaction and as its coinbase.

    Transactions are applied before the coinbase, so the output put the key in the pool and the
    coinbase then created an immature reward for the same key. The key must be frozen once the
    reward exists, whichever order the two arrived in.
    """
    chain = funded_chain()
    chain.miner_key = MINER
    spend, indices = a_spend(
        chain, outputs=(Output(key=MINER, value=100), Output(key=DEST, value=890))
    )
    chain.submit(spend, indices)
    chain.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL)

    # The coinbase pays the emission to the miner plus the block's fees, so its value is
    # `block_reward(1, fee)`, not `split_reward(1)[0]`.
    reward_id = C.coinbase_output_id(Output(key=MINER, value=C.block_reward(1, spend.fee)[0]), 1)
    assert reward_id in chain.immature
    assert MINER not in chain.pool, (
        "the transaction output unfroze a key that the same block's coinbase made immature"
    )


def test_a_ring_containing_an_immature_reward_key_is_refused():
    """The explicit key-level rule, independent of how the pool came to contain the key.

    Checked explicitly because a checkpoint or a legacy state file can restore a pool that violates
    the structural invariant; the spend rule must not depend on the pool's derivation being right.
    """
    chain = funded_chain()
    chain.miner_key = MINER
    chain.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
    assert MINER not in chain.pool

    good = list(chain.ring_for(SOURCE, random.Random(13)))
    chain.pool = [*chain.pool, MINER]            # simulate legacy state with the key present
    indices = tuple(good[:-1] + [len(chain.pool) - 1])
    spend = spend_over(chain, (indices,))
    with pytest.raises(ChainError, match="immature"):
        chain._check_spend(spend, (indices,))


def test_the_reward_key_enters_the_pool_when_its_reward_matures():
    """The control: freezing must not become permanent."""
    chain = funded_chain()
    chain.miner_key = MINER
    chain.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
    assert MINER not in chain.pool

    stamp = GENESIS_TIME + TARGET_INTERVAL
    for _ in range(C.COINBASE_MATURITY + 1):
        stamp += TARGET_INTERVAL
        chain.miner_key = None
        chain.mine(timestamp=stamp, allow_empty=True)

    assert MINER in chain.pool, "a matured reward key never entered the ring pool"


# --------------------------------------------------------------------------- M-3


def test_a_512_byte_coinbase_is_refused_by_the_cheap_structural_check():
    """A coinbase is either empty or exactly `k * d * 4` bytes -- never one polynomial.

    512 is a multiple of 512, so the old check passed it; `_decode_key` refused it later, after
    `_apply` had verified every transaction in the block.
    """
    chain = funded_chain()
    block = Block(
        height=1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=GENESIS_TIME + TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=b"\x01" * (C.SMILE.ring_degree * 4),
    )
    with pytest.raises(ChainError, match="coinbase"):
        C.check_limits(block)


@pytest.mark.parametrize(
    "length",
    [1, 7, 512, 1024, 1536, 2049],
)
def test_every_mis_sized_non_empty_coinbase_is_refused_without_verifying_a_proof(length):
    """The refusal must be cheap and early: the verifier must not run at all."""
    chain = funded_chain()
    calls = []

    def counting_verify(*args, **kwargs):
        calls.append(1)
        return True

    chain.verify = counting_verify
    spend, indices = a_spend(chain, output_key=DEST)
    payload = C.spend_to_wire(spend, indices)
    block = Block(
        height=1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(payload,),
        nonce=0,
        timestamp=GENESIS_TIME + TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=b"\x01" * length,
    )

    with pytest.raises(ChainError, match="coinbase"):
        C.check_limits(block)
    with pytest.raises(ChainError, match="coinbase"):
        chain.append(block)
    assert calls == [], "a proof was verified before the malformed coinbase was refused"


def test_an_empty_or_full_length_coinbase_is_still_accepted():
    """The fix must not refuse the two well-formed lengths."""
    chain = funded_chain()
    expected = C.SMILE.matrix_rows * C.SMILE.ring_degree * 4
    for coinbase in (b"", b"\x01" * expected):
        C.check_limits(
            Block(
                height=1,
                previous=chain.anchor,
                anchor=chain.anchor,
                transactions=(),
                nonce=0,
                timestamp=GENESIS_TIME + TARGET_INTERVAL,
                target=chain.next_target(),
                coinbase=coinbase,
            )
        )


# --------------------------------------------------------------------------- M-4


def synthetic_chain_with_tip_target(target, tail_intervals, filler=4000):
    """A chain past the slow start whose last intervals are the ones the difficulty rule reads.

    The difficulty rule reads only timestamps and the tip target, so building the block list
    directly tests it exactly without hashing `filler` blocks.
    """
    chain = funded_chain()
    genesis = chain.blocks[0]
    previous = genesis.block_hash()
    blocks = [genesis]
    stamp = GENESIS_TIME
    for _ in range(filler):
        stamp += TARGET_INTERVAL
        block = Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=target,
        )
        blocks.append(block)
        previous = block.block_hash()
    for interval in tail_intervals:
        stamp += interval
        block = Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=target,
        )
        blocks.append(block)
        previous = block.block_hash()
    chain.blocks = blocks
    return chain


def test_the_difficulty_target_is_computed_with_integer_arithmetic():
    """The audit's M-5 case, in exact arithmetic.

    Code: `int(base * (average / 120))`. Spec: `int(base * average / 120)`. They differ by one
    target atom on this chain (and on ~35% of realistic inputs), and target equality is consensus,
    so a spec-literal implementation refuses every block mined by this one at such a height.

    The fix is integer-exact arithmetic, `base * weighted // (weights * TARGET_INTERVAL)`, which is
    the floor of the spec's formula with no floating point in the path. The test asserts both the
    exact value and that the old float expression is *different* here, so it cannot silently pass
    because this input happens to agree.
    """
    base = 271819901179624
    intervals = [
        167, 229, 166, 200, 110, 90, 128, 211, 222, 239, 200, 148, 60, 216, 113, 125, 232, 104,
        115, 66, 132, 64, 142, 137, 76, 195, 175, 232, 240, 117, 151, 219, 103, 197, 135, 167,
        113, 80, 103, 78, 97, 175, 232, 183, 210, 105, 168, 104, 183, 72, 83, 81, 185, 181, 237,
        231, 130, 124, 168, 154, 86, 103, 239, 107, 216, 100, 155, 185, 219, 74, 194, 81, 178,
        117, 159, 104, 83, 188, 126, 85, 147, 142, 126, 191, 237, 169, 66, 197, 67, 226,
    ]
    assert len(intervals) == C.LWMA_WINDOW
    chain = synthetic_chain_with_tip_target(base, intervals)
    assert chain.bootstrap_target(chain.height + 1) is None, "this test must be past slow start"

    weights = sum(range(1, len(intervals) + 1))
    weighted = sum((position + 1) * solve for position, solve in enumerate(intervals))
    exact = base * weighted // (weights * C.TARGET_INTERVAL)

    average = weighted / weights
    old_float_expression = int(base * (average / C.TARGET_INTERVAL))
    assert old_float_expression != exact, (
        "this test input does not distinguish the old float expression from exact arithmetic, so "
        "it would not catch the defect"
    )

    assert chain.next_target() == exact, (
        f"the difficulty is not integer-exact: got {chain.next_target()}, exact is {exact}, the "
        f"old float expression gives {old_float_expression}"
    )


# --------------------------------------------------------------------------- M-5


def fabricated_chain(blocks, salt=0):
    """A chain of `blocks` empty blocks built by appending directly.

    Fabricated rather than mined because a hundred real blocks cost minutes and this rule is about
    heights, not proof of work.
    """
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))

    previous = chain.tip.block_hash()
    stamp = C.GENESIS_TIME
    for index in range(blocks):
        stamp += TARGET_INTERVAL
        block = Block(
            height=index + 1,
            previous=previous,
            anchor=chain.anchor,
            transactions=({"v": 1, "salt": salt, "n": index},) if salt else (),
            nonce=salt,
            timestamp=stamp,
            target=C.GENESIS_TARGET,
        )
        chain.blocks.append(block)
        previous = block.block_hash()
    return chain


def node_on(chain, tmp_path):
    node = Node(data_dir=tmp_path / "node", persist=False, peers=[])
    node.chain = chain
    return node


def test_a_chain_shorter_than_finality_cannot_bypass_the_conflict_check(tmp_path):
    """The audit's M-1 (fix-list M-5): a short conflicting chain was not compared at all.

    `check_finality` returned whenever `len(blocks) <= finalized_height`, so a 2-3 block chain that
    conflicts with our history at height 1 was never examined -- while a node at height 120 has a
    finalized height of 20. A short chain that is not a prefix of ours conflicts below finality by
    definition.
    """
    honest = fabricated_chain(C.FINALITY_DEPTH + 20)
    node = node_on(honest, tmp_path)
    assert honest.finalized_height() == 20, "this test needs a non-zero finalized height"

    rival = fabricated_chain(3, salt=77)
    assert rival.blocks[1].block_hash() != honest.blocks[1].block_hash(), (
        "this test needs a real conflict below the finalized height"
    )

    with pytest.raises(p2p.PeerError, match="finality"):
        node.check_finality(rival.blocks)


def test_a_short_prefix_of_our_own_chain_is_still_allowed(tmp_path):
    """The guard must not refuse an ordinary shorter-chain sync: a prefix does not conflict."""
    honest = fabricated_chain(C.FINALITY_DEPTH + 20)
    node = node_on(honest, tmp_path)
    prefix = fabricated_chain(3)
    assert prefix.blocks[-1].block_hash() == honest.blocks[3].block_hash()

    node.check_finality(prefix.blocks)          # must not raise


def test_a_chain_conflicting_exactly_at_the_finalized_height_is_refused(tmp_path):
    """The boundary height the old code did compare must keep working."""
    honest = fabricated_chain(C.FINALITY_DEPTH + 20)
    node = node_on(honest, tmp_path)
    settled = honest.finalized_height()
    # A rival that shares every block below the finalized height and diverges exactly at it.
    rival = [
        *honest.blocks[:settled],
        dataclasses.replace(honest.blocks[settled], nonce=honest.blocks[settled].nonce + 1),
    ]
    assert rival[settled].block_hash() != honest.blocks[settled].block_hash()

    with pytest.raises(p2p.PeerError, match=f"height {settled}"):
        node.check_finality(rival)
