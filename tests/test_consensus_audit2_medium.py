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
  index with its negative alias kept the proof valid while changing the transaction id. PLAN S-4
  then removed positions from the wire entirely -- every ring member is now named by a key hash --
  so the canonical-position rule these tests used to pin does not exist any more. What is pinned
  here is the property that replaced it: references name keys, a relabelled reference changes both
  the id and the ring the verifier is handed, and a retired positional envelope is refused by name.
* M-2 (audit M-3): coinbase maturity was keyed on the reward note's identity; an ordinary output
  paying the reward key put it in the ring pool immediately, bypassing the 100-block rule.
* M-3 (audit M-2): a 512-byte coinbase passed `check_limits` (it is a multiple of 512) and was
  refused only after every transaction proof had been verified.
* M-4 (audit M-5): difficulty used `int(base * (average / 120))` while the specification said
  `int(base * average / 120)`; the two differ by one target atom on a large fraction of inputs.
* M-5 (audit M-1): `check_finality` returned without comparing anything when the peer's chain was
  shorter than the finalized height, so a short conflicting chain bypassed the rule.
"""

import copy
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
    spend_from_wire,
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


def spend_naming(chain, ring_keys, *, tag_fill=1, value_in=1000, fee=10, output_key=DEST):
    """A balanced spend whose ring is exactly `ring_keys`: the keys a proof would bind."""
    return TaggedSpend(
        anchor=chain.anchor,
        input_values=(value_in,),
        rings=(tuple(ring_keys),),
        outputs=(Output(key=output_key, value=value_in - fee),),
        fee=fee,
        signatures=(None,),
        tags=((ring.constant(tag_fill),),),
    )


def test_ring_distinctness_is_counted_on_keys_not_on_references():
    """The audit's 1024-references / 512-keys ring, on the wire that now exists.

    The audit built it from 1024 distinct index integers over a pool holding every key twice. The
    envelope now names keys, so the same ring is expressed by naming one key twice: still 1024
    references, still 512 members. The soundness and the anonymity claims both assume a set, so the
    rule is (and always was) about the keys.
    """
    chain = funded_chain()
    keys = list(chain.pool[:512])
    ring_keys = tuple(keys + keys)
    assert len(ring_keys) == C.DECOYS
    assert len(set(ring_keys)) == 512

    spend = spend_naming(chain, ring_keys)
    with pytest.raises(ChainError, match="distinct keys"):
        chain._check_spend(spend)


def test_a_retired_position_referenced_envelope_is_refused_by_name():
    """The malleability M-1 closed with canonicalisation is now closed by removal.

    Version 1 and 2 payloads resolved `ring_indices` through Python's wraparound, so an all-negative
    re-index named the same keys and kept the proof valid while changing the id. The current
    envelope has no place to put a position: a v1/v2 payload is refused with a message that says
    every transaction written before v3 -- and every chain.json containing one -- is invalid.
    """
    chain = funded_chain()
    legacy = {
        "v": 1,
        "anchor": chain.anchor.hex(),
        "input_values": [1000],
        "ring_indices": [[0] * C.DECOYS],
        "outputs": [],
        "fee": 10,
        "signatures": [],
        "tags": [],
        "params": {"ring_degree": C.SMILE.ring_degree},
    }
    with pytest.raises(ChainError, match="retired"):
        spend_from_wire(legacy, chain.pool, chain.depth, chain.rows)
    with pytest.raises(ChainError, match="retired"):
        spend_from_wire(dict(legacy, v=2), chain.pool, chain.depth, chain.rows)
    with pytest.raises(ChainError, match="invalid"):
        spend_from_wire(legacy, chain.pool, chain.depth, chain.rows)


def test_a_second_pool_position_for_a_key_cannot_rename_anything():
    """The canonicalisation rule is gone because the ambiguity it closed cannot be expressed.

    A pool holding one key twice gave that key two positions. Under positional references a second
    index tuple named the same key sequence -- proof still valid -- and changed the transaction id.
    A key-hash reference has no alternative spelling, and a caller's local position tuple is ignored
    by `spend_to_wire`, so the payload and its id are a function of the spend alone.
    """
    chain = funded_chain()
    spend, indices = a_spend(chain)
    payload = C.spend_to_wire(spend, indices)
    identifier = C.transaction_id(payload)

    duplicate_position = len(chain.pool)
    chain.pool = [*chain.pool, spend.rings[0][0]]      # a legacy second position for one key
    repeated_key = spend.rings[0][0]
    original_position = next(
        index for index in indices[0] if chain.pool[index] == repeated_key
    )
    aliased = tuple(
        duplicate_position if index == original_position else index for index in indices[0]
    )
    assert len(set(aliased)) == C.DECOYS
    assert {chain.pool[index] for index in aliased} == {
        chain.pool[index] for index in indices[0]
    }, "the two position tuples must name the same key sequence, or this proves nothing"

    assert C.spend_to_wire(spend, (aliased,)) == payload
    assert C.transaction_id(C.spend_to_wire(spend, (aliased,))) == identifier
    chain._check_spend(spend)     # a duplicate position changes nothing about validity


def test_relabelling_a_ring_reference_changes_the_id_and_the_proofs_ring():
    """The audit's malleability claim, restated on references.

    If a relay could replace a ring member with another without changing the id, the transaction
    would be malleable. Here changing one reference changes the transaction id, and the node
    resolves a different ring, so a verifier that checks the ring the proof binds rejects it.
    """
    chain = funded_chain()
    spend, indices = a_spend(chain)
    payload = C.spend_to_wire(spend, indices)

    ring_members = set(spend.rings[0])
    replacement = next(key for key in chain.pool if key not in ring_members)
    tampered = copy.deepcopy(payload)
    tampered["ring_key_hashes"][0][0] = C.b64url_encode(C.ring_key_reference(replacement))

    assert C.transaction_id(tampered) != C.transaction_id(payload)
    rebuilt, _ = spend_from_wire(tampered, chain.pool, chain.depth, chain.rows)
    assert rebuilt.rings != spend.rings, "the relabelled reference resolved to the same ring"

    from radix_testnet.tagged import value_bound

    expected = value_bound(spend, chain.note_values()).rings
    chain.verify = lambda parameters, candidate: candidate.rings == expected
    with pytest.raises(ChainError, match="does not verify"):
        chain._check_spend(rebuilt)


def test_ring_for_samples_distinct_keys_the_pool_holds():
    """The wallet-side helper still has to produce a ring a validator will accept."""
    chain = funded_chain()
    chain.pool = [*chain.pool, SOURCE]
    indices = chain.ring_for(SOURCE, random.Random(3))
    keys = tuple(chain.pool[index] for index in indices)
    assert len(set(keys)) == C.DECOYS
    assert all(key in chain.pool for key in keys)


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
