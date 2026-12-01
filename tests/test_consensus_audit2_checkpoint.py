"""AUDIT-2 H-2 regression: checkpoint replay must validate the blocks it applies.

`checkpoint.replay_from` called `Chain._apply` directly, so once a node held a checkpoint the
whole suffix after it was accepted on the peer's word: no proof of work, arbitrary parents,
arbitrary targets, empty state roots -- and the attacker's coinbases were paid. The audit adopted
three fabricated blocks this way and was credited 3 x 1800 atoms.

`restore()` also omitted `minted`, `spent_atoms`, `created_atoms` and `burned_atoms`, so the same
path raised `conservation violated` for any reward-paying chain, and padding `blocks` with `None`
made the adopted chain unusable for difficulty, finality and persistence.

The fix routes every suffix block through `Chain.append` -- the same validation a peer block gets --
using this node's own block history for the difficulty window and the median timestamp. A suffix
cannot be replayed without that history, so a state-only restore now refuses instead of guessing.

The signature codec and the verifier are stubbed: every rule under test here fires before the
proof check, and a real tagged proof costs about a minute.
"""

import pytest

from radix_testnet import chain as C
from radix_testnet import checkpoint as CP
from radix_testnet import params as P
from radix_testnet import p2p, store
from radix_testnet.chain import GENESIS_TIME, TARGET_INTERVAL, Block, Chain, ChainError
from radix_testnet.checkpoint import CheckpointError
from radix_testnet.node import Node

SOURCE = tuple(tuple([7] * 128) for _ in range(4))
ATTACKER = tuple(tuple([9] * 128) for _ in range(4))

VERIFY = lambda *a, **k: True  # noqa: E731 - a stub, not a rule under test


def key_at(index):
    return tuple(tuple([index] * 128) for _ in range(4))


def mine_blocks(chain, count, start_key=1):
    stamp = chain.tip.timestamp
    for index in range(count):
        stamp += TARGET_INTERVAL
        chain.miner_key = key_at(start_key + index)
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def rewarded_chain(blocks=2):
    """A chain that pays block rewards, which is where the missing counters used to bite."""
    chain = Chain(parameters=P.parameters(), depth=2, verify=VERIFY)
    chain.genesis([(SOURCE, 4000)])
    return mine_blocks(chain, blocks)


def reward_free_chain(blocks=2):
    """A chain with no coinbase at all: before the fix, its checkpoint replays without tripping
    the (missing) counters, which is exactly how the audit adopted fabricated blocks."""
    chain = Chain(parameters=P.parameters(), depth=2, verify=VERIFY)
    chain.genesis([(SOURCE, 4000)])
    chain.miner_key = None
    stamp = chain.tip.timestamp
    for _ in range(blocks):
        stamp += TARGET_INTERVAL
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def checkpoint_at_two():
    """A reward-paying chain at height 2, its checkpoint, and the history that produced it."""
    chain = rewarded_chain(2)
    state = CP.snapshot(chain)
    history = list(chain.blocks)
    return chain, state, history


def encoded_key(key):
    return b"".join(C.ring.encode(poly, C.SMILE) for poly in key)


def fabricated_block(height, *, previous=b"\xaa" * 32, target=C.MAX_TARGET, nonce=0,
                     timestamp=GENESIS_TIME + 10_000, state_root=b"", coinbase=None):
    """The audit's fabrication: no real parent, no proof of work, no state commitment."""
    return Block(
        height=height,
        previous=previous,
        anchor=b"\x00" * 32,
        transactions=(),
        nonce=nonce,
        timestamp=timestamp,
        target=target,
        coinbase=encoded_key(ATTACKER) if coinbase is None else coinbase,
        state_root=state_root,
    )


def mine_nonce(block):
    """Mine a hand-built block's nonce, so `append` reaches the rule after proof of work."""
    fields = {
        "height": block.height,
        "previous": block.previous,
        "anchor": block.anchor,
        "transactions": block.transactions,
        "timestamp": block.timestamp,
        "target": block.target,
        "coinbase": block.coinbase,
        "state_root": block.state_root,
    }
    while not block.meets_power():
        fields["nonce"] = block.nonce + 1
        block = Block(**fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


# ------------------------------------------------------------ restore accounting


def test_restore_carries_the_accounting_counters():
    """Before the fix: minted=0, created=genesis only -- the supply was reset at the checkpoint."""
    chain = rewarded_chain(3)
    state = CP.snapshot(chain)
    restored = CP.restore(state, parameters=P.parameters(), depth=2, verify=VERIFY)

    assert restored.minted == chain.minted, "the checkpoint did not restore minted"
    assert restored.spent_atoms == chain.spent_atoms
    assert restored.created_atoms == chain.created_atoms
    assert restored.burned_atoms == chain.burned_atoms
    assert restored.treasury == chain.treasury
    assert restored.total_supply() == chain.total_supply()
    restored.assert_conservation()


def test_a_checkpoint_without_the_counters_is_refused_not_silently_trusted():
    state = CP.snapshot(rewarded_chain(2))
    del state["minted"]
    with pytest.raises(CheckpointError, match="minted"):
        CP.restore(state, parameters=P.parameters(), depth=2, verify=VERIFY)


def test_a_version_1_checkpoint_is_refused_not_silently_trusted():
    """A v1 checkpoint predates the counters; restoring it would reset the supply cap."""
    state = CP.snapshot(rewarded_chain(2))
    state["version"] = 1
    with pytest.raises(CheckpointError, match="version"):
        CP.restore(state, parameters=P.parameters(), depth=2, verify=VERIFY)


def test_restore_refuses_state_that_disagrees_with_its_tip_state_root():
    """The checkpoint itself is checked against the state root its tip committed to."""
    state = CP.snapshot(rewarded_chain(2))
    state["outputs"][0][2] += 1  # tamper one note's value
    with pytest.raises(CheckpointError, match="state root"):
        CP.restore(state, parameters=P.parameters(), depth=2, verify=VERIFY)


def test_a_state_only_restore_refuses_to_compute_history_dependent_state():
    """No `None` blocks: a chain without history refuses the rules that need history."""
    restored = CP.restore(
        CP.snapshot(rewarded_chain(2)), parameters=P.parameters(), depth=2, verify=VERIFY
    )
    with pytest.raises(ChainError, match="no block history"):
        restored.next_target()


# ------------------------------------------------------- honest suffix still replays


def test_replaying_the_honest_suffix_matches_the_full_chain():
    """The control: a genuine suffix must still replay, and land on the same ledger."""
    chain = rewarded_chain(2)
    state = CP.snapshot(chain)
    history = list(chain.blocks)
    mine_blocks(chain, 2, start_key=3)
    suffix = list(chain.blocks[3:])

    replayed = CP.replay_from(
        state, suffix, parameters=P.parameters(), depth=2, verify=VERIFY, history=history
    )

    assert replayed.height == chain.height
    assert replayed.tip.block_hash() == chain.tip.block_hash()
    assert replayed.minted == chain.minted
    assert replayed.total_supply() == chain.total_supply()
    assert replayed.state_root() == chain.state_root()
    # A full, real block list -- not a list padded with None below the checkpoint.
    assert len(replayed.blocks) == chain.height + 1
    assert all(block is not None for block in replayed.blocks)


def test_replay_without_the_block_history_is_refused():
    """The required target and median timestamp are functions of blocks below the suffix."""
    chain, state, _history = checkpoint_at_two()
    mine_blocks(chain, 1, start_key=3)
    with pytest.raises(CheckpointError, match="history"):
        CP.replay_from(state, [chain.blocks[-1]], parameters=P.parameters(), depth=2,
                       verify=VERIFY)


# ------------------------------------------------- fabricated suffix must be refused


def test_replay_refuses_a_fabricated_block_with_a_wrong_parent():
    chain, state, history = checkpoint_at_two()
    bad = fabricated_block(chain.height + 1)
    with pytest.raises(CheckpointError, match="does not build on our tip"):
        CP.replay_from(state, [bad], parameters=P.parameters(), depth=2, verify=VERIFY,
                       history=history)


def test_replay_refuses_a_fabricated_block_with_no_proof_of_work():
    chain, state, history = checkpoint_at_two()
    fields = dict(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        timestamp=chain.tip.timestamp + TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=encoded_key(ATTACKER),
        state_root=b"",
    )
    block = Block(nonce=0, **fields)
    while block.meets_power():  # an astronomically unlikely loop, kept so the test cannot pass
        block = Block(nonce=block.nonce + 1, **fields)
    with pytest.raises(CheckpointError, match="proof-of-work"):
        CP.replay_from(state, [block], parameters=P.parameters(), depth=2, verify=VERIFY,
                       history=history)


def test_replay_refuses_a_fabricated_block_with_the_wrong_target():
    chain, state, history = checkpoint_at_two()
    block = Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=chain.tip.timestamp + TARGET_INTERVAL,
        target=C.MAX_TARGET,
        coinbase=encoded_key(ATTACKER),
        state_root=b"",
    )
    with pytest.raises(CheckpointError, match="claims target"):
        CP.replay_from(state, [block], parameters=P.parameters(), depth=2, verify=VERIFY,
                       history=history)


def test_replay_refuses_a_block_with_an_empty_state_root():
    chain, state, history = checkpoint_at_two()
    block = mine_nonce(
        Block(
            height=chain.height + 1,
            previous=chain.anchor,
            anchor=chain.anchor,
            transactions=(),
            nonce=0,
            timestamp=chain.tip.timestamp + TARGET_INTERVAL,
            target=chain.next_target(),
            coinbase=encoded_key(ATTACKER),
            state_root=b"",
        )
    )
    with pytest.raises(CheckpointError, match="no state root"):
        CP.replay_from(state, [block], parameters=P.parameters(), depth=2, verify=VERIFY,
                       history=history)


def test_replay_refuses_a_paid_coinbase_whose_state_root_is_the_honest_one():
    """The interesting forgery: valid parent, valid target, real proof of work -- and the header
    commits to a *different* ledger (the attacker's reward) than the block actually produces."""
    chain, state, history = checkpoint_at_two()
    mine_blocks(chain, 1, start_key=3)
    honest = chain.blocks[3]
    tampered = mine_nonce(
        Block(
            height=honest.height,
            previous=honest.previous,
            anchor=honest.anchor,
            transactions=honest.transactions,
            nonce=0,
            timestamp=honest.timestamp,
            target=honest.target,
            coinbase=encoded_key(ATTACKER),   # pay the attacker instead of the honest miner
            state_root=honest.state_root,     # keep the honest ledger commitment
        )
    )
    with pytest.raises(CheckpointError, match="state root does not match"):
        CP.replay_from(state, [tampered], parameters=P.parameters(), depth=2, verify=VERIFY,
                       history=history)


def test_replay_refuses_the_audit_fabricated_suffix_end_to_end():
    """The audit's reproduction: three fabricated blocks, each paying the attacker."""
    chain, state, history = checkpoint_at_two()
    fabricated = [
        fabricated_block(
            chain.height + 1 + offset,
            timestamp=chain.tip.timestamp + 10 ** 6 + offset,
        )
        for offset in range(3)
    ]
    with pytest.raises(CheckpointError):
        CP.replay_from(state, fabricated, parameters=P.parameters(), depth=2, verify=VERIFY,
                       history=history)


# ------------------------------------------------------------------- node paths


class _WirePeer:
    """A peer that serves a prepared block list over the `p2p.Peer` interface."""

    def __init__(self, blocks):
        self.blocks = list(blocks)

    def call(self, request):
        if request["type"] == "hello":
            return {
                "type": "hello",
                "genesis": self.blocks[0].block_hash().hex(),
                "height": len(self.blocks) - 1,
                "work": sum(C.block_work(block.target) for block in self.blocks),
                "tip": self.blocks[-1].block_hash().hex(),
            }
        if request["type"] == "getchain":
            return {"type": "chain", "blocks": [block.to_wire() for block in self.blocks]}
        raise AssertionError(f"unexpected request {request}")


def _node_with(chain, data_dir, persist):
    node = Node(data_dir=data_dir, persist=persist, peers=[])
    node.chain = chain
    return node


def test_checkpoint_sync_still_adopts_a_genuine_longer_chain_and_stays_usable(
    tmp_path, monkeypatch
):
    """The control: the fix must not simply refuse every checkpoint sync.

    The adopted chain has its full block list (no `None` padding), so difficulty, status and
    persistence all keep working -- which they did not, before.
    """
    parameters = P.parameters()
    honest = rewarded_chain(2)
    node = _node_with(honest, tmp_path / "node", persist=True)
    node._checkpoint = CP.snapshot(honest)

    peer_chain = Chain.rebuild(
        parameters, 2, [(SOURCE, 4000)], list(honest.blocks), verify=VERIFY,
        verify_transactions=True,
    )
    mine_blocks(peer_chain, 2, start_key=3)

    monkeypatch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: _WirePeer(peer_chain.blocks)))
    result = node.sync_from("127.0.0.1:1")

    assert result["adopted"] is True
    assert result["from_checkpoint"] is True
    assert node.chain.height == peer_chain.height
    assert node.chain.tip.block_hash() == peer_chain.tip.block_hash()
    assert node.chain.total_supply() == peer_chain.total_supply()
    assert len(node.chain.blocks) == peer_chain.height + 1
    # The adopted chain is a whole chain, so the things that need history work:
    assert node.chain.next_target() == peer_chain.next_target()
    assert node.status()["height"] == peer_chain.height
    # ... including a restart from the state it persisted.
    reloaded = store.load_chain(node.data_dir, parameters, VERIFY)
    assert reloaded.height == peer_chain.height
    assert reloaded.tip.block_hash() == peer_chain.tip.block_hash()
    assert reloaded.total_supply() == peer_chain.total_supply()


def test_checkpoint_sync_refuses_a_fabricated_suffix(tmp_path, monkeypatch):
    """The audit's path: a lying peer supplies the honest prefix plus fabricated successors.

    Before the fix this was adopted: `_replay_from_checkpoint` applied the fabricated blocks with
    `_apply`, which checked only heights, and the node ended up on a chain of blocks with no proof
    of work, wrong parents and empty state roots -- paying the attacker 1800 atoms a block. Now the
    checkpoint path refuses them, the full replay fallback refuses them too, and the node's own
    chain is untouched.
    """
    honest = reward_free_chain(2)          # reward-free: the pre-fix restore does not trip on it
    node = _node_with(honest, tmp_path / "node", persist=False)
    node._checkpoint = CP.snapshot(honest)

    before_tip = node.chain.tip.block_hash()
    fabricated = [
        fabricated_block(
            honest.height + 1 + offset,
            target=C.GENESIS_TARGET,             # plausible for the work comparison
            timestamp=GENESIS_TIME + 10 ** 6 + offset,
        )
        for offset in range(3)
    ]
    lying = list(honest.blocks) + fabricated
    assert node._replay_from_checkpoint(lying) is None, (
        "the checkpoint path replayed a fabricated suffix"
    )

    monkeypatch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: _WirePeer(lying)))
    with pytest.raises(p2p.PeerError, match="does not validate"):
        node.sync_from("127.0.0.1:1")

    assert node.chain.height == honest.height, "a fabricated chain was adopted"
    assert node.chain.tip.block_hash() == before_tip
    assert node.chain.minted == honest.minted
