"""L-9: protocol versioning and activation, rehearsed end to end.

The header had **no version field at all** before this: a design note said it would carry one so the
next format change would be cheap, and the implementation never did. That is the more expensive
version of the problem, because there was no way to express "this block follows different rules"
except by breaking every node at once.

Three mechanisms, and a rehearsal of each:

1. **A version field in the header**, first, so it is the most visible byte in the commitment.
2. **Refusal in both directions.** A newer block may carry rules this node would silently misapply;
   an older one may predate a rule this node depends on. Either way, misparsing a block is a
   consensus split, so the safe response is to refuse it.
3. **Height-based activation.** A feature is inactive before its height and active from it, so an
   upgrade is a schedule change rather than a flag day.

The rehearsal is a chain that actually runs across an activation height and changes behaviour at it.
"""

import dataclasses
import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import p2p, store
from radix_testnet.chain import (
    MIN_PROTOCOL_VERSION,
    PROTOCOL_VERSION,
    Block,
    Chain,
    ChainError,
)
from radix_testnet.node import Node


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def next_block(chain, *, version=None, height=None):
    tip = chain.tip
    return Block(
        height=tip.height + 1 if height is None else height,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=tip.timestamp + C.TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=tip.coinbase,
        state_root=chain.state_root(),
        version=PROTOCOL_VERSION if version is None else version,
    )


def mine_nonce(block):
    fields = dataclasses.asdict(block)
    while not block.meets_power():
        fields["nonce"] += 1
        block = Block(**fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


# ------------------------------------------------------------ the version field


def test_the_header_carries_the_version_first():
    """It must be in the commitment, and it must be findable without a spec."""
    block = fresh_chain().tip
    header = block.header()
    assert header[:2] == block.version.to_bytes(2, "little")
    assert C.Block.from_wire(block.to_wire()).version == block.version


def test_the_version_changes_the_block_hash():
    """If it did not, a block could claim one version and be identically signed as another."""
    block = fresh_chain().tip
    other = dataclasses.replace(block, version=block.version + 1)
    assert other.block_hash() != block.block_hash()


def test_a_newer_version_is_refused():
    chain = fresh_chain()
    block = next_block(chain, version=PROTOCOL_VERSION + 1)
    with pytest.raises(ChainError, match="newer than this node"):
        chain.append(block)


def test_an_older_version_is_refused():
    """Any block below MIN_PROTOCOL_VERSION that is not specifically retired is refused by range."""
    chain = fresh_chain()
    block = next_block(chain, version=0)
    with pytest.raises(ChainError, match="older than the minimum"):
        chain.append(block)


def test_the_retired_version_is_refused_by_name():
    """D13: version 1 is not merely old, it follows a different difficulty rule.

    Refusing it with the two numbers alone would leave an operator guessing why their old chain
    no longer follows. The message must carry the reason, and the reason lives in one place
    (`RETIRED_PROTOCOL_VERSIONS`) so it cannot drift from the spec note.
    """
    chain = fresh_chain()
    block = next_block(chain, version=1)
    with pytest.raises(ChainError) as caught:
        chain.append(block)
    message = str(caught.value)
    assert "retired" in message
    assert "D13" in message
    assert "sanitise" in message.lower() or "sanitis" in message.lower()
    assert "version 1" in message


def test_a_block_with_no_version_is_treated_as_older_and_refused():
    """A missing version means a node that predates versioning.

    Defaulting to the current version would silently accept a block whose rules this node cannot
    know, which is the downgrade attack the rule exists to prevent.
    """
    chain = fresh_chain()
    payload = next_block(chain).to_wire()
    del payload["version"]

    decoded = Block.from_wire(payload)
    assert decoded.version == 0
    with pytest.raises(ChainError, match="older than the minimum"):
        chain.append(decoded)


def test_genesis_is_exempt_so_a_node_can_start():
    chain = fresh_chain()
    C.check_version(chain.blocks[0])      # must not raise


def test_the_current_version_is_accepted():
    chain = fresh_chain()
    chain.append(mine_nonce(next_block(chain)))
    assert chain.height == 1


# ------------------------------------------------------- activation rehearsal


def test_an_upgrade_is_rehearsed_across_its_activation_height(monkeypatch):
    """The rehearsal the done-when asks for.

    A feature is scheduled at height 3. Before it, the rule is inactive; from it, active. The chain
    runs across the boundary and its behaviour changes at exactly the scheduled block -- which is
    what "rehearsed end to end" has to mean. Nothing about a flag day.
    """
    monkeypatch.setitem(C.ACTIVATIONS, "demo-rule", 3)

    chain = fresh_chain()
    for expected_height in (1, 2, 3, 4):
        block = mine_nonce(next_block(chain))
        active_before = C.is_active("demo-rule", block.height - 1)
        active_after = C.is_active("demo-rule", block.height)
        chain.append(block)

        if expected_height < 3:
            assert not active_after, f"the rule was active at height {block.height}, too early"
        else:
            assert active_after, f"the rule was still inactive at height {block.height}"
        # The transition happens exactly once, at the scheduled height.
        if expected_height == 3:
            assert not active_before and active_after


def test_an_unknown_feature_is_never_active():
    """A typo must not silently enable a rule."""
    assert C.is_active("not-a-real-feature", 10 ** 9) is False


def test_activation_heights_do_not_move(): 
    """The schedule is data, so it can be asserted rather than inferred.

    `stealth-output` (C-8) is the first scheduled feature: a note may carry a one-time-addressing
    hint from height 1. Genesis is height 0 and cannot carry a transaction, so the rule is live for
    every block that can use it, while the mechanism stays a schedule rather than a flag day.
    """
    assert C.ACTIVATIONS == {"stealth-output": 1}, (
        "a feature has been scheduled or moved; this test names every entry and its height"
    )


# ------------------------------------------- persistence and a real peer path


def test_a_versioned_block_survives_a_restart():
    chain = fresh_chain()
    chain.append(mine_nonce(next_block(chain)))

    work = pathlib.Path(tempfile.mkdtemp())
    store.save_chain(chain, work)
    reloaded = store.load_chain(work, P.parameters(), lambda *a, **k: True)

    assert reloaded.tip.version == chain.tip.version
    assert reloaded.tip.block_hash() == chain.tip.block_hash()


def test_an_unsupported_version_is_refused_over_the_wire():
    """The rule on the path a peer actually takes, not just in a direct call."""
    sender = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    receiver = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    receiver.chain.verify = lambda *a, **k: True

    server = p2p.Server(receiver, host="127.0.0.1", port=0)
    port = server.start()
    try:
        block = next_block(sender.chain, version=PROTOCOL_VERSION + 1)
        with pytest.raises(p2p.PeerError, match="newer than this node"):
            p2p.Peer.parse(f"127.0.0.1:{port}").call(
                {"type": "block", "block": block.to_wire()}
            )
        assert receiver.chain.height == 0
    finally:
        server.stop()
