"""PLAN N-10: headers-first, verified checkpoint sync; getchain is bounded.

The showstopper these tests pin down, first: `handle_p2p` used to answer `getchain` with the
whole chain in ONE p2p message, capped at `MAX_MESSAGE` (64 MiB). At the measured ~56 KB of
wire per one-transaction block that is 1,201 blocks -- a node could not join a chain older than
1.67 days (`docs/HARDWARE.md` section 5). A sync now fetches **headers** first in bounded
batches, verifies them (parent links, version, required target, proof of work, median time,
future drift), and only then fetches the bodies they name, in bounded batches, checking each
body's hash against the header it belongs to. No message is proportional to the chain.

What these tests decide:

* a node genuinely far behind (300 blocks) ends with identical state -- tip, state root,
  supply, every block hash -- and the largest frame on the wire is a bounded batch, not the
  chain (`test_a_far_behind_node_syncs_and_ends_with_identical_state`);
* a node that already has the history fetches only the missing headers/bodies instead of
  re-fetching the chain it has;
* a peer cannot make the node fetch unboundedly: an implausible advertised height is refused
  before a single header/bod is read, headers that do not link are refused before any body is
  fetched, and a peer that "has" bodies it will not serve is given a bounded number of rounds
  and then refused (no hang, no unbounded fetch);
* verification is NOT skipped: a suffix whose header has valid proof of work, target and link
  but whose **state root** is wrong is refused during a checkpoint sync, the checkpoint path
  falls back, and the full replay fallback refuses it too -- the node's own chain is untouched;
* a signed checkpoint whose signatures verify lets a node start from the snapshot and replay
  only the suffix through `checkpoint.replay_from` (the AUDIT-2 H-2 fix path); an unsigned
  snapshot, or one signed by a key outside the configured set, is never adopted;
* `getchain` is bounded by blocks AND bytes and refuses by name, naming `getheaders`.

The chain fixture is really mined (300 empty blocks, ~1.5 minutes on the reference machine);
the sync itself is what the tests are about, and a fabricated chain would not survive the
proof-of-work and state-root rules the sync applies.
"""

import contextlib
import dataclasses
import pathlib
import socket
import tempfile
import time

import pytest

from radix_testnet import chain as C
from radix_testnet import p2p
from radix_testnet import params as P
from radix_testnet.chain import TARGET_INTERVAL, Block, Chain
from radix_testnet.node import Node

#: How far behind the synced node is. It is above `p2p.GETCHAIN_MAX_BLOCKS` on purpose: below
#: that the node may use the bounded one-round-trip convenience, and these tests exercise the
#: batched headers-first path that the showstopper requires.
CHAIN_BLOCKS = 300

#: Where the fixture's signed checkpoint is taken; the suffix is therefore CHAIN_BLOCKS - this.
CHECKPOINT_HEIGHT = 200

#: The `getchain` block bound, read from the protocol module so this file cannot drift from it.
GETCHAIN_BOUND_BLOCKS = p2p.GETCHAIN_MAX_BLOCKS


# ------------------------------------------------------------------------- helpers


def mine_empty_chain(chain, count, start_key=1):
    """Actually mine `count` empty blocks, with timestamps a block interval apart."""
    stamp = chain.tip.timestamp
    chain.miner_key = tuple(tuple([start_key % 250 + 1] * 128) for _ in range(4))
    for _ in range(count):
        stamp += TARGET_INTERVAL
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def fresh_node(peers=None, **kwargs):
    return Node(
        data_dir=pathlib.Path(tempfile.mkdtemp()), persist=False, peers=peers or [], **kwargs
    )


def serve(node):
    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    return server, f"127.0.0.1:{port}"


@contextlib.contextmanager
def recorded_frames():
    """Record the byte length of every post-handshake frame sealed while the block runs.

    `p2p._seal_frame` is the one place a session frame becomes wire bytes, so patching it in
    the test process measures the REAL frame sizes for both ends (the peer is in this process).
    This is the "peak message size" evidence: whatever the chain length, a frame cannot exceed
    the protocol caps.
    """
    sizes = []
    original = p2p._seal_frame

    def wrapper(*args, **kwargs):
        frame = original(*args, **kwargs)
        sizes.append(len(frame))
        return frame

    p2p._seal_frame = wrapper
    try:
        yield sizes
    finally:
        p2p._seal_frame = original


class ScriptedPeer:
    """A peer with no transport: one handler per request, plus the request log.

    Used for the lying-peer tests. It deliberately implements only `call` (like the audit
    regression doubles), so `_SyncChannel` drives it one request at a time and the test can
    assert exactly what was (and was not) asked for.
    """

    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def call(self, message):
        self.requests.append(message)
        return self.handler(message)

    @property
    def kinds(self):
        return [message.get("type") for message in self.requests]


def hello_reply(chain, *, height=None, work=None, tip=None):
    return {
        "type": "hello",
        "genesis": chain.blocks[0].block_hash().hex(),
        "height": chain.height if height is None else height,
        "work": chain.cumulative_work() if work is None else work,
        "tip": chain.tip.block_hash().hex() if tip is None else tip,
    }


def header_reply(chain, start, count, *, more=None):
    window = chain.blocks[start : start + count]
    reply = p2p.encode_header_batch(
        window,
        height=chain.height,
        more=(start + len(window) - 1) < chain.height if more is None else more,
    )
    return reply


def fabricated_header(number, previous):
    """A header wire dict with no proof of work behind it -- for the lying-peer tests only.

    The sync verifies proof of work AFTER the parent link, so a chain of these is refused at
    the first link (which is what the test asserts) before the proof-of-work rule is reached.
    """
    block = Block(
        height=number,
        previous=previous,
        anchor=b"\x00" * 32,
        transactions=(),
        nonce=0,
        timestamp=C.GENESIS_TIME + number * TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
        coinbase=b"",
        state_root=b"\x01" * 32,
    )
    return p2p.encode_header(block)


# ------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def mined():
    """A real 300-block chain, a signed checkpoint at height 200, and a serving listener.

    Module-scoped because mining it is ~1.5 minutes of proof-of-work; every test that needs a
    real chain shares it and none of them mutates it (each synced node is fresh).
    """
    key = p2p.NodeKey.generate()
    node = Node(
        data_dir=pathlib.Path(tempfile.mkdtemp()),
        persist=False,
        peers=[],
        node_key=key,
        checkpoint_signers=[key.public],
    )
    mine_empty_chain(node.chain, CHECKPOINT_HEIGHT)
    node.refresh_checkpoint()
    signed_checkpoint = dict(node._checkpoint)
    unsigned_checkpoint = {
        name: value for name, value in signed_checkpoint.items() if name != "signatures"
    }
    mine_empty_chain(node.chain, CHAIN_BLOCKS - CHECKPOINT_HEIGHT, start_key=2)
    server, address = serve(node)
    try:
        yield {
            "node": node,
            "key": key,
            "address": address,
            "signed_checkpoint": signed_checkpoint,
            "unsigned_checkpoint": unsigned_checkpoint,
        }
    finally:
        server.stop()


# ------------------------------------------------------- the wire codec, pinned


def test_the_header_wire_form_hashes_to_the_consensus_block_hash(mined):
    """A header-only message must hash to the block hash the chain itself commits to.

    `p2p.header_hash` duplicates the byte layout of `chain.Block.header()` (p2p must not import
    the chain); this is the test that keeps the duplicate honest, on really mined blocks --
    including the protocol version, the coinbase key and the state root.
    """
    chain = mined["node"].chain
    for block in (chain.blocks[1], chain.blocks[100], chain.blocks[CHAIN_BLOCKS]):
        fields = p2p.decode_header(p2p.encode_header(block))
        assert p2p.header_hash(fields) == block.block_hash(), block.height
        # The transaction root travels explicitly because a header has no transaction list.
        assert fields["transaction_root"] == block.transaction_root()
        assert fields["state_root"] == block.state_root
        header = p2p.encode_header(block)
        header["timestamp"] += 1
        assert p2p.header_hash(p2p.decode_header(header)) != block.block_hash(), (
            "a changed header field did not change the header hash"
        )


def test_header_wire_input_is_refused_by_name_when_malformed():
    """Peer input is decoded with every field checked before any hash or arithmetic."""
    good = p2p.encode_header(
        Block(
            height=1,
            previous=b"\x11" * 32,
            anchor=b"\x22" * 32,
            transactions=(),
            nonce=0,
            timestamp=C.GENESIS_TIME + TARGET_INTERVAL,
            target=C.GENESIS_TARGET,
            coinbase=b"",
            state_root=b"\x33" * 32,
        )
    )
    for floor, name in (
        ({"height": "1"}, "height"),
        ({"height": True}, "height"),
        ({"previous": "zz"}, "previous"),
        ({"previous": "00"}, "previous"),
        ({"coinbase": "zz"}, "coinbase"),
    ):
        broken = dict(good)
        broken.update(floor)
        with pytest.raises(p2p.PeerError, match=name):
            p2p.decode_header(broken)
    with pytest.raises(p2p.PeerError, match="not an object"):
        p2p.decode_header("header")
    # The batch codec bounds the list before decoding any entry.
    with pytest.raises(p2p.PeerError, match="over the limit"):
        p2p.decode_header_batch(
            {"headers": [good] * (p2p.SYNC_HEADER_MAX + 1), "height": 1, "more": False}
        )
    with pytest.raises(p2p.PeerError, match="count"):
        p2p.decode_getheaders({"type": "getheaders", "start": 0, "count": 0})
    with pytest.raises(p2p.PeerError, match="over the limit"):
        p2p.decode_getheaders(
            {"type": "getheaders", "start": 0, "count": p2p.SYNC_HEADER_MAX + 1}
        )


# ------------------------------------------------ the far-behind node, measured


def test_a_far_behind_node_syncs_and_ends_with_identical_state(mined):
    """THE test: a fresh node syncs 300 blocks, ends identical, and no frame carries the chain.

    The node must have the same tip, state root and supply as the miner, and the same block
    hashes -- a sync that "reaches the height" from a state blob it cannot verify would fail
    these. The recorded frame sizes are the transport evidence: the biggest frame is one header
    batch, bounded by a protocol constant, not the whole chain.
    """
    miner = mined["node"]
    fresh = fresh_node()
    assert fresh.chain.height == 0

    started = time.monotonic()
    with recorded_frames() as frames:
        result = fresh.sync_from(mined["address"])
    elapsed = time.monotonic() - started

    assert result["adopted"] is True, result
    assert result["path"] == "headers", (
        "a 300-block chain must go through the batched path, not getchain"
    )
    stats = result["sync"]
    assert stats["headers"] == CHAIN_BLOCKS
    assert stats["blocks"] == CHAIN_BLOCKS + 1
    assert stats["requests"] <= 12, stats

    # Identical state, not merely the same height.
    assert fresh.chain.height == miner.chain.height == CHAIN_BLOCKS
    assert fresh.chain.tip.block_hash() == miner.chain.tip.block_hash()
    assert fresh.chain.state_root() == miner.chain.state_root()
    assert fresh.chain.tip.state_root == miner.chain.tip.state_root
    assert fresh.chain.total_supply() == miner.chain.total_supply()
    assert [block.block_hash() for block in fresh.chain.blocks] == [
        block.block_hash() for block in miner.chain.blocks
    ]

    # The transport bound: frames exist, and the largest one is a bounded batch far below
    # MAX_MESSAGE. 256 headers are ~1.2 MB of JSON; nothing here is the chain.
    assert frames, "no encrypted frames were recorded"
    peak = max(frames)
    assert peak < 2 * 1024 * 1024, (
        f"the largest frame was {peak} bytes; a header batch should be ~1.2 MB and bounded"
    )
    assert peak < p2p.MAX_MESSAGE // 8, (
        f"the largest frame ({peak}) is close to the 64 MiB single-message ceiling the sync "
        "redesign exists to remove"
    )
    # 300 blocks x ~2.2 KB header cannot fit in ONE batch at the protocol's batch cap, so the
    # fetch really was batched.
    assert stats["headers"] > p2p.SYNC_HEADER_MAX
    # And the measured wall clock, reported rather than asserted (it is machine-dependent).
    print(
        f"\nN-10 sync: {CHAIN_BLOCKS} blocks, {stats['requests']} requests, "
        f"{stats['headers']} headers, {peak} B peak frame, {elapsed:.2f} s end to end"
    )


def test_a_node_that_already_has_the_history_fetches_only_the_missing_tail(mined):
    """A lying peer cannot make the node fetch 10 GB it already has.

    The node holds the first 300 blocks of the miner's chain and asks for its tip's one-block
    extension. The sync must fetch ONE header and ONE body -- not the chain it already has, and
    not the history below its own tip.
    """
    miner = mined["node"]
    almost = fresh_node()
    almost.chain.blocks = list(miner.chain.blocks[:CHAIN_BLOCKS])  # heights 0..299

    result = almost.sync_from(mined["address"])

    assert result["adopted"] is True, result
    assert result["path"] == "headers"
    stats = result["sync"]
    assert stats["headers"] == 1, (
        f"the sync fetched {stats['headers']} headers for a one-block extension"
    )
    assert stats["requests"] == 3, (stats, "expected hello + getheaders + getdata only")
    assert almost.chain.tip.block_hash() == miner.chain.tip.block_hash()
    assert almost.chain.state_root() == miner.chain.state_root()


# ------------------------------------------------------- lying peers stay bounded


def test_a_peer_advertising_an_implausible_chain_is_refused_before_any_fetch():
    """The advertised height is bounded BEFORE a header is read: no unbounded fetch."""
    genesis = fresh_node()
    liar = ScriptedPeer(lambda message: hello_reply(
        genesis.chain, height=10 ** 9, work=10 ** 100, tip="ff" * 32
    ))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: liar))
        with pytest.raises(p2p.PeerError, match="per-call sync limit"):
            genesis.sync_from("127.0.0.1:1")
    assert liar.kinds == ["hello"], (
        f"the node fetched something before refusing the claim: {liar.requests}"
    )


def test_headers_that_do_not_build_on_our_genesis_are_refused_without_fetching_bodies():
    """A lying chain is detected at the header stage; no body request follows."""
    genesis = fresh_node()
    first = fabricated_header(1, previous=b"\xab" * 32)   # not this node's genesis
    # Make the two fake headers link to each other, so only the genesis link is wrong.
    first_fields = p2p.decode_header(first)
    second = fabricated_header(2, previous=p2p.header_hash(first_fields))

    def handle(message):
        if message["type"] == "hello":
            # Above the bounded getchain convenience, so the batched path is the one under test.
            return hello_reply(genesis.chain, height=CHAIN_BLOCKS, work=10 ** 100)
        if message["type"] == "getheaders":
            return {"type": "headers", "headers": [first, second], "height": 2, "more": False}
        raise AssertionError(f"unexpected request {message}")

    liar = ScriptedPeer(handle)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: liar))
        with pytest.raises(p2p.PeerError, match="genesis|link|extend"):
            genesis.sync_from("127.0.0.1:1")
    assert "getdata" not in liar.kinds, (
        f"the node fetched bodies from a chain whose headers did not verify: {liar.kinds}"
    )
    assert genesis.chain.height == 0


def test_a_peer_that_advertises_bodies_it_will_not_serve_is_refused_not_waited_on(mined):
    """A peer that serves valid headers and no bodies gets a bounded number of rounds."""
    miner = mined["node"]

    def handle(message):
        if message["type"] == "hello":
            return hello_reply(miner.chain)
        if message["type"] == "getheaders":
            return header_reply(miner.chain, message["start"], message["count"])
        if message["type"] == "getdata":
            return {"type": "data", "blocks": [], "missing": list(message.get("blocks", []))}
        raise AssertionError(f"unexpected request {message}")

    liar = ScriptedPeer(handle)
    fresh = fresh_node()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: liar))
        with pytest.raises(p2p.PeerError, match="did not serve the block bodies"):
            fresh.sync_from("127.0.0.1:1")
    body_requests = [kind for kind in liar.kinds if kind == "getdata"]
    assert len(body_requests) <= 3, (
        f"the node kept asking a body-less peer {len(body_requests)} times"
    )
    assert fresh.chain.height == 0, "a peer that served no bodies changed the chain"


def _header_with_bad_proof(genesis):
    """A header that links to `genesis` and has the required target, but no proof of work."""
    block = Block(
        height=1,
        previous=genesis.chain.blocks[0].block_hash(),
        anchor=b"\x00" * 32,
        transactions=(),
        nonce=0,
        timestamp=C.GENESIS_TIME + TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
        coinbase=b"",
        state_root=b"\x01" * 32,
    )
    while block.meets_power():  # astronomically unlikely, kept so the test cannot pass by luck
        block = dataclasses.replace(block, nonce=block.nonce + 1)
    return p2p.encode_header(block)


def test_a_header_that_does_not_meet_proof_of_work_is_refused_during_sync():
    """The header proof-of-work rule is ENFORCED before a body is fetched, not deferred."""
    genesis = fresh_node()
    bad = _header_with_bad_proof(genesis)

    def handle(message):
        if message["type"] == "hello":
            return hello_reply(genesis.chain, height=CHAIN_BLOCKS, work=10 ** 100)
        if message["type"] == "getheaders":
            return {"type": "headers", "headers": [bad], "height": 1, "more": False}
        raise AssertionError(f"unexpected request {message}")

    liar = ScriptedPeer(handle)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: liar))
        with pytest.raises(p2p.PeerError, match="proof-of-work"):
            genesis.sync_from("127.0.0.1:1")
    assert "getdata" not in liar.kinds, "a body was fetched for a header with no proof of work"
    assert genesis.chain.height == 0


def test_a_header_with_the_wrong_target_is_refused_during_sync():
    """The required-target rule is enforced on the header, before any body."""
    genesis = fresh_node()
    block = Block(
        height=1,
        previous=genesis.chain.blocks[0].block_hash(),
        anchor=b"\x00" * 32,
        transactions=(),
        nonce=0,
        timestamp=C.GENESIS_TIME + TARGET_INTERVAL,
        target=C.GENESIS_TARGET * 2,   # easier than the chain allows
        coinbase=b"",
        state_root=b"\x01" * 32,
    )
    wrong = p2p.encode_header(block)

    def handle(message):
        if message["type"] == "hello":
            return hello_reply(genesis.chain, height=CHAIN_BLOCKS, work=10 ** 100)
        if message["type"] == "getheaders":
            return {"type": "headers", "headers": [wrong], "height": 1, "more": False}
        raise AssertionError(f"unexpected request {message}")

    liar = ScriptedPeer(handle)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: liar))
        with pytest.raises(p2p.PeerError, match="claims target"):
            genesis.sync_from("127.0.0.1:1")
    assert "getdata" not in liar.kinds
    assert genesis.chain.height == 0


def test_the_sync_paths_validate_transactions_in_the_chain_they_adopt():
    """Every adoption path passes `verify_transactions=True`: no path trusts a stranger's spends.

    A source assertion because the property is about a call argument, and the behavioural
    coverage is the checkpoint suite (fabricated suffix refused) and
    `test_a_tampered_suffix_block_with_valid_proof_of_work_is_refused` here.
    """
    import inspect

    assert "verify_transactions=True" in inspect.getsource(Node.sync_from), (
        "the full-replay adoption path does not verify every transaction"
    )
    source = inspect.getsource(Node._replay_from_peer_checkpoint)
    assert "replay_from" in source and "verify_transactions=True" in source, (
        "the checkpoint adoption path does not validate the suffix"
    )


def test_a_peer_that_serves_a_different_block_for_a_height_is_refused(mined):
    """The body must hash to the header it was fetched for: substitution is refused."""
    miner = mined["node"]

    def handle(message):
        if message["type"] == "hello":
            return hello_reply(miner.chain)
        if message["type"] == "getheaders":
            return header_reply(miner.chain, message["start"], message["count"])
        if message["type"] == "getdata":
            heights = message["blocks"]
            # Same heights, same shape, one nonce away: the hash no longer matches the header.
            wrong = [
                dataclasses.replace(
                    miner.chain.blocks[height], nonce=miner.chain.blocks[height].nonce + 1
                ).to_wire()
                for height in heights
            ]
            return {"type": "data", "blocks": wrong, "missing": []}
        raise AssertionError(f"unexpected request {message}")

    liar = ScriptedPeer(handle)
    fresh = fresh_node()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(p2p.Peer, "parse", staticmethod(lambda *a, **k: liar))
        with pytest.raises(p2p.PeerError, match="does not match the header"):
            fresh.sync_from("127.0.0.1:1")
    assert fresh.chain.height == 0


# ------------------------------------------------------- getchain is bounded


def _fabricated_blocks(count, *, body_bytes=0):
    """A block list for SERVING tests (never adopted): header-valid shapes, no proof of work."""
    chain = Chain(parameters=P.parameters(), depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(P.parameters()))
    previous = chain.tip.block_hash()
    stamp = chain.tip.timestamp
    for index in range(count):
        stamp += TARGET_INTERVAL
        block = Block(
            height=index + 1,
            previous=previous,
            anchor=chain.anchor,
            transactions=({"v": C.ENVELOPE_VERSION, "fill": "f" * body_bytes},)
            if body_bytes
            else (),
            nonce=0,
            timestamp=stamp,
            target=C.GENESIS_TARGET,
            coinbase=b"",
            state_root=b"",
        )
        chain.blocks.append(block)
        previous = block.block_hash()
    return chain


def test_getchain_is_bounded_by_block_count_and_refuses_by_name():
    """The 64 MiB whole-chain message is gone: over the bound it names getheaders instead."""
    node = fresh_node()
    node.chain = _fabricated_blocks(GETCHAIN_BOUND_BLOCKS + 1)
    with pytest.raises(p2p.PeerError, match="getchain bound"):
        node.handle_p2p({"type": "getchain"})
    # Within the bound it is still a cheap one-round-trip convenience.
    small = fresh_node()
    small.chain = _fabricated_blocks(8)
    reply = small.handle_p2p({"type": "getchain"})
    assert reply["type"] == "chain" and len(reply["blocks"]) == 9


def test_getchain_is_bounded_by_bytes_too():
    """A chain under the block cap can still be too big to serve in one message."""
    node = fresh_node()
    node.chain = _fabricated_blocks(3, body_bytes=200_000)
    with pytest.raises(p2p.PeerError, match="byte bound"):
        node.handle_p2p({"type": "getchain"})


def test_headers_are_served_in_bounded_batches():
    """A large chain is served batch by batch, and the reply is capped per message."""
    node = fresh_node()
    node.chain = _fabricated_blocks(GETCHAIN_BOUND_BLOCKS + 100)
    first = node.handle_p2p({"type": "getheaders", "start": 1, "count": p2p.SYNC_HEADER_MAX})
    assert first["type"] == "headers"
    assert len(first["headers"]) == p2p.SYNC_HEADER_MAX
    assert first["more"] is True
    assert first["height"] == node.chain.height
    with pytest.raises(p2p.PeerError, match="over the limit"):
        node.handle_p2p(
            {"type": "getheaders", "start": 1, "count": p2p.SYNC_HEADER_MAX + 1}
        )
    with pytest.raises(p2p.PeerError, match="non-negative"):
        node.handle_p2p({"type": "getheaders", "start": -1, "count": 4})


# --------------------------------------------------- checkpoint sync, verified


def test_a_signed_checkpoint_restores_the_prefix_and_replays_only_the_suffix(mined):
    """S-7's mechanism, used by the node: verified snapshot + suffix validated per block."""
    fresh = fresh_node(checkpoint_signers=[mined["key"].public])
    result = fresh.sync_from(mined["address"])

    assert result["adopted"] is True, result
    assert result["path"] == "headers"
    assert result["from_checkpoint"] is True, (
        "a fresh node with a signer set did not use the peer's signed checkpoint"
    )
    stats = result["sync"]
    assert stats["checkpoint"] is not None
    assert stats["checkpoint"]["used"] is True
    assert stats["checkpoint"]["height"] == CHECKPOINT_HEIGHT
    assert stats["suffix_blocks"] == CHAIN_BLOCKS - CHECKPOINT_HEIGHT

    # The adopted state is the miner's, to the last atom and the last note.
    assert fresh.chain.height == mined["node"].chain.height
    assert fresh.chain.tip.block_hash() == mined["node"].chain.tip.block_hash()
    assert fresh.chain.state_root() == mined["node"].chain.state_root()
    assert fresh.chain.total_supply() == mined["node"].chain.total_supply()
    assert [block.block_hash() for block in fresh.chain.blocks] == [
        block.block_hash() for block in mined["node"].chain.blocks
    ]


def test_an_unsigned_peer_checkpoint_is_never_adopted(mined):
    """An unsigned snapshot is a claim: the node must fall back to the full validated replay."""
    peer = fresh_node()
    peer.chain.blocks = list(mined["node"].chain.blocks)
    peer._checkpoint = dict(mined["unsigned_checkpoint"])
    server, address = serve(peer)
    try:
        fresh = fresh_node(checkpoint_signers=[mined["key"].public])
        result = fresh.sync_from(address)
    finally:
        server.stop()

    assert result["adopted"] is True, result
    assert result["from_checkpoint"] is False, (
        "an unsigned snapshot was used as a trust anchor"
    )
    assert result["sync"]["checkpoint"] is None
    assert fresh.chain.tip.block_hash() == mined["node"].chain.tip.block_hash()


def test_a_checkpoint_signed_by_an_unconfigured_key_is_refused(mined):
    """Verification is against THIS node's signer set, not against 'it has signatures'."""
    peer = fresh_node()
    peer.chain.blocks = list(mined["node"].chain.blocks)
    peer._checkpoint = dict(mined["signed_checkpoint"])
    server, address = serve(peer)
    try:
        stranger = p2p.NodeKey.generate()
        fresh = fresh_node(checkpoint_signers=[stranger.public])
        result = fresh.sync_from(address)
    finally:
        server.stop()

    assert result["adopted"] is True, result
    assert result["from_checkpoint"] is False
    assert result["sync"]["checkpoint"] is None
    assert fresh.chain.tip.block_hash() == mined["node"].chain.tip.block_hash()


def test_a_tampered_suffix_block_with_valid_proof_of_work_is_refused(mined):
    """A suffix block that fails its STATE ROOT is refused -- even in the checkpoint path.

    The block below is the miner's own block at the tip with only `state_root` altered and the
    nonce re-mined: version, link, target, timestamp and proof of work are all valid, so it
    reaches the state-root rule -- the one AUDIT-2 H-2 is about. The checkpoint path rejects
    it, the full-replay fallback rejects it too, and this node adopts nothing.
    """
    miner = mined["node"]
    honest = miner.chain.blocks[CHAIN_BLOCKS]
    tampered = Block(
        height=honest.height,
        previous=honest.previous,
        anchor=honest.anchor,
        transactions=honest.transactions,
        nonce=0,
        timestamp=honest.timestamp,
        target=honest.target,
        coinbase=honest.coinbase,
        state_root=b"\x00" * 32,       # the lie: a ledger this block does not produce
    )
    while not tampered.meets_power():
        tampered = dataclasses.replace(tampered, nonce=tampered.nonce + 1)
    assert tampered.block_hash() != honest.block_hash()

    peer = fresh_node()
    peer.chain.blocks = list(miner.chain.blocks[:CHAIN_BLOCKS]) + [tampered]
    peer._checkpoint = dict(mined["signed_checkpoint"])
    server, address = serve(peer)
    try:
        fresh = fresh_node(checkpoint_signers=[mined["key"].public])
        events = []
        original = fresh.log.event
        fresh.log.event = lambda name, **fields: (
            events.append(name), original(name, **fields)
        )[1]
        with pytest.raises(p2p.PeerError, match="state root"):
            fresh.sync_from(address)
    finally:
        server.stop()

    assert "checkpoint.rejected" in events, (
        f"the checkpoint path was not even attempted/rejected: {events}"
    )
    assert fresh.chain.height == 0, "a tampered suffix was adopted"
    assert fresh.chain.tip.block_hash() == fresh.chain.blocks[0].block_hash()


# ------------------------------------------------------- old protocol, by name


def test_protocol_4_is_refused_by_name_at_the_handshake(mined):
    """The bump is loud: a v4 peer is refused by number before any session frame."""
    listener = fresh_node()
    server, address = serve(listener)
    try:
        host, _, port = address.rpartition(":")
        hello = {
            "type": "p2p.client",
            "proto": 4,
            "kex": p2p.HYBRID_KEX,
            "identity": p2p.NodeKey.generate().public_hex,
            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
            "mlkem": p2p.kem_ephemeral_public(p2p.new_kem_ephemeral()).hex(),
            "nonce": (b"\x5a" * p2p.NONCE_BYTES).hex(),
        }
        with socket.create_connection((host, int(port)), timeout=10.0) as connection:
            connection.sendall(p2p.encode_frame(hello, p2p.HANDSHAKE_MAX))
            refusal = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
        assert refusal["type"] == "p2p.refused", refusal
        assert "protocol 4" in refusal["reason"], refusal
        assert "v4" in refusal["reason"], refusal
    finally:
        server.stop()
