"""PLAN N-11 — a peer cannot make the node allocate unbounded memory.

The item's done-when is "a maximum-size message cannot allocate unbounded memory". The tests
here are two kinds:

1. **The bound itself, measured.** `test_a_peer_cannot_make_the_node_allocate_over_the_bound`
   runs a real node with a real p2p listener in a child process, performs the real handshake as
   a peer, and samples the child's RSS around the three worst requests a peer can make: the
   historical 64 MiB length prefix, a maximum-size structural JSON message, and a maximum-size
   message that is *accepted*. The peak RSS delta must stay under
   `p2p.MAX_MESSAGE_MEMORY_BOUND` — the number, not a code reading. A `_ServeChild` from
   `experiments/n11_memory.py` is reused so the test and the published measurement agree.
2. **The guards, individually.** A frame above `MAX_SESSION_MESSAGE` is refused at the length
   prefix with nothing read; a message over `MAX_DECODE_TOKENS` is refused before `json.loads`;
   `getcheckpoint` refuses an over-bound snapshot without serialising it; `getchain` copies only
   the bounded window; `hello` no longer walks the chain per message; a checkpoint refresh over
   the transfer bound is skipped and the save is streamed byte-for-byte.

None of these tests asserts that the OLD behaviour still happens — they assert the shipped
bound. Where they measure "before", it is as a control in `experiments/n11_memory.py`, not here.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import tracemalloc

import pytest

from experiments import f5_hardware as F5
from experiments import n11_memory as N11
from radix_testnet import chain as C
from radix_testnet import checkpoint as CP
from radix_testnet import p2p
from radix_testnet.node import CHECKPOINT_INTERVAL, Node

#: The stated bound this file proves: one peer message cannot make the node allocate more.
BOUND = p2p.MAX_MESSAGE_MEMORY_BOUND


def make_node(tmp_path: pathlib.Path, *, persist: bool = False) -> Node:
    """A node with no peer and no funding: these tests are about the transport, not consensus."""
    return Node(
        data_dir=pathlib.Path(tmp_path),
        persist=persist,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )


class FakeSocket:
    """An in-memory socket that records exactly how many bytes a parser asked for."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0
        self.recv_sizes: list[int] = []

    def recv(self, size: int) -> bytes:
        self.recv_sizes.append(size)
        chunk = self.data[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk

    def sendall(self, data: bytes) -> None:
        pass

    def settimeout(self, timeout: float) -> None:  # pragma: no cover - parser never sets it
        pass


def session_for(data: bytes, *, receive_key: bytes = b"r" * 32) -> p2p.Session:
    return p2p.Session(
        FakeSocket(data),
        local_identity=None,
        peer_identity=b"\x01" * p2p.ED25519_PUBLIC_BYTES,
        send_key=b"s" * 32,
        receive_key=receive_key,
        transcript=b"n11-test-transcript" * 2,
    )


def sealed_frame(message: dict, *, sequence: int = 1) -> bytes:
    return p2p._seal_frame(b"r" * 32, b"n11-test-transcript" * 2, sequence, message)


def hostile_payload(mib: int) -> bytes:
    """A JSON message of `mib` MiB built from the smallest possible structural tokens."""
    target = min(mib * p2p.MAX_SESSION_MESSAGE // 16, N11.BODY_CAP)
    body = bytearray(b'{"type":"hello","junk":[')
    item = b'{"a":1},'
    body += item * ((target - 40) // len(item))
    body += b"{}]}"
    return bytes(body)


# =====================================================================================
# The stated bound, measured: a real node, a real peer, a real RSS reading
# =====================================================================================
def test_a_peer_cannot_make_the_node_allocate_over_the_bound():
    """The done-when, measured: three hostile requests, one real node, peak RSS delta.

    The node is a child process with a real p2p listener, so the RSS reading is the node's own
    memory and the parent's attacker allocations cannot be mistaken for it. The requests are:

    * the **64 MiB single-message path** (a length prefix and no body). Before N-11 this was the
      only cap on a frame; now it is refused before a byte of payload is read;
    * a **maximum-size structural message**: ~15 MiB of `{"a":1},` tokens, the shape that
      decodes to the largest Python object graph (25x its wire bytes, measured in
      `experiments/n11_memory.py`). It is refused by the token budget;
    * a **maximum-size accepted message** (one string value at the frame cap), the worst case
      that gets past every guard.

    Slow (~10 s) because it is three real node startups; that is the point — this is the
    evidence, and a mocked parser would not measure the allocation.
    """
    attacks = []
    child = N11._ServeChild("plain")
    try:
        # 1. the historical 64 MiB single-message path
        connection, session = N11._connect(child.port)
        with connection:
            baseline, mark = child.sample()
            connection.sendall(p2p.HEADER.pack(p2p.MAX_MESSAGE))
            try:
                session.receive()
                outcome = "accepted"
            except (p2p.PeerError, OSError) as error:
                outcome = f"refused: {str(error)[:80]}"
            attacks.append(("declared_64_mib_frame", outcome, child.delta(baseline, mark)))

        # 2. a maximum-size structural message (the 25x decode amplifier)
        connection, session = N11._connect(child.port)
        with connection:
            baseline, mark = child.sample()
            reply = N11._send_sealed_raw(session, hostile_payload(15))
            attacks.append(
                ("max_message_token_flood", reply.get("type"), child.delta(baseline, mark))
            )

        # 3. a maximum-size message that is accepted
        connection, session = N11._connect(child.port)
        with connection:
            baseline, mark = child.sample()
            reply = session.request(
                {"type": "hello", "junk": "a" * (N11.BODY_CAP - 64)}
            )
            assert reply.get("type") == "hello"
            attacks.append(
                ("max_message_accepted_string", reply.get("type"),
                 child.delta(baseline, mark))
            )
    finally:
        child.close()

    # No attack may exceed the stated bound. The first two must be *far* below it: refusing is
    # cheap by construction, and a regression that made a refusal expensive would show here.
    assert BOUND >= 2 * p2p.MAX_SESSION_MESSAGE
    for name, outcome, delta in attacks:
        assert delta <= BOUND, (
            f"{name} ({outcome}) made the node allocate {delta / 1024 / 1024:.2f} MiB, over "
            f"the stated bound of {BOUND / 1024 / 1024:.0f} MiB"
        )
    refusal_deltas = [delta for name, _, delta in attacks[:2]]
    assert max(refusal_deltas) <= (3 * BOUND) // 4, (
        "refusing a hostile message should cost far less than the accepted-message bound; "
        f"refusals measured {[round(delta / 1024 / 1024, 2) for delta in refusal_deltas]} MiB"
    )
    # And a run that reports the numbers instead of only pass/fail, for the report.
    print(
        "N-11 peer bound (per request): "
        + ", ".join(f"{name}={delta / 1024 / 1024:.2f} MiB" for name, _, delta in attacks)
        + f" (bound {BOUND / 1024 / 1024:.0f} MiB)"
    )


# =====================================================================================
# 1. The single-message path: the old 64 MiB frame is refused at the length prefix
# =====================================================================================
def test_a_frame_over_the_session_bound_is_refused_before_its_payload_is_read():
    """A declared length over `MAX_SESSION_MESSAGE` costs one header read and nothing else."""
    for claim in (p2p.MAX_SESSION_MESSAGE + 1, p2p.MAX_MESSAGE, 0xFFFFFFFF):
        socket = FakeSocket(p2p.HEADER.pack(claim) + b"x" * 64)
        session = p2p.Session(
            socket,
            local_identity=None,
            peer_identity=b"\x01" * p2p.ED25519_PUBLIC_BYTES,
            send_key=b"s" * 32,
            receive_key=b"r" * 32,
            transcript=b"n11-test-transcript" * 2,
        )
        with pytest.raises(p2p.PeerError, match="absurd"):
            session.receive()
        assert socket.recv_sizes == [p2p.HEADER.size], (
            f"a {claim}-byte claim caused a payload read: {socket.recv_sizes}"
        )


def test_the_old_sixty_four_mebibyte_message_allocates_nothing():
    """The exact historical maximum: a 64 MiB frame. Refusal must not allocate the body."""
    socket = FakeSocket(p2p.HEADER.pack(p2p.MAX_MESSAGE))
    session = p2p.Session(
        socket,
        local_identity=None,
        peer_identity=b"\x01" * p2p.ED25519_PUBLIC_BYTES,
        send_key=b"s" * 32,
        receive_key=b"r" * 32,
        transcript=b"n11-test-transcript" * 2,
    )
    tracemalloc.start(1)
    with pytest.raises(p2p.PeerError, match="absurd"):
        session.receive()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    # The error message and the frame header are the only allocations; the old path would have
    # read and parsed up to 64 MiB here.
    assert peak < 64 * 1024, f"refusing a 64 MiB claim allocated {peak} bytes"
    assert socket.recv_sizes == [p2p.HEADER.size]


# =====================================================================================
# 2. The decoded object graph: bounded before json.loads runs
# =====================================================================================
def test_a_high_token_message_is_refused_before_json_loads_builds_the_graph():
    """The 25x amplifier is refused by token count, and the graph never exists."""
    payload = hostile_payload(8)
    tokens = p2p._structural_tokens(payload)
    assert tokens > p2p.MAX_DECODE_TOKENS
    # The control: what unconditional json.loads would have held (measured, not asserted
    # against: the assertion below is that the shipped path does not pay it).
    tracemalloc.start(1)
    json.loads(payload)
    _, unguarded_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Inject the hostile JSON at the one seam where bytes become a frame, so this test does not
    # build the object graph it is proving the node does not build.
    sentinel = {"type": "hello", "n11": "hostile"}
    original = p2p._encode_body

    def encode(message, limit):
        if message is sentinel:
            return payload
        return original(message, limit)

    p2p._encode_body = encode
    try:
        frame = sealed_frame(sentinel)
    finally:
        p2p._encode_body = original

    tracemalloc.start(1)
    with pytest.raises(p2p.PeerError, match="structural tokens"):
        session_for(frame).receive()
    _, guarded_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert unguarded_peak > 4 * len(payload), (
        "the control did not reproduce the decode amplification; the comparison is meaningless"
    )
    # The shipped path may hold the frame and its plaintext (~2 copies) but not the graph.
    assert guarded_peak < 3 * len(frame), (
        f"guarded refusal held {guarded_peak} bytes for a {len(frame)}-byte frame"
    )
    assert guarded_peak * 3 < unguarded_peak, (
        f"guarded {guarded_peak} vs unguarded {unguarded_peak}: the budget did not remove the "
        "decode amplification"
    )


def test_the_decode_budget_does_not_refuse_a_real_maximum_body_reply():
    """The bound is 3.1x above the largest legitimate message; a real one must pass."""
    original_encoder = C.SIGNATURE_ENCODER
    original_decoder = C.SIGNATURE_DECODER
    F5.install_placeholder_proofs()
    try:
        generated = F5.build_chain(20)
        chain = generated["chain"]
        wire_blocks = [block.to_wire() for block in chain.blocks[1:]]
        reply = {"type": "data", "blocks": []}
        decoded_bodies = 0
        for item in wire_blocks:
            size = len(json.dumps(item, separators=(",", ":")))
            if decoded_bodies + size > p2p.GETDATA_MAX_BYTES:
                break
            reply["blocks"].append(item)
            decoded_bodies += size
        assert len(reply["blocks"]) >= 10, "the fixture did not reach the body budget"
        encoded = json.dumps(reply, separators=(",", ":")).encode()
        tokens = p2p._structural_tokens(encoded)
        assert tokens < p2p.MAX_DECODE_TOKENS, (
            f"a legitimate GETDATA_MAX_BYTES reply ({len(encoded)} bytes, {tokens} tokens) "
            f"would be refused by the {p2p.MAX_DECODE_TOKENS}-token budget"
        )
        message = p2p._decode_body(encoded)
        assert message["type"] == "data"
    finally:
        C.SIGNATURE_ENCODER = original_encoder
        C.SIGNATURE_DECODER = original_decoder


# =====================================================================================
# 3. getcheckpoint: no whole-state serialisation for a peer request
# =====================================================================================
def test_getcheckpoint_refuses_an_over_bound_snapshot_without_serialising_it(tmp_path):
    node = make_node(tmp_path)
    # A snapshot far above the transfer bound: ~20 MiB of encoded state. The streaming
    # measurement must stop at the cap; the old path ran json.dumps over all of it first.
    node._checkpoint = {
        "version": CP.VERSION,
        "height": 0,
        "block_hash": node.chain.tip.block_hash().hex(),
        "junk": ["k" * 4096] * 5200,
    }
    node._checkpoint_bytes = None
    tracemalloc.start(1)
    reply = node.handle_p2p({"type": "getcheckpoint"})
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert reply["type"] == "checkpoint"
    assert reply["checkpoint"] is None
    assert "per-message bound" in reply["reason"]
    assert peak < 1024 * 1024, (
        f"refusing an over-bound checkpoint allocated {peak} bytes; it must stream the "
        "measurement and stop at the cap"
    )


def test_getcheckpoint_still_serves_a_small_checkpoint(tmp_path):
    """The bound must not break the feature: a shareable snapshot is still served."""
    node = make_node(tmp_path)
    state = {
        "version": CP.VERSION,
        "height": 0,
        "block_hash": node.chain.tip.block_hash().hex(),
        "junk": "small",
    }
    node._checkpoint = state
    node._checkpoint_bytes = len(json.dumps(state, separators=(",", ":")))
    reply = node.handle_p2p({"type": "getcheckpoint"})
    assert reply["checkpoint"] is state
    assert reply["size_bytes"] == node._checkpoint_bytes


# =====================================================================================
# 4. getchain: the chain is not copied to refuse a request
# =====================================================================================
class TrackedBlocks(list):
    """A block list that records the slices a code path asks for (and how much it copies)."""

    slices: list[tuple[int | None, int | None]]

    def __init__(self, values) -> None:
        super().__init__(values)
        self.slices = []

    def __getitem__(self, item):
        if isinstance(item, slice):
            self.slices.append((item.start, item.stop))
        return super().__getitem__(item)


def test_getchain_on_a_long_chain_copies_only_the_bounded_window(tmp_path):
    node = make_node(tmp_path)
    tracked = TrackedBlocks([None] * 200_000)
    node.chain.blocks = tracked
    assert node.chain.height == 199_999

    tracemalloc.start(1)
    with pytest.raises(p2p.PeerError, match="over the getchain bound"):
        node.handle_p2p({"type": "getchain"})
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert tracked.slices, "getchain did not slice the block list at all"
    assert all(stop is not None and stop <= p2p.GETCHAIN_MAX_BLOCKS + 1 for _, stop in tracked.slices), (
        f"getchain sliced {tracked.slices}; it may only touch the bounded prefix"
    )
    assert peak < 64 * 1024, (
        f"refusing getchain on a 200,000-block chain allocated {peak} bytes; the old code "
        "copied the whole list (1.6 MB of pointers) first"
    )


# =====================================================================================
# 5. hello: no per-message chain walk
# =====================================================================================
def test_hello_is_not_a_per_message_chain_walk(tmp_path, monkeypatch):
    node = make_node(tmp_path)
    calls: list[int] = []
    original = C.Chain.cumulative_work

    def counting(self):
        calls.append(self.height)
        return original(self)

    monkeypatch.setattr(C.Chain, "cumulative_work", counting)

    first = node.handle_p2p({"type": "hello"})
    second = node.handle_p2p({"type": "hello"})
    assert first["work"] == second["work"]
    assert calls == [0], f"two hellos walked the chain {len(calls)} times"

    # A new tip invalidates the cache: the answer is a function of the chain, not a constant.
    node.chain.blocks.append(dataclasses.replace(node.chain.tip, height=1, previous=node.chain.tip.block_hash()))
    third = node.handle_p2p({"type": "hello"})
    assert len(calls) == 2, "a changed tip did not recompute the cumulative work"
    assert third["height"] == 1


# =====================================================================================
# 6. The self-inflicted whole-state checkpoint path
# =====================================================================================
def test_a_checkpoint_refresh_over_the_transfer_bound_is_skipped(tmp_path, monkeypatch):
    """A snapshot no peer could be served is not taken: the old one is kept, and it is logged."""
    node = make_node(tmp_path)
    node.chain.blocks = [None] * (CHECKPOINT_INTERVAL + 1)
    monkeypatch.setattr(
        Node, "_checkpoint_estimate_bytes", lambda self: p2p.CHECKPOINT_MAX_BYTES + 1
    )
    assert node.refresh_checkpoint() is False
    assert node._checkpoint is None
    assert node._checkpoint_bytes is None
    assert node._checkpoint_skip_reason and "bound" in node._checkpoint_skip_reason


def test_the_streamed_checkpoint_save_is_byte_identical_to_json_dumps(tmp_path):
    node = make_node(tmp_path, persist=True)
    state = CP.snapshot(node.chain)
    size = node._save_checkpoint(state)
    expected = json.dumps(state, separators=(",", ":"))
    saved = (pathlib.Path(tmp_path) / "checkpoint.json").read_bytes()
    assert saved == expected.encode("utf-8"), "streaming changed the checkpoint file's bytes"
    assert size == len(expected)


def test_a_checkpoint_file_over_the_transfer_bound_is_not_loaded(tmp_path):
    node = make_node(tmp_path, persist=True)
    path = pathlib.Path(tmp_path) / "checkpoint.json"
    over = b'{"junk":"' + b"k" * (p2p.CHECKPOINT_MAX_BYTES + 16) + b'"}'
    path.write_bytes(over)
    # The node refuses to hold a whole-ledger object no peer could be served. The file is left
    # alone for the operator.
    reloaded = make_node(tmp_path, persist=True)
    assert reloaded._checkpoint is None
    assert path.read_bytes() == over


def test_json_encoded_size_within_measures_without_materialising():
    value = {"junk": ["k" * 4096] * 5200}
    assert p2p.json_encoded_size_within(value, 32 * 1024 * 1024) == len(
        json.dumps(value, separators=(",", ":"))
    )
    tracemalloc.start(1)
    assert p2p.json_encoded_size_within(value, p2p.CHECKPOINT_MAX_BYTES) is None
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < p2p.CHECKPOINT_MAX_BYTES, (
        f"measuring an over-bound document allocated {peak} bytes before stopping"
    )
