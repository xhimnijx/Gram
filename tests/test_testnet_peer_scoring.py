"""PLAN N-7: peer scoring, banning, connection limits and the aggregate inbound bound.

The item's done-when has two halves, and both are proved here by behaviour rather than by
reading code:

1. **"a misbehaving peer is banned and its next handshake is refused."** A real listener, a
   real hybrid handshake and a real session: the peer accumulates misbehaviour, is banned,
   its next handshake is refused *by name*, its ban is in `bans.json` and survives a restart,
   and an honest peer is unaffected. A single malformed frame (the network-glitch case) is
   measured separately to show it does NOT ban.
2. **"a connection-flood is bounded"** (and N-11's stated aggregate gap closed). The listener
   caps total / per-identity / per-prefix connections, and the node-wide in-flight inbound
   byte budget binds the aggregate, measured by the child process's RSS -- the same method
   N-11 used for its per-message bound -- not by a code reading.

The tests also pin the design that keeps the ban from becoming a censorship primitive:
evidence that a third party controls is never scored (consensus refusals, node-wide budget
refusals), a claimed-but-unproved identity is never scored, and the score decays so a broken
peer is forgiven. `docs/N-7-PEER-SCORING.md` states each rule and who controls its evidence.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import secrets
import socket
import time

import pytest

from experiments import n7_adversarial as N7
from radix_testnet import p2p
from radix_testnet.chain import Block
from radix_testnet.node import MAX_PEER_CONNECTIONS, Node


# =====================================================================================
# helpers
# =====================================================================================
def make_node(tmp_path: pathlib.Path, name: str = "node", *, persist: bool = False) -> Node:
    """A node with no funding: these tests are about the transport and its accounting."""
    return Node(
        data_dir=pathlib.Path(tmp_path) / name,
        persist=persist,
        peers=[],
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )


def start(node: Node, **kwargs):
    server = p2p.Server(node, host="127.0.0.1", port=0, **kwargs)
    return server, f"127.0.0.1:{server.start()}"


def wait_until(predicate, timeout: float = 10.0, interval: float = 0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return time.monotonic() - deadline + timeout
        time.sleep(interval)
    return None


def send_malformed_until_banned(address: str, key: p2p.NodeKey, attempts: int = 32):
    """Drive one peer until it is banned; return (events sent, the last refusal text)."""
    events = 0
    refusal = None
    connection, session = p2p.Peer.parse(address, key=key).session()
    with connection:
        for _ in range(attempts):
            events += 1
            try:
                session.request({"type": "nonsense"})
            except p2p.PeerError as error:
                refusal = str(error)
                break
    return events, refusal


def _block_not_on_our_tip(node: Node) -> Block:
    """A PoW-valid block that does not extend this node's chain: a competing-fork block.

    It is structurally valid and decodes cleanly, so the refusal it earns is a *consensus*
    refusal. That is exactly the evidence PLAN N-7 must NOT score.
    """
    chain = node.chain
    block = Block(
        height=chain.height + 1,
        previous=b"\x11" * 32,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=max(int(time.time()), chain.tip.timestamp + 1),
        target=chain.next_target(),
        state_root=chain.state_root(),
    )
    while not block.meets_power():
        block = dataclasses.replace(block, nonce=block.nonce + 1)
    return block


# =====================================================================================
# 1. The done-when: a misbehaving peer is banned, its next handshake is refused
# =====================================================================================
def test_a_misbehaving_peer_is_banned_its_next_handshake_is_refused_and_an_honest_peer_is_not(
    tmp_path,
):
    """The item's done-when, end to end, over real sockets and a real handshake.

    An honest peer is the control: it must keep working while the offender is refused, or the
    ban would be indistinguishable from a node that stopped serving.
    """
    node = make_node(tmp_path, persist=True)
    server, address = start(node)
    victim = p2p.NodeKey.generate()
    honest = p2p.NodeKey.generate()
    try:
        events, refusal = send_malformed_until_banned(address, victim)
        assert refusal is not None, (
            f"the peer sent {events} malformed messages and was never refused; the ban is not "
            "being enforced on an established session"
        )
        assert "banned" in refusal.lower(), refusal

        record = node.ban_store.is_banned(victim.public)
        assert record is not None, "the misbehaving peer was disconnected but not remembered"
        assert record["identity"] == victim.public.hex()
        assert record["until"] - record["banned_at"] == int(p2p.PEER_BAN_SECONDS)
        # The ban is on disk, so a restart does not lift it.
        assert (pathlib.Path(tmp_path) / "node" / p2p.BAN_STORE_FILE).exists()

        # THE DONE-WHEN: the next HANDSHAKE is refused, not just the next message.
        with pytest.raises(p2p.PeerError, match="banned"):
            p2p.Peer.parse(address, key=victim, timeout=10.0).call({"type": "hello"})

        # An honest peer is unaffected: new handshake, real reply, no ban.
        reply = p2p.Peer.parse(address, key=honest, timeout=10.0).call({"type": "hello"})
        assert reply["type"] == "hello"
        assert node.ban_store.is_banned(honest.public) is None
        assert len(node.ban_store) == 1

        status = node.status()["p2p"]
        assert status["bans"]["active"] == 1
        assert status["scoring"]["banned_total"] >= 1
        assert status["limits"]["max_inbound_connections"] == MAX_PEER_CONNECTIONS
    finally:
        server.stop()


def test_a_ban_closes_another_open_session_of_the_same_identity(tmp_path):
    """The ban is checked per MESSAGE, so it reaches sessions opened before it crossed.

    An attacker that opens several connections with one key and misbehaves on one of them
    must not keep the others: the transport consults the ban before every message.
    """
    node = make_node(tmp_path)
    server, address = start(
        node, max_connections=8, max_per_identity=4, max_per_prefix=0
    )
    peer = p2p.NodeKey.generate()
    first = p2p.Peer.parse(address, key=peer).session()
    second = p2p.Peer.parse(address, key=peer).session()
    try:
        with first[0]:
            for _ in range(32):
                try:
                    first[1].request({"type": "nonsense"})
                except p2p.PeerError:
                    break
        assert node.ban_store.is_banned(peer.public) is not None
        # The OTHER session is still open; its next message must be refused for the ban.
        with second[0]:
            with pytest.raises(p2p.PeerError, match="banned"):
                second[1].request({"type": "hello"})
    finally:
        first[0].close()
        second[0].close()
        server.stop()


def test_one_malformed_frame_is_scored_but_does_not_ban(tmp_path):
    """A single glitch is evidence of a broken peer, not a hostile one: 20 points, not a ban.

    Scores below are compared with a tolerance, because the score decays 0.1/s and the assertion runs
    after real network round trips -- an exact equality here is a flake, not a property.

    The score also decays: after 200 s of good behaviour the 20 points are gone, so a peer
    that sends one bad message a day is never banned. This is the requirement's
    "broken peer, not hostile peer" case, and it is the reason the rule is threshold + decay
    rather than a single strike.
    """
    node = make_node(tmp_path)
    server, address = start(node)
    peer = p2p.NodeKey.generate()
    try:
        connection, session = p2p.Peer.parse(address, key=peer).session()
        with connection:
            reply = session.request({"type": "nonsense"})
        assert reply["type"] == "error"
        # The score decays 0.1/s, so compare to the weight within the decay that real elapsed time can
        # cause rather than to an exact float. The claim is that the frame WAS scored.
        charged = node.peer_scoring.score(peer.public)
        assert p2p.PEER_SCORE_WEIGHTS["message"] - 5.0 <= charged <= p2p.PEER_SCORE_WEIGHTS["message"], (
            charged
        )
        assert node.ban_store.is_banned(peer.public) is None
        # ... and the same identity can still connect and be served.
        assert p2p.Peer.parse(address, key=peer, timeout=10.0).call(
            {"type": "hello"}
        )["type"] == "hello"
    finally:
        server.stop()

    # The decay arithmetic itself, on the shipped class, with injected clocks.
    scoring = p2p.PeerScoring(p2p.BanStore(None, persist=False))
    identity = p2p.NodeKey.generate().public
    assert scoring.record(identity, "frame", now=1000.0) is None
    assert scoring.score(identity, now=1000.0) == p2p.PEER_SCORE_WEIGHTS["frame"]
    assert scoring.score(identity, now=1200.0) == 0.0
    assert scoring.is_banned(identity, now=1200.0) is None


def _send_unparseable_frame(session, payload: bytes = b"this is not json") -> None:
    """Send one AUTHENTICATED frame whose plaintext is not valid JSON.

    The payload is injected at the encoder seam (`_encode_body`) so the session seals it with
    the real session key: the node's AEAD tag verifies, and only then does the plaintext fail
    to parse. That is the evidence class PLAN N-7 scores -- a third party cannot produce it
    without the session key, unlike a bad tag or an over-limit length prefix.
    """
    sentinel = {"type": "hello", "n7_unparseable": "sentinel"}
    original = p2p._encode_body

    def encode(message, limit):
        if message is sentinel:
            return payload
        return original(message, limit)

    p2p._encode_body = encode
    try:
        session.send(sentinel)
        with pytest.raises(p2p.PeerError):
            session.receive()
    finally:
        p2p._encode_body = original


def test_unparseable_authenticated_frames_are_scored_and_repeated_ones_ban(tmp_path):
    """The `frame` rule: an AUTHENTICATED frame whose plaintext violates the protocol.

    The tag verifies (the peer sealed it), so the evidence is the peer's own; the plaintext is
    not valid JSON. A glitch costs 20 decaying points, while a peer that keeps doing it is
    banned and its next handshake is refused.
    """
    node = make_node(tmp_path)
    server, address = start(node)
    peer = p2p.NodeKey.generate()
    banned = False
    try:
        for _ in range(10):
            try:
                connection, session = p2p.Peer.parse(address, key=peer).session()
            except p2p.PeerError:
                banned = True
                break
            with connection:
                _send_unparseable_frame(session)
        assert banned, "a peer that kept sending unparseable authenticated frames was never banned"
        assert node.ban_store.is_banned(peer.public) is not None
        stats = server.stats()
        assert stats["counters"]["violations"] >= 5, stats
        with pytest.raises(p2p.PeerError, match="banned"):
            p2p.Peer.parse(address, key=peer, timeout=10.0).call({"type": "hello"})
    finally:
        server.stop()


def test_a_bad_tag_is_refused_but_is_not_ban_evidence(tmp_path):
    """Pre-authentication violations are NOT evidence against the identity.

    A bad AEAD tag, a replayed sequence or an over-limit length prefix can be produced by an
    on-path attacker (or by a corrupted stream) without the peer's session key. They are
    refused and disconnect, but scoring them would give an on-path attacker a way to get a
    victim banned for an hour. Six of them here must produce zero score and zero ban.
    """
    node = make_node(tmp_path)
    server, address = start(node)
    peer = p2p.NodeKey.generate()
    try:
        for _ in range(6):
            connection, session = p2p.Peer.parse(address, key=peer).session()
            with connection:
                # Framed ciphertext that cannot authenticate (a third party could inject this).
                connection.sendall(p2p.HEADER.pack(64) + b"\x00" * 64)
                with pytest.raises(p2p.PeerError):
                    session.receive()
        assert server.stats()["counters"]["violations"] == 0, (
            "a pre-authentication violation was scored; an on-path attacker could use that "
            "to ban an honest peer"
        )
        assert node.ban_store.is_banned(peer.public) is None
        assert node.peer_scoring.score(peer.public) == 0.0
        # The identity is still welcome, which is the point.
        assert p2p.Peer.parse(address, key=peer, timeout=10.0).call(
            {"type": "hello"}
        )["type"] == "hello"
    finally:
        server.stop()


# =====================================================================================
# 2. The ban is remembered across restarts, for a stated duration, and liftable
# =====================================================================================
def test_a_ban_survives_a_restart_and_has_a_stated_duration(tmp_path):
    node = make_node(tmp_path, persist=True)
    identity = p2p.NodeKey.generate().public
    node.ban_store.ban(identity, reason="restart test", score=120.0)
    wanted = tmp_path / "node" / p2p.BAN_STORE_FILE
    assert wanted.exists()
    payload = json.loads(wanted.read_text(encoding="utf-8"))
    assert payload["version"] == p2p.BAN_STORE_VERSION
    assert payload["bans"][0]["identity"] == identity.hex()

    reloaded = make_node(tmp_path, persist=True)
    record = reloaded.ban_store.is_banned(identity)
    assert record is not None, "a restart lifted the ban"
    remaining = record["until"] - time.time()
    assert 0 < remaining <= p2p.PEER_BAN_SECONDS

    # The duration is the stated one: the ban is gone afterwards (not "forever").
    assert reloaded.ban_store.is_banned(
        identity, now=time.time() + p2p.PEER_BAN_SECONDS + 5
    ) is None

    # The operator override is real and persisted too.
    assert reloaded.clear_peer_ban(identity) is True
    third = make_node(tmp_path, persist=True)
    assert third.ban_store.is_banned(identity) is None


def test_the_ban_list_is_bounded_and_a_corrupt_file_is_ignored(tmp_path):
    """A full ban table must not be a memory leak, and a damaged file must not brick a node."""
    path = pathlib.Path(tmp_path) / p2p.BAN_STORE_FILE
    path.write_text("{ this is not json", encoding="utf-8")
    store = p2p.BanStore.load(tmp_path, persist=True)
    assert len(store) == 0, "a corrupt ban file must be ignored, not fatal"
    # The next save replaces the corrupt file with a valid one.
    key = p2p.NodeKey.generate().public
    assert store.ban(key, reason="recovered") is not None
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["version"] == p2p.BAN_STORE_VERSION
    assert len(store) == 1

    bounded = p2p.BanStore(None, persist=False, capacity=3)
    now = time.time()
    for _ in range(5):
        bounded.ban(p2p.NodeKey.generate().public, now=now)
    assert len(bounded) == 3


# =====================================================================================
# 3. The trap: the ban must not be usable against an honest peer
# =====================================================================================
def test_a_claimed_identity_is_not_scored_before_possession_is_proved(tmp_path):
    """A claimed-but-unproved identity is never scored.

    The handshake hello carries the CLAIMED node key; possession is proved only by the
    `p2p.finish` signature. If a claimed key were scored or banned, anyone could claim a
    victim's key, send garbage, and have the victim refused -- a censorship primitive. This
    test makes the claim with a valid-format hello and an attacker-signed finish, then shows
    the victim is not banned and can still complete a handshake.
    """
    node = make_node(tmp_path)
    server, address = start(node)
    victim = p2p.NodeKey.generate()
    attacker = p2p.NodeKey.generate()
    port = int(address.rsplit(":", 1)[1])
    try:
        connection = socket.create_connection(("127.0.0.1", port), timeout=10)
        with connection:
            ephemeral = p2p.new_ephemeral()
            kem = p2p.new_kem_ephemeral()
            client_kem_public = p2p.kem_ephemeral_public(kem)
            nonce = secrets.token_bytes(32)
            connection.sendall(
                p2p.encode_frame(
                    {
                        "type": "p2p.client",
                        "proto": p2p.PROTOCOL_VERSION,
                        "kex": p2p.HYBRID_KEX,
                        # The claimed identity is the victim's ...
                        "identity": victim.public_hex,
                        "ephemeral": p2p.ephemeral_public(ephemeral).hex(),
                        "mlkem": client_kem_public.hex(),
                        "nonce": nonce.hex(),
                    },
                    p2p.HANDSHAKE_MAX,
                )
            )
            welcome = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
            assert welcome["type"] == "p2p.server"
            transcript = p2p.handshake_transcript(
                client_identity=victim.public,
                server_identity=bytes.fromhex(welcome["identity"]),
                client_ephemeral=p2p.ephemeral_public(ephemeral),
                server_ephemeral=bytes.fromhex(welcome["ephemeral"]),
                client_nonce=nonce,
                server_nonce=bytes.fromhex(welcome["nonce"]),
                client_mlkem_public=client_kem_public,
                server_mlkem_ciphertext=bytes.fromhex(welcome["kem_ciphertext"]),
            )
            # ... but the proof is signed by the attacker's own key.
            connection.sendall(
                p2p.encode_frame(
                    {
                        "type": "p2p.finish",
                        "signature": attacker.sign(p2p.client_auth_message(transcript)).hex(),
                    },
                    p2p.HANDSHAKE_MAX,
                )
            )
            refusal = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
            assert refusal["type"] == "p2p.refused", refusal
            assert "prove possession" in refusal["reason"], refusal

        # The victim was not touched by the spoofed identity ...
        assert node.ban_store.is_banned(victim.public) is None
        assert node.peer_scoring.score(victim.public) == 0.0
        # ... the failed handshake released its connection slot (a refused identity must not
        # leave a phantom reservation) ...
        assert wait_until(
            lambda: server.stats()["active_identity_connections"] == 0
        ) is not None, server.stats()
        # ... and can still connect, which is the whole point.
        assert p2p.Peer.parse(address, key=victim, timeout=10.0).call(
            {"type": "hello"}
        )["type"] == "hello"
    finally:
        server.stop()


def test_a_consensus_refusal_is_not_ban_evidence(tmp_path):
    """A PoW-valid block that does not extend our tip is a NORMAL event on a fork.

    Scoring it would let an attacker who controls our view of the chain (or simply a genuine
    partition) get honest peers banned. It must produce an error reply and zero score.
    """
    node = make_node(tmp_path)
    server, address = start(node)
    peer = p2p.NodeKey.generate()
    try:
        block = _block_not_on_our_tip(node)
        with pytest.raises(p2p.PeerError) as refusal:
            p2p.Peer.parse(address, key=peer, timeout=30.0).call(
                {"type": "block", "hash": block.block_hash().hex(), "block": block.to_wire()}
            )
        assert "banned" not in str(refusal.value).lower(), (
            "a consensus refusal was treated as ban evidence (the fork trap): "
            f"{refusal.value}"
        )
    finally:
        server.stop()
    # The refusal is real and the peer is not banned or scored.
    assert node.peer_scoring.score(peer.public) == 0.0
    assert node.ban_store.is_banned(peer.public) is None


def test_only_a_peers_own_budget_exhaustion_is_scored(tmp_path):
    """Node-wide refusals are caused by other peers' load, so they are not evidence.

    The per-peer share is only consumed by the peer's own messages, so exhausting it is. This
    split is what stops an attacker from banning honest peers by flooding the node globally.
    """
    node = make_node(tmp_path)
    own = p2p.NodeKey.generate().public
    other = p2p.NodeKey.generate().public

    # 1. The peer's OWN share: attributable, so it scores.
    ledger = node.peer_budgets.get(own)
    while ledger.verify.take():
        pass
    refusal, per_peer = node._charge_verification(own.hex(), 1.0)
    assert refusal is not None and per_peer is True
    node._note_budget_refusal(own.hex(), "own budget")
    charged = node.peer_scoring.score(own)
    assert p2p.PEER_SCORE_WEIGHTS["budget"] - 5.0 <= charged <= p2p.PEER_SCORE_WEIGHTS["budget"], (
        charged
    )

    # 2. The NODE-WIDE bucket: not attributable, so it must not score.
    while node.peer_verify_budget.take():
        pass
    refusal, per_peer = node._charge_verification(other.hex(), 1.0)
    assert refusal is not None and per_peer is False
    assert node.peer_scoring.score(other) == 0.0


# =====================================================================================
# 4. Connection limits: total, per-identity, per-prefix
# =====================================================================================
def test_one_identity_cannot_take_every_inbound_slot(tmp_path):
    """An attacker with one key gets `INBOUND_MAX_PER_IDENTITY` of the total slots, no more.

    The cap is checked after the handshake proves the identity, so it is not spoofable; a
    released slot is reusable, so the bound is a concurrency limit and not a lockout.
    """
    node = make_node(tmp_path)
    server, address = start(
        node, max_connections=8, max_per_identity=2, max_per_prefix=0
    )
    key = p2p.NodeKey.generate()
    held = []
    try:
        for _ in range(2):
            held.append(p2p.Peer.parse(address, key=key).session())
        with pytest.raises(p2p.PeerError, match="inbound connections"):
            p2p.Peer.parse(address, key=key, timeout=10.0).session()
        stats = server.stats()
        assert stats["limits"]["max_per_identity"] == 2
        assert stats["counters"]["refused_identity"] == 1

        # Close one session: the slot is released and the same key may use it again.
        held.pop()[0].close()
        assert wait_until(
            lambda: server.stats()["active_identity_connections"] == 1
        ) is not None, server.stats()
        replacement = p2p.Peer.parse(address, key=key, timeout=10.0).session()
        assert server.stats()["active_identity_connections"] == 2
        replacement[0].close()
    finally:
        for connection, _session in held:
            connection.close()
        server.stop()


def test_one_network_prefix_cannot_take_every_inbound_slot(tmp_path):
    """A flood of distinct identities from ONE prefix gets `INBOUND_MAX_PER_PREFIX` slots.

    All loopback addresses are one /16 bucket, which is exactly the "one hosting provider /
    one attacker prefix" shape: 9 identities are attempted, 8 are served and the 9th is
    refused before the handshake. The trade-off (an honest peer sharing that prefix is also
    refused while it is full) is stated in `docs/N-7-PEER-SCORING.md`.
    """
    node = make_node(tmp_path)
    server, address = start(
        node, max_connections=64, max_per_identity=0, max_per_prefix=8
    )
    held = []
    try:
        for _ in range(8):
            held.append(p2p.Peer.parse(address).session())
        with pytest.raises(p2p.PeerError):
            p2p.Peer.parse(address, timeout=10.0).session()
        # The client's handshake returns before the server thread has necessarily counted it, so
        # wait for the counters rather than reading them in the same instant. A real limit failure
        # never reaches these values and still fails below.
        assert wait_until(
            lambda: server.stats()["counters"]["accepted"] == 8
            and server.stats()["counters"]["refused_prefix"] == 1
        ) is not None, server.stats()["counters"]
        stats = server.stats()
        assert stats["limits"]["max_per_prefix"] == 8
        assert stats["counters"]["refused_prefix"] == 1
        assert stats["counters"]["accepted"] == 8
        for connection, _session in held:
            connection.close()
        held = []
        assert wait_until(lambda: server.stats()["active_prefixes"] == 0) is not None
        survivor = p2p.Peer.parse(address, timeout=10.0).session()
        survivor[0].close()
    finally:
        for connection, _session in held:
            connection.close()
        server.stop()


def test_the_listener_limits_are_the_shipped_numbers():
    """The numbers the operator sees in `status()` are the ones the listener enforces."""
    assert p2p.INBOUND_MAX_PER_IDENTITY < MAX_PEER_CONNECTIONS
    assert p2p.INBOUND_MAX_PER_PREFIX < MAX_PEER_CONNECTIONS
    assert p2p.INBOUND_MAX_PER_IDENTITY <= p2p.INBOUND_MAX_PER_PREFIX
    assert p2p.PEER_INBOUND_INFLIGHT_BYTES == p2p.MAX_SESSION_MESSAGE
    assert p2p.NODE_INBOUND_INFLIGHT_BYTES == p2p.MAX_MESSAGE_MEMORY_BOUND
    assert p2p.NODE_INBOUND_MEMORY_BOUND >= 2 * p2p.NODE_INBOUND_INFLIGHT_BYTES


# =====================================================================================
# 5. The aggregate in-flight byte budget (N-11 §7 item 1)
# =====================================================================================
def test_the_inbound_budget_is_node_wide_and_per_identity():
    """The reservation arithmetic, including both bounds and release."""
    first = p2p.NodeKey.generate().public
    second = p2p.NodeKey.generate().public
    third = p2p.NodeKey.generate().public
    budget = p2p.InboundByteBudget(capacity=100, per_identity=60)
    budget.reserve(first, 50)
    budget.reserve(second, 50)
    assert budget.describe()["used_bytes"] == 100
    with pytest.raises(p2p.PeerError, match="inbound bytes"):
        budget.reserve(third, 1)  # node-wide bound
    budget.release(first, 50)
    budget.reserve(third, 50)  # now there is room again
    with pytest.raises(p2p.PeerError):
        budget.reserve(first, 51)  # 100 in use + 51 over the node-wide cap

    per_identity = p2p.InboundByteBudget(capacity=1000, per_identity=60)
    per_identity.reserve(first, 60)
    with pytest.raises(p2p.PeerError):
        per_identity.reserve(first, 1)  # one identity's share, though the node has room
    per_identity.release(first, 60)
    assert per_identity.describe()["identities"] == 0
    assert per_identity.describe()["used_bytes"] == 0


def test_a_frame_over_the_inbound_budget_is_refused_before_it_is_read(tmp_path):
    """A declared frame larger than the node's remaining inbound budget is refused cheaply."""
    node = make_node(tmp_path)
    node.inbound_budget = p2p.InboundByteBudget(
        capacity=1024 * 1024, per_identity=1024 * 1024
    )
    server, address = start(node, max_connections=8)
    try:
        connection, session = p2p.Peer.parse(address).session()
        with connection:
            connection.sendall(p2p.HEADER.pack(2 * 1024 * 1024))  # declared, no body sent
            with pytest.raises(p2p.PeerError, match="inbound bytes"):
                session.receive()
        assert node.inbound_budget.describe()["refused"] == 1
        # The node still serves an honest peer; the refusal was a budget, not a stall.
        assert p2p.Peer.parse(address, timeout=10.0).call({"type": "hello"})["type"] == "hello"
    finally:
        server.stop()


def test_the_aggregate_inbound_memory_is_bounded_by_the_stated_number():
    """N-11's stated aggregate gap, proved by RSS the way N-11 proved its per-message bound.

    64 real connections, each declaring a maximum-size frame and sending 15 MiB of it, then
    stalling: the node's charged in-flight bytes stay at `NODE_INBOUND_INFLIGHT_BYTES`
    (64 MiB, not 64 x 64 MiB) and its measured peak RSS delta stays under
    `NODE_INBOUND_MEMORY_BOUND`. The control that shows the attack is real lives in
    `experiments/n7_adversarial.py` (budget disabled: 64 admitted, ~305 MiB measured).
    """
    result = N7.measure_inbound_aggregate_attack(guarded=True)
    declared = p2p.MAX_SESSION_MESSAGE
    admitted = result["admitted"]
    assert admitted == p2p.NODE_INBOUND_INFLIGHT_BYTES // declared, result
    assert result["refused_at_budget"] >= 64 - admitted, result
    assert result["charged_peak_bytes"] <= p2p.NODE_INBOUND_INFLIGHT_BYTES, result
    assert result["child_rss_peak_delta_bytes"] <= p2p.NODE_INBOUND_MEMORY_BOUND, (
        f"a 64-connection flood made the node allocate "
        f"{result['child_rss_peak_delta_mib']} MiB, over the stated aggregate bound of "
        f"{p2p.NODE_INBOUND_MEMORY_BOUND / 1024 / 1024:.0f} MiB"
    )
    # The charge is held while the frames are in flight and released when they die.
    assert result["charged_bytes_after_close"] == 0, result
    assert result["recovered_after_attack"] is True, result
    print(
        "N-7 aggregate inbound: "
        f"{admitted} frames admitted, {result['refused_at_budget']} refused at the budget, "
        f"charged peak {result['charged_peak_bytes'] / 1024 / 1024:.0f} MiB, "
        f"measured RSS peak {result['child_rss_peak_delta_mib']:.2f} MiB "
        f"(bound {p2p.NODE_INBOUND_MEMORY_BOUND / 1024 / 1024:.0f} MiB)"
    )


# =====================================================================================
# 6. Visibility: the operator can see what is happening
# =====================================================================================
def test_status_reports_limits_scoring_bans_and_the_inbound_budget(tmp_path):
    node = make_node(tmp_path)
    server, _address = start(node, max_connections=8)
    node.p2p_server = server  # `serve()` sets this; the listener is otherwise not attached
    try:
        node.ban_store.ban(p2p.NodeKey.generate().public, reason="status test")
        status = node.status()["p2p"]
        assert status["limits"]["max_inbound_per_identity"] == p2p.INBOUND_MAX_PER_IDENTITY
        assert status["limits"]["max_inbound_per_prefix"] == p2p.INBOUND_MAX_PER_PREFIX
        assert status["limits"]["inbound_inflight_bytes"] == p2p.NODE_INBOUND_INFLIGHT_BYTES
        assert status["inbound_bytes"]["capacity_bytes"] == p2p.NODE_INBOUND_INFLIGHT_BYTES
        assert status["scoring"]["threshold"] == p2p.PEER_SCORE_BAN_THRESHOLD
        assert status["scoring"]["weights"] == p2p.PEER_SCORE_WEIGHTS
        assert status["bans"]["active"] == 1
        assert status["bans"]["duration_seconds"] == p2p.PEER_BAN_SECONDS
        assert status["listener"]["limits"]["max_connections"] == 8
    finally:
        server.stop()
