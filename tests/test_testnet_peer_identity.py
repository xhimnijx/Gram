"""PLAN N-2 / AUDIT-3 H-1: a peer is an identity, not a shared password.

The audit's operational finding H-1 demonstrated, against the old transport:

1. the same signed bytes were accepted three times, and accepted by a *second* node;
2. any holder of the shared password could speak as any other peer (no identity);
3. an unauthenticated peer obtained a valid node-signed error reply, and replaying it into
   ``p2p.Peer.call`` made the client accept it as the authentic answer;
4. the plaintext body plus HMAC was an offline dictionary target (~150k guesses/s/core).

These tests are mostly refusals, because the happy path was never the problem. A "fix"
that refuses everything would pass every refusal test, so each section also has a control:
a key on the allowlist is accepted, and two allowlisted nodes complete a real sync with a
mined block. The old shared-secret behaviour is tested only as something that must now
fail (a v1 frame signed with the exact password is still refused).
"""

import hashlib
import hmac
import json
import os
import secrets
import socket
import threading

import pytest

from radix_testnet import p2p
from radix_testnet.chain import TARGET_INTERVAL
from radix_testnet.node import NODE_KEY_FILE, Node, StateError


# --------------------------------------------------------------------- helpers


def node(tmp_path, name="node", **kwargs):
    return Node(data_dir=tmp_path / name, persist=True, peers=[], **kwargs)


def serve(listening_node, **kwargs):
    """Start a real listener; returns (server, address)."""
    server = p2p.Server(listening_node, host="127.0.0.1", port=0, **kwargs)
    port = server.start()
    return server, f"127.0.0.1:{port}"


def open_client(address, timeout=10.0):
    host, _, port = address.rpartition(":")
    connection = socket.create_connection((host, int(port)), timeout=timeout)
    connection.settimeout(timeout)
    return connection


def raw_exchange(address, payload):
    """Send exact bytes and read one framed reply, deliberately without a handshake."""
    with open_client(address) as connection:
        connection.sendall(payload)
        return p2p.read_frame(connection, p2p.MAX_MESSAGE)


def v1_frame(message, password):
    """A frame exactly as the retired v1 shared-secret transport would have sent it."""
    body = {key: value for key, value in message.items() if key != "mac"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signed = dict(message)
    signed["mac"] = hmac.new(password, canonical, hashlib.sha256).hexdigest()
    return p2p.encode_frame(signed)


def mine_empty(listening_node, timestamp=None):
    """An empty block mined the way the chain mines one (copied from the two-node suite)."""
    import dataclasses
    import time as clock

    from radix_testnet.chain import Block

    chain = listening_node.chain
    when = (
        max(int(clock.time()), chain.tip.timestamp + 1) if timestamp is None else timestamp
    )
    block = Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=when,
        target=chain.next_target(),
        state_root=chain.state_root(),
    )
    while not block.meets_power():
        block = dataclasses.replace(block, nonce=block.nonce + 1)
    chain.append(block)
    return block


# ------------------------------------------------- 1. the audit's replay, replayed


def test_the_audits_replayed_bytes_are_refused(tmp_path):
    """AUDIT-3 H-1 reproduction: the same frame three times was answered three times.

    The audited client sent one valid HMAC frame as the whole protocol. Under v2 the
    listener's first frame must be ``p2p.client``, so the first byte-honest replay is
    refused; the other two are refused identically, and the listener keeps answering.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        old_client_frame = v1_frame({"type": "getpeers"}, b"the shared LAN password")
        for attempt in range(3):
            refusal = raw_exchange(address, old_client_frame)
            assert refusal["type"] == "p2p.refused", (attempt, refusal)
            assert "protocol" in refusal["reason"].lower(), refusal
        # The listener survived all three and still speaks v2.
        assert p2p.Peer.parse(address).call({"type": "hello"})["type"] == "hello"
    finally:
        server.stop()


def test_a_replayed_authenticated_frame_is_refused(tmp_path):
    """Take a *valid* v2 frame, then replay it: the per-direction sequence number refuses it.

    This is the strong form of the audit's reproduction. The bytes were made by the real
    handshake of this very session, so their MAC is correct; only the counter can catch
    the duplicate, and that is what it is for.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            captured = session.seal({"type": "hello"})  # seq 1, valid AEAD tag
            connection.sendall(captured)
            assert session.receive()["type"] == "hello"

            connection.sendall(captured)  # the replay
            with pytest.raises(p2p.PeerError, match="replayed|reordered"):
                session.receive()
    finally:
        server.stop()


def test_a_frame_captured_from_another_session_does_not_authenticate(tmp_path):
    """The audit's second-node replay: the same bytes are not valid anywhere else.

    Session keys come from a fresh X25519 ephemeral key on every connection, so a frame
    captured from one session fails the MAC in a new session -- on the same node and on a
    second node. This is the property the v1 MAC could never have: it carried no session
    and no audience.
    """
    first_node = node(tmp_path, "first")
    second_node = node(tmp_path, "second")
    first_server, first_address = serve(first_node)
    second_server, second_address = serve(second_node)
    try:
        with open_client(first_address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            captured = session.seal({"type": "hello"})
            connection.sendall(captured)
            assert session.receive()["type"] == "hello"

        for address in (first_address, second_address):
            with open_client(address) as connection:
                session = p2p.handshake_client(connection, p2p.NodeKey.generate())
                connection.sendall(captured)
                with pytest.raises(p2p.PeerError, match="authentication|refused"):
                    session.receive()
    finally:
        first_server.stop()
        second_server.stop()


def test_an_unauthenticated_frame_on_an_established_session_is_refused(tmp_path):
    """No MAC and no sequence number is exactly what v1 accepted when no secret was set."""
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            connection.sendall(p2p.encode_frame({"type": "hello"}))
            with pytest.raises(p2p.PeerError, match="unauthenticated|sequence|refused"):
                session.receive()
    finally:
        server.stop()


def test_a_captured_error_reply_is_never_an_authentic_answer(tmp_path):
    """H-1 item 4, the client side: an old-style node-signed error must not be accepted.

    The auditor made a v1 server hand back a signed error and replayed it into
    ``Peer.call``, which treated it as the peer's authentic answer. A v2 client refuses
    anything that is not a handshake reply at the handshake stage, so the replay cannot
    even reach the request.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    address = f"127.0.0.1:{listener.getsockname()[1]}"

    def old_server():
        try:
            connection, _address = listener.accept()
            with connection:
                p2p.read_frame(connection, p2p.HANDSHAKE_MAX)  # the client's p2p.client
                old_error = v1_frame(
                    {"type": "error", "reason": "peer sent an unauthenticated message"},
                    b"the shared password",
                )
                connection.sendall(old_error)
        except OSError:
            pass

    thread = threading.Thread(target=old_server, daemon=True)
    thread.start()
    try:
        with pytest.raises(p2p.PeerError, match="protocol|handshake"):
            p2p.Peer.parse(address, timeout=5.0).call({"type": "hello"})
    finally:
        listener.close()
        thread.join(timeout=5.0)


# ------------------------------------------- 2. unknown keys and allowlists


def test_an_unknown_key_is_refused_when_an_allowlist_is_set(tmp_path):
    """The N-2 acceptance criterion: a peer is identified by key; unknown keys are refused.

    The control in the same test matters: the key that *is* on the list gets a normal
    answer, so the refusal is the policy rather than a broken listener.
    """
    listening_node = node(tmp_path)
    allowed = p2p.NodeKey.generate()
    listening_node.p2p_trust = p2p.TrustPolicy({allowed})
    assert listening_node.p2p_trust.describe() == "allowlist"
    server, address = serve(listening_node)
    try:
        with pytest.raises(p2p.PeerError, match="allowlist"):
            p2p.Peer.parse(address).call({"type": "hello"})

        reply = p2p.Peer.parse(address, key=allowed).call({"type": "hello"})
        assert reply["type"] == "hello"
    finally:
        server.stop()


def test_the_dialling_side_also_refuses_an_unknown_server_key(tmp_path):
    """An allowlist is not one-way: connecting to the wrong key must also fail.

    Otherwise a node that pins its peers could be redirected at its own address (DNS,
    ARP, a renamed host) and never notice it is talking to a stranger.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        stranger = p2p.NodeKey.generate()
        with pytest.raises(p2p.PeerError, match="allowlist"):
            p2p.Peer.parse(
                address, trust=p2p.TrustPolicy({stranger})
            ).call({"type": "hello"})
    finally:
        server.stop()


def test_a_peer_cannot_claim_an_allowlisted_key_without_proving_it(tmp_path):
    """The claimed identity is allowlisted; the signature is from a different key.

    The server verifies the trapdoor with the *claimed* public key, so an attacker cannot
    borrow somebody else's allowlist entry. This is the "key does not match its claimed
    identity" refusal, tested at the point it is decided.

    The v3 wire change (C-14) added required fields: `kex`, the client's ML-KEM-768 public
    key, and the server's ML-KEM ciphertext in the transcript. The fixture carries them
    because the handshake refuses a frame without them *before* it reaches the possession
    check; only the identity proof is forged here.
    """
    listening_node = node(tmp_path)
    trusted = p2p.NodeKey.generate()
    attacker = p2p.NodeKey.generate()
    listening_node.p2p_trust = p2p.TrustPolicy({trusted})
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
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
                        # The claimed identity is the allowlisted key ...
                        "identity": trusted.public_hex,
                        "ephemeral": p2p.ephemeral_public(ephemeral).hex(),
                        "mlkem": client_kem_public.hex(),
                        "nonce": nonce.hex(),
                    },
                    p2p.HANDSHAKE_MAX,
                )
            )
            welcome = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
            assert welcome["type"] == "p2p.server"
            assert welcome["kex"] == p2p.HYBRID_KEX
            transcript = p2p.handshake_transcript(
                client_identity=trusted.public,
                server_identity=bytes.fromhex(welcome["identity"]),
                client_ephemeral=p2p.ephemeral_public(ephemeral),
                server_ephemeral=bytes.fromhex(welcome["ephemeral"]),
                client_nonce=nonce,
                server_nonce=bytes.fromhex(welcome["nonce"]),
                client_mlkem_public=client_kem_public,
                server_mlkem_ciphertext=bytes.fromhex(welcome["kem_ciphertext"]),
            )
            # ... but the proof is signed by the attacker's own key.
            proof = attacker.sign(p2p.client_auth_message(transcript))
            connection.sendall(
                p2p.encode_frame(
                    {"type": "p2p.finish", "signature": proof.hex()}, p2p.HANDSHAKE_MAX
                )
            )
            refusal = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
            assert refusal["type"] == "p2p.refused", refusal
            assert "prove possession" in refusal["reason"], refusal
    finally:
        server.stop()


def test_a_server_cannot_claim_a_key_it_cannot_prove(tmp_path):
    """The same trapdoor check in the other direction, decided by the client.

    A malicious server may claim the allowlisted identity, but the client verifies the
    server signature against that claimed key. A key the server does not hold fails.

    As in the test above, the v3 wire change (C-14) added required fields: this fake
    server reads the client's ML-KEM public key, encapsulates to it so the ciphertext is
    well-formed, and signs the same hybrid transcript. Everything is syntactically valid;
    the identity proof is the only thing that is wrong.
    """
    trusted = p2p.NodeKey.generate()
    attacker = p2p.NodeKey.generate()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    address = f"127.0.0.1:{listener.getsockname()[1]}"

    def impostor():
        try:
            connection, _address = listener.accept()
            with connection:
                hello = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
                ephemeral = p2p.new_ephemeral()
                nonce = secrets.token_bytes(32)
                client_kem_public = bytes.fromhex(hello["mlkem"])
                _shared, kem_ciphertext = p2p.kem_encapsulate(client_kem_public)
                transcript = p2p.handshake_transcript(
                    client_identity=bytes.fromhex(hello["identity"]),
                    server_identity=trusted.public,
                    client_ephemeral=bytes.fromhex(hello["ephemeral"]),
                    server_ephemeral=p2p.ephemeral_public(ephemeral),
                    client_nonce=bytes.fromhex(hello["nonce"]),
                    server_nonce=nonce,
                    client_mlkem_public=client_kem_public,
                    server_mlkem_ciphertext=kem_ciphertext,
                )
                connection.sendall(
                    p2p.encode_frame(
                        {
                            "type": "p2p.server",
                            "proto": p2p.PROTOCOL_VERSION,
                            "kex": p2p.HYBRID_KEX,
                            # Claims the trusted identity, signs with the attacker's key.
                            "identity": trusted.public_hex,
                            "ephemeral": p2p.ephemeral_public(ephemeral).hex(),
                            "kem_ciphertext": kem_ciphertext.hex(),
                            "nonce": nonce.hex(),
                            "signature": attacker.sign(
                                p2p.server_auth_message(transcript)
                            ).hex(),
                        },
                        p2p.HANDSHAKE_MAX,
                    )
                )
        except OSError:
            pass

    thread = threading.Thread(target=impostor, daemon=True)
    thread.start()
    try:
        with pytest.raises(p2p.PeerError, match="prove possession"):
            p2p.Peer.parse(
                address,
                timeout=5.0,
                trust=p2p.TrustPolicy({trusted}),
            ).call({"type": "hello"})
    finally:
        listener.close()
        thread.join(timeout=5.0)


# ---------------------------------------- 3. the shared secret is not enough


def test_the_retired_shared_secret_cannot_forge_anything(tmp_path, monkeypatch):
    """The password the old deployment used is now just a string.

    The v1 HMAC is reproduced exactly, with the exact secret, and the frame is still
    refused -- because a v2 node has no code path that would accept it. The node also has
    no shared-secret attribute at all, and warns an operator who still sets the variable.
    """
    monkeypatch.setenv(p2p.LEGACY_SECRET_ENV, "correct horse battery staple")
    listening_node = node(tmp_path)

    assert not hasattr(listening_node, "secret"), (
        "a node still carries a shared p2p secret; the shared-secret model is not dropped"
    )
    assert not hasattr(p2p, "_mac"), "the shared-secret MAC helper still exists"

    log_path = listening_node.data_dir / "node.log"
    assert "legacy_secret_ignored" in log_path.read_text(encoding="utf-8"), (
        "a node silently ignored RADIX_P2P_SECRET instead of warning the operator"
    )

    server, address = serve(listening_node)
    try:
        for password in (b"correct horse battery staple", b"the shared LAN password"):
            refusal = raw_exchange(address, v1_frame({"type": "getpeers"}, password))
            assert refusal["type"] == "p2p.refused", refusal
    finally:
        server.stop()


def test_the_allowlist_is_configuration_and_fails_closed(tmp_path, monkeypatch):
    """The operator path: comma/space separated hex public keys, malformed input refused.

    A typo in a security setting must not silently mean "open enrollment"; it must stop
    the node from starting.
    """
    allowed = p2p.NodeKey.generate()
    monkeypatch.setenv(p2p.ALLOWED_KEYS_ENV, f" {allowed.public_hex.upper()} , ")
    configured = node(tmp_path, "configured")
    assert configured.p2p_trust.describe() == "allowlist"
    assert configured.p2p_trust.permits(allowed.public)

    monkeypatch.setenv(p2p.ALLOWED_KEYS_ENV, "not-a-node-key")
    with pytest.raises(ValueError, match="not hex|32 bytes"):
        node(tmp_path, "broken")


# ------------------------------------------------- 4. the control: nodes still sync


def test_two_allowlisted_nodes_still_sync_end_to_end(tmp_path):
    """The control without which every refusal above could be a way to stop the network.

    Both nodes are configured with each other's keys, a real listener is dialled over TCP,
    a mined block is pushed, and a lagging node catches up by pulling the chain.
    """
    first = node(tmp_path, "first")
    second = node(tmp_path, "second")
    first.p2p_trust = p2p.TrustPolicy({second.p2p_key})
    second.p2p_trust = p2p.TrustPolicy({first.p2p_key})

    first_server, first_address = serve(first)
    second_server, second_address = serve(second)
    try:
        first.peers = [second_address]
        stamp = first.chain.tip.timestamp
        for _index in range(3):
            stamp += TARGET_INTERVAL
            block = mine_empty(first, timestamp=stamp)
            # The real push path: each new block is broadcast over an authenticated session.
            # PLAN N-8: the shipped call is non-blocking, so ask for the blocking form here.
            results = first.broadcast_block(block, wait=True)
            assert list(results.values()) == ["ok"], results
        assert first.chain.height == 3
        assert second.chain.height == 3
        assert second.chain.tip.block_hash() == first.chain.tip.block_hash()

        # Start a third, empty node behind the network and let it pull the chain. Both
        # ends must allow each other, which is the configuration an operator would ship.
        third = node(tmp_path, "third")
        third.p2p_trust = p2p.TrustPolicy({first.p2p_key})
        first.p2p_trust = p2p.TrustPolicy({second.p2p_key, third.p2p_key})
        outcome = third.sync_from(first_address)
        assert outcome["adopted"] is True
        assert third.chain.tip.block_hash() == first.chain.tip.block_hash()
    finally:
        first_server.stop()
        second_server.stop()


def test_the_authenticated_identity_is_attributed_in_the_audit_log(tmp_path):
    """H-1 item 1: a block is attributable to a key, not logged as the string "peer"."""
    receiver = node(tmp_path, "receiver")
    sender = node(tmp_path, "sender")
    peer_key = sender.p2p_key
    receiver.p2p_trust = p2p.TrustPolicy({peer_key})

    server, address = serve(receiver)
    try:
        block = mine_empty(sender)
        reply = p2p.Peer.parse(address, key=peer_key).call(
            {"type": "block", "block": block.to_wire()}
        )
        assert reply["type"] == "ok", reply
        assert receiver.chain.height == 1
    finally:
        server.stop()

    lines = (receiver.data_dir / "node.log").read_text(encoding="utf-8").splitlines()
    accepted = [line for line in lines if '"block.accepted"' in line]
    assert accepted, "the accepted block was not logged"
    assert peer_key.public_hex in accepted[-1], (
        f"the block log does not name the sending key: {accepted[-1]}"
    )


# --------------------------------------------------- 5. key management and wire change


def test_a_strangers_first_frame_is_capped_before_any_body_is_read(tmp_path):
    """AUDIT-3 H-2, the part N-2 closes: authentication is decided before a big body.

    A peer that has not completed a handshake may not make this node read more than
    ``HANDSHAKE_MAX``. The old transport read and JSON-parsed up to 64 MiB and only then
    checked the MAC. Here the oversized header is refused without reading its body.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            connection.sendall(p2p.HEADER.pack(p2p.HANDSHAKE_MAX + 1))
            refusal = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
            assert refusal["type"] == "p2p.refused", refusal
            assert "absurd" in refusal["reason"], refusal
    finally:
        server.stop()


def test_the_listener_can_cap_concurrent_connections(tmp_path):
    """AUDIT-3 H-2: an unauthenticated connection must not hold an unbounded thread.

    The cap is opt-in (``max_connections=None`` is the historical behaviour), closes the
    excess connection before reading a byte, and releases a slot when a connection ends.
    """
    import time

    listening_node = node(tmp_path)
    server, address = serve(listening_node, max_connections=1)
    try:
        held = open_client(address)  # takes the only slot and sends nothing
        time.sleep(0.3)              # let the listener accept it
        with pytest.raises(p2p.PeerError, match="closed|connection"):
            p2p.Peer.parse(address, timeout=5.0).call({"type": "hello"})

        held.close()
        # The slot is released when the held connection ends: the listener still serves.
        deadline = time.time() + 5.0
        while True:
            try:
                reply = p2p.Peer.parse(address, timeout=5.0).call({"type": "hello"})
                break
            except p2p.PeerError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        assert reply["type"] == "hello"
    finally:
        server.stop()


def test_the_node_key_is_stored_beside_the_chain_and_survives_a_restart(tmp_path):
    """Where the identity lives, and that it is stable: peers' allowlists depend on it."""
    data_dir = tmp_path / "node"
    first = Node(data_dir=data_dir, persist=True, peers=[])
    path = data_dir / NODE_KEY_FILE
    assert path.exists(), "the node did not persist a node key"
    identity = first.p2p_key.public_hex

    if os.name != "nt":
        assert path.stat().st_mode & 0o077 == 0, "the node key file is group/world readable"

    restarted = Node(data_dir=data_dir, persist=True, peers=[])
    assert restarted.p2p_key.public_hex == identity, (
        "the node re-keyed on restart, so every peer's allowlist would stop matching"
    )


def test_a_corrupt_node_key_is_an_error_not_a_silent_rekey(tmp_path):
    """Silently generating a new identity would look exactly like a network outage."""
    data_dir = tmp_path / "node"
    Node(data_dir=data_dir, persist=True, peers=[])
    (data_dir / NODE_KEY_FILE).write_text("this is not a key\n", encoding="utf-8")
    with pytest.raises(StateError, match="node key"):
        Node(data_dir=data_dir, persist=True, peers=[])


def test_a_v1_peer_is_refused_rather_than_downgraded(tmp_path):
    """The wire change, stated as a test: v1 business frames and v1 handshakes are refused.

    There is deliberately no fallback to the shared-secret protocol: a downgrade path is
    how an on-path attacker strips the authentication.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        refusal = raw_exchange(address, v1_frame({"type": "hello"}, b"anything"))
        assert refusal["type"] == "p2p.refused", refusal
        assert "protocol" in refusal["reason"].lower(), refusal

        with open_client(address) as connection:
            connection.sendall(
                p2p.encode_frame(
                    {
                        "type": "p2p.client",
                        "proto": 1,  # a v1 handshake speaking the old version
                        "identity": p2p.NodeKey.generate().public_hex,
                        "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
                        "nonce": secrets.token_bytes(32).hex(),
                    },
                    p2p.HANDSHAKE_MAX,
                )
            )
            refusal = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
            assert refusal["type"] == "p2p.refused", refusal
            assert "protocol" in refusal["reason"].lower(), refusal
            assert "2" in refusal["reason"], refusal
    finally:
        server.stop()
