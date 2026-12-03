"""PLAN N-3: transport confidentiality and replay resistance, named as properties.

THE CLAIM UNDER TEST. Protocol 3 authenticated every post-handshake frame with an HMAC but
sent the whole JSON body in cleartext, so a passive observer could read every block,
transaction and mempool message a node relayed -- including which message kind it was.
Protocol 4 introduced the sealed frame: the body is encrypted with AES-256-GCM under a
per-direction session key, the nonce is derived from the sequence counter, and the sequence
number and the session transcript are bound into the AEAD associated data. PLAN N-10 later
bumped the protocol number to 5 (headers-first sync); the frame format and AEAD rules are
unchanged, only the version number and domain labels moved. This file asserts the
*properties* the done-when names, not the mechanism:

1. a passive observer cannot read a frame: a distinctive marker inside the message and the
   message ``type`` do not appear in the exact bytes a session writes, and those bytes are not
   the old plaintext frame;
2. the same message in the two directions produces different bytes (the directions use
   different keys, so a captured request cannot be reflected back as an authentic reply);
3. a frame captured from one session is refused when replayed into a different session --
   on the same node and on a second node;
4. a frame captured from one direction is refused when reflected back in the other;
5. a frame captured within a session is refused when replayed in that same session;
6. an honest exchange still works in both directions, for several messages;
7. the old protocol version (v3) is refused by name at both ends, so a mixed deployment
   fails loudly instead of mis-parsing ciphertext as JSON.

WHAT THIS DOES NOT ESTABLISH. Frame lengths, timing and direction stay visible; there is no
padding, no traffic-analysis resistance and no rekeying. The handshake is cleartext by design
(it carries only public keys, nonces and signatures), so an observer learns *who* is talking,
when and how much -- just not what. The composition is a hand-rolled use of standard AEAD and
KEM primitives and has not been independently audited. See `docs/TRANSPORT-ENCRYPTION.md`.
"""

from __future__ import annotations

import socket
import threading

import pytest

from radix_testnet import p2p
from radix_testnet.node import Node

#: A long, distinctive string a passive observer must never see in ciphertext.
MARKER = "the-quick-brown-fox-jumps-over-the-lazy-dog-0427"


# --------------------------------------------------------------------- helpers


def node(tmp_path, name="node"):
    return Node(data_dir=tmp_path / name, persist=True, peers=[])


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


def session_pair():
    """Two real Sessions on a real connected socket pair, no node or listener needed.

    ``socket.socketpair`` gives an ordered, bidirectional byte stream like TCP, so the real
    handshake and the real sealing code run unchanged; this is how the direction and replay
    properties are tested without paying for a node per case.
    """
    client_socket, server_socket = socket.socketpair()
    holder: dict[str, p2p.Session] = {}

    def server_side() -> None:
        holder["session"] = p2p.handshake_server(server_socket, p2p.NodeKey.generate())

    thread = threading.Thread(target=server_side, daemon=True)
    thread.start()
    try:
        client_session = p2p.handshake_client(client_socket, p2p.NodeKey.generate())
        thread.join(timeout=10.0)
        assert "session" in holder, "the server side of the handshake did not complete"
        return client_socket, server_socket, client_session, holder["session"]
    except BaseException:
        client_socket.close()
        server_socket.close()
        raise


def close_pair(client_socket, server_socket):
    for connection in (client_socket, server_socket):
        try:
            connection.close()
        except OSError:
            pass


# ------------------------------------------ 1. a passive observer cannot read


def test_a_passive_observer_cannot_read_a_message_or_even_its_type(tmp_path):
    """The N-3 done-when, stated directly: capture the exact bytes a session writes.

    The captured bytes are what `Session.send` puts on the wire. The distinctive marker in the
    message body and the message ``type`` must not appear in them, and they must not be the
    old plaintext frame with an extra field -- the whole body is encrypted under the session
    key, so an observer cannot even tell which message kinds are flowing.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            message = {"type": "hello", "note": MARKER}
            captured = session.seal(message)  # exactly what Session.send writes

            assert MARKER.encode() not in captured, "the message body is readable on the wire"
            assert b'"type"' not in captured, "the message type is readable on the wire"
            assert b"hello" not in captured, "the message type is readable on the wire"
            plaintext_frame = p2p.encode_frame(message)
            assert captured != plaintext_frame
            assert plaintext_frame[p2p.HEADER.size :] not in captured, (
                "the plaintext frame is embedded in the wire bytes"
            )

            # The framing must survive (a reader has to find frame boundaries), and the only
            # other cleartext metadata is the sequence number.
            (length,) = p2p.HEADER.unpack(captured[: p2p.HEADER.size])
            assert length == len(captured) - p2p.HEADER.size
            assert captured[p2p.HEADER.size : p2p.HEADER.size + p2p.SEQUENCE_BYTES] == (
                p2p.SEQUENCE.pack(1)
            )

            # And the honest peer still gets the exact message: confidentiality did not cost
            # the content.
            connection.sendall(captured)
            assert session.receive()["type"] == "hello"
    finally:
        server.stop()


def test_the_two_directions_use_different_keys():
    """The same message, first frame of each direction: different bytes.

    If both directions shared a key (or a nonce space), a captured request could be reflected
    back as an authentic reply. They must not be identical, and each side must decrypt the
    other's real frame.
    """
    client_socket, server_socket, client, server = session_pair()
    try:
        message = {"type": "hello", "note": "same-message-in-both-directions"}
        from_client = client.seal(message)
        from_server = server.seal(message)

        assert from_client != from_server, "both directions produced identical ciphertext"
        assert from_client[4:12] == from_server[4:12] == p2p.SEQUENCE.pack(1)

        server_socket.sendall(from_server)
        assert client.receive() == message
        client_socket.sendall(from_client)
        assert server.receive() == message
    finally:
        close_pair(client_socket, server_socket)


# ------------------------------------------------------- 2. replay, cross-session


def test_a_frame_captured_from_one_session_is_refused_in_another(tmp_path):
    """The audit's "into a second node" replay, now against an encrypted frame.

    The bytes were made by a real handshake and would pass the sequence check of any fresh
    session (every session's first frame is sequence 1), so only the per-session key and the
    transcript-bound associated data can refuse them -- and they do, on the same node and on a
    second node.
    """
    first = node(tmp_path, "first")
    second = node(tmp_path, "second")
    first_server, first_address = serve(first)
    second_server, second_address = serve(second)
    try:
        with open_client(first_address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            captured = session.seal({"type": "hello", "note": MARKER})
            connection.sendall(captured)
            assert session.receive()["type"] == "hello"

        for address in (first_address, second_address):
            with open_client(address) as connection:
                fresh = p2p.handshake_client(connection, p2p.NodeKey.generate())
                connection.sendall(captured)
                with pytest.raises(p2p.PeerError, match="authentication|refused"):
                    fresh.receive()
    finally:
        first_server.stop()
        second_server.stop()


def test_a_frame_captured_from_one_direction_is_refused_in_the_other():
    """Reflection: a valid server->client frame is not a valid client->server frame."""
    client_socket, server_socket, client, server = session_pair()
    try:
        captured = server.seal({"type": "hello", "note": MARKER})
        client_socket.sendall(captured)  # reflect the server's own frame back at it
        with pytest.raises(p2p.PeerError, match="authentication|replayed|cleartext"):
            server.receive()
    finally:
        close_pair(client_socket, server_socket)


def test_a_frame_captured_within_a_session_is_refused_when_replayed(tmp_path):
    """A duplicate of a *valid* frame in the same session is refused by the counter.

    The replay is refused before any decryption is attempted: the failure is the sequence
    number, which the receiver compares against the next expected value.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            captured = session.seal({"type": "hello"})
            connection.sendall(captured)
            assert session.receive()["type"] == "hello"

            connection.sendall(captured)  # the replay
            with pytest.raises(p2p.PeerError, match="replayed|reordered|refused"):
                session.receive()
    finally:
        server.stop()


def test_a_cleartext_v3_frame_cannot_be_injected_into_a_v5_session(tmp_path):
    """An attacker cannot get plaintext business JSON accepted by a current (v5) session.

    Before N-3 the post-handshake format *was* cleartext JSON plus a MAC; a v5 receiver must
    refuse those bytes rather than try to interpret them as ciphertext.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            connection.sendall(
                p2p.encode_frame({"type": "hello", "note": MARKER, "seq": 1, "mac": "00" * 32})
            )
            with pytest.raises(p2p.PeerError, match="cleartext|refused"):
                session.receive()
    finally:
        server.stop()


# --------------------------------------------------------- 3. honest exchange


def test_an_honest_exchange_works_in_both_directions():
    """The control: several messages each way, sealed and opened by the real code."""
    client_socket, server_socket, client, server = session_pair()
    try:
        for round_number in range(3):
            client_socket.sendall(
                client.seal({"type": "hello", "round": round_number, "note": MARKER})
            )
            request = server.receive()
            assert request == {"type": "hello", "round": round_number, "note": MARKER}

            server_socket.sendall(
                server.seal({"type": "reply", "round": round_number, "note": MARKER})
            )
            assert client.receive() == {
                "type": "reply",
                "round": round_number,
                "note": MARKER,
            }
    finally:
        close_pair(client_socket, server_socket)


def test_two_nodes_still_sync_over_the_encrypted_transport(tmp_path):
    """An end-to-end control through the real node and socket code, not just the sessions.

    A wire change that broke sync would pass every confidentiality and replay test above and
    be a total failure; this is the same control the earlier transport changes were held to.
    """
    import dataclasses
    import time as clock

    from radix_testnet.chain import Block

    def mine_empty(listening_node):
        chain = listening_node.chain
        when = max(int(clock.time()), chain.tip.timestamp + 1)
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

    first = node(tmp_path, "first")
    second = node(tmp_path, "second")
    first_server, first_address = serve(first)
    second_server, _second_address = serve(second)
    try:
        first.peers = [f"127.0.0.1:{second_server.port}"]
        block = mine_empty(first)
        # PLAN N-8: relaying is asynchronous by default; this test asks for the blocking form
        # because it asserts delivery at a point in time.
        results = first.broadcast_block(block, wait=True)
        assert list(results.values()) == ["ok"], results
        assert second.chain.height == 1
        assert second.chain.tip.block_hash() == block.block_hash()

        # Both are on the same tip, so a pull from the peer is an honest, encrypted exchange
        # that legitimately declines to adopt anything (the control is that it completed).
        outcome = second.sync_from(first_address)
        assert outcome["adopted"] is False, outcome
        assert second.chain.tip.block_hash() == block.block_hash()
    finally:
        first_server.stop()
        second_server.stop()


# ------------------------------------------------- 4. the version bump, by name


def test_protocol_3_is_refused_by_name_at_both_ends(tmp_path):
    """The wire change is loud: an older peer is refused with the version in the reason.

    Both ends decide the mismatch in the handshake, before any session frame is parsed, so a
    mixed deployment gets an explicit "upgrade both nodes" instead of a JSON parse error on
    ciphertext. PLAN N-10 bumped the current protocol to 5 (headers-first sync), so v3 and v4
    are both refused now; this test pins the current number and the v3 refusal text.
    """
    assert p2p.PROTOCOL_VERSION == 5, "a protocol bump must edit this test too"

    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        v3_hello = {
            "type": "p2p.client",
            "proto": 3,
            "kex": p2p.HYBRID_KEX,
            "identity": p2p.NodeKey.generate().public_hex,
            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
            "mlkem": p2p.kem_ephemeral_public(p2p.new_kem_ephemeral()).hex(),
            "nonce": (b"\x42" * p2p.NONCE_BYTES).hex(),
        }
        with open_client(address) as connection:
            connection.sendall(p2p.encode_frame(v3_hello, p2p.HANDSHAKE_MAX))
            refusal = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
        assert refusal["type"] == "p2p.refused", refusal
        assert "protocol 3" in refusal["reason"], refusal
        assert "v3" in refusal["reason"], refusal

        # The same node still completes an honest v5 handshake: the refusal is the version,
        # not a broken listener.
        assert p2p.Peer.parse(address).call({"type": "hello"})["type"] == "hello"
    finally:
        server.stop()

    # The client end refuses a server that answers with protocol 3, symmetrically.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    v3_address = f"127.0.0.1:{listener.getsockname()[1]}"

    def v3_server() -> None:
        try:
            connection, _address = listener.accept()
            with connection:
                p2p.read_frame(connection, p2p.HANDSHAKE_MAX)  # the client's p2p.client
                connection.sendall(
                    p2p.encode_frame(
                        {
                            "type": "p2p.server",
                            "proto": 3,
                            "kex": p2p.HYBRID_KEX,
                            "identity": p2p.NodeKey.generate().public_hex,
                            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
                            "kem_ciphertext": (b"\x11" * p2p.MLKEM_CIPHERTEXT_BYTES).hex(),
                            "nonce": (b"\x43" * p2p.NONCE_BYTES).hex(),
                            "signature": "00" * p2p.ED25519_SIGNATURE_BYTES,
                        },
                        p2p.HANDSHAKE_MAX,
                    )
                )
        except (OSError, p2p.PeerError):
            pass

    thread = threading.Thread(target=v3_server, daemon=True)
    thread.start()
    try:
        with pytest.raises(p2p.PeerError, match="protocol 3|v3"):
            p2p.Peer.parse(v3_address, timeout=5.0).call({"type": "hello"})
    finally:
        listener.close()
        thread.join(timeout=5.0)
