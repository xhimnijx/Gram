"""PLAN C-14: post-quantum transport key exchange (X25519 + ML-KEM-768).

THE CLAIM UNDER TEST. Before C-14 the handshake agreed its session key with X25519 alone,
so an adversary who recorded a handshake today could recover the session key with a future
quantum computer -- and the project claims to be post-quantum at the network layer. Protocol
version 3 replaces that with a hybrid exchange: X25519 concat ML-KEM-768, run through the
same HKDF-SHA256 the handshake already used, salted with the signed transcript. The session
key is secret if *either* primitive holds.

What the tests pin, in order:

1. ML-KEM-768 is genuinely available from the installed dependency (no compile, no
   hand-rolled stand-in), and the exact classes and sizes used are stated.
2. The control: a real handshake completes and two real nodes still sync a mined chain.
3. The hybrid really binds *both* shares: changing either the X25519 secret or the ML-KEM
   secret changes the derived session keys (a combiner over only one would fail this).
4. A classical-only peer is refused at BOTH ends -- explicitly in the server's hello check
   and in the client's reply check -- and a v2 peer is refused like v1 was.
5. The KEM ciphertext is authenticated by the transcript: tampering with it on the wire
   fails the handshake at the signature check rather than deriving a different key. The
   client's ML-KEM public key is bound the same way.
6. The new handshake frames fit inside the pre-authentication cap (`HANDSHAKE_MAX`), and
   the KEM material's lengths are checked exactly on arrival.

NEGATIVE-RESULT CONTINGENCY: if this environment had no usable ML-KEM, the first test would
fail and the honest report would be "not possible with this dependency". It was checked
before writing a line of protocol: `cryptography` 50.0.2 exposes
`cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey` /
`MLKEM768PublicKey` natively (bundled OpenSSL 4.0.3, `backend.mlkem_supported() is True`,
no compile step). Nothing here is faked or vendored.
"""

import dataclasses
import json
import secrets
import socket
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)

from radix_testnet import p2p
from radix_testnet.chain import Block, TARGET_INTERVAL
from radix_testnet.node import Node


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


def raw_exchange(address, frame):
    """Send one handshake frame and read one framed reply, with no handshake library."""
    with open_client(address) as connection:
        connection.sendall(p2p.encode_frame(frame, p2p.HANDSHAKE_MAX))
        return p2p.read_frame(connection, p2p.HANDSHAKE_MAX)


def mine_empty(listening_node, timestamp=None):
    """An empty block mined the way the chain mines one (as in the two-node suite)."""
    chain = listening_node.chain
    when = (
        max(int(time.time()), chain.tip.timestamp + 1) if timestamp is None else timestamp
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


def hello_frame(**overrides):
    """A syntactically valid v3 client hello, so each test breaks exactly one thing."""
    frame = {
        "type": "p2p.client",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": p2p.NodeKey.generate().public_hex,
        "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
        "mlkem": p2p.kem_ephemeral_public(p2p.new_kem_ephemeral()).hex(),
        "nonce": secrets.token_bytes(p2p.NONCE_BYTES).hex(),
    }
    frame.update(overrides)
    return frame


def transcript_kwargs():
    """The exact transcript inputs, with distinguishable fixed values."""
    return {
        "client_identity": b"\x01" * 32,
        "server_identity": b"\x02" * 32,
        "client_ephemeral": b"\x03" * 32,
        "server_ephemeral": b"\x04" * 32,
        "client_nonce": b"\x05" * 32,
        "server_nonce": b"\x06" * 32,
        "client_mlkem_public": b"\x07" * p2p.MLKEM_PUBLIC_BYTES,
        "server_mlkem_ciphertext": b"\x08" * p2p.MLKEM_CIPHERTEXT_BYTES,
    }


class FakeServer:
    """A one-shot fake server that answers the first p2p.client frame with ``build``."""

    def __init__(self, build):
        self._build = build
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.address = f"127.0.0.1:{self._listener.getsockname()[1]}"
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            connection, _address = self._listener.accept()
            with connection:
                hello = p2p.read_frame(connection, p2p.HANDSHAKE_MAX)
                reply = self._build(hello)
                if reply is not None:
                    connection.sendall(p2p.encode_frame(reply, p2p.HANDSHAKE_MAX))
        except (OSError, p2p.PeerError):
            pass

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc_info):
        self._listener.close()
        self._thread.join(timeout=5.0)
        return False


class FramingRelay:
    """A one-shot TCP relay that can rewrite every handshake frame in either direction.

    Only the handshake is relayed field-by-field; that is everything these tests need, and
    re-encoding a handshake frame is exactly what an on-path attacker is free to do (the
    frames before the session are not MAC-protected -- the transcript is).
    """

    def __init__(self, upstream, mutate):
        host, _, port = upstream.rpartition(":")
        self._upstream = (host, int(port))
        self._mutate = mutate
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.address = f"127.0.0.1:{self._listener.getsockname()[1]}"
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            client, _address = self._listener.accept()
        except OSError:
            return
        try:
            server = socket.create_connection(self._upstream, timeout=10.0)
            server.settimeout(10.0)
        except OSError:
            client.close()
            return
        directions = (
            ("client->server", client, server),
            ("server->client", server, client),
        )
        workers = [
            threading.Thread(target=self._copy, args=(direction, source, sink), daemon=True)
            for direction, source, sink in directions
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10.0)
        for connection in (client, server):
            try:
                connection.close()
            except OSError:
                pass

    def _copy(self, direction, source, sink):
        try:
            while True:
                header = p2p._read_exactly(source, p2p.HEADER.size)
                (length,) = p2p.HEADER.unpack(header)
                body = p2p._read_exactly(source, length)
                frame = json.loads(body.decode("utf-8"))
                changed = self._mutate(direction, frame)
                if changed is not None:
                    frame = changed
                payload = json.dumps(frame, separators=(",", ":")).encode("utf-8")
                sink.sendall(p2p.HEADER.pack(len(payload)) + payload)
        except (OSError, p2p.PeerError, ValueError):
            return

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc_info):
        self._listener.close()
        self._thread.join(timeout=5.0)
        return False


def flip_hex_byte(value: str, position: int = 0) -> str:
    """Flip one bit of a hex field, preserving its length."""
    raw = bytearray.fromhex(value)
    raw[position] ^= 0x01
    return bytes(raw).hex()


# --------------------------------- 1. the primitive is really there, natively


def test_ml_kem_768_is_available_natively_with_the_expected_classes_and_sizes():
    """The negative-result check, stated as a positive: the dependency provides ML-KEM.

    Classes used (no hand-rolled construction, no vendoring):
    ``cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey`` and
    ``MLKEM768PublicKey`` from ``cryptography`` 50.0.2. FIPS 203 ML-KEM-768 sizes:
    1,184-byte public key, 1,088-byte ciphertext, 32-byte shared secret, 64-byte private
    key seed. ``backend.mlkem_supported()`` is True with the wheel's bundled OpenSSL 4.0.3,
    so there is no compile step and no optional provider to enable.
    """
    from cryptography.hazmat.backends.openssl.backend import backend

    assert backend.mlkem_supported(), (
        "ML-KEM is not usable in this cryptography build; C-14 cannot be implemented "
        "honestly against this dependency"
    )

    private_key = MLKEM768PrivateKey.generate()
    public_key = private_key.public_key()
    assert isinstance(public_key, MLKEM768PublicKey)
    assert len(private_key.private_bytes_raw()) == 64
    assert len(public_key.public_bytes_raw()) == p2p.MLKEM_PUBLIC_BYTES == 1184

    # This cryptography version's API returns (shared secret, ciphertext) -- stated here
    # because a reversed unpack is the kind of mistake that would silently break the hybrid.
    shared_secret, ciphertext = public_key.encapsulate()
    assert len(ciphertext) == p2p.MLKEM_CIPHERTEXT_BYTES == 1088
    assert len(shared_secret) == p2p.MLKEM_SHARED_SECRET_BYTES == 32
    assert private_key.decapsulate(ciphertext) == shared_secret

    # And the module helpers agree with the primitive rather than hiding it.
    local_public = p2p.kem_ephemeral_public(private_key)
    assert local_public == public_key.public_bytes_raw()
    helper_shared, helper_ciphertext = p2p.kem_encapsulate(local_public)
    assert len(helper_ciphertext) == 1088
    assert p2p.kem_decapsulate(private_key, helper_ciphertext) == helper_shared


def test_the_hybrid_exchange_uses_the_one_hkdf_with_both_shares():
    """The session key is HKDF over X25519 || ML-KEM, so *either* share changes it.

    This is the property a combiner over only one primitive would silently lose: the base
    derivation is deterministic, changing either 32-byte share yields different keys, and
    changing the transcript salt yields different keys. If ML-KEM or X25519 were decorative
    (fed nowhere), one of these assertions would fail.
    """
    transcript = p2p.handshake_transcript(**transcript_kwargs())
    x25519_share = b"\x11" * p2p.X25519_SHARED_SECRET_BYTES
    mlkem_share = b"\x22" * p2p.MLKEM_SHARED_SECRET_BYTES

    combined = p2p.hybrid_shared_secret(x25519_share, mlkem_share)
    assert len(combined) == p2p.HYBRID_SHARED_SECRET_BYTES == 64
    assert combined == x25519_share + mlkem_share
    # Order is part of the construction, not an accident of which side concatenated first.
    assert combined != p2p.hybrid_shared_secret(mlkem_share, x25519_share)

    base = p2p._session_keys(combined, transcript)
    assert len(base) == 2 and base[0] != base[1], "the two directions must not share a key"
    assert base == p2p._session_keys(combined, transcript), "derivation is deterministic"

    changed_x25519 = p2p._session_keys(
        p2p.hybrid_shared_secret(b"\x12" * 32, mlkem_share), transcript
    )
    changed_mlkem = p2p._session_keys(
        p2p.hybrid_shared_secret(x25519_share, b"\x23" * 32), transcript
    )
    changed_transcript = p2p._session_keys(
        combined, p2p.handshake_transcript(**{**transcript_kwargs(), "server_nonce": b"\x09" * 32})
    )
    assert changed_x25519 != base, "the X25519 share is not bound into the session key"
    assert changed_mlkem != base, "the ML-KEM share is not bound into the session key"
    assert changed_transcript != base, "the transcript is not used as the HKDF salt"


def test_the_transcript_binds_both_kem_values():
    """The signed transcript covers the ML-KEM public key and ciphertext exactly.

    The end-to-end tamper test below shows the handshake fails; this pins the mechanism
    directly, including that the two KEM values are distinct inputs (not, say, both hashed
    under one field where one could be dropped).
    """
    baseline = p2p.handshake_transcript(**transcript_kwargs())

    def changed(name, value):
        return p2p.handshake_transcript(**{**transcript_kwargs(), name: value})

    assert changed("client_mlkem_public", b"\x17" * p2p.MLKEM_PUBLIC_BYTES) != baseline
    assert changed("server_mlkem_ciphertext", b"\x18" * p2p.MLKEM_CIPHERTEXT_BYTES) != baseline
    assert changed("client_ephemeral", b"\x19" * 32) != baseline
    assert changed("server_nonce", b"\x1a" * 32) != baseline
    assert changed("server_identity", b"\x1b" * 32) != baseline


# ---------------------------------------------------------- 2. the control


def test_a_hybrid_handshake_completes_and_the_session_authenticates(tmp_path):
    """The control: a real listener, the real client, a real authenticated request.

    Without this, every refusal below could be a broken handshake rather than a refusal.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        with open_client(address) as connection:
            session = p2p.handshake_client(connection, p2p.NodeKey.generate())
            assert session.peer_identity == listening_node.p2p_key.public
            reply = session.request({"type": "hello"})
            assert reply["type"] == "hello"
            # A second request proves the per-direction counters advanced under keys that
            # were derived from *both* shares of the hybrid exchange.
            assert session.request({"type": "hello"})["type"] == "hello"
    finally:
        server.stop()


def test_two_nodes_still_sync_end_to_end_over_the_hybrid_transport(tmp_path):
    """The end-to-end control: two real nodes still exchange blocks over protocol v3.

    A wire change that no longer syncs the network would satisfy every refusal test and be
    a total failure. This also keeps an allowlist in play on the catching-up node, so the
    identity work from N-2 is still enforced on top of the new key exchange.
    """
    first = node(tmp_path, "first")
    second = node(tmp_path, "second")
    first_server, first_address = serve(first)
    second_server, _second_address = serve(second)
    try:
        first.peers = [f"127.0.0.1:{second_server.port}"]
        stamp = first.chain.tip.timestamp
        for _index in range(3):
            stamp += TARGET_INTERVAL
            block = mine_empty(first, timestamp=stamp)
            # PLAN N-8: relay is asynchronous by default; this test asks for the blocking form.
            results = first.broadcast_block(block, wait=True)
            assert list(results.values()) == ["ok"], results
        assert first.chain.height == 3
        assert second.chain.height == 3
        assert second.chain.tip.block_hash() == first.chain.tip.block_hash()

        third = node(tmp_path, "third")
        third.p2p_trust = p2p.TrustPolicy({first.p2p_key})
        outcome = third.sync_from(first_address)
        assert outcome["adopted"] is True
        assert third.chain.tip.block_hash() == first.chain.tip.block_hash()
    finally:
        first_server.stop()
        second_server.stop()


# ------------------------------- 3. no downgrade, at both ends


@pytest.mark.parametrize(
    "kex",
    [
        "x25519",  # a classical-only peer, explicitly offering classical
        "x25519-mlkem768-classical",  # a near-miss suite name is not silently accepted
        None,  # a v3-shaped peer that does not state a suite at all
    ],
)
def test_a_classical_only_peer_is_refused_by_the_server(tmp_path, kex):
    """The server refuses anything but the hybrid suite at the hello stage, before signing.

    The refusal is unsigned (`p2p.refused`), so a classical-only peer cannot even obtain a
    node-signed byte, let alone a session.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        frame = hello_frame()
        if kex is None:
            frame.pop("kex")
        else:
            frame["kex"] = kex
        refusal = raw_exchange(address, frame)
        assert refusal["type"] == "p2p.refused", refusal
        assert "downgrade" in refusal["reason"].lower(), refusal
        assert "classical" in refusal["reason"].lower(), refusal
        assert "signature" not in refusal, refusal
    finally:
        server.stop()


def test_a_classical_only_server_is_refused_by_the_client():
    """The client refuses a reply that does not offer the hybrid suite, symmetrically.

    The fake reply is otherwise well-formed (v3, a claimed identity, an ephemeral key), so
    only the missing hybrid offer causes the refusal. It never reaches the signature check.
    """
    def classical_reply(hello):
        return {
            "type": "p2p.server",
            "proto": p2p.PROTOCOL_VERSION,
            "kex": "x25519",
            "identity": p2p.NodeKey.generate().public_hex,
            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
            "nonce": secrets.token_bytes(p2p.NONCE_BYTES).hex(),
            "signature": "00" * p2p.ED25519_SIGNATURE_BYTES,
        }

    with FakeServer(classical_reply) as fake:
        connection = open_client(fake.address)
        try:
            with pytest.raises(p2p.PeerError, match="downgrade|classical"):
                p2p.handshake_client(connection, p2p.NodeKey.generate())
        finally:
            connection.close()


def test_a_v2_peer_is_refused_like_v1_was(tmp_path):
    """The wire change announced loudly: protocol 2 is refused, exactly as v1 is.

    Both ends check the protocol before anything else, and the refusal names the retired
    version, so an operator with a mixed deployment gets told what to do.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        v2_hello = {
            "type": "p2p.client",
            "proto": 2,  # the classical X25519-only handshake
            "identity": p2p.NodeKey.generate().public_hex,
            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
            "nonce": secrets.token_bytes(p2p.NONCE_BYTES).hex(),
        }
        refusal = raw_exchange(address, v2_hello)
        assert refusal["type"] == "p2p.refused", refusal
        assert "downgrade" in refusal["reason"].lower(), refusal
        assert "v1 and v2" in refusal["reason"], refusal
    finally:
        server.stop()

    def v2_reply(hello):
        return {
            "type": "p2p.server",
            "proto": 2,
            "identity": p2p.NodeKey.generate().public_hex,
            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
            "nonce": secrets.token_bytes(p2p.NONCE_BYTES).hex(),
            "signature": "00" * p2p.ED25519_SIGNATURE_BYTES,
        }

    with FakeServer(v2_reply) as fake:
        connection = open_client(fake.address)
        try:
            with pytest.raises(p2p.PeerError, match="downgrade|v1 and v2"):
                p2p.handshake_client(connection, p2p.NodeKey.generate())
        finally:
            connection.close()


# ------------------- 4. the KEM material is authenticated by the transcript


@pytest.mark.parametrize(
    ("direction", "field", "frame_type"),
    [
        ("server->client", "kem_ciphertext", "p2p.server"),
        ("client->server", "mlkem", "p2p.client"),
    ],
)
def test_tampering_with_the_kem_material_fails_the_handshake(
    tmp_path, direction, field, frame_type
):
    """An on-path attacker rewriting the ML-KEM ciphertext (or public key) is caught.

    The transcript both Ed25519 signatures cover includes the client's ML-KEM public key
    and the server's ciphertext. Flipping one bit of either value on the wire therefore
    changes the transcript and a signature check fails -- it cannot silently produce a
    different session key. The signature is what authenticates the KEM material.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)

    def tamper(stream_direction, frame):
        if stream_direction == direction and frame.get("type") == frame_type:
            frame[field] = flip_hex_byte(frame[field])
            return frame
        return None

    relay = FramingRelay(address, tamper)
    try:
        with relay:
            connection = open_client(relay.address)
            try:
                # Whichever side notices first, the Ed25519 check over the transcript is
                # what fails: "did not prove possession of it".
                with pytest.raises(p2p.PeerError, match="prove possession|did not prove"):
                    p2p.handshake_client(connection, p2p.NodeKey.generate())
            finally:
                connection.close()
    finally:
        server.stop()


def test_a_modified_kem_ciphertext_cannot_be_made_to_derive_the_same_keys():
    """The transcript-level statement of the tamper test, without sockets.

    Two handshakes that differ only in the ciphertext have different transcripts and
    therefore different HKDF salts, even if an attacker could force the same pair of raw
    shared secrets. That is why tampering fails *before* a key can be derived.
    """
    kwargs = transcript_kwargs()
    original = p2p.handshake_transcript(**kwargs)
    flipped = bytearray(kwargs["server_mlkem_ciphertext"])
    flipped[0] ^= 0x01
    tampered = p2p.handshake_transcript(
        **{**kwargs, "server_mlkem_ciphertext": bytes(flipped)}
    )
    assert original != tampered


# ------------------------- 5. explicit sizes and the pre-authentication cap


def test_the_handshake_frames_fit_the_pre_authentication_cap():
    """Bound the new wire sizes explicitly instead of discovering them from the length prefix.

    Measured with the production frame encoder: the hybrid client hello is ~2.67 KiB and
    the welcome ~2.63 KiB, comfortably inside the 8 KiB pre-authentication cap. The two
    Ed25519 signatures (128 hex characters each) are already inside those numbers: the
    server's signature in the welcome, the client's in the ~168-byte finish frame. More
    than 5 KiB of the cap remains even for the largest handshake frame.
    """
    hello = {
        "type": "p2p.client",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": "00" * p2p.ED25519_PUBLIC_BYTES,
        "ephemeral": "00" * p2p.X25519_PUBLIC_BYTES,
        "mlkem": "00" * p2p.MLKEM_PUBLIC_BYTES,
        "nonce": "00" * p2p.NONCE_BYTES,
    }
    welcome = {
        "type": "p2p.server",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": "00" * p2p.ED25519_PUBLIC_BYTES,
        "ephemeral": "00" * p2p.X25519_PUBLIC_BYTES,
        "kem_ciphertext": "00" * p2p.MLKEM_CIPHERTEXT_BYTES,
        "nonce": "00" * p2p.NONCE_BYTES,
        "signature": "00" * p2p.ED25519_SIGNATURE_BYTES,
    }
    finish = {"type": "p2p.finish", "signature": "00" * p2p.ED25519_SIGNATURE_BYTES}

    hello_size = len(p2p.encode_frame(hello, p2p.HANDSHAKE_MAX))
    welcome_size = len(p2p.encode_frame(welcome, p2p.HANDSHAKE_MAX))
    finish_size = len(p2p.encode_frame(finish, p2p.HANDSHAKE_MAX))
    assert hello_size < p2p.HANDSHAKE_MAX
    assert welcome_size < p2p.HANDSHAKE_MAX
    assert finish_size < p2p.HANDSHAKE_MAX
    # The ML-KEM public key is the largest single field; the cap has to accommodate it.
    assert p2p.HANDSHAKE_MAX - max(hello_size, welcome_size) > 4 * 1024
    # The cap is not widened to hide the new material, and the finish frame stays tiny.
    assert p2p.HANDSHAKE_MAX == 8 * 1024
    assert finish_size < 512


def test_the_kem_material_lengths_are_checked_exactly_on_arrival(tmp_path):
    """ML-KEM lengths are protocol constants: a peer cannot announce a different size.

    The ciphertext is not sized from the length prefix; a welcome whose ciphertext is one
    byte short is refused before any key derivation, and a hello whose public key is the
    wrong length is refused by the server.
    """
    listening_node = node(tmp_path)
    server, address = serve(listening_node)
    try:
        short_key = hello_frame(mlkem="00" * (p2p.MLKEM_PUBLIC_BYTES - 1))
        refusal = raw_exchange(address, short_key)
        assert refusal["type"] == "p2p.refused", refusal
        assert "1184" in refusal["reason"], refusal
    finally:
        server.stop()

    def short_ciphertext(hello):
        return {
            "type": "p2p.server",
            "proto": p2p.PROTOCOL_VERSION,
            "kex": p2p.HYBRID_KEX,
            "identity": p2p.NodeKey.generate().public_hex,
            "ephemeral": p2p.ephemeral_public(p2p.new_ephemeral()).hex(),
            "kem_ciphertext": "00" * (p2p.MLKEM_CIPHERTEXT_BYTES - 1),
            "nonce": secrets.token_bytes(p2p.NONCE_BYTES).hex(),
            "signature": "00" * p2p.ED25519_SIGNATURE_BYTES,
        }

    with FakeServer(short_ciphertext) as fake:
        connection = open_client(fake.address)
        try:
            with pytest.raises(p2p.PeerError, match="1088|ciphertext"):
                p2p.handshake_client(connection, p2p.NodeKey.generate())
        finally:
            connection.close()
