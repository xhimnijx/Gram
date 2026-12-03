"""Generate the executable wire-protocol vectors in `docs/vectors/wire-v5.json`.

Every value here is produced by the **current implementation** of the protocol-5 transport
(`radix_testnet/p2p.py` for the crypto/framing, `radix_testnet/node.py` for the message set),
except one deliberately opaque ML-KEM-768 encapsulation whose randomness cannot be replayed.
The second implementation in `wire/js/` recomputes every vector from the inputs stored beside
it using only Node.js; `tests/test_wire_protocol.py` re-derives the Python side and runs that
checker. A protocol change that is not reflected here fails a test rather than silently
invalidating `docs/WIRE-PROTOCOL.md`.

    python experiments/wire_vectors.py            # rewrite the JSON (new ML-KEM ciphertext)
    python experiments/wire_vectors.py --check    # fail if the committed JSON is stale

`--check` mode re-uses the committed ML-KEM ciphertext (validating that it still decapsulates
to the recorded secret) so that the rest of the file is deterministic.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import socket
import sys
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

from radix_testnet import p2p  # noqa: E402

OUTPUT = ROOT / "docs" / "vectors" / "wire-v5.json"
VERSION = 1

#: Deterministic key material for the whole vector file. Everything except the ML-KEM
#: encapsulation is a pure function of these values, so a second implementation can recompute
#: it without trusting this generator.
CLIENT_IDENTITY_SEED = bytes.fromhex("11" * 32)
SERVER_IDENTITY_SEED = bytes.fromhex("22" * 32)
CLIENT_X25519_SEED = bytes.fromhex("33" * 32)
SERVER_X25519_SEED = bytes.fromhex("44" * 32)
MLKEM_SEED = bytes.fromhex("55" * 64)
CLIENT_NONCE = bytes.fromhex("66" * 32)
SERVER_NONCE = bytes.fromhex("77" * 32)
BLOCK_HASH_1 = bytes.fromhex("a1" * 32)
BLOCK_HASH_2 = bytes.fromhex("a2" * 32)
TX_ID_1 = bytes.fromhex("b1" * 32)


# --------------------------------------------------------------------- helpers


def hexed(value: bytes) -> str:
    return bytes(value).hex()


def unhex(text: str) -> bytes:
    return bytes.fromhex(text)


def identity(seed: bytes) -> p2p.NodeKey:
    return p2p.NodeKey.from_seed(seed)


def x25519_public(seed: bytes) -> bytes:
    return p2p.ephemeral_public(X25519PrivateKey.from_private_bytes(seed))


def mlkem_public(seed: bytes) -> bytes:
    return p2p.kem_ephemeral_public(MLKEM768PrivateKey.from_seed_bytes(seed))


def mlkem_private(seed: bytes) -> MLKEM768PrivateKey:
    return MLKEM768PrivateKey.from_seed_bytes(seed)


def refusal_from_client_hello(hello: dict) -> dict:
    """Run the real server handshake against one client hello on a socketpair; return the
    exact unsigned cleartext refusal frame the server would send (`p2p.Server._handle`)."""
    client_socket, server_socket = socket.socketpair()
    outcome: dict[str, str] = {}

    def server_side() -> None:
        try:
            p2p.handshake_server(server_socket, identity(SERVER_IDENTITY_SEED), p2p.OPEN)
        except p2p.PeerError as error:
            outcome["error"] = str(error)
        finally:
            try:
                server_socket.close()
            except OSError:
                pass

    thread = threading.Thread(target=server_side, daemon=True)
    thread.start()
    try:
        p2p._send_exactly(client_socket, p2p.encode_frame(hello, p2p.HANDSHAKE_MAX))
        try:
            outcome["reply"] = p2p.read_frame(client_socket, p2p.HANDSHAKE_MAX)
        except (p2p.PeerError, OSError):
            outcome["reply"] = None
    finally:
        try:
            client_socket.close()
        except OSError:
            pass
        thread.join(timeout=5.0)
    reason = outcome.get("error")
    if reason is None:  # pragma: no cover - the caller asked for a refusal
        raise RuntimeError(f"the server did not refuse {hello!r}")
    # `p2p.Server` sends exactly this after catching the PeerError (see Server._handle).
    frame = p2p.encode_frame({"type": "p2p.refused", "reason": reason}, p2p.HANDSHAKE_MAX)
    return {"type": "p2p.refused", "reason": reason, "frame_hex": hexed(frame)}


def client_refusal(server_reply: dict) -> str:
    """Run the real client handshake against a socketpair whose server sends `server_reply`;
    return the text of the PeerError the client raises."""
    client_socket, server_socket = socket.socketpair()
    outcome: dict[str, str] = {}

    def server_side() -> None:
        try:
            p2p.read_frame(server_socket, p2p.HANDSHAKE_MAX)  # the client hello
            p2p._send_exactly(
                server_socket, p2p.encode_frame(server_reply, p2p.HANDSHAKE_MAX)
            )
        except (p2p.PeerError, OSError):
            pass
        finally:
            try:
                server_socket.close()
            except OSError:
                pass

    thread = threading.Thread(target=server_side, daemon=True)
    thread.start()
    try:
        p2p.handshake_client(client_socket, identity(CLIENT_IDENTITY_SEED))
    except p2p.PeerError as error:
        outcome["error"] = str(error)
    finally:
        try:
            client_socket.close()
        except OSError:
            pass
        thread.join(timeout=5.0)
    if "error" not in outcome:  # pragma: no cover - the caller asked for a refusal
        raise RuntimeError(f"the client accepted {server_reply!r}")
    return outcome["error"]


# ------------------------------------------------------------------- sections


def constants() -> dict:
    return {
        "protocol_version": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "protocol_string": f"radix-p2p/{p2p.PROTOCOL_VERSION}",
        "length_prefix": "u32be, counts the payload after the prefix, excludes itself",
        "handshake_length_limit": p2p.HANDSHAKE_MAX,
        "max_message": p2p.MAX_MESSAGE,
        "sequence_bytes": p2p.SEQUENCE_BYTES,
        "aead_nonce_bytes": p2p.AEAD_NONCE_BYTES,
        "aead_tag_bytes": p2p.AEAD_TAG_BYTES,
        "aead_key_bytes": p2p.AEAD_KEY_BYTES,
        "frame_overhead": p2p.FRAME_OVERHEAD,
        "inventory_hash_bytes": p2p.INVENTORY_HASH_BYTES,
        "inv_max_blocks": p2p.INV_MAX_BLOCKS,
        "inv_max_txs": p2p.INV_MAX_TXS,
        "getdata_max_blocks": p2p.GETDATA_MAX_BLOCKS,
        "getdata_max_txs": p2p.GETDATA_MAX_TXS,
        "getdata_max_bytes": p2p.GETDATA_MAX_BYTES,
        "mempool_sync_max": p2p.MEMPOOL_SYNC_MAX,
        "sync_header_max": p2p.SYNC_HEADER_MAX,
        "sync_max_headers": p2p.SYNC_MAX_HEADERS,
        "sync_max_header_batches": p2p.SYNC_MAX_HEADER_BATCHES,
        "sync_max_body_rounds": p2p.SYNC_MAX_BODY_ROUNDS,
        "sync_timeout_seconds": p2p.SYNC_TIMEOUT,
        "getchain_max_blocks": p2p.GETCHAIN_MAX_BLOCKS,
        "getchain_max_bytes": p2p.GETCHAIN_MAX_BYTES,
        "checkpoint_max_bytes": p2p.CHECKPOINT_MAX_BYTES,
        "gossip_timeout_seconds": p2p.GOSSIP_TIMEOUT,
        "gossip_verify_timeout_seconds": p2p.GOSSIP_VERIFY_TIMEOUT,
        "ed25519_public_bytes": p2p.ED25519_PUBLIC_BYTES,
        "ed25519_signature_bytes": p2p.ED25519_SIGNATURE_BYTES,
        "x25519_public_bytes": p2p.X25519_PUBLIC_BYTES,
        "x25519_shared_secret_bytes": p2p.X25519_SHARED_SECRET_BYTES,
        "nonce_bytes": p2p.NONCE_BYTES,
        "mlkem_public_bytes": p2p.MLKEM_PUBLIC_BYTES,
        "mlkem_ciphertext_bytes": p2p.MLKEM_CIPHERTEXT_BYTES,
        "mlkem_shared_secret_bytes": p2p.MLKEM_SHARED_SECRET_BYTES,
        "hybrid_shared_secret_bytes": p2p.HYBRID_SHARED_SECRET_BYTES,
        "max_header_coinbase_bytes": p2p.MAX_HEADER_COINBASE_BYTES,
    }


def domain_separators() -> dict:
    labels = {
        "transcript": p2p._HANDSHAKE_TAG,
        "client_auth": p2p._CLIENT_AUTH_LABEL,
        "server_auth": p2p._SERVER_AUTH_LABEL,
        "session_info_c2s": p2p._SESSION_INFO_CLIENT,
        "session_info_s2c": p2p._SESSION_INFO_SERVER,
        "frame_aad": p2p._FRAME_AAD_TAG,
    }
    return {
        name: {"ascii": value.decode("ascii").replace("\x00", "\\0"), "hex": hexed(value)}
        for name, value in labels.items()
    }


def crypto_section(mlkem_vector: dict) -> dict:
    """The deterministic key-exchange / KDF vectors (ML-KEM encapsulation excepted)."""
    client_private = X25519PrivateKey.from_private_bytes(CLIENT_X25519_SEED)
    server_private = X25519PrivateKey.from_private_bytes(SERVER_X25519_SEED)
    x_shared = client_private.exchange(
        p2p.X25519PublicKey.from_public_bytes(x25519_public(SERVER_X25519_SEED))
    )
    mlkem_shared = unhex(mlkem_vector["shared_secret_hex"])
    hybrid = p2p.hybrid_shared_secret(x_shared, mlkem_shared)
    transcript = handshake_section(mlkem_vector)["transcript"]["transcript_hex"]
    c2s, s2c = p2p._session_keys(hybrid, unhex(transcript))
    return {
        "x25519": {
            "private_seed_hex": hexed(CLIENT_X25519_SEED),
            "public_hex": hexed(x25519_public(CLIENT_X25519_SEED)),
            "peer_private_seed_hex": hexed(SERVER_X25519_SEED),
            "peer_public_hex": hexed(x25519_public(SERVER_X25519_SEED)),
            "shared_secret_hex": hexed(x_shared),
            "note": "X25519 over the raw 32-byte keys; the shared secret is the first half of "
                    "the hybrid secret (the protocol order is X25519 || ML-KEM).",
        },
        "mlkem768": mlkem_vector,
        "hybrid_shared_secret_hex": hexed(hybrid),
        "session_keys": {
            "transcript_hex": transcript,
            "client_to_server_hex": hexed(c2s),
            "server_to_client_hex": hexed(s2c),
            "note": "HKDF-SHA256, salt = transcript, IKM = hybrid shared secret, info = "
                    "'radix/p2p/c2s/v5' and 'radix/p2p/s2c/v5', length 32.",
        },
    }


def build_mlkem_vector(committed: dict | None) -> dict:
    """The one non-replayable vector: ML-KEM-768 encapsulation randomness.

    In `--check` mode the committed ciphertext is re-used and validated (decapsulate with the
    deterministic private key must return the recorded secret), so the rest of the file is
    reproducible. In write mode a fresh encapsulation is generated.
    """
    public = mlkem_public(MLKEM_SEED)
    if committed is not None:
        ciphertext = unhex(committed["ciphertext_hex"])
        shared = mlkem_private(MLKEM_SEED).decapsulate(ciphertext)
        if hexed(shared) != committed["shared_secret_hex"]:
            raise SystemExit(
                "the committed ML-KEM vector no longer decapsulates to its recorded secret"
            )
        if committed.get("public_key_hex") != hexed(public):
            raise SystemExit("the committed ML-KEM public key does not match its seed")
    else:
        shared, ciphertext = p2p.kem_encapsulate(public)
    return {
        "seed_hex": hexed(MLKEM_SEED),
        "public_key_hex": hexed(public),
        "ciphertext_hex": hexed(ciphertext),
        "shared_secret_hex": hexed(shared),
        "note": (
            "FIPS 203 ML-KEM-768. The client owns the key pair (seed -> public key, 1184 "
            "bytes on the wire); the server encapsulates to it and sends the 1088-byte "
            "ciphertext. Encapsulation randomness is not replayable, so this one vector was "
            "generated once and is validated on --check rather than regenerated."
        ),
    }


def handshake_section(mlkem_vector: dict) -> dict:
    client_key = identity(CLIENT_IDENTITY_SEED)
    server_key = identity(SERVER_IDENTITY_SEED)
    client_ephemeral = x25519_public(CLIENT_X25519_SEED)
    server_ephemeral = x25519_public(SERVER_X25519_SEED)
    client_mlkem_public = unhex(mlkem_vector["public_key_hex"])
    kem_ciphertext = unhex(mlkem_vector["ciphertext_hex"])
    transcript = p2p.handshake_transcript(
        client_identity=client_key.public,
        server_identity=server_key.public,
        client_ephemeral=client_ephemeral,
        server_ephemeral=server_ephemeral,
        client_nonce=CLIENT_NONCE,
        server_nonce=SERVER_NONCE,
        client_mlkem_public=client_mlkem_public,
        server_mlkem_ciphertext=kem_ciphertext,
    )
    client_signature = client_key.sign(p2p.client_auth_message(transcript))
    server_signature = server_key.sign(p2p.server_auth_message(transcript))
    client_hello = {
        "type": "p2p.client",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": client_key.public_hex,
        "ephemeral": hexed(client_ephemeral),
        "mlkem": hexed(client_mlkem_public),
        "nonce": hexed(CLIENT_NONCE),
    }
    server_welcome = {
        "type": "p2p.server",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": server_key.public_hex,
        "ephemeral": hexed(server_ephemeral),
        "kem_ciphertext": hexed(kem_ciphertext),
        "nonce": hexed(SERVER_NONCE),
        "signature": hexed(server_signature),
    }
    finish = {"type": "p2p.finish", "signature": hexed(client_signature)}
    return {
        "identities": {
            "client_seed_hex": hexed(CLIENT_IDENTITY_SEED),
            "client_public_hex": client_key.public_hex,
            "server_seed_hex": hexed(SERVER_IDENTITY_SEED),
            "server_public_hex": server_key.public_hex,
        },
        "transcript": {
            "inputs": {
                "client_identity_hex": client_key.public_hex,
                "server_identity_hex": server_key.public_hex,
                "client_ephemeral_hex": hexed(client_ephemeral),
                "server_ephemeral_hex": hexed(server_ephemeral),
                "client_nonce_hex": hexed(CLIENT_NONCE),
                "server_nonce_hex": hexed(SERVER_NONCE),
                "client_mlkem_public_hex": hexed(client_mlkem_public),
                "server_mlkem_ciphertext_hex": hexed(kem_ciphertext),
            },
            "transcript_hex": hexed(transcript),
        },
        "auth_messages": {
            "client_hex": hexed(p2p.client_auth_message(transcript)),
            "server_hex": hexed(p2p.server_auth_message(transcript)),
            "note": "ed25519 signature input: role label || transcript (no length prefix).",
        },
        "signatures": {
            "client_signature_hex": hexed(client_signature),
            "server_signature_hex": hexed(server_signature),
            "note": "Ed25519 is deterministic, so these are reproducible from the seeds.",
        },
        "messages": {
            "client_hello": client_hello,
            "server_welcome": server_welcome,
            "finish": finish,
        },
        "frames": {
            "client_hello_hex": hexed(p2p.encode_frame(client_hello, p2p.HANDSHAKE_MAX)),
            "server_welcome_hex": hexed(p2p.encode_frame(server_welcome, p2p.HANDSHAKE_MAX)),
            "finish_hex": hexed(p2p.encode_frame(finish, p2p.HANDSHAKE_MAX)),
            "note": "A reference cleartext encoding (4-byte BE length | UTF-8 JSON). Receivers "
                    "MUST accept any JSON object with these fields; the exact JSON bytes are "
                    "not protocol.",
        },
    }


def aead_section(handshake: dict, crypto: dict) -> dict:
    transcript = unhex(handshake["transcript"]["transcript_hex"])
    key = unhex(crypto["session_keys"]["client_to_server_hex"])
    reverse_key = unhex(crypto["session_keys"]["server_to_client_hex"])
    messages = [
        ("hello", 1, {"type": "hello"}),
        ("getmempool", 2, {"type": "getmempool"}),
        (
            "inv",
            3,
            {
                "type": "inv",
                "blocks": [hexed(BLOCK_HASH_1), hexed(BLOCK_HASH_2)],
                "txs": [hexed(TX_ID_1)],
            },
        ),
        ("getheaders", 4, {"type": "getheaders", "start": 1, "count": p2p.SYNC_HEADER_MAX}),
    ]
    frames = []
    for name, sequence, message in messages:
        frames.append(
            {
                "name": name,
                "direction": "client_to_server",
                "key_hex": hexed(key),
                "transcript_hex": hexed(transcript),
                "sequence": sequence,
                "message": message,
                "frame_hex": hexed(p2p._seal_frame(key, transcript, sequence, message)),
            }
        )
    # Same first message in the other direction: different key, so the bytes must differ.
    frames.append(
        {
            "name": "hello_server_to_client",
            "direction": "server_to_client",
            "key_hex": hexed(reverse_key),
            "transcript_hex": hexed(transcript),
            "sequence": 1,
            "message": {"type": "hello"},
            "frame_hex": hexed(p2p._seal_frame(reverse_key, transcript, 1, {"type": "hello"})),
        }
    )

    first_frame = unhex(frames[0]["frame_hex"])
    tampered = bytearray(first_frame)
    tampered[-1] ^= 0xFF
    first_payload = first_frame[4:]
    second_payload = unhex(frames[1]["frame_hex"])[4:]
    cleartext_payload = p2p.encode_frame(
        {"type": "hello", "note": "a protocol 1-3 frame was cleartext JSON"}
    )[4:]
    rejections = [
        {
            "name": "tampered_tag",
            "kind": "open",
            "key_hex": hexed(key),
            "transcript_hex": hexed(transcript),
            "sequence": 1,
            "ciphertext_hex": hexed(bytes(tampered)[4 + p2p.SEQUENCE_BYTES :]),
            "expected": "authentication",
        },
        {
            "name": "wrong_key",
            "kind": "open",
            "key_hex": "00" * p2p.AEAD_KEY_BYTES,
            "transcript_hex": hexed(transcript),
            "sequence": 1,
            "ciphertext_hex": hexed(first_payload[p2p.SEQUENCE_BYTES :]),
            "expected": "authentication",
        },
        {
            "name": "wrong_session_transcript",
            "kind": "open",
            "key_hex": hexed(key),
            "transcript_hex": "00" * 32,
            "sequence": 1,
            "ciphertext_hex": hexed(first_payload[p2p.SEQUENCE_BYTES :]),
            "expected": "authentication",
        },
        {
            "name": "sequence_number_out_of_order",
            "kind": "receive",
            "key_hex": hexed(key),
            "transcript_hex": hexed(transcript),
            "expected_sequence": 2,
            "payload_hex": hexed(first_payload),  # first frame, seq 1, where 2 is expected
            "expected": "sequence",
        },
        {
            "name": "replayed_sequence",
            "kind": "receive",
            "key_hex": hexed(key),
            "transcript_hex": hexed(transcript),
            "expected_sequence": 3,
            "payload_hex": hexed(second_payload),  # second frame, seq 2, after 2 was consumed
            "expected": "sequence",
        },
        {
            "name": "cleartext_frame",
            "kind": "receive",
            "key_hex": hexed(key),
            "transcript_hex": hexed(transcript),
            "expected_sequence": 1,
            "payload_hex": hexed(cleartext_payload),
            "expected": "cleartext",
        },
        {
            "name": "too_short",
            "kind": "receive",
            "key_hex": hexed(key),
            "transcript_hex": hexed(transcript),
            "expected_sequence": 1,
            "payload_hex": "00" * (p2p.FRAME_OVERHEAD - 1),
            "expected": "short",
        },
    ]

    transcript = unhex(handshake["transcript"]["transcript_hex"])
    nonces = [
        {
            "sequence": sequence,
            "sequence_hex": f"{sequence:016x}",
            "nonce_hex": hexed(p2p._frame_nonce(sequence)),
            "aad_hex": hexed(p2p._frame_aad(transcript, sequence)),
        }
        for sequence in (1, 2, 255, 256, 0x0102030405060708)
    ]
    return {
        "nonces": nonces,
        "frames": frames,
        "rejections": rejections,
        "note": "A session frame is: 4-byte BE length | 8-byte BE sequence | AES-256-GCM "
                "ciphertext | 16-byte tag. The length counts the sequence and the ciphertext, "
                "not the length prefix. The nonce is the 12-byte BE counter; the AAD is "
                "'radix/p2p/frame/v5\\0' || transcript || 8-byte BE sequence.",
    }


def header_section() -> dict:
    wire = {
        "version": 1,
        "height": 7,
        "previous": "11" * 32,
        "anchor": "22" * 32,
        "nonce": 12_345,
        "timestamp": 1_700_000_000,
        "target": 1_125_899_906_842_624,
        "coinbase": "",
        "transaction_root": "33" * 32,
        "state_root": "44" * 32,
    }
    fields = p2p.decode_header(wire)
    hash_input = (
        fields["version"].to_bytes(2, "little")
        + fields["height"].to_bytes(8, "little")
        + fields["previous"]
        + fields["anchor"]
        + fields["nonce"].to_bytes(8, "little")
        + fields["timestamp"].to_bytes(8, "little")
        + fields["target"].to_bytes(8, "little")
        + fields["coinbase"]
        + fields["transaction_root"]
        + fields["state_root"]
    )
    rejections = [
        {"name": "previous_not_32_bytes", "wire": {**wire, "previous": "11" * 31}},
        {"name": "previous_not_hex", "wire": {**wire, "previous": "zz" * 32}},
        {"name": "version_not_int", "wire": {**wire, "version": "1"}},
        {"name": "negative_height", "wire": {**wire, "height": -1}},
        {"name": "coinbase_over_limit", "wire": {**wire, "coinbase": "00" * (p2p.MAX_HEADER_COINBASE_BYTES + 1)}},
        {"name": "missing_transaction_root", "wire": {key: value for key, value in wire.items() if key != "transaction_root"}},
    ]
    evidence = []
    for rejection in rejections:
        try:
            p2p.decode_header(rejection["wire"])
        except p2p.PeerError:
            evidence.append(rejection)
        else:  # pragma: no cover - the generator's own sanity check
            raise RuntimeError(f"{rejection['name']} was accepted by the header decoder")
    return {
        "wire": wire,
        "hash_input_hex": hexed(hash_input),
        "hash_hex": hexed(p2p.header_hash(fields)),
        "rejections": evidence,
        "note": "Header wire dicts are JSON; the JSON integer types and hex encodings are "
                "protocol, the field order is not. The hash input is the consensus header "
                "layout, little-endian, with the coinbase not length-prefixed.",
    }


def inventory_section() -> dict:
    def decode(message: dict, field: str, limit: int) -> dict:
        return {
            "message": message,
            "field": field,
            "limit": limit,
            "decoded_hex": [hexed(item) for item in p2p.decode_inventory(message, field, limit)],
        }

    valid = [
        decode({"blocks": [hexed(BLOCK_HASH_1), hexed(BLOCK_HASH_2)]}, "blocks", p2p.INV_MAX_BLOCKS),
        decode({"txs": [hexed(TX_ID_1)]}, "txs", p2p.INV_MAX_TXS),
        decode({}, "blocks", p2p.INV_MAX_BLOCKS),
    ]
    rejections = []
    for name, message, field, limit in (
        ("not_a_list", {"blocks": "not-a-list"}, "blocks", p2p.INV_MAX_BLOCKS),
        ("over_limit", {"blocks": [hexed(BLOCK_HASH_1)] * (p2p.INV_MAX_BLOCKS + 1)}, "blocks", p2p.INV_MAX_BLOCKS),
        ("not_hex", {"txs": ["zz" * 32]}, "txs", p2p.INV_MAX_TXS),
        ("wrong_length", {"txs": ["00" * 31]}, "txs", p2p.INV_MAX_TXS),
        ("not_a_string", {"txs": [7]}, "txs", p2p.INV_MAX_TXS),
    ):
        try:
            p2p.decode_inventory(message, field, limit)
        except p2p.PeerError:
            rejections.append({"name": name, "message": message, "field": field, "limit": limit})
        else:  # pragma: no cover - the generator's own sanity check
            raise RuntimeError(f"{name} was accepted by the inventory decoder")
    return {
        "encode": {
            "input": [hexed(BLOCK_HASH_1), hexed(TX_ID_1)],
            "output": p2p.encode_inventory([BLOCK_HASH_1, TX_ID_1]),
            "note": "Inventory names are lowercase hex on the wire; encoding a raw 32-byte id "
                    "or its hex string produces the same list.",
        },
        "decode_valid": valid,
        "decode_rejections": rejections,
    }


def version_negotiation_section() -> dict:
    #: What each refusal MUST say, so the vector pins readability and the version name without
    #: pinning every byte of diagnostic prose (the exact reason is also stored, but a client
    #: must not parse it beyond these unambiguous tokens).
    must_contain = {
        "v3_client_hello": ["protocol 3", "v3", "v4", "upgrade both nodes"],
        "v4_client_hello": ["protocol 4", "v4", "upgrade both nodes"],
        "v2_client_hello": ["protocol 2", "v2", "upgrade both nodes"],
        "missing_proto": ["protocol None", "upgrade both nodes"],
        "proto_is_a_string": ["protocol '5'", "upgrade both nodes"],
        "classical_x25519_kex": ["x25519", "no downgrade path", "ML-KEM-768"],
        "wrong_first_frame_type": ["p2p.client", "first frame", "hello"],
    }
    refused = []
    for name, hello in (
        (
            "v3_client_hello",
            {"type": "p2p.client", "proto": 3},
        ),
        (
            "v4_client_hello",
            {"type": "p2p.client", "proto": 4},
        ),
        (
            "v2_client_hello",
            {"type": "p2p.client", "proto": 2},
        ),
        (
            "missing_proto",
            {"type": "p2p.client"},
        ),
        (
            "proto_is_a_string",
            {"type": "p2p.client", "proto": "5"},
        ),
        (
            "classical_x25519_kex",
            {"type": "p2p.client", "proto": p2p.PROTOCOL_VERSION, "kex": "x25519"},
        ),
        (
            "wrong_first_frame_type",
            {"type": "hello"},
        ),
    ):
        result = refusal_from_client_hello(hello)
        result["name"] = name
        result["sent"] = hello
        result["cleartext"] = True
        result["signed"] = False
        result["must_contain"] = must_contain[name]
        refused.append(result)
    client_side = client_refusal(
        {
            "type": "p2p.server",
            "proto": 3,
            "kex": p2p.HYBRID_KEX,
            "identity": identity(SERVER_IDENTITY_SEED).public_hex,
            "ephemeral": hexed(x25519_public(SERVER_X25519_SEED)),
            "kem_ciphertext": "00" * p2p.MLKEM_CIPHERTEXT_BYTES,
            "nonce": hexed(SERVER_NONCE),
            "signature": "00" * p2p.ED25519_SIGNATURE_BYTES,
        }
    )
    return {
        "current": p2p.PROTOCOL_VERSION,
        "meaning": {
            "1": "retired shared-password transport; refused",
            "2": "retired classical-X25519-only handshake + MAC frames; refused",
            "3": "retired node-key handshake with cleartext MAC frames; refused",
            "4": "retired hybrid handshake + AES-256-GCM frames + inventory relay; refused",
            "5": "current: hybrid handshake, AES-256-GCM frames, inventory relay, "
                 "headers-first bounded sync",
        },
        "server_refusals": refused,
        "client_refuses_server_v3": {"raised": client_side},
        "note": "A pre-handshake refusal is an UNSIGNED CLEARTEXT frame: 4-byte BE length, "
                "then UTF-8 JSON {\"type\":\"p2p.refused\",\"reason\":...}. It is never "
                "signed (the peer has proved nothing yet) and must be readable by a peer that "
                "does not speak this version. There is no downgrade path.",
    }


def messages_section() -> list[dict]:
    return [
        {
            "type": "hello",
            "direction": "request",
            "request_fields": {
                "listen": "optional host:port; the requester's own listening address, for "
                          "address gossip (PLAN N-6). Malformed values are ignored",
            },
            "reply_type": "hello",
            "reply_fields": {
                "height": "non-negative integer, this node's chain height",
                "work": "integer, cumulative work of this node's chain",
                "tip": "64 lowercase hex characters: this node's tip block hash",
                "genesis": "64 lowercase hex characters: genesis block hash",
                "listen": "host:port string, this node's own listening address, or empty "
                          "string when it has no listener (PLAN N-6)",
            },
            "bounds": "none beyond MAX_MESSAGE; extra request fields are ignored",
        },
        {
            "type": "getchain",
            "direction": "request",
            "request_fields": {},
            "reply_type": "chain",
            "reply_fields": {
                "blocks": "list of block wire objects, genesis first",
                "height": "integer, the node's chain height",
            },
            "bounds": f"refused by name (error, naming getheaders) when blocks beyond genesis "
                      f"> {p2p.GETCHAIN_MAX_BLOCKS} or serialised block bytes > "
                      f"{p2p.GETCHAIN_MAX_BYTES}",
        },
        {
            "type": "getheaders",
            "direction": "request",
            "request_fields": {
                "start": "integer height >= 0; the server treats 0 as 1 (genesis is not served)",
                "count": f"integer 1..{p2p.SYNC_HEADER_MAX}; defaults to {p2p.SYNC_HEADER_MAX}",
            },
            "reply_type": "headers",
            "reply_fields": {
                "headers": f"list of header wire objects, at most {p2p.SYNC_HEADER_MAX}",
                "height": "integer, the peer's tip height",
                "more": "boolean, whether headers exist after this batch",
            },
            "bounds": f"over-limit count is refused by name; an empty list means no headers at "
                      f"or after start",
        },
        {
            "type": "getcheckpoint",
            "direction": "request",
            "request_fields": {},
            "reply_type": "checkpoint",
            "reply_fields": {
                "checkpoint": "checkpoint state object, or null",
                "height": "integer, the checkpoint's height (or the node's height when null)",
                "reason": "string, present when checkpoint is null",
                "size_bytes": "integer, present when checkpoint is non-null",
            },
            "bounds": f"the state is refused (null + reason) above "
                      f"{p2p.CHECKPOINT_MAX_BYTES} bytes; it is never chunked",
        },
        {
            "type": "getpeers",
            "direction": "request",
            "request_fields": {},
            "reply_type": "peers",
            "reply_fields": {
                "peers": "list of host:port strings this node is configured with (the "
                         "pre-N-6 field, kept so a protocol-5 peer still learns them)",
                "addrs": "list of <= 64 address records: {address: host:port, last_seen: "
                         "unix seconds or null, last_success: unix seconds or null}, "
                         "bucket-diverse, only addresses this node has reached (PLAN N-6)",
            },
            "bounds": "an over-limit or malformed `addrs` list is refused by name; addresses "
                      "are gossip candidates, never authority",
        },
        {
            "type": "inv",
            "direction": "request (announcer -> receiver)",
            "request_fields": {
                "blocks": f"list of <= {p2p.INV_MAX_BLOCKS} 64-hex block hashes",
                "txs": f"list of <= {p2p.INV_MAX_TXS} 64-hex transaction ids",
            },
            "reply_type": "getdata",
            "reply_fields": {
                "blocks": f"list of <= {p2p.GETDATA_MAX_BLOCKS} 64-hex block hashes the receiver "
                          f"lacks",
                "txs": f"list of <= {p2p.GETDATA_MAX_TXS} 64-hex transaction ids the receiver "
                       f"lacks",
            },
            "bounds": "over-limit lists are refused by name; nothing is remembered pending a "
                      "body",
        },
        {
            "type": "getmempool",
            "direction": "request",
            "request_fields": {},
            "reply_type": "mempool",
            "reply_fields": {
                "height": "integer, the peer's chain height",
                "txs": f"list of <= {p2p.MEMPOOL_SYNC_MAX} pending transaction ids (64 hex)",
                "truncated": "boolean, whether the peer has more pending ids than it sent",
            },
            "bounds": f"at most {p2p.MEMPOOL_SYNC_MAX} ids per reply",
        },
        {
            "type": "getdata",
            "direction": "request (pull) or reply to inv",
            "request_fields": {
                "blocks": f"pull: list of <= {p2p.GETDATA_MAX_BLOCKS} integer block HEIGHTS; "
                          f"reply to inv: list of 64-hex block HASHES (a push request the "
                          f"announcer answers itself)",
                "txs": f"list of <= {p2p.GETDATA_MAX_TXS} 64-hex transaction ids",
            },
            "reply_type": "data",
            "reply_fields": {
                "blocks": "list of block wire objects (block-body pull)",
                "txs": "list of transaction payload objects (mempool pull)",
                "missing": "list of heights or ids that could not be served, same element type "
                           "as the request",
            },
            "bounds": f"a pull mixing blocks and txs is refused by name; bodies are capped at "
                      f"{p2p.GETDATA_MAX_BYTES} bytes, the rest is named in missing",
        },
        {
            "type": "data",
            "direction": "reply only",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {},
            "bounds": "sent only by the responder; a data frame arriving as a request is an "
                      "unknown-type error",
        },
        {
            "type": "chain",
            "direction": "reply only (to getchain)",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {
                "blocks": "list of block wire objects, genesis first",
                "height": "integer, the node's chain height",
            },
            "bounds": "see getchain; bounded by GETCHAIN_MAX_BLOCKS and GETCHAIN_MAX_BYTES",
        },
        {
            "type": "headers",
            "direction": "reply only (to getheaders)",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {
                "headers": "list of header wire objects",
                "height": "integer, the peer's tip height",
                "more": "boolean",
            },
            "bounds": f"at most {p2p.SYNC_HEADER_MAX} headers",
        },
        {
            "type": "checkpoint",
            "direction": "reply only (to getcheckpoint)",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {
                "checkpoint": "checkpoint state object or null",
                "height": "integer",
                "reason": "string, present when checkpoint is null",
                "size_bytes": "integer, present when checkpoint is non-null",
            },
            "bounds": f"state above {p2p.CHECKPOINT_MAX_BYTES} bytes is null + reason",
        },
        {
            "type": "peers",
            "direction": "reply only (to getpeers)",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {
                "peers": "list of host:port strings",
                "addrs": "list of address records (see getpeers)",
            },
            "bounds": f"at most {p2p.DISCOVERY_MAX_ADDRESSES} address records",
        },
        {
            "type": "mempool",
            "direction": "reply only (to getmempool)",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {
                "height": "integer",
                "txs": "list of pending transaction ids (64 hex)",
                "truncated": "boolean",
            },
            "bounds": f"at most {p2p.MEMPOOL_SYNC_MAX} ids",
        },
        {
            "type": "block",
            "direction": "request (push)",
            "request_fields": {
                "block": "block wire object",
                "hash": "optional 64-hex block hash; when present it MUST equal the hash of "
                        "the block sent",
            },
            "reply_type": "ok",
            "reply_fields": {
                "height": "integer, the node's chain height after the decision",
                "known": "boolean, present and true when the block was already held",
            },
            "bounds": "block payload validity is a consensus rule (docs/CONSENSUS-SPEC.md); "
                      "the reply may be error with a reason",
        },
        {
            "type": "tx",
            "direction": "request (push)",
            "request_fields": {"payload": "transaction payload object (envelope v5)"},
            "reply_type": "ok",
            "reply_fields": {
                "known": "boolean, present and true when the transaction was already held",
                "id": "16-hex-character short transaction id, present when newly admitted",
            },
            "bounds": "transaction validity is a consensus rule; the reply may be error",
        },
        {
            "type": "error",
            "direction": "reply only",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {
                "reason": "human-readable string; the literal substring 'retry shortly' is the "
                          "documented backpressure signal"
            },
            "bounds": "the session remains usable after a business error",
        },
        {
            "type": "ok",
            "direction": "reply only",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {},
            "bounds": "acknowledgement of a pushed body",
        },
        {
            "type": "p2p.refused",
            "direction": "reply only",
            "request_fields": {},
            "reply_type": None,
            "reply_fields": {"reason": "human-readable string; MUST NOT be parsed as a code"},
            "bounds": "cleartext and unsigned before the handshake; sealed like any other "
                      "frame after it; the peer then closes the connection",
        },
    ]


def not_specified() -> list[str]:
    return [
        "The JSON body has no canonical byte form: whitespace, member order and \\u escapes "
        "are free, and receivers MUST accept any valid JSON object. Only the field names, "
        "types and values are protocol.",
        "Error `reason` strings are diagnostic free text. The only reason substring a client "
        "may act on is 'retry shortly' (backpressure). Do not parse the rest.",
        "Block and transaction payload validity (proofs, ring references, amounts) is a "
        "consensus rule, not a p2p rule; see docs/CONSENSUS-SPEC.md. A p2p implementation "
        "that only needs hello/sync can move those objects without validating them.",
        "The checkpoint state schema and its signature rule are specified in "
        "docs/S-7-SIGNED-CHECKPOINTS.md and radix_testnet/checkpoint.py, not repeated here.",
        "Node policy limits (dedup windows, verification byte budgets, message rate limits, "
        "peer storage and eclipse-defence selection) are local policy, not wire protocol: "
        "they are documented in docs/N-6-DISCOVERY.md, docs/GOSSIP.md and "
        "docs/N-8-DOS-HARDENING.md and are not negotiated.",
        "Connection management (when to reconnect, backoff, peer selection) is left to the "
        "implementation. Address discovery is PLAN N-6: seeds and a persisted peer store are "
        "local node policy, and the only wire-visible parts are the optional `listen` field "
        "on hello and the bounded, bucket-diverse `addrs` records on a getpeers reply. There "
        "is no address-routing protocol beyond that single request/reply.",
        "Frame sizes, timing and direction are visible to an observer; there is no padding, "
        "no cover traffic and no rekey, so this is not traffic-analysis resistant.",
        "The 64-bit sequence number is never renegotiated or wrapped: a session that reaches "
        "2^64-1 frames must be replaced, not continued.",
        "JSON numbers larger than 2^53 (notably `work` and `target`) need arbitrary-precision "
        "or lossless JSON handling in languages whose native number is an IEEE double.",
        "The old protocol versions' wire details (1-4) are not specified: they are named only "
        "so a refusal can identify them, and reimplementing one is not supported.",
        "The node key file format, the listener address and the allowlist environment variable "
        "are deployment configuration; the wire sees only the resulting identity and policy.",
        "A session has no lifetime limit beyond the 64-bit frame counter; rekeying, connection "
        "rotation and reconnect/backoff policy are left to the implementation.",
    ]


# ---------------------------------------------------------------------- build


def build(committed: dict | None) -> dict:
    mlkem_vector = build_mlkem_vector(committed["crypto"]["mlkem768"] if committed else None)
    handshake = handshake_section(mlkem_vector)
    crypto = crypto_section(mlkem_vector)
    return {
        "version": VERSION,
        "generated_by": "experiments/wire_vectors.py",
        "protocol": {
            "name": "radix-p2p",
            "version": p2p.PROTOCOL_VERSION,
            "kex": p2p.HYBRID_KEX,
            "status": "normative wire vectors; see docs/WIRE-PROTOCOL.md",
        },
        "note": (
            "Self-describing vectors for the protocol-5 p2p wire format. Each section stores "
            "the inputs needed to recompute its outputs, so a second implementation can be "
            "checked without reading the generator. Only the ML-KEM-768 encapsulation is "
            "non-replayable (encapsulation randomness); --check validates it instead."
        ),
        "constants": constants(),
        "domain_separators": domain_separators(),
        "handshake": handshake,
        "crypto": crypto,
        "aead": aead_section(handshake, crypto),
        "header": header_section(),
        "inventory": inventory_section(),
        "version_negotiation": version_negotiation_section(),
        "messages": messages_section(),
        "not_specified": not_specified(),
    }


def serialise(data: dict) -> str:
    return json.dumps(data, indent=1, sort_keys=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare the committed vectors with what this code produces; fail if stale",
    )
    parser.add_argument("--json", dest="output", default=str(OUTPUT), help="output path")
    arguments = parser.parse_args(argv)
    output = pathlib.Path(arguments.output)

    committed = None
    if output.exists():
        committed = json.loads(output.read_text(encoding="utf-8"))
    data = build(committed)
    text = serialise(data)
    if arguments.check:
        if committed is None:
            print(f"{output} does not exist; run without --check to create it", file=sys.stderr)
            return 1
        current = output.read_text(encoding="utf-8")
        if current != text:
            print(
                f"{output} is stale: the code produces different vectors. Re-run "
                "`python experiments/wire_vectors.py` and review the diff.",
                file=sys.stderr,
            )
            return 1
        print(f"{output} is current ({len(text)} bytes)")
        return 0
    output.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {output} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
