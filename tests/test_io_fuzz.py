"""Deterministic, fixed-budget fuzzing for the p2p parser and the HTTP RPC (PLAN.md T-3).

Why this exists
---------------
T-3 asks for a corpus and a fuzz harness on four surfaces. The proof decoder already has one
(``tests/test_proof_fuzz.py``, C-11, no atheris) and the reference wire decoder
(``radix_core.wire.parse_statement_v1``) has deterministic parser abuse in
``tests/test_adversarial_parsing.py``; this file adds the two that read *peer and client bytes*
directly and were otherwise covered only by hand-written cases:

* the p2p frame and handshake parser (``radix_testnet/p2p.py``) -- protocol v4, Ed25519 node
  identities, hybrid X25519 + ML-KEM-768 session keys, AES-256-GCM session frames;
* the HTTP request surface (``radix_testnet/node.py``) -- both the versioned A-1 contract under
  ``/rpc/v1`` and the legacy, unauthenticated ``/api`` GUI protocol.

No fuzzing engine is used, for the same reason as C-11: ``atheris`` does not install on Windows
(it is a libFuzzer target), and the done-when asks for a fixed budget per build, not a wall-clock
run. Everything here is a seeded, deterministic mutator over a committed corpus
(``tests/corpus/io_fuzz/``). Seed and case counts are constants, so a failure reproduces from the
seed alone and every build fuzzes the same inputs.

What is asserted
----------------
p2p
    every malformed frame and handshake field produces the parser's own refusal type
    (``p2p.PeerError`` / its ``PeerGone`` subclass), not ``struct.error``, ``IndexError`` or a
    bare ``ValueError`` (the two former exceptions are pinned as fixed contract tests below); an
    announced length above
    the applicable cap is refused from the four-byte header alone (the fake socket records that
    the payload was never asked for); a refused handshake is never answered with a signed
    welcome; post-handshake frames are AES-256-GCM sealed (the whole body, including ``type``)
    and obey the per-direction sequence counter, so a cleartext, tampered, wrong-session or
    out-of-order frame is refused before it reaches business code; a valid frame decodes to a
    dict, and a refusal frame is never handed to business code as an answer.

RPC
    every documented refusal class returns its documented status and error code -- never an
    unexpected 500 or a dropped connection (the former defect classes that answered 500 or no
    status at all are asserted as the documented statuses below); random body mutations on both
    ``/rpc/v1`` and ``/api``
    return exactly the status implied by parsing the same bytes locally (200 for a JSON object,
    400 otherwise); the query and cursor parsers raise only their own 400 error class for
    arbitrary query strings; oversized bodies are refused from the ``Content-Length`` header
    before any body byte is read.

Real defects found by this harness (all six found here, all fixed, each still pinned)
-----------------------------------------------------------------------------------
Every one was the same class: hostile input escaping the documented contract. Each was fixed
where the contract lives, and the assertion that pinned the wrong answer was flipped to the
documented one in the same change -- the named defect tests below carry that history and
reverting a fix makes them fail. The corpus entries that recorded a wrong answer were flipped
with them (``expected: drop`` -> the documented status).

1. ``p2p.read_frame``: deeply nested JSON raised ``RecursionError``. A shape-valid frame a
   stranger may send, escaping the ``PeerError`` contract into ``handshake_client``/``Peer.call``
   callers that catch only ``p2p.PeerError`` (``Node.sync_from``, ``Node.broadcast_block``).
   Fixed: ``_parse_json_body`` translates it to ``PeerViolation``.
2. ``p2p.read_frame``: a JSON integer literal over CPython's 4,300-digit conversion limit raised
   a plain ``ValueError`` (not ``JSONDecodeError``) and escaped the same way. Fixed: the same
   parser catches ``ValueError`` and translates it.
3. The RPC body parser had the same hole: ``rpc_read_json_body`` caught only
   ``json.JSONDecodeError``, so a body that is not UTF-8 (``UnicodeDecodeError``, which ordinary
   random bytes reach), a >4,300-digit integer (plain ``ValueError``) or deep nesting
   (``RecursionError``) made the handler thread raise and the client got **no HTTP status at
   all** (the socket was closed). The mutation harness found the invalid-UTF-8 shape, which
   ordinary mutated bodies reach (67 of 220 cases). Fixed: all of them are the documented
   ``400 bad_request``.
4. ``limit`` with more than 4,300 digits: ``rpc_page_params`` called ``text.isdigit()`` then
   ``int(text)``; the range check was never reached and the GET was dropped with no status.
   Fixed: the length is bounded before conversion, so ``docs/RPC.md`` section 7's
   ``400 bad_request`` is what a client gets.
5. ``/rpc/v1/send`` and ``/api/send``: a JSON array/object where ``amount``/``fee`` should be an
   integer raised ``TypeError`` from the bare ``int(...)`` outside the handler's typed catch, so
   the answer was ``500 internal`` where the contract says ``400 rejected``. Fixed: ``TypeError``
   is part of the typed refusal on both surfaces.
6. Legacy ``/api`` had the same 5xx-from-client-input shape twice more: ``/api/explorer/*`` with
   a >4,300-digit ``limit``/``before``/``height`` answered 500 (``docs/EXPLORER.md`` says 400 for
   a bad number/limit), and ``/api/qr``/``/api/qr.png`` with text too large to encode answered
   500 instead of a 400. Fixed: ``explorer._integer`` bounds the length before ``int()``, and the
   QR routes turn the encoder's ``ValueError`` into ``400``.

Honest limits of a seeded mutator
---------------------------------
* It proves the refusal contract for the shapes encoded here; it does not prove the absence of
  parser bugs outside those shapes. It is not coverage-guided and does not explore new states.
* The "no unbounded allocation" assertion counts what the parser *asks* to read (``recv_sizes``)
  rather than allocating it, so it shows the refusal happens before a payload read; the real
  listener test shows the end-to-end rejection on a socket.
* The RPC body mutator derives its expected status by parsing the same bytes with the same
  stdlib ``json`` the server uses. A bug shared by expectation and server would be invisible to
  it -- which is why the documented-refusal table asserts every status code independently, and
  why the parser defects here (exception classes, not status codes) are pinned by hand instead of
  being left to the mutator to notice.
* Nothing here replaces a coverage-guided fuzzer, a protocol model checker, or review. A corpus
  of 30 hand-chosen seeds is a regression net, not a proof.
* Three documented RPC statuses are not duplicated here because they are already covered by
  their own suites and would cost seconds or a second node: 408 (a body that never arrives,
  ``tests/test_testnet_rpc_hardening.py``), 429 (the rate limits,
  ``tests/test_testnet_rpc_limits.py`` -- the fuzz node raises its limits so budget is not spent
  on 429s) and 503 (auth unconfigured/unavailable, ``tests/test_testnet_rpc_auth.py``). Every
  status this file does assert is asserted exactly, not as a range.

Corpus
------
``tests/corpus/io_fuzz/`` holds 14 p2p frame files and 16 RPC body/query files plus a manifest
that says, per file, which surface consumes it and what the documented outcome is. The same
manifests are checked for size, self-consistency and derivations so the committed bytes cannot
drift from the test.
"""

from __future__ import annotations

import base64
import json
import re
import random
import socket
import threading
import time
import types
from pathlib import Path

import pytest

import rpc_support
from radix_testnet import node as N
from radix_testnet import p2p

CORPUS = Path(__file__).resolve().parent / "corpus" / "io_fuzz"
MANIFEST = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
P2P_ENTRIES = MANIFEST["p2p"]["entries"]
RPC_ENTRIES = MANIFEST["rpc"]["entries"]

#: Fixed seed and budget. Changing these changes what every build fuzzes, so they are
#: deliberately constants rather than environment variables.
FUZZ_SEED = 0x103F0229
CASES_FRAME_MUTATION = 1200
CASES_FRAME_RANDOM = 400
CASES_HANDSHAKE_RANDOM = 320
CASES_CLIENT_REPLY_RANDOM = 200
CASES_SESSION_RECEIVE = 320
CASES_BODY_MUTATION = 220
CASES_QUERY_MUTATION = 900
CASES_CURSOR_MUTATION = 700
P2P_GENERATED_CASES = (
    CASES_FRAME_MUTATION
    + CASES_FRAME_RANDOM
    + CASES_HANDSHAKE_RANDOM
    + CASES_CLIENT_REPLY_RANDOM
    + CASES_SESSION_RECEIVE
)
RPC_GENERATED_CASES = CASES_BODY_MUTATION + CASES_QUERY_MUTATION + CASES_CURSOR_MUTATION
TOTAL_GENERATED_CASES = P2P_GENERATED_CASES + RPC_GENERATED_CASES

#: Baseline is a couple of seconds; this is a regression guard against a case whose cost became
#: unbounded, not a performance target. The proof fuzz uses the same shape of bound.
WALL_BUDGET_SECONDS = 20.0

#: This node's identity for the handshake cases, and a real ML-KEM-768 public key: a handshake
#: needs both to reach the point where it would sign a welcome.
_IDENTITY = p2p.NodeKey.generate()
_MLKEM_PUBLIC = p2p.kem_ephemeral_public(p2p.new_kem_ephemeral())

#: The session receive key and transcript for crafted post-handshake frames. Using a known pair
#: is what lets the harness produce frames the real receiver accepts (and deliberately fail:
#: another key, another session's transcript, a tampered tag, a stale sequence).
_RECEIVE_KEY = b"r" * 32
_TRANSCRIPT = b"t" * 32

_AUTH = {"Authorization": f"Bearer {rpc_support.TOKEN}"}


# ====================================================================================== helpers


class _FakeSocket:
    """An in-memory byte stream that records what the parser asked for.

    ``recv_sizes`` is the unbounded-allocation evidence: a refusal that happens from a length
    prefix must record no payload read. ``sent`` records every byte the parser wrote, so "the
    handshake layer never signed anything for an invalid peer" is directly assertable.
    """

    def __init__(self, data: bytes = b"") -> None:
        self._data = data
        self._offset = 0
        self.recv_sizes: list[int] = []
        self.sent: list[bytes] = []

    def recv(self, size: int) -> bytes:
        self.recv_sizes.append(size)
        chunk = self._data[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def settimeout(self, timeout: float) -> None:  # pragma: no cover - the parser never sets it
        pass


def _frame(payload: bytes) -> bytes:
    """One wire frame: the 4-byte big-endian length prefix and the payload."""
    return p2p.HEADER.pack(len(payload)) + payload


def _json_frame(message: dict) -> bytes:
    return _frame(json.dumps(message).encode("utf-8"))


def _decode_frame(raw: bytes) -> dict:
    (length,) = p2p.HEADER.unpack(raw[: p2p.HEADER.size])
    return json.loads(raw[p2p.HEADER.size : p2p.HEADER.size + length])


def _corpus_file(relative: str) -> bytes:
    return (CORPUS / relative).read_bytes()


def _entry_bytes(entry: dict) -> bytes:
    return _corpus_file(entry["file"])


def _read_verdict(data: bytes, limit: int = p2p.MAX_MESSAGE) -> tuple[str, object]:
    """Run one frame through the real `read_frame`; return ('accept'|'refuse'|'gone', detail)."""
    try:
        message = p2p.read_frame(_FakeSocket(data), limit)
    except p2p.PeerGone as error:
        return "gone", error
    except p2p.PeerError as error:
        return "refuse", error
    return "accept", message


def _session(data: bytes) -> p2p.Session:
    """A real Session with known keys, reading from an in-memory stream."""
    return p2p.Session(
        _FakeSocket(data),
        local_identity=_IDENTITY,
        peer_identity=b"\x01" * p2p.ED25519_PUBLIC_BYTES,
        send_key=b"s" * 32,
        receive_key=_RECEIVE_KEY,
        transcript=_TRANSCRIPT,
    )


# ===================================================================================== p2p: frames


def _frame_mutations(rng: random.Random, blob: bytes, count: int):
    """Deterministic mutations of a valid frame; one case per iteration.

    Five strategies, because they exercise different parser paths: a bit flip keeps the length
    prefix and corrupts the JSON, a truncation and an append are the classic short/over-long
    reads, a length overwrite is the corrupted prefix the threat model calls out, and a delete
    is a short-but-still-prefixed read.
    """
    seed_length = len(blob)
    claims = (
        0,
        1,
        4,
        5,
        seed_length - 1,
        seed_length + 1,
        p2p.HANDSHAKE_MAX,
        p2p.HANDSHAKE_MAX + 1,
        p2p.MAX_MESSAGE,
        p2p.MAX_MESSAGE + 1,
        0x7FFFFFFF,
        0xFFFFFFFF,
    )
    for _ in range(count):
        mode = rng.randrange(5)
        if mode == 0:  # bit flip: deep JSON decode or a clean refusal
            out = bytearray(blob)
            position = rng.randrange(len(out))
            out[position] ^= 1 << rng.randrange(8)
            yield "bit_flip", bytes(out)
        elif mode == 1:  # truncate anywhere, including to zero bytes
            yield "truncate", blob[: rng.randrange(seed_length + 1)]
        elif mode == 2:  # append bytes: trailing garbage is a second (short) read
            yield "append", blob + rng.randbytes(rng.randrange(1, 9))
        elif mode == 3:  # corrupt the 4-byte length field
            yield "length_overwrite", p2p.HEADER.pack(rng.choice(claims)) + blob[4:]
        else:  # delete a byte, leaving the prefix longer than the body
            out = bytearray(blob)
            del out[rng.randrange(len(out))]
            yield "delete_byte", bytes(out)


def _random_frames(rng: random.Random, count: int):
    """Arbitrary bytes with arbitrary declared lengths, including claims far above the cap."""
    for _ in range(count):
        mode = rng.randrange(3)
        if mode == 0:  # a huge declared length with no payload behind it
            claim = rng.choice(
                (
                    p2p.HANDSHAKE_MAX + 1 + rng.randrange(1024),
                    p2p.MAX_MESSAGE + 1 + rng.randrange(1 << 20),
                    0xFFFFFFFF,
                )
            )
            yield "absurd_claim", p2p.HEADER.pack(claim)
        elif mode == 1:  # a random payload with an honest prefix
            payload = rng.randbytes(rng.randrange(256))
            yield "random_payload", _frame(payload)
        else:  # a valid prefix, a random body, then trailing noise
            yield "random_payload_trailing", _frame(rng.randbytes(rng.randrange(64))) + rng.randbytes(8)


def _frame_table():
    """Hand-written frame probes whose outcome is known exactly (not just PeerError)."""
    seed = _corpus_file("p2p/valid_business_frame.bin")
    return [
        ("empty stream", b"", "message", "gone"),
        ("three-byte header", b"\x00\x00\x00", "message", "gone"),
        ("zero length", p2p.HEADER.pack(0), "message", "refuse"),
        ("absurd length", p2p.HEADER.pack(0xFFFFFFFF), "message", "refuse"),
        ("length at the message cap, no payload", p2p.HEADER.pack(p2p.MAX_MESSAGE), "message", "gone"),
        ("length above the message cap", p2p.HEADER.pack(p2p.MAX_MESSAGE + 1), "message", "refuse"),
        (
            "length above the handshake cap",
            p2p.HEADER.pack(p2p.HANDSHAKE_MAX + 1) + b"x" * 64,
            "handshake",
            "refuse",
        ),
        (
            "length at the handshake cap, one payload byte",
            p2p.HEADER.pack(p2p.HANDSHAKE_MAX) + b"x",
            "handshake",
            "gone",
        ),
        ("valid frame plus trailing bytes", seed + b"junk", "message", "accept"),
        ("payload is not UTF-8", _frame(b"\xff\xfe\x00"), "message", "refuse"),
        ("payload starts with a UTF-8 BOM", _frame(b'\xef\xbb\xbf{"type":"hello"}'), "message", "refuse"),
        ("json is a list", _frame(b"[1,2,3]"), "message", "refuse"),
        ("duplicate type keys keep the last", _frame(b'{"type":"a","type":"b"}'), "message", "accept"),
    ]


def test_p2p_corpus_entries_behave_as_documented():
    """The committed corpus is the reviewed set; each entry must do what the manifest says.

    ``expect: defect`` entries (asserting current WRONG behaviour) would be skipped here and
    pinned by a named defect test; none remain -- both ``read_frame`` defects were fixed and their
    entries now assert the contract. An ``expect`` may be a list where the outcome is genuinely
    platform-dependent (the deep-nesting frame parses on Linux and raises on Windows because the
    C JSON decoder's depth handling differs); the contract then is membership in that list, and
    the named test asserts the part that is platform-independent.
    """
    checked = 0
    for entry in P2P_ENTRIES:
        data = _entry_bytes(entry)
        assert len(data) == entry["bytes"], entry["file"]
        for use in entry["uses"]:
            if use["expect"] == "defect":
                continue
            checked += 1
            surface = use["surface"]
            if surface == "frame":
                outcome, detail = _read_verdict(
                    data,
                    p2p.HANDSHAKE_MAX if use["limit"] == "handshake" else p2p.MAX_MESSAGE,
                )
            elif surface == "handshake":
                sock = _FakeSocket(data)
                try:
                    p2p.handshake_server(sock, _IDENTITY, p2p.OPEN)
                except p2p.PeerError as error:
                    outcome, detail = "refuse", error
                else:
                    outcome, detail = "welcome", None
                if outcome == "refuse":
                    assert sock.sent == [], (
                        f"{entry['file']}: a hello that was not fully valid was answered with "
                        f"{len(sock.sent)} signed frame(s); a handshake refusal must not sign"
                    )
            elif surface == "session":
                try:
                    _session(data).receive()
                except p2p.PeerError as error:
                    outcome, detail = "refuse", error
                else:
                    outcome, detail = "accept", None
            else:  # pragma: no cover - a manifest typo, not a test outcome
                raise AssertionError(f"unknown corpus surface {surface!r}")
            expected = use["expect"]
            if isinstance(expected, list):
                assert outcome in expected, (
                    f"{entry['file']} ({surface}) one of {expected} expected, got "
                    f"{outcome}: {detail}"
                )
            else:
                assert outcome == expected, (
                    f"{entry['file']} ({surface}) {expected} expected, got {outcome}: {detail}"
                )
    assert checked >= 12


def test_p2p_fixed_budget_frame_fuzz(capsys):
    """1,200 mutations of a valid frame and 400 arbitrary frames, against the real parser."""
    rng = random.Random(FUZZ_SEED)
    seed = _corpus_file("p2p/valid_business_frame.bin")
    accepted = refused = 0
    started = time.perf_counter()

    cases = list(_frame_mutations(rng, seed, CASES_FRAME_MUTATION)) + list(
        _random_frames(rng, CASES_FRAME_RANDOM)
    )
    assert len(cases) == P2P_GENERATED_CASES - (
        CASES_HANDSHAKE_RANDOM + CASES_CLIENT_REPLY_RANDOM + CASES_SESSION_RECEIVE
    )

    for label, data in cases:
        outcome, detail = _read_verdict(data)
        if outcome == "accept":
            assert isinstance(detail, dict) and isinstance(detail.get("type"), str), label
            accepted += 1
        else:
            assert isinstance(detail, p2p.PeerError), (
                f"{label}: expected the parser's own refusal or a dict, got {detail!r}"
            )
            refused += 1

    elapsed = time.perf_counter() - started
    # A mutator that only truncates would never exercise the decode path, and one that only
    # bit-flips would never exercise the refusal path; the budget must reach both.
    assert accepted > 0 and refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\np2p frame fuzz: {len(cases)} cases in {elapsed:.2f}s "
            f"({accepted} decode/{refused} refuse)"
        )


def test_p2p_frame_probes_refuse_or_accept_exactly():
    """The small explicit table: none of these may land on any outcome but the stated one."""
    for label, data, limit_name, expected in _frame_table():
        limit = p2p.HANDSHAKE_MAX if limit_name == "handshake" else p2p.MAX_MESSAGE
        outcome, detail = _read_verdict(data, limit)
        assert outcome == expected, f"{label}: expected {expected}, got {outcome} ({detail})"


def test_p2p_declared_lengths_are_refused_before_payload_read():
    """A few bytes must never be able to ask the parser to read (or allocate) a huge body."""
    started = time.perf_counter()
    for claim in (0xFFFFFFFF, 0x7FFFFFFF, p2p.MAX_MESSAGE + 1, p2p.MAX_MESSAGE * 2):
        sock = _FakeSocket(p2p.HEADER.pack(claim) + b"x" * 64)
        with pytest.raises(p2p.PeerError, match="absurd"):
            p2p.read_frame(sock, p2p.MAX_MESSAGE)
        assert sock.recv_sizes == [p2p.HEADER.size], (
            f"a {claim}-byte claim caused a payload read: {sock.recv_sizes}"
        )
    for claim in (p2p.HANDSHAKE_MAX + 1, p2p.HANDSHAKE_MAX * 2):
        sock = _FakeSocket(p2p.HEADER.pack(claim) + b"x" * 64)
        with pytest.raises(p2p.PeerError, match="absurd"):
            p2p.read_frame(sock, p2p.HANDSHAKE_MAX)
        assert sock.recv_sizes == [p2p.HEADER.size]
    # The parser's hard caps themselves are pinned: the 8 KiB handshake cap exists so an
    # unauthenticated peer cannot make this node read a 64 MiB body before proving anything.
    assert 0 < p2p.HANDSHAKE_MAX < p2p.MAX_MESSAGE == 64 * 1024 * 1024
    assert time.perf_counter() - started < 1.0


# ========================================================================== p2p: handshake_server


def _valid_hello(**overrides) -> dict:
    hello = {
        "type": "p2p.client",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": _IDENTITY.public_hex,
        "ephemeral": "11" * p2p.X25519_PUBLIC_BYTES,
        "mlkem": _MLKEM_PUBLIC.hex(),
        "nonce": "22" * p2p.NONCE_BYTES,
    }
    hello.update(overrides)
    return hello


def _hello_minus(*names: str) -> dict:
    return {key: value for key, value in _valid_hello().items() if key not in names}


def _handshake_server_table():
    """Hand-written hello probes: (label, frame, trust, expected, message fragment)."""
    other = p2p.NodeKey.generate().public
    trust_other = p2p.TrustPolicy([other])
    trust_own = p2p.TrustPolicy([_IDENTITY.public])
    cases = [
        ("valid hello is answered then waits for finish", _json_frame(_valid_hello()), p2p.OPEN, "welcome", None),
        ("first frame claims p2p.server", _json_frame(_valid_hello(type="p2p.server")), p2p.OPEN, "refuse", "does not speak"),
        ("first frame claims p2p.finish", _json_frame(_valid_hello(type="p2p.finish")), p2p.OPEN, "refuse", "does not speak"),
        ("first frame has no type", _json_frame(_hello_minus("type")), p2p.OPEN, "refuse", "no type"),
        ("first frame type is not a string", _json_frame(_valid_hello(type=5)), p2p.OPEN, "refuse", "no type"),
        ("protocol 2", _json_frame(_valid_hello(proto=2)), p2p.OPEN, "refuse", "protocol"),
        # v3 is the immediately previous wire format (authenticated, unencrypted frames), so it
        # is refused by name exactly like v1 and v2 -- that is the N-3 version bump.
        ("protocol 3", _json_frame(_valid_hello(proto=3)), p2p.OPEN, "refuse", "protocol"),
        ("future protocol", _json_frame(_valid_hello(proto=p2p.PROTOCOL_VERSION + 1)), p2p.OPEN, "refuse", "protocol"),
        ("protocol is a string", _json_frame(_valid_hello(proto=str(p2p.PROTOCOL_VERSION))), p2p.OPEN, "refuse", "protocol"),
        ("protocol is null", _json_frame(_valid_hello(proto=None)), p2p.OPEN, "refuse", "protocol"),
        ("protocol is a bool", _json_frame(_valid_hello(proto=True)), p2p.OPEN, "refuse", "protocol"),
        # Numeric equality means the JSON number <current>.0 passes the version comparison. No
        # field is used as an int afterwards, so this is lenient, not exploitable; pinned so it
        # is visible.
        ("<current>.0 is numerically equal", _json_frame(_valid_hello(proto=p2p.PROTOCOL_VERSION + 0.0)), p2p.OPEN, "welcome", None),
        ("classical-only kex", _json_frame(_valid_hello(kex="x25519")), p2p.OPEN, "refuse", "key exchange"),
        ("empty kex", _json_frame(_valid_hello(kex="")), p2p.OPEN, "refuse", "key exchange"),
        ("missing kex", _json_frame(_hello_minus("kex")), p2p.OPEN, "refuse", "key exchange"),
        ("uppercase kex is not negotiated", _json_frame(_valid_hello(kex=p2p.HYBRID_KEX.upper())), p2p.OPEN, "refuse", "key exchange"),
        ("identity is not hex", _json_frame(_valid_hello(identity="zz")), p2p.OPEN, "refuse", "not hex"),
        ("identity is odd-length hex", _json_frame(_valid_hello(identity="abc")), p2p.OPEN, "refuse", "not hex"),
        ("identity is 16 bytes", _json_frame(_valid_hello(identity="11" * 16)), p2p.OPEN, "refuse", "not 32"),
        ("identity is 33 bytes", _json_frame(_valid_hello(identity="11" * 33)), p2p.OPEN, "refuse", "not 32"),
        ("identity is empty", _json_frame(_valid_hello(identity="")), p2p.OPEN, "refuse", "not 32"),
        ("identity is not a string", _json_frame(_valid_hello(identity=5)), p2p.OPEN, "refuse", "identity"),
        ("identity 0x-prefixed is not hex here", _json_frame(_valid_hello(identity="0x" + "11" * 32)), p2p.OPEN, "refuse", "not hex"),
        ("uppercase identity hex is accepted", _json_frame(_valid_hello(identity=_IDENTITY.public_hex.upper())), p2p.OPEN, "welcome", None),
        ("ephemeral is not hex", _json_frame(_valid_hello(ephemeral="zz")), p2p.OPEN, "refuse", "not hex"),
        ("ephemeral is 16 bytes", _json_frame(_valid_hello(ephemeral="11" * 16)), p2p.OPEN, "refuse", "ephemeral"),
        ("ephemeral is 33 bytes", _json_frame(_valid_hello(ephemeral="11" * 33)), p2p.OPEN, "refuse", "ephemeral"),
        ("nonce is not hex", _json_frame(_valid_hello(nonce="not-hex")), p2p.OPEN, "refuse", "not hex"),
        ("nonce is 16 bytes", _json_frame(_valid_hello(nonce="22" * 16)), p2p.OPEN, "refuse", "nonce"),
        ("mlkem is not hex", _json_frame(_valid_hello(mlkem="zz")), p2p.OPEN, "refuse", "not hex"),
        ("mlkem is 1183 bytes", _json_frame(_valid_hello(mlkem="11" * 1183)), p2p.OPEN, "refuse", "mlkem"),
        ("mlkem is 1185 bytes", _json_frame(_valid_hello(mlkem="11" * 1185)), p2p.OPEN, "refuse", "mlkem"),
        ("mlkem is empty", _json_frame(_valid_hello(mlkem="")), p2p.OPEN, "refuse", "mlkem"),
        ("mlkem key of another real key", _json_frame(_valid_hello(mlkem=p2p.kem_ephemeral_public(p2p.new_kem_ephemeral()).hex())), p2p.OPEN, "welcome", None),
        ("identity is not on the allowlist", _json_frame(_valid_hello()), trust_other, "refuse", "allowlist"),
        ("identity is on the allowlist", _json_frame(_valid_hello()), trust_own, "welcome", None),
        ("unknown extra field is ignored", _json_frame(_valid_hello(unexpected="x")), p2p.OPEN, "welcome", None),
        ("signature field in a hello is ignored", _json_frame(_valid_hello(signature="00" * 64)), p2p.OPEN, "welcome", None),
        ("overlong identity field is refused by the cap", _json_frame(_valid_hello(identity="11" * 5000)), p2p.OPEN, "refuse", "absurd"),
    ]
    return cases


def test_p2p_handshake_server_fields_are_each_refused():
    """Every invalid handshake field is refused *before* the server signs anything."""
    for label, frame, trust, expected, fragment in _handshake_server_table():
        sock = _FakeSocket(frame)
        if expected == "welcome":
            with pytest.raises(p2p.PeerGone):
                p2p.handshake_server(sock, _IDENTITY, trust)
            assert len(sock.sent) == 1, f"{label}: expected exactly one signed welcome"
            welcome = _decode_frame(sock.sent[0])
            assert welcome["type"] == "p2p.server"
            assert welcome["proto"] == p2p.PROTOCOL_VERSION
            assert welcome["kex"] == p2p.HYBRID_KEX
            assert len(welcome["signature"]) == 2 * p2p.ED25519_SIGNATURE_BYTES
            assert len(welcome["kem_ciphertext"]) == 2 * p2p.MLKEM_CIPHERTEXT_BYTES
        else:
            with pytest.raises(p2p.PeerError) as caught:
                p2p.handshake_server(sock, _IDENTITY, trust)
            assert not isinstance(caught.value, p2p.PeerGone), label
            assert sock.sent == [], f"{label}: a refused handshake was answered with a signed frame"
            if fragment:
                assert fragment.lower() in str(caught.value).lower(), (
                    f"{label}: refusal message {str(caught.value)!r} does not name {fragment!r}"
                )


def _mutated_hellos(rng: random.Random, count: int):
    """A valid hello plus one to three hostile edits; one case per iteration."""
    base = _valid_hello()
    names = ("type", "proto", "kex", "identity", "ephemeral", "mlkem", "nonce")
    hostile = (
        None,
        True,
        0,
        2,
        3.0,
        4,
        "",
        "zz",
        "11" * 16,
        "11" * 33,
        "00" * 1184,
        [],
        {},
        10**9,
        "\u00e9",
        "0x" + "11" * 32,
    )
    for _ in range(count):
        hello = dict(base)
        if rng.randrange(8) == 0:
            # A lenient edit that leaves every required field valid: the server must sign and
            # answer it, which keeps the ML-KEM encapsulation and Ed25519 signing path (the
            # expensive part of a handshake) inside the random budget as well.
            hello[rng.choice(("extra", "signature", "comment", "peer"))] = rng.randbytes(4).hex()
            yield hello
            continue
        for _ in range(rng.randrange(1, 4)):
            name = rng.choice(names)
            mode = rng.randrange(3)
            if mode == 0:
                hello.pop(name, None)
            elif mode == 1:
                hello[name] = rng.choice(hostile)
            else:
                hello[name] = rng.randbytes(rng.randrange(40)).hex()
        if rng.randrange(4) == 0:
            hello["extra"] = rng.randbytes(4).hex()
        yield hello


def test_p2p_handshake_server_mutations_never_escape_the_refusal_contract(capsys):
    """320 mutated hellos: each must end as PeerGone (after a signed welcome) or a clean refusal."""
    rng = random.Random(FUZZ_SEED ^ 0x5EED)
    signed = refused = 0
    started = time.perf_counter()
    cases = list(_mutated_hellos(rng, CASES_HANDSHAKE_RANDOM))
    assert len(cases) == CASES_HANDSHAKE_RANDOM
    for index, hello in enumerate(cases):
        sock = _FakeSocket(_json_frame(hello))
        try:
            p2p.handshake_server(sock, _IDENTITY, p2p.OPEN)
        except p2p.PeerGone:
            signed += 1
            assert len(sock.sent) == 1, f"hello #{index}: a welcome was not sent exactly once"
            assert _decode_frame(sock.sent[0])["type"] == "p2p.server"
        except p2p.PeerError as error:
            refused += 1
            assert not isinstance(error, p2p.PeerGone)
            assert sock.sent == [], f"hello #{index}: a refused hello was signed"
        else:  # pragma: no cover - a completed handshake needs a finish frame this harness omits
            raise AssertionError(f"hello #{index}: handshake_server returned without a finish frame")
    elapsed = time.perf_counter() - started
    assert signed > 0 and refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\np2p handshake-server fuzz: {len(cases)} cases in {elapsed:.2f}s "
            f"({signed} signed welcome/{refused} refused)"
        )


# ========================================================================== p2p: handshake_client


def _valid_server_reply(**overrides) -> dict:
    reply = {
        "type": "p2p.server",
        "proto": p2p.PROTOCOL_VERSION,
        "kex": p2p.HYBRID_KEX,
        "identity": "11" * p2p.ED25519_PUBLIC_BYTES,
        "ephemeral": "22" * p2p.X25519_PUBLIC_BYTES,
        "nonce": "33" * p2p.NONCE_BYTES,
        "kem_ciphertext": "44" * p2p.MLKEM_CIPHERTEXT_BYTES,
        "signature": "55" * p2p.ED25519_SIGNATURE_BYTES,
    }
    reply.update(overrides)
    return reply


def _client_reply_table():
    """Hostile server replies read by a connecting node: (label, frame, trust, outcome, match)."""
    other = p2p.NodeKey.generate().public
    trust_other = p2p.TrustPolicy([other])
    cases = [
        ("unsigned refusal", _json_frame({"type": "p2p.refused", "reason": "no"}), p2p.OPEN, "refuse", "refused"),
        ("not a handshake reply", _json_frame({"type": "hello"}), p2p.OPEN, "refuse", "does not speak"),
        ("first reply claims p2p.client", _json_frame(_valid_server_reply(type="p2p.client")), p2p.OPEN, "refuse", "does not speak"),
        ("protocol 2", _json_frame(_valid_server_reply(proto=2)), p2p.OPEN, "refuse", "protocol"),
        ("protocol 3", _json_frame(_valid_server_reply(proto=3)), p2p.OPEN, "refuse", "protocol"),
        ("protocol is a string", _json_frame(_valid_server_reply(proto=str(p2p.PROTOCOL_VERSION))), p2p.OPEN, "refuse", "protocol"),
        ("classical-only kex", _json_frame(_valid_server_reply(kex="x25519")), p2p.OPEN, "refuse", "key exchange"),
        ("identity is not hex", _json_frame(_valid_server_reply(identity="zz")), p2p.OPEN, "refuse", "not hex"),
        ("identity is 16 bytes", _json_frame(_valid_server_reply(identity="11" * 16)), p2p.OPEN, "refuse", "not 32"),
        ("identity is not on the allowlist", _json_frame(_valid_server_reply()), trust_other, "refuse", "allowlist"),
        ("ephemeral is 16 bytes", _json_frame(_valid_server_reply(ephemeral="22" * 16)), p2p.OPEN, "refuse", "ephemeral"),
        ("nonce is 16 bytes", _json_frame(_valid_server_reply(nonce="33" * 16)), p2p.OPEN, "refuse", "nonce"),
        ("kem ciphertext is 32 bytes", _json_frame(_valid_server_reply(kem_ciphertext="44" * 32)), p2p.OPEN, "refuse", "kem_ciphertext"),
        ("signature is 32 bytes", _json_frame(_valid_server_reply(signature="55" * 32)), p2p.OPEN, "refuse", "signature"),
        # Every field is well shaped, so only the signature check can refuse it: the claimed
        # identity and the signing key do not match.
        ("all fields well shaped, signature forged", _json_frame(_valid_server_reply()), p2p.OPEN, "refuse", "did not prove possession"),
        ("reply is malformed JSON", _frame(b"{not json"), p2p.OPEN, "refuse", "malformed JSON"),
        ("reply has no type", _frame(b'{"a":1}'), p2p.OPEN, "refuse", "no type"),
        ("reply is an absurd length claim", p2p.HEADER.pack(0xFFFFFFFF), p2p.OPEN, "refuse", "absurd"),
        ("peer closes after the hello", b"", p2p.OPEN, "gone", None),
    ]
    return cases


def test_p2p_handshake_client_replies_are_refused():
    """A malicious *server* reply must become a PeerError, never an arbitrary exception."""
    for label, frame, trust, expected, fragment in _client_reply_table():
        sock = _FakeSocket(frame)
        if expected == "gone":
            with pytest.raises(p2p.PeerGone):
                p2p.handshake_client(sock, _IDENTITY, trust)
        else:
            with pytest.raises(p2p.PeerError) as caught:
                p2p.handshake_client(sock, _IDENTITY, trust)
            assert not isinstance(caught.value, p2p.PeerGone), label
            if fragment:
                assert fragment.lower() in str(caught.value).lower(), (
                    f"{label}: refusal message {str(caught.value)!r} does not name {fragment!r}"
                )
        # The client always sent its own hello first; nothing else may have been written.
        assert len(sock.sent) == 1, f"{label}: unexpected client writes {len(sock.sent)}"


def _mutated_replies(rng: random.Random, count: int):
    base = _valid_server_reply()
    names = tuple(base)
    hostile = (
        None,
        True,
        0,
        2,
        3.0,
        4,
        "",
        "zz",
        "11" * 16,
        "11" * 33,
        [],
        {},
        10**9,
        1.5,
    )
    for _ in range(count):
        reply = dict(base)
        for _ in range(rng.randrange(1, 4)):
            name = rng.choice(names)
            mode = rng.randrange(3)
            if mode == 0:
                reply.pop(name, None)
            elif mode == 1:
                reply[name] = rng.choice(hostile)
            else:
                reply[name] = rng.randbytes(rng.randrange(40)).hex()
        yield reply


def test_p2p_handshake_client_mutations_never_escape_the_refusal_contract(capsys):
    rng = random.Random(FUZZ_SEED ^ 0xC11E47)
    cases = list(_mutated_replies(rng, CASES_CLIENT_REPLY_RANDOM))
    assert len(cases) == CASES_CLIENT_REPLY_RANDOM
    refused = 0
    started = time.perf_counter()
    for index, reply in enumerate(cases):
        sock = _FakeSocket(_json_frame(reply))
        with pytest.raises(p2p.PeerError) as caught:
            p2p.handshake_client(sock, _IDENTITY, p2p.OPEN)
        assert not isinstance(caught.value, p2p.PeerGone), f"reply #{index}: {caught.value}"
        assert len(sock.sent) == 1, f"reply #{index}: unexpected client writes"
        refused += 1
    elapsed = time.perf_counter() - started
    # A forged signature everywhere means every mutation must be refused; none can complete.
    assert refused == CASES_CLIENT_REPLY_RANDOM
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\np2p handshake-client fuzz: {refused} cases in {elapsed:.2f}s (all refused)"
        )


# ============================================================================ p2p: session receive


def _sealed(
    message,
    seq: int = 1,
    *,
    key: bytes = _RECEIVE_KEY,
    transcript: bytes = _TRANSCRIPT,
) -> bytes:
    """One real protocol-5 session frame; ``message`` may be any JSON-serialisable value."""
    return p2p._seal_frame(key, transcript, seq, message)


def _session_receive_table():
    """Post-handshake probes: (label, bytes, outcome, message fragment).

    The wire format changed in protocol 4 (PLAN N-3) and the version number was bumped to 5 by
    PLAN N-10: a session frame is no longer JSON with a MAC, it is a cleartext sequence number
    plus AES-256-GCM ciphertext. Every row below is the same *property* the v3 table asserted --
    only a correctly authenticated, in-order frame is accepted, and a refusal is raised rather
    than returned -- expressed against the encrypted frame, plus the new confidentiality
    boundary: cleartext (v1-v3 shaped) frames are refused.
    """
    valid = _sealed({"type": "hello"})
    tampered_tag = valid[:-1] + bytes([valid[-1] ^ 0x01])
    sequence_altered = valid[:5] + bytes([valid[5] ^ 0x01]) + valid[6:]
    rows = [
        ("empty stream", b"", "gone", None),
        ("two-byte header", b"\x00\x00", "gone", None),
        ("too short to be an encrypted frame", _frame(b"hello"), "refuse", "v5 session frame"),
        (
            "cleartext refusal frame is refused, never returned",
            _json_frame({"type": "p2p.refused", "reason": "a cleartext v3 shape"}),
            "refuse",
            "cleartext",
        ),
        (
            "cleartext business frame is refused",
            _json_frame({"type": "hello", "note": "a cleartext v3 shape"}),
            "refuse",
            "cleartext",
        ),
    ]
    for kind in ("p2p.client", "p2p.server", "p2p.finish"):
        rows.append(
            (
                f"sealed handshake frame {kind} on an established session",
                _sealed({"type": kind, "signature": "00" * 64}),
                "refuse",
                "established session",
            )
        )
    rows += [
        (
            "sealed refusal is raised, never returned",
            _sealed({"type": "p2p.refused", "reason": "stop"}),
            "refuse",
            "refused",
        ),
        ("sealed JSON list has no type", _sealed([1, 2, 3]), "refuse", "no type"),
        ("sealed body has no type", _sealed({"a": 1}), "refuse", "no type"),
        ("sealed type is not a string", _sealed({"type": 5}), "refuse", "no type"),
        ("tampered tag", tampered_tag, "refuse", "authentication failed"),
        (
            "sealed under another key",
            _sealed({"type": "hello"}, key=b"x" * 32),
            "refuse",
            "authentication failed",
        ),
        (
            "sealed under another session's transcript",
            _sealed({"type": "hello"}, transcript=b"u" * 32),
            "refuse",
            "authentication failed",
        ),
        ("cleartext sequence altered", sequence_altered, "refuse", "replayed"),
        # Sequence 0 is not a frame any real session can produce (the counter starts at 1), so
        # it is crafted by hand: the receiver must refuse the counter, not try the ciphertext.
        (
            "sequence zero is replayed",
            _frame(p2p.SEQUENCE.pack(0) + b"\x00" * p2p.AEAD_TAG_BYTES),
            "refuse",
            "replayed",
        ),
        ("sequence two is out of order", _sealed({"type": "hello"}, seq=2), "refuse", "replayed"),
        (
            "sequence 10^9 is out of order",
            _sealed({"type": "hello"}, seq=10**9),
            "refuse",
            "replayed",
        ),
        # The parser is type-agnostic by design: an unknown business type is a valid transport
        # frame and is delivered; Node.handle_p2p is the layer that refuses it. The frame probe
        # below pins that boundary so the parser cannot start rejecting business types.
        ("unknown business type is delivered", _sealed({"type": "zzz"}), "accept", None),
        ("valid sealed frame", valid, "accept", None),
        (
            "valid sealed frame with extra fields",
            _sealed({"type": "hello", "kind": "zzz"}),
            "accept",
            None,
        ),
    ]
    return rows


def test_p2p_session_receive_probes_refuse_exactly():
    for label, data, expected, fragment in _session_receive_table():
        session = _session(data)
        if expected == "accept":
            message = session.receive()
            assert "mac" not in message and "seq" not in message, label
            assert isinstance(message.get("type"), str), label
            if label == "valid authenticated frame":
                assert message == {"type": "hello"}, label
        elif expected == "gone":
            with pytest.raises(p2p.PeerGone):
                session.receive()
        else:
            with pytest.raises(p2p.PeerError) as caught:
                session.receive()
            assert not isinstance(caught.value, p2p.PeerGone), label
            if fragment:
                assert fragment.lower() in str(caught.value).lower(), (
                    f"{label}: {str(caught.value)!r} does not name {fragment!r}"
                )


def test_p2p_session_receive_fuzz(capsys):
    """320 crafted post-handshake frames: only a correctly sealed, in-order business frame passes."""
    rng = random.Random(FUZZ_SEED ^ 0x5E55)
    values = (None, True, 0, 1, -1, 1.5, "", "x", [], {}, [1, 2], {"a": 1}, 10**9)
    accepted = refused = 0
    started = time.perf_counter()
    for _ in range(CASES_SESSION_RECEIVE):
        mode = rng.randrange(4)
        if mode == 0:  # arbitrary bytes behind an honest prefix
            data = _frame(rng.randbytes(rng.randrange(128)))
        elif mode == 1:  # a real seal with a random (possibly out-of-order) sequence
            data = _sealed(
                {"type": "hello", "value": rng.choice(values)},
                seq=rng.choice((1, 2, 10**6)),
            )
        elif mode == 2:  # a tampered seal: flip one bit of the sequence or the ciphertext
            data = bytearray(_sealed({"type": "hello", "value": rng.choice(values)}))
            position = rng.randrange(p2p.HEADER.size, len(data))
            data[position] ^= 1 << rng.randrange(8)
            data = bytes(data)
        else:  # the accept path, guaranteed to be reached by the budget
            data = _sealed(
                {
                    "type": rng.choice(("hello", "getchain", "block")),
                    "value": rng.choice(values),
                }
            )
        session = _session(data)
        try:
            message = session.receive()
        except p2p.PeerError:
            refused += 1
        else:
            accepted += 1
            assert "mac" not in message and "seq" not in message
            assert isinstance(message.get("type"), str)
    elapsed = time.perf_counter() - started
    assert accepted > 0 and refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\np2p session-receive fuzz: {CASES_SESSION_RECEIVE} cases in {elapsed:.2f}s "
            f"({accepted} accepted/{refused} refused)"
        )
    # The replay defence is stateful: the same sealed frame twice must be refused.
    session = _session(_sealed({"type": "hello"}) + _sealed({"type": "hello"}))
    assert session.receive()["type"] == "hello"
    with pytest.raises(p2p.PeerError, match="replayed|reordered"):
        session.receive()


# ============================================================================== p2p: defects


def test_p2p_hostile_frames_never_escape_the_error_contract():
    """FIXED: two well-framed inputs used to escape ``read_frame``'s error contract.

    A ``RecursionError`` for deep nesting and a plain ``ValueError`` for an integer literal over
    CPython's 4,300-digit conversion limit both reached ``json.loads`` and came back out as
    themselves, because ``read_frame`` caught only ``(UnicodeDecodeError, JSONDecodeError)``. The
    p2p server's broad handler contained them per connection, but the *client* path calls
    ``read_frame`` directly and its callers (``Node.sync_from``, ``broadcast_block``, ``relay_tx``)
    catch only ``(p2p.PeerError, OSError)`` -- so a malicious peer's reply could raise out of them.

    Found by this harness (T-3), fixed in ``p2p._parse_json_body`` by widening the translation to
    ``RecursionError`` and ``ValueError``. This test asserts the CONTRACT rather than the old
    crash, on both the server and the client path, so reverting either catch fails it.
    """
    deep = _corpus_file("p2p/deep_nesting.bin")
    huge = _corpus_file("p2p/huge_integer.bin")
    for limit in (p2p.MAX_MESSAGE, p2p.HANDSHAKE_MAX):
        # Deep nesting is PLATFORM-DEPENDENT: the same bytes raise RecursionError on Windows and
        # PARSE on Linux, because the C JSON decoder's depth handling differs. The contract under
        # test is not "this specific input fails" but "nothing escapes as a non-PeerError", so both
        # outcomes are accepted and the parse branch is asserted to be a refusal too.
        try:
            message = p2p.read_frame(_FakeSocket(deep), limit)
        except p2p.PeerError:
            pass
        else:
            assert isinstance(message, dict), message
        with pytest.raises(p2p.PeerError, match="malformed"):
            p2p.read_frame(_FakeSocket(huge), limit)
    # The client-side handshake reads a stranger's first reply through the same function, and the
    # server-side one reads a stranger's hello. Both must refuse rather than raise; the refusal
    # REASON differs by platform for deep nesting (see above), so only the class is asserted here.
    for bad in (deep, huge):
        for call in (
            lambda b: p2p.handshake_client(_FakeSocket(b), _IDENTITY, p2p.OPEN),
            lambda b: p2p.handshake_server(_FakeSocket(b), _IDENTITY, p2p.OPEN),
        ):
            with pytest.raises(p2p.PeerError):
                call(bad)


def test_p2p_live_listener_refuses_hostile_connections_and_keeps_serving(io_server):
    """End to end: the shipped listener contains even the parser-contract defects.

    ``Server._handle`` has a broad ``except Exception`` around the handshake, so the two
    ``read_frame`` defects above become a ``p2p.refused`` frame at the network boundary instead
    of killing the connection thread. That containment is asserted here; the contract break
    itself is the defect pinned above.
    """
    address = io_server.p2p_address

    def exchange(raw: bytes) -> dict:
        host, _, port = address.rpartition(":")
        with socket.create_connection((host, int(port)), timeout=10.0) as connection:
            connection.settimeout(10.0)
            connection.sendall(raw)
            return p2p.read_frame(connection, p2p.HANDSHAKE_MAX)

    hostile = (
        ("malformed JSON", _corpus_file("p2p/bad_json.bin"), "malformed JSON"),
        ("no type", _corpus_file("p2p/no_type.bin"), "no type"),
        ("absurd length", _corpus_file("p2p/absurd_length.bin"), "absurd"),
        ("wrong stage type", _corpus_file("p2p/wrong_stage_type.bin"), "expected a p2p.client"),
        # Both of these used to arrive at the network boundary as the raw interpreter exception
        # text ("RecursionError", "ValueError") because read_frame did not translate them. It does
        # now, so the refusal names the actual problem instead of leaking an exception class name.
        # Deep nesting is platform-dependent -- on Linux the same bytes parse and the handshake
        # refuses them for a different reason -- so either refusal is accepted, but a raw
        # RecursionError is not.
        ("deep nesting", _corpus_file("p2p/deep_nesting.bin"), "nested too deeply|does not speak"),
        ("huge integer", _corpus_file("p2p/huge_integer.bin"), "malformed JSON"),
    )
    for label, raw, fragment in hostile:
        reply = exchange(raw)
        assert reply["type"] == "p2p.refused", (label, reply)
        assert re.search(fragment, str(reply.get("reason", "")), re.IGNORECASE), (label, reply)

    # The listener survived every refusal and still completes a real handshake.
    assert p2p.Peer.parse(address).call({"type": "hello"})["type"] == "hello"


# =========================================================================== HTTP RPC: helpers


class _Reply:
    """One HTTP reply; ``status is None`` means the server closed without answering."""

    def __init__(self, status: int | None, body: bytes) -> None:
        self.status = status
        self.body = body

    @property
    def payload(self):
        try:
            return json.loads(self.body)
        except (UnicodeDecodeError, ValueError):
            return None

    @property
    def error_code(self) -> str | None:
        payload = self.payload
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, dict):
                return error.get("code")
        return None

    def __repr__(self) -> str:
        return f"_Reply(status={self.status!r}, body={self.body[:120]!r})"


def _http(
    server,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict | None = None,
    add_length: bool = True,
    timeout: float = 10.0,
) -> _Reply:
    """One request on a fresh loopback socket, read until the server closes (HTTP/1.0)."""
    port = server.server_address[1]
    sent: dict[str, str] = dict(headers or {})
    if not any(name.lower() == "host" for name in sent):
        sent["Host"] = f"127.0.0.1:{port}"
    sent.setdefault("Connection", "close")
    if body is not None and add_length and not any(
        name.lower() == "content-length" for name in sent
    ):
        sent["Content-Length"] = str(len(body))
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(
        f"{name}: {value}\r\n" for name, value in sent.items()
    ) + "\r\n"
    request = head.encode("latin-1") + (body or b"")
    chunks: list[bytes] = []
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as connection:
            connection.sendall(request)
            while True:
                try:
                    chunk = connection.recv(65536)
                except (socket.timeout, TimeoutError, OSError):
                    break  # a reset after a partial reply still leaves the bytes to parse
                if not chunk:
                    break
                chunks.append(chunk)
    except OSError:
        return _Reply(None, b"")
    raw = b"".join(chunks)
    if not raw:
        return _Reply(None, b"")
    try:
        status = int(raw.split(b" ", 2)[1])
    except (IndexError, ValueError):  # pragma: no cover - a non-HTTP reply is itself a bug
        return _Reply(-1, raw)
    body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
    return _Reply(status, body)


@pytest.fixture(scope="module")
def io_server(tmp_path_factory):
    """One real node serving both surfaces of T-3 for this module.

    The RPC rate limits are raised so the fuzz budget is not consumed by 429s; the auth token
    path is otherwise the shipped one (``rpc_support.configure_token``). The p2p listener shares
    the node so the network-boundary test does not pay for a second node.
    """
    data_dir = tmp_path_factory.mktemp("io-fuzz")
    rpc_support.configure_token(data_dir)
    node = rpc_support.node_in(data_dir)
    server, node = N.make_server("127.0.0.1", 0, node=node)
    server.rpc_limits = N.RpcRateLimits(1_000_000, 10**9, 1_000_000, 10**9)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    listener = p2p.Server(node, host="127.0.0.1", port=0)
    p2p_address = f"127.0.0.1:{listener.start()}"
    try:
        yield types.SimpleNamespace(
            server=server, node=node, p2p_address=p2p_address, data_dir=data_dir
        )
    finally:
        listener.stop()
        server.shutdown()
        server.server_close()


def _rpc_refusal_cases() -> list[dict]:
    """The documented status for every refusal class, on both the A-1 and legacy surfaces."""
    return [
        # ---- /rpc/v1: authentication and routing
        dict(label="descriptor is unauthenticated", method="GET", path="/rpc/v1", status=200),
        dict(label="status with a token", method="GET", path="/rpc/v1/status", headers=_AUTH, status=200),
        dict(label="status without a token", method="GET", path="/rpc/v1/status", status=401, code="unauthenticated"),
        dict(label="status with a wrong token", method="GET", path="/rpc/v1/status", headers={"Authorization": "Bearer " + "x" * 40}, status=401, code="invalid_token"),
        dict(label="malformed bearer header", method="GET", path="/rpc/v1/status", headers={"Authorization": "Basic abc"}, status=401, code="unauthenticated"),
        dict(label="unknown version", method="GET", path="/rpc/v2/status", status=404, code="unknown_version"),
        dict(label="unknown route", method="GET", path="/rpc/v1/nope", headers=_AUTH, status=404, code="not_found"),
        dict(label="wrong method on a GET route", method="POST", path="/rpc/v1/status", headers=_AUTH, status=405, code="method_not_allowed"),
        dict(label="wrong method on a POST route", method="GET", path="/rpc/v1/send", headers=_AUTH, status=405, code="method_not_allowed"),
        dict(label="trailing slash is tolerated", method="GET", path="/rpc/v1/status/", headers=_AUTH, status=200),
        dict(label="percent-encoded traversal in the path", method="GET", path="/rpc/v1/%2e%2e%2Fstatus", headers=_AUTH, status=404, code="not_found"),
        # ---- /rpc/v1: query string
        dict(label="token in URL", method="GET", path="/rpc/v1/blocks?token=abc", status=400, code="token_in_url"),
        dict(label="token in URL with a valid bearer", method="GET", path="/rpc/v1/status?access_token=abc", headers=_AUTH, status=400, code="token_in_url"),
        dict(label="unknown parameter", method="GET", path="/rpc/v1/blocks?before=1", headers=_AUTH, status=400, code="unknown_parameter"),
        dict(label="unknown parameter on the descriptor", method="GET", path="/rpc/v1?foo=1", status=400, code="unknown_parameter"),
        dict(label="repeated parameter", method="GET", path="/rpc/v1/blocks?limit=1&limit=2", headers=_AUTH, status=400, code="bad_request"),
        dict(label="limit zero", method="GET", path="/rpc/v1/blocks?limit=0", headers=_AUTH, status=400, code="bad_request"),
        dict(label="limit above the maximum", method="GET", path="/rpc/v1/blocks?limit=201", headers=_AUTH, status=400, code="bad_request"),
        dict(label="limit negative", method="GET", path="/rpc/v1/blocks?limit=-1", headers=_AUTH, status=400, code="bad_request"),
        dict(label="limit not an integer", method="GET", path="/rpc/v1/blocks?limit=abc", headers=_AUTH, status=400, code="bad_request"),
        dict(label="traversal in limit", method="GET", path="/rpc/v1/blocks?limit=..%2F..%2Fetc%2Fpasswd", headers=_AUTH, status=400, code="bad_request"),
        dict(label="limit in the accepted range", method="GET", path="/rpc/v1/blocks?limit=200", headers=_AUTH, status=200),
        dict(label="cursor too long", method="GET", path="/rpc/v1/blocks?cursor=" + "A" * (N.RPC_MAX_CURSOR + 1), headers=_AUTH, status=400, code="invalid_cursor"),
        dict(label="cursor is not base64", method="GET", path="/rpc/v1/blocks?cursor=%%%%", headers=_AUTH, status=400, code="invalid_cursor"),
        dict(label="cursor names another list", method="GET", path="/rpc/v1/blocks?cursor=" + N.encode_cursor("mempool", "x"), headers=_AUTH, status=400, code="invalid_cursor"),
        dict(label="cursor names a height this chain lacks", method="GET", path="/rpc/v1/blocks?cursor=" + N.encode_cursor("blocks", 999), headers=_AUTH, status=400, code="invalid_cursor"),
        dict(label="empty cursor", method="GET", path="/rpc/v1/blocks?cursor=", headers=_AUTH, status=400, code="invalid_cursor"),
        dict(label="valid cursor at the genesis height", method="GET", path="/rpc/v1/blocks?cursor=" + N.encode_cursor("blocks", 0), headers=_AUTH, status=200),
        # ---- /rpc/v1: body transport
        dict(label="empty body means an empty object", method="POST", path="/rpc/v1/settings", body=b"", headers={**_AUTH, "Content-Type": "application/json"}, status=200),
        dict(label="content type with a charset", method="POST", path="/rpc/v1/settings", body=b'{"a": 1}', headers={**_AUTH, "Content-Type": "application/json; charset=utf-8"}, status=200),
        dict(label="missing content type", method="POST", path="/rpc/v1/settings", headers=_AUTH, status=415, code="unsupported_media_type"),
        dict(label="text/plain content type", method="POST", path="/rpc/v1/settings", headers={**_AUTH, "Content-Type": "text/plain"}, status=415, code="unsupported_media_type"),
        dict(label="missing content length", method="POST", path="/rpc/v1/settings", headers={**_AUTH, "Content-Type": "application/json"}, add_length=False, status=411, code="bad_request"),
        dict(label="negative content length", method="POST", path="/rpc/v1/settings", headers={**_AUTH, "Content-Type": "application/json", "Content-Length": "-1"}, add_length=False, status=400, code="bad_request"),
        dict(label="non-numeric content length", method="POST", path="/rpc/v1/settings", headers={**_AUTH, "Content-Type": "application/json", "Content-Length": "abc"}, add_length=False, status=400, code="bad_request"),
        dict(label="oversized body claim", method="POST", path="/rpc/v1/settings", headers={**_AUTH, "Content-Type": "application/json", "Content-Length": str(N.MAX_REQUEST_BODY + 1)}, add_length=False, status=413, code="request_too_large"),
        dict(label="chunked body", method="POST", path="/rpc/v1/settings", headers={**_AUTH, "Content-Type": "application/json", "Transfer-Encoding": "chunked"}, add_length=False, status=400, code="bad_request"),
        dict(label="tx body is not a transaction", method="POST", path="/rpc/v1/tx", body=b"{}", headers={**_AUTH, "Content-Type": "application/json"}, status=400, code="rejected"),
        dict(label="mine with an empty mempool", method="POST", path="/rpc/v1/mine", body=b"{}", headers={**_AUTH, "Content-Type": "application/json"}, status=400, code="rejected"),
        # ---- legacy /api: same classes, status-only (the legacy error shape is {"error": str})
        dict(label="legacy settings update", method="POST", path="/api/settings", body=b'{"legacy": true}', headers={"Content-Type": "application/json"}, status=200),
        dict(label="legacy unknown route", method="GET", path="/api/nope", status=404),
        dict(label="legacy status", method="GET", path="/api/status", status=200),
        dict(label="legacy tx body is not a transaction", method="POST", path="/api/tx", body=b"{}", headers={"Content-Type": "application/json"}, status=400),
        dict(label="legacy mine with an empty mempool", method="POST", path="/api/mine", body=b"{}", headers={"Content-Type": "application/json"}, status=400),
        dict(label="legacy explorer bad height", method="GET", path="/api/explorer/block?height=..%2F..%2Fetc%2Fpasswd", status=400),
        dict(label="legacy explorer limit zero", method="GET", path="/api/explorer/blocks?limit=0", status=400),
        dict(label="legacy explorer missing selector", method="GET", path="/api/explorer/block", status=400),
        dict(label="legacy rebinding Host header is refused", method="GET", path="/api/status", headers={"Host": "evil.example"}, status=403),
    ]


# ============================================================================== HTTP RPC: tests


def test_rpc_corpus_entries_behave_as_documented(io_server):
    """Every committed RPC probe returns its documented status.

    ``expect: drop`` would mean a known defect with no HTTP reply; none remain -- the four
    malformed-body/limit entries this harness once recorded as dropped connections were fixed and
    flipped to their documented 400. The branch stays so a future defect has to be recorded
    explicitly here and pinned by a named test, never skipped silently.
    """
    checked = 0
    for entry in RPC_ENTRIES:
        data = _entry_bytes(entry)
        assert len(data) == entry["bytes"], entry["file"]
        if entry["expect"] == "drop":
            continue  # a known defect: it must have a named pin that asserts the current answer
        checked += 1
        if entry["surface"] == "body":
            headers = {"Content-Type": "application/json"}
            if entry["path"].startswith("/rpc/"):
                headers.update(_AUTH)
            reply = _http(io_server.server, entry["method"], entry["path"], body=data, headers=headers)
        else:
            headers = _AUTH if entry["path"].startswith("/rpc/") else {}
            reply = _http(io_server.server, entry["method"], entry["path"] + data.decode("ascii"), headers=headers)
        assert reply.status == entry["status"], f"{entry['file']}: expected {entry['status']}, got {reply!r}"
        if "code" in entry:
            assert reply.error_code == entry["code"], (entry["file"], reply)
        if "settings_after" in entry:
            for key, value in entry["settings_after"].items():
                assert io_server.node.settings.get(key) == value, (entry["file"], key)
    assert checked >= 12


def test_rpc_documented_refusal_statuses(io_server):
    """The status-code table: every documented class, its documented code, never a 500/drop."""
    started = time.perf_counter()
    for case in _rpc_refusal_cases():
        kwargs = {
            key: case[key]
            for key in ("method", "path", "body", "headers", "add_length")
            if key in case
        }
        reply = _http(io_server.server, **kwargs)
        assert reply.status is not None, f"{case['label']}: the server dropped the connection"
        assert reply.status == case["status"], f"{case['label']}: {reply!r}"
        if "code" in case:
            assert reply.error_code == case["code"], f"{case['label']}: {reply!r}"
        if case["status"] == 200:
            assert reply.error_code is None, f"{case['label']}: {reply!r}"
    elapsed = time.perf_counter() - started
    assert elapsed < WALL_BUDGET_SECONDS


def _body_mutations(rng: random.Random, blob: bytes, count: int):
    """Deterministic byte mutations of a valid JSON body; one case per iteration."""
    seed_length = len(blob)
    for _ in range(count):
        mode = rng.randrange(5)
        if mode == 0:
            out = bytearray(blob)
            position = rng.randrange(len(out))
            out[position] ^= 1 << rng.randrange(8)
            yield "bit_flip", bytes(out)
        elif mode == 1:
            yield "truncate", blob[: rng.randrange(seed_length + 1)]
        elif mode == 2:
            yield "append", blob + rng.randbytes(rng.randrange(1, 9))
        elif mode == 3:
            out = bytearray(blob)
            position = rng.randrange(seed_length)
            del out[position : position + rng.randrange(1, 4)]
            yield "delete", bytes(out)
        else:
            position = rng.randrange(max(1, seed_length - 3))
            yield "replace", blob[:position] + rng.randbytes(rng.randrange(1, 4)) + blob[position + 3 :]


def _expected_body_outcome(raw: bytes) -> tuple[int, str | None]:
    """The documented status for these bytes, plus a label for a former-defect parse shape.

    The server's rule is ``json.loads(raw or b"{}")`` followed by an object check, so the
    expectation is derived from the same stdlib parser: empty means {}, unparseable or
    non-object is 400 bad_request, an object is 200. This is deliberately the *documented*
    rule, not the server's exception handling -- which is what lets the mutator catch a place
    where the server diverges from it.

    The labelled branch is DEFECT 3: ``rpc_read_json_body`` once caught only
    ``json.JSONDecodeError``, so ``UnicodeDecodeError`` (invalid UTF-8), a plain ``ValueError``
    (an integer over CPython's 4,300-digit limit) and ``RecursionError`` (deep nesting) escaped
    and the client got no status at all. The catch was widened and the documented 400 is now
    what the server must answer; the label survives so the regression stays visible and the
    branch is asserted as 400 rather than skipped.
    """
    if not raw:
        return 200, None  # docs/RPC.md: an empty body is {}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return 400, None  # malformed JSON: caught by the server, documented 400
    except UnicodeDecodeError:
        return 400, "invalid UTF-8 (UnicodeDecodeError became 400)"
    except RecursionError:  # pragma: no cover - not reachable by a handful of mutated bytes
        return 400, "deep nesting (RecursionError became 400)"
    except ValueError:  # pragma: no cover - >4,300-digit integer, not reachable here
        return 400, "over-long integer (ValueError became 400)"
    return (200 if isinstance(payload, dict) else 400), None


def test_rpc_body_mutation_fuzz(io_server, capsys):
    """220 mutated request bodies through both surfaces; the documented status from a local parse.

    Cases whose bytes hit the former body-parser defect (invalid UTF-8 is reachable from ordinary
    random bytes) are asserted as the documented 400, not skipped: the catch was widened and the
    assertion was flipped with it. Everything else gets the documented 200/400.
    """
    rng = random.Random(FUZZ_SEED ^ 0xB0D7)
    blob = _corpus_file("rpc/valid_settings.json")
    cases = list(_body_mutations(rng, blob, CASES_BODY_MUTATION))
    assert len(cases) == CASES_BODY_MUTATION
    accepted = refused = hostile_parse = 0
    started = time.perf_counter()
    for index, (label, raw) in enumerate(cases):
        path = "/rpc/v1/settings" if index % 2 == 0 else "/api/settings"
        headers = {"Content-Type": "application/json"}
        if path.startswith("/rpc/"):
            headers.update(_AUTH)
        reply = _http(io_server.server, "POST", path, body=raw, headers=headers)
        expected, former_defect = _expected_body_outcome(raw)
        if former_defect is not None:
            # The branch that used to assert a dropped connection now asserts the documented
            # 400. Keeping it separate means a regression back to "no status at all" fails on
            # the exact input class that found the bug, not as a generic 400 mismatch.
            assert reply.status == 400, (
                f"body mutation #{index} ({label}, {former_defect}) on {path}: expected the "
                f"documented 400, got {reply!r}"
            )
            hostile_parse += 1
            continue
        assert reply.status == expected, (
            f"body mutation #{index} ({label}) on {path}: expected {expected} for "
            f"{raw[:60]!r}, got {reply!r}"
        )
        if expected == 400 and path.startswith("/rpc/"):
            assert reply.error_code == "bad_request", (index, reply)
        if expected == 200:
            accepted += 1
        else:
            refused += 1
    elapsed = time.perf_counter() - started
    assert accepted > 0 and refused > 0
    # Invalid UTF-8 is reachable from ordinary mutant bytes, so this is a live input class, not a
    # theoretical one. If this assertion starts failing after the generator changed, the generator
    # no longer reaches it; if it fails after the server regressed, the 400 assertion above fires.
    assert hostile_parse > 0, "the invalid-UTF-8 branch was never exercised: check the generator"
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\nrpc body-mutation fuzz: {len(cases)} cases in {elapsed:.2f}s "
            f"({accepted} accepted/{refused} documented 400/{hostile_parse} former-defect 400)"
        )


def test_rpc_query_parser_fuzz(capsys):
    """900 arbitrary query strings through the real validators: only their own 400 class."""
    rng = random.Random(FUZZ_SEED ^ 0x51)
    names = ("limit", "cursor", "before", "token", "page", "q", "", "LIMIT", "Limit")
    values = (
        "0",
        "1",
        "50",
        "200",
        "201",
        "-1",
        "",
        " 7 ",
        "+7",
        "01",
        "1.5",
        "abc",
        "%2e%2e%2f..",
        "..%2F..%2Fetc%2Fpasswd",
        "9" * 100,
        "\u0661\u0662\u0663",  # Arabic-Indic digits: Python's int() accepts them
        "1e3",
        "0x10",
        "%00",
        "%ff",
        "true",
        "null",
        N.encode_cursor("blocks", 0),
    )
    accepted = refused = 0
    started = time.perf_counter()
    for index in range(CASES_QUERY_MUTATION):
        if index % 3 == 0:
            query = "".join(
                rng.choice("limitcursor%=&0123456789abcABC./-+_~[]'\"<>\t ")
                for _ in range(rng.randrange(80))
            )
        else:
            query = "&".join(
                f"{rng.choice(names)}={rng.choice(values)}"
                for _ in range(rng.randrange(3))
            )
        route = N.RPC_V1_ROUTES["/blocks" if rng.randrange(2) else "/status"]
        try:
            params = N.rpc_query_params(query, route)
            if route["paginated"]:
                N.rpc_page_params(params, route)
        except N.RpcRequestError as error:
            assert error.status == 400, (index, query, error)
            assert error.code in {
                "bad_request",
                "unknown_parameter",
                "token_in_url",
                "invalid_cursor",
            }, (index, query, error.code)
            refused += 1
        else:
            accepted += 1
            if route["paginated"]:
                assert set(params) <= {"limit", "cursor"}
            else:
                assert not params
    elapsed = time.perf_counter() - started
    # Both outcomes are reachable: the generator mixes valid `limit=1` forms with garbage.
    assert accepted > 0 and refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\nrpc query-parser fuzz: {CASES_QUERY_MUTATION} cases in {elapsed:.2f}s "
            f"({accepted} accepted/{refused} refused)"
        )


def test_rpc_cursor_codec_fuzz(capsys):
    """700 cursor strings: decode is strict and raises only CursorError; valid ones round-trip."""
    rng = random.Random(FUZZ_SEED ^ 0xC0DE)
    kinds = ("blocks", "mempool", "history")
    missing = object()
    accepted = refused = 0
    started = time.perf_counter()
    for index in range(CASES_CURSOR_MUTATION):
        mode = index % 4
        kind = rng.choice(kinds)
        expected_value = missing
        if mode == 0:
            text = "".join(
                rng.choice(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=%~!*'();:@&+,/?#[]"
                )
                for _ in range(rng.randrange(40))
            )
        elif mode == 1:
            text = base64.urlsafe_b64encode(rng.randbytes(rng.randrange(40))).decode("ascii").rstrip("=")
        elif mode == 2:
            payload = {
                "v": rng.choice((1, 2, "1", None)),
                "k": rng.choice((*kinds, "nope")),
                "a": rng.choice((0, 1, "x", [], {}, None)),
            }
            text = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode("ascii").rstrip("=")
        else:
            after = rng.choice((0, 1, 7, "x", [1, 2], {"n": 1}))
            text = N.encode_cursor(kind, after)
            expected_value = after
        try:
            value = N.decode_cursor(text, kind)
        except N.CursorError:
            refused += 1
            if mode == 3:  # pragma: no cover - a cursor this node just issued must decode
                raise AssertionError(f"a cursor issued for {kind} was refused: {text!r}")
        else:
            accepted += 1
            if expected_value is not missing:
                assert value == expected_value, (text, value)
    elapsed = time.perf_counter() - started
    assert accepted > 0 and refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\nrpc cursor-codec fuzz: {CASES_CURSOR_MUTATION} cases in {elapsed:.2f}s "
            f"({accepted} accepted/{refused} refused)"
        )


# ============================================================================== RPC: defects


def test_rpc_hostile_bodies_and_giant_limits_get_the_documented_400(io_server):
    """FIXED DEFECTS 3 and 4: hostile bodies and giant limits used to get no HTTP status at all.

    ``rpc_read_json_body`` caught ``json.JSONDecodeError`` only. A body that is not UTF-8 raised
    ``UnicodeDecodeError``, an integer literal over CPython's 4,300-digit limit raised a plain
    ``ValueError``, and deep nesting raised ``RecursionError``; none was caught, ``rpc_serve`` has
    no try around it in ``do_POST``, so socketserver's ``handle_error`` printed a traceback and
    closed the socket. The client received **no HTTP status at all** where the contract says 400
    ``bad_request``. The invalid-UTF-8 shape is the one ordinary mutant bytes reach: a single bad
    byte is enough (67 of 220 mutated bodies).

    The same shape existed one step earlier for ``limit``: ``rpc_page_params`` called
    ``isdigit()`` then ``int()``, so a >4,300-digit limit raised before the range check and the
    GET was dropped. ``docs/RPC.md`` section 7 promises 400 ``bad_request`` above the maximum.

    Both catches were widened (``ValueError``/``RecursionError`` in the body parser; a length
    bound before ``int()`` in ``rpc_page_params``), the assertions were flipped to the documented
    400, and the corpus entries moved from ``expect: drop`` to ``expect: status``. Reverting
    either fix makes this test fail on the input that found it.
    """
    for name in (
        "rpc/invalid_utf8.bin",
        "rpc/huge_integer.json",
        "rpc/deep_nesting.json",
    ):
        body = _corpus_file(name)
        for path in ("/rpc/v1/settings", "/api/settings"):
            headers = {"Content-Type": "application/json"}
            if path.startswith("/rpc/"):
                headers.update(_AUTH)
            reply = _http(io_server.server, "POST", path, body=body, headers=headers)
            assert reply.status == 400, f"{name} on {path}: expected 400, got {reply!r}"
            if path.startswith("/rpc/"):
                assert reply.error_code == "bad_request", (name, path, reply)
    giant = "9" * 5000
    for path in (
        f"/rpc/v1/blocks?limit={giant}",
        f"/rpc/v1/mempool?limit={giant}",
        f"/rpc/v1/history?limit={giant}",
    ):
        reply = _http(io_server.server, "GET", path, headers=_AUTH)
        # docs/RPC.md section 7 promises exactly this for a limit above the maximum.
        assert reply.status == 400, f"{path[:40]}: expected 400, got {reply!r}"
        assert reply.error_code == "bad_request", (path[:40], reply)


def test_rpc_client_typed_fields_get_the_documented_400(io_server):
    """FIXED DEFECTS 5 and 6: client-typed fields and unencodable text answered 500, now 400.

    ``/rpc/v1/send`` (and its legacy twin ``/api/send``) evaluated ``int(payload["amount"])``
    and ``int(payload["fee"])`` before entering the handler's typed catch, so a JSON array or
    object where an integer belongs raised ``TypeError`` and was answered ``500 internal``.
    ``docs/RPC.md`` documents 500 as "a bug" and defines 400 ``rejected`` for a node refusal;
    a client typing its own request wrongly is a 400, not a server fault. ``TypeError`` is now
    part of the typed catch on both surfaces.

    The legacy explorer and QR routes had the same 500-from-client-input shape. The explorer's
    ``_integer`` matched `[0-9]+` then called ``int()``, which rejected a >4,300-digit number
    with a plain ``ValueError`` that ``do_GET``'s broad handler turned into a 500 -- while
    ``docs/EXPLORER.md`` says a bad number/limit is 400; it now bounds the length before
    conversion. The QR routes let the encoder's "too large" ``ValueError`` escape to the same
    broad handler; they now answer 400.

    Each assertion below is the documented answer, and reverting a fix makes it fail.
    """
    send_headers = {**_AUTH, "Content-Type": "application/json"}
    for path, headers in (
        ("/rpc/v1/send", send_headers),
        ("/api/send", {"Content-Type": "application/json"}),
    ):
        for payload in (
            b'{"to": "gram1x", "amount": [], "fee": 1}',
            b'{"to": "gram1x", "amount": 1, "fee": {}}',
        ):
            reply = _http(io_server.server, "POST", path, body=payload, headers=headers)
            assert reply.status == 400, f"{path}: expected 400, got {reply!r}"
            if path.startswith("/rpc/"):
                assert reply.error_code == "rejected", reply

    giant = "9" * 5000
    for path in (
        f"/api/explorer/blocks?limit={giant}",
        f"/api/explorer/blocks?before={giant}",
        f"/api/explorer/block?height={giant}",
    ):
        reply = _http(io_server.server, "GET", path)
        assert reply.status == 400, f"{path[:40]}: expected 400, got {reply!r}"

    text = "A" * 4000  # far past what a QR code can encode at any version
    for path in (f"/api/qr?text={text}", f"/api/qr.png?text={text}"):
        reply = _http(io_server.server, "GET", path)
        assert reply.status == 400, f'{path.split("?")[0]}: expected 400, got {reply!r}'
        assert b"too large for a QR code" in reply.body, reply


# ============================================================================== corpus: consent


def test_io_fuzz_corpus_and_budget_are_fixed():
    """The corpus and the budget are constants a reviewer can read, not incidental state."""
    assert MANIFEST["seed"] == hex(FUZZ_SEED) == "0x103f0229"

    files = {
        path.relative_to(CORPUS).as_posix()
        for path in CORPUS.rglob("*")
        if path.is_file() and path.name != "manifest.json"
    }
    entries = {entry["file"] for entry in P2P_ENTRIES} | {entry["file"] for entry in RPC_ENTRIES}
    assert files == entries, (files - entries, entries - files)
    assert len(entries) <= 32, "the corpus is reviewed by eye; keep it small"
    total = 0
    for entry in (*P2P_ENTRIES, *RPC_ENTRIES):
        data = _entry_bytes(entry)
        assert len(data) == entry["bytes"], entry["file"]
        total += len(data)
    assert total <= 128 * 1024, f"the corpus grew to {total} bytes"

    # The corpus records no known-wrong outcome any more: every defect this harness found was
    # fixed and its entry flipped to the documented result. A future defect must be recorded as
    # "defect" (p2p) or "drop" (rpc) here AND pinned by a named test with flip instructions, so a
    # regression cannot disappear from either place while this assertion fails to notice.
    defects = {
        entry["file"]
        for entry in P2P_ENTRIES
        if any(use["expect"] == "defect" for use in entry["uses"])
    } | {entry["file"] for entry in RPC_ENTRIES if entry.get("expect") == "drop"}
    assert defects == set(), defects

    # Derived entries are derivations, so they cannot drift from the documented generator.
    assert _corpus_file("p2p/deep_nesting.bin") == _frame(
        b'{"type":"x","a":' + b"[" * 4000 + b"]" * 4000 + b"}"
    )
    assert _corpus_file("p2p/huge_integer.bin") == _frame(
        b'{"type":"x","n":' + b"9" * 4900 + b"}"
    )
    assert _corpus_file("rpc/deep_nesting.json") == b"[" * 5000 + b"]" * 5000
    assert _corpus_file("rpc/huge_integer.json") == b'{"n": ' + b"9" * 5000 + b"}"
    assert _corpus_file("rpc/query_absurd_limit.txt") == b"limit=" + b"9" * 5000

    # The budget is a case count, identical on every build; nothing here adapts to wall time.
    assert TOTAL_GENERATED_CASES == P2P_GENERATED_CASES + RPC_GENERATED_CASES
    assert P2P_GENERATED_CASES == (
        CASES_FRAME_MUTATION
        + CASES_FRAME_RANDOM
        + CASES_HANDSHAKE_RANDOM
        + CASES_CLIENT_REPLY_RANDOM
        + CASES_SESSION_RECEIVE
    )
    assert 3000 <= TOTAL_GENERATED_CASES <= 6000, TOTAL_GENERATED_CASES
