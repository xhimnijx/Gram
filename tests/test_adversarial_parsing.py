"""Deterministic, fixed-budget fuzzing for the reference wire decoder (PLAN.md T-3).

Why this exists
---------------
T-3 asks for a corpus and a fuzz target on four surfaces: the wire decoder, the proof decoder,
the RPC and the p2p parser. Three of the four now have a committed corpus (``tests/corpus/
proof_decoder/`` for the proof decoders, ``tests/corpus/io_fuzz/`` for the RPC and p2p parsers).
This module owns the fourth: ``radix_core.wire.parse_statement_v1``, the reference codec that
turns a peer's transaction statement bytes into ``TransactionStatementV1``.

The earlier version of this file fuzzed that decoder from a *seed* only -- ``rng.randbytes`` and
single-byte flips. That was deterministic but not a corpus: no input that was known to be hostile
when it was committed was replayed by later builds, so a parser change could not be checked
against history. A corpus generated at test time is a seed, not a corpus. ``tests/corpus/
wire_decoder/`` fixes that: the files are checked in, the manifest pins their bytes and the
expected outcome, and ``test_wire_decoder_corpus_derivations_cannot_drift`` fails if the bytes
change. Deleting one entry fails ``test_wire_decoder_corpus_is_fixed_and_self_describing``; fixing
a parser defect means flipping the entry/assertion deliberately, never deleting it.

No fuzzing engine is used, for the same reason as ``tests/test_proof_fuzz.py`` and
``tests/test_io_fuzz.py``: ``atheris`` does not install on Windows (it is a libFuzzer target), and
the done-when asks for a fixed budget per build, not a wall-clock run. Every case count below is
a constant and every generator is seeded, so the budget is identical on every build and a failure
reproduces from the seed alone. There is no wall-clock adaptation; the one time assertion is a
generous regression guard against a case becoming unbounded.

What is asserted
----------------
* every committed entry behaves as the manifest says: ``accept`` means the decoded statement
  re-serializes to the identical bytes (a decoder that accepted a *non-canonical* encoding is a
  second bug hiding behind the first), ``reject`` means exactly ``ValueError`` carrying the
  documented reason. A refusal is a parser outcome a caller can act on; any other exception
  (``IndexError``, ``struct.error``, ``MemoryError``, ``RecursionError``) is an interface bug and
  fails the case that produced it.
* the corpus is fixed: the files on disk are exactly the manifest entries, the byte counts match,
  the two valid seeds equal the documented builders, every derived entry equals its documented
  derivation, and the total stays small enough to review by eye.
* 1,000 arbitrary byte strings (the original test's budget) and 1,400 deterministic mutations of
  the two valid seeds obey the same refuse-or-canonical-roundtrip contract.
* an over-``MAX_STATEMENT_BYTES`` buffer is refused from its length alone, without a frame parse,
  and non-``bytes`` arguments are refused with ``ValueError`` rather than raising something else.
* ``expected_chain_id`` is checked: the right chain id parses, a wrong one and a malformed one
  are refused with their own ``ValueError``.

What is NOT asserted
--------------------
* This is a seeded mutator over a reviewed corpus, not a coverage-guided fuzzer. It proves the
  refusal contract for the shapes encoded here; it does not prove the absence of parser bugs
  outside them. It does not replace review, a protocol model checker, or a real libFuzzer run on
  a platform that has one.
* The corpus's ``maximum_statement.bin`` is 32,385 bytes, so the mutation budget is deliberately
  split (1,200 cases on the 3.7 KB seed, 200 on the 32 KB seed) instead of running every strategy
  on the largest input.
* The decoder itself found no defect worth pinning when this corpus was written: every malformed
  shape below is already refused with ``ValueError`` and every accepted shape round-trips. If that
  changes, add the input and its current (wrong) outcome as a ``defect`` entry here and a named
  pin, rather than deleting the case.
"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from radix_core import encoding
from radix_core.crypto import output_leaf
from radix_core.encoding import encode_vec, frame, u16, u64
from radix_core.wire import (
    MAX_ITEMS,
    MAX_STATEMENT_BYTES,
    MIN_OUTPUT_FRAME_BYTES,
    OutputRecord,
    TAG_ADDRESS,
    TAG_OUTPUT,
    TAG_STATEMENT,
    TX_VERSION_V1,
    TransactionStatementV1,
    parse_statement_v1,
)

CORPUS = Path(__file__).resolve().parent / "corpus" / "wire_decoder"
MANIFEST = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
ENTRIES = MANIFEST["entries"]

#: Fixed seed and budget. Changing these changes what every build fuzzes, so they are
#: deliberately constants rather than environment variables.
FUZZ_SEED = 0x5241444958
CASES_RANDOM = 1000
CASES_SINGLE_BYTE = 130
CASES_MUTATION = 1200
CASES_MAXIMUM_MUTATION = 200
TOTAL_GENERATED_CASES = (
    CASES_RANDOM + CASES_SINGLE_BYTE + CASES_MUTATION + CASES_MAXIMUM_MUTATION
)

#: Baseline is well under a second; this is a regression guard against a case whose cost became
#: unbounded, not a performance target. The proof and io fuzz modules use the same shape of bound.
WALL_BUDGET_SECONDS = 20.0

U64_MAX = (1 << 64) - 1
N, M = b"n" * 64, b"m" * 64

#: Frame layout positions, derived from the constants the decoder itself uses. They are recomputed
#: here and asserted against the committed seed below, so a change to the frame layout shows up as
#: a test failure rather than as a silently wrong slice of the corpus.
HEADER_BYTES = len(encoding.MAGIC) + 1 + 2 + len(TAG_STATEMENT.encode("ascii")) + 2
NULLIFIER_COUNT_OFFSET = (
    HEADER_BYTES
    + (4 + 32)  # chain id field
    + (4 + 2)  # transaction version field
    + (4 + 8)  # anchor height field
    + (4 + 64)  # output root field
    + (4 + 8)  # fee field
    + 4  # the nullifier vector's own u32 field length
)


# ======================================================================================= builders


def make_output(index: int, size: int) -> OutputRecord:
    commitment = bytes([index + 1]) * 64
    kem = bytes([index + 2]) * 1088
    nonce = bytes([index + 3]) * 12
    ciphertext = bytes([index + 4]) * size
    return OutputRecord(commitment, kem, nonce, ciphertext, output_leaf(commitment, kem, nonce, ciphertext))


def sample_statement() -> TransactionStatementV1:
    """The documented valid shape: 2 inputs, ciphertexts at both ends of the allowed range."""
    return TransactionStatementV1(
        chain_id=b"c" * 32,
        anchor_height=U64_MAX,
        root_out=b"r" * 64,
        fee=U64_MAX,
        nullifiers=(N, M),
        outputs=(make_output(0, 156), make_output(1, 668)),
    )


def maximum_statement() -> bytes:
    """The largest statement the format permits: 16 inputs, 16 outputs at 668-byte ciphertexts."""
    statement = TransactionStatementV1(
        chain_id=b"c" * 32,
        anchor_height=U64_MAX,
        root_out=b"r" * 64,
        fee=U64_MAX,
        nullifiers=tuple(bytes([index + 1]) * 64 for index in range(MAX_ITEMS)),
        outputs=tuple(make_output(index, 668) for index in range(MAX_ITEMS)),
    )
    return statement.serialize()


def _output_parts(index: int, size: int) -> tuple[bytes, bytes, bytes, bytes]:
    return (
        bytes([index + 1]) * 64,
        bytes([index + 2]) * 1088,
        bytes([index + 3]) * 12,
        bytes([index + 4]) * size,
    )


def _raw_output_frame(
    index: int,
    size: int = 156,
    *,
    tag: str = TAG_OUTPUT,
    leaf: bytes | None = None,
    commitment: bytes | None = None,
) -> bytes:
    """An output frame built field-by-field, so a deliberately invalid field can be encoded."""
    commitment_value, kem, nonce, ciphertext = _output_parts(index, size)
    if commitment is not None:
        commitment_value = commitment
    if leaf is None:
        leaf = output_leaf(commitment_value, kem, nonce, ciphertext)
    return frame(tag, [commitment_value, kem, nonce, ciphertext, leaf])


def _raw_statement_vectors(*, version: int = TX_VERSION_V1, nullifier_vector: bytes,
                           output_vector: bytes) -> bytes:
    """A statement frame whose two vector fields are supplied already encoded (count + items)."""
    return frame(
        TAG_STATEMENT,
        [
            b"c" * 32,
            u16(version),
            u64(U64_MAX),
            b"r" * 64,
            u64(U64_MAX),
            nullifier_vector,
            output_vector,
        ],
    )


def _raw_statement(*, version: int = TX_VERSION_V1, nullifiers: tuple[bytes, ...],
                   output_frames: list[bytes]) -> bytes:
    return _raw_statement_vectors(
        version=version,
        nullifier_vector=encode_vec(nullifiers, max_count=MAX_ITEMS),
        output_vector=encode_vec(output_frames, max_count=MAX_ITEMS),
    )


def _vector_with_zero_count(minimum_field_bytes: int) -> bytes:
    """A vector field of legal length whose u16 count is 0, so ``decode_vec``'s minimum is reached."""
    return b"\x00\x00" + b"\x00" * (minimum_field_bytes - 2)


def _corpus(name: str) -> bytes:
    return (CORPUS / name).read_bytes()


# ==================================================================================== the contract


def _check_case(label: str, data: bytes) -> bool:
    """Run one input through the decoder; return True if it decoded, False if cleanly refused.

    A success must re-encode to the exact input -- otherwise the decoder accepted a non-canonical
    encoding, which for a consensus codec is a second bug hiding behind the first. Anything that
    is neither a canonical decode nor ``ValueError`` is an interface bug: a caller cannot tell
    "bad statement from a peer" from "our decoder is broken".
    """
    try:
        statement = parse_statement_v1(data)
    except ValueError:
        return False
    except Exception as error:  # noqa: BLE001 - the point is to catch everything
        pytest.fail(
            f"{label}: expected ValueError or a canonical statement, "
            f"got {type(error).__name__}: {error}"
        )
    assert statement.serialize() == data, f"{label}: decoder accepted a non-canonical encoding"
    return True


# ==================================================================================== the original


def test_deterministic_random_bytes_do_not_escape_parser_errors(capsys):
    """1,000 arbitrary byte strings: every one is a canonical statement or a ``ValueError``."""
    rng = random.Random(FUZZ_SEED)
    accepted = refused = 0
    started = time.perf_counter()
    for index in range(CASES_RANDOM):
        raw = rng.randbytes(rng.randrange(0, 2400))
        if _check_case(f"random #{index}", raw):
            accepted += 1
        else:
            refused += 1
    elapsed = time.perf_counter() - started
    assert accepted + refused == CASES_RANDOM
    assert refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(f"\nwire random fuzz: {CASES_RANDOM} cases in {elapsed:.2f}s "
              f"({accepted} decode/{refused} refuse)")


def test_single_byte_mutations_are_rejected_or_roundtrip_canonically():
    """Every single-byte flip of the valid seed is either refused or still canonical.

    The fixed 130 positions are the original test's budget: the first 128 bytes (frame header,
    chain id, version, anchor and the start of the root), the middle and the last byte.
    """
    encoded = sample_statement().serialize()
    # Probe header, values, vector headers, and nested output frames.
    positions = list(range(min(128, len(encoded)))) + [len(encoded) // 2, len(encoded) - 1]
    positions = sorted(set(positions))
    assert len(positions) == CASES_SINGLE_BYTE, len(positions)
    for position in positions:
        mutated = bytearray(encoded)
        mutated[position] ^= 0x80
        _check_case(f"single-byte flip at {position}", bytes(mutated))


# ===================================================================================== the corpus


def test_wire_decoder_corpus_entries_behave_as_documented():
    """The committed corpus is the reviewed set; each entry must do what the manifest says.

    ``reason`` is asserted too: a reject entry that is refused for the wrong reason (a decode
    failure from an earlier field, say) would not be exercising the parser path it was committed
    for. No entry is skipped, so a parser change that starts accepting a hostile input fails here.
    """
    accepted = refused = 0
    for entry in ENTRIES:
        data = _corpus(entry["file"])
        assert len(data) == entry["bytes"], entry["file"]
        if entry["expect"] == "accept":
            statement = parse_statement_v1(data)
            assert statement.serialize() == data, entry["file"]
            accepted += 1
        else:
            with pytest.raises(ValueError) as refused_error:
                parse_statement_v1(data)
            if "reason" in entry:
                assert entry["reason"].lower() in str(refused_error.value).lower(), (
                    entry["file"],
                    str(refused_error.value),
                )
            refused += 1
    assert accepted >= 2, "the corpus must contain accept controls"
    assert refused >= 10, "the corpus must contain hostile entries"
    assert accepted + refused == len(ENTRIES)


def test_wire_decoder_corpus_is_fixed_and_self_describing():
    """The corpus is a constant a reviewer can read, not incidental state."""
    assert MANIFEST["seed"] == hex(FUZZ_SEED) == "0x5241444958"

    files = {
        path.relative_to(CORPUS).as_posix()
        for path in CORPUS.rglob("*")
        if path.is_file() and path.name != "manifest.json"
    }
    entries = {entry["file"] for entry in ENTRIES}
    assert files == entries, (files - entries, entries - files)
    assert 10 <= len(entries) <= 32, "the corpus is reviewed by eye; keep it small"

    total = 0
    for entry in ENTRIES:
        data = _corpus(entry["file"])
        assert len(data) == entry["bytes"], entry["file"]
        assert len(data) <= 32 * 1024, entry["file"]
        total += len(data)
    assert total <= 128 * 1024, f"the corpus grew to {total} bytes"

    # No parser defect was known when this corpus was committed; every entry is a contract case.
    # A future defect is added here as "defect" AND pinned by a named test with flip instructions,
    # so it can never be quietly dropped from either place.
    defects = {entry["file"] for entry in ENTRIES if entry["expect"] == "defect" or "defect" in entry}
    assert defects == set()


def test_wire_decoder_corpus_derivations_cannot_drift():
    """Derived entries are derivations, so they cannot drift from the documented generator."""
    valid = _corpus("valid_statement.bin")
    maximum = _corpus("maximum_statement.bin")
    assert valid == sample_statement().serialize()
    assert maximum == maximum_statement()
    assert len(maximum) == MAX_STATEMENT_BYTES == len(maximum_statement())
    # The layout constants used by the derivations below are checked against the seed itself.
    assert valid[: len(encoding.MAGIC)] == encoding.MAGIC
    assert valid[len(encoding.MAGIC)] == encoding.FRAME_VERSION
    assert valid[NULLIFIER_COUNT_OFFSET:NULLIFIER_COUNT_OFFSET + 2] == b"\x02\x00"

    assert _corpus("bad_magic.bin") == b"X" + valid[1:]
    assert _corpus("bad_frame_version.bin") == (
        valid[: len(encoding.MAGIC)] + b"\x02" + valid[len(encoding.MAGIC) + 1:]
    )
    assert _corpus("truncated_header.bin") == valid[:12]
    assert _corpus("truncated_chain_id.bin") == valid[: HEADER_BYTES + 4 + 10]
    assert _corpus("truncated_last_byte.bin") == valid[:-1]
    assert _corpus("trailing_byte.bin") == valid + b"\x00"
    assert _corpus("absurd_field_length.bin") == (
        valid[:HEADER_BYTES] + b"\xff\xff\xff\xff" + valid[HEADER_BYTES + 4:]
    )
    assert _corpus("nullifier_count_max.bin") == (
        valid[:NULLIFIER_COUNT_OFFSET] + b"\xff\xff" + valid[NULLIFIER_COUNT_OFFSET + 2:]
    )

    assert _corpus("version_2.bin") == _raw_statement(
        version=2,
        nullifiers=(N, M),
        output_frames=[_raw_output_frame(0), _raw_output_frame(1)],
    )
    assert _corpus("duplicate_nullifier.bin") == _raw_statement(
        nullifiers=(N, N),
        output_frames=[_raw_output_frame(0), _raw_output_frame(1)],
    )
    assert _corpus("duplicate_commitment.bin") == _raw_statement(
        nullifiers=(N, M),
        output_frames=[_raw_output_frame(0), _raw_output_frame(0)],
    )
    assert _corpus("bad_leaf.bin") == _raw_statement(
        nullifiers=(N,),
        output_frames=[_raw_output_frame(0, leaf=b"\x00" * 64)],
    )
    assert _corpus("wrong_output_tag.bin") == _raw_statement(
        nullifiers=(N,),
        output_frames=[_raw_output_frame(0, tag=TAG_ADDRESS)],
    )
    assert _corpus("zero_nullifiers.bin") == _raw_statement_vectors(
        nullifier_vector=_vector_with_zero_count(2 + 4 + 64),
        output_vector=encode_vec([_raw_output_frame(0)], max_count=MAX_ITEMS),
    )
    assert _corpus("zero_outputs.bin") == _raw_statement_vectors(
        nullifier_vector=encode_vec([N], max_count=MAX_ITEMS),
        output_vector=_vector_with_zero_count(2 + 4 + MIN_OUTPUT_FRAME_BYTES),
    )
    # A ciphertext just below the minimum is refused by the output frame's own length schema; one
    # just above the maximum makes the whole nested frame too long, so the vector cap refuses it.
    assert _corpus("ciphertext_below_min.bin") == _raw_statement(
        nullifiers=(N,),
        output_frames=[_raw_output_frame(0, 155, leaf=b"\x00" * 64)],
    )
    assert _corpus("ciphertext_above_max.bin") == _raw_statement(
        nullifiers=(N,),
        output_frames=[_raw_output_frame(0, 669, leaf=b"\x00" * 64)],
    )


# ====================================================================================== mutation


def _mutations(rng: random.Random, blob: bytes, count: int):
    """Deterministic mutations of a valid statement; one case per iteration.

    Five strategies, because they exercise different decoder paths: a bit flip keeps every length
    and corrupts a field, a truncation and an append are the classic short/over-long reads, a
    delete is a short read that keeps the outer frame, and a 4-byte overwrite is the corrupted
    length prefix the threat model calls out.
    """
    claims = (0, 1, 4, 5, len(blob) - 1, len(blob) + 1, MAX_STATEMENT_BYTES, 0x7FFFFFFF, 0xFFFFFFFF)
    for _ in range(count):
        mode = rng.randrange(5)
        if mode == 0:  # bit flip
            out = bytearray(blob)
            position = rng.randrange(len(out))
            out[position] ^= 1 << rng.randrange(8)
            yield "bit_flip", bytes(out)
        elif mode == 1:  # truncate
            yield "truncate", blob[: rng.randrange(len(blob))]
        elif mode == 2:  # append
            yield "append", blob + rng.randbytes(rng.randrange(1, 9))
        elif mode == 3:  # delete a short run
            out = bytearray(blob)
            position = rng.randrange(len(out))
            del out[position : position + rng.randrange(1, 5)]
            yield "delete", bytes(out)
        else:  # corrupt a 4-byte length field
            out = bytearray(blob)
            position = rng.randrange(0, len(out) - 4)
            out[position : position + 4] = rng.choice(claims).to_bytes(4, "little")
            yield "length_overwrite", bytes(out)


def test_wire_decoder_fixed_budget_mutation_fuzz(capsys):
    """1,400 deterministic mutations of the valid and maximum seeds against the real decoder."""
    rng = random.Random(FUZZ_SEED ^ 0x3A7E)
    accepted = refused = 0
    cases = list(_mutations(rng, _corpus("valid_statement.bin"), CASES_MUTATION)) + list(
        _mutations(rng, _corpus("maximum_statement.bin"), CASES_MAXIMUM_MUTATION)
    )
    assert len(cases) == CASES_MUTATION + CASES_MAXIMUM_MUTATION
    started = time.perf_counter()
    for label, data in cases:
        if _check_case(f"mutation {label}", data):
            accepted += 1
        else:
            refused += 1
    elapsed = time.perf_counter() - started
    # A mutator that only truncated would never exercise the decode path, and one that only
    # bit-flipped would rarely exercise the refusal path; the budget must reach both.
    assert accepted > 0 and refused > 0
    assert elapsed < WALL_BUDGET_SECONDS
    with capsys.disabled():
        print(
            f"\nwire mutation fuzz: {len(cases)} cases in {elapsed:.2f}s "
            f"({accepted} decode/{refused} refuse)"
        )


def test_wire_decoder_mutator_is_reproducible_from_the_seed():
    """Two runs of the same generator must produce the same cases, byte for byte."""
    for seed, blob, count in (
        (FUZZ_SEED ^ 0x3A7E, _corpus("valid_statement.bin"), 25),
        (FUZZ_SEED ^ 0x3A7E, _corpus("maximum_statement.bin"), 10),
    ):
        first = list(_mutations(random.Random(seed), blob, count))
        second = list(_mutations(random.Random(seed), blob, count))
        assert first == second


# ================================================================================== length bounds


def test_wire_decoder_oversized_statement_is_refused_from_length_alone(capsys):
    """A buffer over ``MAX_STATEMENT_BYTES`` is refused before any frame parse, and quickly."""
    started = time.perf_counter()
    for size in (MAX_STATEMENT_BYTES + 1, 4 * MAX_STATEMENT_BYTES):
        with pytest.raises(ValueError, match="exceeds size limit"):
            parse_statement_v1(b"\x00" * size)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0
    with capsys.disabled():
        print(f"\nwire length guard: refused {MAX_STATEMENT_BYTES + 1} and "
              f"{4 * MAX_STATEMENT_BYTES} bytes in {elapsed:.3f}s")


def test_wire_decoder_non_bytes_and_chain_id_arguments_are_refused():
    """The decoder's non-wire arguments are part of its contract too."""
    valid = _corpus("valid_statement.bin")
    statement = parse_statement_v1(valid, expected_chain_id=b"c" * 32)
    assert statement.chain_id == b"c" * 32
    with pytest.raises(ValueError, match="chain ID mismatch"):
        parse_statement_v1(valid, expected_chain_id=b"x" * 32)
    for bad in (b"", b"x" * 31, b"x" * 33, bytearray(b"x" * 32), "x" * 32):
        with pytest.raises(ValueError, match="expected chain ID must be 32 bytes"):
            parse_statement_v1(valid, expected_chain_id=bad)
    for bad in (bytearray(valid), memoryview(valid), valid.decode("latin-1"), None, 0):
        with pytest.raises(ValueError, match="frame encoding must be bytes"):
            parse_statement_v1(bad)
