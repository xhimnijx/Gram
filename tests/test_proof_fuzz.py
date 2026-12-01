"""Deterministic, fixed-budget fuzzing for the proof decoders (PLAN.md C-11).

Why this exists
---------------
A proof arrives from an untrusted peer. The decoder is the first code that touches
those bytes, so it must be safe *before* anything verifies the proof: every size it
reads must be bounded, every short read rejected explicitly, and every refusal must
be one specific, catchable exception rather than an ``IndexError``, ``struct.error``
or ``MemoryError`` that a caller would have to treat as an internal fault.

No fuzzing engine is used. ``atheris`` does not install on Windows (libFuzzer target),
and the plan's done-when asks for "a fuzz corpus runs in CI for a fixed budget per
build" -- a deterministic seeded mutator over a committed corpus meets that. Every
case count below is a constant, so the budget is identical on every build and the
same failure reproduces from the seed alone. There is no wall-clock adaptation; the
only time assertion is a generous regression guard against a case becoming unbounded.

Coverage (fixed, not incidental):

* ``codec.decode_proof`` -- 1,200 malformed-shape/short inputs plus 120 in-place
  mutations of a real 21,760-byte proof (bit flips, truncations, appends, and 4-byte
  "length field" overwrites with 2^32-1-style values);
* ``setmembership.decode_bounded`` -- 800 cases including wire-claimed huge counts;
* ``ring.decode`` -- 800 random/truncated polynomial encodings;
* ``sigma.OpeningProof.decode`` -- 30 mutations;
* ``aggregation.AggregationProof.decode`` -- 12 mutations plus count corruption.

The corpus lives in ``tests/corpus/proof_decoder/``: one real proof plus a handful of
tiny wire-abuse probes. The real proof also pins the format byte for byte -- it must
still decode to itself, which is the C-11 "no format change" invariant.
"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from radix_core.candidate_b.lattice import aggregation, ring, setmembership as S, sigma
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import codec

CORPUS = Path(__file__).resolve().parent / "corpus" / "proof_decoder"
MANIFEST = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
SHAPE = MANIFEST["shape"]

#: Fixed seed and budget. Changing these changes what the build fuzzes, so they are
#: deliberately constants rather than environment variables.
FUZZ_SEED = 0xC11F022
CASES_CHEAP_DECODE = 1200
CASES_DEEP_MUTATION = 120
CASES_BOUNDED_DECODE = 800
CASES_RING_DECODE = 800
CASES_SIGMA_DECODE = 30
CASES_AGGREGATION_DECODE = 12
TOTAL_CASES = (
    CASES_CHEAP_DECODE
    + CASES_DEEP_MUTATION
    + CASES_BOUNDED_DECODE
    + CASES_RING_DECODE
    + CASES_SIGMA_DECODE
    + CASES_AGGREGATION_DECODE
)

#: Baseline is a couple of seconds; this is a regression guard, not a perf target.
WALL_BUDGET_SECONDS = 20.0

#: The reference proof encoding: depth 2, rows 4. Pinned because the Python decoder is
#: the format's specification; if this changes, existing proofs stop being decodable.
VALID_PROOF_BYTES = 21_760

_TINY = b"\x00"
_LENGTH_CLAIMS = (0xFFFFFFFF, 0x7FFFFFFF, 0x40000000, 0x10000000)


def _corpus(name: str) -> bytes:
    return (CORPUS / name).read_bytes()


def _shape_kwargs() -> dict:
    return {
        "depth": SHAPE["depth"],
        "rows": SHAPE["rows"],
        "range_count": SHAPE["range_count"],
    }


def _decode_proof(data: bytes) -> S.Proof:
    return codec.decode_proof(data, **_shape_kwargs())


def _check_case(label: str, data: bytes, call, allowed: tuple[type[BaseException], ...],
                encode) -> bool:
    """Run one case; return True if it decoded, False if it was cleanly refused.

    A success must re-encode to the exact input -- otherwise the decoder accepted a
    non-canonical encoding, which for a consensus codec is a second bug hiding behind
    the first. Anything outside `allowed` is an interface bug: a caller cannot tell
    "bad proof from a peer" from "our decoder is broken".
    """
    try:
        value = call()
    except allowed:
        return False
    except Exception as error:  # noqa: BLE001 - the point is to catch everything
        names = "/".join(item.__name__ for item in allowed)
        pytest.fail(
            f"{label}: expected a clean refusal ({names}) or a canonical decode, "
            f"got {type(error).__name__}: {error}"
        )
    assert encode(value) == data, f"{label}: decode accepted a non-canonical encoding"
    return True


def _mutations(rng: random.Random, blob: bytes, count: int):
    """Deterministic mutations of a valid encoding, one per case.

    Four strategies, because they exercise different decoder paths: a bit flip keeps
    the length (deep decode, canonicality check), a truncation and an append are the
    classic short/over-long reads, and a 4-byte overwrite is the corrupted length
    field the threat model calls out explicitly.
    """
    for _ in range(count):
        mode = rng.randrange(4)
        if mode == 0:  # bit flip
            out = bytearray(blob)
            position = rng.randrange(len(out))
            out[position] ^= 1 << rng.randrange(8)
            yield "bit_flip", bytes(out)
        elif mode == 1:  # truncate
            yield "truncate", blob[: rng.randrange(len(blob))]
        elif mode == 2:  # append
            yield "append", blob + rng.randbytes(rng.randrange(1, 9))
        else:  # corrupt a 4-byte length field
            out = bytearray(blob)
            position = rng.randrange(0, len(out) - 4)
            out[position : position + 4] = rng.choice(_LENGTH_CLAIMS).to_bytes(4, "little")
            yield "length_overwrite", bytes(out)


#: Shape arguments a caller could get wrong or a future wire format could carry. Each
#: must be refused before it sizes an allocation.
_BAD_SHAPES = (
    {"depth": 0},
    {"depth": 1},
    {"depth": -3},
    {"depth": "2"},
    {"depth": None},
    {"depth": True},
    {"depth": 10**9},
    {"rows": 0},
    {"rows": -1},
    {"rows": "4"},
    {"rows": 2**64},
    {"rows": 10**9},
    {"range_count": -1},
    {"range_count": "0"},
    {"range_count": 10**9},
)


def _cheap_cases(rng: random.Random, count: int):
    """Wrong-length/garbage inputs and corrupted shape arguments."""
    for index in range(count):
        shape = _shape_kwargs()
        if index % 3 == 0:
            shape.update(rng.choice(_BAD_SHAPES))
        if index % 2 == 0:
            length = rng.randrange(0, VALID_PROOF_BYTES + 4096)
            data = rng.randbytes(length) if length else b""
        else:
            data = rng.choice((b"", _TINY, b"\xff" * 4))
        yield f"cheap #{index} {shape}", data, shape


def _bounded_cases(rng: random.Random, count: int):
    """``decode_bounded`` inputs, including counts no real proof could carry."""
    maximum = S.max_bounded_polys()
    per_poly = 2 * SMILE.ring_degree
    for _ in range(count):
        mode = rng.randrange(4)
        if mode == 0:  # exactly the declared length: exercises the accept path
            count_polys = rng.randrange(0, 5)
            yield rng.randbytes(count_polys * per_poly), count_polys
        elif mode == 1:  # wrong length: exercises the truncation/trailing check
            count_polys = rng.randrange(0, 5)
            yield rng.randbytes(rng.randrange(0, 4 * per_poly)), count_polys
        elif mode == 2:  # a wire-claimed count above the maximum proof
            yield rng.randbytes(rng.randrange(0, 64)), rng.choice(
                (2**31, 2**20, maximum + 1)
            )
        else:  # a count that is not a non-negative integer at all
            yield _TINY, rng.choice((-1, "1", 1.5, None))


def _ring_cases(rng: random.Random, count: int):
    for _ in range(count):
        mode = rng.randrange(3)
        if mode == 0:
            yield rng.randbytes(SMILE.ring_degree * 4)
        elif mode == 1:
            yield rng.randbytes(rng.randrange(0, SMILE.ring_degree * 4 + 8))
        else:
            data = rng.randbytes(SMILE.ring_degree * 4)
            yield data[: -rng.randrange(1, 5)]


def _synthetic_sigma_proof() -> sigma.OpeningProof:
    zero = ring.zero()
    return sigma.OpeningProof(
        challenge=(0,) * SMILE.ring_degree,
        response=tuple(zero for _ in range(SMILE.matrix_cols)),
    )


def _synthetic_aggregation_proof(pi: sigma.OpeningProof) -> aggregation.AggregationProof:
    zero = ring.zero()
    rows = tuple(zero for _ in range(SMILE.matrix_rows))
    return aggregation.AggregationProof(
        w=rows,
        omega=aggregation.Omega(f=rows, g=rows, g_w=zero),
        response=tuple(zero for _ in range(SMILE.matrix_cols)),
        pi=pi,
    )


def _fuzz_all() -> dict[str, dict[str, int]]:
    """Run the whole fixed budget once; return per-strategy case counts."""
    rng = random.Random(FUZZ_SEED)
    valid = _corpus("valid_depth2_rows4.bin")
    stats: dict[str, dict[str, int]] = {}

    def record(name: str, accepted: int, refused: int) -> None:
        stats[name] = {"cases": accepted + refused, "accepted": accepted, "refused": refused}

    accepted = refused = 0
    for label, data, shape in _cheap_cases(rng, CASES_CHEAP_DECODE):
        ok = _check_case(
            label,
            data,
            lambda d=data, k=shape: codec.decode_proof(d, **k),
            (codec.CodecError,),
            lambda proof: proof.encode(),
        )
        accepted += ok
        refused += not ok
    record("decode_proof_cheap", accepted, refused)

    accepted = refused = 0
    for index, (operation, data) in enumerate(
        _mutations(rng, valid, CASES_DEEP_MUTATION)
    ):
        ok = _check_case(
            f"decode_proof deep #{index} {operation}",
            data,
            lambda d=data: _decode_proof(d),
            (codec.CodecError,),
            lambda proof: proof.encode(),
        )
        accepted += ok
        refused += not ok
    record("decode_proof_deep", accepted, refused)

    accepted = refused = 0
    for index, (data, count) in enumerate(_bounded_cases(rng, CASES_BOUNDED_DECODE)):
        ok = _check_case(
            f"decode_bounded #{index} count={count!r}",
            data,
            lambda d=data, c=count: S.decode_bounded(d, c),
            (S.SetMembershipError,),
            lambda polys: S.encode_bounded(polys),
        )
        accepted += ok
        refused += not ok
    record("decode_bounded", accepted, refused)

    accepted = refused = 0
    for index, data in enumerate(_ring_cases(rng, CASES_RING_DECODE)):
        ok = _check_case(
            f"ring.decode #{index}",
            data,
            lambda d=data: ring.decode(d),
            (ValueError,),
            lambda poly: ring.encode(poly),
        )
        accepted += ok
        refused += not ok
    record("ring_decode", accepted, refused)

    pi = _synthetic_sigma_proof()
    sigma_bytes = pi.encode()
    accepted = refused = 0
    for index, (operation, data) in enumerate(
        _mutations(rng, sigma_bytes, CASES_SIGMA_DECODE)
    ):
        ok = _check_case(
            f"sigma.decode #{index} {operation}",
            data,
            lambda d=data: sigma.OpeningProof.decode(d),
            (sigma.SigmaError,),
            lambda proof: proof.encode(),
        )
        accepted += ok
        refused += not ok
    record("sigma_decode", accepted, refused)

    aggregation_bytes = _synthetic_aggregation_proof(pi).encode()
    accepted = refused = 0
    for index, (operation, data) in enumerate(
        _mutations(rng, aggregation_bytes, CASES_AGGREGATION_DECODE)
    ):
        ok = _check_case(
            f"aggregation.decode #{index} {operation}",
            data,
            lambda d=data: aggregation.AggregationProof.decode(d, SHAPE["rows"]),
            (aggregation.AggregationError,),
            lambda proof: proof.encode(),
        )
        accepted += ok
        refused += not ok
    record("aggregation_decode", accepted, refused)

    return stats


def test_corpus_valid_proof_still_decodes_byte_identically():
    """The committed valid proof is the format pin: C-11 may not change encoding."""
    raw = _corpus("valid_depth2_rows4.bin")
    assert len(raw) == VALID_PROOF_BYTES == codec._proof_shape_bytes(
        SHAPE["depth"], SHAPE["rows"], SHAPE["range_count"], SMILE
    )[0]
    proof = _decode_proof(raw)
    assert isinstance(proof, S.Proof)
    assert proof.encode() == raw
    assert len(proof.challenge) == SMILE.ring_degree
    assert len(proof.challenge_prime) == SMILE.ring_degree
    assert all(value in (-1, 0, 1) for value in proof.challenge + proof.challenge_prime)
    # And every corpus file is exactly the bytes the manifest says it is.
    for entry in MANIFEST["entries"]:
        assert len(_corpus(entry["file"])) == entry["bytes"], entry["file"]


def test_corpus_entries_decode_or_refuse_cleanly():
    for entry in MANIFEST["entries"]:
        data = _corpus(entry["file"])
        label = f"corpus {entry['file']}"
        if entry["expect"] == "decode":
            proof = _decode_proof(data)
            assert proof.encode() == data, label
        else:
            with pytest.raises(codec.CodecError):
                _decode_proof(data)


def test_corpus_is_small_and_self_describing():
    """A corpus of a few files, not thousands: it is committed and reviewed by eye."""
    files = {path.name for path in CORPUS.glob("*.bin")}
    entries = {entry["file"] for entry in MANIFEST["entries"]}
    assert files == entries
    assert len(entries) <= 16
    for entry in MANIFEST["entries"]:
        assert len(_corpus(entry["file"])) <= 32 * 1024, entry["file"]
    total = sum(len(_corpus(entry["file"])) for entry in MANIFEST["entries"])
    assert total <= 128 * 1024

    # The derived entries are derivations, so they cannot drift from the valid seed.
    valid = _corpus("valid_depth2_rows4.bin")
    assert _corpus("truncated_1024.bin") == valid[:1024]
    assert _corpus("noncanonical_coefficient.bin") == (
        SMILE.modulus.to_bytes(4, "little") + valid[4:]
    )
    assert _corpus("nonternary_challenge.bin") == valid[:-1] + b"\xfe"


def test_mutator_is_reproducible_from_the_seed():
    """Two runs of the same generator must produce the same cases, byte for byte."""
    generators = (
        ("mutations", lambda rng: _mutations(rng, _corpus("valid_depth2_rows4.bin"), 25)),
        ("cheap", lambda rng: _cheap_cases(rng, 25)),
        ("bounded", lambda rng: _bounded_cases(rng, 25)),
        ("ring", lambda rng: _ring_cases(rng, 25)),
    )
    for name, build in generators:
        first = list(build(random.Random(FUZZ_SEED)))
        second = list(build(random.Random(FUZZ_SEED)))
        assert first == second, name


def test_wire_lengths_are_refused_before_allocation():
    """A few bytes must never be able to ask for a multi-gigabyte decode."""
    started = time.perf_counter()
    with pytest.raises(S.SetMembershipError):
        S.decode_bounded(b"", 2**31)
    with pytest.raises(S.SetMembershipError):
        S.decode_bounded(b"", S.max_bounded_polys() + 1)
    with pytest.raises(S.SetMembershipError):
        S.decode_bounded(b"", -1)
    for shape in (
        {"depth": 10**9, "rows": SHAPE["rows"]},
        {"depth": SHAPE["depth"], "rows": 10**9},
        {"depth": SHAPE["depth"], "rows": SHAPE["rows"], "range_count": 10**9},
    ):
        with pytest.raises(codec.CodecError):
            codec.decode_proof(b"", **shape)
    with pytest.raises(aggregation.AggregationError):
        aggregation.AggregationProof.decode(b"", 2**31)
    # The regression this guards is super-linear, so a linear bound is enough: the
    # fixed implementation refuses in microseconds.
    assert time.perf_counter() - started < 1.0


def test_truncated_bounded_response_is_refused_not_zero_padded():
    """The old `decode_bounded` read past the end of a short buffer and returned zeros."""
    with pytest.raises(S.SetMembershipError, match="expected 512"):
        S.decode_bounded(b"\x00" * 256, 2)
    with pytest.raises(S.SetMembershipError, match="expected 256"):
        S.decode_bounded(b"\x00" * 512, 1)


def test_noncanonical_proof_fields_are_refused_by_the_decoder():
    valid = _corpus("valid_depth2_rows4.bin")
    with pytest.raises(codec.CodecError, match="non-canonical"):
        _decode_proof(SMILE.modulus.to_bytes(4, "little") + valid[4:])
    with pytest.raises(codec.CodecError, match="challenge"):
        _decode_proof(valid[:-1] + b"\xfe")
    with pytest.raises(codec.CodecError):
        _decode_proof(valid + b"\x00")


def test_deterministic_fuzz_budget_runs_in_a_fixed_budget(capsys):
    started = time.perf_counter()
    stats = _fuzz_all()
    elapsed = time.perf_counter() - started

    assert stats["decode_proof_cheap"]["cases"] == CASES_CHEAP_DECODE
    assert stats["decode_proof_deep"]["cases"] == CASES_DEEP_MUTATION
    assert stats["decode_bounded"]["cases"] == CASES_BOUNDED_DECODE
    assert stats["ring_decode"]["cases"] == CASES_RING_DECODE
    assert stats["sigma_decode"]["cases"] == CASES_SIGMA_DECODE
    assert stats["aggregation_decode"]["cases"] == CASES_AGGREGATION_DECODE
    assert sum(item["cases"] for item in stats.values()) == TOTAL_CASES

    accepted = sum(item["accepted"] for item in stats.values())
    refused = sum(item["refused"] for item in stats.values())
    assert accepted + refused == TOTAL_CASES
    # The budget must reach both outcomes: a mutator that only ever truncates would
    # never exercise the decode path, and one that only bit-flips would never exercise
    # the refusal path.
    assert accepted > 0 and refused > 0

    # Fixed budget is a case count; this wall-clock bound only catches a case whose
    # cost became unbounded (the bug C-11 exists to prevent).
    assert elapsed < WALL_BUDGET_SECONDS, (
        f"{TOTAL_CASES} cases took {elapsed:.2f}s, budget {WALL_BUDGET_SECONDS}s"
    )
    summary = ", ".join(
        f"{name}={item['cases']} ({item['accepted']} decode/{item['refused']} refuse)"
        for name, item in stats.items()
    )
    with capsys.disabled():
        print(f"\nproof-decoder fuzz: {TOTAL_CASES} cases in {elapsed:.2f}s: {summary}")
