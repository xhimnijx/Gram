"""Batch verification: N proofs, one Rust process, N verdicts.

Where the verification cost actually is
---------------------------------------
`docs/LATENCY.md` §4.1 measured the proof-verification stage of a block at **239 ms per
input**. That stage is not the lattice algebra: it is Python serialising a 2.97 MB request
(the public keys, the matrix and a 1024-member ring), writing it, starting a process, and
the Rust verifier parsing those 2.97 MB and checking the proof. This module removes the
per-proof overhead *and* uses the cores:

* **Amortised setup (batching).** The public keys (`B_0`, the `b_i`, the matrix `A`) are the
  same for every proof in a block. They are serialised once for the whole batch instead of
  once per proof, and one subprocess is started instead of one per proof.
* **Parallel proofs.** The proofs themselves are independent, so the Rust verifier checks
  them on several threads. This is parallelism, not algebraic batching: every stage of a
  verification depends on that proof's own `c'` and gammas, so two proofs share nothing but
  the statement (see `proof_rust/src/verifier.rs` and `bench_batch`).

There is **no true algebraic batching** in SMILE as implemented -- no shared NTTs, no
vectorised ring operations across proofs, no single pass over the ring pool that two proofs
can share. `proof_rust/src/bin/bench_batch.rs` measures the one step a random-linear-combination
batch check could amortise (the final equation) and it is not where the time goes. Saying
"batching" here means batching the *setup and the process*, and parallelising the algebra.

Determinism
-----------
A verdict is a pure function of its entry. The batch result is returned in input order and is
identical for every thread count; `verify_batch` validates the binary's output line count and
alphabet and refuses anything else rather than guessing. The differential test
(`tests/test_f3_batch_verify.py`) compares every verdict against the shipped one-proof
verifier on valid and invalid inputs.

Wire format
-----------
This is an **internal** request format for the batch binary, not a chain wire format: nothing
in a block or a transaction changes, and `PROTOCOL_VERSION` is untouched. The format is
documented in `proof_rust/src/bin/verify_batch_request.rs`; the first eight bytes are the
magic `b"RADIXVB1"`, so a mismatched or stale binary fails loudly.
"""

from __future__ import annotations

import array
import os
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import ring, setmembership as S
from .params import SMILE, SmileParameters
from .ring import Poly

BATCH_MAGIC = b"RADIXVB1"
#: Bumped only if the request layout changes; the binary checks the magic, not this number.
BATCH_FORMAT = 1

_REPO_ROOT = Path(__file__).resolve().parents[3]
_BINARY_NAME = "verify_batch_request.exe" if os.name == "nt" else "verify_batch_request"
_ENV_OVERRIDE = "RADIX_VERIFY_BATCH_BIN"
_DEFAULT_TIMEOUT = 600


class BatchVerifyError(RuntimeError):
    """The batch verifier could not be run, or answered something that is not a verdict list."""


class BatchShapeError(BatchVerifyError):
    """The keys or the entries cannot be put in one batch request."""


@dataclass(frozen=True)
class BatchEntry:
    """One proof and everything its verdict depends on.

    `statement` is the statement the proof was made over -- for a tagged spend that is the
    extended one, `A_ext = [A; A']` and `(pk_j, T)` for every member. `relations` is the
    optional linear-relation list (`setmembership.LinearRelation`), empty for the testnet's
    spend proofs.
    """

    statement: S.Statement
    proof: S.Proof
    message: bytes
    relations: tuple = ()


def binary_path() -> Path:
    """The batch verifier binary: `RADIX_VERIFY_BATCH_BIN`, or the release build in-tree."""
    override = os.environ.get(_ENV_OVERRIDE)
    if override:
        return Path(override)
    return _REPO_ROOT / "proof_rust" / "target" / "release" / _BINARY_NAME


def _source_mtime() -> float | None:
    """The newest mtime of the Rust sources the binary is a build of, or None if unreadable."""
    source_dir = _REPO_ROOT / "proof_rust" / "src"
    manifest = _REPO_ROOT / "proof_rust" / "Cargo.toml"
    if not source_dir.is_dir():
        return None
    newest = 0.0
    try:
        for path in source_dir.rglob("*"):
            if path.is_file() and path.suffix in (".rs", ".toml"):
                newest = max(newest, path.stat().st_mtime)
        if manifest.is_file():
            newest = max(newest, manifest.stat().st_mtime)
    except OSError:
        return None
    return newest or None


def stale() -> str | None:
    """A reason the batch binary predates the verifier sources, or None if it is current.

    A stale verifier binary is the same invisible trap the shipped seam documents
    (`radix_testnet.rust_backend.stale`): it would answer verdicts computed by older code
    while every test that exercises the seam passes, because the binary exists. A binary older
    than its sources cannot be evidence about those sources.
    """
    binary = binary_path()
    if not binary.exists():
        return None
    newest = _source_mtime()
    if newest is None:
        return None
    built = binary.stat().st_mtime
    if built < newest:
        import datetime

        return (
            f"{binary.name} is older than the Rust sources it implements "
            f"({datetime.datetime.fromtimestamp(built):%Y-%m-%d %H:%M} vs "
            f"{datetime.datetime.fromtimestamp(newest):%Y-%m-%d %H:%M}). Run: cd proof_rust && "
            "cargo build --release --bin verify_batch_request"
        )
    return None


def available() -> bool:
    """Whether the batch binary exists and is not older than the sources it implements.

    Callers that need it should refuse clearly rather than fall back: a node that silently
    verifies one proof at a time while claiming to batch is worse than one that says the
    binary is missing.
    """
    return binary_path().exists() and stale() is None


# --------------------------------------------------------------------- request serialisation
def _pack_poly(poly: Poly, parameters: SmileParameters) -> bytes:
    """One polynomial as 4-byte little-endian coefficients, exactly like `ring.encode`.

    `array.tobytes()` is a C-level pack of the coefficient tuple; `ring.encode` writes each
    coefficient with `int.to_bytes` in a Python loop, which is 14x slower at this size and is
    measured in `experiments/f3_parallel.py`. The bytes are identical -- `ring.encode` remains
    the single canonical definition, and the tests assert equality.
    """
    if len(poly) != parameters.ring_degree:
        raise BatchShapeError("a polynomial has the wrong degree for this manifest")
    try:
        packed = array.array("I", poly)
    except (OverflowError, TypeError) as error:
        raise BatchShapeError(f"a coefficient is not an unsigned 32-bit integer: {error}") from None
    if sys.byteorder != "little":
        packed.byteswap()
    return packed.tobytes()


def _pack_polys(polys, parameters: SmileParameters) -> bytes:
    return b"".join(_pack_poly(poly, parameters) for poly in polys)


def _pack_rows(rows, parameters: SmileParameters) -> bytes:
    """A row-major grid of polynomials (keys, matrix, ring) as one flat run."""
    return b"".join(_pack_poly(poly, parameters) for row in rows for poly in row)


def _encode_bounded(polys, parameters: SmileParameters) -> bytes:
    """Two bytes per coefficient, centred -- the `setmembership.Proof.encode` layout."""
    modulus = parameters.modulus
    half = modulus // 2
    out = bytearray()
    for poly in polys:
        if len(poly) != parameters.ring_degree:
            raise BatchShapeError("a response polynomial has the wrong degree")
        centred = [value - modulus if value > half else value for value in poly]
        packed = array.array("h", centred)
        if sys.byteorder != "little":
            packed.byteswap()
        out += packed.tobytes()
    return bytes(out)


def _encode_proof(proof: S.Proof, parameters: SmileParameters) -> bytes:
    """`setmembership.Proof.encode`, with the C-level packers.

    Kept byte-identical by `tests/test_f3_batch_verify.py::test_fast_encoders_match_the_reference`.
    The proof layout is consensus data (the chain hashes it into a transaction id), so the test
    compares the bytes against the reference encoder rather than trusting this comment.
    """
    body = _pack_polys(
        tuple(proof.commitment) + (proof.h, proof.omega), parameters
    )
    body += _encode_bounded(proof.response_prime, parameters)
    body += _encode_bounded(proof.response, parameters)
    body += bytes(coefficient + 1 for coefficient in proof.challenge)
    body += bytes(coefficient + 1 for coefficient in proof.challenge_prime)
    return body


def _u32(value: int) -> bytes:
    return struct.pack("<I", value)


def _i32(value: int) -> bytes:
    return struct.pack("<i", value)


def _validate(keys, entries: tuple[BatchEntry, ...], parameters: SmileParameters) -> tuple[int, int, int, int, int]:
    """Check that the batch is one parameter set; return `(depth, rows, cols, width, ring_size)`."""
    sm = parameters
    if not isinstance(keys, S.Keys):
        raise BatchShapeError("keys must be a setmembership.Keys")
    if not entries:
        raise BatchShapeError("a batch needs at least one entry")
    depth = keys.depth
    rows = keys.count
    first_matrix = entries[0].statement.matrix
    cols = len(first_matrix[0]) if first_matrix else 0
    if rows != len(first_matrix):
        raise BatchShapeError(
            f"the keys are for {rows} rows but the first statement's matrix has "
            f"{len(first_matrix)} -- the batch format carries the matrix once, so every "
            f"entry must be proved against the same A"
        )
    if cols != sm.matrix_cols:
        raise BatchShapeError(f"A has {cols} columns, the manifest has {sm.matrix_cols}")
    width = S.masking_width(depth, sm, rows)
    ring_size = S.SLOTS**depth
    for index, entry in enumerate(entries):
        statement = entry.statement
        if len(statement.matrix) != rows:
            raise BatchShapeError(f"entry {index}: the statement matrix has {len(statement.matrix)} rows, expected {rows}")
        if statement.matrix != first_matrix:
            raise BatchShapeError(
                f"entry {index}: the batch request carries one matrix, but this statement's A "
                "differs from the first entry's; a batch is one parameter set"
            )
        if statement.depth != depth:
            raise BatchShapeError(f"entry {index}: statement depth {statement.depth}, keys depth {depth}")
        if len(statement.keys) != ring_size:
            raise BatchShapeError(
                f"entry {index}: the ring has {len(statement.keys)} members, expected {ring_size}"
            )
        if len(statement.keys[0]) != rows:
            raise BatchShapeError(f"entry {index}: a ring member has {len(statement.keys[0])} components, expected {rows}")
        if len(entry.proof.commitment) != (
            sm.challenge_dim
            + rows
            + 2 * depth
            + 1
            + len(keys.range_rows)
            + len(keys.carry_rows)
        ):
            raise BatchShapeError(f"entry {index}: the proof's commitment count does not match the keys")
    return depth, rows, cols, width, ring_size


def batch_request(keys, entries, *, parameters: SmileParameters | None = None) -> bytes:
    """Serialise a batch request for `verify_batch_request`; see the binary's module doc."""
    sm = SMILE if parameters is None else parameters
    if not isinstance(entries, tuple):
        entries = tuple(entries)
    depth, rows, cols, width, ring_size = _validate(keys, entries, sm)
    header = b"".join(
        (
            BATCH_MAGIC,
            _u32(depth),
            _u32(rows),
            _u32(cols),
            _u32(sm.challenge_dim),
            _u32(width),
            _u32(len(keys.range_rows)),
            _u32(len(keys.carry_rows)),
            _u32(len(entries)),
            _u32(0),  # reserved
        )
    )
    parts = [header]
    parts.append(_pack_rows(keys.rows0, sm))
    parts.append(_pack_rows(keys.rows, sm))
    parts.append(_pack_rows(keys.range_rows, sm))
    parts.append(_pack_rows(keys.carry_rows, sm))
    parts.append(_pack_rows(entries[0].statement.matrix, sm))
    for entry in entries:
        message = entry.message
        parts.append(_u32(len(message)))
        parts.append(message)
        parts.append(_pack_rows(entry.statement.keys, sm))
        relations = tuple(entry.relations)
        parts.append(_u32(len(relations)))
        for relation in relations:
            weights = tuple(relation.weights)
            positions = tuple(relation.positions)
            if len(weights) != len(positions):
                raise BatchShapeError("a relation has one weight per position")
            parts.append(_u32(len(weights)))
            for weight in weights:
                parts.append(_pack_poly(weight, sm))
            for position in positions:
                parts.append(_i32(int(position)))
            parts.append(b"\x01" if relation.constant is not None else b"\x00")
            if relation.constant is not None:
                parts.append(_pack_poly(relation.constant, sm))
        proof_bytes = _encode_proof(entry.proof, sm)
        parts.append(_u32(len(proof_bytes)))
        parts.append(proof_bytes)
    return b"".join(parts)


# ----------------------------------------------------------------------------- the batch call
def parse_verdicts(stdout: bytes, expected: int) -> list[bool]:
    """Decode the binary's verdict lines: exactly `expected` lines of `0` or `1`."""
    try:
        text = stdout.decode("ascii")
    except UnicodeDecodeError:
        raise BatchVerifyError("the batch verifier wrote non-ASCII output") from None
    lines = text.split()
    if len(lines) != expected:
        raise BatchVerifyError(
            f"the batch verifier returned {len(lines)} verdicts for {expected} proofs"
        )
    verdicts = []
    for line in lines:
        if line not in ("0", "1"):
            raise BatchVerifyError(f"the batch verifier returned a non-verdict {line!r}")
        verdicts.append(line == "1")
    return verdicts


def verify_batch(
    keys,
    entries,
    *,
    threads: int = 0,
    timeout: float = _DEFAULT_TIMEOUT,
    parameters: SmileParameters | None = None,
) -> list[bool]:
    """Verify `entries` in one Rust process; return one verdict per entry, in input order.

    `threads=0` uses the machine's available parallelism. The verdict list is identical for
    every thread count (each entry is checked independently; order is the request's).
    """
    entries = tuple(entries)
    if not entries:
        return []
    binary = binary_path()
    if not binary.exists():
        raise BatchVerifyError(
            f"the batch verifier is not built: {binary}. Run: cd proof_rust && "
            "cargo build --release --bin verify_batch_request"
        )
    reason = stale()
    if reason is not None:
        raise BatchVerifyError(f"the batch verifier is stale: {reason}")
    request = batch_request(keys, entries, parameters=parameters)
    with tempfile.TemporaryDirectory(prefix="radix-verify-batch-") as work:
        request_path = Path(work) / "request.bin"
        request_path.write_bytes(request)
        command = [str(binary), str(request_path)]
        if threads:
            command += ["--threads", str(int(threads))]
        try:
            outcome = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise BatchVerifyError(f"could not run the batch verifier: {error}") from None
    if outcome.returncode == 2:
        detail = outcome.stderr.decode(errors="replace").strip()
        raise BatchVerifyError(f"the batch verifier rejected the request: {detail}")
    if outcome.returncode != 0:
        detail = outcome.stderr.decode(errors="replace").strip()
        raise BatchVerifyError(f"the batch verifier failed: {detail}")
    return parse_verdicts(outcome.stdout, len(entries))


# ----------------------------------------------------------------- tagged-spend convenience
def tagged_spend_entries(parameters, spend) -> list[BatchEntry]:
    """One entry per input of a tagged spend, exactly the statements `Chain` must verify.

    Duck-typed on purpose: `radix_testnet.tagged.TaggedSpend` is the real caller, but this
    module must not import the testnet package (the lattice layer is below it). Anything with
    `rings`, `tags`, `signatures` and `message()` works.

    The statement is the one the chain derives from the ledger: the caller passes the spend that
    `Chain._check_spend` verifies (`T.value_bound(...)`), not the wire spend with its
    builder-recorded `proof_rings`.

    **P0-1b:** the proved matrix is `[A; A'; 0]` and each member carries the class components the
    verifier derived, so a member is `(key, tag, b)`. This path used to build `(key, tag)` against
    `matrix + tag`, which is a different statement from the one consensus verifies -- it would have
    rejected every valid tagged spend once the class row existed.
    """
    extended_matrix = parameters.extended
    message = spend.message()
    # A value-bound spend (`tagged.value_bound`) has `proof_rings = None`, so `statement_rings()`
    # is `rings`. A locally built spend can carry `proof_rings`; honour it exactly the way
    # `tagged.verify_tagged_spend` does, so a test double verifies against the statement it was
    # built against.
    statement_rings = (
        spend.statement_rings() if hasattr(spend, "statement_rings") else spend.rings
    )
    class_bits = getattr(spend, "class_bits", None)
    if parameters.class_rows and class_bits is None:
        raise BatchVerifyError(
            "this statement has class rows but the spend carries no class components; batch "
            "verification must be handed a spend the ledger adjusted (T.value_bound)"
        )
    entries = []
    for position, (ring_keys, tag, signature) in enumerate(
        zip(statement_rings, spend.tags, spend.signatures)
    ):
        if parameters.class_rows:
            bits = class_bits[position]
            extended_ring = tuple(
                tuple(key) + tuple(tag) + tuple(member)
                for key, member in zip(ring_keys, bits)
            )
        else:
            extended_ring = tuple(tuple(key) + tuple(tag) for key in ring_keys)
        statement = S.Statement(
            matrix=extended_matrix, keys=extended_ring, depth=parameters.depth
        )
        entries.append(
            BatchEntry(statement=statement, proof=signature, message=message)
        )
    return entries


def verify_tagged_spends(parameters, spends, *, threads: int = 0, timeout: float = _DEFAULT_TIMEOUT) -> list[bool]:
    """One verdict per tagged spend, over all their inputs in one batch.

    A spend is valid iff every input's proof verifies, which is the rule
    `rust_backend.verify_tagged_spend` applies one input at a time. This is the function a
    block validator calls for its whole block: `spends` is every transaction in the block, in
    block order, already adjusted to the anchor state.
    """
    per_spend = []
    flat = []
    for spend in spends:
        entries = tagged_spend_entries(parameters, spend)
        per_spend.append((len(flat), len(flat) + len(entries)))
        flat.extend(entries)
    verdicts = verify_batch(parameters.keys, flat, threads=threads, timeout=timeout)
    return [
        all(verdicts[start:end])
        for start, end in per_spend
    ]
