"""Call the Rust prover as a subprocess.

The seam is deliberately narrow: build a request, run one binary, decode one proof.
Everything else in the testnet keeps calling `prover.prove_spend`.

Why a subprocess and not FFI: no crates are available offline for `pyo3`, and the
cost is ~40 ms of process start against ~500 ms of proving. If that ever matters,
this module is the only thing that changes.
"""

from __future__ import annotations

import os
import struct
import subprocess
import tempfile
from pathlib import Path

from radix_core.candidate_b.lattice import ring, setmembership as S
from radix_core.candidate_b.lattice.params import SMILE

from .codec import decode_proof

REPO_ROOT = Path(__file__).resolve().parent.parent
#: The binary name depends on the platform. This was hardcoded to `.exe`, so on Linux
#: `available()` was always False and every test in `tests/test_testnet_rust_backend.py` SKIPPED --
#: including the CI job whose whole purpose is to check the seam. A job that skips is a job that
#: passes without testing anything, which is the same false green this project keeps finding.
_BINARY_NAME = "prove_request.exe" if os.name == "nt" else "prove_request"
DEFAULT_BINARY = REPO_ROOT / "proof_rust" / "target" / "release" / _BINARY_NAME


class RustProverError(RuntimeError):
    """The Rust prover could not be run or failed."""


def binary_path() -> Path:
    override = os.environ.get("RADIX_PROVE_BIN")
    return Path(override) if override else DEFAULT_BINARY


#: Files whose mtime the binary must be newer than. The binary is a build of these sources.
_SOURCE_DIR = REPO_ROOT / "proof_rust" / "src"
_SOURCE_SUFFIXES = (".rs", ".toml")


def stale() -> str | None:
    """A reason the binary is older than the sources it implements, or None if it is current.

    This exists because a stale binary is invisible in the worst possible way: it fails with a PROOF
    error deep inside the algorithm ("the secret does not open the claimed ring member"), which reads
    as a cryptographic defect rather than as a build artifact that predates the change being tested.

    Three separate investigations this session chased that message. A binary older than its sources
    cannot be evidence about those sources, so the seam is not "available" -- it is unbuilt.
    """
    binary = binary_path()
    if not binary.exists():
        return None
    try:
        built = binary.stat().st_mtime
        sources = [
            p.stat().st_mtime
            for p in _SOURCE_DIR.rglob("*")
            if p.is_file() and p.suffix in _SOURCE_SUFFIXES
        ]
        manifest = REPO_ROOT / "proof_rust" / "Cargo.toml"
        if manifest.exists():
            sources.append(manifest.stat().st_mtime)
    except OSError:
        return None
    if not sources:
        return None
    newest = max(sources)
    if built < newest:
        behind = newest - built
        return (
            f"{binary.name} is older than the Rust sources it implements by {behind/86400:.1f} days "
            f"({binary.stat().st_mtime_ns and __import__('datetime').datetime.fromtimestamp(built):%Y-%m-%d} "
            f"vs {__import__('datetime').datetime.fromtimestamp(newest):%Y-%m-%d}). A stale binary cannot "
            "be evidence about current sources, and its failures look like proof defects rather than "
            "build problems. Run: cargo build --release (in proof_rust/)."
        )
    return None


def available() -> bool:
    """True only when the binary exists AND is not older than the sources it implements."""
    return binary_path().exists() and stale() is None


def _encode_polys(polys) -> bytes:
    return b"".join(ring.encode(poly, SMILE) for poly in polys)


def build_request(
    keys: S.Keys, statement: S.Statement, secret, index: int, message: bytes,
    relations=(),
) -> bytes:
    """Serialise a proving request in the layout `prove_request.rs` expects."""
    depth = keys.depth
    rows = len(statement.matrix)
    cols = SMILE.matrix_cols
    width = S.masking_width(depth, SMILE, keys.row_count)
    if len(keys.rows0) != SMILE.challenge_dim or len(keys.rows) != rows + 2 * depth + 1:
        raise RustProverError("keys do not match the statement shape")

    # NINE fields, which is what `verify_request.rs` reads and what this format has always meant.
    # `prove_request.rs` read only EIGHT -- no `carry_count` -- so it could not parse a request the
    # verifier accepted. One writer, two readers, two layouts: that is why the CI seam job had been
    # red. The fix belongs on the reader that was wrong, not on the writer that agreed with the other.
    header = struct.pack(
        "<9I",
        depth,
        rows,
        cols,
        SMILE.challenge_dim,
        width,
        index,
        len(message),
        len(keys.range_rows),
        len(keys.carry_rows),
    )
    parts = [header, message]
    for row in keys.rows0:
        parts.append(_encode_polys(row))
    for row in keys.rows:
        parts.append(_encode_polys(row))
    for row in keys.range_rows:
        parts.append(_encode_polys(row))
    for row in keys.carry_rows:
        parts.append(_encode_polys(row))
    for row in statement.matrix:
        parts.append(_encode_polys(row))
    for key in statement.keys:
        parts.append(_encode_polys(key))
    parts.append(_encode_polys(secret))
    # Relations: count, then per relation the weights, the positions and the constant.
    parts.append(struct.pack("<I", len(relations)))
    for relation in relations:
        parts.append(struct.pack("<I", len(relation.weights)))
        for weight in relation.weights:
            parts.append(_encode_polys((weight,)))
        for position in relation.positions:
            parts.append(struct.pack("<i", position))
        parts.append(b"\x01" if relation.constant is not None else b"\x00")
        if relation.constant is not None:
            parts.append(_encode_polys((relation.constant,)))
    return b"".join(parts)


def _prover_seed(seed: int | None) -> int:
    """A per-proof seed, drawn from the CSPRNG when the caller does not supply one.

    This defaulted to the constant 2026, which meant every proof ever produced drew its masks from
    the same stream. The Rust `Rng` is an LCG, so a fixed seed gives a fixed sequence: the same mask
    against two different messages, and `z1 - z2 = (c1 - c2)*s` hands over the secret. That is the
    ECDSA nonce-reuse failure exactly.

    The operational auditor found it by reading the default. The deeper problem -- an LCG in a
    prover, and masks not bound to the message -- needs a Rust change and a rebuild, and is tracked
    as a CRITICAL in `docs/AUDIT-REMEDIATION.md`. This removes the shared-stream behaviour today.
    """
    if seed is not None:
        if seed == 2026:
            raise RustProverError(
                "refusing the historical fixed prover seed 2026: every proof would share one mask "
                "stream. Pass a fresh seed or none, so one is derived from the CSPRNG."
            )
        return int(seed) & 0xFFFFFFFFFFFFFFFF
    from radix_core.candidate_b.lattice import csprng

    return int.from_bytes(csprng.fresh().sample_bytes(8), "little")


def prove(
    keys: S.Keys,
    statement: S.Statement,
    secret,
    index: int,
    message: bytes,
    seed: int | None = None,
) -> S.Proof:
    """Run the Rust prover and return a proof the Python verifier accepts."""
    binary = binary_path()
    if not binary.exists():
        raise RustProverError(
            f"the Rust prover is not built: {binary}. "
            "Run packaging/build-windows.ps1 or cargo build --release --bin prove_request."
        )

    request = build_request(keys, statement, secret, index, message)
    with tempfile.TemporaryDirectory(prefix="radix-prove-") as work:
        request_path = Path(work) / "request.bin"
        proof_path = Path(work) / "proof.bin"
        request_path.write_bytes(request)

        try:
            result = subprocess.run(
                [str(binary), str(request_path), str(proof_path), str(_prover_seed(seed))],
                capture_output=True,
                timeout=600,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RustProverError(f"could not run the Rust prover: {error}") from None

        if result.returncode != 0:
            detail = result.stderr.decode(errors="replace").strip()
            raise RustProverError(f"the Rust prover failed: {detail}")
        if not proof_path.exists():
            raise RustProverError("the Rust prover produced no output")

        return decode_proof(
            proof_path.read_bytes(), depth=keys.depth, rows=len(statement.matrix)
        )


def verify(keys: S.Keys, statement: S.Statement, proof, message: bytes, relations=()) -> bool:
    """Check a proof with the Rust verifier. Same request format as proving.

    Exit codes are kept distinct on purpose: 0 verified, 1 the proof is wrong, 2 the
    input was malformed. A node rejecting a transaction and a node finding a bug are
    different events and should not look the same.
    """
    binary = verify_binary_path()
    if not binary.exists():
        raise RustProverError(
            f"the Rust verifier is not built: {binary}. "
            "Run cargo build --release --bin verify_request."
        )

    # The request format carries the secret, which verification never reads; a zero
    # secret keeps one serialiser for both directions.
    request = build_request(keys, statement, _zero_secret(), 0, message, relations)

    with tempfile.TemporaryDirectory(prefix="radix-verify-") as work:
        request_path = Path(work) / "request.bin"
        proof_path = Path(work) / "proof.bin"
        request_path.write_bytes(request)
        proof_path.write_bytes(proof.encode())

        try:
            result = subprocess.run(
                [str(binary), str(request_path), str(proof_path)],
                capture_output=True,
                timeout=600,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RustProverError(f"could not run the Rust verifier: {error}") from None

        if result.returncode == 2:
            detail = result.stderr.decode(errors="replace").strip()
            raise RustProverError(f"the Rust verifier rejected the request: {detail}")
        return result.returncode == 0


def _zero_secret():
    """A secret of the right shape, for a request whose secret is never read.

    Polynomials, not encoded bytes: `build_request` encodes, so returning bytes here
    would encode twice and fail the degree check.
    """
    zero = tuple([0] * SMILE.ring_degree)
    return tuple(zero for _ in range(SMILE.matrix_cols))


def verify_binary_path() -> Path:
    override = os.environ.get("RADIX_VERIFY_BIN")
    if override:
        return Path(override)
    name = "verify_request.exe" if os.name == "nt" else "verify_request"
    return binary_path().with_name(name)


def verify_tagged_spend(parameters, spend) -> bool:
    """The node's verifier, routed through Rust, for a tagged spend.

    Mirrors `tagged.verify_tagged_spend` but hands each proof to the Rust verifier.
    The statement is the extended one: `A_ext = [A; A']` and `(pk_j, T)` for every
    member, exactly as the prover built it.
    """
    if not spend.balanced:
        return False
    message = spend.message()
    keys = parameters.keys
    extended_matrix = parameters.matrix + parameters.tag_matrix
    for ring_keys, tag, signature in zip(spend.rings, spend.tags, spend.signatures):
        extended_ring = tuple(key + tag for key in ring_keys)
        statement = S.Statement(
            matrix=extended_matrix, keys=extended_ring, depth=parameters.depth
        )
        if not verify(keys, statement, signature, message):
            return False
    return True


def prove_tagged(
    parameters,
    secret,
    public,
    ring_keys,
    message: bytes,
    seed: int | None = None,
):
    """The tagged path the testnet needs: prove over `A_ext` with the tag folded in.

    Mirrors `ring_signature.sign_tagged` but routes the proof through Rust. The tag
    itself is computed here, in Python, from the same `A'` the parameters carry.
    """
    tag = RS_tag_of(parameters, secret)
    extended_matrix = parameters.matrix + parameters.tag_matrix
    extended_public = public + tag
    extended_ring = tuple(key + tag for key in ring_keys)
    if extended_public not in extended_ring:
        raise RustProverError("the public key is not in the ring")

    keys = parameters.keys
    statement = S.Statement(
        matrix=extended_matrix, keys=extended_ring, depth=parameters.depth
    )
    index = extended_ring.index(extended_public)
    proof = prove(keys, statement, secret, index, message, seed)
    return proof, tag


def RS_tag_of(parameters, secret):
    from radix_core.candidate_b.lattice import ring_signature as RS

    return RS.tag_of(parameters, secret, SMILE)
