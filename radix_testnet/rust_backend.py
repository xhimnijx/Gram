"""Call the Rust prover as a subprocess.

The seam is deliberately narrow: build a request, run one binary, decode one proof.
Everything else in the testnet keeps calling `prover.prove_spend`.

Why a subprocess and not FFI: no crates are available offline for `pyo3`, and the
cost is ~40 ms of process start against ~500 ms of proving. If that ever matters,
this module is the only thing that changes.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from radix_core.candidate_b.lattice import ring, setmembership as S
from radix_core.candidate_b.lattice.params import SMILE

from .codec import decode_proof

def _installation_root() -> Path:
    """Where the rest of the project lives: the checkout, or the bundle a frozen build unpacks into."""
    import sys

    if getattr(sys, "frozen", False):
        # PyInstaller sets _MEIPASS to the directory the bundled files were unpacked into.
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent.parent


REPO_ROOT = _installation_root()
#: The binary name depends on the platform. This was hardcoded to `.exe`, so on Linux
#: `available()` was always False and every test in `tests/test_testnet_rust_backend.py` SKIPPED --
#: including the CI job whose whole purpose is to check the seam. A job that skips is a job that
#: passes without testing anything, which is the same false green this project keeps finding.
_BINARY_NAME = "prove_request.exe" if os.name == "nt" else "prove_request"
DEFAULT_BINARY = REPO_ROOT / "proof_rust" / "target" / "release" / _BINARY_NAME


class RustProverError(RuntimeError):
    """The Rust prover could not be run or failed."""


#: The opt-in that makes an environment-provided binary path acceptable. It is the same gate the
#: unattended passphrase sources use: an operator who has already declared this process unattended is
#: allowed a configuration that a normal run refuses.
_UNATTENDED_ENV = "RADIX_TESTNET_UNATTENDED"


def _environment_override(name: str) -> Path | None:
    """An executable path from the environment, refused unless this run is declared unattended.

    C-10 M8: the child receives the proving request -- the spend secret -- so the environment must not be
    able to choose which binary receives it in an ordinary run. Anyone who can set `RADIX_PROVE_BIN` is
    already close to compromising the node, but "close" is not "there", and the child boundary is meant to
    be the narrow seam.
    """
    value = os.environ.get(name)
    if not value:
        return None
    if os.environ.get(_UNATTENDED_ENV) != "1":
        raise RustProverError(
            f"{name} is set but {_UNATTENDED_ENV}=1 is not: refusing to run an executable chosen by the "
            "environment, because that process receives the proving request (the spend secret). Set "
            f"{_UNATTENDED_ENV}=1 for an intentional override, or unset {name} to use the installed "
            "binary (C-10 M8)."
        )
    return Path(value)


def binary_path() -> Path:
    return _environment_override("RADIX_PROVE_BIN") or DEFAULT_BINARY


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
    if _frozen():
        return None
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


def _frozen() -> bool:
    import sys

    return bool(getattr(sys, "frozen", False))


def available() -> bool:
    """True only when the binary exists AND is not older than the sources it implements.

    In a packaged build there are no sources to compare against: the binary was shipped with the application by the
    same build, so its presence is the whole check.
    """
    if not binary_path().exists():
        return False
    if _frozen():
        return True
    return stale() is None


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


# ---------------------------------------------------------------- child process discipline
#
# PLAN O-3 F2: the prover/verifier child is the one process the node starts, and it needs no
# credential -- the proving request arrives as a file path on argv. It therefore gets an explicit,
# minimal environment instead of inheriting the node's. The alternative (`env=None`) handed an
# unattended node's RADIX_WALLET_PASSPHRASE, RADIX_RPC_TOKEN and RADIX_GENESIS_SEED to a program
# that has no use for any of them.

#: Environment variables the Windows loader needs to start a process. POSIX needs nothing: the
#: binary is invoked by absolute path and no environment variable is read anywhere in it.
_CHILD_ENVIRONMENT_NAMES = ("SYSTEMROOT", "WINDIR") if os.name == "nt" else ()


def _child_environment() -> dict[str, str]:
    """The entire environment the prover/verifier child is given: nothing secret, ever.

    POSIX: ``{}``. The child is an absolute path and the Rust sources read only
    ``std::env::args`` (verified: no ``std::env::var``/``temp_dir`` use), so it needs no
    environment at all. Windows: ``SYSTEMROOT`` (plus ``WINDIR``, which some runtimes consult)
    is required by the loader; both are install paths, not credentials. If a Windows host has
    somehow lost them the child is started with ``{}`` rather than with the node's full
    environment -- a missing loader variable fails loudly, a leaked passphrase does not.
    """
    return {
        name: os.environ[name]
        for name in _CHILD_ENVIRONMENT_NAMES
        if name in os.environ
    }


#: Directories older than this are stale leftovers of a hard-killed prover, not live work. The
#: child has a 600 s timeout, so no legitimate work directory can be an hour old.
STALE_WORKDIR_SECONDS = 3600.0

#: Whether this process has already swept stale work directories (sweep once per process).
_STALE_WORKDIRS_SWEPT = False


def sweep_stale_workdirs(
    root: Path | None = None, *, minimum_age: float = STALE_WORKDIR_SECONDS
) -> list[Path]:
    """Remove `radix-prove-*`/`radix-verify-*` directories from an interrupted earlier process.

    ``TemporaryDirectory`` cleans up on normal and exception exits, but a hard kill (SIGKILL,
    power loss) cannot run that cleanup, and the proving request it leaves behind contains the
    spend secret in the clear (PLAN O-3 F3). The audit proposed exactly this bounded remedy: a
    sweep that only touches directories carrying this module's own prefixes and only after
    ``minimum_age`` seconds -- longer than the child's timeout, so it cannot race live work.
    Anything it cannot remove (another user's directory, a permission error) is left alone.

    Since C-10 M2/M3 the prover's work directory never contains the spend secret (the request is a pipe), so what
    a hard kill leaves behind is a directory with an empty slots -- still cleaned up, no longer urgent.
    """
    global _STALE_WORKDIRS_SWEPT
    _STALE_WORKDIRS_SWEPT = True
    if root is None:
        root = Path(tempfile.gettempdir())
    root = Path(root)
    cutoff = time.time() - minimum_age
    removed: list[Path] = []
    try:
        candidates = list(root.glob("radix-prove-*")) + list(root.glob("radix-verify-*"))
    except OSError:  # pragma: no cover - a temp directory that cannot be listed
        return removed
    for candidate in candidates:
        try:
            if not candidate.is_dir() or candidate.stat().st_mtime >= cutoff:
                continue
            shutil.rmtree(candidate, ignore_errors=True)
            removed.append(candidate)
        except OSError:  # pragma: no cover - raced removal
            continue
    return removed


def _sweep_stale_workdirs_once() -> None:
    if _STALE_WORKDIRS_SWEPT:
        return
    sweep_stale_workdirs()


def _write_owner_only_file(path: Path, data: bytes) -> None:
    """Create `path` exclusively with mode 0600 and fsync it; remove it if the write fails.

    The proving request used to be written with this (PLAN O-3 F3), because it contains the encoded spend secret
    in the clear. Since C-10 M2/M3 it travels on the child's stdin instead, so this is now used only for the
    **verification** request -- public data, written 0600 anyway -- and for the proof file. The mode still must
    not depend on the enclosing temporary directory or on the process umask:
    `Path.write_bytes` would create 0o666 & ~umask. The pattern mirrors the wallet keystore's
    ``_write_envelope_file``. On Windows the mode is not a permission control (the temp
    directory's inherited ACL is), but the explicit 0600 costs nothing and states the intent.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - exotic filesystem
            pass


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
    _sweep_stale_workdirs_once()
    with tempfile.TemporaryDirectory(prefix="radix-prove-") as work:
        proof_path = Path(work) / "proof.bin"

        try:
            result = subprocess.run(
                # C-10 C1: no seed argument. The child derives its mask stream from the request
                # itself (proof_rust/src/prover.rs `Rng::from_transcript`), so nothing secret or
                # secret-equivalent crosses the process boundary on argv. That also closes M1: the
                # Rust masks are now bound to the message and the statement, as the Python signer was.
                #
                # C-10 M2/M3: the request arrives on stdin, so the secret is never a file. It used to be
                # written 0600 inside a 0700 temporary directory, which left it exposed to an inherited
                # `%TEMP%` ACL on Windows and to a hard kill between write and delete everywhere.
                [str(binary), str(proof_path)],
                input=request,
                capture_output=True,
                timeout=600,
                check=False,
                # O3-F2: never inherit the node's environment. The child needs the proof path, and on
                # Windows the loader's two install-path variables, nothing else -- in particular no
                # RADIX_WALLET_PASSPHRASE/RADIX_RPC_TOKEN/RADIX_GENESIS_SEED.
                env=_child_environment(),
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

    _sweep_stale_workdirs_once()
    with tempfile.TemporaryDirectory(prefix="radix-verify-") as work:
        request_path = Path(work) / "request.bin"
        proof_path = Path(work) / "proof.bin"
        # This request carries no secret (verification never reads one), but both temporary
        # files are written 0600 for the same reason as the prover's: a secret-bearing writer
        # must not depend on the enclosing directory's mode (PLAN O-3 F3).
        _write_owner_only_file(request_path, request)
        _write_owner_only_file(proof_path, proof.encode())

        try:
            result = subprocess.run(
                [str(binary), str(request_path), str(proof_path)],
                capture_output=True,
                timeout=600,
                check=False,
                env=_child_environment(),  # O3-F2: no inherited environment, as in `prove`.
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
    override = _environment_override("RADIX_VERIFY_BIN")
    if override is not None:
        return override
    name = "verify_request.exe" if os.name == "nt" else "verify_request"
    return binary_path().with_name(name)


def _class_components_are_constants(class_bits, ring_degree: int) -> bool:
    """P0-1b trust boundary: every class component must be the constant 0 or 1.

    The zero row's argument (docs/SOUNDNESS-PROOFS.md section 4) needs the extracted member's class component to be a
    *constant*: an arbitrary polynomial can be a zero divisor, so `c* * b = 0` could hold in a slot without forcing `b`
    to be 0 and the value stamp would be hidden. `tagged.py` derives the components from the ledger, so the chain is
    safe; this check makes the lower-level Rust entry points honour the same rule. Found by the 2026-12-03 review,
    which built a proof over a non-constant component that the Rust verifier accepted and the Python one rejected.

    Shape: one input's per-member list -- `(member -> (component -> polynomial))`. The caller loops over inputs.
    """
    if class_bits is None:
        return False
    for per_member in class_bits:
        if per_member is None:
            return False
        for component in per_member:
            try:
                values = tuple(int(value) for value in component)
            except (TypeError, ValueError):
                return False
            if len(values) != ring_degree:
                return False
            # A constant polynomial is `c` in every slot, which in coefficient form is `(c, 0, ..., 0)`.
            if values[0] not in (0, 1):
                return False
            if any(value != 0 for value in values[1:]):
                return False
    return True


def _statement_rings(spend):
    """The rings the signatures must be checked against.

    ``TaggedSpend.statement_rings()`` returns the builder-recorded statement rings when a
    direct verifier supplied them, and the referenced rings otherwise. The chain always
    calls ``value_bound`` first, which clears ``proof_rings``, so on consensus input this is
    the referenced ring and the class components come from the ledger. The Rust seam used to
    pass ``spend.rings`` directly, so a spend with ``proof_rings != rings`` verified in Rust
    and failed in Python (2026-12-04 audit, F5b).
    """
    return spend.statement_rings()


def verify_tagged_spend(parameters, spend) -> bool:
    """The node's verifier, routed through Rust, for a tagged spend.

    Mirrors `tagged.verify_tagged_spend` but hands each proof to the Rust verifier.
    The statement is the extended one: `[A; A'; 0]` and `(pk_j, T, class_j)` for every
    member, exactly as the prover built it. The class components must come from the ledger
    (`value_bound`), never from the spend's own claim; a missing set fails closed.
    """
    if not spend.balanced:
        return False
    message = spend.message()
    keys = parameters.keys
    extended_matrix = parameters.extended
    bits_per_input = spend.class_bits
    if parameters.class_rows and bits_per_input is None:
        return False
    if parameters.class_rows:
        for bits in bits_per_input:
            if not _class_components_are_constants(bits, SMILE.ring_degree):
                # Fail closed on a statement this system's proof was never sound for; the review is why.
                return False
    for position, (ring_keys, tag, signature) in enumerate(
        zip(_statement_rings(spend), spend.tags, spend.signatures)
    ):
        if parameters.class_rows:
            bits = bits_per_input[position]
            extended_ring = tuple(
                key + tag + tuple(member_bits) for key, member_bits in zip(ring_keys, bits)
            )
        else:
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
    class_bits=None,
):
    """The tagged path the testnet needs: prove over `[A; A'; 0]` with the tag folded in.

    Mirrors `ring_signature.sign_tagged` but routes the proof through Rust. The tag
    itself is computed here, in Python, from the same `A'` the parameters carry, and the
    per-member class components (P0-1b) are appended after it, one polynomial per zero row.
    """
    from radix_core.candidate_b.lattice import ring_signature as RS

    # The class-component rule is checked before any cryptography: an invalid statement should be refused without
    # computing a tag or starting the Rust child.
    if parameters.class_rows:
        if class_bits is None or len(class_bits) != len(ring_keys):
            raise RustProverError("one class component per ring member is required")
        if not _class_components_are_constants(class_bits, SMILE.ring_degree):
            raise RustProverError(
                "a class component is not the constant 0 or 1; the P0-1b argument does not cover it "
                "(docs/SOUNDNESS-PROOFS.md section 4)"
            )
    tag = RS_tag_of(parameters, secret)
    extended_matrix = parameters.extended
    if parameters.class_rows:
        extended_ring = tuple(
            key + tag + tuple(bits) for key, bits in zip(ring_keys, class_bits)
        )
        own = ring_keys.index(public)
        extended_public = extended_ring[own]
    else:
        extended_public = public + tag
        extended_ring = tuple(key + tag for key in ring_keys)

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
