#!/usr/bin/env python3
"""Deterministic build driver for the Radix testnet release artefacts.

The point of this script is not to type fewer characters than
``python -m PyInstaller ...``. It is to make the *environment* of the build part
of the repository:

* ``SOURCE_DATE_EPOCH`` is always set, so PyInstaller's PE timestamp and the
  wheel's ZIP timestamps are fixed instead of "now". Two builds of the same
  commit without this variable differ in the executable header.
* ``PYTHONHASHSEED=0``, ``TZ=UTC`` and ``LC_ALL=C`` remove the usual ambient
  sources of non-determinism (set/dict ordering in discovery code, local time,
  locale-dependent sorting).
* ``--clean`` plus fresh build/dist directories guarantee that no stale object
  from a previous run leaks into the output.
* the installed toolchain is checked against ``packaging/requirements/build.lock``
  before building, because a different PyInstaller version carries a different
  bootloader and therefore cannot produce the same bytes.
* every artefact is hashed into ``SHA256SUMS`` and a ``build-manifest.json``
  describing the exact environment, so a second build can be compared and any
  difference attributed.

Usage, from the repository root:

    python packaging/build.py                 # binary for this OS + wheel + hashes
    python packaging/build.py --only binary
    python packaging/build.py --only wheel
    python packaging/build.py --source-date-epoch 1704067200

The default epoch is a fixed constant (1980-01-01T00:00:00Z, the minimum
timestamp a ZIP archive can represent) so that builds from a source checkout
with no git metadata still work. Releases set SOURCE_DATE_EPOCH from the tag's
commit time instead - any fixed value gives reproducibility, the commit time
just makes the provenance obvious.

What this does NOT fix is documented in docs/REPRODUCIBILITY.md: a different
CPython patch version, a different PyInstaller wheel/machine architecture or a
locally compiled dependency can still change the bytes. The manifest records
the environment so those differences are visible rather than mysterious.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGING_DIR = REPO_ROOT / "packaging"
SPEC_FILE = PACKAGING_DIR / "radix-testnet.spec"
LOCK_DIR = PACKAGING_DIR / "requirements"

# 1980-01-01T00:00:00Z: the earliest instant a ZIP timestamp can express, so it
# is safe for the wheel as well as for PyInstaller's PE timestamp.
DEFAULT_SOURCE_DATE_EPOCH = 315_532_800

BUILD_LOCK = LOCK_DIR / "build.lock"
RUNTIME_LOCK = LOCK_DIR / "runtime.lock"

if os.name == "nt":
    BINARY_NAME = "RadixTestnet.exe"
else:
    BINARY_NAME = "RadixTestnet"


class BuildError(RuntimeError):
    """A build precondition failed."""


# --------------------------------------------------------------------------- #
# environment
# --------------------------------------------------------------------------- #
def deterministic_environment(source_date_epoch: int) -> dict[str, str]:
    """Return os.environ with the ambient non-determinism switched off."""
    env = dict(os.environ)
    # Ambient interpreter configuration must not leak into the module graph:
    # a developer's PYTHONPATH can shadow the pinned packages and change which
    # files PyInstaller collects.
    for polluted in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
        env.pop(polluted, None)
    env.update(
        {
            "SOURCE_DATE_EPOCH": str(int(source_date_epoch)),
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
            "LC_ALL": "C",
            "LANG": "C",
            # Never let a stale, path-dependent __pycache__ become part of the
            # module graph; PyInstaller compiles from source itself.
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    return env


def _distribution_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def environment_fingerprint(source_date_epoch: int) -> dict[str, object]:
    """Everything about this machine that can change the bytes."""
    return {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "source_date_epoch": int(source_date_epoch),
        "pyinstaller": _distribution_version("pyinstaller"),
        "pyinstaller_hooks_contrib": _distribution_version("pyinstaller-hooks-contrib"),
        "setuptools": _distribution_version("setuptools"),
        "pip": _distribution_version("pip"),
    }


# --------------------------------------------------------------------------- #
# lock files
# --------------------------------------------------------------------------- #
def parse_lock(path: Path) -> list[dict[str, str | None]]:
    """Parse the small requirements.txt subset used by packaging/requirements/.

    Lines are ``name==version[; marker]``; full-line ``#`` comments and blank
    lines are ignored. This deliberately does not implement the remote-URL,
    extras or hash syntax: the lock files do not use them.
    """
    entries: list[dict[str, str | None]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        raw = raw.lstrip("\ufeff")  # tolerate an editor that writes a UTF-8 BOM
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        marker = None
        if ";" in line:
            line, marker = (part.strip() for part in line.split(";", 1))
        if "==" not in line:
            raise BuildError(f"{path.name}: not an exact pin: {raw!r}")
        name, version = (part.strip() for part in line.split("==", 1))
        entries.append({"name": name, "version": version, "marker": marker})
    return entries


def _marker_applies(marker: str | None) -> bool:
    """Evaluate an environment marker; unknown evaluators are treated as true."""
    if not marker:
        return True
    try:
        from packaging.markers import default_environment  # lazy: not stdlib
    except ImportError:  # pragma: no cover - packaging ships with pip/pyinstaller
        return True
    env = default_environment()
    try:
        from packaging.markers import Marker

        return bool(Marker(marker).evaluate(env))
    except Exception:  # pragma: no cover - defensive: never fail the build here
        return True


def verify_locked_versions(lock_path: Path, label: str) -> list[str]:
    """Return human-readable mismatches between a lock file and this machine."""
    problems: list[str] = []
    for entry in parse_lock(lock_path):
        if not _marker_applies(entry["marker"]):
            continue
        expected = entry["version"]
        installed = _distribution_version(entry["name"])
        if installed is None:
            problems.append(f"{label}: {entry['name']}=={expected} is not installed")
        elif installed != expected:
            problems.append(
                f"{label}: {entry['name']}=={expected} installed, {installed} expected"
            )
    return problems


def check_toolchain(*, include_runtime: bool = True, verbose: bool = True) -> None:
    """Fail if the installed toolchain is not the pinned one."""
    problems = verify_locked_versions(BUILD_LOCK, "build toolchain")
    if include_runtime:
        problems += verify_locked_versions(RUNTIME_LOCK, "runtime closure")
    if problems:
        detail = "\n  ".join(problems)
        raise BuildError(
            "the installed packages do not match packaging/requirements/*.lock, "
            "so the output cannot be reproducible:\n  "
            f"{detail}\n"
            "Install the pinned toolchain with:\n"
            "  python -m pip install --only-binary=:all: "
            "-r packaging/requirements/runtime.lock -r packaging/requirements/build.lock"
        )
    if verbose:
        checked = "build toolchain and runtime closure" if include_runtime else "build toolchain"
        print(f"[build] {checked} matches packaging/requirements/*.lock")


# --------------------------------------------------------------------------- #
# build steps
# --------------------------------------------------------------------------- #
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(command: list[str], *, env: dict[str, str], cwd: Path) -> None:
    printable = " ".join(command)
    print(f"[build] running: {printable}")
    completed = subprocess.run(command, cwd=str(cwd), env=env)
    if completed.returncode != 0:
        raise BuildError(f"command failed with exit code {completed.returncode}: {printable}")


def build_binary(
    dist_dir: Path,
    work_dir: Path,
    *,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Build the PyInstaller one-file executable for the current platform."""
    repo_root = Path(repo_root).resolve()
    spec = repo_root / "packaging" / "radix-testnet.spec"
    if not spec.is_file():
        raise BuildError(f"missing PyInstaller spec: {spec}")
    env = deterministic_environment(source_date_epoch)
    _run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--log-level",
            "WARN",
            "--distpath",
            str(Path(dist_dir).resolve()),
            "--workpath",
            str(Path(work_dir).resolve()),
            str(spec),
        ],
        env=env,
        cwd=repo_root,
    )
    binary = Path(dist_dir) / BINARY_NAME
    if not binary.is_file():
        raise BuildError(f"PyInstaller produced no {BINARY_NAME} in {dist_dir}")
    return binary


def build_wheel(
    wheel_dir: Path,
    *,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Build the pure-Python wheel with a fixed SOURCE_DATE_EPOCH."""
    repo_root = Path(repo_root).resolve()
    if not (repo_root / "pyproject.toml").is_file():
        raise BuildError(f"missing pyproject.toml in {repo_root}")
    wheel_dir = Path(wheel_dir).resolve()
    wheel_dir.mkdir(parents=True, exist_ok=True)
    env = deterministic_environment(source_date_epoch)
    _run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            str(repo_root),
            "--no-deps",
            "--no-cache-dir",
            "--wheel-dir",
            str(wheel_dir),
        ],
        env=env,
        cwd=repo_root,
    )
    wheels = sorted(wheel_dir.glob("*.whl"))
    if not wheels:
        raise BuildError(f"pip produced no wheel in {wheel_dir}")
    return wheels[-1]


def write_checksums(dist_dir: Path, artefacts: list[Path]) -> Path:
    """Write SHA256SUMS (GNU coreutils format) and return its path."""
    lines = [f"{sha256_file(path)}  {path.name}\n" for path in sorted(artefacts, key=lambda p: p.name)]
    checksum_file = Path(dist_dir) / "SHA256SUMS"
    checksum_file.write_text("".join(lines), encoding="utf-8", newline="\n")
    return checksum_file


def write_manifest(
    dist_dir: Path,
    artefacts: list[Path],
    *,
    source_date_epoch: int,
    checksum_file: Path,
) -> Path:
    manifest = {
        "schema": "radix.build-manifest/1",
        "source_date_epoch": int(source_date_epoch),
        "environment": environment_fingerprint(source_date_epoch),
        "artefacts": [
            {"name": path.name, "size": path.stat().st_size, "sha256": sha256_file(path)}
            for path in sorted(artefacts, key=lambda p: p.name)
        ],
        "sha256sums_sha256": sha256_file(checksum_file),
    }
    manifest_file = Path(dist_dir) / "build-manifest.json"
    manifest_file.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    return manifest_file


# --------------------------------------------------------------------------- #
# command line
# --------------------------------------------------------------------------- #
def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--only",
        choices=("all", "binary", "wheel"),
        default="all",
        help="which artefact to build (default: all)",
    )
    parser.add_argument("--distpath", type=Path, default=REPO_ROOT / "dist")
    parser.add_argument("--workpath", type=Path, default=REPO_ROOT / "build")
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_SOURCE_DATE_EPOCH)),
        help=f"fixed build timestamp (default: $SOURCE_DATE_EPOCH or {DEFAULT_SOURCE_DATE_EPOCH})",
    )
    parser.add_argument(
        "--skip-toolchain-check",
        action="store_true",
        help="allow an unpinned PyInstaller version (breaks reproducibility; for debugging only)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    dist_dir = args.distpath.resolve()
    work_dir = args.workpath.resolve()
    try:
        if not args.skip_toolchain_check:
            check_toolchain(include_runtime=args.only in ("all", "binary"))
        # Always start from empty directories: a stale .toc or dist file is a
        # reproducibility bug waiting to look like a flaky test.
        for directory in (dist_dir, work_dir):
            if directory.exists():
                shutil.rmtree(directory)
            directory.mkdir(parents=True)

        artefacts: list[Path] = []
        if args.only in ("all", "binary"):
            artefacts.append(
                build_binary(dist_dir, work_dir, source_date_epoch=args.source_date_epoch)
            )
        if args.only in ("all", "wheel"):
            artefacts.append(
                build_wheel(dist_dir, source_date_epoch=args.source_date_epoch)
            )

        checksum_file = write_checksums(dist_dir, artefacts)
        manifest_file = write_manifest(
            dist_dir,
            artefacts,
            source_date_epoch=args.source_date_epoch,
            checksum_file=checksum_file,
        )
    except BuildError as error:
        print(f"[build] FAILED: {error}", file=sys.stderr)
        return 1

    fingerprint = environment_fingerprint(args.source_date_epoch)
    print()
    print("[build] artefacts:")
    for artefact in artefacts:
        print(f"  {sha256_file(artefact)}  {artefact.name}  ({artefact.stat().st_size} bytes)")
    print(f"[build] sha256sums: {checksum_file}")
    print(f"[build] manifest:   {manifest_file}")
    print(
        "[build] environment: "
        f"CPython {fingerprint['python_version']}, "
        f"PyInstaller {fingerprint['pyinstaller']}, "
        f"hooks-contrib {fingerprint['pyinstaller_hooks_contrib']}, "
        f"SOURCE_DATE_EPOCH {fingerprint['source_date_epoch']}"
    )
    print("[build] OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
