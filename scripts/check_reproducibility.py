#!/usr/bin/env python3
"""Prove that two independent builds produce byte-identical release artefacts.

This is the executable form of the O-1 acceptance criterion. It builds the same
source tree twice with separate clean build/dist directories, and (by default)
a third time from a copy of the tree at a *different absolute path*, then
compares SHA-256 digests. The different-path run is the one that catches the
classic reproducibility bugs: build paths embedded in bytecode filenames, cache
directories, or generated files that contain ``$PWD``.

It also hashes the source tree before and after the run. If another process
edits a source file mid-measurement (this repository is developed by several
agents at once), the comparison is not a reproducibility result and the script
says so instead of reporting a false mismatch.

Usage, from the repository root:

    python scripts/check_reproducibility.py
    python scripts/check_reproducibility.py --wheel
    python scripts/check_reproducibility.py --runs 3 --keep
    python scripts/check_reproducibility.py --json
    python scripts/check_reproducibility.py --snapshot   # on a shared working tree

Exit code 0 means every comparable artefact matched and the source tree was
stable. Any mismatch or mid-run source change is a failure.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "packaging" / "build.py"

SOURCE_DIRS = ("radix_core", "radix_testnet", "radix_desktop", "packaging")
SOURCE_FILES = ("pyproject.toml", "TESTNET.md", "README.md", "LICENSE")
IGNORED_DIR_NAMES = {"__pycache__", "build", "dist", ".pytest_cache"}
IGNORED_SUFFIXES = {".pyc", ".pyo"}


def load_build_module():
    spec = importlib.util.spec_from_file_location("radix_packaging_build", BUILD_SCRIPT)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {BUILD_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _iter_source_files(root: Path):
    for directory in SOURCE_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if any(part in IGNORED_DIR_NAMES for part in path.parts):
                continue
            if path.suffix in IGNORED_SUFFIXES:
                continue
            if path.name.endswith(".egg-info"):
                continue
            yield path
    for filename in SOURCE_FILES:
        path = root / filename
        if path.is_file():
            yield path


def source_digest(root: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    count = 0
    for path in _iter_source_files(root):
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
        count += 1
    return digest.hexdigest(), count


def copy_source_tree(root: Path, destination: Path) -> Path:
    """Copy exactly the files the build reads into a different absolute path."""
    destination.mkdir(parents=True)
    for directory in SOURCE_DIRS:
        source = root / directory
        if source.is_dir():
            shutil.copytree(
                source,
                destination / directory,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
            )
    for filename in SOURCE_FILES:
        source = root / filename
        if source.is_file():
            shutil.copy2(source, destination / filename)
    return destination


def _record(
    build,
    *,
    root: Path,
    dist: Path,
    work: Path,
    epoch: int,
    wheel: bool,
    label: str,
) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    binary = build.build_binary(dist, work, source_date_epoch=epoch, repo_root=root)
    records.append(
        {
            "label": label,
            "kind": "binary",
            "path": binary.name,
            "size": binary.stat().st_size,
            "sha256": build.sha256_file(binary),
        }
    )
    if wheel:
        wheel_path = build.build_wheel(dist, source_date_epoch=epoch, repo_root=root)
        records.append(
            {
                "label": label,
                "kind": "wheel",
                "path": wheel_path.name,
                "size": wheel_path.stat().st_size,
                "sha256": build.sha256_file(wheel_path),
            }
        )
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=2, help="in-place builds (default: 2)")
    parser.add_argument("--wheel", action="store_true", help="also build and compare the wheel")
    parser.add_argument(
        "--no-path-variant",
        action="store_true",
        help="skip the build from a copy of the tree at a different absolute path",
    )
    parser.add_argument(
        "--snapshot",
        action="store_true",
        help=(
            "copy the source tree once and build only from that snapshot; use this "
            "on a shared working tree that other processes may edit mid-run"
        ),
    )
    parser.add_argument("--keep", action="store_true", help="keep the temporary build directories")
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=None,
        help="fixed build timestamp (default: packaging/build.py default)",
    )
    parser.add_argument(
        "--skip-toolchain-check",
        action="store_true",
        help="allow an unpinned PyInstaller version (breaks reproducibility; debugging only)",
    )
    args = parser.parse_args(argv)

    build = load_build_module()
    epoch = (
        args.source_date_epoch
        if args.source_date_epoch is not None
        else int(build.DEFAULT_SOURCE_DATE_EPOCH)
    )
    if not args.skip_toolchain_check:
        try:
            build.check_toolchain()
        except build.BuildError as error:
            print(f"[repro] FAIL: {error}", file=sys.stderr)
            return 1

    temp_root = Path(tempfile.mkdtemp(prefix="radix-repro-"))
    print(f"[repro] work directory: {temp_root}")
    print(f"[repro] source_date_epoch: {epoch}")
    fingerprint = build.environment_fingerprint(epoch)
    print(
        "[repro] environment: "
        f"CPython {fingerprint['python_version']} ({fingerprint['platform']}), "
        f"PyInstaller {fingerprint['pyinstaller']}"
    )

    digest_before, file_count = source_digest(REPO_ROOT)
    source_root = REPO_ROOT
    mode = "live working tree"
    if args.snapshot:
        source_root = copy_source_tree(REPO_ROOT, temp_root / "source")
        digest_before, file_count = source_digest(source_root)
        mode = f"frozen snapshot {source_root}"
    print(f"[repro] source tree: {file_count} files, sha256 {digest_before}")
    print(f"[repro] mode: {mode}")

    records: list[dict[str, object]] = []
    failures: list[str] = []
    try:
        for run in range(1, args.runs + 1):
            run_dir = temp_root / f"run-{run}"
            records.extend(
                _record(
                    build,
                    root=source_root,
                    dist=run_dir / "dist",
                    work=run_dir / "build",
                    epoch=epoch,
                    wheel=args.wheel,
                    label=f"in-place run {run}",
                )
            )

        if not args.no_path_variant:
            copy_root = copy_source_tree(source_root, temp_root / "different-path-tree")
            copy_digest, copy_count = source_digest(copy_root)
            if copy_digest != digest_before:
                failures.append(
                    "source tree changed while it was being copied; the different-path "
                    f"measurement is invalid ({copy_count} vs {file_count} files)"
                )
            records.extend(
                _record(
                    build,
                    root=copy_root,
                    dist=temp_root / "different-path" / "dist",
                    work=temp_root / "different-path" / "build",
                    epoch=epoch,
                    wheel=args.wheel,
                    label=f"different absolute path ({copy_root})",
                )
            )

        digest_after, after_count = source_digest(source_root)
        source_stable = digest_after == digest_before and after_count == file_count
        if not source_stable:
            failures.append(
                "the source tree changed during the measurement; rerun when it is stable"
            )

        by_kind: dict[str, list[dict[str, object]]] = {}
        for record in records:
            by_kind.setdefault(str(record["kind"]), []).append(record)
        for kind, group in sorted(by_kind.items()):
            digests = {str(record["sha256"]) for record in group}
            status = "MATCH" if len(digests) == 1 else "MISMATCH"
            print()
            print(f"[repro] {kind}: {len(group)} build(s) -> {status}")
            for record in group:
                print(
                    f"  {record['sha256']}  {record['size']:>10} bytes  "
                    f"{record['label']}"
                )
            if len(digests) != 1:
                failures.append(f"{kind} builds are not byte-identical")
    finally:
        if args.keep:
            print(f"[repro] kept build directories under {temp_root}")
        else:
            shutil.rmtree(temp_root, ignore_errors=True)

    result = {
        "reproducible": not failures,
        "failures": failures,
        "mode": mode,
        "source_tree_sha256": digest_before,
        "source_tree_files": file_count,
        "source_stable": "source_stable" in locals() and source_stable,
        "source_date_epoch": epoch,
        "environment": fingerprint,
        "artefacts": records,
    }
    print()
    if failures:
        for failure in failures:
            print(f"[repro] FAIL: {failure}", file=sys.stderr)
    else:
        print(
            "[repro] RESULT: reproducible - every artefact built twice (including from a "
            "different absolute path) is byte-identical"
        )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["reproducible"] else 1


if __name__ == "__main__":
    sys.exit(main())
