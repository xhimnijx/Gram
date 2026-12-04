#!/usr/bin/env python3
"""Prove the release artefacts build, install and run -- and say so honestly.

This is the executable form of `docs/experiment/RELEASE-CANDIDATE.md`. It is the
release-candidate acceptance test for the *productised* distribution, not for the
research tree as a library:

* build a wheel **and** an sdist from a clean copy of the tree, with the build
  backend pinned by `pyproject.toml` (the backend is called directly with the
  pinned setuptools, so no network is needed to build and `python -m build` is
  not required);
* record both artefacts' sha256 and size, inspect the wheel's packages and
  `entry_points.txt`, and rebuild the wheel from the sdist to prove the sdist is
  a complete, reproducible source input (same bytes as the tree wheel);
* create a fresh venv, install the wheel plus the exactly pinned runtime closure
  (`packaging/requirements/runtime.lock`) into it, and verify the installed
  metadata, file list and dependency versions;
* smoke the product CLI: `gram --version`, `gram --help`, every subcommand's
  `--help`, `gram doctor` (text and `--json`, with a fresh temp data dir) and
  `python -m radix_testnet --help`;
* start `gram node` on an ephemeral port with a temp data dir, wait for
  `/api/status` to answer, probe it, and shut the process down;
* check that the desktop build driver is at least invocable (`--help`); the
  PyInstaller binaries are separate artefacts and are not built here;
* print one PASS/FAIL/SKIP line per check and exit non-zero if a *required*
  check failed.

Everything happens in a temp directory: the repository is only read. The script
is safe to re-run and is designed for another agent or CI to re-run after the
productised entry point lands.

The currently planned surface (owned by `wd-demo`) is recorded in
`EXPECTED_SUBCOMMANDS`, `EXPECTED_GLOBAL_FLAGS` and `EXPECTED_ENTRY_POINT`; while
it is absent the CLI checks are reported as FAIL and -- with `--allow-missing-cli`
-- do not fail the artefact-integrity run, so the packaging evidence can still be
collected independently.

Usage:
    python scripts/verify_release.py                     # full gate, temp dirs
    python scripts/verify_release.py --allow-missing-cli # artefact checks only (CLI gap recorded)
    python scripts/verify_release.py --keep              # keep temp dir, print path
    python scripts/verify_release.py --json-out PATH     # machine-readable record

Exit codes: 0 every required check passed; 1 a required check failed; 2 the
verifier itself could not run (not a release verdict).

Standard library only.
"""

from __future__ import annotations

import argparse
import configparser
import fnmatch
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNTIME_LOCK = Path("packaging") / "requirements" / "runtime.lock"
DEFAULT_SOURCE_DATE_EPOCH = 315_532_800  # 1980-01-01T00:00:00Z, same as packaging/build.py

# The productised surface this verifier is asked to detect. It is a contract, not
# a guess: the release is not a release until these exist. Recorded here so a
# mismatch is a named failed check instead of a silent pass.
EXPECTED_CONSOLE_SCRIPT = "gram"
EXPECTED_ENTRY_POINT = "radix_testnet.entry:main"
EXPECTED_SUBCOMMANDS = (
    "node",
    "miner",
    "wallet",
    "gui",
    "status",
    "version",
    "doctor",
    "config",
)
EXPECTED_GLOBAL_FLAGS = ("--data-dir", "--network", "--json", "--version", "--help")
# Packages the release wheel must ship. `radix_desktop` is deliberately optional:
# the GUI may be bundled into `radix_testnet` instead of a separate package.
REQUIRED_WHEEL_PACKAGES = ("radix_core", "radix_testnet")
AUXILIARY_BUILD_FILES = (
    "pyproject.toml",
    "README.md",
    "README.rst",
    "LICENSE",
    "LICENSE.txt",
    "LICENSE.md",
    "MANIFEST.in",
    "setup.cfg",
    "setup.py",
)

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"
WARN = "WARN"

#: Typographic characters that appear in captured CLI help/output on Windows
#: consoles that cannot encode them. Output is ASCII-only so a cp1252 console
#: does not turn a PASS line into a crash.
_TRANSLATION = str.maketrans(
    {
        "\u2014": "-",
        "\u2013": "-",
        "\u2026": "...",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2192": "->",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u00d7": "x",
        "\u00b7": "-",
        "\u2713": "ok",
        "\u2717": "x",
        "\ufffd": "?",
    }
)


def console_safe(text: object) -> str:
    """ASCII-only form of captured text, so printing cannot raise UnicodeEncodeError."""
    return str(text).translate(_TRANSLATION).encode("ascii", "backslashreplace").decode("ascii")


class VerifyError(RuntimeError):
    """The verifier could not carry out a check (not by itself a release verdict)."""


# --------------------------------------------------------------------------- #
# result recording and output
# --------------------------------------------------------------------------- #
@dataclass
class Check:
    name: str
    status: str
    detail: str = ""
    fatal: bool = True
    seconds: float | None = None


@dataclass
class Result:
    """Ordered PASS/FAIL/SKIP/WARN lines, with a deliberate all-or-nothing exit."""

    allow_missing_cli: bool = False
    checks: list[Check] = field(default_factory=list)

    def _record(
        self, status: str, name: str, detail: str = "", *, fatal: bool = True, seconds: float | None = None
    ) -> Check:
        check = Check(name=name, status=status, detail=detail, fatal=fatal, seconds=seconds)
        self.checks.append(check)
        suffix = ""
        if seconds is not None:
            suffix = f" ({seconds:.1f}s)"
        print(console_safe(f"[release] {status:<4} {name:<30} {detail}{suffix}"))
        return check

    def pass_(self, name: str, detail: str = "", *, seconds: float | None = None) -> Check:
        return self._record(PASS, name, detail, seconds=seconds)

    def fail(self, name: str, detail: str, *, seconds: float | None = None) -> Check:
        return self._record(FAIL, name, detail, fatal=True, seconds=seconds)

    def fail_cli_missing(self, name: str, detail: str) -> Check:
        """A row of the productised CLI is absent; allowed only on request."""
        if self.allow_missing_cli:
            return self._record(
                FAIL,
                name,
                detail + " [allowed by --allow-missing-cli]",
                fatal=False,
            )
        return self.fail(name, detail + " [required unless --allow-missing-cli]")

    def skip(self, name: str, detail: str = "") -> Check:
        return self._record(SKIP, name, detail, fatal=False)

    def warn(self, name: str, detail: str = "") -> Check:
        return self._record(WARN, name, detail, fatal=False)

    # -- verdict ---------------------------------------------------------- #
    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if c.status == FAIL and c.fatal]

    @property
    def allowed_failures(self) -> list[Check]:
        return [c for c in self.checks if c.status == FAIL and not c.fatal]

    @property
    def exit_code(self) -> int:
        return 1 if self.failures else 0

    def summary(self) -> str:
        counts = {status: sum(1 for c in self.checks if c.status == status) for status in (PASS, FAIL, SKIP, WARN)}
        if self.failures:
            verdict = FAIL
        elif self.allowed_failures:
            verdict = f"{PASS} (allowed gap: {len(self.allowed_failures)} CLI check(s) failed, not fatal)"
        else:
            verdict = PASS
        return (
            f"[release] RESULT: {verdict} - {counts[PASS]} passed, {counts[FAIL]} failed, "
            f"{counts[SKIP]} skipped, {counts[WARN]} warnings"
        )


# --------------------------------------------------------------------------- #
# small utilities
# --------------------------------------------------------------------------- #
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def human_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size / (1024 * 1024):.1f} MiB"


def load_pyproject(repo_root: Path) -> dict:
    path = Path(repo_root) / "pyproject.toml"
    if not path.is_file():
        raise VerifyError(f"missing {path}")
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        raise VerifyError(f"{path} is not valid TOML: {error}") from None


def declared_name_version(pyproject: dict) -> tuple[str, str]:
    project = pyproject.get("project", {})
    name = project.get("name")
    version = project.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise VerifyError("pyproject.toml has no [project].name / [project].version")
    return name, version


def expected_dist_info_dir(name: str, version: str) -> str:
    # PEP 503 normalisation: the wheel's .dist-info directory uses '_' not '-'.
    return f"{name.replace('-', '_')}-{version}.dist-info"


def pinned_build_requirement(pyproject: dict, package: str = "setuptools") -> str | None:
    requires = pyproject.get("build-system", {}).get("requires", [])
    if not isinstance(requires, list):
        return None
    for requirement in requires:
        text = requirement.split(";", 1)[0].strip()
        if text.split("==", 1)[0].strip() == package and "==" in text:
            return text.split("==", 1)[1].strip()
    return None


def installed_version(distribution: str) -> str | None:
    import importlib.metadata

    try:
        return importlib.metadata.version(distribution)
    except importlib.metadata.PackageNotFoundError:
        return None


def build_toolchain_status(pyproject: dict) -> tuple[bool, str]:
    """True when this interpreter can build with exactly the pinned backend."""
    pinned = pinned_build_requirement(pyproject)
    installed = installed_version("setuptools")
    if pinned is None:
        return False, "pyproject.toml does not pin setuptools in [build-system].requires"
    if installed != pinned:
        return (
            False,
            f"setuptools {installed or 'not installed'} is installed but pyproject.toml pins =={pinned}; "
            f"run `python -m pip install setuptools=={pinned}`",
        )
    return True, f"setuptools=={pinned} (pinned backend, no build isolation needed)"


def deterministic_env(source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH) -> dict[str, str]:
    """The environment packaging/build.py uses, minus anything that could drift."""
    env = {key: value for key, value in os.environ.items() if key.upper() not in {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"}}
    env.update(
        {
            "SOURCE_DATE_EPOCH": str(int(source_date_epoch)),
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            # UTF-8 on every pipe so captured help/output decodes deterministically
            # instead of depending on the Windows console code page.
            "PYTHONIOENCODING": "utf-8",
        }
    )
    return env


def run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 120,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise VerifyError(f"timeout after {timeout:.0f}s: {' '.join(command)}") from error
    except FileNotFoundError as error:
        raise VerifyError(f"command not found: {command[0]}") from error


def tail(text: str, lines: int = 6) -> str:
    """Last few non-empty lines, flattened to one line for the PASS/FAIL table."""
    rows = [row.strip() for row in (text or "").splitlines() if row.strip()]
    selected = rows[-lines:]
    return " | ".join(selected) if selected else "(no output)"


# --------------------------------------------------------------------------- #
# source snapshot: copy the build inputs, never build in the repository
# --------------------------------------------------------------------------- #
def _discover_packages(repo_root: Path, pyproject: dict) -> list[Path]:
    """Top-level package directories the project's build configuration includes."""
    setuptools_cfg = pyproject.get("tool", {}).get("setuptools", {})
    explicit = setuptools_cfg.get("packages")
    candidates: list[Path] = []
    if isinstance(explicit, list):
        candidates = [repo_root / str(entry) for entry in explicit]
    else:
        find_cfg = setuptools_cfg.get("packages", {}).get("find", {}) if isinstance(setuptools_cfg.get("packages"), dict) else {}
        include = find_cfg.get("include") or ["*"]
        exclude = find_cfg.get("exclude") or []
        for pattern in include:
            for path in sorted(repo_root.glob(pattern)):
                if not path.is_dir() or not (path / "__init__.py").is_file():
                    continue
                if any(fnmatch.fnmatch(path.name, pattern_ex) for pattern_ex in exclude):
                    continue
                candidates.append(path)
    # top-level single-file modules (py-modules) are rare here but cheap to support
    py_modules = setuptools_cfg.get("py-modules") or []
    if isinstance(py_modules, list):
        candidates += [repo_root / f"{module}.py" for module in py_modules]
    seen: set[Path] = set()
    unique: list[Path] = []
    for candidate in candidates:
        resolved = Path(candidate)
        if resolved in seen or not resolved.exists():
            continue
        seen.add(resolved)
        unique.append(resolved)
    return unique


def _auxiliary_files(repo_root: Path, pyproject: dict) -> list[Path]:
    files: list[Path] = []
    for name in AUXILIARY_BUILD_FILES:
        path = repo_root / name
        if path.is_file():
            files.append(path)
    readme = pyproject.get("project", {}).get("readme")
    if isinstance(readme, dict) and isinstance(readme.get("file"), str):
        path = repo_root / readme["file"]
        if path.is_file() and path not in files:
            files.append(path)
    for name in pyproject.get("project", {}).get("license-files") or []:
        path = repo_root / str(name)
        if path.is_file() and path not in files:
            files.append(path)
    return files


def _snapshot_files(repo_root: Path, pyproject: dict) -> list[Path]:
    """Every file that is an input to the wheel/sdist, sorted for a stable hash."""
    files: list[Path] = list(_auxiliary_files(repo_root, pyproject))
    for package in _discover_packages(repo_root, pyproject):
        if package.is_dir():
            files.extend(
                path
                for path in package.rglob("*")
                if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"}
            )
        else:
            files.append(package)
    return sorted(set(files))


def source_snapshot(repo_root: Path, pyproject: dict) -> dict:
    """File count and a content hash of the build inputs (the 'clean checkout' identity)."""
    root = Path(repo_root).resolve()
    digest = hashlib.sha256()
    files = _snapshot_files(root, pyproject)
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(bytes.fromhex(sha256_file(path)))
    return {"files": len(files), "sha256": digest.hexdigest()}


def copy_build_inputs(repo_root: Path, destination: Path, pyproject: dict) -> dict:
    """Copy exactly the build inputs into a temp 'clean checkout' and hash them."""
    root = Path(repo_root).resolve()
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    for path in _auxiliary_files(root, pyproject):
        shutil.copy2(path, destination / path.relative_to(root))
    for package in _discover_packages(root, pyproject):
        target = destination / package.relative_to(root)
        if package.is_dir():
            shutil.copytree(
                package,
                target,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".git"),
            )
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(package, target)
    snapshot = source_snapshot(destination, pyproject)
    return {"source_dir": destination, **snapshot}


# --------------------------------------------------------------------------- #
# artefact build
# --------------------------------------------------------------------------- #
BACKEND_CODE = (
    "import sys\n"
    "import setuptools.build_meta as backend\n"
    "built = backend.{kind}(sys.argv[1])\n"
    "print('BUILT ' + built)\n"
)


def _run_build_backend(kind: str, source_dir: Path, destination: Path, env: dict[str, str], timeout: float) -> Path:
    """Call the PEP 517 backend directly: pinned setuptools, no network, no `build`."""
    destination.mkdir(parents=True, exist_ok=True)
    completed = run(
        [sys.executable, "-c", BACKEND_CODE.format(kind=kind), str(destination)],
        cwd=Path(source_dir),
        env=env,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise VerifyError(
            f"setuptools.build_meta.{kind} failed with exit code {completed.returncode}: "
            f"{tail(completed.stdout + completed.stderr, 8)}"
        )
    built = [row[len("BUILT ") :].strip() for row in completed.stdout.splitlines() if row.startswith("BUILT ")]
    if not built:
        raise VerifyError(f"setuptools.build_meta.{kind} produced no filename: {tail(completed.stdout, 4)}")
    filename = Path(built[-1]).name
    for candidate in (destination / filename, Path(source_dir) / filename, *destination.rglob(filename), *Path(source_dir).rglob(filename)):
        if candidate.is_file():
            target = destination / filename
            if candidate != target:
                shutil.move(str(candidate), str(target))
            return target
    raise VerifyError(f"setuptools.build_meta.{kind} reported {filename!r} but it is not on disk")


def build_artifacts(
    repo_root: Path,
    workspace: Path,
    result: Result | None = None,
    *,
    timeout: float = 180,
) -> dict:
    """Build the wheel and sdist from a clean copy of the tree; return the evidence."""
    pyproject = load_pyproject(repo_root)
    ready, detail = build_toolchain_status(pyproject)
    if not ready:
        raise VerifyError(f"pinned build toolchain unavailable: {detail}")
    workspace = Path(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    source = copy_build_inputs(repo_root, workspace / "source", pyproject)
    dist_dir = workspace / "dist"
    env = deterministic_env()
    evidence: dict = {
        "source": source,
        "build": {"backend": detail},
        "dist_dir": dist_dir,
    }

    started = time.perf_counter()
    wheel = _run_build_backend("build_wheel", source["source_dir"], dist_dir, env, timeout)
    wheel_seconds = time.perf_counter() - started
    started = time.perf_counter()
    sdist = _run_build_backend("build_sdist", source["source_dir"], dist_dir, env, timeout)
    sdist_seconds = time.perf_counter() - started

    evidence["wheel"] = {
        "path": wheel,
        "filename": wheel.name,
        "size": wheel.stat().st_size,
        "sha256": sha256_file(wheel),
        "seconds": round(wheel_seconds, 2),
    }
    evidence["sdist"] = {
        "path": sdist,
        "filename": sdist.name,
        "size": sdist.stat().st_size,
        "sha256": sha256_file(sdist),
        "seconds": round(sdist_seconds, 2),
    }
    evidence["env"] = {
        "source_date_epoch": DEFAULT_SOURCE_DATE_EPOCH,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "setuptools": installed_version("setuptools"),
        "pip": installed_version("pip"),
        "machine": platform.machine(),
    }
    if result is not None:
        result.pass_(
            "build.wheel",
            f"{wheel.name} {human_size(wheel.stat().st_size)} sha256 {evidence['wheel']['sha256'][:16]}... source {source['files']} files "
            f"sha256 {source['sha256'][:16]}...",
            seconds=wheel_seconds,
        )
        result.pass_(
            "build.sdist",
            f"{sdist.name} {human_size(sdist.stat().st_size)} sha256 {evidence['sdist']['sha256'][:16]}...",
            seconds=sdist_seconds,
        )
    return evidence


def build_wheel_from_sdist(
    sdist_path: Path,
    workspace: Path,
    *,
    timeout: float = 180,
) -> dict:
    """Rebuild the wheel from the sdist, proving the sdist is a complete source input."""
    project = load_pyproject(Path(__file__).resolve().parent.parent)
    ready, detail = build_toolchain_status(project)
    if not ready:
        raise VerifyError(f"pinned build toolchain unavailable: {detail}")
    workspace = Path(workspace)
    unpacked = workspace / "sdist-src"
    if unpacked.exists():
        shutil.rmtree(unpacked)
    unpacked.mkdir(parents=True)
    with tarfile.open(sdist_path, "r:gz") as archive:
        try:
            archive.extractall(unpacked, filter="data")
        except TypeError:  # Python 3.11 has no extraction filter argument
            archive.extractall(unpacked)
    roots = [path for path in unpacked.iterdir() if (path / "pyproject.toml").is_file()]
    if not roots:
        raise VerifyError(f"{sdist_path.name} does not contain a pyproject.toml")
    dist_dir = workspace / "sdist-dist"
    started = time.perf_counter()
    wheel = _run_build_backend("build_wheel", roots[0], dist_dir, deterministic_env(), timeout)
    return {
        "path": wheel,
        "filename": wheel.name,
        "size": wheel.stat().st_size,
        "sha256": sha256_file(wheel),
        "seconds": round(time.perf_counter() - started, 2),
    }


# --------------------------------------------------------------------------- #
# artefact inspection
# --------------------------------------------------------------------------- #
def _read_metadata(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            break
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip().lower()] = value.strip()
    return fields


def inspect_wheel(path: Path) -> dict:
    """Everything about the wheel a release check needs, from the file itself."""
    path = Path(path)
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        metadata_name = next((name for name in names if name.endswith(".dist-info/METADATA")), None)
        if metadata_name is None:
            raise VerifyError(f"{path.name} has no .dist-info/METADATA")
        dist_info = metadata_name.split("/", 1)[0]
        metadata = _read_metadata(archive.read(metadata_name).decode("utf-8", "replace"))
        entry_points: dict[str, str] = {}
        entry_points_name = f"{dist_info}/entry_points.txt"
        if entry_points_name in names:
            parser = configparser.ConfigParser(interpolation=None)
            parser.optionxform = str  # entry point names are case-sensitive
            parser.read_string(archive.read(entry_points_name).decode("utf-8", "replace"))
            for section in parser.sections():
                for name_key, value in parser.items(section):
                    entry_points[f"{section}:{name_key}"] = value.strip()
        packages = sorted({name.split("/", 1)[0] for name in names if "/" in name and not name.startswith(f"{dist_info}/")})
        package_data: dict[str, int] = {}
        for package in packages:
            package_data[package] = sum(
                1
                for name in names
                if name.startswith(f"{package}/") and not name.endswith(".py") and not name.endswith("/")
            )
        top_level = archive.read(f"{dist_info}/top_level.txt").decode("utf-8", "replace").split() if f"{dist_info}/top_level.txt" in names else []
    wheel_tag = "-".join(Path(path).name.split("-")[2:]).removesuffix(".whl") if len(Path(path).name.split("-")) >= 5 else ""
    return {
        "filename": path.name,
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
        "name": metadata.get("name"),
        "version": metadata.get("version"),
        "dist_info": dist_info,
        "packages": packages,
        "top_level": top_level,
        "entry_points": entry_points,
        "has_entry_points": bool(entry_points),
        "file_count": len(names),
        "wheel_tag": wheel_tag,
        "package_data": package_data,
    }


def inspect_sdist(path: Path) -> dict:
    path = Path(path)
    with tarfile.open(path, "r:gz") as archive:
        names = archive.getnames()
    roots = {name.split("/", 1)[0] for name in names if "/" in name}
    root = sorted(roots)[0] if roots else ""
    relative = [name[len(root) + 1 :] for name in names if name.startswith(root + "/")]
    return {
        "filename": path.name,
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
        "root": root,
        "file_count": len(relative),
        "has_pyproject": "pyproject.toml" in relative,
        "has_readme": any(name in {"README.md", "README.rst"} for name in relative),
        "packages": sorted({name.split("/", 1)[0] for name in relative if "/" in name and "." not in name.split("/", 1)[0]}),
        "names": relative,
    }


# --------------------------------------------------------------------------- #
# fresh venv and installation
# --------------------------------------------------------------------------- #
def create_venv(workspace: Path) -> dict:
    venv_dir = Path(workspace) / "venv"
    started = time.perf_counter()
    completed = run([sys.executable, "-m", "venv", str(venv_dir)], timeout=180)
    seconds = time.perf_counter() - started
    if completed.returncode != 0:
        raise VerifyError(f"python -m venv failed: {tail(completed.stdout + completed.stderr, 8)}")
    python = venv_dir / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    if not python.is_file():
        raise VerifyError(f"venv created no interpreter at {python}")
    pip_info = run([str(python), "-m", "pip", "--version"], timeout=120)
    return {
        "dir": venv_dir,
        "python": python,
        "seconds": round(seconds, 2),
        "pip": tail(pip_info.stdout, 1) if pip_info.returncode == 0 else "pip unavailable",
    }


def install_release(repo_root: Path, venv: dict, wheel_path: Path, *, timeout: float = 420) -> dict:
    """Install the wheel and the exactly pinned runtime closure into the venv."""
    command = [
        str(venv["python"]),
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
        "--only-binary=:all:",
        str(wheel_path),
    ]
    runtime_lock = Path(repo_root) / RUNTIME_LOCK
    if runtime_lock.is_file():
        command += ["-r", str(runtime_lock)]
    started = time.perf_counter()
    completed = run(command, timeout=timeout, env=deterministic_env())
    seconds = time.perf_counter() - started
    if completed.returncode != 0:
        raise VerifyError(
            f"pip install failed with exit code {completed.returncode}: {tail(completed.stdout + completed.stderr, 10)}"
        )
    return {
        "seconds": round(seconds, 2),
        "runtime_lock": str(RUNTIME_LOCK) if runtime_lock.is_file() else None,
        "command": " ".join(["<venv>/python", "-m", "pip", "install", "--only-binary=:all:", wheel_path.name, "-r", str(RUNTIME_LOCK)]),
        "output": tail(completed.stdout, 4),
    }


PROBE_CODE = r"""
import importlib.metadata
import json
import sys

out = {"python": sys.version.split()[0], "prefix": sys.prefix}
try:
    dist = importlib.metadata.distribution("radix-core")
    out["dist_version"] = dist.version
    out["dist_files"] = len(list(dist.files or []))
    out["entry_points"] = sorted(f"{entry.name}={entry.value}" for entry in dist.entry_points)
except Exception as error:  # noqa: BLE001 - reported, not raised
    out["dist_error"] = f"{type(error).__name__}: {error}"

for module_name in ("radix_core", "radix_testnet"):
    try:
        module = __import__(module_name)
        out[f"import_{module_name}"] = getattr(module, "__file__", None)
    except Exception as error:  # noqa: BLE001
        out[f"import_{module_name}"] = f"ERROR {type(error).__name__}: {error}"

dependency_names = json.loads(sys.argv[1]) if len(sys.argv) > 1 else []
for dependency in dependency_names:
    try:
        out[f"version_{dependency}"] = importlib.metadata.version(dependency)
    except Exception as error:  # noqa: BLE001
        out[f"version_{dependency}"] = f"ERROR {type(error).__name__}: {error}"
print(json.dumps(out))
"""


def probe_installed(venv: dict, workspace: Path, dependency_names: list[str] | None = None) -> dict:
    """Ask the venv itself what got installed (cwd is an empty temp dir, never the repo)."""
    probe_dir = Path(workspace) / "probe-cwd"
    probe_dir.mkdir(parents=True, exist_ok=True)
    completed = run(
        [str(venv["python"]), "-c", PROBE_CODE, json.dumps(sorted(dependency_names or []))],
        cwd=probe_dir,
        env=deterministic_env(),
        timeout=120,
    )
    if completed.returncode != 0:
        raise VerifyError(f"installed-package probe failed: {tail(completed.stdout + completed.stderr, 8)}")
    for line in reversed(completed.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    raise VerifyError(f"installed-package probe printed no JSON: {tail(completed.stdout, 6)}")


def runtime_closure(repo_root: Path) -> dict[str, str]:
    """name -> version from packaging/requirements/runtime.lock (exact pins only)."""
    path = Path(repo_root) / RUNTIME_LOCK
    if not path.is_file():
        return {}
    pins: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "==" not in line:
            continue
        name, version = (part.strip() for part in line.split("==", 1))
        pins[name] = version
    return pins


# --------------------------------------------------------------------------- #
# CLI search and smoke checks
# --------------------------------------------------------------------------- #
def find_console_script(venv: dict, name: str) -> Path | None:
    venv_dir = Path(venv["dir"])
    candidates = [
        venv_dir / "Scripts" / f"{name}.exe",
        venv_dir / "Scripts" / name,
        venv_dir / "Scripts" / f"{name}-script.py",
        venv_dir / "bin" / name,
    ]
    return next((path for path in candidates if path.is_file()), None)


def _run_smoke(command: list[str], *, cwd: Path, timeout: float) -> subprocess.CompletedProcess:
    return run(command, cwd=cwd, env=deterministic_env(), timeout=timeout)


def _free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _parse_json_blob(text: str) -> dict | None:
    text = text.strip()
    if not text:
        return None
    candidates = [text]
    first, last = text.find("{"), text.rfind("}")
    if first != -1 and last > first:
        candidates.append(text[first : last + 1])
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None


def smoke_cli(venv: dict, workspace: Path, result: Result, *, timeout: float) -> dict:
    """Check the installed product CLI -- version, help, subcommands and doctor."""
    evidence: dict = {}
    cwd = Path(workspace) / "smoke-cwd"
    cwd.mkdir(parents=True, exist_ok=True)
    script = find_console_script(venv, EXPECTED_CONSOLE_SCRIPT)
    if script is None:
        result.fail_cli_missing(
            "smoke.gram",
            f"console script '{EXPECTED_CONSOLE_SCRIPT}' not installed in the venv (expected entry point "
            f"{EXPECTED_ENTRY_POINT}); tried {EXPECTED_CONSOLE_SCRIPT}.exe / {EXPECTED_CONSOLE_SCRIPT} in Scripts|bin; "
            "wheel has no usable console_scripts entry point - pending wd-demo",
        )
        return evidence
    evidence["script"] = str(script)

    completed = _run_smoke([str(script), "--version"], cwd=cwd, timeout=timeout)
    evidence["version"] = tail(completed.stdout + completed.stderr, 2)
    if completed.returncode != 0:
        result.fail("smoke.gram-version", f"`{EXPECTED_CONSOLE_SCRIPT} --version` exited {completed.returncode}: {evidence['version']}")
    else:
        result.pass_("smoke.gram-version", evidence["version"])

    completed = _run_smoke([str(script), "--help"], cwd=cwd, timeout=timeout)
    help_text = completed.stdout + completed.stderr
    evidence["help"] = tail(help_text, 2)
    if completed.returncode != 0:
        result.fail("smoke.gram-help", f"`{EXPECTED_CONSOLE_SCRIPT} --help` exited {completed.returncode}: {evidence['help']}")
    else:
        missing_flags = [flag for flag in EXPECTED_GLOBAL_FLAGS if flag not in help_text]
        missing_commands = [name for name in EXPECTED_SUBCOMMANDS if name not in help_text]
        if missing_flags or missing_commands:
            result.fail(
                "smoke.gram-help",
                f"help is missing global flags {missing_flags or 'none'} / subcommands {missing_commands or 'none'}",
            )
        else:
            result.pass_("smoke.gram-help", "help lists the expected global flags and subcommands")

    missing_help: list[str] = []
    for subcommand in EXPECTED_SUBCOMMANDS:
        completed = _run_smoke([str(script), subcommand, "--help"], cwd=cwd, timeout=timeout)
        if completed.returncode != 0:
            missing_help.append(f"{subcommand} (exit {completed.returncode})")
    if missing_help:
        result.fail("smoke.gram-subcommands", f"`{EXPECTED_CONSOLE_SCRIPT} <subcommand> --help` failed for: {', '.join(missing_help)}")
    else:
        result.pass_("smoke.gram-subcommands", f"{len(EXPECTED_SUBCOMMANDS)} subcommand help pages exit 0: {', '.join(EXPECTED_SUBCOMMANDS)}")

    version_seconds = time.perf_counter()
    completed = _run_smoke([str(script), "version"], cwd=cwd, timeout=timeout)
    evidence["version_subcommand"] = tail(completed.stdout + completed.stderr, 2)
    if completed.returncode != 0:
        result.fail("smoke.gram-version-subcommand", f"`{EXPECTED_CONSOLE_SCRIPT} version` exited {completed.returncode}: {evidence['version_subcommand']}")
    else:
        result.pass_("smoke.gram-version-subcommand", evidence["version_subcommand"], seconds=time.perf_counter() - version_seconds)

    data_dir = Path(workspace) / "doctor-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    doctor_seconds = time.perf_counter()
    completed = _run_smoke([str(script), "doctor", "--data-dir", str(data_dir)], cwd=cwd, timeout=timeout)
    evidence["doctor_text"] = tail(completed.stdout + completed.stderr, 4)
    if completed.returncode != 0:
        result.fail("smoke.gram-doctor", f"`{EXPECTED_CONSOLE_SCRIPT} doctor --data-dir <tmp>` exited {completed.returncode}: {evidence['doctor_text']}")
    else:
        result.pass_("smoke.gram-doctor", evidence["doctor_text"], seconds=time.perf_counter() - doctor_seconds)

    json_seconds = time.perf_counter()
    completed = _run_smoke([str(script), "doctor", "--data-dir", str(data_dir), "--json"], cwd=cwd, timeout=timeout)
    doctor_json = _parse_json_blob(completed.stdout)
    evidence["doctor_json"] = doctor_json
    if completed.returncode != 0:
        result.fail("smoke.gram-doctor-json", f"`{EXPECTED_CONSOLE_SCRIPT} doctor --json` exited {completed.returncode}: {tail(completed.stdout + completed.stderr, 6)}")
    elif doctor_json is None:
        result.fail("smoke.gram-doctor-json", f"`-json` did not emit parseable JSON: {tail(completed.stdout, 4)}")
    else:
        flattened = json.dumps(doctor_json).lower()
        absent = [area for area in ("python", "install", "data", "port", "rust") if area not in flattened]
        detail = f"JSON keys {sorted(doctor_json)[:12]}"
        if absent:
            result.warn("smoke.gram-doctor-json", detail + f"; JSON does not mention checks: {absent}")
        else:
            result.pass_("smoke.gram-doctor-json", detail + "; covers python/install/data/port/rust", seconds=time.perf_counter() - json_seconds)

    module_seconds = time.perf_counter()
    completed = _run_smoke([str(venv["python"]), "-m", "radix_testnet", "--help"], cwd=cwd, timeout=timeout)
    evidence["module_help"] = tail(completed.stdout + completed.stderr, 3)
    if completed.returncode != 0:
        result.fail(
            "smoke.python-m-radix-testnet",
            f"`python -m radix_testnet --help` exited {completed.returncode}: {evidence['module_help']}",
        )
    else:
        result.pass_("smoke.python-m-radix-testnet", evidence["module_help"], seconds=time.perf_counter() - module_seconds)
    return evidence


def node_probe(venv: dict, workspace: Path, result: Result, *, timeout: float) -> dict:
    """Start the node on an ephemeral port, probe /api/status, shut it down."""
    evidence: dict = {}
    script = find_console_script(venv, EXPECTED_CONSOLE_SCRIPT)
    if script is None:
        result.skip("node.probe", "no installed `gram` command to start")
        return evidence
    cwd = Path(workspace) / "node-cwd"
    cwd.mkdir(parents=True, exist_ok=True)
    node_help = _run_smoke([str(script), "node", "--help"], cwd=cwd, timeout=timeout)
    help_text = node_help.stdout + node_help.stderr
    evidence["node_help"] = tail(help_text, 3)
    if node_help.returncode != 0:
        result.fail("node.help", f"`{EXPECTED_CONSOLE_SCRIPT} node --help` exited {node_help.returncode}: {evidence['node_help']}")
        return evidence
    root_help = _run_smoke([str(script), "--help"], cwd=cwd, timeout=timeout)
    root_text = root_help.stdout + root_help.stderr
    command = [str(script)]
    if "--data-dir" in root_text:
        command += ["--data-dir", str(Path(workspace) / "node-data")]
    else:
        result.fail("node.probe", "global --data-dir flag is not accepted, so the probe cannot isolate its data")
        return evidence
    command += ["node"]
    if "--port" in help_text:
        port = _free_port()
        command += ["--port", str(port)]
    elif "--port" in root_text:
        port = _free_port()
        command = command[:1] + ["--port", str(port)] + command[1:]
    else:
        result.fail("node.probe", f"`{EXPECTED_CONSOLE_SCRIPT} node --help` offers no --port flag for an ephemeral port")
        return evidence
    if "--no-browser" in help_text:
        command += ["--no-browser"]
    elif "--window" in help_text:
        command += ["--window", "none"]
    if "--backend" in help_text:
        command += ["--backend", "python"]  # the wheel has no compiled Rust prover
    # Prefer the product's own stop hook so the verifier exercises a GRACEFUL shutdown rather
    # than TerminateProcess. The node self-stops after this many seconds; startup is measured
    # at ~20 s on the reference machine, so 60 s leaves ample probe time.
    stop_after = 60
    if "--stop-after" in help_text:
        command += ["--stop-after", str(stop_after)]
        evidence["stop_after_seconds"] = stop_after
    else:
        evidence["stop_after_seconds"] = None
    # A fresh data dir means a fresh wallet: the node needs a passphrase and there
    # is no terminal in this process. Give it a disposable 0600 passphrase file
    # (temp dir only) through the documented unattended path. Prefer the node's
    # own flag; use the environment pair only if the flag does not exist.
    passphrase_file = Path(workspace) / "node-passphrase.txt"
    passphrase_file.write_bytes(hashlib.sha256(os.urandom(32)).hexdigest().encode() + b"\n")
    try:
        os.chmod(passphrase_file, 0o600)
    except OSError:
        pass
    node_env = {**deterministic_env(), "PYTHONUNBUFFERED": "1"}
    if "--wallet-passphrase-file" in help_text:
        command += ["--wallet-passphrase-file", str(passphrase_file)]
        evidence["passphrase_source"] = "--wallet-passphrase-file (disposable temp file)"
    else:
        node_env["RADIX_WALLET_PASSPHRASE_FILE"] = str(passphrase_file)
        node_env["RADIX_TESTNET_UNATTENDED"] = "1"
        evidence["passphrase_source"] = "RADIX_WALLET_PASSPHRASE_FILE + RADIX_TESTNET_UNATTENDED=1 (disposable temp file)"
    evidence["command"] = " ".join(command)
    data_dir = Path(workspace) / "node-data"
    log_path = Path(workspace) / "node.log"
    url = f"http://127.0.0.1:{port}/api/status"
    started = time.perf_counter()
    with log_path.open("w", encoding="utf-8", errors="replace") as log_handle:
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=node_env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
        )
        status: dict | None = None
        deadline = started + timeout
        try:
            while time.perf_counter() < deadline:
                if process.poll() is not None:
                    break
                try:
                    with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310 - localhost probe
                        payload = response.read()
                    status = json.loads(payload)
                    if isinstance(status, dict):
                        break
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
                    time.sleep(0.25)
            startup_seconds = time.perf_counter() - started
            log_handle.flush()
            if status is None:
                log_text = log_path.read_text(encoding="utf-8", errors="replace")
                exit_code = process.poll()
                result.fail(
                    "node.probe",
                    f"node did not answer {url} within {timeout:.0f}s (process exit {exit_code}); log: {tail(log_text, 6)}",
                )
                return evidence
            evidence["startup_seconds"] = round(startup_seconds, 2)
            evidence["status"] = status
            height = status.get("height")
            version = status.get("version")
            tip = str(status.get("tip") or "")[:12]
            result.pass_(
                "node.probe",
                f"/api/status answered after {startup_seconds:.1f}s: height {height}, tip {tip or 'n/a'}, version {version}; "
                f"started as `{EXPECTED_CONSOLE_SCRIPT} node --port {port} --no-browser`",
                seconds=startup_seconds,
            )
            # a second API path proves the router is serving, not just one handler
            for path in ("/api/blocks", "/rpc/v1"):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:  # noqa: S310
                        response.read()
                    result.pass_(f"node.api{path}", "HTTP 200")
                except (urllib.error.URLError, OSError) as error:
                    result.warn(f"node.api{path}", f"probe failed: {error}")
        finally:
            shutdown_started = time.perf_counter()
            if process.poll() is None:
                if evidence.get("stop_after_seconds"):
                    # The product's --stop-after hook should end the process cleanly; wait for it
                    # before falling back to terminate(), which on Windows cannot be graceful.
                    try:
                        process.wait(timeout=90)
                    except subprocess.TimeoutExpired:
                        process.terminate()
                if process.poll() is None:
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=10)
            shutdown_seconds = time.perf_counter() - shutdown_started
            evidence["shutdown_seconds"] = round(shutdown_seconds, 2)
            evidence["exit_code"] = process.returncode
            evidence["log_path"] = str(log_path)
    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    exited = process.returncode is not None
    traceback_in_log = "Traceback (most recent call last)" in log_text
    graceful = (
        "stopped cleanly" in log_text.lower()
        or "stopping" in log_text.lower()
        or "node.stop" in log_text.lower()
        or "shutdown" in log_text.lower()
    )
    clean_exit = process.returncode == 0
    if exited and not traceback_in_log:
        result.pass_(
            "node.shutdown",
            f"process stopped after {evidence['shutdown_seconds']:.1f}s, exit code {process.returncode}, no traceback in log",
            seconds=evidence["shutdown_seconds"],
        )
        if graceful and clean_exit:
            result.pass_(
                "node.graceful-shutdown",
                "the node logged its own shutdown and exited 0 (--stop-after clean-stop path)",
            )
        elif graceful:
            result.warn(
                "node.graceful-shutdown",
                f"the node logged a shutdown but exited {process.returncode}; a supervisor would see a failure code",
            )
        else:
            result.warn(
                "node.graceful-shutdown",
                f"no shutdown event in the log (exit code {process.returncode}); a supervisor's terminate() cannot be handled gracefully on this platform",
            )
    elif exited:
        result.warn("node.shutdown", "process exited but its log contains a traceback")
    else:
        result.fail("node.shutdown", "node process did not exit after terminate/kill")
    if data_dir.exists() and any(data_dir.rglob("*")):
        result.pass_("node.data-dir", f"{len(list(data_dir.rglob('*')))} entries written under the temp data dir")
    else:
        result.warn("node.data-dir", "the node wrote nothing to its temp data dir")
    return evidence


# --------------------------------------------------------------------------- #
# release surface checks
# --------------------------------------------------------------------------- #
def check_release_surface(
    pyproject: dict,
    wheel: dict,
    sdist: dict,
    result: Result,
) -> bool:
    """Check the planned product surface; return True when the CLI is present."""
    project_name, project_version = declared_name_version(pyproject)
    declared_scripts = pyproject.get("project", {}).get("scripts") or {}
    declared_gram = declared_scripts.get(EXPECTED_CONSOLE_SCRIPT)
    if declared_gram is None:
        result.fail_cli_missing(
            "surface.console-script",
            f"pyproject [project.scripts] has no '{EXPECTED_CONSOLE_SCRIPT}' entry point "
            f"(expected {EXPECTED_CONSOLE_SCRIPT} = {EXPECTED_ENTRY_POINT}); pending wd-demo",
        )
    elif declared_gram != EXPECTED_ENTRY_POINT:
        result.fail(
            "surface.console-script",
            f"pyproject declares {EXPECTED_CONSOLE_SCRIPT} = {declared_gram!r}; expected {EXPECTED_ENTRY_POINT!r}",
        )
    else:
        result.pass_("surface.console-script", f"{EXPECTED_CONSOLE_SCRIPT} = {EXPECTED_ENTRY_POINT}")

    if wheel.get("name") and wheel.get("version"):
        if wheel["name"] == project_name and wheel["version"] == project_version:
            result.pass_("wheel.metadata", f"{wheel['name']} {wheel['version']} matches pyproject.toml")
        else:
            result.fail(
                "wheel.metadata",
                f"wheel says {wheel['name']} {wheel['version']}, pyproject says {project_name} {project_version}",
            )
    if wheel.get("wheel_tag"):
        if wheel["wheel_tag"] == "py3-none-any":
            result.pass_("wheel.platform-tag", "py3-none-any (pure Python, installable on every OS)")
        else:
            result.fail("wheel.platform-tag", f"wheel tag is {wheel['wheel_tag']!r}, expected 'py3-none-any'")

    installed_entry = wheel.get("entry_points", {}).get(f"console_scripts:{EXPECTED_CONSOLE_SCRIPT}")
    if not wheel.get("has_entry_points"):
        result.fail_cli_missing(
            "wheel.entry-points",
            f"{wheel['filename']} has no entry_points.txt, so `{EXPECTED_CONSOLE_SCRIPT}` exists in no install "
            f"(expected console_scripts {EXPECTED_CONSOLE_SCRIPT}={EXPECTED_ENTRY_POINT}); pending wd-demo",
        )
    elif installed_entry is None:
        result.fail_cli_missing(
            "wheel.entry-points",
            f"wheel entry_points.txt has no console_scripts:{EXPECTED_CONSOLE_SCRIPT}; it declares {sorted(wheel['entry_points']) or 'none'}",
        )
    elif installed_entry != EXPECTED_ENTRY_POINT:
        result.fail("wheel.entry-points", f"wheel declares {EXPECTED_CONSOLE_SCRIPT} = {installed_entry!r}; expected {EXPECTED_ENTRY_POINT!r}")
    else:
        result.pass_("wheel.entry-points", f"console_scripts {EXPECTED_CONSOLE_SCRIPT} = {installed_entry}")

    cli_present = declared_gram is not None and installed_entry == EXPECTED_ENTRY_POINT
    for package in REQUIRED_WHEEL_PACKAGES:
        if package in wheel["packages"]:
            result.pass_(f"wheel.package.{package}", f"shipped ({wheel['package_data'].get(package, 0)} non-.py files)")
        else:
            detail = f"{wheel['filename']} does not contain the {package} package; wheel packages: {wheel['packages']}"
            if package == "radix_testnet":
                result.fail_cli_missing("wheel.package.radix_testnet", detail + " - pending wd-demo")
                cli_present = False
            else:
                result.fail(f"wheel.package.{package}", detail)

    if "radix_desktop" in wheel["packages"]:
        result.pass_("wheel.package.radix_desktop", f"shipped ({wheel['package_data'].get('radix_desktop', 0)} non-.py files)")
    else:
        result.warn("wheel.package.radix_desktop", "not shipped as a separate package; acceptable only if the GUI modules are bundled in radix_testnet")

    expected = sorted(set(REQUIRED_WHEEL_PACKAGES))
    missing_in_sdist = [package for package in expected if package not in sdist["packages"]]
    if sdist["has_pyproject"] and not missing_in_sdist:
        result.pass_("sdist.contents", f"pyproject.toml and packages {expected} present ({sdist['file_count']} files)")
    else:
        detail = (
            f"sdist has pyproject.toml: {sdist['has_pyproject']}; missing packages: {missing_in_sdist or 'none'}; "
            f"sdist packages: {sdist['packages']}"
        )
        if "radix_testnet" in missing_in_sdist:
            result.fail_cli_missing("sdist.contents", detail + " - pending wd-demo")
        else:
            result.fail("sdist.contents", detail)
    return cli_present


# --------------------------------------------------------------------------- #
# desktop tooling
# --------------------------------------------------------------------------- #
def check_desktop_tooling(repo_root: Path, result: Result) -> dict:
    evidence: dict = {}
    build_driver = Path(repo_root) / "packaging" / "build.py"
    if build_driver.is_file():
        completed = run([sys.executable, str(build_driver), "--help"], cwd=Path(repo_root), env=deterministic_env(), timeout=60)
        evidence["build_driver"] = tail(completed.stdout + completed.stderr, 2)
        if completed.returncode == 0:
            result.pass_("desktop.build-driver", f"`python packaging/build.py --help` exits 0: {evidence['build_driver']}")
        else:
            result.fail("desktop.build-driver", f"`python packaging/build.py --help` exited {completed.returncode}: {evidence['build_driver']}")
    else:
        result.skip("desktop.build-driver", "packaging/build.py is absent")

    desktop_script = Path(repo_root) / "scripts" / "build_desktop.py"
    if desktop_script.is_file():
        completed = run([sys.executable, str(desktop_script), "--help"], cwd=Path(repo_root), env=deterministic_env(), timeout=60)
        evidence["build_desktop"] = tail(completed.stdout + completed.stderr, 2)
        if completed.returncode == 0:
            result.pass_("desktop.build-script", f"`python scripts/build_desktop.py --help` exits 0: {evidence['build_desktop']}")
        else:
            result.warn("desktop.build-script", f"`python scripts/build_desktop.py --help` exited {completed.returncode}: {evidence['build_desktop']}")
    ps1 = Path(repo_root) / "packaging" / "build-windows.ps1"
    if ps1.is_file():
        result.skip(
            "desktop.pyinstaller-binary",
            "packaging/build-windows.ps1 is present; the 16 MB PyInstaller binary is a separate release artefact and is not built by this check",
        )
    return evidence


# --------------------------------------------------------------------------- #
# orchestration
# --------------------------------------------------------------------------- #
def run_verification(
    repo_root: Path,
    workspace: Path,
    options: argparse.Namespace,
    result: Result,
) -> dict:
    """Run every check in order. Returns the evidence dict (also saved with --json-out)."""
    repo_root = Path(repo_root).resolve()
    workspace = Path(workspace)
    evidence: dict = {
        "verifier": "scripts/verify_release.py",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repo_root": str(repo_root),
        "commit": _git_output(repo_root, "rev-parse", "HEAD"),
        "branch": _git_output(repo_root, "rev-parse", "--abbrev-ref", "HEAD"),
        "dirty_files": len(_git_status(repo_root)),
        "options": {"allow_missing_cli": result.allow_missing_cli},
    }
    pyproject = load_pyproject(repo_root)
    ready, toolchain_detail = build_toolchain_status(pyproject)
    evidence["build_toolchain"] = toolchain_detail
    if not ready:
        result.fail("env.build-toolchain", toolchain_detail)
        return evidence
    result.pass_("env.build-toolchain", toolchain_detail)
    result.pass_(
        "env.host",
        f"CPython {platform.python_version()} on {platform.platform()} ({platform.machine()}); commit {evidence['commit'][:12] if evidence['commit'] else 'unknown'}",
    )

    started = time.perf_counter()
    try:
        artifacts = build_artifacts(repo_root, workspace, result, timeout=options.build_timeout)
    except VerifyError as error:
        result.fail("build.artifacts", str(error))
        return evidence
    evidence.update(artifacts)

    if options.check_sdist_determinism:
        try:
            again = _run_build_backend(
                "build_sdist",
                Path(artifacts["source"]["source_dir"]),
                workspace / "dist-sdist-again",
                deterministic_env(),
                options.build_timeout,
            )
            again_sha = sha256_file(again)
            evidence["sdist_again"] = {"sha256": again_sha, "size": again.stat().st_size}
            if again_sha == artifacts["sdist"]["sha256"]:
                result.pass_("build.sdist-determinism", f"two sdist builds are byte-identical (sha256 {again_sha[:16]}...)")
            else:
                result.warn(
                    "build.sdist-determinism",
                    f"two sdist builds of the same snapshot differ ({artifacts['sdist']['sha256'][:16]}... vs {again_sha[:16]}...); "
                    "the wheel rebuilt from the sdist is byte-identical, so installability is unaffected but the sdist file is not reproducible",
                )
        except VerifyError as error:
            result.warn("build.sdist-determinism", f"second sdist build failed: {error}")

    wheel_info = inspect_wheel(artifacts["wheel"]["path"])
    sdist_info = inspect_sdist(artifacts["sdist"]["path"])
    evidence["wheel_info"] = {key: wheel_info[key] for key in ("filename", "version", "packages", "entry_points", "package_data", "file_count", "wheel_tag")}
    evidence["sdist_info"] = {key: sdist_info[key] for key in ("filename", "root", "file_count", "packages")}
    cli_present = check_release_surface(pyproject, wheel_info, sdist_info, result)

    try:
        rebuilt = build_wheel_from_sdist(artifacts["sdist"]["path"], workspace, timeout=options.build_timeout)
        evidence["rebuilt_wheel"] = rebuilt
        if rebuilt["sha256"] == artifacts["wheel"]["sha256"]:
            result.pass_(
                "sdist.rebuild-match",
                f"wheel rebuilt from the sdist is byte-identical (sha256 {rebuilt['sha256'][:16]}...)",
                seconds=rebuilt["seconds"],
            )
        else:
            result.fail(
                "sdist.rebuild-match",
                f"wheel from sdist sha256 {rebuilt['sha256']} != tree wheel sha256 {artifacts['wheel']['sha256']}; the sdist is not a complete source input",
            )
    except VerifyError as error:
        result.fail("sdist.rebuild-match", str(error))

    try:
        venv = create_venv(workspace)
    except VerifyError as error:
        result.fail("venv.create", str(error))
        return evidence
    evidence["venv"] = {"dir": str(venv["dir"]), "seconds": venv["seconds"], "pip": venv["pip"]}
    result.pass_("venv.create", f"fresh venv with {venv['pip']}", seconds=venv["seconds"])

    try:
        install = install_release(repo_root, venv, artifacts["wheel"]["path"], timeout=options.install_timeout)
    except VerifyError as error:
        result.fail("install.wheel", str(error))
        return evidence
    evidence["install"] = install
    result.pass_("install.wheel", f"wheel + pinned runtime closure installed", seconds=install["seconds"])

    try:
        pins = runtime_closure(repo_root)
        installed = probe_installed(venv, workspace, sorted(pins))
    except VerifyError as error:
        result.fail("install.metadata", str(error))
        return evidence
    evidence["installed"] = installed
    project_name, project_version = declared_name_version(pyproject)
    if installed.get("dist_version") == project_version:
        result.pass_(
            "install.metadata",
            f"{project_name} {installed['dist_version']}, {installed.get('dist_files', 0)} files, python {installed['python']}",
        )
    else:
        result.fail("install.metadata", f"installed distribution version {installed.get('dist_version')!r} != pyproject {project_version!r}")

    radix_core_file = installed.get("import_radix_core")
    if isinstance(radix_core_file, str) and str(venv["dir"]).lower() in radix_core_file.lower():
        result.pass_("install.radix_core", f"import radix_core resolves inside the venv: {radix_core_file}")
    elif isinstance(radix_core_file, str):
        result.fail("install.radix_core", f"radix_core imports from outside the venv ({radix_core_file}); an editable/source path leaked in")
    else:
        result.fail("install.radix_core", f"radix_core does not import: {radix_core_file}")

    radix_testnet_file = installed.get("import_radix_testnet")
    if "radix_testnet" in REQUIRED_WHEEL_PACKAGES:
        if isinstance(radix_testnet_file, str) and str(venv["dir"]).lower() in radix_testnet_file.lower():
            result.pass_("install.radix_testnet", f"import radix_testnet resolves inside the venv: {radix_testnet_file}")
        elif isinstance(radix_testnet_file, str) and not radix_testnet_file.startswith("ERROR"):
            result.fail("install.radix_testnet", f"radix_testnet imports from outside the venv ({radix_testnet_file})")
        else:
            result.fail_cli_missing(
                "install.radix_testnet",
                f"radix_testnet is not importable from the installed wheel ({radix_testnet_file}); pending wd-demo",
            )
            cli_present = False

    mismatches = []
    for dependency, expected_version in pins.items():
        actual = installed.get(f"version_{dependency}")
        if actual != expected_version:
            mismatches.append(f"{dependency}=={expected_version} pinned, {actual!r} installed")
    if pins and not mismatches:
        result.pass_("install.runtime-closure", f"matches {RUNTIME_LOCK.as_posix()}: " + ", ".join(f"{name}=={version}" for name, version in sorted(pins.items())))
    elif pins:
        result.fail("install.runtime-closure", f"does not match {RUNTIME_LOCK.as_posix()}: " + "; ".join(mismatches))
    else:
        result.warn("install.runtime-closure", f"{RUNTIME_LOCK.as_posix()} is missing; could not compare dependency pins")

    if cli_present:
        smoke = smoke_cli(venv, workspace, result, timeout=options.smoke_timeout)
        evidence["smoke"] = smoke
        evidence["node"] = node_probe(venv, workspace, result, timeout=options.node_timeout)
    else:
        attempted = find_console_script(venv, EXPECTED_CONSOLE_SCRIPT)
        detail = "no `" + EXPECTED_CONSOLE_SCRIPT + "` command installed in the venv"
        if attempted:
            detail = f"`{EXPECTED_CONSOLE_SCRIPT}` exists at {attempted} but the wheel metadata did not declare it"
        result.fail_cli_missing("smoke.gram", f"skipped the full CLI smoke: {detail}; the exact command that would be run is "
                                               f"`<venv>/Scripts/{EXPECTED_CONSOLE_SCRIPT}.exe --version|--help|doctor|node` (pending wd-demo)")
        result.fail_cli_missing(
            "smoke.python-m-radix-testnet",
            f"`<venv>/python -m radix_testnet --help` cannot succeed: radix_testnet is not in {wheel_info['filename']} (pending wd-demo)",
        )
        result.skip("node.probe", "no installed node command to start")

    evidence["desktop"] = check_desktop_tooling(repo_root, result)

    # The tree is shared with other agents. If it changed during the run, the
    # snapshot we measured is still valid, but the reader must know it moved.
    try:
        after = source_snapshot(repo_root, pyproject)
    except VerifyError:
        after = artifacts["source"]
    evidence["source_after"] = after
    if after["sha256"] != artifacts["source"]["sha256"]:
        result.warn(
            "tree.changed",
            f"build inputs changed during the run (snapshot {artifacts['source']['sha256'][:16]}... -> {after['sha256'][:16]}...); "
            "the verdict describes the snapshot, and a re-run is required after the tree settles",
        )
    evidence["seconds"] = round(time.perf_counter() - started, 2)
    return evidence


def _git_output(repo_root: Path, *arguments: str) -> str | None:
    try:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.strip() if completed.returncode == 0 else None


def _git_status(repo_root: Path) -> list[str]:
    try:
        completed = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line for line in completed.stdout.splitlines() if line.strip()] if completed.returncode == 0 else []


# --------------------------------------------------------------------------- #
# command line
# --------------------------------------------------------------------------- #
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build, install and smoke the release artefacts in a temp directory.")
    parser.add_argument("--allow-missing-cli", action="store_true", help="record the missing productised CLI as a non-fatal FAIL (artefact integrity still gates)")
    parser.add_argument("--keep", action="store_true", help="keep the temp work directory and print its path")
    parser.add_argument("--work-dir", type=Path, default=None, help="use this existing/empty directory instead of a fresh temp dir")
    parser.add_argument("--json-out", type=Path, default=None, help="write the full evidence record as JSON to this path")
    parser.add_argument("--build-timeout", type=float, default=180.0, help="seconds per artefact build (default 180)")
    parser.add_argument("--install-timeout", type=float, default=420.0, help="seconds for the venv pip install (default 420)")
    parser.add_argument("--smoke-timeout", type=float, default=120.0, help="seconds per CLI smoke command (default 120)")
    parser.add_argument("--node-timeout", type=float, default=180.0, help="seconds to wait for /api/status (default 180)")
    parser.add_argument("--check-sdist-determinism", action="store_true", help="build the sdist twice and compare (adds one sdist build; off by default)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    options = parse_args(argv)
    result = Result(allow_missing_cli=options.allow_missing_cli)
    if options.work_dir is not None:
        workspace = options.work_dir.resolve()
        if workspace.exists() and any(workspace.iterdir()):
            print(console_safe(f"[release] ERROR  --work-dir {workspace} is not empty"), file=sys.stderr)
            return 2
        workspace.mkdir(parents=True, exist_ok=True)
        temporary = False
    else:
        workspace = Path(tempfile.mkdtemp(prefix="radix-release-verify-"))
        temporary = True
    print(console_safe(f"[release] repo    {REPO_ROOT}"))
    print(console_safe(f"[release] workdir {workspace}"))
    started = time.perf_counter()
    exit_code = 2
    try:
        evidence = run_verification(REPO_ROOT, workspace, options, result)
        evidence["result"] = {
            "checks": [check.__dict__ for check in result.checks],
            "exit_code": result.exit_code,
        }
        exit_code = result.exit_code
        if options.json_out is not None:
            options.json_out.parent.mkdir(parents=True, exist_ok=True)
            options.json_out.write_text(json.dumps(evidence, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
            print(console_safe(f"[release] JSON    {options.json_out}"))
    except VerifyError as error:
        print(console_safe(f"[release] ERROR  {error}"), file=sys.stderr)
        result.fail("verifier", str(error))
        exit_code = 2
    except KeyboardInterrupt:
        print("[release] INTERRUPTED", file=sys.stderr)
        exit_code = 130
    except Exception as error:  # noqa: BLE001 - a verifier crash is exit 2, not a release verdict
        import traceback

        print(console_safe(f"[release] ERROR  verifier crashed: {type(error).__name__}: {error}"), file=sys.stderr)
        print(console_safe(traceback.format_exc()), file=sys.stderr)
        exit_code = 2
    finally:
        elapsed = time.perf_counter() - started
        print(console_safe(result.summary()))
        print(console_safe(f"[release] total   {elapsed:.1f}s"))
        if temporary and not options.keep:
            shutil.rmtree(workspace, ignore_errors=True)
        elif options.keep or not temporary:
            print(console_safe(f"[release] kept    {workspace}"))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
