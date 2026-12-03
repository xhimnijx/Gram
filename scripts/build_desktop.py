"""Build the three desktop applications with PyInstaller, on whichever platform runs this.

    python scripts/build_desktop.py --app wallet      # one application
    python scripts/build_desktop.py --all             # all three

What this does, and why each part is needed:

* **`--onefile --windowed`** -- a single executable per application, no console window flashing behind it.
* **The Rust prover and verifier are shipped inside the bundle.** The engine shells out to them for every proof;
  without them a packaged wallet could show balances and could not sign. They are built from this checkout first.
* **`--collect-submodules radix_testnet`** -- the engine is imported by name at runtime (`--engine node` re-entry and
  the child-process launcher), so PyInstaller's import analysis cannot see it.
* **The class-row tables are `include_bytes!` in the Rust binary**, not Python data, so nothing else needs bundling.

The script refuses to build a binary it cannot verify: after building, it runs the executable's `--selftest`, which
checks the data directories, the engine commands and that Tk was bundled. A build that produces an executable which
cannot start is worse than no build.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APPS = ("wallet", "node", "miner")
#: The two engine binaries the packaged application must carry.
ENGINE_BINARIES = ("prove_request", "verify_request")


def binary_name(stem: str) -> str:
    return f"{stem}.exe" if os.name == "nt" else stem


def release_binary(stem: str) -> Path:
    return ROOT / "proof_rust" / "target" / "release" / binary_name(stem)


def build_rust_engines() -> None:
    """Build the prover and verifier, because the bundle is useless without them."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise SystemExit(
            "cargo is not on PATH. Install the Rust toolchain (https://rustup.rs) or set PATH to include ~/.cargo/bin."
        )
    print("building the Rust engines...")
    subprocess.run(
        [cargo, "build", "--release", "--bin", "prove_request", "--bin", "verify_request"],
        cwd=str(ROOT / "proof_rust"),
        check=True,
    )
    for stem in ENGINE_BINARIES:
        path = release_binary(stem)
        if not path.exists():
            raise SystemExit(f"the build did not produce {path}")


def pyinstaller_arguments(app: str) -> list[str]:
    entry = ROOT / "packaging" / "desktop" / f"entry_{app}.py"
    if not entry.exists():
        raise SystemExit(f"no entry script for {app}: {entry}")
    bundle_dir = "proof_rust/target/release"
    arguments = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name", f"gram-{app}",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(ROOT / "build" / "pyinstaller"),
        "--specpath", str(ROOT / "build" / "pyinstaller"),
        # The window module is imported by name; the engine is imported by name inside a subprocess.
        "--hidden-import", f"radix_desktop.{app}_app",
        "--collect-submodules", "radix_testnet",
        "--collect-submodules", "radix_core",
        "--collect-submodules", "radix_desktop",
    ]
    for stem in ENGINE_BINARIES:
        arguments += ["--add-binary", f"{release_binary(stem)}{os.pathsep}{bundle_dir}"]
    arguments.append(str(entry))
    return arguments


def build(app: str) -> Path:
    print(f"building gram-{app}...")
    subprocess.run(pyinstaller_arguments(app), cwd=str(ROOT), check=True)
    executable = ROOT / "dist" / (f"gram-{app}.exe" if os.name == "nt" else f"gram-{app}")
    if not executable.exists():
        raise SystemExit(f"PyInstaller reported success but {executable} does not exist")
    print(f"  built {executable} ({executable.stat().st_size / 1_048_576:.1f} MiB)")
    return executable


def selftest(executable: Path) -> None:
    """A packaged binary that cannot start is not a product; fail the build rather than ship it.

    The report goes to a **file**: a `--windowed` build has no stdout on Windows, so capturing the child's output
    waits for data that never comes and ends in a timeout (which is exactly what the first version did). The exit
    code is still checked, and the file is what explains a failure.
    """
    import tempfile

    print(f"  selftest: {executable.name}")
    with tempfile.TemporaryDirectory(prefix="gram-selftest-") as temporary:
        report = Path(temporary) / "selftest.txt"
        try:
            completed = subprocess.run(
                [str(executable), "--selftest", "--selftest-report", str(report)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
                # A packaged windowed build has no console; do not give it one.
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            raise SystemExit(
                f"the packaged {executable.name} did not finish its selftest within 180 s"
            ) from None

        text = ""
        if report.exists():
            text = report.read_text(encoding="utf-8", errors="replace")
        if text:
            print("\n".join("    " + line for line in text.splitlines()[-8:]))
        if completed.returncode != 0:
            detail = text.strip() or (completed.stderr or completed.stdout or "").strip()
            raise SystemExit(f"the packaged binary failed its selftest (exit {completed.returncode}):\n{detail}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", choices=APPS, help="which application to build")
    parser.add_argument("--all", action="store_true", help="build all three")
    parser.add_argument("--skip-rust", action="store_true", help="use an existing release build")
    arguments = parser.parse_args(argv)

    targets = list(APPS) if arguments.all else ([arguments.app] if arguments.app else [])
    if not targets:
        parser.error("choose --app <name> or --all")

    if not arguments.skip_rust:
        build_rust_engines()

    built = []
    for app in targets:
        executable = build(app)
        selftest(executable)
        built.append(executable)

    print("\nbuilt:")
    for executable in built:
        print(f"  {executable}")
    print(
        "\nThese are unsigned prototype builds. On macOS the first launch needs Open Anyway in System Settings > "
        "Privacy & Security; on Windows SmartScreen will warn. See docs/DESKTOP.md."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
