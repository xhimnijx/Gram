"""The launcher: one entry point, three applications, and the engine re-entry used by frozen builds.

`python -m gram_desktop wallet` opens the wallet. Nothing else does: there is no combined window, no tab bar and no
shared process. The three programs are separate on purpose (see the package docstring).

The `--engine` mode exists for packaged builds. A PyInstaller binary has no interpreter that can run
`python -m radix_testnet`, so the window re-invokes *itself* with `--engine <role>` and this function turns that back
into the engine call. Run from a checkout, that mode is not used at all.

`--selftest` checks everything that can be checked without a display: the data directories, the engine command for
each role, and the presence of Tk. CI runs it on all three platforms, which is how the packaging is tested where the
packages are built.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import traceback

from . import APPS, APP_NAME, __version__
from .engine import ENGINE_ROLES, accounts_argv, miner_argv, node_argv, status_argv
from .paths import app_data_dir, data_root

#: Window classes are imported lazily so that `--selftest` and `--engine` never import Tk.
_WINDOWS = {
    "wallet": ("radix_desktop.wallet_app", "WalletWindow"),
    "node": ("radix_desktop.node_app", "NodeWindow"),
    "miner": ("radix_desktop.miner_app", "MinerWindow"),
}


def open_app(app: str) -> int:
    if app not in APPS:
        print(f"unknown application {app!r}; choose one of: {', '.join(APPS)}", file=sys.stderr)
        return 2
    module_name, class_name = _WINDOWS[app]
    module = __import__(module_name, fromlist=[class_name])
    window = getattr(module, class_name)()
    return window.run()


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _diagnostics_path():
    """Where a packaged build writes what would otherwise have gone to a console."""
    from .paths import data_root

    directory = data_root()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    return directory / "desktop.log"


def _install_diagnostics() -> None:
    """In a windowed build, give stdout/stderr a file and route exceptions there instead of a dialog."""
    if not _frozen():
        return
    path = _diagnostics_path()
    if path is None:
        return
    if sys.stdout is None or sys.stderr is None:
        try:
            stream = open(path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115 - lives for the process
        except OSError:
            return
        if sys.stdout is None:
            sys.stdout = stream
        if sys.stderr is None:
            sys.stderr = stream

    def _hook(exc_type, exc_value, exc_tb):
        try:
            sys.stderr.write("\n" + "".join(traceback.format_exception(exc_type, exc_value, exc_tb)))
            sys.stderr.flush()
        except Exception:  # noqa: BLE001 - never let the reporter raise
            pass

    sys.excepthook = _hook


def selftest(report: str | None = None) -> int:
    """Everything that can be verified without a display. Returns 0 when the build is usable.

    `report` writes the same text to a file, because a packaged windowed build has no stdout to read it from.
    """
    _install_diagnostics()
    problems: list[str] = []
    lines: list[str] = []

    def say(text: str = "") -> None:
        lines.append(text)
        print(text)

    say(f"{APP_NAME} desktop {__version__} -- selftest")
    say(f"  platform:      {sys.platform}")
    say(f"  frozen:        {bool(getattr(sys, 'frozen', False))}")
    say(f"  data root:     {data_root()}")

    for app in APPS:
        directory = app_data_dir(app)
        say(f"  {app:7} data: {directory}")
        if app not in ("wallet", "node", "miner"):
            problems.append(f"{app} is not a known application")

    from .engine import engine_argv

    for role in ENGINE_ROLES:
        argv = engine_argv(role, app_data_dir("node"))
        if not argv or any(part == "" for part in argv):
            problems.append(f"the engine command for {role!r} is empty: {argv}")
        say(f"  engine {role:8} {' '.join(argv)}")

    # The application commands exist and differ: a wallet window that started a node would be a design bug.
    commands = {
        "node": node_argv(app_data_dir("node")),
        "miner": miner_argv(app_data_dir("miner")),
        "status": status_argv(app_data_dir("wallet")),
        "accounts": accounts_argv(app_data_dir("wallet")),
    }
    if len({tuple(command) for command in commands.values()}) != len(commands):
        problems.append("two roles produced the same command")
    for name, command in commands.items():
        say(f"  command {name:8} {' '.join(command)}")

    # The proving engine is a separate binary shipped inside the bundle. Without it the window opens and cannot
    # do the one thing it exists for, which is worse than not opening.
    try:
        from radix_testnet import rust_backend

        prover = rust_backend.binary_path()
        verified = rust_backend.verify_binary_path()
        if prover.exists():
            say(f"  prover:        {prover}")
        elif _frozen():
            # A packaged build must carry the engine: without it the window opens and cannot sign or mine.
            problems.append(f"the proving engine is missing from the bundle: {prover}")
        else:
            say("  prover:        not built (expected in a source checkout; "
                "run `cargo build --release` in proof_rust, or use scripts/build_desktop.py)")
        if verified.exists():
            say(f"  verifier:      {verified}")
        elif _frozen():
            problems.append(f"the verifying engine is missing from the bundle: {verified}")
        else:
            say("  verifier:      not built (same as above)")
    except Exception as error:  # noqa: BLE001 - a broken import is a real packaging problem
        problems.append(f"the proving engine could not be located: {error}")

    try:
        import tkinter  # noqa: F401

        say(f"  tkinter:       available ({tkinter.TkVersion})")
    except Exception as error:  # noqa: BLE001 - any import failure means no GUI here
        problems.append(
            f"tkinter is not importable ({error}); the window cannot open. On Debian/Ubuntu: "
            "sudo apt-get install python3-tk"
        )

    if problems:
        say("")
        say("PROBLEMS:")
        for problem in problems:
            say(f"  - {problem}")
    else:
        say("")
        say("selftest passed")

    if report:
        try:
            pathlib.Path(report).write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError as error:
            say(f"(could not write the report to {report}: {error})")
    return 1 if problems else 0


def engine_main(role: str, rest: list[str]) -> int:
    """Re-entry used by a frozen build: become the engine the window wanted.

    `cli.main` parses the arguments it is given directly (no program name), so `rest` is passed as it arrived:
    `[--data-dir DIR, <role>, ...]`.
    """
    from radix_testnet.cli import main as cli_main

    if not rest:
        print("the engine needs its arguments; this is not a user-facing mode", file=sys.stderr)
        return 2
    return cli_main(rest)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="gram-desktop",
        description=f"{APP_NAME} desktop applications: wallet, node and miner, as separate programs.",
    )
    parser.add_argument("app", nargs="?", choices=list(APPS), help="which application to open")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} desktop {__version__}")
    parser.add_argument("--selftest", action="store_true", help="check the build without opening a window")
    parser.add_argument(
        "--selftest-report",
        metavar="PATH",
        help="write the selftest output here (a windowed build has no stdout)",
    )
    parser.add_argument("--engine", choices=list(ENGINE_ROLES), help=argparse.SUPPRESS)
    parser.add_argument("--data-dir", help=argparse.SUPPRESS)
    parsed, rest = parser.parse_known_args(arguments)

    _install_diagnostics()
    if parsed.engine:
        return engine_main(parsed.engine, rest)
    if parsed.selftest or not parsed.app:
        return selftest(parsed.selftest_report)
    return open_app(parsed.app)


if __name__ == "__main__":
    raise SystemExit(main())
