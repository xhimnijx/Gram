"""The desktop applications, tested without a display.

Three things are worth pinning and one is worth refusing:

* the data-directory rule for each platform, because a path rule only ever exercised on the platform it was written
  on is a rule that breaks on the other two;
* the engine command for each application -- no shell, `--data-dir` before the subcommand, and a different command
  per application;
* the "not interconnected" design: no application module imports another, and no application starts another's
  engine;
* `--selftest` must pass, which is what CI runs on all three platforms when it builds the packages.
"""

from __future__ import annotations

import pathlib
import sys

import pytest

from radix_desktop import APPS, __version__, engine, paths

REPO = pathlib.Path(__file__).resolve().parent.parent
DESKTOP = REPO / "radix_desktop"


# ---------------------------------------------------------------- data directories
def test_each_platform_gets_its_own_convention():
    home = pathlib.Path("/fake/home")
    windows = paths.data_root(platform="win32", home=home)
    macos = paths.data_root(platform="darwin", home=home)
    linux = paths.data_root(platform="linux", home=home)
    assert macos == home / "Library" / "Application Support" / "Gram"
    # XDG_DATA_HOME wins when it is set; otherwise the documented fallback.
    assert linux.name == "Gram" and (linux.parent.name == "share" or linux.parent.name == "local")
    assert windows.name == "Gram"
    assert len({windows, macos, linux}) == 3, "the three platforms must not share a path"


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_every_application_has_its_own_directory(platform):
    app_dirs = {app: paths.app_data_dir(app, platform=platform) for app in APPS}
    assert len(set(app_dirs.values())) == len(APPS), (
        "two applications share a data directory; that is how separate programs become one program with two windows"
    )
    for app, directory in app_dirs.items():
        assert directory.parent.name == "Gram"
        assert directory.name == app


def test_an_unknown_application_is_refused():
    with pytest.raises(paths.DesktopError):
        paths.app_data_dir("miner-plus")


# ---------------------------------------------------------------- engine commands
def test_engine_commands_are_distinct_and_carry_the_data_dir_first():
    node = engine.node_argv(paths.app_data_dir("node"))
    miner = engine.miner_argv(paths.app_data_dir("miner"))
    status = engine.status_argv(paths.app_data_dir("wallet"))
    assert node != miner and miner != status and node != status
    for argv in (node, miner, status):
        assert argv.index("--data-dir") < argv.index("--data-dir") + 2
        # `--data-dir` is a top-level option: it must come before the subcommand.
        data_index = argv.index("--data-dir")
        role_index = next(
            i for i, part in enumerate(argv) if part in {"node", "mine", "status", "accounts"}
        )
        assert data_index < role_index, f"--data-dir came after the subcommand: {argv}"


def test_the_node_binds_loopback_and_opens_no_window_of_its_own():
    argv = engine.node_argv(paths.app_data_dir("node"))
    assert argv[argv.index("--host") + 1] == "127.0.0.1"
    assert "--window" not in argv, "the node CLI has no --window option; the desktop window is the window"


def test_a_frozen_build_re_invokes_itself():
    frozen = engine.node_argv(paths.app_data_dir("node"), frozen=True)
    assert "--engine" in frozen
    assert "-m" not in frozen, "a frozen build has no interpreter that can run `python -m radix_testnet`"
    assert frozen[frozen.index("--engine") + 1] == "node"


def test_an_unknown_role_is_refused():
    from radix_desktop.paths import DesktopError

    with pytest.raises(DesktopError):
        engine.engine_argv("mine-everything", paths.app_data_dir("miner"))


# ---------------------------------------------------------------- not interconnected
def test_no_application_imports_another_application():
    application_modules = {
        "wallet": "wallet_app",
        "node": "node_app",
        "miner": "miner_app",
    }
    for app, module in application_modules.items():
        source = (DESKTOP / f"{module}.py").read_text(encoding="utf-8")
        for other_app, other_module in application_modules.items():
            if other_app == app:
                continue
            assert f"import {other_module}" not in source and f"{other_module} import" not in source, (
                f"{module}.py imports {other_module}.py; the applications are meant to be separate programs"
            )


def test_nothing_in_the_desktop_package_uses_a_shell():
    for module in DESKTOP.glob("*.py"):
        source = module.read_text(encoding="utf-8")
        assert "shell=True" not in source, f"{module.name} passes shell=True; a path would become a command"


def test_the_engine_environment_is_small():
    """The child must not inherit every credential in the user's session."""
    process = engine.EngineProcess(argv=["true"], data_dir=pathlib.Path("."), app="node")
    environment = process._environment()  # noqa: SLF001 - the point of the test
    assert "RADIX_WALLET_PASSPHRASE" not in environment
    assert "PATH" in environment or sys.platform.startswith("win")


# ---------------------------------------------------------------- launcher
def test_selftest_passes():
    from radix_desktop.__main__ import selftest

    assert selftest() == 0


def test_version_is_declared():
    from radix_desktop.__main__ import main

    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__


def test_an_unknown_application_exits_with_an_error():
    from radix_desktop.__main__ import main

    with pytest.raises(SystemExit) as exit_info:
        main(["watch-everything"])
    assert exit_info.value.code == 2


def test_the_tk_message_is_actionable(monkeypatch):
    """A machine without Tk must get a sentence, not a traceback."""
    import builtins

    real_import = builtins.__import__

    def refuse_tk(name, *rest, **kwargs):
        if name == "tkinter":
            raise ImportError("no tkinter here")
        return real_import(name, *rest, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse_tk)
    from radix_desktop.ui import load_tkinter

    with pytest.raises(paths.DesktopError) as error:
        load_tkinter()
    assert "python3-tk" in str(error.value)


# ---------------------------------------------------------------- wallet refresh
def _wallet_window_without_display(monkeypatch):
    """A WalletWindow whose Tk parts are stubs, so the engine logic can be tested headless."""
    from radix_desktop.wallet_app import WalletWindow

    window = WalletWindow.__new__(WalletWindow)
    window.data_dir = pathlib.Path("C:/fake/wallet")
    window.lines = []

    def append(lines):
        window.lines.extend(lines)

    window._append = append  # noqa: SLF001
    window._say = lambda text, colour=None: None  # noqa: SLF001
    return window


def test_wallet_refresh_pipes_the_passphrase_and_keeps_it_off_argv(monkeypatch):
    from radix_desktop import wallet_app

    window = _wallet_window_without_display(monkeypatch)
    monkeypatch.setattr(window, "ask_passphrase", lambda: "correct horse battery")
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((list(argv), kwargs))

        import types

        return types.SimpleNamespace(returncode=0, stdout="account 1", stderr="")

    monkeypatch.setattr(wallet_app.subprocess, "run", fake_run)
    window.refresh()

    assert seen, "refresh ran nothing"
    for argv, kwargs in seen:
        assert kwargs.get("input") == "correct horse battery\ncorrect horse battery\n"
        assert "correct horse battery" not in " ".join(argv), "the passphrase must never be an argument"
        assert kwargs.get("shell") is False


def test_wallet_refresh_without_a_passphrase_gives_the_child_no_stdin(monkeypatch):
    from radix_desktop import wallet_app

    window = _wallet_window_without_display(monkeypatch)
    monkeypatch.setattr(window, "ask_passphrase", lambda: None)
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(kwargs)

        import types

        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(wallet_app.subprocess, "run", fake_run)
    window.refresh()

    assert seen
    for kwargs in seen:
        assert "input" not in kwargs or kwargs["input"] is None
        assert kwargs.get("stdin") is wallet_app.subprocess.DEVNULL, (
            "without a passphrase the child must get DEVNULL, not an undefined stdin"
        )
