"""Where each application keeps its data, per platform.

A desktop application must not scatter files into the working directory: on Windows that is `C:\\Windows\\System32`
when the user double-clicks a shortcut there, and on macOS it is `/`. The three platforms have three conventions and
all three are followed rather than inventing a fourth.

Each application gets its **own** directory. A wallet and a node that share one directory share a keystore, a chain
and a passphrase source, which is how a "separate application" quietly becomes one application with two windows.
They are separate on purpose; the cost is that a user who wants a wallet to talk to a node has to point it at one.
"""

from __future__ import annotations

import os
import pathlib
import sys

from . import APP_NAME, APPS


class DesktopError(RuntimeError):
    """Something the user can act on: a missing display, a bad data directory, a missing engine."""


def _windows_base() -> pathlib.Path:
    roaming = os.environ.get("APPDATA")
    if roaming:
        return pathlib.Path(roaming)
    return pathlib.Path.home() / "AppData" / "Roaming"


def _macos_base() -> pathlib.Path:
    return pathlib.Path.home() / "Library" / "Application Support"


def _linux_base() -> pathlib.Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return pathlib.Path(xdg)
    return pathlib.Path.home() / ".local" / "share"


def platform_base(*, platform: str | None = None, home: pathlib.Path | None = None) -> pathlib.Path:
    """The platform's per-user application-data directory, before the vendor name is added.

    `platform` and `home` exist so the three conventions can be tested on any one of them -- a path rule that is
    only ever exercised on the platform it was written on is a rule that breaks on the other two.
    """
    platform = sys.platform if platform is None else platform
    if home is not None:
        # Explicit home: the tests use this to keep the real user's directories out of the way.
        if platform.startswith("win"):
            roaming = os.environ.get("APPDATA")
            return pathlib.Path(roaming) if roaming else pathlib.Path(home) / "AppData" / "Roaming"
        if platform == "darwin":
            return pathlib.Path(home) / "Library" / "Application Support"
        xdg = os.environ.get("XDG_DATA_HOME")
        return pathlib.Path(xdg) if xdg else pathlib.Path(home) / ".local" / "share"

    if platform.startswith("win"):
        return _windows_base()
    if platform == "darwin":
        return _macos_base()
    return _linux_base()


def data_root(*, platform: str | None = None, home: pathlib.Path | None = None) -> pathlib.Path:
    """`<platform base>/Gram` -- the vendor directory shared by the three applications."""
    return platform_base(platform=platform, home=home) / APP_NAME


def app_data_dir(app: str, *, platform: str | None = None, home: pathlib.Path | None = None) -> pathlib.Path:
    """`<platform base>/Gram/<app>` -- one directory per application."""
    if app not in APPS:
        raise DesktopError(f"unknown application {app!r}; the applications are {', '.join(APPS)}")
    return data_root(platform=platform, home=home) / app


def ensure_app_data_dir(app: str, *, platform: str | None = None, home: pathlib.Path | None = None) -> pathlib.Path:
    """Create the application's directory if it is missing, and return it."""
    directory = app_data_dir(app, platform=platform, home=home)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def log_file(app: str, *, platform: str | None = None, home: pathlib.Path | None = None) -> pathlib.Path:
    """Where the application's engine output is kept, so a crash is still readable afterwards."""
    return app_data_dir(app, platform=platform, home=home) / "engine.log"


def default_rpc_url(port: int = 8642) -> str:
    """The node's RPC endpoint. Loopback by default: the apps are local tools, not hosted services."""
    return f"http://127.0.0.1:{port}"
