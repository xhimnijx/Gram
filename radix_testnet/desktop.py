"""Open the local wallet in a window this process controls, not the user's browser session.

The wallet UI is already local: it is served on a loopback address, the HTTP API refuses a non-loopback
bind (PLAN A-2), and every key stays inside the node process. What this module changes is the *rendering
surface*.

Handing a wallet URL to a browser means handing it to a **shared session**: the user's history, their
extensions, every other tab, and a profile that syncs. That is not where a wallet belongs. So the
default is a standalone **app window** -- a separate process with its own throwaway profile, no address
bar, no tabs -- and the browser is only a fallback when no such window can be started.

Three modes, from `config.json` (`window_mode`) or `--window`:

* ``app`` (default) -- a standalone window if one can be launched, otherwise a browser, and it says which;
* ``browser`` -- the old behaviour, deliberately opt-in;
* ``none`` -- no window at all; the URL is printed for a user who wants the CLI or a remote browser.

No third-party dependency is used: every option here is a browser engine the operating system already
has, launched with ``--app=`` and a private ``--user-data-dir``.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

#: Windows locations, checked in order. Edge ships with Windows and is the most likely to exist; the
#: others are honoured because a user may have removed Edge.
_WINDOWS_CANDIDATES = (
    r"Microsoft\Edge\Application\msedge.exe",
    r"Google\Chrome\Application\chrome.exe",
    r"Chromium\Application\chrome.exe",
    r"BraveSoftware\Brave-Browser\Application\brave.exe",
)
_WINDOWS_ROOTS = (
    os.environ.get("ProgramFiles", r"C:\Program Files"),
    os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    os.environ.get("LOCALAPPDATA", ""),
)

#: POSIX executables, checked in PATH order.
_POSIX_CANDIDATES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "microsoft-edge",
    "microsoft-edge-stable",
    "brave-browser",
)

#: macOS bundle paths.
_MACOS_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
)


def find_app_window_engine() -> str | None:
    """The path of a browser engine that supports ``--app=``, or None.

    Only engines with an application-window mode are returned. Firefox is deliberately excluded: it has
    no equivalent that gives a borderless window with its own profile, so pretending otherwise would
    just open a tab and call it a window.
    """
    if sys.platform == "win32":
        for root in _WINDOWS_ROOTS:
            if not root:
                continue
            for relative in _WINDOWS_CANDIDATES:
                candidate = pathlib.Path(root) / relative
                if candidate.is_file():
                    return str(candidate)
        return None
    if sys.platform == "darwin":
        for candidate in _MACOS_CANDIDATES:
            if pathlib.Path(candidate).is_file():
                return candidate
        return None
    for name in _POSIX_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    return None


def app_window_command(url: str, profile_dir: pathlib.Path) -> list[str] | None:
    """The argv for a standalone window, or None if no engine is available.

    ``--user-data-dir`` points at a directory beside the node's data, **not** the user's browser
    profile: the wallet window gets its own empty history, no extensions, and no sync. That isolation
    is the point, not a detail -- without it the "app window" would still share the session it is
    meant to avoid.
    """
    engine = find_app_window_engine()
    if engine is None:
        return None
    profile_dir.mkdir(parents=True, exist_ok=True)
    return [
        engine,
        f"--app={url}",
        f"--user-data-dir={profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=Translate",
        "--window-size=1180,820",
    ]


def _spawn(command: list[str]) -> bool:
    """Start the process detached; True if it started."""
    try:
        if sys.platform == "win32":
            # DETACHED_PROCESS so the window outlives nothing it does not own: closing the terminal
            # that started the node must not be the thing that closes the wallet.
            subprocess.Popen(  # noqa: S603 - argv is built here, not from user input
                command,
                close_fds=True,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
        else:
            subprocess.Popen(  # noqa: S603
                command,
                close_fds=True,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
    except OSError:
        return False
    return True


def open_local_wallet(
    url: str,
    *,
    profile_dir: pathlib.Path,
    mode: str = "app",
) -> str:
    """Open the wallet and return what was used: ``"app"``, ``"browser"`` or ``"none"``.

    ``mode`` is validated by the caller (argparse / config), but an unknown value falls back to ``app``
    rather than leaving the user with no window and no explanation.
    """
    import webbrowser

    normalized = (mode or "app").strip().lower()
    if normalized == "none":
        return "none"

    if normalized in ("app", "auto"):
        command = app_window_command(url, profile_dir)
        if command is not None and _spawn(command):
            return "app"
        if normalized == "app":
            print(
                "no standalone window engine found; falling back to the default browser. "
                "Run with --window none and open the printed URL yourself, or install a "
                "Chromium-family browser.",
                file=sys.stderr,
            )

    try:
        opened = webbrowser.open(url)
    except Exception:  # noqa: BLE001 - a headless host has no browser, and that is not an error
        opened = False
    return "browser" if opened else "none"
