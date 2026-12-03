"""Launching the engine as a child process, without a terminal and without a shell.

Every application here is a window over the same engine: the node, the miner and the wallet are the repository's own
programs. The GUI starts them as children and reads their output. Nothing is imported into the window process that
could corrupt it, and nothing in the window can be talked into forging a block.

Two details are not obvious and both matter:

* **No shell.** The command is a list and `shell=False`, so a data-directory path containing a space or an
  apostrophe is a path and never a command.
* **A frozen build must not try to run `python -m radix_testnet`.** A PyInstaller build has no interpreter to
  import the package from a checkout, so when `sys.frozen` is set the child is the same executable re-invoked with
  `--engine <role>`, which the launcher turns back into the engine call. That is one code path in two shapes.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .paths import DesktopError, log_file

#: Roles the launcher can hand to the engine. Not the same as application names: the node application runs the
#: `node` role, and the wallet application runs one-shot `status`/`accounts` commands.
ENGINE_ROLES = ("node", "mine", "status", "accounts")

#: The loopback RPC port the node binds by default (matches `radix_testnet/cli.py`).
DEFAULT_RPC_PORT = 8642
DEFAULT_P2P_PORT = 8643


def repo_root() -> Path:
    """The checkout this package lives in, when it is running from one."""
    return Path(__file__).resolve().parent.parent


def engine_argv(
    role: str,
    data_dir: Path | str,
    *extra: str,
    frozen: bool | None = None,
    executable: str | None = None,
) -> list[str]:
    """The command that runs `role` against `data_dir`.

    `--data-dir` is a top-level option of the CLI, so it comes before the subcommand. The desktop applications pass
    it explicitly: the default data directory belongs to a command-line user, and a window should not write there.
    """
    if role not in ENGINE_ROLES:
        raise DesktopError(f"unknown engine role {role!r}; the roles are {', '.join(ENGINE_ROLES)}")
    frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    executable = sys.executable if executable is None else executable

    if frozen:
        # A frozen build re-runs itself; the launcher recognises `--engine` and calls the engine in-process.
        return [executable, "--engine", role, "--data-dir", str(data_dir), *extra]
    return [sys.executable if executable is None else executable, "-m", "radix_testnet", "--data-dir", str(data_dir), role, *extra]


def node_argv(data_dir: Path | str, *, host: str = "127.0.0.1", port: int = DEFAULT_RPC_PORT,
              p2p_port: int = DEFAULT_P2P_PORT, frozen: bool | None = None) -> list[str]:
    """The node engine. The node CLI never opens a window of its own, so this window is the only one.

    `--host` stays loopback unless the user changes it: the node's own rule is that anything but loopback disables
    `/api/send`, and a desktop application has no business exposing a signing endpoint to the network.
    """
    return engine_argv(
        "node",
        data_dir,
        "--host", host,
        "--port", str(port),
        "--p2p-port", str(p2p_port),
        frozen=frozen,
    )


def miner_argv(data_dir: Path | str, *, interval: float = 2.0, frozen: bool | None = None) -> list[str]:
    """The mining engine, watching, so the stream of found blocks is visible as it happens."""
    return engine_argv("mine", data_dir, "--watch", "--interval", str(interval), frozen=frozen)


def status_argv(data_dir: Path | str, *, frozen: bool | None = None) -> list[str]:
    return engine_argv("status", data_dir, frozen=frozen)


def accounts_argv(data_dir: Path | str, *, frozen: bool | None = None) -> list[str]:
    return engine_argv("accounts", data_dir, frozen=frozen)


@dataclass
class EngineProcess:
    """A running engine, with its output collected line by line.

    The window polls `drain()` from the Tk loop; nothing here touches Tk, so the whole class is testable without a
    display and safe to use from a thread.
    """

    argv: list[str]
    data_dir: Path
    app: str
    _process: subprocess.Popen | None = field(default=None, repr=False)
    _lines: "queue.Queue[str]" = field(default_factory=queue.Queue, repr=False)
    _threads: list[threading.Thread] = field(default_factory=list, repr=False)
    _log_path: Path | None = field(default=None, repr=False)

    def start(self) -> None:
        if self.is_running():
            raise DesktopError("the engine is already running")
        environment = self._environment()
        try:
            self._process = subprocess.Popen(
                self.argv,
                cwd=str(repo_root()) if not getattr(sys, "frozen", False) else str(self.data_dir),
                # A pipe, not DEVNULL: the engine may ask for a wallet passphrase, and `getpass` falls back
                # to stdin when there is no terminal. The window answers it through a dialog; nothing is stored.
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                shell=False,
                env=environment,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                # Windows: no console window behind the application.
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as error:
            raise DesktopError(f"could not start the engine: {error}") from None

        self._log_path = log_file(self.app)
        self._threads = [
            threading.Thread(target=self._pump, name="engine-output", daemon=True),
            threading.Thread(target=self._wait_for_exit, name="engine-wait", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def _environment(self) -> dict[str, str]:
        """A deliberately small environment: the engine needs no credentials from the window."""
        environment = {
            key: value
            for key, value in os.environ.items()
            if key in {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP", "LANG", "LC_ALL"}
            or key.startswith("GRAM_")
        }
        # The GUI is not a terminal; keep the engine's own colour/cursor behaviour out of the log.
        environment.setdefault("NO_COLOR", "1")
        environment.setdefault("PYTHONUNBUFFERED", "1")
        return environment

    def _pump(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            return
        log = None
        try:
            if self._log_path is not None:
                self._log_path.parent.mkdir(parents=True, exist_ok=True)
                log = open(self._log_path, "a", encoding="utf-8")
                log.write(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} {' '.join(self.argv)}\n")
                log.flush()
            for line in process.stdout:
                text = line.rstrip("\n")
                self._lines.put(text)
                if log is not None:
                    log.write(text + "\n")
                    log.flush()
        except (OSError, ValueError):
            return
        finally:
            if log is not None:
                log.close()

    def _wait_for_exit(self) -> None:
        process = self._process
        if process is None:
            return
        code = process.wait()
        self._lines.put(f"__engine_exit__ {code}")

    def is_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def exit_code(self) -> int | None:
        return None if self._process is None else self._process.poll()

    def drain(self, limit: int = 200) -> list[str]:
        """Everything the engine has said since the last call, up to `limit` lines."""
        lines: list[str] = []
        for _ in range(limit):
            try:
                lines.append(self._lines.get_nowait())
            except queue.Empty:
                break
        return lines

    def write_line(self, text: str) -> bool:
        """Answer a question the engine asked. Returns False if the engine is not reading."""
        process = self._process
        if process is None or process.stdin is None or process.poll() is not None:
            return False
        try:
            process.stdin.write(text + "\n")
            process.stdin.flush()
        except (OSError, ValueError):
            return False
        return True

    def stop(self, grace: float = 8.0) -> None:
        """Ask the engine to stop, then insist. Never leaves an orphan holding the ports."""
        process = self._process
        if process is None or process.poll() is not None:
            return
        try:
            process.terminate()
        except OSError:
            return
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if process.poll() is not None:
                return
            time.sleep(0.05)
        try:
            process.kill()
        except OSError:
            return
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

    def log_text(self, maximum_lines: int = 200) -> str:
        """The tail of the on-disk log, or an empty string if there is none yet."""
        if self._log_path is None or not self._log_path.exists():
            return ""
        try:
            lines = self._log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        return "\n".join(lines[-maximum_lines:])
