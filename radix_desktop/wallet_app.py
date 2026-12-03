"""The wallet application: the accounts this machine holds, and what they are worth on its own chain.

This is a **read-only** window in this build. It reads the accounts and balances from the wallet in its own data
directory and shows them. Creating a wallet needs a passphrase, and sending needs a passphrase *and* a node to
submit to; both of those are interactive command-line operations today (`gram wallet`), and a GUI that grew a
passphrase box without the rest of that workflow would be a worse experience than the terminal, not a better one.

Why it is honest rather than finished: a wallet window that cannot spend is disappointing, and saying so is better
than a "Send" button that fails. The reason is architectural rather than unfinished -- `gram send` posts to a node and
the *node* signs from the wallet it holds, so a standalone window has nothing to sign with. The designed separation is
the `gram signer` service (PLAN W-4): it holds the wallet, the node delegates signing to it, and the link between them
is a descriptor the operator writes on purpose. What it does have is the part a desktop application is for -- seeing the state
without reading log output -- and it is a separate program from the node and the miner, with its own directory.
"""

from __future__ import annotations

import subprocess

from .engine import EngineProcess, accounts_argv, status_argv
from .paths import DesktopError
from .ui import BACKGROUND, MUTED, SURFACE, TEXT, AppWindow, open_log_folder


class WalletWindow(AppWindow):
    app = "wallet"
    needs_passphrase = True
    title = "wallet"
    headline = (
        "The accounts in this app's own data directory, read without a window's help. Read-only in this build, "
        "because the node is the signer: spending goes through a node, and the wallet it signs from is the "
        "node's. Separating them is `gram signer` (PLAN W-4), which a node must be pointed at deliberately."
    )

    def engine_argv(self) -> list[str]:
        # There is no long-running wallet engine: a wallet is a file plus a signing step. The Start button runs a
        # one-shot read of the accounts and exits, which is what "refresh" means here.
        return self.accounts_argv()

    def accounts_argv(self) -> list[str]:
        return accounts_argv(self.data_dir)

    def describe(self) -> str:
        return (
            f"data directory: {self.data_dir}\n"
            "network: none -- this window never sends a transaction\n"
            "spending: a node signs in this build; `gram send` submits to a node and the node's own wallet\n"
            "          signs. A wallet that can spend on its own needs `gram signer` (PLAN W-4) and a node\n"
            "          pointed at it -- an explicit link, never an automatic one."
        )

    def extra_buttons(self) -> list[tuple[str, object]]:
        return [("Refresh", self.refresh), ("Open folder", lambda: open_log_folder(self))]

    def refresh(self) -> None:
        """Run a one-shot engine command and show its output. No process is left running.

        The passphrase is piped, twice: the engine reads one line to unlock, and two when the wallet does not exist
        yet (passphrase, then confirmation). A child with no stdin gets EOF, which reads as a corrupt wallet -- so
        when there is no passphrase the window gives it DEVNULL explicitly rather than leaving it undefined.
        """
        passphrase = self.ask_passphrase()
        options = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 120,
            "cwd": str(self.data_dir),
            "shell": False,
        }
        for label, argv in (("status", status_argv(self.data_dir)), ("accounts", self.accounts_argv())):
            try:
                if passphrase:
                    completed = subprocess.run(argv, input=f"{passphrase}\n{passphrase}\n", **options)
                else:
                    completed = subprocess.run(argv, stdin=subprocess.DEVNULL, **options)
            except (OSError, subprocess.TimeoutExpired) as error:
                self._append([f"{label}: could not run the engine: {error}"])
                continue
            self._append([f"$ {' '.join(argv)}"])
            output = (completed.stdout or "") + (completed.stderr or "")
            self._append(output.rstrip("\n").splitlines() or ["(no output)"])
        self._say("refreshed", MUTED)

    def on_start(self) -> None:
        self._append(["The wallet window reads the wallet; it does not keep it open."])
        self.refresh()

    def on_stop(self) -> None:
        self._say("nothing to stop: the wallet holds no running process", MUTED)

    def engine_argv_unused(self) -> list[str]:  # pragma: no cover - documents the absence of an engine
        raise DesktopError("the wallet application has no long-running engine")
