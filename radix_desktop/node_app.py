"""The node application: one window, one node, one data directory.

It runs the repository's node engine and shows what it says. It does not mine, it does not sign, and it does not
start a wallet: those are the other two applications, and they are separate on purpose.
"""

from __future__ import annotations

from .engine import DEFAULT_P2P_PORT, DEFAULT_RPC_PORT, node_argv
from .ui import ACCENT, AppWindow, MUTED, open_log_folder


class NodeWindow(AppWindow):
    app = "node"
    needs_passphrase = True
    title = "node"
    headline = (
        "Runs the node engine. Loopback only unless you change the host, no mining, no wallet: "
        "this window is not a wallet and the wallet is not this window."
    )

    def engine_argv(self) -> list[str]:
        return node_argv(self.data_dir)

    def describe(self) -> str:
        return (
            f"data directory: {self.data_dir}\n"
            f"RPC: http://127.0.0.1:{DEFAULT_RPC_PORT}   P2P: 127.0.0.1:{DEFAULT_P2P_PORT}\n"
            "the node's own window is disabled (--window none); this is the window"
        )

    def extra_buttons(self) -> list[tuple[str, object]]:
        return [("Open folder", lambda: open_log_folder(self))]

    def on_engine_exit(self, code: int) -> None:
        if code == 0:
            self._say("the node stopped", MUTED)
        else:
            self._say(f"the node exited with code {code} -- see the log above", "#e58585" if False else ACCENT)
