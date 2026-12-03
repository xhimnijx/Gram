"""The miner application: one window, one mining engine, its own chain.

**What this is, and what it is not.** It mines the chain in *its own* data directory. It does not attach to the node
application, join your node's network, or spend anyone's coins: this build deliberately keeps the three applications
apart, so a miner started from this window mines a chain of its own. That is useful for seeing the consensus loop
work at full speed on your machine, and it is not a way to earn anything.

Showing that plainly is the point. A mining application that quietly connected itself to whatever node was running
would be a program whose economic behaviour the user cannot see.
"""

from __future__ import annotations

from .engine import miner_argv
from .ui import AppWindow, MUTED, open_log_folder

#: How often the engine looks for new work, in seconds. Matches the CLI default.
DEFAULT_INTERVAL = 2.0


class MinerWindow(AppWindow):
    app = "miner"
    needs_passphrase = True
    title = "miner"
    headline = (
        "Mines the chain in this app's own data directory. It does not connect to the node application and it "
        "does not spend coins -- the applications are separate by design."
    )

    def engine_argv(self) -> list[str]:
        return miner_argv(self.data_dir, interval=DEFAULT_INTERVAL)

    def describe(self) -> str:
        return (
            f"data directory: {self.data_dir}\n"
            f"poll interval: {DEFAULT_INTERVAL:g} s   CPU only: the PoW is optimised for commodity hardware\n"
            "the mining engine writes its blocks to the chain file in this directory"
        )

    def extra_buttons(self) -> list[tuple[str, object]]:
        return [("Open folder", lambda: open_log_folder(self))]

    def on_engine_exit(self, code: int) -> None:
        if code == 0:
            self._say("mining stopped", MUTED)
        else:
            self._say(f"the mining engine exited with code {code} -- see the log above", MUTED)
