"""Gram desktop applications: wallet, node and miner.

Three separate programs, not one program with three modes. Each is a window you open, each manages its own data
directory, and none of them starts, discovers or talks to another. That is a deliberate product decision: a wallet
that silently runs a node is a wallet whose network behaviour the user cannot see, and a miner that controls a node
is a miner that can be told to mine on someone else's chain.

What they share is the engine -- this repository's own node, miner and wallet code -- launched as a child process.
The GUI never implements consensus, cryptography or key handling; it starts the engine, shows what the engine says,
and stops it. A bug in a window can therefore bore the user, but it cannot forge a block.

The applications are a research prototype's applications. They are not audited, they are not signed by a
certificate authority, and the token they move is a testnet token (see `docs/DESKTOP.md` and `STATUS.md`).
"""

from __future__ import annotations

__all__ = ["APP_NAME", "__version__", "APPS"]

APP_NAME = "Gram"

#: The applications, in the order the launcher lists them. The identifiers are stable: they name the data
#: directory and are what `--engine` receives.
APPS = ("wallet", "node", "miner")

__version__ = "0.1.0"
