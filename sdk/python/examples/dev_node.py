"""Start a disposable, **funded** node for local development.

The shipped node starts with a burned genesis on purpose (``docs/GENESIS.md``): a
faucet whose keys are in the repository is a faucet anyone can drain, so the
testnet creates no spendable coins at genesis. Coins enter only through mining
rewards, and ``POST /rpc/v1/mine`` refuses an empty mempool -- which means a stock
fresh node has no way to obtain its first coin through the API alone. That is a
real product gap, not something this script pretends away.

This launcher is the documented development workaround: it replaces the genesis
allocation of a *local, disposable* data directory with one that pays the node's
own wallet, exactly as ``tests/support.py::fund_node`` does for the test suite. It
also writes a token file and ``rpc.json`` and (by default) runs a small auto-miner
so a payment confirms without a second command.

Never point this at a data directory that matters. It is a testnet harness with
hardcoded development parameters and a passphrase that is in this file.

Usage::

    python sdk/python/examples/dev_node.py --data-dir .radix-demo
    # prints the URL and the token file path, then serves until Ctrl+C
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

#: The passphrase for the disposable keystore this launcher creates. It is not a
#: secret and the launcher says so; a real deployment types one.
DEV_PASSPHRASE = b"radix-dev-node-disposable"
TOKEN_FILE = "rpc-token"


def ensure_rpc_settings(data_dir: Path) -> str:
    """Write a 0600 token file and ``rpc.json`` if absent; return the token."""
    data_dir.mkdir(parents=True, exist_ok=True)
    token_path = data_dir / TOKEN_FILE
    if token_path.exists():
        token = token_path.read_text(encoding="utf-8").strip().splitlines()[0]
    else:
        token = secrets.token_urlsafe(32)
        token_path.write_text(token + "\n", encoding="utf-8")
        if os.name != "nt":
            os.chmod(token_path, 0o600)
    config_path = data_dir / "rpc.json"
    if not config_path.exists():
        config_path.write_text(json.dumps({"token_file": TOKEN_FILE}), encoding="utf-8")
    return token


def fund_wallet(node) -> bool:
    """Re-genesis a fresh node so its wallet holds spendable coins. True if changed."""
    from radix_testnet import params as P
    from radix_testnet.chain import Chain

    if node.chain.height > 0 or node.faucet.balance > 0:
        return False
    chain = Chain(parameters=node.parameters, depth=P.DEPTH, verify=node.chain.verify)
    chain.genesis(P.spendable_allocations(node.faucet))
    node.chain = chain
    node.faucet.scan(chain)
    node._persist()
    return True


def start_auto_miner(node, interval: float = 1.0) -> tuple[threading.Thread, threading.Event]:
    """Mine whenever the mempool is non-empty, so a dev payment confirms by itself."""
    stop = threading.Event()

    def loop() -> None:
        while not stop.wait(interval):
            if not node.chain.mempool:
                continue
            try:
                node.mine()
            except Exception:  # noqa: BLE001 - a stale mempool is not this thread's problem
                node.log.event("dev.auto_mine_skipped", level="debug")

    thread = threading.Thread(target=loop, name="dev-auto-miner", daemon=True)
    thread.start()
    return thread, stop


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Start a funded, disposable Radix testnet node for local development."
    )
    parser.add_argument("--data-dir", type=Path, default=Path(".radix-demo"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8642)
    parser.add_argument("--p2p-port", type=int, default=0, help="0 = ephemeral, -1 = disabled")
    parser.add_argument(
        "--no-auto-mine",
        action="store_true",
        help="do not mine pending transactions automatically (default: mine them)",
    )
    parser.add_argument(
        "--force-new-chain",
        action="store_true",
        help="delete this launcher's own state file in the data directory and start over",
    )
    args = parser.parse_args(argv)

    from radix_testnet import node as N
    from radix_testnet import prover, store

    # Use the fast prover when it is built. A send with the Python reference oracle
    # takes 1-2 minutes; a ten-minute quickstart cannot afford that per payment.
    try:
        from radix_testnet import rust_backend

        if rust_backend.available():
            prover.BACKEND = prover.ProverBackend.RUST
            print("prover backend: rust")
        else:
            print("prover backend: python (slow; build proof_rust for the fast path)")
    except Exception:  # noqa: BLE001 - the dev launcher must never fail on this probe
        print("prover backend: python (slow)")

    data_dir = args.data_dir.resolve()
    if args.force_new_chain:
        state = data_dir / store.STATE_FILE
        if state.exists():
            state.unlink()
    token = ensure_rpc_settings(data_dir)

    node = N.Node(
        data_dir=data_dir,
        persist=True,
        wallet_passphrase=DEV_PASSPHRASE,
        peers=[],
    )
    created = fund_wallet(node)
    if created:
        print(f"genesis for this disposable chain pays the node wallet: {node.faucet.balance} atoms")
    if node.faucet.balance == 0:
        print(
            "WARNING: the loaded chain has no spendable wallet balance and is not at height 0, "
            "so it cannot be re-genesised. Use --force-new-chain for a fresh funded demo chain.",
            file=sys.stderr,
        )
    if not args.no_auto_mine:
        start_auto_miner(node)
        print("auto-miner: ON (pending transactions are mined every second)")

    print(f"url:        http://{args.host}:{args.port}")
    print(f"token file: {data_dir / TOKEN_FILE}")
    print(f"token:      {token}")
    print(f"data dir:   {data_dir}")
    print("TESTNET - NO VALUE - NO SECURITY CLAIM - disposable development chain")
    p2p_port = 0 if args.p2p_port == 0 else (None if args.p2p_port < 0 else args.p2p_port)
    N.serve(host=args.host, port=args.port, node=node, p2p_port=p2p_port or 0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
