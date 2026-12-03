"""The desktop launcher: start the node, open the wallet, stay out of the way.

This is what the packaged executable runs. It deliberately does nothing else --
no tray icon, no auto-update, no telemetry, no network access beyond the socket it
opens on localhost.
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading
import time
from pathlib import Path

from . import TESTNET_BANNER, __version__
from . import prover
from .node import (
    MAX_PEER_CONNECTIONS,
    Node,
    StateError,
    WALLET_KEYSTORE_FILE,
    make_server,
    rpc_print_startup,
    rpc_url_scheme,
)
from . import store


def _free_port(host: str, preferred: int) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, preferred))
            return preferred
        except OSError:
            probe.bind((host, 0))
            return probe.getsockname()[1]


def start_auto_miner(node, interval: float) -> threading.Thread:
    """Mine whenever the mempool is non-empty, until the process exits.

    `Node.mine` takes the node lock, so this cannot race with the mine button or a
    second request.
    """

    def loop() -> None:
        from .chain import ChainError

        while True:
            try:
                if node.chain.mempool:
                    block = node.mine()
                    print(f"mined block {block['height']} with {block['transactions']} tx")
            except ChainError:
                pass
            except Exception as error:  # noqa: BLE001 - a background thread must not die
                print(f"miner error: {error}")
            time.sleep(interval)

    thread = threading.Thread(target=loop, daemon=True, name="auto-miner")
    thread.start()
    return thread


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gram-testnet",
        description="Start the local Gram testnet node and wallet.",
    )
    # Defaults come from config.json in the data directory; flags override it.
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="do not open any window (same as --window none)",
    )
    parser.add_argument(
        "--window",
        choices=["app", "browser", "none"],
        default=None,
        help=(
            "how to show the wallet: 'app' (default) opens a standalone window with its own "
            "profile, 'browser' opens the default browser, 'none' opens nothing and just prints "
            "the URL"
        ),
    )
    parser.add_argument(
        "--wallet-passphrase-file",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "file holding the wallet passphrase, for an unattended launch; LESS SAFE than "
            "typing it (see docs/RUNBOOKS.md, W-3)"
        ),
    )
    parser.add_argument("--version", action="version", version=f"gram-testnet {__version__}")
    parser.add_argument(
        "--backend",
        default="rust",
        choices=["python", "rust"],
        help="which prover to use (default: rust, the ported implementation); python is the slow reference oracle",
    )
    args = parser.parse_args(argv)

    try:
        prover.set_backend(args.backend)
    except prover.ProverUnavailable as error:
        print(f"cannot use the {args.backend} backend: {error}", file=sys.stderr)
        return 2

    data_dir = args.data_dir or store.default_data_dir()
    config = store.load_config(data_dir)
    host = args.host or config["host"]
    port = _free_port(host, args.port or int(config["port"]))
    try:
        node = Node(
            data_dir=data_dir,
            config=config,
            wallet_passphrase_file=args.wallet_passphrase_file,
        )
    except StateError as error:
        print(f"cannot start: {error}", file=sys.stderr)
        return 2
    server, node = make_server(host, port, node=node)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # PLAN A-1: the GUI's URL follows the node's TLS setting (rpc.json may terminate TLS), and
    # the versioned RPC prints whether remote access is configured.
    url = f"{rpc_url_scheme(node)}://{host}:{port}/"

    # NN-1 / S-09: the desktop app must open the peer port too. It used to start only the HTTP
    # server, so a packaged node could not be dialled and the peer layer existed only in tests.
    peer_server = None
    p2p_port = int(config.get("p2p_port", 8643) or 0)
    if p2p_port:
        from . import p2p

        peer_server = p2p.Server(
            node, host=host, port=p2p_port, max_connections=MAX_PEER_CONNECTIONS
        )
        bound = peer_server.start()
        node.address = f"{host}:{bound}"
        print(f"peers    {node.address}")

    print(TESTNET_BANNER)
    print()
    keystore_file = data_dir / WALLET_KEYSTORE_FILE
    if node.wallet_created:
        # The recovery phrase is deliberately NOT printed. This process is normally started by a
        # service manager whose stdout is the systemd journal (deploy/radix-node.service), so a
        # phrase written here is a wallet key in the journal, in every log shipper and in every
        # backup of them (AUDIT-3 M-2). PLAN W-3: the phrase is not on disk in plaintext either;
        # the keystore plus the operator's passphrase are what restore the wallet.
        print("NEW WALLET - the recovery phrase is NOT printed here and is NOT stored in plain text.")
        print(f"It is encrypted in {keystore_file}; the passphrase is required to unlock it")
        print("and is not stored anywhere. Back up the file AND remember the passphrase separately.")
        print()
    print(f"wallet   {node.faucet.fingerprint}")
    print(f"keystore {keystore_file} (encrypted; passphrase required, never printed)")
    print(f"node     {url}")
    rpc_print_startup(node)
    print(f"data     {data_dir}")
    print(f"accounts {len(node.faucet.accounts)}")
    print()
    print("Ctrl+C to stop. No value, no security claim, no peers.")

    if config.get("auto_mine"):
        start_auto_miner(node, float(config.get("auto_mine_interval", 3.0)))
        print("auto-miner  on")
    window_mode = args.window or config.get("window_mode") or "app"
    if args.no_browser:
        window_mode = "none"
    elif not config.get("auto_open_browser", True) and args.window is None:
        # The old switch still means what it said: no automatic window. An explicit --window wins.
        window_mode = "none"
    if window_mode != "none":
        from .desktop import open_local_wallet

        used = open_local_wallet(
            url,
            profile_dir=data_dir / "wallet-window",
            mode=window_mode,
        )
        if used == "app":
            print("window   standalone app window (own profile, no tabs)")
        elif used == "browser":
            print("window   default browser (shared session; prefer --window app)")
        else:
            print(f"window   none opened; the wallet is at {url}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
