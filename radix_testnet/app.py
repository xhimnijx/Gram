"""The desktop launcher: start the node, open the wallet, stay out of the way.

This is what the packaged executable and ``python -m radix_testnet`` run. It
deliberately does nothing else -- no tray icon, no auto-update, no telemetry, no
network access beyond the sockets it opens on localhost.

First run and the wallet
------------------------
On a **fresh data directory** this launcher creates a brand-new wallet from the
operating system's CSPRNG (``Wallet.generate``) and encrypts it under the
operator's passphrase. It does NOT use the repository-derived genesis phrase:
that phrase is public (it is derived from ``params.GENESIS_SEED``), so it is not
private, and the genesis allocation itself is burned, so it holds no coins either.
A node that silently started with it would give the user a wallet whose "backup"
is in the source tree.

The new wallet's recovery phrase is the only thing that can restore it. It is
therefore printed **once** on first run only when the operator explicitly asks
with ``--print-phrase`` (stdout may be a journal, a pipe or a terminal scrollback);
by default the fingerprint and the encrypted keystore path are printed, with the
instruction to back up the keystore AND remember the passphrase. A wallet that is
already the repository genesis phrase is refused: always on stagenet/mainnet, and
on testnet/devnet unless ``--allow-genesis-wallet`` says the user understands it
has no funds and no privacy (a loud warning is still printed).

Shutdown
--------
SIGINT/SIGTERM/SIGBREAK request a clean stop: the RPC server stops accepting
requests, the peer listener closes, the node persists its ledger, one summary
line is printed and the process exits 0. ``--stop-after SECONDS`` is the
deterministic test hook for platforms where ``terminate()`` cannot deliver a
signal (Windows).
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

from . import TESTNET_BANNER, __version__
from . import mnemonic as M
from . import params as P
from . import prover, store
from .node import (
    MAX_PEER_CONNECTIONS,
    Node,
    StateError,
    WALLET_FILE,
    WALLET_KEYSTORE_FILE,
    make_server,
    requested_network,
    resolve_wallet_passphrase,
    rpc_print_startup,
    rpc_url_scheme,
)
from .wallet import KeystoreError, Wallet, write_wallet_keystore

#: Networks where the burned-genesis wallet may be used at all: it is a testnet
#: convenience, never a network with any value.
GENESIS_WALLET_ESCAPE_NETWORKS = frozenset({"testnet", "devnet"})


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
    second request. Coinbase-only blocks are NOT mined here: a node that quietly
    mints empty blocks is surprising, and a fresh user should hear about the
    ``gram miner`` bootstrap path instead.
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


def _wallet_is_repository_genesis(node) -> bool:
    """Whether the unlocked wallet is the public, repository-derived genesis phrase."""
    phrase = getattr(node.faucet, "phrase", None)
    if not phrase:
        return False
    try:
        return M.normalise(phrase) == M.normalise(P.genesis_phrase())
    except Exception:  # noqa: BLE001 - an unreadable phrase is not this check's business
        return False


def _genesis_wallet_verdict(node, network: str, allowed: bool) -> tuple[str | None, str | None]:
    """(refusal, warning) for a wallet that is the repository genesis phrase.

    Refused always on stagenet/mainnet; on testnet/devnet it needs the explicit
    ``--allow-genesis-wallet``, and even then says loudly what the wallet is.
    """
    if not _wallet_is_repository_genesis(node):
        return None, None
    if network not in GENESIS_WALLET_ESCAPE_NETWORKS:
        return (
            "this data directory holds the repository-derived genesis wallet. That phrase is "
            f"public (derived from params.GENESIS_SEED) and its allocation is burned, so the "
            f"wallet is neither private nor funded. It is refused on network {network!r}. Start "
            "with a fresh data directory to get a random wallet, or restore your own phrase with "
            "`gram wallet --restore ...`.",
            None,
        )
    if not allowed:
        return (
            "this data directory holds the repository-derived genesis wallet. That phrase is "
            "PUBLIC and its allocation is BURNED: no funds, no privacy. Refusing to start with it "
            "by default. Use a fresh data directory (a random wallet is created), or pass "
            "--allow-genesis-wallet for a testnet/devnet experiment only.",
            None,
        )
    return (
        None,
        "WARNING: running with the repository-derived GENESIS wallet. Its recovery phrase is in "
        "the source tree, it holds NO funds (the genesis allocation is burned), and it has no "
        "privacy. Use --allow-genesis-wallet only for testnet/devnet experiments.",
    )


def _create_first_run_wallet(data_dir: Path, passphrase_file) -> tuple[str, bytes] | None:
    """Create a random wallet on a fresh data directory; returns (phrase, passphrase).

    Returns None when a wallet (or a chain) already exists -- an existing keystore,
    plaintext wallet or chain means this is not a first run, and the node's own
    wallet rules decide what happens next.
    """
    keystore = data_dir / WALLET_KEYSTORE_FILE
    legacy = data_dir / WALLET_FILE
    if keystore.exists() or legacy.exists() or (data_dir / store.STATE_FILE).exists():
        return None
    passphrase, _source = resolve_wallet_passphrase(
        passphrase_file=passphrase_file,
        confirm=True,
        action="create the new wallet's passphrase",
    )
    wallet = Wallet.generate(P.parameters())
    write_wallet_keystore(
        data_dir,
        M.format_wallet_file(wallet.phrase, M.DERIVATION_VERSION),
        passphrase,
        replace=False,
    )
    return wallet.phrase, passphrase


def _print_first_run_wallet(phrase: str, data_dir: Path, *, print_phrase: bool) -> None:
    """The one-time first-run notice. The phrase is printed only on explicit request."""
    wallet = Wallet.from_mnemonic(phrase, P.parameters(), M.DERIVATION_VERSION)
    keystore = data_dir / WALLET_KEYSTORE_FILE
    print("NEW WALLET - a random wallet was created for this data directory.")
    print("The repository genesis phrase was NOT used: it is public and its coins are burned.")
    print(f"fingerprint {wallet.fingerprint}")
    print(f"keystore    {keystore} (encrypted; the passphrase is required and not stored)")
    print("BACK THIS UP: copy the keystore file AND remember the passphrase; either one alone")
    print("cannot restore the wallet. The recovery phrase is the other backup route.")
    if print_phrase:
        # EXPLICIT OPT-IN ONLY. This is the one place a recovery phrase is written to stdout:
        # the user asked for it on a first run, before any other output exists, and the warning
        # says what that means. The default path never prints it (pinned by
        # tests/test_testnet_no_secret_output.py, which runs the launcher and checks stdout).
        print("RECOVERY PHRASE (write this down now; it is the only way to restore the wallet):")
        print(phrase)
        print("WARNING: anyone who reads the line above owns this wallet. Do not put it in a")
        print("journal, a screenshot, a chat log or shell history.")
    else:
        print("the recovery phrase is NOT printed here (stdout may be a journal). To print it")
        print("once while creating the wallet, run the first start again with --print-phrase on")
        print("a fresh data directory, or back up the keystore + passphrase.")
    print()


def _install_stop_handlers(stop_event: threading.Event) -> list[tuple]:
    """SIGINT/SIGTERM/SIGBREAK -> `stop_event`. Returns the previous handlers to restore."""
    installed: list[tuple] = []

    def request_stop(_signum, _frame):
        stop_event.set()

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous = signal.getsignal(signum)
            signal.signal(signum, request_stop)
        except (ValueError, OSError):
            # Not the main thread, or a platform that will not take the handler: the
            # --stop-after hook and Ctrl+C's default behaviour still work.
            continue
        installed.append((signum, previous))
    return installed


def _restore_stop_handlers(installed: list[tuple]) -> None:
    for signum, previous in installed:
        try:
            signal.signal(signum, previous)
        except (ValueError, OSError, TypeError):
            pass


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
    parser.add_argument(
        "--p2p-port",
        type=int,
        default=None,
        metavar="PORT",
        help=(
            "peer listener port: a port number, 0 for an ephemeral port, or -1 to disable the "
            "listener entirely (default: config.json p2p_port, else 8643)"
        ),
    )
    parser.add_argument(
        "--peer",
        action="append",
        default=None,
        metavar="HOST:PORT",
        help="peer to sync from and push blocks to (repeatable)",
    )
    parser.add_argument(
        "--print-phrase",
        action="store_true",
        help=(
            "on a fresh data directory, print the new wallet's recovery phrase once. This is "
            "the only backup of the wallet; stdout may be logged, so use it only on a terminal "
            "you control"
        ),
    )
    parser.add_argument(
        "--allow-genesis-wallet",
        action="store_true",
        help=(
            "testnet/devnet only: allow the repository-derived genesis wallet (PUBLIC phrase, "
            "no funds, no privacy). Refused by default; never allowed on stagenet/mainnet"
        ),
    )
    parser.add_argument(
        "--stop-after",
        type=float,
        default=None,
        metavar="SECONDS",
        help=(
            "test hook (and supervisor convenience): stop cleanly after SECONDS instead of "
            "waiting for a signal"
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
    network = requested_network()

    # First run: a random, private wallet -- never the repository genesis phrase.
    created_phrase = None
    creation_passphrase = None
    try:
        created = _create_first_run_wallet(data_dir, args.wallet_passphrase_file)
    except (StateError, KeystoreError, OSError) as error:
        print(f"cannot create the first wallet: {error}", file=sys.stderr)
        return 2
    if created is not None:
        created_phrase, creation_passphrase = created

    host = args.host or config["host"]
    port = _free_port(host, args.port or int(config["port"]))
    try:
        node = Node(
            data_dir=data_dir,
            config=config,
            peers=list(args.peer) if args.peer else None,
            wallet_passphrase=creation_passphrase,
            wallet_passphrase_file=args.wallet_passphrase_file,
        )
    except StateError as error:
        print(f"cannot start: {error}", file=sys.stderr)
        return 2

    refusal, genesis_warning = _genesis_wallet_verdict(node, network, args.allow_genesis_wallet)
    if refusal is not None:
        print(f"cannot start: {refusal}", file=sys.stderr)
        return 2
    if genesis_warning is not None:
        print(genesis_warning, file=sys.stderr)

    server, node = make_server(host, port, node=node)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # PLAN A-1: the GUI's URL follows the node's TLS setting (rpc.json may terminate TLS), and
    # the versioned RPC prints whether remote access is configured.
    url = f"{rpc_url_scheme(node)}://{host}:{port}/"

    # NN-1 / S-09: the desktop app must open the peer port too. It used to start only the HTTP
    # server, so a packaged node could not be dialled and the peer layer existed only in tests.
    peer_server = None
    if args.p2p_port is None:
        configured_p2p = int(config.get("p2p_port", 8643) or 0)
        start_peers = configured_p2p > 0
        p2p_port = max(0, configured_p2p)
    else:
        start_peers = args.p2p_port != -1
        p2p_port = max(0, args.p2p_port)
    if start_peers:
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
    if created_phrase is not None:
        _print_first_run_wallet(created_phrase, data_dir, print_phrase=args.print_phrase)
    elif node.wallet_created:
        # Legacy path (a node built without this launcher's first-run creation): the recovery
        # phrase is deliberately NOT printed here. This process is normally started by a
        # service manager whose stdout is the systemd journal (AUDIT-3 M-2), so a phrase
        # written here is a wallet key in the journal, in every log shipper and in every
        # backup of them. PLAN W-3: the phrase is not on disk in plaintext either.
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
    if network in GENESIS_WALLET_ESCAPE_NETWORKS:
        print()
        print("first coins  this chain's genesis allocation is burned, so a fresh wallet has none.")
        print("             Run `gram miner` (in another terminal): on an empty mempool it mines")
        print("             coinbase-only blocks, and the reward becomes spendable after")
        print("             COINBASE_MATURITY=100 blocks. Never mine the genesis phrase's wallet.")
    print()
    print("Ctrl+C to stop. No value, no security claim.")

    stop_event = threading.Event()
    installed = _install_stop_handlers(stop_event)
    clock = getattr(time, "monotonic", None)
    deadline = (
        clock() + args.stop_after
        if args.stop_after is not None and clock is not None
        else None
    )
    exit_code = 0
    try:
        while not stop_event.is_set():
            if deadline is not None and clock() >= deadline:
                break
            try:
                time.sleep(1)
            except KeyboardInterrupt:
                break
    finally:
        _restore_stop_handlers(installed)
        print("\nstopping: closing the RPC and peer listeners and persisting the ledger")
        try:
            server.shutdown()
        except Exception:  # noqa: BLE001 - shutdown must not leave the store unsaved
            pass
        close = getattr(server, "server_close", None)
        if close is not None:
            try:
                close()
            except Exception:  # noqa: BLE001
                pass
        if peer_server is not None:
            peer_server.stop()
        try:
            node.save_state()
        except OSError as error:
            print(f"WARNING: the final ledger save failed: {error}", file=sys.stderr)
            exit_code = 1
        if exit_code == 0:
            print(
                f"stopped cleanly at height {node.chain.height}; state persisted to {data_dir}"
            )
        else:
            print(f"stopped at height {node.chain.height} WITHOUT a clean save", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
