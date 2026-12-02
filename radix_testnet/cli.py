"""One entry point for node, miner and wallet.

    python -m radix_testnet.cli node
    python -m radix_testnet.cli status
    python -m radix_testnet.cli mine
    python -m radix_testnet.cli send --to rtx1... --amount 100 --fee 10
    python -m radix_testnet.cli address
    python -m radix_testnet.cli gui

    python -m radix_testnet.cli blocks
    python -m radix_testnet.cli mempool
    python -m radix_testnet.cli accounts [--full]
    python -m radix_testnet.cli history
    python -m radix_testnet.cli addressbook [NAME ADDRESS]
    python -m radix_testnet.cli settings [--set KEY=VALUE ...]
    python -m radix_testnet.cli tx --file spend.json

Every RPC action has a command here; `docs/CLI.md` is the mapping and the `--json` flag
prints the raw reply for scripts. Everything prints the TESTNET banner, because the one
thing this must never be mistaken for is a currency.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

from . import TESTNET_BANNER, __version__
from . import prover

DEFAULT_URL = "http://127.0.0.1:8642"


def _stamp(value) -> str:
    """A block timestamp as UTC, or a dash for a pending transaction."""
    if value is None:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(value)))


def _request(url: str, payload: dict | None = None) -> dict:
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            message = json.loads(error.read()).get("error", str(error))
        except Exception:  # noqa: BLE001
            message = str(error)
        raise SystemExit(f"refused: {message}") from None
    except urllib.error.URLError:
        raise SystemExit(f"no node at {url} -- start one with: node") from None


def _print_banner() -> None:
    print(TESTNET_BANNER)
    print()


def command_node(args: argparse.Namespace) -> int:
    from .node import WALLET_FILE, Node, serve

    # --data-dir is a top-level option, so it has to be honoured here or a systemd
    # unit would silently write to the default directory instead of the one it names.
    node = Node(data_dir=args.data_dir, peers=args.peer) if args.data_dir or args.peer else None
    if node is not None and node.wallet_created:
        # Never print the phrase: this stdout is the systemd journal in the shipped deployment
        # (deploy/radix-node.service), and a phrase in a journal is a wallet key in every log
        # shipper and every journal reader's copy (AUDIT-3 M-2). Fingerprint + file path only.
        print("NEW WALLET - the recovery phrase is NOT printed here.")
        print(f"It is stored in {node.data_dir / WALLET_FILE} (plain text, 0600 where the")
        print("platform has POSIX modes) and is the only backup. Read that file directly.")
        print(f"wallet fingerprint {node.faucet.fingerprint}")
    p2p_port = 0 if args.p2p_port == 0 else (None if args.p2p_port < 0 else args.p2p_port)
    serve(host=args.host, port=args.port, node=node, p2p_port=p2p_port or 0)
    return 0


def command_status(args: argparse.Namespace) -> int:
    status = _request(args.url + "/api/status")
    if args.json:
        print(json.dumps(status, indent=2, sort_keys=True))
        return 0
    print(f"height        {status['height']}")
    print(f"tip           {status['tip']}")
    print(f"mempool       {status['mempool']}")
    print(f"utxo          {status['outputs']}")
    print(f"ring pool     {status['pool']}")
    print(f"faucet        {status['faucet']['balance']} over {status['faucet']['notes']} notes")
    print(f"backend       {status['backend']}")
    params = status["parameters"]
    print(f"parameters    q = {params['q']}, depth {params['depth']}, ring {params['ring']}, k' {params['tag_rows']}")
    # PLAN A-2: the node reports whether it can sign at all. A CLI user pointed at a node
    # bound to a network address should see this here, not only when `send` is refused.
    send_policy = status.get("rpc", {}).get("send")
    if send_policy is not None:
        if send_policy["enabled"]:
            print("send          enabled")
        else:
            print("send          DISABLED (node is not bound to loopback)")
    return 0


def command_address(args: argparse.Namespace) -> int:
    status = _request(args.url + "/api/status")
    faucet = status["faucet"]
    if args.json:
        print(json.dumps(faucet, indent=2, sort_keys=True))
        return 0
    print(f"short  {faucet['address']}")
    print(f"full   {faucet['full_address']}")
    return 0


def command_mine(args: argparse.Namespace) -> int:
    def mine_once() -> None:
        result = _request(args.url + "/api/mine", {})
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print(f"block {result['height']}  {result['hash'][:16]}...  {result['transactions']} tx")

    if not args.watch:
        mine_once()
        return 0
    while True:
        try:
            mine_once()
        except SystemExit as error:
            if "nothing to mine" not in str(error):
                raise
        time.sleep(args.interval)


def command_send(args: argparse.Namespace) -> int:
    if not args.json:
        print("signing a real tagged ring signature over 1024 members; this takes 1-2 minutes")
    result = _request(args.url + "/api/send", {"to": args.to, "amount": args.amount, "fee": args.fee})
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    print(f"submitted {result['id']} to the mempool")
    print("mine it with: mine")
    return 0


def command_blocks(args: argparse.Namespace) -> int:
    """`GET /api/blocks`: the chain from the tip down."""
    payload = _request(args.url + "/api/blocks")
    blocks = payload["blocks"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not blocks:
        print("no blocks")
        return 0
    shown = blocks if args.limit <= 0 else blocks[: args.limit]
    for block in shown:
        print(
            f"{block['height']:>7}  {block['hash'][:16]}...  {_stamp(block['timestamp'])}  "
            f"{block['transactions']} tx"
        )
    hidden = len(blocks) - len(shown)
    if hidden:
        print(f"... {hidden} older block(s); --limit 0 shows all")
    return 0


def command_mempool(args: argparse.Namespace) -> int:
    """`GET /api/mempool`: transactions waiting for a block."""
    payload = _request(args.url + "/api/mempool")
    entries = payload["mempool"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not entries:
        print("mempool is empty")
        return 0
    for entry in entries:
        print(
            f"{entry['id']}  fee {entry['fee']}  value {entry['value']}  "
            f"outputs {entry['outputs']}"
        )
    return 0


def command_accounts(args: argparse.Namespace) -> int:
    """`GET /api/accounts`: the wallet's accounts, balances and addresses."""
    payload = _request(args.url + "/api/accounts")
    accounts = payload["accounts"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    for account in accounts:
        if account["spent"]:
            state = "spent"
        elif account["balance"]:
            state = "funded"
        else:
            state = "empty"
        address = account["address"] if args.full else account["short"]
        print(
            f"{account['index']}  {account['name']:<10}  {account['balance']:>10}  "
            f"{account['notes']} note(s)  {state:<6}  {address}"
        )
    return 0


def command_history(args: argparse.Namespace) -> int:
    """`GET /api/history`: confirmed transactions from blocks and pending ones from the mempool."""
    payload = _request(args.url + "/api/history")
    entries = payload["history"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not entries:
        print("no transactions")
        return 0
    shown = entries if args.limit <= 0 else entries[: args.limit]
    for entry in shown:
        height = "-" if entry["height"] is None else str(entry["height"])
        print(
            f"{entry['status']:<9}  {entry['id']}  block {height:>5}  "
            f"value {entry['value']}  fee {entry['fee']}"
        )
    hidden = len(entries) - len(shown)
    if hidden:
        print(f"... {hidden} older transaction(s); --limit 0 shows all")
    return 0


def command_addressbook(args: argparse.Namespace) -> int:
    """`GET /api/addressbook` to list contacts, `POST` to save one."""
    if (args.name is None) != (args.address is None):
        raise SystemExit(
            "pass both a name and an address to save a contact, or neither to list the book"
        )
    if args.name is not None:
        payload = _request(
            args.url + "/api/addressbook", {"name": args.name, "address": args.address}
        )
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0
        print(f"saved {args.name} -> {args.address}")
        return 0
    payload = _request(args.url + "/api/addressbook")
    book = payload["addressbook"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not book:
        print("the address book is empty")
        return 0
    for entry in book:
        print(f"{entry['name']:<20}  {entry['address']}")
    return 0


def command_settings(args: argparse.Namespace) -> int:
    """`GET /api/settings` to show, `POST` with the merged dict to change.

    `--set` parses the value as JSON when it is valid JSON, so `--set auto_mine=true` stores a
    boolean rather than the string "true"; anything else is stored as a string, which is what
    the GUI's `theme` needs.
    """
    if args.set:
        updates: dict = {}
        for assignment in args.set:
            key, separator, raw = assignment.partition("=")
            key = key.strip()
            if not separator or not key:
                raise SystemExit(f"--set expects KEY=VALUE, not {assignment!r}")
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                value = raw
            updates[key] = value
        payload = _request(args.url + "/api/settings", updates)
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0
        print(f"saved {len(updates)} setting(s): {', '.join(sorted(updates))}")
        return 0
    payload = _request(args.url + "/api/settings")
    settings = payload["settings"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not settings:
        print("no settings stored")
        return 0
    print(json.dumps(settings, indent=2, sort_keys=True))
    return 0


def command_tx(args: argparse.Namespace) -> int:
    """`POST /api/tx`: submit an already-built wire transaction (the `spend_to_wire` object).

    The node builds and signs its own spends for `send`; this command is how a transaction
    built elsewhere (or captured from a relay) is submitted without asking the node to sign.
    """
    if str(args.file) == "-":
        text = sys.stdin.read()
        source = "standard input"
    else:
        try:
            text = args.file.read_text(encoding="utf-8")
        except OSError as error:
            raise SystemExit(f"cannot read {args.file}: {error}") from None
        source = str(args.file)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as error:
        raise SystemExit(f"{source} is not JSON: {error}") from None
    if not isinstance(payload, dict):
        raise SystemExit(f"{source} must contain the JSON object `spend_to_wire` produces")
    result = _request(args.url + "/api/tx", payload)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    print(f"submitted {result['id']} to the mempool")
    print("mine it with: mine")
    return 0


def command_wallet(args: argparse.Namespace) -> int:
    """Inspect or restore the wallet stored beside the chain.

    The phrase lives on the machine running the node, not behind the HTTP API, so
    this command reads the data directory directly rather than talking to a node.
    """
    from . import mnemonic as M
    from . import params as P
    from . import store
    from .node import WALLET_FILE
    from .wallet import Wallet

    data_dir = args.data_dir or store.default_data_dir()
    path = data_dir / WALLET_FILE
    parameters = P.parameters()

    if args.restore:
        if path.exists() and not args.force:
            raise SystemExit(
                f"a wallet already exists at {path}; pass --force to replace it "
                "(which loses the old one)"
            )
        if (data_dir / store.STATE_FILE).exists() and not args.force:
            raise SystemExit(
                "a chain exists here, so replacing the wallet would orphan its outputs; "
                "pass --force only if that is what you mean"
            )
        cleaned = M.normalise(args.restore)
        try:
            M.to_entropy(cleaned)
        except M.MnemonicError as error:
            raise SystemExit(f"that phrase is not valid: {error}") from None
        # Atomic (temp file + rename, fsynced) and mode 0600: `tempfile.mkstemp` creates the
        # temporary file 0600, and the rename preserves it. The old `write_bytes` truncated the
        # only backup of the phrase on a crash and left the result world-readable under a
        # permissive umask (AUDIT-3 M-2).
        store.atomic_write(path, cleaned + "\n")
        wallet = Wallet.from_mnemonic(cleaned, parameters)
        print(f"restored wallet {wallet.fingerprint} to {path}")
        return 0

    if not path.exists():
        raise SystemExit(
            f"no wallet at {path}. Start the node once to create one, or restore an "
            "existing phrase with: wallet --restore \"word1 word2 ...\""
        )

    phrase = path.read_text(encoding="utf-8").strip()
    wallet = Wallet.from_mnemonic(phrase, parameters)
    print(f"fingerprint  {wallet.fingerprint}")
    print(f"file         {path}")
    print(f"accounts     {len(wallet.accounts)}")
    # The phrase is never printed, not even with --show: under the shipped systemd unit this
    # stdout is the journal, and a phrase in a journal is a wallet key in every log shipper and
    # every journal reader's copy (AUDIT-3 M-2). The file is the backup; read it directly.
    print(f"phrase       {path} (never printed: stdout may be recorded)")
    if args.show:
        print()
        print("the phrase is NOT printed to stdout, even with --show, because stdout may be a log.")
        print("Open the file above directly on the machine that owns the wallet (0600 on POSIX).")
        print("WARNING: anyone who sees that phrase owns the wallet.")
    return 0


def command_gui(args: argparse.Namespace) -> int:
    url = args.url + "/"
    print(f"opening {url}")
    webbrowser.open(url)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="radix-testnet",
        description="A valueless local testnet for the Candidate-B proof.",
    )
    parser.add_argument("--url", default=DEFAULT_URL, help=f"node URL (default {DEFAULT_URL})")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="where the chain and wallet live",
    )
    parser.add_argument(
        "--backend",
        default="rust",
        choices=["python", "rust"],
        help="which prover to use (default: rust, the ported implementation); python is the slow reference oracle",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the raw JSON reply instead of a formatted table (for scripts)",
    )
    parser.add_argument("--version", action="version", version=f"radix-testnet {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    node = sub.add_parser("node", help="run the node and the GUI")
    node.add_argument(
        "--host",
        default="127.0.0.1",
        help="address to bind (default 127.0.0.1); anything but loopback disables /api/send (PLAN A-2)",
    )
    node.add_argument("--port", type=int, default=8642)
    node.add_argument(
        "--p2p-port",
        type=int,
        default=8643,
        help="peer listener port (0 starts one on an ephemeral port, -1 disables)",
    )
    node.add_argument(
        "--peer",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="peer to sync from and push blocks to (repeatable)",
    )
    node.set_defaults(func=command_node)

    status = sub.add_parser("status", help="chain and node status")
    status.set_defaults(func=command_status)

    address = sub.add_parser("address", help="the faucet address")
    address.set_defaults(func=command_address)

    mine = sub.add_parser("mine", help="mine the mempool into a block")
    mine.add_argument("--watch", action="store_true", help="keep mining")
    mine.add_argument("--interval", type=float, default=2.0)
    mine.set_defaults(func=command_mine)

    send = sub.add_parser("send", help="sign and submit a spend (the node signs)")
    send.add_argument("--to", required=True, help="recipient rtx1... address")
    send.add_argument("--amount", type=int, required=True)
    send.add_argument("--fee", type=int, default=10)
    send.set_defaults(func=command_send)

    blocks = sub.add_parser("blocks", help="blocks from the tip down")
    blocks.add_argument("--limit", type=int, default=20, help="how many to show (0 = all; default 20)")
    blocks.set_defaults(func=command_blocks)

    mempool = sub.add_parser("mempool", help="transactions waiting for a block")
    mempool.set_defaults(func=command_mempool)

    accounts = sub.add_parser("accounts", help="wallet accounts, balances and addresses")
    accounts.add_argument("--full", action="store_true", help="print full addresses, not short forms")
    accounts.set_defaults(func=command_accounts)

    history = sub.add_parser("history", help="confirmed and pending transactions")
    history.add_argument("--limit", type=int, default=0, help="how many to show (0 = all; default all)")
    history.set_defaults(func=command_history)

    addressbook = sub.add_parser(
        "addressbook", help="list saved contacts, or save one with a name and an address"
    )
    addressbook.add_argument("name", nargs="?", help="contact name to save")
    addressbook.add_argument("address", nargs="?", help="contact address to save with the name")
    addressbook.set_defaults(func=command_addressbook)

    settings = sub.add_parser("settings", help="show the node's saved settings, or change them")
    settings.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="a setting to save (repeatable; the value is parsed as JSON when it is valid JSON)",
    )
    settings.set_defaults(func=command_settings)

    tx = sub.add_parser("tx", help="submit an already-built wire transaction")
    tx.add_argument(
        "--file",
        required=True,
        type=Path,
        metavar="PATH",
        help="JSON file with the wire transaction, or - for standard input",
    )
    tx.set_defaults(func=command_tx)

    wallet = sub.add_parser("wallet", help="inspect or restore the wallet beside the chain")
    wallet.add_argument(
        "--show",
        action="store_true",
        help="confirm where the phrase is stored (it is deliberately never printed to stdout)",
    )
    wallet.add_argument("--restore", metavar="PHRASE", help="install a recovery phrase")
    wallet.add_argument("--force", action="store_true", help="replace an existing wallet")
    wallet.set_defaults(func=command_wallet)

    gui = sub.add_parser("gui", help="open the browser GUI")
    gui.set_defaults(func=command_gui)
    return parser


def main(argv: list[str] | None = None) -> int:
    # Parse first: --help and --version must exit without the banner.
    args = build_parser().parse_args(argv)
    _print_banner()
    try:
        prover.set_backend(args.backend)
    except prover.ProverUnavailable as error:
        raise SystemExit(f"cannot use the {args.backend} backend: {error}") from None
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
