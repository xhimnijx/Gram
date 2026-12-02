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
    python -m radix_testnet.cli replace --id TXID --cancel --fee 25
    python -m radix_testnet.cli replace --id TXID --to rtx1... --amount 100 --fee 25
    python -m radix_testnet.cli fees
    python -m radix_testnet.cli label [TXID [TEXT] | --clear TXID]

Every RPC action has a command here; `docs/CLI.md` is the mapping and the `--json` flag
prints the raw reply for scripts. Everything prints the TESTNET banner, because the one
thing this must never be mistaken for is a currency.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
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
    """One RPC call. With a token configured this speaks the versioned contract (PLAN A-1):
    the `/api/...` path is rewritten to `/rpc/v1/...` and the token travels in the
    `Authorization` header -- never in the URL."""
    token = _token()
    if token is not None:
        url = _versioned_url(url)
        _refuse_cleartext_token(url)
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"} if data else {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method="POST" if data else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            body = json.loads(error.read())
            message = body.get("error", str(error)) if isinstance(body, dict) else str(error)
            # `/rpc/v1` errors are `{"error": {"code", "message"}}`; the legacy surface's are
            # `{"error": "message"}`. Print the sentence either way.
            if isinstance(message, dict):
                message = message.get("message", str(error))
        except Exception:  # noqa: BLE001
            message = str(error)
        raise SystemExit(f"refused: {message}") from None
    except urllib.error.URLError:
        raise SystemExit(f"no node at {url} -- start one with: node") from None


def _print_banner() -> None:
    print(TESTNET_BANNER)
    print()


def _faucet_request(url: str, payload: dict | None = None) -> dict:
    """One call to the testnet faucet route (PLAN A-6).

    Deliberately NOT `_request`: the faucet is the one route a remote developer must be able to
    call without the node's bearer token, so this never rewrites `/api/faucet` to `/rpc/v1` and
    never attaches the token -- the token authorises the node's whole wallet, which is not what
    a coin request should carry. The faucet's own limits are the access control.
    """
    target = url.rstrip("/") + "/api/faucet"
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        target,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data is not None else "GET",
    )
    try:
        # Generous: a payout builds a real proof (~0.5-2 s Rust, 1-2 minutes Python) and then
        # usually mines the block that confirms it.
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            body = json.loads(error.read())
            detail = body.get("error", str(error)) if isinstance(body, dict) else str(error)
            if isinstance(detail, dict):
                detail = detail.get("message", str(error))
        except Exception:  # noqa: BLE001 - a non-JSON refusal is still a refusal
            detail = str(error)
        raise SystemExit(f"refused: {detail}") from None
    except urllib.error.URLError:
        raise SystemExit(f"no node at {url} -- start one with: node") from None


def command_faucet(args: argparse.Namespace) -> int:
    """`faucet` -- show the node's testnet faucet, or ask it for coins.

    `POST /api/faucet` takes one address and returns a real payment. Without `--to` this prints
    the policy, the budget and the source, so a developer learns the limits before asking and an
    operator can see why a request was refused.
    """
    if args.to:
        receipt = _faucet_request(args.url, {"address": args.to})
        if args.json:
            print(json.dumps(receipt, indent=2, sort_keys=True))
            return 0
        print(
            f"paid {receipt['amount']} atoms (fee {receipt['fee']}) to {receipt['address']}"
        )
        print(f"txid        {receipt['txid']}")
        if receipt.get("confirmed"):
            print(
                f"confirmed   block {receipt['height']} "
                f"({receipt['confirmations']} confirmation(s))"
            )
        else:
            print("pending     mine a block with `mine`, then check `history`")
        print("TESTNET ONLY - no value, and the amount is public on chain")
        return 0
    status = _faucet_request(args.url)
    if args.json:
        print(json.dumps(status, indent=2, sort_keys=True))
        return 0
    policy = status["policy"]
    budget = status["budget"]
    source = status["source"]
    print(f"faucet        ENABLED - {status['network']} only, TESTNET - NO VALUE")
    print(f"route         {status['route']}")
    print(f"request       {status['request']}")
    print(f"payout        {policy['payout_atoms']} atoms, fee {policy['fee_atoms']}")
    print(
        f"budget        {budget['remaining_in_window_atoms']} of {policy['budget_atoms']} "
        f"atoms left in this {policy['budget_window_seconds']} s window"
    )
    print(f"per IP        {policy['per_ip_requests']} request(s) per {policy['per_ip_window_seconds']} s")
    print(
        f"source        {source['kind']} {source['short']}, balance {source['balance_atoms']} "
        f"atoms ({source['balance_note']})"
    )
    print(f"already paid  {budget['total_spent_atoms']} atoms in total")
    print("ask for one:  faucet --to <rtxm1... full meta-address>")
    return 0


# ------------------------------------------------------- PLAN A-1 (versioned RPC)

#: The environment variable the node reads for an ephemeral bearer token. It must match
#: `radix_testnet.node.RPC_TOKEN_ENV` (a test pins the two together). Spelled as a literal here
#: so a legacy command does not import the whole node module just to read a variable name.
RPC_TOKEN_ENV = "RADIX_RPC_TOKEN"

_TOKEN_FILE: Path | None = None
_TOKEN: str | None = None
_TOKEN_RESOLVED = False


def _read_token_file(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise SystemExit(f"cannot read the RPC token file {path}: {error}") from None
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        from .node import rpc_token_problem

        problem = rpc_token_problem(candidate)
        if problem is not None:
            raise SystemExit(f"the RPC token file {path} is not usable: {problem}")
        return candidate
    raise SystemExit(f"the RPC token file {path} is empty; it must hold one token")


def _token() -> str | None:
    """The bearer token for this invocation, or None for the legacy loopback behaviour."""
    global _TOKEN, _TOKEN_RESOLVED
    if _TOKEN_RESOLVED:
        return _TOKEN
    _TOKEN_RESOLVED = True
    if _TOKEN_FILE is not None:
        _TOKEN = _read_token_file(Path(_TOKEN_FILE))
        return _TOKEN
    value = os.environ.get(RPC_TOKEN_ENV)
    if value and value.strip():
        _TOKEN = value.strip()
    return _TOKEN


def _versioned_url(url: str) -> str:
    """`.../api/status` -> `.../rpc/v1/status`; every other URL is returned unchanged."""
    parts = urllib.parse.urlsplit(url)
    if "/api/" not in parts.path:
        return url
    path = parts.path.replace("/api/", "/rpc/v1/", 1)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, path, parts.query, parts.fragment)
    )


def _refuse_cleartext_token(url: str) -> None:
    """A bearer token must not travel in the clear to another machine (PLAN A-1)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http":
        return
    from .node import is_loopback_bind

    if is_loopback_bind(parts.hostname or ""):
        return
    raise SystemExit(
        f"refusing to send the bearer token to {parts.hostname} over cleartext HTTP. The "
        "token authorises spending from this node's wallet, so a non-loopback node needs "
        "https:// (see docs/RPC.md section 5) or a loopback/SSH tunnel."
    )


def _paged_url(
    args: argparse.Namespace, legacy_path: str, limit: int, cursor: str | None
) -> str:
    """The URL for a list command: the legacy `/api` surface is not paginated; `/rpc/v1` is."""
    if _token() is None:
        if cursor is not None:
            raise SystemExit(
                "--cursor needs a bearer token: the unversioned /api surface is not paginated. "
                "Pass --token-file (or set " + RPC_TOKEN_ENV + ") to use the /rpc/v1 contract."
            )
        return args.url + legacy_path
    from .node import RPC_MAX_LIMIT

    params = {"limit": str(limit if limit > 0 else RPC_MAX_LIMIT)}
    if cursor is not None:
        params["cursor"] = cursor
    return args.url + legacy_path + "?" + urllib.parse.urlencode(params)


def _print_next_page(payload: dict) -> None:
    """Say how to continue when a paginated reply has another page (PLAN A-1)."""
    page = payload.get("page") if isinstance(payload, dict) else None
    cursor = page.get("next_cursor") if isinstance(page, dict) else None
    if cursor:
        print(f"more pages: --cursor {cursor}")


def command_node(args: argparse.Namespace) -> int:
    from .node import WALLET_KEYSTORE_FILE, Node, serve

    # --data-dir is a top-level option, so it has to be honoured here or a systemd
    # unit would silently write to the default directory instead of the one it names.
    needs_node = bool(args.data_dir or args.peer or args.wallet_passphrase_file)
    node = (
        Node(
            data_dir=args.data_dir,
            peers=args.peer,
            wallet_passphrase_file=args.wallet_passphrase_file,
        )
        if needs_node
        else None
    )
    if node is not None and node.wallet_created:
        # Never print the phrase: this stdout is the systemd journal in the shipped deployment
        # (deploy/radix-node.service), and a phrase in a journal is a wallet key in every log
        # shipper and every journal reader's copy (AUDIT-3 M-2). Fingerprint + file path only.
        # PLAN W-3: the wallet on disk is an encrypted keystore, not a plaintext phrase file.
        print("NEW WALLET - the recovery phrase is NOT printed here and is NOT stored in plain text.")
        print(f"It is encrypted in {node.data_dir / WALLET_KEYSTORE_FILE}; the passphrase is")
        print("required to unlock it and is not stored anywhere. Back up that file AND remember")
        print("the passphrase separately: either one alone cannot restore the wallet.")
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
    # PLAN W-8: the fee policy is a property of the chain, reported rather than implied. It is a
    # flat minimum with no market, so saying so here is more useful than a fake "recommended" rate.
    fees = status.get("fees")
    if fees is not None:
        print(
            f"fee policy    minimum {fees['minimum_fee_atoms']} atom(s), no fee market "
            "(paying more buys no priority; see `fees`)"
        )
    # PLAN A-2: the node reports whether it can sign at all. A CLI user pointed at a node
    # bound to a network address should see this here, not only when `send` is refused.
    send_policy = status.get("rpc", {}).get("send")
    if send_policy is not None:
        if send_policy["enabled"]:
            print("send          enabled")
        else:
            # `/rpc/v1/status` says why in `short` (no bearer token configured); the legacy
            # `/api/status` reply has no such field, so the A-2 wording is kept exactly.
            reason = send_policy.get("short") or "node is not bound to loopback"
            print(f"send          DISABLED ({reason})")
    replace_policy = status.get("rpc", {}).get("replace")
    if replace_policy is not None and not replace_policy.get("enabled", True):
        reason = replace_policy.get("short") or "node is not bound to loopback"
        print(f"replace       DISABLED ({reason})")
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
    payload = _request(_paged_url(args, "/api/blocks", args.limit, args.cursor))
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
    _print_next_page(payload)
    return 0


def command_mempool(args: argparse.Namespace) -> int:
    """`GET /api/mempool`: transactions waiting for a block."""
    payload = _request(_paged_url(args, "/api/mempool", args.limit, args.cursor))
    entries = payload["mempool"]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if args.limit > 0:
        entries = entries[: args.limit]
    if not entries:
        print("mempool is empty")
        return 0
    for entry in entries:
        # W-8: a pending transaction can be replaced (or cancelled) with `replace --id <id>` while
        # it is still anchored to the tip. Saying so, and saying the minimum replacement fee, is
        # the part of the "stuck transaction" UX the CLI can offer without asking the node twice.
        replaceable = entry.get("replaceable")
        if replaceable is True:
            hint = f"  replaceable (fee above {entry['fee']})"
        elif replaceable is False:
            hint = "  not replaceable (re-create it)"
        else:  # a node that predates W-8
            hint = ""
        print(
            f"{entry['id']}  fee {entry['fee']}  value {entry['value']}  "
            f"outputs {entry['outputs']}{hint}"
        )
    _print_next_page(payload)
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
    payload = _request(_paged_url(args, "/api/history", args.limit, args.cursor))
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
        # W-8: a saved label is shown beside the transaction, and a pending one says whether it
        # can still be replaced. `--label`/`label` writes these; `confirmations` is how deep a
        # confirmed transaction is buried.
        notes = []
        label = entry.get("label")
        if label:
            notes.append(f"[{label}]")
        if entry["status"] == "confirmed" and entry.get("confirmations") is not None:
            notes.append(f"{entry['confirmations']} conf")
        elif entry["status"] == "pending":
            if entry.get("replaceable") is True:
                notes.append("replaceable")
            elif entry.get("replaceable") is False:
                notes.append("not replaceable")
        suffix = ("  " + "  ".join(notes)) if notes else ""
        print(
            f"{entry['status']:<9}  {entry['id']}  block {height:>5}  "
            f"value {entry['value']}  fee {entry['fee']}{suffix}"
        )
    hidden = len(entries) - len(shown)
    if hidden:
        print(f"... {hidden} older transaction(s); --limit 0 shows all")
    _print_next_page(payload)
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


def _read_wire_transaction(path) -> dict:
    """Read a `spend_to_wire` JSON object from `path`, or from standard input for `-`."""
    if str(path) == "-":
        text = sys.stdin.read()
        source = "standard input"
    else:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise SystemExit(f"cannot read {path}: {error}") from None
        source = str(path)
    try:
        wire = json.loads(text)
    except json.JSONDecodeError as error:
        raise SystemExit(f"{source} is not JSON: {error}") from None
    if not isinstance(wire, dict):
        raise SystemExit(f"{source} must contain the JSON object `spend_to_wire` produces")
    return wire


def command_replace(args: argparse.Namespace) -> int:
    """`POST /api/replace`: replace a stuck pending transaction, or cancel it (PLAN W-8).

    Three forms, exactly one of which the arguments select:

    * `--tx FILE` -- the replacement was built and signed by another wallet; the node verifies it
      and evicts the old transaction. This is the only form that does not make this node sign.
    * `--cancel` -- spend the note back to this wallet, less the higher fee. This is what
      "cancel" means here: a pending transaction cannot be retracted, only superseded.
    * `--to ADDRESS --amount N` -- pay a different recipient/amount with the same note.

    The replacement must pay a fee strictly above the original's, which the node enforces.
    """
    if args.tx is not None:
        if args.cancel or args.to is not None or args.amount is not None:
            raise SystemExit(
                "pass either --tx (an already-built replacement) or the fields to build one, "
                "not both"
            )
        payload = {"id": args.id, "tx": _read_wire_transaction(args.tx)}
    else:
        if args.fee is None:
            raise SystemExit(
                "--fee is required: a replacement must pay strictly more than the pending "
                "transaction, and without it there is nothing to replace"
            )
        if args.cancel:
            if args.to is not None or args.amount is not None:
                raise SystemExit(
                    "a cancellation pays the note back to this wallet; do not pass --to/--amount"
                )
            payload = {"id": args.id, "cancel": True, "fee": args.fee}
        else:
            if args.to is None or args.amount is None:
                raise SystemExit("pass --to and --amount, or --cancel, or --tx FILE")
            payload = {
                "id": args.id,
                "to": args.to,
                "amount": args.amount,
                "fee": args.fee,
            }
        if not args.json:
            print(
                "signing a real tagged ring signature over 1024 members; this takes 1-2 minutes"
            )
    result = _request(args.url + "/api/replace", payload)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    action = "cancellation" if args.cancel else "replacement"
    print(
        f"submitted {action} {result['id']} (fee {result['fee']}), "
        f"replacing {result['replaced']}"
    )
    print("mine it with: mine")
    return 0


def command_fees(args: argparse.Namespace) -> int:
    """What this chain actually does about fees (PLAN W-8).

    There is no fee market to estimate. Every pending transaction is included in the next block
    this node mines and ordered by transaction id, so the honest report is the flat minimum plus
    the sentence that paying more buys nothing -- not an invented "recommended" rate.
    """
    status = _request(args.url + "/api/status")
    fees = status.get("fees")
    if fees is None:
        raise SystemExit(
            "this node does not report a fee policy; it is older than PLAN W-8. The fee is the "
            "chain's MIN_FEE_ATOMS constant, not a market"
        )
    if args.json:
        print(json.dumps(fees, indent=2, sort_keys=True))
        return 0
    mempool = fees["mempool"]
    replacement = fees["replacement"]
    print(f"market        {'yes' if fees['market'] else 'no: a flat minimum, not a fee market'}")
    print(
        f"minimum fee   {fees['minimum_fee_atoms']} atom(s) = "
        f"{fees['minimum_fee_atoms'] / max(1, fees['atoms_per_unit']):.2f} unit(s)"
    )
    print(
        f"recommended   {fees['recommended_fee_atoms']} atom(s); paying more buys nothing here"
    )
    print(f"inclusion     {fees['inclusion']}")
    print(f"ordering      {fees['ordering']}")
    print(
        f"mempool       {mempool['size']}/{mempool['maximum']}; {mempool['eviction']}"
    )
    print(f"replacement   {replacement['requires']}")
    print(f"why           {replacement['why']}")
    print(f"cancel        {replacement['cancel']}")
    return 0


def _transaction_ids_from_node(url: str) -> list[str]:
    """The full transaction ids this node knows, pending first, for prefix resolution.

    `/api/history` already lists both pending and confirmed; `/api/mempool` is read too because
    the legacy history reply is capped at 50 entries and a pending transaction must remain
    nameable while it exists.
    """
    identifiers: list[str] = []
    for path in ("/api/mempool", "/api/history"):
        try:
            payload = _request(url + path)
        except SystemExit:
            continue
        if path.endswith("mempool"):
            entries = payload.get("mempool", [])
        else:
            entries = payload.get("history", [])
        for entry in entries:
            txid = entry.get("txid")
            if isinstance(txid, str) and txid:
                identifiers.append(txid)
    return identifiers


def _resolve_transaction_id(url: str, text: str) -> str:
    """Resolve a full transaction id, or a unique prefix of one the node reported."""
    candidate = str(text).strip().lower()
    if len(candidate) == 64:
        try:
            bytes.fromhex(candidate)
        except ValueError:
            raise SystemExit("a transaction id may contain hex characters only") from None
        return candidate
    if len(candidate) < 16:
        raise SystemExit(
            "a transaction id needs at least 16 hex characters; `history` prints 16 and a full "
            "id is 64"
        )
    try:
        bytes.fromhex(candidate)
    except ValueError:
        raise SystemExit("a transaction id may contain hex characters only") from None
    matches = sorted(
        {
            identifier
            for identifier in _transaction_ids_from_node(url)
            if identifier.startswith(candidate)
        }
    )
    if not matches:
        raise SystemExit(
            f"no transaction id this node reports starts with {candidate}; run `history` to see "
            "the ids it knows"
        )
    if len(matches) > 1:
        raise SystemExit(
            f"{candidate} matches {len(matches)} transactions; pass more characters, or the full id"
        )
    return matches[0]


def command_label(args: argparse.Namespace) -> int:
    """Name a transaction, list the names, or clear one (PLAN W-8).

    Labels are stored in the node's `settings.json` under `tx_labels`, keyed by the FULL
    transaction id, so they survive a restart and `history` can look one up. The id may be given
    in the same 16-character short form `history` prints, which is resolved against what the node
    reports; a prefix matching more than one transaction is refused rather than guessed.
    """
    settings = _request(args.url + "/api/settings").get("settings", {})
    labels = settings.get("tx_labels")
    labels = dict(labels) if isinstance(labels, dict) else {}
    if args.txid is None:
        if args.clear:
            raise SystemExit("pass a transaction id with --clear")
        if args.text is not None:
            raise SystemExit("pass a transaction id as well as the label text")
        if args.json:
            print(json.dumps({"tx_labels": labels}, indent=2, sort_keys=True))
            return 0
        if not labels:
            print("no transaction labels")
            return 0
        for txid, label in sorted(labels.items()):
            print(f"{txid[:16]}  {label}")
        return 0
    full = _resolve_transaction_id(args.url, args.txid)
    if args.clear:
        if full not in labels:
            raise SystemExit(f"no label is saved for {full[:16]}")
        del labels[full]
        saved = False
    else:
        if not args.text:
            raise SystemExit("a label cannot be empty; use --clear to remove one")
        labels[full] = args.text[:80]
        saved = True
    stored = _request(args.url + "/api/settings", {"tx_labels": labels})
    labels = stored.get("settings", {}).get("tx_labels", labels)
    if args.json:
        print(json.dumps({"tx_labels": labels}, indent=2, sort_keys=True))
        return 0
    if saved:
        print(f"labelled {full[:16]} as {labels.get(full, args.text)}")
    else:
        print(f"removed the label from {full[:16]}")
    return 0


def _wallet_from_text(text: str, parameters):
    """Build a `Wallet` from canonical wallet text, honouring its derivation version."""
    from . import mnemonic as M
    from .wallet import Wallet

    phrase, version = M.split_wallet_file(text)
    return Wallet.from_mnemonic(phrase, parameters, version or M.DERIVATION_VERSION)


def command_wallet(args: argparse.Namespace) -> int:
    """Inspect, migrate or restore the wallet stored beside the chain.

    The phrase lives on the machine running the node, not behind the HTTP API, so this command
    reads the data directory directly rather than talking to a node.

    PLAN W-3: the on-disk wallet is `wallet.keystore`, encrypted under an operator passphrase.
    A pre-W-3 plaintext `wallet.mnemonic` is still readable by this command (with a warning) and
    can be converted with `--encrypt`; the node also converts it automatically on its next start.
    """
    from . import mnemonic as M
    from . import params as P
    from . import store
    from .node import StateError, resolve_wallet_passphrase
    from .wallet import (
        ACCOUNTS,
        GAP_LIMIT,
        KEYSTORE_FILE,
        LEGACY_PHRASE_FILE,
        KeystoreError,
        Wallet,
        WalletError,
        chain_expects_notes,
        migrate_plaintext_wallet,
        preflight_restore,
        read_plaintext_wallet,
        read_wallet_keystore,
        remove_plaintext_wallet,
        write_wallet_keystore,
    )

    data_dir = args.data_dir or store.default_data_dir()
    keystore = data_dir / KEYSTORE_FILE
    legacy = data_dir / LEGACY_PHRASE_FILE
    parameters = P.parameters()

    def password(confirm: bool, action: str) -> bytes:
        try:
            return resolve_wallet_passphrase(
                passphrase_file=args.wallet_passphrase_file,
                confirm=confirm,
                action=action,
            )[0]
        except StateError as error:
            raise SystemExit(str(error)) from None

    if args.plan is not None and (args.restore or args.encrypt):
        raise SystemExit(
            "--plan inspects the wallet that is already here; it cannot be combined with "
            "--restore or --encrypt"
        )

    if args.plan is not None:
        # PLAN W-1: show what a spend of this amount would spend, without signing anything.
        # Coin selection is deterministic, so the plan is the transaction that would be built
        # (ring decoys differ). This reads the data directory directly, like `--rescan`: no node
        # and no proof are involved, so an unusable plan is a fast refusal rather than 1-2
        # minutes of proving followed by a failed send.
        state_file = data_dir / store.STATE_FILE
        if not state_file.exists():
            raise SystemExit(
                f"no chain at {state_file}: start the node once so there are notes to select from"
            )
        try:
            chain = store.load_chain(data_dir, parameters, None)
        except (OSError, ValueError) as error:
            raise SystemExit(f"cannot read {state_file}: {error}") from None
        if chain is None:  # pragma: no cover - the existence check above already refused
            raise SystemExit(f"no chain at {state_file}")
        if keystore.exists():
            wallet_text = read_wallet_keystore(
                data_dir, password(False, "unlock the wallet to plan a spend")
            )
        elif legacy.exists():
            wallet_text = read_plaintext_wallet(data_dir)
        else:
            raise SystemExit(
                f"no wallet at {keystore}. Start the node once to create one, or restore an "
                'existing phrase with: wallet --restore "word1 word2 ..."'
            )
        wallet = _wallet_from_text(wallet_text, parameters)
        wallet.scan(chain)
        try:
            selection = wallet.select_notes(args.plan, args.fee)
        except WalletError as error:
            raise SystemExit(str(error)) from None
        from .chain import max_inputs as chain_max_inputs

        limit = chain_max_inputs(parameters)
        spendable = wallet._spendable_notes()
        if args.json:
            import json

            print(
                json.dumps(
                    {
                        "amount": args.plan,
                        "fee": args.fee,
                        "input_limit": limit,
                        "inputs": [
                            {"value": note.value, "account": note.account, "order": note.order}
                            for note in selection.notes
                        ],
                        "total_in": selection.total_in,
                        "change": selection.change,
                        "spendable_notes": len(spendable),
                        "balance": wallet.balance,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        print(f"plan         {selection.describe()}")
        for note in selection.notes:
            print(
                f"  input      {note.value:>10} atoms  account {note.account}  "
                f"chain order {note.order}"
            )
        print(
            f"spendable    {wallet.balance} atoms over {len(spendable)} note(s); selectable "
            f"in one transaction: {limit} input(s)"
        )
        print("             nothing was signed; ring decoys are chosen at build time")
        return 0

    if args.restore:
        if (keystore.exists() or legacy.exists()) and not args.force:
            where = keystore if keystore.exists() else legacy
            raise SystemExit(
                f"a wallet already exists at {where}; pass --force to replace it "
                "(which loses the old one)"
            )
        if (data_dir / store.STATE_FILE).exists() and not args.force:
            raise SystemExit(
                "a chain exists here, so replacing the wallet would orphan its outputs; "
                "pass --force only if that is what you mean"
            )

        # Load the chain so the preflight can report what the restored wallet would own. A chain
        # that cannot be read is not fatal -- the wallet can still be restored -- but the preflight
        # must know it could not scan, rather than assume there is nothing to find.
        chain = None
        state_file = data_dir / store.STATE_FILE
        if state_file.exists():
            try:
                chain = store.load_chain(data_dir, parameters, None)
            except (OSError, ValueError) as error:
                raise SystemExit(
                    f"cannot read {state_file} for the restore scan ({error}). "
                    "The wallet file was NOT changed. Fix or restore the chain file first: a restore "
                    "without its scan cannot tell you whether the phrase owns anything."
                ) from None

        # The existing wallet, if it can be read. Unreadable-but-present is reported as such: it
        # cannot be compared, and saying so is the point.
        existing_text = None
        existing_present = keystore.exists() or legacy.exists()
        if keystore.exists():
            try:
                existing_text = read_wallet_keystore(data_dir, password(False, "read the existing wallet"))
            except (KeystoreError, OSError, SystemExit):
                existing_text = None
        elif legacy.exists():
            try:
                existing_text = read_plaintext_wallet(data_dir)
            except (KeystoreError, OSError):
                existing_text = None

        try:
            preflight = preflight_restore(
                args.restore,
                parameters,
                version=args.derivation_version,
                existing_phrase=existing_text,
                existing_present=existing_present,
                chain=chain,
                gap_limit=args.gap if args.gap is not None else GAP_LIMIT,
                accounts=args.accounts if args.accounts is not None else ACCOUNTS,
            )
        except M.DerivationVersionError as error:
            raise SystemExit(str(error)) from None
        except M.MnemonicError as error:
            raise SystemExit(f"that phrase is not valid: {error}") from None
        except WalletError as error:
            raise SystemExit(str(error)) from None

        # NOTHING HAS BEEN WRITTEN UP TO THIS POINT. A wrong phrase on an existing chain is refused
        # here, naming both fingerprints, rather than silently replacing a wallet whose notes then
        # become unspendable -- which is what the runbooks recorded it doing.
        try:
            preflight.assert_restore_confirmed(replace_wallet=args.replace_wallet)
        except WalletError as error:
            raise SystemExit(str(error)) from None

        cleaned = preflight.phrase
        passphrase = password(True, "replace the wallet")
        wallet_text = M.format_wallet_file(cleaned, preflight.version)
        try:
            write_wallet_keystore(data_dir, wallet_text, passphrase, replace=True)
        except (KeystoreError, OSError) as error:
            raise SystemExit(f"the encrypted wallet could not be written: {error}") from None
        # The keystore has been written and verified; only now drop an old plaintext copy of a
        # wallet this command is explicitly replacing.
        if legacy.exists():
            try:
                remove_plaintext_wallet(data_dir)
            except KeystoreError as error:
                raise SystemExit(str(error)) from None
        wallet = Wallet.from_mnemonic(cleaned, parameters, version=preflight.version)
        print(f"restored wallet {wallet.fingerprint} to {keystore} (encrypted)")
        for line in preflight.report_lines():
            print(line)
        if args.replace_wallet:
            for reason in preflight.confirmation_reasons():
                print(f"WARNING: {reason}")
        if preflight.scan_found_nothing_but_chain_has_notes:
            print()
            print("THE RESTORE FOUND NO NOTES ON A CHAIN THAT HAS NOTES. This is NOT a verified")
            print("restore: either the phrase is wrong, or this chain is not the one this wallet")
            print("was paid on. The wallet file HAS been replaced; do not send funds to it until")
            print("you understand which.")
            return 1
        return 0

    if args.encrypt:
        if keystore.exists():
            raise SystemExit(
                f"the wallet at {keystore} is already encrypted; nothing to do"
            )
        if not legacy.exists():
            raise SystemExit(f"no plaintext wallet to encrypt at {legacy}")
        passphrase = password(True, "encrypt the plaintext wallet")
        try:
            migrate_plaintext_wallet(data_dir, passphrase)
        except (KeystoreError, OSError) as error:
            raise SystemExit(str(error)) from None
        print(f"encrypted the wallet into {keystore}")
        print(f"removed the plaintext wallet {legacy}")
        return 0

    if keystore.exists():
        passphrase = password(False, "unlock the encrypted wallet")
        try:
            wallet_text = read_wallet_keystore(data_dir, passphrase)
        except (KeystoreError, OSError) as error:
            raise SystemExit(f"cannot unlock {keystore}: {error}") from None
        wallet = _wallet_from_text(wallet_text, parameters)
        print(f"fingerprint  {wallet.fingerprint}")
        print(f"file         {keystore} (encrypted)")
        print(f"accounts     {len(wallet.accounts)}")
        # The phrase is never printed, not even with --show: under the shipped systemd unit this
        # stdout is the journal, and a phrase in a journal is a wallet key in every log shipper
        # and every journal reader's copy (AUDIT-3 M-2). The passphrase is not stored on disk.
        print("passphrase   required and not stored: without it this file cannot be unlocked")
        print("phrase       never printed: stdout may be recorded")
        if args.show:
            print()
            print("The phrase is NOT printed to stdout, even with --show, because stdout may be a log.")
            print("The wallet is encrypted in the file above; back up that file AND the passphrase,")
            print("separately. WARNING: anyone who has both owns the wallet.")
        return 0

    if legacy.exists():
        # Not migrated yet: readable (with the warning), but W-3's point is that it should not
        # stay this way. The node converts it on its next start; --encrypt does it now.
        try:
            wallet_text = read_plaintext_wallet(data_dir)
        except KeystoreError as error:
            raise SystemExit(str(error)) from None
        wallet = _wallet_from_text(wallet_text, parameters)
        print("WARNING: this wallet is still PLAINTEXT. Encrypt it with: wallet --encrypt")
        print(f"fingerprint  {wallet.fingerprint}")
        print(f"file         {legacy} (PLAINTEXT)")
        print(f"accounts     {len(wallet.accounts)}")
        print("phrase       never printed: stdout may be recorded")
        if args.show:
            print()
            print("The phrase is NOT printed to stdout, even with --show, because stdout may be a log.")
            print("WARNING: anyone who sees that plaintext file owns the wallet.")
        return 0

    raise SystemExit(
        f"no wallet at {keystore}. Start the node once to create one, or restore an "
        'existing phrase with: wallet --restore "word1 word2 ..."'
    )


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
        "--wallet-passphrase-file",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "file holding the wallet passphrase, for an unattended (automated testnet) run; "
            "LESS SAFE than the interactive prompt -- keep the file 0600 and off backups. "
            "See docs/RUNBOOKS.md (W-3); the env equivalent needs RADIX_TESTNET_UNATTENDED=1"
        ),
    )
    parser.add_argument(
        "--token-file",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "file holding the node's RPC bearer token (PLAN A-1). With it, every command uses "
            "the versioned /rpc/v1 contract and sends Authorization: Bearer. "
            f"RADIX_RPC_TOKEN in the environment works too; the flag wins. See docs/RPC.md"
        ),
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
    node.add_argument(
        "--wallet-passphrase-file",
        type=Path,
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="file holding the wallet passphrase for an unattended run (LESS SAFE; docs/RUNBOOKS.md W-3)",
    )
    node.set_defaults(func=command_node)

    status = sub.add_parser("status", help="chain and node status")
    status.set_defaults(func=command_status)

    address = sub.add_parser("address", help="the faucet address")
    address.set_defaults(func=command_address)

    faucet = sub.add_parser(
        "faucet",
        help="request testnet coins from the node's faucet, or show its policy (PLAN A-6)",
    )
    faucet.add_argument(
        "--to",
        default=None,
        metavar="ADDRESS",
        help=(
            "full rtxm1... meta-address to pay; without it, print the faucet's policy and "
            "budget. A payout is a real transaction and is usually confirmed by the time the "
            "command prints"
        ),
    )
    faucet.set_defaults(func=command_faucet)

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
    blocks.add_argument(
        "--cursor",
        default=None,
        metavar="CURSOR",
        help="page.next_cursor from a previous /rpc/v1 reply (needs --token-file)",
    )
    blocks.set_defaults(func=command_blocks)

    mempool = sub.add_parser("mempool", help="transactions waiting for a block")
    mempool.add_argument(
        "--limit", type=int, default=0, help="how many to show (0 = all; default all)"
    )
    mempool.add_argument(
        "--cursor",
        default=None,
        metavar="CURSOR",
        help="page.next_cursor from a previous /rpc/v1 reply (needs --token-file)",
    )
    mempool.set_defaults(func=command_mempool)

    accounts = sub.add_parser("accounts", help="wallet accounts, balances and addresses")
    accounts.add_argument("--full", action="store_true", help="print full addresses, not short forms")
    accounts.set_defaults(func=command_accounts)

    history = sub.add_parser("history", help="confirmed and pending transactions")
    history.add_argument("--limit", type=int, default=0, help="how many to show (0 = all; default all)")
    history.add_argument(
        "--cursor",
        default=None,
        metavar="CURSOR",
        help="page.next_cursor from a previous /rpc/v1 reply (needs --token-file)",
    )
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

    replace = sub.add_parser(
        "replace",
        help="replace a stuck pending transaction with a higher-fee one, or cancel it (PLAN W-8)",
    )
    replace.add_argument(
        "--id",
        required=True,
        metavar="TXID",
        help=(
            "pending transaction to replace: the full id, or the 16-character id `mempool` and "
            "`history` print"
        ),
    )
    replace.add_argument(
        "--fee",
        type=int,
        default=None,
        help=(
            "fee of the replacement; must be strictly higher than the pending transaction's "
            "(required unless --tx is used)"
        ),
    )
    replace.add_argument("--to", default=None, help="recipient for the replacement (with --amount)")
    replace.add_argument(
        "--amount", type=int, default=None, help="amount for the replacement (with --to)"
    )
    replace.add_argument(
        "--cancel",
        action="store_true",
        help=(
            "cancel: spend the note back to this wallet, less the higher fee. A pending "
            "transaction cannot be retracted, only superseded"
        ),
    )
    replace.add_argument(
        "--tx",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "already-built wire replacement (the object `spend_to_wire` produces), or - for "
            "standard input; the node verifies it and does not sign"
        ),
    )
    replace.set_defaults(func=command_replace)

    fees = sub.add_parser(
        "fees", help="what this chain does about fees: a flat minimum, not a market (PLAN W-8)"
    )
    fees.set_defaults(func=command_fees)

    label = sub.add_parser(
        "label", help="name a transaction, list the names, or clear one (PLAN W-8)"
    )
    label.add_argument(
        "txid",
        nargs="?",
        default=None,
        help="transaction id: the full id, or the 16-character id `history` prints",
    )
    label.add_argument("text", nargs="?", default=None, help="label text to save")
    label.add_argument(
        "--clear", action="store_true", help="remove the label saved on that transaction"
    )
    label.set_defaults(func=command_label)

    wallet = sub.add_parser(
        "wallet",
        help="inspect, encrypt or restore the wallet beside the chain (encrypted at rest)",
    )
    wallet.add_argument(
        "--show",
        action="store_true",
        help="confirm where the wallet is stored (the phrase is deliberately never printed)",
    )
    wallet.add_argument("--restore", metavar="PHRASE", help="install a recovery phrase")
    wallet.add_argument(
        "--force", action="store_true", help="replace an existing wallet"
    )
    wallet.add_argument(
        "--encrypt",
        "--migrate",
        dest="encrypt",
        action="store_true",
        help="encrypt a pre-W-3 plaintext wallet.mnemonic into wallet.keystore",
    )
    wallet.add_argument(
        "--replace-wallet",
        dest="replace_wallet",
        action="store_true",
        help="confirm replacing a wallet whose fingerprint differs; its notes become unspendable",
    )
    wallet.add_argument(
        "--rescan", action="store_true",
        help="scan the local chain for notes belonging to this wallet and report them",
    )
    wallet.add_argument(
        "--accounts", type=int, default=None, metavar="N",
        help="derive and scan at least N accounts (raises the gap limit)",
    )
    wallet.add_argument(
        "--gap", type=int, default=None, metavar="N",
        help="stop account discovery after N consecutive unused accounts (default 4)",
    )
    wallet.add_argument(
        "--plan",
        type=int,
        default=None,
        metavar="AMOUNT",
        help=(
            "dry-run coin selection for a spend of AMOUNT atoms: which notes would be spent, the "
            "change, and how many inputs one transaction may carry; signs nothing (PLAN W-1)"
        ),
    )
    wallet.add_argument(
        "--fee",
        type=int,
        default=10,
        metavar="ATOMS",
        help="fee for --plan (default 10)",
    )
    wallet.add_argument(
        "--derivation-version", dest="derivation_version", metavar="VERSION", default=None,
        help="derivation version of the phrase (default: what the wallet file records)",
    )
    wallet.add_argument(
        "--wallet-passphrase-file",
        type=Path,
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="file holding the wallet passphrase for an unattended run (LESS SAFE; docs/RUNBOOKS.md W-3)",
    )
    wallet.set_defaults(func=command_wallet)

    gui = sub.add_parser("gui", help="open the browser GUI")
    gui.set_defaults(func=command_gui)
    return parser


def main(argv: list[str] | None = None) -> int:
    # Parse first: --help and --version must exit without the banner.
    args = build_parser().parse_args(argv)
    # PLAN A-1: the token for this invocation. Reset it every call -- a test process invokes
    # main() many times, and a leaked token from one command would silently change the next.
    global _TOKEN_FILE, _TOKEN, _TOKEN_RESOLVED
    _TOKEN_FILE = getattr(args, "token_file", None)
    _TOKEN = None
    _TOKEN_RESOLVED = False
    _print_banner()
    try:
        prover.set_backend(args.backend)
    except prover.ProverUnavailable as error:
        raise SystemExit(f"cannot use the {args.backend} backend: {error}") from None
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
