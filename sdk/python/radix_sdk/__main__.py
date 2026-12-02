"""``python -m radix_sdk``: a small command-line client for ``/rpc/v1``.

This is a development and operations tool, not a replacement for the shipped CLI
(``docs/CLI.md``). It speaks only the versioned, authenticated contract, so most
commands need a token: ``--token-file`` or ``RADIX_RPC_TOKEN``. Its purpose is to
make the SDK checkable from a terminal -- a developer can see the same payloads
the typed methods return without writing a script first.

Exit codes: 0 success, 1 a refusal or transport failure, 2 usage error.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from typing import Any

from . import __version__
from .addresses import AddressFormatError, verify_address
from .client import RadixClient
from .errors import RadixError
from .flows import wait_for_confirmation


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return {key: _jsonable(item) for key, item in dataclasses.asdict(value).items()}
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    return value


def _print(value: Any, as_json: bool) -> None:
    if as_json:
        # `--json` promises the node's own reply, not this CLI's view of it. The
        # typed Status/Descriptor objects keep the decoded payload in `raw`, so a
        # script gets exactly the shape documented in docs/API-REFERENCE.md.
        raw = getattr(value, "raw", None) if dataclasses.is_dataclass(value) else None
        print(json.dumps(_jsonable(value if raw is None else raw), indent=2, sort_keys=True))
        return
    if dataclasses.is_dataclass(value):
        for key, item in dataclasses.asdict(value).items():
            if key in ("raw", "versions"):
                continue
            print(f"{key:14} {_jsonable(item)}")
        return
    print(json.dumps(_jsonable(value), indent=2, sort_keys=True))


def _token(args: argparse.Namespace) -> str | None:
    if args.token_file:
        with open(args.token_file, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    return line.strip()
        return None
    return os.environ.get("RADIX_RPC_TOKEN") or None


def _client(args: argparse.Namespace, *, allow_missing_token: bool = False) -> RadixClient:
    token = _token(args)
    if token is None and not allow_missing_token:
        raise SystemExit("usage error: pass --token-file PATH or set RADIX_RPC_TOKEN")
    return RadixClient(args.url, token, allow_insecure_cleartext=args.allow_insecure)


def _dispatch(client: RadixClient, args: argparse.Namespace) -> Any:
    command = args.command
    if command == "descriptor":
        return client.descriptor()
    if command == "status":
        return client.status()
    if command == "blocks":
        return client.blocks(args.limit, args.cursor)
    if command == "history":
        return client.history(args.limit, args.cursor)
    if command == "mempool":
        return client.mempool(args.limit, args.cursor)
    if command == "accounts":
        return client.accounts()
    if command == "addressbook":
        return client.addressbook()
    if command == "send":
        return client.send(args.to, args.amount, args.fee)
    if command == "mine":
        return client.mine()
    if command == "confirm":
        return wait_for_confirmation(
            client,
            args.transaction,
            timeout=args.timeout,
            interval=args.interval,
            auto_mine=args.auto_mine,
        )
    raise SystemExit(f"usage error: unknown command {command!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m radix_sdk",
        description="A small client for the Radix testnet /rpc/v1 contract.",
    )
    parser.add_argument("--url", default="http://127.0.0.1:8642")
    parser.add_argument("--token-file", default=None)
    parser.add_argument(
        "--allow-insecure",
        action="store_true",
        help="allow a bearer token over cleartext HTTP to a non-loopback host (off by default)",
    )
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--version", action="version", version=f"radix-sdk {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("descriptor", help="GET /rpc/v1 (the one route that needs no token)")
    sub.add_parser("status", help="GET /rpc/v1/status")
    for name, help_text in (
        ("blocks", "GET /rpc/v1/blocks"),
        ("history", "GET /rpc/v1/history"),
        ("mempool", "GET /rpc/v1/mempool"),
    ):
        page = sub.add_parser(name, help=help_text)
        page.add_argument("--limit", type=int, default=None)
        page.add_argument("--cursor", default=None)
    sub.add_parser("accounts", help="GET /rpc/v1/accounts")
    sub.add_parser("addressbook", help="GET /rpc/v1/addressbook")
    verify = sub.add_parser("verify-address", help="verify an address locally (no node call)")
    verify.add_argument("address")
    send = sub.add_parser("send", help="POST /rpc/v1/send: the NODE signs and submits")
    send.add_argument("--to", required=True)
    send.add_argument("--amount", type=int, required=True)
    send.add_argument("--fee", type=int, default=1)
    sub.add_parser("mine", help="POST /rpc/v1/mine")
    confirm = sub.add_parser("confirm", help="poll GET /rpc/v1/history until a transaction is mined")
    confirm.add_argument("transaction")
    confirm.add_argument("--timeout", type=float, default=120.0)
    confirm.add_argument("--interval", type=float, default=1.0)
    confirm.add_argument(
        "--auto-mine",
        action="store_true",
        help="call mine while waiting (a local node does not mine by itself)",
    )

    args = parser.parse_args(argv)
    if args.command == "verify-address":
        try:
            verified = verify_address(args.address)
        except AddressFormatError as error:
            print(f"invalid: {error}", file=sys.stderr)
            return 1
        _print(verified, args.as_json)
        return 0
    try:
        client = _client(args, allow_missing_token=args.command == "descriptor")
        _print(_dispatch(client, args), args.as_json)
        return 0
    except RadixError as error:
        print(f"refused: {error}", file=sys.stderr)
        if error.request_id:
            print(f"X-Request-Id: {error.request_id}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
