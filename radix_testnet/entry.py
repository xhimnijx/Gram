"""``gram`` -- the product entry point for the Gram testnet runtime.

This module is the one command surface a user is meant to meet. It does not
implement a chain, a wallet or a proof: every subcommand is a thin wrapper over
the runtime that already ships in this package (``radix_testnet.node``,
``radix_testnet.app``, ``radix_testnet.cli``, ``radix_testnet.miner``,
``radix_testnet.store``). The job here is the *product* layer:

* one place that knows the data directory, the network name and which prover is
  actually available on this machine;
* one honest ``doctor`` that says whether a first run can work before it fails
  halfway through;
* one ``config`` that shows the effective settings and can write the template;
* machine-readable ``--json`` output that is not polluted by a human banner;
* clean error messages and stable exit codes instead of a traceback.

Exit codes
----------
``0``  the command succeeded (and every required ``doctor`` check passed);
``1``  the command ran and failed for a runtime reason (no node, bad data dir,
       a refused wallet operation, a failed ``doctor`` check);
``2``  the invocation itself was wrong (unknown command/flag/network) or the
       requested prover backend is not built.

Delegation contract
-------------------
Where an existing command already exists, this module constructs the argv for it
and calls it. ``gram wallet`` forwards every option of
``python -m radix_testnet.cli wallet`` unchanged. The only integration detail is
that the legacy CLI prints its own banner to stdout *before* a command runs,
which would corrupt ``--json`` output, so the banner is disabled for the
delegated call and this module prints the product safety line itself.

Safety
------
This is a research prototype: no value, not audited, amounts are public. That
sentence is part of ``--help``, ``version``, ``doctor`` and ``config`` output and
is printed to stderr by the commands that touch a wallet or a node.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__

#: The name the installed console script uses.
PROG = "gram"

#: The safety line, verbatim. Kept here so no command can print a softer one.
SAFETY = "TESTNET — research prototype, no value, not audited, amounts public"

#: The environment variable the node reads for its network (mirrors
#: ``radix_testnet.node.NETWORK_ENV``; ``tests/test_entry.py`` pins the two).
NETWORK_ENV = "RADIX_NETWORK"

#: The networks the runtime knows. Mirrors ``node._KNOWN_NETWORKS``; a test pins
#: this set to the node's, so a rename cannot leave the product CLI advertising a
#: network name the node refuses.
KNOWN_NETWORKS = frozenset({"testnet", "devnet", "stagenet", "mainnet", "main"})

#: Where a node listens unless ``config.json`` says otherwise.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8642
DEFAULT_P2P_PORT = 8643

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

#: A debug escape hatch: with this set, an unexpected exception keeps its traceback.
DEBUG_ENV = "GRAM_DEBUG"


class EntryError(RuntimeError):
    """A product-level refusal with a message written for the operator."""


# --------------------------------------------------------------------------- parser


def _add_global_options(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    """The flags every subcommand accepts.

    ``suppress_defaults=True`` is used for the copies attached to subparsers: a
    subparser that supplied its own defaults would silently overwrite a value the
    user wrote *before* the subcommand (``gram --json status``). With SUPPRESS,
    the subparser only sets what was actually typed, so both positions work.
    """
    default = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS if suppress_defaults else False,
        help="print one JSON object on stdout instead of a human table (scripts)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=default,
        metavar="PATH",
        help="where the chain, wallet and config live (default: per-user data directory)",
    )
    parser.add_argument(
        "--network",
        default=default,
        metavar="NAME",
        help=(
            "network this node runs: testnet (default), devnet or stagenet. mainnet is "
            "accepted only when the launch gate is open, and it is not"
        ),
    )
    parser.add_argument(
        "--backend",
        default=default,
        choices=["auto", "python", "rust"],
        help=(
            "prover backend: 'auto' (default) uses the Rust port when it is built and current, "
            "otherwise the Python reference implementation"
        ),
    )
    parser.add_argument(
        "--token-file",
        type=Path,
        default=default,
        metavar="PATH",
        help=(
            "file holding the node's RPC bearer token (PLAN A-1); with it, client commands use "
            "the versioned /rpc/v1 contract. RADIX_RPC_TOKEN in the environment works too"
        ),
    )


def _globals_parent() -> argparse.ArgumentParser:
    """A parent parser for subcommands: global flags, no defaults, no help."""
    parent = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    _add_global_options(parent, suppress_defaults=True)
    return parent


def _build_parser() -> argparse.ArgumentParser:
    parent = _globals_parent()
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Gram testnet runtime: a private payment research prototype (no value, not audited). "
            "One command surface for the node, the miner, the wallet and diagnostics."
        ),
        epilog=(
            "commands:\n"
            "  node     run the node and (unless --no-browser) open the wallet\n"
            "  miner    mine the node's mempool into blocks (--once for one block)\n"
            "  wallet   inspect, restore or migrate the node's wallet\n"
            "           (every `python -m radix_testnet.cli wallet` option is accepted)\n"
            "  gui      open the wallet page of an already-running node\n"
            "  status   ask a running node for chain and wallet status\n"
            "  version  print the runtime and protocol versions\n"
            "  doctor   check this machine before a first run\n"
            "  config   show the effective configuration, or write the template (--init)\n"
            "\n"
            "global flags go before or after the command: --json, --data-dir PATH,\n"
            "--network NAME, --backend auto|python|rust, --token-file PATH.\n"
            "\n"
            "first coins:\n"
            "  the genesis allocation is burned, so a fresh wallet starts at zero. Start\n"
            "  `gram node`, then run `gram miner` in another terminal: on an empty mempool it\n"
            "  mines coinbase-only blocks (consensus-valid; testnet/devnet only) and the\n"
            "  reward becomes spendable after COINBASE_MATURITY=100 blocks. `gram node` prints\n"
            "  the same hint at startup, and `gram doctor` reports it.\n"
            "\n"
            f"{SAFETY}\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_global_options(parser, suppress_defaults=False)
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="command")

    node = sub.add_parser(
        "node",
        parents=[parent],
        help="run the node and open the wallet",
        description="Run the local node (HTTP API + peer listener) and open the wallet page.",
    )
    node.add_argument("--host", default=None, help=f"address to bind (default {DEFAULT_HOST})")
    node.add_argument("--port", type=int, default=None, help=f"HTTP API port (default {DEFAULT_PORT})")
    node.add_argument(
        "--no-browser",
        action="store_true",
        help="headless: do not open a wallet window or browser",
    )
    node.add_argument(
        "--window",
        choices=["app", "browser", "none"],
        default=None,
        help="how to show the wallet: app (default), browser, or none",
    )
    node.add_argument(
        "--wallet-passphrase-file",
        type=Path,
        default=None,
        metavar="PATH",
        help="file holding the wallet passphrase for an unattended run (LESS SAFE; docs/RUNBOOKS.md W-3)",
    )
    node.add_argument(
        "--p2p-port",
        type=int,
        default=None,
        metavar="PORT",
        help="peer listener port: a port, 0 for ephemeral, -1 to disable (default: config p2p_port)",
    )
    node.add_argument(
        "--peer",
        action="append",
        default=None,
        metavar="HOST:PORT",
        help="peer to sync from and push blocks to (repeatable)",
    )
    node.add_argument(
        "--print-phrase",
        action="store_true",
        help=(
            "on a fresh data directory, print the new wallet's recovery phrase once (the only "
            "backup; stdout may be logged, so use a terminal you control)"
        ),
    )
    node.add_argument(
        "--allow-genesis-wallet",
        action="store_true",
        help=(
            "testnet/devnet only: allow the repository-derived genesis wallet (PUBLIC phrase, no "
            "funds, no privacy); refused by default and never allowed on stagenet/mainnet"
        ),
    )
    node.add_argument(
        "--stop-after",
        type=float,
        default=None,
        metavar="SECONDS",
        help="test/supervisor hook: stop cleanly after SECONDS instead of waiting for a signal",
    )
    node.set_defaults(handler=_command_node)

    miner = sub.add_parser(
        "miner",
        parents=[parent],
        help="mine the node's mempool into blocks (and bootstrap the first coins)",
        description=(
            "Mine blocks by asking a running node to include its mempool. On an empty mempool "
            "the default is to mine a coinbase-only block, which is consensus-valid and is how "
            "a fresh wallet gets its first coins (testnet/devnet only; the node refuses "
            "allow-empty elsewhere). The coinbase reward is spendable after "
            "COINBASE_MATURITY=100 blocks. Use --no-empty for strict mempool-only mining."
        ),
    )
    miner.add_argument("--url", default=None, help="node URL (default from config: http://host:port)")
    miner.add_argument("--once", action="store_true", help="mine one block and exit")
    miner.add_argument("--interval", type=float, default=2.0, help="seconds between blocks with --watch")
    empty_group = miner.add_mutually_exclusive_group()
    empty_group.add_argument(
        "--allow-empty",
        dest="allow_empty",
        action="store_true",
        default=True,
        help=(
            "mine a coinbase-only block when the mempool is empty (default: on; testnet/devnet "
            "only -- the node refuses the flag on stagenet/mainnet)"
        ),
    )
    empty_group.add_argument(
        "--no-empty",
        dest="allow_empty",
        action="store_false",
        help="refuse to mine when the mempool is empty (strict mempool-only mining)",
    )
    miner.set_defaults(handler=_command_miner)

    wallet = sub.add_parser(
        "wallet",
        parents=[parent],
        add_help=False,
        help="inspect, restore or migrate the node wallet (passes every `cli wallet` option)",
        description=(
            "Inspect, restore, encrypt or plan with the wallet stored beside the chain. "
            "All options of `python -m radix_testnet.cli wallet` are accepted: try "
            "`gram wallet --help`."
        ),
    )
    wallet.set_defaults(handler=_command_wallet_placeholder)

    gui = sub.add_parser(
        "gui",
        parents=[parent],
        help="open the wallet page of an already-running node",
        description="Open the wallet page in an app window (default) or a browser.",
    )
    gui.add_argument("--url", default=None, help="node URL (default from config: http://host:port)")
    gui.add_argument(
        "--window",
        choices=["app", "browser", "none"],
        default=None,
        help="how to show the wallet: app (default), browser, or none",
    )
    gui.set_defaults(handler=_command_gui)

    status = sub.add_parser(
        "status",
        parents=[parent],
        help="ask a running node for chain and wallet status",
        description="Print the node's height, tip, mempool, faucet balance and parameters.",
    )
    status.add_argument("--url", default=None, help="node URL (default from config: http://host:port)")
    status.set_defaults(handler=_command_status)

    version = sub.add_parser(
        "version",
        parents=[parent],
        help="print the runtime and protocol versions",
        description="Print the versions of the runtime, the protocol and the proved statement.",
    )
    version.set_defaults(handler=_command_version)

    doctor = sub.add_parser(
        "doctor",
        parents=[parent],
        help="check this machine before a first run",
        description=(
            "Check the Python version, the installed runtime and its static assets, that the data "
            "directory is writable, whether the node ports are free, and which prover backend is "
            "available. Required checks decide the exit code; a port already in use is reported as "
            "a warning because a node may already be running."
        ),
    )
    doctor.add_argument("--host", default=None, help=f"address the node will bind (default {DEFAULT_HOST})")
    doctor.add_argument("--port", type=int, default=None, help=f"HTTP API port (default {DEFAULT_PORT})")
    doctor.set_defaults(handler=_command_doctor)

    config = sub.add_parser(
        "config",
        parents=[parent],
        help="show the effective configuration, or write the template",
        description=(
            "Show what the node would actually use: data directory, config file, network, backend, "
            "host/port, peer port, auto-mine and browser settings. --init writes the default "
            "config.json into the data directory."
        ),
    )
    config.add_argument(
        "--init",
        action="store_true",
        help="write the default config.json template into the data directory",
    )
    config.add_argument(
        "--force",
        action="store_true",
        help="with --init, overwrite an existing config.json",
    )
    config.set_defaults(handler=_command_config)

    return parser


# --------------------------------------------------------------------------- helpers


def _print_safety(stream=None) -> None:
    print(SAFETY, file=stream or sys.stderr)


def _json_print(payload) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _network_name(value: str | None) -> str:
    """Validate and normalize a network name before it reaches the node."""
    text = str(value if value is not None else os.environ.get(NETWORK_ENV) or "testnet").strip().lower()
    if text not in KNOWN_NETWORKS:
        allowed = ", ".join(sorted(KNOWN_NETWORKS))
        raise EntryError(f"unknown network {text!r}; expected one of: {allowed}")
    return text


def _short_reason(reason: str | None) -> str:
    """The first sentence of a diagnostic, for a one-line product message."""
    if not reason:
        return "not built"
    sentence = reason.split(". ", 1)[0].strip().rstrip(".")
    return sentence if len(sentence) <= 160 else sentence[:157] + "..."


def _backend_availability() -> tuple[bool, str | None]:
    """(rust_available, reason_it_is_not). Never raises: doctor must still report."""
    try:
        from . import rust_backend

        if rust_backend.available():
            return True, None
        reason = rust_backend.stale()
        if reason:
            return False, reason
        return False, "the Rust prover is not built (proof_rust/target/release)"
    except Exception as error:  # noqa: BLE001 - a broken optional component is a report, not a crash
        return False, f"the Rust prover could not be checked: {error}"


def _resolve_backend(requested: str | None, *, warn: bool = False) -> str:
    """``auto``/``None`` -> the best available; an explicit unavailable backend is refused.

    The refusal text is the runtime's own (``prover.set_backend``), not a second
    copy of the build instructions. The selected backend is only validated here;
    the delegated command selects it exactly as it always did.

    ``warn`` says the command is about to produce proofs. The fallback from Rust to
    the Python reference implementation is then announced on stderr with the reason:
    a user must not discover after a three-minute proof that the fast path was
    quietly unavailable.
    """
    rust_available, reason = _backend_availability()
    if requested in (None, "auto"):
        if not rust_available and warn:
            print(
                f"{PROG}: note: the Rust prover is unavailable ({reason}); using the Python "
                "reference prover -- proofs take minutes, and `gram doctor` explains the fast path",
                file=sys.stderr,
            )
        return "rust" if rust_available else "python"
    if requested == "rust" and not rust_available:
        from . import prover

        original = prover.BACKEND
        try:
            prover.set_backend("rust")
        except prover.ProverUnavailable as error:
            raise EntryError(str(error)) from None
        finally:
            prover.set_backend(original.value)
        return "rust"  # pragma: no cover - set_backend succeeded, so availability changed
    return requested


def _effective_data_dir(args: argparse.Namespace) -> Path:
    from . import store

    return Path(args.data_dir) if getattr(args, "data_dir", None) else store.default_data_dir()


def _node_url(args: argparse.Namespace) -> str:
    """The URL of the node a client command should talk to.

    ``--url`` wins. Otherwise it follows the data directory's own ``config.json``,
    because a node started from that directory binds the port recorded there --
    assuming 8642 would be wrong for any served or reconfigured deployment.
    """
    explicit = getattr(args, "url", None)
    if explicit:
        return str(explicit)
    from . import store

    config = store.load_config(_effective_data_dir(args))
    host = str(config.get("host") or DEFAULT_HOST)
    if host in {"0.0.0.0", "::", ""}:
        host = DEFAULT_HOST
    return f"http://{host}:{int(config.get('port') or DEFAULT_PORT)}"


def _probe_node(url: str) -> str | None:
    """A one-socket reachability check, or the sentence explaining it is not there.

    A TCP connect rather than an HTTP request: the API may require the bearer token
    (PLAN A-1), and a client command should report "no node" only when nothing is
    listening, not when this wrapper forgot the token.
    """
    import urllib.parse

    parsed = urllib.parse.urlsplit(url if "://" in url else f"http://{url}")
    host = parsed.hostname or DEFAULT_HOST
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=2.0):
            return None
    except OSError as error:
        return (
            f"no node is answering at {url} ({error.strerror or error}); "
            f"start one with `{PROG} node`, or pass --url"
        )


def _cli_prefix(args: argparse.Namespace, *, backend: str, url: str | None = None) -> list[str]:
    """The legacy CLI's global arguments, in the order its parser requires (before the command)."""
    prefix: list[str] = []
    if getattr(args, "json", False):
        prefix.append("--json")
    if getattr(args, "data_dir", None):
        prefix.extend(["--data-dir", str(args.data_dir)])
    if getattr(args, "token_file", None):
        prefix.extend(["--token-file", str(args.token_file)])
    if url is not None:
        prefix.extend(["--url", url])
    prefix.extend(["--backend", backend])
    return prefix


def _exit_code(error: SystemExit) -> int:
    """Turn a delegated ``SystemExit`` into a product exit code and a clean message."""
    code = error.code
    if code is None or code == 0:
        return EXIT_OK
    if isinstance(code, int):
        return code
    print(f"{PROG}: error: {code}", file=sys.stderr)
    return EXIT_FAILURE


def _call(function, argv):
    """Run a delegated entry point, converting its exit conventions to an int."""
    try:
        return int(function(argv) or 0)
    except SystemExit as error:
        return _exit_code(error)
    except KeyboardInterrupt:
        print(f"\n{PROG}: interrupted", file=sys.stderr)
        return 130
    except Exception as error:  # noqa: BLE001 - the product layer turns failures into messages
        if os.environ.get(DEBUG_ENV) == "1":
            raise
        print(f"{PROG}: error: {error}", file=sys.stderr)
        return EXIT_FAILURE


def _delegate_cli(prefix: list[str], argv: list[str]) -> int:
    """Call ``radix_testnet.cli.main`` with the legacy banner suppressed.

    The legacy CLI prints the testnet banner before dispatching. That is right for
    ``python -m radix_testnet.cli`` and wrong under ``gram --json``, where stdout
    must be the JSON document only. The product entry prints the safety line
    itself; the legacy banner is switched off for exactly the duration of the
    delegated call and restored afterwards, so the two entry points keep their
    own behaviour.
    """
    from . import cli

    original = getattr(cli, "_print_banner", None)
    if original is not None:
        cli._print_banner = lambda: None  # type: ignore[assignment]
    try:
        return _call(cli.main, [*prefix, *argv])
    finally:
        if original is not None:
            cli._print_banner = original  # type: ignore[assignment]


def _delegate_app(argv: list[str]) -> int:
    """Call the desktop/node launcher (the same entry point ``python -m radix_testnet`` uses)."""
    from .app import main as app_main

    return _call(app_main, argv)


def _read_config(args: argparse.Namespace) -> dict:
    from . import store

    return store.load_config(_effective_data_dir(args))


def _port_is_free(host: str, port: int) -> tuple[bool, str]:
    """Try to bind ``host:port`` once. Returns (free, detail).

    Deliberately no ``SO_REUSEADDR``: on Windows that option lets a second socket
    bind an address another process is already listening on, so a port probe that
    set it would always answer "free" -- exactly the false green a doctor exists
    to prevent. A plain bind fails while a node holds the port.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, port))
        return True, f"{host}:{port} free"
    except OSError as error:
        return False, f"{host}:{port} in use ({error.strerror or error})"
    finally:
        probe.close()


def _install_report() -> tuple[bool, str]:
    """Check the installed runtime is complete: importable, versioned and carrying its assets."""
    try:
        import importlib.metadata

        import radix_core  # noqa: F401
        import radix_testnet

        package_dir = Path(radix_testnet.__file__).resolve().parent
        static_dir = package_dir / "static"
        required_assets = ("index.html", "explorer.html")
        missing = [name for name in required_assets if not (static_dir / name).is_file()]
        if missing:
            return False, (
                f"static asset(s) missing from {static_dir}: {', '.join(missing)}; the wallet page "
                "would 404 (a wheel built without package-data)"
            )
        try:
            installed = importlib.metadata.version("radix-core")
        except importlib.metadata.PackageNotFoundError:
            installed = None
        if installed is not None and installed != __version__:
            return False, (
                f"installed distribution radix-core {installed} does not match runtime "
                f"version {__version__}; reinstall so the wheel and the package agree"
            )
        # The crypto parameters are derived from a seed; deriving them proves the
        # lattice runtime loaded rather than merely existing on disk.
        from . import params as P

        parameters = P.parameters()
        if not parameters.matrix or parameters.class_rows < 1:
            return False, "crypto parameters derived but do not describe the shipped statement"
        origin = "installed wheel" if installed is not None else "source checkout"
        return True, (
            f"radix-core {__version__} ({origin}); static wallet assets present; "
            f"parameters derive ({len(parameters.matrix)} matrix rows)"
        )
    except Exception as error:  # noqa: BLE001 - a broken install is exactly what doctor reports
        return False, f"the runtime is not usable: {type(error).__name__}: {error}"


def _data_dir_report(data_dir: Path) -> tuple[bool, str]:
    from . import store

    try:
        store.ensure_private_directory(data_dir)
        handle, probe = tempfile.mkstemp(dir=data_dir, prefix=".gram-doctor-")
        try:
            os.write(handle, b"doctor")
            os.fsync(handle)
        finally:
            os.close(handle)
            Path(probe).unlink(missing_ok=True)
        return True, f"{data_dir} writable"
    except OSError as error:
        return False, f"{data_dir} is not writable: {error.strerror or error}"


def _check(name: str, ok: bool, detail: str, *, required: bool = True) -> dict:
    return {"name": name, "ok": bool(ok), "required": bool(required), "detail": detail}


# --------------------------------------------------------------------------- commands


def _command_node(args: argparse.Namespace) -> int:
    _network_name(getattr(args, "network", None))
    if getattr(args, "json", False):
        raise EntryError(
            f"`{PROG} node` does not produce JSON output: it is a long-running server that "
            f"streams logs. Use `{PROG} status --json` against a running node instead"
        )
    if getattr(args, "token_file", None):
        raise EntryError(
            "--token-file is for client commands; a node configures its RPC token in "
            "<data-dir>/rpc.json or RADIX_RPC_TOKEN (see docs/RPC.md)"
        )
    backend = _resolve_backend(getattr(args, "backend", None), warn=True)
    argv: list[str] = []
    if getattr(args, "data_dir", None):
        argv.extend(["--data-dir", str(args.data_dir)])
    if args.host:
        argv.extend(["--host", args.host])
    if args.port is not None:
        argv.extend(["--port", str(args.port)])
    if args.no_browser:
        argv.append("--no-browser")
    if args.window:
        argv.extend(["--window", args.window])
    if args.wallet_passphrase_file:
        argv.extend(["--wallet-passphrase-file", str(args.wallet_passphrase_file)])
    if args.p2p_port is not None:
        argv.extend(["--p2p-port", str(args.p2p_port)])
    for peer in args.peer or ():
        argv.extend(["--peer", peer])
    if args.print_phrase:
        argv.append("--print-phrase")
    if args.allow_genesis_wallet:
        argv.append("--allow-genesis-wallet")
    if args.stop_after is not None:
        argv.extend(["--stop-after", str(args.stop_after)])
    argv.extend(["--backend", backend])
    if not getattr(args, "json", False):
        _print_safety()
    return _delegate_app(argv)


class RpcFailure(RuntimeError):
    """The node refused an RPC call, or no node answered. Carries the node's own sentence."""


def _rpc_token(token_file) -> str | None:
    if token_file is not None:
        try:
            text = Path(token_file).read_text(encoding="utf-8")
        except OSError as error:
            raise RpcFailure(f"cannot read the RPC token file {token_file}: {error}") from None
        for line in text.splitlines():
            candidate = line.strip()
            if candidate:
                return candidate
        raise RpcFailure(f"the RPC token file {token_file} is empty; it must hold one token")
    value = (os.environ.get("RADIX_RPC_TOKEN") or "").strip()
    return value or None


def _rpc_post(url: str, payload: dict, token_file=None) -> dict:
    """One JSON POST to the node, with a clean failure sentence instead of a traceback."""
    token = _rpc_token(token_file)
    target = url
    headers = {"Content-Type": "application/json"}
    if token is not None:
        # Same contract as `radix_testnet.cli`: a token means the versioned surface, and it
        # travels in the Authorization header, never in the URL.
        parts = urllib.parse.urlsplit(url)
        if "/api/" in parts.path:
            target = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path.replace("/api/", "/rpc/v1/", 1), "", "")
            )
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        target,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            body = json.loads(error.read())
        except Exception:  # noqa: BLE001 - a non-JSON refusal is still a refusal
            body = {}
        detail = body.get("error", str(error)) if isinstance(body, dict) else str(error)
        if isinstance(detail, dict):
            detail = detail.get("message", str(error))
        raise RpcFailure(str(detail)) from None
    except urllib.error.URLError as error:
        raise RpcFailure(f"no node at {url}: {error.reason}") from None
    except (OSError, ValueError) as error:
        raise RpcFailure(f"the node at {url} did not answer with JSON: {error}") from None


def _mine_via_rpc(url: str, allow_empty: bool, token_file=None) -> dict:
    return _rpc_post(url.rstrip("/") + "/api/mine", {"allow_empty": bool(allow_empty)}, token_file)


def _command_miner(args: argparse.Namespace) -> int:
    """Mine blocks by asking a running node. Empty-mempool mining is the first-coin path.

    The node, not this CLI, decides whether a coinbase-only block is allowed: the route
    refuses `allow_empty` outside testnet/devnet, so the product entry never weakens that
    rule. The warning is printed once per empty block so a background miner cannot make
    "the chain is producing blocks" look like it is confirming transactions.
    """
    url = _node_url(args)
    problem = _probe_node(url)
    if problem:
        print(f"{PROG}: error: {problem}", file=sys.stderr)
        return EXIT_FAILURE
    if not getattr(args, "json", False):
        _print_safety()
        print(
            f"{PROG}: mining against {url} "
            f"({'mempool-only' if not args.allow_empty else 'mempool, and coinbase-only blocks when it is empty'})"
        )
    while True:
        try:
            result = _mine_via_rpc(url, args.allow_empty, getattr(args, "token_file", None))
        except RpcFailure as error:
            message = str(error)
            if not args.allow_empty and "nothing to mine" in message:
                message = (
                    "the mempool is empty and --no-empty was given, so there is nothing to mine. "
                    "Use `--allow-empty` (the default) to mine a coinbase-only block and start "
                    "earning the first coins."
                )
            print(f"{PROG}: error: {message}", file=sys.stderr)
            return EXIT_FAILURE
        if getattr(args, "json", False):
            print(json.dumps(result, sort_keys=True), flush=True)
        elif result.get("coinbase_only"):
            print(
                f"block {result['height']}  {result['hash'][:16]}...  coinbase-only (0 tx)  "
                "included; this block pays this node's wallet, and the reward is spendable "
                f"after {_coinbase_maturity()} more blocks"
            )
        else:
            print(
                f"block {result['height']}  {result['hash'][:16]}...  "
                f"{result['transactions']} tx"
            )
        if args.once:
            return EXIT_OK
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            if not getattr(args, "json", False):
                print(f"\n{PROG}: miner stopped")
            return EXIT_OK


def _coinbase_maturity() -> int:
    from . import chain as C

    return C.COINBASE_MATURITY


def _command_status(args: argparse.Namespace) -> int:
    backend = _resolve_backend(getattr(args, "backend", None))
    url = _node_url(args)
    problem = _probe_node(url)
    if problem:
        print(f"{PROG}: error: {problem}", file=sys.stderr)
        return EXIT_FAILURE
    if not getattr(args, "json", False):
        _print_safety()
    return _delegate_cli(_cli_prefix(args, backend=backend, url=url), ["status"])


def _command_gui(args: argparse.Namespace) -> int:
    if getattr(args, "json", False):
        raise EntryError(
            f"`{PROG} gui` opens a window and produces no JSON; use `{PROG} status --json` "
            "for a machine-readable node report"
        )
    url = _node_url(args)
    problem = _probe_node(url)
    if problem:
        print(f"{PROG}: error: {problem}", file=sys.stderr)
        return EXIT_FAILURE
    if not getattr(args, "json", False):
        _print_safety()
    from . import desktop, store

    data_dir = _effective_data_dir(args)
    print(f"{PROG}: opening {url}")
    try:
        used = desktop.open_local_wallet(
            url,
            profile_dir=Path(data_dir) / "wallet-window",
            mode=args.window or "app",
        )
    except Exception as error:  # noqa: BLE001 - a headless host is a refusal with a reason
        raise EntryError(f"could not open a wallet window for {url}: {error}") from None
    if used == "app":
        print("window   standalone app window (own profile, no tabs)")
    elif used == "browser":
        print("window   default browser (shared session; prefer --window app)")
    else:
        print(f"window   none opened; the wallet is at {url}")
    return EXIT_OK


def _command_version(args: argparse.Namespace) -> int:
    from radix_core.candidate_b.lattice import ring_signature as RS

    from . import chain as C
    from . import params as P

    parameters = P.parameters()
    details = {
        "gram": __version__,
        "python": sys.version.split()[0],
        "protocol_version": C.PROTOCOL_VERSION,
        "min_protocol_version": C.MIN_PROTOCOL_VERSION,
        "envelope_version": C.ENVELOPE_VERSION,
        "ring_size": C.DECOYS,
        "depth": P.DEPTH,
        "tag_rows": P.TAG_ROWS,
        "class_rows": P.CLASS_ROWS,
        "matrix_rows": len(parameters.matrix),
        "matrix_cols": len(parameters.matrix[0]),
        "tagged_proof_bytes": RS.tagged_size_bytes(
            P.DEPTH, tag_rows=P.TAG_ROWS, class_rows=P.CLASS_ROWS
        ),
        "network": _network_name(getattr(args, "network", None)),
        "safety": SAFETY,
    }
    if getattr(args, "json", False):
        _json_print(details)
        return EXIT_OK
    print(f"{PROG} {details['gram']}")
    print(f"python            {details['python']}")
    print(f"protocol          {details['protocol_version']} (envelope {details['envelope_version']})")
    print(
        f"ring              {details['ring_size']} members, depth {details['depth']}, "
        f"tag rows {details['tag_rows']}, class rows {details['class_rows']}"
    )
    print(
        f"statement         {details['matrix_rows']}x{details['matrix_cols']} matrix; "
        f"tagged proof {details['tagged_proof_bytes']} bytes"
    )
    print(f"network           {details['network']}")
    print(SAFETY)
    return EXIT_OK


def _command_doctor(args: argparse.Namespace) -> int:
    from . import store

    data_dir = _effective_data_dir(args)
    config = store.load_config(data_dir)
    network = _network_name(getattr(args, "network", None))
    requested = getattr(args, "backend", None) or "auto"
    rust_available, rust_reason = _backend_availability()
    resolved = "rust" if rust_available else "python"
    if requested not in (None, "auto"):
        resolved = requested

    checks: list[dict] = []

    version_ok = sys.version_info >= (3, 11)
    checks.append(
        _check(
            "python",
            version_ok,
            f"{sys.version.split()[0]} (requires >= 3.11)",
        )
    )

    install_ok, install_detail = _install_report()
    checks.append(_check("runtime", install_ok, install_detail))

    data_ok, data_detail = _data_dir_report(data_dir)
    checks.append(_check("data-dir", data_ok, data_detail))

    host = args.host or str(config.get("host") or DEFAULT_HOST)
    http_port = int(args.port if args.port is not None else (config.get("port") or DEFAULT_PORT))
    peer_port = int(config.get("p2p_port") or DEFAULT_P2P_PORT)
    http_free, http_detail = _port_is_free(host if host not in {"0.0.0.0", "::"} else DEFAULT_HOST, http_port)
    peer_free, peer_detail = (
        _port_is_free(DEFAULT_HOST, peer_port)
        if peer_port
        else (True, "peer listener disabled")
    )
    ports_detail = f"{http_detail}; peer {peer_detail}"
    if not http_free or not peer_free:
        ports_detail += " (a node may already be running; not a failure on its own)"
    checks.append(_check("ports", http_free and peer_free, ports_detail, required=False))

    if requested == "rust" and not rust_available:
        checks.append(
            _check(
                "backend",
                False,
                f"rust requested but unavailable: {_short_reason(rust_reason)}",
            )
        )
    else:
        backend_detail = f"{resolved} selected"
        if rust_available:
            backend_detail += "; the Rust prover is built and current"
        else:
            backend_detail += (
                f"; the Rust prover is unavailable ({_short_reason(rust_reason)}), so proofs use "
                "the slow Python reference implementation (a first send takes about 2-3 minutes; "
                "build proof_rust for the ~1 s fast path)"
            )
        checks.append(_check("backend", True, backend_detail))

    overall = all(check["ok"] for check in checks if check["required"])
    from . import chain as chain_module

    first_coins = {
        "commands": [f"{PROG} node", f"{PROG} miner"],
        "maturity_blocks": chain_module.COINBASE_MATURITY,
        "empty_block_mining_networks": ["testnet", "devnet"],
        "network_supports_empty_blocks": network in {"testnet", "devnet"},
        "data_dir_has_chain": (Path(data_dir) / store.STATE_FILE).exists(),
        "note": (
            "the genesis allocation is burned, so a fresh wallet starts with zero coins. "
            "Start `gram node`, then run `gram miner` in another terminal: on an empty mempool "
            "it mines coinbase-only blocks (consensus-valid; testnet/devnet only) and the "
            f"coinbase reward is spendable after {chain_module.COINBASE_MATURITY} blocks. "
            "Use `gram miner --no-empty` for strict mempool-only mining."
        ),
    }
    report = {
        "ok": overall,
        "gram": __version__,
        "python": sys.version.split()[0],
        "data_dir": str(data_dir),
        "config_file": str(Path(data_dir) / store.CONFIG_FILE),
        "network": network,
        "backend": {"requested": requested, "resolved": resolved},
        "checks": checks,
        "first_coins": first_coins,
        "safety": SAFETY,
    }
    if getattr(args, "json", False):
        _json_print(report)
        return EXIT_OK if overall else EXIT_FAILURE

    print(f"{PROG} doctor")
    for check in checks:
        if check["ok"]:
            marker = "[ok]  "
        elif check["required"]:
            marker = "[FAIL]"
        else:
            marker = "[warn]"
        print(f"  {marker} {check['name']:<9} {check['detail']}")
    if network in {"mainnet", "main"}:
        print(
            "  [warn] network   mainnet was requested; the launch gate is CLOSED and the node "
            "will refuse to start (see docs/LAUNCH-GATE.md)"
        )
    required = [check for check in checks if check["required"]]
    passed = [check for check in required if check["ok"]]
    verdict = "PASS" if overall else "FAIL"
    print(f"  result: {verdict} ({len(passed)}/{len(required)} required checks passed)")
    print(f"  first coins: {first_coins['note']}")
    print(f"  {SAFETY}")
    return EXIT_OK if overall else EXIT_FAILURE


def _command_config(args: argparse.Namespace) -> int:
    from . import store

    data_dir = _effective_data_dir(args)
    config_file = Path(data_dir) / store.CONFIG_FILE
    if args.force and not args.init:
        raise EntryError("--force only means something with --init")
    written = None
    if args.init:
        if config_file.exists() and not args.force:
            raise EntryError(
                f"a config already exists at {config_file}; pass --force to overwrite it"
            )
        try:
            store.save_config(data_dir, {})
        except OSError as error:
            raise EntryError(f"could not write {config_file}: {error}") from None
        written = str(config_file)

    config = store.load_config(data_dir)
    network = _network_name(getattr(args, "network", None))
    requested = getattr(args, "backend", None) or "auto"
    rust_available, rust_reason = _backend_availability()
    resolved = "rust" if rust_available else "python"
    if requested not in (None, "auto"):
        resolved = requested
    report = {
        "gram": __version__,
        "python": sys.version.split()[0],
        "data_dir": str(data_dir),
        "config_file": str(config_file),
        "config_exists": config_file.is_file(),
        "written": written,
        "network": network,
        "backend": {
            "requested": requested,
            "resolved": resolved,
            "rust_available": rust_available,
            "rust_note": _short_reason(rust_reason),
        },
        "host": config.get("host"),
        "port": config.get("port"),
        "p2p_port": int(config.get("p2p_port") or DEFAULT_P2P_PORT),
        "auto_mine": bool(config.get("auto_mine")),
        "auto_mine_interval": config.get("auto_mine_interval"),
        "auto_open_browser": bool(config.get("auto_open_browser", True)),
        "log_level": config.get("log_level"),
        "node_mode": config.get("node_mode") or os.environ.get("RADIX_NODE_MODE") or "archival (default)",
        "safety": SAFETY,
    }
    if getattr(args, "json", False):
        _json_print(report)
        return EXIT_OK
    if written:
        print(f"{PROG}: wrote config template to {written}")
    print(f"data dir     {report['data_dir']}")
    print(
        f"config file  {report['config_file']}"
        + ("" if report["config_exists"] else " (missing; built-in defaults in effect)")
    )
    print(f"network      {report['network']}")
    backend = report["backend"]
    if backend["rust_available"]:
        backend_line = f"{backend['resolved']} (requested {backend['requested']}; Rust prover current)"
    else:
        backend_line = (
            f"{backend['resolved']} (requested {backend['requested']}; Rust prover unavailable: "
            f"{backend['rust_note']} -- proofs use the slow Python reference implementation)"
        )
    print(f"backend      {backend_line}")
    print(f"listen       {report['host']}:{report['port']}")
    print(f"peer port    {report['p2p_port']}")
    print(
        f"auto-mine    {'on' if report['auto_mine'] else 'off'}"
        f" (interval {report['auto_mine_interval']} s)"
    )
    print(f"browser      {'open on start' if report['auto_open_browser'] else 'do not open'}")
    print(f"storage      {report['node_mode']}")
    if not args.init:
        print(f"write it:    {PROG} config --init")
    print(f"start it:    {PROG} node")
    print(SAFETY)
    return EXIT_OK


def _command_wallet_placeholder(args: argparse.Namespace) -> int:  # pragma: no cover - unreachable
    """Normal parsing never reaches this: ``wallet`` is passthrough and dispatched early."""
    raise EntryError("internal error: the wallet command must be dispatched before parsing")


# --------------------------------------------------------------------------- wallet passthrough


#: The global options that carry a value. Used to find the subcommand token when
#: the command is ``wallet``, because that command forwards *unknown* options to
#: the legacy CLI parser instead of raising inside this parser.
_WALLET_VALUE_OPTIONS = {"--data-dir", "--network", "--backend", "--token-file"}


def _wallet_position(argv: list[str]) -> int | None:
    """The index of the ``wallet`` token, or None if this is not the wallet command.

    Only this command is dispatched before argparse: it accepts the legacy CLI's
    whole option surface, which this parser cannot enumerate without duplicating
    it. Every token before the command is a global flag (or its value).
    """
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in ("--json", "-h", "--help", "--version"):
            index += 1
            continue
        name = token.split("=", 1)[0]
        if token.startswith("--") and "=" in token:
            if name in _WALLET_VALUE_OPTIONS:
                index += 1
                continue
            return None
        if token in _WALLET_VALUE_OPTIONS:
            index += 2
            continue
        if token == "wallet":
            return index
        return None
    return None


def _absorb_globals(arguments: list[str]) -> tuple[list[str], dict]:
    """Pull entry-level global flags out of the forwarded wallet arguments.

    Users reasonably write ``gram wallet --json --data-dir X``; the legacy wallet
    parser would not understand ``--json`` there, so the product layer honours it
    wherever it appears.
    """
    remaining: list[str] = []
    collected: dict = {}
    index = 0
    while index < len(arguments):
        token = arguments[index]
        if token == "--json":
            collected["json"] = True
            index += 1
            continue
        name, separator, value = token.partition("=")
        if name in _WALLET_VALUE_OPTIONS:
            if separator:
                collected[name] = value
                index += 1
                continue
            if index + 1 >= len(arguments):
                raise EntryError(f"{token} needs a value")
            collected[name] = arguments[index + 1]
            index += 2
            continue
        remaining.append(token)
        index += 1
    return remaining, collected


def _create_new_wallet(data_dir, *, passphrase_file, force: bool, print_phrase: bool, as_json: bool) -> int:
    """Create a random wallet without starting a node (`gram wallet --new`).

    Same policy as a first `gram node` run: a real CSPRNG mnemonic, never the
    repository genesis phrase. Refuses to replace an existing wallet or sit beside
    a chain unless `--force` says so, because either would orphan coins.
    """
    from . import mnemonic as M
    from . import params as P
    from . import store as chain_store
    from .node import WALLET_FILE, WALLET_KEYSTORE_FILE, resolve_wallet_passphrase
    from .wallet import KeystoreError, Wallet, write_wallet_keystore

    data_dir = Path(data_dir)
    keystore = data_dir / WALLET_KEYSTORE_FILE
    legacy = data_dir / WALLET_FILE
    if (keystore.exists() or legacy.exists()) and not force:
        where = keystore if keystore.exists() else legacy
        raise EntryError(
            f"a wallet already exists at {where}; pass --force to replace it (the old wallet "
            "is lost and any coins on it are orphaned)"
        )
    if (data_dir / chain_store.STATE_FILE).exists() and not force:
        raise EntryError(
            f"a chain exists in {data_dir}, so replacing the wallet would orphan its outputs; "
            "pass --force only if that is what you mean"
        )
    try:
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
            replace=force,
        )
    except (KeystoreError, OSError, RuntimeError) as error:
        raise EntryError(f"the new wallet could not be created: {error}") from None

    if as_json:
        _json_print(
            {
                "wallet": {
                    "fingerprint": wallet.fingerprint,
                    "keystore": str(keystore),
                    "accounts": len(wallet.accounts),
                },
                "phrase": wallet.phrase if print_phrase else None,
                "phrase_printed": bool(print_phrase),
                "safety": SAFETY,
            }
        )
        return EXIT_OK
    print(f"{PROG}: created a new random wallet in {data_dir}")
    print(f"fingerprint  {wallet.fingerprint}")
    print(f"keystore     {keystore} (encrypted; the passphrase is required and not stored)")
    print("BACK THIS UP: the keystore AND the passphrase; either one alone cannot restore it.")
    if print_phrase:
        print("RECOVERY PHRASE (write this down now; it is the only phrase backup):")
        print(wallet.phrase)
        print("WARNING: anyone who reads that line owns this wallet.")
    else:
        print("the recovery phrase is NOT printed; pass --print-phrase to show it once here.")
    print(SAFETY)
    return EXIT_OK


def _run_wallet(argv: list[str], position: int) -> int:
    """Forward ``gram wallet ...`` to the existing wallet command without duplicating it.

    Two entry-level options are handled here because they are product first-run
    commands, not legacy wallet actions: ``--new`` creates a random wallet without a
    node, and ``--print-phrase`` accompanies it.
    """
    globals_parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    _add_global_options(globals_parser, suppress_defaults=True)
    try:
        root = globals_parser.parse_args(argv[:position])
    except SystemExit as error:
        return _exit_code(error)

    forwarded, absorbed = _absorb_globals(argv[position + 1 :])
    as_json = bool(getattr(root, "json", False) or absorbed.get("json"))
    data_dir = absorbed.get("--data-dir") or getattr(root, "data_dir", None)
    network = absorbed.get("--network") or getattr(root, "network", None)
    backend_request = absorbed.get("--backend") or getattr(root, "backend", None)
    token_file = absorbed.get("--token-file") or getattr(root, "token_file", None)
    if network is not None:
        _network_name(network)

    if "-h" in forwarded or "--help" in forwarded:
        _print_wallet_help()
        return EXIT_OK
    if "--new" in forwarded:
        forwarded.remove("--new")
        helper = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
        helper.add_argument("--wallet-passphrase-file", type=Path, default=None)
        helper.add_argument("--force", action="store_true")
        helper.add_argument("--print-phrase", action="store_true")
        try:
            options, remainder = helper.parse_known_args(forwarded)
        except SystemExit as error:
            return _exit_code(error)
        if remainder:
            raise EntryError(
                f"--new does not accept {remainder}; it creates a wallet, it does not restore, "
                "plan or migrate one"
            )
        from . import store

        return _create_new_wallet(
            data_dir or store.default_data_dir(),
            passphrase_file=options.wallet_passphrase_file,
            force=options.force,
            print_phrase=options.print_phrase,
            as_json=as_json,
        )
    if "--print-phrase" in forwarded:
        raise EntryError(
            "--print-phrase is only meaningful with --new, or on the first `gram node` run "
            "of a fresh data directory"
        )
    backend = _resolve_backend(backend_request)

    prefix: list[str] = []
    if as_json:
        prefix.append("--json")
    if data_dir:
        prefix.extend(["--data-dir", str(data_dir)])
    if token_file:
        prefix.extend(["--token-file", str(token_file)])
    prefix.extend(["--backend", backend])
    if not as_json:
        _print_safety()
    return _delegate_cli(prefix, ["wallet", *forwarded])


def _print_wallet_help() -> None:
    """`gram wallet --help`: entry-owned, so the program name and exit code are `gram`'s."""
    print(
        """usage: gram wallet [--new] [options]

Inspect, restore, encrypt or plan with the wallet stored beside the chain.
Every `python -m radix_testnet.cli wallet` option is accepted:

  --show                       what the command can say about the wallet (never the phrase)
  --restore PHRASE             replace the wallet with a phrase (use --restore-file for safety)
  --restore-file PATH|-        read the recovery phrase from a file or stdin
  --force                      allow a replace that would orphan an existing chain's outputs
  --encrypt                    migrate a legacy plaintext wallet to the encrypted keystore
  --plan AMOUNT [--fee ATOMS]  show which notes a spend of AMOUNT would select (no proof)
  --rescan [--accounts N] [--gap N]
                               rescan the chain for this wallet's notes
  --wallet-passphrase-file PATH  unattended passphrase source (LESS SAFE; docs/RUNBOOKS.md)
  --keychain-store|--keychain-remove|--keychain-status
                               OS-keystore passphrase copy (Windows DPAPI)
  --derivation-version VERSION which derivation the restored phrase uses

entry additions:
  --new                        create a NEW random wallet (CSPRNG mnemonic, encrypted
                               keystore) without starting a node; refuses to overwrite unless
                               --force, and never uses the repository genesis phrase
  --print-phrase               with --new, print the new recovery phrase once (the only
                               backup; stdout may be logged, so use a terminal you control)

examples:
  gram wallet --new --print-phrase
  gram wallet --restore-file my-phrase.txt
  gram wallet --plan 250 --fee 1
  gram --data-dir ./node-data wallet
"""
    )
    print(SAFETY)


# --------------------------------------------------------------------------- main


def _dispatch(args: argparse.Namespace) -> int:
    handler = getattr(args, "handler", None)
    if handler is None:  # argparse requires a subcommand, so this is only defense in depth
        _build_parser().print_help()
        return EXIT_OK
    return handler(args)


def main(argv: list[str] | None = None) -> int:
    """The ``gram`` entry point. Returns an exit code; never raises ``SystemExit``."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        _build_parser().print_help()
        return EXIT_OK
    if arguments in (["-h"], ["--help"]):
        _build_parser().print_help()
        return EXIT_OK
    if arguments in (["--version"],):
        print(f"{PROG} {__version__}")
        return EXIT_OK

    previous_network = os.environ.get(NETWORK_ENV)
    network_applied = False
    try:
        wallet_position = _wallet_position(arguments)
        if wallet_position is not None:
            return _run_wallet(arguments, wallet_position)
        parser = _build_parser()
        args = parser.parse_args(arguments)
        network = getattr(args, "network", None)
        if network is not None:
            os.environ[NETWORK_ENV] = _network_name(network)
            network_applied = True
        elif args.command in {"node", "doctor", "config"} and previous_network is not None:
            # An environment-provided network is validated by the same rule, so a typo
            # is a clean refusal instead of a node that starts and then fails.
            _network_name(previous_network)
        return _dispatch(args)
    except EntryError as error:
        print(f"{PROG}: error: {error}", file=sys.stderr)
        return EXIT_USAGE
    except SystemExit as error:
        return _exit_code(error)
    except KeyboardInterrupt:
        print(f"\n{PROG}: interrupted", file=sys.stderr)
        return 130
    except Exception as error:  # noqa: BLE001 - the product layer never prints a traceback
        if os.environ.get(DEBUG_ENV) == "1":
            raise
        print(f"{PROG}: error: {error}", file=sys.stderr)
        return EXIT_FAILURE
    finally:
        # Restore the caller's environment. The CLI is a per-invocation process, but
        # tests (and any embedder) call main() repeatedly in one process, and a leaked
        # RADIX_NETWORK would silently change the next invocation.
        if network_applied:
            if previous_network is None:
                os.environ.pop(NETWORK_ENV, None)
            else:
                os.environ[NETWORK_ENV] = previous_network


if __name__ == "__main__":
    sys.exit(main())
