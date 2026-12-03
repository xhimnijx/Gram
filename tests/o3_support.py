"""Shared instruments for the PLAN O-3 audit (secrets, data-directory permissions, least privilege).

The audit's done-when is a NEGATIVE claim -- "a default install exposes no secret and no
privileged port" -- so the tests that prove it must observe a real default install, not a mock
of one. This module holds the pieces every O-3 test needs:

* :func:`first_run` -- performs the *default* first run of a persisted node on a temporary data
  directory with **no configuration file, no environment variable and no flags**. The wallet
  passphrase is obtained through the real interactive prompt path; only the tty is simulated
  (`getpass.getpass` and the console check), because a test process has no console. Everything
  else -- the keystore envelope, the files, the logging, the persistence -- is the shipped code.
* :func:`secret_values` -- the actual secret *values* a running install holds, in the encodings
  they could leak in: the passphrase text, the recovery phrase, the wallet seed and entropy, the
  account spend secrets, and the p2p node-key seed. The byte scanner looks for these, never for
  a field name. This project was once caught by a test that asserted no field was *named*
  ``secret`` while the secret was published in a differently-named field, so a name-based check
  is not a check.
* :func:`byte_scan` -- the scanner itself, plus :func:`write_audit` -- an audit hook that records
  every file the node writes, so "the node writes only inside its data directory" is a measured
  fact rather than a code-reading claim.
* :class:`RecordingSocket` -- a socket subclass that records every ``bind``/``connect`` call, so
  "the default node binds two loopback ports above 1024 and dials nothing" is measured at the
  socket call, not inferred from the configuration.

Everything here writes to temporary directories only.
"""

from __future__ import annotations

import contextlib
import os
import socket
import stat
import sys
from pathlib import Path

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import mnemonic as M
from radix_testnet import node as node_module
from radix_testnet.wallet import KEYSTORE_FILE, LEGACY_PHRASE_FILE

#: A passphrase that appears in no real install; every "does the passphrase leak" assertion
#: looks for THESE bytes, chosen long and distinctive so a false positive is impossible.
PASSPHRASE = b"o3-audit-default-passphrase-7f3c9e2b-do-not-reuse"

#: Every file a completed default first run was observed to create (Windows and Linux probes
#: agree on the set; modes differ by platform). The set is asserted exactly, so a new file --
#: especially a new secret file -- cannot appear without this audit being revisited.
DEFAULT_INSTALL_FILES = frozenset(
    {
        "chain.json",
        "chain.json.database",
        "config.json",
        "node.key",
        "node.log",
        "peers.json",
        "wallet-nonces.sqlite3",
        "wallet.keystore",
    }
)

#: Which of those contain a secret. `node.key` is the p2p private key (plaintext, 0600 where
#: POSIX modes exist); `wallet.keystore` is the scrypt+AES-GCM envelope around the wallet file.
#: `wallet-nonces.sqlite3` holds domain-separated SHA-256 fingerprints, not key material.
DEFAULT_INSTALL_SECRET_FILES = frozenset({"node.key", "wallet.keystore"})

#: A default first run with **no terminal** refuses before a wallet exists (W-3's refusal-not-
#: fallback rule), but it has already created the node identity. This is the file set left
#: behind by that refusal -- recorded because "a refused start is not an empty directory".
REFUSED_FIRST_RUN_FILES = frozenset({"node.key", "node.log"})

#: Environment variables that would change a "default" run. They are removed for the duration
#: of a test that claims to observe a default install.
DEFAULT_INSTALL_UNSET = (
    "RADIX_WALLET_PASSPHRASE",
    "RADIX_WALLET_PASSPHRASE_FILE",
    "RADIX_TESTNET_UNATTENDED",
    "RADIX_RPC_TOKEN",
    "RADIX_GENESIS_SEED",
    "RADIX_NODE_MODE",
    "RADIX_PRUNE_DEPTH",
    "RADIX_CHECKPOINT_SIGNERS",
    "RADIX_CHECKPOINT_THRESHOLD",
    "RADIX_EXPECTED_GENESIS_HASH",
    "RADIX_NETWORK",
    "RADIX_P2P_SEEDS",
    "RADIX_P2P_DNS_SEEDS",
    "RADIX_P2P_ALLOWED_KEYS",
    "RADIX_P2P_SECRET",
    "RADIX_PROVE_BIN",
    "RADIX_VERIFY_BIN",
)


# ------------------------------------------------------------------ a real default first run


def unset_default_install_environment(monkeypatch) -> None:
    """Remove every environment variable that would make the run non-default."""
    for name in DEFAULT_INSTALL_UNSET:
        monkeypatch.delenv(name, raising=False)


@contextlib.contextmanager
def prompted_terminal(monkeypatch, passphrase: bytes = PASSPHRASE):
    """Let the *interactive* passphrase path run in a test process that has no console.

    Only two things are replaced: ``node._interactive_terminal_available`` (a test process has
    no tty) and ``getpass.getpass`` (nobody is there to type). `resolve_wallet_passphrase`,
    the prompt wording, the confirmation loop, the keystore writer and the file permissions are
    the real ones, so the default-install prompt path is what is exercised.
    """
    answers = [passphrase.decode("utf-8"), passphrase.decode("utf-8")]
    prompts: list[str] = []

    def fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        if not answers:
            raise AssertionError("the passphrase prompt was asked more times than expected")
        return answers.pop(0)

    monkeypatch.setattr(node_module, "_interactive_terminal_available", lambda: True)
    monkeypatch.setattr(node_module.getpass, "getpass", fake_getpass)
    try:
        yield prompts
    finally:
        # `monkeypatch` restores both; this is a readable no-op so the contract is obvious.
        pass


def first_run(monkeypatch, data_dir: Path, passphrase: bytes = PASSPHRASE):
    """A persisted node created by the default path: no config, no env, prompt for the phrase.

    Returns the node. The data directory is created by the node itself, exactly as a fresh
    install does.
    """
    unset_default_install_environment(monkeypatch)
    with prompted_terminal(monkeypatch, passphrase) as prompts:
        node = node_module.Node(data_dir=Path(data_dir), persist=True)
    assert prompts, "the default install must have prompted for a passphrase"
    assert node.wallet_passphrase_source == "prompt", (
        "a default install must unlock the wallet from the interactive prompt, not from an "
        f"environment variable or file (source was {node.wallet_passphrase_source!r})"
    )
    return node


def reopen(monkeypatch, data_dir: Path, passphrase: bytes = PASSPHRASE):
    """Re-open the same data directory the way a restart does, prompting for the phrase."""
    unset_default_install_environment(monkeypatch)
    with prompted_terminal(monkeypatch, passphrase):
        return node_module.Node(data_dir=Path(data_dir), persist=True)


# ----------------------------------------------------------------------------- secret values


def node_key_seed(data_dir: Path) -> bytes:
    """The p2p private-key seed from `node.key`, i.e. the value the file protects."""
    lines = [line.strip() for line in (Path(data_dir) / node_module.NODE_KEY_FILE).read_text(
        encoding="utf-8"
    ).splitlines() if line.strip()]
    return bytes.fromhex(lines[1])


#: Backwards-compatible private alias used while the audit tests were written.
_node_key_seed = node_key_seed


def secret_values(node, passphrase: bytes = PASSPHRASE) -> dict[str, bytes]:
    """The secret values a running install holds, in the encodings a file could leak them in.

    The labels are what a failing assertion prints, so a leak says *which* secret it was.
    """
    wallet = node.faucet
    assert wallet.phrase, "the default install must have a recovery phrase to protect"
    account_secret = b"".join(
        ring.encode(poly, SMILE) for poly in wallet.accounts[0].secret
    )
    view_secret = bytes(wallet.accounts[0].view_secret)
    node_key = node_key_seed(node.data_dir)
    return {
        "wallet passphrase (utf-8)": passphrase,
        "recovery phrase (utf-8)": wallet.phrase.encode("utf-8"),
        "BIP-39 entropy (raw)": M.to_entropy(wallet.phrase),
        "wallet seed (raw)": bytes(wallet.seed),
        "wallet seed (hex)": wallet.seed.hex().encode("ascii"),
        "account spend secret (encoded polynomials)": account_secret,
        "account viewing secret (raw)": view_secret,
        "p2p node-key seed (raw)": node_key,
        "p2p node-key seed (hex)": node_key.hex().encode("ascii"),
    }


def byte_scan(root: Path, needles: dict[str, bytes]) -> dict[str, list[str]]:
    """Every file under `root` that CONTAINS each secret value, matched on bytes.

    Deliberately reads every regular file and searches the bytes -- a file name, a JSON key or
    a class attribute is never consulted. A file that legitimately holds a value (the 0600
    `node.key` holds its seed as hex) is reported and the caller states which files are allowed.
    """
    hits: dict[str, list[str]] = {label: [] for label in needles}
    root = Path(root)
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            blob = path.read_bytes()
        except OSError:  # pragma: no cover - a vanished transient file
            continue
        for label, needle in needles.items():
            if needle and needle in blob:
                hits[label].append(path.relative_to(root).as_posix())
    return hits


def read_all(root: Path) -> dict[str, bytes]:
    """Every file under `root`, by relative path: what a backup of the directory would contain."""
    root = Path(root)
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def files_in(root: Path) -> frozenset[str]:
    """The relative paths of every regular file under `root`."""
    root = Path(root)
    return frozenset(
        path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()
    )


# --------------------------------------------------------------------------- file permissions


def posix_mode(path: Path) -> int | None:
    """The POSIX permission bits, or None on Windows.

    Returning None on Windows is the point: `stat.S_IMODE` reports 0o666/0o777 there and no
    kernel enforces it. A test that reports those bits as "verified 0600" would be false.
    """
    if os.name == "nt":
        return None
    return stat.S_IMODE(Path(path).stat().st_mode)


def is_owner_only(mode: int) -> bool:
    """True when only the owner can read, write or traverse (POSIX mode 0700/0600)."""
    return not mode & 0o077


# ------------------------------------------------------------------------------ socket calls


class RecordingSocket(socket.socket):
    """A socket that records every bind and connect, so a test can see all of them.

    Patch the module attribute (``socket.socket``) and the stdlib's own helpers -- the HTTP
    server, `socket.create_connection`, `p2p.Server` -- construct this class, so the recording
    covers every socket the code under test opens, not just the ones a test knows about.
    """

    binds: list[tuple] = []
    connects: list[tuple] = []

    def bind(self, address):  # noqa: D102 - socket override
        RecordingSocket.binds.append(tuple(address))
        return super().bind(address)

    def connect(self, address):  # noqa: D102 - socket override
        RecordingSocket.connects.append(tuple(address))
        return super().connect(address)

    @classmethod
    def reset(cls) -> None:
        cls.binds.clear()
        cls.connects.clear()


def record_serve(node, monkeypatch, *, port: int = 0, p2p_port: int | None = None) -> dict:
    """Run the real `node.serve()` and return every socket it bound and dialled.

    `serve()` blocks in `serve_forever`; the only replacement is that method, which records the
    bound sockets and raises `KeyboardInterrupt` (the shutdown `serve()` already handles). The
    binds, the p2p listener start and the teardown are the shipped code path.

    `port=0`/`p2p_port=<free port>` keep this helper usable in parallel and on a machine that is
    already running a node: the *default-port* claim is measured by `o3_serve_probe.py` in its
    own process, because a real `serve()` leaves a Linux p2p accept thread blocked and an
    in-process test would keep 8643 bound for the rest of the pytest worker.
    """
    import radix_testnet.node as N

    RecordingSocket.reset()
    monkeypatch.setattr(socket, "socket", RecordingSocket)
    record: dict = {}

    def fake_serve_forever(server):
        record["http"] = tuple(server.socket.getsockname())
        peer = getattr(node, "p2p_server", None)
        socket_object = getattr(peer, "_socket", None) if peer is not None else None
        record["p2p"] = (
            tuple(socket_object.getsockname()) if socket_object is not None else None
        )
        record["binds"] = list(RecordingSocket.binds)
        record["connects"] = list(RecordingSocket.connects)
        raise KeyboardInterrupt

    monkeypatch.setattr(N.BoundedThreadingHTTPServer, "serve_forever", fake_serve_forever)
    if p2p_port is None:
        p2p_port = free_port()
    N.serve(node=node, port=port, p2p_port=p2p_port)
    record["address"] = node.address
    return record


def free_port(host: str = "127.0.0.1") -> int:
    """A port that was free a moment ago. The caller races only against its own process."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, 0))
        return probe.getsockname()[1]
    finally:
        probe.close()


def run_default_port_probe(data_dir: Path, *, timeout: float = 180.0) -> dict:
    """Bind a real node's DEFAULT listeners in a child process and return what it observed.

    The child is ``tests/o3_serve_probe.py``: it creates a persisted node, calls the real
    ``node.serve()`` with no host/port parameters, records every bind and connect, and exits.
    Running it as a process is deliberate -- a Linux `serve()` leaves a p2p `accept()` thread
    blocked, and the child's exit releases the ports instead of leaking them into the test
    worker. `RADIX_*` variables are removed from the child's environment so the start cannot be
    configured by the test session's own environment.
    """
    import json
    import subprocess

    repo = Path(__file__).resolve().parent.parent
    probe_script = Path(__file__).with_name("o3_serve_probe.py")
    out = Path(data_dir).parent / "serve-probe.json"
    child_environment = {
        name: value for name, value in os.environ.items() if not name.startswith("RADIX_")
    }
    child_environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, str(probe_script), str(repo), str(data_dir), str(out)],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=child_environment,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            "the default-port probe process failed.\n"
            f"stdout:\n{result.stdout[-4000:]}\nstderr:\n{result.stderr[-4000:]}"
        )
    return json.loads(out.read_text(encoding="utf-8"))


def port_is_free(host: str, port: int) -> bool:
    """Whether `host:port` can be bound right now (used to fail a fixed-port test clearly)."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


# ------------------------------------------------------------------------- write audit hook

# `sys.addaudithook` cannot be removed. One hook is installed for the life of the process and a
# flag turns recording on only while a test needs it, so the rest of the suite is unaffected.
_WRITE_AUDIT: dict = {"installed": False, "active": False, "writes": []}

_WRITE_FLAGS = (
    getattr(os, "O_WRONLY", 0) | getattr(os, "O_RDWR", 0) | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_TRUNC", 0) | getattr(os, "O_APPEND", 0)
)

_PATH_EVENTS = {
    # event -> how to read the destination path(s) out of `args`
    "os.mkdir": "first",
    "os.rmdir": "first",
    "os.remove": "first",
    "os.chmod": "first",
    "os.truncate": "first",
    "os.rename": "both",
    "os.replace": "both",
    "os.link": "both",
    "os.symlink": "both",
    "shutil.copyfile": "both",
    "shutil.move": "both",
}


def _open_is_a_write(mode, flags) -> bool:
    if isinstance(mode, str):
        return any(character in mode for character in "wax+")
    return isinstance(flags, int) and bool(flags & _WRITE_FLAGS)


def _write_audit_hook(event, args) -> None:
    if not _WRITE_AUDIT["active"]:
        return
    try:
        if event == "open":
            path, mode, flags = args
            if path is not None and _open_is_a_write(mode, flags):
                _WRITE_AUDIT["writes"].append(os.fspath(path))
            return
        shape = _PATH_EVENTS.get(event)
        if shape is None:
            return
        if shape == "both":
            for value in args[:2]:
                if value is not None:
                    _WRITE_AUDIT["writes"].append(os.fspath(value))
        elif args and args[0] is not None:
            _WRITE_AUDIT["writes"].append(os.fspath(args[0]))
    except Exception:  # noqa: BLE001 - an audit hook must never break the code under test
        return


def begin_write_audit() -> dict:
    """Start recording every path the process opens for writing (and every rename/remove)."""
    if not _WRITE_AUDIT["installed"]:
        sys.addaudithook(_write_audit_hook)
        _WRITE_AUDIT["installed"] = True
    _WRITE_AUDIT["writes"].clear()
    _WRITE_AUDIT["active"] = True
    return _WRITE_AUDIT


def end_write_audit() -> list[str]:
    """Stop recording and return every path observed."""
    _WRITE_AUDIT["active"] = False
    return list(_WRITE_AUDIT["writes"])


def is_python_runtime_write(path: str) -> bool:
    """True for CPython's own bytecode-cache writes, which are the interpreter, not the node."""
    return "__pycache__" in path or path.endswith((".pyc", ".pyo"))


def is_under(path: str, root: Path) -> bool:
    """Whether `path` is `root` itself or inside it, after resolving both."""
    try:
        candidate = Path(path).resolve()
        root = Path(root).resolve()
    except (OSError, RuntimeError):  # pragma: no cover - exotic path
        return False
    return candidate == root or root in candidate.parents


__all__ = [
    "DEFAULT_INSTALL_FILES",
    "DEFAULT_INSTALL_SECRET_FILES",
    "DEFAULT_INSTALL_UNSET",
    "LEGACY_PHRASE_FILE",
    "KEYSTORE_FILE",
    "PASSPHRASE",
    "REFUSED_FIRST_RUN_FILES",
    "RecordingSocket",
    "begin_write_audit",
    "byte_scan",
    "end_write_audit",
    "files_in",
    "first_run",
    "is_owner_only",
    "is_python_runtime_write",
    "is_under",
    "port_is_free",
    "posix_mode",
    "prompted_terminal",
    "read_all",
    "record_serve",
    "reopen",
    "run_default_port_probe",
    "secret_values",
    "unset_default_install_environment",
]
