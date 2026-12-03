"""O-3 probe: what does a DEFAULT install create, bind, and expose?

This is the instrument behind `docs/O-3-SECRETS-AND-LEAST-PRIVILEGE.md` and
`tests/test_testnet_secrets_default_install.py`. It is deliberately a *probe*, not a pass/fail
test: it prints the inventory so a human can see it. The assertions live in the test module.

Two shapes of "default install" are probed, because they are different progrms:

A. **first run with no terminal** -- `node --data-dir X` under a service manager. There is no
   way to ask a human for the wallet passphrase, so the node refuses (W-3). This is what a
   package install / systemd unit does unless the operator did something else.
B. **first run on a terminal** -- `node --data-dir X` typed by a person. The node prompts for
   the passphrase, creates the encrypted keystore and serves. The prompt is emulated here by
   replacing `node.getpass.getpass` and `node._interactive_terminal_available`; every other
   line of the path is the real one.

Neither probe passes a config file, an environment variable, or a wallet flag.

Run:  python experiments/o3-audit/probe_default_install.py
"""

from __future__ import annotations

import io
import json
import os
import socket
import stat
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

PASSPHRASE = b"o3-probe-passphrase-4d1c0b1e-DO-NOT-REUSE"


def _posix_mode(path: Path) -> int | None:
    """The POSIX permission bits, or None on Windows.

    On Windows `stat.S_IMODE` reports a value (`0o666`/`0o777`) that no Windows API
    enforces; the ACL is the real permission. Returning None keeps the probe from
    printing a fiction as if it were a measurement.
    """
    if os.name == "nt":
        return None
    return stat.S_IMODE(path.stat().st_mode)


def _inventory(root: Path) -> list[dict]:
    entries = [
        {"path": "./", "kind": "dir", "mode": _posix_mode(root), "bytes": None}
    ]
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames):
            path = Path(dirpath) / name
            entries.append(
                {"path": str(path.relative_to(root)) + os.sep, "kind": "dir",
                 "mode": _posix_mode(path), "bytes": None}
            )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            entries.append(
                {"path": str(path.relative_to(root)), "kind": "file",
                 "mode": _posix_mode(path), "bytes": path.stat().st_size}
            )
    return entries


def probe_no_terminal() -> dict:
    """A. `node --data-dir X` with no terminal: W-3 must refuse, and must not write a secret."""
    from radix_testnet import cli

    saved = {name: os.environ.pop(name, None) for name in (
        "RADIX_WALLET_PASSPHRASE", "RADIX_WALLET_PASSPHRASE_FILE",
        "RADIX_TESTNET_UNATTENDED", "RADIX_RPC_TOKEN",
    )}
    with tempfile.TemporaryDirectory(prefix="o3-probe-noterm-") as work:
        data_dir = Path(work) / "data"
        out, err = io.StringIO(), io.StringIO()
        stdout, stderr = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            try:
                code = cli.main(["--data-dir", str(data_dir), "--backend", "python", "node"])
            except SystemExit as exit_error:
                code = f"SystemExit({exit_error.code!r})"
            except BaseException as error:  # the refusal is a StateError, not a SystemExit
                code = f"{type(error).__name__}: {error}"
        finally:
            sys.stdout, sys.stderr = stdout, stderr
        files = _inventory(data_dir) if data_dir.exists() else []
        for name, value in saved.items():
            if value is not None:
                os.environ[name] = value
        result = {
            "exit": code,
            "stdout": out.getvalue(),
            "stderr": err.getvalue(),
            "files": files,
        }
    return result


def probe_terminal() -> dict:
    """B. `node --data-dir X` typed on a terminal: the interactive first run, minus the tty."""
    from radix_testnet import cli
    from radix_testnet import node as N

    saved = {name: os.environ.pop(name, None) for name in (
        "RADIX_WALLET_PASSPHRASE", "RADIX_WALLET_PASSPHRASE_FILE",
        "RADIX_TESTNET_UNATTENDED", "RADIX_RPC_TOKEN",
    )}
    prompts: list[str] = []
    served: dict = {}

    real_terminal = N._interactive_terminal_available
    real_getpass = N.getpass.getpass

    def fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        return PASSPHRASE.decode()

    def fake_serve(**kwargs):
        served.update(kwargs)
        return None

    N._interactive_terminal_available = lambda: True
    N.getpass.getpass = fake_getpass
    real_serve = N.serve
    N.serve = fake_serve
    out, err = io.StringIO(), io.StringIO()
    stdout, stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        with tempfile.TemporaryDirectory(prefix="o3-probe-tty-") as work:
            data_dir = Path(work) / "data"
            try:
                code = cli.main(["--data-dir", str(data_dir), "--backend", "python", "node"])
            except SystemExit as exit_error:
                code = f"SystemExit({exit_error.code!r})"
            except BaseException as error:
                code = f"{type(error).__name__}: {error}"
            wallet = N.Node(data_dir=data_dir, persist=True).faucet
            files = _inventory(data_dir)
            result = {
                "exit": code,
                "prompts": prompts,
                "served": {k: repr(v) for k, v in served.items()},
                "stdout": out.getvalue(),
                "stderr": err.getvalue(),
                "files": files,
                "passphrase": PASSPHRASE.decode(),
                "phrase": wallet.phrase,
                "fingerprint": wallet.fingerprint,
                "byte_scan": byte_scan(
                    data_dir,
                    {
                        "wallet passphrase (utf-8)": PASSPHRASE,
                        "recovery phrase (utf-8)": wallet.phrase.encode(),
                    },
                ),
            }
    finally:
        N._interactive_terminal_available = real_terminal
        N.getpass.getpass = real_getpass
        N.serve = real_serve
        sys.stdout, sys.stderr = stdout, stderr
        for name, value in saved.items():
            if value is not None:
                os.environ[name] = value
    return result


def byte_scan(root: Path, needles: dict[str, bytes]) -> dict:
    """Does each secret VALUE appear in any file under `root`? Scans bytes, not names."""
    hits: dict[str, list[str]] = {label: [] for label in needles}
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                blob = path.read_bytes()
            except OSError:
                continue
            for label, needle in needles.items():
                if needle and needle in blob:
                    hits[label].append(str(path.relative_to(root)))
    return hits


def main() -> int:
    from radix_testnet import cli

    parser = cli.build_parser()
    args = parser.parse_args(["node"])
    print("CLI defaults for `node` without configuration:")
    print(f"  --host     {args.host}")
    print(f"  --port     {args.port}")
    print(f"  --p2p-port {args.p2p_port}")
    print()

    refusal = probe_no_terminal()
    print("A. default first run with NO terminal:")
    print(f"  exit code  {refusal['exit']!r}")
    print(f"  files      {[entry['path'] for entry in refusal['files']]}")
    print(f"  stderr     {(refusal['stderr'].strip().splitlines() or [''])[-1][:160]}")
    print()

    interactive = probe_terminal()
    print("B. default first run on a terminal (prompt emulated):")
    print(f"  exit code  {interactive['exit']!r}")
    print(f"  prompts    {interactive['prompts']}")
    print(f"  page size  -- serve() called with {interactive['served']}")
    print("  files:")
    for entry in interactive["files"]:
        mode = f"{entry['mode']:o}" if entry["mode"] is not None else "n/a (Windows)"
        print(f"    {entry['path']:<32} {entry['kind']:<4} mode {mode:>10} bytes {entry['bytes']}")
    print("  plaintext secret scan (bytes, not names):")
    for label, hit_files in interactive["byte_scan"].items():
        print(f"    {label:<30} -> {hit_files or 'not present in any file'}")
    print(f"  stdout secret scan: "
          f"phrase={interactive['phrase'] in interactive['stdout']} "
          f"passphrase={interactive['passphrase'] in interactive['stdout']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
