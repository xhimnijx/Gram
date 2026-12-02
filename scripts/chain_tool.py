"""Integrity checking, snapshot export/import and backup for a node's data directory.

**Why this exists.** A node's entire ledger is one JSON file. If it is truncated, half-written, or
silently corrupted, a node either refuses to start (the good case) or — worse — loads a ledger that
disagrees with the state root its own blocks committed to. `docs/RUNBOOKS.md` records that a corrupted
file is refused today, which is right, but "it refused" is not the same as "I can tell you what is wrong
and get you back".

This tool answers three questions an operator actually asks:

    check     is this data directory consistent, and if not, where exactly?
    backup    make a snapshot I can restore from, and verify it after writing.
    restore   put that snapshot back, refusing anything that does not verify first.

It reads the same code paths the node does (`store.load_chain`, `Chain.assert_conservation`) rather than
re-implementing them, so a check that passes here means the node will accept the same data.

Usage:
    python scripts/chain_tool.py check   <data-dir>
    python scripts/chain_tool.py backup  <data-dir> <snapshot.json>
    python scripts/chain_tool.py restore <data-dir> <snapshot.json> [--force]

Exit codes: 0 ok, 1 a problem was found, 2 the tool could not run (bad arguments, missing directory).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet.chain import ChainError  # noqa: E402


def _state_file(data_dir: pathlib.Path) -> pathlib.Path:
    return data_dir / store.STATE_FILE


def _digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(data_dir: pathlib.Path) -> int:
    """Verify a data directory. Returns 0 if consistent, 1 if not."""
    state_file = _state_file(data_dir)
    if not state_file.exists():
        print(f"FAIL  no chain state at {state_file}")
        print("      This is either a fresh directory (fine) or the wrong path (not fine).")
        return 1

    print(f"file      {state_file}")
    print(f"size      {state_file.stat().st_size} bytes")
    print(f"sha256    {_digest(state_file)}")

    # A JSON parse failure is the most common corruption and deserves its own message rather than an
    # exception traceback: an operator reading "Expecting value: line 1 column 1" learns nothing.
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        print(f"FAIL  the file is not valid JSON: {error}")
        print("      A truncated or half-written file looks like this. Restore from a backup;")
        print("      do not hand-edit it, because the state root will not match afterwards.")
        return 1

    version = raw.get("version")
    print(f"version   {version} (this build understands {store.STATE_VERSION})")

    parameters = P.parameters()
    try:
        chain = store.load_chain(data_dir, parameters, lambda *a, **k: True)
    except store.StateVersionError as error:
        print(f"FAIL  {error}")
        return 1
    except (ChainError, KeyError, TypeError, ValueError) as error:
        print(f"FAIL  the ledger does not load: {type(error).__name__}: {error}")
        return 1

    # The three properties that matter, in the order an operator can act on them.
    ok = True
    report = chain.total_supply()
    print(f"height    {chain.height}")
    print(f"tip       {chain.tip.block_hash().hex()}")
    print(f"supply    circulating={report['circulating']} genesis={report['genesis']} "
          f"minted={report['minted']}")
    if not report["consistent"]:
        print("FAIL  the ledger does not balance:")
        print(f"      notes_ever {report['notes_ever']} + treasury {report['treasury']} + "
              f"burned {report['burned']} - spent {report['spent']} "
              f"!= genesis {report['genesis']} + minted {report['minted']}")
        ok = False
    else:
        print("ok        the supply identity holds")

    # The state root the tip committed to must match what the ledger produces now. This is what
    # detects a file that parses but was altered: everything loads, and the commitment disagrees.
    try:
        chain.assert_conservation()
    except ChainError as error:
        print(f"FAIL  {error}")
        ok = False

    if chain.blocks and chain.tip.state_root and chain.tip.state_root != chain.state_root():
        print("FAIL  the tip's committed state root does not match the ledger it produces")
        print(f"      committed {chain.tip.state_root.hex()}")
        print(f"      computed  {chain.state_root().hex()}")
        ok = False
    elif chain.blocks:
        print("ok        the tip's state root matches the ledger")

    if ok:
        print("PASS  this data directory is consistent")
        return 0
    return 1


def backup(data_dir: pathlib.Path, destination: pathlib.Path) -> int:
    """Copy the state file out and verify the copy by loading it."""
    state_file = _state_file(data_dir)
    if not state_file.exists():
        print(f"FAIL  no chain state at {state_file}")
        return 1
    destination.parent.mkdir(parents=True, exist_ok=True)

    # Verify the SOURCE before copying: a backup of a corrupt file is a corrupt backup that the
    # operator will trust precisely because they made it carefully.
    if check(data_dir) != 0:
        print("REFUSING to back up a directory that does not pass its own check.")
        print("    A verified copy of a corrupt ledger is worse than no backup: it will be restored.")
        return 1

    shutil.copy2(state_file, destination)
    if _digest(state_file) != _digest(destination):
        print("FAIL  the copy does not match the source")
        return 1
    print(f"PASS  wrote {destination} ({destination.stat().st_size} bytes)")
    print(f"      sha256 {_digest(destination)}")
    print("      Keep the wallet phrase separately. The chain and the phrase are a matched pair:")
    print("      outputs on the chain belong to keys derived from the phrase.")
    return 0


def restore(data_dir: pathlib.Path, snapshot: pathlib.Path, force: bool) -> int:
    """Verify a snapshot, then install it, refusing to overwrite a different ledger without --force."""
    if not snapshot.exists():
        print(f"FAIL  no snapshot at {snapshot}")
        return 1

    # Verify BEFORE touching the live directory. This ordering is the whole point: a restore that
    # copies first and validates second can leave an operator with neither the old ledger nor a
    # working one.
    staging = data_dir.parent / (data_dir.name + ".restore-check")
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        shutil.copy2(snapshot, _state_file(staging))
        if check(staging) != 0:
            print("REFUSING to restore a snapshot that does not pass its own check.")
            return 1
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    state_file = _state_file(data_dir)
    if state_file.exists() and not force:
        if _digest(state_file) != _digest(snapshot):
            print("REFUSING to overwrite a different ledger without --force.")
            print(f"      current  {_digest(state_file)}")
            print(f"      snapshot {_digest(snapshot)}")
            print("      Confirm that the existing chain is disposable before using --force.")
            return 1

    data_dir.mkdir(parents=True, exist_ok=True)
    store.atomic_write(state_file, snapshot.read_text(encoding="utf-8"))
    print(f"PASS  restored {snapshot} to {state_file}")
    print(f"      sha256 {_digest(state_file)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="verify a data directory")
    p_check.add_argument("data_dir", type=pathlib.Path)

    p_backup = sub.add_parser("backup", help="write a verified snapshot")
    p_backup.add_argument("data_dir", type=pathlib.Path)
    p_backup.add_argument("destination", type=pathlib.Path)

    p_restore = sub.add_parser("restore", help="install a snapshot after verifying it")
    p_restore.add_argument("data_dir", type=pathlib.Path)
    p_restore.add_argument("snapshot", type=pathlib.Path)
    p_restore.add_argument("--force", action="store_true", help="overwrite a different ledger")

    args = parser.parse_args(argv)
    if not args.data_dir.exists() and args.command != "restore":
        print(f"FAIL  no such directory: {args.data_dir}")
        return 2
    if args.command == "check":
        return check(args.data_dir)
    if args.command == "backup":
        return backup(args.data_dir, args.destination)
    return restore(args.data_dir, args.snapshot, args.force)


if __name__ == "__main__":
    raise SystemExit(main())
