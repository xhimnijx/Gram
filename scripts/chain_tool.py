"""Integrity checking, snapshot export/import and backup for a node's data directory.

**Why this exists.** A node's entire ledger used to be one JSON file; since PLAN S-1 it is one
SQLite database at the same path (`chain.json`, kept because every caller knows the name). If that
file is truncated, half-written, or silently corrupted, a node either refuses to start (the good
case) or — worse — loads a ledger that disagrees with the state root its own blocks committed to.
`docs/RUNBOOKS.md` records that a corrupted file is refused, which is right, but "it refused" is
not the same as "I can tell you what is wrong and get you back".

This tool answers three questions an operator actually asks:

    check     is this data directory consistent, and if not, where exactly?
    backup    make a verified snapshot I can restore from, and verify it after writing.
    restore   put that snapshot back, refusing anything that does not verify first.

It reads the same code paths the node does (`store.check_state`, `store.backup_state`,
`store.install_snapshot` -> `store.load_chain`/`Chain.assert_conservation`) rather than
re-implementing them, so a check that passes here means the node will accept the same data.

**The format line is not decoration.** `check` reports whether the state is a `state-database-wal`
or a `legacy-json-document` (v8 or older, still loadable, migrated by the node on next start). An
operator staring at a file called `chain.json` deserves to be told it is secretly SQLite instead of
discovering it with `file(1)`.

Snapshots are the same thing backups always were — one self-contained file — but for a database
they are made with SQLite's online-backup API rather than by copying bytes, because copying the
main file of a live WAL database can silently omit committed transactions. Both directions refuse
unless the artefact verifies, and `restore` verifies in a staging directory *before* touching live
data: a restore that writes first and validates second can leave an operator with neither the old
ledger nor a working one.

Usage:
    python scripts/chain_tool.py check   <data-dir>
    python scripts/chain_tool.py backup  <data-dir> <snapshot>
    python scripts/chain_tool.py restore <data-dir> <snapshot> [--force]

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

FORMAT_DESCRIPTIONS = {
    "state-database-wal": "SQLite state database (WAL), PLAN S-1; the `.json` name is historical",
    "legacy-json-document": "legacy JSON state document (v8 or older); the node migrates it on start",
}


def _state_file(data_dir: pathlib.Path) -> pathlib.Path:
    return data_dir / store.STATE_FILE


def _digest(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            block = stream.read(1 << 20)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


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

    try:
        info = store.state_info(data_dir)
    except (OSError, ValueError) as error:
        print(f"FAIL  {error}")
        return 1
    described = FORMAT_DESCRIPTIONS.get(info["format"], info["format"])
    print(f"format    {info['format']} -- {described}")
    if info.get("migration_backup"):
        print(f"backup    {state_file.with_name(store.MIGRATION_BACKUP_FILE)} exists (the original")
        print("          v8 JSON file from the migration; not read automatically)")

    if info["format"] == "legacy-json-document":
        # Keep the JSON-era message for a genuinely torn JSON file: a JSON parse failure is the
        # most common corruption there, and an operator reading "Expecting value: line 1 column 1"
        # learns nothing.
        try:
            raw = json.loads(state_file.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            print(f"FAIL  the file is not valid JSON: {error}")
            print("      A truncated or half-written file looks like this. Restore from a backup;")
            print("      do not hand-edit it, because the state root will not match afterwards.")
            return 1
        version = raw.get("version") if isinstance(raw, dict) else None
        print(
            f"version   {version} (this build understands state version {store.STATE_VERSION}; "
            "a legacy document is migrated losslessly on load)"
        )
    else:
        sqlite_version = info.get("sqlite_version", "?")
        print(
            f"schema    {info.get('schema_version')} (this build writes {store.STATE_VERSION}; "
            f"journal mode {info.get('journal_mode')}; SQLite {sqlite_version})"
        )
        print(
            f"wal       {info.get('wal_bytes', 0)} bytes in the write-ahead log "
            f"({info.get('shm_bytes', 0)} bytes of shared memory)"
        )

    # The verdict, from the same code the node trusts: row/meta agreement, every block's hash and
    # transaction root, the link chain, the supply identity and the tip's committed state root.
    report = store.check_state(data_dir)
    if not report["ok"]:
        for problem in report["problems"]:
            print(f"FAIL  {problem}")
        print("      Restore from a backup; do not hand-edit the state.")
        return 1
    chain = report["chain"]
    assert chain is not None  # `ok` implies a loaded chain

    supply = chain.total_supply()
    print(f"height    {chain.height}")
    print(f"tip       {chain.tip.block_hash().hex()}")
    print(
        f"supply    circulating={supply['circulating']} genesis={supply['genesis']} "
        f"minted={supply['minted']}"
    )
    print("ok        the supply identity holds")
    print("ok        the tip's state root matches the ledger")
    if chain.pruned_bodies:
        print(
            f"ok        {chain.pruned_bodies} pruned body record(s) reproduce their historical "
            "hashes (through height "
            f"{chain.pruned_through})"
        )
    if info["format"] != "legacy-json-document":
        print("ok        the database integrity check passed")
    print("PASS  this data directory is consistent")
    return 0


def backup(data_dir: pathlib.Path, destination: pathlib.Path) -> int:
    """Copy the state out and verify the copy by loading it."""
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

    try:
        result = store.backup_state(data_dir, destination)
    except (OSError, ValueError) as error:
        print(f"FAIL  the snapshot could not be written: {error}")
        return 1
    print(
        f"PASS  wrote {destination} ({result['bytes']} bytes, {result['format']})"
    )
    print(f"      sha256 {result['sha256']}")
    print("      The snapshot was re-verified after copying; it loads and its ledger matches")
    print("      the state root its own tip committed to.")
    print("      Keep the wallet phrase separately. The chain and the phrase are a matched pair:")
    print("      outputs on the chain belong to keys derived from the phrase.")
    return 0


def _snapshot_tip(snapshot: pathlib.Path) -> tuple[str | None, int | None]:
    """The tip hash and height of a snapshot, verified in a staging directory it cannot escape."""
    staging = snapshot.parent / (snapshot.name + ".restore-check")
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        shutil.copy2(snapshot, _state_file(staging))
        report = store.check_state(staging)
        if not report["ok"]:
            for problem in report["problems"]:
                print(f"FAIL  the snapshot does not verify: {problem}")
            return None, None
        chain = report["chain"]
        assert chain is not None
        if chain.blocks:
            return chain.tip.block_hash().hex(), chain.height
        return "", -1
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def restore(data_dir: pathlib.Path, snapshot: pathlib.Path, force: bool) -> int:
    """Verify a snapshot, then install it, refusing to overwrite a different ledger without --force."""
    if not snapshot.exists():
        print(f"FAIL  no snapshot at {snapshot}")
        return 1

    # Verify BEFORE touching the live directory. This ordering is the whole point: a restore that
    # copies first and validates second can leave an operator with neither the old ledger nor a
    # working one.
    snapshot_tip, snapshot_height = _snapshot_tip(snapshot)
    if snapshot_tip is None:
        print("REFUSING to restore a snapshot that does not pass its own check.")
        return 1

    state_file = _state_file(data_dir)
    if state_file.exists() and not force:
        try:
            live_tip = store.state_info(data_dir).get("tip") or ""
            live_height = store.state_info(data_dir).get("height")
        except (OSError, ValueError) as error:
            print(f"FAIL  the live state could not be described: {error}")
            return 1
        if live_tip != snapshot_tip:
            print("REFUSING to overwrite a different ledger without --force.")
            print(f"      current  tip {live_tip or '(none)'} at height {live_height}")
            print(f"      snapshot tip {snapshot_tip or '(none)'} at height {snapshot_height}")
            print("      Confirm that the existing chain is disposable before using --force.")
            return 1

    try:
        result = store.install_snapshot(data_dir, snapshot)
    except (OSError, ValueError) as error:
        print(f"FAIL  the snapshot could not be installed: {error}")
        return 1
    print(f"PASS  restored {snapshot} to {result['restored']}")
    print(f"      format {result['format']}, {result['bytes']} bytes")
    print(f"      sha256 {result['sha256']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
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
