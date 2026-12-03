"""S-6: integrity checking, verified backup, and a restore that refuses bad input.

The tool is only worth having if it catches the corruption it claims to, so every test here corrupts a
real data directory and asserts the tool refuses it. A test that only checks the happy path would pass
against a tool that printed "PASS" unconditionally.
"""

import json
import pathlib
import subprocess
import sys

import pytest

from radix_testnet import params as P
from radix_testnet.chain import Chain
from radix_testnet import store

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / "scripts" / "chain_tool.py"


def run(*args):
    """Run the tool as a subprocess, which is how an operator runs it."""
    result = subprocess.run(
        [sys.executable, str(TOOL), *[str(a) for a in args]],
        capture_output=True, text=True, timeout=120,
    )
    return result.returncode, result.stdout + result.stderr


def good_dir(base, extra_blocks=0):
    """A data directory with a real genesis and one mined block.

    The data directory is a SUBdirectory of `base`, never `base` itself: several tests put the
    snapshot beside it and then wipe the data directory, and a snapshot inside the thing being wiped
    is a test that deletes its own fixture.
    """
    data_dir = base / "node"
    data_dir.mkdir(parents=True, exist_ok=True)
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    chain.miner_key = tuple(tuple([5] * 128) for _ in range(4))
    for _ in range(1 + extra_blocks):
        chain.mine(timestamp=chain.tip.timestamp + 120, allow_empty=True)
    store.save_chain(chain, data_dir)
    return data_dir, chain


def test_a_consistent_directory_passes(tmp_path):
    data_dir, chain = good_dir(tmp_path)
    code, out = run("check", data_dir)
    assert code == 0, out
    assert "PASS" in out
    assert chain.tip.block_hash().hex() in out
    # The format line is the operator's answer to "why is this file not JSON any more".
    assert "state-database-wal" in out
    assert "SQLite state database" in out


def test_a_truncated_database_is_detected(tmp_path):
    """The most common real corruption: a half-written file.

    Since PLAN S-1 the file is a SQLite database, so half of it is a corrupt database rather than
    invalid JSON; the operator-facing contract is the same -- refuse, and say what to do.
    """
    data_dir, _ = good_dir(tmp_path)
    state = data_dir / store.STATE_FILE
    payload = state.read_bytes()
    state.write_bytes(payload[: len(payload) // 2])

    code, out = run("check", data_dir)
    assert code == 1, out
    assert "FAIL" in out
    assert "corrupt" in out.lower() or "malformed" in out.lower() or "not a database" in out
    assert "restore from a backup" in out.lower()


def test_a_truncated_legacy_json_file_is_detected(tmp_path):
    """A v8-or-older JSON state file is still detected and refused in the JSON-era language.

    The database migration exists so that old files keep working, not so that a torn one is
    silently upgraded; a truncated JSON file must reach the operator as invalid JSON.
    """
    data_dir = tmp_path / "legacy"
    data_dir.mkdir()
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    store.save_chain_document(chain, data_dir)
    state = data_dir / store.STATE_FILE
    text = state.read_text(encoding="utf-8")
    state.write_text(text[: len(text) // 2], encoding="utf-8")

    code, out = run("check", data_dir)
    assert code == 1, out
    assert "legacy-json-document" in out
    assert "not valid JSON" in out
    assert "do not hand-edit" in out.lower() or "restore from a backup" in out


def test_a_missing_state_file_is_reported_not_crashed(tmp_path):
    data_dir = tmp_path / "empty"
    data_dir.mkdir()
    code, out = run("check", data_dir)
    assert code == 1, out
    assert "no chain state" in out


def test_an_altered_value_is_detected_by_the_state_root(tmp_path):
    """A database that opens but was edited: everything loads, the commitment disagrees."""
    import sqlite3

    data_dir, _ = good_dir(tmp_path)
    state = data_dir / store.STATE_FILE
    with sqlite3.connect(state) as connection:
        altered = connection.execute(
            "UPDATE outputs SET value = value + 1000000 WHERE seq = "
            "(SELECT MIN(seq) FROM outputs)"
        ).rowcount
        connection.commit()
    assert altered == 1, "the fixture must have at least one output to tamper with"

    code, out = run("check", data_dir)
    assert code == 1, out
    assert "state root" in out or "balance" in out or "not balance" in out or "identity" in out


def test_a_future_version_is_refused_by_name(tmp_path):
    import sqlite3

    data_dir, _ = good_dir(tmp_path)
    state = data_dir / store.STATE_FILE
    with sqlite3.connect(state) as connection:
        connection.execute(
            "UPDATE meta SET value = ? WHERE key = 'schema_version'",
            (str(store.STATE_VERSION + 1),),
        )
        connection.commit()

    code, out = run("check", data_dir)
    assert code == 1, out
    assert str(store.STATE_VERSION + 1) in out and "newer" in out


def test_backup_refuses_to_copy_a_corrupt_directory(tmp_path):
    """A verified copy of a corrupt ledger is worse than no backup: it will be restored."""
    data_dir, _ = good_dir(tmp_path)
    state = data_dir / store.STATE_FILE
    state.write_text("{", encoding="utf-8")

    code, out = run("backup", data_dir, tmp_path / "snap.json")
    assert code == 1, out
    assert "REFUSING" in out
    assert not (tmp_path / "snap.json").exists(), "a refused backup must not leave a file behind"


def test_backup_and_restore_round_trip(tmp_path):
    data_dir, chain = good_dir(tmp_path)
    snapshot = tmp_path / "snap.json"

    code, out = run("backup", data_dir, snapshot)
    assert code == 0, out
    assert snapshot.exists()

    # Wipe the directory, then restore into it.
    for child in data_dir.iterdir():
        child.unlink()
    assert run("check", data_dir)[0] == 1

    code, out = run("restore", data_dir, snapshot)
    assert code == 0, out
    code, out = run("check", data_dir)
    assert code == 0, out
    assert chain.tip.block_hash().hex() in out


def test_restore_refuses_a_snapshot_that_does_not_verify(tmp_path):
    data_dir, _ = good_dir(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text('{"version": 3, "blocks": []}', encoding="utf-8")

    code, out = run("restore", data_dir, bad)
    assert code == 1, out
    assert "REFUSING" in out


def test_restore_refuses_to_overwrite_a_different_ledger_without_force(tmp_path):
    data_dir, _ = good_dir(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    # One extra block, or the two ledgers are byte-identical and there is nothing to refuse.
    other_dir, _ = good_dir(other, extra_blocks=1)
    snapshot = tmp_path / "snap.json"
    assert run("backup", other_dir, snapshot)[0] == 0

    # The live directory now holds a DIFFERENT ledger than the snapshot.
    code, out = run("restore", data_dir, snapshot)
    assert code == 1, out
    assert "--force" in out

    code, out = run("restore", data_dir, snapshot, "--force")
    assert code == 0, out
