"""S-2: schema versioning and forward migrations.

`STATE_VERSION` used to be a tripwire: `chain_from_dict` refused anything that was not exactly the
current number, so the first field added after launch would have made every existing database
unloadable and the only remedy would have been deleting it. This file tests the mechanism that
replaces the tripwire.

Four properties, each of which can fail independently:

1. an old database migrates forward and round-trips through the real loader;
2. a database from a NEWER node is refused with both versions named, never coerced;
3. the migration is idempotent, because a crash between migrating and writing back means it runs
   again;
4. an interrupted write leaves the original file intact rather than truncated.

Plus the precedent the item asked for: a missing field is its default, not a load failure, and the
test names which fields.
"""

import json
import pathlib
import tempfile

import pytest

from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.chain import Chain


def real_chain(blocks: int = 2):
    """A real chain with real blocks, so the fixtures are the actual wire format."""
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    stamp = chain.tip.timestamp
    for index in range(blocks):
        stamp += 40
        chain.miner_key = tuple(tuple([index + 2] * 128) for _ in range(4))
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain, parameters


def downgrade_to_v1(payload: dict) -> dict:
    """Turn a current-format payload into a plausible v1 one.

    v1 predates the ledger accounting, the state root and the coinbase key, so those keys are
    removed rather than blanked -- which is what a real old file looks like.
    """
    old = {key: value for key, value in payload.items() if key not in {
        "minted", "spent_atoms", "created_atoms", "burned_atoms",
        "immature", "treasury", "genesis_allocations",
    }}
    old["version"] = 1
    old["blocks"] = [
        {key: value for key, value in block.items() if key not in {"target", "coinbase", "state_root"}}
        for block in payload["blocks"]
    ]
    return old


def write_payload(directory: pathlib.Path, payload: dict) -> pathlib.Path:
    path = directory / store.STATE_FILE
    path.write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
    return path


def test_a_v1_database_migrates_forward_and_round_trips():
    chain, parameters = real_chain()
    current = store.chain_to_dict(chain)
    assert current["version"] == store.STATE_VERSION

    with tempfile.TemporaryDirectory() as work:
        directory = pathlib.Path(work)
        path = write_payload(directory, downgrade_to_v1(current))
        original = path.read_bytes()

        loaded = store.load_chain(directory, parameters, lambda *a, **k: True)

        assert loaded is not None
        assert loaded.height == chain.height, "the migrated chain lost blocks"
        assert loaded.minted == 0, "v1 had no accounting, so it migrates as zero minted"

        # The migration was written back as the state database (PLAN S-1). The JSON document
        # survives as the export/migration format, so the same claims are checked through it.
        info = store.state_info(directory)
        assert info["format"] == "state-database-wal"
        assert info["schema_version"] == store.STATE_VERSION
        reopened = store.load_chain(directory, parameters, lambda *a, **k: True)
        document = store.chain_to_dict(reopened)
        assert document["minted"] == 0
        assert document["blocks"][0]["state_root"] == ""
        assert document["blocks"] == store.chain_to_dict(loaded)["blocks"]
        # The original file is preserved by name, byte for byte, because an operator must be able
        # to get back to the file a migration replaced.
        backup = directory / store.MIGRATION_BACKUP_FILE
        assert backup.exists()
        assert backup.read_bytes() == original


def test_a_newer_database_is_refused_with_both_versions_named():
    chain, _parameters = real_chain(blocks=0)
    future = store.chain_to_dict(chain)
    future["version"] = store.STATE_VERSION + 1

    with pytest.raises(store.StateVersionError) as caught:
        store.migrate(future)

    message = str(caught.value)
    assert str(store.STATE_VERSION + 1) in message, "the refusing message must name the file's version"
    assert str(store.STATE_VERSION) in message, "it must name the version this build understands"
    assert "upgrade" in message.lower()


def test_a_newer_database_is_never_coerced_or_half_loaded():
    """Refusal must be a refusal: nothing is written and nothing is returned."""
    chain, parameters = real_chain(blocks=1)
    future = store.chain_to_dict(chain)
    future["version"] = store.STATE_VERSION + 1

    with tempfile.TemporaryDirectory() as work:
        directory = pathlib.Path(work)
        path = write_payload(directory, future)
        before = path.read_bytes()

        with pytest.raises(store.StateVersionError):
            store.load_chain(directory, parameters, lambda *a, **k: True)

        assert path.read_bytes() == before, "a refused database was modified"


def test_migrating_twice_is_the_same_as_migrating_once():
    chain, _parameters = real_chain(blocks=2)
    once = store.migrate(downgrade_to_v1(store.chain_to_dict(chain)))
    twice = store.migrate(store.migrate(downgrade_to_v1(store.chain_to_dict(chain))))
    assert once == twice


def test_migrating_a_current_database_changes_nothing():
    chain, _parameters = real_chain(blocks=1)
    current = store.chain_to_dict(chain)
    assert store.migrate(current) == current, (
        "migrating an up-to-date database must be a no-op, or every load rewrites the file"
    )


def test_an_interrupted_write_leaves_the_original_database_intact(monkeypatch):
    """Crash safety: a failure inside the write must not truncate what was already there."""
    chain, parameters = real_chain(blocks=1)
    v1 = downgrade_to_v1(store.chain_to_dict(chain))

    with tempfile.TemporaryDirectory() as work:
        directory = pathlib.Path(work)
        path = write_payload(directory, v1)
        before = path.read_bytes()

        def broken_fsync(fd):  # noqa: ARG001 - signature must match os.fsync
            raise OSError("disk went away during the write")

        monkeypatch.setattr(store.os, "fsync", broken_fsync)

        loaded = store.load_chain(directory, parameters, lambda *a, **k: True)

        # The chain still loaded, because the migration happened in memory and is idempotent.
        assert loaded is not None
        assert loaded.height == chain.height
        # And the file is untouched: still v1, still byte-identical.
        assert path.read_bytes() == before, "an interrupted migration corrupted the original file"
        assert json.loads(before)["version"] == 1
        assert not (directory / store.MIGRATION_BACKUP_FILE).exists(), (
            "an interrupted migration left a partial backup behind"
        )

        # With the write fixed, the next load migrates and persists as the database.
        monkeypatch.undo()
        store.load_chain(directory, parameters, lambda *a, **k: True)
        info = store.state_info(directory)
        assert info["format"] == "state-database-wal"
        assert info["schema_version"] == store.STATE_VERSION
        assert (directory / store.MIGRATION_BACKUP_FILE).read_bytes() == before
        assert store.load_chain(directory, parameters, lambda *a, **k: True).height == chain.height


def test_no_temporary_file_is_left_behind_after_an_interrupted_write(monkeypatch):
    chain, parameters = real_chain(blocks=1)

    with tempfile.TemporaryDirectory() as work:
        directory = pathlib.Path(work)
        write_payload(directory, downgrade_to_v1(store.chain_to_dict(chain)))

        def broken_fsync(fd):  # noqa: ARG001
            raise OSError("disk went away during the write")

        monkeypatch.setattr(store.os, "fsync", broken_fsync)
        store.load_chain(directory, parameters, lambda *a, **k: True)

        leftovers = [item.name for item in directory.iterdir() if item.name.startswith(".tmp-")]
        assert not leftovers, f"interrupted write left temporary files behind: {leftovers}"


def test_a_file_with_no_version_is_treated_as_the_oldest_schema():
    """Versioning itself is newer than some of the files in the wild."""
    payload = {"blocks": [], "outputs": [], "depth": 2}
    migrated = store.migrate(payload)
    assert migrated["version"] == store.STATE_VERSION
    assert migrated["minted"] == 0


def test_a_non_numeric_version_is_refused_rather_than_guessed():
    with pytest.raises(store.StateVersionError, match="non-numeric"):
        store.migrate({"version": "two", "blocks": []})


def test_a_missing_migration_step_is_refused_with_the_version():
    """A registry with a gap must say so, not apply the wrong step."""
    with pytest.raises(store.StateVersionError, match="no migration from chain state version 0"):
        store.migrate({"version": 0, "blocks": []})


def test_state_version_error_is_still_a_value_error():
    """Existing handlers catch ValueError; the new type must not break them."""
    assert issubclass(store.StateVersionError, ValueError)


def test_the_fields_made_backward_compatible_are_the_documented_ones():
    """The precedent the item asked for, asserted field by field.

    A v1 payload carries none of these, and each is filled with the default the loader has always
    used rather than failing the load.
    """
    migrated = store.migrate({"version": 1, "blocks": [{"height": 0}]})

    assert migrated["minted"] == 0
    assert migrated["spent_atoms"] == 0
    assert migrated["created_atoms"] == 0
    assert migrated["burned_atoms"] == 0
    assert migrated["immature"] == {}
    assert migrated["treasury"] == {}
    assert migrated["outputs"] == []
    assert migrated["spent_tags"] == []
    assert migrated["extra_pool"] == []
    assert migrated["mempool"] == []

    # Per-block fields, which are header fields and therefore affect the hash.
    block = migrated["blocks"][0]
    assert block["target"] == 0
    assert block["coinbase"] == ""
    assert block["state_root"] == ""


def test_the_migration_does_not_mutate_its_input():
    """A caller holding the decoded payload must not find it changed underneath them."""
    payload = {"version": 1, "blocks": [{"height": 0}]}
    store.migrate(payload)
    assert payload == {"version": 1, "blocks": [{"height": 0}]}, (
        "migrate() mutated the payload it was given"
    )

def test_a_pre_s4_database_is_refused_at_load():
    """A v3 database that carries a retired transaction envelope must refuse, not load.

    S-4 replaced position-referenced rings with key-hash references. Before this bump, such a file
    LOADED: the blocks parsed, the ledger rebuilt, the node came up -- and then it could not mine,
    relay or validate a successor, because the first transaction it touched carried a retired
    envelope. Failing far from the cause is worse than failing at load, because by then an operator
    believes the node started.
    """
    from radix_testnet import chain as C, store
    from radix_testnet import params as P

    base = store.chain_to_dict(C.Chain(parameters=P.parameters(), depth=P.DEPTH))
    base["version"] = 3
    base["blocks"] = [{"height": 0, "transactions": [{"v": C.ENVELOPE_V1}]}]
    with pytest.raises(store.StateVersionError, match="S-4"):
        store.migrate(base)


def test_a_v3_database_with_no_retired_transactions_migrates():
    """The bump is about the ENVELOPE, not about the version number itself."""
    from radix_testnet import chain as C, store
    from radix_testnet import params as P

    payload = store.chain_to_dict(C.Chain(parameters=P.parameters(), depth=P.DEPTH))
    payload["version"] = 3
    payload["blocks"] = []
    migrated = store.migrate(payload)
    assert migrated["version"] == store.STATE_VERSION


def test_a_pre_p0_1_database_is_refused_at_load():
    """A v4 database carrying a version 3 envelope must refuse, naming P0-1.

    PLAN P0-1 changed no envelope field but changed what a spend proof is checked against, so a
    pre-P0-1 transaction cannot verify. Loading the file would start a node that cannot accept a
    successor -- the same failure mode the S-4 migration exists to prevent, one revision later.
    """
    from radix_testnet import chain as C, params as P

    base = store.chain_to_dict(C.Chain(parameters=P.parameters(), depth=P.DEPTH))
    base["version"] = 4
    base["blocks"] = [{"height": 0, "transactions": [{"v": C.ENVELOPE_V3}]}]
    with pytest.raises(store.StateVersionError, match="P0-1"):
        store.migrate(base)


def test_a_v4_database_with_no_transactions_migrates():
    """An empty pre-P0-1 database has nothing that could fail to verify, so it carries forward."""
    from radix_testnet import chain as C, params as P

    payload = store.chain_to_dict(C.Chain(parameters=P.parameters(), depth=P.DEPTH))
    payload["version"] = 4
    payload["blocks"] = []
    migrated = store.migrate(payload)
    assert migrated["version"] == store.STATE_VERSION


def test_a_pre_f2_database_is_refused_at_load():
    """A v6 database carrying a version 4 transaction must refuse, naming F-2.

    PLAN F-2 moved the envelope to version 5 (the compact encoding). The version 4 transaction
    *means* the same thing, but the payload bytes are what the transaction id and a block's
    transaction root commit to, so every block hash changes. A "migration" would have to rewrite
    and re-hash every block, which is a new chain identity; the honest load-time answer is refusal
    by name, exactly as for the two earlier envelope breaks.
    """
    from radix_testnet import chain as C, params as P

    base = store.chain_to_dict(C.Chain(parameters=P.parameters(), depth=P.DEPTH))
    base["version"] = 6
    base["blocks"] = [{"height": 0, "transactions": [{"v": C.ENVELOPE_V4}]}]
    with pytest.raises(store.StateVersionError, match="F-2"):
        store.migrate(base)
    # The refusal says what is wrong, not just that the build is newer.
    with pytest.raises(store.StateVersionError, match="transaction root"):
        store.migrate(base)


def test_a_v6_database_with_no_transactions_migrates():
    """An empty pre-F-2 database has no ids that could change, so it carries forward."""
    from radix_testnet import chain as C, params as P

    payload = store.chain_to_dict(C.Chain(parameters=P.parameters(), depth=P.DEPTH))
    payload["version"] = 6
    payload["blocks"] = []
    migrated = store.migrate(payload)
    assert migrated["version"] == store.STATE_VERSION


def test_a_v8_document_migrates_to_v9_losslessly():
    """PLAN S-1's bump changes the store, not the chain: the v9 document is the v8 document."""
    chain, _parameters = real_chain(blocks=2)
    current = store.chain_to_dict(chain)
    v8 = {key: value for key, value in current.items()}
    v8["version"] = 8
    migrated = store.migrate(v8)
    assert migrated == {**v8, "version": 9}
    assert (8, 9) in {(start, end) for start, end, _function in store.MIGRATIONS}


def test_a_newer_database_schema_is_refused_by_name(tmp_path):
    """A database from a future build must be named, never coerced or half-read."""
    import sqlite3

    chain, parameters = real_chain(blocks=1)
    store.save_chain(chain, tmp_path)
    with sqlite3.connect(tmp_path / store.STATE_FILE) as connection:
        connection.execute(
            "UPDATE meta SET value = ? WHERE key = 'schema_version'",
            (str(store.STATE_VERSION + 1),),
        )
        connection.commit()

    with pytest.raises(store.StateVersionError) as caught:
        store.load_chain(tmp_path, parameters, lambda *a, **k: True)
    message = str(caught.value)
    assert str(store.STATE_VERSION + 1) in message, "the file's schema version must be named"
    assert str(store.STATE_VERSION) in message, "the build's schema version must be named"
    assert "newer" in message.lower()


def test_an_older_database_schema_is_refused_with_the_json_migration_path_named(tmp_path):
    """There is no database-to-database migration: pre-S-1 state is JSON and migrates there."""
    import sqlite3

    chain, parameters = real_chain(blocks=1)
    store.save_chain(chain, tmp_path)
    with sqlite3.connect(tmp_path / store.STATE_FILE) as connection:
        connection.execute(
            "UPDATE meta SET value = ? WHERE key = 'schema_version'",
            (str(store.STATE_VERSION - 1),),
        )
        connection.commit()

    with pytest.raises(store.StateVersionError) as caught:
        store.load_chain(tmp_path, parameters, lambda *a, **k: True)
    message = str(caught.value)
    assert "older" in message.lower()
    assert "JSON" in message, "the refusal must name the migration that does exist"

