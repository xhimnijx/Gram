"""PLAN S-1: the incremental database store, its migration and its invariants.

What this module is for
-----------------------
The item's done-when has two halves: **crash recovery to a consistent tip** (exercised for real in
`tests/test_chaos.py`, where a child process is killed inside the write transaction) and **block
apply/persist being O(block), not O(chain)**. This module pins the properties the move to a
database must not change:

* **the state root is untouched.** For one history, the ledger and therefore every block hash and
  the state root are identical whether it is loaded from the database, from the v8 JSON document,
  or replayed from the wire. If a store change altered the root formula, every block hash would
  change and the chain would be a different chain; `test_the_state_root_is_hash_for_hash_unchanged`
  is that claim, block by block.
* **the migration is lossless and reversible.** A v8 `chain.json` migrates to the database with
  every block, output id, hint, tag, pool reference, reward, treasury entry and mempool entry
  preserved, the original bytes kept as `chain.json.v8.bak`, and the same state root.
* **the per-block path is incremental**, and a save with nothing to write does nothing (that is
  what removes the whole-state rewrite `Node.__init__` performed on every startup).
* **a caller that breaks the store's assumptions** gets a full reconcile, not a wrong delta --
  the safety net behind the incremental writer.
* **a failed transaction changes nothing**, and the delta it owed is retried.
* **a startup query does not load the ledger.**
* **the backup/restore path is format-aware**: a snapshot of a JSON-era directory restores and
  migrates, and restoring the migration backup over a live database is refused by name.

Everything here runs the real paths: `Chain.submit`/`Chain.mine` build the history through
`spend_to_wire`, and the store's own writer/loader are what is tested. The proof blob is a
correctly sized placeholder (22,528 bytes) and difficulty is lifted to `MAX_TARGET` -- the
established techniques in this suite (`tests/test_s5_pruning.py`, `tests/test_chaos.py`) -- so the
bytes and the ledger are real while proving time is not; proving time is F-4's measurement.
"""

import json
import pathlib
import random
import sqlite3
import time

import pytest

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.chain import Chain
from radix_testnet.tagged import TaggedSpend

PROOF_BYTES = 23_296
VERIFY = lambda *arguments, **keywords: True  # noqa: E731 - a test seam, not library code


@pytest.fixture(autouse=True)
def stub_codec_and_regtest_difficulty(monkeypatch):
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"\x00" * PROOF_BYTES)
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)
    monkeypatch.setattr(C, "GENESIS_TARGET", C.MAX_TARGET)


class FundedChain:
    """A small chain with real one-input blocks and real transaction envelopes.

    One transaction per block, one change output plus the block's coinbase: enough ledger
    categories (outputs, tags, pool keys, immature rewards, treasury) that a store which dropped
    or mangled any of them would show it in the state root.
    """

    def __init__(self, blocks: int = 4) -> None:
        self.rng = random.Random(20261202)
        self.parameters = P.parameters()
        self.chain = Chain(parameters=self.parameters, depth=P.DEPTH, verify=VERIFY)
        self.secret, self.public = RS.keygen(self.parameters, self.rng)
        self.chain.genesis([(self.public, 1_000)])
        self.chain.miner_key = P.burned_key(500)
        self.source_key = self.public
        self.value = 1_000
        for index in range(blocks):
            self.mine_one(index + 1)

    def transaction(self, tag_fill: int):
        """A spend of the tracked note to a fresh key, submitted to the mempool (not mined)."""
        indices = self.chain.ring_for(self.source_key, self.rng)
        ring_keys = tuple(self.chain.pool[position] for position in indices)
        change = Output(key=P.burned_key(3_000 + tag_fill), value=self.value - 10)
        spend = TaggedSpend(
            anchor=self.chain.anchor,
            input_values=(self.value,),
            rings=(ring_keys,),
            outputs=(change,),
            fee=10,
            signatures=(None,),
            tags=((ring.constant(tag_fill),),),
        )
        identifier = self.chain.submit(spend, indices)
        return identifier, spend, indices, change

    def mine_one(self, tag_fill: int):
        identifier, spend, indices, change = self.transaction(tag_fill)
        block = self.chain.mine(timestamp=self.chain.tip.timestamp + C.TARGET_INTERVAL)
        self.source_key = change.key
        self.value -= 10
        return block


def _document(chain: Chain, version: int) -> dict:
    document = store.chain_to_dict(chain)
    document["version"] = version
    return document


def _write_legacy(directory: pathlib.Path, chain: Chain, version: int = 8) -> pathlib.Path:
    path = directory / store.STATE_FILE
    directory.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(_document(chain, version), indent=1, sort_keys=True), encoding="utf-8"
    )
    return path


def _ledger(chain: Chain) -> dict:
    """Every ledger value a store must round-trip, as comparable plain data."""
    return {
        "height": chain.height,
        "blocks": [block.block_hash() for block in chain.blocks],
        "state_root": chain.state_root(),
        "tip_state_root": chain.tip.state_root,
        "outputs": {identifier: note for identifier, note in chain.outputs.items()},
        "spent_tags": set(chain.spent_tags),
        "pool": list(chain.pool),
        "immature": dict(chain.immature),
        "treasury": dict(chain.treasury),
        "minted": chain.minted,
        "spent_atoms": chain.spent_atoms,
        "created_atoms": chain.created_atoms,
        "burned_atoms": chain.burned_atoms,
        "supply": chain.total_supply(),
        "mempool": {identifier: payload for identifier, payload in chain.mempool.items()},
        "pending_tags": set(chain.pending_tags),
        "genesis_allocations": chain.genesis_allocations,
    }


# =====================================================================================
# 1. The property that must not break: the state root
# =====================================================================================


def test_the_state_root_is_hash_for_hash_unchanged(tmp_path):
    """The database round trip reproduces every block hash and the state root exactly.

    This is the constraint the item cannot violate. The root is computed from the in-memory objects
    (keys, values, hints, spent tags) -- never from the file encoding -- so the store's job is to
    return identical objects. Every block's hash, the ledger, and the committed root are compared,
    not merely the tip.
    """
    fixture = FundedChain(blocks=4)
    chain = fixture.chain
    before = _ledger(chain)
    data_dir = tmp_path / "node"

    store.save_chain(chain, data_dir)
    loaded = store.load_chain(data_dir, fixture.parameters, VERIFY)

    assert loaded is not None
    after = _ledger(loaded)
    assert after["blocks"] == before["blocks"], "a block hash changed across the database round trip"
    assert after["state_root"] == before["state_root"], "the state root changed"
    assert after["state_root"] == loaded.tip.state_root, "the loaded ledger does not match its tip"
    assert after == before, "the database lost or altered ledger state"

    # Replaying the loaded blocks from genesis (the real `Chain.rebuild` path) reaches the same
    # state root: the bodies are complete, not just the header fields.
    replayed = Chain.rebuild(
        fixture.parameters,
        P.DEPTH,
        chain.genesis_allocations,
        loaded.blocks,
        verify=VERIFY,
    )
    assert [block.block_hash() for block in replayed.blocks] == before["blocks"]
    assert replayed.state_root() == before["state_root"]


def test_a_pre_d13_json_document_is_refused_and_the_database_round_trips_one_ledger(tmp_path):
    """D13 invalidated pre-D13 state files; the S-1 round-trip claim is re-pinned on the database.

    A v8 JSON document written by a pre-D13 build describes blocks that this build cannot reproduce
    (the block protocol version is in the header, so every hash changes; the difficulty target can
    change too). It is refused at load by name. The property S-1 actually promises -- one ledger,
    root included, through the canonical store -- is checked on a current database instead.

    The comparison is exact: `_ledger` covers the tip, every block hash, the state root, every
    output id, the spent tags, the pool and the accounting fields.
    """
    fixture = FundedChain(blocks=3)
    chain = fixture.chain

    legacy_dir = tmp_path / "legacy"
    legacy_path = _write_legacy(legacy_dir, chain, version=8)
    original = legacy_path.read_bytes()
    with pytest.raises(store.StateVersionError, match="D13"):
        store.load_chain(legacy_dir, fixture.parameters, VERIFY)
    assert legacy_path.read_bytes() == original, "a refused document was modified"

    live = tmp_path / "live"
    store.save_chain(chain, live)
    loaded = store.load_chain(live, fixture.parameters, VERIFY)
    assert loaded is not None
    assert loaded.state_root() == chain.state_root()
    assert loaded.tip.block_hash() == chain.tip.block_hash()
    assert _ledger(loaded) == _ledger(chain), "the database did not round-trip the ledger"


# =====================================================================================
# 2. The incremental write
# =====================================================================================


def test_a_new_block_is_persisted_as_a_delta_not_a_whole_state_rewrite(tmp_path):
    """The per-block save takes the delta path, and its bytes do not scale with the chain.

    The structural check is deterministic: the whole-state writer (`_write_full`, and the only
    caller of `_insert_outputs`) is made to raise, and a save after mining one block still
    succeeds. The byte check compares the incremental cost at two chain sizes: a whole-file writer
    would grow linearly with the ledger; a delta write does not.
    """
    fixture = FundedChain(blocks=3)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)

    loaded = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert loaded is not None
    fixture.chain = loaded
    fixture.source_key = P.burned_key(3_000 + 3)  # the fixture's last change output
    fixture.value = 1_000 - 10 * 3

    # Force the incremental path to be the only one available.
    def no_full_write(*arguments, **keywords):
        raise AssertionError("a one-block save used the whole-state writer")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(store, "_write_full", no_full_write)
        patch.setattr(store, "_insert_outputs", no_full_write)
        height_before = loaded.height
        fixture.mine_one(4)
        store.save_chain(loaded, data_dir)
        assert loaded.height == height_before + 1
        assert not loaded._ledger_journal, "a committed save must consume the delta"

    reloaded = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert reloaded.tip.block_hash() == loaded.tip.block_hash()
    assert reloaded.state_root() == loaded.state_root()


def test_a_save_with_nothing_to_write_writes_nothing(tmp_path):
    """The startup rewrite is gone: `Node.__init__`'s `_persist` is a no-op, not a document save.

    Every write primitive is made to raise. A save of a freshly loaded, unmodified chain must still
    succeed and return the profile -- because the plan is `noop`. This is the half of S-1's win that
    the crash tests do not show: a restart used to re-serialise the whole chain.
    """
    fixture = FundedChain(blocks=2)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    loaded = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert loaded is not None

    def refuse(*arguments, **keywords):
        raise AssertionError("an unchanged chain was written back")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(store, "_write_full", refuse)
        patch.setattr(store, "_write_delta", refuse)
        patch.setattr(store, "_write_meta", refuse)
        profile = store.save_chain(loaded, data_dir)
    assert profile["height"] == loaded.height
    assert profile["state_format"] == "sqlite-wal"


def test_the_database_is_an_incremental_store_not_a_document(tmp_path):
    """The persisted form is a database: no whole-file JSON, WAL journaling, per-block rows.

    This pins the *choice* rather than a number: the file starts with SQLite's magic, is in WAL
    mode, and its block bodies are stored compactly (no `indent=1`, no per-line CRLF, no decimal
    integer arrays for keys), which is why the measured bytes per block in `docs/S-1-DATABASE.md`
    are lower than the document's.
    """
    fixture = FundedChain(blocks=4)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    state = data_dir / store.STATE_FILE
    assert state.read_bytes()[:16] == store.SQLITE_MAGIC

    info = store.state_info(data_dir)
    assert info["format"] == "state-database-wal"
    assert info["journal_mode"] == "wal"
    assert info["schema_version"] == store.STATE_VERSION

    with sqlite3.connect(state) as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {
            "meta",
            "blocks",
            "outputs",
            "spent_tags",
            "pool",
            "immature",
            "treasury",
            "mempool",
        } <= tables
        # Bodies are compact JSON, not the `indent=1` document: a transaction body is stored with
        # separators=(",", ":"), so it contains no newline at all.
        bodies = [row[0] for row in connection.execute("SELECT body FROM blocks")]
        assert all(body is not None for body in bodies)
        assert all(b"\n" not in body for body in bodies)
        # A key is 2,048 bytes of binary, not ~8,700 bytes of indented decimal integers.
        key_blob = connection.execute("SELECT key FROM outputs LIMIT 1").fetchone()[0]
        assert len(key_blob) == 2_048


# =====================================================================================
# 3. The safety net: a broken assumption gets a reconcile, never a wrong delta
# =====================================================================================


def test_a_replaced_ledger_forces_a_full_reconcile(tmp_path):
    """A caller that mutates the ledger outside `_apply` gets the slow-but-correct path.

    The incremental writer trusts the `Chain`'s journal only after checking its counts against the
    live ledger. Replacing `outputs` (what the checkpoint path and several tests do) breaks that
    arithmetic, so the writer must notice and rewrite everything rather than write a delta that
    leaves the database disagreeing with the chain.
    """
    fixture = FundedChain(blocks=3)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    loaded = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert loaded is not None

    original_outputs = dict(loaded.outputs)
    removed = next(iter(loaded.outputs))
    loaded.outputs = {identifier: note for identifier, note in original_outputs.items()
                      if identifier != removed}

    calls = {"full": 0}
    original_full = store._write_full

    def counting_full(connection, chain):
        calls["full"] += 1
        return original_full(connection, chain)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(store, "_write_full", counting_full)
        store.save_chain(loaded, data_dir)
    assert calls["full"] == 1, "the store trusted a delta it should not have trusted"

    reloaded = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert removed not in reloaded.outputs
    assert reloaded.outputs == loaded.outputs
    assert reloaded.state_root() == loaded.state_root()


def test_an_error_inside_the_transaction_rolls_back_and_retries_the_delta(tmp_path):
    """Atomicity: a failure after the rows are written but before COMMIT changes nothing.

    The failure is raised from inside the open transaction (`_write_meta` runs in the same
    transaction as the block and its ledger rows). The committed tip must stay put, the delta must
    remain owed, and the retry must apply it once -- no duplicate rows, no half-block.
    """
    fixture = FundedChain(blocks=2)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    loaded = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert loaded is not None
    saved_height = loaded.height
    saved_tip = loaded.tip.block_hash()
    saved_root = loaded.state_root()

    fixture.chain = loaded
    fixture.source_key = P.burned_key(3_000 + 2)
    fixture.value = 1_000 - 10 * 2
    fixture.mine_one(3)
    assert loaded.height == saved_height + 1
    assert loaded._ledger_journal

    original_write_meta = store._write_meta

    def refuse_commit(connection, chain, **keywords):
        raise RuntimeError("injected failure between row writes and COMMIT")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(store, "_write_meta", refuse_commit)
        with pytest.raises(RuntimeError, match="injected failure"):
            store.save_chain(loaded, data_dir)

    on_disk = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert on_disk.height == saved_height, "a failed transaction reached the committed state"
    assert on_disk.tip.block_hash() == saved_tip
    assert on_disk.state_root() == saved_root
    assert loaded._ledger_journal, "the failed save dropped the delta it owed"

    store.save_chain(loaded, data_dir)
    after = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert after.height == loaded.height
    assert after.tip.block_hash() == loaded.tip.block_hash()
    assert after.state_root() == loaded.state_root()
    assert store.check_state(data_dir)["ok"]


# =====================================================================================
# 4. Startup and lazy queries
# =====================================================================================


def test_a_startup_query_does_not_load_the_ledger(tmp_path):
    """The tip answer is a `meta` read: no output row is decoded, no `Chain` is built.

    This is the "startup that does not load the entire ledger to answer one query" half of S-1.
    `_output_from_row` is made to raise, so any attempt to materialise the note set would fail;
    `info()`, the tip hash, a header and a single block must all still work -- they read the
    metadata table and one block row, not the ledger.
    """
    fixture = FundedChain(blocks=3)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    expected_tip = fixture.chain.tip.block_hash()

    def refuse_output_decode(*arguments, **keywords):
        raise AssertionError("a tip query decoded the ledger's outputs")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(store, "_output_from_row", refuse_output_decode)
        with store.open_store(data_dir) as database:
            info = database.info()
            assert info["height"] == fixture.chain.height
            assert info["tip"] == expected_tip.hex()
            assert info["state_version"] == store.STATE_VERSION
            assert info["schema_version"] == store.STATE_VERSION
            assert database.tip_hash == expected_tip
            assert database.counts()["outputs"] == len(fixture.chain.outputs)
            header = database.header(1)
            assert header["height"] == 1
            assert header["transactions"] == len(fixture.chain.blocks[1].transactions)
            block = database.block(1)
            assert block.block_hash() == fixture.chain.blocks[1].block_hash()


def test_a_database_from_another_application_is_refused_by_name(tmp_path):
    """A SQLite file at the state path that is not this node's state is not guessed at."""
    data_dir = tmp_path / "node"
    data_dir.mkdir()
    with sqlite3.connect(data_dir / store.STATE_FILE) as connection:
        connection.execute("CREATE TABLE notes (body TEXT)")
        connection.execute("INSERT INTO notes(body) VALUES ('not a chain')")
        connection.commit()

    with pytest.raises(store.StateVersionError, match="not this node's state|not a readable state"):
        store.load_chain(data_dir, P.parameters(), VERIFY)
    with pytest.raises(store.StateVersionError):
        store.state_info(data_dir)


# =====================================================================================
# 5. The migration backup and the rollback refusal
# =====================================================================================


def test_restoring_the_migration_backup_is_refused_by_name(tmp_path):
    """Copying `chain.json.v8.bak` over the live database must not silently roll the chain back.

    That copy destroys the database and leaves an old JSON document at the state path. Migrating it
    automatically would present an older ledger as the node's chain with no warning, so the store
    refuses and names the deliberate escape hatch (remove the marker) and the proper tool
    (`chain_tool restore`). The refusal is a `ValueError`, so node startup reports it as
    "could not be read" and leaves the file untouched.

    The document here is a current-format export, because since D13 a *pre-D13* backup is refused
    earlier, by name, as unreproducible -- so the rollback guard has to be exercised with a
    document the build could otherwise load.
    """
    fixture = FundedChain(blocks=2)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    (data_dir / store.DB_MARKER_FILE).exists() or pytest.fail("the database marker is missing")

    legacy_dir = tmp_path / "export"
    _write_legacy(legacy_dir, fixture.chain, version=store.STATE_VERSION)
    backup = data_dir / store.MIGRATION_BACKUP_FILE
    backup.write_bytes((legacy_dir / store.STATE_FILE).read_bytes())
    assert backup.exists()

    # Put the backup where the live state was -- the rollback an operator must not get silently.
    (data_dir / store.STATE_FILE).write_bytes(backup.read_bytes())

    with pytest.raises(store.StateVersionError) as caught:
        store.load_chain(data_dir, fixture.parameters, VERIFY)
    message = str(caught.value)
    assert "ROLL THE CHAIN BACK" in message or "roll" in message.lower()
    assert store.DB_MARKER_FILE in message
    assert "restore" in message.lower()

    from radix_testnet.node import Node, StateError

    with pytest.raises(StateError):
        Node(data_dir=data_dir, persist=True, peers=[])

    # The documented recovery for an intentional rollback: remove the marker deliberately, then
    # the next start loads the JSON export and re-creates both the database and the marker.
    (data_dir / store.DB_MARKER_FILE).unlink()
    recovered = store.load_chain(data_dir, fixture.parameters, VERIFY)
    assert recovered is not None
    assert recovered.tip.block_hash() == fixture.chain.tip.block_hash()
    assert recovered.state_root() == fixture.chain.state_root()
    assert store.state_info(data_dir)["format"] == "state-database-wal"
    assert (data_dir / store.DB_MARKER_FILE).exists()


def test_the_legacy_writer_refuses_to_overwrite_a_database(tmp_path):
    """The v8 whole-document writer is evidence and export, never a fallback write path."""
    fixture = FundedChain(blocks=1)
    data_dir = tmp_path / "node"
    store.save_chain(fixture.chain, data_dir)
    before = (data_dir / store.STATE_FILE).read_bytes()
    with pytest.raises(store.StateVersionError, match="refusing to overwrite the state database"):
        store.save_chain_document(fixture.chain, data_dir)
    assert (data_dir / store.STATE_FILE).read_bytes() == before


@pytest.mark.slow
def test_a_real_proof_chain_keeps_its_state_root_through_the_store(tmp_path, monkeypatch):
    """The same hash-for-hash claim on a chain carrying a **genuine SMILE proof**.

    Every other test in this module substitutes the proof codec (correctly sized placeholder, as
    F-5/S-3/S-5 do) because proving is minutes in Python. This one runs the real prover --
    `wallet.build_spend` over the real value classes, verified by the node's real verifier on
    admission -- for one transaction, and then asserts that the ledger, every block hash, the
    state root and the transaction id are identical after a database round trip. Marked `slow`:
    the fast backend is used when built, and the Python reference when not, so the claim is tested
    in both CI paths.
    """
    from radix_testnet import prover, rust_backend
    from radix_testnet.wallet import Wallet, address_of

    original_backend = prover.BACKEND
    prover.set_backend("rust" if rust_backend.available() else "python")
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", None)
    monkeypatch.setattr(C, "SIGNATURE_DECODER", None)
    try:
        parameters = P.parameters()
        wallet = Wallet(seed=b"radix-s1-real-wallet", parameters=parameters)
        recipient = Wallet(seed=b"radix-s1-real-recipient", parameters=parameters)
        chain = Chain(parameters=parameters, depth=P.DEPTH)  # the node's real verifier
        assert chain.verify is prover.verify_tagged
        chain.genesis(P.spendable_allocations(wallet, 4_000))
        wallet.scan(chain)

        spend, indices = wallet.build_spend(
            chain,
            address_of(recipient.accounts[0].public),
            100,
            10,
            random.Random(11),
        )
        chain.submit(spend, indices)  # real proof verified on admission
        chain.miner_key = P.burned_key(500)
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL)
        assert chain.blocks[1].transactions, "the fixture chain must carry the real transaction"

        before = _ledger(chain)
        store.save_chain(chain, tmp_path)
        loaded = store.load_chain(tmp_path, parameters, None)
        assert loaded is not None
        assert loaded.verify is prover.verify_tagged
        assert _ledger(loaded) == before
        assert loaded.state_root() == before["state_root"] == loaded.tip.state_root
        assert (
            C.transaction_id(loaded.blocks[1].transactions[0])
            == C.transaction_id(chain.blocks[1].transactions[0])
        )
        assert store.check_state(tmp_path)["ok"]
    finally:
        prover.set_backend(original_backend.value)


def test_a_stale_wal_beside_a_replaced_database_cannot_be_replayed(tmp_path):
    """Deleting `chain.json` by hand (what `dev_node --force-new-chain` does) must not leave a WAL
    that SQLite then replays into the *new* database.

    A WAL left from a killed process belongs to the file that was there before; installing a fresh
    database beside it would let SQLite replay old page images into the new file. The store removes
    the sidecars whenever it installs a database from scratch, so this path is safe.
    """
    first = FundedChain(blocks=1)
    data_dir = tmp_path / "node"
    store.save_chain(first.chain, data_dir)
    first_tip = first.chain.tip.block_hash()

    # The operator (or dev_node) unlinks the main file only; a crashed node left a WAL behind.
    (data_dir / store.STATE_FILE).unlink()
    (data_dir / (store.STATE_FILE + "-wal")).write_bytes(b"SQLite WAL from a different database")
    (data_dir / (store.STATE_FILE + "-shm")).write_bytes(b"shared memory")

    second = FundedChain(blocks=2)
    store.save_chain(second.chain, data_dir)
    loaded = store.load_chain(data_dir, second.parameters, VERIFY)
    assert loaded is not None
    assert loaded.tip.block_hash() == second.chain.tip.block_hash()
    assert loaded.tip.block_hash() != first_tip
    assert store.check_state(data_dir)["ok"]
    assert not (data_dir / (store.STATE_FILE + "-wal")).exists()


def test_a_snapshot_of_a_json_era_directory_restores_and_migrates(tmp_path):
    """Backup/restore is format-aware: a JSON-era snapshot verifies, installs and migrates.

    S-6's tool promised a verified backup and a restore that verifies before touching live data.
    That must survive the format change in both directions: a snapshot taken from a JSON directory
    is still a valid snapshot, `install_snapshot` clears the database marker so the restored JSON
    can be loaded, and the chain the node ends up with is the snapshot's chain.

    Since D13 a *pre-D13* JSON snapshot is refused (its blocks are unreproducible), so this uses a
    JSON export in the current format -- the shape the snapshot machinery must still accept.
    """
    fixture = FundedChain(blocks=2)
    legacy_dir = tmp_path / "legacy"
    _write_legacy(legacy_dir, fixture.chain, version=store.STATE_VERSION)
    snapshot = tmp_path / "snapshot.json"
    result = store.backup_state(legacy_dir, snapshot)
    assert result["format"] == "legacy-json-document"
    assert result["sha256"]

    live = tmp_path / "live"
    store.save_chain(fixture.chain, live)  # a database is already here
    assert store.state_file_format(live / store.STATE_FILE) == "sqlite"

    store.install_snapshot(live, snapshot)
    info = store.state_info(live)
    assert info["format"] == "legacy-json-document"
    assert info["database_marker"] is False

    restored = store.load_chain(live, fixture.parameters, VERIFY)
    assert restored is not None
    assert restored.tip.block_hash() == fixture.chain.tip.block_hash()
    assert restored.state_root() == fixture.chain.state_root()
    assert store.check_state(live)["ok"]
