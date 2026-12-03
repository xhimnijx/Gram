"""PLAN S-5: storage modes that prune block bodies without changing validation.

What this module is for
-----------------------
The done-when is narrow and testable: **both modes run the same validation and report their
storage profile**. So the central test here feeds one shared battery of candidate blocks -- valid
and invalid, one refusal rule each -- to an archival chain and to a pruned chain built from the
same history, and asserts the verdicts are *identical*, character for character. If pruning ever
changed what a node accepts, this test is what fails.

Around that it pins the rest of the item:

* pruning changes no block hash, no state root, no ledger and no supply counter (the header keeps
  the transaction root when the body is dropped);
* a pruned record can never be applied, served or replayed (fail closed, never a silent half-block);
* the storage profile reports what each mode stores, and the measured saving is the bodies;
* the mode is selected by config/environment, is sticky on a pruned directory, and an explicit
  "be archival again" request on a directory whose bodies are gone is refused by name;
* state schema 8 migrates from 7 losslessly and refuses a pruned file that lies about its contents.

The proof verifier is stubbed and difficulty is set to regtest level (`GENESIS_TARGET=MAX_TARGET`)
so a block costs one hash instead of 2^14; both are the established techniques in this suite
(`tests/test_chaos.py`, `tests/test_ledger_properties.py`). What is being tested is storage and the
validation *path*, not SMILE; the real-crypto path is exercised by the existing slow end-to-end
tests, which run in archival mode.
"""

import copy
import dataclasses
import json
import random
import time

import pytest

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.tagged import TaggedSpend

#: The measured tagged-proof size. The bytes matter (a body is mostly proof), the cryptography
#: does not, so the codec is stubbed to a correctly-sized blob exactly as S-3's growth
#: measurement and the other fast chain tests do.
PROOF_BYTES = 23_296


@pytest.fixture(autouse=True)
def stub_codec_and_regtest_difficulty(monkeypatch):
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"\x00" * PROOF_BYTES)
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)
    monkeypatch.setattr(C, "GENESIS_TARGET", C.MAX_TARGET)


#: The environment variables the store reads. Scrubbed per test so an operator's shell cannot
#: change what a test measures (and so `monkeypatch.setenv` in one test cannot leak into another).
@pytest.fixture(autouse=True)
def scrub_mode_environment(monkeypatch):
    monkeypatch.delenv(store.MODE_ENV, raising=False)
    monkeypatch.delenv(store.PRUNE_DEPTH_ENV, raising=False)


class Fixture:
    """A small funded chain plus the material to keep mining one-transaction blocks."""

    def __init__(self, blocks: int = 6) -> None:
        self.rng = random.Random(20261202)
        self.parameters = P.parameters()
        self.chain = C.Chain(
            parameters=self.parameters, depth=2, verify=lambda *args, **kwargs: True
        )
        self.secret, self.public = RS.keygen(self.parameters, self.rng)
        self.chain.genesis([(self.public, 1_000)])
        self.chain.miner_key = P.burned_key(500)
        self.value_in = 1_000
        for index in range(blocks):
            self.mine_one(index + 1)

    def mine_one(self, tag_fill: int):
        """Submit a stub spend and mine it: a block whose body is worth pruning."""
        indices = self.chain.ring_for(self.public, self.rng)
        ring_keys = tuple(self.chain.pool[position] for position in indices)
        change = Output(key=P.burned_key(1_000 + tag_fill), value=self.value_in - 10)
        spend = TaggedSpend(
            anchor=self.chain.anchor,
            input_values=(self.value_in,),
            rings=(ring_keys,),
            outputs=(change,),
            fee=10,
            signatures=(None,),
            tags=((ring.constant(tag_fill),),),
        )
        self.chain.submit(spend, indices)
        return self.chain.mine(timestamp=self.chain.tip.timestamp + C.TARGET_INTERVAL)


def _roundtrip(chain: C.Chain):
    """A deep copy through the real serialiser, so a test cannot mutate a shared baseline."""
    return store.chain_from_dict(store.chain_to_dict(chain), chain.parameters, chain.verify)


def _saved_documents(fixture: Fixture, prune_depth: int = 3):
    """Persist one history in both modes and return the payloads, as a real node would."""
    archival = _roundtrip(fixture.chain)
    pruned = _roundtrip(fixture.chain)
    pruned.prune_bodies(prune_depth)
    return store.chain_to_dict(archival), store.chain_to_dict(pruned)


def _ledger_snapshot(chain: C.Chain) -> dict:
    """Everything that is consensus about a chain's state, minus the block bodies themselves."""
    return {
        "height": chain.height,
        "tip": chain.tip.block_hash().hex(),
        "anchor": chain.anchor.hex(),
        "state_root": chain.state_root().hex(),
        "next_target": chain.next_target(),
        "median_time_past": chain.median_time_past(),
        "cumulative_work": chain.cumulative_work(),
        "finalized_height": chain.finalized_height(),
        "supply": chain.total_supply(),
        "output_ids": sorted(identifier.hex() for identifier in chain.outputs),
        "output_values": sorted(note.value for note in chain.outputs.values()),
        "spent_tags": sorted(tag.hex() for tag in chain.spent_tags),
        "pool_keys": sorted(json.dumps([list(poly) for poly in key]) for key in chain.pool),
        "minted": chain.minted,
        "spent_atoms": chain.spent_atoms,
        "created_atoms": chain.created_atoms,
        "burned_atoms": chain.burned_atoms,
        "treasury": dict(chain.treasury),
        "immature": {key.hex(): value for key, value in chain.immature.items()},
        "allocations": chain.allocations_wire(),
    }


# --------------------------------------------------------------------- hashing
def test_pruning_changes_no_block_hash_and_no_consensus_state():
    """A pruned record keeps the transaction root, so every historical hash is still exact."""
    fixture = Fixture(blocks=6)
    hashes = [block.block_hash() for block in fixture.chain.blocks]
    headers = [block.header() for block in fixture.chain.blocks]

    pruned = _roundtrip(fixture.chain)
    dropped = pruned.prune_bodies(3)
    assert dropped == 3, "the three one-transaction blocks below the horizon lost their bodies"

    assert [block.block_hash() for block in pruned.blocks] == hashes
    assert [block.header() for block in pruned.blocks] == headers
    assert pruned.tip.block_hash() == fixture.chain.tip.block_hash(), (
        "pruning the tip's body would break checkpoints, so the tip body is never dropped"
    )
    # The tip's body is still present; everything at or below the horizon that HAD a body is not.
    assert not pruned.blocks[-1].bodies_pruned
    assert all(block.bodies_pruned for block in pruned.blocks[1:4])
    assert not any(block.transactions for block in pruned.blocks[1:4])
    # Genesis has no transactions, so it has no body to drop and stays an ordinary record.
    assert not pruned.blocks[0].bodies_pruned

    assert _ledger_snapshot(pruned) == _ledger_snapshot(fixture.chain)


def test_a_pruned_chain_survives_a_save_and_load_round_trip(tmp_path):
    fixture = Fixture(blocks=6)
    hashes = [block.block_hash().hex() for block in fixture.chain.blocks]

    profile = store.save_chain(
        fixture.chain,
        tmp_path,
        policy=store.StoragePolicy(store.PRUNED, 3, "explicit"),
    )
    assert profile["mode"] == store.PRUNED
    assert profile["bodies_pruned"] == 3

    loaded = store.load_chain(tmp_path, fixture.parameters, fixture.chain.verify)
    assert loaded.storage_mode == store.PRUNED
    assert loaded.prune_depth == 3
    assert loaded.pruned_through == fixture.chain.height - 3
    assert loaded.pruned_bodies == 3
    assert [block.block_hash().hex() for block in loaded.blocks] == hashes
    assert _ledger_snapshot(loaded) == _ledger_snapshot(fixture.chain)
    # A second round trip of an already-pruned chain is byte-identical in shape and still loads.
    again = store.chain_from_dict(
        store.chain_to_dict(loaded), fixture.parameters, fixture.chain.verify
    )
    assert [block.block_hash() for block in again.blocks] == [
        block.block_hash() for block in loaded.blocks
    ]
    assert again.pruned_bodies == 3


# ----------------------------------------------------- the done-when: equality
def _outcome(chain: C.Chain, block: C.Block, *, verify_transactions: bool = True):
    """Run one block through the real `append` and report the verdict, or the exact refusal."""
    try:
        chain.append(block, verify_transactions=verify_transactions)
    except C.ChainError as error:
        return ("rejected", str(error))
    return (
        "accepted",
        chain.tip.block_hash().hex(),
        chain.state_root().hex(),
        chain.next_target(),
        json.dumps(chain.total_supply(), sort_keys=True),
        len(chain.outputs),
        len(chain.spent_tags),
        len(chain.pool),
    )


def test_both_modes_accept_and_reject_exactly_the_same_blocks(monkeypatch):
    """The done-when, tested directly: one shared battery, two modes, identical verdicts.

    A chain restored from a state-only checkpoint and a pruned chain are different things: the
    pruned chain keeps every header and the whole ledger, so every rule that reads history must
    produce the same answer as archival mode -- and so must every refusal.
    """
    fixture = Fixture(blocks=6)
    depth = 3
    archival_payload, pruned_payload = _saved_documents(fixture, depth)
    parameters = fixture.parameters
    verify = fixture.chain.verify

    # Build ONE next block on a scratch copy of the history; the candidates below are all derived
    # from it, so any difference between the two modes is the mode and nothing else.
    scratch = store.chain_from_dict(archival_payload, parameters, verify)
    scratch.miner_key = fixture.chain.miner_key
    next_tag = 400
    indices = scratch.ring_for(fixture.public, fixture.rng)
    ring_keys = tuple(scratch.pool[position] for position in indices)
    spend = TaggedSpend(
        anchor=scratch.anchor,
        input_values=(1_000,),
        rings=(ring_keys,),
        outputs=(Output(key=P.burned_key(7_777), value=990),),
        fee=10,
        signatures=(None,),
        tags=((ring.constant(next_tag),),),
    )
    scratch.submit(spend, indices)
    valid = scratch.mine(timestamp=scratch.tip.timestamp + C.TARGET_INTERVAL)
    assert valid.height == fixture.chain.height + 1

    def halves():
        return (
            store.chain_from_dict(archival_payload, parameters, verify),
            store.chain_from_dict(pruned_payload, parameters, verify),
        )

    candidates = {
        "valid": valid,
        "bad_state_root": dataclasses.replace(valid, state_root=b"\x00" * 32),
        "no_state_root": dataclasses.replace(valid, state_root=b""),
        "stale_timestamp": dataclasses.replace(valid, timestamp=0),
        "future_timestamp": dataclasses.replace(
            valid, timestamp=int(time.time()) + 2 * C.FUTURE_DRIFT
        ),
        "wrong_target": dataclasses.replace(valid, target=max(1, valid.target // 2)),
        "retired_version": dataclasses.replace(valid, version=0),
        "wrong_link": dataclasses.replace(valid, previous=b"\xaa" * 32),
        "too_many_transactions": dataclasses.replace(
            valid, transactions=tuple([valid.transactions[0]]) * (C.MAX_TRANSACTIONS + 1)
        ),
        "duplicate_transaction": dataclasses.replace(
            valid, transactions=(valid.transactions[0], valid.transactions[0])
        ),
    }
    verdicts = {}
    for name, candidate in candidates.items():
        archived, pruned = halves()
        verdicts[name] = (_outcome(archived, candidate), _outcome(pruned, candidate))
        assert verdicts[name][0] == verdicts[name][1], (
            f"pruned and archival nodes disagree about {name}:\n"
            f"  archival: {verdicts[name][0]}\n  pruned:   {verdicts[name][1]}"
        )

    # Every candidate above really was refused (except the control), so "identical" is not
    # "identical acceptance of everything".
    for name in candidates:
        if name == "valid":
            assert verdicts[name][0][0] == "accepted"
        else:
            assert verdicts[name][0][0] == "rejected", name
    assert "same transaction twice" in verdicts["duplicate_transaction"][0][1]

    # A block whose *proof* fails must also be refused identically: that path derives the
    # value-adjusted ring statement from `note_values()` -- i.e. from the ledger the pruned node
    # deliberately retains in full -- so it is the one validation rule most at risk from pruning.
    broken_archival, broken_pruned = halves()
    broken_archival.verify = lambda *args, **kwargs: False
    broken_pruned.verify = lambda *args, **kwargs: False
    proof_verdicts = (
        _outcome(broken_archival, valid),
        _outcome(broken_pruned, valid),
    )
    assert proof_verdicts[0] == proof_verdicts[1], proof_verdicts
    assert proof_verdicts[0][0] == "rejected"
    assert "ring signature does not verify" in proof_verdicts[0][1]

    # And the valid append leaves both modes in exactly the same state, one block deeper.
    archived, pruned = halves()
    assert _outcome(archived, valid) == _outcome(pruned, valid)
    assert archived.tip.block_hash() == pruned.tip.block_hash()
    assert _ledger_snapshot(archived) == _ledger_snapshot(pruned)
    assert len(pruned.blocks) == archived.height + 1


def test_pruning_does_not_change_the_next_block_a_node_would_mine(monkeypatch):
    """Same history, same next block: what a node *builds* must not depend on body retention."""
    fixture = Fixture(blocks=5)
    archival_payload, pruned_payload = _saved_documents(fixture, 2)
    archived = store.chain_from_dict(
        archival_payload, fixture.parameters, fixture.chain.verify
    )
    pruned = store.chain_from_dict(pruned_payload, fixture.parameters, fixture.chain.verify)
    for chain in (archived, pruned):
        chain.verify = lambda *args, **kwargs: True
        chain.miner_key = fixture.chain.miner_key
        indices = chain.ring_for(fixture.public, random.Random(4))
        spend = TaggedSpend(
            anchor=chain.anchor,
            input_values=(1_000,),
            rings=(tuple(chain.pool[position] for position in indices),),
            outputs=(Output(key=P.burned_key(8_888), value=990),),
            fee=10,
            signatures=(None,),
            tags=((ring.constant(4242),),),
        )
        chain.submit(spend, indices)
    archived_block = archived.mine(timestamp=archived.tip.timestamp + C.TARGET_INTERVAL)
    pruned_block = pruned.mine(timestamp=pruned.tip.timestamp + C.TARGET_INTERVAL)
    assert archived_block.block_hash() == pruned_block.block_hash()
    assert archived_block.header() == pruned_block.header()


# ------------------------------------------------------------------- fail closed
def test_a_pruned_record_cannot_be_served_applied_or_replayed():
    fixture = Fixture(blocks=6)
    pruned = _roundtrip(fixture.chain)
    pruned.prune_bodies(3)
    record = next(block for block in pruned.blocks if block.bodies_pruned)

    with pytest.raises(C.ChainError, match="pruned"):
        record.to_wire()
    with pytest.raises(C.ChainError, match="pruned"):
        fixture.chain.append(record)
    with pytest.raises(C.ChainError, match="pruned"):
        fixture.chain._apply(record)
    with pytest.raises(C.ChainError, match="replay"):
        C.Chain.rebuild(
            fixture.parameters,
            fixture.chain.depth,
            fixture.chain.genesis_allocations,
            list(pruned.blocks),
            verify=fixture.chain.verify,
        )


def test_the_tip_body_is_never_pruned_because_checkpoints_serialise_it():
    fixture = Fixture(blocks=4)
    pruned = _roundtrip(fixture.chain)
    with pytest.raises(C.ChainError, match="positive integer"):
        pruned.prune_bodies(0)
    pruned.prune_bodies(1)
    assert not pruned.tip.bodies_pruned
    # The tip still serialises, which is what a checkpoint snapshot needs.
    assert pruned.tip.to_wire()["transactions"]


# ---------------------------------------------------------------- storage profile
def test_each_mode_reports_what_it_stores():
    fixture = Fixture(blocks=6)
    archival = _roundtrip(fixture.chain)
    pruned = _roundtrip(fixture.chain)
    pruned.prune_bodies(3)

    report = archival.storage_profile()
    assert report["mode"] == store.ARCHIVAL
    assert report["bodies_retained"] == report["blocks"] == 7
    assert report["bodies_pruned"] == 0
    assert report["pruned_through"] == -1
    assert report["consensus_state_pruned"] is False
    assert report["validation"].startswith("identical to archival mode")
    assert report["ledger"]["outputs"] == len(archival.outputs) > 0
    assert "pruned" not in report["policy"]["block_bodies"]

    pruned_report = pruned.storage_profile()
    assert pruned_report["mode"] == store.PRUNED
    assert pruned_report["prune_depth"] == 3
    assert pruned_report["bodies_pruned"] == 3
    assert pruned_report["bodies_retained"] == 7 - 3
    assert pruned_report["pruned_through"] == 3
    assert pruned_report["ledger"] == report["ledger"], (
        "the ledger is identical in both modes; only bodies differ"
    )
    assert "3 most recent blocks" in pruned_report["policy"]["block_bodies"]

    # The full status-shaped profile adds the on-disk size and the serialised split.
    measured = store.storage_profile(pruned, None, measure=True)
    assert measured["measured"]["mode"] == store.PRUNED
    assert measured["measured"]["bodies_pruned"] == 3
    assert measured["measured"]["written_bytes"] > 0
    # Every category is real: the ledger categories are the same in both modes.
    archival_measured = store.storage_profile(archival, None, measure=True)["measured"]
    pruned_measured = measured["measured"]
    assert (
        archival_measured["categories_bytes"]["outputs"]
        == pruned_measured["categories_bytes"]["outputs"]
    )
    assert (
        archival_measured["categories_bytes"]["spent_tags"]
        == pruned_measured["categories_bytes"]["spent_tags"]
    )
    assert (
        archival_measured["categories_bytes"]["ring_pool"]
        == pruned_measured["categories_bytes"]["ring_pool"]
    )
    assert pruned_measured["transaction_body_bytes"] < archival_measured["transaction_body_bytes"]

    lines = store.describe_storage(measured)
    assert any("mode: pruned" in line for line in lines)
    assert any("identical to archival" in line for line in lines)


def test_measure_storage_projects_both_modes_from_one_history(tmp_path):
    """`measure_storage` is the honest comparison: same blocks, same encoder, one variable."""
    fixture = Fixture(blocks=8)
    result = store.measure_storage(fixture.chain, prune_depth=4)
    assert result["archival"]["mode"] == store.ARCHIVAL
    assert result["pruned"]["mode"] == store.PRUNED
    assert result["saved_written_bytes"] > 0
    assert result["pruned"]["written_bytes"] < result["archival"]["written_bytes"]
    assert result["saved_compact_bytes"] > 0
    assert 0 < result["saved_fraction"] < 1
    # The saving is the bodies: the ledger sections are byte-identical between the projections.
    for category in ("outputs", "ring_pool", "spent_tags"):
        assert (
            result["archival"]["categories_bytes"][category]
            == result["pruned"]["categories_bytes"][category]
        )
    assert (
        result["pruned"]["transaction_body_bytes"]
        < result["archival"]["transaction_body_bytes"]
    )
    # The retention window is the variable: keeping fewer bodies removes more bytes, monotonically.
    keeps_two = store.measure_storage(fixture.chain, prune_depth=2)
    keeps_seven = store.measure_storage(fixture.chain, prune_depth=7)
    assert keeps_two["saved_written_bytes"] > result["saved_written_bytes"]
    assert result["saved_written_bytes"] > keeps_seven["saved_written_bytes"]
    assert keeps_seven["saved_written_bytes"] > 0

    # The real writer agrees with the measurement in the property that matters: dropping bodies
    # makes the persisted state smaller, and a deeper window saves more. Exact JSON byte equality
    # was a document-era claim; since PLAN S-1 the store's bytes are a database's (binary keys,
    # compact bodies), so the document measurement and the on-disk database are compared as
    # ordering, and docs/S-1-DATABASE.md measures both encodings side by side.
    archival_dir = tmp_path / "archival-mode"
    archival_dir.mkdir()
    pruned_dir = tmp_path / "pruned-mode"
    pruned_dir.mkdir()
    deeper_dir = tmp_path / "deeper-window"
    deeper_dir.mkdir()
    store.save_chain(
        _roundtrip(fixture.chain),
        archival_dir,
        policy=store.StoragePolicy(store.ARCHIVAL, 0, "explicit"),
    )
    store.save_chain(
        _roundtrip(fixture.chain),
        pruned_dir,
        policy=store.StoragePolicy(store.PRUNED, 4, "explicit"),
    )
    store.save_chain(
        _roundtrip(fixture.chain),
        deeper_dir,
        policy=store.StoragePolicy(store.PRUNED, 2, "explicit"),
    )
    archival_bytes = (archival_dir / store.STATE_FILE).stat().st_size
    pruned_bytes = (pruned_dir / store.STATE_FILE).stat().st_size
    assert pruned_bytes < archival_bytes, "pruned mode persisted more bytes than archival mode"
    assert (deeper_dir / store.STATE_FILE).stat().st_size < pruned_bytes


def test_measure_storage_refuses_a_chain_that_already_pruned():
    fixture = Fixture(blocks=5)
    pruned = _roundtrip(fixture.chain)
    pruned.prune_bodies(2)
    with pytest.raises(store.StorageModeError, match="cannot project both storage profiles"):
        store.measure_storage(pruned, prune_depth=2)


# ------------------------------------------------------------ mode selection
def test_archival_is_the_default_and_the_profile_says_so(tmp_path):
    policy = store.resolve_storage_policy(tmp_path)
    assert policy.mode == store.ARCHIVAL
    assert policy.prune_depth == 0
    assert policy.source == "default"
    assert store.DEFAULT_PRUNE_DEPTH == C.FINALITY_DEPTH


def test_the_mode_can_come_from_config_json_or_the_environment(tmp_path, monkeypatch):
    store.save_config(tmp_path, {"node_mode": "pruned", "prune_depth": 25})
    policy = store.resolve_storage_policy(tmp_path)
    assert (policy.mode, policy.prune_depth, policy.source) == (store.PRUNED, 25, "config")

    monkeypatch.setenv(store.MODE_ENV, "pruned")
    monkeypatch.setenv(store.PRUNE_DEPTH_ENV, "7")
    policy = store.resolve_storage_policy(tmp_path)
    assert (policy.mode, policy.prune_depth, policy.source) == (store.PRUNED, 7, "environment")

    # An explicit policy is what the store's own tests and tooling pass, and it wins.
    policy = store.resolve_storage_policy(
        tmp_path, mode="pruned", prune_depth=3
    )
    assert (policy.mode, policy.prune_depth, policy.source) == (store.PRUNED, 3, "explicit")


@pytest.mark.parametrize(
    "mode, prune_depth, message",
    [
        ("keep-everything", None, "not a storage mode"),
        (None, 0, "keeps at least one block body"),
        (None, "not-a-number", "not an integer block count"),
        (None, True, "not a block count"),
        ("archival", 5, "has no pruning window"),
    ],
)
def test_an_invalid_storage_setting_is_refused_by_name(mode, prune_depth, message, tmp_path):
    with pytest.raises(store.StorageModeError, match=message):
        store.resolve_storage_policy(tmp_path, mode=mode, prune_depth=prune_depth)


def test_a_prune_depth_without_pruned_mode_is_never_silently_ignored(tmp_path):
    store.save_config(tmp_path, {"node_mode": "archival", "prune_depth": 10})
    with pytest.raises(store.StorageModeError, match="no pruning window"):
        store.resolve_storage_policy(tmp_path)


# --------------------------------------------------------- sticky / one-way
def test_a_pruned_directory_stays_pruned_and_refuses_to_pretend_otherwise(tmp_path):
    fixture = Fixture(blocks=6)
    store.save_chain(
        fixture.chain,
        tmp_path,
        policy=store.StoragePolicy(store.PRUNED, 2, "explicit"),
    )
    loaded = store.load_chain(tmp_path, fixture.parameters, fixture.chain.verify)
    assert loaded.storage_mode == store.PRUNED

    # No configuration at all later (a restart that lost the environment variable): prune.
    keep = store.save_chain(loaded, tmp_path)
    assert keep["mode"] == store.PRUNED
    assert keep["bodies_pruned"] == 4

    # An explicit request to become archival again cannot be honoured, and is refused by name
    # rather than silently accepted while the bodies stay missing.
    with pytest.raises(store.StorageModeError, match="cannot become"):
        store.save_chain(
            loaded, tmp_path, policy=store.StoragePolicy(store.ARCHIVAL, 0, "explicit")
        )

    # Environment-driven archival is just as explicit.
    import os  # noqa: PLC0415 - local so the fixture that scrubs the environment stays the one place

    os.environ[store.MODE_ENV] = "archival"
    try:
        with pytest.raises(store.StorageModeError, match="cannot become"):
            store.save_chain(loaded, tmp_path)
    finally:
        del os.environ[store.MODE_ENV]


def test_pruning_is_one_way_but_a_more_aggressive_window_is_applied(tmp_path):
    fixture = Fixture(blocks=8)
    store.save_chain(
        fixture.chain,
        tmp_path,
        policy=store.StoragePolicy(store.PRUNED, 5, "explicit"),
    )
    loaded = store.load_chain(tmp_path, fixture.parameters, fixture.chain.verify)
    before = loaded.pruned_bodies
    assert before == 3  # heights 1..3 (height 8 - 5 = horizon 3)

    # A smaller depth prunes more: the horizon grows, it never shrinks.
    profile = store.save_chain(
        loaded, tmp_path, policy=store.StoragePolicy(store.PRUNED, 2, "explicit")
    )
    assert profile["bodies_pruned"] > before
    assert profile["prune_depth"] == 2

    # Asking for a *larger* depth afterwards cannot bring bodies back; the profile reports the
    # real window, not the requested one.
    profile = store.save_chain(
        loaded, tmp_path, policy=store.StoragePolicy(store.PRUNED, 99, "explicit")
    )
    assert profile["prune_depth"] == loaded.height - loaded.pruned_through
    assert profile["prune_depth"] < 99


# ------------------------------------------------------------- state version 10 (D13)
def test_state_version_is_10_and_pre_d13_archives_are_refused_by_name():
    """D13 moved the block protocol version, so a pre-D13 chain is not reproducible by this build.

    The S-5 claim (a v7 archival file migrates losslessly through the storage-mode step) is pinned
    on the shape that still migrates -- no chain -- because a real v7 file contains blocks whose
    hashes this build cannot reproduce. A chainful v7 document is refused, by name, rather than
    loaded as a silently different chain.
    """
    assert store.STATE_VERSION == 10
    assert (7, 8) in {(entry[0], entry[1]) for entry in store.MIGRATIONS}
    assert (8, 9) in {(entry[0], entry[1]) for entry in store.MIGRATIONS}
    assert (9, 10) in {(entry[0], entry[1]) for entry in store.MIGRATIONS}

    fixture = Fixture(blocks=4)
    current = store.chain_to_dict(fixture.chain)
    v7 = copy.deepcopy(current)
    v7["version"] = 7
    del v7["storage"]
    with pytest.raises(store.StateVersionError, match="D13"):
        store.migrate(v7)

    chainless = copy.deepcopy(v7)
    chainless["blocks"] = []
    migrated = store.migrate(chainless)
    assert migrated["version"] == store.STATE_VERSION
    assert migrated["storage"] == {
        "mode": store.ARCHIVAL,
        "prune_depth": 0,
        "pruned_through": -1,
        "bodies_pruned": 0,
    }
    assert store.migrate(migrated) == migrated, "the migration is not idempotent"


def test_a_v7_file_is_migrated_to_the_current_database_on_load_only_without_a_chain(tmp_path):
    """D13: a chainful v7 file is refused; a chainless one still exercises the JSON load path."""
    fixture = Fixture(blocks=3)
    v7 = store.chain_to_dict(fixture.chain)
    v7["version"] = 7
    del v7["storage"]
    original = json.dumps(v7, indent=1, sort_keys=True).encode("utf-8")
    (tmp_path / store.STATE_FILE).write_bytes(original)
    with pytest.raises(store.StateVersionError, match="D13"):
        store.load_chain(tmp_path, fixture.parameters, fixture.chain.verify)
    assert (tmp_path / store.STATE_FILE).read_bytes() == original

    chainless = copy.deepcopy(v7)
    chainless["blocks"] = []
    (tmp_path / store.STATE_FILE).write_text(
        json.dumps(chainless, indent=1, sort_keys=True), encoding="utf-8"
    )
    loaded = store.load_chain(tmp_path, fixture.parameters, fixture.chain.verify)
    assert loaded is not None and loaded.blocks == []
    info = store.state_info(tmp_path)
    assert info["format"] == "state-database-wal"
    assert info["schema_version"] == store.STATE_VERSION


@pytest.mark.parametrize(
    "tamper, message",
    [
        (
            lambda doc: doc["storage"].update(bodies_pruned=99),
            "storage metadata says 99",
        ),
        (
            lambda doc: doc["storage"].update(mode=store.ARCHIVAL),
            "says it is archival but carries pruned",
        ),
        (
            lambda doc: next(
                record for record in doc["blocks"] if record.get("pruned")
            ).update(transactions=[]),
            "also carries a transaction list",
        ),
        (
            lambda doc: next(
                record for record in doc["blocks"] if record.get("pruned")
            ).update(tx_root="00"),
            "transaction root of",
        ),
        (
            # A well-formed but wrong root: the header then hashes to a different block, so it no
            # longer matches the parent its successor records. This is the one integrity check the
            # state root cannot give (the state root covers the ledger, not transaction identities).
            lambda doc: next(
                record for record in doc["blocks"] if record.get("pruned")
            ).update(tx_root="11" * 32),
            "does not hash to the parent",
        ),
        (
            # The tip's body must always be retained: a checkpoint snapshot serialises it.
            lambda doc: (
                doc["blocks"][-1].pop("transactions"),
                doc["blocks"][-1].update(pruned=True, tx_root="22" * 32),
                doc["storage"].update(
                    bodies_pruned=doc["storage"]["bodies_pruned"] + 1,
                    pruned_through=doc["blocks"][-1]["height"],
                ),
            ),
            "tip block's own body is pruned",
        ),
    ],
)
def test_a_lying_pruned_file_is_refused(tamper, message):
    fixture = Fixture(blocks=6)
    pruned = _roundtrip(fixture.chain)
    pruned.prune_bodies(3)
    document = store.chain_to_dict(pruned)
    tamper(document)
    with pytest.raises(store.StateVersionError, match=message):
        store.chain_from_dict(document, fixture.parameters, fixture.chain.verify)


def test_a_newer_state_file_is_still_refused_by_both_versions():
    fixture = Fixture(blocks=1)
    future = store.chain_to_dict(fixture.chain)
    future["version"] = store.STATE_VERSION + 1
    with pytest.raises(store.StateVersionError) as caught:
        store.migrate(future)
    assert str(store.STATE_VERSION) in str(caught.value)
    assert str(store.STATE_VERSION + 1) in str(caught.value)


def test_the_integrity_tool_accepts_a_pruned_data_directory(tmp_path):
    """S-6's `chain_tool check` loads through the same store path, so it must accept a pruned file.

    The body-availability difference is not a ledger inconsistency: the tip's committed state root
    still matches the ledger, and the supply identity still holds. If the tool ever started refusing
    a pruned directory it would be a signal that the storage mode changed consensus state.
    """
    import pathlib
    import subprocess
    import sys

    fixture = Fixture(blocks=6)
    store.save_chain(
        fixture.chain,
        tmp_path,
        policy=store.StoragePolicy(store.PRUNED, 3, "explicit"),
    )
    tool = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "chain_tool.py"
    result = subprocess.run(
        [sys.executable, str(tool), "check", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout
    assert "state root matches the ledger" in result.stdout


# ------------------------------------------------------------------ node level
def test_a_node_can_run_pruned_and_restart_pruned(tmp_path):
    """The operator-facing claim: set the mode, the node stores it and comes back up pruned."""
    from radix_testnet.node import Node
    from support import funded_node

    store.save_config(tmp_path, {"node_mode": "pruned", "prune_depth": 2})
    node = funded_node(data_dir=tmp_path)
    node.chain.verify = lambda *args, **kwargs: True
    # Mine to a key nobody spends: a coinbase reward freezes its own key out of the ring pool
    # while immature, and the spender below must stay nameable.
    node.chain.miner_key = P.burned_key(500)

    # Spend a different key each block (the previous block's change output), so every block has a
    # body worth pruning and no spend is a double spend.
    value = node.faucet.accounts[0].balance
    source = node.faucet.accounts[0].public
    for index in range(4):
        indices = node.chain.ring_for(source, random.Random(index))
        change = P.burned_key(4_000 + index)
        spend = TaggedSpend(
            anchor=node.chain.anchor,
            input_values=(value,),
            rings=(tuple(node.chain.pool[position] for position in indices),),
            outputs=(Output(key=change, value=value - 10),),
            fee=10,
            signatures=(None,),
            tags=((ring.constant(700 + index),),),
        )
        node.chain.submit(spend, indices)
        node.mine()
        source = change
        value -= 10

    on_disk = store.state_info(tmp_path)
    assert on_disk["format"] == "state-database-wal"
    assert on_disk["storage"]["mode"] == store.PRUNED
    assert on_disk["storage"]["bodies_pruned"] == 2, (
        "height 4 with a retention window of 2 prunes the one-transaction bodies at heights 1 and 2"
    )
    tip_hash = node.chain.tip.block_hash().hex()
    assert node.chain.storage_profile()["mode"] == store.PRUNED

    # Restart with no environment variable at all: the data directory's mode is sticky.
    restarted = Node(data_dir=tmp_path)
    assert restarted.chain.storage_mode == store.PRUNED
    assert restarted.chain.pruned_bodies == 2
    assert restarted.chain.tip.block_hash().hex() == tip_hash
    # It is a live node: history-derived rules still work and it can still validate a successor.
    assert restarted.chain.cumulative_work() > 0
    assert restarted.chain.next_target() == node.chain.next_target()
    restarted.chain.verify = lambda *args, **kwargs: True
    restarted.chain.miner_key = P.burned_key(500)
    indices = restarted.chain.ring_for(source, random.Random(9))
    spend = TaggedSpend(
        anchor=restarted.chain.anchor,
        input_values=(value,),
        rings=(tuple(restarted.chain.pool[position] for position in indices),),
        outputs=(Output(key=P.burned_key(4_100), value=value - 10),),
        fee=10,
        signatures=(None,),
        tags=((ring.constant(800),),),
    )
    restarted.chain.submit(spend, indices)
    restarted.mine()
    assert restarted.chain.height == 5
    on_disk = store.state_info(tmp_path)
    assert on_disk["storage"]["bodies_pruned"] == 3

    # The node's own status route keeps working: it reads heights, hashes and the ledger, none of
    # which a pruned body was ever part of. (The `storage` section is the one-line node.py
    # integration described in docs/S-5-PRUNING.md §6.1, which this item cannot apply because
    # node.py is held by another agent; the profile itself is asserted here.)
    status = restarted.status()
    assert status["height"] == 5
    assert status["tip"] == restarted.chain.tip.block_hash().hex()
    assert status["supply"]["consistent"] is True
    live_profile = store.storage_profile(
        restarted.chain, tmp_path / store.STATE_FILE, measure=True
    )
    assert live_profile["mode"] == store.PRUNED
    assert live_profile["bodies_pruned"] == 3
    assert live_profile["state_file_bytes"] == (tmp_path / store.STATE_FILE).stat().st_size

def test_the_storage_profile_is_visible_in_status(tmp_path):
    """S-5's done-when: both modes report their storage profile, and the profile says what it means.

    The point of exposing it is that an operator must not read "pruned" as "less ledger". A pruned
    node validates identically to an archival one -- only historical body availability differs -- and
    that sentence has to be in the running system, not only in a document.
    """
    import os

    os.environ.setdefault("RADIX_TESTNET_UNATTENDED", "1")
    os.environ.setdefault("RADIX_WALLET_PASSPHRASE", "s5-status-test")
    from radix_testnet import node as N

    node = N.Node(data_dir=tmp_path / "status", persist=False)
    profile = node.status()["storage"]

    assert profile["mode"] in ("archival", "pruned")
    assert "identical" in profile["validation"]
    assert profile["blocks"] == profile["height"] + 1
    assert profile["bodies_retained"] <= profile["blocks"]
    # The decision (D12) is visible at runtime too, not just in the doc.
    assert "policy" in profile

