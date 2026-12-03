"""S-3: the ring-pool index, the note-set index and their consistency.

The measured defect this file pins: the ring pool was a plain list, and every transaction
rebuilt a digest map over the whole pool -- twice per append through `spend_from_wire` and
`_check_spend` -- while `_check_spend` also re-derived 1,024 key hashes per ring. At the
current 1,025-key pool that is ~123 ms of the ~685 ms append; it grows linearly with the
pool, so the index (`chain.KeyPool`) is what keeps a ring lookup from becoming the dominant
per-block cost.

What is tested, and why each can fail independently:

* **Equivalence** -- the index resolves exactly what `pool_key_index` resolves, including on
  a pool with duplicate positions.
* **Order independence** -- S-4 made references key hashes precisely so pool order cannot
  enter validation; an index is a second chance to reintroduce that defect (a position-keyed
  cache would). Two chains holding the same keys in different orders must resolve one
  payload to the same ring, and their indexes must be equal.
* **No stale index** -- the pool can be replaced wholesale (`chain.pool = [...]`, which old
  code and the checkpoint path do), appended to in place, reordered or sliced. Every one of
  those must be observed before the index is used, or resolution would resolve yesterday's
  key set.
* **Persistence** -- the references are written to `chain.json` (state version 6) and the
  index is built from them on load; a v5 file migrates losslessly.
* **Deduplication** -- a repeated output key no longer adds a second position (it never
  could name anything after S-4, and the loader already dropped it).
* **The note-values index** -- caching it makes admission O(1) in the ledger size, but a
  stale value-class map would make the verifier derive a different statement from the
  prover's, which is a consensus bug; the cache is pinned fresh after a block, after a
  rollback and after a caller replaces `outputs`.
"""

import json
import random

import pytest

from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.tagged import TaggedSpend


# --------------------------------------------------------------------------- helpers
@pytest.fixture(autouse=True)
def stub_codec(monkeypatch):
    """Proofs are not what this file tests; the codec and verifier are stubs for speed."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def funded_chain(accounts: int = 2):
    """A chain whose genesis pays deterministic *distinct* keys, so spends can be built."""
    parameters = P.parameters()
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    keys = [P.burned_key(index) for index in range(accounts)]
    chain.genesis([(key, 100 + index) for index, key in enumerate(keys)])
    return chain, keys


def a_spend(chain, source, outputs, *, value_in=100, fee=1, rng=None, tag_fill=1):
    """A syntactically valid tagged spend over real pool keys (the verifier is stubbed)."""
    rng = random.Random(7) if rng is None else rng
    indices = chain.ring_for(source, rng)
    rings = (tuple(chain.pool[position] for position in indices),)
    return (
        TaggedSpend(
            anchor=chain.anchor,
            input_values=(value_in,),
            rings=rings,
            outputs=tuple(outputs),
            fee=fee,
            signatures=(None,),
            tags=((C.ring.constant(tag_fill),),),
        ),
        (indices,),
    )


def mine_one(chain, spend, indices, miner_key=None):
    """Admit `spend`, then mine it into the next block (empty coinbase by default)."""
    payload = C.spend_to_wire(spend, indices, pool=chain.pool)
    identifier = C.transaction_id(payload)
    chain.mempool[identifier] = payload
    chain.miner_key = miner_key
    return chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL)


def legacy_index(pool):
    """The pre-S-3 resolver: what the index must agree with, computed from scratch."""
    return C.pool_key_index(pool)


# --------------------------------------------------------------- equivalence & order
def test_the_index_resolves_exactly_what_the_legacy_scan_resolves():
    chain, _keys = funded_chain(accounts=3)
    # A duplicate position and a non-genesis key, so the comparison covers both.
    duplicate = chain.pool[0]
    chain.pool = [*chain.pool, duplicate, P.burned_key(10)]

    expected = legacy_index(chain.pool)
    assert chain.pool.by_hash == expected
    assert len(chain.pool.by_hash) == len(set(chain.pool))
    # Duplicate positions are not a second member: the first position names the key.
    assert chain.pool.position_of(duplicate) == chain.pool.index(duplicate)


def test_the_index_is_equal_for_two_pools_holding_the_same_keys_in_different_orders():
    parameters = P.parameters()
    keys = [P.burned_key(index) for index in range(3)]
    forward = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    backward = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    forward.genesis([(key, 100 + index) for index, key in enumerate(keys)])
    backward.genesis([(key, 100 + index) for index, key in reversed(list(enumerate(keys)))])

    assert forward.blocks[0].block_hash() == backward.blocks[0].block_hash()
    assert forward.pool != backward.pool, "this test needs two different pool orders"
    assert set(forward.pool) == set(backward.pool)
    assert forward.pool.by_hash == backward.pool.by_hash, "the index depends on insertion order"


def test_a_payload_built_on_one_pool_order_resolves_identically_on_the_other():
    """PLAN S-4's property, now carried through the index: order must not enter resolution."""
    parameters = P.parameters()
    keys = [P.burned_key(index) for index in range(3)]
    chain_a = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain_b = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain_a.genesis([(key, 100 + index) for index, key in enumerate(keys)])
    chain_b.genesis([(key, 100 + index) for index, key in reversed(list(enumerate(keys)))])

    spend, indices = a_spend(chain_a, keys[0], [Output(key=keys[1], value=99)])
    payload = C.spend_to_wire(spend, indices, pool=chain_a.pool)

    resolved_a, _ = C.spend_from_wire(payload, chain_a.pool, chain_a.depth, chain_a.rows)
    resolved_b, _ = C.spend_from_wire(payload, chain_b.pool, chain_b.depth, chain_b.rows)
    assert resolved_a.rings == resolved_b.rings == spend.rings
    # And the wire form is a function of the spend alone, whichever pool named it.
    assert C.spend_to_wire(spend, indices) == payload
    assert C.spend_to_wire(spend, None, pool=chain_b.pool) == payload


# -------------------------------------------------------------------- staleness
def test_replacing_the_pool_wholesale_rebuilds_the_index():
    chain, _keys = funded_chain(accounts=1)
    newcomer = P.burned_key(40)
    assert newcomer not in chain.pool

    chain.pool = [*chain.pool, newcomer]
    assert newcomer in chain.pool
    assert chain.pool.by_hash[C.ring_key_hash(newcomer)] == newcomer


def test_an_in_place_append_updates_the_index():
    chain, _keys = funded_chain(accounts=1)
    newcomer = P.burned_key(41)
    chain.pool.append(newcomer)
    assert chain.pool.by_hash[C.ring_key_hash(newcomer)] == newcomer


def test_a_reordering_invalidates_positions_but_not_resolution():
    chain, keys = funded_chain(accounts=2)
    reference = C.ring_key_hash(keys[0])
    before = chain.pool.position_of(keys[0])
    chain.pool.reverse()  # in place: positions move, key contents do not
    assert chain.pool.by_hash[reference] == keys[0]
    after = chain.pool.position_of(keys[0])
    assert after == chain.pool.index(keys[0])
    assert after == len(chain.pool) - 1 - before


def test_a_slice_assignment_invalidates_the_index():
    chain, _keys = funded_chain(accounts=1)
    newcomer = P.burned_key(42)
    chain.pool[0] = newcomer
    assert chain.pool.by_hash[C.ring_key_hash(newcomer)] == newcomer
    assert chain.pool.position_of(newcomer) == 0


def test_a_replaced_hash_function_is_not_hidden_by_the_cache(monkeypatch):
    """A digest collision must still be refused after the index has been built."""
    chain, _keys = funded_chain(accounts=2)
    assert len(chain.pool.by_hash) == len(chain.pool)  # build and cache

    monkeypatch.setattr(C, "ring_key_hash", lambda candidate, p=None: b"\x00" * C.HASH_BYTES)
    with pytest.raises(C.ChainError, match="ambiguous"):
        chain.pool.by_hash


# ------------------------------------------------------------------- containment
def test_membership_is_the_pool_index_not_a_hash_of_every_key(monkeypatch):
    """The regression: `_check_spend` must not re-encode 1,024 keys per ring.

    Before S-3 the membership rule called `ring_key_hash(key)` for every member and built
    `pool_key_index(self.pool)`, i.e. ~2,049 key encodings per one-input spend. With the index
    built, a valid spend costs a handful (the tags) however big the pool is.
    """
    chain, keys = funded_chain(accounts=2)
    chain.pool.by_hash  # build the index first, as a running node has
    spend, _indices = a_spend(chain, keys[0], [Output(key=keys[1], value=99)])

    real_encode = C.ring.encode
    encodings = []

    def counting_encode(poly, p=None):
        encodings.append(1)
        return real_encode(poly, p)

    monkeypatch.setattr(C.ring, "encode", counting_encode)
    chain._check_spend(spend)
    assert len(encodings) < 64, (
        f"_check_spend encoded {len(encodings)} polynomials; the ring index is not being used "
        "(the pre-S-3 path was ~2,049)"
    )


def test_a_ring_naming_a_key_outside_the_pool_is_still_refused():
    chain, keys = funded_chain(accounts=2)
    spend, _indices = a_spend(chain, keys[0], [Output(key=keys[1], value=99)])
    outsider = P.burned_key(43)
    bad_ring = tuple([*spend.rings[0][: C.DECOYS - 1], outsider])
    bad = TaggedSpend(
        anchor=spend.anchor,
        input_values=spend.input_values,
        rings=(bad_ring,),
        outputs=spend.outputs,
        fee=spend.fee,
        signatures=spend.signatures,
        tags=spend.tags,
    )
    with pytest.raises(C.ChainError, match="not in the ring pool"):
        chain._check_spend(bad)


# --------------------------------------------------------------- pool deduplication
def test_applying_a_block_does_not_append_a_duplicate_pool_position():
    """A repeated output key is not a second member, and the old derivation appended it anyway."""
    chain, keys = funded_chain(accounts=2)
    before = len(chain.pool)
    spend, indices = a_spend(
        chain, keys[0], [Output(key=keys[1], value=99)]  # key[1] is already in the pool
    )
    mine_one(chain, spend, indices)

    assert len(chain.pool) == before, "the pool grew by a position no ring could ever name"
    assert len(chain.pool) == len(set(chain.pool))


def test_ring_for_never_samples_a_duplicate_position_twice():
    chain, keys = funded_chain(accounts=2)
    chain.pool = [*chain.pool, keys[1]]  # a legacy second position, still expressible
    indices = chain.ring_for(keys[0], random.Random(5))
    names = [chain.pool[position] for position in indices]
    assert len(set(names)) == C.DECOYS
    assert all(key in chain.pool for key in names)


# -------------------------------------------------------------------- rebuilding
def test_a_rebuilt_chain_has_the_same_index_and_resolves_the_same_rings():
    chain, keys = funded_chain(accounts=2)
    spend, indices = a_spend(chain, keys[0], [Output(key=P.burned_key(50), value=99)])
    payload = C.spend_to_wire(spend, indices, pool=chain.pool)
    mine_one(chain, spend, indices)

    rebuilt = C.Chain.rebuild(
        chain.parameters,
        chain.depth,
        chain.genesis_allocations,
        chain.blocks,
        verify=chain.verify,
        verify_transactions=False,
    )
    assert rebuilt.pool.by_hash == chain.pool.by_hash
    assert rebuilt.state_root() == chain.state_root()
    resolved, _ = C.spend_from_wire(payload, rebuilt.pool, rebuilt.depth, rebuilt.rows)
    assert resolved.rings == spend.rings


def test_a_speculative_apply_rolls_the_pool_and_its_index_back_together():
    chain, keys = funded_chain(accounts=2)
    before = list(chain.pool)
    before_index = dict(chain.pool.by_hash)
    spend, indices = a_spend(chain, keys[0], [Output(key=P.burned_key(51), value=99)])
    payload = C.spend_to_wire(spend, indices, pool=chain.pool)
    block = C.Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(payload,),
        nonce=0,
        timestamp=chain.tip.timestamp + C.TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=b"",
    )
    chain._with_prospective_state_root(block)

    assert list(chain.pool) == before
    assert chain.pool.by_hash == before_index
    assert P.burned_key(51) not in chain.pool


# ---------------------------------------------------------------- note-values index
def test_note_values_is_computed_once_and_rebuilt_after_a_block(monkeypatch):
    chain, keys = funded_chain(accounts=2)
    calls = []
    real = C.VB.value_classes

    def counting_value_classes(notes):
        calls.append(1)
        return real(notes)

    monkeypatch.setattr(C.VB, "value_classes", counting_value_classes)

    first = chain.note_values()
    assert chain.note_values() is first, "the second call did not use the index"
    assert len(calls) == 1
    assert first[keys[0]] == {100}
    assert first[keys[1]] == {101}

    newcomer = P.burned_key(60)
    spend, indices = a_spend(chain, keys[0], [Output(key=newcomer, value=99)])
    mine_one(chain, spend, indices)

    refreshed = chain.note_values()
    assert refreshed is not first, "a block left the value-class index stale"
    assert refreshed[newcomer] == {99}
    assert len(calls) == 2


def test_note_values_survives_the_anchor_snapshot_being_mutated_by_a_later_block():
    """The anchor classes passed to `_check_spend` are the cached map; a block must not edit it."""
    chain, keys = funded_chain(accounts=2)
    anchor = chain.note_values()
    before = {key: set(values) for key, values in anchor.items()}

    spend, indices = a_spend(chain, keys[0], [Output(key=P.burned_key(61), value=99)])
    mine_one(chain, spend, indices)

    assert {key: set(values) for key, values in anchor.items()} == before


def test_note_values_is_rebuilt_when_a_caller_replaces_the_outputs_mapping():
    chain, keys = funded_chain(accounts=2)
    chain.note_values()  # populate
    replacement = {identifier: note for identifier, note in chain.outputs.items()}
    replacement[C.output_id(Output(key=keys[1], value=1))] = Output(key=keys[1], value=1)

    chain.outputs = replacement
    values = chain.note_values()
    assert values[keys[1]] == {101, 1}


def test_a_speculative_apply_restores_the_value_classes_it_found():
    chain, keys = funded_chain(accounts=2)
    before = chain.note_values()
    before_snapshot = {key: set(values) for key, values in before.items()}

    spend, indices = a_spend(chain, keys[0], [Output(key=P.burned_key(62), value=99)])
    payload = C.spend_to_wire(spend, indices, pool=chain.pool)
    block = C.Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(payload,),
        nonce=0,
        timestamp=chain.tip.timestamp + C.TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=b"",
    )
    chain._with_prospective_state_root(block)

    assert chain.note_values() is before
    assert {key: set(values) for key, values in chain.note_values().items()} == before_snapshot


# ------------------------------------------------------------------- persistence
def test_a_reloaded_chain_resolves_with_the_persisted_references(tmp_path):
    chain, keys = funded_chain(accounts=2)
    spend, indices = a_spend(chain, keys[0], [Output(key=P.burned_key(70), value=99)])
    payload = C.spend_to_wire(spend, indices, pool=chain.pool)
    mine_one(chain, spend, indices)

    store.save_chain(chain, tmp_path)
    info = store.state_info(tmp_path)
    assert info["format"] == "state-database-wal"
    assert info["schema_version"] == store.STATE_VERSION
    # The persisted pool carries the same `{key, hash}` information the v6 document recorded,
    # now as binary rows; its shape is pinned through the document projection.
    entries = store.pool_to_wire(chain)
    assert entries and all(set(entry) == {"key", "hash"} for entry in entries)
    assert len(entries) == len(chain.pool) - chain.decoy_count

    loaded = store.load_chain(tmp_path, chain.parameters, chain.verify)
    assert set(loaded.pool) == set(chain.pool)
    assert loaded.pool.by_hash == chain.pool.by_hash
    with store.open_store(tmp_path) as database:
        rows = database.connection.execute(
            "SELECT key, reference FROM pool ORDER BY position"
        ).fetchall()
        assert len(rows) == len(entries)
        for key_blob, reference in rows:
            key = store.key_from_blob(bytes(key_blob))
            assert loaded.pool.hash_of(key) == bytes(reference)
    resolved, _ = C.spend_from_wire(payload, loaded.pool, loaded.depth, loaded.rows)
    assert resolved.rings == spend.rings


def test_the_persisted_pool_is_deduplicated(tmp_path):
    chain, keys = funded_chain(accounts=2)
    chain.pool = [*chain.pool, keys[1]]  # an explicit legacy duplicate position
    written = store.pool_to_wire(chain)
    identifiers = [entry["hash"] for entry in written]
    assert len(identifiers) == len(set(identifiers))

    store.save_chain(chain, tmp_path)
    loaded = store.load_chain(tmp_path, chain.parameters, chain.verify)
    assert len(loaded.pool) == len(set(loaded.pool))
    assert set(loaded.pool) == set(chain.pool)


def test_a_v5_database_migrates_and_gains_pool_references():
    """The migration is lossless: a v5 key list becomes a v6 {key, hash} entry (and onward).

    D13 invalidates a *chainful* pre-10 state file (block hashes changed), so the refusal is
    asserted first and the version-stamp/pool migration is exercised on the chainless shape that
    can still be carried forward.
    """
    chain, _keys = funded_chain(accounts=2)
    payload = store.chain_to_dict(chain)
    payload["version"] = 5
    payload["extra_pool"] = [
        store.key_to_wire(key) for key in chain.pool[chain.decoy_count :]
    ]
    # A v5 file could carry the same key at two positions; migration writes it once.
    payload["extra_pool"].append(store.key_to_wire(chain.pool[chain.decoy_count]))

    with pytest.raises(store.StateVersionError, match="D13"):
        store.migrate(payload)

    chainless = dict(payload)
    chainless["blocks"] = []
    chainless["outputs"] = []
    migrated = store.migrate(chainless)
    assert migrated["version"] == store.STATE_VERSION
    assert all(set(entry) == {"key", "hash"} for entry in migrated["extra_pool"])
    # Two distinct tail keys, each written once even though the v5 file repeated one.
    assert len(migrated["extra_pool"]) == len(
        {entry["hash"] for entry in migrated["extra_pool"]}
    ) == len(chain.pool) - chain.decoy_count
    expected = C.ring_key_hash(store.key_from_wire(migrated["extra_pool"][0]["key"])).hex()
    assert migrated["extra_pool"][0]["hash"] == expected

    loaded = store.chain_from_dict(migrated, chain.parameters, chain.verify)
    assert set(loaded.pool) == set(chain.pool)
