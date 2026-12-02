"""C-8's note-format change, and the pre-C-8 format it must not disturb.

One-time addressing needs per-payment public data on chain (the sealed KEM hint) that the
recipient can test with a viewing key. That data lives in `Output.hint`, and the property this
file pins is the one that makes it worth anything:

* the hint is **committed** -- it is inside `Output.encode()`, therefore inside the signed
  transaction message, therefore inside `output_id`, the transaction id and the state root. A
  relay that strips it changes all three, so a payment cannot be quietly made undetectable;
* the hint is **absent from every pre-C-8 note**, byte for byte. The *note frame* is only extended
  when a hint exists, so a note's `output_id`, the state root input and the signed message are the
  pre-C-8 bytes for an unhinted note. (Transaction ids did change in this revision for a different
  reason: PLAN S-4 replaced positional ring references with key hashes in the envelope, and PLAN
  F-2 shortened and re-encoded them.) The vectors pin the note frame, and the envelope vector pins
  the new payload;
* the envelope version is a single current version (5, the compact encoding of PLAN F-2); hints are
  optional within it, and retired versions 1-4 are refused by name;
* a node that does not understand the hint refuses the block instead of accepting a note it
  cannot detect -- and the persistence layer bumps its schema so an older node refuses a newer
  `chain.json` rather than loading the notes without their hints.
"""

import copy
import hashlib

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import MAX_HINT_BYTES, Output
from radix_testnet import chain as C
from radix_testnet import checkpoint as CP
from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.tagged import TaggedSpend

PARAMETERS = P.parameters()
HINT = bytes(range(32)) * 3  # arbitrary, but far shorter than the 1,105-byte real hint


def note_key(fill: int = 1) -> tuple:
    return tuple(tuple([fill] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))


def tagged_spend(outputs, *, key=None, anchor=b"\x11" * 32, input_values=(1000,), fee=10):
    """A `TaggedSpend` with placeholder signatures: for the wire, not for verification."""
    key = note_key() if key is None else key
    return TaggedSpend(
        anchor=anchor,
        input_values=input_values,
        rings=((key,),),
        outputs=tuple(outputs),
        fee=fee,
        signatures=(None,),
        tags=((ring.constant(1),),),
    )


@pytest.fixture
def stub_signature_codec(monkeypatch):
    """The hooks `chain.py` exposes so the envelope can be tested without a 30-second proof."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def genesis_chain():
    chain = C.Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(PARAMETERS))
    return chain


def apply_note(chain, note):
    """Insert a note the way `Chain._apply` does, without needing a proof."""
    chain.outputs[C.output_id(note)] = note
    chain.pool = [*chain.pool, note.key]
    chain.created_atoms += note.value
    return C.output_id(note)


# ------------------------------------------------- the old format is the default path
def test_an_unhinted_note_encodes_exactly_as_the_pre_c8_frame():
    """The frame is reconstructed here from the documented layout, not from the code under test."""
    key, value = note_key(3), 1234
    note = Output(key=key, value=value)
    key_bytes = b"".join(ring.encode(poly, SMILE) for poly in key)
    expected = (
        SP.SPEND_TAG
        + len(key_bytes).to_bytes(2, "big")
        + key_bytes
        + (8).to_bytes(2, "big")
        + value.to_bytes(8, "big")
    )
    assert len(expected) == len(SP.SPEND_TAG) + 2 + 2048 + 2 + 8
    assert note.encode() == expected
    assert Output(key=key, value=value, hint=b"").encode() == expected
    assert Output(key=key, value=value) == Output(key=key, value=value, hint=b"")


def test_the_pre_c8_note_id_and_signed_message_are_unchanged():
    """`output_id`, the state root and the txid all derive from `encode`: pin all three."""
    key, value, anchor = note_key(4), 99, b"\x22" * 32
    note = Output(key=key, value=value)
    key_bytes = b"".join(ring.encode(poly, SMILE) for poly in key)
    old_frame = (
        SP.SPEND_TAG + len(key_bytes).to_bytes(2, "big") + key_bytes
        + (8).to_bytes(2, "big") + value.to_bytes(8, "big")
    )
    assert C.output_id(note) == hashlib.sha256(old_frame).digest()

    message = SP._message(anchor, (4000,), (note,), 10, SMILE)
    old_message = SP._frame(
        [
            SP.NETWORK_MAGIC,
            anchor,
            (1).to_bytes(2, "big"),
            (4000).to_bytes(8, "big"),
            (1).to_bytes(2, "big"),
            old_frame,
            (10).to_bytes(8, "big"),
        ]
    )
    assert message == old_message


# --------------------------------------------------------- the hint is committed
def test_a_hint_changes_the_note_id_the_message_and_the_state_root():
    key, value, anchor = note_key(5), 99, b"\x33" * 32
    plain = Output(key=key, value=value)
    hinted = Output(key=key, value=value, hint=HINT)

    assert hinted.encode() != plain.encode()
    assert C.output_id(hinted) != C.output_id(plain)
    assert SP._message(anchor, (4000,), (hinted,), 10, SMILE) != SP._message(
        anchor, (4000,), (plain,), 10, SMILE
    )

    with_hint = genesis_chain()
    apply_note(with_hint, hinted)
    without = genesis_chain()
    same_key_without = genesis_chain()
    apply_note(without, Output(key=note_key(6), value=value))
    apply_note(same_key_without, Output(key=key, value=value))
    assert with_hint.state_root() != same_key_without.state_root(), (
        "the state root does not commit to the hint, so a hint could be altered or stripped "
        "without changing the ledger root"
    )
    assert same_key_without.state_root() != without.state_root()


def test_stripping_the_hint_changes_the_signed_message(stub_signature_codec):
    """A relay that removes the hint changes what the proof signed, so the proof stops verifying.

    This is the property the whole design rests on: an attacker who can strip a hint can make a
    payment undetectable, so a stripped hint must be a *rejected* block, not a different valid one.
    """
    original = tagged_spend([Output(key=note_key(), value=100, hint=HINT)])
    payload = C.spend_to_wire(original, ((0,),))
    stripped = copy.deepcopy(payload)
    stripped["outputs"][0].pop("hint")

    rebuilt, _ = C.spend_from_wire(payload, [note_key()], P.DEPTH, 1)
    stripped_spend, _ = C.spend_from_wire(stripped, [note_key()], P.DEPTH, 1)

    assert rebuilt.outputs[0].hint == HINT
    assert rebuilt.message() == original.message()
    assert stripped_spend.message() != original.message()
    assert C.transaction_id(stripped) != C.transaction_id(payload)


def test_the_envelope_version_is_the_key_hash_version(stub_signature_codec):
    """One current version for every transaction; hint presence no longer selects it.

    C-8 used the version to make the envelope a function of its outputs (`v=2` iff a hint), so a
    relay could not relabel a hinted transaction as unhinted. S-4 reintroduced a single version for
    the key-hash ring reference and F-2 replaced its encoding with version 5; hints are optional
    content inside it, and versions 1-4 are retired (refused by `spend_from_wire`), so there is no
    alternative label to choose.
    """
    plain = tagged_spend([Output(key=note_key(), value=100)])
    hinted = tagged_spend([Output(key=note_key(), value=100, hint=HINT)])

    plain_payload = C.spend_to_wire(plain, ((0,),))
    hinted_payload = C.spend_to_wire(hinted, ((0,),))
    assert plain_payload["v"] == C.ENVELOPE_VERSION == hinted_payload["v"]
    assert "hint" not in plain_payload["outputs"][0]
    assert hinted_payload["outputs"][0]["hint"] == C.b64url_encode(HINT)

    rebuilt, indices = C.spend_from_wire(hinted_payload, [note_key()], P.DEPTH, 1)
    assert indices == ((0,),)
    assert rebuilt.outputs[0].hint == HINT
    assert rebuilt.message() == hinted.message()
    assert rebuilt.balanced == hinted.balanced


def test_the_base64url_field_codec_refuses_non_canonical_spellings():
    """One byte string, one spelling: the rule every v5 blob field relies on.

    `base64` alone silently ignores the padding bits of the final character, so `"AB"` and `"AA"`
    decode to the same byte `0x00`. A field decoder that accepted both would give one spend two
    transaction ids, which is exactly what the relay dedupe (by id) cannot survive.
    """
    assert C.b64url_decode("AA", "a field") == b"\x00"
    assert C.b64url_decode(C.b64url_encode(b"\x00"), "a field") == b"\x00"
    with pytest.raises(C.ChainError, match="not canonical unpadded base64url"):
        C.b64url_decode("AB", "a field")
    with pytest.raises(C.ChainError, match="not valid base64url"):
        C.b64url_decode("AA==", "a field")
    with pytest.raises(C.ChainError, match="must be base64url text"):
        C.b64url_decode(7, "a field")
    with pytest.raises(C.ChainError, match="must be 2 bytes, not 1"):
        C.b64url_decode("AA", "a field", length=2)


@pytest.mark.parametrize(
    "mutation, message",
    [
        (lambda payload: payload.__setitem__("v", 1), "retired"),
        (lambda payload: payload.__setitem__("v", 2), "retired"),
        (lambda payload: payload.__setitem__("v", 3), "retired"),
        (lambda payload: payload.__setitem__("v", 4), "retired"),
        (lambda payload: payload.__setitem__("v", 9), "unknown transaction envelope version"),
        # None is not a JSON integer. Since the T-4 F2 strict-wire-integer change the envelope
        # version is type-checked before the version table, so the refusal names the type instead
        # of an unknown version; the transaction is still refused, and more strictly.
        (lambda payload: payload.__setitem__("v", None), "must be a JSON integer"),
        (
            lambda payload: payload.pop("ring_key_hashes"),
            "missing \\['ring_key_hashes'\\]",
        ),
        (
            # Not a second spelling of the same hint: a base64url alphabet excludes `$`, so this
            # cannot decode at all. (An overlapping alphabet such as hex IS canonical base64url
            # for different bytes, which is a different hint with a different signed message --
            # exactly the property a committed field needs.)
            lambda payload: payload["outputs"][0].__setitem__("hint", "$$$$"),
            "not valid base64url",
        ),
        (
            lambda payload: payload["outputs"][0].__setitem__("hint", C.b64url_encode(HINT) + "="),
            "not valid base64url",
        ),
        (
            lambda payload: payload["outputs"][0].__setitem__("hint", 5),
            "must be base64url text",
        ),
        (
            lambda payload: payload["outputs"][0].__setitem__(
                "hint", C.b64url_encode(b"x" * (MAX_HINT_BYTES + 1))
            ),
            "at most",
        ),
    ],
)
def test_a_relabelled_or_malformed_hint_is_refused(stub_signature_codec, mutation, message):
    """The envelope must be a function of its contents, not a claim the relay can edit."""
    payload = C.spend_to_wire(
        tagged_spend([Output(key=note_key(), value=100, hint=HINT)]), ((0,),)
    )
    mutation(payload)
    with pytest.raises(C.ChainError, match=message):
        C.spend_from_wire(payload, [note_key()], P.DEPTH, 1)


def test_an_oversized_hint_is_refused_by_the_note_type():
    with pytest.raises(SP.SpendError, match="at most"):
        Output(key=note_key(), value=1, hint=b"x" * (MAX_HINT_BYTES + 1))
    with pytest.raises(SP.SpendError, match="bytes"):
        Output(key=note_key(), value=1, hint="not bytes")
    # A bytearray is normalised to bytes rather than accepted as a mutable hint.
    note = Output(key=note_key(), value=1, hint=bytearray(b"hint"))
    assert note.hint == b"hint"
    assert type(note.hint) is bytes


# --------------------------------------------------------------- the activation gate
def test_a_hinted_note_below_the_activation_height_is_refused_by_name():
    """The gate is explicit, so a pre-activation hinted note is not a mysterious state-root bug."""
    chain = genesis_chain()
    spend = tagged_spend([Output(key=note_key(), value=100, hint=HINT)])
    with pytest.raises(C.ChainError, match="activates at height 1"):
        chain._check_spend(spend, ((0,),), height=0)
    assert C.is_active(C.STEALTH_OUTPUT_FEATURE, 1) is True
    # A note with no hint is not affected by the gate at all: it reaches the ordinary anchor check.
    plain = tagged_spend([Output(key=note_key(), value=100)])
    with pytest.raises(C.ChainError, match="anchored to a different block"):
        chain._check_spend(plain, ((0,),), height=0)


# ------------------------------------------------------------------- persistence
def test_legacy_state_has_no_hint_field_and_hinted_state_does():
    """`chain.json` gains a field only for the notes that have one."""
    chain = genesis_chain()
    hinted_id = apply_note(chain, Output(key=note_key(7), value=250, hint=HINT))
    legacy_note = Output(key=note_key(8), value=10)
    legacy_id = apply_note(chain, legacy_note)

    state = store.chain_to_dict(chain)
    by_id = {entry["id"]: entry for entry in state["outputs"]}
    assert by_id[hinted_id.hex()]["hint"] == HINT.hex()
    assert "hint" not in by_id[legacy_id.hex()]
    assert state["version"] == store.STATE_VERSION

    restored = store.chain_from_dict(state, PARAMETERS, lambda *a, **k: True)
    assert restored.outputs[hinted_id].hint == HINT
    assert restored.outputs[legacy_id].hint == b""


def test_the_state_schema_was_bumped_so_an_old_node_refuses_rather_than_drops_hints():
    """An old node that loaded a hinted `chain.json` would restore notes it cannot detect."""
    assert store.STATE_VERSION >= 3
    assert (2, 3) in {(entry[0], entry[1]) for entry in store.MIGRATIONS}
    migrated = store.migrate({"version": 2, "outputs": [], "blocks": []})
    assert migrated["version"] == store.STATE_VERSION
    with pytest.raises(store.StateVersionError, match="newer node"):
        store.migrate({"version": store.STATE_VERSION + 1, "outputs": [], "blocks": []})


def test_a_checkpoint_carries_the_hint_and_restores_it():
    chain = genesis_chain()
    # Value zero: this note is inserted without a proof, so the ledger's conservation identity must
    # not move. The hint, not the value, is what this test is about.
    note = Output(key=note_key(9), value=0, hint=HINT)
    identifier = apply_note(chain, note)
    # A checkpoint needs a tip whose state root is the state it describes. This chain has no
    # transactions to mine, so pin the root into a synthetic successor block.
    genesis = chain.tip
    chain.blocks.append(
        C.Block(
            height=1,
            previous=genesis.block_hash(),
            anchor=genesis.block_hash(),
            transactions=(),
            nonce=0,
            timestamp=genesis.timestamp + C.TARGET_INTERVAL,
            target=genesis.target,
            state_root=chain.state_root(),
        )
    )
    state = CP.snapshot(chain)
    row = next(entry for entry in state["outputs"] if entry[0] == identifier.hex())
    assert row[3] == HINT.hex()

    restored = CP.restore(state, parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    assert restored.outputs[identifier].hint == HINT
    assert restored.state_root() == chain.state_root()


def test_migrating_a_legacy_database_changes_only_the_version_stamp():
    """A pre-C-8 `chain.json` must load, and its note data must not move.

    The schema version is bumped so an OLD build refuses a newer file instead of loading the notes
    without their hints. For a file with no hints, the migration must be a stamp and nothing else:
    same outputs, same ids, same transaction payloads, same state root input.

    Since D13 a chainful pre-10 file is refused (block hashes changed), so the version-stamp claim
    is pinned on the chainless shape that still migrates, and the refusal is asserted separately.
    """
    chain = genesis_chain()
    insert_legacy = apply_note(chain, Output(key=note_key(11), value=25))
    current = store.chain_to_dict(chain)
    old = dict(current, version=2, blocks=[])
    assert "hint" not in repr(old["outputs"])

    with pytest.raises(store.StateVersionError, match="D13"):
        store.migrate(dict(current, version=2))

    migrated = store.migrate(old)
    assert migrated["version"] == store.STATE_VERSION
    assert migrated["outputs"] == old["outputs"]
    assert migrated["blocks"] == old["blocks"] == []
    assert insert_legacy.hex() in {entry["id"] for entry in migrated["outputs"]}


def test_a_pre_c8_checkpoint_row_without_a_hint_still_restores():
    """The optional fourth field is backwards compatible: old snapshots are not invalidated."""
    chain = genesis_chain()
    identifier = apply_note(chain, Output(key=note_key(10), value=0))
    genesis = chain.tip
    chain.blocks.append(
        C.Block(
            height=1,
            previous=genesis.block_hash(),
            anchor=genesis.block_hash(),
            transactions=(),
            nonce=0,
            timestamp=genesis.timestamp + C.TARGET_INTERVAL,
            target=genesis.target,
            state_root=chain.state_root(),
        )
    )
    state = CP.snapshot(chain)
    for row in state["outputs"]:
        if len(row) == 4:  # pragma: no cover - only reached if a hint is added above
            row.pop()
    restored = CP.restore(state, parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    assert restored.outputs[identifier].hint == b""
