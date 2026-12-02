"""S-7: signed, verifiable checkpoints.

A checkpoint is a trust anchor: a node that restores from one accepts the state it describes
without re-deriving it. Before S-7 the only thing a restorer could check was the checkpoint's
*internal* consistency -- never who produced it. `sign` now attaches Ed25519 signatures from
node keys over `digest(state)`, and `restore(signers=..., threshold=...)` verifies them before
trusting any of the state.

These are the S-7 done-when tests, one refusal per way a checkpoint can be bad:

* a valid checkpoint verifies against its signer set and restores;
* the signed digest covers the height, the tip hash and the supply figures, so editing any of
  them after signing is refused;
* a checkpoint signed by an unknown key is refused;
* a checkpoint with fewer signatures than the threshold is refused;
* an unsigned checkpoint is refused when a signer set is configured (including one whose
  signatures were stripped after signing);
* a signed checkpoint is refused when there is no signer set to check it against;
* with neither side configured, the pre-S-7 unsigned path still works unchanged.

Keys are deterministic seeds and the ring verifier is stubbed: every rule under test fires
before a real proof would be checked.
"""

import json

import pytest

from radix_testnet import checkpoint as CP
from radix_testnet import p2p
from radix_testnet import params as P
from radix_testnet.chain import GENESIS_TIME, TARGET_INTERVAL, Chain

VERIFY = lambda *a, **k: True  # noqa: E731 - a stub, not a rule under test


def key_at(index: int):
    return tuple(tuple([index] * 128) for _ in range(4))


def node_key(index: int) -> p2p.NodeKey:
    """A deterministic Ed25519 node key: the same key type the p2p layer identifies peers by."""
    return p2p.NodeKey.from_seed(bytes([index]) * 32)


def build_chain(blocks: int = 2) -> Chain:
    chain = Chain(parameters=P.parameters(), depth=2, verify=VERIFY)
    chain.genesis([(key_at(0), 1000)])
    stamp = GENESIS_TIME
    for index in range(blocks):
        stamp += TARGET_INTERVAL
        chain.miner_key = key_at(index + 1)
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


@pytest.fixture(scope="module")
def checkpoint_state():
    chain = build_chain()
    return chain, CP.snapshot(chain)


def restore_with(state, **kwargs) -> Chain:
    return CP.restore(state, parameters=P.parameters(), depth=2, verify=VERIFY, **kwargs)


# ------------------------------------------------------- a valid one verifies


def test_a_checkpoint_verifies_against_its_signer_set(checkpoint_state):
    """The positive case: two signatures, a 2-of-2 signer set, a threshold of two, restored."""
    chain, state = checkpoint_state
    alice, bob = node_key(1), node_key(2)
    signed = CP.sign(state, alice, bob)

    # Hex and raw public keys are the same signer; the set is what matters, not its notation.
    verified = CP.verify_signatures(signed, [alice.public_hex, bob.public], threshold=2)
    assert verified == frozenset({alice.public, bob.public})

    restored = restore_with(signed, signers=[alice.public, bob.public], threshold=2)
    assert restored.height == chain.height
    assert restored.tip.block_hash() == chain.tip.block_hash()
    assert restored.total_supply() == chain.total_supply()
    assert restored.minted == chain.minted


def test_the_unsigned_checkpoint_path_still_works_with_neither_configured(checkpoint_state):
    """No signatures and no signer set is the pre-S-7 path; it must not change."""
    chain, state = checkpoint_state
    assert "signatures" not in state
    restored = restore_with(state)
    assert restored.tip.block_hash() == chain.tip.block_hash()
    assert restored.total_supply() == chain.total_supply()


def test_signing_does_not_change_the_digest_or_the_source_state(checkpoint_state):
    """Signatures attest to the content, not to themselves, so they are not in the digest."""
    _, state = checkpoint_state
    signed = CP.sign(state, node_key(1))

    assert "signatures" in signed
    assert "signatures" not in state, "sign() modified the source checkpoint"
    assert CP.digest(signed) == CP.digest(state), "signing changed the signed digest"


def test_signatures_survive_json_and_still_verify(checkpoint_state):
    """A checkpoint has to travel, so signatures must be plain JSON and verify after a round trip."""
    _, state = checkpoint_state
    signed = CP.sign(state, node_key(1))
    travelled = json.loads(json.dumps(signed))
    assert travelled["signatures"] == signed["signatures"]

    restored = restore_with(travelled, signers=[node_key(1).public])
    assert restored.height == state["height"]


# ---------------------------------------- the digest covers everything that matters


def test_the_signed_digest_covers_height_tip_and_supply(checkpoint_state):
    """A digest that missed a supply counter would let a signed checkpoint be edited safely."""
    _, state = checkpoint_state
    original = CP.digest(state)
    for field, changed_value in (
        ("height", int(state["height"]) + 1),
        ("block_hash", "00" * 32),
        ("minted", int(state["minted"]) + 1),
        ("spent_atoms", int(state["spent_atoms"]) + 1),
        ("created_atoms", int(state["created_atoms"]) + 1),
        ("burned_atoms", int(state["burned_atoms"]) + 1),
    ):
        changed = dict(state)
        changed[field] = changed_value
        assert CP.digest(changed) != original, f"the digest does not cover {field}"

    # The tip's committed state root travels inside the stored tip block; covering `tip` covers it.
    moved_root = dict(state, tip=dict(state["tip"], state_root="22" * 32))
    assert CP.digest(moved_root) != original, "the digest does not cover the tip's state root"


def test_a_checkpoint_with_a_tampered_supply_figure_is_refused(checkpoint_state):
    """The damage a checkpoint can do is not only a different chain: it is inflated supply."""
    _, state = checkpoint_state
    alice = node_key(1)
    signed = CP.sign(state, alice)
    tampered = dict(signed)
    tampered["minted"] = int(tampered["minted"]) + 1

    with pytest.raises(CP.CheckpointError, match="does not verify"):
        restore_with(tampered, signers=[alice.public])


def test_a_checkpoint_pointed_at_another_tip_after_signing_is_refused(checkpoint_state):
    """The other forgery: keep the state, redirect the anchor at a different block."""
    _, state = checkpoint_state
    alice = node_key(1)
    signed = CP.sign(state, alice)
    moved = dict(signed)
    moved["block_hash"] = "11" * 32

    with pytest.raises(CP.CheckpointError, match="does not verify"):
        restore_with(moved, signers=[alice.public])


def test_a_corrupted_signature_is_refused(checkpoint_state):
    """A correctly shaped signature that is not the signer's signature fails verification."""
    _, state = checkpoint_state
    alice = node_key(1)
    signed = CP.sign(state, alice)
    signed["signatures"][alice.public_hex] = "00" * p2p.ED25519_SIGNATURE_BYTES

    with pytest.raises(CP.CheckpointError, match="does not verify"):
        restore_with(signed, signers=[alice.public])


# ------------------------------------------------------------- the refusals


def test_a_checkpoint_signed_by_an_unknown_key_is_refused(checkpoint_state):
    """A signature by a key outside the set is a refusal, not an ignored extra attestation."""
    _, state = checkpoint_state
    stranger = node_key(9)
    signed = CP.sign(state, stranger)

    with pytest.raises(CP.CheckpointError, match="not in the configured signer set"):
        restore_with(signed, signers=[node_key(1).public, node_key(2).public], threshold=1)


def test_a_checkpoint_below_the_threshold_is_refused(checkpoint_state):
    _, state = checkpoint_state
    alice, bob = node_key(1), node_key(2)
    signed = CP.sign(state, alice)

    with pytest.raises(CP.CheckpointError, match="below the threshold"):
        restore_with(signed, signers=[alice.public, bob.public], threshold=2)


def test_the_default_threshold_is_every_configured_signer(checkpoint_state):
    """Unanimity by default: adding a key to the signer set never silently lowers the bar."""
    _, state = checkpoint_state
    alice, bob = node_key(1), node_key(2)
    partly = CP.sign(state, alice)
    with pytest.raises(CP.CheckpointError, match="threshold"):
        restore_with(partly, signers=[alice.public, bob.public])

    # Signers can sign one at a time; the digest excludes signatures, so order does not matter.
    together = CP.sign(partly, bob)
    restored = restore_with(together, signers=[alice.public, bob.public])
    assert restored.height == state["height"]


def test_an_unsigned_checkpoint_is_refused_when_a_signer_set_is_configured(checkpoint_state):
    """The operator asked for verification; an unsigned checkpoint does not provide it."""
    _, state = checkpoint_state
    with pytest.raises(CP.CheckpointError, match="no signatures"):
        restore_with(state, signers=[node_key(1).public])


def test_stripping_the_signatures_is_refused_when_a_signer_set_is_configured(checkpoint_state):
    """The downgrade attempt: remove the signature field and present the checkpoint as legacy."""
    _, state = checkpoint_state
    signed = CP.sign(state, node_key(1))
    stripped = {key: value for key, value in signed.items() if key != "signatures"}

    with pytest.raises(CP.CheckpointError, match="no signatures"):
        restore_with(stripped, signers=[node_key(1).public])


def test_a_signed_checkpoint_is_refused_when_no_signer_set_is_configured(checkpoint_state):
    """A signature nobody checked is not trust: "I cannot verify this" is not "this is fine"."""
    _, state = checkpoint_state
    signed = CP.sign(state, node_key(1))

    with pytest.raises(CP.CheckpointError, match="no signer set"):
        restore_with(signed)


def test_impossible_thresholds_are_refused_as_configuration_errors(checkpoint_state):
    _, state = checkpoint_state
    alice, bob = node_key(1), node_key(2)
    signed = CP.sign(state, alice, bob)

    with pytest.raises(CP.CheckpointError, match="never be met"):
        restore_with(signed, signers=[alice.public], threshold=2)
    with pytest.raises(CP.CheckpointError, match="threshold"):
        restore_with(signed, signers=[alice.public, bob.public], threshold=0)
    with pytest.raises(CP.CheckpointError, match="without a signer set"):
        restore_with(state, threshold=1)


def test_an_empty_signer_set_cannot_verify_anything(checkpoint_state):
    """An explicitly configured empty set is a misconfiguration, not a reason to skip checking."""
    _, state = checkpoint_state
    signed = CP.sign(state, node_key(1))
    with pytest.raises(CP.CheckpointError, match="signer set is empty"):
        restore_with(signed, signers=[])


# ------------------------------------------------------- replay enforces it too


def test_replay_from_enforces_the_signature_policy_and_still_replays_the_suffix():
    """The signature policy gates the anchor; the suffix after it is still ordinary validation."""
    chain = build_chain(2)
    state = CP.snapshot(chain)
    history = list(chain.blocks)

    # Continue the real chain two blocks past the checkpoint; those are the suffix.
    stamp = chain.tip.timestamp
    for key_index in (3, 4):
        stamp += TARGET_INTERVAL
        chain.miner_key = key_at(key_index)
        chain.mine(timestamp=stamp, allow_empty=True)
    suffix = list(chain.blocks[3:])

    alice = node_key(1)
    signed = CP.sign(state, alice)
    replayed = CP.replay_from(
        signed, suffix, parameters=P.parameters(), depth=2, verify=VERIFY,
        history=history, signers=[alice.public], threshold=1,
    )
    assert replayed.tip.block_hash() == chain.tip.block_hash()
    assert replayed.total_supply() == chain.total_supply()

    with pytest.raises(CP.CheckpointError, match="no signer set"):
        CP.replay_from(
            signed, suffix, parameters=P.parameters(), depth=2, verify=VERIFY, history=history,
        )
