"""Checkpoints: start replay from a known state instead of from genesis.

Why this exists
---------------
`Chain.rebuild` replays every block from genesis. Measured on this machine: an empty
block costs about 1 ms, and a block carrying one transaction costs about 2.7 ms more
because its proof has to be decoded out of the wire format. At ten transactions per
120-second block that is **27 ms per block, or 3.9 hours to replay one year of chain** —
and replay does not even verify the proofs, which cost 105 ms each. Checkpoints turn that
linear cost into a constant for the blocks below the checkpoint.

What a checkpoint is, and is not
--------------------------------
A checkpoint is a **trust anchor**, not a consensus rule. A node that restores from one
accepts the *state* it describes without re-deriving it. That is exactly why checkpoints
work and exactly why they are dangerous: a node that trusts a bad checkpoint is on a
chain that no other node will accept, and no amount of subsequent validation will notice.

The one thing a checkpoint must never do is accept the blocks *after* it on trust. Those
blocks are ordinary peer input and every rule that applies to a block from a peer applies
to them too -- proof of work, the parent link, the required target, the median timestamp,
the state root, the coinbase, the signatures. This module once applied them with
`Chain._apply`, which checks none of those, and a node holding a checkpoint adopted
fabricated blocks that paid their author three block rewards (AUDIT-2 H-2). `replay_from`
now routes every suffix block through `Chain.append`, and it refuses to replay at all
without the block history the suffix builds on, because the required target and the median
timestamp are functions of the blocks below it.

The checkpoint file holds the state, not the history: the blocks are not included, only
the digest of the state they produced. The caller supplies the blocks it already has.
"""

from __future__ import annotations

import hashlib
import json

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output

from .chain import Block, Chain, ChainError

#: Snapshot schema version.
#:
#: Version 2 adds the four ledger counters. A version-1 checkpoint does not record how much was
#: minted or spent, so a chain restored from it resets the supply accounting at the checkpoint --
#: every reward-paying chain then fails its very next conservation check, and if that check were
#: relaxed the supply cap would restart from zero (AUDIT-2 H-2). Old checkpoints are refused
#: rather than restored with invented counters.
VERSION = 2
#: The decoy pool is derived from a fixed seed, so it is not stored: only the coins
#: added after it need to be. Storing 1024 decoys per checkpoint would be 2 MB of
#: bytes that every node can regenerate.
DECOYS = 1024

#: The state fields a version-2 snapshot must carry. The counters are listed separately so a
#: snapshot missing one is refused with a message that names it, rather than silently defaulting
#: the supply back to zero.
_COUNTERS = ("minted", "spent_atoms", "created_atoms", "burned_atoms")


class CheckpointError(ValueError):
    """A checkpoint is malformed, or does not match the chain it is applied to."""


def _encode_key(key) -> str:
    return b"".join(ring.encode(poly, SMILE) for poly in key).hex()


def _decode_key(text: str):
    chunk = SMILE.ring_degree * 4
    blob = bytes.fromhex(text)
    if len(blob) % chunk:
        raise CheckpointError("a key in the checkpoint has the wrong length")
    return tuple(
        ring.decode(blob[offset : offset + chunk], SMILE)
        for offset in range(0, len(blob), chunk)
    )


def snapshot(chain: Chain) -> dict:
    """The chain's state at its tip, as JSON-able data."""
    return {
        "version": VERSION,
        "height": chain.height,
        "block_hash": chain.tip.block_hash().hex(),
        # The tip block itself: `height` is derived from the chain's length, and the
        # anchor is its hash, so a restored chain needs this one block to stand at the
        # right height and to accept the next block.
        "tip": chain.tip.to_wire(),
        "allocations": chain.allocations_wire(),
        "outputs": [
            # The hint (C-8) is part of a note's identity -- it is inside `Output.encode()` -- so a
            # snapshot that drops it restores a ledger whose notes the recipient can no longer
            # detect, and whose state root would not match the tip's. Emitted only when present so
            # a pre-C-8 snapshot is byte-identical.
            [identifier.hex(), _encode_key(note.key), note.value]
            + ([note.hint.hex()] if note.hint else [])
            for identifier, note in chain.outputs.items()
        ],
        # Only the coins added after the deterministic decoys.
        "pool_tail": [_encode_key(key) for key in chain.pool[DECOYS:]],
        "spent_tags": [tag.hex() for tag in sorted(chain.spent_tags)],
        "treasury": [[height, atoms] for height, atoms in sorted(chain.treasury.items())],
        "immature": [[identifier.hex(), height] for identifier, height in chain.immature.items()],
        # The ledger accounting. Without these the restored chain disagrees with the tip's own
        # supply report and every later block fails `assert_conservation`.
        "minted": chain.minted,
        "spent_atoms": chain.spent_atoms,
        "created_atoms": chain.created_atoms,
        "burned_atoms": chain.burned_atoms,
    }


def digest(state: dict) -> str:
    """A digest of the state, so a checkpoint can be compared without shipping it."""
    canonical = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _history_ending_at(history, tip: Block) -> list[Block]:
    """The block list the checkpoint's state was derived from, or a refusal.

    A suffix of blocks cannot be validated without the blocks it builds on: the required target
    is a function of the last 91 solve times and the median-time-past floor is a function of the
    last 11 timestamps. Pretending a chain with absent history can validate a successor is the
    defect this module was fixed for, so a missing history is an error, never a guess.

    `history` is the caller's own validated chain, and the tip is pinned by the recorded block
    hash; the cheap structural checks here catch a caller (or checkpoint file) that pairs the
    wrong history with this state.
    """
    if history is None:
        raise CheckpointError(
            "cannot replay blocks after a checkpoint without the block history they build on; "
            "pass history=this node's blocks up to the checkpoint height"
        )
    blocks = list(history)
    if not blocks or any(block is None for block in blocks):
        raise CheckpointError(
            "the block history has a gap; a chain with no blocks cannot validate the ones after them"
        )
    if len(blocks) != tip.height + 1:
        raise CheckpointError(
            f"the block history has {len(blocks)} blocks but the checkpoint is at height "
            f"{tip.height}"
        )
    if blocks[-1].block_hash() != tip.block_hash():
        raise CheckpointError("the block history does not end at the checkpoint's tip")
    for height, block in enumerate(blocks):
        if block.height != height:
            raise CheckpointError(
                f"the block history is not contiguous: position {height} holds height {block.height}"
            )
    return blocks


def restore(state: dict, parameters=None, depth: int = 2, verify=None, history=None) -> Chain:
    """Build a chain whose state is exactly this snapshot, with no blocks replayed.

    The state is checked against the tip's own commitments before it is trusted: the tip's
    `state_root` must be the root of the note set and spent tags being restored, and the ledger
    must satisfy its conservation identity. A snapshot that fails either is corrupt (or a
    different chain's), and continuing from it would produce blocks no peer accepts.

    With `history`, the restored chain is a complete chain: the blocks below the tip are the
    caller's own, so difficulty, finality and persistence all work, and `replay_from` can validate
    a suffix. Without it the result is a state-only view with `None` in place of the missing blocks;
    every rule that needs history refuses explicitly rather than crash on `None`.
    """
    if state.get("version") != VERSION:
        raise CheckpointError(f"unsupported checkpoint version {state.get('version')}")

    missing = [field for field in (*_COUNTERS, "allocations", "tip", "block_hash") if field not in state]
    if missing:
        raise CheckpointError(f"the checkpoint is missing {', '.join(missing)}")

    chain = Chain(parameters=parameters, depth=depth, verify=verify)
    chain.genesis(Chain.allocations_from_wire(state["allocations"]))
    genesis_hash = chain.tip.block_hash()
    tip = Block.from_wire(state["tip"])
    if tip.block_hash().hex() != state["block_hash"]:
        raise CheckpointError("the stored tip does not match the recorded block hash")
    if tip.height < 0:
        raise CheckpointError("the checkpoint records a negative height")
    if tip.height != int(state["height"]):
        raise CheckpointError(
            f"the stored tip is at height {tip.height} but the checkpoint records "
            f"{state['height']}"
        )
    if tip.height == 0 and tip.block_hash() != genesis_hash:
        # At height zero the tip IS genesis, so this is a cheap check that the allocation list in
        # the checkpoint is the one the block commits to. At higher heights the commitment is
        # checked through the block history (see below); without history it cannot be checked,
        # which is why a state-only restore is documented as a trust anchor.
        raise CheckpointError(
            "the checkpoint's genesis allocation does not hash to its recorded genesis block"
        )

    try:
        chain.outputs = {}
        for row in state["outputs"]:
            # A pre-C-8 checkpoint has three fields per output; the optional fourth is the hint.
            identifier, key_text, value = row[0], row[1], row[2]
            hint = bytes.fromhex(row[3]) if len(row) > 3 else b""
            note = Output(key=_decode_key(key_text), value=int(value), hint=hint)
            chain.outputs[bytes.fromhex(identifier)] = note

        tail = [_decode_key(text) for text in state["pool_tail"]]
        chain.pool = [*chain.pool[:DECOYS], *tail]
        chain.spent_tags = {bytes.fromhex(tag) for tag in state["spent_tags"]}
        chain.treasury = {int(height): int(atoms) for height, atoms in state["treasury"]}
        chain.immature = {
            bytes.fromhex(identifier): int(height) for identifier, height in state["immature"]
        }
        chain.minted = int(state["minted"])
        chain.spent_atoms = int(state["spent_atoms"])
        chain.created_atoms = int(state["created_atoms"])
        chain.burned_atoms = int(state["burned_atoms"])
    except (KeyError, TypeError, ValueError) as error:
        raise CheckpointError(f"malformed checkpoint: {error}") from None

    # The state root is the checkpoint's only cryptographic commitment to the state it describes:
    # it covers every note and every spent tag. (It does not cover treasury/immature/pool -- see
    # AUDIT-2 I-1 -- so this is a strong check, not a complete one; a checkpoint is a trust anchor
    # either way, and the conservation identity is the second half.)
    if tip.height > 0:
        if not tip.state_root:
            raise CheckpointError("the checkpoint's tip carries no state root")
        if chain.state_root() != tip.state_root:
            raise CheckpointError(
                "the checkpoint's state does not match the state root committed by its tip; "
                "it was not produced by that block"
            )
    try:
        chain.assert_conservation()
    except ChainError as error:
        raise CheckpointError(f"the checkpoint's ledger does not balance: {error}") from None

    if history is None:
        # State-only view. `height` is `len(blocks) - 1`, so the list is padded with None up to the
        # tip -- absent history, not fake blocks. `Chain._recent_blocks` refuses any rule that
        # would need it, and `replay_from` refuses to extend it.
        chain.blocks = [None] * tip.height + [tip]
    else:
        blocks = _history_ending_at(history, tip)
        if blocks[0].block_hash() != genesis_hash:
            raise CheckpointError(
                "the block history does not start at the genesis this checkpoint records"
            )
        chain.blocks = blocks
    return chain


def replay_from(state: dict, blocks: list, parameters=None, depth: int = 2, verify=None,
                verify_transactions: bool = True, history=None) -> Chain:
    """Restore a checkpoint, then validate and apply only the blocks after it.

    Every suffix block goes through `Chain.append`, the same validation a block arriving from a
    peer gets: protocol version, limits, height, the parent link, the required target, proof of
    work, median-time-past, future drift and the state root. `blocks` must start at the
    checkpoint's height plus one: the caller has already discarded everything below it.

    `history` is required whenever there is a suffix to replay (see `_history_ending_at`). A suffix
    is never applied on a state-only restore.
    """
    if blocks and history is None:
        raise CheckpointError(
            "cannot replay blocks after a checkpoint without the block history they build on; "
            "the required target and the median timestamp are functions of the blocks below the "
            "suffix, so a chain that does not have them cannot validate it"
        )
    chain = restore(state, parameters=parameters, depth=depth, verify=verify, history=history)
    for block in blocks:
        if block.height != chain.height + 1:
            raise CheckpointError(
                f"block height {block.height} does not follow the checkpoint at {chain.height}"
            )
        try:
            chain.append(block, verify_transactions=verify_transactions)
        except ChainError as error:
            raise CheckpointError(
                f"the checkpoint suffix does not validate at height {block.height}: {error}"
            ) from error
    return chain
