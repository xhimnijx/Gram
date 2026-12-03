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

Signed checkpoints (S-7)
------------------------
A checkpoint may be **signed**, so it verifies against a signer set instead of being trusted
because of where it came from. Signatures are Ed25519, made with the same node keys as
`p2p.NodeKey`, and they cover `digest(state)` -- which is the *whole* state: the height, the tip
block (and therefore the tip's state root), the allocations, the ledger and the four supply
counters. A checkpoint whose supply figures were edited is exactly as damaging as one pointing
at a different chain, and both fail verification. `signatures` is a mapping from Ed25519 public
key to signature; it is excluded from the digest, because a signature attests to the content
and not to itself.

Verification is the **restorer's policy**, passed to `restore(signers=, threshold=)` and
`replay_from(signers=, threshold=)`:

* a configured signer set requires signatures -- an unsigned checkpoint is refused;
* present signatures require a configured signer set -- a checkpoint this node cannot verify is
  refused, because "I cannot verify this" is not "this is fine";
* with neither, an unsigned checkpoint restores exactly as before (development nodes, and the
  checkpoints this repository already has).

The threshold defaults to **every configured signer**: adding a key to the signer set must never
quietly lower the bar, and a stricter default fails closed (pass `threshold=` explicitly to
accept a quorum). A threshold below one, or above the number of configured signers, is refused
as a configuration error rather than clamped.

What signatures do NOT do: they do not make a checkpoint a consensus rule, and they do not add
freshness -- an old checkpoint that was validly signed is still valid, so a rollback to an
earlier checkpoint is not detected here. Who the signers are, how their keys are distributed
and revocation are the operator's policy. The signatures are classical Ed25519 (the node
identity primitive), unlike the chain's post-quantum ring signatures; a post-quantum checkpoint
signature would be an additive field with its own scheme identifier, not a claim this one makes.
Nor do signatures protect the blocks *after* the checkpoint: the suffix is ordinary peer input
and `replay_from` validates it under every ordinary rule.

The checkpoint file holds the state, not the history: the blocks are not included, only
the digest of the state they produced. The caller supplies the blocks it already has.
"""

from __future__ import annotations

import hashlib
import json

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output

from . import p2p
from .chain import Block, Chain, ChainError

#: Snapshot schema version.
#:
#: Version 2 adds the four ledger counters. A version-1 checkpoint does not record how much was
#: minted or spent, so a chain restored from it resets the supply accounting at the checkpoint --
#: every reward-paying chain then fails its very next conservation check, and if that check were
#: relaxed the supply cap would restart from zero (AUDIT-2 H-2). Old checkpoints are refused
#: rather than restored with invented counters.
#:
#: Signatures (S-7) do **not** bump this version: `signatures` is an optional, additive field
#: excluded from `digest()`, so an unsigned checkpoint is byte-for-byte what it was and every
#: checkpoint already on disk still restores. The version names the *state schema*, not who has
#: attested to it -- a checkpoint signed later describes exactly the same state. A verifier with a
#: configured signer set refuses a checkpoint whose signatures were stripped, so the downgrade is
#: closed by policy rather than by a version stamp; see `restore`.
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
    """A digest of the state, so a checkpoint can be compared without shipping it.

    Everything the checkpoint claims is covered: `height`, the stored `tip` (whose `state_root`
    commits the ledger), the allocations, the ledger and the four supply counters. The optional
    `signatures` field is *excluded*: a signature attests to the content, not to itself, so
    signing a checkpoint does not change its digest and a signed checkpoint compares equal to
    the unsigned one it was made from.
    """
    content = {key: value for key, value in state.items() if key != "signatures"}
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _signing_message(state: dict) -> bytes:
    """The exact bytes an Ed25519 checkpoint signature covers: the digest's 32 raw bytes.

    No label is mixed in and the signature is over the digest itself, so a verifier holding the
    checkpoint recomputes the message from `digest()` alone -- there is no second encoding to get
    wrong, and an independent implementation can check a signature with only this file's digest
    rule. (The digest is over canonical JSON, so it is already a domain of its own.)
    """
    return bytes.fromhex(digest(state))


def _public(entry) -> bytes:
    """A signer entry as a raw 32-byte Ed25519 public key.

    `p2p._key_bytes` is reused deliberately: in this codebase node keys have exactly one set of
    accepted forms (`NodeKey`, raw bytes or hex), and a checkpoint signer is a node key.
    """
    try:
        return p2p._key_bytes(entry)
    except (TypeError, ValueError) as error:
        raise CheckpointError(f"a checkpoint signer key is not usable: {error}") from None


def _label(public: bytes) -> str:
    """A short name for a key in an error message: enough to identify, never a whole key."""
    return public[:8].hex()


def sign(state: dict, *signers) -> dict:
    """Return a copy of `state` signed by each signer, an Ed25519 node key (`p2p.NodeKey`).

    Signing an already-signed checkpoint adds the new signatures and keeps the old ones, so a
    k-of-n checkpoint can be assembled one signer at a time without one machine ever holding
    every key. The signatures are over `digest(state)`, which excludes them, so the order in
    which signers sign does not matter.

    This is the producer side; whether the result is accepted is the restorer's policy, set by
    `restore(..., signers=, threshold=)`. `sign` does not modify `state`.
    """
    if not isinstance(state, dict):
        raise CheckpointError("a checkpoint must be a JSON object (mapping)")
    existing = state.get("signatures")
    if existing is None:
        signatures = {}
    elif isinstance(existing, dict):
        signatures = dict(existing)
    else:
        raise CheckpointError("the checkpoint's signatures field is not a mapping")

    message = _signing_message(state)
    for signer in signers:
        if not isinstance(signer, p2p.NodeKey):
            raise TypeError(
                f"a checkpoint signer is a p2p.NodeKey, not {type(signer).__name__}; "
                "reusing the node identity keeps one key type in the system"
            )
        signatures[signer.public_hex] = signer.sign(message).hex()

    if not signatures:
        return dict(state)
    signed = dict(state)
    signed["signatures"] = signatures
    return signed


def verify_signatures(state: dict, signer_keys, threshold: int | None = None) -> frozenset[bytes]:
    """Verify a checkpoint's signatures against `signer_keys`, returning the keys that signed.

    `signer_keys` is the trusted signer set (`NodeKey`s, raw 32-byte public keys or hex strings);
    `threshold` is how many *distinct configured* signers must have signed, defaulting to **all
    of them**. Raises `CheckpointError` for every refusal: no signer set, no signatures, an empty
    signature set, a key outside the signer set, a signature that does not verify, a threshold
    that is impossible (below one or above the size of the set), and fewer signatures than the
    threshold.

    A signature from a key *outside* the configured set is a refusal rather than something
    silently ignored: the file is not what this policy expects, and an unauthenticated extra
    attestation on a trust anchor is exactly the kind of thing not to gloss over.
    """
    if not isinstance(state, dict):
        raise CheckpointError("a checkpoint must be a JSON object (mapping)")
    if signer_keys is None:
        raise CheckpointError(
            "no signer set was configured, so there is nothing to verify a checkpoint's "
            "signatures against"
        )
    if isinstance(signer_keys, (p2p.NodeKey, bytes, bytearray, str)):
        signer_keys = (signer_keys,)
    try:
        signers = frozenset(_public(entry) for entry in signer_keys)
    except TypeError:
        raise CheckpointError("the signer set is not an iterable of Ed25519 public keys") from None
    if not signers:
        raise CheckpointError(
            "the configured signer set is empty; no checkpoint can be verified against it"
        )

    if threshold is None:
        # Unanimity by default: see the module docstring and docs/S-7-SIGNED-CHECKPOINTS.md.
        threshold = len(signers)
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise CheckpointError(f"the signature threshold is {threshold!r}, not an integer")
    if threshold < 1:
        raise CheckpointError(
            f"the signature threshold is {threshold}; a threshold below one would accept a "
            "checkpoint that no signer signed"
        )
    if threshold > len(signers):
        raise CheckpointError(
            f"the signature threshold is {threshold} but the signer set has {len(signers)} "
            "key(s); it can never be met"
        )

    if "signatures" not in state:
        raise CheckpointError(
            "the checkpoint carries no signatures, but a signer set is configured: an unsigned "
            "checkpoint cannot satisfy a signature policy"
        )
    signatures = state["signatures"]
    if signatures is None:
        raise CheckpointError("the checkpoint's signatures field is null")
    if not isinstance(signatures, dict):
        raise CheckpointError(
            "the checkpoint's signatures field is not a mapping of Ed25519 public keys to "
            "signatures"
        )
    if not signatures:
        raise CheckpointError("the checkpoint carries an empty signature set")

    message = _signing_message(state)
    verified = set()
    for key_text, signature_text in signatures.items():
        public = _public(key_text)
        if public not in signers:
            raise CheckpointError(
                f"a signature names key {_label(public)}, which is not in the configured signer set"
            )
        if not isinstance(signature_text, str):
            raise CheckpointError(f"the signature from {_label(public)} is not a hex string")
        try:
            signature = bytes.fromhex(signature_text)
        except ValueError:
            raise CheckpointError(f"the signature from {_label(public)} is not valid hex") from None
        if len(signature) != p2p.ED25519_SIGNATURE_BYTES:
            raise CheckpointError(
                f"the signature from {_label(public)} is {len(signature)} bytes, not "
                f"{p2p.ED25519_SIGNATURE_BYTES}"
            )
        if not p2p._verify(public, signature, message):
            raise CheckpointError(
                f"the signature from {_label(public)} does not verify over the checkpoint digest; "
                "the checkpoint was changed after it was signed, or it is not the one that was signed"
            )
        verified.add(public)

    if len(verified) < threshold:
        raise CheckpointError(
            f"the checkpoint has {len(verified)} valid signature(s) from the configured signer set, "
            f"below the threshold of {threshold} of {len(signers)}"
        )
    return frozenset(verified)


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


def _refuse_pre_value_binding_transactions(blocks) -> None:
    """Refuse a checkpoint whose stored blocks carry a retired transaction envelope.

    Every retired version is refused at the anchor rather than accepted and left to fail later:
    a signed checkpoint is a trust anchor, so an old one would restore a chain whose recorded
    blocks this node would refuse to accept from a peer -- and `replay_from` validates only the
    suffix, so the inconsistency would never surface.

    * versions 1-3 predate the value binding (PLAN P0-1) and, before that, named ring members by
      position (PLAN S-4): their signatures cannot verify against this build's statement;
    * version 4 has the same semantics but the hex/decimal JSON encoding (PLAN F-2), so its
      transaction ids and block hashes differ from version 5's. There is nothing to repair.

    A synthetic block with no `v` field is not a transaction and is left alone; every real
    transaction carries one.
    """
    from . import chain as C

    for block in blocks:
        for payload in getattr(block, "transactions", ()) or ():
            if not isinstance(payload, dict):
                continue
            version = payload.get("v")
            if version is None or version in C.SUPPORTED_ENVELOPES:
                continue
            if version == C.ENVELOPE_V4:
                raise CheckpointError(
                    f"this checkpoint records a transaction with envelope version {version!r}, "
                    f"but this build speaks version {C.ENVELOPE_VERSION}: PLAN F-2 replaced the "
                    "hex/decimal JSON envelope with the compact encoding, and the payload is what "
                    "a transaction id and a block's transaction root commit to, so every block "
                    "hash differs. The checkpoint is stale and must be re-created from a chain "
                    "built by this node."
                )
            raise CheckpointError(
                f"this checkpoint records a transaction with envelope version {version!r}, but "
                f"this build speaks version {C.ENVELOPE_VERSION}: PLAN P0-1 bound each spend's "
                "declared input value to a real note, and a pre-P0-1 signature cannot verify "
                "against the value-adjusted statement. The checkpoint is stale and must be "
                "re-created from a chain built by this node."
            )


def restore(state: dict, parameters=None, depth: int = 2, verify=None, history=None,
            signers=None, threshold: int | None = None) -> Chain:
    """Build a chain whose state is exactly this snapshot, with no blocks replayed.

    The state is checked against the tip's own commitments before it is trusted: the tip's
    `state_root` must be the root of the note set and spent tags being restored, and the ledger
    must satisfy its conservation identity. A snapshot that fails either is corrupt (or a
    different chain's), and continuing from it would produce blocks no peer accepts.

    With `history`, the restored chain is a complete chain: the blocks below the tip are the
    caller's own, so difficulty, finality and persistence all work, and `replay_from` can validate
    a suffix. Without it the result is a state-only view with `None` in place of the missing blocks;
    every rule that needs history refuses explicitly rather than crash on `None`.

    A checkpoint that carries `signatures`, or a call that configures `signers=`, must satisfy the
    signature policy before any of that state is trusted. `signers` is the trusted set of Ed25519
    public keys (`NodeKey`s, raw keys or hex), and `threshold` is how many distinct configured
    signers must have signed -- defaulting to all of them. An unsigned checkpoint with a
    configured signer set is refused; a signed checkpoint with no signer set is refused, because a
    checkpoint this call cannot verify is not accepted on the grounds that nothing checked it.
    With neither, an unsigned checkpoint restores exactly as before.
    """
    if not isinstance(state, dict):
        raise CheckpointError("a checkpoint must be a JSON object (mapping)")
    if signers is not None or "signatures" in state:
        # Authenticate the trust anchor before any of its content is believed or interpreted.
        verify_signatures(state, signers, threshold)
    elif threshold is not None:
        raise CheckpointError(
            "a signature threshold was configured without a signer set; add signers= or omit "
            "threshold="
        )
    if state.get("version") != VERSION:
        raise CheckpointError(f"unsupported checkpoint version {state.get('version')}")

    missing = [field for field in (*_COUNTERS, "allocations", "tip", "block_hash") if field not in state]
    if missing:
        raise CheckpointError(f"the checkpoint is missing {', '.join(missing)}")

    chain = Chain(parameters=parameters, depth=depth, verify=verify)
    chain.genesis(Chain.allocations_from_wire(state["allocations"]))
    genesis_hash = chain.tip.block_hash()
    tip = Block.from_wire(state["tip"])
    _refuse_pre_value_binding_transactions([tip, *(history or ())])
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
                verify_transactions: bool = True, history=None, signers=None,
                threshold: int | None = None) -> Chain:
    """Restore a checkpoint, then validate and apply only the blocks after it.

    Every suffix block goes through `Chain.append`, the same validation a block arriving from a
    peer gets: protocol version, limits, height, the parent link, the required target, proof of
    work, median-time-past, future drift and the state root. `blocks` must start at the
    checkpoint's height plus one: the caller has already discarded everything below it.

    `history` is required whenever there is a suffix to replay (see `_history_ending_at`). A suffix
    is never applied on a state-only restore.

    `signers` and `threshold` are passed through to `restore`: a signed checkpoint is verified
    against them, and a checkpoint this call cannot verify is refused before any suffix is applied.
    """
    if blocks and history is None:
        raise CheckpointError(
            "cannot replay blocks after a checkpoint without the block history they build on; "
            "the required target and the median timestamp are functions of the blocks below the "
            "suffix, so a chain that does not have them cannot validate it"
        )
    chain = restore(state, parameters=parameters, depth=depth, verify=verify, history=history,
                    signers=signers, threshold=threshold)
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
