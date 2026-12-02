# S-7 — Signed, verifiable checkpoints

**Item:** S-7 of `PLAN.md`. **Status: done.** A checkpoint can now carry Ed25519 signatures from
a signer set, and `restore` / `replay_from` verify it against a configured signer set before any
of its state is trusted; every bad one is refused. Code: `radix_testnet/checkpoint.py`
(`sign`, `verify_signatures`, `restore(signers=, threshold=)`,
`replay_from(signers=, threshold=)`). Tests: `tests/test_testnet_signed_checkpoints.py`, 17.

## The problem the item closes

A checkpoint is a **trust anchor**: it replaces "check this state by re-deriving it from genesis"
with "accept this state". The module has always said so (the docstring opens with it), and
AUDIT-2 H-2 fixed the other half of the danger — the blocks *after* a checkpoint are ordinary peer
input and are validated block by block. What was left was the anchor itself: nothing checked *who
produced it*. Pinning a checkpoint that "comes from the right place" is exactly the kind of trust
that does not survive contact with an adversary or a copy/paste.

A bad checkpoint is not merely a bad block. A node restored from one is on a chain no other node
will accept, and no subsequent validation notices: the damage is below the first block it ever
checks. Signing is what makes the anchor a statement by identified keys rather than a file with
provenance.

## The design

Three pieces, each deliberately small:

1. **The digest** (`digest`) is SHA-256 over the checkpoint's canonical JSON — sorted keys, no
   whitespace — with the `signatures` field removed.
2. **The signature block** is a mapping from Ed25519 public key to signature over the **raw 32
   bytes of that digest** (`bytes.fromhex(digest(state))`).
3. **The policy** is the restorer's: `restore(..., signers=, threshold=)`. It is not stored in the
   checkpoint and is not negotiated, because "who do I trust as a checkpoint signer" is the
   operator's decision, not a property of a file someone handed over.

### What the signature covers

`digest()` covers the whole checkpoint, so a signature covers:

| field | why it must be covered |
|---|---|
| `version` | an old schema must not be relabelled as current |
| `height` | the anchor's position in the chain |
| `block_hash` and `tip` | which block is the anchor; `tip` also carries the tip's `state_root` |
| `allocations` | who owns what at genesis |
| `outputs`, `pool_tail`, `spent_tags`, `treasury`, `immature` | the ledger itself |
| `minted`, `spent_atoms`, `created_atoms`, `burned_atoms` | the supply accounting |

The supply row is not a footnote. A checkpoint whose **supply figures** were edited is exactly as
damaging as one pointing at a different chain — the edited numbers become the baseline every
future conservation check and supply cap is measured against — so they are inside the signed bytes,
and `tests/test_testnet_signed_checkpoints.py` edits each one and asserts the digest moves.

`signatures` itself is excluded from the digest: a signature attests to the content, not to
itself. Two consequences are load-bearing:

- signing an existing checkpoint does not change what it describes, so a checkpoint saved (or
  exported) before the signer signed it can be signed as-is; nobody has to re-derive it;
- a signed checkpoint and the unsigned one it was made from have the **same digest**, so the
  format claim below ("nothing is invalidated") is checkable, not aspirational.

The message signed is the digest's raw bytes, not a re-encoding: an independent implementation
needs `digest()` and nothing else to verify a signature.

### The signature block

```json
{
  "version": 2,
  "height": 42,
  "...": "the rest of the checkpoint, unchanged",
  "signatures": {
    "<64 hex: Ed25519 public key>": "<128 hex: Ed25519 signature>",
    "...": "..."
  }
}
```

- **Optional.** `snapshot()` still emits no `signatures` field; the field appears only when `sign()`
  is used, so an unsigned checkpoint is byte-for-byte what it was.
- **Keys are node keys.** The same `p2p.NodeKey` (32-byte Ed25519 seed on disk, hex or raw bytes
  for a verifier) that identifies a peer; no second key type, no second key store.
- **Any signature naming a key outside the configured signer set is refused**, not ignored. The
  file is then not what the policy expects, and silently discarding an unauthenticated attestation
  on a trust anchor is the wrong default.
- Signatures are strict: 64-byte hex, one entry per public key (a JSON object cannot hold the same
  key twice). Malformed / empty / null signature blocks are refusals.

A k-of-n checkpoint is assembled one signer at a time — `sign(state, a)` then `sign(state_with_a, b)`
merges and keeps existing signatures — so no single machine needs every key. Because the digest
excludes signatures, the order signers sign in cannot matter.

## The default, and why

**Verification is enforced when signatures are present *or* when a signer set is configured:**

| signatures in the checkpoint | `signers=` passed to `restore` | outcome |
|---|---|---|
| absent | absent (`None`) | restores exactly as before — the pre-S-7 unsigned path |
| absent | configured | **refused**: an unsigned checkpoint cannot satisfy a signature policy |
| present | absent | **refused**: "I cannot verify this" is not "this is fine" |
| present | configured | verified; a bad signature, unknown key, or below-threshold set is refused |

The first row is deliberate and is what keeps the existing tests and the node's own in-memory
snapshots working: signing must not retroactively turn every unsigned checkpoint into an error, and
a development node with no signers configured is not pretending to a security property it does not
have. The opposite pair (second and third rows) refuses in both directions, because either half
alone is the dangerous half: an operator who configured a signer set and got an unsigned file has
been given no assurance, and a signed file handed to a restorer with no set has been given no
check. `restore` raises rather than returning an unverified chain in both cases.

**The threshold default is unanimity: `threshold=None` means every configured signer must sign.**

The reason is failure direction. Adding a key to the signer set must never *silently* lower the bar
— a standby key added for availability must not turn a 2-of-2 requirement into 2-of-3 where any two
still pass. Unanimity fails closed: the operationally annoying failure (one signer unavailable) is
fixed explicitly and visibly with `threshold=`; the security failure (a checkpoint accepted by fewer
keys than the operator intended) is not fixable after the fact. A single-signer deployment — the
likely shape for a testnet producer with its node key — is 1-of-1 either way, so the default costs
nothing there.

A threshold below one, above the number of configured signers, or a non-integer is a
**configuration error and is refused**, not clamped: a threshold of 0 would otherwise turn every
signature into decoration, and a threshold larger than the set can never be met.

## What a bad checkpoint does

`restore` verifies signatures **first**, before it checks the version, builds a `Chain`, derives
genesis or reads any ledger field. That ordering is the point: authentication happens before any
content is believed or interpreted, so an edited checkpoint is reported as `does not verify`
rather than as some downstream inconsistency that a caller might mistake for a transient bug.

Every refusal is a `CheckpointError` (a `ValueError`) whose message names the reason:

| bad checkpoint | refusal |
|---|---|
| a supply figure / height / tip changed after signing | `does not verify over the checkpoint digest` |
| signed by a key outside the set | `not in the configured signer set` |
| fewer signatures than the threshold | `below the threshold of N of M` |
| unsigned, with a signer set configured | `carries no signatures ... unsigned checkpoint cannot satisfy a signature policy` |
| signed, with no signer set configured | `no signer set was configured ... nothing to verify ... against` |
| signatures stripped after signing | the unsigned refusal above (policy closes the downgrade) |
| corrupt signature hex or length | named refusal before any hash comparison |

No partial result is produced: chain construction happens only after verification passes, so a
caller that catches `CheckpointError` keeps exactly the chain it had.

Inside `radix_testnet/node.py` the existing behaviour already composes: `_replay_from_checkpoint`
catches any error from `replay_from`, logs `checkpoint.rejected` with the reason, and falls back to
the full genesis replay, which validates everything. A node's own checkpoint
(`refresh_checkpoint()`) is an unsigned snapshot and the node configures no signers, so that path
is unchanged. Nothing currently loads a checkpoint produced by someone else — see the limits below.

## Format and versioning: no bump, and nothing invalidated

**`VERSION` stays 2.** The checkpoint file format is a JSON object built by `snapshot()`;
`signatures` is an **optional additive field**.

- Unsigned checkpoints are **byte-for-byte unchanged** (`snapshot()` does not emit the field) and
  their digest is unchanged (the field is absent either way).
- A signed checkpoint is a valid version-2 checkpoint: its state schema is identical, and it
  restores from a pre-S-7 build that simply ignores the field.
- **Nothing is invalidated.** No migration, no re-snapshot, no re-signing of existing checkpoints.
  In this tree checkpoints are in-memory (`Node._checkpoint`) and are not persisted by `store.py`,
  so there is no stored-checkpoint corpus to migrate in any case.

The version names the *state schema*, not who attested to it: bumping it on signing would make a
signed copy of a checkpoint a different format from the unsigned original and force regeneration
at the same height, which is backwards. A checkpoint signed later describes exactly the same state.

**Downgrade caveat, stated because it matters.** An older build that does not know about
`signatures` would ignore them and restore the file. A version bump would not fix that either,
because the attacker can remove the field and present the unsigned form — and an unsigned
checkpoint restores when no signer set is configured (first row of the default table). The
security boundary is therefore the **restorer's `signers=` policy**, not the presence of the field:
a producer that signs but a consumer that never configures `signers=` has changed nothing. Wire the
policy wherever an externally produced checkpoint is consumed; this item provides the mechanism,
not a configured trust root.

## What this does NOT do (honest limits)

1. **No freshness / rollback protection.** A checkpoint that was validly signed remains valid
   forever. Nothing here refuses an older checkpoint replayed in place of a newer one; that needs
   externally remembered height/signer state ("last seen at N"), which is a separate item.
2. **No key distribution, rotation or revocation.** Who the signers are is operator
   configuration. There is no on-chain signer set, no signer-set history, no expiry. A key removed
   from the configured set simply stops counting — old checkpoints signed by it are refused, which
   is the intended fail-closed behaviour, and is not the same as a revocation mechanism.
3. **It does not make the checkpoint a consensus rule.** Signatures authenticate *who vouched*,
   not that the state is correct. An attacker holding a threshold of signer keys can sign a
   fabricated chain, and a checkpoint remains a trust anchor rather than a proof. This does not
   reopen or close L-7: `docs/FINALITY.md`'s "not a signed checkpoint" is about not *replacing*
   fork-choice finality with a signed anchor, and that is still true.
4. **Classical signatures.** Ed25519 is the node identity primitive, unlike the chain's
   post-quantum ring signatures and the p2p layer's hybrid X25519 + ML-KEM-768 session. A quantum
   adversary that can forge an Ed25519 signature can forge a checkpoint attestation. A
   post-quantum checkpoint signature belongs in a new field with a scheme identifier (which is why
   signatures are a mapping and the digest excludes the block), and is not claimed here.
5. **Not wired into `node.py` or the CLI.** Those files were outside this item's write scope, and
   nothing in the tree distributes or persists checkpoints from anyone else today: the node keeps
   an unsigned in-memory snapshot of its *own* chain, and there is no checkpoint file or p2p
   checkpoint message. `restore` / `replay_from` accept the policy; a future checkpoint-sync path
   must pass `signers=` (and must not fall back to trusting an unverified anchor). The mechanism is
   complete and tested; the deployment surface for it does not exist yet.

## Usage

Producer (the key is the node's existing Ed25519 identity; only the public key is published and
must reach restorers over a channel the attacker does not control):

```python
from radix_testnet import checkpoint as CP
from radix_testnet import p2p

producer_key = p2p.NodeKey.load(data_dir / "node.key")
signed = CP.sign(CP.snapshot(node.chain), producer_key)
# ship `signed` (JSON); publish producer_key.public_hex separately
```

Restorer (the signer set is pinned configuration, not read from the checkpoint):

```python
trusted = ["<64 hex producer public key>", ...]   # or raw 32-byte keys / NodeKeys
chain = CP.restore(
    checkpoint_json,
    parameters=P.parameters(),
    depth=2,
    signers=trusted,
    threshold=1,          # omit for unanimity; 1-of-1 default is the same for one signer
)
```

2-of-3: `signers=[g, h, i], threshold=2`; the checkpoint must carry signatures from two of those
three, and a fourth key signing is a refusal rather than an extra vote.

## Evidence

`tests/test_testnet_signed_checkpoints.py` (17 tests):

| property | test |
|---|---|
| a valid checkpoint verifies and restores | `test_a_checkpoint_verifies_against_its_signer_set` |
| the digest covers height, tip hash and all four supply counters | `test_the_signed_digest_covers_height_tip_and_supply` |
| a tampered supply figure is refused | `test_a_checkpoint_with_a_tampered_supply_figure_is_refused` |
| a checkpoint moved to another tip after signing is refused | `test_a_checkpoint_pointed_at_another_tip_after_signing_is_refused` |
| a checkpoint signed by an unknown key is refused | `test_a_checkpoint_signed_by_an_unknown_key_is_refused` |
| below-threshold is refused | `test_a_checkpoint_below_the_threshold_is_refused` |
| default threshold is every configured signer | `test_the_default_threshold_is_every_configured_signer` |
| unsigned checkpoint with a signer set is refused | `test_an_unsigned_checkpoint_is_refused_when_a_signer_set_is_configured` |
| stripped signatures are refused | `test_stripping_the_signatures_is_refused_when_a_signer_set_is_configured` |
| signed checkpoint with no signer set is refused | `test_a_signed_checkpoint_is_refused_when_no_signer_set_is_configured` |
| corrupt signature / impossible thresholds / empty signer set | `test_a_corrupted_signature_is_refused`, `test_impossible_thresholds_are_refused_as_configuration_errors`, `test_an_empty_signer_set_cannot_verify_anything` |
| signatures survive JSON; signing does not change the digest | `test_signatures_survive_json_and_still_verify`, `test_signing_does_not_change_the_digest_or_the_source_state` |
| `replay_from` enforces the policy and still validates a genuine suffix | `test_replay_from_enforces_the_signature_policy_and_still_replays_the_suffix` |
| the pre-S-7 unsigned path still works | `test_the_unsigned_checkpoint_path_still_works_with_neither_configured` |

The pre-existing checkpoint suites (`test_testnet_checkpoint.py`, `test_consensus_audit2_checkpoint.py`,
`test_testnet_checkpoint_sync.py`, `test_testnet_stealth_wire.py`) pass unmodified, which is the
regression evidence for "unsigned checkpoints keep working".

## Done-when audit

> a checkpoint verifies against a signer set and a bad one is refused.

**Met.** A signed checkpoint verifies against `signers=` at a default or explicit threshold and
restores; every bad shape above is refused with a `CheckpointError` before any state is trusted.
The unsigned path with no policy configured is unchanged. The remaining gaps — freshness, key
governance, a post-quantum scheme, and consumption by the node/CLI — are listed above rather than
assumed.
