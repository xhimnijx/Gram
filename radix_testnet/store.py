"""On-disk state so a restart does not throw the chain away.

Two things are persisted: the chain (blocks, every output -- spent ones included, because the
chain cannot tell which output a ring spent -- spent tags, the keys appended to the ring pool
beyond the deterministic decoys, each with the ring reference the node resolves wire references
with) and the small key-value stores the wallet needs (address book, settings).

Blocks are **not** re-verified on load. A local file that this process wrote is
trusted, and re-verifying a 1024-member proof per block would cost ~20 s each. That
is a deliberate choice, and it is why the data directory must not be shared between
machines: a harness that trusts its own file is fine, a node that trusts a peer's
file is not.

The ring-pool references (PLAN S-3) are trusted the same way. They are a pure function of the
keys and are not covered by the state root, so a corrupted one can only make a valid transaction
fail to resolve (fail closed); it cannot make an invalid proof verify.

Storage modes (PLAN S-5)
------------------------
A node runs in one of two modes, selected by `RADIX_NODE_MODE` / `node_mode` in `config.json`
(or by an explicit `policy=`):

* **archival** (default) -- every block body is stored;
* **pruned** -- block bodies more than `prune_depth` blocks below the tip are replaced by
  header-only records that still reproduce the historical block hash. The *ledger* is stored in
  full in both modes, because no part of it is pruneable under the current consensus rules
  (`docs/S-5-PRUNING.md`).

The mode is **not consensus**: both modes validate every block identically. What a pruned node
cannot do is serve or replay the bodies it dropped, so `Block.to_wire` refuses on a pruned record
and `Chain.rebuild` refuses a pruned chain rather than pretending. The mode is sticky: once a
data directory has pruned bodies, `save_chain` will not claim it is archival again, and an
explicit archival request on such a directory is refused rather than silently ignored.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output

from .chain import (
    ARCHIVAL,
    FINALITY_DEPTH,
    GENESIS_TARGET,
    HASH_BYTES,
    PRUNED,
    STORAGE_MODES,
    Block,
    Chain,
    output_id,
)

STATE_FILE = "chain.json"
ADDRESS_BOOK_FILE = "addressbook.json"
SETTINGS_FILE = "settings.json"
CONFIG_FILE = "config.json"

#: The schema version this build writes.
#:
#: Bumped to 2 when the ledger-accounting fields were added, to 3 when output hints (C-8) were
#: added, and to 4 when the transaction envelope became version 3 (PLAN S-4). It was 5 when PLAN
#: P0-1 changed what a spend *means* by deriving a value-adjusted ring statement from the ledger,
#: so every version 3 transaction -- and therefore every chain.json that contains one -- can no
#: longer verify. A v4 database loads only if it carries no transactions at all; one that does is
#: refused at load by the v4->v5 step, with P0-1 named.
#:
#: **6 (PLAN S-3):** each ring-pool key is now written together with the ring reference
#: (`SHA256(RING_KEY_HASH_DOMAIN || encode(key))`) the node resolves wire references with, and the
#: pool is written **de-duplicated** by that reference. Both are derived from the key: the change
#: makes a restart read the references instead of re-deriving them (measured at ~61 us per key,
#: i.e. seconds per hundred thousand keys) and stops the file from carrying a second position for
#: a key that no valid ring could name. **Nothing is invalidated by this bump:** a v5 file is
#: migrated forward by `_migrate_v5_to_v6`, which computes the references once and writes the new
#: shape. The version moves because a *v5 build* cannot read a v6 file -- the entry shape is new --
#: and refusing by number is better than mis-reading a pool.
#:
#: **7 (PLAN F-2):** the transaction envelope is version 5, the compact encoding. Its payload
#: bytes are different from version 4's, and the payload is what the transaction id and the block's
#: transaction root commit to, so every block hash changes with it. A v6 database carrying a
#: version 4 transaction therefore describes a chain this build cannot reproduce -- and refusing
#: it is the only honest option, because a "migration" would have to rewrite every block hash. A
#: v6 database with **no transactions** migrates losslessly; block zero and every empty block hash
#: are unchanged (an empty transaction root is the same value).
#:
#: **8 (PLAN S-5):** the file records the node's storage mode, and a *pruned* node writes
#: header-only records (`{"pruned": true, "tx_root": ...}`) in place of the transaction lists of
#: old blocks. A pruned record still reproduces the block hash its header committed to, so nothing
#: about the chain changes: no transaction, block, proof, state root or genesis block is affected,
#: and **the consensus vectors are unchanged**. A v7 file has every body by definition (v7 had no
#: modes), so `_migrate_v7_to_v8` is lossless and an existing archival data directory carries
#: forward untouched. The version moves because a *v7 build* cannot read a pruned record -- it
#: would look for a `transactions` list that was deliberately not written and die on a KeyError --
#: so the file must be refused by number. Nothing is invalidated except "this file can be read by
#: an older build": a v7 database is migrated, and only a pruned v8 file is unreadable by v7
#: (refused by version, which is the point).
STATE_VERSION = 8


class StateVersionError(ValueError):
    """The on-disk state cannot be loaded by this build.

    A `ValueError` subclass so existing handlers keep working, but a distinct type because
    "this database is newer than the node" and "this file is malformed" are different problems
    with different remedies, and a caller may want to tell them apart.
    """


# ------------------------------------------------------- storage modes (S-5)
#: Environment variable that selects the storage mode when `config.json` does not (or in a
#: container where a config file is inconvenient). `RADIX_NODE_MODE=pruned` is the operator
#: spelling; an invalid value is refused rather than ignored, because a node that silently runs
#: archival after being asked to prune is a surprise, not a default.
MODE_ENV = "RADIX_NODE_MODE"
#: Environment variable for the pruned-mode window, in blocks. Same precedence as `MODE_ENV`.
PRUNE_DEPTH_ENV = "RADIX_PRUNE_DEPTH"

#: How many of the tip's block bodies a pruned node keeps when no depth is configured. Equal to
#: `chain.FINALITY_DEPTH`: the bodies inside the weak-subjectivity window are the last ones a node
#: could still be asked to serve or to look at, so they are kept and older ones are dropped. Depth
#: is *storage* policy, not consensus -- a node may keep more or fewer without splitting from the
#: network, and the profile reports what it actually keeps.
DEFAULT_PRUNE_DEPTH = FINALITY_DEPTH


class StorageModeError(ValueError):
    """A storage mode request cannot be applied to this chain or data directory."""


@dataclass(frozen=True)
class StoragePolicy:
    """One node's storage policy: a mode and, for pruned mode, a retention window.

    ``mode`` is ``"archival"`` or ``"pruned"``; ``prune_depth`` is the number of block bodies a
    pruned node keeps (0 for archival). ``source`` records where the mode came from -- ``default``,
    ``config``, ``environment`` or ``explicit`` -- because "nobody asked" and "the operator asked
    for archival" must behave differently on a directory that is already pruned: the first stays
    pruned (sticky, so a restart without the environment variable works), the second is refused.
    """

    mode: str = ARCHIVAL
    prune_depth: int = 0
    source: str = "default"

    def as_dict(self) -> dict:
        return {"mode": self.mode, "prune_depth": self.prune_depth, "source": self.source}


def _mode_from(value, where: str) -> str:
    """Validate a mode name, naming the bad value and the accepted ones."""
    if not isinstance(value, str):
        raise StorageModeError(
            f"{where} is {value!r}, not a storage mode name; expected one of "
            f"{sorted(STORAGE_MODES)}"
        )
    text = value.strip().lower()
    if text not in STORAGE_MODES:
        raise StorageModeError(
            f"{where} is {value!r}, which is not a storage mode; expected one of "
            f"{sorted(STORAGE_MODES)}"
        )
    return text


def _depth_from(value, where: str) -> int:
    """Validate a retention window in blocks. Refuses bools and strings-that-are-not-numbers."""
    original = value
    if isinstance(value, bool):
        raise StorageModeError(f"{where} is {original!r}, not a block count")
    if isinstance(value, str):
        try:
            value = int(value.strip(), 10)
        except ValueError:
            raise StorageModeError(
                f"{where} is {original!r}, which is not an integer block count"
            ) from None
    if type(value) is not int:
        raise StorageModeError(f"{where} is {original!r}, not an integer block count")
    if value < 1:
        raise StorageModeError(
            f"{where} is {value}; a pruned node keeps at least one block body (the tip's own, "
            "which a checkpoint snapshot serialises), so the depth must be positive"
        )
    return value


def _configured(data_dir, key: str):
    """The configured value of one storage setting and where it came from, or (None, 'default')."""
    if data_dir is None:
        return None, "default"
    try:
        config = load_config(data_dir)
    except (OSError, ValueError):
        config = {}
    value = config.get(key)
    return (value, "default") if value is None else (value, "config")


def resolve_storage_policy(
    data_dir=None, *, mode=None, prune_depth=None
) -> StoragePolicy:
    """The storage policy this process should apply: explicit > environment > config > default.

    A caller that wants to override both (the store's own tests, an experiment, a future CLI flag)
    passes `mode=` and `prune_depth=`; a node reads `RADIX_NODE_MODE`/`RADIX_PRUNE_DEPTH` or the
    same keys in `config.json`. There is no third spelling of the setting anywhere else, so an
    operator cannot have two files disagree about whether the node prunes.
    """
    if mode is not None:
        configured_mode, mode_source = mode, "explicit"
    elif MODE_ENV in os.environ:
        configured_mode, mode_source = os.environ[MODE_ENV], "environment"
    else:
        configured_mode, mode_source = _configured(data_dir, "node_mode")

    if prune_depth is not None:
        configured_depth, depth_source = prune_depth, "explicit"
    elif PRUNE_DEPTH_ENV in os.environ:
        configured_depth, depth_source = os.environ[PRUNE_DEPTH_ENV], "environment"
    else:
        configured_depth, depth_source = _configured(data_dir, "prune_depth")

    resolved_mode = (
        ARCHIVAL if configured_mode is None else _mode_from(configured_mode, "the storage mode")
    )
    if resolved_mode == ARCHIVAL:
        if configured_depth is not None:
            _depth_from(configured_depth, "the prune depth")  # name the value, then refuse
            raise StorageModeError(
                f"a prune depth of {configured_depth!r} was configured (from {depth_source}), but "
                f"the storage mode (from {mode_source}) is {ARCHIVAL!r}: a node that keeps every "
                f"block body has no pruning window. Set the mode to {PRUNED!r}, or remove the "
                "depth setting."
            )
        return StoragePolicy(ARCHIVAL, 0, mode_source)
    depth = (
        DEFAULT_PRUNE_DEPTH
        if configured_depth is None
        else _depth_from(configured_depth, f"the prune depth from {depth_source}")
    )
    return StoragePolicy(PRUNED, depth, mode_source)


def _effective_policy(chain: Chain, requested: StoragePolicy) -> StoragePolicy:
    """The policy that can actually be applied to `chain`, or a refusal.

    Pruning is one-way: once a body is gone it cannot be recreated, so a data directory that has
    pruned bodies can never become archival again without a resync. The rule implemented here:

    * a chain with no pruned bodies and no pruned mode takes the requested policy as-is;
    * a chain with pruned bodies asked to prune further keeps the request (the horizon can grow,
      never shrink);
    * a chain recorded as pruned, or with bodies already gone, and **no mode configured at all**
      stays pruned -- otherwise a restart that lost an environment variable would either refuse to
      start or quietly claim to be an archive it is not;
    * a chain with pruned bodies and an **explicit** archival request is refused by name: the
      operator is asking for something this directory cannot be, and pretending otherwise is a
      silent data-loss trap. If nothing has been dropped yet (the chain is still shorter than the
      retention window), the explicit archival request is honoured -- no data is lost.
    """
    bodies_gone = bool(chain.pruned_bodies) or chain.pruned_through >= 0
    if not bodies_gone and chain.storage_mode != PRUNED:
        return requested
    if requested.mode == PRUNED:
        return requested
    if requested.source == "default":
        # Sticky: keep pruning. A node started without the environment variable it was started
        # with must not quietly stop being the node it was, and a pruned directory must never be
        # labelled archival just because nobody said anything.
        return StoragePolicy(
            PRUNED,
            chain.prune_depth or DEFAULT_PRUNE_DEPTH,
            "data-file",
        )
    if not bodies_gone:
        # The mode was recorded as pruned but nothing has been dropped yet (the chain is shorter
        # than the retention window), so an explicit archival request loses no data: honour it.
        return requested
    raise StorageModeError(
        f"this data directory is pruned through height {chain.pruned_through} "
        f"({chain.pruned_bodies} block bodies were dropped), so it cannot become an "
        f"{ARCHIVAL!r} node: the bodies below that height do not exist here and no setting can "
        "recreate them. Set the storage mode to 'pruned', or resync into a fresh data directory "
        "from an archival peer (PLAN N-10 is the checkpoint/sync path for that)."
    )


def _migrate_v1_to_v2(payload: dict) -> dict:
    """Fill in the fields v1 predates, with the defaults the loader has always used.

    v1 databases were written before the ledger accounting, the state root and the coinbase key
    existed. Those fields are now part of consensus, so a v1 database is a database whose supply
    is unknown -- not a database that failed to load.

    The defaults here are the same ones `chain_from_dict` applies with `.get()`, deliberately:
    the migration is the place that *says* what a missing field means, and the loader stays
    tolerant of individual missing keys for the case where a file is hand-edited or truncated by
    a crash. Two layers, one documented default per field.
    """
    migrated = dict(payload)
    migrated.setdefault("minted", 0)
    migrated.setdefault("spent_atoms", 0)
    migrated.setdefault("created_atoms", 0)
    migrated.setdefault("burned_atoms", 0)
    migrated.setdefault("genesis_allocations", None)
    migrated.setdefault("immature", {})
    migrated.setdefault("treasury", {})
    migrated.setdefault("outputs", [])
    migrated.setdefault("spent_tags", [])
    migrated.setdefault("extra_pool", [])
    migrated.setdefault("mempool", [])
    blocks = []
    for entry in migrated.get("blocks", []):
        block = dict(entry)
        # Target and coinbase are header fields, so a v1 block that lacks them has a DIFFERENT
        # hash from the block v2 would write. The default makes it loadable; it does not make it
        # valid, and a chain of such blocks will fail a state-root check on the next append.
        block.setdefault("target", 0)
        block.setdefault("coinbase", "")
        block.setdefault("state_root", "")
        blocks.append(block)
    migrated["blocks"] = blocks
    migrated["version"] = 2
    return migrated


def _migrate_v2_to_v3(payload: dict) -> dict:
    """Carry a v2 database forward to v3, which added the per-note one-time-addressing hint.

    Nothing has to be filled in: a v2 output has no hint, which is exactly `hint=b""`. The step
    exists because the migration registry is how a version bump is *acted on* rather than merely
    recorded -- and because a v3 file must be refused by an older build (see `STATE_VERSION`).
    A v2 block's stored transaction payloads are untouched: they are already v1 envelopes with no
    hint, and legacy payloads are still canonical.
    """
    migrated = dict(payload)
    migrated["version"] = 3
    return migrated


def _migrate_v3_to_v4(payload: dict) -> dict:
    """Refuse a database written before S-4, which changed the transaction envelope.

    S-4 replaced position-referenced rings with key-hash references, so every transaction written before
    envelope v3 is invalid and there is no migration -- the old payload names positions, and positions are
    exactly what was removed.

    Without this step such a file LOADS cleanly: the blocks parse, the ledger rebuilds, the node comes up,
    and then it cannot mine, relay or validate a successor because the first transaction it touches carries
    a retired envelope. Failing at the first transaction is the wrong place to fail: by then an operator
    believes the node started and the chain is fine.

    So this migration does not migrate. It refuses, by name, at load.
    """
    from . import chain as C

    retired = {C.ENVELOPE_V1, C.ENVELOPE_V2}
    for block in payload.get("blocks") or []:
        for transaction in block.get("transactions") or ():
            if not isinstance(transaction, dict):
                continue
            version = transaction.get("v", C.ENVELOPE_VERSION)
            if version in retired:
                raise StateVersionError(
                    f"this database was written before PLAN S-4, which changed the transaction "
                    f"envelope: it contains a version {version} transaction, and this build "
                    f"speaks version {C.ENVELOPE_VERSION}. Pre-S-4 transactions reference ring "
                    "members by position in the decoy pool, and a pool-order difference can "
                    "invalidate a valid proof -- that is the defect S-4 fixed. There is no "
                    "migration: the old payload names positions, and positions are what was "
                    "removed. Start a new chain with a fresh data directory."
                )
    migrated = dict(payload)
    migrated["version"] = 4
    return migrated


def _migrate_v4_to_v5(payload: dict) -> dict:
    """Refuse a database written before PLAN P0-1, which bound value to notes.

    P0-1 changed what a transaction *proves* without changing a single envelope field: the
    verifier now checks each spend signature against a value-adjusted ring statement derived
    from the anchor state (docs/CONSENSUS-SPEC.md section 8.2). A version 3 transaction's
    signatures were made over the unadjusted ring, so none of them can verify under this rule.
    There is no migration that can repair a signature: the secret that would open the adjusted
    member does not exist for the value the old transaction declared.

    As with S-4, the alternative is worse: the file would load, the node would start, and the
    failure would surface as an unexplainable rejected transaction later.
    """
    from . import chain as C

    for block in payload.get("blocks") or []:
        for transaction in block.get("transactions") or ():
            if not isinstance(transaction, dict):
                continue
            version = transaction.get("v", C.ENVELOPE_VERSION)
            if version not in C.SUPPORTED_ENVELOPES:
                raise StateVersionError(
                    f"this database was written before PLAN P0-1, which bound each spend's "
                    f"declared input value to a real note: it contains a version {version} "
                    f"transaction, and this build speaks version {C.ENVELOPE_VERSION}. Every "
                    "pre-P0-1 spend proof was made over the unadjusted ring statement, so it "
                    "cannot verify against the value-adjusted statement this node derives -- "
                    "the transaction is invalid by construction, not by policy. There is no "
                    "migration: a signature cannot be repaired into one over another statement. "
                    "Start a new chain with a fresh data directory."
                )
    migrated = dict(payload)
    migrated["version"] = 5
    return migrated


def _migrate_v5_to_v6(payload: dict) -> dict:
    """Carry a v5 database forward to v6: ring-pool entries gain their key reference.

    PLAN S-3 indexed the ring pool by key hash, so the node no longer derives a reference by
    encoding every key in the pool on every lookup. The persisted pool therefore records the
    reference beside the key it names, and writes each key **once** rather than at every position
    it ever occupied (a duplicate position is not a second member of the set a ring is drawn from
    -- PLAN S-4, and the v5 loader dropped duplicates anyway).

    This is a *lossless* migration, unlike v3->v4 and v4->v5: a v5 entry is a key list, and the
    reference is a pure function of the key. It is computed here once, at load, and the write-back
    stores the new shape. Nothing about the chain, the transactions or the state root changes. The
    version still moves, because a v5 build cannot read the new entry shape and must refuse the
    file by number rather than guess at it.
    """
    from . import chain as C

    migrated = dict(payload)
    entries = []
    seen: set[bytes] = set()
    for entry in migrated.get("extra_pool") or []:
        if isinstance(entry, dict):
            # Already v6 (a crash between migrating and writing back re-runs this step).
            key = key_from_wire(entry["key"])
            reference = bytes.fromhex(entry["hash"])
        elif isinstance(entry, list):
            key = key_from_wire(entry)
            reference = C.ring_key_hash(key)
        else:
            raise StateVersionError(
                f"a v5 ring-pool entry is {type(entry).__name__}, not a key list; the file is "
                "malformed rather than old"
            )
        if reference in seen:
            continue
        seen.add(reference)
        entries.append({"key": key_to_wire(key), "hash": reference.hex()})
    migrated["extra_pool"] = entries
    migrated["version"] = 6
    return migrated


def _migrate_v6_to_v7(payload: dict) -> dict:
    """Refuse a database whose blocks carry version 4 transactions (PLAN F-2).

    Envelope version 5 is the compact encoding: the payload is canonical unpadded base64url of
    raw bytes, the ring reference is the first 12 bytes of the key hash, and the redundant
    `params` object is gone. The payload is what the transaction id hashes and what a block's
    transaction root hashes, so a version 4 transaction has a different id and its block a
    different hash. Nothing about the ledger changes -- a version 4 spend *means* the same thing
    -- but a v7 node replaying this file would compute different block hashes than the file's own
    `previous` links, so the chain it rebuilds is not the chain the file describes.

    There is no migration that preserves those hashes: the file would have to be re-hashed from
    genesis, which is a new chain identity, not an upgrade. A file with **no transactions at all**
    is carried forward: an empty transaction root does not depend on the envelope, so block zero
    and every empty block hash are unchanged.
    """
    from . import chain as C

    for block in payload.get("blocks") or []:
        for transaction in block.get("transactions") or ():
            if not isinstance(transaction, dict):
                continue
            version = transaction.get("v", 0)
            if version not in C.SUPPORTED_ENVELOPES:
                raise StateVersionError(
                    f"this database was written before PLAN F-2, which moved the transaction "
                    f"envelope to version {C.ENVELOPE_VERSION} (the compact encoding): it "
                    f"contains a version {version} transaction. The envelope payload is what a "
                    "transaction id and a block's transaction root commit to, so every version "
                    f"{version} transaction and every block containing one has a different hash "
                    f"under version {C.ENVELOPE_VERSION}. There is no migration that keeps the "
                    "old block hashes; a rewrite from genesis is a new chain identity rather "
                    "than an upgrade of this one. Start a new chain with a fresh data directory."
                )
    migrated = dict(payload)
    migrated["version"] = 7
    return migrated


def _migrate_v7_to_v8(payload: dict) -> dict:
    """Carry a v7 database forward to v8: storage metadata and pruned body records (PLAN S-5).

    v7 had no storage modes, so a v7 file holds **every** block body by definition: it becomes an
    archival v8 database and nothing is lost. The only new top-level key is `storage`, which every
    v8 write includes so that a pruned directory cannot be mistaken for an archival one.

    This is a lossless migration, unlike the envelope migrations: no transaction, block, proof,
    state root or genesis block changes, and the consensus vectors are unchanged. The version
    moves because a **v7 build cannot read a pruned v8 record** -- it would look for the
    `transactions` list a pruned record deliberately omits and die on a KeyError -- so the file
    must be refused by number instead of half-understood.
    """
    migrated = dict(payload)
    migrated.setdefault(
        "storage",
        {"mode": ARCHIVAL, "prune_depth": 0, "pruned_through": -1, "bodies_pruned": 0},
    )
    migrated["version"] = 8
    return migrated


#: Ordered migration steps: `(from_version, to_version, function)`.
#:
#: A dictionary would let a gap pass silently; a list applied in order means v1 reaches the
#: current version only by running every step, which is the property that keeps long-lived
#: databases migratable without every step knowing about every other step.
MIGRATIONS: tuple[tuple[int, int, object], ...] = (
    (1, 2, _migrate_v1_to_v2),
    (2, 3, _migrate_v2_to_v3),
    (3, 4, _migrate_v3_to_v4),
    (4, 5, _migrate_v4_to_v5),
    (5, 6, _migrate_v5_to_v6),
    (6, 7, _migrate_v6_to_v7),
    (7, 8, _migrate_v7_to_v8),
)


def migrate(payload: dict) -> dict:
    """Bring a decoded state dict up to `STATE_VERSION`, or refuse with a reason.

    Idempotent: every step is written with `setdefault`, so running the chain twice produces the
    same dict as running it once. That matters because a crash between migrating and writing back
    leaves the file at its old version, and the next load migrates it again.
    """
    if not isinstance(payload, dict):
        raise StateVersionError("chain state is not a JSON object")

    # A file with no version predates versioning itself; treat it as the oldest schema.
    try:
        version = int(payload.get("version", 1))
    except (TypeError, ValueError):
        raise StateVersionError(
            f"chain state has a non-numeric version {payload.get('version')!r}"
        ) from None

    if version > STATE_VERSION:
        raise StateVersionError(
            f"chain state is version {version} but this build understands at most "
            f"{STATE_VERSION}; this database was written by a newer node -- upgrade this one "
            "rather than deleting the file"
        )

    migrated = payload
    while version < STATE_VERSION:
        step = next((entry for entry in MIGRATIONS if entry[0] == version), None)
        if step is None:
            raise StateVersionError(
                f"no migration from chain state version {version} to {STATE_VERSION}"
            )
        from_version, to_version, function = step
        if to_version <= from_version:  # pragma: no cover - guards a typo in the registry
            raise StateVersionError(
                f"migration {from_version}->{to_version} does not move forward"
            )
        migrated = function(migrated)
        version = to_version
    return migrated


def default_data_dir() -> Path:
    """A per-user directory: LOCALAPPDATA on Windows, XDG elsewhere."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / "RadixTestnet"


def atomic_write(path: Path, data: str) -> None:
    """Write to a temporary file and replace, so a crash cannot truncate state."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", text=True)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        leftover = Path(temporary)
        if leftover.exists():
            leftover.unlink()
        raise


def write_json(path: Path, payload) -> None:
    atomic_write(path, json.dumps(payload, indent=1, sort_keys=True))


def read_json(path: Path, default=None):
    """Read JSON, tolerating a UTF-8 BOM.

    Notepad and PowerShell both write one, and a config file that fails to load
    because of an invisible character is a bad first experience.
    """
    if not path.exists():
        return default
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


# --------------------------------------------------------------------- keys
def key_to_wire(key: tuple) -> list[list[int]]:
    return [list(poly) for poly in key]


def key_from_wire(data) -> tuple:
    return tuple(tuple(int(value) for value in poly) for poly in data)


def output_to_wire(note: Output, identifier: bytes | None = None) -> dict:
    """A note on the wire, with the identifier it is stored under.

    The identifier is persisted rather than recomputed because it is no longer always
    `output_id(note)`: a block reward's id is scoped to its height, so two rewards to the same key
    for the same amount stay distinct. Recomputing on load would collapse them back into one and the
    reloaded ledger would disagree with the live one -- which is exactly how this was found.

    The C-8 hint is persisted with the note and only when present, so a pre-C-8 `chain.json` is
    byte-identical. Dropping it on load would restore a ledger whose notes still have their keys
    but whose recipients can no longer detect them.
    """
    payload = {"key": key_to_wire(note.key), "value": note.value}
    if identifier is not None:
        payload["id"] = identifier.hex()
    if note.hint:
        payload["hint"] = note.hint.hex()
    return payload


def output_from_wire(payload: dict) -> Output:
    return Output(
        key=key_from_wire(payload["key"]),
        value=int(payload["value"]),
        hint=bytes.fromhex(payload.get("hint", "")),
    )


def tag_bytes(tag) -> bytes:
    return b"".join(ring.encode(tuple(poly), SMILE) for poly in tag)


# -------------------------------------------------------------------- chain
def pool_to_wire(chain: Chain) -> list[dict]:
    """The ring pool beyond the deterministic decoys, as `{key, hash}` entries (PLAN S-3).

    Each entry carries the ring reference the node resolves wire references with. That is a pure
    function of the key, so it is *derived* state -- but it costs a 2,048-byte key encoding
    (~61 us measured) to recompute, and a node with a large pool would pay it for every key on
    every restart. Persisting it turns a load into a `bytes.fromhex` and a dict insert.

    The pool is written **de-duplicated by reference**: a second position for a key is not a
    second member of the set a ring is drawn from (PLAN S-4), `chain_from_dict` has always
    skipped it, and the in-memory derivation no longer appends it (PLAN S-3) -- so writing it
    would only make the file larger than the ledger it describes.

    Trust note: the reference is read back without being verified against the key. A local
    `chain.json` is trusted on load (see the module docstring -- blocks are not re-verified
    either), and the pool is not covered by the state root. A wrong reference there can only
    make a valid transaction fail to resolve (fail closed), never make an invalid proof verify.
    """
    seen: set[bytes] = {chain.pool_key_hash(key) for key in chain.pool[: chain.decoy_count]}
    entries = []
    for key in chain.pool[chain.decoy_count :]:
        reference = chain.pool_key_hash(key)
        if reference in seen:
            continue
        seen.add(reference)
        entries.append({"key": key_to_wire(key), "hash": reference.hex()})
    return entries


# ------------------------------------------------------------ storage (S-5)
def _block_to_dict(block: Block) -> dict:
    """One block record, as the state file stores it.

    An ordinary record carries its transaction list. A **pruned** record carries the transaction
    root its header committed to instead (`tx_root`), which is what lets a node reproduce the
    historical block hash without the body (PLAN S-5). The two shapes are distinguishable by the
    `pruned` flag, and the loader refuses a record that claims to be both.
    """
    record = {
        "height": block.height,
        "previous": block.previous.hex(),
        "anchor": block.anchor.hex(),
        "nonce": block.nonce,
        "timestamp": block.timestamp,
        # Target and coinbase are header fields. Omitting them reset the difficulty
        # history and blanked every miner's reward address on restart, so a node
        # recomputed a different next_target and rejected valid peer blocks.
        "target": block.target,
        "coinbase": block.coinbase.hex(),
        "state_root": block.state_root.hex(),
    }
    if block.bodies_pruned:
        record["pruned"] = True
        record["tx_root"] = block.pruned_transaction_root.hex()
    else:
        record["transactions"] = list(block.transactions)
    return record


def storage_metadata(chain: Chain) -> dict:
    """The `storage` section a state file carries: the mode and its horizon. Not consensus."""
    mode = chain.storage_mode if chain.storage_mode in STORAGE_MODES else ARCHIVAL
    return {
        "mode": mode,
        "prune_depth": int(chain.prune_depth),
        "pruned_through": int(chain.pruned_through),
        "bodies_pruned": int(chain.pruned_bodies),
    }


def _document(chain: Chain, block_records: list[dict], storage: dict) -> dict:
    """The full state document, from a block-record projection and a storage section.

    Shared by the real writer and by `measure_storage`, so the number a profile reports and the
    bytes a save writes come from the same encoder and cannot drift.
    """
    return {
        "version": STATE_VERSION,
        "storage": storage,
        "depth": chain.depth,
        "blocks": block_records,
        # `minted` is the supply cap's running total. Omitting it reset the cap to zero on
        # every restart, which is the same as not having one. Immature and treasury are
        # balance-relevant state and were dropped for the same reason.
        "minted": chain.minted,
        "spent_atoms": chain.spent_atoms,
        "created_atoms": chain.created_atoms,
        "burned_atoms": chain.burned_atoms,
        # The genesis allocation is consensus state, not a convenience: without it a reloaded
        # node cannot compute its supply, and `total_supply` reports a genesis of zero.
        "genesis_allocations": chain.allocations_wire(),
        "immature": {
            (key.hex() if isinstance(key, bytes) else str(key)): int(value)
            for key, value in chain.immature.items()
        },
        "treasury": {int(height): int(amount) for height, amount in chain.treasury.items()},
        "outputs": [
            output_to_wire(note, identifier)
            for identifier, note in chain.outputs.items()
        ],
        "spent_tags": sorted(tag.hex() for tag in chain.spent_tags),
        "extra_pool": pool_to_wire(chain),
        "mempool": [
            {"id": identifier.hex(), "payload": payload}
            for identifier, payload in chain.mempool.items()
        ],
    }


def chain_to_dict(chain: Chain) -> dict:
    """The state file's exact content for this chain, in the chain's own storage mode."""
    return _document(
        chain,
        [_block_to_dict(block) for block in chain.blocks],
        storage_metadata(chain),
    )


def _encoded_bytes(value) -> int:
    """Bytes the store's writer spends on one section: the same `indent=1` encoder as `write_json`."""
    return len(json.dumps(value, indent=1, sort_keys=True))


def _section_bytes(value) -> int:
    """The bytes one section costs *inside* the document, where its entries sit one level deep.

    Serialising the section on its own would measure it at a shallower nesting level and undercount
    the indentation by about a byte per line -- which on a note key (512 integer lines) is 10 %.
    Wrapping it in a one-key object puts every line at the same indentation it has in the real file;
    the constant wrapper overhead is subtracted so the categories add up to the document.
    """
    wrapper = len('{\n "s": \n}')
    return len(json.dumps({"s": value}, indent=1, sort_keys=True)) - wrapper


def _measure_document(document: dict) -> dict:
    """Break one encoded state document into the categories the storage question is about.

    The numbers are serialised sizes from the store's own writer, not resident memory. The four
    growing sections are measured exactly as they appear in the file; **`other`** is the remainder
    -- the counters, the genesis allocation, treasury and immature maps, the mempool and the
    top-level framing -- and the categories plus `other` equal `written_bytes` by construction. On
    Windows the file on disk is a little larger than `written_bytes` because newlines are
    translated to CRLF; `state_file_bytes` in `storage_profile` reports the real file size.
    """
    blocks = document["blocks"]
    header_only = [
        {key: value for key, value in record.items() if key != "transactions"}
        for record in blocks
    ]
    categories = {
        "block_records": _section_bytes(blocks),
        "outputs": _section_bytes(document["outputs"]),
        "ring_pool": _section_bytes(document["extra_pool"]),
        "spent_tags": _section_bytes(document["spent_tags"]),
    }
    written = _encoded_bytes(document)
    return {
        "mode": document["storage"]["mode"],
        "blocks": len(blocks),
        "bodies_pruned": int(document["storage"]["bodies_pruned"]),
        "written_bytes": written,
        "compact_bytes": len(json.dumps(document, separators=(",", ":"))),
        "categories_bytes": {
            **categories,
            "other": written - sum(categories.values()),
        },
        # The transaction lists' own contribution: the blocks section minus the same records with
        # their bodies removed. For a pruned document this is zero, because no record carries one.
        "transaction_body_bytes": categories["block_records"]
        - _section_bytes(header_only),
        "header_record_bytes": _section_bytes(header_only),
    }


def measure_storage(chain: Chain, *, prune_depth=None) -> dict:
    """Measure both storage profiles of one **archival** chain, in one encoder, on one history.

    This is the honest way to answer "what does the other mode cost": the same blocks, the same
    ledger and the same writer, projected into both modes, so the difference is the pruning and
    nothing else. It does not mutate the chain and it writes no file; `save_chain` is what an
    operator uses to actually switch modes.

    Raises `StorageModeError` on a chain that already has pruned bodies, because the archival
    projection cannot be reconstructed once bodies are gone.
    """
    if chain.pruned_bodies or chain.pruned_through >= 0:
        raise StorageModeError(
            "cannot project both storage profiles from a chain that has already pruned bodies: "
            "the dropped transaction lists cannot be reconstructed. Measure on an archival chain, "
            "or read the profile of what is left with storage_profile()."
        )
    if prune_depth is None:
        depth = DEFAULT_PRUNE_DEPTH
    else:
        depth = _depth_from(prune_depth, "the prune depth")
    if depth > chain.height:
        raise StorageModeError(
            f"a prune depth of {depth} is deeper than the chain ({chain.height} block(s)); "
            "nothing would be pruned, so the two profiles would be identical"
        )
    horizon = chain.height - depth
    archival_records = [_block_to_dict(block) for block in chain.blocks]
    pruned_records = []
    for block in chain.blocks:
        record = _block_to_dict(block)
        # Only a block that has a body can have its body pruned: a block with no transactions
        # (genesis, and any empty block) keeps its ordinary record in both modes.
        if block.height <= horizon and record.get("transactions"):
            del record["transactions"]
            record["pruned"] = True
            record["tx_root"] = block.transaction_root().hex()
        pruned_records.append(record)
    archival = _measure_document(
        _document(
            chain,
            archival_records,
            {"mode": ARCHIVAL, "prune_depth": 0, "pruned_through": -1, "bodies_pruned": 0},
        )
    )
    pruned = _measure_document(
        _document(
            chain,
            pruned_records,
            {
                "mode": PRUNED,
                "prune_depth": depth,
                "pruned_through": horizon,
                "bodies_pruned": sum(1 for record in pruned_records if record.get("pruned")),
            },
        )
    )
    saved = archival["written_bytes"] - pruned["written_bytes"]
    return {
        "prune_depth": depth,
        "horizon": horizon,
        "archival": archival,
        "pruned": pruned,
        "saved_written_bytes": saved,
        "saved_compact_bytes": archival["compact_bytes"] - pruned["compact_bytes"],
        "saved_fraction": round(saved / archival["written_bytes"], 4)
        if archival["written_bytes"]
        else 0.0,
    }


def storage_profile(chain: Chain, state_file=None, *, measure: bool = False) -> dict:
    """The node's storage profile: the chain's structural report plus what is on disk.

    This is what `/api/status` should carry under `storage` (`node.py` is not this item's file;
    `docs/S-5-PRUNING.md` §6 gives the one-line integration). `chain.storage_profile()` alone is
    enough for an in-memory answer; passing `state_file` adds the real file size, and `measure=True`
    adds the serialised category split (useful for an operator request, too expensive to recompute
    on every status poll for a large chain).
    """
    profile = chain.storage_profile()
    profile["state_file"] = str(state_file) if state_file is not None else None
    profile["state_file_bytes"] = None
    if state_file is not None:
        try:
            profile["state_file_bytes"] = Path(state_file).stat().st_size
        except OSError:
            # Absent (not persisted yet, or persist=False) is a normal answer, not an error.
            profile["state_file_bytes"] = None
    if measure:
        profile["measured"] = _measure_document(chain_to_dict(chain))
    return profile


def describe_storage(profile: dict) -> list[str]:
    """A short operator-facing rendering of `storage_profile`, for logs and experiment reports."""
    lines = [
        f"storage mode: {profile['mode']} (prune depth {profile['prune_depth']})",
        f"blocks: {profile['blocks']} total, {profile['bodies_retained']} bodies retained, "
        f"{profile['bodies_pruned']} pruned (through height {profile['pruned_through']})",
        "ledger retained in full: "
        + ", ".join(f"{name} {value}" for name, value in profile["ledger"].items()),
        (
            "validation: identical to archival mode; only historical body availability differs"
        ),
    ]
    if profile.get("state_file_bytes") is not None:
        lines.append(f"state file: {profile['state_file_bytes']} bytes")
    measured = profile.get("measured")
    if measured:
        categories = measured["categories_bytes"]
        lines.append(
            f"serialised: {measured['written_bytes']} bytes as written, "
            f"{measured['compact_bytes']} compact"
        )
        lines.append(
            "  " + ", ".join(f"{name} {value}" for name, value in categories.items())
        )
    return lines


def chain_from_dict(payload: dict, parameters, verify) -> Chain:
    if payload.get("version") != STATE_VERSION:
        raise StateVersionError(
            f"chain state is version {payload.get('version')!r}, not {STATE_VERSION}; "
            "it must be migrated before it can be loaded"
        )
    storage = payload.get("storage") or {}
    if not isinstance(storage, dict):
        raise StateVersionError(
            "the chain state's `storage` section is not an object; the file is malformed"
        )
    mode = storage.get("mode", ARCHIVAL)
    if mode not in STORAGE_MODES:
        raise StateVersionError(
            f"the chain state reports storage mode {mode!r}, which this build does not know; "
            f"expected one of {sorted(STORAGE_MODES)}"
        )
    try:
        prune_depth = int(storage.get("prune_depth", 0) or 0)
        pruned_through = int(storage.get("pruned_through", -1))
        stored_pruned = int(storage.get("bodies_pruned", 0) or 0)
    except (TypeError, ValueError) as error:
        raise StateVersionError(f"the chain state's storage metadata is malformed: {error}") from None

    chain = Chain(parameters=parameters, depth=int(payload.get("depth", 2)), verify=verify)
    pruned_heights: list[int] = []
    for entry in payload["blocks"]:
        if entry.get("pruned"):
            # A header-only record (PLAN S-5): the body is gone, the transaction root it committed
            # to is kept so the block hash is still exact. Refuse a record that carries both shapes
            # -- that would be ambiguous, and "which one is the body" is not a question to guess at.
            if "transactions" in entry:
                raise StateVersionError(
                    f"block {entry.get('height')!r} is marked pruned but also carries a transaction "
                    "list; a state file is either pruned or not for that block, never both"
                )
            try:
                tx_root = bytes.fromhex(entry["tx_root"])
            except (KeyError, TypeError, ValueError):
                raise StateVersionError(
                    f"block {entry.get('height')!r} is marked pruned but carries no usable "
                    "transaction root; the block hash could not be reproduced"
                ) from None
            if len(tx_root) != HASH_BYTES:
                raise StateVersionError(
                    f"block {entry.get('height')!r} has a transaction root of {len(tx_root)} "
                    f"bytes, not {HASH_BYTES}"
                )
            pruned_heights.append(int(entry["height"]))
            block = Block(
                height=int(entry["height"]),
                previous=bytes.fromhex(entry["previous"]),
                anchor=bytes.fromhex(entry["anchor"]),
                transactions=(),
                pruned_transaction_root=tx_root,
                nonce=int(entry["nonce"]),
                timestamp=int(entry["timestamp"]),
                target=int(entry.get("target", 0)) or GENESIS_TARGET,
                coinbase=bytes.fromhex(entry.get("coinbase", "")),
                state_root=bytes.fromhex(entry.get("state_root", "")),
            )
        else:
            block = Block(
                height=int(entry["height"]),
                previous=bytes.fromhex(entry["previous"]),
                anchor=bytes.fromhex(entry["anchor"]),
                transactions=tuple(entry["transactions"]),
                nonce=int(entry["nonce"]),
                timestamp=int(entry["timestamp"]),
                target=int(entry.get("target", 0)) or GENESIS_TARGET,
                coinbase=bytes.fromhex(entry.get("coinbase", "")),
                state_root=bytes.fromhex(entry.get("state_root", "")),
            )
        chain.blocks.append(block)

    # The storage metadata must describe the records that are actually here. A file whose mode,
    # horizon or count disagrees with its own blocks is refused rather than "reconciled": guessing
    # which half of a contradictory file is right is how a pruned record becomes a fake body.
    if stored_pruned != len(pruned_heights):
        raise StateVersionError(
            f"the chain state's storage metadata says {stored_pruned} block bod(y/ies) were pruned, "
            f"but it carries {len(pruned_heights)} pruned record(s); the file is corrupt"
        )
    if pruned_heights and max(pruned_heights) > pruned_through:
        raise StateVersionError(
            f"a pruned record sits at height {max(pruned_heights)}, above the horizon "
            f"{pruned_through} the file records; the file is corrupt"
        )
    if mode == ARCHIVAL and pruned_heights:
        raise StateVersionError(
            "the chain state says it is archival but carries pruned body records; the file is "
            "corrupt. Refusing rather than loading a chain that cannot serve what it claims"
        )
    if mode == PRUNED and pruned_heights and prune_depth < 1:
        raise StateVersionError(
            f"the chain state says it is pruned with pruned bodies but records a prune depth of "
            f"{prune_depth}; the file is corrupt"
        )
    if pruned_heights and max(pruned_heights) == chain.blocks[-1].height:
        raise StateVersionError(
            "the tip block's own body is pruned, but a pruned node always keeps the tip (a "
            "checkpoint snapshot serialises it); the file is corrupt"
        )
    # A pruned record's header is cheap to hash, so verify that it still hashes to the parent its
    # successor records. The transaction root is the only thing binding a pruned body's identity,
    # and unlike an archival block (whose hash would need the whole body re-encoded) this check
    # costs one header hash per pruned block. It is what makes a silently edited `tx_root` a load
    # failure instead of a node whose historical hashes disagree with everyone else's.
    for position, block in enumerate(chain.blocks[:-1]):
        if not block.bodies_pruned:
            continue
        successor = chain.blocks[position + 1]
        if successor.previous != block.block_hash():
            raise StateVersionError(
                f"the pruned record at height {block.height} does not hash to the parent recorded "
                f"by block {successor.height} (its transaction root or a header field was altered)"
            )
    chain.storage_mode = mode
    chain.prune_depth = prune_depth
    chain.pruned_through = pruned_through if pruned_heights else -1
    chain.pruned_bodies = len(pruned_heights)

    for entry in payload["outputs"]:
        note = output_from_wire(entry)
        # Prefer the persisted identifier. A file written before ids were persisted falls back to
        # the plain derivation, which is right for every note that is not a reward.
        stored = entry.get("id")
        chain.outputs[bytes.fromhex(stored) if stored else output_id(note)] = note
    chain.spent_tags = {bytes.fromhex(value) for value in payload["spent_tags"]}
    for entry in payload["extra_pool"]:
        # v6 entries carry the reference; a legacy key list still loads (the migration converts
        # it, but a hand-built payload in a test or a crash-interrupted write may not have).
        if isinstance(entry, dict):
            key = key_from_wire(entry["key"])
            reference = bytes.fromhex(entry["hash"]) if entry.get("hash") else None
        else:
            key = key_from_wire(entry)
            reference = None
        if key not in chain.pool:
            chain.pool.append(key, reference)
    chain.minted = int(payload.get("minted", 0))
    chain.spent_atoms = int(payload.get("spent_atoms", 0))
    chain.created_atoms = int(payload.get("created_atoms", 0))
    chain.burned_atoms = int(payload.get("burned_atoms", 0))
    if payload.get("genesis_allocations"):
        chain.genesis_allocations = Chain.allocations_from_wire(payload["genesis_allocations"])
    chain.immature = {
        (bytes.fromhex(key) if len(key) % 2 == 0 else key): int(value)
        for key, value in payload.get("immature", {}).items()
    }
    chain.treasury = {
        int(height): int(amount) for height, amount in payload.get("treasury", {}).items()
    }
    for entry in payload["mempool"]:
        chain.mempool[bytes.fromhex(entry["id"])] = entry["payload"]
        for tag in entry["payload"].get("tags", []):
            chain.pending_tags.add(tag_bytes(tag))
    return chain


def save_chain(chain: Chain, data_dir: Path, *, policy: StoragePolicy | None = None) -> dict:
    """Persist the chain, applying this node's storage policy, and return its storage profile.

    The policy is resolved from ``RADIX_NODE_MODE``/``RADIX_PRUNE_DEPTH``, ``config.json`` or the
    explicit ``policy=`` argument when one is given. In pruned mode the bodies below the retention
    window are dropped **in memory as well as on disk**, so "pruned" means the same thing to an
    operator reading a profile and to the process that would otherwise hold every body for the
    life of the node.

    Returns the same dict `/api/status` should carry (see `storage_profile`), so a caller that
    wants the measurement does not have to re-serialise the chain to get it.
    """
    requested = policy if policy is not None else resolve_storage_policy(data_dir)
    if not isinstance(requested, StoragePolicy):
        raise TypeError(
            f"a storage policy is a store.StoragePolicy, not {type(requested).__name__}"
        )
    effective = _effective_policy(chain, requested)
    if effective.mode == PRUNED:
        chain.prune_bodies(effective.prune_depth)
    else:
        # Archival mode: state that plainly, so a chain object reused across saves cannot keep a
        # stale "pruned" label. No bodies are added back -- `_effective_policy` has already
        # refused that case for a chain that had any to lose.
        chain.storage_mode = ARCHIVAL
        chain.prune_depth = 0
    write_json(data_dir / STATE_FILE, chain_to_dict(chain))
    return storage_profile(chain, data_dir / STATE_FILE)


def load_chain(data_dir: Path, parameters, verify) -> Chain | None:
    """Load the chain, migrating an older database forward and writing the result back.

    The write-back is atomic (`atomic_write` -> temp file -> `os.replace`), so an interrupted
    migration leaves the ORIGINAL database intact rather than a truncated one. If the write-back
    fails for any reason the load still succeeds, because the migration is idempotent and will be
    retried on the next start.
    """
    path = data_dir / STATE_FILE
    payload = read_json(path)
    if payload is None:
        return None

    original_version = payload.get("version") if isinstance(payload, dict) else None
    migrated = migrate(payload)

    if migrated.get("version") != original_version:
        try:
            write_json(path, migrated)
        except OSError:
            # Read-only data directory, full disk, or a locked file: the in-memory chain is fine,
            # and the next load migrates again. Losing the write-back is not losing the chain.
            pass

    return chain_from_dict(migrated, parameters, verify)


# ------------------------------------------------------------- small stores
def load_address_book(data_dir: Path) -> list[dict]:
    return read_json(data_dir / ADDRESS_BOOK_FILE, []) or []


def save_address_book(data_dir: Path, entries: list[dict]) -> None:
    write_json(data_dir / ADDRESS_BOOK_FILE, entries)


def load_settings(data_dir: Path) -> dict:
    return read_json(data_dir / SETTINGS_FILE, {}) or {}


def save_settings(data_dir: Path, settings: dict) -> None:
    write_json(data_dir / SETTINGS_FILE, settings)


# ------------------------------------------------------------------- config
DEFAULT_CONFIG = {
    "host": "127.0.0.1",
    "port": 8642,
    "log_level": "info",
    "auto_open_browser": True,
    # When true the app mines the mempool itself, so a transaction settles without
    # the operator pressing anything. Off by default: a node that silently mines is
    # surprising, and surprising is the last thing a testnet harness should be.
    "auto_mine": False,
    "auto_mine_interval": 3.0,
    # PLAN S-5 storage mode: "archival" (every block body) or "pruned" (headers plus the
    # complete ledger, with bodies below `prune_depth` dropped). `None` means "leave the data
    # directory as it is": an archival directory stays archival, a pruned one stays pruned --
    # a restart that lost an environment variable must not silently change what a node stores.
    # The environment variables (`RADIX_NODE_MODE`, `RADIX_PRUNE_DEPTH`) override these.
    "node_mode": None,
    # How many of the tip's block bodies a pruned node keeps. `None` means the default (100,
    # tied to FINALITY_DEPTH). Ignored in archival mode; setting it there is a refusal, not a
    # silent no-op.
    "prune_depth": None,
}


def load_config(data_dir: Path) -> dict:
    """The node's configuration, with defaults filled in and unknown keys dropped.

    A malformed config falls back to the defaults rather than refusing to start:
    the file is a convenience, not a security boundary.
    """
    try:
        stored = read_json(data_dir / CONFIG_FILE, {}) or {}
    except (OSError, ValueError):
        stored = {}
    config = dict(DEFAULT_CONFIG)
    config.update({key: value for key, value in stored.items() if key in DEFAULT_CONFIG})
    return config


def save_config(data_dir: Path, config: dict) -> None:
    merged = dict(DEFAULT_CONFIG)
    merged.update({key: value for key, value in config.items() if key in DEFAULT_CONFIG})
    write_json(data_dir / CONFIG_FILE, merged)
