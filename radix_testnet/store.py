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

Storage: the database (PLAN S-1)
--------------------------------
The canonical state is a **SQLite database in WAL mode**, written one atomic transaction per
save and storing the state as rows rather than as one JSON document. Before S-1 the state was one
JSON file that `save_chain` re-serialised in full on every block and every startup; measured
(`docs/HARDWARE.md`), that cost 5.81x the file size in peak RSS, rewrote 17.9 TiB/day at one
year's size, and crossed the 120 s block interval at ~97 days of chain. The database turns a save
into O(block) rows: a new block, its outputs, tags, pool keys, rewards and treasury entry, inside
one `BEGIN IMMEDIATE ... COMMIT`. SQLite's WAL is the atomicity and crash-recovery mechanism:
a process killed inside a commit leaves the previous transaction on disk, and the next open
replays or discards the WAL tail. `save_chain` only clears the `Chain`'s ledger journal after the
commit returns, so a failed or interrupted write is retried with the same delta.

**The file is still called `chain.json`.** The path is the operator's contract and the node's
(`radix_testnet/node.py`, `cli.py` and the SDK only check that `STATE_FILE` exists and then call
`load_chain`); renaming it would silently orphan every existing data directory and every
script that knows the name. `load_chain` therefore sniffs the first bytes: a file starting with
SQLite's magic is opened as the database, anything else is read as a v8-or-older JSON document,
migrated forward and rewritten as a database. The original JSON is preserved beside it as
`chain.json.v8.bak` (see `MIGRATION_BACKUP_FILE`), because a schema migration an operator cannot
undo is not a migration. The `.json` suffix on a SQLite file is ugly; the alternative is a data
directory that cannot be found by the code that owns it.

The JSON document shape survives as three things, all of which need it:

* the **migration/export format** (`chain_to_dict` / `chain_from_dict`, versions 1-10), so an old
  file can be read (or refused with the reason it cannot) and an operator can get a portable
  snapshot;
* the input to `measure_storage` (PLAN S-5 still reports the archival-vs-pruned byte split in the
  document encoding it was measured in);
* the "before" side of the S-1 measurement (`save_chain_document`), which has to reproduce the
  old writer exactly to be an honest comparison.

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
explicit archival request on such a directory is refused rather than silently ignored. In the
database a pruned record is a row whose `body` is NULL and whose `tx_root` is kept, which is the
same information the v8 JSON record carried; the S-5 metadata (`storage` in the database) is
validated against the rows on every load, exactly as it was against the JSON records.
"""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import tempfile
import threading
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
    ChainError,
    output_id,
    payload_tags,
    ring_key_hash,
)
from .permissions import ensure_private_directory


#: The path the operator (and `node.py`, `cli.py`, the SDK) knows the state by. Since PLAN S-1 the
#: file **at this path is a SQLite database**, not JSON: keeping the name is what lets an existing
#: data directory be found, migrated and served without touching any of those callers. See the
#: module docstring.
STATE_FILE = "chain.json"
#: A v8-or-older JSON state file is preserved here on the first migration into the database. It is
#: written once, never deleted by this module, and never read automatically. See
#: `docs/S-1-DATABASE.md` for the operator semantics (including restoring it over a live database).
MIGRATION_BACKUP_FILE = STATE_FILE + ".v8.bak"
#: Written once the file at `STATE_FILE` is a database. Its only job is to tell a *later* legacy
#: JSON file apart from "this directory never had a database": an operator who copies the
#: migration backup (or any old JSON state) back over `chain.json` must be refused by name rather
#: than silently migrated, because migrating it would roll the chain back to an older ledger. An
#: interrupted migration leaves no marker (it is written after the rename), so retrying a crash is
#: still allowed; only a deliberate database-then-JSON sequence trips it.
DB_MARKER_FILE = STATE_FILE + ".database"
#: The first 16 bytes of every SQLite 3 database file. `load_chain` dispatches on this: magic means
#: the new store, anything else means a legacy JSON document to migrate.
SQLITE_MAGIC = b"SQLite format 3\x00"
#: `meta.format` value written into every database. A SQLite file at `STATE_FILE` that does not
#: carry it is not this node's state (a copied app database, a corrupted file) and is refused.
DB_FORMAT = "radix-state"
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
#:
#: **9 (PLAN S-1):** the canonical state is a SQLite database (WAL, one atomic transaction per
#: save, rows instead of one JSON document) at the same path. The JSON document survives as the
#: migration/export format, so `_migrate_v8_to_v9` is **lossless**: it changes the version number
#: and nothing else, and a v8 `chain.json` (archival or pruned) is read, migrated and rewritten as
#: a v9 database while its original bytes are kept as `MIGRATION_BACKUP_FILE`. **No consensus data
#: is invalidated:** every transaction, block hash, state root, proof byte, genesis block and
#: consensus vector is unchanged; the database stores the same keys, values and identifiers in a
#: different encoding. The version moves because a **v8 build cannot read a v9 database** (it
#: would feed a SQLite file to `json.load`), so the file must be refused by number rather than
#: half-understood; a v9 build reads and migrates every older JSON file. The migrated database
#: changes what the *store* writes, not what the *chain* says.
#: **10 (D13):** the difficulty rule sanitises timestamps monotonically and clamps each solve
#: time, and the block protocol version moved 1 -> 2 (`radix_testnet/chain.py`). The version field
#: is the first field of the block header, so **every block hash changes on every chain, genesis
#: included**, and the measured target also changes on any chain whose difficulty window contained
#: an out-of-order timestamp step or a solve time longer than 12 minutes. A v9 database therefore
#: describes a chain this build cannot reproduce, and `_migrate_v9_to_v10` refuses it by name
#: instead of loading a network that would fork off at once. There is no migration that preserves
#: the old hashes: re-hashing from genesis is a new chain identity, not an upgrade (the same
#: judgement as schema 7 / PLAN F-2). A v9 payload with **no blocks** carries forward, because
#: there is no chain identity to invalidate and the migration registry's own fixtures use it.
STATE_VERSION = 10
#: The SQLite schema version, recorded in `PRAGMA user_version` and `meta.schema_version`.
#:
#: Kept equal to `STATE_VERSION` while the two evolve together: both are "the persisted format this
#: build writes", and a second number would let them drift. A database whose schema is older or
#: newer than this is refused by name (there is no older database in the wild -- v8 and below are
#: JSON -- so "refuse" is the honest behaviour and the JSON file is the migration path).
DB_SCHEMA_VERSION = STATE_VERSION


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


def _migrate_v8_to_v9(payload: dict) -> dict:
    """Carry a v8 JSON document forward to v9: the state is now a database (PLAN S-1).

    This step is **lossless and changes nothing but the version number**, because the JSON
    document shape is unchanged: v9 keeps the v8 document as its migration/export format, so a v8
    file decodes, loads and re-exports byte-for-byte except for `version`. What the bump records is
    that the *canonical* store changed: the same state is now a SQLite database at the same path,
    which a v8 build cannot read at all (it would feed the database to `json.load`). Refusing by
    version is better than half-reading it, which is the established rule for every earlier bump.

    Nothing is invalidated. Every transaction, block hash, state root, proof byte, genesis block
    and consensus vector is identical; the database stores the same keys, values and identifiers
    in a binary encoding instead of decimal JSON. The migration is applied by `load_chain`, which
    then writes the database and preserves the original file as `MIGRATION_BACKUP_FILE`; a crash
    between those steps leaves the original JSON intact and the step simply runs again.
    """
    migrated = dict(payload)
    migrated["version"] = 9
    return migrated


def _migrate_v9_to_v10(payload: dict) -> dict:
    """Refuse a state file written before D13, which changed the difficulty rule (and the header).

    D13 fixed the time-warp attack in `Chain.next_target` by sanitising timestamps monotonically
    and clamping each solve time, and bumped `PROTOCOL_VERSION` from 1 to 2. Two independent
    things change every version 1 chain this build could be shown:

    * the version field is the **first** field of the block header, so every block hash differs
      under version 2 -- genesis included, because genesis is built with `version = PROTOCOL_VERSION`;
    * the measured target differs on any chain whose difficulty window contained an out-of-order
      timestamp step or a solve time longer than `SOLVE_CLAMP * TARGET_INTERVAL` (12 minutes).

    There is no migration that preserves the old block hashes: the file would have to be re-hashed
    and re-targeted from genesis, which is a new chain identity rather than an upgrade (the same
    judgement as schema 7 / PLAN F-2). Refusal at load, by name, is the honest option: the
    alternative is a node that starts, believes its chain is fine, and is on a network nobody else
    is on.

    A payload with **no blocks at all** carries forward: there is no chain identity to invalidate,
    and the migration registry's own fixtures exercise the earlier steps through it. A real state
    file always contains at least genesis.
    """
    from . import chain as C

    if payload.get("blocks"):
        raise StateVersionError(
            "this state was written before D13, which fixed the difficulty rule and moved the "
            f"block protocol version from 1 to {C.PROTOCOL_VERSION}: "
            "it contains a chain of version 1 blocks. The block version is the first field of "
            "the header, so every block hash (genesis included) changes under version 2, and the "
            "difficulty target itself changes on any chain whose window held an out-of-order "
            "timestamp step or a solve time longer than 12 minutes -- the defect D13 fixed. "
            "There is no migration that preserves the old hashes: re-hashing from genesis is a "
            "new chain identity, not an upgrade. Start a new chain with a fresh data directory."
        )
    migrated = dict(payload)
    migrated["version"] = 10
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
    (8, 9, _migrate_v8_to_v9),
    (9, 10, _migrate_v9_to_v10),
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
    # PLAN O-3 F1: the data directory holds the node key and the keystore, so it is created
    # 0700 by the one helper (and an existing broad one is warned about) instead of mkdir().
    ensure_private_directory(path.parent)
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


def key_to_blob(key: tuple) -> bytes:
    """One ring key as the bytes a referenced key is taken over: `k · d · 4 = 2,048` bytes.

    The database stores this instead of the v8 JSON document's decimal integer array. The encoding
    is `chain.encode_key`'s -- the same bytes `ring_key_hash` and the wire reference hash -- so a
    key row is 2,048 bytes rather than the ~8.7 KB of indented JSON it used to occupy, and the
    reference stored beside it can be recomputed from it. This is a *store* encoding: no consensus
    value is derived from the row spelling, only from the key itself.
    """
    return b"".join(ring.encode(tuple(poly), SMILE) for poly in key)


def key_from_blob(blob: bytes) -> tuple:
    """Decode one key stored by `key_to_blob`, refusing a wrong length by name."""
    chunk = SMILE.ring_degree * 4
    if len(blob) != SMILE.matrix_rows * chunk:
        raise StateVersionError(
            f"a stored ring key is {len(blob)} bytes, not "
            f"{SMILE.matrix_rows * chunk}; the state database is corrupt"
        )
    return tuple(
        ring.decode(blob[offset : offset + chunk], SMILE)
        for offset in range(0, len(blob), chunk)
    )


def _encode_json(value) -> bytes:
    """The one encoding used for a database JSON blob (a transaction payload list, the mempool).

    Canonical in the same sense `chain.canonical_payload` is: sorted keys, no whitespace. Sorted
    keys are not required for correctness of the decoded dict, but they make the stored bytes (and
    therefore the S-1 byte measurements) deterministic; `json.loads` recovers the dict exactly,
    including large integers.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode_json(blob: bytes):
    return json.loads(blob.decode("utf-8"))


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
        # `payload_tags` is the single tag reader for both envelope spellings: a v5 payload
        # carries base64url tags and a pre-v5 one carries polynomial tuples. This used to call
        # `tag_bytes` directly, which only understands the tuple spelling, so a v5 mempool entry
        # would fail to load. The database loader uses the same function (PLAN S-1).
        for tag in payload_tags(entry["payload"]):
            chain.pending_tags.add(tag)
    return chain


# ------------------------------------------------------------- database (S-1)
#
# One SQLite database, WAL mode, one transaction per save. The tables are the state, not a
# serialisation of it:
#
#     meta        one row per scalar: schema version, counters, storage mode, tip, counts
#     blocks      one row per block; `body` is the transaction list as compact JSON bytes and
#                 `tx_root` is the root the header committed to (kept for pruned rows)
#     outputs     one row per note ever created: id, encoded key (2,048 B), value, hint
#     spent_tags  one row per spent tag
#     pool        the ring pool beyond the deterministic decoys: encoded key + ring reference
#     immature    reward id -> creating height
#     treasury    height -> treasury atoms
#     mempool     transaction id -> payload (compact JSON bytes)
#
# Every value a consensus rule reads is stored exactly once and decoded without transformation,
# so the ledger a load reconstructs is the ledger the save was given. What changed against v8 is
# the *encoding* (bytes rather than decimal-integer JSON arrays) and the *unit of write* (a delta
# rather than the whole document); the state root is computed from the objects, not from the file.

#: Serialises saves inside one process. A block interval is 120 s and a save is milliseconds, so
#: this is not a contention point; it exists because `node.py` can call `_persist` from more than
#: one thread and SQLite writers must not interleave between the plan and the commit.
_SAVE_LOCK = threading.Lock()

_INSERT_BLOCK = (
    "INSERT INTO blocks(height, version, hash, previous, anchor, nonce, timestamp, target, "
    "coinbase, state_root, tx_root, pruned, tx_count, body) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_OUTPUT = "INSERT INTO outputs(seq, id, key, value, hint) VALUES (?, ?, ?, ?, ?)"

#: Every table a full reconcile clears. Order matters only for readability: there are no
#: foreign keys, deliberately -- the ledger is a set of independent rows and a half-written
#: transaction is impossible anyway.
_TABLES = ("mempool", "treasury", "immature", "pool", "spent_tags", "outputs", "blocks")

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS blocks ("
    " height INTEGER PRIMARY KEY,"
    " version INTEGER NOT NULL,"
    " hash BLOB NOT NULL,"
    " previous BLOB NOT NULL,"
    " anchor BLOB NOT NULL,"
    " nonce INTEGER NOT NULL,"
    " timestamp INTEGER NOT NULL,"
    " target BLOB NOT NULL,"
    " coinbase BLOB NOT NULL,"
    " state_root BLOB NOT NULL,"
    " tx_root BLOB NOT NULL,"
    " pruned INTEGER NOT NULL,"
    " tx_count INTEGER NOT NULL,"
    " body BLOB)",
    "CREATE TABLE IF NOT EXISTS outputs ("
    " seq INTEGER PRIMARY KEY,"
    " id BLOB NOT NULL UNIQUE,"
    " key BLOB NOT NULL,"
    " value INTEGER NOT NULL,"
    " hint BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS spent_tags ("
    " seq INTEGER PRIMARY KEY,"
    " tag BLOB NOT NULL UNIQUE)",
    "CREATE TABLE IF NOT EXISTS pool ("
    " position INTEGER PRIMARY KEY,"
    " key BLOB NOT NULL UNIQUE,"
    " reference BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS immature ("
    " id BLOB PRIMARY KEY,"
    " height INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS treasury ("
    " height INTEGER PRIMARY KEY,"
    " amount INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS mempool ("
    " id BLOB PRIMARY KEY,"
    " payload BLOB NOT NULL)",
)


# ------------------------------------------------------------------ plumbing
def _state_path(data_dir) -> Path:
    return Path(data_dir) / STATE_FILE


def state_file_format(path) -> str:
    """What is at a state path: `"missing"`, `"sqlite"` or `"legacy-json"`.

    The dispatch is on the first 16 bytes because that is the only reliable signal: a v8 JSON
    file and a SQLite database share a path, and the caller that owns the path (`node.py`) only
    checks `exists()`. A file that is neither (truncated, empty, some other tool's database) is
    reported as legacy JSON and refused by the JSON reader with a named error, rather than
    guessed at.
    """
    path = Path(path)
    try:
        with path.open("rb") as stream:
            head = stream.read(len(SQLITE_MAGIC))
    except FileNotFoundError:
        return "missing"
    return "sqlite" if head == SQLITE_MAGIC else "legacy-json"


def _sidecar_bytes(path: Path, suffix: str) -> int:
    try:
        return (Path(path).with_name(Path(path).name + suffix)).stat().st_size
    except OSError:
        return 0


def _remove_state_sidecars(path: Path) -> None:
    """Delete a WAL/SHM pair that cannot belong to the database about to be installed.

    A stale `-wal` beside a *different* database is not harmless: SQLite recovers a WAL by
    replaying its frames, and those frames belong to the file that was there before. Whenever the
    main file at the state path is replaced from scratch (`_create_database_file`, `restore`), the
    previous sidecars must go first. This is also what an operator who deleted `chain.json` by
    hand leaves behind -- which is why `dev_node --force-new-chain` (which only unlinks the main
    file) is safe.
    """
    for suffix in ("-wal", "-shm"):
        sidecar = Path(path).with_name(Path(path).name + suffix)
        try:
            if sidecar.exists():
                sidecar.unlink()
        except OSError:
            pass


def _open_database(path) -> sqlite3.Connection:
    """Open the state database with the pragmas the store promises.

    `synchronous=FULL` is deliberate: a commit is durable when it returns (one fsync per block,
    against a 120 s block interval, so the cost is invisible and the guarantee is not). WAL is
    set when the database is created (`journal_mode` persists in the file); the per-connection
    pragmas below are repeated because SQLite scopes some of them to a connection.
    """
    connection = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
    connection.execute("PRAGMA busy_timeout=30000")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("PRAGMA foreign_keys=OFF")
    connection.execute("PRAGMA temp_store=MEMORY")
    connection.execute("PRAGMA wal_autocheckpoint=1000")
    return connection


def _open_state_database(path) -> sqlite3.Connection:
    """Open an EXISTING state database, refusing a corrupt/foreign file by name.

    SQLite defers most verification to the first read, so a corrupt file can fail on a pragma in
    `_open_database` rather than on the first query. Every read path goes through this wrapper so
    the failure is a `StateVersionError` (a `ValueError`, which `node.py` already turns into a
    "could not be read, file left untouched" refusal) instead of a raw `sqlite3.DatabaseError`
    escaping the store.
    """
    try:
        return _open_database(path)
    except sqlite3.DatabaseError as error:
        raise StateVersionError(
            f"the state database at {path} cannot be opened ({error}). It is corrupt, truncated, "
            "or not a state database; move it aside and restore from a backup rather than deleting it."
        ) from None


def _safe_rollback(connection) -> None:
    try:
        connection.execute("ROLLBACK")
    except sqlite3.Error:  # nothing to roll back (a failed BEGIN, a closed connection)
        pass


def _fsync_file(path) -> None:
    descriptor = os.open(os.fspath(path), os.O_RDWR)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _copy_file_atomically(source, destination, *, chunk: int = 1 << 20) -> None:
    """Byte-copy one file into place with fsync, never exposing a half-written destination.

    Used for the migration backup and for installing a verified snapshot. A whole-file `read()`
    would double peak memory on a year-sized file; a chunked copy keeps it bounded.
    """
    source = Path(source)
    destination = Path(destination)
    ensure_private_directory(destination.parent)
    handle, temporary = tempfile.mkstemp(dir=destination.parent, prefix=".tmp-state-")
    try:
        with source.open("rb") as reader, os.fdopen(handle, "wb") as writer:
            while True:
                block = reader.read(chunk)
                if not block:
                    break
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
        os.replace(temporary, destination)
    except BaseException:
        leftover = Path(temporary)
        if leftover.exists():
            leftover.unlink()
        raise


def _read_meta(connection: sqlite3.Connection, path=None) -> dict[str, str]:
    try:
        rows = connection.execute("SELECT key, value FROM meta").fetchall()
    except sqlite3.DatabaseError as error:
        where = f"the file at {path}" if path else "the state database"
        raise StateVersionError(
            f"{where} is not a readable state database ({error}). It may be corrupt, truncated, "
            "or a database from another application; move it aside and restore a backup rather "
            "than deleting it."
        ) from None
    return {str(key): str(value) for key, value in rows}


def _meta_int(meta: dict, key: str, default: int = 0) -> int:
    raw = meta.get(key)
    if raw is None:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise StateVersionError(
            f"the state database records {key!r} as {raw!r}, which is not an integer; "
            "the file is corrupt"
        ) from None


def _meta_json(meta: dict, key: str, default):
    raw = meta.get(key)
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except ValueError:
        raise StateVersionError(
            f"the state database records {key!r} as malformed JSON; the file is corrupt"
        ) from None


def _validate_schema(meta: dict, path=None) -> None:
    """Refuse a database this build cannot read, by name, before touching its rows."""
    where = f"the state database at {path}" if path else "the state database"
    if meta.get("format") != DB_FORMAT:
        raise StateVersionError(
            f"{where} is not this node's state (format {meta.get('format')!r}, expected "
            f"{DB_FORMAT!r}). Refusing rather than guessing at another application's database."
        )
    raw = meta.get("schema_version")
    try:
        version = int(raw)
    except (TypeError, ValueError):
        raise StateVersionError(
            f"{where} records schema version {raw!r}, which is not a number; the file is corrupt"
        ) from None
    if version > DB_SCHEMA_VERSION:
        raise StateVersionError(
            f"{where} is schema version {version} but this build understands at most "
            f"{DB_SCHEMA_VERSION}; this database was written by a newer node -- upgrade this one "
            "rather than deleting the file"
        )
    if version < DB_SCHEMA_VERSION:
        raise StateVersionError(
            f"{where} is schema version {version}, older than this build's {DB_SCHEMA_VERSION}. "
            "There is no database-to-database migration, and the JSON migration path cannot help "
            "either: D13 changed the difficulty rule and moved the block protocol version from 1 "
            "to 2, so every earlier state file holds blocks whose hashes and (on some histories) "
            "targets this build cannot reproduce. A rewrite from genesis would be a new chain "
            "identity. Start a new chain with a fresh data directory; the old file is still on "
            "disk for export."
        )


def _translate_database_error(error: sqlite3.Error, path) -> OSError:
    """Map SQLite's failures onto the errno-shaped `OSError` the store has always raised.

    A full disk is the case an operator can act on and the case `tests/test_chaos.py` injects:
    SQLite reports it as `OperationalError("database or disk is full")` and the old store raised
    `OSError(ENOSPC)`, so it is preserved. A lock is EBUSY rather than a hang, and anything else
    is EIO with SQLite's own message attached.
    """
    message = str(error)
    lowered = message.lower()
    if "disk is full" in lowered or "disk full" in lowered:
        return OSError(
            errno.ENOSPC, f"the state database at {path} could not be written: {message}"
        )
    if "locked" in lowered or "busy" in lowered:
        return OSError(
            errno.EBUSY, f"the state database at {path} is busy (another process is writing it): {message}"
        )
    if "readonly" in lowered or "read-only" in lowered:
        return OSError(
            errno.EROFS, f"the state database at {path} is read-only: {message}"
        )
    return OSError(errno.EIO, f"the state database at {path} failed: {message}")


# ------------------------------------------------------------- row encodings
def _block_row(block: Block) -> tuple:
    """One `blocks` row. A pruned record keeps the committed transaction root and no body."""
    if block.bodies_pruned:
        tx_root = block.pruned_transaction_root
        body = None
        pruned = 1
        tx_count = 0
    else:
        tx_root = block.transaction_root()
        body = _encode_json(list(block.transactions))
        pruned = 0
        tx_count = len(block.transactions)
    return (
        int(block.height),
        int(block.version),
        block.block_hash(),
        block.previous,
        block.anchor,
        int(block.nonce),
        int(block.timestamp),
        # The target is a uint64 header field (8 bytes, little-endian in `Block.header()`); it does
        # not fit SQLite's signed 64-bit INTEGER for the largest regtest targets, so it is stored as
        # exactly the bytes the header carries.
        int(block.target).to_bytes(8, "little"),
        block.coinbase,
        block.state_root,
        tx_root,
        pruned,
        tx_count,
        body,
    )


def _block_from_row(row: tuple) -> tuple[Block, bytes]:
    """Decode one `blocks` row into `(Block, stored_hash)`.

    The body is `json.loads`-decoded into the same payload dicts that were stored, so the
    transaction ids, transaction root and block hash are recomputable without transformation.
    A pruned row's header hash is cheap to reproduce (the body is gone), and it is checked here:
    that hash is what binds a pruned record to its parent, and a silently edited `tx_root` must
    be a load failure, not a node whose history disagrees with every peer.
    """
    (
        height,
        version,
        stored_hash,
        previous,
        anchor,
        nonce,
        timestamp,
        target,
        coinbase,
        state_root,
        tx_root,
        pruned,
        tx_count,
        body,
    ) = row
    previous = bytes(previous)
    anchor = bytes(anchor)
    coinbase = bytes(coinbase)
    state_root = bytes(state_root)
    tx_root = bytes(tx_root)
    stored_hash = bytes(stored_hash)
    if len(previous) != HASH_BYTES or len(anchor) != HASH_BYTES:
        raise StateVersionError(
            f"block {height} in the state database has a link of the wrong length; the file is "
            "corrupt"
        )
    if len(state_root) not in (0, HASH_BYTES) or len(tx_root) != HASH_BYTES:
        raise StateVersionError(
            f"block {height} in the state database has a bad state or transaction root; the file "
            "is corrupt"
        )
    if pruned:
        if body is not None:
            raise StateVersionError(
                f"block {height} in the state database is marked pruned but still carries a body; "
                "the file is corrupt"
            )
        block = Block(
            height=int(height),
            version=int(version),
            previous=previous,
            anchor=anchor,
            transactions=(),
            pruned_transaction_root=tx_root,
            nonce=int(nonce),
            timestamp=int(timestamp),
            target=int.from_bytes(bytes(target), "little") or GENESIS_TARGET,
            coinbase=coinbase,
            state_root=state_root,
        )
        if block.block_hash() != stored_hash:
            raise StateVersionError(
                f"the pruned record at height {height} does not hash to the hash the database "
                "records for it (its transaction root or a header field was altered)"
            )
    else:
        if body is None:
            raise StateVersionError(
                f"block {height} in the state database is not marked pruned but carries no body; "
                "the file is corrupt"
            )
        transactions = tuple(_decode_json(bytes(body)))
        if len(transactions) != int(tx_count):
            raise StateVersionError(
                f"block {height} records {tx_count} transaction(s) but carries {len(transactions)}; "
                "the file is corrupt"
            )
        block = Block(
            height=int(height),
            version=int(version),
            previous=previous,
            anchor=anchor,
            transactions=transactions,
            nonce=int(nonce),
            timestamp=int(timestamp),
            target=int.from_bytes(bytes(target), "little") or GENESIS_TARGET,
            coinbase=coinbase,
            state_root=state_root,
        )
    return block, stored_hash


def _output_from_row(row: tuple) -> tuple[bytes, Output]:
    _seq, identifier, key_blob, value, hint = row
    return bytes(identifier), Output(
        key=key_from_blob(bytes(key_blob)),
        value=int(value),
        hint=bytes(hint),
    )


def _output_row(identifier: bytes, note: Output, seq: int) -> tuple:
    return (int(seq), identifier, key_to_blob(note.key), int(note.value), note.hint)


# ------------------------------------------------------------------- meta
def _state_meta(chain: Chain, *, pool_count: int | None = None) -> dict[str, str]:
    """Every scalar the database records about the chain, as strings or compact JSON.

    `pool_count` is supplied by a full write from the row count it actually inserted: the
    in-memory pool may carry a duplicate position that the de-duplicated table does not, and the
    metadata's job is to describe the rows, not the list.
    """
    counts = {
        "blocks": len(chain.blocks),
        "outputs": len(chain.outputs),
        "spent_tags": len(chain.spent_tags),
        "pool": len(chain.pool) if pool_count is None else int(pool_count),
        "immature": len(chain.immature),
        "treasury": len(chain.treasury),
        "mempool": len(chain.mempool),
    }
    return {
        "depth": str(int(chain.depth)),
        "minted": str(int(chain.minted)),
        "spent_atoms": str(int(chain.spent_atoms)),
        "created_atoms": str(int(chain.created_atoms)),
        "burned_atoms": str(int(chain.burned_atoms)),
        "genesis_allocations": json.dumps(
            chain.allocations_wire(), sort_keys=True, separators=(",", ":")
        ),
        "storage": json.dumps(
            storage_metadata(chain), sort_keys=True, separators=(",", ":")
        ),
        "tip_height": str(chain.height),
        "tip_hash": chain.tip.block_hash().hex() if chain.blocks else "",
        "genesis_hash": chain.blocks[0].block_hash().hex() if chain.blocks else "",
        "counts": json.dumps(counts, sort_keys=True, separators=(",", ":")),
    }


def _write_meta(
    connection: sqlite3.Connection, chain: Chain, *, pool_count: int | None = None
) -> None:
    connection.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        list(_state_meta(chain, pool_count=pool_count).items()),
    )


# --------------------------------------------------------------- full write
def _insert_blocks(connection: sqlite3.Connection, blocks, start: int = 0) -> None:
    connection.executemany(
        _INSERT_BLOCK,
        (_block_row(block) for position, block in enumerate(blocks, start=start)),
    )


def _insert_outputs(connection: sqlite3.Connection, chain: Chain) -> None:
    connection.executemany(
        _INSERT_OUTPUT,
        (
            _output_row(identifier, note, seq)
            for seq, (identifier, note) in enumerate(chain.outputs.items(), start=1)
        ),
    )


def _insert_tags(connection: sqlite3.Connection, tags) -> None:
    connection.executemany(
        "INSERT INTO spent_tags(seq, tag) VALUES (?, ?)",
        ((seq, tag) for seq, tag in enumerate(sorted(tags), start=1)),
    )


def _pool_rows(chain: Chain):
    """The persisted pool rows (beyond the deterministic decoys), de-duplicated by reference.

    The in-memory pool can carry a duplicate position (a legacy construction, a test that appends
    the same key twice); the persisted form must not, for the same reason `pool_to_wire` does not
    write one: under key-hash references a duplicate position can never be a distinct ring member,
    and the loader drops it anyway. Each row stores the key's ring reference beside it (PLAN S-3),
    so a restart reads the reference instead of re-deriving it.
    """
    seen: set[bytes] = {chain.pool_key_hash(key) for key in chain.pool[: chain.decoy_count]}
    position = 0
    for key in chain.pool[chain.decoy_count :]:
        reference = chain.pool_key_hash(key)
        if reference in seen:
            continue
        seen.add(reference)
        yield (position, key_to_blob(key), reference)
        position += 1


def _insert_pool(connection: sqlite3.Connection, chain: Chain) -> None:
    connection.executemany(
        "INSERT INTO pool(position, key, reference) VALUES (?, ?, ?)", _pool_rows(chain)
    )


def _insert_immature(connection: sqlite3.Connection, immature) -> None:
    connection.executemany(
        "INSERT INTO immature(id, height) VALUES (?, ?)",
        ((identifier, int(height)) for identifier, height in sorted(immature.items())),
    )


def _insert_treasury(connection: sqlite3.Connection, treasury) -> None:
    connection.executemany(
        "INSERT INTO treasury(height, amount) VALUES (?, ?)",
        ((int(height), int(amount)) for height, amount in sorted(treasury.items())),
    )


def _write_mempool(
    connection: sqlite3.Connection, chain: Chain, *, replace_all: bool = False
) -> None:
    if replace_all:
        connection.execute("DELETE FROM mempool")
    connection.executemany(
        "INSERT OR REPLACE INTO mempool(id, payload) VALUES (?, ?)",
        (
            (identifier, _encode_json(chain.mempool[identifier]))
            for identifier in sorted(chain.mempool)
        ),
    )


def _write_mempool_delta(connection: sqlite3.Connection, chain: Chain) -> None:
    """Insert and delete only the mempool rows whose transaction id changed.

    The mempool is bounded by `chain.MEMPOOL_MAX` (64), so a full diff is cheap, but the payloads
    are transaction-sized: rewriting 64 of them per block would be megabytes instead of bytes.
    A payload cannot change under a fixed id (`transaction_id` hashes the canonical payload), so
    id-set difference is the complete diff.
    """
    stored = {bytes(row[0]) for row in connection.execute("SELECT id FROM mempool")}
    current = set(chain.mempool)
    for identifier in stored - current:
        connection.execute("DELETE FROM mempool WHERE id = ?", (identifier,))
    for identifier in sorted(current - stored):
        connection.execute(
            "INSERT INTO mempool(id, payload) VALUES (?, ?)",
            (identifier, _encode_json(chain.mempool[identifier])),
        )


def _write_full(connection: sqlite3.Connection, chain: Chain) -> None:
    """Replace the whole database content with `chain` in one transaction.

    Used on first write, on a full reconcile (a new chain object, a reorg, a caller that mutated
    the ledger outside `_apply`), and by the JSON migration. It is deliberately the simple correct
    path: the measured per-block path is `_write_delta`, and this one is O(chain) only when the
    state is being rebuilt anyway.
    """
    connection.execute("BEGIN IMMEDIATE")
    try:
        for table in _TABLES:
            connection.execute(f"DELETE FROM {table}")
        _insert_blocks(connection, chain.blocks)
        _insert_outputs(connection, chain)
        _insert_tags(connection, chain.spent_tags)
        _insert_pool(connection, chain)
        _insert_immature(connection, chain.immature)
        _insert_treasury(connection, chain.treasury)
        _write_mempool(connection, chain, replace_all=True)
        # The metadata's pool count is the in-memory pool's length, which includes the
        # deterministic decoys that are never stored as rows (as the v8 `extra_pool` section did).
        persisted_pool_rows = int(
            connection.execute("SELECT COUNT(*) FROM pool").fetchone()[0]
        )
        _write_meta(
            connection, chain, pool_count=persisted_pool_rows + chain.decoy_count
        )
        connection.execute("COMMIT")
    except BaseException:
        _safe_rollback(connection)
        raise


def _initialize_database(connection: sqlite3.Connection) -> None:
    connection.execute("PRAGMA journal_mode=WAL")
    for statement in _SCHEMA:
        connection.execute(statement)
    connection.execute(f"PRAGMA user_version={int(DB_SCHEMA_VERSION)}")
    connection.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        (("format", DB_FORMAT), ("schema_version", str(DB_SCHEMA_VERSION))),
    )


def _create_database_file(path: Path, chain: Chain) -> None:
    """Write `chain` as a brand-new database and atomically install it at `path`.

    The database is built at a temporary name and renamed into place, so there is never a moment
    at which `path` exists but is incompletely initialised: a crash leaves the previous state (or
    nothing) at `path` and a temp file nothing reads. This is the same property `atomic_write`
    gave the JSON file, moved to the database.
    """
    path = Path(path)
    ensure_private_directory(path.parent)
    _remove_state_sidecars(path)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-state-", suffix=".db")
    os.close(descriptor)
    temporary = Path(temporary)
    try:
        connection = _open_database(temporary)
        try:
            _initialize_database(connection)
            _write_full(connection, chain)
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            connection.close()
        for suffix in ("-wal", "-shm"):
            leftover = Path(str(temporary) + suffix)
            if leftover.exists():
                # A WAL left after close means the checkpoint could not fold it; the main file
                # would be incomplete, so do not install it.
                raise OSError(
                    errno.EIO,
                    f"could not checkpoint the new state database {temporary}; refusing to "
                    "install a database whose WAL still holds data",
                )
        _fsync_file(temporary)
        os.replace(temporary, path)
        _write_database_marker(path)
    except BaseException:
        for candidate in (temporary, Path(str(temporary) + "-wal"), Path(str(temporary) + "-shm")):
            if candidate.exists():
                try:
                    candidate.unlink()
                except OSError:
                    pass
        raise


def _write_database_marker(path: Path) -> None:
    """Record that `path` was a state database; best-effort because it is a safety marker.

    If writing it fails (a read-only directory immediately after a successful save, say) the
    database is still the state and the next save tries again. The only property lost is the
    refusal of a later restore-the-backup-over-the-database attempt, which then migrates instead.
    """
    try:
        atomic_write(
            Path(path).with_name(DB_MARKER_FILE),
            json.dumps(
                {"format": DB_FORMAT, "schema_version": DB_SCHEMA_VERSION},
                sort_keys=True,
            ),
        )
    except OSError:
        pass


def _database_marker_exists(path: Path) -> bool:
    return Path(path).with_name(DB_MARKER_FILE).exists()


def _archive_legacy_file(path: Path) -> Path | None:
    """Keep the v8 JSON file beside the database as `MIGRATION_BACKUP_FILE`.

    First migration wins: if the backup already exists it is left alone, so a second migration
    (an operator restoring a JSON chain over the database and restarting) never overwrites the
    only copy of the file the first migration came from. The backup is never read automatically
    and never deleted by this module; `docs/S-1-DATABASE.md` documents the operator semantics.
    """
    path = Path(path)
    backup = path.with_name(MIGRATION_BACKUP_FILE)
    if backup.exists():
        return None
    _copy_file_atomically(path, backup)
    return backup


def _migrate_json_file_to_database(path: Path, chain: Chain) -> dict:
    """Replace a legacy JSON state file with a database built from `chain`, keeping the original.

    Order is chosen so a crash at any point leaves a usable directory:

    1. the database is fully built and checkpointed at a temporary name (the JSON is untouched);
    2. the JSON is copied to `MIGRATION_BACKUP_FILE` (fsync, atomic rename);
    3. the temporary database is renamed over `chain.json`.

    A crash before (2) leaves the JSON at `chain.json`; a crash between (2) and (3) leaves the JSON
    plus its backup; a crash after (3) leaves the database plus the backup. No window exists in
    which `chain.json` is truncated or missing.
    """
    path = Path(path)
    marker = path.with_name(DB_MARKER_FILE)
    if marker.exists():
        raise StateVersionError(
            f"{path} is a legacy JSON state file, but this data directory held a state database "
            f"before (the marker {marker.name} exists). This is what restoring "
            f"{MIGRATION_BACKUP_FILE} -- or any older JSON state -- over the live database looks "
            "like, and migrating it would silently ROLL THE CHAIN BACK to the older ledger. "
            "Refusing. If that rollback is what you mean, remove "
            f"{marker.name} deliberately and start the node again; for a verified point-in-time "
            "restore use `python scripts/chain_tool.py restore` instead."
        )
    _archive_legacy_file(path)
    _create_database_file(path, chain)
    return {"migrated_from": "legacy-json", "backup": str(path.with_name(MIGRATION_BACKUP_FILE))}


# -------------------------------------------------------------- delta write
def _max_int(connection: sqlite3.Connection, sql: str) -> int:
    """`SELECT MAX(...)` from a rowid-indexed table: O(1), used to continue sequences."""
    row = connection.execute(sql).fetchone()
    return int(row[0])


def _ledger_counts_match(persisted: dict, chain: Chain, journal) -> bool:
    """Whether the persisted row counts plus the journal are the live ledger's counts.

    This is the guard that makes the incremental write safe. The writer never *assumes* the
    journal is complete: if a caller replaced `chain.outputs` wholesale (a checkpoint restore, a
    test forging a ledger), added to a mapping outside `_apply`, or a pruned record changed the
    pool, the arithmetic below no longer adds up and the caller falls back to a full reconcile.
    A wrong delta can therefore only cost a slow save, never a divergent ledger.
    """
    journal_counts = (
        len(journal.outputs),
        len(journal.tags),
        journal.pool_added - journal.pool_removed,
        journal.immature_added - journal.immature_removed,
        len(journal.treasury_added),
    )
    expected = (
        int(persisted.get("outputs", 0)) + journal_counts[0],
        int(persisted.get("spent_tags", 0)) + journal_counts[1],
        int(persisted.get("pool", 0)) + journal_counts[2],
        int(persisted.get("immature", 0)) + journal_counts[3],
        int(persisted.get("treasury", 0)) + journal_counts[4],
    )
    actual = (
        len(chain.outputs),
        len(chain.spent_tags),
        len(chain.pool),
        len(chain.immature),
        len(chain.treasury),
    )
    return expected == actual


def _mempool_differs(connection: sqlite3.Connection, chain: Chain) -> bool:
    stored = {bytes(row[0]) for row in connection.execute("SELECT id FROM mempool")}
    return stored != set(chain.mempool)


def _plan_write(connection: sqlite3.Connection, chain: Chain, meta: dict) -> str:
    """Choose the smallest write that turns the database into `chain`: noop/meta/delta/full.

    * **noop** -- the database already holds exactly this state. This is what makes a node's
      startup `_persist` free instead of a whole-state rewrite, which is half of S-1's win.
    * **meta** -- the ledger and blocks are unchanged but a scalar moved (the mempool, the storage
      mode, the counters). A few rows.
    * **delta** -- new blocks and/or their ledger journal, inside one transaction. The measured
      per-block path.
    * **full** -- the database and the chain disagree in a way the journal cannot explain (a
      different chain object, a reorg, a replaced mapping, a truncated tail): rewrite everything.
      O(chain), and correct.
    """
    persisted = _meta_json(meta, "counts", {}) or {}
    db_tip = _meta_int(meta, "tip_height", -1)
    db_tip_hash = meta.get("tip_hash", "")
    storage = _meta_json(meta, "storage", {}) or {}
    journal = chain._ledger_journal
    tip_hash = chain.tip.block_hash().hex() if chain.blocks else ""
    same_tip = db_tip == chain.height and db_tip_hash == tip_hash

    if same_tip and journal:
        # Entries are owed that the same-tip database cannot already contain in a consistent
        # way; reconcile the whole thing rather than guess at which of them are news.
        return "full"
    if db_tip > chain.height:
        # The in-memory chain is behind what is stored (a checkpoint restore, a rollback). The
        # old store would have written the whole file; reconciling is the equivalent.
        return "full"
    if db_tip >= 0 and chain.blocks[db_tip].block_hash().hex() != db_tip_hash:
        # The stored prefix is not this chain's prefix.
        return "full"
    # PLAN X-2 follow-up: the recorded genesis is a NETWORK identity, not a chain position. If it
    # disagrees with our block zero the database was written by a chain with a different seed,
    # genesis version, protocol version or allocation -- and returning "full" would reconcile by
    # rewriting it over the top, silently replacing one network's history with another's. Refuse and
    # name both hashes instead. The tip check above catches most of this; this one catches it by its
    # actual cause and says so.
    stored_genesis = meta.get("genesis_hash", "")
    if chain.blocks and stored_genesis:
        ours = chain.blocks[0].block_hash().hex()
        if stored_genesis != ours:
            raise StateVersionError(
                f"this database was written for genesis {stored_genesis} but this node's genesis is "
                f"{ours}. That is a DIFFERENT NETWORK (a different seed, genesis version, protocol "
                "version or allocation), not a chain this node can reconcile with, and rewriting it "
                "would replace one network's history with another's. Refusing to load. Compare "
                "against docs/GENESIS-HASH.md."
            )
    if not _ledger_counts_match(persisted, chain, journal):
        return "full"

    if same_tip:
        if chain.pruned_through > int(storage.get("pruned_through", -1)):
            return "delta"  # rows must be updated to drop bodies, not only the metadata
        dirty = (
            storage != storage_metadata(chain)
            or _meta_int(meta, "depth", 2) != int(chain.depth)
            or _meta_int(meta, "minted", 0) != int(chain.minted)
            or _meta_int(meta, "spent_atoms", 0) != int(chain.spent_atoms)
            or _meta_int(meta, "created_atoms", 0) != int(chain.created_atoms)
            or _meta_int(meta, "burned_atoms", 0) != int(chain.burned_atoms)
            or meta.get("genesis_allocations")
            != json.dumps(chain.allocations_wire(), sort_keys=True, separators=(",", ":"))
            or _mempool_differs(connection, chain)
        )
        return "meta" if dirty else "noop"
    return "delta"


def _write_delta(connection: sqlite3.Connection, chain: Chain, meta: dict) -> None:
    """Append one save's blocks and ledger journal in a single atomic transaction.

    The transaction is the crash-recovery boundary: `COMMIT` returns only after WAL and (with
    `synchronous=FULL`) the WAL commit record are durable. A process killed inside it leaves the
    previous tip; the journal is NOT cleared (`save_chain` clears it only after the commit), so
    the next save retries exactly the rows that were owed. There is no window in which half a
    block's ledger is durable.
    """
    journal = chain._ledger_journal
    db_tip = _meta_int(meta, "tip_height", -1)
    storage = _meta_json(meta, "storage", {}) or {}
    connection.execute("BEGIN IMMEDIATE")
    try:
        if chain.pruned_through > int(storage.get("pruned_through", -1)):
            # Bodies that fell out of the retention window since the last save. A block with no
            # transactions has no body to drop and keeps its ordinary record (PLAN S-5), hence
            # the `tx_count > 0` condition.
            connection.execute(
                "UPDATE blocks SET body = NULL, pruned = 1 "
                "WHERE height <= ? AND pruned = 0 AND tx_count > 0",
                (int(chain.pruned_through),),
            )
        start = db_tip + 1
        if len(chain.blocks) > start:
            for expected, block in enumerate(chain.blocks[start:], start=start):
                if block.height != expected:
                    raise StateVersionError(
                        f"the chain's blocks are not contiguous: height {block.height} where "
                        f"{expected} was expected; refusing to persist a broken history"
                    )
            _insert_blocks(connection, chain.blocks[start:], start=start)
        if journal.outputs:
            next_seq = _max_int(
                connection, "SELECT COALESCE(MAX(seq), 0) FROM outputs"
            )
            connection.executemany(
                _INSERT_OUTPUT,
                (
                    _output_row(identifier, note, next_seq + offset)
                    for offset, (identifier, note) in enumerate(journal.outputs, start=1)
                ),
            )
        if journal.tags:
            next_seq = _max_int(
                connection, "SELECT COALESCE(MAX(seq), 0) FROM spent_tags"
            )
            connection.executemany(
                "INSERT OR IGNORE INTO spent_tags(seq, tag) VALUES (?, ?)",
                (
                    (next_seq + offset, tag)
                    for offset, tag in enumerate(journal.tags, start=1)
                ),
            )
        if journal.pool_changes:
            next_position = _max_int(
                connection, "SELECT COALESCE(MAX(position), -1) FROM pool"
            )
            for added, key in journal.pool_changes:
                if added:
                    next_position += 1
                    connection.execute(
                        "INSERT INTO pool(position, key, reference) VALUES (?, ?, ?)",
                        (next_position, key_to_blob(key), ring_key_hash(key)),
                    )
                else:
                    connection.execute(
                        "DELETE FROM pool WHERE key = ?", (key_to_blob(key),)
                    )
        for added, payload in journal.immature_changes:
            if added:
                identifier, height = payload
                connection.execute(
                    "INSERT OR REPLACE INTO immature(id, height) VALUES (?, ?)",
                    (identifier, int(height)),
                )
            else:
                connection.execute("DELETE FROM immature WHERE id = ?", (payload,))
        if journal.treasury_added:
            connection.executemany(
                "INSERT OR REPLACE INTO treasury(height, amount) VALUES (?, ?)",
                ((int(height), int(amount)) for height, amount in journal.treasury_added),
            )
        _write_mempool_delta(connection, chain)
        _write_meta(connection, chain)
        connection.execute("COMMIT")
    except BaseException:
        _safe_rollback(connection)
        raise
    # Durable now: the delta may be forgotten. A failure before this point leaves it owed.
    journal.clear()


# ------------------------------------------------------------------- save
def save_chain(chain: Chain, data_dir: Path, *, policy: StoragePolicy | None = None) -> dict:
    """Persist the chain, applying this node's storage policy, and return its storage profile.

    The policy is resolved from ``RADIX_NODE_MODE``/``RADIX_PRUNE_DEPTH``, ``config.json`` or the
    explicit ``policy=`` argument when one is given. In pruned mode the bodies below the retention
    window are dropped **in memory as well as on disk**, so "pruned" means the same thing to an
    operator reading a profile and to the process that would otherwise hold every body for the
    life of the node.

    **The write is incremental (PLAN S-1).** The first save of a data directory writes the whole
    state; every save after it writes only the blocks and ledger rows that changed, in one SQLite
    transaction (`_write_delta`). A save with nothing to write is a no-op -- notably the rewrite
    `Node.__init__` performs immediately after loading, which used to re-serialise the entire
    chain on every startup. The caller must not mutate `chain` while this call runs (the node
    serialises its own transitions; `_SAVE_LOCK` serialises saves).

    Raises `OSError` (with `ENOSPC` for a full disk) if the commit cannot be made; the on-disk
    tip remains the previous committed one and the chain's journal keeps the delta for the retry.
    Returns the same dict `/api/status` should carry (see `storage_profile`).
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

    data_dir = Path(data_dir)
    path = data_dir / STATE_FILE
    with _SAVE_LOCK:
        try:
            if not path.exists():
                _create_database_file(path, chain)
            else:
                kind = state_file_format(path)
                if kind == "legacy-json":
                    _migrate_json_file_to_database(path, chain)
                else:
                    connection = _open_state_database(path)
                    try:
                        meta = _read_meta(connection, path)
                        _validate_schema(meta, path)
                        plan = _plan_write(connection, chain, meta)
                        if plan == "full":
                            _write_full(connection, chain)
                        elif plan == "delta":
                            _write_delta(connection, chain, meta)
                        elif plan == "meta":
                            connection.execute("BEGIN IMMEDIATE")
                            try:
                                _write_mempool_delta(connection, chain)
                                _write_meta(connection, chain)
                                connection.execute("COMMIT")
                            except BaseException:
                                _safe_rollback(connection)
                                raise
                        # "noop": the database already holds exactly this state.
                    finally:
                        connection.close()
        except sqlite3.Error as error:
            raise _translate_database_error(error, path) from error

    # Every write path above either committed the journal or replaced the database with the chain
    # it describes; a failure raised before this point left the delta owed for the retry.
    chain._ledger_journal.clear()
    if not _database_marker_exists(path):
        _write_database_marker(path)
    profile = storage_profile(chain, path)
    profile["state_format"] = "sqlite-wal"
    profile["state_wal_bytes"] = _sidecar_bytes(path, "-wal")
    profile["state_bytes_total"] = (profile.get("state_file_bytes") or 0) + profile[
        "state_wal_bytes"
    ]
    return profile


# ------------------------------------------------------------ read-only queries
class StateStore:
    """Queries against the state database that do **not** load the ledger.

    `load_chain` exists because `Chain` is an in-memory object and the node needs the whole ledger
    to validate. That is not the only question a store is asked: "what is the tip?", "where is
    block N?", "is this output id present?" are row lookups, and answering one of them must not
    materialise every output, every block body and a save document. This class is that interface:
    `info()` reads only the `meta` table, `block(n)` one row, `output(id)` one row.
    `load_chain()` is available here too when a caller does want the whole ledger.

    A `StateStore` is a context manager; it holds one connection and no cached ledger.
    """

    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / STATE_FILE
        self._connection: sqlite3.Connection | None = None
        self._meta: dict | None = None

    # -- lifecycle ----------------------------------------------------------
    def open(self) -> "StateStore":
        if not self.path.exists():
            raise FileNotFoundError(
                errno.ENOENT, f"no chain state at {self.path}", str(self.path)
            )
        kind = state_file_format(self.path)
        if kind != "sqlite":
            raise StateVersionError(
                f"{self.path} is a legacy JSON state file, not the state database. "
                "`load_chain` migrates it (losslessly, keeping the original as "
                f"{MIGRATION_BACKUP_FILE}); call that first."
            )
        self._connection = _open_state_database(self.path)
        try:
            self._meta = _read_meta(self._connection, self.path)
            _validate_schema(self._meta, self.path)
        except BaseException:
            self._connection.close()
            self._connection = None
            self._meta = None
            raise
        return self

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
            self._meta = None

    def __enter__(self) -> "StateStore":
        return self.open()

    def __exit__(self, *exception) -> None:
        self.close()

    @property
    def connection(self) -> sqlite3.Connection:
        if self._connection is None or self._meta is None:
            raise RuntimeError(
                "this StateStore is not open; use `with open_store(data_dir) as store:`"
            )
        return self._connection

    @property
    def meta(self) -> dict:
        if self._meta is None:
            raise RuntimeError("this StateStore is not open")
        return self._meta

    # -- O(1)/O(query) reads ------------------------------------------------
    def info(self) -> dict:
        """What the database says about itself, from the `meta` table only."""
        meta = self.meta
        return {
            "path": str(self.path),
            "format": "state-database-wal",
            "bytes": self.path.stat().st_size,
            "wal_bytes": _sidecar_bytes(self.path, "-wal"),
            "schema_version": _meta_int(meta, "schema_version"),
            "state_version": STATE_VERSION,
            "sqlite_version": sqlite3.sqlite_version,
            "journal_mode": self.connection.execute("PRAGMA journal_mode").fetchone()[0],
            "height": _meta_int(meta, "tip_height", -1),
            "tip": meta.get("tip_hash", ""),
            "genesis": meta.get("genesis_hash", ""),
            "depth": _meta_int(meta, "depth", 2),
            "counts": _meta_json(meta, "counts", {}) or {},
            "storage": _meta_json(meta, "storage", {}) or {},
            "minted": _meta_int(meta, "minted", 0),
            "spent_atoms": _meta_int(meta, "spent_atoms", 0),
            "created_atoms": _meta_int(meta, "created_atoms", 0),
            "burned_atoms": _meta_int(meta, "burned_atoms", 0),
        }

    def counters(self) -> dict:
        meta = self.meta
        return {
            "minted": _meta_int(meta, "minted", 0),
            "spent_atoms": _meta_int(meta, "spent_atoms", 0),
            "created_atoms": _meta_int(meta, "created_atoms", 0),
            "burned_atoms": _meta_int(meta, "burned_atoms", 0),
        }

    def storage(self) -> dict:
        return _meta_json(self.meta, "storage", {}) or {}

    def counts(self) -> dict:
        return _meta_json(self.meta, "counts", {}) or {}

    @property
    def height(self) -> int:
        return _meta_int(self.meta, "tip_height", -1)

    @property
    def tip_hash(self) -> bytes | None:
        text = self.meta.get("tip_hash", "")
        return bytes.fromhex(text) if text else None

    def header(self, height: int) -> dict:
        """One block's header fields, without decoding its transaction body."""
        row = self.connection.execute(
            "SELECT height, version, hash, previous, anchor, nonce, timestamp, target, "
            "coinbase, state_root, tx_root, pruned, tx_count FROM blocks WHERE height = ?",
            (int(height),),
        ).fetchone()
        if row is None:
            raise KeyError(f"the state database holds no block at height {height}")
        (
            block_height,
            version,
            block_hash,
            previous,
            anchor,
            nonce,
            timestamp,
            target,
            coinbase,
            state_root,
            tx_root,
            pruned,
            tx_count,
        ) = row
        return {
            "height": int(block_height),
            "version": int(version),
            "hash": bytes(block_hash).hex(),
            "previous": bytes(previous).hex(),
            "anchor": bytes(anchor).hex(),
            "nonce": int(nonce),
            "timestamp": int(timestamp),
            "target": int.from_bytes(bytes(target), "little"),
            "coinbase": bytes(coinbase).hex(),
            "state_root": bytes(state_root).hex(),
            "tx_root": bytes(tx_root).hex(),
            "pruned": bool(pruned),
            "transactions": int(tx_count),
        }

    def block(self, height: int) -> Block:
        """One decoded block: O(its body), not O(chain)."""
        row = self.connection.execute(
            "SELECT height, version, hash, previous, anchor, nonce, timestamp, target, "
            "coinbase, state_root, tx_root, pruned, tx_count, body FROM blocks WHERE height = ?",
            (int(height),),
        ).fetchone()
        if row is None:
            raise KeyError(f"the state database holds no block at height {height}")
        return _block_from_row(row)[0]

    def iter_blocks(self, start: int = 0, stop: int | None = None):
        """Stream decoded blocks in height order without materialising the list."""
        if stop is None:
            cursor = self.connection.execute(
                "SELECT height, version, hash, previous, anchor, nonce, timestamp, target, "
                "coinbase, state_root, tx_root, pruned, tx_count, body FROM blocks "
                "WHERE height >= ? ORDER BY height",
                (int(start),),
            )
        else:
            cursor = self.connection.execute(
                "SELECT height, version, hash, previous, anchor, nonce, timestamp, target, "
                "coinbase, state_root, tx_root, pruned, tx_count, body FROM blocks "
                "WHERE height >= ? AND height < ? ORDER BY height",
                (int(start), int(stop)),
            )
        for row in cursor:
            yield _block_from_row(row)[0]

    def output(self, identifier: bytes) -> Output | None:
        """One note by id, or None. O(1) via the primary-key index."""
        row = self.connection.execute(
            "SELECT id, key, value, hint FROM outputs WHERE id = ?",
            (bytes(identifier),),
        ).fetchone()
        if row is None:
            return None
        return _output_from_row((0, *row))[1]

    def has_tag(self, tag: bytes) -> bool:
        row = self.connection.execute(
            "SELECT 1 FROM spent_tags WHERE tag = ? LIMIT 1", (bytes(tag),)
        ).fetchone()
        return row is not None

    def load_chain(self, parameters=None, verify=None) -> Chain:
        """Reconstruct the whole chain. The expensive call, kept for callers that need it."""
        if parameters is None:
            from . import params as P

            parameters = P.parameters()
        return _load_chain_database(self.path, parameters, verify)


def open_store(data_dir) -> StateStore:
    """A `StateStore` for `data_dir` (not opened; use it as a context manager)."""
    return StateStore(data_dir)


# ------------------------------------------------------- verification & tools
def _chain_problems(chain: Chain) -> list[str]:
    """The consistency properties an operator's `check` asks about, for a loaded chain."""
    problems: list[str] = []
    previous = None
    for block in chain.blocks:
        if previous is not None and block.previous != previous:
            problems.append(
                f"block {block.height} does not link to its predecessor's hash"
            )
            break
        previous = block.block_hash()
    report = chain.total_supply()
    if not report["consistent"]:
        problems.append(
            "the ledger does not balance: notes_ever "
            f"{report['notes_ever']} + treasury {report['treasury']} + burned "
            f"{report['burned']} - spent {report['spent']} != genesis {report['genesis']} + "
            f"minted {report['minted']}"
        )
    try:
        chain.assert_conservation()
    except ValueError as error:
        problems.append(str(error))
    if chain.blocks and chain.tip.state_root:
        if chain.tip.state_root != chain.state_root():
            problems.append(
                "the tip's committed state root does not match the ledger it produces"
            )
    return problems


def _json_problems(path: Path, parameters) -> tuple[list[str], Chain | None]:
    try:
        payload = read_json(path)
        if payload is None:
            return [f"no chain state at {path}"], None
        chain = chain_from_dict(migrate(payload), parameters, None)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        # A malformed document can fail in any of these ways (a missing key is a `KeyError`, a
        # wrong-shaped list an `IndexError`); a verification tool's job is to report that, not to
        # raise it at the operator.
        return [f"the state file does not load: {type(error).__name__}: {error}"], None
    return _chain_problems(chain), chain


def _database_problems(path: Path, parameters) -> tuple[list[str], Chain | None]:
    """Load the database and check every property the old whole-file tool checked, plus the
    per-block hash/root rows it could not check before (they were not stored separately)."""
    problems: list[str] = []
    try:
        connection = _open_state_database(path)
    except StateVersionError as error:
        return [str(error)], None
    try:
        try:
            meta = _read_meta(connection, path)
            _validate_schema(meta, path)
        except StateVersionError as error:
            return [str(error)], None
        try:
            rows = connection.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.DatabaseError as error:
            return [f"SQLite's integrity check failed: {error}"], None
        for row in rows:
            text = str(row[0])
            if text != "ok":
                problems.append(f"SQLite integrity_check: {text}")
        try:
            chain = _load_chain_database(path, parameters, None)
        except (StateVersionError, ChainError) as error:
            return problems + [str(error)], None
        counts = _meta_json(meta, "counts", {}) or {}
        actual = {
            "blocks": len(chain.blocks),
            "outputs": len(chain.outputs),
            "spent_tags": len(chain.spent_tags),
            "pool": len(chain.pool),
            "immature": len(chain.immature),
            "treasury": len(chain.treasury),
            "mempool": len(chain.mempool),
        }
        for key, value in actual.items():
            if int(counts.get(key, -1)) != value:
                problems.append(
                    f"the metadata records {counts.get(key)!r} {key} but the database carries "
                    f"{value}"
                )
        stored = {
            int(height): (bytes(block_hash), bytes(tx_root), int(pruned))
            for height, block_hash, tx_root, pruned in connection.execute(
                "SELECT height, hash, tx_root, pruned FROM blocks ORDER BY height"
            )
        }
        for block in chain.blocks:
            recorded = stored.get(block.height)
            if recorded is None:
                continue  # `_load_chain_database` has already refused a gap
            computed = block.block_hash()
            if computed != recorded[0]:
                problems.append(
                    f"block {block.height} hashes to {computed.hex()[:16]}... but the database "
                    f"records {recorded[0].hex()[:16]}..."
                )
            computed_root = block.transaction_root()
            if computed_root != recorded[1]:
                problems.append(
                    f"block {block.height}'s transaction root does not match the root stored "
                    "for it"
                )
            if block.bodies_pruned != bool(recorded[2]):
                problems.append(
                    f"block {block.height}'s pruned flag disagrees with its record"
                )
        problems.extend(_chain_problems(chain))
        return problems, chain
    finally:
        connection.close()


def state_info(data_dir) -> dict:
    """Describe what is at the state path, without loading the ledger.

    The format line is the one an operator needs: since PLAN S-1 the file called `chain.json` is
    a SQLite database, and `chain_tool check` prints that rather than leaving them to discover it
    with `file(1)`. A `legacy-json-document` answer means this build will migrate the file on the
    next start (or on `load_chain`).
    """
    path = Path(data_dir) / STATE_FILE
    info: dict = {
        "path": str(path),
        "exists": path.exists(),
        "format": "missing",
        "bytes": None,
        "migration_backup": path.with_name(MIGRATION_BACKUP_FILE).exists(),
        "database_marker": path.with_name(DB_MARKER_FILE).exists(),
    }
    if not path.exists():
        return info
    info["bytes"] = path.stat().st_size
    kind = state_file_format(path)
    if kind != "sqlite":
        info["format"] = "legacy-json-document"
        try:
            payload = read_json(path)
        except (OSError, ValueError):
            payload = None
        info["state_version"] = (
            payload.get("version") if isinstance(payload, dict) else None
        )
        info["this_build_understands"] = STATE_VERSION
        return info
    info["format"] = "state-database-wal"
    info["database_marker"] = _database_marker_exists(path)
    info["wal_bytes"] = _sidecar_bytes(path, "-wal")
    info["shm_bytes"] = _sidecar_bytes(path, "-shm")
    connection = _open_state_database(path)
    try:
        meta = _read_meta(connection, path)
        _validate_schema(meta, path)
        info.update(
            {
                "schema_version": _meta_int(meta, "schema_version"),
                "state_version": STATE_VERSION,
                "sqlite_version": sqlite3.sqlite_version,
                "height": _meta_int(meta, "tip_height", -1),
                "tip": meta.get("tip_hash", ""),
                "counts": _meta_json(meta, "counts", {}) or {},
                "storage": _meta_json(meta, "storage", {}) or {},
                "journal_mode": connection.execute("PRAGMA journal_mode").fetchone()[0],
                "user_version": int(connection.execute("PRAGMA user_version").fetchone()[0]),
            }
        )
    finally:
        connection.close()
    return info


def check_state(data_dir, parameters=None) -> dict:
    """Verify a data directory and return a report; what `chain_tool check` is built on.

    `ok` is the verdict; `problems` says exactly what is wrong (and is empty when `ok`); `chain`
    is the loaded chain for the caller to print/act on; `info` is `state_info`.
    """
    from . import params as P

    parameters = parameters or P.parameters()
    path = Path(data_dir) / STATE_FILE
    report: dict = {
        "ok": False,
        "problems": [],
        "chain": None,
        "info": {"path": str(path), "exists": path.exists(), "format": "missing"},
        "migration_backup": str(path.with_name(MIGRATION_BACKUP_FILE)),
    }
    if not path.exists():
        report["problems"].append(f"no chain state at {path}")
        return report
    try:
        report["info"] = state_info(data_dir)
    except (OSError, ValueError) as error:
        # The file exists but cannot even be described (corrupt header, foreign database): that is
        # the problem, and it must be reported rather than raised through an operator tool.
        report["problems"].append(str(error))
        return report
    if state_file_format(path) == "sqlite":
        problems, chain = _database_problems(path, parameters)
    else:
        problems, chain = _json_problems(path, parameters)
    report["problems"] = problems
    report["chain"] = chain
    report["ok"] = not problems
    return report


def _digest(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            block = stream.read(1 << 20)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _stage_copy(source: Path, destination_dir: Path, *, prefix: str) -> Path:
    """Copy `source` to a fsynced temporary file in `destination_dir` and return its path."""
    handle, temporary = tempfile.mkstemp(dir=destination_dir, prefix=prefix)
    os.close(handle)
    temporary = Path(temporary)
    try:
        with Path(source).open("rb") as reader, temporary.open("wb") as writer:
            while True:
                block = reader.read(1 << 20)
                if not block:
                    break
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
        return temporary
    except BaseException:
        if temporary.exists():
            temporary.unlink()
        raise


def _verify_snapshot(snapshot: Path, parameters) -> list[str]:
    if state_file_format(snapshot) == "sqlite":
        problems, _chain = _database_problems(snapshot, parameters)
    else:
        problems, _chain = _json_problems(snapshot, parameters)
    return problems


def backup_state(data_dir, destination) -> dict:
    """Make a **verified** snapshot of the state: refuse a corrupt source, verify the copy.

    A backup is the artefact an operator trusts when everything else failed, so a copy of a corrupt
    ledger is worse than no backup: it gets restored precisely because it was made carefully. The
    source is verified first (`check_state`); the copy is then made with SQLite's online-backup
    API (which produces one self-contained file including the WAL's committed pages) and the
    *copy* is verified again before it is atomically renamed into place. A legacy JSON state file
    is copied byte-for-byte after the same verification, so a snapshot of either era still
    restores on this build.
    """
    from . import params as P

    parameters = P.parameters()
    path = Path(data_dir) / STATE_FILE
    if not path.exists():
        raise FileNotFoundError(errno.ENOENT, f"no chain state at {path}")
    destination = Path(destination)
    ensure_private_directory(destination.parent)
    kind = state_file_format(path)

    source_problems = _verify_snapshot(path, parameters)
    if source_problems:
        raise StateVersionError(
            "refusing to back up a state directory that does not pass verification: "
            + "; ".join(source_problems[:4])
        )

    if kind == "sqlite":
        handle, temporary = tempfile.mkstemp(
            dir=destination.parent, prefix=".tmp-snapshot-", suffix=".db"
        )
        os.close(handle)
        temporary = Path(temporary)
        try:
            source = _open_state_database(path)
            try:
                target = sqlite3.connect(str(temporary), isolation_level=None)
                try:
                    source.backup(target)
                finally:
                    target.close()
            finally:
                source.close()
            copy_problems = _verify_snapshot(temporary, parameters)
            if copy_problems:
                raise OSError(
                    errno.EIO,
                    "the snapshot copy does not verify: " + "; ".join(copy_problems[:4]),
                )
            _fsync_file(temporary)
            os.replace(temporary, destination)
        except BaseException:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass
            raise
    else:
        temporary = _stage_copy(path, destination.parent, prefix=".tmp-snapshot-")
        try:
            copy_problems = _verify_snapshot(temporary, parameters)
            if copy_problems:
                raise OSError(
                    errno.EIO,
                    "the snapshot copy does not verify: " + "; ".join(copy_problems[:4]),
                )
            os.replace(temporary, destination)
        except BaseException:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass
            raise

    return {
        "destination": str(destination),
        "bytes": destination.stat().st_size,
        "sha256": _digest(destination),
        "format": "state-database" if kind == "sqlite" else "legacy-json-document",
    }


def install_snapshot(data_dir, snapshot) -> dict:
    """Verify a snapshot in staging, then install it atomically over the live state.

    The ordering is the point: a restore that copies first and validates second can leave an
    operator with neither the old ledger nor a working one. The snapshot is verified, copied to a
    fsynced temporary file **inside the data directory**, verified again, and only then renamed
    over `STATE_FILE` -- with the previous database's WAL sidecars removed first, so SQLite never
    sees a WAL belonging to a different file.
    """
    from . import params as P

    parameters = P.parameters()
    snapshot = Path(snapshot)
    if not snapshot.exists():
        raise FileNotFoundError(errno.ENOENT, f"no snapshot at {snapshot}")
    problems = _verify_snapshot(snapshot, parameters)
    if problems:
        raise StateVersionError(
            "refusing to restore a snapshot that does not pass verification: "
            + "; ".join(problems[:4])
        )
    data_dir = Path(data_dir)
    ensure_private_directory(data_dir)
    destination = data_dir / STATE_FILE
    temporary = _stage_copy(snapshot, data_dir, prefix=".tmp-restore-")
    try:
        copy_problems = _verify_snapshot(temporary, parameters)
        if copy_problems:
            raise OSError(
                errno.EIO,
                "the staged restore copy does not verify: " + "; ".join(copy_problems[:4]),
            )
        for suffix in ("-wal", "-shm"):
            sidecar = destination.with_name(destination.name + suffix)
            if sidecar.exists():
                sidecar.unlink()
        os.replace(temporary, destination)
    except BaseException:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass
        raise
    installed_database = state_file_format(destination) == "sqlite"
    if installed_database:
        _write_database_marker(destination)
    else:
        # The operator explicitly restored a legacy JSON snapshot over the live state: clearing the
        # marker is what lets the node migrate it on the next start (the restore itself is the
        # deliberate act the marker protects against).
        marker = destination.with_name(DB_MARKER_FILE)
        if marker.exists():
            marker.unlink()
    return {
        "restored": str(destination),
        "bytes": destination.stat().st_size,
        "sha256": _digest(destination),
        "format": "state-database-wal" if installed_database else "legacy-json-document",
    }


# ------------------------------------------------------------------- load
def _load_chain_database(path: Path, parameters, verify) -> Chain:
    """Reconstruct a `Chain` from the state database, refusing a corrupt or inconsistent one.

    The rows are streamed (`fetchmany` batches), not fetched as one list: at a year's size a list
    of every block row and its body would be a second copy of the state, which is exactly the
    memory multiplier S-1 removes. The ledger rows are decoded straight into the objects the chain
    holds -- no intermediate document, no whole-file text, no save-side copy.
    """
    path = Path(path)
    connection = _open_state_database(path)
    try:
        meta = _read_meta(connection, path)
        _validate_schema(meta, path)

        chain = Chain(
            parameters=parameters,
            depth=_meta_int(meta, "depth", 2),
            verify=verify,
        )
        storage = _meta_json(meta, "storage", {}) or {}
        mode = storage.get("mode", ARCHIVAL)
        if mode not in STORAGE_MODES:
            raise StateVersionError(
                f"the state database records storage mode {mode!r}, which this build does not "
                f"know; expected one of {sorted(STORAGE_MODES)}"
            )
        try:
            prune_depth = int(storage.get("prune_depth", 0) or 0)
            pruned_through = int(storage.get("pruned_through", -1))
            stored_pruned_count = int(storage.get("bodies_pruned", 0) or 0)
        except (TypeError, ValueError) as error:
            raise StateVersionError(
                f"the state database's storage metadata is malformed: {error}"
            ) from None

        blocks: list[Block] = []
        pruned_heights: list[int] = []
        cursor = connection.execute(
            "SELECT height, version, hash, previous, anchor, nonce, timestamp, target, "
            "coinbase, state_root, tx_root, pruned, tx_count, body FROM blocks ORDER BY height"
        )
        while True:
            rows = cursor.fetchmany(512)
            if not rows:
                break
            for row in rows:
                block, _stored_hash = _block_from_row(row)
                if block.height != len(blocks):
                    raise StateVersionError(
                        f"the state database has a block at height {block.height} where height "
                        f"{len(blocks)} was expected; the file is corrupt"
                    )
                # The `previous` link is deliberately NOT verified here. The loader trusts its own
                # file (module docstring) and a pre-v2 migration legitimately changes header
                # hashes (the v1->v2 step fills fields that were not written, so the hashes are
                # not reproducible under the current formula). Refusing a broken link would kill
                # the migration path the version machinery exists for. `chain_tool check` verifies
                # the link chain instead, and the node's committed-state-root check covers the
                # ledger. A pruned record's own hash IS checked in `_block_from_row`, because there
                # the hash is the only binding a dropped body has.
                if block.bodies_pruned:
                    pruned_heights.append(block.height)
                blocks.append(block)
        chain.blocks = blocks

        outputs: dict[bytes, Output] = {}
        cursor = connection.execute(
            "SELECT id, key, value, hint FROM outputs ORDER BY seq"
        )
        while True:
            rows = cursor.fetchmany(1024)
            if not rows:
                break
            for row in rows:
                identifier, note = _output_from_row((0, *row))
                outputs[identifier] = note
        chain.outputs = outputs
        chain.spent_tags = {
            bytes(row[0]) for row in connection.execute("SELECT tag FROM spent_tags")
        }
        pool_cursor = connection.execute(
            "SELECT key, reference FROM pool ORDER BY position"
        )
        while True:
            rows = pool_cursor.fetchmany(256)
            if not rows:
                break
            for key_blob, reference in rows:
                key = key_from_blob(bytes(key_blob))
                if key not in chain.pool:
                    chain.pool.append(key, bytes(reference))
        chain.immature = {
            bytes(identifier): int(height)
            for identifier, height in connection.execute("SELECT id, height FROM immature")
        }
        chain.treasury = {
            int(height): int(amount)
            for height, amount in connection.execute("SELECT height, amount FROM treasury")
        }
        chain.minted = _meta_int(meta, "minted", 0)
        chain.spent_atoms = _meta_int(meta, "spent_atoms", 0)
        chain.created_atoms = _meta_int(meta, "created_atoms", 0)
        chain.burned_atoms = _meta_int(meta, "burned_atoms", 0)
        allocations = _meta_json(meta, "genesis_allocations", [])
        if allocations:
            chain.genesis_allocations = Chain.allocations_from_wire(allocations)
        mempool_cursor = connection.execute("SELECT id, payload FROM mempool")
        chain.mempool = {}
        for identifier, payload_blob in mempool_cursor:
            payload = _decode_json(bytes(payload_blob))
            chain.mempool[bytes(identifier)] = payload
            for tag in payload_tags(payload):
                chain.pending_tags.add(tag)

        # The storage metadata must describe the rows that are actually here (PLAN S-5). The
        # same three contradictions the JSON loader refuses are refused here, by name.
        if stored_pruned_count != len(pruned_heights):
            raise StateVersionError(
                f"the storage metadata says {stored_pruned_count} block bod(y/ies) were pruned, "
                f"but the database carries {len(pruned_heights)} pruned record(s); the file is "
                "corrupt"
            )
        if pruned_heights and max(pruned_heights) > pruned_through:
            raise StateVersionError(
                f"a pruned record sits at height {max(pruned_heights)}, above the horizon "
                f"{pruned_through} the database records; the file is corrupt"
            )
        if mode == ARCHIVAL and pruned_heights:
            raise StateVersionError(
                "the state database says it is archival but carries pruned body records; the "
                "file is corrupt. Refusing rather than loading a chain that cannot serve what it "
                "claims"
            )
        if mode == PRUNED and pruned_heights and prune_depth < 1:
            raise StateVersionError(
                f"the state database says it is pruned with pruned bodies but records a prune "
                f"depth of {prune_depth}; the file is corrupt"
            )
        if pruned_heights and max(pruned_heights) == chain.blocks[-1].height:
            raise StateVersionError(
                "the tip block's own body is pruned, but a pruned node always keeps the tip (a "
                "checkpoint snapshot serialises it); the file is corrupt"
            )
        chain.storage_mode = mode
        chain.prune_depth = prune_depth
        chain.pruned_through = pruned_through if pruned_heights else -1
        chain.pruned_bodies = len(pruned_heights)

        # The tip hash the database records must be the last block it carries: a database whose
        # metadata and rows disagree is how a state root check would quietly compare the wrong
        # things later.
        recorded_tip = meta.get("tip_hash", "")
        actual_tip = chain.blocks[-1].block_hash().hex() if chain.blocks else ""
        if recorded_tip != actual_tip:
            raise StateVersionError(
                f"the state database records tip {recorded_tip[:16]}... but its last block hashes "
                f"to {actual_tip[:16]}...; the file is corrupt"
            )
        return chain
    except sqlite3.DatabaseError as error:
        raise StateVersionError(
            f"the state database at {path} could not be read ({error}); it is corrupt, truncated, "
            "or not a state database. Move it aside and restore a backup."
        ) from None
    finally:
        connection.close()


def _load_chain_json(data_dir: Path, path: Path, parameters, verify) -> Chain | None:
    """Read a v8-or-older JSON state file, migrate it, and rewrite it as the database."""
    try:
        payload = read_json(path)
    except (ValueError, UnicodeDecodeError) as error:
        raise StateVersionError(
            f"{path} is neither a state database nor valid JSON ({error}). A truncated or "
            "half-written file looks like this; restore from a backup rather than deleting it."
        ) from None
    if payload is None:
        return None
    if not isinstance(payload, dict):
        raise StateVersionError(f"{path} does not contain a JSON object; the state is corrupt")
    migrated = migrate(payload)
    chain = chain_from_dict(migrated, parameters, verify)

    # A migration that cannot persist is not a load failure: the in-memory chain is correct, the
    # JSON file is untouched, and the next start retries. This preserves the long-standing
    # behaviour for a read-only or full data directory.
    try:
        _migrate_json_file_to_database(path, chain)
    except OSError:
        pass
    return chain


def load_chain(data_dir: Path, parameters, verify) -> Chain | None:
    """Load the chain, migrating an older database forward and writing the result back.

    The format is sniffed from the file's first bytes (`state_file_format`): a SQLite database is
    opened and read, a v8-or-older `chain.json` is decoded, migrated to the current state version
    where the chain it describes is still reproducible, rewritten as the database and preserved as
    `MIGRATION_BACKUP_FILE`. Since D13 a legacy document that contains a chain is **refused by
    name** (its version-1 blocks are not reproducible under version 2), so the migration path now
    only carries chainless/export documents forward. The write-back is crash-safe
    (`_migrate_json_file_to_database`): an interrupted migration leaves the ORIGINAL file intact
    rather than a truncated one. If the write-back fails for any reason the load still succeeds,
    because the migration is idempotent and will be retried on the next start.
    """
    data_dir = Path(data_dir)
    path = data_dir / STATE_FILE
    if not path.exists():
        return None
    if state_file_format(path) == "sqlite":
        return _load_chain_database(path, parameters, verify)
    return _load_chain_json(data_dir, path, parameters, verify)


def serialise_chain(chain: Chain) -> str:
    """The v8-compatible JSON document for `chain`, as text.

    Kept for export, for the migration format and for the S-1 measurement's "before" side. It is
    **not** what the node writes; `save_chain` writes the database.
    """
    return json.dumps(chain_to_dict(chain), indent=1, sort_keys=True)


def load_chain_document(data_dir: Path, parameters, verify) -> Chain | None:
    """Read the legacy JSON document directly, without migrating or touching the database.

    For measurement and for `chain_tool`'s JSON-era branch: this is the exact v8 load path
    (`read_json` -> `migrate` -> `chain_from_dict`), so the S-1 experiment can time the old
    startup against the new one in the same process.
    """
    path = Path(data_dir) / STATE_FILE
    payload = read_json(path)
    if payload is None:
        return None
    return chain_from_dict(migrate(payload), parameters, verify)


def save_chain_document(
    chain: Chain, data_dir: Path, *, policy: StoragePolicy | None = None
) -> dict:
    """The v8 whole-document writer, retained for measurement, export and the "before" profile.

    This rewrites the entire state as JSON -- the defect PLAN S-1 removes -- so it must never be
    pointed at a directory that holds a state database. It refuses to overwrite one: the legacy
    encoding is not a fallback path, it is evidence.
    """
    data_dir = Path(data_dir)
    path = data_dir / STATE_FILE
    if path.exists() and state_file_format(path) == "sqlite":
        raise StateVersionError(
            f"refusing to overwrite the state database at {path} with the legacy JSON document; "
            "save via the database store (save_chain), or write the document to a different "
            "directory"
        )
    requested = policy if policy is not None else resolve_storage_policy(data_dir)
    effective = _effective_policy(chain, requested)
    if effective.mode == PRUNED:
        chain.prune_bodies(effective.prune_depth)
    else:
        chain.storage_mode = ARCHIVAL
        chain.prune_depth = 0
    write_json(path, chain_to_dict(chain))
    return storage_profile(chain, path)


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
