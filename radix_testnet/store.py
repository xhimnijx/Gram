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
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output

from .chain import GENESIS_TARGET, Block, Chain, output_id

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
STATE_VERSION = 6


class StateVersionError(ValueError):
    """The on-disk state cannot be loaded by this build.

    A `ValueError` subclass so existing handlers keep working, but a distinct type because
    "this database is newer than the node" and "this file is malformed" are different problems
    with different remedies, and a caller may want to tell them apart.
    """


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


def chain_to_dict(chain: Chain) -> dict:
    return {
        "version": STATE_VERSION,
        "depth": chain.depth,
        "blocks": [
            {
                "height": block.height,
                "previous": block.previous.hex(),
                "anchor": block.anchor.hex(),
                "transactions": list(block.transactions),
                "nonce": block.nonce,
                "timestamp": block.timestamp,
                # Target and coinbase are header fields. Omitting them reset the difficulty
                # history and blanked every miner's reward address on restart, so a node
                # recomputed a different next_target and rejected valid peer blocks.
                "target": block.target,
                "coinbase": block.coinbase.hex(),
                "state_root": block.state_root.hex(),
            }
            for block in chain.blocks
        ],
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


def chain_from_dict(payload: dict, parameters, verify) -> Chain:
    if payload.get("version") != STATE_VERSION:
        raise StateVersionError(
            f"chain state is version {payload.get('version')!r}, not {STATE_VERSION}; "
            "it must be migrated before it can be loaded"
        )
    chain = Chain(parameters=parameters, depth=int(payload.get("depth", 2)), verify=verify)
    for entry in payload["blocks"]:
        chain.blocks.append(
            Block(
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
        )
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


def save_chain(chain: Chain, data_dir: Path) -> None:
    write_json(data_dir / STATE_FILE, chain_to_dict(chain))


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
