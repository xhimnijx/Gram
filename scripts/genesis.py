"""X-2: reproducible genesis generation, published-record checking, and a local identity preflight.

**What this is for.** Block zero is the network's identity: every node derives it from constants and
never receives it from a peer. That only works if a published hash can be reproduced, and if a
change to it is visible rather than silent. D13 (the difficulty time-warp fix) bumped
`PROTOCOL_VERSION` to 2, and the protocol version is header field 0, so **every block hashes
differently, genesis included**. A genesis hash that changes without a record saying so is worse
than no publication at all; this tool exists so the change is detected by `check` and explained by
`history` instead of being noticed on a peer.

Subcommands:

    generate    derive the genesis from this checkout and emit the serialised block and its hash.
                Takes the documented inputs: network, protocol version, genesis version and
                allocation (or the seed it is derived from). Deterministic: same inputs, same bytes.
    check       derive, compare with `docs/GENESIS-HASH.md`, and (optionally) with an operator's
                expected hash. A mismatch prints the published hash as SUPERSEDED with the input
                difference that explains it, and exits 1. This is the gate CI and an operator run.
    history     recompute every superseded genesis hash from the current tree and compare each with
                the published history. The history is evidence only if it reproduces.
    preflight   load a node data directory (or derive a fresh genesis) and refuse if block zero is
                not the expected hash. This is the LOCAL half of the identity check; the peer
                handshake already refuses a peer on a different genesis.

The in-node startup check is a small `radix_testnet/node.py` patch recorded in
`docs/GENESIS-HASH.md` section "Operator startup check". It is not applied here: PLAN X-2's write
scope excludes `radix_testnet/`. Until it is applied, `preflight` is the runnable local check.

Usage:
    python scripts/genesis.py                      # same as `check`
    python scripts/genesis.py generate --json
    python scripts/genesis.py check --record docs/GENESIS-HASH.md
    python scripts/genesis.py check --expect <64-hex>
    python scripts/genesis.py history
    python scripts/genesis.py preflight --data-dir <dir> [--expect <64-hex>]

Exit codes: 0 ok, 1 a mismatch/refusal (the check failed), 2 the tool could not run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402

RECORD_PATH = ROOT / "docs" / "GENESIS-HASH.md"
RECORD_NAME = "radix-genesis-hash"
RECORD_VERSION = 1

#: PLAN X-2: the environment variable the in-node startup check reads (see the recorded patch in
#: `docs/GENESIS-HASH.md`). Spelled once so the tool, the test and the patch cannot drift.
EXPECTED_GENESIS_ENV = "RADIX_EXPECTED_GENESIS_HASH"

#: The domain separators from `docs/CONSENSUS-SPEC.md` section 4. Spelled here rather than imported
#: from the modules this script is checking, so the tool cannot inherit their mistakes: a shared
#: constant that silently changed would move both the producer and the checker together.
GENESIS_DOMAIN = b"radix/genesis/v1"
BURNED_KEY_DOMAIN = b"radix/genesis/key/"

#: The default testnet genesis seed, published in `radix_testnet/params.py`. It is not a secret and
#: the record publishes it; a launch MUST replace it with `RADIX_GENESIS_SEED` and must never publish
#: the replacement. Kept as a literal so a change to `params.GENESIS_SEED` is a diff here too.
DEFAULT_SEED_TEXT = "radix-testnet-genesis-v1"

#: The BIP-39 test vector that derived the allocation before L-8. Recorded for the history only:
#: this wallet is *not* the current allocation and the repository no longer has it as a constant.
BIP39_TEST_VECTOR = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)

NETWORK_MAGIC = {
    "testnet": "radix-testnet-v1",
    "devnet": "radix-devnet-v1",
    "stagenet": "radix-stagenet-v1",
    "mainnet": "radix-mainnet-v1",
}

#: The genesis variant ids used by the published record. `burned-key-v3` is current; the rest are
#: superseded entries that `history` must be able to recompute from the current tree. Each row names
#: the allocation that was in force and the header layout of that era. `pre-version` is the L-9
#: header: no `version` field, so the fixed fields start at `height` (docs/CONSENSUS-SPEC.md
#: section 15 note B). Reconstructing these is what makes the history a record rather than a rumour.
VARIANT_SPECS = (
    {
        "id": "burned-key-v3",
        "allocation": "burned-key",
        "layout": "versioned",
        "protocol_version": C.PROTOCOL_VERSION,
    },
    {
        "id": "burned-key-v2",
        "allocation": "burned-key",
        "layout": "versioned",
        "protocol_version": 2,
    },
    {
        "id": "burned-key-v1",
        "allocation": "burned-key",
        "layout": "versioned",
        "protocol_version": 1,
    },
    {
        "id": "seed-wallet-v1",
        "allocation": "seed-wallet",
        "layout": "versioned",
        "protocol_version": 1,
    },
    {
        "id": "seed-wallet-preversion",
        "allocation": "seed-wallet",
        "layout": "pre-version",
        "protocol_version": None,
    },
    {
        "id": "bip39-wallet-preversion",
        "allocation": "bip39-wallet",
        "layout": "pre-version",
        "protocol_version": None,
    },
)

#: History order in the record: newest superseded first. `burned-key-v3` is not in it because it is
#: current, and a hash must never be both.
HISTORY_ORDER = (
    "burned-key-v2",
    "burned-key-v1",
    "seed-wallet-v1",
    "seed-wallet-preversion",
    "bip39-wallet-preversion",
)


class ToolError(Exception):
    """The tool cannot run: bad arguments, unreadable record, or a broken checkout."""


class GenesisMismatch(ToolError):
    """A computed genesis does not match the expectation. The verdict, not a crash."""


# --------------------------------------------------------------------------- allocations
def _poly_key_bytes(key, p=None) -> bytes:
    """One ring key as the 2048 bytes the genesis anchor is taken over."""
    from radix_core.candidate_b.lattice import ring
    from radix_core.candidate_b.lattice.params import SMILE

    return b"".join(ring.encode(poly, p or SMILE) for poly in key)


def allocation_entries(allocation) -> list[tuple[bytes, int]]:
    """Normalise allocations to `[(encoded key bytes, value)]`.

    Accepts the shapes a caller may hand us: `params.genesis_allocations()` (poly-tuple keys), the
    published record's `[{"key": hex, "value": n}]`, or a plain `[[hex, n], ...]` list.
    """
    entries: list[tuple[bytes, int]] = []
    for item in allocation:
        if isinstance(item, dict):
            key_bytes = bytes.fromhex(str(item["key"]))
            value = int(item["value"])
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            first, second = item
            if isinstance(first, str):
                key_bytes = bytes.fromhex(first)
                value = int(second)
            elif isinstance(first, int):
                raise ToolError(
                    "an allocation entry must be (encoded key hex, value); got an integer key"
                )
            else:
                key_bytes = _poly_key_bytes(first)
                value = int(second)
        else:
            raise ToolError(f"cannot read allocation entry {item!r}")
        if len(key_bytes) != 2048:
            raise ToolError(
                f"an encoded genesis key must be 2048 bytes, got {len(key_bytes)}; the anchor "
                "digest is over the encoded key, so a wrong width silently changes block zero"
            )
        if not 0 <= value < (1 << 64):
            raise ToolError(f"genesis value {value} does not fit in u64")
        entries.append((key_bytes, value))
    if not entries:
        raise ToolError("an empty genesis allocation would produce a different anchor")
    return entries


def allocation_from_seed(seed_text: str):
    """Derive the shipped allocation with an operator seed, through the production code path.

    `params.burned_key()` reads `RADIX_GENESIS_SEED` through `params.genesis_seed()`, so the
    override is applied the same way an operator applies it. The seed is restored afterwards; a
    launch seed must not leak into the environment of a later call.
    """
    previous = os.environ.get("RADIX_GENESIS_SEED")
    os.environ["RADIX_GENESIS_SEED"] = seed_text
    try:
        return P.genesis_allocations(P.parameters())
    finally:
        if previous is None:
            os.environ.pop("RADIX_GENESIS_SEED", None)
        else:
            os.environ["RADIX_GENESIS_SEED"] = previous


def allocation_for(kind: str):
    """The allocation of one recorded era, from the current tree.

    This is deliberately re-derived rather than read from the record: a history entry that cannot
    be recomputed is not evidence that the hash was ever real.
    """
    if kind == "burned-key":
        return P.genesis_allocations(P.parameters())
    if kind == "seed-wallet":
        wallet = P.genesis_wallet(P.parameters())
        return [(wallet.accounts[0].public, P.GENESIS_VALUE * P.GENESIS_NOTES)]
    if kind == "bip39-wallet":
        from radix_testnet.wallet import Wallet

        wallet = Wallet.from_mnemonic(BIP39_TEST_VECTOR, P.parameters(), P.GENESIS_VERSION)
        return [(wallet.accounts[0].public, P.GENESIS_VALUE * P.GENESIS_NOTES)]
    raise ToolError(f"unknown allocation era {kind!r}")


# --------------------------------------------------------------------------- hashing
def empty_transaction_root() -> bytes:
    """The Merkle root of an empty block body (docs/CONSENSUS-SPEC.md section 9)."""
    from radix_testnet import merkle

    return merkle.root_of_payloads([])


def canonical_allocation(entries: list[tuple[bytes, int]]) -> bytes:
    """The canonical order the anchor and the commitment are taken over (spec section 4)."""
    return b"".join(sorted(key + int(value).to_bytes(8, "little") for key, value in entries))


def genesis_anchor(entries: list[tuple[bytes, int]]) -> bytes:
    return hashlib.sha256(GENESIS_DOMAIN + canonical_allocation(entries)).digest()


def genesis_commitment(entries: list[tuple[bytes, int]], version: str) -> bytes:
    """`SHA256(domain || version || 0x00 || canonical allocation)` (spec section 4).

    This is the off-chain commitment, not the block hash: it covers the genesis version, which the
    genesis block header does not carry directly (the *protocol* version is in the header).
    """
    return hashlib.sha256(
        GENESIS_DOMAIN + version.encode("ascii") + b"\x00" + canonical_allocation(entries)
    ).digest()


def preversion_header(
    anchor: bytes,
    genesis_time: int = C.GENESIS_TIME,
    genesis_target: int = C.GENESIS_TARGET,
) -> bytes:
    """The pre-L-9 genesis header (128 bytes for genesis), retained **only** for the history.

    The version field did not exist, so the header began at `height`. Genesis carries no coinbase
    and an empty state root, so its header is: height 8, previous 32, anchor 32, nonce 8, timestamp
    8, target 8, transaction root 32 -- and no state root. Reconstructing this is how the two
    superseded hashes from before L-9 are checked rather than asserted.
    """
    return b"".join(
        [
            (0).to_bytes(8, "little"),
            C.GENESIS_PREVIOUS,
            anchor,
            (0).to_bytes(8, "little"),
            int(genesis_time).to_bytes(8, "little"),
            int(genesis_target).to_bytes(8, "little"),
            empty_transaction_root(),
        ]
    )


def versioned_block(anchor: bytes, protocol_version: int):
    """A genesis `Block` built by the chain's own header serialiser, at a given protocol version."""
    if not 0 <= int(protocol_version) <= 0xFFFF:
        raise ToolError(f"protocol version {protocol_version} does not fit the 2-byte header field")
    return C.Block(
        height=0,
        previous=C.GENESIS_PREVIOUS,
        anchor=anchor,
        transactions=(),
        nonce=0,
        timestamp=C.GENESIS_TIME,
        target=C.GENESIS_TARGET,
        version=int(protocol_version),
    )


def derive(
    *,
    network: str = "testnet",
    protocol_version: int | None = None,
    seed: str | None = None,
    allocation=None,
) -> dict:
    """Derive one genesis record. This is the function the other subcommands share.

    `protocol_version=None` means "this build's", and `allocation=None` means "the shipped burned
    allocation (from `seed` if given)". Every field in the returned dict is a documented input:
    changing any one of them changes the hash or the record that explains it.

    `GENESIS_VERSION` is deliberately not an argument: it is a module constant that both the
    burned-key derivation and the commitment read, and an override that moved only the commitment
    would produce a record that cannot be a block zero. A change to the constant moves the
    allocation, and `check` sees it.
    """
    protocol_version = C.PROTOCOL_VERSION if protocol_version is None else int(protocol_version)
    genesis_version = P.GENESIS_VERSION
    if network not in NETWORK_MAGIC:
        raise ToolError(f"unknown network {network!r}; expected one of {sorted(NETWORK_MAGIC)}")
    if seed is not None and not seed:
        raise ToolError(
            "--seed is empty; an empty override is read as 'use the shipped seed' by the node, so "
            "it cannot express the genesis you mean"
        )
    if allocation is not None:
        allocation_source = "explicit-allocation"
        entries = allocation_entries(allocation)
    elif seed is not None:
        allocation_source = "operator-seed"
        entries = allocation_entries(allocation_from_seed(seed))
    else:
        allocation_source = "shipped-default-seed"
        # The default path reads the environment. A stale RADIX_GENESIS_SEED would silently
        # produce a different genesis, so say it out loud instead of letting the diff explain it.
        effective = P.genesis_seed()
        if effective != DEFAULT_SEED_TEXT.encode("utf-8"):
            raise ToolError(
                "RADIX_GENESIS_SEED is set in this environment, so this is *not* the shipped "
                f"testnet genesis (its allocation starts from seed {effective.hex()[:16]}...). "
                "Generate that genesis deliberately with `generate --seed <text>`, or unset the "
                "variable to work with the shipped one."
            )
        entries = allocation_entries(allocation_for("burned-key"))

    anchor = genesis_anchor(entries)
    block = versioned_block(anchor, protocol_version)
    header = block.header()
    genesis_hash = hashlib.sha256(header).digest()
    return {
        "network": network,
        "network_magic": NETWORK_MAGIC[network],
        "protocol_version": protocol_version,
        "genesis_version": genesis_version,
        "genesis_time": int(C.GENESIS_TIME),
        "genesis_target": int(C.GENESIS_TARGET),
        "header_layout": "versioned",
        "header_bytes": len(header),
        "header": header.hex(),
        "anchor": anchor.hex(),
        "commitment": genesis_commitment(entries, genesis_version).hex(),
        "genesis_hash": genesis_hash.hex(),
        "allocation": [{"key": key.hex(), "value": value} for key, value in entries],
        "allocation_source": allocation_source,
    }


def reconstruct_variant(spec: dict) -> dict:
    """Recompute one era's genesis from the current tree. Used by `history` and `check`."""
    entries = allocation_entries(allocation_for(spec["allocation"]))
    anchor = genesis_anchor(entries)
    if spec["layout"] == "versioned":
        block = versioned_block(anchor, spec["protocol_version"])
        header = block.header()
    else:
        header = preversion_header(anchor)
    return {
        "variant": spec["id"],
        "allocation_kind": spec["allocation"],
        "header_layout": spec["layout"],
        "protocol_version": spec["protocol_version"],
        "header_bytes": len(header),
        "header": header.hex(),
        "anchor": anchor.hex(),
        "genesis_hash": hashlib.sha256(header).hexdigest(),
    }


def reconstruct_history() -> list[dict]:
    return [reconstruct_variant(spec) for spec in VARIANT_SPECS]


# --------------------------------------------------------------------------- published record
_BLOCK_RE = re.compile(r"```json\s*\n(.*?)\n```", re.DOTALL)


def load_record(path: pathlib.Path | str = RECORD_PATH) -> dict:
    """Read the machine-readable record embedded in `docs/GENESIS-HASH.md`.

    The markdown is the publication and the fenced JSON block is its canonical form, so a human
    reads the history and a tool reads the same bytes. One record, not two that can drift.
    """
    path = pathlib.Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ToolError(f"cannot read the published genesis record at {path}: {error}") from None
    candidates = []
    for match in _BLOCK_RE.finditer(text):
        try:
            payload = json.loads(match.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("record") == RECORD_NAME:
            candidates.append(payload)
    if not candidates:
        raise ToolError(
            f"{path} has no ```json block with \"record\": {RECORD_NAME!r}; the published record "
            "is missing or malformed"
        )
    if len(candidates) > 1:
        raise ToolError(f"{path} carries {len(candidates)} genesis records; exactly one is expected")
    record = candidates[0]
    if record.get("record_version") != RECORD_VERSION:
        raise ToolError(
            f"the published record is version {record.get('record_version')!r}, this tool "
            f"understands {RECORD_VERSION}; refusing to interpret it"
        )
    for field in ("current", "history", "constants"):
        if field not in record:
            raise ToolError(f"the published genesis record has no {field!r} field")
    return record


def _allocation_of(entry: dict) -> list[tuple[bytes, int]]:
    return [(bytes.fromhex(item["key"]), int(item["value"])) for item in entry["allocation"]]


def explain_difference(derived: dict, published: dict) -> list[str]:
    """Natural-language reasons the derived genesis differs from the published one.

    The reason is derived from the inputs, not asserted: if the protocol version moved, that is
    what changed (and it is header field 0, so every hash moves). If nothing recorded changed, the
    honest answer is "unknown -- investigate", not a guessed story.
    """
    reasons: list[str] = []
    if derived["protocol_version"] != published.get("protocol_version"):
        reasons.append(
            f"the protocol version changed {published.get('protocol_version')} -> "
            f"{derived['protocol_version']}; it is the first field of the block header "
            "(docs/CONSENSUS-SPEC.md section 5), so every block hash changes"
        )
    if derived["genesis_version"] != published.get("genesis_version"):
        reasons.append(
            f"the genesis version changed {published.get('genesis_version')!r} -> "
            f"{derived['genesis_version']!r}; it fixes the burned-key derivation and is covered "
            "by the genesis commitment (section 4)"
        )
    derived_alloc = [(item["key"], item["value"]) for item in derived["allocation"]]
    published_alloc = [
        (item["key"], item["value"]) for item in (published.get("allocation") or [])
    ]
    if derived_alloc != published_alloc:
        reasons.append(
            "the genesis allocation changed (at least one receiver key or value); the genesis "
            "anchor is a digest over it (section 4)"
        )
    seed = published.get("seed_utf8")
    if seed is not None and seed != DEFAULT_SEED_TEXT:
        reasons.append(
            "the published record was produced with an operator seed, so this checkout's default "
            "seed cannot reproduce it; run generate with that seed to reproduce it deliberately"
        )
    if not reasons:
        reasons.append(
            "no recorded input differs, so this is either a defect in this checkout or an input "
            "that the record does not capture -- investigate before publishing anything"
        )
    return reasons


def compare_with_record(derived: dict, record: dict) -> list[str]:
    """Every way the tree and the published record disagree. Empty list means agreement."""
    problems: list[str] = []
    current = record["current"]
    if derived["genesis_hash"] != current.get("genesis_hash"):
        problems.append("the genesis hash")
        for reason in explain_difference(derived, current):
            problems.append(f"  because {reason}")
    for field in ("header", "anchor", "commitment"):
        if derived[field] != current.get(field):
            problems.append(f"the published {field}")
    if derived["header_bytes"] != current.get("header_bytes"):
        problems.append("the published header length")
    if derived["allocation"] != current.get("allocation"):
        problems.append("the published allocation")
    derived_top = {
        "protocol_version": derived["protocol_version"],
        "genesis_version": derived["genesis_version"],
        "network": derived["network"],
    }
    for field, value in derived_top.items():
        if current.get(field) != value:
            problems.append(f"the published {field} ({current.get(field)!r} != {value!r})")
    return problems


def compare_history(record: dict) -> list[str]:
    """Recompute every superseded entry and compare it with the publication, field by field."""
    problems: list[str] = []
    derived_by_variant = {entry["variant"]: entry for entry in reconstruct_history()}
    published = list(record.get("history") or [])
    seen = [entry.get("variant") for entry in published]
    by_variant = {entry.get("variant"): entry for entry in published}
    current_variant = record["current"].get("variant")
    if current_variant in seen:
        problems.append(
            f"variant {current_variant!r} is both current and history; a hash cannot be both"
        )
    # The successor of history[i] is history[i-1]; the newest superseded entry is superseded by
    # `current`. Building the expected chain first makes a deleted or reordered entry visible.
    successor_of: dict[str, str] = {}
    for order, variant in enumerate(HISTORY_ORDER):
        if order == 0:
            successor_of[variant] = record["current"].get("genesis_hash", "")
        elif HISTORY_ORDER[order - 1] in by_variant:
            successor_of[variant] = by_variant[HISTORY_ORDER[order - 1]].get("genesis_hash", "")
        else:
            successor_of[variant] = ""
    for variant in HISTORY_ORDER:
        entry = by_variant.get(variant)
        if entry is None:
            problems.append(
                f"the history is missing {variant!r}; a superseded hash that is absent is exactly "
                "what this record exists to prevent"
            )
            continue
        derived = derived_by_variant.get(variant)
        if derived is None:
            problems.append(f"this tree cannot recompute {variant!r}")
            continue
        for field in ("genesis_hash", "header", "anchor"):
            if entry.get(field) != derived[field]:
                problems.append(f"{variant}: published {field} does not match the recomputation")
        if entry.get("protocol_version") != derived["protocol_version"]:
            problems.append(f"{variant}: published protocol version differs from the recomputation")
        if entry.get("header_layout") != derived["header_layout"]:
            problems.append(f"{variant}: published header layout differs from the recomputation")
        if not entry.get("reason"):
            problems.append(f"{variant}: a superseded hash with no reason is not a history")
        if entry.get("superseded_by") != successor_of[variant]:
            problems.append(
                f"{variant}: superseded_by does not name the next published hash (expected "
                f"{successor_of[variant]})"
            )
    extra = set(seen) - set(HISTORY_ORDER)
    if extra:
        problems.append(f"the history carries unknown variant(s) {sorted(extra)}")
    return problems


# --------------------------------------------------------------------------- operator checks
def normalise_expected(expected: str) -> str:
    """Validate an expected-genesis value, refusing malformed input loudly.

    A typo in the expected hash is not a reason to skip the check: silently treating a malformed
    expectation as "no expectation" is how a guard is defeated by a trailing newline.
    """
    text = expected.strip().lower()
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise GenesisMismatch(
            f"{EXPECTED_GENESIS_ENV} must be a 64-character lowercase/uppercase hex SHA-256 "
            f"digest; got {expected!r}"
        )
    return text


def require_expected_genesis(actual: str, expected: str, *, source: str = "") -> str:
    """Refuse loudly if `actual` is not `expected`. The rule the node patch applies at startup.

    Returns the confirmed hash, so a caller can log it. Raises `GenesisMismatch` otherwise; a
    mismatch is a verdict, and a node that logs a warning and keeps running is exactly the failure
    this check exists to prevent.
    """
    wanted = normalise_expected(expected)
    found = normalise_expected(actual)
    if wanted != found:
        where = f" ({source})" if source else ""
        raise GenesisMismatch(
            f"genesis hash {found} does not match the expected {wanted}{where}: this chain is "
            "anchored to a different genesis (a different seed, genesis version, protocol version "
            "or allocation), so this node/check would be running on a different network. Refusing. "
            "The published testnet value is in docs/GENESIS-HASH.md; unset the expectation only if "
            "you intend to run that other chain."
        )
    return found


def preflight(data_dir: pathlib.Path | str, expected: str | None, record: dict) -> dict:
    """The LOCAL identity check, runnable today without the node patch.

    If the data directory has a chain, block zero is recomputed from its header fields and compared.
    If it is empty, the genesis this build would create is compared instead -- which is the case an
    operator most needs before first start.
    """
    from radix_testnet import store

    data_dir = pathlib.Path(data_dir)
    if expected is None:
        expected = record["current"]["genesis_hash"]
    chain = store.load_chain(data_dir, P.parameters(), lambda *args, **kwargs: True)
    if chain is None or not chain.blocks:
        # The genesis this build would create. `genesis_record()` is the node's own construction,
        # so it honours an operator seed in the environment; the publication check deliberately
        # does not silently work with a seeded genesis, but a preflight must check the node's one.
        genesis_hash = P.genesis_record()["genesis_block_hash"]
        origin = "a fresh chain (no state file at this data directory)"
    else:
        block = chain.blocks[0]
        if block.height != 0:
            raise ToolError(f"{data_dir} loads but its first block has height {block.height}, not 0")
        genesis_hash = block.block_hash().hex()
        origin = f"the chain in {data_dir}"
    confirmed = require_expected_genesis(genesis_hash, expected, source=origin)
    return {"data_dir": str(data_dir), "origin": origin, "genesis_hash": confirmed}


# --------------------------------------------------------------------------- reporting
def _print_generate(derived: dict) -> None:
    print("genesis generation (deterministic; same inputs give the same bytes)")
    print(f"  network              {derived['network']} ({derived['network_magic']})")
    print(f"  protocol version     {derived['protocol_version']}")
    print(f"  genesis version      {derived['genesis_version']}")
    print(f"  genesis time         {derived['genesis_time']}")
    print(f"  genesis target       {derived['genesis_target']}")
    print(
        f"  allocation           {len(derived['allocation'])} note(s), "
        f"{sum(item['value'] for item in derived['allocation'])} atoms"
    )
    for item in derived["allocation"]:
        print(f"    key                {item['key']}")
        print(f"    value              {item['value']} atoms")
    print(f"  anchor               {derived['anchor']}")
    print(f"  commitment           {derived['commitment']}")
    print(f"  serialised block     {derived['header']}")
    print(f"  header bytes         {derived['header_bytes']}")
    print(f"  genesis hash         {derived['genesis_hash']}")


def _print_mismatch(derived: dict, record: dict, record_path: pathlib.Path) -> None:
    current = record["current"]
    print("GENESIS HASH CHANGED SINCE PUBLICATION", file=sys.stderr)
    print(
        f"  derived from this checkout : {derived['genesis_hash']}  "
        f"(protocol version {derived['protocol_version']})",
        file=sys.stderr,
    )
    print(
        f"  published in the record    : {current.get('genesis_hash')}  "
        f"(protocol version {current.get('protocol_version')}, published "
        f"{current.get('published', 'unknown')})",
        file=sys.stderr,
    )
    history_hashes = {
        entry.get("genesis_hash") for entry in (record.get("history") or [])
    }
    if derived["genesis_hash"] in history_hashes:
        print(
            "  The derived hash is ALREADY SUPERSEDED: it is recorded in this publication's "
            "history, so this checkout (or the override given) is configured to produce an OLD "
            "genesis. The current published hash is "
            f"{current.get('genesis_hash')}. Do not publish the derived value; the network has "
            "moved past it.",
            file=sys.stderr,
        )
    else:
        print(
            "  The published hash is SUPERSEDED by the derived one. It is not wrong -- it is the "
            "hash of the old inputs -- and it must stay in the history, not be deleted.",
            file=sys.stderr,
        )
    for reason in explain_difference(derived, current):
        print(f"  because: {reason}", file=sys.stderr)
    print(
        f"  Action: if the change is intended, add a superseded entry to the history in "
        f"{record_path} (hash, header, anchor, reason, date) and update `current`; then re-run "
        "`python scripts/genesis.py check` and the publication tests. If it is not intended, this "
        "checkout or its environment is wrong and must not be published.",
        file=sys.stderr,
    )


def _print_check_pass(derived: dict, record: dict, record_path: pathlib.Path) -> None:
    current = record["current"]
    history = record["history"]
    print("genesis check: PASS")
    print(f"  genesis hash         {derived['genesis_hash']}")
    print(f"  network              {derived['network']} ({derived['network_magic']})")
    print(f"  protocol version     {derived['protocol_version']}")
    print(f"  genesis version      {derived['genesis_version']}")
    print(f"  header bytes         {derived['header_bytes']}")
    print(f"  published record     {record_path}")
    print(f"  published            {current.get('published', 'unknown')}")
    print(
        f"  history              {len(history)} superseded hash(es) re-derived and matching: "
        + ", ".join(entry.get("variant", "?") for entry in history)
    )
    status = (record.get("third_party_reproduction") or {}).get("status", "unknown")
    print(f"  third-party status   {status}")
    if status != "performed":
        print(
            "  NOTE                 a hash that reproduces on the machine that published it has "
            "not been reproduced by a third party. See the record's 'Independent verification' "
            "section for what is still needed."
        )


def _print_history(record: dict, record_path: pathlib.Path, problems: list[str]) -> None:
    derived = {entry["variant"]: entry for entry in reconstruct_history()}
    print(f"published record: {record_path}")
    print(
        f"{'variant':28} {'protocol':>8} {'layout':12} {'genesis hash':66} status"
    )
    for variant in HISTORY_ORDER:
        entry = next(
            (item for item in record["history"] if item.get("variant") == variant), None
        )
        if entry is None:
            print(f"{variant:28} {'?':>8} {'?':12} {'<absent from the history>':66} MISSING")
            continue
        recomputed = derived.get(variant)
        status = "SUPERSEDED"
        if recomputed is None:
            status = "NOT RECOMPUTABLE"
        elif (
            recomputed["genesis_hash"] != entry.get("genesis_hash")
            or recomputed["header"] != entry.get("header")
        ):
            status = "MISMATCH"
        print(
            f"{variant:28} {str(entry.get('protocol_version')):>8} "
            f"{entry.get('header_layout', '?'):12} {entry.get('genesis_hash')} {status}"
        )
    current = record["current"]
    print(
        f"{current.get('variant', '?'):28} {str(current.get('protocol_version')):>8} "
        f"{current.get('header_layout', '?'):12} {current.get('genesis_hash')} CURRENT"
    )
    print()
    if problems:
        print("history check: FAIL", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
    else:
        print(
            "history check: PASS -- every superseded hash was recomputed from this tree, and the "
            "reasons are present. The audit trail is reproducible, not just recorded."
        )


# --------------------------------------------------------------------------- command line
def _common_record(args) -> tuple[dict, pathlib.Path]:
    path = pathlib.Path(args.record)
    return load_record(path), path


def _resolve_seed(args) -> str | None:
    return getattr(args, "seed", None)


def command_generate(args, record: dict, record_path: pathlib.Path) -> int:
    allocation = None
    if args.allocation:
        try:
            payload = json.loads(pathlib.Path(args.allocation).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ToolError(f"cannot read --allocation {args.allocation}: {error}") from None
        if isinstance(payload, dict):
            payload = payload.get("allocation")
        if not isinstance(payload, list):
            raise ToolError("--allocation must be a JSON list of allocation entries")
        allocation = payload
    derived = derive(
        network=args.network,
        protocol_version=args.protocol_version,
        seed=_resolve_seed(args),
        allocation=allocation,
    )
    # The default path must agree with the node's own genesis construction, or this tool is
    # checking something other than what a node runs.
    if allocation is None and args.protocol_version is None and args.seed is None:
        chain = C.Chain(parameters=P.parameters(), depth=P.DEPTH, verify=lambda *a, **k: True)
        chain.genesis(P.genesis_allocations(P.parameters()))
        canonical = chain.blocks[0].block_hash().hex()
        if canonical != derived["genesis_hash"]:
            raise ToolError(
                f"this tool derived {derived['genesis_hash']} but the chain's own genesis "
                f"construction produced {canonical}; the tool would be checking the wrong object"
            )
        if P.genesis_record()["genesis_block_hash"] != canonical:
            raise ToolError("params.genesis_record() disagrees with Chain.genesis(); investigate")
    if args.header_out:
        pathlib.Path(args.header_out).write_bytes(bytes.fromhex(derived["header"]))
    if args.out:
        pathlib.Path(args.out).write_text(
            json.dumps(derived, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.json:
        print(json.dumps(derived, indent=2, sort_keys=True))
    else:
        _print_generate(derived)

    if not args.no_record_check:
        problems = compare_with_record(derived, record)
        if problems:
            _print_mismatch(derived, record, record_path)
            print(
                "generate: the emitted hash does not match the published record (see above)",
                file=sys.stderr,
            )
            return 1
    return 0


def command_check(args, record: dict, record_path: pathlib.Path) -> int:
    if args.expect is not None:
        expected = normalise_expected(args.expect)
        actual = P.genesis_record()["genesis_block_hash"]
        require_expected_genesis(actual, expected, source="this checkout's genesis")
        print(f"expected genesis: PASS -- this checkout derives {actual}")
        if args.expect_only:
            return 0
    derived = derive(network=args.network, protocol_version=args.protocol_version)
    problems = compare_with_record(derived, record)
    problems.extend(compare_history(record))
    if problems:
        if any(problem.startswith("the genesis hash") for problem in problems):
            _print_mismatch(derived, record, record_path)
        print("genesis check: FAIL", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    if args.json:
        print(
            json.dumps(
                {
                    "status": "pass",
                    "genesis_hash": derived["genesis_hash"],
                    "protocol_version": derived["protocol_version"],
                    "genesis_version": derived["genesis_version"],
                    "history": [entry["variant"] for entry in record["history"]],
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_check_pass(derived, record, record_path)
    return 0


def command_history(args, record: dict, record_path: pathlib.Path) -> int:
    problems = compare_history(record)
    if args.json:
        print(
            json.dumps(
                {
                    "status": "pass" if not problems else "fail",
                    "recomputed": reconstruct_history(),
                    "problems": problems,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_history(record, record_path, problems)
    return 0 if not problems else 1


def command_preflight(args, record: dict, record_path: pathlib.Path) -> int:
    result = preflight(args.data_dir, args.expect, record)
    expected = normalise_expected(
        record["current"]["genesis_hash"] if args.expect is None else args.expect
    )
    print("genesis preflight: PASS")
    print(f"  origin               {result['origin']}")
    print(f"  genesis hash         {result['genesis_hash']}")
    print(f"  expectation          {expected}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="genesis",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--record",
        default=str(RECORD_PATH),
        help="the published record (default: docs/GENESIS-HASH.md)",
    )
    subparsers = parser.add_subparsers(dest="command")

    generate = subparsers.add_parser(
        "generate", help="derive the genesis and emit its bytes and hash"
    )
    generate.add_argument("--network", default="testnet", choices=sorted(NETWORK_MAGIC))
    generate.add_argument(
        "--protocol-version",
        type=int,
        default=None,
        help="override the header's protocol version (the documented input D13 changed)",
    )
    generate.add_argument(
        "--seed",
        default=None,
        help="derive the burned allocation from this operator seed instead of the shipped one; "
        "the seed is used, never printed",
    )
    generate.add_argument(
        "--allocation",
        default=None,
        help="JSON file: [{\"key\": \"<2048-byte hex>\", \"value\": n}, ...] (the documented "
        "allocation input, for a third party testing an announced allocation)",
    )
    generate.add_argument("--json", action="store_true", help="machine-readable output")
    generate.add_argument("--out", default=None, help="also write the record JSON to this path")
    generate.add_argument(
        "--header-out", default=None, help="also write the raw serialised block bytes here"
    )
    generate.add_argument(
        "--no-record-check",
        action="store_true",
        help="do not compare with the published record (only for producing a new, unpublished hash)",
    )

    check = subparsers.add_parser(
        "check", help="compare this checkout with the published record (the default command)"
    )
    check.add_argument("--network", default="testnet", choices=sorted(NETWORK_MAGIC))
    check.add_argument("--protocol-version", type=int, default=None)
    check.add_argument(
        "--expect",
        default=None,
        help="an operator's expected genesis hash; a mismatch is refused, like the node patch",
    )
    check.add_argument(
        "--expect-only",
        action="store_true",
        help="check --expect and stop before the published-record comparison",
    )
    check.add_argument("--json", action="store_true")

    history = subparsers.add_parser(
        "history", help="recompute every superseded genesis hash from this tree and compare"
    )
    history.add_argument("--json", action="store_true")

    preflight = subparsers.add_parser(
        "preflight",
        help="refuse if a data directory's block zero is not the expected genesis (LOCAL check)",
    )
    preflight.add_argument("--data-dir", required=True)
    preflight.add_argument(
        "--expect",
        default=None,
        help="expected genesis hash; defaults to the published record's current hash",
    )
    # `python scripts/genesis.py` with no subcommand is the publication check, which is the thing CI
    # and an operator want by default. The values repeat the `check` subparser's so the no-argument
    # form has them even when argparse never entered that subparser.
    parser.set_defaults(
        command=None,
        network="testnet",
        protocol_version=None,
        expect=None,
        expect_only=False,
        json=False,
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        record, record_path = _common_record(args)
        if args.command in (None, "check"):
            return command_check(args, record, record_path)
        commands = {
            "generate": command_generate,
            "history": command_history,
            "preflight": command_preflight,
        }
        return commands[args.command](args, record, record_path)
    except GenesisMismatch as error:
        print(f"genesis refusal: {error}", file=sys.stderr)
        return 1
    except ToolError as error:
        print(f"genesis tool: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"genesis tool: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
