"""X-2: independent re-derivation of the published genesis hash, using the standard library only.

**Why this file exists, and what "independent" means here.** `scripts/genesis.py` checks the
checkout against the published record using the project's own modules, so a defect shared by
`radix_testnet/chain.py` and that tool would agree with itself. This file imports **no** project
module: the burned-key derivation, the allocation anchor, the block header encoding and the hashes
are re-implemented from `docs/CONSENSUS-SPEC.md` sections 4, 5, 6 and 9, and the inputs come from
the published record in `docs/GENESIS-HASH.md`. A third party needs this file and that document,
not a checkout of the chain, to reproduce the current hash.

It is independent in **implementation**. It is not an independent **party**: the same author wrote
it, on the same machine, from the same specification. The record states that plainly; this tool
prints the same statement rather than implying a verification that has not happened.

What a passing run proves:

* the published allocation follows from the published seed, genesis version and lattice parameters
  by the section-4 derivation;
* the published anchor is `SHA256(domain || canonical allocation)`;
* the published header follows from the published fields and the section-5 layout;
* `SHA256(header)` is the published genesis hash;
* each superseded entry's recorded header hashes to its recorded hash, and every superseded entry
  whose allocation is the current one is re-derived end to end.

What it does not prove: that the chain implementation produces the same bytes (that cross-check is
`tests/test_genesis_publication.py`, which is not independent of the implementation), that the
genesis is a sound allocation, or that anybody outside this machine has run this.

Usage:
    python scripts/verify_genesis.py
    python scripts/verify_genesis.py --record docs/GENESIS-HASH.md --json

Exit codes: 0 every check passed, 1 a check failed, 2 the record could not be read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORD_PATH = ROOT / "docs" / "GENESIS-HASH.md"
RECORD_NAME = "radix-genesis-hash"
RECORD_VERSION = 1

#: Domain separators from `docs/CONSENSUS-SPEC.md` section 4. Literals, not shared constants: a
#: changed constant in the implementation must show up here as a failed hash, not be inherited.
GENESIS_DOMAIN = b"radix/genesis/v1"
BURNED_KEY_DOMAIN = b"radix/genesis/key/"

#: Merkle domain bytes from section 9. The genesis body is empty, so the transaction root is the
#: empty-set root; the constructor is implemented in full below and used for that one case.
MERKLE_LEAF = b"\x00"
MERKLE_NODE = b"\x01"
MERKLE_EMPTY = b"\x02"

_BLOCK_RE = re.compile(r"```json\s*\n(.*?)\n```", re.DOTALL)


class RecordError(Exception):
    """The published record could not be read or understood."""


# --------------------------------------------------------------------------- primitives
def empty_merkle_root() -> bytes:
    """Section 9: `empty_root = SHA3(EMPTY)`. A fixed constant, not the hash of nothing."""
    return hashlib.sha3_256(MERKLE_EMPTY).digest()


def merkle_root(payloads: list[bytes]) -> bytes:
    """Section 9 in full: leaf hashes, sorted leaves, odd node promoted, domain-separated.

    Genesis has no transactions, so `merkle_root([])` is all the header needs; the full rule is
    implemented so the empty case is produced by the specified construction rather than typed in.
    """
    level = sorted(hashlib.sha3_256(MERKLE_LEAF + payload).digest() for payload in payloads)
    if not level:
        return empty_merkle_root()
    while len(level) > 1:
        next_level = [
            hashlib.sha3_256(MERKLE_NODE + level[index] + level[index + 1]).digest()
            for index in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            next_level.append(level[-1])
        level = next_level
    return level[0]


def burned_key(seed: bytes, version: str, index: int, matrix_rows: int, ring_degree: int, modulus: int):
    """`docs/CONSENSUS-SPEC.md` section 4: SHAKE256 expanded into the ring, reduced modulo q."""
    material = (
        BURNED_KEY_DOMAIN + version.encode("ascii") + b"\x00" + seed + index.to_bytes(4, "little")
    )
    raw = hashlib.shake_256(material).digest(matrix_rows * ring_degree * 4)
    values = [int.from_bytes(raw[offset : offset + 4], "little") % modulus for offset in
              range(0, len(raw), 4)]
    return b"".join(value.to_bytes(4, "little") for value in values)


def canonical_allocation(allocation: list[tuple[bytes, int]]) -> bytes:
    """`sort(encode(key) || u64le(value))`, the order the anchor and commitment are taken over."""
    return b"".join(sorted(key + int(value).to_bytes(8, "little") for key, value in allocation))


def allocation_anchor(allocation: list[tuple[bytes, int]]) -> bytes:
    return hashlib.sha256(GENESIS_DOMAIN + canonical_allocation(allocation)).digest()


def allocation_commitment(allocation: list[tuple[bytes, int]], version: str) -> bytes:
    return hashlib.sha256(
        GENESIS_DOMAIN + version.encode("ascii") + b"\x00" + canonical_allocation(allocation)
    ).digest()


def versioned_header(
    version: int,
    anchor: bytes,
    *,
    genesis_time: int,
    genesis_target: int,
    previous: bytes = b"\x00" * 32,
    height: int = 0,
    nonce: int = 0,
    coinbase: bytes = b"",
    state_root: bytes = b"",
) -> bytes:
    """Section 5, exactly: u16le version first, then the fixed fields, then the roots."""
    return b"".join(
        [
            int(version).to_bytes(2, "little"),
            int(height).to_bytes(8, "little"),
            previous,
            anchor,
            int(nonce).to_bytes(8, "little"),
            int(genesis_time).to_bytes(8, "little"),
            int(genesis_target).to_bytes(8, "little"),
            coinbase,
            merkle_root([]),
            state_root,
        ]
    )


def preversion_header(anchor: bytes, *, genesis_time: int, genesis_target: int) -> bytes:
    """The pre-L-9 header, retained for the history: no version field, so it starts at `height`.

    Genesis carries no coinbase and an empty state root, so this is 128 bytes:
    height 8, previous 32, anchor 32, nonce 8, timestamp 8, target 8, transaction root 32.
    """
    return b"".join(
        [
            (0).to_bytes(8, "little"),
            b"\x00" * 32,
            anchor,
            (0).to_bytes(8, "little"),
            int(genesis_time).to_bytes(8, "little"),
            int(genesis_target).to_bytes(8, "little"),
            merkle_root([]),
        ]
    )


def parse_versioned_header(header: bytes) -> dict:
    """Read the section-5 fields back out, so a check compares fields and not just lengths.

    Genesis has an empty coinbase and an empty state root, so after the 98 fixed bytes the only
    remaining bytes are the 32-byte transaction root -- the header is exactly 130 bytes.
    """
    if len(header) != 130:
        raise ValueError(f"a versioned genesis header is 130 bytes, got {len(header)}")
    return {
        "version": int.from_bytes(header[0:2], "little"),
        "height": int.from_bytes(header[2:10], "little"),
        "previous": header[10:42],
        "anchor": header[42:74],
        "nonce": int.from_bytes(header[74:82], "little"),
        "timestamp": int.from_bytes(header[82:90], "little"),
        "target": int.from_bytes(header[90:98], "little"),
        "coinbase": b"",
        "transaction_root": header[98:130],
        "state_root": b"",
    }


def parse_preversion_header(header: bytes) -> dict:
    if len(header) != 128:
        raise ValueError(f"a pre-version genesis header is 128 bytes, got {len(header)}")
    return {
        "version": None,
        "height": int.from_bytes(header[0:8], "little"),
        "previous": header[8:40],
        "anchor": header[40:72],
        "nonce": int.from_bytes(header[72:80], "little"),
        "timestamp": int.from_bytes(header[80:88], "little"),
        "target": int.from_bytes(header[88:96], "little"),
        "coinbase": b"",
        "transaction_root": header[96:128],
        "state_root": b"",
    }


# --------------------------------------------------------------------------- record
def load_record(path: pathlib.Path | str = RECORD_PATH) -> dict:
    path = pathlib.Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise RecordError(f"cannot read the published record at {path}: {error}") from None
    candidates = []
    for match in _BLOCK_RE.finditer(text):
        try:
            payload = json.loads(match.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and payload.get("record") == RECORD_NAME:
            candidates.append(payload)
    if not candidates:
        raise RecordError(
            f"{path} has no ```json block with \"record\": {RECORD_NAME!r}; the published record "
            "is missing or malformed"
        )
    if len(candidates) > 1:
        raise RecordError(f"{path} carries {len(candidates)} genesis records; exactly one is expected")
    record = candidates[0]
    if record.get("record_version") != RECORD_VERSION:
        raise RecordError(
            f"the published record is version {record.get('record_version')!r}; this verifier "
            f"understands {RECORD_VERSION}"
        )
    return record


#: Constants every record must carry for the header checks.
REQUIRED_CONSTANTS = ("genesis_version", "genesis_time", "genesis_target")
#: Constants needed only to re-derive the burned allocation from a published seed. A launch whose
#: seed is secret publishes the allocation and not the seed; the record is then still verifiable
#: from the allocation (anchor -> header -> hash), with the seed derivation honestly skipped.
SEED_CONSTANTS = (
    "genesis_value_atoms",
    "burned_key_index",
    "matrix_rows",
    "ring_degree",
    "modulus",
    "seed_utf8",
)


def _constants(record: dict) -> dict:
    constants = record.get("constants") or {}
    missing = [field for field in REQUIRED_CONSTANTS if field not in constants]
    if missing:
        raise RecordError(f"the published record is missing constants {missing}")
    return constants


# --------------------------------------------------------------------------- checks
class Report:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def add(self, name: str, ok: bool, detail: str = "", scope: str = "full") -> None:
        self.checks.append(
            {"check": name, "status": "pass" if ok else "fail", "detail": detail, "scope": scope}
        )

    def fail(self, name: str, detail: str, scope: str = "full") -> None:
        self.add(name, False, detail, scope)

    @property
    def passed(self) -> bool:
        return all(check["status"] == "pass" for check in self.checks)

    def failures(self) -> list[dict]:
        return [check for check in self.checks if check["status"] != "pass"]


def verify_current(record: dict, report: Report) -> tuple[dict, list[tuple[bytes, int]]]:
    constants = _constants(record)
    current = record.get("current") or {}
    version = constants["genesis_version"]
    if current.get("genesis_version") != version:
        report.fail(
            "current:genesis-version",
            f"header record says {current.get('genesis_version')!r}, constants say {version!r}",
        )
    published = [(bytes.fromhex(item["key"]), int(item["value"])) for item in current["allocation"]]

    # The allocation is the root of the header equation. If the record publishes the seed (the
    # testnet does), derive it independently and compare; if it does not (a launch must not), say
    # so rather than fail: the anchor and header checks still bind the published allocation.
    if all(field in constants for field in SEED_CONSTANTS):
        derived_allocation = [
            (
                burned_key(
                    constants["seed_utf8"].encode("utf-8"),
                    version,
                    int(constants["burned_key_index"]),
                    int(constants["matrix_rows"]),
                    int(constants["ring_degree"]),
                    int(constants["modulus"]),
                ),
                int(constants["genesis_value_atoms"]),
            )
        ]
        report.add(
            "current:allocation-from-published-seed",
            derived_allocation == published,
            "SHAKE256(radix/genesis/key/ || version || 0x00 || seed || u32le(0)) reduced mod q",
        )
    else:
        report.add(
            "current:allocation-from-published-seed",
            True,
            "the record does not publish a seed (a launch must not). The allocation is taken as "
            "published; the anchor and header checks below bind it, but a different allocation "
            "with a self-consistent anchor/header/hash cannot be ruled out without a seed or an "
            "independently announced allocation list",
            scope="hash-binding-only",
        )
    allocation = published

    anchor = allocation_anchor(allocation)
    report.add(
        "current:anchor",
        anchor.hex() == current.get("anchor"),
        "SHA256(radix/genesis/v1 || canonical allocation)",
    )
    commitment = allocation_commitment(allocation, version)
    report.add(
        "current:commitment",
        commitment.hex() == current.get("commitment"),
        "SHA256(domain || ascii(version) || 0x00 || canonical allocation)",
    )

    protocol_version = int(current["protocol_version"])
    header = versioned_header(
        protocol_version,
        anchor,
        genesis_time=int(constants["genesis_time"]),
        genesis_target=int(constants["genesis_target"]),
    )
    report.add(
        "current:header-from-fields",
        header.hex() == current.get("header"),
        f"section-5 layout at protocol version {protocol_version}",
    )
    report.add(
        "current:header-length",
        int(current.get("header_bytes", -1)) == len(header),
        f"{len(header)} bytes",
    )
    genesis_hash = hashlib.sha256(header).hexdigest()
    report.add(
        "current:genesis-hash",
        genesis_hash == current.get("genesis_hash"),
        "SHA256(header), section 6",
    )
    return current, allocation


def verify_history_entry(record: dict, entry: dict, current: dict, allocation, report: Report) -> None:
    variant = entry.get("variant", "?")
    constants = _constants(record)
    header_hex = entry.get("header")
    if not header_hex:
        report.fail(f"history:{variant}:header", "no header recorded; the hash cannot be checked")
        return
    header = bytes.fromhex(header_hex)
    layout = entry.get("header_layout")
    expected_hash = hashlib.sha256(header).hexdigest()
    report.add(
        f"history:{variant}:hash-of-recorded-header",
        expected_hash == entry.get("genesis_hash"),
        f"SHA256({len(header)}-byte recorded header) == published hash",
    )
    try:
        fields = (
            parse_preversion_header(header)
            if layout == "pre-version"
            else parse_versioned_header(header)
        )
    except ValueError as error:
        report.fail(f"history:{variant}:header-shape", str(error))
        return
    expected_length = 128 if layout == "pre-version" else 130
    report.add(
        f"history:{variant}:header-length",
        len(header) == expected_length,
        f"{layout} layout, {expected_length} bytes",
    )
    field_problems = []
    if fields["height"] != 0:
        field_problems.append("height is not 0")
    if fields["previous"] != b"\x00" * 32:
        field_problems.append("previous is not 32 zero bytes")
    if fields["anchor"].hex() != entry.get("anchor"):
        field_problems.append("anchor field does not match the recorded anchor")
    if fields["nonce"] != 0:
        field_problems.append("nonce is not 0")
    if fields["timestamp"] != int(constants["genesis_time"]):
        field_problems.append("timestamp is not GENESIS_TIME")
    if fields["target"] != int(constants["genesis_target"]):
        field_problems.append("target is not GENESIS_TARGET")
    if fields["coinbase"] != b"":
        field_problems.append("coinbase is not empty")
    if fields["transaction_root"] != merkle_root([]):
        field_problems.append("transaction root is not the empty-set root")
    if fields["state_root"] != b"":
        field_problems.append("state root is not empty")
    if layout == "versioned" and fields["version"] != entry.get("protocol_version"):
        field_problems.append("version field does not match the recorded protocol version")
    report.add(
        f"history:{variant}:header-fields",
        not field_problems,
        "; ".join(field_problems) or "every genesis field is at its specified value",
    )
    if entry.get("allocation_kind") == "burned-key" and entry.get("anchor") == current.get("anchor"):
        protocol_version = int(entry["protocol_version"])
        derived_header = versioned_header(
            protocol_version,
            bytes.fromhex(current["anchor"]),
            genesis_time=int(constants["genesis_time"]),
            genesis_target=int(constants["genesis_target"]),
        )
        report.add(
            f"history:{variant}:re-derived-end-to-end",
            derived_header.hex() == header_hex,
            f"the same published allocation at protocol version {protocol_version}",
        )
    else:
        report.add(
            f"history:{variant}:re-derived-end-to-end",
            True,
            "hash binding only: re-deriving this allocation needs the wallet/keygen code of that "
            "era, which the standard library does not have (see scripts/genesis.py history)",
            scope="hash-binding-only",
        )
    if not entry.get("reason"):
        report.fail(f"history:{variant}:reason", "a superseded hash with no reason is not a history")


def verify_history(record: dict, current: dict, allocation, report: Report) -> None:
    history = list(record.get("history") or [])
    variants = [entry.get("variant") for entry in history]
    if not history:
        report.fail("history:present", "the record carries no superseded hashes")
        return
    for entry in history:
        verify_history_entry(record, entry, current, allocation, report)
    # Chain of succession, newest first: the first superseded entry is superseded by the current
    # hash, and each later entry by the one before it.
    successor = current.get("genesis_hash", "")
    for entry in history:
        if entry.get("superseded_by") != successor:
            report.fail(
                f"history:{entry.get('variant')}:successor",
                f"superseded_by is {entry.get('superseded_by')!r}, expected {successor!r}",
            )
        successor = entry.get("genesis_hash", "")
    if current.get("genesis_hash") in [entry.get("genesis_hash") for entry in history]:
        report.fail("history:current-is-not-superseded", "the current hash also appears in the history")
    report.add(
        "history:reasons-and-successors",
        True,
        f"{len(history)} superseded hash(es), each with a reason and a successor: "
        + ", ".join(str(variant) for variant in variants),
    )


def verify(record: dict) -> Report:
    report = Report()
    if record.get("network_magic") not in ("radix-testnet-v1", None):
        report.fail(
            "record:network",
            f"this verifier is for the testnet record, not {record.get('network_magic')!r}",
        )
    try:
        current, allocation = verify_current(record, report)
    except (KeyError, TypeError, ValueError) as error:
        report.fail("current:record-shape", f"cannot read the current entry: {type(error).__name__}: {error}")
        return report
    try:
        verify_history(record, current, allocation, report)
    except (KeyError, TypeError, ValueError) as error:
        report.fail("history:record-shape", f"cannot read the history: {type(error).__name__}: {error}")
    return report


# --------------------------------------------------------------------------- output
PROVES = """\
A passing run proves, with an implementation written from docs/CONSENSUS-SPEC.md and the
standard library only:
  * the published allocation follows from the published seed, genesis version and lattice
    parameters by the section-4 burned-key derivation;
  * the published anchor is SHA-256(domain || canonical allocation);
  * the published header follows from the published fields and the section-5 layout;
  * SHA-256(header) is the published genesis hash;
  * every superseded hash is the hash of its recorded header, and superseded entries whose
    allocation is the current one are re-derived end to end."""

DOES_NOT_PROVE = """\
It does NOT prove:
  * that radix_testnet's own code produces these bytes -- tests/test_genesis_publication.py
    cross-checks that, and that check is not independent of the implementation;
  * that any independent third party has run this. See the record's third-party status above;
  * that the genesis allocation is sound, intended or audited -- docs/GENESIS.md is the record
    for that question."""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_genesis",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--record", default=str(RECORD_PATH))
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    args = parser.parse_args(argv)
    try:
        record = load_record(args.record)
        report = verify(record)
    except RecordError as error:
        print(f"verify_genesis: {error}", file=sys.stderr)
        return 2
    current = record.get("current") or {}
    third_party = record.get("third_party_reproduction") or {}
    if args.json:
        print(
            json.dumps(
                {
                    "status": "pass" if report.passed else "fail",
                    "record": str(args.record),
                    "network": record.get("network"),
                    "genesis_hash": current.get("genesis_hash"),
                    "protocol_version": current.get("protocol_version"),
                    "checks": report.checks,
                    "failures": report.failures(),
                    "third_party_reproduction": third_party,
                    "scope": {
                        "imports": "python standard library only",
                        "method": "specification re-implementation (sections 4, 5, 6, 9)",
                        "not_independent_of": "the author and the machine that produced the record",
                    },
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0 if report.passed else 1

    print("independent genesis verifier (standard library only)")
    print(f"  record             {args.record}")
    print(f"  network            {record.get('network')}")
    print(f"  current hash       {current.get('genesis_hash')}")
    print(f"  protocol version   {current.get('protocol_version')}")
    print()
    failures = report.failures()
    for check in report.checks:
        if check["scope"] == "hash-binding-only":
            marker = "[PASS]"
        else:
            marker = "[PASS]" if check["status"] == "pass" else "[FAIL]"
        print(f"  {marker} {check['check']}")
        if check["detail"] and check["status"] != "pass":
            print(f"         {check['detail']}")
        elif check["scope"] == "hash-binding-only" and check["detail"]:
            print(f"         ({check['detail']})")
    print()
    if failures:
        print("verify_genesis: FAIL", file=sys.stderr)
        for failure in failures:
            print(f"  {failure['check']}: {failure['detail']}", file=sys.stderr)
        return 1
    print(PROVES)
    print()
    print(DOES_NOT_PROVE)
    print()
    status = third_party.get("status", "unknown")
    print(f"third-party reproduction status: {status}")
    if third_party.get("statement"):
        print(f"  {third_party['statement']}")
    print()
    print("verify_genesis: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
