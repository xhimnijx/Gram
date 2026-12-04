"""Deterministic, standard-library rehearsal of a three-party genesis ceremony.

AI role-play experiment - not a real multi-party ceremony, no security guarantee.

**What this is.** A rehearsal of the multi-party genesis ceremony that PLAN E-3 asks for and
`docs/BLOCKED.md` records as blocked on "three independent parties and a place to meet". Three
simulated parties (A, B, C) contribute entropy through a commit-reveal exchange; the ceremony
combines their contributions into one launch seed; the seed is fed through *the repository's real
genesis rules* (`docs/CONSENSUS-SPEC.md` sections 4, 5, 6 and 9) to produce a launch-parameter
candidate: burned allocation, anchor, commitment, 130-byte versioned header, and genesis hash. The
same functions are then run over the published testnet inputs from `docs/GENESIS-HASH.md`; they must
reproduce the documented testnet genesis hash exactly, which is what makes this a rehearsal of the
real rules rather than a toy that merely resembles them.

**What it is not.** This is one process on one machine. The "three parties" are three deterministic
byte strings, not three people, three machines, or three independent organisations. No air gap is
crossed, no notary witnesses anything, and nothing here is wired into consensus: this script imports
only the Python standard library and writes nothing unless asked (`--transcript-out`). The label
below is part of every report it prints, and the candidate hash it derives is a *rehearsal for launch
parameters*, not the current testnet identity and not a published network. A real ceremony needs
independent humans, independent hardware, an air-gapped transcript exchange and a published
allocation; this file is the deterministic part that can be tested before any of that exists.

**What it computes, in order.**

1. Deterministic simulated contributions (`party_contribution`), their commitments
   (`commitment_for`), the reveal phase and the commitment checks.
2. The combined launch seed: `SHA256(combine-domain || party_id || u32le(len) || contribution ...)`
   in canonical party order, so the order in which reveals arrive cannot change the result.
3. The launch-parameter candidate via the documented rules: burned key by hash-to-key, canonical
   allocation, anchor, commitment, section-5 header, `SHA256(header)`.
4. The **conformity check**: derive the current testnet genesis from the published record's seed and
   constants and compare with the documented hash. That shows the pipeline implements the repo's
   actual genesis construction; it does not make the rehearsal the testnet.
5. Three reproducibility properties: same inputs give the same bytes; all six reveal orders give the
   same bytes; and the candidate block can be re-derived from its *published allocation alone*, which
   is the property a third party can check without the seed.
6. Refusal paths, each with its own exit code: a party absent or aborting, a duplicate contribution,
   and a commitment/reveal mismatch. A ceremony that cannot satisfy every party is not quietly
   completed with fewer.

Usage:

    python experiments/ai_only/genesis_ceremony.py                 # happy path, RESULT lines
    python experiments/ai_only/genesis_ceremony.py --json
    python experiments/ai_only/genesis_ceremony.py --transcript-out %TEMP%\\ceremony.json
    python experiments/ai_only/genesis_ceremony.py --absent-party C      # exit 3
    python experiments/ai_only/genesis_ceremony.py --abort-party B       # exit 3
    python experiments/ai_only/genesis_ceremony.py --duplicate-contribution  # exit 4
    python experiments/ai_only/genesis_ceremony.py --tamper-party A      # exit 5

Exit codes:

    0  every check passed (the happy path)
    1  a rehearsal check failed: reproducibility, conformity, or a refusal not refused
    2  the tool could not run: bad arguments or an unreadable published record
    3  a party was absent or aborted; no candidate genesis was produced
    4  two parties revealed the same contribution bytes; the ceremony refused
    5  a revealed contribution did not match its commitment; the ceremony refused

The rehearsal is deterministic by design and has no network, time or environment dependency other
than the repository path it is run from. Runtime is well under a second per ceremony plus, when it
self-replays, a few short interpreter starts.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import pathlib
import re
import subprocess
import sys

#: Required on every artifact of the AI-only experiment. Printed at the top and bottom of the
#: human report, carried in the JSON, and stored in the transcript: a rehearsal that can be
#: mistaken for a real ceremony is worse than no rehearsal.
LABEL = "AI role-play experiment — not a real multi-party ceremony, no security guarantee."

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECORD_PATH = ROOT / "docs" / "GENESIS-HASH.md"
RECORD_NAME = "radix-genesis-hash"
RECORD_VERSION = 1

#: Domain separators. The genesis domains are from `docs/CONSENSUS-SPEC.md` section 4 and are
#: literals on purpose: they are re-spelled here rather than imported, so the rehearsal is an
#: independent implementation of the documented rule and a changed constant in the chain shows up
#: as a failed conformity check instead of being silently inherited.
CONTRIBUTION_DOMAIN = b"radix/genesis/ceremony/contribution/v1"
COMMIT_DOMAIN = b"radix/genesis/ceremony/commit/v1"
COMBINE_DOMAIN = b"radix/genesis/ceremony/combine/v1"
SEED_FINGERPRINT_DOMAIN = b"radix/genesis/ceremony/seed-fingerprint/v1"
TRANSCRIPT_DOMAIN = b"radix/genesis/ceremony/transcript/v1"
GENESIS_DOMAIN = b"radix/genesis/v1"
BURNED_KEY_DOMAIN = b"radix/genesis/key/"

#: Section 9's empty-set Merkle root: `SHA3-256(0x02)`, a fixed constant, not the hash of nothing.
MERKLE_EMPTY = b"\x02"

#: The three simulated parties. There are exactly three because E-3 is about multi-party
#: independence, and because a duplicate contribution (two parties with the same entropy) is one of
#: the failure modes this rehearsal has to refuse.
PARTIES = ("A", "B", "C")

#: A rehearsal id, not a launch id. It is part of the transcript digest so a dry run cannot be
#: confused with a later one, but it is deliberately not derived from a date or a machine.
REHEARSAL_ID = "launch-candidate-rehearsal-v1"

#: The network name a launch would pair with its genesis hash. `docs/GENESIS-HASH.md` notes that the
#: block header does *not* commit to the magic, so this string does not move the hash; it is recorded
#: so the rehearsal cannot be mistaken for a real network, and the launch magic is a D22 decision.
CANDIDATE_NETWORK_MAGIC = "radix-launch-rehearsal-v1"

#: Rehearsal contributions. Public on purpose, deterministic on purpose: the whole point is that a
#: third party can re-run this file and get the same candidate hash. A real ceremony MUST use fresh
#: high-entropy secret contributions and MUST NOT commit them to a repository; `--party-secret`
#: exists so the rehearsal can also be run with other material, and the doc says what changes then.
DEFAULT_PARTY_SECRETS = {
    "A": b"rehearsal-party-alpha-not-a-launch-secret",
    "B": b"rehearsal-party-bravo-not-a-launch-secret",
    "C": b"rehearsal-party-charlie-not-a-launch-secret",
}

EXIT_OK = 0
EXIT_CHECK_FAILED = 1
EXIT_TOOL_ERROR = 2
EXIT_PARTY_ABSENT = 3
EXIT_DUPLICATE_CONTRIBUTION = 4
EXIT_COMMITMENT_MISMATCH = 5

#: Set in the environment of a self-replay child so a child can never recursively replay itself.
NO_REPLAY_ENV = "RADIX_CEREMONY_REHEARSAL_NO_REPLAY"

SCRIPT_PATH = pathlib.Path(__file__).resolve()


class ToolError(Exception):
    """The rehearsal cannot run: bad arguments, or the published record cannot be read."""


class CeremonyError(Exception):
    """The ceremony refused. `code` is the process exit code the refusal maps to."""

    def __init__(self, code: int, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.reason = reason
        self.detail = detail


# --------------------------------------------------------------------------- spec primitives
def empty_merkle_root() -> bytes:
    """`docs/CONSENSUS-SPEC.md` section 9: `empty_root = SHA3-256(0x02)`."""
    return hashlib.sha3_256(MERKLE_EMPTY).digest()


def burned_key(
    seed: bytes,
    genesis_version: str,
    index: int,
    matrix_rows: int,
    ring_degree: int,
    modulus: int,
) -> bytes:
    """Section 4's hash-to-key output, as the 2048 bytes the anchor is taken over.

    `SHAKE256(domain || ascii(version) || 0x00 || seed || u32le(index))` is read as
    `matrix_rows * ring_degree` little-endian u32 values, each reduced modulo q. No secret exists
    for the result: that is the burn, and it is why the allocation can be published while the seed
    stays private.
    """
    if len(seed) == 0:
        raise ToolError("the ceremony produced an empty seed; refusing to derive a genesis from it")
    material = (
        BURNED_KEY_DOMAIN
        + genesis_version.encode("ascii")
        + b"\x00"
        + seed
        + int(index).to_bytes(4, "little")
    )
    raw = hashlib.shake_256(material).digest(int(matrix_rows) * int(ring_degree) * 4)
    values = [
        int.from_bytes(raw[offset : offset + 4], "little") % int(modulus)
        for offset in range(0, len(raw), 4)
    ]
    return b"".join(value.to_bytes(4, "little") for value in values)


def canonical_allocation(allocation: list[tuple[bytes, int]]) -> bytes:
    """`sort(encode(key) || u64le(value))`: one order for the anchor and the commitment."""
    if not allocation:
        raise ToolError("an empty allocation would not be a genesis")
    return b"".join(sorted(key + int(value).to_bytes(8, "little") for key, value in allocation))


def allocation_anchor(allocation: list[tuple[bytes, int]]) -> bytes:
    """Section 4: `SHA256(b"radix/genesis/v1" || canonical_allocation)`."""
    return hashlib.sha256(GENESIS_DOMAIN + canonical_allocation(allocation)).digest()


def allocation_commitment(allocation: list[tuple[bytes, int]], genesis_version: str) -> bytes:
    """Section 4's off-chain commitment: it also covers the genesis version, unlike the header."""
    material = (
        GENESIS_DOMAIN
        + genesis_version.encode("ascii")
        + b"\x00"
        + canonical_allocation(allocation)
    )
    return hashlib.sha256(material).digest()


def versioned_header(
    protocol_version: int,
    anchor: bytes,
    genesis_time: int,
    genesis_target: int,
) -> bytes:
    """Section 5's versioned genesis header: 130 bytes, empty coinbase and empty state root.

    `u16le version || u64le height || previous 32 || anchor 32 || u64le nonce || u64le timestamp ||
    u64le target || coinbase || transaction root 32 || state root`. Genesis has height 0, nonce 0,
    32 zero previous bytes, no coinbase and no state root, so the header is exactly 130 bytes.
    """
    if not 0 <= int(protocol_version) <= 0xFFFF:
        raise ToolError(f"protocol version {protocol_version} does not fit the u16 header field")
    return b"".join(
        [
            int(protocol_version).to_bytes(2, "little"),
            (0).to_bytes(8, "little"),
            b"\x00" * 32,
            anchor,
            (0).to_bytes(8, "little"),
            int(genesis_time).to_bytes(8, "little"),
            int(genesis_target).to_bytes(8, "little"),
            empty_merkle_root(),
        ]
    )


# --------------------------------------------------------------------------- published record
_BLOCK_RE = re.compile(r"```json\s*\n(.*?)\n```", re.DOTALL)


def load_record(path: pathlib.Path | str = RECORD_PATH) -> dict:
    """Read the machine-readable record embedded in `docs/GENESIS-HASH.md`.

    The markdown is the publication and its fenced JSON block is the canonical form, so a human
    reads the history and a tool reads the same bytes. This function is a small independent reader
    of that record; it imports nothing from the chain.
    """
    path = pathlib.Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ToolError(f"cannot read the published genesis record at {path}: {error}") from None
    candidates: list[dict] = []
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
            f"the published record is version {record.get('record_version')!r}; this rehearsal "
            f"understands {RECORD_VERSION}"
        )
    for field in ("constants", "current"):
        if field not in record:
            raise ToolError(f"the published genesis record has no {field!r} field")
    return record


def _current_parameters(record: dict) -> dict:
    """The undocumented-input-free set of values the rehearsal needs from the published record."""
    constants = record["constants"]
    current = record["current"]
    required = (
        "genesis_version",
        "genesis_time",
        "genesis_target",
        "genesis_value_atoms",
        "burned_key_index",
        "matrix_rows",
        "ring_degree",
        "modulus",
    )
    missing = [field for field in required if field not in constants]
    if missing:
        raise ToolError(f"the published record is missing constants {missing}")
    return {
        "genesis_version": str(constants["genesis_version"]),
        "genesis_time": int(constants["genesis_time"]),
        "genesis_target": int(constants["genesis_target"]),
        "value_atoms": int(constants["genesis_value_atoms"]),
        "burned_key_index": int(constants["burned_key_index"]),
        "matrix_rows": int(constants["matrix_rows"]),
        "ring_degree": int(constants["ring_degree"]),
        "modulus": int(constants["modulus"]),
        "protocol_version": int(current["protocol_version"]),
    }


def launch_parameters(
    record: dict,
    *,
    protocol_version: int | None = None,
    genesis_time: int | None = None,
) -> dict:
    """The candidate's genesis parameters: the documented rules, plus launch-specific overrides.

    A launch is a *new genesis*, so it may deliberately choose a different protocol version or
    genesis time; everything else (genesis version, target, allocation value and lattice shape) is
    taken from the published record, which is itself derived from the chain. The one input the
    ceremony exists to supply is the seed.
    """
    parameters = _current_parameters(record)
    if protocol_version is not None:
        parameters["protocol_version"] = int(protocol_version)
    if genesis_time is not None:
        parameters["genesis_time"] = int(genesis_time)
    parameters["network_magic"] = CANDIDATE_NETWORK_MAGIC
    return parameters


# --------------------------------------------------------------------------- the ceremony
def default_contributions() -> dict[str, bytes]:
    """The deterministic simulated contributions, in canonical party order."""
    return {
        party: party_contribution(party, DEFAULT_PARTY_SECRETS[party]) for party in PARTIES
    }


def party_contribution(party: str, secret: bytes) -> bytes:
    """A party's contribution: `SHA256(contribution-domain || party || 0x00 || secret)`.

    The party id is part of the derivation so two parties who accidentally use the same secret still
    produce different contribution *bytes*' worth of commitment input -- but the ceremony detects
    and refuses equal contribution bytes anyway (see `run_ceremony`), because equal entropy is the
    failure the check exists for.
    """
    if party not in PARTIES:
        raise ToolError(f"unknown party {party!r}; the rehearsal has parties {list(PARTIES)}")
    return hashlib.sha256(CONTRIBUTION_DOMAIN + party.encode("ascii") + b"\x00" + secret).digest()


def commitment_for(party: str, contribution: bytes) -> bytes:
    """A party's commitment to its contribution, published before any reveal."""
    return hashlib.sha256(COMMIT_DOMAIN + party.encode("ascii") + b"\x00" + contribution).digest()


def combine_contributions(contributions: dict[str, bytes]) -> bytes:
    """Combine every party's contribution into the launch seed, order-independently.

    Contributions are sorted by party id and length-prefixed, so the seed depends on the *set* of
    (party, contribution) pairs, not on the order in which reveals arrive or are listed. That is
    what makes "who revealed first" irrelevant to the resulting chain, which is a property the
    rehearsal checks over all six permutations.
    """
    if set(contributions) != set(PARTIES):
        missing = sorted(set(PARTIES) - set(contributions))
        extra = sorted(set(contributions) - set(PARTIES))
        raise CeremonyError(
            EXIT_PARTY_ABSENT,
            "party-set",
            f"the ceremony has parties {sorted(contributions)}; missing {missing}, unexpected "
            f"{extra}. A ceremony is complete only when all three parties contribute.",
        )
    material = [COMBINE_DOMAIN]
    for party in PARTIES:
        contribution = bytes(contributions[party])
        material.append(party.encode("ascii"))
        material.append(len(contribution).to_bytes(4, "little"))
        material.append(contribution)
    return hashlib.sha256(b"".join(material)).digest()


def transcript_digest(transcript: dict) -> str:
    """A digest over the publishable ceremony record, canonical and reveal-order-independent.

    `reveal_order` is deliberately excluded: it is process detail, not ceremony identity. A digest
    that moved when the same three reveals arrived in a different order would make the transcript
    useless as a record of *what was agreed*.
    """
    projection = {
        "kind": transcript["kind"],
        "label": transcript["label"],
        "rehearsal_id": transcript["rehearsal_id"],
        "parties": transcript["parties"],
        "commitments": transcript["commitments"],
        "reveals": transcript["reveals"],
        "seed_fingerprint": transcript["seed_fingerprint"],
    }
    canonical = json.dumps(projection, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(TRANSCRIPT_DOMAIN + canonical).hexdigest()


def build_transcript(
    rehearsal_id: str,
    contributions: dict[str, bytes],
    seed: bytes,
    reveal_order: tuple[str, ...],
) -> dict:
    """The publishable ceremony record: commitments and fingerprints, never raw secret material.

    A real launch keeps the seed private (`docs/GENESIS.md`), so the record a ceremony publishes
    binds the contributions by commitment and the seed by fingerprint, and publishes the
    *allocation* -- which is what a third party can recompute. The raw contributions are used inside
    the ceremony and by the chair's verification, and are not written here.
    """
    commitments = {
        party: commitment_for(party, contributions[party]).hex() for party in PARTIES
    }
    reveals = {
        party: {
            "commitment": commitments[party],
            "contribution_sha256": hashlib.sha256(contributions[party]).hexdigest(),
            "verified": True,
        }
        for party in PARTIES
    }
    transcript = {
        "kind": "genesis-ceremony-rehearsal",
        "label": LABEL,
        "rehearsal_id": rehearsal_id,
        "parties": list(PARTIES),
        "commitments": commitments,
        "reveals": reveals,
        "reveal_order": list(reveal_order),
        "seed_fingerprint": hashlib.sha256(SEED_FINGERPRINT_DOMAIN + seed).hexdigest(),
    }
    transcript["transcript_digest"] = transcript_digest(transcript)
    return transcript


def derive_candidate(seed: bytes, parameters: dict) -> dict:
    """The launch-parameter candidate block, built by the documented genesis rules."""
    key = burned_key(
        seed,
        parameters["genesis_version"],
        parameters["burned_key_index"],
        parameters["matrix_rows"],
        parameters["ring_degree"],
        parameters["modulus"],
    )
    allocation = [(key, int(parameters["value_atoms"]))]
    anchor = allocation_anchor(allocation)
    commitment = allocation_commitment(allocation, parameters["genesis_version"])
    header = versioned_header(
        parameters["protocol_version"],
        anchor,
        parameters["genesis_time"],
        parameters["genesis_target"],
    )
    return {
        "network_magic": parameters["network_magic"],
        "genesis_version": parameters["genesis_version"],
        "protocol_version": int(parameters["protocol_version"]),
        "genesis_time": int(parameters["genesis_time"]),
        "genesis_target": int(parameters["genesis_target"]),
        "value_atoms": int(parameters["value_atoms"]),
        "header_layout": "versioned",
        "header_bytes": len(header),
        "header": header.hex(),
        "anchor": anchor.hex(),
        "commitment": commitment.hex(),
        "burn_key": key.hex(),
        "burn_key_sha256": hashlib.sha256(key).hexdigest(),
        "allocation": [{"key": key.hex(), "value": int(parameters["value_atoms"])}],
        "genesis_hash": hashlib.sha256(header).hexdigest(),
    }


def derive_from_allocation(allocation: list[tuple[bytes, int]], parameters: dict) -> dict:
    """Re-derive block zero from a published allocation alone, without the seed.

    This is the property that makes a privately seeded launch publicly checkable: the seed is
    upstream of the anchor, the header commits to the anchor, and the hash commits to the header, so
    anyone holding the published allocation can reproduce the genesis hash.
    """
    anchor = allocation_anchor(allocation)
    commitment = allocation_commitment(allocation, parameters["genesis_version"])
    header = versioned_header(
        parameters["protocol_version"],
        anchor,
        parameters["genesis_time"],
        parameters["genesis_target"],
    )
    return {
        "anchor": anchor.hex(),
        "commitment": commitment.hex(),
        "header": header.hex(),
        "header_bytes": len(header),
        "genesis_hash": hashlib.sha256(header).hexdigest(),
    }


def run_ceremony(
    contributions: dict[str, bytes] | None = None,
    *,
    parameters: dict,
    rehearsal_id: str = REHEARSAL_ID,
    reveal_order: tuple[str, ...] | None = None,
    absent_party: str | None = None,
    abort_party: str | None = None,
    duplicate_party: str | None = None,
    tamper_party: str | None = None,
) -> dict:
    """Run the commit-reveal ceremony once and derive the candidate.

    The failure switches exist so the refusal paths are exercised by the same code the happy path
    uses, not by an imitation of it. Each raises `CeremonyError` with the documented exit code:

    * `absent_party`: committed nothing;
    * `abort_party`: committed, then withheld the reveal;
    * `duplicate_party`: revealed exactly the same contribution bytes as another party;
    * `tamper_party`: revealed bytes that do not open its commitment.

    No failure produces a candidate genesis. A partial ceremony seed would be a different chain that
    three parties did not agree on, which is exactly what the fail-closed rule prevents.
    """
    base = default_contributions() if contributions is None else {
        str(party): bytes(contribution) for party, contribution in contributions.items()
    }
    unknown = sorted(set(base) - set(PARTIES))
    if unknown:
        raise ToolError(f"unknown party or parties {unknown}; the ceremony has parties {list(PARTIES)}")
    committed = dict(base)

    if duplicate_party is not None:
        _require_party(duplicate_party)
        donor = next(party for party in PARTIES if party != duplicate_party)
        if donor not in committed:
            raise CeremonyError(
                EXIT_PARTY_ABSENT,
                "party-absent",
                f"party {duplicate_party} can only duplicate a contribution from a present party; "
                f"{donor} is absent",
            )
        committed[duplicate_party] = committed[donor]

    # ---- commit phase ------------------------------------------------------
    if absent_party is not None:
        _require_party(absent_party)
        raise CeremonyError(
            EXIT_PARTY_ABSENT,
            "party-absent",
            f"party {absent_party} never submitted a commitment, so the ceremony cannot open. "
            "A three-party ceremony with two parties is a different ceremony, not a weaker one; "
            "no candidate genesis was produced.",
        )
    missing = [party for party in PARTIES if party not in committed]
    if missing:
        raise CeremonyError(
            EXIT_PARTY_ABSENT,
            "party-absent",
            f"parties {missing} submitted no commitment; no candidate genesis was produced",
        )
    commitments = {party: commitment_for(party, committed[party]) for party in PARTIES}

    # ---- reveal phase ------------------------------------------------------
    if abort_party is not None:
        _require_party(abort_party)
        raise CeremonyError(
            EXIT_PARTY_ABSENT,
            "party-aborted",
            f"party {abort_party} committed and then aborted, withholding its reveal. The seed "
            "depends on every committed contribution, so none is published and no candidate "
            "genesis was produced.",
        )
    revealed = dict(committed)
    if tamper_party is not None:
        _require_party(tamper_party)
        revealed[tamper_party] = hashlib.sha256(
            b"tampered-after-commitment/v1" + committed[tamper_party]
        ).digest()

    mismatched = [
        party
        for party in PARTIES
        if commitment_for(party, revealed[party]) != commitments[party]
    ]
    if mismatched:
        raise CeremonyError(
            EXIT_COMMITMENT_MISMATCH,
            "commitment-mismatch",
            f"party or parties {mismatched} revealed a contribution that does not open their "
            "published commitment. The commitment is binding against a changed contribution; the "
            "ceremony refuses rather than derive a seed nobody agreed to.",
        )

    if len(set(revealed.values())) != len(PARTIES):
        raise CeremonyError(
            EXIT_DUPLICATE_CONTRIBUTION,
            "duplicate-contribution",
            "two parties revealed the same contribution bytes. Either one party controls two "
            "identities or a contribution was replayed; in both cases the 'three independent "
            "contributions' assumption is false and the ceremony refuses.",
        )

    order = tuple(PARTIES) if reveal_order is None else tuple(reveal_order)
    if set(order) != set(PARTIES) or len(order) != len(PARTIES):
        raise ToolError(
            f"reveal_order must be a permutation of {list(PARTIES)}; got {list(reveal_order)}"
        )

    seed = combine_contributions(revealed)
    transcript = build_transcript(rehearsal_id, revealed, seed, order)
    candidate = derive_candidate(seed, parameters)
    return {"transcript": transcript, "candidate": candidate}


def _require_party(party: str) -> None:
    if party not in PARTIES:
        raise ToolError(f"unknown party {party!r}; the rehearsal has parties {list(PARTIES)}")


# --------------------------------------------------------------------------- conformity
def conformity_check(record: dict) -> dict:
    """Derive the *current testnet* genesis from the published record; compare with the record.

    This is the check that makes the rehearsal a rehearsal of the repo's rules: the same functions
    that build the candidate are fed the published testnet seed, version, lattice parameters and
    header constants, and must reproduce the published anchor, commitment, header and hash. A
    rehearsal pipeline that cannot reproduce the known testnet value is not evidence about launch
    parameters.
    """
    constants = record["constants"]
    current = record["current"]
    seed_text = constants.get("seed_utf8")
    if not seed_text:
        raise ToolError(
            "the published record does not publish a seed (a launch record must not), so this "
            "rehearsal cannot demonstrate conformity against it; use the testnet record"
        )
    version = str(constants["genesis_version"])
    parameters = _current_parameters(record)
    key = burned_key(
        seed_text.encode("utf-8"),
        version,
        parameters["burned_key_index"],
        parameters["matrix_rows"],
        parameters["ring_degree"],
        parameters["modulus"],
    )
    expected_allocation = [
        (bytes.fromhex(item["key"]), int(item["value"])) for item in current["allocation"]
    ]
    allocation = [(key, parameters["value_atoms"])]
    derived = derive_from_allocation(allocation, parameters)

    checks = [
        {
            "name": "conformity.allocation_from_published_seed",
            "ok": allocation == expected_allocation,
            "detail": "the published seed and version derive the published allocation key and value",
        },
        {
            "name": "conformity.anchor",
            "ok": derived["anchor"] == current.get("anchor"),
            "detail": derived["anchor"],
        },
        {
            "name": "conformity.commitment",
            "ok": derived["commitment"] == current.get("commitment"),
            "detail": derived["commitment"],
        },
        {
            "name": "conformity.header",
            "ok": derived["header"] == current.get("header"),
            "detail": f"{derived['header_bytes']} bytes",
        },
        {
            "name": "conformity.header_bytes",
            "ok": derived["header_bytes"] == current.get("header_bytes"),
            "detail": str(derived["header_bytes"]),
        },
        {
            "name": "conformity.genesis_hash",
            "ok": derived["genesis_hash"] == current.get("genesis_hash"),
            "detail": derived["genesis_hash"],
        },
        {
            "name": "conformity.protocol_version",
            "ok": int.from_bytes(bytes.fromhex(derived["header"])[0:2], "little")
            == int(current["protocol_version"]),
            "detail": str(current["protocol_version"]),
        },
    ]
    return {
        "ok": all(check["ok"] for check in checks),
        "checks": checks,
        "genesis_hash": current.get("genesis_hash"),
        "protocol_version": int(current["protocol_version"]),
        "network_magic": record.get("network_magic"),
        "fields": {
            "anchor": current.get("anchor"),
            "commitment": current.get("commitment"),
            "header": current.get("header"),
            "header_bytes": current.get("header_bytes"),
            "genesis_hash": current.get("genesis_hash"),
            "protocol_version": int(current["protocol_version"]),
        },
    }


# --------------------------------------------------------------------------- orchestration
def _check(checks: list[dict], name: str, ok: bool, detail: str = "") -> None:
    checks.append({"name": name, "ok": bool(ok), "detail": detail})


def _expect_refusal(parameters: dict, code: int, **kwargs) -> tuple[bool, str]:
    """Run the ceremony with a failure injected; pass only if it refuses with the expected code."""
    try:
        run_ceremony(parameters=parameters, **kwargs)
    except CeremonyError as error:
        return (
            error.code == code,
            f"exit {error.code} ({error.reason}): {error.detail[:160]}",
        )
    return False, "the ceremony completed despite the injected failure"


def rehearse(
    record: dict,
    *,
    contributions: dict[str, bytes] | None = None,
    rehearsal_id: str = REHEARSAL_ID,
    reveal_order: tuple[str, ...] | None = None,
    protocol_version: int | None = None,
    genesis_time: int | None = None,
) -> dict:
    """Run the whole rehearsal in one process and return checks, transcript and candidate.

    Pure with respect to the filesystem: it reads nothing (the caller supplies the parsed record)
    and writes nothing. `main` adds the cross-process replay and the reporting on top. Keeping the
    ceremony and the checks here is what lets the test exercise the same functions the script runs.
    """
    parameters = launch_parameters(
        record, protocol_version=protocol_version, genesis_time=genesis_time
    )
    checks: list[dict] = []
    honest = run_ceremony(
        contributions, parameters=parameters, rehearsal_id=rehearsal_id, reveal_order=reveal_order
    )
    transcript = honest["transcript"]
    candidate = honest["candidate"]

    _check(
        checks,
        "parties.three",
        transcript["parties"] == list(PARTIES),
        "three simulated parties: " + ", ".join(PARTIES),
    )
    committed = default_contributions() if contributions is None else contributions
    _check(
        checks,
        "commitments.bound",
        all(
            commitment_for(party, committed[party]).hex() == transcript["commitments"][party]
            for party in PARTIES
        )
        and len(set(transcript["commitments"].values())) == len(PARTIES),
        "each published commitment is over that party's contribution, and no two are equal",
    )
    _check(
        checks,
        "reveals.verified",
        all(transcript["reveals"][party]["verified"] for party in PARTIES),
        "every reveal opens its commitment",
    )

    # ---- the candidate depends on every contribution -----------------------
    used = []
    for party in PARTIES:
        altered = dict(default_contributions() if contributions is None else contributions)
        altered[party] = hashlib.sha256(b"altered-contribution/v1" + altered[party]).digest()
        altered_result = run_ceremony(
            altered, parameters=parameters, rehearsal_id=rehearsal_id
        )
        used.append(
            altered_result["candidate"]["genesis_hash"] != candidate["genesis_hash"]
        )
    _check(
        checks,
        "contributions.all_used",
        all(used),
        "changing any one party's contribution changes the candidate genesis hash",
    )

    # ---- reproducibility: same inputs, same bytes --------------------------
    again = run_ceremony(
        contributions, parameters=parameters, rehearsal_id=rehearsal_id, reveal_order=reveal_order
    )
    _check(
        checks,
        "reproducibility.same_inputs",
        again["candidate"] == candidate and again["transcript"] == transcript,
        "a second derivation from the same inputs produced identical bytes",
    )

    # ---- reproducibility: reveal order cannot change the chain -------------
    order_results = []
    for order in itertools.permutations(PARTIES):
        permuted = run_ceremony(
            contributions, parameters=parameters, rehearsal_id=rehearsal_id, reveal_order=order
        )
        order_results.append(
            permuted["candidate"]["genesis_hash"] == candidate["genesis_hash"]
            and permuted["transcript"]["transcript_digest"] == transcript["transcript_digest"]
        )
    _check(
        checks,
        "reproducibility.order_invariance",
        all(order_results),
        f"all {len(order_results)} reveal orders give one genesis hash and one transcript digest",
    )

    # ---- reproducibility from the published allocation alone ---------------
    allocation = [(bytes.fromhex(item["key"]), int(item["value"])) for item in candidate["allocation"]]
    from_allocation = derive_from_allocation(allocation, parameters)
    _check(
        checks,
        "reproducibility.from_published_allocation",
        from_allocation["genesis_hash"] == candidate["genesis_hash"]
        and from_allocation["anchor"] == candidate["anchor"],
        "the candidate block re-derives from its published allocation with no seed",
    )

    # ---- conformity with the current testnet genesis -----------------------
    conformity = conformity_check(record)
    for item in conformity["checks"]:
        _check(checks, item["name"], item["ok"], item["detail"])
    _check(
        checks,
        "conformity.current_testnet",
        conformity["ok"],
        "the documented current testnet genesis reproduces: "
        + str(conformity["genesis_hash"]),
    )
    _check(
        checks,
        "conformity.candidate_is_distinct",
        candidate["genesis_hash"] != conformity["genesis_hash"],
        "the rehearsal candidate and the current testnet genesis are different network identities",
    )

    # ---- refusal paths, exercised through the same ceremony code -----------
    refusal_specs = (
        ("refusal.absent_party", EXIT_PARTY_ABSENT, {"absent_party": "C"}),
        ("refusal.aborted_party", EXIT_PARTY_ABSENT, {"abort_party": "B"}),
        ("refusal.duplicate_contribution", EXIT_DUPLICATE_CONTRIBUTION, {"duplicate_party": "C"}),
        ("refusal.commitment_mismatch", EXIT_COMMITMENT_MISMATCH, {"tamper_party": "A"}),
    )
    refusals = {}
    for name, code, kwargs in refusal_specs:
        ok, detail = _expect_refusal(parameters, code, contributions=contributions, **kwargs)
        refusals[name] = {"ok": ok, "detail": detail, "exit_code": code}
        _check(checks, name, ok, detail)

    return {
        "label": LABEL,
        "rehearsal_id": rehearsal_id,
        "status": "PASS" if all(item["ok"] for item in checks) else "FAIL",
        "checks": checks,
        "refusals": refusals,
        "transcript": transcript,
        "candidate": candidate,
        "conformity": conformity,
        "parameters": parameters,
    }


def rehearsal_fingerprint(result: dict) -> str:
    """One short digest of the rehearsal's identity, for the cross-process replay check."""
    material = json.dumps(
        {
            "transcript_digest": result["transcript"]["transcript_digest"],
            "genesis_hash": result["candidate"]["genesis_hash"],
            "burn_key_sha256": result["candidate"]["burn_key_sha256"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(b"radix/genesis/ceremony/fingerprint/v1" + material).hexdigest()


# --------------------------------------------------------------------------- cross-process
def _self_run(argv: list[str]) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env[NO_REPLAY_ENV] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH)] + argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )


def _common_child_args(
    record_path: pathlib.Path | str,
    rehearsal_id: str,
    party_secrets: dict[str, str],
    protocol_version: int | None,
    genesis_time: int | None,
) -> list[str]:
    argv = ["--record", str(record_path), "--rehearsal-id", rehearsal_id]
    for party in PARTIES:
        if party in party_secrets:
            argv += ["--party-secret", f"{party}={party_secrets[party]}"]
    if protocol_version is not None:
        argv += ["--protocol-version", str(protocol_version)]
    if genesis_time is not None:
        argv += ["--genesis-time", str(genesis_time)]
    return argv


def cross_process_checks(
    result: dict,
    *,
    record_path: pathlib.Path | str,
    party_secrets: dict[str, str],
    protocol_version: int | None = None,
    genesis_time: int | None = None,
) -> list[dict]:
    """A separate interpreter must produce the same rehearsal, and refuse the same failures.

    "Reproducible across runs" is not provable inside one process: module-level state could make two
    calls agree with each other and disagree with a fresh run. This replays the whole ceremony in a
    child interpreter and compares a fingerprint of the transcript and the candidate, then replays
    each refusal path and checks the child's exit code. The child is marked so it cannot replay
    itself.
    """
    checks: list[dict] = []
    expected = rehearsal_fingerprint(result)
    base = _common_child_args(
        record_path, result["rehearsal_id"], party_secrets, protocol_version, genesis_time
    )
    try:
        child = _self_run(base + ["--emit", "fingerprint"])
    except (OSError, subprocess.SubprocessError) as error:
        _check(checks, "reproducibility.cross_process", False, f"replay failed to start: {error}")
        return checks
    fingerprint = ""
    for line in child.stdout.splitlines():
        if line.startswith("fingerprint="):
            fingerprint = line.split("=", 1)[1].strip()
    _check(
        checks,
        "reproducibility.cross_process",
        child.returncode == 0 and fingerprint == expected,
        f"child interpreter exit {child.returncode}, fingerprint {fingerprint[:16]}... "
        f"(expected {expected[:16]}...)",
    )

    refusal_flags = (
        ("failure.absent_party_exit_code", ["--absent-party", "C"], EXIT_PARTY_ABSENT),
        ("failure.aborted_party_exit_code", ["--abort-party", "B"], EXIT_PARTY_ABSENT),
        (
            "failure.duplicate_contribution_exit_code",
            ["--duplicate-contribution"],
            EXIT_DUPLICATE_CONTRIBUTION,
        ),
        ("failure.tamper_party_exit_code", ["--tamper-party", "A"], EXIT_COMMITMENT_MISMATCH),
    )
    for name, flags, expected_code in refusal_flags:
        try:
            child = _self_run(base + flags)
        except (OSError, subprocess.SubprocessError) as error:
            _check(checks, name, False, f"refusal replay failed to start: {error}")
            continue
        refused = "RESULT ceremony.refused=" in child.stdout
        _check(
            checks,
            name,
            child.returncode == expected_code and refused,
            f"child exit {child.returncode} (expected {expected_code}), refused={refused}",
        )
    return checks


# --------------------------------------------------------------------------- reporting
def _print_human(result: dict) -> None:
    candidate = result["candidate"]
    conformity = result["conformity"]
    current = conformity["fields"]
    transcript = result["transcript"]

    print(LABEL)
    print("genesis ceremony rehearsal: deterministic, standard-library, not wired into consensus")
    print()
    print("CEREMONY (simulated 3 parties, one process, one machine - not three people)")
    print(f"  rehearsal id         {result['rehearsal_id']}")
    print(f"  parties              {', '.join(transcript['parties'])} (simulated)")
    for party in transcript["parties"]:
        print(f"  commitment {party}        {transcript['commitments'][party]}")
    for party in transcript["parties"]:
        reveal = transcript["reveals"][party]
        print(f"  reveal {party}            verified, commitment opens (fingerprint "
              f"{reveal['contribution_sha256'][:32]}...)")
    print(f"  seed fingerprint     {transcript['seed_fingerprint']}")
    print("  (raw contributions and the combined seed are deliberately never printed)")
    print(f"  transcript digest    {transcript['transcript_digest']}")
    print()
    print("CURRENT TESTNET GENESIS (documented in docs/GENESIS-HASH.md; NOT a ceremony output)")
    print(f"  genesis hash         {current['genesis_hash']}")
    print(f"  network magic        {conformity['network_magic']}")
    print(f"  protocol version     {conformity['protocol_version']}")
    print(f"  anchor               {current['anchor']}")
    print(f"  commitment           {current['commitment']}")
    print(f"  conformity           {'PASS' if conformity['ok'] else 'FAIL'} "
          f"(allocation, anchor, commitment, header, header length and hash reproduce)")
    print()
    print("LAUNCH-PARAMETER REHEARSAL CANDIDATE (a different network identity; NOT the current")
    print("testnet, NOT a published network, NOT a real ceremony output)")
    print(f"  network magic        {candidate['network_magic']} (placeholder; a launch name is a "
          f"D22 decision)")
    print(f"  genesis version      {candidate['genesis_version']}")
    print(f"  protocol version     {candidate['protocol_version']}")
    print(f"  genesis time         {candidate['genesis_time']}")
    print(f"  genesis target       {candidate['genesis_target']}")
    print(f"  allocation           {len(candidate['allocation'])} note, "
          f"{candidate['value_atoms']} atoms, burned hash-to-key (no secret exists)")
    print(f"  burn key sha256      {candidate['burn_key_sha256']}")
    print(f"  burn key (2048 B)    {candidate['burn_key']}")
    print(f"  anchor               {candidate['anchor']}")
    print(f"  commitment           {candidate['commitment']}")
    print(f"  header ({candidate['header_bytes']} B)       {candidate['header']}")
    print(f"  genesis hash         {candidate['genesis_hash']}")
    print()
    print("CHECKS")
    for check in result["checks"]:
        if check["name"] in {item["name"] for item in conformity["checks"]}:
            continue
        marker = "PASS" if check["ok"] else "FAIL"
        print(f"  RESULT {check['name']}={marker}  {check['detail']}")
    print(f"  RESULT candidate.genesis_hash={candidate['genesis_hash']}")
    print(f"  RESULT current_testnet.genesis_hash={current['genesis_hash']}")
    print(f"  RESULT seed.fingerprint={transcript['seed_fingerprint']}")
    print(f"  RESULT transcript.digest={transcript['transcript_digest']}")
    print(f"  RESULT burn_key.sha256={candidate['burn_key_sha256']}")
    print(f"  RESULT overall={result['status']}")
    print()
    print(
        "REHEARSAL ONLY. The launch-parameter candidate hash above is a dry run for launch "
        "parameters. It is not the current testnet genesis "
        f"({current['genesis_hash']}) and it is not a published network identity."
    )
    print(LABEL)


def _public_record(result: dict) -> dict:
    """The JSON/transcript form: publishable ceremony record, candidate record and checks."""
    return {
        "label": result["label"],
        "kind": "genesis-ceremony-rehearsal",
        "rehearsal_id": result["rehearsal_id"],
        "status": result["status"],
        "checks": result["checks"],
        "refusals": result["refusals"],
        "transcript": result["transcript"],
        "candidate": result["candidate"],
        "current_testnet": result["conformity"]["fields"],
        "parameters": result["parameters"],
        "note": (
            "AI role-play experiment. The candidate is a rehearsal for launch parameters, not a "
            "real multi-party ceremony and not a published network identity."
        ),
    }


# --------------------------------------------------------------------------- command line
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="genesis_ceremony",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--record", default=str(RECORD_PATH), help="the published genesis record")
    parser.add_argument("--rehearsal-id", default=REHEARSAL_ID, help="name this rehearsal")
    parser.add_argument(
        "--party-secret",
        action="append",
        default=[],
        metavar="PARTY=SECRET",
        help="rehearsal contribution material for one party; repeatable. A launch must use fresh "
        "secret contributions, never committed to a repository",
    )
    parser.add_argument(
        "--protocol-version",
        type=int,
        default=None,
        help="a launch-specific protocol version for the candidate (default: the recorded one)",
    )
    parser.add_argument(
        "--genesis-time",
        type=int,
        default=None,
        help="a launch-specific genesis time for the candidate (default: the recorded one)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable reheasal report")
    parser.add_argument(
        "--transcript-out",
        default=None,
        help="also write the publishable transcript and candidate record as JSON to this path",
    )
    parser.add_argument(
        "--no-cross-process",
        action="store_true",
        help="skip the separate-interpreter replay checks",
    )
    parser.add_argument(
        "--emit",
        choices=("fingerprint",),
        default=None,
        help=argparse.SUPPRESS,
    )
    failures = parser.add_mutually_exclusive_group()
    failures.add_argument(
        "--absent-party",
        choices=PARTIES,
        default=None,
        help="simulate a party that never commits: exit 3",
    )
    failures.add_argument(
        "--abort-party",
        choices=PARTIES,
        default=None,
        help="simulate a party that commits and then aborts: exit 3",
    )
    failures.add_argument(
        "--duplicate-contribution",
        action="store_true",
        help="simulate two parties revealing the same contribution bytes: exit 4",
    )
    failures.add_argument(
        "--tamper-party",
        choices=PARTIES,
        default=None,
        help="simulate a party whose reveal does not open its commitment: exit 5",
    )
    return parser


def _contributions_from_args(party_secrets: dict[str, str]) -> dict[str, bytes]:
    contributions = default_contributions()
    for party, secret in party_secrets.items():
        contributions[party] = party_contribution(party, secret.encode("utf-8"))
    return contributions


def _parse_party_secrets(raw: list[str]) -> dict[str, str]:
    secrets: dict[str, str] = {}
    for item in raw:
        if "=" not in item:
            raise ToolError(f"--party-secret must be PARTY=SECRET, got {item!r}")
        party, secret = item.split("=", 1)
        party = party.strip().upper()
        if party not in PARTIES:
            raise ToolError(f"--party-secret party must be one of {list(PARTIES)}, got {party!r}")
        if not secret:
            raise ToolError(f"--party-secret for party {party} is empty")
        secrets[party] = secret
    return secrets


def _write_transcript(path: pathlib.Path | str, result: dict) -> None:
    payload = _public_record(result)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _emit_fingerprint(args, contributions: dict[str, bytes], record: dict) -> int:
    parameters = launch_parameters(
        record,
        protocol_version=args.protocol_version,
        genesis_time=args.genesis_time,
    )
    honest = run_ceremony(
        contributions, parameters=parameters, rehearsal_id=args.rehearsal_id
    )
    print("fingerprint=" + rehearsal_fingerprint({"transcript": honest["transcript"],
                                                  "candidate": honest["candidate"]}))
    return EXIT_OK


def _run_failure_mode(args, contributions: dict[str, bytes], record: dict) -> int:
    parameters = launch_parameters(
        record,
        protocol_version=args.protocol_version,
        genesis_time=args.genesis_time,
    )
    kwargs: dict[str, object] = {"contributions": contributions}
    if args.absent_party is not None:
        kwargs["absent_party"] = args.absent_party
    elif args.abort_party is not None:
        kwargs["abort_party"] = args.abort_party
    elif args.duplicate_contribution:
        kwargs["duplicate_party"] = "C"
    elif args.tamper_party is not None:
        kwargs["tamper_party"] = args.tamper_party
    try:
        run_ceremony(parameters=parameters, rehearsal_id=args.rehearsal_id, **kwargs)
    except CeremonyError as error:
        print(LABEL)
        print(f"CEREMONY REFUSED ({error.reason})")
        print(f"  {error.detail}")
        print(f"  RESULT ceremony.refused={error.reason}")
        print(f"  RESULT failure.exit_code={error.code}")
        print("  RESULT candidate.genesis_hash=(none: no candidate was produced)")
        print(LABEL)
        return error.code
    print(LABEL)
    print("REHEARSAL CHECK FAILED: the injected failure was not refused")
    print("  RESULT ceremony.refused=False")
    print("  RESULT overall=FAIL")
    print(LABEL)
    return EXIT_CHECK_FAILED


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        record = load_record(args.record)
        party_secrets = _parse_party_secrets(args.party_secret)
        contributions = _contributions_from_args(party_secrets)
    except ToolError as error:
        print(f"genesis ceremony rehearsal: {error}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    if args.emit == "fingerprint":
        try:
            return _emit_fingerprint(args, contributions, record)
        except (ToolError, CeremonyError) as error:
            print(f"genesis ceremony rehearsal: {error}", file=sys.stderr)
            return EXIT_TOOL_ERROR

    if (
        args.absent_party is not None
        or args.abort_party is not None
        or args.duplicate_contribution
        or args.tamper_party is not None
    ):
        return _run_failure_mode(args, contributions, record)

    try:
        result = rehearse(
            record,
            contributions=contributions,
            rehearsal_id=args.rehearsal_id,
            protocol_version=args.protocol_version,
            genesis_time=args.genesis_time,
        )
    except (ToolError, CeremonyError) as error:
        print(f"genesis ceremony rehearsal: {error}", file=sys.stderr)
        return EXIT_TOOL_ERROR

    if not args.no_cross_process and not os.environ.get(NO_REPLAY_ENV):
        result["checks"].extend(
            cross_process_checks(
                result,
                record_path=args.record,
                party_secrets=party_secrets,
                protocol_version=args.protocol_version,
                genesis_time=args.genesis_time,
            )
        )
        result["status"] = (
            "PASS" if all(item["ok"] for item in result["checks"]) else "FAIL"
        )

    if args.transcript_out:
        _write_transcript(args.transcript_out, result)
    if args.json:
        print(json.dumps(_public_record(result), indent=2, sort_keys=True))
    else:
        _print_human(result)
    return EXIT_OK if result["status"] == "PASS" else EXIT_CHECK_FAILED


if __name__ == "__main__":
    # The mandated label contains an em dash. Console output on Windows is often cp1252 and the
    # harness reads UTF-8, so write the report as UTF-8 when this file is the entry point. Pytest
    # imports `main` instead of running the file, so captured output is untouched.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, OSError, ValueError):
        pass
    raise SystemExit(main())
