"""Generate the executable consensus vectors in `docs/vectors/consensus-v1.json`.

Every value here is produced by the **current implementation**, not typed in by hand. The test in
`tests/test_consensus_vectors.py` re-derives each one from the inputs stored beside it, so a change
to the code that changes consensus behaviour fails the test rather than silently invalidating the
specification.

The vectors are deliberately *self-describing*: each carries the inputs needed to recompute its
output, so a second implementation can be checked against the JSON without reading this file.

D13 (the difficulty time-warp fix) added `difficulty_guards`: the two input guards -- monotone
timestamp sanitisation and the per-solve clamp -- are pinned as executable vectors, including the
independent review's legal attack sequence and the exact difference from the pre-D13 rule that the
hard fork invalidates. The `constants` section records `solve_clamp`, `protocol_version = 2` and
the retired version 1.

    python experiments/consensus_vectors.py            # rewrite the JSON
    python experiments/consensus_vectors.py --check    # fail if the JSON is stale
"""

from __future__ import annotations

import argparse
import json
import pathlib
import random
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_core.candidate_b.lattice import spend as SP  # noqa: E402
from radix_core.candidate_b.lattice import value_binding as VB  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_core.candidate_b.lattice.spend import Output  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import merkle  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import units  # noqa: E402

OUTPUT = ROOT / "docs" / "vectors" / "consensus-v1.json"
VERSION = 1


# --------------------------------------------------------------------- helpers


def hexed(value: bytes) -> str:
    return value.hex()


def note_polys(count: int, fill: int) -> list:
    """A deterministic key: `count` polynomials of one constant coefficient."""
    return [[fill] * SMILE.ring_degree for _ in range(count)]


def note_key(fill: int):
    """A deterministic key as it appears in a vector: nested lists of integers."""
    return tuple(tuple(poly) for poly in note_polys(SMILE.matrix_rows, fill))


def key_to_vector(key) -> list:
    return [list(poly) for poly in key]


def make_note(value: int, fill: int) -> Output:
    return Output(key=note_key(fill), value=value)


def refusal(callable_, *args, **kwargs) -> str:
    """Run something expected to fail and return its message."""
    try:
        callable_(*args, **kwargs)
    except Exception as error:  # noqa: BLE001 - the message is the vector
        return f"{type(error).__name__}: {error}"
    return "NO ERROR RAISED"


def fresh_chain() -> C.Chain:
    parameters = P.parameters()
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


# ------------------------------------------------------------------- sections


def constants() -> dict:
    return {
        "genesis_target": C.GENESIS_TARGET,
        "min_target": C.MIN_TARGET,
        "max_target": C.MAX_TARGET,
        "target_interval": C.TARGET_INTERVAL,
        "bootstrap_blocks": C.BOOTSTRAP_BLOCKS,
        "bootstrap_step": C.BOOTSTRAP_STEP,
        "lwma_window": C.LWMA_WINDOW,
        "median_window": C.MEDIAN_WINDOW,
        "future_drift": C.FUTURE_DRIFT,
        "work_unit": C.WORK_UNIT,
        "max_block_bytes": C.MAX_BLOCK_BYTES,
        "max_transactions": C.MAX_TRANSACTIONS,
        "max_proof_bytes": C.MAX_PROOF_BYTES,
        "coinbase_maturity": C.COINBASE_MATURITY,
        "min_fee_atoms": C.MIN_FEE_ATOMS,
        "mempool_max": C.MEMPOOL_MAX,
        "decoys": C.DECOYS,
        "initial_reward_atoms": C.INITIAL_REWARD_ATOMS,
        "tail_reward_atoms": C.TAIL_REWARD_ATOMS,
        "decay_blocks": C.DECAY_BLOCKS,
        "tail_end_blocks": C.TAIL_END_BLOCKS,
        "treasury_bps": C.TREASURY_BPS,
        "supply_cap_atoms": C.SUPPLY_CAP_ATOMS,
        "atoms_per_unit": units.ATOMS_PER_UNIT,
        "decimals": units.DECIMALS,
        "genesis_time": C.GENESIS_TIME,
        "genesis_previous": hexed(C.GENESIS_PREVIOUS),
        "genesis_version": P.GENESIS_VERSION,
        "genesis_notes": P.GENESIS_NOTES,
        "genesis_value_atoms": P.GENESIS_VALUE,
        "genesis_allocation_atoms": P.GENESIS_VALUE * P.GENESIS_NOTES,
        "protocol_version": C.PROTOCOL_VERSION,
        "min_protocol_version": C.MIN_PROTOCOL_VERSION,
        "retired_protocol_versions": sorted(C.RETIRED_PROTOCOL_VERSIONS),
        # D13: the input guards of the difficulty rule. One solve time is weighted as at most
        # `solve_clamp * target_interval` seconds, and timestamps are sanitised monotonically
        # before the solve is taken; a second implementation that omits either computes a
        # different target on any adversarial history (and every history with a solve over
        # `solve_time_ceiling_seconds`, or an out-of-order timestamp step).
        "solve_clamp": C.SOLVE_CLAMP,
        "solve_time_ceiling_seconds": C.SOLVE_CLAMP * C.TARGET_INTERVAL,
        "finality_depth": C.FINALITY_DEPTH,
        "network_magic": hexed(SP.NETWORK_MAGIC),
        "spend_tag": hexed(SP.SPEND_TAG),
        "hash_function": "sha256",
        "merkle_hash_function": "sha3-256",
        # PLAN S-4: transaction envelope version, and the domain-separated ring key reference.
        # PLAN P0-1: version 4 kept the same fields and changed the verification statement.
        # PLAN F-2: version 5 is the compact encoding; the constant and the reference width are
        # the wire-visible marks of the change.
        "envelope_version": C.ENVELOPE_VERSION,
        "retired_envelopes": sorted(C.RETIRED_ENVELOPES),
        "envelope_fields": sorted(C.ENVELOPE_FIELDS),
        "ring_key_hash_domain": C.RING_KEY_HASH_DOMAIN.decode("ascii"),
        "ring_reference_bytes": C.RING_REFERENCE_BYTES,
        "ring_reference_encoding": "unpadded-base64url",
        "hash_bytes": C.HASH_BYTES,
        # PLAN P0-1: the value binding's public constant and its bound. Both are consensus: a
        # second implementation that derives a different shift, or allows a different maximum
        # atom, derives a different statement or accepts a value that must be refused.
        "max_atom": C.MAX_ATOM,
        "value_shift_domain": VB.VALUE_SHIFT_TAG.decode("ascii"),
    }


def header_vectors() -> list:
    """Header bytes, block hash, and the proof-of-work comparison."""
    vectors = []
    fields = dict(
        # The protocol version is the FIRST field of the header (L-9). The vector carries it
        # explicitly so an implementation that omits it produces a different, failing hash.
        version=C.PROTOCOL_VERSION,
        height=1,
        previous=b"\x11" * 32,
        anchor=b"\x22" * 32,
        nonce=7,
        timestamp=1_700_000_120,
        target=C.GENESIS_TARGET,
        coinbase=b"\x33" * (SMILE.matrix_rows * SMILE.ring_degree * 4),
        state_root=b"\x44" * 32,
    )
    payloads = [
        {"v": 1, "fee": 3, "tag": "alpha"},
        {"v": 1, "fee": 7, "tag": "beta"},
    ]
    for name, transactions in (("empty", ()), ("two", tuple(payloads))):
        block = C.Block(transactions=transactions, **fields)
        vectors.append(
            {
                "name": name,
                "fields": {
                    # The version is part of the header and must be in the vector's fields, or an
                    # implementation reconstructing the block from these fields defaults it to 0
                    # and produces a different hash than the vector's own header.
                    "version": fields["version"],
                    "height": fields["height"],
                    "previous": hexed(fields["previous"]),
                    "anchor": hexed(fields["anchor"]),
                    "nonce": fields["nonce"],
                    "timestamp": fields["timestamp"],
                    "target": fields["target"],
                    "coinbase": hexed(fields["coinbase"]),
                    "state_root": hexed(fields["state_root"]),
                    "transactions": [dict(p) for p in transactions],
                },
                "transaction_root": hexed(block.transaction_root()),
                "header": hexed(block.header()),
                "header_bytes": len(block.header()),
                "block_hash": hexed(block.block_hash()),
                "pow_first_8_bytes_big_endian": int.from_bytes(block.block_hash()[:8], "big"),
                "meets_power": block.meets_power(),
            }
        )
    return vectors


def transaction_vectors() -> list:
    """Canonical payload bytes and ids for realistic version 5 envelopes.

    These do not have to *decode* -- they pin the canonical JSON encoder and the id domain -- but
    they are shaped like the envelopes the chain actually writes, so an implementation cannot get
    the id right while getting the field encodings wrong.
    """
    def v5_payload(**overrides) -> dict:
        payload = {
            "v": C.ENVELOPE_VERSION,
            "anchor": "11" * C.HASH_BYTES,
            "input_values": [1000],
            "ring_key_hashes": [[C.b64url_encode(bytes(range(C.RING_REFERENCE_BYTES)))]],
            "outputs": [
                {
                    "key": C.b64url_encode(bytes(SMILE.matrix_rows * SMILE.full_element_bytes)),
                    "value": 990,
                }
            ],
            "fee": 10,
            "signatures": [C.b64url_encode(b"\x01\x02\x03")],
            "tags": [C.b64url_encode(bytes(SMILE.full_element_bytes))],
        }
        payload.update(overrides)
        return payload

    payloads = [
        v5_payload(),
        # Same payload, written in a different key order (the canonical encoder sorts keys).
        dict(reversed(list(v5_payload().items()))),
        v5_payload(
            input_values=[500, 400],
            ring_key_hashes=[
                [C.b64url_encode(bytes([251, 255, 190, 239, 0, 1, 2, 3, 4, 5, 6, 7]))],
                [C.b64url_encode(bytes(range(16, 16 + C.RING_REFERENCE_BYTES)))],
            ],
            signatures=[C.b64url_encode(b"\x04\x05"), C.b64url_encode(b"\x06\x07")],
            tags=[C.b64url_encode(bytes(SMILE.full_element_bytes))] * 2,
        ),
        v5_payload(
            outputs=[
                {
                    "key": C.b64url_encode(bytes(SMILE.matrix_rows * SMILE.full_element_bytes)),
                    "value": 990,
                    "hint": C.b64url_encode(b"\xaa\xbb\xcc"),
                }
            ]
        ),
    ]
    vectors = []
    for payload in payloads:
        vectors.append(
            {
                "payload": payload,
                # Recorded explicitly because the document is written with `sort_keys=True`,
                # which would otherwise erase the very key order one of these vectors exists to
                # demonstrate.
                "key_order": list(payload.keys()),
                "canonical": C.canonical_payload(payload).decode("utf-8"),
                "id": hexed(C.transaction_id(payload)),
            }
        )
    return vectors


def ring_reference_vectors() -> dict:
    """The stable reference a transaction carries for each ring member (PLAN S-4, PLAN F-2).

    A reference is `SHA256(domain || encode(key))`, domain-separated from every other 32-byte
    identity in the protocol, **truncated to `RING_REFERENCE_BYTES` on the wire** and carried as
    canonical unpadded base64url. Positions in the ring pool are deliberately absent: a position
    is a function of pool order, which is exactly what invalidated valid proofs before S-4. The
    full 32-byte digest is what the pool and the persisted index use, so both forms are pinned.
    """
    cases = [("fill_1", note_key(1)), ("fill_7", note_key(7)), ("fill_12345", note_key(12345))]
    return {
        "domain": C.RING_KEY_HASH_DOMAIN.decode("ascii"),
        "hash_bytes": C.HASH_BYTES,
        "key_bytes": len(C.encode_key(note_key(1))),
        "reference_bytes": C.RING_REFERENCE_BYTES,
        "reference_encoding": "unpadded-base64url",
        "envelope_version": C.ENVELOPE_VERSION,
        "retired_envelopes": sorted(C.RETIRED_ENVELOPES),
        "hashes": [
            {
                "name": name,
                "key": key_to_vector(key),
                "hash": hexed(C.ring_key_hash(key)),
                "reference": C.ring_key_reference(key).hex(),
                "reference_base64url": C.b64url_encode(C.ring_key_reference(key)),
            }
            for name, key in cases
        ],
    }


def value_binding_vectors() -> dict:
    """The value-adjusted ring statement (PLAN P0-1).

    Three things must agree between implementations, and each is pinned separately:

    * the **shift vector** `g` -- derived from a SHAKE-256 stream over the domain and the
      parameters, so there is no setup and no trapdoor;
    * the **adjustment rule** -- a member the ledger records a note for at the declared value is
      unchanged, any other member is shifted by `-g*V`;
    * the **bound** -- `MAX_ATOM`, below which the integer value class test and the field
      arithmetic cannot be confused (`V` and `V + q`).

    The cases use explicit note-value sets so the vectors are self-describing: a second
    implementation reconstructs the key and the note values, applies the rule, and compares.
    """
    shift = VB.shift()
    subject = note_key(3)
    other = note_key(9)
    cases = []
    for name, note_values, declared in (
        ("matching_value", [4000], 4000),
        ("different_value", [4000], 1000),
        ("no_note_of_value", [500], 4000),
        ("one_matching_of_two", [4000, 500], 500),
    ):
        classes = VB.value_classes([(subject, value) for value in note_values])
        adjusted = VB.adjust_ring((subject,), declared, classes)
        cases.append(
            {
                "name": name,
                "subject": key_to_vector(subject),
                "other": key_to_vector(other),
                "note_values": list(note_values),
                "declared": declared,
                "matches": declared in note_values,
                "adjusted": key_to_vector(adjusted[0]),
            }
        )
    return {
        "domain": VB.VALUE_SHIFT_TAG.decode("ascii"),
        "max_atom": VB.MAX_ATOM,
        "ring_rows": SMILE.matrix_rows,
        "shift": key_to_vector(shift),
        "cases": cases,
    }


def transaction_refusal_vectors() -> list:
    """Refusals of the transaction envelope, in the order `spend_from_wire` applies them.

    These are separate from `refusals` because they are decoded against a ring pool rather than
    validated as a block; the pool is the deterministic decoy pool every chain starts with, so a
    second implementation can rebuild it from the parameters alone.

    The version-5 envelope has an exact field set: a payload with an extra or missing field is
    refused rather than decoded, so `params` (which version 4 carried) is itself a refusal case.
    """
    chain = fresh_chain()
    zero_reference = C.b64url_encode(bytes(C.RING_REFERENCE_BYTES))
    base = {
        "v": C.ENVELOPE_VERSION,
        "anchor": "00" * 32,
        "input_values": [1000],
        "ring_key_hashes": [[zero_reference]],
        "outputs": [],
        "fee": 10,
        "signatures": [],
        "tags": [],
    }
    cases = [
        ("retired_version_1", dict(base, v=1)),
        ("retired_version_2", dict(base, v=2)),
        # PLAN P0-1: version 3 has the same fields as version 4 but its signatures were made
        # over the unadjusted ring statement, so a v3 payload is refused by name rather than
        # verified against a statement its signer never saw.
        ("retired_version_3", dict(base, v=3)),
        # PLAN F-2: version 4 is the hex/decimal JSON envelope; the payload is what the id
        # commits to, so a v4 transaction has a different id and its block a different hash.
        ("retired_version_4", dict(base, v=4)),
        ("unknown_version", dict(base, v=9)),
        ("missing_ring_key_hashes", {k: v for k, v in base.items() if k != "ring_key_hashes"}),
        ("unknown_field_params", dict(base, params={"ring_degree": SMILE.ring_degree})),
        # References are canonical unpadded base64url of RING_REFERENCE_BYTES bytes (PLAN F-2).
        ("reference_not_base64url", dict(base, ring_key_hashes=[["zzzz!"]])),
        ("reference_padded", dict(base, ring_key_hashes=[[zero_reference + "="]])),
        (
            "reference_short",
            dict(base, ring_key_hashes=[[C.b64url_encode(bytes(C.RING_REFERENCE_BYTES - 1))]]),
        ),
        (
            "reference_not_in_pool",
            dict(base, ring_key_hashes=[[C.b64url_encode(b"\x00" * C.RING_REFERENCE_BYTES)]]),
        ),
        # PLAN P0-1: the declared value is part of what the proof must bind, so a payload whose
        # claim is outside the range the binding is sound in is refused at the decoder.
        ("input_value_zero", dict(base, input_values=[0])),
        ("input_value_too_large", dict(base, input_values=[C.MAX_ATOM])),
    ]
    return [
        {
            "name": name,
            "payload": payload,
            "message": refusal(
                C.spend_from_wire, payload, chain.pool, P.DEPTH, chain.rows
            ),
        }
        for name, payload in cases
    ]


def message_vectors() -> list:
    vectors = []
    cases = [
        ("one_input_one_output", b"\x00" * 32, (1000,), (make_note(1000, 1),), 0),
        ("two_inputs", b"\x01" * 32, (500, 400), (make_note(890, 2),), 10),
    ]
    for name, anchor, input_values, outputs, fee in cases:
        message = SP._message(anchor, input_values, outputs, fee, SMILE)
        vectors.append(
            {
                "name": name,
                "anchor": hexed(anchor),
                "input_values": list(input_values),
                "outputs": [{"key": [list(p) for p in note.key], "value": note.value} for note in outputs],
                "fee": fee,
                "message": hexed(message),
            }
        )
    return vectors


def emission_vectors() -> list:
    heights = [0, 1, 2, 10, 1000, C.DECAY_BLOCKS - 1, C.DECAY_BLOCKS, C.DECAY_BLOCKS + 1,
               C.TAIL_END_BLOCKS - 1, C.TAIL_END_BLOCKS, C.TAIL_END_BLOCKS + 1]
    return [{"height": h, "atoms": C.emission(h)} for h in heights]


def reward_vectors() -> list:
    out = []
    for height, fees in ((1, 0), (1, 100), (C.DECAY_BLOCKS, 0), (C.DECAY_BLOCKS, 55),
                         (C.TAIL_END_BLOCKS, 0), (500_000, 12345)):
        miner, treasury = C.block_reward(height, fees)
        out.append({"height": height, "fees": fees, "miner": miner, "treasury": treasury})
    return out


def median_vectors() -> list:
    out = []
    for name, timestamps in (
        ("ascending", list(range(1_700_000_000, 1_700_000_000 + 15 * C.TARGET_INTERVAL,
                                 C.TARGET_INTERVAL))),
        ("shuffled", [1_700_000_500, 1_700_000_300, 1_700_000_900, 1_700_000_100,
                      1_700_000_700, 1_700_000_200, 1_700_000_800, 1_700_000_400,
                      1_700_000_600, 1_700_000_050, 1_700_000_950]),
        ("single", [1_700_000_000]),
    ):
        chain = fresh_chain()
        tip = chain.tip
        chain.blocks = [tip] + [
            C.Block(
                height=index + 1,
                previous=tip.block_hash(),
                anchor=tip.anchor,
                transactions=(),
                nonce=0,
                timestamp=stamp,
                target=tip.target,
            )
            for index, stamp in enumerate(timestamps)
        ]
        out.append({"name": name, "timestamps": timestamps, "median": chain.median_time_past()})
    return out


def difficulty_vectors() -> list:
    """Three chains, recording the target each block was mined against."""
    out = []
    for name, count, spacing in (("steady", 3, C.TARGET_INTERVAL),
                                 ("fast", 3, C.TARGET_INTERVAL // 4),
                                 ("slow", 3, C.TARGET_INTERVAL * 4)):
        chain = fresh_chain()
        chain.miner_key = tuple(tuple([5] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
        stamp = C.GENESIS_TIME
        targets = []
        for _ in range(count):
            stamp += spacing
            block = chain.mine(timestamp=stamp, allow_empty=True)
            targets.append(block.target)
        out.append(
            {
                "name": name,
                "spacing": spacing,
                "targets": targets,
                "next_target": chain.next_target(),
                "cumulative_work": str(chain.cumulative_work()),
            }
        )
    return out


def work_vectors() -> list:
    targets = [C.GENESIS_TARGET, C.MIN_TARGET, C.MAX_TARGET, C.GENESIS_TARGET // 2,
               C.GENESIS_TARGET * 2, 1, 0]
    return [{"target": t, "work": str(C.block_work(t))} for t in targets]


def _synthetic_difficulty_chain(tip_target: int, intervals: list,
                                filler_blocks: int) -> C.Chain:
    """A chain whose last `len(intervals)` solve times are the ones the rule reads.

    Built by appending blocks directly: the difficulty rule reads only timestamps and the tip
    target, so hashing 4,000 blocks would prove nothing and cost minutes.
    """
    chain = fresh_chain()
    genesis = chain.tip
    previous = genesis.block_hash()
    blocks = [genesis]
    stamp = C.GENESIS_TIME
    for _ in range(filler_blocks):
        stamp += C.TARGET_INTERVAL
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=tip_target,
        )
        blocks.append(block)
        previous = block.block_hash()
    for interval in intervals:
        stamp += interval
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=tip_target,
        )
        blocks.append(block)
        previous = block.block_hash()
    chain.blocks = blocks
    return chain


#: The audit's exact rounding case (AUDIT-2 M-5). The old float expression
#: `int(base * (average / 120))` gave 334292013510565; exact integer arithmetic gives
#: 334292013510564. Target equality is consensus, so a one-atom disagreement is a hard split.
DIFFICULTY_ROUNDING_CASE = {
    "filler_blocks": 4000,
    "tip_target": 271819901179624,
    "intervals": [
        167, 229, 166, 200, 110, 90, 128, 211, 222, 239, 200, 148, 60, 216, 113, 125, 232, 104,
        115, 66, 132, 64, 142, 137, 76, 195, 175, 232, 240, 117, 151, 219, 103, 197, 135, 167,
        113, 80, 103, 78, 97, 175, 232, 183, 210, 105, 168, 104, 183, 72, 83, 81, 185, 181, 237,
        231, 130, 124, 168, 154, 86, 103, 239, 107, 216, 100, 155, 185, 219, 74, 194, 81, 178,
        117, 159, 104, 83, 188, 126, 85, 147, 142, 126, 191, 237, 169, 66, 197, 67, 226,
    ],
}


def difficulty_rounding_vectors() -> list:
    """The exact-rounding case the old float formula got wrong by one target atom."""
    case = DIFFICULTY_ROUNDING_CASE
    intervals = case["intervals"]
    chain = _synthetic_difficulty_chain(
        case["tip_target"], intervals, case["filler_blocks"]
    )
    weights = sum(range(1, len(intervals) + 1))
    weighted = sum((position + 1) * solve for position, solve in enumerate(intervals))
    average = weighted / weights
    return [
        {
            "name": "integer_rounding",
            "filler_blocks": case["filler_blocks"],
            "tip_target": case["tip_target"],
            "intervals": list(intervals),
            "next_target": chain.next_target(),
            # Kept deliberately: a reimplementation that uses the old float spelling produces this
            # different target on the same chain, which is exactly the split this vector prevents.
            "legacy_float_target": int(case["tip_target"] * (average / C.TARGET_INTERVAL)),
            "integer_target": case["tip_target"] * weighted // (weights * C.TARGET_INTERVAL),
        }
    ]


def _pre_d13_target(timestamps: list[int], tip_target: int) -> int:
    """The difficulty rule **as specified before D13**, for the invalidation record only.

    It is *not* a rule this build implements. It is computed here so each guard vector can carry
    "what the old rule would have returned on the same inputs", which is what a chain that has to
    be re-hashed would differ by. The formula is quoted in `docs/LWMA-REVIEW.md` and kept out of
    the consensus path deliberately.
    """
    n = min(C.LWMA_WINDOW, len(timestamps) - 1)
    window = timestamps[-(n + 1):]
    solve_times = [max(1, window[i] - window[i - 1]) for i in range(1, len(window))]
    weighted = sum((i + 1) * solve for i, solve in enumerate(solve_times))
    weights = sum(range(1, n + 1))
    scaled = tip_target * weighted // (weights * C.TARGET_INTERVAL) if weights else tip_target // 2
    clamped = max(tip_target // 2, min(tip_target * 2, scaled))
    return max(C.MIN_TARGET, min(C.MAX_TARGET, clamped))


def difficulty_guard_vectors() -> dict:
    """D13's two input guards, pinned as executable vectors.

    A second implementation can reproduce every vector from the inputs stored beside it:

    * `single_lie` -- one 86,400 s solve in a warm steady history. The per-solve clamp bounds it:
      the target eases 1.1099x, not the full 2x, and the vector records both numbers. The clamp
      changes the result only here and for solves longer than 12 minutes.
    * `out_of_order` -- timestamps that go backwards, so the monotone sanitisation is what makes
      the solve times positive. The old rule floored the negative interval at 1 s AFTER taking it;
      the fixed rule raises the timestamp to `previous + 1` first, so the vector pins the exact
      difference between the two readings.
    * `time_warp_1_in_6` -- the independent review's legal attack sequence, replayed through the
      SHIPPED rule. Seed, timestamps and targets are all stored, and `next_target` is the target
      the next block must carry. The old rule collapses to `MAX_TARGET` on its own trajectory
      (`docs/LWMA-REVIEW.md` section 4.5); the fixed rule never leaves ~1.61x genesis over this
      sequence. `legacy_pre_d13_next_target` records what the old rule would compute on the fixed
      trajectory, which is the size of the invalidation for a chain that contained the attack.
    """
    warm = 4000

    single = _synthetic_difficulty_chain(
        C.GENESIS_TARGET, [C.TARGET_INTERVAL] * 89 + [86_400], warm
    )
    single_timestamps = [block.timestamp for block in single.blocks]
    out_of_order = _synthetic_difficulty_chain(
        C.GENESIS_TARGET,
        [C.TARGET_INTERVAL] * 80 + [0, -1, -7200, 1, 5000, 120, 0, -30, 86_400, 120],
        warm,
    )
    out_of_order_timestamps = [block.timestamp for block in out_of_order.blocks]

    # The review's attack sequence, replayed through the shipped rule. The seed is 4,004 blocks
    # at 120 s / GENESIS_TARGET; every subsequent timestamp is legal under section 10 (the
    # `assert` below is the point of the case), and real time advances by the honest expected
    # solve time at the target the rule requires.
    chain = fresh_chain()
    genesis = chain.tip
    previous = genesis.block_hash()
    blocks = [genesis]
    stamp = C.GENESIS_TIME
    for _ in range(warm):
        stamp += C.TARGET_INTERVAL
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=C.GENESIS_TARGET,
        )
        blocks.append(block)
        previous = block.block_hash()
    chain.blocks = blocks
    real_now = stamp
    warp_timestamps: list[int] = []
    warp_targets: list[int] = []
    warp_real_nows: list[int] = []
    for index in range(18):
        target = chain.next_target()
        real_now += max(1, round(C.TARGET_INTERVAL * (C.GENESIS_TARGET / target)))
        median = chain.median_time_past()
        chosen = real_now + C.FUTURE_DRIFT if index % 6 == 0 else median + 1
        assert median < chosen <= real_now + C.FUTURE_DRIFT, "the vector's attack must be legal"
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=chosen, target=target,
        )
        blocks.append(block)
        previous = block.block_hash()
        warp_timestamps.append(chosen)
        warp_targets.append(target)
        warp_real_nows.append(real_now)
    warp_timestamps_all = [block.timestamp for block in chain.blocks]
    return {
        "note": (
            "D13 input guards. Every value is the shipped implementation's; "
            "`legacy_pre_d13_*` is the pre-D13 rule on the same inputs, kept only to record what "
            "the hard fork invalidates."
        ),
        "single_lie": {
            "filler_blocks": warm,
            "tip_target": C.GENESIS_TARGET,
            "intervals": [C.TARGET_INTERVAL] * 89 + [86_400],
            "next_target": single.next_target(),
            "legacy_pre_d13_target": _pre_d13_target(single_timestamps, C.GENESIS_TARGET),
        },
        "out_of_order": {
            "filler_blocks": warm,
            "tip_target": C.GENESIS_TARGET,
            "intervals": [C.TARGET_INTERVAL] * 80 + [0, -1, -7200, 1, 5000, 120, 0, -30, 86_400, 120],
            "next_target": out_of_order.next_target(),
            "legacy_pre_d13_target": _pre_d13_target(out_of_order_timestamps, C.GENESIS_TARGET),
        },
        "time_warp_1_in_6": {
            "seed_blocks": warm + 1,
            "seed_interval": C.TARGET_INTERVAL,
            "seed_target": C.GENESIS_TARGET,
            "timestamps": warp_timestamps,
            "real_now": warp_real_nows,
            "targets": warp_targets,
            "next_target": chain.next_target(),
            "max_target_over_genesis": max(warp_targets) / C.GENESIS_TARGET,
            "legacy_pre_d13_next_target": _pre_d13_target(warp_timestamps_all, warp_targets[-1]),
        },
    }


def coinbase_output_id_vectors() -> list:
    """Reward identity is scoped by height, so two equal rewards stay distinct (W-2)."""
    cases = [
        ("height_one", 5, 1000, 1),
        ("height_two", 5, 1000, 2),
        ("different_value", 5, 2000, 1),
        ("different_key", 6, 1000, 1),
    ]
    return [
        {
            "name": name,
            "key": key_to_vector(make_note(value, fill).key),
            "value": value,
            "height": height,
            "id": hexed(C.coinbase_output_id(make_note(value, fill), height)),
        }
        for name, fill, value, height in cases
    ]


def _reward_chain(blocks: int, allocation_fill: int, miner_fill: int) -> C.Chain:
    """A chain that really pays `blocks` rewards to one key, for the reward state-root vectors."""
    parameters = P.parameters()
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis([(note_key(allocation_fill), P.GENESIS_VALUE * P.GENESIS_NOTES)])
    chain.miner_key = note_key(miner_fill)
    stamp = C.GENESIS_TIME
    for _ in range(blocks):
        stamp += C.TARGET_INTERVAL
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def genesis_vectors() -> list:
    chain = fresh_chain()
    return {
        "allocation": [
            {"key": [list(p) for p in key], "value": value}
            for key, value in chain.genesis_allocations
        ],
        "genesis_anchor": hexed(chain.blocks[0].anchor),
        "genesis_hash": hexed(chain.blocks[0].block_hash()),
        "genesis_header": hexed(chain.blocks[0].header()),
        "genesis_header_bytes": len(chain.blocks[0].header()),
        "genesis_state_root": hexed(chain.state_root()),
    }


def merkle_vectors() -> list:
    out = []
    for name, payloads in (
        ("empty", []),
        ("one", [b"a"]),
        ("three", [b"a", b"b", b"c"]),
        ("three_reordered", [b"c", b"a", b"b"]),
        ("four", [b"a", b"b", b"c", b"d"]),
    ):
        out.append(
            {
                "name": name,
                "payloads": [p.hex() for p in payloads],
                "root": hexed(merkle.root_of_payloads(payloads)),
            }
        )
    return out


def state_root_vectors() -> list:
    """Genesis, and — the part the old vectors missed — blocks that pay a reward.

    The only state-root vector used to be genesis, i.e. an empty ledger, so nothing pinned the
    reward identity (`coinbase_output_id`, scoped by height) that every reward-paying block commits
    to. A spec-built node that used plain `output_id` for rewards would produce a different state
    root on the first paid block and be refused (AUDIT-2 M-6).
    """
    genesis = fresh_chain()
    out = [
        {
            "name": "genesis",
            "kind": "genesis",
            "blocks": 0,
            "state_root": hexed(genesis.state_root()),
        }
    ]
    for name, blocks, allocation_fill, miner_fill in (
        ("one_reward", 1, 1, 5),
        ("two_identical_rewards_to_one_key", 2, 1, 5),
        ("rewards_after_distinct_keys", 3, 3, 7),
    ):
        chain = _reward_chain(blocks, allocation_fill, miner_fill)
        out.append(
            {
                "name": name,
                "kind": "reward_chain",
                "blocks": blocks,
                "allocation": [
                    {"key": key_to_vector(key), "value": value}
                    for key, value in chain.genesis_allocations
                ],
                "miner_key": key_to_vector(chain.miner_key),
                "state_root": hexed(chain.state_root()),
            }
        )
    return out


def refusal_vectors() -> list:
    """The refusal messages, in the order `append` checks them.

    Which error fires first is observable behaviour, so these pin the order as well as the text.
    Each entry carries its block in wire form, so a second implementation can reconstruct the
    exact block and check that it produces the same message.
    """
    chain = fresh_chain()
    tip = chain.tip
    base = dict(
        height=1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=tip.timestamp + C.TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
        coinbase=tip.coinbase,
        state_root=b"",
    )
    too_many = tuple({"v": 1, "n": index} for index in range(C.MAX_TRANSACTIONS + 1))

    cases = [
        ("too_many_transactions", {**base, "transactions": too_many}, C.check_limits),
        ("duplicate_transactions", {**base, "transactions": ({"v": 1}, {"v": 1})}, C.check_limits),
        ("genesis_with_coinbase", {**base, "height": 0, "coinbase": b"\x00" * 16}, C.check_limits),
        ("misaligned_coinbase", {**base, "coinbase": b"\x00" * 7}, C.check_limits),
        # A 512-byte coinbase is a whole polynomial, not a key: it passed the old
        # multiple-of-512 test and was refused only after transaction verification (AUDIT-2 M-2).
        ("one_polynomial_coinbase", {**base, "coinbase": b"\x00" * 512}, C.check_limits),
        ("overlong_coinbase", {**base, "coinbase": b"\x00" * 4096}, C.check_limits),
        ("wrong_height", {**base, "height": 5}, chain.append),
        ("wrong_previous", {**base, "previous": b"\xff" * 32}, chain.append),
        ("wrong_target", {**base, "target": C.GENESIS_TARGET * 2}, chain.append),
    ]

    out = []
    for name, fields, checker in cases:
        block = C.Block(**fields)
        out.append(
            {
                "name": name,
                "block": block.to_wire(),
                "message": refusal(checker, block),
            }
        )
    return out


def build() -> dict:
    return {
        "version": VERSION,
        "generated_by": "experiments/consensus_vectors.py",
        "note": (
            "Executable consensus vectors. Every output is produced by the implementation and "
            "re-derived by tests/test_consensus_vectors.py from the inputs stored here. Where "
            "this file and docs/CONSENSUS-SPEC.md disagree, the implementation is correct."
        ),
        "constants": constants(),
        "genesis": genesis_vectors(),
        "header": header_vectors(),
        "transactions": transaction_vectors(),
        "ring_references": ring_reference_vectors(),
        "value_binding": value_binding_vectors(),
        "signed_messages": message_vectors(),
        "merkle": merkle_vectors(),
        "state_root": state_root_vectors(),
        "coinbase_output_ids": coinbase_output_id_vectors(),
        "emission": emission_vectors(),
        "rewards": reward_vectors(),
        "median": median_vectors(),
        "difficulty": difficulty_vectors(),
        "difficulty_rounding": difficulty_rounding_vectors(),
        "difficulty_guards": difficulty_guard_vectors(),
        "work": work_vectors(),
        "refusals": refusal_vectors(),
        "transaction_refusals": transaction_refusal_vectors(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="exit non-zero if the committed JSON differs from a fresh run")
    args = parser.parse_args()

    document = build()
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"

    if args.check:
        if not OUTPUT.exists():
            print(f"{OUTPUT} does not exist; run without --check first")
            return 1
        existing = OUTPUT.read_text(encoding="utf-8")
        if existing != text:
            print(f"STALE: {OUTPUT} does not match the implementation")
            return 1
        print(f"OK: {OUTPUT} is current ({count_vectors(document)} vectors)")
        return 0

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(text.encode("utf-8"))
    print(f"wrote {OUTPUT} ({count_vectors(document)} vectors)")
    return 0


def count_vectors(document: dict) -> int:
    total = 0
    for key, value in document.items():
        if isinstance(value, list):
            total += len(value)
        elif isinstance(value, dict):
            total += len(value)
    return total


if __name__ == "__main__":
    raise SystemExit(main())
