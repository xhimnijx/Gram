"""PLAN T-4: differential testing Python vs Rust vs the consensus specification.

Fast, Rust-free part of the harness. Three things live here:

1. **The rule registry test**: every rule in `docs/CONSENSUS-SPEC.md` has an entry in
   `differential_consensus_support.RULES`, an explicit verdict, and -- for rules where Rust
   cannot participate -- a recorded reason. `docs/DIFFERENTIAL.md` is rendered from that
   registry and is compared byte for byte, so the matrix cannot drift from the tests.
2. **The spec leg (L1)**: independent implementations written from the normative text, in
   the support module, compared with the Python implementation. One parametrized test names
   each rule: `test_rule_against_the_spec[§4.genesis.burned-key]` and so on.
3. **Findings found while writing it**, pinned as tests: the JSON type-coercion malleability,
   the transaction-root ordering contradiction, the unvalidated block anchor, the note-frame
   endianness contradiction, and the proof-decoder reason-class divergence (pinned in the
   slow Rust file because it needs the Rust binary).

The slow half -- the same real tagged proof through both verifiers -- is
`tests/test_differential_rust.py`.

Run just this file with::

    python -m pytest -q tests/test_differential_consensus.py -n 0
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import time
from dataclasses import replace

import pytest

from radix_core.candidate_b.lattice import ring, setmembership as S
from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output, encoded_proof_bytes
from radix_testnet import chain as C
from radix_testnet import merkle, params as P, tagged as T

import differential_consensus_support as D

ROOT = D.ROOT
SPEC_PATH = D.SPEC_PATH
MATRIX_PATH = D.MATRIX_PATH
SLOW_TEST_PATH = ROOT / "tests" / "test_differential_rust.py"

ZERO = (0,) * SMILE.ring_degree
ZERO_KEY = tuple(ZERO for _ in range(SMILE.matrix_rows))


# ===================================================================== helpers


def _tag(index: int = 0):
    """One deterministic, distinct tag: a single polynomial with a marker coefficient."""
    return ((index,) + (0,) * (SMILE.ring_degree - 1),)


def _spend(chain, *, rings=((),), input_values=(1,), outputs=None, fee=0, tags=None,
           signatures=None, proof_rings=None):
    """A TaggedSpend with just enough shape for the rule under test.

    Signatures are `None`: the fast tests never reach the cryptographic verifier (the chain
    is built with a stub verifier), and the Rust leg builds real proofs separately.
    """
    count = len(input_values)
    if outputs is None:
        outputs = (Output(key=D.synthetic_key(9001), value=1),)
    return T.TaggedSpend(
        anchor=chain.anchor,
        input_values=tuple(input_values),
        rings=tuple(rings),
        outputs=tuple(outputs),
        fee=fee,
        signatures=(None,) * count if signatures is None else signatures,
        tags=tuple(tags) if tags is not None else tuple(_tag(index) for index in range(count)),
        proof_rings=proof_rings,
    )


def _difficulty_chain(spacing: int, count: int):
    """Mine `count` reward-paying blocks at a fixed timestamp spacing; return the targets."""
    chain = D.fresh_chain()
    chain.miner_key = D.synthetic_key(5)
    stamp = C.GENESIS_TIME
    targets = []
    for _ in range(count):
        stamp += spacing
        targets.append(chain.mine(timestamp=stamp, allow_empty=True).target)
    return chain, targets


def _rounding_chain(vector: dict):
    """The synthetic chain the `difficulty_rounding` vector stores the inputs for."""
    chain = D.fresh_chain()
    genesis = chain.tip
    previous = genesis.block_hash()
    blocks = [genesis]
    stamp = C.GENESIS_TIME
    for _ in range(vector["filler_blocks"]):
        stamp += C.TARGET_INTERVAL
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=vector["tip_target"],
        )
        blocks.append(block)
        previous = block.block_hash()
    for interval in vector["intervals"]:
        stamp += interval
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=stamp, target=vector["tip_target"],
        )
        blocks.append(block)
        previous = block.block_hash()
    chain.blocks = blocks
    return chain


def _synthetic_blocks(chain, targets_and_times):
    """Replace a chain's history with synthetic blocks (target/timestamp only; rules read both)."""
    genesis = chain.blocks[0]
    previous = genesis.block_hash()
    blocks = [genesis]
    for target, timestamp in targets_and_times:
        block = C.Block(
            height=len(blocks), previous=previous, anchor=genesis.anchor,
            transactions=(), nonce=0, timestamp=timestamp, target=target,
        )
        blocks.append(block)
        previous = block.block_hash()
    chain.blocks = blocks
    return chain


# ===================================================================== L1 checks
#
# Each function is the independent implementation of one rule from docs/CONSENSUS-SPEC.md,
# compared with Python. They are registered by rule id in SPEC_CHECKS below.


def check_parameters():
    """§3: the table in the normative document is the table the code uses."""
    table = D.spec_parameter_table()
    expected = {
        "d": SMILE.ring_degree,
        "q": SMILE.modulus,
        "k": SMILE.matrix_rows,
        "depth": P.DEPTH,
        "k'": P.TAG_ROWS,
        "PROTOCOL_VERSION": C.PROTOCOL_VERSION,
        "MIN_PROTOCOL_VERSION": C.MIN_PROTOCOL_VERSION,
        "GENESIS_TARGET": C.GENESIS_TARGET,
        "MIN_TARGET": C.MIN_TARGET,
        "MAX_TARGET": C.MAX_TARGET,
        "TARGET_INTERVAL": C.TARGET_INTERVAL,
        "LWMA_WINDOW": C.LWMA_WINDOW,
        "MEDIAN_WINDOW": C.MEDIAN_WINDOW,
        "FUTURE_DRIFT": C.FUTURE_DRIFT,
        "BOOTSTRAP_BLOCKS": C.BOOTSTRAP_BLOCKS,
        "BOOTSTRAP_STEP": C.BOOTSTRAP_STEP,
        "DECOYS": C.DECOYS,
        "FINALITY_DEPTH": C.FINALITY_DEPTH,
        "GENESIS_VERSION": P.GENESIS_VERSION,
        "GENESIS_VALUE": P.GENESIS_VALUE,
        "GENESIS_NOTES": P.GENESIS_NOTES,
        "INITIAL_REWARD_ATOMS": C.INITIAL_REWARD_ATOMS,
        "TAIL_REWARD_ATOMS": C.TAIL_REWARD_ATOMS,
        "DECAY_BLOCKS": C.DECAY_BLOCKS,
        "TAIL_END_BLOCKS": C.TAIL_END_BLOCKS,
        "TREASURY_BPS": C.TREASURY_BPS,
        "COINBASE_MATURITY": C.COINBASE_MATURITY,
        "SUPPLY_CAP_ATOMS": C.SUPPLY_CAP_ATOMS,
        "MIN_FEE_ATOMS": C.MIN_FEE_ATOMS,
        "MEMPOOL_MAX": C.MEMPOOL_MAX,
        "MAX_TRANSACTIONS": C.MAX_TRANSACTIONS,
        "MAX_BLOCK_BYTES": C.MAX_BLOCK_BYTES,
        "MAX_PROOF_BYTES": C.MAX_PROOF_BYTES,
        "GENESIS_TIME": C.GENESIS_TIME,
        "NETWORK_MAGIC": SP.NETWORK_MAGIC,
        "ENVELOPE_VERSION": C.ENVELOPE_VERSION,
        "RETIRED_ENVELOPES": sorted(C.RETIRED_ENVELOPES),
        "RING_KEY_HASH_DOMAIN": C.RING_KEY_HASH_DOMAIN,
        "RING_REFERENCE_BYTES": C.RING_REFERENCE_BYTES,
        "HASH_BYTES": C.HASH_BYTES,
        "MAX_ATOM": C.MAX_ATOM,
        "CLASS_ROWS": P.CLASS_ROWS,
    }
    for name, actual in expected.items():
        assert name in table, f"the §3 table is missing {name}"
        assert table[name] == actual, (
            f"§3 table says {name} = {table[name]!r} but the code uses {actual!r}"
        )
    assert len(table) > 40, "§3 table parsing lost rows"
    # D13's two additions are part of the parameter table a reimplementation reads.
    assert table["SOLVE_CLAMP"] == C.SOLVE_CLAMP, "§3's SOLVE_CLAMP is not the code's"
    assert table["RETIRED_PROTOCOL_VERSIONS"] == [1, 2], (
        "§3 must name BOTH retired protocol versions: 1 (D13) and 2 (P0-1b)"
    )
    assert {1, 2} == set(C.RETIRED_PROTOCOL_VERSIONS)


def check_genesis_burned_key():
    """§4: burned_key is SHAKE256(domain||version||0x00||seed||u32le(i)), reduced mod q."""
    key = D.spec_burned_key(0)
    assert key == P.burned_key(0)
    assert len(D.spec_key_bytes(key)) == SMILE.matrix_rows * SMILE.ring_degree * 4 == 2048
    vector = D.vectors()["genesis"]["allocation"][0]
    recorded = tuple(tuple(poly) for poly in vector["key"])
    assert key == recorded, "the independent burned-key derivation does not match the vector"

    # A different index is a different key; a different seed is a different key.
    assert D.spec_burned_key(1) != key


def check_genesis_allocation():
    """§4: one burned note of 4000 atoms, and genesis mints nothing."""
    allocation = P.genesis_allocations(D.parameters())
    assert allocation == [(D.spec_burned_key(0), P.GENESIS_VALUE * P.GENESIS_NOTES)]
    assert len(allocation) == 1 and allocation[0][1] == 4000

    chain = D.fresh_chain()
    assert chain.minted == 0
    assert chain.treasury == {}
    assert chain.created_atoms == 4000
    assert chain.spent_atoms == 0
    assert list(chain.outputs.values()) == [Output(key=allocation[0][0], value=4000)]


def check_genesis_block_zero():
    """§4: block 0 fields, anchor over the canonical allocation, hash and state root."""
    chain = D.fresh_chain()
    block = chain.blocks[0]
    allocation = chain.genesis_allocations

    assert block.version == C.PROTOCOL_VERSION
    assert block.height == 0
    assert block.previous == b"\x00" * 32
    assert block.transactions == ()
    assert block.nonce == 0
    assert block.timestamp == C.GENESIS_TIME
    assert block.target == C.GENESIS_TARGET
    assert block.coinbase == b""
    assert block.state_root == b""
    assert block.anchor == D.spec_genesis_anchor(allocation)
    assert D.spec_header(block) == block.header()
    assert D.spec_block_hash(block) == block.block_hash()
    assert len(block.header()) == 130, "a genesis header has no state root: 162 - 32 = 130"

    vector = D.vectors()["genesis"]
    assert block.header().hex() == vector["genesis_header"]
    assert block.block_hash().hex() == vector["genesis_hash"]
    assert block.anchor.hex() == vector["genesis_anchor"]

    expected_root = D.spec_merkle_root(
        [D.spec_creation_payload(identifier, note) for identifier, note in chain.outputs.items()]
    )
    assert chain.state_root() == expected_root
    assert chain.state_root().hex() == vector["genesis_state_root"]


def check_genesis_commitment():
    """§4: the off-chain genesis commitment is versioned and canonical-order."""
    allocation = P.genesis_allocations(D.parameters())
    expected = D.spec_genesis_commitment(allocation)
    assert P.genesis_commitment(allocation) == expected
    record = P.genesis_record()
    assert record["commitment"] == expected
    assert P.verify_genesis_record(record) is True

    # The version is covered: same allocation, different version, different commitment.
    assert D.spec_genesis_commitment(allocation, version="v2") != expected


def check_header_layout():
    """§5: exact little-endian field layout, 2210-byte mined headers."""
    vectors = D.vectors()["header"]
    for vector in vectors:
        block = C.Block.from_wire(vector["fields"])
        header = block.header()
        assert header == D.spec_header(block) == bytes.fromhex(vector["header"])
        assert len(header) == vector["header_bytes"] == 2210
        assert header[0:2] == block.version.to_bytes(2, "little")
        assert header[2:10] == block.height.to_bytes(8, "little")
        assert header[10:42] == block.previous
        assert header[42:74] == block.anchor
        assert header[74:82] == block.nonce.to_bytes(8, "little")
        assert header[82:90] == block.timestamp.to_bytes(8, "little")
        assert header[90:98] == block.target.to_bytes(8, "little")
        assert header[98:98 + len(block.coinbase)] == block.coinbase
        assert header[-64:-32] == block.transaction_root()
        assert header[-32:] == block.state_root
        assert len(block.coinbase) == SMILE.matrix_rows * SMILE.ring_degree * 4


def check_header_anchor():
    """§5: the header carries an anchor field -- and §12 does not make it a validation rule.

    FINDING F4: §5 describes the field as "the chain anchor at mining time", but the
    exhaustive validation order in §12 never requires it to equal the tip, and `Chain.append`
    does not check it. This asserts the code and the normative validation list agree on the
    absence; the ambiguity is in §5's description. The behavioural proof is
    `test_a_block_anchor_is_not_a_validation_rule`.
    """
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    validation = spec_text.split("## 12. Validation order", 1)[1].split("### 12.1", 1)[0]
    assert "anchor" not in validation.lower(), (
        "§12 now mentions the anchor; if it became a validation rule, F4 is resolved and this "
        "check must assert the rule instead"
    )
    append_source = inspect.getsource(C.Chain.append)
    assert "block.anchor" not in append_source, (
        "Chain.append now validates block.anchor; update finding F4 in docs/DIFFERENTIAL.md"
    )


def check_transaction_root():
    """§5.1: Merkle root over canonical JSON leaves, using the §9 construction."""
    chain = D.fresh_chain()
    block = C.Block(
        height=1, previous=chain.tip.block_hash(), anchor=chain.tip.block_hash(),
        transactions=({"b": 1}, {"a": 2}), nonce=0, timestamp=0,
        target=C.GENESIS_TARGET,
    )
    expected = D.spec_merkle_root(
        [D.spec_canonical_json(payload) for payload in block.transactions]
    )
    assert block.transaction_root() == expected
    # §9 sorts leaves, so the root is over the set, not the producer's order. This is the
    # code's behaviour and it contradicts the "order they appear" wording of §5.1 (finding F3).
    reordered = C.Block(
        height=1, previous=chain.tip.block_hash(), anchor=chain.tip.block_hash(),
        transactions=tuple(reversed(block.transactions)), nonce=0, timestamp=0,
        target=C.GENESIS_TARGET,
    )
    assert reordered.transaction_root() == block.transaction_root()
    altered = C.Block(
        height=1, previous=chain.tip.block_hash(), anchor=chain.tip.block_hash(),
        transactions=({"b": 1}, {"a": 3}), nonce=0, timestamp=0,
        target=C.GENESIS_TARGET,
    )
    assert altered.transaction_root() != block.transaction_root()

    for vector in D.vectors()["header"]:
        vector_block = C.Block.from_wire(vector["fields"])
        assert vector_block.transaction_root().hex() == vector["transaction_root"]


def check_coinbase_length():
    """§5/§12: a coinbase is empty or exactly one encoded key (2048 bytes)."""
    chain = D.fresh_chain()
    tip = chain.tip
    base = dict(
        height=1, previous=tip.block_hash(), anchor=tip.block_hash(),
        transactions=(), nonce=0, timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
    )
    for length in (1, 512, 2049, 4096):
        block = C.Block(coinbase=b"\x00" * length, **base)
        message = D.refusal(C.check_limits, block)
        assert "the coinbase key must be empty or 2048 bytes" in message, (length, message)
    # Exactly 2048 and empty both pass the limits step.
    assert C.check_limits(C.Block(coinbase=b"\x00" * 2048, **base)) is None
    assert C.check_limits(C.Block(coinbase=b"", **base)) is None
    # Genesis must not carry one at all.
    genesis = C.Block(
        height=0, previous=b"\x00" * 32, anchor=b"\x00" * 32, transactions=(),
        nonce=0, timestamp=C.GENESIS_TIME, target=C.GENESIS_TARGET,
        coinbase=b"\x00" * 2048,
    )
    assert "genesis block must not carry a coinbase recipient" in D.refusal(C.check_limits, genesis)


def check_protocol_version():
    """§5: the version range is enforced in both directions; genesis is exempt."""
    base = C.Block(
        height=1, previous=b"\x01" * 32, anchor=b"\x02" * 32, transactions=(),
        nonce=0, timestamp=C.GENESIS_TIME + 120, target=C.GENESIS_TARGET,
    )
    for version in (0, C.MIN_PROTOCOL_VERSION - 1):
        message = D.refusal(C.check_version, replace(base, version=version))
        if version in C.RETIRED_PROTOCOL_VERSIONS:
            # A retired version is refused by NAME, with its own reason, before the range check.
            # Each retirement must carry the change that caused it, not a generic "old".
            assert "retired" in message, message
            assert C.RETIRED_PROTOCOL_VERSIONS[version][:20] in message, message
        else:
            assert "older than the minimum" in message
    for version in (C.PROTOCOL_VERSION + 1, 99):
        message = D.refusal(C.check_version, replace(base, version=version))
        assert "newer than this node's" in message
    assert C.check_version(base) is None
    genesis = C.Block(
        height=0, previous=b"\x00" * 32, anchor=b"\x00" * 32, transactions=(),
        nonce=0, timestamp=C.GENESIS_TIME, target=C.GENESIS_TARGET, version=0,
    )
    assert C.check_version(genesis) is None, "genesis is exempt or a node cannot start"


def check_block_hash():
    """§6: block_hash = SHA256(header), not SHA3 (note A)."""
    for vector in D.vectors()["header"]:
        block = C.Block.from_wire(vector["fields"])
        digest = block.block_hash()
        assert digest == D.spec_block_hash(block) == hashlib.sha256(block.header()).digest()
        assert digest.hex() == vector["block_hash"]
        assert digest != hashlib.sha3_256(block.header()).digest(), "note A is wrong"


def check_meets_power():
    """§6: int(block_hash[0:8], big-endian) < target."""
    vector = D.vectors()["header"][0]
    block = C.Block.from_wire(vector["fields"])
    digest = block.block_hash()
    prefix = int.from_bytes(digest[:8], "big")
    assert block.meets_power() is (prefix < block.target) is vector["meets_power"]
    assert prefix == vector["pow_first_8_bytes_big_endian"]

    # The boundary is exact: prefix < target, so target == prefix fails and prefix+1 passes.
    original = C.Block.block_hash
    try:
        C.Block.block_hash = lambda self: digest  # noqa: ARG005 - fixed hash for the boundary test
        assert C.Block(height=1, previous=b"\x00" * 32, anchor=b"\x00" * 32,
                       transactions=(), nonce=0, timestamp=0, target=prefix + 1).meets_power() is True
        assert C.Block(height=1, previous=b"\x00" * 32, anchor=b"\x00" * 32,
                       transactions=(), nonce=0, timestamp=0, target=prefix).meets_power() is False
    finally:
        C.Block.block_hash = original


def check_block_work():
    """§6/§14: block_work = floor(2^256 / target) and every path uses that one function."""
    for target in (C.GENESIS_TARGET, C.MIN_TARGET, C.MAX_TARGET, 1, 0, -5):
        assert C.block_work(target) == D.spec_block_work(target)
    for vector in D.vectors()["work"]:
        assert str(C.block_work(vector["target"])) == vector["work"]

    chain, _ = _difficulty_chain(spacing=C.TARGET_INTERVAL, count=3)
    assert chain.cumulative_work() == sum(
        D.spec_block_work(block.target) for block in chain.blocks
    )
    for block in chain.blocks:
        assert block.work() == C.block_work(block.target)


def check_envelope_version():
    """§7.1: v=6 is the only supported envelope; 1/2/3/4/5 are retired by name."""
    chain = D.fresh_chain()
    payload = D.wire_payload(chain)

    retired_three = D.decode_error({**payload, "v": 3}, chain)
    assert "retired" in retired_three and "unadjusted" in retired_three
    assert "P0-1" in retired_three
    for version in (1, 2):
        message = D.decode_error({**payload, "v": version}, chain)
        assert "retired" in message and "position" in message, message
    # PLAN F-2: version 4 is the hex/decimal JSON envelope. It is retired rather than re-encoded
    # because the payload is what the transaction id and block hash commit to.
    retired_four = D.decode_error({**payload, "v": 4}, chain)
    assert "retired" in retired_four and "compact" in retired_four, retired_four
    assert "F-2" in retired_four
    # P0-1b: version 5 carried a proof over the retired value shift. It is retired because the
    # proof length changed, so no version 5 transaction can verify under version 6's statement.
    retired_five = D.decode_error({**payload, "v": 5}, chain)
    assert "retired" in retired_five, retired_five
    assert "23,296" in retired_five, retired_five
    # A number the schema does not list is an UNKNOWN version; a non-integer is a TYPE error. The two are
    # refused for different reasons now, and saying which is more useful than one generic message.
    message = D.decode_error({**payload, "v": 7}, chain)
    assert "unknown transaction envelope version" in message, message
    for version in ("6", None, 6.0, True):
        message = D.decode_error({**payload, "v": version}, chain)
        assert "must be a JSON integer" in message, (version, message)
    # FIXED (was F2): a JSON `4.0` compares equal to the integer 4, so the float spelling of a
    # version used to be accepted -- the same one-canonical-encoding problem as the integer
    # fields. The decoder now requires an exact JSON integer, so this is refused for its TYPE.
    assert "must be a JSON integer" in D.decode_error({**payload, "v": 4.0}, chain)
    # Version 6 gets past the version rule and fails later (on the deliberately fake proof).
    assert "proof must be" in D.decode_error(payload, chain)


def check_envelope_fields():
    """§7.1: the exact version-6 fields, canonical JSON and a lossless wire round trip."""
    chain = D.fresh_chain()
    proof = D.dummy_proof()
    ring_keys = tuple(chain.pool[: C.DECOYS])
    note = Output(key=D.synthetic_key(9001), value=1)
    spend = T.TaggedSpend(
        anchor=chain.anchor,
        input_values=(1,),
        rings=(ring_keys,),
        outputs=(note,),
        fee=0,
        signatures=(proof,),
        tags=(_tag(0),),
    )
    payload = C.spend_to_wire(spend)

    assert set(payload) == {
        "v", "anchor", "input_values", "ring_key_hashes", "outputs", "fee",
        "signatures", "tags",
    }
    assert payload["v"] == 6
    assert payload["anchor"] == chain.anchor.hex()
    assert payload["input_values"] == [1]
    assert payload["fee"] == 0
    assert payload["outputs"] == [
        {"key": C.b64url_encode(D.spec_key_bytes(note.key)), "value": 1}
    ]
    assert "hint" not in payload["outputs"][0], "an empty hint must cost no bytes"
    assert payload["signatures"] == [C.b64url_encode(proof.encode())]
    assert payload["tags"] == [C.b64url_encode(C.tag_to_bytes(_tag(0)))]
    assert len(payload["ring_key_hashes"]) == 1
    assert len(payload["ring_key_hashes"][0]) == C.DECOYS
    expected_references = [
        C.b64url_encode(D.spec_ring_key_hash(key)[: C.RING_REFERENCE_BYTES]) for key in ring_keys
    ]
    assert payload["ring_key_hashes"][0] == expected_references
    for reference, key in zip(payload["ring_key_hashes"][0], ring_keys):
        assert re.fullmatch(r"[A-Za-z0-9_-]{16}", reference), reference
        assert C.b64url_decode(reference, "a reference") == (
            D.spec_ring_key_hash(key)[: C.RING_REFERENCE_BYTES]
        )

    # A hint is content: it appears in the output object and therefore in the canonical bytes.
    hinted = T.TaggedSpend(
        anchor=chain.anchor,
        input_values=(1,),
        rings=(ring_keys,),
        outputs=(Output(key=D.synthetic_key(9001), value=1, hint=b"\xaa\xbb"),),
        fee=0,
        signatures=(proof,),
        tags=(_tag(0),),
    )
    hinted_payload = C.spend_to_wire(hinted)
    assert hinted_payload["outputs"][0]["hint"] == C.b64url_encode(b"\xaa\xbb")

    # Canonical JSON: key order is irrelevant to the id, and to the canonical bytes.
    reordered = dict(reversed(list(payload.items())))
    assert D.spec_canonical_json(reordered) == D.spec_canonical_json(payload)
    assert C.transaction_id(reordered) == C.transaction_id(payload)

    # Encoding/decoding is lossless against the §7.1 table.
    decoded, _indices = C.spend_from_wire(payload, chain.pool, P.DEPTH, chain.rows)
    assert C.spend_to_wire(decoded) == payload
    assert decoded.input_values == (1,)
    assert decoded.rings == (ring_keys,)
    assert decoded.signatures == (proof,)


def check_input_value_bounds():
    """§7.1/§8.2: input values are integers in (0, MAX_ATOM)."""
    chain = D.fresh_chain()
    payload = D.wire_payload(chain)
    for value in (0, -1, C.MAX_ATOM, C.MAX_ATOM + 1, 10**30):
        message = D.decode_error({**payload, "input_values": [value]}, chain)
        assert "an input value" in message and "outside (0, MAX_ATOM)" in message, (value, message)
    # In-bounds values get past the value rule.
    for value in (1, C.MAX_ATOM - 1):
        message = D.decode_error({**payload, "input_values": [value]}, chain)
        assert "input value" not in message, (value, message)
    # Finding F2 pins the type-coercion leniency separately.


def check_output_value_bounds():
    """§7.1/§8.2: output values in [0, MAX_ATOM); hints canonical base64url, <= 2048 bytes."""
    chain = D.fresh_chain()
    payload = D.wire_payload(chain)
    key = C.b64url_encode(D.spec_key_bytes(D.synthetic_key(9001)))
    for value in (-1, C.MAX_ATOM, C.MAX_ATOM + 1, 10**30):
        message = D.decode_error(
            {**payload, "outputs": [{"key": key, "value": value}]}, chain
        )
        assert "an output value" in message and "outside [0, MAX_ATOM)" in message, (value, message)
    for value in (0, C.MAX_ATOM - 1):
        message = D.decode_error({**payload, "outputs": [{"key": key, "value": value}]}, chain)
        assert "output value" not in message, (value, message)

    # Canonical hint encodings, refused before any signature is decoded (PLAN F-2: base64url).
    message = D.decode_error(
        {**payload, "outputs": [{"key": key, "value": 1, "hint": "AB"}]}, chain
    )
    assert "not canonical unpadded base64url" in message, message
    message = D.decode_error(
        {**payload, "outputs": [{"key": key, "value": 1, "hint": "$$"}]}, chain
    )
    assert "not valid base64url" in message, message
    message = D.decode_error(
        {**payload, "outputs": [{"key": key, "value": 1, "hint": C.b64url_encode(bytes(2049))}]},
        chain,
    )
    assert "at most 2048 bytes" in message, message
    accepted = D.decode_error(
        {**payload, "outputs": [{"key": key, "value": 1, "hint": C.b64url_encode(b"\x00\xff")}],
         "signatures": [C.b64url_encode(D.dummy_proof().encode())]},
        chain,
    )
    assert accepted == "accepted", accepted


def check_fee_bound():
    """§7.1/§8.2: the fee is an integer in [0, MAX_ATOM)."""
    chain = D.fresh_chain()
    spend = _spend(
        chain,
        input_values=(C.MAX_ATOM,),
        outputs=(Output(key=D.synthetic_key(9001), value=0),),
        fee=C.MAX_ATOM,
    )
    message = D.refusal(chain._check_spend, spend, note_values={})
    assert "a fee of" in message and "outside [0, MAX_ATOM)" in message, message
    # One atom over the bound, with a balance that holds, so the fee rule is what fires
    # (it is checked before the input-value bound, which this spend also breaks).
    over = _spend(
        chain,
        input_values=(C.MAX_ATOM + 1,),
        outputs=(Output(key=D.synthetic_key(9001), value=0),),
        fee=C.MAX_ATOM + 1,
    )
    message = D.refusal(chain._check_spend, over, note_values={})
    assert "a fee of" in message and "outside [0, MAX_ATOM)" in message, message


def check_input_limit():
    """§7.1: MAX_INPUTS is derived from the proof budget, not chosen; 3 inputs cannot be mined."""
    parameters = D.parameters()
    encoded = encoded_proof_bytes(parameters)
    rows = len(parameters.matrix) + parameters.tag_rows + parameters.class_rows
    independent_size = (
        (SMILE.challenge_dim + rows + 2 * P.DEPTH + 1 + 2) * SMILE.ring_degree * 4
        + SMILE.matrix_cols * SMILE.ring_degree * 2
        + S.masking_width(P.DEPTH, SMILE, rows) * SMILE.ring_degree * 2
        + 2 * SMILE.ring_degree
    )
    assert encoded == independent_size == 23_296
    assert C.max_inputs(parameters) == C.MAX_PROOF_BYTES // encoded == 2

    chain = D.fresh_chain()
    tip = chain.tip
    fake_proof = C.b64url_encode(b"\x00" * encoded)
    over = C.Block(
        height=1, previous=tip.block_hash(), anchor=tip.block_hash(),
        transactions=({"signatures": [fake_proof] * 3},),
        nonce=0, timestamp=C.GENESIS_TIME + 120, target=C.GENESIS_TARGET,
    )
    message = D.refusal(C.check_limits, over)
    assert "carries 69888 proof bytes, over the limit of 65536" in message, message

    spend = _spend(
        chain, rings=((), (), ()), input_values=(1, 1, 1),
        outputs=(Output(key=D.synthetic_key(9001), value=3),),
        tags=tuple(_tag(index) for index in range(3)),
        signatures=(None, None, None),
    )
    message = D.refusal(chain._check_spend, spend, note_values={})
    assert "has 3 inputs, over the limit of 2" in message, message


def check_tags_distinct():
    """§7.1/§8.2: two inputs publishing one tag must be refused."""
    chain = D.fresh_chain()
    spend = _spend(
        chain, rings=((), ()), input_values=(1, 1),
        outputs=(Output(key=D.synthetic_key(9001), value=2),),
        tags=(_tag(0), _tag(0)),
        signatures=(None, None),
    )
    message = D.refusal(chain._check_spend, spend, note_values={})
    assert "uses the same tag twice" in message, message


def check_transaction_id():
    """§7.2: SHA256(domain || canonical_json), order-independent, references included."""
    for vector in D.vectors()["transactions"]:
        payload = vector["payload"]
        assert C.canonical_payload(payload).decode() == vector["canonical"]
        assert D.spec_transaction_id(payload).hex() == vector["id"]
        assert C.transaction_id(payload).hex() == vector["id"]
    first, second = D.vectors()["transactions"][:2]
    assert first["key_order"] != second["key_order"]
    assert C.transaction_id(first["payload"]) == C.transaction_id(second["payload"])

    mutated = json.loads(json.dumps(first["payload"]))
    mutated["fee"] = int(mutated.get("fee", 0)) + 1
    assert C.transaction_id(mutated) != C.transaction_id(first["payload"])


def check_ring_reference_derivation():
    """§7.3: SHA256(domain || encode(key)); the domain is not decoration."""
    section = D.vectors()["ring_references"]
    for vector in section["hashes"]:
        key = tuple(tuple(poly) for poly in vector["key"])
        expected = D.spec_ring_key_hash(key).hex()
        assert expected == vector["hash"]
        assert C.ring_key_hash(key).hex() == expected
        assert len(D.spec_key_bytes(key)) == section["key_bytes"] == 2048
        # PLAN F-2: the wire reference is the first RING_REFERENCE_BYTES of that digest, as
        # canonical unpadded base64url.
        assert C.ring_key_reference(key).hex() == vector["reference"]
        assert C.b64url_encode(C.ring_key_reference(key)) == vector["reference_base64url"]
        assert len(C.ring_key_reference(key)) == section["reference_bytes"] == C.RING_REFERENCE_BYTES
        # The plain SHA-256 of the key is a different value, so the domain is load-bearing.
        assert hashlib.sha256(D.spec_key_bytes(key)).hexdigest() != expected


def check_ring_reference_encoding():
    """§7.3 rule 1: one canonical unpadded-base64url spelling of RING_REFERENCE_BYTES bytes."""
    chain = D.fresh_chain()
    payload = D.wire_payload(chain)
    good = payload["ring_key_hashes"][0][0]
    width = C.RING_REFERENCE_BYTES

    def with_first_reference(reference):
        mutated = json.loads(json.dumps(payload))
        mutated["ring_key_hashes"][0][0] = reference
        return D.decode_error(mutated, chain)

    assert "not valid base64url" in with_first_reference(good + "=")
    assert "not valid base64url" in with_first_reference("$" * len(good))
    assert "must be 12 bytes" in with_first_reference(C.b64url_encode(bytes(width - 1)))
    assert "must be 12 bytes" in with_first_reference(C.b64url_encode(bytes(width + 1)))
    # A shorter spelling that still decodes is not the canonical text of its bytes.
    assert "not canonical unpadded base64url" in with_first_reference(good[:-1])
    assert "must be base64url text" in with_first_reference(123)
    assert "not in the ring pool" in with_first_reference(C.b64url_encode(bytes(width)))


def check_ring_resolution():
    """§7.3 rule 2: resolution reads the pool's contents, never its order; collisions refused."""
    chain = D.fresh_chain()
    payload = D.wire_payload(chain)
    payload["signatures"] = [C.b64url_encode(D.dummy_proof().encode())]

    first, _ = C.spend_from_wire(payload, chain.pool, P.DEPTH, chain.rows)
    second, _ = C.spend_from_wire(payload, list(reversed(chain.pool)), P.DEPTH, chain.rows)
    assert first.rings == second.rings, "pool order entered validation"
    assert C.spend_to_wire(first) == payload, "the wire form depended on pool order"

    # A truncated-reference collision would make the reference ambiguous; the node must refuse
    # rather than pick one (the branch is unreachable in practice, so force it).
    original = C.ring_key_hash
    try:
        C.ring_key_hash = lambda key, p=SMILE: b"\x00" * C.HASH_BYTES  # noqa: ARG005
        message = D.refusal(C.pool_reference_index, chain.pool)
        assert "ambiguous" in message, message
    finally:
        C.ring_key_hash = original


def check_ring_distinct_and_size():
    """§7.3 rules 1/3: exactly DECOYS distinct resolved keys."""
    chain = D.fresh_chain()
    keys = list(chain.pool[: C.DECOYS])
    short = _spend(
        chain, rings=(tuple(keys[:-1]),), input_values=(1,),
        outputs=(Output(key=D.synthetic_key(9001), value=1),),
    )
    assert "exactly 1024 keys" in D.refusal(chain._check_spend, short, note_values={})

    duplicated = keys[:-1] + [keys[0]]
    assert len(duplicated) == C.DECOYS and len(set(duplicated)) == C.DECOYS - 1
    duplicate_spend = _spend(
        chain, rings=(tuple(duplicated),), input_values=(1,),
        outputs=(Output(key=D.synthetic_key(9001), value=1),),
    )
    assert "1024 distinct keys" in D.refusal(chain._check_spend, duplicate_spend, note_values={})

    # A well-formed ring passes every ring rule and reaches the (stub) verifier.
    good = T.TaggedSpend(
        anchor=chain.anchor, input_values=(1,), rings=(tuple(keys),),
        outputs=(Output(key=D.synthetic_key(9001), value=1),), fee=0,
        signatures=(None,), tags=(_tag(0),),
    )
    assert chain._check_spend(good, note_values={}) is None


def check_ring_pool_membership():
    """§12.1: every referenced key must be in this validator's ring pool."""
    chain = D.fresh_chain()
    keys = list(chain.pool[: C.DECOYS])
    keys[-1] = D.synthetic_key(777_777)
    spend = _spend(
        chain, rings=(tuple(keys),), input_values=(1,),
        outputs=(Output(key=D.synthetic_key(9001), value=1),),
    )
    message = D.refusal(chain._check_spend, spend, note_values={})
    assert "not in the ring pool" in message, message


def check_signed_message():
    """§8: the exact framed signed message, big-endian, with the double-framed counts."""
    for vector in D.vectors()["signed_messages"]:
        outputs = tuple(
            Output(key=tuple(tuple(poly) for poly in note["key"]), value=note["value"])
            for note in vector["outputs"]
        )
        expected = D.spec_message(
            bytes.fromhex(vector["anchor"]), tuple(vector["input_values"]), outputs, vector["fee"]
        )
        assert expected.hex() == vector["message"]
        assert expected == SP._message(
            bytes.fromhex(vector["anchor"]), tuple(vector["input_values"]), outputs,
            vector["fee"], SMILE,
        )

    # A hint is inside the message; the network magic and the spend tag are framed parts.
    hinted = (Output(key=D.synthetic_key(1), value=7, hint=b"\xaa\xbb"),)
    message = D.spec_message(b"\x11" * 32, (7,), hinted, 0)
    assert message == SP._message(b"\x11" * 32, (7,), hinted, 0, SMILE)
    assert message.startswith(SP.SPEND_TAG)
    assert (len(b"radix-testnet-v1").to_bytes(2, "big") + b"radix-testnet-v1") in message
    assert message.endswith((0).to_bytes(8, "big"))
    assert (2).to_bytes(2, "big") + (1).to_bytes(2, "big") in message, "double-framed n_in"


def check_network_magic():
    """§8: the magic is inside the message; another network's message differs."""
    outputs = (Output(key=D.synthetic_key(1), value=3),)
    testnet = D.spec_message(b"\x22" * 32, (3,), outputs, 0)
    other = D.spec_message(b"\x22" * 32, (3,), outputs, 0, magic=b"radix-mainnet-v1")
    assert testnet != other
    assert b"radix-testnet-v1" in testnet and b"radix-mainnet-v1" not in testnet
    # And the code's message is the testnet one.
    assert testnet == SP._message(b"\x22" * 32, (3,), outputs, 0, SMILE)


def check_hint_committed():
    """§8.1/§9: a hint is inside the note frame, so it is committed by message, id and root."""
    key = D.synthetic_key(4)
    plain = Output(key=key, value=5)
    hinted = Output(key=key, value=5, hint=b"\xde\xad\xbe\xef")

    expected_plain = (
        SP.SPEND_TAG
        + (SMILE.ring_degree * 4 * SMILE.matrix_rows).to_bytes(2, "big") + D.spec_key_bytes(key)
        + (8).to_bytes(2, "big") + (5).to_bytes(8, "big")
    )
    assert D.spec_note_frame(plain) == expected_plain
    assert plain.encode(SMILE) == expected_plain
    assert D.spec_note_frame(hinted) == expected_plain + (4).to_bytes(2, "big") + b"\xde\xad\xbe\xef"
    assert hinted.encode(SMILE) == D.spec_note_frame(hinted)
    assert D.spec_output_id(plain) != D.spec_output_id(hinted)
    assert C.output_id(plain) == D.spec_output_id(plain)

    anchor = b"\x33" * 32
    assert D.spec_message(anchor, (5,), (plain,), 0) != D.spec_message(anchor, (5,), (hinted,), 0)
    assert C.coinbase_output_id(plain, 1) != D.spec_coinbase_output_id(hinted, 1)


def check_no_ring_references_in_message():
    """§8: the signed message is unchanged by which key references name the ring."""
    ring_a = D.synthetic_ring(1)
    ring_b = tuple(reversed(D.synthetic_ring(1)))
    note = Output(key=D.synthetic_key(9001), value=1)
    tags = (_tag(0),)
    proof = D.dummy_proof()
    first = T.TaggedSpend(
        anchor=b"\x44" * 32, input_values=(1,), rings=(ring_a,),
        outputs=(note,), fee=0, signatures=(proof,), tags=tags,
    )
    second = T.TaggedSpend(
        anchor=b"\x44" * 32, input_values=(1,), rings=(ring_b,),
        outputs=(note,), fee=0, signatures=(proof,), tags=tags,
    )
    assert first.message() == second.message()
    assert C.spend_to_wire(first) != C.spend_to_wire(second)
    assert C.transaction_id(C.spend_to_wire(first)) != C.transaction_id(C.spend_to_wire(second))
    # The message does not contain any ring key bytes or reference bytes at all.
    reference = D.spec_ring_key_hash(ring_a[0])
    key_bytes = D.spec_key_bytes(ring_a[0])
    assert reference not in first.message()
    assert key_bytes not in first.message()


def check_value_shift():
    """§8.2: g is a public SHAKE-256 vector; it is re-derived, not typed in."""
    expected = D.spec_value_shift()
    code = VB.shift()
    assert [list(poly) for poly in code] == [list(poly) for poly in expected]
    assert [list(poly) for poly in expected] == D.vectors()["value_binding"]["shift"]
    assert len(code) == SMILE.matrix_rows
    assert all(len(poly) == SMILE.ring_degree for poly in code)


def check_class_components():
    """§8.2: the component is 0 iff the anchor state records a note of the declared value.

    The spec side (`D.spec_class_components`) is an independent reimplementation from the normative
    text; the code side is `value_binding.class_components`. They must agree on every case, because
    a shared misunderstanding that passes both is the failure mode this harness exists to catch.
    """
    zero = (0,) * SMILE.ring_degree
    one = (1,) + (0,) * (SMILE.ring_degree - 1)

    holder = D.synthetic_key(1)
    two_values = D.synthetic_key(2)
    absent = D.synthetic_key(3)
    note_values = {holder: {5}, two_values: {5, 10}}
    ring_keys = (holder, two_values, absent)

    # Declaring 5: both holders get 0, the absent key gets 1.
    spec = D.spec_class_components(ring_keys, 5, note_values)
    code = VB.class_components(ring_keys, 5, note_values)
    assert spec == code
    assert [bits[0] for bits in spec] == [zero, zero, one]

    # Declaring 10: only the key that holds 10 gets 0.
    assert D.spec_class_components(ring_keys, 10, note_values) == VB.class_components(
        ring_keys, 10, note_values
    )
    assert [bits[0] for bits in VB.class_components(ring_keys, 10, note_values)] == [
        one,
        zero,
        one,
    ]

    # A value nobody holds stamps every member 1 -- there is no witness anywhere.
    nobody = VB.class_components(ring_keys, 9, {holder: {5}})
    assert all(bits[0] == one for bits in nobody)

    # The component is the constant polynomial, not an arbitrary vector: a raw key's shape must not
    # be mistaken for a component, or a member could be stamped 0 by accident.
    assert all(
        set(poly) <= {0, 1} for bits in code for poly in bits
    ), "a class component must be the constant 0 or 1 polynomial"


def check_statement_members():
    """§8.2: E_j = (P_j, tag, b_j); a member with b=1 is outside the image of the zero row."""
    holder = D.synthetic_key(1)
    absent = D.synthetic_key(2)
    note_values = {holder: {5}}
    ring_keys = (holder, absent)
    tag = _tag(0)

    members = D.spec_statement_members(ring_keys, tag, 5, note_values)
    assert len(members) == 2
    for member, key, bits in zip(members, ring_keys, D.spec_class_components(ring_keys, 5, note_values)):
        assert member == key + tuple(tag) + bits, "the member is key, tag, then component"
        matrix = D.parameters()
        assert len(member) == len(matrix.matrix) + matrix.tag_rows + matrix.class_rows

    # The zero row is zero in the proved matrix, so a member with b = 1 cannot satisfy M w = E_j.
    zero_row = matrix.extended[-1]
    assert all(coefficient == 0 for poly in zero_row for coefficient in poly), (
        "§8.2's last proved row MUST be identically zero; that is what makes the filter exact"
    )
    assert members[1][-1] == (1,) + (0,) * (SMILE.ring_degree - 1)
    assert members[0][-1] == (0,) * SMILE.ring_degree

def check_verifier_derives_statement():
    """§8.2: the verifier derives the statement from the ledger and ignores proof_rings."""
    chain = D.fresh_chain()
    keys = tuple(chain.pool[: C.DECOYS])
    note_values = {keys[0]: {7}}
    value = 7
    bogus = D.synthetic_ring(5000)
    spend = T.TaggedSpend(
        anchor=chain.anchor, input_values=(value,), rings=(keys,),
        outputs=(Output(key=D.synthetic_key(9001), value=value),), fee=0,
        signatures=(None,), tags=(_tag(0),), proof_rings=(bogus,),
    )

    bound = T.value_bound(spend, note_values)
    assert bound.proof_rings is None
    assert bound.rings == (keys,), "P0-1b rewrites the statement, never the ring"
    assert bound.rings != (bogus,), "the builder's statement must not be trusted"
    expected = D.spec_class_components(keys, value, note_values)
    assert bound.class_bits == (expected,), "the chain must derive the spec's components"
    assert bound.class_bits[0][0] == ((0,) * 128,), "the member holding the value has component 0"
    assert all(bits == ((1,) + (0,) * 127,) for bits in bound.class_bits[0][1:]), (
        "every member that does not hold the value must have component 1"
    )

    captured = {}

    def spy(parameters, spend, *args, **kwargs):  # noqa: ARG001
        captured["spend"] = spend
        return True

    chain.verify = spy
    chain._check_spend(spend, note_values=note_values)
    assert "spend" in captured
    assert captured["spend"].rings == (keys,)
    assert captured["spend"].class_bits == (D.spec_class_components(keys, value, note_values),)
    assert captured["spend"].proof_rings is None


def check_multi_input_binding():
    """§8.2: each input is adjusted by its own value; an honest input cannot rescue a forged one."""
    chain = D.fresh_chain()
    first = tuple(chain.pool[: C.DECOYS])
    second = tuple(chain.pool[1: C.DECOYS + 1])
    assert len(set(second)) == C.DECOYS
    values = (5, 7)
    note_values = {first[0]: {5}}     # only the first input's claimed member is a real note
    spend = T.TaggedSpend(
        anchor=chain.anchor,
        input_values=values,
        rings=(first, second),
        outputs=(Output(key=D.synthetic_key(9001), value=sum(values)),),
        fee=0,
        signatures=(None, None),
        tags=(_tag(0), _tag(1)),
    )
    bound = T.value_bound(spend, note_values)
    empty: dict = {}
    assert bound.rings == (first, second), "P0-1b rewrites the statement, never the ring"
    assert bound.class_bits == (
        D.spec_class_components(first, 5, note_values),
        D.spec_class_components(second, 7, note_values),
    )
    # The honest input's claimed member holds 5, so it is openable: component 0.
    assert bound.class_bits[0][0] == ((0,) * 128,)
    # The forged input's claimed member holds nothing at all, so every member of its ring is
    # stamped 1 and no witness exists for that input.
    assert all(bits == ((1,) + (0,) * 127,) for bits in bound.class_bits[1]), (
        "the forged input's components must exclude every member"
    )
    del empty


def check_output_id():
    """§9: output_id = SHA256(note_frame)."""
    note = Output(key=D.synthetic_key(3), value=17)
    expected = hashlib.sha256(D.spec_note_frame(note)).digest()
    assert expected == D.spec_output_id(note) == C.output_id(note)
    other = Output(key=D.synthetic_key(3), value=18)
    assert C.output_id(other) != expected
    hinted = Output(key=D.synthetic_key(3), value=17, hint=b"\x01")
    assert C.output_id(hinted) != expected


def check_reward_id():
    """§9: reward identity is height-scoped: SHA256(note_frame || 'coinbase' || u64le(h))."""
    note = Output(key=D.synthetic_key(3), value=17)
    for height in (0, 1, 2, 10_000):
        expected = hashlib.sha256(
            D.spec_note_frame(note) + b"coinbase" + height.to_bytes(8, "little")
        ).digest()
        assert C.coinbase_output_id(note, height) == expected
    first = C.coinbase_output_id(note, 1)
    assert first != C.coinbase_output_id(note, 2)
    assert first != C.coinbase_output_id(Output(key=D.synthetic_key(4), value=17), 1)
    assert first != C.output_id(note), "a reward id is not an ordinary output id"

    for vector in D.vectors()["coinbase_output_ids"]:
        vector_note = Output(
            key=tuple(tuple(poly) for poly in vector["key"]), value=vector["value"]
        )
        assert C.coinbase_output_id(vector_note, vector["height"]).hex() == vector["id"]
        assert D.spec_coinbase_output_id(vector_note, vector["height"]).hex() == vector["id"]


def check_state_root_encoding():
    """§9: the state root is one Merkle tree over note payloads and spent-tag payloads."""
    chain = D.fresh_chain()
    chain.miner_key = D.synthetic_key(5)
    chain.mine(timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL, allow_empty=True)
    chain.spent_tags.add(b"\x99" * 32)  # exercise the tag half of the tree without a proof

    expected = D.spec_merkle_root(
        [D.spec_creation_payload(identifier, note)
         for identifier, note in sorted(chain.outputs.items())]
        + [D.spec_spent_tag_payload(tag) for tag in sorted(chain.spent_tags)]
    )
    assert chain.state_root() == expected

    for vector in D.vectors()["state_root"]:
        # Rebuild the vector's state exactly as the committed vector does.
        case = C.Chain(
            parameters=D.parameters(), depth=P.DEPTH, verify=lambda *a, **k: True,
            pool=list(D.decoy_pool()),
        )
        if vector["kind"] == "genesis":
            case.genesis(P.genesis_allocations(D.parameters()))
        else:
            allocation = [
                (tuple(tuple(poly) for poly in entry["key"]), entry["value"])
                for entry in vector["allocation"]
            ]
            case.genesis(allocation)
            case.miner_key = tuple(tuple(poly) for poly in vector["miner_key"])
            stamp = C.GENESIS_TIME
            for _ in range(vector["blocks"]):
                stamp += C.TARGET_INTERVAL
                case.mine(timestamp=stamp, allow_empty=True)
        independent = D.spec_merkle_root(
            [D.spec_creation_payload(identifier, note)
             for identifier, note in case.outputs.items()]
            + [D.spec_spent_tag_payload(tag) for tag in case.spent_tags]
        )
        assert independent.hex() == vector["state_root"]
        assert case.state_root().hex() == vector["state_root"]


def check_merkle_construction():
    """§9: SHA3 domain-separated leaves/nodes, sorted leaves, odd node promoted."""
    section = D.vectors()["merkle"]
    for vector in section:
        payloads = [bytes.fromhex(entry) for entry in vector["payloads"]]
        assert D.spec_merkle_root(payloads).hex() == vector["root"]
        assert merkle.root_of_payloads(payloads).hex() == vector["root"]
    assert D.spec_merkle_root([]) == merkle.empty_root()

    payloads = [b"a", b"b", b"c"]
    promoted = D.spec_merkle_root(payloads)
    duplicated = D.spec_merkle_root([b"a", b"b", b"c", b"c"])
    assert promoted != duplicated, "an odd node must be promoted, not duplicated"
    assert D.spec_merkle_root(list(reversed(payloads))) == promoted, "leaves are sorted"
    assert D.spec_merkle_root([b"a", b"b", b"d"]) != promoted


def check_state_root_required():
    """§9/§12 step 9: a non-genesis block MUST carry the root it produces."""
    chain = D.fresh_chain()
    tip = chain.tip
    base = C.Block(
        height=1, previous=tip.block_hash(), anchor=tip.block_hash(),
        transactions=(), nonce=0, timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
    )
    missing = D.mine_valid_header(base)
    message = D.refusal(chain.append, missing)
    assert "carries no state root" in message, message

    wrong = D.mine_valid_header(C.Block(
        height=base.height, previous=base.previous, anchor=base.anchor,
        transactions=(), nonce=0, timestamp=base.timestamp, target=base.target,
        state_root=b"\x01" * 32,
    ))
    message = D.refusal(chain.append, wrong)
    assert "state root does not match the ledger" in message, message

    correct = D.mine_valid_header(C.Block(
        height=base.height, previous=base.previous, anchor=base.anchor,
        transactions=(), nonce=0, timestamp=base.timestamp, target=base.target,
        state_root=chain.state_root(),
    ))
    chain.append(correct)  # must be accepted, and the chain must be intact after the refusals
    assert chain.height == 1


def check_median_time_past():
    """§10: median of up to the last 11 timestamps, index len//2."""
    for vector in D.vectors()["median"]:
        chain = D.fresh_chain()
        tip = chain.tip
        chain.blocks = [tip] + [
            C.Block(
                height=position + 1, previous=tip.block_hash(), anchor=tip.anchor,
                transactions=(), nonce=0, timestamp=stamp, target=tip.target,
            )
            for position, stamp in enumerate(vector["timestamps"])
        ]
        timestamps = [block.timestamp for block in chain.blocks]
        assert C.Chain.median_time_past(chain) == D.spec_median_time_past(timestamps)
        assert chain.median_time_past() == vector["median"]

    # The window is 11 blocks: older timestamps fall out.
    chain = D.fresh_chain()
    stamps = list(range(1000, 1015))
    chain.blocks = [chain.tip] + [
        C.Block(
            height=index + 1, previous=b"\x00" * 32, anchor=b"\x00" * 32,
            transactions=(), nonce=0, timestamp=stamp, target=C.GENESIS_TARGET,
        )
        for index, stamp in enumerate(stamps)
    ]
    expected = sorted(stamps[-C.MEDIAN_WINDOW:])[C.MEDIAN_WINDOW // 2]
    assert chain.median_time_past() == expected

    empty = C.Chain(parameters=D.parameters(), depth=P.DEPTH,
                    verify=lambda *a, **k: True, pool=list(D.decoy_pool()))
    assert empty.median_time_past() == 0


def check_timestamp_window():
    """§10: timestamp > median and <= now + 7200; no lower bound against the clock."""
    chain = D.fresh_chain()
    tip = chain.tip
    base = C.Block(
        height=1, previous=tip.block_hash(), anchor=tip.block_hash(),
        transactions=(), nonce=0, timestamp=chain.median_time_past(),
        target=chain.next_target(), state_root=chain.state_root(),
    )
    at_median = D.mine_valid_header(base)
    message = D.refusal(chain.append, at_median)
    assert "is not after the median" in message, message

    # A wide margin, not +1: the candidate is mined first (a brute-force nonce search) and under
    # parallel test load a one-second margin can expire between construction and append.
    future_timestamp = int(time.time()) + C.FUTURE_DRIFT + 600
    future = D.mine_valid_header(C.Block(
        height=base.height, previous=base.previous, anchor=base.anchor,
        transactions=(), nonce=0, timestamp=future_timestamp,
        target=base.target, state_root=base.state_root,
    ))
    message = D.refusal(chain.append, future)
    assert "too far in the future" in message, message


def check_lwma_formula():
    """§11: LWMA over up to 90 solve times with exact integer arithmetic and a tip-target base."""
    for vector in D.vectors()["difficulty"]:
        chain, targets = _difficulty_chain(vector["spacing"], len(vector["targets"]))
        assert targets == vector["targets"]
        for index, target in enumerate(vector["targets"], start=1):
            assert D.spec_next_target(chain.blocks[:index], index) == target, (vector["name"], index)
        assert chain.next_target() == vector["next_target"]
        assert str(chain.cumulative_work()) == vector["cumulative_work"]


def check_target_clamps():
    """§11: the per-block 2x clamp and the [MIN_TARGET, MAX_TARGET] clamp."""
    chain = D.fresh_chain()
    # Fast blocks: the measured target would move more than 2x, so the clamp binds.
    _synthetic_blocks(chain, [(C.GENESIS_TARGET, C.GENESIS_TIME + 1),
                              (C.GENESIS_TARGET, C.GENESIS_TIME + 2),
                              (C.GENESIS_TARGET, C.GENESIS_TIME + 3)])
    assert chain.next_target() == C.GENESIS_TARGET // 2
    assert D.spec_next_target(chain.blocks, chain.height + 1) == chain.next_target()
    # Slow blocks: the clamp binds on the easy side, then slow start caps the result.
    chain = D.fresh_chain()
    _synthetic_blocks(chain, [(C.GENESIS_TARGET, C.GENESIS_TIME + index * 10_000)
                              for index in range(1, 4)])
    assert D.spec_next_target(chain.blocks, chain.height + 1) == chain.next_target()
    # The floor clamp: with a base at 2*MIN_TARGET and one-second blocks the result is MIN_TARGET.
    chain = D.fresh_chain()
    _synthetic_blocks(chain, [(C.MIN_TARGET * 2, C.GENESIS_TIME + index)
                              for index in range(1, 4)])
    assert chain.next_target() == C.MIN_TARGET
    assert D.spec_next_target(chain.blocks, chain.height + 1) == C.MIN_TARGET


def check_slow_start():
    """§11: the slow-start schedule is a ceiling and never eases the target."""
    chain = D.fresh_chain()
    for height in (0, 1, 99, 100, 101, 199, 1234, 3999, 4000, 5000):
        expected = (
            None if height >= C.BOOTSTRAP_BLOCKS
            else max(C.MIN_TARGET, C.GENESIS_TARGET >> (height // C.BOOTSTRAP_STEP))
        )
        assert chain.bootstrap_target(height) == expected, height
    # A slow chain must not ease past the schedule: the `slow` difficulty vector pins it.
    vector = next(entry for entry in D.vectors()["difficulty"] if entry["name"] == "slow")
    chain, targets = _difficulty_chain(vector["spacing"], len(vector["targets"]))
    assert targets == [C.GENESIS_TARGET] * len(targets)
    assert all(target == D.spec_next_target(chain.blocks[:index], index)
               for index, target in enumerate(targets, start=1))


def check_integer_exactness():
    """§11 note N: integer-exact, not either IEEE-754 spelling."""
    vector = D.vectors()["difficulty_rounding"][0]
    chain = _rounding_chain(vector)
    height = chain.height + 1
    actual = chain.next_target()
    assert actual == vector["next_target"] == vector["integer_target"]
    assert D.spec_next_target(chain.blocks, height) == actual
    assert vector["legacy_float_target"] != actual, (
        "the vector does not distinguish the legacy float spelling from integer arithmetic"
    )
    # Spell both doomed float forms explicitly to show *why* the integer form is normative.
    window = min(C.LWMA_WINDOW, len(chain.blocks) - 1)
    history = chain.blocks[-(window + 1):]
    weighted = sum(
        position * max(1, history[position].timestamp - history[position - 1].timestamp)
        for position in range(1, window + 1)
    )
    weights = sum(range(1, window + 1))
    average = weighted / weights
    base = chain.tip.target
    first_float = int(base * (average / C.TARGET_INTERVAL))
    second_float = int(base * average / C.TARGET_INTERVAL)
    assert vector["legacy_float_target"] in (first_float, second_float), (
        "the vector's legacy value is not reproducible from the float spellings"
    )
    assert actual != vector["legacy_float_target"], (
        "the integer-exact target coincides with the legacy float target"
    )


def check_difficulty_input_guards():
    """§11 after D13: monotone sanitisation and the per-solve clamp, from the guard vectors."""
    guards = D.vectors()["difficulty_guards"]
    tip = guards["single_lie"]["tip_target"]
    genesis = D.vectors()["constants"]["genesis_target"]

    def timestamps(entry) -> list[int]:
        stamps = [C.GENESIS_TIME]
        stamp = C.GENESIS_TIME
        for _ in range(entry["filler_blocks"]):
            stamp += C.TARGET_INTERVAL
            stamps.append(stamp)
        for interval in entry["intervals"]:
            stamp += interval
            stamps.append(stamp)
        return stamps

    single = guards["single_lie"]
    single_stamps = timestamps(single)
    assert D.spec_next_target_raw(single_stamps, tip) == single["next_target"], (
        "the independent §11 transcription does not reproduce the single-lie vector"
    )
    assert single["next_target"] < 2 * tip, "the per-solve clamp did not bind on one 86,400 s solve"

    out_of_order = guards["out_of_order"]
    assert D.spec_next_target_raw(timestamps(out_of_order), tip) == out_of_order["next_target"]

    warp = guards["time_warp_1_in_6"]
    warp_stamps = [C.GENESIS_TIME + C.TARGET_INTERVAL * index for index in range(warp["seed_blocks"])]
    warp_stamps += warp["timestamps"]
    assert D.spec_next_target_raw(warp_stamps, warp["targets"][-1]) == warp["next_target"]
    assert max(warp["targets"]) < 2 * genesis, "the review's attack still collapses the fixed rule"
    assert max(warp["targets"]) >= genesis, "the vector's target sequence is not the attack's"


def check_validation_order():
    """§12: the FIRST failing check in the normative order is the error that fires."""
    chain = D.fresh_chain()
    tip = chain.tip
    previous = tip.block_hash()
    anchor = tip.block_hash()
    timestamp = C.GENESIS_TIME + C.TARGET_INTERVAL

    def block(**overrides):
        fields = dict(
            height=1, previous=previous, anchor=anchor, transactions=(),
            nonce=0, timestamp=timestamp, target=C.GENESIS_TARGET,
        )
        fields.update(overrides)
        return C.Block(**fields)

    # 1 version before 2 limits: a 257-transaction block with a bad version.
    many = tuple({"index": index} for index in range(C.MAX_TRANSACTIONS + 1))
    assert "newer than this node's" in D.refusal(
        chain.append, block(version=99, transactions=many)
    )
    # 2 limits before 3 height: a 512-byte coinbase on a block at the wrong height.
    assert "coinbase key must be empty or 2048 bytes" in D.refusal(
        chain.append, block(height=5, coinbase=b"\x00" * 512)
    )
    # 3 height before 4 previous.
    assert "does not follow our tip" in D.refusal(
        chain.append, block(height=5, previous=b"\x00" * 32, target=1)
    )
    # 4 previous before 5 target.
    assert "does not build on our tip" in D.refusal(
        chain.append, block(previous=b"\x00" * 32, target=1)
    )
    # 5 target before 6 power: the wrong target is refused even though its own hash may or
    # may not meet it; the target check comes first.
    assert "claims target" in D.refusal(chain.append, block(target=C.GENESIS_TARGET - 1))
    # 6 power before 7 median: find a nonce that fails power, with a median-violating timestamp.
    bad_power = block(nonce=0, timestamp=C.GENESIS_TIME, state_root=chain.state_root())
    nonce = 0
    while bad_power.meets_power():
        nonce += 1
        bad_power = block(nonce=nonce, timestamp=C.GENESIS_TIME, state_root=chain.state_root())
    assert "does not meet the proof-of-work target" in D.refusal(chain.append, bad_power)
    # 9 the state root is checked last: a block that fails the root passes every earlier step
    # and fails by name after application (see check_state_root_required).


def check_limits():
    """§12 step 2: each limit and its message, in the normative sub-order."""
    chain = D.fresh_chain()
    tip = chain.tip
    base = dict(
        height=1, previous=tip.block_hash(), anchor=tip.block_hash(),
        nonce=0, timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
    )
    many = tuple({"index": index} for index in range(C.MAX_TRANSACTIONS + 1))
    assert "over the limit of 256" in D.refusal(
        C.check_limits, C.Block(transactions=many, **base)
    )
    huge = C.Block(transactions=({"junk": "a" * 1_000_000},), **base)
    assert "over the limit of 1000000" in D.refusal(C.check_limits, huge)
    duplicate = C.Block(transactions=({"same": 1}, {"same": 1}), **base)
    assert "same transaction twice" in D.refusal(C.check_limits, duplicate)
    genesis_coinbase = C.Block(
        height=0, previous=b"\x00" * 32, anchor=b"\x00" * 32, transactions=(),
        nonce=0, timestamp=C.GENESIS_TIME, target=C.GENESIS_TARGET,
        coinbase=b"\x00" * 2048,
    )
    assert "genesis block must not carry" in D.refusal(C.check_limits, genesis_coinbase)
    assert "must be empty or 2048 bytes" in D.refusal(
        C.check_limits, C.Block(transactions=(), coinbase=b"\x00" * 512, **base)
    )
    proof_heavy = C.Block(
        transactions=({"signatures": [C.b64url_encode(b"\x00" * 65_537)]},), **base
    )
    assert "carries 65537 proof bytes" in D.refusal(C.check_limits, proof_heavy)
    # Sub-order: the coinbase length is checked before the proof bytes.
    both = C.Block(
        transactions=({"signatures": [C.b64url_encode(b"\x00" * 65_537)]},),
        coinbase=b"\x00" * 512, **base
    )
    assert "coinbase key" in D.refusal(C.check_limits, both)

    assert C.check_limits(
        C.Block(transactions=(), coinbase=b"\x00" * 2048, **base)
    ) is None


def check_anchor_and_balance():
    """§12.1: the spend's anchor must be this chain's anchor; the value must balance."""
    chain = D.fresh_chain()
    stale = T.TaggedSpend(
        anchor=b"\x00" * 32, input_values=(1,), rings=((),),
        outputs=(Output(key=D.synthetic_key(9001), value=1),), fee=0,
        signatures=(None,), tags=(_tag(0),),
    )
    message = D.refusal(chain._check_spend, stale, note_values={})
    assert "anchored to a different block" in message, message

    unbalanced = _spend(
        chain, rings=((),), input_values=(2,),
        outputs=(Output(key=D.synthetic_key(9001), value=1),), fee=0,
    )
    message = D.refusal(chain._check_spend, unbalanced, note_values={})
    assert "does not balance" in message, message


def check_conservation():
    """§12.1/§13.4: the accounting identity holds after every block and is re-derived here."""
    chain = D.fresh_chain()
    chain.miner_key = D.synthetic_key(5)
    chain.mine(timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL, allow_empty=True)

    report = chain.total_supply()
    independent = (
        report["notes_ever"] + report["treasury"] + report["burned"] - report["spent"]
        == report["genesis"] + report["minted"]
    )
    assert independent and report["consistent"]
    assert report["minted"] == D.spec_emission(1)
    assert report["treasury"] == D.spec_split_reward(1)[1]
    assert report["burned"] == 0
    assert report["spent"] == 0
    chain.assert_conservation()

    # Deliberately break the identity and confirm the assertion is not vacuous.
    chain.burned_atoms += 1
    message = D.refusal(chain.assert_conservation)
    assert "conservation violated" in message, message


def check_supply_cap():
    """§12.1/§13.5: the cap is enforced and the schedule lands exactly on it."""
    total = sum(D.spec_emission(height) for height in range(1, C.TAIL_END_BLOCKS))
    # FINDING F6: units.py and tests/test_testnet_supply_cap.py still say 570,093,820, but the
    # exact sum of the §13.1 schedule is 570,100,000 -- which is exactly SUPPLY_CAP_ATOMS, as
    # chain.py says it is. The code is consistent; those two comments are stale.
    assert total == C.SUPPLY_CAP_ATOMS == 570_100_000, total
    assert D.spec_emission(C.TAIL_END_BLOCKS) == 0
    assert D.spec_emission(C.TAIL_END_BLOCKS - 1) > 0
    assert C.check_supply(C.SUPPLY_CAP_ATOMS) is None
    message = D.refusal(C.check_supply, C.SUPPLY_CAP_ATOMS + 1)
    assert "supply cap exceeded" in message, message
    assert "supply cap exceeded" in D.refusal(C.check_supply, C.SUPPLY_CAP_ATOMS * 2)
    assert "must not be negative" in D.refusal(C.check_supply, -1)


def check_emission():
    """§13.1: linear decay, then the tail, then zero; genesis below 0 is an error."""
    for vector in D.vectors()["emission"]:
        assert D.spec_emission(vector["height"]) == C.emission(vector["height"]) == vector["atoms"]
    for height in (0, 1, 2, C.DECAY_BLOCKS - 1, C.DECAY_BLOCKS, C.DECAY_BLOCKS + 1,
                   C.TAIL_END_BLOCKS - 1, C.TAIL_END_BLOCKS, C.TAIL_END_BLOCKS + 5):
        assert D.spec_emission(height) == C.emission(height), height
    assert "height must not be negative" in D.refusal(C.emission, -1)


def check_split_reward():
    """§13.2: the treasury takes TREASURY_BPS of emission; fees go entirely to the miner."""
    for vector in D.vectors()["rewards"]:
        assert D.spec_block_reward(vector["height"], vector["fees"]) == C.block_reward(
            vector["height"], vector["fees"]
        ) == (vector["miner"], vector["treasury"])
    for height in (0, 1, 10, C.DECAY_BLOCKS, C.TAIL_END_BLOCKS):
        for fees in (0, 1, 999, 1_000_000):
            miner, treasury = D.spec_block_reward(height, fees)
            assert (miner, treasury) == C.block_reward(height, fees)
            assert treasury == D.spec_emission(height) * C.TREASURY_BPS // 10_000
            assert miner == D.spec_emission(height) - treasury + fees


def check_cumulative_work():
    """§14: cumulative work is recomputed as the sum of 2^256 // target over every block."""
    chain = D.fresh_chain()
    chain.miner_key = D.synthetic_key(5)
    stamp = C.GENESIS_TIME
    for _ in range(4):
        stamp += C.TARGET_INTERVAL
        chain.mine(timestamp=stamp, allow_empty=True)
    expected = sum(D.spec_block_work(block.target) for block in chain.blocks)
    assert chain.cumulative_work() == expected
    assert all(block.work() == D.spec_block_work(block.target) for block in chain.blocks)


# ===================================================================== registry


SPEC_CHECKS = {
    "§3.parameters": check_parameters,
    "§4.genesis.burned-key": check_genesis_burned_key,
    "§4.genesis.allocation": check_genesis_allocation,
    "§4.genesis.block-zero": check_genesis_block_zero,
    "§4.genesis.commitment": check_genesis_commitment,
    "§5.header.layout": check_header_layout,
    "§5.header.anchor": check_header_anchor,
    "§5.transaction-root": check_transaction_root,
    "§5.coinbase-length": check_coinbase_length,
    "§5.protocol-version": check_protocol_version,
    "§6.block-hash": check_block_hash,
    "§6.meets-power": check_meets_power,
    "§6.block-work": check_block_work,
    "§7.envelope-version": check_envelope_version,
    "§7.envelope-fields": check_envelope_fields,
    "§7.input-value-bounds": check_input_value_bounds,
    "§7.output-value-bounds": check_output_value_bounds,
    "§7.fee-bound": check_fee_bound,
    "§7.input-limit": check_input_limit,
    "§7.tags-distinct": check_tags_distinct,
    "§7.transaction-id": check_transaction_id,
    "§7.ring-reference-derivation": check_ring_reference_derivation,
    "§7.ring-reference-encoding": check_ring_reference_encoding,
    "§7.ring-resolution": check_ring_resolution,
    "§7.ring-distinct-and-size": check_ring_distinct_and_size,
    "§8.signed-message": check_signed_message,
    "§8.network-magic": check_network_magic,
    "§8.hint-committed": check_hint_committed,
    "§8.no-ring-references-in-message": check_no_ring_references_in_message,
    "§8.2.value-shift": check_value_shift,
    "§8.2.class-components": check_class_components,
    "§8.2.statement-members": check_statement_members,
    "§8.2.verifier-derives-statement": check_verifier_derives_statement,
    "§8.2.multi-input-binding": check_multi_input_binding,
    "§9.output-id": check_output_id,
    "§9.reward-id": check_reward_id,
    "§9.state-root-encoding": check_state_root_encoding,
    "§9.merkle-construction": check_merkle_construction,
    "§9.state-root-required": check_state_root_required,
    "§10.median-time-past": check_median_time_past,
    "§10.timestamp-window": check_timestamp_window,
    "§11.lwma-formula": check_lwma_formula,
    "§11.input-guards": check_difficulty_input_guards,
    "§11.target-clamps": check_target_clamps,
    "§11.slow-start": check_slow_start,
    "§11.integer-exactness": check_integer_exactness,
    "§12.validation-order": check_validation_order,
    "§12.limits": check_limits,
    "§12.anchor-and-balance": check_anchor_and_balance,
    "§12.ring-pool-membership": check_ring_pool_membership,
    "§12.conservation": check_conservation,
    "§12.supply-cap": check_supply_cap,
    "§13.emission": check_emission,
    "§13.split-reward": check_split_reward,
    "§14.cumulative-work": check_cumulative_work,
}


# ===================================================================== tests


def test_the_rule_registry_is_well_formed():
    """Every registered rule has a verdict, and every spec section has rules."""
    D.validate_registry()
    ids = [rule.rule_id for rule in D.RULES]
    assert len(ids) == len(set(ids))
    counts = D.summary_counts()
    assert counts["rules"] == len(D.RULES)
    assert counts["cross_implementation"] > 0
    # The registry must not claim a Rust check that no slow test implements.
    slow_source = SLOW_TEST_PATH.read_text(encoding="utf-8")
    for rule in D.RULES:
        if rule.rust == "none":
            continue
        function = rule.rust_test.split("::")[-1]
        assert f"def {function}(" in slow_source, (
            f"{rule.rule_id} names {function}, but tests/test_differential_rust.py does not define it"
        )


def test_the_existing_evidence_references_resolve():
    """A matrix row may not cite a test file or function that does not exist.

    The `existing` column is the only part of the matrix not mechanically derived, so it is
    the part most likely to rot; this walks it and fails on a missing file or function.
    """
    problems = []
    for rule in D.RULES:
        for part in rule.existing.split(";"):
            part = part.strip().split(" (")[0].strip()
            if not part or part.startswith("("):
                continue
            match = re.fullmatch(r"([\w./-]+\.py)(?:::(\w+))?", part)
            if match is None:
                # Not a Python test reference (e.g. a Rust test file); nothing to resolve.
                continue
            path, function = match.group(1), match.group(2)
            target = ROOT / path
            if not target.exists():
                problems.append(f"{rule.rule_id}: {path} does not exist")
                continue
            if function and f"def {function}(" not in target.read_text(encoding="utf-8"):
                problems.append(f"{rule.rule_id}: {path}::{function} does not exist")
    assert not problems, "\n".join(problems)


def test_the_committed_matrix_is_current():
    """docs/DIFFERENTIAL.md is generated from the registry; it may not drift."""
    assert MATRIX_PATH.exists(), (
        "docs/DIFFERENTIAL.md is missing: run `python experiments/differential_matrix.py`"
    )
    committed = MATRIX_PATH.read_text(encoding="utf-8")
    rendered = D.render_markdown()
    if committed != rendered:
        pytest.fail(
            "docs/DIFFERENTIAL.md is stale. Regenerate it with:\n"
            "    python experiments/differential_matrix.py"
        )


def test_every_rule_declares_its_cross_implementation_evidence():
    """For each rule: a Rust check, an independent spec check, or a recorded reason.

    This is the T-4 done-when applied per rule: a rule is allowed to be Python-only only
    when the registry says, in words, why Rust cannot participate.
    """
    by_id = D.rules_by_id()
    assert set(SPEC_CHECKS) <= set(by_id), set(SPEC_CHECKS) - set(by_id)
    for rule in D.RULES:
        if rule.spec != "none":
            assert rule.rule_id in SPEC_CHECKS, (
                f"{rule.rule_id} claims a spec check but has no function in SPEC_CHECKS"
            )
        if rule.rust == "none" and rule.spec == "none":
            assert rule.rust_reason, f"{rule.rule_id} is Python-only with no recorded reason"
        if rule.rust != "none":
            assert rule.rust_test, rule.rule_id


@pytest.mark.parametrize("rule_id", [rule.rule_id for rule in D.RULES])
def test_rule_against_the_spec(rule_id):
    """The rule named by the parametrization, checked against an independent implementation.

    Rules with neither a Rust differential nor an independent spec implementation are
    skipped with the recorded reason; `test_every_rule_declares_its_cross_implementation_evidence`
    and the matrix are what make that explicit rather than silent.
    """
    rule = D.rules_by_id()[rule_id]
    if rule.spec == "none":
        if rule.rust != "none":
            pytest.skip(
                f"no independent implementation for {rule_id}: the proof transcript/verifier is "
                f"specified outside docs/CONSENSUS-SPEC.md; the Rust cross-check covers it "
                f"({rule.rust_test})"
            )
        pytest.skip(
            f"no second implementation for {rule_id}: "
            f"{rule.rust_reason or 'see docs/DIFFERENTIAL.md'}"
        )
    SPEC_CHECKS[rule_id]()


# ===================================================================== findings


def test_the_decoder_accepts_json_type_coercions_against_the_spec():
    """FIXED (was F2): the decoder refuses JSON types the §7.1 table does not allow.

    The spec types the envelope version, input_values and the fee as integers and requires one canonical
    encoding per transaction. `int(...)` used to accept `"1"`, `1.0`, `1.5` and `true` where `1` was meant,
    and a JSON `4.0` compared equal to version 4 -- so the coerced payload decoded to the SAME spend, the
    same signature verified, and the transaction id DIFFERED. That is transaction-id malleability: two ids
    for one spend, one tag, and a mempool that can hold two entries which can never both be mined.

    The decoder now requires `type(value) is int` (not `isinstance`, because `bool` subclasses `int`). The
    test is inverted as its own instructions required: every coercion must now be REFUSED.
    """
    chain = D.fresh_chain()
    good = C.b64url_encode(D.dummy_proof().encode())
    reference = D.wire_payload(chain)
    reference["signatures"] = [good]

    coerced_inputs = json.loads(json.dumps(reference))
    coerced_inputs["input_values"] = ["1"]
    coerced_bool = json.loads(json.dumps(reference))
    coerced_bool["input_values"] = [True]
    coerced_outputs = json.loads(json.dumps(reference))
    coerced_outputs["outputs"][0]["value"] = 1.5
    coerced_fee = json.loads(json.dumps(reference))
    coerced_fee["fee"] = "0"

    candidates = {
        "input string": coerced_inputs,
        "input bool": coerced_bool,
        "output float": coerced_outputs,
        "fee string": coerced_fee,
    }
    # The honest payload still decodes, so the refusals below are about the TYPE and nothing else.
    spend, _ = C.spend_from_wire(reference, chain.pool, P.DEPTH, chain.rows)
    assert spend.fee == reference["fee"]

    for name, payload in candidates.items():
        with pytest.raises(C.ChainError, match="must be a JSON integer"):
            C.spend_from_wire(payload, chain.pool, P.DEPTH, chain.rows)


def test_the_note_frame_endianness_is_big_endian_though_section_9_says_little():
    """FINDING F5: §9 says note_frame carries `u64le(value)`; the code and §8 use big-endian.

    `Output.encode()` is one function used by the signed message (§8 says u64be), by
    output_id and by the state root. The spec's §9 formula for the same frame says u64le.
    A reimplementation that followed §9 would compute different output ids, a different
    state root and therefore a different block hash for every reward block.
    """
    note = Output(key=D.synthetic_key(6), value=0x0102030405060708)
    frame = note.encode(SMILE)
    big = note.value.to_bytes(8, "big")
    little = note.value.to_bytes(8, "little")
    assert big in frame and little not in frame
    assert D.spec_note_frame(note) == frame  # the independent leg follows §8
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    assert "note_frame = Output.encode()" in spec_text
    assert "u64le(value)" in spec_text, (
        "§9 no longer claims little-endian here; delete this finding if it was corrected"
    )
    # The state-root payload's own value field *is* u64le; the frame's value is not.
    payload = D.spec_creation_payload(b"\x00" * 32, note)
    assert little in payload and big not in payload


def test_the_transaction_root_is_the_sorted_merkle_root():
    """FINDING F3: §5.1's 'order they appear' wording is contradicted by §9's sorted leaves."""
    chain = D.fresh_chain()
    first = C.Block(
        height=1, previous=chain.tip.block_hash(), anchor=chain.tip.block_hash(),
        transactions=({"tx": 1}, {"tx": 2}), nonce=0, timestamp=0,
        target=C.GENESIS_TARGET,
    )
    second = C.Block(
        height=1, previous=chain.tip.block_hash(), anchor=chain.tip.block_hash(),
        transactions=({"tx": 2}, {"tx": 1}), nonce=0, timestamp=0,
        target=C.GENESIS_TARGET,
    )
    assert first.transaction_root() == second.transaction_root()
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    assert "in the order they appear in the block" in spec_text, (
        "§5.1's ordering sentence changed; update this finding and docs/DIFFERENTIAL.md"
    )


def test_a_block_anchor_is_not_a_validation_rule():
    """FINDING F4: a block whose header carries an arbitrary anchor is accepted."""
    chain = D.fresh_chain()
    tip = chain.tip
    candidate = D.mine_valid_header(C.Block(
        height=1,
        previous=tip.block_hash(),
        anchor=b"\xee" * 32,            # not the tip hash
        transactions=(),
        nonce=0,
        timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL,
        target=C.GENESIS_TARGET,
        state_root=chain.state_root(),
    ))
    assert candidate.anchor != chain.anchor
    chain.append(candidate)
    assert chain.height == 1
