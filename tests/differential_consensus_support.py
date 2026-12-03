"""Support for PLAN T-4: differential testing of Python vs Rust vs the consensus spec.

The question T-4 asks is *"every consensus rule has a cross-implementation check"*. This
repository has two implementations, but they do not both implement a chain:

* **Python** -- ``radix_testnet`` and ``radix_core`` are a full chain: headers, the
  transaction envelope, Merkle/state roots, difficulty, timestamps, the ledger, supply and
  fork choice, plus the reference proof system.
* **Rust** -- ``proof_rust`` is a *prover/verifier library only*. It has no block, no
  transaction codec, no ledger, no Merkle tree and no difficulty rule. Its consensus
  surface is the statement a proof is checked against, the transcript that binds the
  message and the ring, and the encoded proof itself.

So a literal "both implementations validate blocks" differential is not available without
writing a second chain implementation, which is PLAN C-15 and is out of proportion here.
What this module supports instead is two legs, and a rule registry that says exactly which
leg applies to which rule:

* **L1, the spec leg** -- independent implementations, written in
  ``tests/test_differential_consensus.py`` directly from the normative text, of the pure
  functions in ``docs/CONSENSUS-SPEC.md``: header/hash framing, canonical JSON, transaction
  ids, ring references, the signed message, the value shift and adjusted ring, output ids,
  the Merkle root and state root, emission/split/work and the LWMA formula. Python is
  compared against that second implementation.
* **L2, the Rust leg** -- ``tests/test_differential_rust.py`` drives the *same real* tagged
  proof and the *same statements/messages* through the Python verifier and the Rust verifier
  subprocess, and asserts they return the same verdict, including on tampered inputs.

Every rule in the spec is listed in ``RULES`` below with: where Python implements it, whether
Rust participates and why not when it does not, which test exercises the differential, and a
verdict. ``docs/DIFFERENTIAL.md`` is rendered from this registry, so the document cannot
silently drift from the tests: ``tests/test_differential_consensus.py`` compares the two.

This is evidence of **agreement**, not of correctness. Two implementations written from one
reading of a specification can be wrong together; the Rust port and the Python reference
share an author and a mental model (PLAN C-15). What differential testing can prove here is
that certain concrete disagreements are absent -- and, when one exists, where it is.
"""

from __future__ import annotations

import ast
import hashlib
import json
import random
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from radix_core.candidate_b.lattice import ring, setmembership as S
from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import merkle
from radix_testnet import params as P

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "docs" / "CONSENSUS-SPEC.md"
MATRIX_PATH = ROOT / "docs" / "DIFFERENTIAL.md"
VECTORS_PATH = ROOT / "docs" / "vectors" / "consensus-v1.json"


def vectors() -> dict:
    """The committed executable spec, loaded once per call (small enough not to cache)."""
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def parameters():
    """The testnet ring parameters, cached: they are input data, not state."""
    return P.parameters()


@lru_cache(maxsize=1)
def decoy_pool() -> tuple:
    """The deterministic decoy pool, cached for the same reason.

    `Chain.__post_init__` samples 1024 keys when it is not handed a pool; the spec-leg checks
    build dozens of chains and should not pay for that each time. A fresh chain gets its own
    list (the pool is mutable chain state), but the key material is shared and immutable.
    """
    rng = random.Random(1024)
    return tuple(
        tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_rows))
        for _ in range(C.DECOYS)
    )


def fresh_chain(verify=None):
    """A chain at genesis with the shipped allocation and a stub verifier unless given one."""
    chain = C.Chain(
        parameters=parameters(),
        depth=P.DEPTH,
        verify=verify if verify is not None else (lambda *args, **kwargs: True),
        pool=list(decoy_pool()),
    )
    chain.genesis(P.genesis_allocations(parameters()))
    return chain


def mine_valid_header(block: C.Block, limit: int = 1 << 22) -> C.Block:
    """Find a nonce making `block` meet its own target, changing only the nonce.

    Used by the spec leg to build blocks that fail a *later* rule but no earlier one: the
    proof-of-work rule must pass, which means actually solving it. At GENESIS_TARGET the
    expected work is 2^14 hashes, which is milliseconds.
    """
    for nonce in range(limit):
        candidate = C.Block(
            height=block.height,
            previous=block.previous,
            anchor=block.anchor,
            transactions=block.transactions,
            nonce=nonce,
            timestamp=block.timestamp,
            target=block.target,
            coinbase=block.coinbase,
            state_root=block.state_root,
            version=block.version,
        )
        if candidate.meets_power():
            return candidate
    raise AssertionError("no nonce found within the sanity limit")


def dummy_proof():
    """A structurally valid proof at the testnet statement shape (all zero coefficients).

    Encodes to 23,296 bytes and decodes; it does not verify, which is exactly what the fast
    envelope round-trip and decoder-refusal tests need. Real proofs are the slow Rust leg. The
    height includes the zero class row (P0-1b), so the masking width is 31.
    """
    rows = len(parameters().matrix) + parameters().tag_rows + parameters().class_rows
    width = S.masking_width(P.DEPTH, SMILE, rows)
    commitment_count = SMILE.challenge_dim + rows + 2 * P.DEPTH + 1
    zero = (0,) * SMILE.ring_degree
    return S.Proof(
        commitment=(zero,) * commitment_count,
        h=zero,
        omega=zero,
        challenge=(0,) * SMILE.ring_degree,
        challenge_prime=(0,) * SMILE.ring_degree,
        response_prime=(zero,) * SMILE.matrix_cols,
        response=(zero,) * width,
    )


def synthetic_key(index: int) -> tuple:
    """A deterministic, distinct ring key: `i` in every coefficient of every polynomial."""
    return tuple(
        tuple(index for _ in range(SMILE.ring_degree)) for _ in range(SMILE.matrix_rows)
    )


def synthetic_ring(index_start: int = 1, count: int = C.DECOYS) -> tuple:
    return tuple(synthetic_key(index_start + offset) for offset in range(count))


def wire_payload(chain, *, signatures=None, tags=None, outputs=None, input_values=(1,),
                 fee=0, anchor=None, ring_keys=None) -> dict:
    """A version-5 transaction payload built directly from the §7.1 table.

    Not via `spend_to_wire`: the decoder tests need a payload whose fields can be mutated
    independently, and a real proof is not needed to exercise the decoder's early rules. Every
    blob field carries the version 5 spelling -- canonical unpadded base64url -- because the
    decoder is strict about it and a test that used hex would fail on the encoding rather than on
    the rule it means to exercise.
    """
    ring_keys = chain.pool[: C.DECOYS] if ring_keys is None else tuple(ring_keys)
    references = [C.b64url_encode(C.ring_key_reference(key)) for key in ring_keys]
    payload = {
        "v": C.ENVELOPE_VERSION,
        "anchor": (chain.anchor if anchor is None else anchor).hex(),
        "input_values": list(input_values),
        "ring_key_hashes": [list(references) for _ in input_values],
        "outputs": outputs if outputs is not None else [
            {
                "key": C.b64url_encode(spec_key_bytes(synthetic_key(9001))),
                "value": max(1, sum(input_values) - fee),
            }
        ],
        "fee": fee,
        "signatures": signatures if signatures is not None else [b64bytes(b"\x00")],
        "tags": tags if tags is not None else [
            C.b64url_encode(bytes(SMILE.full_element_bytes)) for _ in input_values
        ],
    }
    return payload


def b64bytes(blob: bytes) -> str:
    """The version 5 wire spelling of one blob field."""
    return C.b64url_encode(blob)


def decode_error(payload: dict, chain, *, depth: int | None = None, rows: int | None = None) -> str:
    """`"accepted"` or `"Type: message"` for `spend_from_wire` on a payload."""
    rows = chain.rows if rows is None else rows
    depth = P.DEPTH if depth is None else depth
    try:
        C.spend_from_wire(payload, chain.pool, depth, rows)
    except C.ChainError as error:
        return f"ChainError: {error}"
    except Exception as error:  # noqa: BLE001 - the class is the observation
        return f"{type(error).__name__}: {error}"
    return "accepted"


def refusal(callable_, *args, **kwargs) -> str:
    """`"accepted"` or `"Type: message"` for something expected to refuse."""
    try:
        callable_(*args, **kwargs)
    except Exception as error:  # noqa: BLE001 - the class and message are the observation
        return f"{type(error).__name__}: {error}"
    return "accepted"


# =========================================================================== registry
#
# Columns of the matrix:
#   rule_id     stable identifier cited by the tests
#   section     section of docs/CONSENSUS-SPEC.md
#   requirement one sentence of normative text, in the spec's own terms
#   python      where Python implements it
#   rust        "full", "partial" or "none"
#   rust_where  what Rust does, when it participates at all
#   rust_reason why Rust cannot participate, when it does not
#   spec        "independent" (second implementation), "behavioural" (asserted against
#               the spec text by exercising the Python path) or "none"
#   rust_test   the slow differential test that covers this rule, when relevant
#   existing    Python tests/vectors that already pin the rule
#   note        any caveat a reader of the matrix needs


@dataclass(frozen=True)
class Rule:
    rule_id: str
    section: str
    requirement: str
    python: str
    rust: str = "none"
    rust_where: str = ""
    rust_reason: str = ""
    spec: str = "none"
    rust_test: str = ""
    existing: str = ""
    note: str = ""

    @property
    def verdict(self) -> str:
        if self.rust == "full" and self.spec == "independent":
            return "Rust + independent spec"
        if self.rust == "full":
            return "Rust cross-check"
        if self.rust == "partial" and self.spec == "independent":
            return "Rust partial + independent spec"
        if self.rust == "partial":
            return "Rust partial"
        if self.spec == "independent":
            return "Independent spec"
        if self.spec == "behavioural":
            return "Spec text (behavioural)"
        return "Python-only"


_RUST_ABSENT = {
    "3": "Only the parameters the proof verifier uses are compiled into Rust; there is no "
    "Rust chain to consume the rest.",
    "4": "No Rust genesis code: proof_rust does not construct block zero or an allocation.",
    "5": "No Rust block header or block codec: proof_rust has no blocks.",
    "6": "No Rust header/proof-of-work code: the Rust library never sees a block hash.",
    "7": "No Rust transaction codec or ledger: proof_rust has no envelope, ring pool or tags.",
    "8": "Rust verifies a caller-supplied message and statement; it does not build transactions "
    "or derive messages, so only the binding half of §8 is cross-checked (see §8.signed-message).",
    "9": "No Rust Merkle tree, state root or ledger.",
    "10": "No Rust chain: the Rust library has no timestamps or block history.",
    "11": "No Rust chain: the Rust library has no difficulty rule.",
    "12": "The Rust library has no ledger, ring pool or block application; only the proof "
    "verification step is cross-checked (see §12.spend-proof).",
    "13": "No Rust ledger or supply accounting.",
    "14": "No Rust node, networking or fork-choice code.",
}


def _rule(**kwargs) -> Rule:
    if kwargs.get("rust", "none") == "none" and not kwargs.get("rust_reason"):
        match = re.match(r"\d+", kwargs["section"])
        section = match.group(0) if match else kwargs["section"]
        kwargs["rust_reason"] = _RUST_ABSENT.get(
            section, "No Rust implementation of this rule."
        )
    return Rule(**kwargs)


RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- §3 parameters
    _rule(
        rule_id="§3.parameters",
        section="3",
        requirement="Every parameter in the §3 table is the value the code uses.",
        python="radix_testnet/chain.py, params.py; lattice/params.py",
        rust="full",
        rust_where="proof_rust/src/lib.rs and statement.rs compile q, d, k, kappa, lambda, ell",
        spec="independent",
        rust_test="test_the_two_verifiers_agree_on_a_valid_tagged_proof",
        existing="tests/test_consensus_vectors.py::test_the_constants_are_the_ones_the_code_uses",
        note="The Rust half is indirect: a proof only verifies across implementations if their "
        "field, degree, matrix and challenge widths agree, which the agreement test exercises.",
    ),
    # ------------------------------------------------------------------- §4 genesis
    _rule(
        rule_id="§4.genesis.burned-key",
        section="4",
        requirement="burned_key(i) = SHAKE256('radix/genesis/key/' || 'v1' || 0x00 || seed || u32le(i)) "
        "read as u32le words reduced mod q; no secret exists.",
        python="radix_testnet/params.py::burned_key",
        spec="independent",
        existing="tests/test_testnet_genesis_burn.py",
        note="The seed may be overridden by RADIX_GENESIS_SEED; the vector pins the default seed's key.",
    ),
    _rule(
        rule_id="§4.genesis.allocation",
        section="4",
        requirement="The genesis allocation is one burned note of GENESIS_VALUE * GENESIS_NOTES = 4000 atoms, "
        "and genesis mints nothing (no coinbase recipient).",
        python="radix_testnet/params.py::genesis_allocations; chain.py::Chain.genesis, _apply",
        spec="independent",
        existing="tests/test_testnet_genesis.py; tests/test_consensus_vectors.py",
    ),
    _rule(
        rule_id="§4.genesis.block-zero",
        section="4",
        requirement="Block 0 fields: version, height 0, zero previous, anchor = SHA256(domain || sorted "
        "allocation entries), no transactions, nonce 0, genesis time/target, empty coinbase and state root.",
        python="radix_testnet/chain.py::Chain.genesis; params.py::genesis_record",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_genesis_block_reproduces",
    ),
    _rule(
        rule_id="§4.genesis.commitment",
        section="4",
        requirement="genesis_commitment = SHA256('radix/genesis/v1' || version || 0x00 || sorted "
        "encode(key)||u64le(value) entries); it is off-chain and one value per genesis.",
        python="radix_testnet/params.py::genesis_commitment",
        spec="independent",
        existing="tests/test_testnet_genesis_tooling.py",
    ),
    # ------------------------------------------------------------------ §5 header
    _rule(
        rule_id="§5.header.layout",
        section="5",
        requirement="The header is the fixed little-endian field layout of §5; a mined header with a full "
        "coinbase is 2210 bytes and genesis 130.",
        python="radix_testnet/chain.py::Block.header",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_header_and_block_hash_reproduce; "
        "tests/test_consensus_vectors.py::test_the_header_sizes_the_spec_states_are_true",
    ),
    _rule(
        rule_id="§5.transaction-root",
        section="5.1",
        requirement="transaction_root = Merkle root over canonical_json(tx) leaves, using the §9 Merkle "
        "construction (sorted leaves, promote odd, SHA3).",
        python="radix_testnet/chain.py::Block.transaction_root; merkle.py",
        spec="independent",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_merkle.py",
        note="FINDING F3: §5.1 says leaves are 'in the order they appear', but §9 sorts leaves, so the root "
        "is order-independent in the code. A reimplementation that follows §5.1 literally and does not "
        "sort would compute a different root.",
    ),
    _rule(
        rule_id="§5.coinbase-length",
        section="5",
        requirement="A coinbase is empty or exactly k*d*4 = 2048 bytes; any other length is refused in the "
        "limits step before proofs are verified.",
        python="radix_testnet/chain.py::check_limits",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py::test_the_refusal_message_reproduces; "
        "tests/test_testnet_validation.py",
    ),
    _rule(
        rule_id="§5.header.anchor",
        section="5",
        requirement="The header carries an anchor field (a block hash).",
        python="radix_testnet/chain.py::Block",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py",
        note="FINDING F4: the specification does not make 'block.anchor equals the tip hash' a validation "
        "rule and chain.append does not check it. A reimplementation that enforces it would refuse blocks "
        "this node accepts (with no ledger consequence, because every spend carries its own signed anchor).",
    ),
    _rule(
        rule_id="§5.protocol-version",
        section="5",
        requirement="A non-genesis block's version MUST be within [MIN_PROTOCOL_VERSION, PROTOCOL_VERSION]; "
        "genesis is exempt so a node can start.",
        python="radix_testnet/chain.py::check_version",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py::test_the_refusal_message_reproduces; "
        "tests/test_testnet_versioning.py",
    ),
    # --------------------------------------------------------------- §6 block hash
    _rule(
        rule_id="§6.block-hash",
        section="6",
        requirement="block_hash = SHA256(header), not SHA3 (which is used only for Merkle).",
        python="radix_testnet/chain.py::Block.block_hash",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_header_and_block_hash_reproduce; "
        "tests/test_consensus_spec_currency.py",
    ),
    _rule(
        rule_id="§6.meets-power",
        section="6",
        requirement="meets_power iff int(block_hash[0:8], big-endian) < target.",
        python="radix_testnet/chain.py::Block.meets_power",
        spec="independent",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_consensus_work.py",
    ),
    _rule(
        rule_id="§6.block-work",
        section="6,14",
        requirement="block_work(t) = 2^256 // t for t > 0 and 0 otherwise; Block.work and cumulative work "
        "use this one function (document note F).",
        python="radix_testnet/chain.py::block_work, Block.work, Chain.cumulative_work",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_work_reproduces; tests/test_testnet_consensus_work.py",
    ),
    # ------------------------------------------------------------- §7 transactions
    _rule(
        rule_id="§7.envelope-version",
        section="7.1",
        requirement="v MUST be 5; versions 1, 2, 3 and 4 are retired and refused by name; every other value "
        "is unknown and refused.",
        python="radix_testnet/chain.py::spend_from_wire",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py::test_the_envelope_version_and_retired_versions_are_recorded; "
        "tests/test_testnet_versioning.py",
    ),
    _rule(
        rule_id="§7.envelope-fields",
        section="7.1",
        requirement="The version-5 envelope has exactly the fields of §7.1 (no params), canonically JSON-encoded, "
        "with every blob field as canonical unpadded base64url; the optional hint appears only when present; "
        "ring_key_hashes entries are 16-character base64url references.",
        python="radix_testnet/chain.py::spend_to_wire, spend_from_wire, canonical_payload, b64url_encode",
        spec="behavioural",
        existing="tests/test_testnet_txid.py; tests/test_consensus_vectors.py",
    ),
    _rule(
        rule_id="§7.input-value-bounds",
        section="7.1,8.2",
        requirement="Every input_values entry MUST be an integer in (0, MAX_ATOM); zero is forbidden because "
        "the shift is the identity there.",
        python="radix_testnet/chain.py::spend_from_wire, Chain._check_spend",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py::test_the_committed_vectors_are_current "
        "(the transaction_refusals vectors are re-derived only by the generator check); "
        "tests/test_testnet_value_binding.py",
        note="FINDING F2: the decoder coerces with int(), so JSON strings/floats/bools are accepted where "
        "the §7.1 table says int. See the findings section.",
    ),
    _rule(
        rule_id="§7.output-value-bounds",
        section="7.1,8.2",
        requirement="Every output value MUST be an integer in [0, MAX_ATOM); the C-8 hint, when present, is "
        "canonical unpadded base64url and at most 2048 bytes.",
        python="radix_testnet/chain.py::_output_from_wire; lattice/spend.py::Output",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py::test_the_committed_vectors_are_current "
        "(the transaction_refusals vectors are re-derived only by the generator check); "
        "tests/test_testnet_amounts.py",
        note="FINDING F2: int() coercion applies to output values too.",
    ),
    _rule(
        rule_id="§7.fee-bound",
        section="7.1,8.2",
        requirement="fee MUST be an integer in [0, MAX_ATOM).",
        python="radix_testnet/chain.py::Chain._check_spend",
        spec="behavioural",
        existing="tests/test_testnet_amounts.py; tests/test_testnet_validation.py",
        note="FINDING F2 applies here too: the decoder coerces the fee with int(), so '0' / 0.0 "
        "are accepted where the §7.1 table types an integer.",
    ),
    _rule(
        rule_id="§7.input-limit",
        section="7.1",
        requirement="A transaction carries 1..MAX_INPUTS inputs, where MAX_INPUTS = MAX_PROOF_BYTES // "
        "encoded_proof_bytes = 2 at this revision.",
        python="radix_testnet/chain.py::max_inputs, Chain._check_spend, check_limits",
        spec="independent",
        existing="tests/test_testnet_multi_input.py::test_the_input_limit_is_derived_from_the_proof_budget",
    ),
    _rule(
        rule_id="§7.tags-distinct",
        section="7.1,8.2",
        requirement="The tags within one transaction MUST be distinct (one key cannot be claimed twice).",
        python="radix_testnet/chain.py::Chain._check_spend",
        spec="behavioural",
        existing="tests/test_testnet_multi_input.py::test_two_inputs_cannot_claim_one_key_twice",
    ),
    _rule(
        rule_id="§7.transaction-id",
        section="7.2",
        requirement="transaction_id = SHA256('radix/txid/v1' || canonical_json(payload)); key order on the "
        "wire is irrelevant and ring_key_hashes are part of the id.",
        python="radix_testnet/chain.py::canonical_payload, transaction_id",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_transaction_id_reproduces",
    ),
    _rule(
        rule_id="§7.ring-reference-derivation",
        section="7.3",
        requirement="reference = SHA256('radix/ring-key/v1' || encode(poly_1)||...||encode(poly_k)) over the "
        "raw pool key (not the value-adjusted one), truncated to RING_REFERENCE_BYTES on the wire.",
        python="radix_testnet/chain.py::ring_key_hash, ring_key_reference, encode_key",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_ring_key_reference_reproduces; "
        "tests/test_testnet_ring_key_references.py",
    ),
    _rule(
        rule_id="§7.ring-reference-encoding",
        section="7.3",
        requirement="A wire reference is canonical unpadded base64url of exactly RING_REFERENCE_BYTES = 12 "
        "bytes; padding, whitespace, a non-alphabet character, a wrong length and every other spelling is "
        "refused.",
        python="radix_testnet/chain.py::_ring_reference_key, b64url_decode",
        spec="behavioural",
        existing="tests/test_testnet_ring_key_references.py",
    ),
    _rule(
        rule_id="§7.ring-resolution",
        section="7.3",
        requirement="A reference MUST resolve to a key in the validator's pool; resolution reads the pool's "
        "contents, never its order, and an ambiguous (colliding) reference is refused.",
        python="radix_testnet/chain.py::pool_reference_index, _ring_reference_key",
        spec="independent",
        existing="tests/test_testnet_ring_key_references.py::"
        "test_a_block_mined_on_one_pool_order_is_accepted_by_the_other",
    ),
    _rule(
        rule_id="§7.ring-distinct-and-size",
        section="7.3",
        requirement="A ring MUST contain exactly DECOYS = 1024 distinct resolved keys.",
        python="radix_testnet/chain.py::Chain._check_spend",
        spec="behavioural",
        existing="tests/test_adversarial_consensus.py; tests/test_testnet_ring_key_references.py",
    ),
    _rule(
        rule_id="§7.ring-maturity",
        section="7.3,12.1",
        requirement="A ring MUST NOT name a key whose block reward is still immature; maturity is a property "
        "of the key, not of the note.",
        python="radix_testnet/chain.py::Chain._immature_keys, _freeze_immature_keys, _check_spend",
        rust_reason="No Rust ledger, ring pool or maturity state: proof_rust verifies a statement handed to "
        "it and has no notion of blocks or rewards.",
        existing="tests/test_testnet_rewards.py::test_a_reward_is_not_in_the_ring_pool_before_maturity; "
        "tests/test_testnet_rewards.py::test_a_reward_enters_the_pool_after_maturity; "
        "tests/test_chaos.py",
        note="Stateful ledger rule; see §12.maturity for the application half.",
    ),
    # --------------------------------------------------------- §8 signed message
    _rule(
        rule_id="§8.signed-message",
        section="8",
        requirement="Each input signature signs the framed message of §8: SPEND_TAG, network magic, anchor, "
        "input count/values, output count/note frames, fee, all u16/u64 big-endian with length prefixes.",
        python="radix_core/candidate_b/lattice/spend.py::_message",
        rust="full",
        rust_where="proof_rust::statement::head / verifier absorbs the caller's message bytes into c'; "
        "radix_testnet/rust_backend.py passes the Python-built message unchanged",
        spec="independent",
        rust_test="test_the_two_verifiers_agree_on_the_signed_message",
        existing="tests/test_consensus_vectors.py::test_the_signed_message_reproduces",
        note="Rust does not *build* the message, so construction is checked by the spec leg and wording by the "
        "Python reference; the Rust leg proves the verifier binds the exact message bytes.",
    ),
    _rule(
        rule_id="§8.network-magic",
        section="8",
        requirement="NETWORK_MAGIC is inside the signed message; a transaction signed for one network MUST "
        "fail to verify on another (the whole replay-protection mechanism).",
        python="radix_core/candidate_b/lattice/spend.py::NETWORK_MAGIC, _message",
        rust="full",
        rust_where="verifier binds the message bytes, so a different magic yields a different challenge",
        spec="behavioural",
        rust_test="test_the_two_verifiers_agree_on_the_signed_message",
        existing="tests/test_consensus_vectors.py::test_the_wire_and_hash_names_are_recorded",
    ),
    _rule(
        rule_id="§8.hint-committed",
        section="8.1",
        requirement="A note's optional stealth hint is inside Output.encode(), hence in the signed message, "
        "output_id, state root and transaction id; an empty hint reproduces the pre-C-8 frame byte for byte.",
        python="radix_core/candidate_b/lattice/spend.py::Output.encode",
        rust="full",
        rust_where="the hint is message bytes; both verifiers bind the message the spend produces",
        spec="independent",
        rust_test="test_the_two_verifiers_agree_on_the_signed_message",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_stealth_wire.py",
    ),
    _rule(
        rule_id="§8.no-ring-references-in-message",
        section="8",
        requirement="Ring references are absent from the signed message: the proof binds the resolved ring "
        "keys, and the wire references only name them (S-4).",
        python="radix_core/candidate_b/lattice/spend.py::_message; radix_testnet/chain.py::spend_to_wire",
        spec="independent",
        existing="tests/test_testnet_ring_key_references.py",
    ),
    _rule(
        rule_id="§8.statement-binds-ring-order",
        section="8",
        requirement="The verifier resolves the ordered key sequence and verifies the proof against exactly "
        "that sequence; reordering or substituting a ring member changes the statement and must be refused.",
        python="radix_core/candidate_b/lattice/setmembership.py::ring_digest, Statement",
        rust="full",
        rust_where="proof_rust::statement::ring_digest absorbs the same ordered keys into the transcript",
        rust_test="test_the_two_verifiers_agree_that_the_statement_binds_the_ring",
        existing="proof_rust/tests/round_trip.rs; tests/test_testnet_rust_backend.py",
        note="The proof transcript/ring digest is specified by docs/PAPER.md, not by the consensus "
        "specification, so the independent spec leg has nothing to reimplement here; Rust's "
        "independently written transcript is the cross-check.",
    ),
    # ---------------------------------------- §8.2 value binding (P0-1b, the class row)
    # The retired P0-1 shift below is kept as a reconstructible rule because the vector file still
    # carries its section; no consensus path calls it.
    _rule(
        rule_id="§8.2.value-shift",
        section="8.2",
        requirement="g = SHAKE256('radix/b/value-shift/v1' || u64le(q) || u32le(d) || u32le(k)) read as "
        "u32le words mod q; a public, nothing-up-my-sleeve vector of k polynomials.",
        python="radix_core/candidate_b/lattice/value_binding.py::shift",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_value_shift_is_rederived_from_the_vectors; "
        "tests/test_testnet_value_binding.py",
    ),
    _rule(
        rule_id="§8.2.class-components",
        section="8.2",
        requirement="For input value V and referenced ring (P_1..P_n), each member carries one component on "
        "the proved matrix's identically-zero row: b_j = 0 if the anchor state records a note of value V "
        "under P_j, else b_j = 1. The component is the constant polynomial 0 or 1, not a vector.",
        python="radix_core/candidate_b/lattice/value_binding.py::class_component, class_components, class_rings",
        rust="partial",
        rust_where="proof_rust verifies whatever statement it is handed; it cannot derive b_j because it has "
        "no ledger of note values (radix_testnet/rust_backend.py derives the components in Python)",
        spec="independent",
        rust_test="test_the_two_verifiers_agree_that_value_is_bound_into_the_statement",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_value_binding.py",
        note="The Rust leg checks enforcement (a wrong statement is refused by both), not derivation.",
    ),
    _rule(
        rule_id="§8.2.statement-members",
        section="8.2",
        requirement="The member the proof is checked against is E_j = (P_j, tag, b_j), in that order, under "
        "the matrix [A; A'; 0]. The last proved row MUST be identically zero, so a member with b=1 is not "
        "in the image of the proved matrix at all.",
        python="radix_core/candidate_b/lattice/ring_signature.py::_members, Parameters.extended",
        spec="independent",
        existing="tests/test_differential_consensus.py; tests/test_value_binding_is_fixed.py",
    ),
    _rule(
        rule_id="§8.2.verifier-derives-statement",
        section="8.2",
        requirement="The verifier MUST derive the class components itself from the raw references and the "
        "anchor state; it MUST NOT accept a statement, a class-component list, a proof_rings field or other "
        "derived data from the transaction.",
        python="radix_testnet/chain.py::Chain._check_spend; radix_testnet/tagged.py::value_bound",
        rust="partial",
        rust_where="Rust is on the receiving side of the statement, so it enforces nothing about where it "
        "came from; the chain's derivation is Python",
        spec="independent",
        rust_test="test_the_two_verifiers_agree_that_value_is_bound_into_the_statement",
        existing="tests/test_testnet_value_binding.py",
    ),
    _rule(
        rule_id="§8.2.multi-input-binding",
        section="8.2",
        requirement="Each input i is bound to its own declared V_i and the anchor state; an honest input "
        "cannot carry a forged one (W-1).",
        python="radix_testnet/chain.py::Chain._check_spend; tagged.py::value_bound",
        rust="partial",
        rust_where="the Rust verifier checks each proof over its own statement (one subprocess per input); "
        "the multi-input statement derivation is Python",
        spec="independent",
        rust_test="test_the_two_verifiers_agree_that_a_forged_input_value_is_refused",
        existing="tests/test_testnet_multi_input.py::test_an_honest_input_cannot_carry_a_forged_one "
        "(run per backend, not side by side)",
    ),
    # ------------------------------------------------------------- §9 state root
    _rule(
        rule_id="§9.output-id",
        section="9",
        requirement="An ordinary note's identifier is output_id = SHA256(note_frame).",
        python="radix_testnet/chain.py::output_id",
        spec="independent",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_state_root.py",
    ),
    _rule(
        rule_id="§9.reward-id",
        section="9",
        requirement="A block reward's identifier is coinbase_output_id = SHA256(note_frame || 'coinbase' || "
        "u64le(height)), so two rewards to one key never collide.",
        python="radix_testnet/chain.py::coinbase_output_id",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_coinbase_output_id_reproduces",
    ),
    _rule(
        rule_id="§9.state-root-encoding",
        section="9",
        requirement="state_root = Merkle root over [b'note\\x00' || identifier || u64le(value) || coefficients "
        "le32] sorted by identifier, plus [b'tag\\x00' || tag] for sorted spent tags.",
        python="radix_testnet/chain.py::Chain.state_root",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_state_root_reproduces; tests/test_testnet_state_root.py",
    ),
    _rule(
        rule_id="§9.merkle-construction",
        section="9",
        requirement="SHA3-256 Merkle: leaf = SHA3(0x00 || payload), node = SHA3(0x01 || l || r), empty = "
        "SHA3(0x02); leaves sorted, odd final node promoted not duplicated. Used for both roots.",
        python="radix_testnet/merkle.py",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_merkle_root_reproduces; tests/test_testnet_merkle.py",
    ),
    _rule(
        rule_id="§9.state-root-required",
        section="9",
        requirement="Every block with height > 0 MUST carry the state root of the ledger it produces; an empty "
        "or mismatched root is refused after application (H).",
        python="radix_testnet/chain.py::Chain.append",
        spec="behavioural",
        existing="tests/test_chaos.py; tests/test_testnet_state_root.py",
    ),
    # --------------------------------------------------------------- §10 timestamps
    _rule(
        rule_id="§10.median-time-past",
        section="10",
        requirement="median_time_past = sorted(last <= 11 timestamps)[len // 2].",
        python="radix_testnet/chain.py::Chain.median_time_past",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_median_time_past_reproduces",
    ),
    _rule(
        rule_id="§10.timestamp-window",
        section="10",
        requirement="timestamp MUST be > median_time_past and <= now + FUTURE_DRIFT (7200 s); there is no "
        "lower bound against the clock.",
        python="radix_testnet/chain.py::Chain.append",
        spec="behavioural",
        existing="tests/test_testnet_timestamps_and_replay.py",
    ),
    # --------------------------------------------------------------- §11 difficulty
    _rule(
        rule_id="§11.lwma-formula",
        section="11",
        requirement="LWMA over up to the last 90 solve times, weights i, base = tip target, exact integer floor "
        "base*weighted // (weights*120). D13: timestamps are sanitised monotonically "
        "(t := max(t, previous + 1)) before the interval is taken, and each solve is clamped to "
        "[1, 6*TARGET_INTERVAL] (720 s).",
        python="radix_testnet/chain.py::Chain.next_target",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_difficulty_reproduces; "
        "tests/test_testnet_difficulty.py",
    ),
    _rule(
        rule_id="§11.input-guards",
        section="11",
        requirement="D13: solve times MUST be taken from a monotonically sanitised timestamp sequence "
        "(t := max(t, previous + 1)) and each solve MUST be clamped to [1, SOLVE_CLAMP * TARGET_INTERVAL] "
        "= [1, 720] s. Neither guard alone resists the review's time-warp attack family.",
        python="radix_testnet/chain.py::Chain.next_target",
        spec="independent",
        existing="tests/test_testnet_difficulty_review.py; "
        "tests/test_consensus_vectors.py::test_the_review_time_warp_sequence_does_not_collapse_the_target",
    ),
    _rule(
        rule_id="§11.target-clamps",
        section="11",
        requirement="The target moves by at most 2x per block, then is clamped to [MIN_TARGET, MAX_TARGET].",
        python="radix_testnet/chain.py::Chain.next_target",
        spec="independent",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_difficulty_review.py",
    ),
    _rule(
        rule_id="§11.slow-start",
        section="11",
        requirement="For height < BOOTSTRAP_BLOCKS the result is capped by "
        "max(MIN_TARGET, GENESIS_TARGET >> (height // BOOTSTRAP_STEP)); the ceiling only tightens.",
        python="radix_testnet/chain.py::Chain.bootstrap_target, next_target",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_slow_start_ceiling_binds_on_slow_blocks",
    ),
    _rule(
        rule_id="§11.integer-exactness",
        section="11",
        requirement="The adjustment is integer-exact, not either IEEE-754 spelling (N); a one-atom difference "
        "is a permanent split, and the rounding vector pins an input where they differ.",
        python="radix_testnet/chain.py::Chain.next_target",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_the_difficulty_rounding_case_is_integer_exact",
    ),
    # -------------------------------------------------------- §12 validation order
    _rule(
        rule_id="§12.validation-order",
        section="12",
        requirement="A block is refused at the FIRST failing check in the §12 order: version, limits, height, "
        "previous, target, power, median time, future drift, apply, state root.",
        python="radix_testnet/chain.py::Chain.append",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py::test_the_refusal_message_reproduces; "
        "tests/test_adversarial_consensus.py",
        note="The specification says which error fires first is observable consensus behaviour; the vector "
        "file pins messages and this harness pins the order.",
    ),
    _rule(
        rule_id="§12.limits",
        section="12",
        requirement="Limits: <=256 transactions, <=1,000,000 serialised bytes, no duplicate transaction ids, no "
        "genesis coinbase, 2048-byte coinbase, <=65,536 proof bytes per transaction.",
        python="radix_testnet/chain.py::check_limits",
        spec="behavioural",
        existing="tests/test_consensus_vectors.py; tests/test_testnet_limits.py; tests/test_adversarial_consensus.py",
    ),
    _rule(
        rule_id="§12.anchor-and-balance",
        section="12.1",
        requirement="A spend's anchor MUST equal the chain anchor being validated against, and "
        "sum(input_values) MUST equal sum(outputs) + fee.",
        python="radix_testnet/chain.py::Chain._check_spend",
        spec="behavioural",
        existing="tests/test_testnet_validation.py; tests/test_testnet_amounts.py",
    ),
    _rule(
        rule_id="§12.ring-pool-membership",
        section="12.1",
        requirement="Every referenced ring key MUST be in this validator's ring pool, and the proof/statement "
        "is checked against the resolved sequence.",
        python="radix_testnet/chain.py::Chain._check_spend; spend_from_wire",
        spec="behavioural",
        existing="tests/test_testnet_ring_key_references.py",
    ),
    _rule(
        rule_id="§12.spend-proof",
        section="12.1",
        requirement="The signature(s) MUST verify under the selected verifier; a tampered proof, a tampered "
        "response or a proof for another message/statement MUST be refused.",
        python="radix_testnet/chain.py::Chain._check_spend; radix_testnet/prover.py",
        rust="full",
        rust_where="proof_rust::verifier::verify; reachable through radix_testnet/rust_backend.py",
        rust_test="test_the_two_verifiers_agree_on_a_valid_tagged_proof",
        existing="tests/test_testnet_rust_backend.py; tests/test_testnet_inflation_regression.py",
        note="The consensus-shaped differential: one real Rust-built tagged proof, both verifiers, same "
        "verdict, including tampered and malformed inputs. Python proofs are also accepted by the "
        "Rust verifier. No independent third verifier exists (PLAN C-15), so the spec leg has no "
        "reimplementation of the proof system to compare against.",
    ),
    _rule(
        rule_id="§12.double-spend-tags",
        section="12.1",
        requirement="A tag already in spent_tags is a double spend; applying a block records every tag it spends.",
        python="radix_testnet/chain.py::Chain._check_spend, _apply",
        rust_reason="proof_rust has no ledger and no spent-tag set; the tag is a value inside the statement, "
        "not a state the prover/verifier library knows about.",
        existing="tests/test_testnet_chain.py; tests/test_ledger_properties.py; tests/test_chaos.py",
    ),
    _rule(
        rule_id="§12.anchor-snapshot",
        section="12.1",
        requirement="Before the first transaction the anchor state's value classes are snapshotted; every "
        "transaction in the block is judged against that snapshot, not earlier transactions' outputs.",
        python="radix_testnet/chain.py::Chain._apply",
        rust_reason="No Rust ledger: the snapshot is state, and proof_rust only verifies statements.",
        existing="tests/test_testnet_value_binding.py; tests/test_testnet_multi_input.py",
    ),
    _rule(
        rule_id="§12.apply-order",
        section="12.1",
        requirement="Transactions are applied first (so fees are known), then the coinbase; outputs/keys/tags/"
        "fees are recorded in the stated order.",
        python="radix_testnet/chain.py::Chain._apply",
        rust_reason="No Rust ledger or block application.",
        existing="tests/test_ledger_properties.py; tests/test_testnet_rewards.py",
    ),
    _rule(
        rule_id="§12.maturity",
        section="12.1",
        requirement="Maturity is a property of the key: an immature reward's key is removed from the ring pool; "
        "a reward matures at age >= COINBASE_MATURITY and the key re-enters only when none of its rewards is "
        "immature.",
        python="radix_testnet/chain.py::Chain._freeze_immature_keys, _mature_coinbase",
        rust_reason="No Rust ledger or ring pool.",
        existing="tests/test_testnet_conservation.py; tests/test_testnet_rewards.py; tests/test_chaos.py",
    ),
    _rule(
        rule_id="§12.coinbase-application",
        section="12.1",
        requirement="A non-genesis coinbase mints emission(height), splits TREASURY_BPS to the treasury, pays "
        "the miner emission-treasury+fees, scopes the reward id by height and marks it immature; genesis pays "
        "nobody.",
        python="radix_testnet/chain.py::Chain._apply, block_reward, coinbase_output_id",
        rust_reason="No Rust ledger, supply accounting or coinbase.",
        existing="tests/test_testnet_rewards.py; tests/test_testnet_genesis.py; tests/test_consensus_vectors.py",
    ),
    _rule(
        rule_id="§12.activation-gating",
        section="12.1",
        requirement="A note carrying a stealth hint is refused at a height where ACTIVATIONS['stealth-output'] "
        "is inactive; the gate is enforced unconditionally at apply time.",
        python="radix_testnet/chain.py::is_active, Chain._check_output_activation",
        rust_reason="Height activation is chain state; the Rust library has no notion of block height.",
        existing="tests/test_testnet_stealth.py; tests/test_testnet_stealth_wire.py",
    ),
    _rule(
        rule_id="§12.conservation",
        section="12.1,13.4",
        requirement="After every block: created_atoms + treasury + burned_atoms - spent_atoms == genesis_total "
        "+ minted. It is an accounting identity, not a soundness claim.",
        python="radix_testnet/chain.py::Chain.assert_conservation, total_supply",
        spec="independent",
        existing="tests/test_testnet_conservation.py; tests/test_ledger_properties.py",
        note="The independent check re-derives the identity from the spec over Chain.total_supply() counters; "
        "the vectors/unit tests check the counter bookkeeping itself.",
    ),
    _rule(
        rule_id="§12.supply-cap",
        section="12.1,13.5",
        requirement="minted MUST NOT exceed SUPPLY_CAP_ATOMS; exceeding it raises rather than returning a "
        "verdict because the balance argument is only sound below q/2.",
        python="radix_testnet/chain.py::check_supply",
        spec="independent",
        existing="tests/test_testnet_supply_cap.py; tests/test_ledger_properties.py",
        note="FINDING F6: the exact schedule total is 570,100,000 == SUPPLY_CAP_ATOMS; units.py's "
        "comment and the supply-cap test's docstring still say 570,093,820.",
    ),
    # ------------------------------------------------------- §13 rewards and fees
    _rule(
        rule_id="§13.emission",
        section="13.1",
        requirement="emission(h): 0 at/after TAIL_END_BLOCKS; TAIL_REWARD_ATOMS at/after DECAY_BLOCKS; else "
        "INITIAL - (INITIAL-TAIL)*h//DECAY; negative h is an error.",
        python="radix_testnet/chain.py::emission",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_emission_reproduces",
    ),
    _rule(
        rule_id="§13.split-reward",
        section="13.2",
        requirement="treasury = emission * TREASURY_BPS // 10000; miner = emission - treasury + fees; the "
        "treasury takes its slice of emission only.",
        python="radix_testnet/chain.py::split_reward, block_reward",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_rewards_reproduce",
    ),
    _rule(
        rule_id="§13.fees-burning",
        section="13.3",
        requirement="Fees are paid to the miner in the coinbase; a block with transactions but no coinbase "
        "recipient destroys them and MUST count them in burned_atoms.",
        python="radix_testnet/chain.py::Chain._apply",
        rust_reason="Ledger accounting; no Rust chain.",
        existing="tests/test_testnet_burned_treasury.py; tests/test_testnet_conservation.py",
    ),
    # ------------------------------------------------------------ §14 fork choice
    _rule(
        rule_id="§14.cumulative-work",
        section="14",
        requirement="cumulative_work = sum over all blocks of 2^256 // target; the decision is recomputed "
        "from delivered blocks, never trusted from an advertisement.",
        python="radix_testnet/chain.py::Chain.cumulative_work, block_work",
        spec="independent",
        existing="tests/test_consensus_vectors.py::test_work_reproduces; tests/test_testnet_fork_choice.py",
    ),
    _rule(
        rule_id="§14.fork-choice",
        section="14",
        requirement="A node MUST adopt a peer's chain when its cumulative work is strictly greater; adoption "
        "rebuilds the ledger from genesis.",
        python="radix_testnet/node.py::Node.sync_from; chain.py::Chain.rebuild",
        rust_reason="Node-level state machine; no Rust networking, storage or ledger.",
        existing="tests/test_testnet_fork_choice.py; tests/test_testnet_two_nodes.py; tests/test_chaos.py",
    ),
    _rule(
        rule_id="§14.tie-break",
        section="14",
        requirement="Equal work breaks deterministically: the chain whose tip block hash is lower, compared "
        "as hex, is preferred; an empty or not-lower peer tip is refused.",
        python="radix_testnet/node.py::Node.sync_from",
        rust_reason="Node-level state machine; no Rust fork choice.",
        existing="tests/test_testnet_fork_choice.py",
    ),
    _rule(
        rule_id="§14.finality-policy",
        section="14.1",
        requirement="Node policy: refuse a peer chain that differs from ours at any height <= height - "
        "FINALITY_DEPTH; a shorter chain is not exempt, it must be a prefix.",
        python="radix_testnet/node.py::Node.sync_from; chain.py::Chain.finalized_height",
        rust_reason="Node-level policy; no Rust chain or checkpoints.",
        existing="tests/test_testnet_finality.py; tests/test_testnet_signed_checkpoints.py; tests/test_chaos.py",
    ),
    _rule(
        rule_id="§14.stray-block",
        section="14",
        requirement="A block that is not the direct successor of the tip is refused as a fork rather than "
        "applied; forks are resolved by syncing.",
        python="radix_testnet/chain.py::Chain.append",
        rust_reason="Block application is the Python chain; the Rust library has no blocks.",
        existing="tests/test_adversarial_consensus.py; tests/test_chaos.py",
    ),
)


# --------------------------------------------------------------- registry helpers


def rules_by_id() -> dict[str, Rule]:
    return {rule.rule_id: rule for rule in RULES}


def validate_registry() -> None:
    """Structural invariants of the matrix. Called from the fast test file."""
    by_id = rules_by_id()
    assert len(by_id) == len(RULES), "duplicate rule id in the registry"
    for rule in RULES:
        assert rule.rule_id.startswith("§"), rule.rule_id
        assert rule.section, rule.rule_id
        assert rule.requirement.endswith("."), f"{rule.rule_id}: requirement should be a sentence"
        assert rule.python, rule.rule_id
        assert rule.rust in ("full", "partial", "none"), rule.rule_id
        if rule.rust == "none":
            assert rule.rust_reason, f"{rule.rule_id}: Python-only rules must record why Rust cannot check them"
        else:
            assert rule.rust_where, f"{rule.rule_id}: Rust rules must say where Rust implements the rule"
            assert rule.rust_test, f"{rule.rule_id}: Rust rules must name the differential test"
            assert "test_" in rule.rust_test, rule.rule_id
        assert rule.spec in ("independent", "behavioural", "none"), rule.rule_id
        if rule.spec != "none":
            assert rule.existing or rule.note, rule.rule_id
    for section in ("3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14"):
        assert any(rule.section.startswith(section) for rule in RULES), (
            f"no rule registered for CONSENSUS-SPEC §{section}"
        )


def summary_counts() -> dict[str, int]:
    full = [rule for rule in RULES if rule.rust == "full"]
    partial = [rule for rule in RULES if rule.rust == "partial"]
    independent = [rule for rule in RULES if rule.spec == "independent"]
    behavioural = [rule for rule in RULES if rule.spec == "behavioural"]
    cross = [rule for rule in RULES if rule.rust != "none" or rule.spec == "independent"]
    python_only = [rule for rule in RULES if rule.rust == "none" and rule.spec == "none"]
    return {
        "rules": len(RULES),
        "rust_full": len(full),
        "rust_partial": len(partial),
        "no_rust": len([rule for rule in RULES if rule.rust == "none"]),
        "independent_spec": len(independent),
        "behavioural_spec": len(behavioural),
        "cross_implementation": len(cross),
        "no_second_implementation": len(RULES) - len(cross),
        "python_only": len(python_only),
    }


# =========================================================================== findings
#
# Findings are pinned by tests and reported here. F1 is a real disagreement between the two
# proof implementations; F2-F4 are specification-versus-code divergences found while writing
# the independent spec leg.

FINDINGS = """\
### F1. The proof decoders disagree on the reason class for a non-canonical polynomial

Python's `radix_testnet.codec.decode_proof` routes polynomial bytes through
`ring.decode`, which refuses any coefficient `>= q` as a **malformed proof**. Rust's
`proof_rust::codec::decode_poly` accepts any `u32` and the verifier then answers
**exit 1, proof invalid** (the non-canonical bytes change the transcript, so the challenge
does not match). Acceptance agrees -- both refuse -- but the class differs.

Reachability: the node always decodes a transaction's signatures with the Python codec
(`chain.spend_from_wire` -> `codec.decode_proof`) before a backend is selected, so a
non-canonical proof never reaches the Rust decoder at this revision. It is therefore a
strictness/taxonomy divergence, not a consensus split, but it would matter if the Rust
decoder were ever used directly on wire bytes. Pinned by
`tests/test_differential_rust.py::test_the_two_verifiers_agree_on_proof_decoding_classes`.

### F2. The transaction decoder accepts JSON type coercions the spec does not allow

The §7.1 table types `input_values`, output `value` and `fee` as integers, and the spec
requires one canonical encoding per transaction (otherwise one spend has two transaction ids
and relay dedupe is defeated). The code converts with `int(...)` in `chain.spend_from_wire`,
`_output_from_wire` and the tag/version decoders, so `"1"`, `1.0`, `1.5`, `true` and `4.0`
(for the envelope version, which compares equal to 4) are accepted where `1`/`4` are meant,
and they decode to the *same* `TaggedSpend`: the same signature verifies, but
`canonical_payload` differs and therefore the transaction id differs. A strict second
implementation would refuse a block this node accepts -- a consensus split on that block.

This is a **recorded defect, not fixed** (T-4's write scope is `tests/`, `docs/`,
`experiments/`; `radix_testnet/` is read-only for this task). The harness pins the lenient
behaviour with an inversion instruction in
`tests/test_differential_consensus.py::test_the_decoder_accepts_json_type_coercions_against_the_spec`;
when the decoder becomes strict that test should be inverted to expect the refusal. It is a
malleability class adjacent to note S in the spec, and the same "one encoding per value" rule
that §7.3 applies to ring references.

### F3. §5.1 says transaction leaves are ordered, but the Merkle construction sorts them

§5.1 says `transactions` are "leaves in the order they appear in the block". §9 defines the
Merkle root with **sorted leaves** and says the construction "MUST be identical for both
roots", and the code sorts in both cases (`merkle.root`). The transaction root is therefore
order-independent: reordering a block's transactions does not change its root. The two
sections disagree; the code and §9 are consistent, so this is a specification bug rather than
a consensus bug, but a reimplementation that follows §5.1 literally without sorting computes
a different block hash. Pinned by
`tests/test_differential_consensus.py::test_the_transaction_root_is_the_sorted_merkle_root`.

### F4. A block's `anchor` header field has no validation rule

§5 defines `anchor` as "the chain anchor at mining time" and `mine` sets it to the tip hash,
but §12's exhaustive validation order never requires `block.anchor == tip hash`, and
`Chain.append` does not check it. A block whose header carries any 32-byte value is accepted
as long as the rest of the header rules pass. This has no ledger consequence (each spend
carries its own signed anchor and `_check_spend` checks that), but two implementations reading
§5 as normative would disagree: one refuses blocks the other accepts. The specification should
either state that the field is unvalidated or add the check. Pinned by
`tests/test_differential_consensus.py::test_a_block_anchor_is_not_a_validation_rule`.

### F5. §9 says `note_frame` carries a little-endian value; the code and §8 use big-endian

`Output.encode()` is the one note frame used by the signed message (§8 explicitly says
`u64be`), by `output_id` and by the state root payload. §9's formula for the same frame says
`u64le(value)`. A reimplementation that followed §9 would compute different output ids, a
different state root and therefore a different block hash for every reward block. Pinned by
`tests/test_differential_consensus.py::test_the_note_frame_endianness_is_big_endian_though_section_9_says_little`.

### F6 (comments, not consensus). The supply-cap prose states the wrong schedule total

The §13.1 schedule, summed exactly over `height in 1..TAIL_END_BLOCKS-1`, is
**570,100,000** atoms -- exactly `SUPPLY_CAP_ATOMS`, as `chain.py` says the cap was chosen to
be. `units.py`'s comment and `tests/test_testnet_supply_cap.py`'s docstring still say
570,093,820, which the independent summation disproves; they are stale comments beside code
that is consistent with the spec. Pinned (against the code, not the comments) by the
`§12.supply-cap` spec check.

### F7 (documentation). `docs/PROOF-BUDGET.md` §5.1 is stale at HEAD

That document records that the two implementations do not agree at HEAD (range/carry
transcript absorbs) and that a fresh Python proof is rejected by the shipped Rust verifier.
The consensus shape this report tests -- the tagged, range-free statement the testnet actually
uses -- **agrees in both directions**: Rust proof verified by Python, Python proof verified by
Rust, identical verdicts on honest and tampered inputs. The range/carry statement is not part
of consensus yet (C-1 is open), so it is outside T-4; but the document's "does not hold for any
proof shape" claim is no longer true for the tagged shape and should be refreshed. Reported
here instead of rewriting claims about shapes this report did not re-measure.
"""

BOUNDARY = """\
## What this differential can and cannot prove

**It can prove** that for the rules marked *Rust* (including *partial*) or *Independent spec*
above, a second implementation of the same specification produces the same result on the same
concrete input, including rejected inputs, and that the malformed-versus-invalid reason classes
agree except where F1 records otherwise. That is the property T-4 can honestly deliver: the
gaps are visible, per rule, instead of a slogan that "we cross-verify".

**It cannot prove correctness.** The Rust port and the Python reference share an author and a
mental model (PLAN C-15 is still open). Two implementations can be wrong together; agreement
is not a soundness proof and not a security proof. The independent spec leg is written from
the normative text by the same session that wrote the report, so it is a *conformance* check
of the text, not an independent third opinion; C-15's third implementation or mechanised
specification is what would close that gap.

**It cannot cover much of the ledger.** Rust is a prover/verifier library. It has no blocks,
no transaction codec, no Merkle tree, no ledger, no ring pool, no difficulty rule, no
timestamp rule, no supply accounting and no fork choice. Every rule marked *Python-only* or
*Spec text (behavioural)* above is in that class: the matrix records the specific reason, per
rule, rather than skipping it silently. Checking those rules against a second implementation
would mean writing a second chain implementation, which is out of proportion for T-4 and is
the separate C-15 item.

**It cannot see stateful interactions through the fast harness.** The independent spec leg
checks pure functions. The behavioural leg exercises the real Python state machine against
the sentences of the spec but has no second implementation to disagree with it; the existing
property/chaos suites and the executable vectors are what cover replay, maturity, forking and
conservation. The vectors remain the authoritative conformance artefact for a third
implementation (SPEC §16), and this report shows which of them the Rust implementation does
not read.

**Environment caveat.** The Rust leg skips when the binaries are missing or older than their
sources (`rust_backend.available()`'s freshness rule). A CI run that never builds Rust
therefore shows skips, not passes; `pytest -ra` prints them. The binaries used for this
report were built from the current sources; the slow marked tests are the reproducible
evidence.
"""


# ==================================================== independent spec primitives
#
# Everything below is written from docs/CONSENSUS-SPEC.md, not from the modules under test.
# It deliberately does not import the code being checked for the arithmetic it re-derives.


def spec_poly_bytes(poly) -> bytes:
    """§2: a polynomial is d little-endian u32 coefficients (four bytes each)."""
    return b"".join(int(value).to_bytes(4, "little") for value in poly)


def spec_key_bytes(key) -> bytes:
    """§2: a key is k polynomials of d coefficients, 2048 bytes."""
    return b"".join(spec_poly_bytes(poly) for poly in key)


def spec_canonical_json(payload) -> bytes:
    """§5.1/§7.2: sorted keys, no whitespace, UTF-8."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def spec_transaction_id(payload) -> bytes:
    """§7.2."""
    return hashlib.sha256(b"radix/txid/v1" + spec_canonical_json(payload)).digest()


def spec_ring_key_hash(key) -> bytes:
    """§7.3."""
    return hashlib.sha256(b"radix/ring-key/v1" + spec_key_bytes(key)).digest()


def spec_leaf(payload: bytes) -> bytes:
    """§9: leaf = SHA3(0x00 || payload)."""
    return hashlib.sha3_256(b"\x00" + payload).digest()


def spec_empty_root() -> bytes:
    return hashlib.sha3_256(b"\x02").digest()


def spec_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha3_256(b"\x01" + left + right).digest()


def spec_merkle_root(payloads) -> bytes:
    """§9 exactly: hash payloads, sort leaves, pair, promote an odd final node."""
    leaves = sorted(spec_leaf(payload) for payload in payloads)
    if not leaves:
        return spec_empty_root()
    level = leaves
    while len(level) > 1:
        next_level = [
            spec_node(level[index], level[index + 1])
            for index in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            next_level.append(level[-1])
        level = next_level
    return level[0]


def spec_note_frame(note: Output) -> bytes:
    """§9/§8: SPEND_TAG || u16(2048) || key_bytes || u16(8) || value [|| u16(len)||hint].

    The value is **big-endian**: `Output.encode()` is the one frame used by the signed message
    (§8 says u64be), by output_id and by the state root. §9's prose says `u64le(value)` for the
    same frame; finding F5 records that contradiction and the code/§8 reading is used here.
    """
    frame = (
        SP.SPEND_TAG
        + len(spec_key_bytes(note.key)).to_bytes(2, "big") + spec_key_bytes(note.key)
        + (8).to_bytes(2, "big") + int(note.value).to_bytes(8, "big")
    )
    if note.hint:
        frame += len(note.hint).to_bytes(2, "big") + note.hint
    return frame


def spec_message(anchor: bytes, input_values, outputs, fee: int,
                 magic: bytes = b"radix-testnet-v1") -> bytes:
    """§8: every part after the tag is u16be(len)||part; counts are 2-byte parts (double framing)."""
    notes = b"".join(spec_note_frame(note) for note in outputs)
    parts = [
        magic,
        anchor,
        len(input_values).to_bytes(2, "big"),
        b"".join(int(value).to_bytes(8, "big") for value in input_values),
        len(outputs).to_bytes(2, "big"),
        notes,
        int(fee).to_bytes(8, "big"),
    ]
    return b"radix/b/spend/v1" + b"".join(
        len(part).to_bytes(2, "big") + part for part in parts
    )


def spec_header(block: C.Block) -> bytes:
    """§5: version u16le, height u64le, previous, anchor, nonce, timestamp, target, coinbase raw,
    transaction_root, state_root."""
    transaction_root = spec_merkle_root(
        [spec_canonical_json(payload) for payload in block.transactions]
    )
    return b"".join(
        [
            block.version.to_bytes(2, "little"),
            block.height.to_bytes(8, "little"),
            block.previous,
            block.anchor,
            block.nonce.to_bytes(8, "little"),
            block.timestamp.to_bytes(8, "little"),
            block.target.to_bytes(8, "little"),
            block.coinbase,
            transaction_root,
            block.state_root,
        ]
    )


def spec_block_hash(block: C.Block) -> bytes:
    """§6: SHA256(header)."""
    return hashlib.sha256(spec_header(block)).digest()


def spec_value_shift():
    """§8.2: SHAKE256(domain || u64le(q) || u32le(d) || u32le(k)) read as u32le words mod q."""
    material = (
        b"radix/b/value-shift/v1"
        + SMILE.modulus.to_bytes(8, "little")
        + SMILE.ring_degree.to_bytes(4, "little")
        + SMILE.matrix_rows.to_bytes(4, "little")
    )
    raw = hashlib.shake_256(material).digest(SMILE.matrix_rows * SMILE.ring_degree * 4)
    return tuple(
        tuple(
            int.from_bytes(raw[4 * (row * SMILE.ring_degree + column):][:4], "little")
            % SMILE.modulus
            for column in range(SMILE.ring_degree)
        )
        for row in range(SMILE.matrix_rows)
    )


def spec_adjusted(key, delta: int):
    """§8.2: key + delta*g, coefficient by coefficient."""
    shift = spec_value_shift()
    return tuple(
        tuple((left + delta * right) % SMILE.modulus for left, right in zip(poly, base))
        for poly, base in zip(key, shift)
    )


def spec_class_components(ring_keys, value: int, note_values):
    """§8.2 (P0-1b): 0 where the anchor state records a note of `value` under the key, else 1.

    These are the per-member components on the proved matrix's identically-zero row. The ring keys
    themselves are returned unchanged by `spec_statement_members` below -- the rule rewrites the
    statement, not the ring.
    """
    zero = (0,) * SMILE.ring_degree
    one = (1,) + (0,) * (SMILE.ring_degree - 1)
    return tuple(
        (zero,) if value in note_values.get(key, ()) else (one,) for key in ring_keys
    )


def spec_statement_members(ring_keys, tag, value: int, note_values):
    """§8.2: E_j = (P_j, tag, b_j) -- the ordered members the proof is checked against."""
    components = spec_class_components(ring_keys, value, note_values)
    return tuple(key + tuple(tag) + bits for key, bits in zip(ring_keys, components))


def spec_value_classes(notes) -> dict:
    """§8.2: key -> set of note values ever paid to it."""
    classes: dict = {}
    for key, value in notes:
        classes.setdefault(key, set()).add(int(value))
    return classes


def spec_output_id(note: Output) -> bytes:
    """§9: SHA256(note_frame)."""
    return hashlib.sha256(spec_note_frame(note)).digest()


def spec_coinbase_output_id(note: Output, height: int) -> bytes:
    """§9: SHA256(note_frame || b"coinbase" || u64le(height))."""
    return hashlib.sha256(
        spec_note_frame(note) + b"coinbase" + height.to_bytes(8, "little")
    ).digest()


def spec_creation_payload(identifier: bytes, note: Output) -> bytes:
    """§9: b"note\\x00" || identifier || u64le(value) || coefficients le32."""
    return (
        b"note\x00"
        + identifier
        + note.value.to_bytes(8, "little")
        + b"".join(
            coefficient.to_bytes(4, "little")
            for poly in note.key
            for coefficient in poly
        )
    )


def spec_spent_tag_payload(tag: bytes) -> bytes:
    return b"tag\x00" + tag


def spec_emission(height: int) -> int:
    """§13.1."""
    if height < 0:
        raise ValueError("height must not be negative")
    if height >= C.TAIL_END_BLOCKS:
        return 0
    if height >= C.DECAY_BLOCKS:
        return C.TAIL_REWARD_ATOMS
    return C.INITIAL_REWARD_ATOMS - (
        C.INITIAL_REWARD_ATOMS - C.TAIL_REWARD_ATOMS
    ) * height // C.DECAY_BLOCKS


def spec_split_reward(height: int) -> tuple[int, int]:
    """§13.2."""
    total = spec_emission(height)
    treasury = total * C.TREASURY_BPS // 10000
    return total - treasury, treasury


def spec_block_reward(height: int, fees: int) -> tuple[int, int]:
    miner, treasury = spec_split_reward(height)
    return miner + max(0, int(fees)), treasury


def spec_block_work(target: int) -> int:
    """§6/§14."""
    if target <= 0:
        return 0
    return (1 << 256) // target


def spec_median_time_past(timestamps) -> int:
    """§10: element at len//2 of the sorted window."""
    recent = list(timestamps)[-C.MEDIAN_WINDOW:]
    if not recent:
        return 0
    ordered = sorted(recent)
    return ordered[len(ordered) // 2]


def spec_next_target_raw(timestamps, tip_target) -> int:
    """§11 after D13, on a raw timestamp list and the tip target: sanitise, clamp, weight.

    Separate from `spec_next_target` so a caller holding only timestamps (the difficulty guard
    vectors store those, not blocks) can still run the independent rule.
    """
    if len(timestamps) < 2:
        return C.GENESIS_TARGET
    window = min(C.LWMA_WINDOW, len(timestamps) - 1)
    history = timestamps[-(window + 1):]
    weighted = 0
    weights = 0
    previous = history[0]
    for position in range(1, window + 1):
        current = max(history[position], previous + 1)
        solve = min(C.SOLVE_CLAMP * C.TARGET_INTERVAL, current - previous)
        weighted += position * solve
        weights += position
        previous = current
    scaled = tip_target * weighted // (weights * C.TARGET_INTERVAL) if weights else tip_target // 2
    clamped = max(tip_target // 2, min(tip_target * 2, scaled))
    return max(C.MIN_TARGET, min(C.MAX_TARGET, clamped))


def spec_next_target(blocks, height: int) -> int:
    """§11 after D13: monotone sanitisation, solve clamp, exact integer arithmetic.

    The two input guards are transcribed from the amended spec prose: each timestamp is first
    replaced by `max(t, previous_sanitised + 1)`, the solve time is taken from the sanitised
    sequence, and each solve time is bounded to `[1, SOLVE_CLAMP * TARGET_INTERVAL]` before the
    weighted sum.  The base is the tip target and the 2x bound is unchanged.
    """
    if len(blocks) < 2:
        return C.GENESIS_TARGET
    result = spec_next_target_raw([block.timestamp for block in blocks], blocks[-1].target)
    if height < C.BOOTSTRAP_BLOCKS:
        schedule = max(C.MIN_TARGET, C.GENESIS_TARGET >> (height // C.BOOTSTRAP_STEP))
        result = min(result, schedule)
    return result


def spec_burned_key(index: int = 0):
    """§4: SHAKE256(material) -> u32le words mod q, k polynomials of d."""
    material = (
        b"radix/genesis/key/"
        + P.GENESIS_VERSION.encode("ascii")
        + b"\x00"
        + P.genesis_seed()
        + int(index).to_bytes(4, "little")
    )
    raw = hashlib.shake_256(material).digest(
        SMILE.matrix_rows * SMILE.ring_degree * 4
    )
    values = [int.from_bytes(raw[offset:offset + 4], "little") for offset in range(0, len(raw), 4)]
    return tuple(
        tuple(
            values[row * SMILE.ring_degree + column] % SMILE.modulus
            for column in range(SMILE.ring_degree)
        )
        for row in range(SMILE.matrix_rows)
    )


def spec_genesis_anchor(allocations) -> bytes:
    """§4: SHA256('radix/genesis/v1' || entries sorted by encoded key bytes)."""
    entries = sorted(
        (spec_key_bytes(key), int(value)) for key, value in allocations
    )
    return hashlib.sha256(
        b"radix/genesis/v1"
        + b"".join(key_bytes + value.to_bytes(8, "little") for key_bytes, value in entries)
    ).digest()


def spec_genesis_commitment(allocations, version: str | None = None) -> str:
    """§4: SHA256('radix/genesis/v1' || ascii(version) || 0x00 || sorted encode(key)||u64le(value))."""
    version = P.GENESIS_VERSION if version is None else version
    entries = sorted(
        spec_key_bytes(key) + int(value).to_bytes(8, "little")
        for key, value in allocations
    )
    return hashlib.sha256(
        b"radix/genesis/v1" + version.encode("ascii") + b"\x00" + b"".join(entries)
    ).hexdigest()


# ------------------------------------------------------- §3 table, read from the spec


_SECTION_PARAMETERS = re.compile(
    r"## 3\. Parameters(.*?)## 4\. Genesis", re.DOTALL
)


def spec_parameter_table() -> dict[str, object]:
    """Parse the §3 table out of the normative document itself and evaluate its values.

    This is what makes the spec leg a check against the *document*, not against a copied
    constant table: if the prose and the code drift, this fails.
    """
    text = SPEC_PATH.read_text(encoding="utf-8")
    match = _SECTION_PARAMETERS.search(text)
    assert match is not None, "docs/CONSENSUS-SPEC.md has no §3 Parameters section"
    table: dict[str, object] = {}
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        names = re.findall(r"`([^`]+)`", cells[0])
        if not names:
            continue
        table[names[0]] = _parse_spec_cell(cells[1])
    assert table, "the §3 table parsed empty"
    return table


def _parse_spec_cell(cell: str):
    text = cell.replace("\u00a0", " ").strip()
    # `q // 2` = 2 147 483 168  ->  take the evaluated right-hand side
    if "=" in text:
        text = text.rsplit("=", 1)[1].strip()
    text = text.replace("\u2212", "-").replace("`", "").strip()
    if text.startswith('b"') or text.startswith('"'):
        return ast.literal_eval(text)
    if re.fullmatch(r"2\^\d+", text):
        return 1 << int(text.split("^")[1])
    power_minus = re.fullmatch(r"2\^(\d+)\s*-\s*(\d+)", text)
    if power_minus:
        return (1 << int(power_minus.group(1))) - int(power_minus.group(2))
    if "," in text and re.fullmatch(r"[\d\s,]+", text):
        return [int(part) for part in text.replace(" ", "").split(",")]
    if re.fullmatch(r"[\d\s]+", text):
        return int(text.replace(" ", ""))
    if text == "q // 2":
        return SMILE.modulus // 2
    raise AssertionError(f"cannot parse the §3 table value {cell!r}")


# ================================================================ matrix rendering


def render_markdown() -> str:
    """Render docs/DIFFERENTIAL.md from the registry. Deterministic: no timestamps."""
    counts = summary_counts()
    reasons: dict[str, int] = {}
    for rule in RULES:
        if rule.rust == "none":
            reasons[rule.rust_reason] = reasons.get(rule.rust_reason, 0) + 1

    lines: list[str] = []
    lines.append("# Differential testing: Python vs Rust vs the consensus specification")
    lines.append("")
    lines.append(
        "**PLAN item:** T-4. **Generated by:** `python experiments/differential_matrix.py`; "
        "**checked by:** `python experiments/differential_matrix.py --check` and "
        "`tests/test_differential_consensus.py::test_the_committed_matrix_is_current`."
    )
    lines.append("")
    lines.append(
        "This file is the deliverable, not the prose: it maps every consensus rule in "
        "[`docs/CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) to where Python implements it, whether Rust "
        "implements it at all, which test cross-checks it, and a verdict. The gaps are recorded per "
        "rule instead of leaving \"we cross-verify\" as a slogan."
    )
    lines.append("")
    lines.append("## What is actually being compared")
    lines.append("")
    lines.append(
        "There are two implementations in this repository, but they do not both implement a chain. "
        "Python is a full chain (`radix_testnet`, `radix_core`). Rust is a **prover/verifier library** "
        "(`proof_rust`): it has no block, no transaction codec, no ledger, no Merkle tree, no "
        "difficulty rule and no fork choice. Its consensus surface is the statement a proof is "
        "checked against, the transcript that binds the message and the ordered ring, and the proof "
        "encoding itself. So this harness has two legs:"
    )
    lines.append("")
    lines.append(
        "* **L1, the spec leg** (`tests/test_differential_consensus.py`): independent implementations "
        "written from the normative text -- header/hash framing, canonical JSON, transaction ids, ring "
        "references, the signed message, the value shift and adjusted ring, output ids, the Merkle and "
        "state roots, emission/split/work, the LWMA formula and the §3 parameter table itself. Python is "
        "compared against that second implementation. Marked *Independent spec*."
    )
    lines.append(
        "* **L2, the Rust leg** (`tests/test_differential_rust.py`): the same real Rust-built tagged "
        "proof and the same statements/messages driven through the Python verifier and the Rust "
        "verifier subprocess, asserting identical verdicts on valid **and deliberately broken** "
        "inputs. Marked *Rust*."
    )
    lines.append(
        "* Rules marked *Spec text (behavioural)* are exercised through the Python state machine and "
        "asserted against the sentences of the spec, but have **no second implementation** to disagree "
        "with them. They are not counted as cross-implementation checks."
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Measure | Count |")
    lines.append("|---|---:|")
    lines.append(f"| Consensus rules registered | {counts['rules']} |")
    lines.append(
        f"| Rules with a Rust cross-check (full) | {counts['rust_full']} |"
    )
    lines.append(
        f"| Rules with a partial Rust check (Rust enforces; Python derives) | {counts['rust_partial']} |"
    )
    lines.append(
        f"| Rules with an independent spec implementation | {counts['independent_spec']} |"
    )
    lines.append(
        f"| **Rules covered by at least one cross-implementation check** | "
        f"**{counts['cross_implementation']}** |"
    )
    lines.append(
        f"| Rules whose spec coverage is behavioural (no independent reimplementation) | "
        f"{counts['behavioural_spec']} |"
    )
    lines.append(
        f"| Rules with no second implementation at all (behavioural or Python-only) | "
        f"{counts['no_second_implementation']} |"
    )
    lines.append(
        f"| Rules with no Rust implementation at all (with the reason in the matrix) | "
        f"{counts['no_rust']} |"
    )
    lines.append(f"| **Python-only rules (no Rust and no independent spec)** | **{counts['python_only']}** |")
    lines.append("")
    lines.append(
        "The Rust leg is small on purpose: it is the only part of consensus where two independently "
        "written implementations exist. Everything else is either an independent reimplementation of "
        "the pure functions from the spec (L1), a behavioural test against the spec text, or "
        "Python-only, and the matrix records why per rule."
    )
    lines.append("")
    lines.append(
        "`cross_implementation = rust_engaged ∪ independent_spec`; a rule can be in both legs "
        f"({counts['rust_full'] + counts['rust_partial']} rules engage Rust, "
        f"{counts['independent_spec']} have an independent spec implementation, and "
        f"{counts['rust_full'] + counts['rust_partial'] + counts['independent_spec'] - counts['cross_implementation']} "
        "are in both)."
    )
    lines.append("")
    lines.append(
        "**Reading the Verdict column:** *Rust* means the Rust binary and Python produced the same "
        "verdict on the same proof/statement/message (L2); *independent spec* means a second "
        "implementation written from the normative text agreed byte for byte (L1); *partial* means "
        "Rust enforces the rule but the derivation under test is still Python; *Spec text "
        "(behavioural)* means the Python state machine was tested against the sentence of the spec "
        "with no second implementation to disagree with it; *Python-only* means neither, and the "
        "matrix records why."
    )
    lines.append("")
    lines.append("## Matrix")
    lines.append("")
    lines.append("| Rule | § | Requirement | Python | Rust | Differential check | Verdict |")
    lines.append("|---|---|---|---|---|---|---|")
    for rule in RULES:
        if rule.rust == "none":
            rust_cell = f"— *no Rust implementation: {rule.rust_reason}*"
        else:
            rust_cell = f"{rule.rust}: {rule.rust_where}"
        evidence: list[str] = []
        if rule.spec != "none":
            evidence.append(f"spec: `test_rule_against_the_spec[{rule.rule_id}]`")
        if rule.rust_test:
            evidence.append(f"Rust: `{rule.rust_test}`")
        if rule.existing:
            evidence.append(f"existing: {rule.existing}")
        lines.append(
            "| {id} | {section} | {requirement} | {python} | {rust} | {evidence} | **{verdict}** |".format(
                id=rule.rule_id.replace("|", "\\|"),
                section=rule.section,
                requirement=rule.requirement.replace("|", "\\|"),
                python=rule.python.replace("|", "\\|"),
                rust=rust_cell.replace("|", "\\|"),
                evidence="; ".join(evidence).replace("|", "\\|"),
                verdict=rule.verdict,
            )
        )
    lines.append("")
    lines.append("## Why Rust cannot check certain rules")
    lines.append("")
    lines.append(
        "Every rule whose Rust column says *no Rust implementation* names the reason in the matrix. "
        "Grouped by reason, for a reader who wants the shape of the gap rather than 59 rows:"
    )
    lines.append("")
    for reason, count in sorted(reasons.items(), key=lambda pair: (-pair[1], pair[0])):
        lines.append(f"* **{count} rule(s):** {reason}")
    lines.append("")
    lines.append("## The Python-only rules, one by one")
    lines.append("")
    lines.append(
        "These are the rules with neither a Rust implementation nor an independent reimplementation "
        "in the harness. They are not skipped silently: each has a reason and its existing evidence."
    )
    lines.append("")
    for rule in RULES:
        if rule.rust == "none" and rule.spec == "none":
            lines.append(f"* **{rule.rule_id}** -- {rule.rust_reason}")
    lines.append("")
    lines.append(FINDINGS)
    lines.append(BOUNDARY)
    lines.append("")
    lines.append("## Reproducing")
    lines.append("")
    lines.append("```powershell")
    lines.append("# fast: registry, spec leg, negative decoding, matrix currency")
    lines.append("python -m pytest -q tests/test_differential_consensus.py -n 0")
    lines.append("")
    lines.append("# slow: real tagged proof through both verifiers (skips if Rust is not built)")
    lines.append("python -m pytest -q tests/test_differential_rust.py -n 0")
    lines.append("")
    lines.append("# regenerate / check this file")
    lines.append("python experiments/differential_matrix.py")
    lines.append("python experiments/differential_matrix.py --check")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)
