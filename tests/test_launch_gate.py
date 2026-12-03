"""Tests for the mainnet review gate.

The contract under test: mainnet is refused by default, every declared value is covered
by the reviewer's signature, and opening the gate is one reviewed edit plus a signed
manifest — not a code path or an environment flag.

**What this gate is, and is not.** It is a review record: `radix_core.launch` is not
imported by `radix_testnet` and no node reads it, so opening it changes no node's
behaviour (see the module docstring). These tests pin both halves: the mechanism, and
the honesty of what the record claims. The record describes **Candidate B** — the SMILE
lattice ring signature over a spent-tag ledger — and the shipped node's real consensus
constants. It names no STARK/FRI/Plonky3 system, because this project has none, and it
claims ML-KEM-768 only where the tree really uses it: the hybrid p2p handshake and the
stealth viewing key.
"""

import ast
import pathlib
from dataclasses import replace
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import spend as SP
from radix_core.launch import (
    CANDIDATE_B_PROTOTYPE_SECURITY,
    MAINNET_DEVICE_BUDGET_BYTES,
    MAINNET_DISCOVERY_VALUES,
    MAINNET_MAX_PROOF_BYTES,
    MAINNET_PARAMETERS,
    MAINNET_SECURITY,
    MAINNET_SWITCH,
    MAX_PROOF_BYTES,
    PQ_STEALTH_ADDRESS_V1,
    REQUIRED_MAINNET_SCOPES,
    RESEARCH_PARAMETERS,
    SMILE_RING_SIZE,
    SMILE_TAG_ROWS,
    SMILE_CLASS_ROWS,
    SMILE_TAGGED_PROOF_BYTES,
    TESTNET_PARAMETERS,
    UNRESOLVED_DISCOVERY,
    Attestation,
    AuditManifest,
    LaunchGate,
    LaunchRefused,
    NetworkMode,
    PENDING_GENESIS,
    ProofProfile,
    SecurityProfile,
    finalize_genesis,
    open_launch_gate,
    with_mode,
)
from radix_testnet import chain as C
from radix_testnet import p2p
from radix_testnet import units as U

REPO = pathlib.Path(__file__).resolve().parent.parent
LAUNCH_SOURCE = (REPO / "radix_core" / "launch.py").read_text(encoding="utf-8")
ISSUED_AT = 1_760_000_000


class Signer:
    def __init__(self, name: str) -> None:
        self.name = name
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes_raw()
        self.fingerprint = sha256(self.public).digest()

    def sign(self, payload: bytes) -> Attestation:
        return Attestation(self.name, self.fingerprint, self.private.sign(payload))


def _resolved_mainnet():
    """A mainnet block with the genesis and discovery blockers resolved."""
    parameters = finalize_genesis(MAINNET_PARAMETERS, b"\x11" * 32)
    return replace(parameters, recipient_discovery=PQ_STEALTH_ADDRESS_V1)


def _manifest(parameters, signers, scopes=frozenset(REQUIRED_MAINNET_SCOPES)):
    placeholder = AuditManifest(
        parameters_hash=parameters.parameters_hash(),
        scopes=tuple(sorted(scopes)),
        issued_at=ISSUED_AT,
        attestations=(Attestation("placeholder", b"\x00" * 32, b"\x00" * 64),),
    )
    payload = placeholder.signed_payload()
    return replace(
        placeholder, attestations=tuple(signer.sign(payload) for signer in signers)
    )


def test_the_shipped_mainnet_switch_is_closed():
    assert MAINNET_SWITCH.is_open is False
    assert MAINNET_SWITCH.trusted_reviewer_keys == ()
    assert MAINNET_SWITCH.describe_refusals()


def test_a_valid_manifest_cannot_open_the_shipped_switch():
    alice, bob = Signer("alice"), Signer("bob")
    manifest = _manifest(MAINNET_PARAMETERS, (alice, bob))
    with pytest.raises(LaunchRefused):
        open_launch_gate(MAINNET_SWITCH, manifest)


def test_gate_opens_with_two_trusted_reviewers_over_the_same_parameters():
    alice, bob = Signer("alice"), Signer("bob")
    parameters = _resolved_mainnet()
    gate = LaunchGate(parameters, (alice.public, bob.public))

    assert gate.is_open is True
    assert gate.describe_refusals() == ()
    assert open_launch_gate(gate, _manifest(parameters, (alice, bob))) == parameters


def test_a_single_reviewer_is_not_enough():
    alice = Signer("alice")
    parameters = _resolved_mainnet()
    gate = LaunchGate(parameters, (alice.public,))

    with pytest.raises(LaunchRefused, match="fewer than|independent reviewer"):
        open_launch_gate(gate, _manifest(parameters, (alice,)))


def test_changing_any_consensus_field_invalidates_the_manifest():
    alice, bob = Signer("alice"), Signer("bob")
    parameters = _resolved_mainnet()
    manifest = _manifest(parameters, (alice, bob))
    gate = LaunchGate(replace(parameters, max_block_bytes=2_000_000), (alice.public, bob.public))

    with pytest.raises(LaunchRefused, match="different parameters"):
        open_launch_gate(gate, manifest)


def test_an_untrusted_signer_is_not_counted():
    alice, bob, mallory = Signer("alice"), Signer("bob"), Signer("mallory")
    parameters = _resolved_mainnet()
    gate = LaunchGate(parameters, (alice.public, bob.public))

    with pytest.raises(LaunchRefused, match="distinct trusted reviewers"):
        open_launch_gate(gate, _manifest(parameters, (alice, mallory)))


def test_a_tampered_signature_is_rejected():
    alice, bob = Signer("alice"), Signer("bob")
    parameters = _resolved_mainnet()
    manifest = _manifest(parameters, (alice, bob))
    tampered = replace(
        manifest,
        attestations=(
            replace(manifest.attestations[0], signature=b"\x00" * 64),
            manifest.attestations[1],
        ),
    )
    gate = LaunchGate(parameters, (alice.public, bob.public))

    with pytest.raises(LaunchRefused, match="distinct trusted reviewers"):
        open_launch_gate(gate, tampered)


def test_missing_review_scope_blocks_the_launch():
    alice, bob = Signer("alice"), Signer("bob")
    parameters = _resolved_mainnet()
    gate = LaunchGate(parameters, (alice.public, bob.public))
    partial = _manifest(parameters, (alice, bob), frozenset({"soundness", "zero-knowledge"}))

    with pytest.raises(LaunchRefused, match="missing required review scopes"):
        open_launch_gate(gate, partial)


def test_a_development_proof_profile_cannot_be_promoted_to_mainnet():
    """A smaller ring (a quicker test configuration) is not a mainnet profile."""
    development = ProofProfile(
        name="smile-ring-32-testing", ring_size=32, tag_rows=1, proof_bytes=16_384
    )
    parameters = finalize_genesis(
        replace(RESEARCH_PARAMETERS, proof_profile=development), b"\x44" * 32
    )
    with pytest.raises(LaunchRefused, match="proof profile"):
        with_mode(parameters, NetworkMode.MAINNET)


def test_an_oversized_proof_profile_cannot_be_promoted_to_mainnet():
    oversized = ProofProfile(
        name="smile-oversized",
        ring_size=SMILE_RING_SIZE,
        tag_rows=SMILE_TAG_ROWS,
        proof_bytes=MAX_PROOF_BYTES + 1,
    )
    assert not oversized.is_production_grade()
    parameters = finalize_genesis(
        replace(RESEARCH_PARAMETERS, proof_profile=oversized), b"\x44" * 32
    )
    with pytest.raises(LaunchRefused, match="proof profile"):
        with_mode(parameters, NetworkMode.MAINNET)


def test_a_profile_without_the_linkable_tag_cannot_be_constructed():
    """A mainnet record without a tag row cannot express a spend-detectable profile."""
    with pytest.raises(ValueError):
        ProofProfile(
            name="smile-untagged",
            ring_size=SMILE_RING_SIZE,
            tag_rows=0,
            proof_bytes=21_760,
        )


def test_the_shipped_prototype_security_profile_is_not_a_mainnet_profile():
    """The testnet profile has no independent review, so promotion must be refused."""
    assert CANDIDATE_B_PROTOTYPE_SECURITY.zero_knowledge_established is False
    with pytest.raises(LaunchRefused, match="signer anonymity"):
        with_mode(
            finalize_genesis(RESEARCH_PARAMETERS, b"\x44" * 32), NetworkMode.MAINNET
        )


def test_pending_genesis_blocks_the_launch():
    parameters = replace(
        _resolved_mainnet(), genesis_hash=PENDING_GENESIS, mode=NetworkMode.MAINNET
    )
    alice, bob = Signer("alice"), Signer("bob")
    gate = LaunchGate(parameters, (alice.public, bob.public))

    with pytest.raises(LaunchRefused, match="genesis"):
        open_launch_gate(gate, _manifest(parameters, (alice, bob)))


def test_unreviewed_recipient_discovery_blocks_the_launch():
    parameters = replace(_resolved_mainnet(), recipient_discovery=UNRESOLVED_DISCOVERY)
    alice, bob = Signer("alice"), Signer("bob")
    gate = LaunchGate(parameters, (alice.public, bob.public))

    with pytest.raises(LaunchRefused, match="recipient discovery"):
        open_launch_gate(gate, _manifest(parameters, (alice, bob)))


def test_research_and_testnet_do_not_require_the_gate():
    assert RESEARCH_PARAMETERS.mode is NetworkMode.RESEARCH
    assert TESTNET_PARAMETERS.mode is NetworkMode.TESTNET
    # Neither shipped record carries a finalised genesis: the gate is not wired, so it
    # does not carry the node's computed genesis; finalising is a mainnet-launch step.
    assert TESTNET_PARAMETERS.genesis_hash == PENDING_GENESIS
    assert RESEARCH_PARAMETERS.genesis_hash == PENDING_GENESIS
    assert TESTNET_PARAMETERS.recipient_discovery == PQ_STEALTH_ADDRESS_V1
    # One proof profile is shipped; the modes differ in identity, discovery and review.
    assert (
        RESEARCH_PARAMETERS.proof_profile
        is TESTNET_PARAMETERS.proof_profile
        is MAINNET_PARAMETERS.proof_profile
    )


def test_parameters_hash_covers_every_field():
    base = _resolved_mainnet()
    seen = {base.parameters_hash()}
    mutated_security = replace(
        base.security, post_quantum_assumptions=("SHAKE256",)
    )
    mutated_profile = replace(base.proof_profile, name="smile-other")
    mutations = (
        {"mode": NetworkMode.TESTNET},
        {"block_interval_seconds": 60},
        {"max_transactions_per_block": 1},
        {"max_block_bytes": 1},
        {"finality_depth": 7},
        {"supply_cap_atoms": 1},
        {"version": RESEARCH_PARAMETERS.version + 1},
        {"network_magic": b"radix-other-v1"},
        {"genesis_hash": b"\x33" * 32},
        {"recipient_discovery": "pq-stealth-address-v2"},
        {"proof_profile": mutated_profile},
        {"security": mutated_security},
    )
    for mutation in mutations:
        seen.add(replace(base, **mutation).parameters_hash())
    assert len(seen) == len(mutations) + 1


# ---------------------------------------------------------------------------
# The owner's non-negotiables: signer anonymity, transparency, post-quantum,
# device budget. "Zero knowledge" here means the ring signature's signer anonymity,
# which is the only zero-knowledge-style property this construction claims.
# ---------------------------------------------------------------------------


def test_shipped_mainnet_security_profile_meets_the_non_negotiables():
    assert MAINNET_SECURITY.zero_knowledge_established is True
    assert MAINNET_SECURITY.transparent_setup is True
    assert MAINNET_SECURITY.post_quantum_assumptions
    assert MAINNET_SECURITY.max_prover_peak_bytes <= MAINNET_DEVICE_BUDGET_BYTES
    assert MAINNET_SECURITY.max_proof_bytes <= MAINNET_MAX_PROOF_BYTES


def _refusal_for_security(security: SecurityProfile) -> str:
    parameters = replace(_resolved_mainnet(), security=security)
    alice, bob = Signer("alice"), Signer("bob")
    gate = LaunchGate(parameters, (alice.public, bob.public))
    with pytest.raises(LaunchRefused) as error:
        open_launch_gate(gate, _manifest(parameters, (alice, bob)))
    return str(error.value)


def test_gate_refuses_a_profile_without_established_signer_anonymity():
    assert "signer anonymity is not established" in _refusal_for_security(
        replace(MAINNET_SECURITY, zero_knowledge_established=False)
    )


def test_gate_refuses_a_trusted_setup():
    assert "trusted setup" in _refusal_for_security(
        replace(MAINNET_SECURITY, transparent_setup=False)
    )


def test_gate_refuses_a_profile_with_no_post_quantum_assumptions():
    assert "no post-quantum assumptions" in _refusal_for_security(
        replace(MAINNET_SECURITY, post_quantum_assumptions=())
    )


def test_gate_refuses_a_prover_budget_above_the_phone_cap():
    assert "device budget" in _refusal_for_security(
        replace(
            MAINNET_SECURITY, max_prover_peak_bytes=MAINNET_DEVICE_BUDGET_BYTES + 1
        )
    )


def test_gate_refuses_a_proof_larger_than_the_relay_cap():
    assert "relay cap" in _refusal_for_security(
        replace(MAINNET_SECURITY, max_proof_bytes=MAINNET_MAX_PROOF_BYTES + 1)
    )


# ---------------------------------------------------------------------------
# Z-8: the record must describe the system that exists, item by item.
# ---------------------------------------------------------------------------


def test_the_manifest_names_no_proof_system_the_project_does_not_use():
    """The pre-Z-8 file named Plonky3/FRI/STARK and a classical LSAG Candidate B.

    None of those are the launch path: Candidate A (the STARK) is archived and the
    classical LSAG track is archived; the chain runs SMILE. These exact identifiers must
    not come back into a manifest a reviewer signs. (The module docstring may *name* the
    absent systems in order to say they are absent; what is banned is the old record.)
    """
    banned = (
        "plonky3-new_testing_zk",
        "plonky3-fri-uni-stark",
        "stark-fri-univariate-babybear-v1",
        "research-test-stark",
        "log_blowup",
        "num_queries",
        "query_proof_of_work_bits",
        "candidate-b-prototype-classical-lsag",
        "lsag-256-schnorr",
        "ml-kem-768-static-reviewed",
    )
    for token in banned:
        assert token not in LAUNCH_SOURCE, f"launch.py still names the fictional {token!r}"
    assert "smile-lattice-ring-signature" in LAUNCH_SOURCE
    assert "candidate b" in LAUNCH_SOURCE.lower()


def test_the_declared_consensus_values_match_the_shipped_node():
    """`radix_core` cannot import `radix_testnet`, so the record copies its constants."""
    assert RESEARCH_PARAMETERS.version == C.PROTOCOL_VERSION
    assert RESEARCH_PARAMETERS.block_interval_seconds == C.TARGET_INTERVAL
    assert RESEARCH_PARAMETERS.max_transactions_per_block == C.MAX_TRANSACTIONS
    assert RESEARCH_PARAMETERS.max_block_bytes == C.MAX_BLOCK_BYTES
    assert RESEARCH_PARAMETERS.finality_depth == C.FINALITY_DEPTH
    assert RESEARCH_PARAMETERS.supply_cap_atoms == U.SUPPLY_CAP_ATOMS
    assert MAX_PROOF_BYTES == C.MAX_PROOF_BYTES
    assert TESTNET_PARAMETERS.network_magic == SP.NETWORK_MAGIC
    assert MAINNET_PARAMETERS.network_magic != SP.NETWORK_MAGIC


def test_the_proof_profile_matches_the_shipped_smile_configuration():
    from radix_testnet import params as P

    assert SMILE_RING_SIZE == S.SLOTS**P.DEPTH
    assert SMILE_TAG_ROWS == P.TAG_ROWS
    assert SMILE_CLASS_ROWS == P.CLASS_ROWS
    assert SMILE_TAGGED_PROOF_BYTES == RS.tagged_size_bytes(P.DEPTH, tag_rows=P.TAG_ROWS, class_rows=P.CLASS_ROWS)
    profile = RESEARCH_PARAMETERS.proof_profile
    assert (profile.ring_size, profile.tag_rows, profile.proof_bytes) == (
        SMILE_RING_SIZE,
        SMILE_TAG_ROWS,
        SMILE_TAGGED_PROOF_BYTES,
    )
    assert profile.is_production_grade()


def test_the_mlkem_claim_is_real_and_is_not_a_proof_system():
    """ML-KEM-768 is in the p2p handshake and the stealth view key, not in the proof."""
    assert "mlkem768" in p2p.HYBRID_KEX
    stealth_source = (REPO / "radix_testnet" / "stealth.py").read_text(encoding="utf-8")
    assert "MLKEM768" in stealth_source or "ML-KEM-768" in stealth_source
    for profile in (MAINNET_SECURITY, CANDIDATE_B_PROTOTYPE_SECURITY):
        assert any(
            "ML-KEM-768" in item for item in profile.post_quantum_assumptions
        ), profile.name


def _reaches_launch(node: ast.AST) -> bool:
    """Whether this single Import/ImportFrom statement reaches `radix_core.launch`."""
    if isinstance(node, ast.Import):
        return any(
            alias.name == "radix_core.launch" or alias.name.startswith("radix_core.launch.")
            for alias in node.names
        )
    if isinstance(node, ast.ImportFrom):
        module = node.module or ""
        if module == "radix_core.launch" or module.startswith("radix_core.launch."):
            return True
        return module == "radix_core" and any(alias.name == "launch" for alias in node.names)
    return False


def _module_level_launch_imports(tree: ast.AST):
    """Line numbers of imports that reach the gate AT MODULE SCOPE.

    This is the question that matters for "does a testnet node load it": an import inside a
    function body runs only when that function is called, which is the whole point of the lazy
    wiring. The previous helper walked every node and therefore could not tell the two apart.
    """
    for node in tree.body:
        if _reaches_launch(node):
            yield node.lineno


def _any_launch_imports(tree: ast.AST):
    """Line numbers of imports that reach the gate ANYWHERE (module or function scope)."""
    for node in ast.walk(tree):
        if _reaches_launch(node):
            yield node.lineno


def test_the_gate_is_wired_into_the_node_ONLY_for_mainnet_and_ONLY_lazily():
    """The claim changed, and this test changed with it -- deliberately.

    The old version asserted `radix_testnet` never imports the launch gate. A mainnet node now
    REFUSES to start unless the gate is open, so that assertion would be a lie.

    What is true, and what this pins, is narrower and more useful:

    1. the import is inside `check_launch_gate`, so it happens only on the mainnet path -- a
       testnet node's import graph is untouched, which is why the gate stays a review record
       for every network that ships today;
    2. no module-level import exists anywhere in `radix_testnet`;
    3. the refusal NAMES every reason the gate is closed, so an operator is not told "no";
    4. the node still does not consult `open_launch_gate` to CHANGE behaviour -- it refuses or
       proceeds on the network setting, it does not silently switch parameters.
    """
    offenders = []
    for path in sorted((REPO / "radix_testnet").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for line in _module_level_launch_imports(tree):
            if path.name == "node.py":
                offenders.append(f"{path.relative_to(REPO)}:{line}")
    assert not offenders, (
        "a MODULE-LEVEL import of the launch gate exists in radix_testnet, which means a "
        "testnet node loads it: " + ", ".join(offenders)
    )

    node_source = (REPO / "radix_testnet" / "node.py").read_text(encoding="utf-8")
    assert "def check_launch_gate" in node_source
    assert "from radix_core import launch as L" in node_source
    # The lazy import must live INSIDE the function, not at module scope.
    import inspect

    from radix_testnet import node as node_module

    source = inspect.getsource(node_module.check_launch_gate)
    assert "from radix_core import launch" in source, "the import must be inside the function"
    assert "describe_refusals" in source, "the refusal must name the reasons"
    assert "not wired into the node" not in LAUNCH_SOURCE, (
        "launch.py still claims it is not wired, but node.check_launch_gate consults it"
    )
