"""Mainnet review gate: a fail-closed parameter record plus reviewer attestations.

**What this module is.** It is the repository's mainnet *review* mechanism, and it does
not certify safety. It makes a launch decision mechanical and visible:

* the parameter block a launch review signs — network identity and mode, block-format
  version and limits, finality depth, supply cap, the proof profile, the security claims
  and the recipient-discovery value — lives in one ``LaunchParameters`` record, with a
  32-byte hash a reviewer signs. It is **not** every constant the node runs: the
  emission schedule (D4), the difficulty rule (D13) and the mempool policy live in
  ``radix_testnet/chain.py`` with their own decision records and are covered by the
  ``consensus`` review scope, not duplicated here;
* ``MAINNET_SWITCH`` ships **closed** — its trusted-reviewer tuple is empty, so
  ``open_launch_gate`` refuses no matter what manifest is presented;
* opening it is a reviewed edit: put independent reviewer public keys in
  ``MAINNET_SWITCH.trusted_reviewer_keys``, finalise the genesis, select an allowed
  recipient-discovery value, and supply the reviewers' Ed25519 signatures over the exact
  ``parameters_hash()``. Nothing else — no flag or environment variable — is a bypass.

**What this module is and is not.** It is now **operational for mainnet and inert otherwise.**
``radix_testnet/node.py::check_launch_gate`` is called at startup with the network from
``RADIX_NETWORK``: if that network is mainnet and this gate is CLOSED, the node **refuses to start**,
naming every reason. The import is deliberately LAZY -- inside that function -- so a testnet node
never loads this module and its import graph is unchanged. **Opening this gate therefore changes
exactly one thing: it permits a mainnet node to start.** It does not change consensus constants,
which the running node still reads from ``radix_testnet/chain.py``, its network magic from
``radix_core.candidate_b.lattice.spend.NETWORK_MAGIC``, or its unit and supply constants from
``radix_testnet/units.py``. The
values declared here are copied from those sources so a review covers the real system,
and ``tests/test_launch_gate.py`` fails if they drift, but the copy is not enforcement.
Until that wiring exists, ``open_launch_gate`` is a review workflow over a declared
parameter block, not a switch that launches a network. That limitation is stated here
rather than hidden because a "mainnet switch" that gates nothing is a claim a reader
must not mistake for a control.

It also does not prove a cryptographer looked at the design. It proves that a launch
cannot become a signed review record until reviewers did produce signatures over the
exact parameters being reviewed.

**The system it describes is Candidate B.** The launch path is the SMILE lattice ring
signature over a spent-tag ledger, as implemented in ``radix_core/candidate_b/lattice/``
(Python) and ``proof_rust/`` (Rust) and wrapped in ``radix_testnet``
(``docs/DECISIONS.md`` D1). Amounts are public (D9). There is no STARK, FRI, Plonky3 or
zkVM proof system in this tree; Candidate A (which had one) is archived under
``archive/candidate-a/`` (PLAN Z-1). **ML-KEM-768 is real and is used, but not as a
proof system**: it appears in the p2p handshake (hybrid X25519 + ML-KEM-768 session
keys, ``radix_testnet/p2p.py``) and as the viewing key of the one-time-address
recipient-discovery construction (``radix_testnet/stealth.py``). The ring signature's
own assumptions are module-SIS/module-LWE over ``R_q = Z_q[X]/(X^128+1)`` with
``SHAKE256`` as the hash.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import shake_frame
from .encoding import frame, u64

#: The parameter encoding changed with PLAN Z-8: v1 covered a Plonky3/FRI parameter
#: block that no code here ran, so its hashes and attestations must not be reused.
LAUNCH_PARAMETERS_TAG = "radix/launch-parameters/v2"
LAUNCH_PARAMETERS_HASH_TAG = "radix/launch-parameters-hash/v2"
AUDIT_MANIFEST_TAG = "radix/audit-manifest/v1"

PARAMETERS_HASH_BYTES = 32
ED25519_PUBLIC_KEY_BYTES = 32
ED25519_SIGNATURE_BYTES = 64

#: Sentinel meaning "no genesis has been generated for this parameter set yet".
PENDING_GENESIS = bytes(32)

#: A discovery construction that has not been selected/reviewed. A mainnet gate
#: refuses it, because recipient key privacy has no independent review yet.
UNRESOLVED_DISCOVERY = "unresolved-requires-review"

#: The one-time-addressing recipient-discovery construction this tree implements
#: (PLAN C-8: a published spend key and tag image, an ML-KEM-768 viewing key, and a
#: per-output sealed hint). Its text format and hint version are version 1
#: (`radix_testnet/stealth.py`). It has not been independently audited.
PQ_STEALTH_ADDRESS_V1 = "pq-stealth-address-v1"

#: The recipient-discovery values a mainnet configuration may declare. This is a closed
#: set so the privacy question cannot be waved through by editing a string. Being in the
#: set is a policy precondition only: the review itself is the `recipient-privacy`
#: attestation, and no audit exists yet (PLAN C-3), which is why the shipped mainnet
#: record still declares `UNRESOLVED_DISCOVERY`.
MAINNET_DISCOVERY_VALUES = frozenset({PQ_STEALTH_ADDRESS_V1})

#: The SMILE ring configuration the testnet ships and the numbers below describe:
#: ring size 1,024 (32^2, the *nominal* anonymity set -- see `docs/DECISIONS.md` D2 for the
#: effective set, which is bounded by the number of notes holding the declared value), one tag
#: row (`radix_testnet/params.py` TAG_ROWS), one zero class row (`CLASS_ROWS`, P0-1b), and 23,808
#: encoded bytes for one tagged proof at depth 2: 22,528 + 768 for the class row, plus 512 for the
#: published tag (`ring_signature.tagged_size_bytes`; `docs/PROOF-BUDGET.md`).
SMILE_RING_SIZE = 1024
SMILE_TAG_ROWS = 1
SMILE_CLASS_ROWS = 1
SMILE_TAGGED_PROOF_BYTES = 23_808

#: Owner requirement: a mainnet configuration must be able to prove on a phone-class
#: device under this hard cap. This is a budget, not a measurement.
MAINNET_DEVICE_BUDGET_BYTES = 1024**3

#: The chain refuses a transaction whose encoded proof exceeds this
#: (`radix_testnet/chain.py` MAX_PROOF_BYTES). The gate checks a declared profile
#: against the same number.
MAX_PROOF_BYTES = 64 * 1024

#: The relay cap a mainnet security profile is checked against. It is the chain's
#: per-transaction proof limit, not a separate budget: a proof the chain would refuse
#: cannot be relayed under the mainnet profile.
MAINNET_MAX_PROOF_BYTES = MAX_PROOF_BYTES

#: Consensus values declared for a launch, copied from the shipped node so a reviewer
#: signs the real system rather than a design sketch. `radix_core` must not import
#: `radix_testnet`, so these are copies; `tests/test_launch_gate.py` compares them with
#: the live constants and fails on drift. Changing one of them at launch is a consensus
#: change, not a review detail.
BLOCK_PROTOCOL_VERSION = 3  # radix_testnet/chain.py PROTOCOL_VERSION
BLOCK_INTERVAL_SECONDS = 120  # radix_testnet/chain.py TARGET_INTERVAL
MAX_TRANSACTIONS_PER_BLOCK = 256  # radix_testnet/chain.py MAX_TRANSACTIONS
MAX_BLOCK_BYTES = 1_000_000  # radix_testnet/chain.py MAX_BLOCK_BYTES
FINALITY_DEPTH = 100  # radix_testnet/chain.py FINALITY_DEPTH
SUPPLY_CAP_ATOMS = 570_100_000  # radix_testnet/units.py SUPPLY_CAP_ATOMS
#: The network magic the shipped build signs for (spend.NETWORK_MAGIC). A mainnet build
#: must use its own value; the reviewed record declares it rather than inheriting it.
TESTNET_NETWORK_MAGIC = b"radix-testnet-v1"
MAINNET_NETWORK_MAGIC = b"radix-mainnet-v1"

REQUIRED_MAINNET_SCOPES = frozenset(
    {
        "soundness",
        "zero-knowledge",
        "qrom",
        "consensus",
        "recipient-privacy",
        "device-fit",
    }
)
MINIMUM_MAINNET_REVIEWERS = 2


class LaunchRefused(Exception):
    """The launch gate is closed, or the evidence presented does not open it."""


class NetworkMode(Enum):
    """What the parameters are allowed to be used for."""

    RESEARCH = "research"
    TESTNET = "testnet"
    MAINNET = "mainnet"


@dataclass(frozen=True)
class ProofProfile:
    """The ring-signature configuration, as a first-class record a reviewer signs.

    These are facts about the shipped SMILE construction, not a security proof: the
    ring size is the anonymity set, the tag rows are what make a spend linkable so the
    spent-tag ledger can reject a double spend, and the proof size is the measured
    encoding for one input.
    """

    name: str
    ring_size: int
    tag_rows: int
    proof_bytes: int

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name:
            raise ValueError("proof profile needs a name")
        for field in ("ring_size", "tag_rows", "proof_bytes"):
            value = getattr(self, field)
            if type(value) is not int or value < 1:
                raise ValueError(f"{field} must be a positive integer")

    def is_production_grade(self) -> bool:
        """Whether this is the full 1,024-key tagged configuration a mainnet may run.

        The check is a configuration match, not a security proof: a development ring
        (a smaller anonymity set), a different tag configuration, or a proof over the
        chain's per-transaction cap is refused for mainnet. The prototype's modulus is
        not the SMILE paper's and no audit exists (PLAN C-2/C-3), which is what the
        reviewer attestations are for, not this method.
        """
        return (
            self.ring_size == SMILE_RING_SIZE
            and self.tag_rows == SMILE_TAG_ROWS
            and self.proof_bytes <= MAX_PROOF_BYTES
        )


#: The one proof-system configuration this repository ships. RESEARCH/TESTNET/MAINNET
#: differ in identity, review and mode; they do not ship two different proof profiles.
SMILE_PROOF_PROFILE = ProofProfile(
    name="smile-ring-1024-tagged-v1",
    ring_size=SMILE_RING_SIZE,
    tag_rows=SMILE_TAG_ROWS,
    proof_bytes=SMILE_TAGGED_PROOF_BYTES,
)


@dataclass(frozen=True)
class SecurityProfile:
    """The security properties a network claims, as data rather than prose.

    This is what makes the owner's non-negotiables enforceable: a mainnet gate refuses a
    configuration that does not establish signer anonymity, does not use a transparent
    setup, declares no post-quantum assumptions, or claims a prover peak above the device
    budget.
    """

    name: str
    proof_system: str
    zero_knowledge_established: bool
    transparent_setup: bool
    post_quantum_assumptions: tuple[str, ...]
    max_prover_peak_bytes: int
    max_proof_bytes: int

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name:
            raise ValueError("security profile needs a name")
        if type(self.proof_system) is not str or not self.proof_system:
            raise ValueError("security profile needs a proof system")
        if type(self.zero_knowledge_established) is not bool:
            raise ValueError("zero_knowledge_established must be a bool")
        if type(self.transparent_setup) is not bool:
            raise ValueError("transparent_setup must be a bool")
        if type(self.post_quantum_assumptions) is not tuple:
            raise ValueError("post_quantum_assumptions must be a tuple")
        if any(
            type(assumption) is not str or not assumption
            for assumption in self.post_quantum_assumptions
        ):
            raise ValueError("each post-quantum assumption must be a non-empty string")
        for field in ("max_prover_peak_bytes", "max_proof_bytes"):
            value = getattr(self, field)
            if type(value) is not int or value < 1:
                raise ValueError(f"{field} must be a positive integer")


#: The configuration the testnet runs: Candidate B's SMILE lattice ring signature with
#: the prototype modulus (`params.py` MODULUS_FROM_PAPER = False) and no independent
#: audit. `zero_knowledge_established` is False on purpose: the scheme claims signer
#: anonymity, and D2 states it as the product claim, but "established" here means the
#: review scope has been signed off, which has not happened. This is what makes the
#: profile unusable as a mainnet profile rather than merely untidy.
CANDIDATE_B_PROTOTYPE_SECURITY = SecurityProfile(
    name="candidate-b-smile-prototype",
    proof_system="smile-lattice-ring-signature",
    zero_knowledge_established=False,
    transparent_setup=True,
    post_quantum_assumptions=(
        "module-SIS over R_q = Z_q[X]/(X^128+1), q = 4,294,966,337"
        " (2^154.8 under the classical ADPS16 model)",
        "module-LWE (BDLOP commitments in the set-membership proof)",
        "SHAKE256 as a hash/PRF",
        "ML-KEM-768 (module-LWE) for the hybrid p2p transport and the stealth viewing key",
    ),
    #: F-1 measured a 24.3 MiB peak working set on the desktop; 32 MiB is the declared
    #: bound with headroom for platform allocator differences. No phone was measured.
    max_prover_peak_bytes=32 * 1024**2,
    max_proof_bytes=MAX_PROOF_BYTES,
)

#: The profile a mainnet would have to ship. Values are targets the reviewers must
#: attest to, not measurements: the ring signature is the same construction, the
#: anonymity claim is the same 1,024-key claim, and the device bound is the owner's
#: 1 GiB cap. F-1 measured 24.3 MiB on the desktop and no phone measurement exists.
MAINNET_SECURITY = SecurityProfile(
    name="smile-lattice-mainnet-candidate",
    proof_system="smile-lattice-ring-signature",
    zero_knowledge_established=True,
    transparent_setup=True,
    post_quantum_assumptions=(
        "module-SIS over R_q = Z_q[X]/(X^128+1) (SMILE ring signature; 2^154.8 classical,"
        " ADPS16; docs/ESTIMATOR.md)",
        "module-LWE (BDLOP commitments in the set-membership proof)",
        "SHAKE256 as a hash/PRF",
        "ML-KEM-768 (module-LWE) for the hybrid p2p transport and the stealth viewing key",
    ),
    max_prover_peak_bytes=MAINNET_DEVICE_BUDGET_BYTES,
    max_proof_bytes=MAX_PROOF_BYTES,
)


@dataclass(frozen=True)
class LaunchParameters:
    """The complete frozen parameter block for one network.

    The consensus values are copies of the shipped node's constants (see the module-level
    note); the identity values say which network this is. A mainnet record would declare
    ``MAINNET_NETWORK_MAGIC`` and a finalised genesis, which is why both are fields. Both
    shipped records carry ``PENDING_GENESIS``: the gate does not carry the node's
    computed genesis (it is not wired), and binding the real genesis is an explicit
    mainnet-launch step (``finalize_genesis``).
    """

    mode: NetworkMode
    version: int
    network_magic: bytes
    genesis_hash: bytes
    block_interval_seconds: int
    max_transactions_per_block: int
    max_block_bytes: int
    finality_depth: int
    supply_cap_atoms: int
    proof_profile: ProofProfile
    security: SecurityProfile
    recipient_discovery: str

    def __post_init__(self) -> None:
        if type(self.mode) is not NetworkMode:
            raise ValueError("mode must be a NetworkMode")
        if type(self.version) is not int or self.version < 1:
            raise ValueError("block protocol version must be a positive integer")
        if type(self.network_magic) is not bytes or not 8 <= len(self.network_magic) <= 64:
            raise ValueError("network magic must be 8..64 bytes")
        if type(self.genesis_hash) is not bytes or len(self.genesis_hash) != 32:
            raise ValueError("genesis_hash must be exactly 32 bytes")
        for field in (
            "block_interval_seconds",
            "max_transactions_per_block",
            "max_block_bytes",
            "finality_depth",
            "supply_cap_atoms",
        ):
            value = getattr(self, field)
            if type(value) is not int or value < 1:
                raise ValueError(f"{field} must be a positive integer")
        if type(self.proof_profile) is not ProofProfile:
            raise ValueError("proof_profile must be a ProofProfile")
        if type(self.security) is not SecurityProfile:
            raise ValueError("security must be a SecurityProfile")
        if type(self.recipient_discovery) is not str or not self.recipient_discovery:
            raise ValueError("recipient_discovery must be a non-empty string")

    def canonical_bytes(self) -> bytes:
        """Deterministic encoding; every consensus field is included."""
        p = self.proof_profile
        s = self.security
        return frame(
            LAUNCH_PARAMETERS_TAG,
            [
                self.mode.value.encode("ascii"),
                u64(self.version),
                self.network_magic,
                self.genesis_hash,
                u64(self.block_interval_seconds),
                u64(self.max_transactions_per_block),
                u64(self.max_block_bytes),
                u64(self.finality_depth),
                u64(self.supply_cap_atoms),
                p.name.encode("ascii"),
                u64(p.ring_size),
                u64(p.tag_rows),
                u64(p.proof_bytes),
                s.name.encode("ascii"),
                s.proof_system.encode("ascii"),
                u64(1 if s.zero_knowledge_established else 0),
                u64(1 if s.transparent_setup else 0),
                u64(s.max_prover_peak_bytes),
                u64(s.max_proof_bytes),
                u64(len(s.post_quantum_assumptions)),
            ]
            + [item.encode("ascii") for item in s.post_quantum_assumptions]
            + [self.recipient_discovery.encode("ascii")],
        )

    def parameters_hash(self) -> bytes:
        """32-byte digest that a reviewer signs. Any field change changes it."""
        return shake_frame(
            LAUNCH_PARAMETERS_HASH_TAG,
            self.canonical_bytes(),
            output_length=PARAMETERS_HASH_BYTES,
        )


def with_mode(parameters: LaunchParameters, mode: NetworkMode) -> LaunchParameters:
    """Return the same block retargeted at ``mode``, refusing silent weakening."""
    if type(mode) is not NetworkMode:
        raise ValueError("mode must be a NetworkMode")
    if mode is NetworkMode.MAINNET:
        if parameters.genesis_hash == PENDING_GENESIS:
            raise LaunchRefused("mainnet requires a finalised genesis")
        if not parameters.proof_profile.is_production_grade():
            raise LaunchRefused(
                "mainnet requires the full "
                f"{SMILE_RING_SIZE}-key tagged proof profile; "
                f"{parameters.proof_profile.name} is a development configuration"
            )
        if not parameters.security.zero_knowledge_established:
            raise LaunchRefused(
                "mainnet requires a security profile that establishes signer anonymity; "
                f"{parameters.security.name} does not"
            )
    return replace(parameters, mode=mode)


def finalize_genesis(parameters: LaunchParameters, genesis_hash: bytes) -> LaunchParameters:
    """Bind a generated genesis block hash; the only field set after review."""
    if type(genesis_hash) is not bytes or len(genesis_hash) != 32:
        raise ValueError("genesis hash must be exactly 32 bytes")
    if genesis_hash == PENDING_GENESIS:
        raise ValueError("genesis hash must not be the pending sentinel")
    return replace(parameters, genesis_hash=genesis_hash)


@dataclass(frozen=True)
class Attestation:
    """One reviewer's signature over the manifest payload."""

    reviewer: str
    key_fingerprint: bytes
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.reviewer) is not str or not self.reviewer:
            raise ValueError("reviewer name must be a non-empty string")
        if type(self.key_fingerprint) is not bytes or len(self.key_fingerprint) != 32:
            raise ValueError("reviewer key fingerprint must be 32 bytes")
        if type(self.signature) is not bytes or len(self.signature) != ED25519_SIGNATURE_BYTES:
            raise ValueError("reviewer signature must be 64 bytes")


@dataclass(frozen=True)
class AuditManifest:
    """Signed statement that named reviewers examined these exact parameters."""

    parameters_hash: bytes
    scopes: tuple[str, ...]
    issued_at: int
    attestations: tuple[Attestation, ...]

    def __post_init__(self) -> None:
        if type(self.parameters_hash) is not bytes or len(self.parameters_hash) != PARAMETERS_HASH_BYTES:
            raise ValueError("manifest parameters hash must be 32 bytes")
        if type(self.scopes) is not tuple or not self.scopes:
            raise ValueError("manifest scopes must be a non-empty tuple")
        if any(type(scope) is not str or not scope for scope in self.scopes):
            raise ValueError("manifest scopes must be non-empty strings")
        if type(self.issued_at) is not int or self.issued_at < 0:
            raise ValueError("manifest issue time must be a nonnegative integer")
        if type(self.attestations) is not tuple or not self.attestations:
            raise ValueError("manifest must carry at least one attestation")
        if any(type(item) is not Attestation for item in self.attestations):
            raise ValueError("manifest attestations must be Attestation records")

    def signed_payload(self) -> bytes:
        fields = [
            self.parameters_hash,
            u64(self.issued_at),
            self.scopes[0].encode("ascii"),
        ]
        fields.extend(scope.encode("ascii") for scope in self.scopes[1:])
        return frame(AUDIT_MANIFEST_TAG, fields)


@dataclass(frozen=True)
class LaunchGate:
    """The switch. ``trusted_reviewer_keys`` is the only field a launch edits."""

    parameters: LaunchParameters
    trusted_reviewer_keys: tuple[bytes, ...]
    required_scopes: frozenset[str] = REQUIRED_MAINNET_SCOPES
    minimum_reviewers: int = MINIMUM_MAINNET_REVIEWERS

    def __post_init__(self) -> None:
        if type(self.parameters) is not LaunchParameters:
            raise ValueError("gate parameters must be LaunchParameters")
        if type(self.trusted_reviewer_keys) is not tuple:
            raise ValueError("trusted reviewer keys must be a tuple")
        for key in self.trusted_reviewer_keys:
            if type(key) is not bytes or len(key) != ED25519_PUBLIC_KEY_BYTES:
                raise ValueError("each trusted reviewer key must be 32 Ed25519 bytes")
        if type(self.minimum_reviewers) is not int or self.minimum_reviewers < 1:
            raise ValueError("minimum reviewers must be a positive integer")

    @property
    def is_open(self) -> bool:
        """Whether every declared condition for mainnet holds.

        Defined as "no refusal reason", so this property and `describe_refusals()` can
        never disagree. This is a review record, not a node switch: the node does not
        read it (see the module docstring), so a True here means the *parameters* passed
        their checks, not that any network changed behaviour.
        """
        return not self.describe_refusals()

    def describe_refusals(self) -> tuple[str, ...]:
        """Everything currently keeping the gate shut, in operator language."""
        reasons: list[str] = []
        if self.parameters.mode is not NetworkMode.MAINNET:
            reasons.append("parameters are not for mainnet mode")
        if not self.trusted_reviewer_keys:
            reasons.append("no independent reviewer public key is trusted")
        elif len(self.trusted_reviewer_keys) < self.minimum_reviewers:
            reasons.append(
                f"fewer than {self.minimum_reviewers} independent reviewer keys are trusted"
            )
        if self.parameters.genesis_hash == PENDING_GENESIS:
            reasons.append("genesis is not finalised")
        if not self.parameters.proof_profile.is_production_grade():
            reasons.append(
                f"proof profile {self.parameters.proof_profile.name!r} is a development "
                f"configuration, not the {SMILE_RING_SIZE}-key tagged profile"
            )
        if not self.parameters.security.zero_knowledge_established:
            reasons.append(
                "signer anonymity is not established for the ring signature "
                f"({self.parameters.security.name})"
            )
        if not self.parameters.security.transparent_setup:
            reasons.append("proof system requires a trusted setup")
        if not self.parameters.security.post_quantum_assumptions:
            reasons.append("no post-quantum assumptions are declared")
        if self.parameters.security.max_prover_peak_bytes > MAINNET_DEVICE_BUDGET_BYTES:
            reasons.append(
                "declared prover peak "
                f"({self.parameters.security.max_prover_peak_bytes} B) exceeds the "
                f"device budget ({MAINNET_DEVICE_BUDGET_BYTES} B)"
            )
        if self.parameters.security.max_proof_bytes > MAX_PROOF_BYTES:
            reasons.append(
                "declared proof size "
                f"({self.parameters.security.max_proof_bytes} B) exceeds the relay cap "
                f"({MAX_PROOF_BYTES} B)"
            )
        if self.parameters.recipient_discovery not in MAINNET_DISCOVERY_VALUES:
            reasons.append(
                "recipient discovery construction is not one of the allowed values: "
                + ", ".join(sorted(MAINNET_DISCOVERY_VALUES))
            )
        return tuple(reasons)


def open_launch_gate(gate: LaunchGate, manifest: AuditManifest) -> LaunchParameters:
    """Return the reviewed parameters only when every gate condition holds.

    Raises :class:`LaunchRefused` with a specific reason otherwise. This is the only
    function that returns the reviewed parameter block; it is not consulted by any node
    (see the module docstring).
    """
    if type(gate) is not LaunchGate or type(manifest) is not AuditManifest:
        raise ValueError("gate and manifest must use the canonical types")
    reasons = list(gate.describe_refusals())
    if reasons:
        raise LaunchRefused("; ".join(reasons))

    if manifest.parameters_hash != gate.parameters.parameters_hash():
        raise LaunchRefused("manifest covers different parameters than the gate")

    missing = gate.required_scopes.difference(manifest.scopes)
    if missing:
        raise LaunchRefused(
            "manifest is missing required review scopes: " + ", ".join(sorted(missing))
        )

    verified: set[bytes] = set()
    payload = manifest.signed_payload()
    for attestation in manifest.attestations:
        key = _match_trusted_key(attestation, gate.trusted_reviewer_keys)
        if key is None:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(
                attestation.signature, payload
            )
        except (InvalidSignature, ValueError):
            continue
        verified.add(attestation.key_fingerprint)

    if len(verified) < gate.minimum_reviewers:
        raise LaunchRefused(
            "fewer than "
            f"{gate.minimum_reviewers} distinct trusted reviewers signed these parameters"
        )
    return gate.parameters


def _match_trusted_key(
    attestation: Attestation, trusted_keys: tuple[bytes, ...]
) -> bytes | None:
    for key in trusted_keys:
        if sha256(key).digest() == attestation.key_fingerprint:
            return key
    return None


# ---------------------------------------------------------------------------
# The shipped configurations.
# ---------------------------------------------------------------------------

RESEARCH_PARAMETERS = LaunchParameters(
    mode=NetworkMode.RESEARCH,
    version=BLOCK_PROTOCOL_VERSION,
    network_magic=TESTNET_NETWORK_MAGIC,
    genesis_hash=PENDING_GENESIS,
    block_interval_seconds=BLOCK_INTERVAL_SECONDS,
    max_transactions_per_block=MAX_TRANSACTIONS_PER_BLOCK,
    max_block_bytes=MAX_BLOCK_BYTES,
    finality_depth=FINALITY_DEPTH,
    supply_cap_atoms=SUPPLY_CAP_ATOMS,
    proof_profile=SMILE_PROOF_PROFILE,
    security=CANDIDATE_B_PROTOTYPE_SECURITY,
    recipient_discovery=UNRESOLVED_DISCOVERY,
)

TESTNET_PARAMETERS = replace(
    RESEARCH_PARAMETERS,
    mode=NetworkMode.TESTNET,
    recipient_discovery=PQ_STEALTH_ADDRESS_V1,
)

MAINNET_PARAMETERS = replace(
    RESEARCH_PARAMETERS,
    mode=NetworkMode.MAINNET,
    network_magic=MAINNET_NETWORK_MAGIC,
    genesis_hash=PENDING_GENESIS,  # must be finalised from a real genesis block
    security=MAINNET_SECURITY,
    recipient_discovery=UNRESOLVED_DISCOVERY,
)

#: ---------------------------------------------------------------------------
#: THE ONE SWITCH.
#:
#: Mainnet is locked because this tuple is empty. To open it, a reviewed commit
#: must (a) add the independent reviewers' Ed25519 public keys here, (b) finalise
#: the genesis in MAINNET_PARAMETERS, and (c) set an allowed recipient-discovery
#: value. Then supply their signed AuditManifest over MAINNET_PARAMETERS'
#: parameters_hash(). No other code change is required, and no flag can bypass it.
#:
#: Opening it does not switch the node: `radix_testnet` does not read this module
#: (see the module docstring). It makes the reviewed parameter block a checkable
#: record; the node wiring is a separate, outstanding change.
#: ---------------------------------------------------------------------------
MAINNET_SWITCH = LaunchGate(
    parameters=MAINNET_PARAMETERS,
    trusted_reviewer_keys=(),
)

#: The network a node starts in. Research until a human opens the switch above.
DEFAULT_GATE = LaunchGate(
    parameters=RESEARCH_PARAMETERS,
    trusted_reviewer_keys=(),
)
