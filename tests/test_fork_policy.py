"""X-7: the fork/emergency policy must describe this chain, not a generic process.

`docs/FORK-POLICY.md` is anchored on D13, so it quotes facts that live in several places: the block
and state version constants, the retired-version map, the activation table, the published genesis
hash and its superseded predecessor, the consensus vectors, and the measured timings of the abort
rehearsal. If any of them moves without the policy, the document becomes a lie about the chain.

These checks are deliberately literal — the same mechanism `test_consensus_spec_currency.py` uses
for the normative spec and `test_release_policy.py` uses for the release document. They do not prove
the prose is right; they pin the numbers and the refusals the prose quotes to the code and to the
other artefacts.
"""

from __future__ import annotations

import json
import pathlib
import re

from radix_testnet import chain as C
from radix_testnet import mnemonic as M
from radix_testnet import params as P
from radix_testnet import store

REPO = pathlib.Path(__file__).resolve().parent.parent
POLICY = REPO / "docs" / "FORK-POLICY.md"
ABORT_PLAN = REPO / "docs" / "ABORT-PLAN.md"
GENESIS_DOC = REPO / "docs" / "GENESIS-HASH.md"
DECISIONS = REPO / "docs" / "DECISIONS.md"
INCIDENT_RESPONSE = REPO / "docs" / "INCIDENT-RESPONSE.md"
VECTORS = REPO / "docs" / "vectors" / "consensus-v1.json"
ABORT_RESULT = REPO / "experiments" / "x4-results" / "abort-drill.json"


def policy_text() -> str:
    return POLICY.read_text(encoding="utf-8")


def flat_policy() -> str:
    """The policy with wrapping removed, so a claim split over two lines still matches."""
    return " ".join(policy_text().split())


# ------------------------------------------------------------------ published


def test_the_policy_is_published_before_genesis_and_says_so():
    text = flat_policy()
    assert "Published before genesis:** yes" in text or "Published before genesis: yes" in text
    assert "there is no launched network" in text
    assert "X-2" in text and "genesis hash" in text


def test_the_policy_distinguishes_a_hard_fork_from_a_soft_change_with_the_abort_plan_test():
    text = flat_policy()
    for required in (
        "Hard fork",
        "Soft change",
        "block hash commits to",
        "STOP-AND-FIX",
        "NEW GENESIS",
        "ABORT-PLAN.md",
        "header field 0",
    ):
        assert required in text, f"docs/FORK-POLICY.md no longer states {required!r}"
    # The test is the abort plan's, not a second definition invented here.
    assert "The authoritative test" in text
    abort = " ".join(ABORT_PLAN.read_text(encoding="utf-8").split())
    assert "Does the fix change any input that a block hash commits to" in abort


def test_the_policy_limits_standing_authority_to_halt_and_contain():
    text = flat_policy()
    assert "HALT and CONTAIN only" in text
    assert "re-genesis" in text.lower()
    assert "owner decision" in text or "owner, in writing" in text
    assert "covered by it" in text
    incident = " ".join(INCIDENT_RESPONSE.read_text(encoding="utf-8").split())
    assert "halt mining, stop any node, rotate the RPC token, rotate a node key" in incident
    assert "Re-genesis and declaring other operators' chains invalid" in text


# ------------------------------------------------------- the code the policy quotes


def test_the_policy_quotes_the_version_axes_the_code_has():
    text = policy_text()
    assert C.PROTOCOL_VERSION == 3
    assert C.MIN_PROTOCOL_VERSION == 3
    assert "`PROTOCOL_VERSION` **1 → 2 → 3**" in text
    assert "`MIN_PROTOCOL_VERSION` 3" in text
    assert C.RETIRED_PROTOCOL_VERSIONS, "the retired-version map is gone"
    assert set(C.RETIRED_PROTOCOL_VERSIONS) == {1, 2}
    assert "`RETIRED_PROTOCOL_VERSIONS` names **1**" in text
    assert "`RETIRED_PROTOCOL_VERSIONS` names **2**" in text
    assert store.STATE_VERSION == 10
    assert "`STATE_VERSION` 9 → 10" in text
    assert P.GENESIS_VERSION == "v1"
    assert "`GENESIS_VERSION`" in text
    assert M.DERIVATION_VERSION == "v1"


def test_the_policy_quotes_the_only_activation_the_chain_has():
    text = flat_policy()
    assert C.ACTIVATIONS == {C.STEALTH_OUTPUT_FEATURE: 1}
    assert C.STEALTH_OUTPUT_FEATURE == "stealth-output"
    assert "`stealth-output` at height 1" in text
    assert "height-gated feature table" in text
    # No scheduled future activation exists; if one is added, the policy's "no activation on a
    # running network" claim must be revisited in the same change.
    assert all(height <= 1 for height in C.ACTIVATIONS.values()), (
        "a future activation height was added; docs/FORK-POLICY.md §3 says none exists"
    )


def test_the_policy_names_the_refusal_and_verification_tooling_that_exists():
    for relative in (
        "scripts/genesis.py",
        "scripts/verify_genesis.py",
        "experiments/consensus_vectors.py",
        "experiments/lwma_reference.py",
        "experiments/lwma_differential.py",
    ):
        assert (REPO / relative).is_file(), f"the policy names {relative}, which is missing"
        assert relative in policy_text(), f"the policy no longer names {relative}"
    assert "check_version" in (REPO / "radix_testnet" / "chain.py").read_text(encoding="utf-8")
    assert "`check_version`" in policy_text()
    assert "_migrate_v9_to_v10" not in policy_text()  # that is the release doc's wording, not this


def test_the_policy_says_there_is_no_on_chain_signalling_or_governance_body():
    text = flat_policy()
    for required in (
        "No on-chain signalling",
        "No formal governance body",
        "No launched network",
        "No operator communication channel",
        "No undo journal",
    ):
        assert required in text, f"docs/FORK-POLICY.md no longer says {required!r}"
    chain_source = (REPO / "radix_testnet" / "chain.py").read_text(encoding="utf-8").lower()
    for absent in ("versionbits", "version_bits", "bip9", "signalling"):
        assert absent not in chain_source, (
            f"chain.py now contains {absent!r}; the policy's 'no on-chain signalling' claim and "
            "its model of activation must be revisited"
        )


# ------------------------------------------------------------- the D13 evidence


def _genesis_evidence() -> tuple[str, str]:
    """(current hash, the D13-superseded hash), read from the publication's own text."""
    text = GENESIS_DOC.read_text(encoding="utf-8")
    current = re.search(r'"genesis_hash": "([0-9a-f]{64})",\s*\n\s*"genesis_version"', text)
    assert current, "docs/GENESIS-HASH.md has no machine-readable current genesis hash"
    superseded = re.search(
        r"\| `([0-9a-f]{64})` \| 1 \|[^|]*\|[^|]*\| D13:[^|]*\| 2026-12-02 \|", text
    )
    assert superseded, "docs/GENESIS-HASH.md no longer records the D13-superseded genesis hash"
    return current.group(1), superseded.group(1)


def test_the_policy_records_the_genesis_change_with_both_hashes():
    current, superseded = _genesis_evidence()
    text = policy_text()
    assert current in text, "the current published genesis hash is not in the fork policy"
    assert superseded in text, "the D13-superseded genesis hash is not in the fork policy"
    assert "2026-12-02" in text
    assert "superseded" in text.lower()
    # The publication keeps the old hash; the policy must not imply the record was edited.
    assert "not** edited to match a node" in text or "not edited to match a node" in text or (
        "was **not** edited" in text
    )


def test_the_policy_quotes_the_consensus_vectors_that_were_regenerated():
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    assert vectors["constants"]["protocol_version"] == C.PROTOCOL_VERSION == 3
    assert "difficulty_guards" in vectors, "the D13 vector section disappeared"
    text = flat_policy()
    assert "difficulty_guards" in text
    assert "regenerated" in text.lower()
    assert "9,201 histories" in text


def test_d13_is_still_recorded_as_awaiting_the_owners_signature():
    decisions = " ".join(DECISIONS.read_text(encoding="utf-8").split())
    assert "owner's signature is still required" in decisions, (
        "D13's ratification status changed; update docs/FORK-POLICY.md §4/§6.2, which quotes it"
    )
    text = flat_policy()
    assert "owner's signature on D13 is still outstanding" in text
    assert "**the owner's signature on D13 is still outstanding**" in text


# --------------------------------------------------- the measured emergency timings


def test_the_policy_quotes_the_measured_abort_rehearsal_timings():
    abort = ABORT_PLAN.read_text(encoding="utf-8")
    result = json.loads(ABORT_RESULT.read_text(encoding="utf-8"))
    recorded = {
        f"{seconds:.2f}"
        for scenario in result["scenarios"]
        for seconds in (scenario.get("totals_seconds") or {}).values()
    }
    text = policy_text()
    # Derive the expected seconds from the DRILL, not from a literal. A hard-coded set lets the
    # measurement move while the test stays green, which is how this drifted before.
    assert recorded, "the drill recorded no scenario totals"
    for seconds in sorted(recorded):
        assert seconds in text, f"docs/FORK-POLICY.md no longer quotes the measured {seconds}s"
        assert seconds in abort, f"docs/ABORT-PLAN.md no longer quotes the measured {seconds}s"


def test_the_policy_says_detection_time_is_not_measured():
    text = flat_policy()
    assert "detection time is not measured or bounded" in text
    assert "no monitoring" in text.lower() or "O-4" in text


def test_the_policy_is_explicit_about_what_d13_did_not_exercise():
    text = flat_policy()
    assert "NOT EXERCISED" in text
    for required in (
        "no operators",
        "value-reconciliation",
        "second maintainer",
        "D2",
    ):
        assert required in text, f"the policy no longer admits {required!r}"
    review = (REPO / "docs" / "LWMA-REVIEW.md").read_text(encoding="utf-8")
    assert "D2" in review and "OPEN" in review
    assert "105.0x" in review
