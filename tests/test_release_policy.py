"""O-10: the release policy and the release machinery must be the same claim.

`docs/RELEASING.md` is only worth writing if it describes what the repository does. This module
holds the two ends together:

* the versioning scheme is mechanically checkable — `scripts/check_release_version.py` must pass on
  the current tree and must fail on a mismatched tag;
* the gates the document lists must be the jobs that exist in `.github/workflows/`, and its claims
  about triggers, signing, the slow suite and the Android artefact must match the workflow text;
* the protocol axes the document quotes must equal the constants in the code, so a `PROTOCOL_VERSION`
  bump without a policy edit is a test failure;
* the document's honest "not implemented" section must stay honest: it names a stale smoke-test
  assertion that is still in `release.yml`, so fixing the workflow fails this test until the policy
  is corrected with it (and vice versa).

It reads files and runs a stdlib-only script; it starts no node and takes well under a second.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import tomllib

from radix_testnet import chain as C
from radix_testnet import mnemonic as M
from radix_testnet import node as N
from radix_testnet import p2p
from radix_testnet import params as P
from radix_testnet import store

REPO = pathlib.Path(__file__).resolve().parent.parent
POLICY = REPO / "docs" / "RELEASING.md"
CHECKER = REPO / "scripts" / "check_release_version.py"
CI = REPO / ".github" / "workflows" / "ci.yml"
RELEASE = REPO / ".github" / "workflows" / "release.yml"
REPRODUCIBLE = REPO / ".github" / "workflows" / "reproducible-build.yml"


def policy_text() -> str:
    return POLICY.read_text(encoding="utf-8")


def declared_version() -> str:
    with (REPO / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)["project"]["version"]


def run_checker(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CHECKER), *arguments],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
    )


# ------------------------------------------------------------- the version scheme


def test_the_version_checker_passes_on_this_tree():
    result = run_checker()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[release] OK" in result.stdout


def test_the_version_checker_accepts_a_matching_tag_and_refuses_a_mismatched_one():
    version = declared_version()
    matching = run_checker("--tag", f"v{version}")
    assert matching.returncode == 0, matching.stdout + matching.stderr
    mismatched = run_checker("--tag", "v999.0.0")
    assert mismatched.returncode == 1, "a tag that disagrees with the tree must be refused"
    assert "does not match the declared version" in mismatched.stderr


def test_the_policy_states_the_scheme_and_what_0_x_means():
    text = policy_text()
    for required in (
        "Semantic Versioning 2.0.0",
        "pre-1.0",
        "PEP 440",
        "`0.x.y`",
        "`1.0.0` is **reserved**",
        "MINOR",
        "PATCH",
        "defined by compatibility",
        "annotated tag",
        "v` + the declared version",
    ):
        assert required in text, f"docs/RELEASING.md no longer states {required!r}"


def test_the_policy_quotes_the_current_release_version_and_declaration_sites():
    version = declared_version()
    text = policy_text()
    assert f"`{version}`" in text
    for site in (
        "pyproject.toml",
        "radix_testnet/__init__.py",
        "packaging/version_info.txt",
        ".github/workflows/release.yml",
        "sbom/radix-core-",
        "Dockerfile",
        "CITATION.cff",
        "scripts/check_release_version.py",
    ):
        assert site in text, f"docs/RELEASING.md does not name the version site {site!r}"


def test_the_protocol_axes_in_the_policy_equal_the_code():
    text = policy_text()
    axes = [
        ("block protocol version", str(C.PROTOCOL_VERSION)),
        ("transaction envelope version", str(C.ENVELOPE_VERSION)),
        ("p2p wire protocol", str(p2p.PROTOCOL_VERSION)),
        ("RPC contract", str(N.RPC_VERSION)),
        ("persisted state schema", str(store.STATE_VERSION)),
        ("genesis version", P.GENESIS_VERSION),
        ("wallet derivation version", M.DERIVATION_VERSION),
    ]
    for label, value in axes:
        assert f"| {label} | `{value}` |" in text, (
            f"docs/RELEASING.md's {label!r} row does not quote the code value {value!r}"
        )


# --------------------------------------------------------- the gates that exist


def test_the_ci_jobs_the_policy_lists_actually_exist():
    ci = CI.read_text(encoding="utf-8")
    for job in (
        "python ${{ matrix.python-version }}",
        "rust (the ported prover and verifier - 69 tests)",
        "rust (archived Candidate-A harness)",
        "the Rust prover behind the testnet seam",
        "launch gate is closed",
        "sbom is current",
        "dependency audit",
        "two builds are byte-identical",
    ):
        assert job in ci, f"docs/RELEASING.md lists {job!r} but ci.yml has no such job"


def test_the_release_jobs_the_policy_lists_actually_exist():
    release = RELEASE.read_text(encoding="utf-8")
    for job in (
        "sbom and dependency audit",
        "build (${{ matrix.os }})",
        "build (wheel)",
        "build (android apk)",
        "publish release",
        "sign release assets",
    ):
        assert job in release, f"docs/RELEASING.md lists {job!r} but release.yml has no such job"


def test_the_policy_does_not_claim_the_release_runs_the_test_suite():
    release = RELEASE.read_text(encoding="utf-8")
    text = " ".join(policy_text().split())
    assert "pytest" not in release, (
        "release.yml now runs tests; the policy's 'it does not run the Python test suite' claim "
        "must be corrected"
    )
    assert "does not run the Python test suite" in text


def test_the_slow_suite_is_schedule_only_and_the_policy_says_so():
    ci = CI.read_text(encoding="utf-8")
    assert "github.event_name == 'schedule'" in ci, (
        "the slow suite is no longer schedule-gated; the release policy's claim is stale"
    )
    text = policy_text()
    assert "schedule-only" in text or "schedule only" in text
    assert "slow suite (real proofs)" in text


def test_the_reproducibility_matrix_the_policy_quotes_is_the_workflow_matrix():
    workflow = REPRODUCIBLE.read_text(encoding="utf-8")
    assert "os: [windows-latest, ubuntu-latest]" in workflow, (
        "the two-runner comparison matrix changed; docs/RELEASING.md says Windows and Linux "
        "compare and macOS does not"
    )
    text = policy_text()
    assert "fresh Windows and Linux runners" in text
    assert "macOS reproducibility is not measured" in text


def test_signing_is_optional_and_the_policy_says_so():
    release = RELEASE.read_text(encoding="utf-8")
    text = policy_text()
    assert "RELEASE_GPG_PRIVATE_KEY" in release and "COSIGN_KEYLESS" in release
    assert "unsigned" in text
    assert "Signing is optional" in text or "signing is optional" in text


def test_the_android_artefact_claim_matches_its_workflow_comment():
    release = RELEASE.read_text(encoding="utf-8")
    text = policy_text()
    assert "debug-signed" in release.lower() and "NOT reproducible" in release, (
        "the Android workflow comment changed; check the policy's Android claim"
    )
    assert "debug-signed" in text and "excluded from the reproducibility claim" in text


# ---------------------------------------------- the honest-gap section must stay honest


def test_the_smoke_test_checks_chain_identity_and_the_policy_says_so():
    """FLIPPED 2026-12-03: the stale faucet assertion was fixed, so this asserts the fixed state.

    The tripwire used to assert that `release.yml` still contained
    `assert status["faucet"]["balance"] > 0` and that the policy reported it as "currently broken at
    HEAD". That assertion became unsatisfiable after the genesis burn (a fresh node's faucet balance is
    0), so every release build failed there. The smoke test now compares the artefact's genesis hash --
    which at height 0 is the tip -- against the PUBLISHED hash in `docs/GENESIS-HASH.md`, which is a
    network-identity check and catches a binary built from a different protocol version.

    This test now pins the fixed contract, and pins that the policy describes it as working rather
    than as broken. If either regresses, this fails and says which.
    """
    release = RELEASE.read_text(encoding="utf-8")
    text = policy_text()

    # The stale assertion is gone, and the identity check is in place.
    assert 'assert status["faucet"]["balance"] > 0' not in release, (
        "the unsatisfiable faucet assertion is back in release.yml"
    )
    assert "docs/GENESIS-HASH.md" in release, (
        "the smoke test no longer reads the published genesis hash"
    )
    assert "tip" in release, "the smoke test no longer checks the tip as the chain identity"

    # The policy must not still describe it as broken.
    assert "currently broken at HEAD" not in text, (
        "docs/RELEASING.md still says the smoke test is broken at HEAD; it was fixed"
    )
    assert "genesis" in text.lower(), "the policy does not describe what the smoke test now checks"


def test_the_version_check_is_documented_as_not_yet_wired_into_the_workflow():
    release = RELEASE.read_text(encoding="utf-8")
    text = policy_text()
    assert "check_release_version.py" not in release, (
        "the version checker is wired into release.yml now; update docs/RELEASING.md §2.3/§10 "
        "which say it is not"
    )
    assert "Not yet a workflow gate" in text


def test_the_support_window_is_stated_as_best_effort_with_no_launched_network():
    text = policy_text()
    for required in (
        "There is no launched network",
        "The most recent tagged release",
        "no backport branches",
        "best-effort basis",
        "There is no time-based support window",
        "fit for purpose",
    ):
        assert required in text, f"docs/RELEASING.md no longer says {required!r}"
    assert re.search(r"Linux \(systemd\) and Docker are the only install/upgrade paths", text)


def test_the_deprecation_policy_names_the_mechanisms_the_code_has():
    text = policy_text()
    for required in (
        "deprecated",
        "Deprecation: true",
        "successor-version",
        "RETIRED_PROTOCOL_VERSIONS",
        "_migrate_v9_to_v10",
        "refuses by name",
    ):
        assert required in text, f"docs/RELEASING.md no longer describes {required!r}"
    assert C.RETIRED_PROTOCOL_VERSIONS, "the retired-version mechanism disappeared"
