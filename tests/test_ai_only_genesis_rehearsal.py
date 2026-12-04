"""Tests for the AI-only genesis ceremony rehearsal (`experiments/ai_only/genesis_ceremony.py`).

AI role-play experiment — not a real multi-party ceremony, no security guarantee.

What these tests pin, and why:

* the **happy path**: three simulated contributions, commit-reveal, a launch-parameter candidate,
  and every RESULT check PASS;
* **reproducibility**: the same inputs give the same bytes in one process and in a separate
  interpreter, all six reveal orders give one candidate hash and one transcript digest, and the
  candidate block re-derives from its published allocation with no seed;
* **the repo's own genesis hash**: the rehearsal's conformity path derives the documented current
  testnet genesis from the published record and must equal the fixed value below. That is what ties
  the rehearsal to the repository's real genesis rules rather than to values invented here;
* **the failure modes**: absent/aborting party → exit 3, duplicate contribution → exit 4,
  commitment/reveal mismatch → exit 5, checked both through the pure functions and through the
  script's process exit code;
* **no consensus wiring**: the script imports only the Python standard library.

The fixed rehearsal constants are deliberately brittle: changing the ceremony combination rule, the
rehearsal contributions, the documented protocol version or the genesis rules is a network-identity
change and must update these pins on purpose.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import itertools
import json
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO / "experiments" / "ai_only" / "genesis_ceremony.py"
RECORD = REPO / "docs" / "GENESIS-HASH.md"

#: The current testnet genesis hash, as published in `docs/GENESIS-HASH.md`. This is the repo's own
#: value, not one this experiment produced.
CURRENT_TESTNET_GENESIS = "1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98"

#: The fixed rehearsal transcript and candidate. Every one of these is a deterministic function of
#: the three public rehearsal contributions and the documented genesis rules; see the module
#: docstring for why they are pinned rather than recomputed.
REHEARSAL_GENESIS = "e9e0674114d9735cde80dcfe0ff841e368de3d1f1670fdddf6226dabb8ff2224"
REHEARSAL_TRANSCRIPT_DIGEST = "086f2a46b865da53dc1d50a7ca08ba5f2a3e9ec3dd0555393a4ffdf8b85cfb7d"
REHEARSAL_BURN_KEY_SHA256 = "83e34ce28d02df3aa45d7908d086a3b12ff13d3b6d67564c16fdc50809a1e2cf"
REHEARSAL_SEED_FINGERPRINT = "2061820153ffe2d608c0ae6860e6ad76cba7ffc1db9d71adc20a34ea7e19f77b"
REHEARSAL_COMMITMENTS = {
    "A": "64ccd0a4dbfdbefd5066a97a55dc12f6f044624989076bf42e7905ccbac0abd2",
    "B": "0e305220b8123889cec6424383b9e8f9782f5cdcfd38bfacba97b4417e047fe2",
    "C": "f6b3c897ac031ae483e9c5a87dfedb1c4d2afdb41b080e5bad9dfc4a3f2364f7",
}

LABEL = "AI role-play experiment — not a real multi-party ceremony, no security guarantee."


def _load_script():
    spec = importlib.util.spec_from_file_location("ai_only_genesis_ceremony", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def ceremony():
    return _load_script()


@pytest.fixture(scope="module")
def record(ceremony):
    return ceremony.load_record(RECORD)


@pytest.fixture(scope="module")
def parameters(ceremony, record):
    return ceremony.launch_parameters(record)


@pytest.fixture(scope="module")
def result(ceremony, record):
    return ceremony.rehearse(record)


# --------------------------------------------------------------------------- happy path
def test_every_rehearsal_check_passes(result):
    assert result["status"] == "PASS", [
        check for check in result["checks"] if not check["ok"]
    ]
    assert all(check["ok"] for check in result["checks"])
    names = {check["name"] for check in result["checks"]}
    for required in (
        "parties.three",
        "commitments.bound",
        "reveals.verified",
        "contributions.all_used",
        "reproducibility.same_inputs",
        "reproducibility.order_invariance",
        "reproducibility.from_published_allocation",
        "conformity.current_testnet",
        "conformity.candidate_is_distinct",
        "refusal.absent_party",
        "refusal.aborted_party",
        "refusal.duplicate_contribution",
        "refusal.commitment_mismatch",
    ):
        assert required in names, f"missing check {required!r}"


def test_fixed_transcript_and_candidate(result):
    transcript = result["transcript"]
    candidate = result["candidate"]
    assert transcript["label"] == LABEL
    assert transcript["parties"] == ["A", "B", "C"]
    assert transcript["commitments"] == REHEARSAL_COMMITMENTS
    assert transcript["transcript_digest"] == REHEARSAL_TRANSCRIPT_DIGEST
    assert transcript["seed_fingerprint"] == REHEARSAL_SEED_FINGERPRINT
    assert candidate["genesis_hash"] == REHEARSAL_GENESIS
    assert candidate["burn_key_sha256"] == REHEARSAL_BURN_KEY_SHA256
    assert candidate["header_bytes"] == 130
    assert candidate["header_layout"] == "versioned"
    assert len(bytes.fromhex(candidate["burn_key"])) == 2048
    assert candidate["allocation"][0]["value"] == 4000


def test_the_rehearsal_is_not_the_current_testnet_genesis(result):
    assert result["conformity"]["ok"] is True
    assert result["conformity"]["genesis_hash"] == CURRENT_TESTNET_GENESIS
    assert result["candidate"]["network_magic"] != result["conformity"]["network_magic"]
    assert (
        result["candidate"]["genesis_hash"] != result["conformity"]["genesis_hash"]
    ), "the rehearsal candidate must not be mistaken for the current testnet identity"


# --------------------------------------------------------------------------- reproducibility
def test_same_inputs_give_the_same_bytes(ceremony, record, result):
    second = ceremony.rehearse(record)
    assert second["candidate"] == result["candidate"]
    assert second["transcript"] == result["transcript"]
    assert second["status"] == "PASS"


def test_every_reveal_order_gives_one_result(ceremony, parameters, result):
    digests = set()
    hashes = set()
    for order in itertools.permutations(ceremony.PARTIES):
        run = ceremony.run_ceremony(parameters=parameters, reveal_order=order)
        assert run["transcript"]["reveal_order"] == list(order)
        digests.add(run["transcript"]["transcript_digest"])
        hashes.add(run["candidate"]["genesis_hash"])
    assert hashes == {result["candidate"]["genesis_hash"]}
    assert digests == {result["transcript"]["transcript_digest"]}


def test_candidate_re_derives_from_its_published_allocation(ceremony, parameters, result):
    allocation = [
        (bytes.fromhex(item["key"]), int(item["value"]))
        for item in result["candidate"]["allocation"]
    ]
    derived = ceremony.derive_from_allocation(allocation, parameters)
    assert derived["genesis_hash"] == result["candidate"]["genesis_hash"]
    assert derived["anchor"] == result["candidate"]["anchor"]
    assert derived["commitment"] == result["candidate"]["commitment"]


def test_every_party_contributes(ceremony, parameters, result):
    base = ceremony.default_contributions()
    assert set(base) == set(ceremony.PARTIES)
    assert all(len(contribution) == 32 for contribution in base.values())
    assert len(set(base.values())) == len(ceremony.PARTIES)
    # Combining is a function of the set of contributions, not of mapping insertion order.
    assert ceremony.combine_contributions(base) == ceremony.combine_contributions(
        dict(reversed(list(base.items())))
    )
    # Changing any one party's contribution changes the candidate.
    for party in ceremony.PARTIES:
        altered = dict(base)
        altered[party] = hashlib.sha256(b"test-alteration" + base[party]).digest()
        changed = ceremony.run_ceremony(altered, parameters=parameters)
        assert changed["candidate"]["genesis_hash"] != result["candidate"]["genesis_hash"]


# --------------------------------------------------------------------------- failure modes
def test_failure_modes_refuse_with_the_documented_codes(ceremony, parameters):
    cases = (
        ({"absent_party": "C"}, ceremony.EXIT_PARTY_ABSENT),
        ({"abort_party": "B"}, ceremony.EXIT_PARTY_ABSENT),
        ({"duplicate_party": "C"}, ceremony.EXIT_DUPLICATE_CONTRIBUTION),
        ({"tamper_party": "A"}, ceremony.EXIT_COMMITMENT_MISMATCH),
    )
    for kwargs, expected_code in cases:
        with pytest.raises(ceremony.CeremonyError) as raised:
            ceremony.run_ceremony(parameters=parameters, **kwargs)
        assert raised.value.code == expected_code, (kwargs, raised.value)
    # A ceremony missing a party by construction is the same refusal as an explicitly absent one.
    contributions = ceremony.default_contributions()
    contributions.pop("C")
    with pytest.raises(ceremony.CeremonyError) as raised:
        ceremony.run_ceremony(contributions, parameters=parameters)
    assert raised.value.code == ceremony.EXIT_PARTY_ABSENT


def test_refusal_details_name_the_failure(result):
    expected = {
        "refusal.absent_party": "party-absent",
        "refusal.aborted_party": "party-aborted",
        "refusal.duplicate_contribution": "duplicate-contribution",
        "refusal.commitment_mismatch": "commitment-mismatch",
    }
    for name, reason in expected.items():
        refusal = result["refusals"][name]
        assert refusal["ok"] is True
        assert reason in refusal["detail"]


# --------------------------------------------------------------------------- the script itself
def _run_script(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        env=env,
    )


def test_script_happy_path_exits_zero_and_self_replays():
    completed = _run_script()
    assert completed.returncode == 0, completed.stdout + completed.stderr
    output = completed.stdout
    assert LABEL in output
    assert "RESULT overall=PASS" in output
    assert f"RESULT candidate.genesis_hash={REHEARSAL_GENESIS}" in output
    assert f"RESULT current_testnet.genesis_hash={CURRENT_TESTNET_GENESIS}" in output
    assert "RESULT reproducibility.cross_process=PASS" in output
    assert "RESULT failure.absent_party_exit_code=PASS" in output
    assert "RESULT failure.duplicate_contribution_exit_code=PASS" in output
    assert "CURRENT TESTNET GENESIS" in output
    assert "LAUNCH-PARAMETER REHEARSAL CANDIDATE" in output
    assert "REHEARSAL ONLY" in output


@pytest.mark.parametrize(
    ("flags", "expected_code"),
    (
        (("--absent-party", "C"), 3),
        (("--abort-party", "B"), 3),
        (("--duplicate-contribution",), 4),
        (("--tamper-party", "A"), 5),
    ),
)
def test_script_refusals_have_their_exit_codes(flags, expected_code):
    completed = _run_script(*flags)
    assert completed.returncode == expected_code, completed.stdout + completed.stderr
    assert "CEREMONY REFUSED" in completed.stdout
    assert f"RESULT failure.exit_code={expected_code}" in completed.stdout
    assert "RESULT candidate.genesis_hash=(none" in completed.stdout


def test_script_is_standard_library_only_and_not_wired_into_consensus():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "the rehearsal must not use relative imports"
            imported.add((node.module or "").split(".")[0])
    assert imported, "the script imports nothing, which cannot be right"
    non_stdlib = imported - set(sys.stdlib_module_names) - {"__future__"}
    assert not non_stdlib, f"non-standard-library imports: {sorted(non_stdlib)}"
    for forbidden in ("radix_testnet", "radix_core", "experiments", "scripts"):
        assert forbidden not in imported, f"the rehearsal imports {forbidden}"


def test_transcript_does_not_publish_secret_material(ceremony, result):
    text = json.dumps(result["transcript"], sort_keys=True)
    for secret in ceremony.DEFAULT_PARTY_SECRETS.values():
        assert secret.decode("utf-8") not in text
    assert '"seed"' not in text
    assert '"contributions"' not in text
    assert "seed_fingerprint" in text


def test_documented_testnet_hash_is_still_the_published_one():
    """The conformity target is the repo's own record, not a value this experiment invented."""
    record = _load_script().load_record(RECORD)
    assert record["current"]["genesis_hash"] == CURRENT_TESTNET_GENESIS
    assert record["constants"]["seed_utf8"]
    text = RECORD.read_text(encoding="utf-8")
    assert CURRENT_TESTNET_GENESIS in text
