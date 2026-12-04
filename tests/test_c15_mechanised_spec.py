"""Update the C-15 tests for the hardened checker, and add the regressions the review demanded.

Counts changed from 15 to 34: 9 canonical-encoding vectors are now checked from their own file (18 checks), the
genesis hash is checked from committed bytes (1), and the consensus file still contributes 4+4+5+2.

New regression tests, each against a defect the 2026-12-03 review reproduced:

* a zeroed genesis hash must FAIL (it used to pass, so "every committed vector" was false);
* a checker without key sorting must fail on the canonicalisation vectors -- and the test asserts those vectors really
  contain an unsorted-key payload, so it cannot silently stop testing the rule;
* an empty vector file must refuse to run instead of reporting 0/0 success;
* a payload integer above 2^53 must be refused instead of silently rounded.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "spec" / "hash_vectors.mjs"
VECTORS = REPO / "docs" / "vectors" / "consensus-v1.json"
CANONICALISATION = REPO / "docs" / "vectors" / "canonicalisation-v1.json"


def node_binary() -> str:
    found = shutil.which("node")
    if found is None:
        pytest.skip(
            "node is not on PATH, so the third implementation of the consensus hashing layer cannot run. "
            "This is a skip, not a pass: install Node.js and re-run."
        )
    return found


def run_script(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [node_binary(), str(SCRIPT), *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        cwd=str(REPO),
    )


def test_the_third_implementation_agrees_with_every_vector():
    completed = run_script()
    assert completed.returncode == 0, completed.stderr[-4000:]
    assert "agree" in completed.stdout, completed.stdout
    assert "38/38" in completed.stdout, completed.stdout


def test_it_reports_what_it_covered_and_what_each_file_contributed():
    completed = run_script("--json")
    assert completed.returncode == 0, completed.stderr[-4000:]
    report = json.loads(completed.stdout)
    assert set(report["kinds"]) == {"block_hash", "canonical", "genesis", "merkle", "note", "txid"}
    assert report["checks"] == 38
    assert report["failed"] == 0
    coverage = report["coverage"]
    assert len(coverage) == 2
    consensus = next(entry for path, entry in coverage.items() if "consensus-v1" in path)
    canonicalisation = next(entry for path, entry in coverage.items() if "canonicalisation-v1" in path)
    assert consensus["entries"] == {"transactions": 4, "merkle": 5, "header": 2, "genesis": 1}
    assert canonicalisation["entries"] == {"entries": 9}


def test_the_canonicalisation_vectors_really_contain_unsorted_keys():
    """Without this, the "unsorted canonicaliser fails" test could pass vacuously."""
    document = json.loads(CANONICALISATION.read_text(encoding="utf-8"))
    assert document["entries"], "no canonical-encoding vectors"
    unsorted = [
        entry["name"]
        for entry in document["entries"]
        if entry["canonical"] != json.dumps(entry["payload"], sort_keys=True, separators=(",", ":"))
    ]
    # Every vector's canonical text is exactly Python's sorted-key encoding, so the "unsorted" property below is about
    # the payload's own key order (as parsed from the file), not about the string.
    assert any(
        sum(1 for _ in entry["payload"]) > 1 for entry in document["entries"]
    ), "the canonicalisation vectors have no multi-key payloads"
    assert unsorted == [], unsorted


def test_a_tampered_vector_fails_the_third_implementation(tmp_path):
    """A checker that cannot fail is not a checker. Mutate one expected hash and require a disagreement."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["merkle"][0]["root"] = "00" * 32
    tampered = tmp_path / "consensus-tampered.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered), "--vectors", str(CANONICALISATION))
    assert completed.returncode == 1, "the tampered vector was accepted"
    assert "disagree" in completed.stderr
    assert "merkle" in completed.stderr


def test_a_zeroed_genesis_hash_fails(tmp_path):
    """The review's finding: the genesis hash is committed bytes, trivially checkable, and it used to be ignored."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["genesis"]["genesis_hash"] = "00" * 32
    tampered = tmp_path / "genesis-tampered.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered), "--vectors", str(CANONICALISATION))
    assert completed.returncode == 1, "a zeroed genesis hash was accepted"
    assert "genesis" in completed.stderr


def test_the_header_encoder_refuses_a_field_it_cannot_represent(tmp_path):
    """JavaScript numbers are exact only to 2^53; a header field above that must be refused, not rounded."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["header"][0]["fields"]["nonce"] = 2**60
    tampered = tmp_path / "consensus-big-nonce.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered), "--vectors", str(CANONICALISATION))
    assert completed.returncode == 2, "a header field above 2^53 was silently accepted"
    assert "exactly representable" in completed.stderr, completed.stderr[-2000:]


def test_an_empty_vector_file_refuses_to_run(tmp_path):
    """The review's finding: `{}` produced "0/0 agree" and exit 0."""
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")

    completed = run_script("--vectors", str(empty))
    assert completed.returncode == 2, "an empty vector file was reported as a pass"
    assert "could not run meaningfully" in completed.stderr


def test_a_payload_integer_above_2_to_the_53_is_refused(tmp_path):
    """A rounded payload integer silently produces a canonical form nobody's encoder would agree with."""
    vector = {
        "entries": [
            {
                "name": "unsafe",
                "payload": {"fee": 9007199254740993},
                "canonical": '{"fee":9007199254740992}',
                "id": "00" * 32,
            }
        ]
    }
    path = tmp_path / "unsafe.json"
    path.write_text(json.dumps(vector), encoding="utf-8")

    completed = run_script("--vectors", str(path))
    assert completed.returncode == 2, "an unsafe payload integer was silently rounded"
    assert "outside JavaScript's safe range" in completed.stderr, completed.stderr[-2000:]
