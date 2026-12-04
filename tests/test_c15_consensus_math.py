"""C-15: an independent implementation of the consensus arithmetic.

`tools/spec/consensus_math.mjs` re-derives emission, the miner/treasury split, block work, median time past and the
LWMA difficulty rule with both D13 guards, in JavaScript with BigInt, and agrees with every committed vector on 46/46
checks.

These tests pin the agreement, prove the checker can fail (tampered emission value, tampered next-target), and prove it
refuses to run rather than passing vacuously.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "spec" / "consensus_math.mjs"
VECTORS = REPO / "docs" / "vectors" / "consensus-v1.json"


def node_binary() -> str:
    found = shutil.which("node")
    if found is None:
        pytest.skip(
            "node is not on PATH, so the third implementation of the consensus arithmetic cannot run. "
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
        timeout=180,
        cwd=str(REPO),
    )


def test_the_third_implementation_agrees_with_every_consensus_arithmetic_vector():
    completed = run_script()
    assert completed.returncode == 0, completed.stderr[-4000:]
    assert "46/46" in completed.stdout, completed.stdout


def test_it_reports_its_coverage_by_kind():
    completed = run_script("--json")
    assert completed.returncode == 0, completed.stderr[-4000:]
    report = json.loads(completed.stdout)
    assert set(report["kinds"]) == {
        "difficulty",
        "emission",
        "guard",
        "median",
        "reward",
        "rounding",
        "work",
    }
    assert report["checks"] == 46
    assert report["failed"] == 0


def test_a_tampered_emission_vector_fails(tmp_path):
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["emission"][0]["atoms"] += 1
    tampered = tmp_path / "tampered-emission.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered))
    assert completed.returncode == 1, "a tampered emission value was accepted"
    assert "emission" in completed.stderr


def test_a_tampered_next_target_fails(tmp_path):
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["difficulty"][0]["next_target"] += 1
    tampered = tmp_path / "tampered-target.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered))
    assert completed.returncode == 1, "a tampered difficulty target was accepted"


def test_a_missing_section_cannot_run_meaningfully(tmp_path):
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    del vectors["difficulty_guards"]
    incomplete = tmp_path / "incomplete.json"
    incomplete.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(incomplete))
    assert completed.returncode == 2
    assert "could not run meaningfully" in completed.stderr


def test_an_empty_vector_file_cannot_run_meaningfully(tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")

    completed = run_script("--vectors", str(empty))
    assert completed.returncode == 2
    assert "could not run meaningfully" in completed.stderr
