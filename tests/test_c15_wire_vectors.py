"""C-15's remaining clause: an independent implementation of the wire codec.

`tools/spec/wire_vectors.mjs` re-derives, in JavaScript, the header encoding and hash, the inventory rules, the
handshake transcript, the session-key HKDF, X25519/Ed25519 checks, the AEAD nonce/AAD and the opening of every
committed frame, plus every documented rejection case. It agrees with the committed vectors on all 48 checks.

The tests here pin that agreement and prove the checker can fail: tampered vectors must be refused, a missing section
must be a "cannot run" (exit 2), and the ML-KEM gap must be reported rather than hidden.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "spec" / "wire_vectors.mjs"
VECTORS = REPO / "docs" / "vectors" / "wire-v5.json"


def node_binary() -> str:
    found = shutil.which("node")
    if found is None:
        pytest.skip(
            "node is not on PATH, so the third implementation of the wire codec cannot run. "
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


def test_the_third_implementation_agrees_with_every_wire_vector():
    completed = run_script()
    assert completed.returncode == 0, completed.stderr[-4000:]
    assert "48/48" in completed.stdout, completed.stdout
    assert "ML-KEM" in completed.stdout, "the ML-KEM gap must be reported, not hidden"


def test_it_reports_its_coverage_by_kind():
    completed = run_script("--json")
    assert completed.returncode == 0, completed.stderr[-4000:]
    report = json.loads(completed.stdout)
    expected = {
        "header",
        "header_rejection",
        "inventory",
        "inventory_rejection",
        "transcript",
        "handshake_frame",
        "x25519",
        "ed25519",
        "hkdf",
        "aead",
        "aead_frame",
        "aead_rejection",
    }
    assert set(report["kinds"]) == expected, set(report["kinds"]) ^ expected
    assert report["checks"] == 48
    assert report["failed"] == 0


def test_a_tampered_header_fails(tmp_path):
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["header"]["hash_input_hex"] = "00" * len(bytes.fromhex(vectors["header"]["hash_input_hex"]))
    tampered = tmp_path / "wire-tampered-header.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered))
    assert completed.returncode == 1, "a tampered header was accepted"
    assert "header" in completed.stderr


def test_a_tampered_frame_fails(tmp_path):
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    frame = vectors["aead"]["frames"][0]["frame_hex"]
    # Flip one ciphertext byte, keeping the frame length valid: the GCM tag must fail.
    mutated = frame[:40] + ("0" if frame[40] != "0" else "1") + frame[41:]
    vectors["aead"]["frames"][0]["frame_hex"] = mutated
    tampered = tmp_path / "wire-tampered-frame.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered))
    assert completed.returncode == 1, "a tampered frame was accepted"


def test_a_missing_section_cannot_run_meaningfully(tmp_path):
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    del vectors["inventory"]
    incomplete = tmp_path / "wire-incomplete.json"
    incomplete.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(incomplete))
    assert completed.returncode == 2
    assert "could not run meaningfully" in completed.stderr


def test_an_empty_vector_file_cannot_run_meaningfully(tmp_path):
    empty = tmp_path / "wire-empty.json"
    empty.write_text("{}", encoding="utf-8")

    completed = run_script("--vectors", str(empty))
    assert completed.returncode == 2
    assert "could not run meaningfully" in completed.stderr
