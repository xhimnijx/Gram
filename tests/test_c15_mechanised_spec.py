"""C-15: a third implementation of the consensus hashing layer, checked against every vector.

Python and Rust share one author and one mental model, so a differential test can agree while both are wrong about the
same rule -- that is C-15's finding, and it is why the item asks for a third implementation or a mechanised spec. This
runs `tools/spec/hash_vectors.mjs`, an independent JavaScript implementation of:

* the canonical transaction encoding and the transaction id;
* the sorted-leaf Merkle roots (leaf / node / empty domain prefixes);
* the block header bytes and the block hash;

against `docs/vectors/consensus-v1.json`. The lattice proof has no JavaScript implementation and is not claimed here;
what is checked is the layer where hashing and encoding mistakes are cheapest to make and hardest to see.

The tests skip **loudly** without `node` rather than passing silently -- a green tick that means "skipped" is the
failure mode this repository has already been bitten by.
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
    # Not zero checks: an empty run would "agree" with nothing.
    assert "15/15" in completed.stdout, completed.stdout


def test_it_really_checks_the_expected_number_of_each_kind():
    completed = run_script("--json")
    assert completed.returncode == 0, completed.stderr[-4000:]
    report = json.loads(completed.stdout)
    assert set(report["kinds"]) == {"canonical", "txid", "merkle", "block_hash"}
    assert report["checks"] == 15
    assert report["failed"] == 0


def test_a_tampered_vector_fails_the_third_implementation(tmp_path):
    """A checker that cannot fail is not a checker. Mutate one expected hash and require a disagreement."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["merkle"][0]["root"] = "00" * 32
    tampered = tmp_path / "consensus-tampered.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered))
    assert completed.returncode == 1, "the tampered vector was accepted"
    assert "disagree" in completed.stderr
    assert "merkle" in completed.stderr


def test_the_header_encoder_refuses_a_field_it_cannot_represent(tmp_path):
    """JavaScript numbers are exact only to 2^53; a header field above that must be refused, not rounded."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    vectors["header"][0]["fields"]["nonce"] = 2**60
    tampered = tmp_path / "consensus-big-nonce.json"
    tampered.write_text(json.dumps(vectors), encoding="utf-8")

    completed = run_script("--vectors", str(tampered))
    assert completed.returncode != 0, "a header field above 2^53 was silently accepted"
    assert "exactly representable" in completed.stderr, completed.stderr[-2000:]
