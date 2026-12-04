"""C-17: pin the scaled-analogue automorphism result, without needing Sage to re-run it.

`experiments/c17_isometry_analogue.py` runs Sage's Plesken-Souvignier enumeration on small q-ary kernel lattices with
the real ring structure. The committed artifact is what this test checks: every instance's automorphism-group order,
the comparison with the order-2n rotation, and the explicit statement of what was *not* computed. It cannot re-run the
enumeration (Sage lives in the estimator environment), but it can stop the artifact from drifting into a claim it does
not support.
"""

from __future__ import annotations

import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
ARTIFACT = REPO / "experiments" / "c17-isometry-analogue" / "results.json"


def load() -> dict:
    assert ARTIFACT.exists(), "the C-17 analogue artifact is missing; re-run experiments/c17_isometry_analogue.py"
    return json.loads(ARTIFACT.read_text(encoding="utf-8"))


def test_every_computed_instance_matches_the_rotation_group():
    data = load()
    instances = data["instances"]
    assert len(instances) >= 9, instances
    for entry in instances:
        assert entry["aut_order"] == entry["rotation_order_in_ambient"] == 2 * entry["n"], entry
        # Equality, not order comparison: the rotation is an automorphism and every generator is a power of it.
        assert entry["rotation_orthogonal"] is True, entry
        assert entry["rotation_in_group"] is True, entry
        assert entry["generators_are_rotations"] is True, entry
        assert entry["aut_is_exactly_rotation"] is True, entry


def test_the_artifact_states_what_was_not_computed():
    data = load()
    # The n=16 cases did not finish; the artifact must say so rather than imply completeness.
    assert "dimension 48" in data["not_computed"]
    assert "not evidence either way" in data["not_computed"]
    # And the result must be scoped to "supports, not proves".
    assert "support" in data["result"].lower()
    assert "not" in data["result"].lower()
