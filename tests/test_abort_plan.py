"""X-4: the abort plan and its drill result must agree with each other and stay honest.

The point of `docs/ABORT-PLAN.md` is that a reader can tell a rehearsal from an intention. That
only holds if the prose cannot drift from the evidence: if the result JSON is regenerated with a new
genesis, a scenario disappears, a timing changes, or the "UNREHEARSED" list is quietly shortened,
this test fails rather than letting the document keep quoting yesterday's numbers.

What this test does NOT do: it does not run the drill (that launches node subprocesses and takes
about 40 s, and `python scripts/abort_drill.py` is how a human runs it), and it cannot check that
the measured numbers are still what the software does today. It checks that the document and the
recorded evidence are the same claim.
"""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PLAN_DOC = ROOT / "docs" / "ABORT-PLAN.md"
DRILL = ROOT / "scripts" / "abort_drill.py"
RESULT = ROOT / "experiments" / "x4-results" / "abort-drill.json"
REPEAT = ROOT / "experiments" / "x4-results" / "abort-drill-rep2.json"
GENESIS_DOC = ROOT / "docs" / "GENESIS-HASH.md"


def load_result(path: pathlib.Path = RESULT) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def published_genesis() -> str:
    """The hash in the publication's machine-readable record, independent of the drill's copy."""
    import re

    text = GENESIS_DOC.read_text(encoding="utf-8")
    match = re.search(r'"genesis_hash": "([0-9a-f]{64})",\s*\n\s*"genesis_version"', text)
    assert match, "docs/GENESIS-HASH.md has no current genesis hash to compare against"
    return match.group(1)


# --------------------------------------------------------------------------- the plan
def test_the_plan_exists_and_admits_the_stagenet_clause_is_unmet():
    assert DRILL.exists(), "the executable rehearsal X-4 claims is missing"
    # Normalise whitespace: the prose wraps, and a claim split across two lines is still the
    # claim. The check is about what the document says, not how it is wrapped.
    text = " ".join(PLAN_DOC.read_text(encoding="utf-8").split())
    assert "X-4 is not done" in text, (
        "ABORT-PLAN.md must say plainly that the done-when (a stagenet rehearsal) is not met; a "
        "reader must not mistake the local drill for a stagenet run"
    )
    assert "there is no stagenet" in text.lower()
    assert "REHEARSED" in text and "UNREHEARSED" in text, (
        "the plan must label every step REHEARSED or UNREHEARSED; that distinction is the point"
    )


def test_the_plan_names_the_four_failure_classes_and_the_decision_test():
    text = PLAN_DOC.read_text(encoding="utf-8")
    for required in (
        "Wrong genesis hash from a bug",
        "Genesis differs between operators",
        "Consensus defect in the first N blocks",
        "Chain fork at block 1",
    ):
        assert required in text, f"the plan no longer names the failure class {required!r}"
    # The rule that separates stop-and-fix from a new genesis, and the one action it forbids.
    assert "STOP-AND-FIX" in text and "NEW GENESIS" in text
    assert "protocol version" in text and "header field 0" in text, (
        "the decision test must be stated in terms of block-hash inputs, not severity"
    )
    assert "editing `docs/GENESIS-HASH.md` to match a node" in text, (
        "the plan must forbid editing the published network identity to match a wrong node"
    )


def test_the_plan_quotes_the_recorded_totals():
    """Every measured total says how long recovery took; the drill JSON is the source of those."""
    text = PLAN_DOC.read_text(encoding="utf-8")
    result = load_result()
    totals = {
        scenario["id"]: scenario["totals_seconds"]
        for scenario in result["scenarios"]
        if scenario["totals_seconds"]
    }
    assert totals, "the drill recorded no scenario totals"
    for scenario_id, fields in totals.items():
        for field, seconds in fields.items():
            formatted = f"{seconds:.2f}"
            assert formatted in text, (
                f"ABORT-PLAN.md does not quote the {field}={formatted}s measured for "
                f"{scenario_id}; the document has drifted from its evidence"
            )


# --------------------------------------------------------------------------- the drill's record
def test_the_drill_result_is_a_complete_record():
    result = load_result()
    assert result["record"] == "x4-abort-drill"
    assert result["plan"] == "X-4"
    assert result["published_genesis"] == published_genesis(), (
        "the drill was run against a genesis that is not the published one, so its numbers are "
        "not evidence about this network"
    )
    expected_scenarios = {
        "baseline",
        "wrong-genesis-fresh",
        "wrong-genesis-persisted",
        "rollback-restore",
        "early-ledger-damage",
        "regenesis-tooling",
        "operator-genesis-mismatch",
    }
    assert {scenario["id"] for scenario in result["scenarios"]} == expected_scenarios
    for scenario in result["scenarios"]:
        assert scenario["steps"], f"{scenario['id']} records no steps"
        for step in scenario["steps"]:
            assert isinstance(step["seconds"], (int, float)) and step["seconds"] >= 0
            assert step["verdict"], f"{step['id']} has no recorded outcome"
            assert step["action"], f"{step['id']} has no action description"


def test_the_drill_found_what_the_plan_says_it_found():
    """The six corrections are load-bearing; a shortened findings list is a softened plan."""
    result = load_result()
    findings = "\n".join(result["findings"])
    assert len(result["findings"]) >= 6, (
        "the drill's findings shrank; the plan's 'what the rehearsal changed' section quotes six"
    )
    for expected in (
        "wallet",  # a refused first start still wrote a wallet
        "ENVIRONMENT-SENSITIVE",  # preflight depends on the environment
        "chain_tool.py check` PASSES a wrong-genesis chain",  # integrity is not identity
        "backup",  # a wrong chain can be backed up, and it is evidence only
        "preflight PASSES a damaged ledger",  # identity is not integrity
        "--force",  # force maps to discarding a different ledger
    ):
        assert expected in findings, f"the recorded findings no longer include {expected!r}"


def test_the_unrehearsed_list_cannot_be_quietly_shortened():
    result = load_result()
    items = result["unrehearsed"]
    assert len(items) >= 9
    joined = "\n".join(f"{item['item']}\n{item['why_not']}\n{item['what_it_would_need']}" for item in items)
    for required in (
        "multi-operator",
        "announcement",
        "exchange",
        "real value",
        "stagenet",
        "consensus defect",
        "systemd",
        "detection time",
        "finality",
    ):
        assert required.lower() in joined.lower(), (
            f"the unrehearsed list no longer covers {required!r}; X-4's boundary must stay visible"
        )
    text = PLAN_DOC.read_text(encoding="utf-8")
    section = text.split("## 7. What was NOT rehearsed", 1)[1].split("## 8.", 1)[0]
    numbered_rows = [
        line for line in section.splitlines() if line.startswith("| ") and line[2:4].strip().isdigit()
    ]
    assert len(numbered_rows) == len(items), (
        f"the plan's section 7 has {len(numbered_rows)} unrehearsed rows and the drill recorded "
        f"{len(items)}; the boundary list must not be shortened in one place only"
    )


def test_two_runs_agree_that_this_is_repeatable():
    canonical = load_result()
    repeat = load_result(REPEAT)
    assert {scenario["id"] for scenario in canonical["scenarios"]} == {
        scenario["id"] for scenario in repeat["scenarios"]
    }
    def steps(doc):
        return {step["id"] for scenario in doc["scenarios"] for step in scenario["steps"]}
    assert steps(canonical) == steps(repeat), (
        "the two recorded runs exercised different steps, so the repeatability claim in the plan "
        "does not hold"
    )
    assert any(scenario["totals_seconds"] for scenario in repeat["scenarios"])
