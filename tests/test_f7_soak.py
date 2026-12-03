"""F-7: the sustained-load soak -- what it declares, what it ran, and what it cannot claim.

PLAN F-7's done-when is *"a 24-hour run holds the target without degradation."* No
24-hour run can be produced inside one session, so `experiments/f7_soak.py` exists to
be run for 24 hours, and the evidence committed here is an explicitly-labelled
**shortened** run. These tests pin the two things that keep that honest:

1. **the harness can pass a 24-hour run** — a synthetic 24-hour journal with healthy
   evidence yields PASS, so the pass criteria are not rigged to be unreachable;
2. **a shortened run cannot pass** — however good it looks, a run under 86,400 seconds
   is INCOMPLETE, and the committed result file must say so, state its fraction of 24
   hours, and mark its 24-hour extrapolation as a projection.

They also pin the declared target's derivation (0.075 tx/s from the chain's own block
constants and the measured 109,022-byte envelope) and the degradation detectors.

The heavy run is not re-executed by the suite; re-run it with the command in
`docs/F7-SOAK.md` §6.
"""

from __future__ import annotations

import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "experiments"))

import f7_soak  # noqa: E402

RESULT = ROOT / "experiments" / "f7-results" / "soak-declared-shortened.json"
JOURNAL = ROOT / "experiments" / "f7-results" / "soak-declared-shortened.journal.jsonl"
DOC = ROOT / "docs" / "F7-SOAK.md"

PROOF_BYTES = 23_296
ENVELOPE_BYTES = 111_070


# ------------------------------------------------------------------ journals


def sample(
    index: int,
    *,
    spacing: float = 13.3333,
    work: float = 0.9,
    prove: float = 0.35,
    verify: float = 0.14,
    parent_rss: float = 120.0,
    proof_bytes: int = PROOF_BYTES,
    error: str | None = None,
) -> dict:
    """One journal record, in the shape `f7_soak.run_soak` writes."""
    started = index * spacing
    record = {
        "index": index,
        "scheduled_offset_seconds": started,
        "started_offset_seconds": started,
        "completed_offset_seconds": started + work,
        "tx_seconds": work,
        "prove_seconds": [prove, prove],
        "verify_seconds": [verify, verify],
        "prove_rss_mib": [24.0, 24.0],
        "verify_rss_mib": [23.0, 23.0],
        "proof_bytes": [proof_bytes, proof_bytes],
        "parent_rss_mib": parent_rss,
        "verified": [True, True],
    }
    if error:
        record["error"] = error
        record["verified"] = []
    return record


def journal(count: int, *, spacing: float = 13.3333, **kwargs) -> list[dict]:
    return [sample(index, spacing=spacing, **kwargs) for index in range(count)]


def summarise(samples: list[dict], *, run_seconds: float | None = None, requested: float = 2700.0):
    spacing = 13.3333
    if run_seconds is None:
        run_seconds = samples[-1]["completed_offset_seconds"] if samples else 0.0
    return f7_soak.summarise(
        samples,
        started_at="2026-12-03T00:00:00+00:00",
        finished_at="2026-12-03T00:00:00+00:00",
        requested_seconds=requested,
        started_monotonic=0.0,
        finished_monotonic=run_seconds,
        envelope_bytes=ENVELOPE_BYTES,
        proof_bytes_expected=PROOF_BYTES,
        warmup_seconds=1.0,
        machine={"cpu": {"Name": "test"}},
    )


# ------------------------------------------------------------- declared target


def test_the_declared_target_is_derived_from_the_chain_not_chosen_after_the_run():
    from radix_testnet import chain as C

    targets = f7_soak.derive_targets(ENVELOPE_BYTES)
    assert targets["soak_rate_tx_per_s"] == pytest.approx(9 / C.TARGET_INTERVAL)
    assert targets["soak_rate_tx_per_s"] == pytest.approx(0.075)
    assert targets["throughput_band_tx_per_s"] == [0.07, 0.15]
    assert targets["required_duration_seconds"] == 86400
    assert targets["slot_seconds"] == pytest.approx(13.3333)
    assert targets["spends_per_block_at_this_envelope"] == C.MAX_BLOCK_BYTES // ENVELOPE_BYTES == 9
    assert targets["block_capacity_rate_tx_per_s"] == pytest.approx(0.075)
    assert targets["wire_budget_bytes"] == 120_000
    assert targets["prover_peak_budget_mib"] == 1024
    # The criteria are declared in the harness, not inferred from the data.
    assert set(targets["pass_criteria"]) == {
        "duration",
        "throughput",
        "schedule",
        "errors",
        "latency_no_degradation",
        "memory_no_growth",
        "size_stability",
    }


# ------------------------------------------------------------- pass criteria


def test_a_healthy_24_hour_journal_can_actually_pass():
    """The criteria must be satisfiable, or "INCOMPLETE" would be a rigged verdict."""
    count = int(86400 / 13.3333) + 1
    samples = journal(count, spacing=86400 / (count - 1))
    result = summarise(samples, run_seconds=86400.0, requested=86400)
    assert result["verdict"] == "PASS", result["verdict_text"]
    assert result["criteria"]["duration"]["passed"] is True
    assert result["criteria"]["throughput"]["passed"] is True
    assert result["projection"]["is_projection"] is True


def test_a_shortened_run_is_incomplete_even_when_every_metric_is_perfect():
    """The point of the whole exercise: ten perfect minutes is not a passed 24-hour run."""
    samples = journal(45)  # 45 x 13.333 s = 600 s
    result = summarise(samples, run_seconds=samples[-1]["completed_offset_seconds"], requested=600)
    assert result["verdict"] == "INCOMPLETE_SHORTENED"
    assert result["criteria"]["duration"]["passed"] is False
    run_seconds = samples[-1]["completed_offset_seconds"]
    assert result["run"]["fraction_of_24h"] == pytest.approx(run_seconds / 86400, rel=0.01)
    assert result["run"]["fraction_of_24h"] < 0.01
    assert "INCOMPLETE" in result["verdict_text"]
    assert "not evidence" in result["verdict_text"]
    # The measurable criteria passed; they are recorded as passing, not hidden.
    for name in ("throughput", "schedule", "errors", "latency_no_degradation",
                 "memory_no_growth", "size_stability"):
        assert result["criteria"][name]["passed"] is True, (name, result["criteria"][name])
    # And the projection is explicitly marked as one.
    assert result["projection"]["is_projection"] is True
    assert "not a 24-hour measurement" in result["projection"]["method"]


def test_a_short_run_with_too_few_transactions_reports_drift_as_not_measurable():
    samples = journal(4, spacing=13.3333)
    result = summarise(samples, run_seconds=54.0, requested=60)
    latency = result["criteria"]["latency_no_degradation"]
    assert latency["passed"] is None
    assert "not measurable" in latency["reason"] or "noise" in latency["reason"]
    # Not measurable is not a failure, and not a pass: the verdict is still incomplete.
    assert result["verdict"] == "INCOMPLETE_SHORTENED"
    assert result["projection"]["available"] is False


# ------------------------------------------------------------- detectors


def test_slowdown_is_detected():
    samples = journal(60)
    for record in samples[30:]:
        record["prove_seconds"] = [value * 3 for value in record["prove_seconds"]]
        record["tx_seconds"] = record["tx_seconds"] * 3
        record["completed_offset_seconds"] = (
            record["started_offset_seconds"] + record["tx_seconds"]
        )
    result = summarise(samples, run_seconds=900.0, requested=900)
    assert result["criteria"]["latency_no_degradation"]["passed"] is False
    assert result["verdict"] == "FAIL_INTERIM"


def test_memory_growth_is_detected():
    samples = journal(60, parent_rss=120.0)
    for index, record in enumerate(samples):
        record["parent_rss_mib"] = 120.0 + 2.0 * index  # +118 MiB over the run
    result = summarise(samples, run_seconds=900.0, requested=900)
    assert result["criteria"]["memory_no_growth"]["passed"] is False
    assert result["criteria"]["memory_no_growth"]["harness_rss_growth_mib"] > 32.0


def test_errors_are_detected():
    samples = journal(30)
    samples[10]["error"] = "prove_request failed: boom"
    samples[10]["verified"] = []
    result = summarise(samples, run_seconds=450.0, requested=450)
    assert result["criteria"]["errors"]["passed"] is False
    assert result["criteria"]["errors"]["error_count"] >= 1
    assert result["verdict"] == "FAIL_INTERIM"


def test_missed_slots_are_detected_via_the_achieved_rate():
    """Work that overruns its slot is the definition of not holding the target.

    The harness never sleeps past a deadline: a transaction that takes longer than its
    slot starts the next one immediately, so the *started* offsets stretch and the
    achieved rate falls below the declared 0.075 tx/s.
    """
    samples = journal(30)
    for index, record in enumerate(samples):
        started = index * 20.0  # each transaction takes 20 s, but the slot is 13.3 s
        record["started_offset_seconds"] = started
        record["scheduled_offset_seconds"] = index * 13.3333
        record["tx_seconds"] = 20.0
        record["completed_offset_seconds"] = started + 20.0
    result = summarise(
        samples, run_seconds=float(samples[-1]["completed_offset_seconds"]), requested=400
    )
    assert result["criteria"]["throughput"]["passed"] is False
    assert result["criteria"]["schedule"]["passed"] is False
    assert result["verdict"] == "FAIL_INTERIM"


def test_size_drift_is_detected():
    samples = journal(30)
    samples[15]["proof_bytes"] = [PROOF_BYTES + 1, PROOF_BYTES + 1]
    result = summarise(samples, run_seconds=450.0, requested=450)
    assert result["criteria"]["size_stability"]["passed"] is False


def test_the_projection_guard_refuses_a_non_physical_extrapolation():
    """A negative projected duration is noise, and must be reported as unreliable.

    A 45-minute window on a heavy-tailed workload can fit a downward slope large enough
    to project a negative transaction time. Clamping that to zero, or printing it, would
    turn a noise fit into a confident-looking projection; the harness must refuse it.
    """
    samples = journal(60)
    for index, record in enumerate(samples):
        # A strong downward trend: half a second faster per transaction on average.
        scale = 1.0 - 0.004 * index
        record["tx_seconds"] = 0.9 * scale
        record["prove_seconds"] = [0.35 * scale, 0.35 * scale]
        record["completed_offset_seconds"] = (
            record["started_offset_seconds"] + record["tx_seconds"]
        )
    result = summarise(samples, run_seconds=900.0, requested=900)
    projection = result["projection"]
    assert projection["available"] is True
    assert projection["projected_tx_seconds_at_24h"] is None
    assert projection["reliability"]["tx"]
    assert "noise" in projection["reliability"]["tx"]


# ------------------------------------------------------------- committed run


def test_the_committed_shortened_run_states_its_honest_fraction_of_24_hours():
    assert RESULT.exists(), (
        f"{RESULT} is missing; the F-7 evidence is the shortened run committed with the "
        "document. Re-run experiments/f7_soak.py (see docs/F7-SOAK.md §6)."
    )
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    assert result["item"].startswith("PLAN F-7")
    # It must be a shortened run, and it must say so.
    assert result["verdict"] == "INCOMPLETE_SHORTENED", result["verdict_text"]
    assert result["run"]["actual_seconds"] < f7_soak.REQUIRED_DURATION_SECONDS
    assert result["run"]["fraction_of_24h"] < 1.0
    assert "INCOMPLETE" in result["verdict_text"]
    # A run that reported PASS or a fraction of 1.0 here would be the exact false green
    # this project keeps finding.
    assert result["run"]["fraction_of_24h"] == pytest.approx(
        result["run"]["actual_seconds"] / 86400.0, rel=0.01
    )
    # It should be a useful run: enough transactions for the drift test to be measurable.
    assert result["run"]["transactions_completed"] >= 30
    assert result["criteria"]["latency_no_degradation"]["passed"] is not None
    for name in ("throughput", "schedule", "errors", "size_stability"):
        assert result["criteria"][name]["passed"] is True, (name, result["criteria"][name])
    assert result["errors_total"] == 0
    # The declared target it ran at is the chain's own, and the run achieved it.
    assert result["targets"]["soak_rate_tx_per_s"] == pytest.approx(0.075)
    assert result["criteria"]["throughput"]["measured_tx_per_s"] >= 0.07
    # The 24-hour extrapolation is present, marked a projection, and its unreliable terms
    # are refused rather than clamped into confident-looking numbers.
    projection = result["projection"]
    assert projection["is_projection"] is True
    assert projection["available"] is True
    assert projection["projected_prove_seconds_at_24h"] is not None
    assert projection["projected_prove_seconds_at_24h"] > 0.0
    assert projection["projected_verify_seconds_at_24h"] is not None
    assert projection["projected_verify_seconds_at_24h"] > 0.0
    assert projection["raw_least_squares"]["tx_change_over_24h"] is not None
    # This run's transaction-work and RSS fits were non-physical, so they must be
    # reported as unreliable with the raw numbers kept, not silently projected.
    if projection["projected_tx_seconds_at_24h"] is None:
        assert projection["reliability"]["tx"]
    else:  # pragma: no cover - the committed run's fit is negative
        assert projection["projected_tx_seconds_at_24h"] > 0.0
    if projection["projected_harness_rss_growth_mib_at_24h"] is None:
        assert projection["reliability"]["harness_rss"]
    assert "not a 24-hour measurement" in projection["method"]
    # Provenance is recorded so the numbers cannot outlive the code/binary they measured.
    assert result["provenance"]["binaries"]["prove_request"]["sha256"]
    assert result["provenance"]["modules"]["radix_testnet/chain.py"]
    assert result["request_sha256"]


def test_the_committed_journal_matches_the_committed_summary():
    assert JOURNAL.exists(), f"{JOURNAL} is missing; the run's per-transaction evidence is gone"
    records = [
        json.loads(line)
        for line in JOURNAL.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    assert len(records) == result["run"]["transactions_completed"]
    # The journal is a RECORD of a run made before the P0-1b class row changed the proof size
    # (22,528 -> 23,296 bytes). It cannot be regenerated without a new shortened run, so the
    # honest check is that the journal agrees with the summary recorded beside it -- not that a
    # historical measurement equals today's constant.
    recorded = result["sizes"]["proof_bytes"]
    assert all(record["proof_bytes"] == [recorded, recorded] for record in records)
    assert all(all(record["verified"]) for record in records)
    # Every transaction was actually scheduled; the offsets are monotone.
    starts = [record["started_offset_seconds"] for record in records]
    assert starts == sorted(starts)
    # The journal records what the summary says it records.
    prove = [value for record in records for value in record["prove_seconds"]]
    assert len(prove) == 2 * len(records)


def test_the_document_repeats_the_shortened_run_and_does_not_claim_a_day():
    document = DOC.read_text(encoding="utf-8")
    result = json.loads(RESULT.read_text(encoding="utf-8"))
    fraction = result["run"]["fraction_of_24h"]
    assert "24-hour" in document or "24 h" in document
    # It must state the actual fraction, not a rounded-up claim.
    assert f"{100 * fraction:.2f}%" in document
    assert "INCOMPLETE" in document
    assert "projection" in document.lower()
    for phrase in ("not a 24-hour run", "shortened"):
        assert phrase.lower() in document.lower(), phrase
