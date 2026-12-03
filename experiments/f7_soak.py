"""F-7: sustained-load soak at the chain's declared throughput, with declared pass criteria.

PLAN F-7's done-when is *"a 24-hour run holds the target without degradation."* A real
24-hour run cannot be produced inside one session, so this harness does two things and
keeps them separate:

1. **It can run the 24-hour test.** `--duration-seconds 86400` schedules transactions at
   the declared rate, journals every one, and decides PASS/FAIL against criteria written
   down *before* the measurement (see `PASS_CRITERIA`). A shortened run cannot pass:
   `verdict` is `INCOMPLETE_SHORTENED` no matter how good the numbers look.
2. **It records a shortened run honestly**: measured throughput, prove/verify latency
   drift, process and child memory, error count and size stability, plus the actual
   fraction of 24 hours, and a clearly-marked *projection* to 24 hours from the measured
   slope.

The declared target is not invented here. `docs/DECISIONS.md` D7 sets throughput at
**0.07-0.15 tx/s**, and D11 records the measured chain capacity at the shipped wire
size: 9 two-input spends per 1,000,000-byte block at a 120 s interval = **0.075 tx/s**
(`radix_testnet/chain.py: TARGET_INTERVAL`, `MAX_BLOCK_BYTES`). The soak runs at the
declared rate the chain can actually carry.

What one "transaction" is: a 2-input/2-output spend, which is **two tagged proofs** over
the real testnet parameters -- the same shape and the same ring the wallet produces in
`experiments/f1_prover_profile.py`. The requests are captured from a real wallet spend at
start-up, so the proof/verify path measured is the shipped one; the statement is reused
across transactions, which is honest for a *cost* test (a real chain would change the
ring each block, but the work per proof is identical) and is stated in the result file.

What this does NOT test, stated where the numbers are: block mining, p2p relay, disk
persistence and reorgs. Those are measured by F-3/F-4/S-8 and are not throughput
degradation of the prover. The result file says so.

    # what was actually run for the evidence committed here (~45 minutes):
    python experiments/f7_soak.py --duration-seconds 2700 --rate 0.075 \\
        --out experiments/f7-results/soak-declared-shortened.json

    # the real test (24 hours), if the machine is left alone:
    python experiments/f7_soak.py --duration-seconds 86400 --rate 0.075

Every transaction is appended to a JSONL journal as it completes, so a run that is
interrupted still has evidence; the summary is written at the end.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import rust_backend  # noqa: E402

from f1_prover_profile import (  # noqa: E402
    PROVE_BIN,
    VERIFY_BIN,
    build_real_spend,
    run_measured,
)

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "f7-results"

#: The declared chain throughput, from DECISIONS.md D7 (band) and D11 (measured capacity).
DECLARED_THROUGHPUT_LOW = 0.07
DECLARED_THROUGHPUT_HIGH = 0.15
#: The rate at which the shipped wire format can actually fill a block: 9 x 2-in spends
#: per 1 MB block / 120 s. This is the rate a soak should hold; the band is the budget.
DECLARED_RATE = 9 / C.TARGET_INTERVAL  # 0.075 tx/s

REQUIRED_DURATION_SECONDS = 24 * 60 * 60  # 86,400

#: The pass criteria, declared BEFORE the measurement and repeated in the result file.
#: A criterion is evaluated on whatever run happens; only `duration` can make the overall
#: verdict PASS, so a shortened run is always INCOMPLETE, never PASS.
PASS_CRITERIA = {
    "duration": "actual run >= 86,400 s (24 h). A shortened run is INCOMPLETE, never PASS.",
    "throughput": "completed transactions / run seconds >= 0.07 tx/s (D7 band low end).",
    "schedule": "no more than 1% of scheduled slots overrun their slot (1/rate seconds).",
    "errors": "every proof verifies and every prover/verifier process exits 0; zero errors.",
    "latency_no_degradation": (
        "with >= 8 transactions: last-quarter median transaction work time <= 1.25x the "
        "first-quarter median, and the linear slope projected over 24 h moves prove and "
        "verify medians by <= 25%. Fewer than 8 transactions is 'not measurable', not pass."
    ),
    "memory_no_growth": (
        "harness RSS growth over the run <= 32 MiB and every prover/verifier child peak "
        "<= 1,024 MiB (the B2 prover memory cap). The 24-hour extrapolation is reported as "
        "a projection, not used to pass a shortened run."
    ),
    "size_stability": (
        "every proof has the same byte count as the first and the 2-in/2-out envelope "
        "is <= 120,000 bytes (D7)."
    ),
}

#: Provenance files: if any changes, the numbers refer to different code and the result
#: file records it rather than silently carrying old evidence forward.
MODULES = (
    "radix_testnet/chain.py",
    "radix_testnet/rust_backend.py",
    "radix_testnet/params.py",
    "radix_core/candidate_b/lattice/setmembership.py",
    "proof_rust/src/prover.rs",
    "proof_rust/src/verifier.rs",
    "proof_rust/src/lib.rs",
)


# --------------------------------------------------------------------- helpers


def module_hashes() -> dict:
    hashes = {}
    for name in MODULES:
        path = ROOT / name
        hashes[name] = (
            hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
        )
    return hashes


def binary_provenance() -> dict:
    binaries = {}
    for label, path in (("prove_request", PROVE_BIN), ("verify_request", VERIFY_BIN)):
        binaries[label] = {
            "path": str(path.relative_to(ROOT)),
            "exists": path.exists(),
            "bytes": path.stat().st_size if path.exists() else None,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None,
            "mtime_utc": (
                datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
                if path.exists()
                else None
            ),
        }
    binaries["staleness"] = rust_backend.stale()
    return binaries


def machine_summary() -> dict:
    summary = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cpu_count_logical": os.cpu_count(),
    }
    try:
        import psutil

        summary["ram_gib"] = round(psutil.virtual_memory().total / (1024**3), 2)
    except Exception as error:  # pragma: no cover - diagnostics only
        summary["psutil_error"] = str(error)
    if os.name == "nt":
        try:
            command = (
                "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,"
                "NumberOfLogicalProcessors,MaxClockSpeed,L2CacheSize,L3CacheSize | "
                "ConvertTo-Json -Compress"
            )
            output = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=30,
            )
            parsed = json.loads(output.stdout)
            summary["cpu"] = parsed[0] if isinstance(parsed, list) else parsed
        except Exception as error:  # pragma: no cover - diagnostics only
            summary["cpu_error"] = str(error)
    return summary


def self_rss_mib() -> float | None:
    try:
        import psutil

        return round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)
    except Exception:
        return None


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[int(position)]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def linear_slope_per_hour(xs_seconds: list[float], ys: list[float]) -> float:
    """Least-squares slope of y against x, in y-units per hour.

    Returns 0.0 when there is nothing to fit (fewer than two points or no x spread),
    which is the honest answer: "no measurable drift", not "drift of zero".
    """
    count = len(xs_seconds)
    if count < 2 or len(ys) != count:
        return 0.0
    xs = [value / 3600.0 for value in xs_seconds]
    mean_x = sum(xs) / count
    mean_y = sum(ys) / count
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator == 0:
        return 0.0
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    return numerator / denominator


def derive_targets(envelope_bytes: int) -> dict:
    """The declared targets, derived from the chain's own constants and the wire size."""
    capacity = C.MAX_BLOCK_BYTES // envelope_bytes if envelope_bytes else 0
    capacity_rate = capacity / C.TARGET_INTERVAL if envelope_bytes else 0.0
    return {
        "throughput_band_tx_per_s": [DECLARED_THROUGHPUT_LOW, DECLARED_THROUGHPUT_HIGH],
        "throughput_source": "docs/DECISIONS.md D7 (0.07-0.15 tx/s), D11 (0.075 measured)",
        "soak_rate_tx_per_s": DECLARED_RATE,
        "transaction_definition": "2-input/2-output spend = 2 tagged proofs",
        "slot_seconds": round(1.0 / DECLARED_RATE, 4),
        "max_block_bytes": C.MAX_BLOCK_BYTES,
        "target_interval_seconds": C.TARGET_INTERVAL,
        "measured_envelope_bytes": envelope_bytes,
        "spends_per_block_at_this_envelope": capacity,
        "block_capacity_rate_tx_per_s": round(capacity_rate, 4),
        "wire_budget_bytes": 120_000,
        "prover_peak_budget_mib": 1024,
        "required_duration_seconds": REQUIRED_DURATION_SECONDS,
        "pass_criteria": PASS_CRITERIA,
    }


# --------------------------------------------------------------------- summary


def summarise(
    samples: list[dict],
    *,
    started_at: str,
    finished_at: str,
    requested_seconds: float,
    started_monotonic: float,
    finished_monotonic: float,
    envelope_bytes: int,
    proof_bytes_expected: int,
    warmup_seconds: float,
    machine: dict,
) -> dict:
    """Turn the transaction journal into measurements, criteria and a verdict.

    This is deliberately a pure function of the journal: the tests exercise it on
    synthetic journals, including a perfect-looking shortened run, and require it to
    report INCOMPLETE rather than PASS.
    """
    run_seconds = finished_monotonic - started_monotonic
    completed = len(samples)
    interval = 1.0 / DECLARED_RATE

    tx_seconds = [sample["tx_seconds"] for sample in samples]
    prove_seconds = [value for sample in samples for value in sample["prove_seconds"]]
    verify_seconds = [value for sample in samples for value in sample["verify_seconds"]]
    prove_peaks = [value for sample in samples for value in sample["prove_rss_mib"]]
    verify_peaks = [value for sample in samples for value in sample["verify_rss_mib"]]
    parent_rss = [sample["parent_rss_mib"] for sample in samples if sample.get("parent_rss_mib")]
    proofs = [value for sample in samples for value in sample["proof_bytes"]]

    # A slot is "missed" when the transaction's work did not finish before its slot
    # closed. Work that overruns is not caught up: the next transaction starts at its
    # scheduled time, which is exactly how achieved throughput falls below target.
    missed_slots = sum(1 for sample in samples if sample["tx_seconds"] > interval)
    error_details = []
    for sample in samples:
        if sample.get("error"):
            error_details.append({"index": sample["index"], "error": sample["error"]})
        if not all(sample.get("verified", [])):
            error_details.append({"index": sample["index"], "error": "a proof did not verify"})

    # Steady-state achieved rate: N+1 transactions are completed over N slots because the
    # first transaction starts at t=0 without waiting, so the rate is the slope between
    # the first and last scheduled start, not completed/run_seconds (which would count the
    # free t=0 transaction as extra throughput, and on a shortened run inflate it).
    started_offsets = [sample["started_offset_seconds"] for sample in samples]
    last_started = started_offsets[-1] if started_offsets else 0.0
    achieved_rate = (
        (completed - 1) / last_started if completed > 1 and last_started > 0 else 0.0
    )
    completed_per_run_second = completed / run_seconds if run_seconds > 0 else 0.0
    enough_for_drift = completed >= 8
    quarter = max(1, completed // 4)
    first_tx = tx_seconds[:quarter]
    last_tx = tx_seconds[-quarter:]
    first_median = statistics.median(first_tx) if first_tx else 0.0
    last_median = statistics.median(last_tx) if last_tx else 0.0
    degradation_ratio = (
        last_median / first_median if enough_for_drift and first_median else None
    )

    # Drift is fitted against the transaction's completion time in the run, not its
    # index, so a machine stall shows up as drift rather than being averaged away.
    offsets = [sample["completed_offset_seconds"] for sample in samples]
    tx_slope_per_hour = linear_slope_per_hour(offsets, tx_seconds)
    proof_slope_per_hour = linear_slope_per_hour(
        offsets, [value for sample in samples for value in sample["prove_seconds"]]
    )
    verify_slope_per_hour = linear_slope_per_hour(
        offsets, [value for sample in samples for value in sample["verify_seconds"]]
    )

    baseline_rss = parent_rss[0] if parent_rss else 0.0
    final_rss = parent_rss[-1] if parent_rss else 0.0
    growth = final_rss - baseline_rss
    rss_slope_per_hour = linear_slope_per_hour(offsets[: len(parent_rss)], parent_rss)

    proof_sizes_stable = bool(proofs) and all(size == proofs[0] for size in proofs)
    first_q_peak = max(prove_peaks[: max(1, len(prove_peaks) // 4)]) if prove_peaks else 0.0
    last_q_peak = max(prove_peaks[-max(1, len(prove_peaks) // 4):]) if prove_peaks else 0.0

    criteria = {
        "duration": {
            "passed": run_seconds >= REQUIRED_DURATION_SECONDS,
            "measured_seconds": round(run_seconds, 3),
            "required_seconds": REQUIRED_DURATION_SECONDS,
            "fraction_of_24h": round(run_seconds / REQUIRED_DURATION_SECONDS, 6),
        },
        "throughput": {
            "passed": achieved_rate >= DECLARED_THROUGHPUT_LOW,
            "measured_tx_per_s": round(achieved_rate, 5),
            "completed_per_run_second_including_first_free_transaction": round(
                completed_per_run_second, 5
            ),
            "target_tx_per_s": DECLARED_THROUGHPUT_LOW,
        },
        "schedule": {
            "passed": (missed_slots / completed) <= 0.01 if completed else False,
            "missed_slots": missed_slots,
            "transactions": completed,
            "slot_seconds": round(interval, 4),
        },
        "errors": {
            "passed": not error_details,
            "error_count": len(error_details),
            "details": error_details[:20],
        },
        "latency_no_degradation": {
            "passed": (
                None
                if not enough_for_drift
                else (
                    degradation_ratio <= 1.25
                    and abs(proof_slope_per_hour * 24)
                    <= 0.25 * (statistics.median(prove_seconds) if prove_seconds else 1.0)
                    and abs(verify_slope_per_hour * 24)
                    <= 0.25 * (statistics.median(verify_seconds) if verify_seconds else 1.0)
                )
            ),
            "reason": (
                None
                if enough_for_drift
                else "fewer than 8 transactions: drift cannot be separated from rejection-sampling noise"
            ),
            "tx_median_first_quarter_seconds": round(first_median, 5),
            "tx_median_last_quarter_seconds": round(last_median, 5),
            "degradation_ratio": round(degradation_ratio, 4) if degradation_ratio else None,
            "tx_slope_seconds_per_hour": round(tx_slope_per_hour, 6),
            "prove_slope_seconds_per_hour": round(proof_slope_per_hour, 6),
            "verify_slope_seconds_per_hour": round(verify_slope_per_hour, 6),
        },
        "memory_no_growth": {
            "passed": (
                growth <= 32.0
                and (max(prove_peaks) if prove_peaks else 0.0) <= 1024.0
                and (max(verify_peaks) if verify_peaks else 0.0) <= 1024.0
            ),
            "harness_rss_baseline_mib": baseline_rss,
            "harness_rss_final_mib": final_rss,
            "harness_rss_growth_mib": round(growth, 2),
            "harness_rss_slope_mib_per_hour": round(rss_slope_per_hour, 4),
            "prover_child_peak_mib": max(prove_peaks) if prove_peaks else 0.0,
            "verifier_child_peak_mib": max(verify_peaks) if verify_peaks else 0.0,
            "prover_child_peak_first_quarter_mib": first_q_peak,
            "prover_child_peak_last_quarter_mib": last_q_peak,
        },
        "size_stability": {
            "passed": (
                proof_sizes_stable
                and proof_bytes_expected == proofs[0]
                and envelope_bytes <= 120_000
            ),
            "proof_bytes": proofs[0] if proofs else None,
            "all_proofs_same_size": proof_sizes_stable,
            "envelope_bytes": envelope_bytes,
            "wire_budget_bytes": 120_000,
        },
    }

    # The overall verdict. Only a run that actually lasted 24 hours can PASS.
    other_criteria = {name: value for name, value in criteria.items() if name != "duration"}
    interim_failed = any(value["passed"] is False for value in other_criteria.values())
    interim_unknown = any(value["passed"] is None for value in other_criteria.values())
    interim_pass = not interim_failed and not interim_unknown
    if criteria["duration"]["passed"] and interim_pass:
        verdict = "PASS"
        verdict_text = "24-hour soak passed every declared criterion."
    elif criteria["duration"]["passed"]:
        verdict = "FAIL"
        verdict_text = "24-hour soak completed but one or more declared criteria failed."
    elif interim_failed:
        verdict = "FAIL_INTERIM"
        verdict_text = (
            f"The shortened run ({run_seconds:.0f} s, "
            f"{100 * run_seconds / REQUIRED_DURATION_SECONDS:.2f}% of 24 h) failed a "
            "criterion that is measurable without waiting 24 hours; a 24-hour run would "
            "fail it too."
        )
    else:
        verdict = "INCOMPLETE_SHORTENED"
        unknown = ", ".join(
            name for name, value in other_criteria.items() if value["passed"] is None
        )
        verdict_text = (
            f"INCOMPLETE: {run_seconds:.0f} s of the required {REQUIRED_DURATION_SECONDS} s "
            f"({100 * run_seconds / REQUIRED_DURATION_SECONDS:.2f}% of 24 h). The measurable "
            f"interim criteria passed"
            + (f"; not measurable on this run: {unknown}" if unknown else "")
            + ". This is not evidence that a 24-hour run holds."
        )

    # A projection is only reported when the window is long enough for a slope to mean
    # anything; otherwise the honest answer is "too short to project". Even then the
    # extrapolation is guarded: a projected duration that is negative, or a projected
    # change larger than half the measured median, is the slope being noise on this
    # window, and it is reported as unreliable instead of printed as a number. Clamping
    # such a value silently to zero would turn noise into a confident-looking projection.
    projection_available = completed >= 30 and run_seconds >= 600
    median_tx = statistics.median(tx_seconds) if tx_seconds else 0.0
    median_prove = statistics.median(prove_seconds) if prove_seconds else 0.0
    median_verify = statistics.median(verify_seconds) if verify_seconds else 0.0
    unavailable = "fewer than 30 transactions or under 600 s: a slope on this window is noise"

    def project(median: float, slope_per_hour: float) -> tuple[float | None, str | None]:
        if not projection_available:
            return None, unavailable
        candidate = median + slope_per_hour * 24.0
        change = slope_per_hour * 24.0
        if candidate <= 0.0:
            return None, (
                f"the least-squares extrapolation is {candidate:.3f} s, which is not a "
                "possible duration; the slope is noise on this window"
            )
        if abs(change) > 0.5 * median:
            return None, (
                f"the least-squares change over 24 h ({change:+.3f} s) exceeds half the "
                f"measured median ({median:.3f} s); the slope is noise on this window"
            )
        return round(candidate, 5), None

    projected_tx, tx_note = project(median_tx, tx_slope_per_hour)
    projected_prove, prove_note = project(median_prove, proof_slope_per_hour)
    projected_verify, verify_note = project(median_verify, verify_slope_per_hour)
    if not projection_available:
        projected_rss, rss_note = None, unavailable
    else:
        rss_change = rss_slope_per_hour * 24.0
        if rss_change < 0.0:
            projected_rss, rss_note = None, (
                f"the extrapolated RSS change is {rss_change:.2f} MiB, i.e. memory "
                "shrinking; the slope is noise on this window, so no 24-hour growth is "
                f"projected (measured growth {growth:+.2f} MiB)"
            )
        elif rss_change > 64.0:
            projected_rss, rss_note = None, (
                f"the extrapolated RSS growth is {rss_change:.2f} MiB, over the 64 MiB "
                "warning threshold; that is a leak signal, not a projection"
            )
        else:
            projected_rss, rss_note = round(rss_change, 2), None

    projection = {
        "method": (
            "least-squares slope of each quantity against elapsed run time, extrapolated "
            "to 24 h. A projection whose extrapolation is negative, or changes a quantity "
            "by more than half its measured median, is reported as unreliable instead of "
            "printed as a number. This is a projection from a shortened run, not a "
            "24-hour measurement"
        ),
        "is_projection": True,
        "available": projection_available,
        "raw_least_squares": {
            "tx_seconds_per_hour": round(tx_slope_per_hour, 6),
            "prove_seconds_per_hour": round(proof_slope_per_hour, 6),
            "verify_seconds_per_hour": round(verify_slope_per_hour, 6),
            "harness_rss_mib_per_hour": round(rss_slope_per_hour, 4),
            "tx_change_over_24h": round(tx_slope_per_hour * 24.0, 5),
            "prove_change_over_24h": round(proof_slope_per_hour * 24.0, 5),
            "verify_change_over_24h": round(verify_slope_per_hour * 24.0, 5),
            "harness_rss_change_mib_over_24h": round(rss_slope_per_hour * 24.0, 2),
        },
        "projected_tx_seconds_at_24h": projected_tx,
        "projected_prove_seconds_at_24h": projected_prove,
        "projected_verify_seconds_at_24h": projected_verify,
        "projected_harness_rss_growth_mib_at_24h": projected_rss,
        "reliability": {
            "tx": tx_note,
            "prove": prove_note,
            "verify": verify_note,
            "harness_rss": rss_note,
        },
        "caveat": (
            "a slope fitted on a shortened run is evidence about the measured window, not "
            "proof about a day; thermal throttling and slow leaks can appear later"
        ),
    }

    return {
        "verdict": verdict,
        "verdict_text": verdict_text,
        "run": {
            "started_at_utc": started_at,
            "finished_at_utc": finished_at,
            "requested_seconds": requested_seconds,
            "actual_seconds": round(run_seconds, 3),
            "fraction_of_24h": round(run_seconds / REQUIRED_DURATION_SECONDS, 6),
            "warmup_seconds": round(warmup_seconds, 3),
            "transactions_completed": completed,
            "achieved_tx_per_s": round(achieved_rate, 5),
            "target_tx_per_s": DECLARED_RATE,
        },
        "latency": {
            "prove_seconds": {
                "median": round(statistics.median(prove_seconds), 5) if prove_seconds else None,
                "p95": round(percentile(prove_seconds, 0.95), 5) if prove_seconds else None,
                "max": round(max(prove_seconds), 5) if prove_seconds else None,
                "samples": len(prove_seconds),
            },
            "verify_seconds": {
                "median": round(statistics.median(verify_seconds), 5) if verify_seconds else None,
                "p95": round(percentile(verify_seconds, 0.95), 5) if verify_seconds else None,
                "max": round(max(verify_seconds), 5) if verify_seconds else None,
                "samples": len(verify_seconds),
            },
            "transaction_seconds": {
                "median": round(statistics.median(tx_seconds), 5) if tx_seconds else None,
                "p95": round(percentile(tx_seconds, 0.95), 5) if tx_seconds else None,
                "max": round(max(tx_seconds), 5) if tx_seconds else None,
            },
        },
        "memory": criteria["memory_no_growth"],
        "sizes": criteria["size_stability"],
        "criteria": criteria,
        "projection": projection,
        "machine": machine,
    }


# --------------------------------------------------------------------- harness


def run_soak(arguments: argparse.Namespace) -> dict:
    if not rust_backend.available():
        raise SystemExit(
            "the Rust prover is not usable: "
            f"{rust_backend.stale() or PROVE_BIN}. Build it with: "
            "cargo build --release --bin prove_request --bin verify_request (in proof_rust/)"
        )
    started_at = datetime.now(timezone.utc).isoformat()
    machine = machine_summary()
    summary, captured, _build_seconds, spend, chain = build_real_spend()
    envelope = C.spend_to_wire(spend, pool=chain.pool)
    envelope_bytes = len(json.dumps(envelope, separators=(",", ":")).encode())
    proofs_per_transaction = len(captured)

    requested_seconds = arguments.duration_seconds
    interval = 1.0 / arguments.rate
    journal_path = arguments.journal or (
        arguments.out.with_suffix(".journal.jsonl") if arguments.out else None
    )
    if journal_path:
        journal_path.parent.mkdir(parents=True, exist_ok=True)
        journal_path.write_text("", encoding="utf-8")

    def journal(record: dict) -> None:
        if not journal_path:
            return
        with journal_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    with tempfile.TemporaryDirectory(prefix="radix-f7-soak-") as temporary:
        work = Path(temporary)
        request_paths = []
        for index, item in enumerate(captured):
            path = work / f"soak-request-{index}.bin"
            path.write_bytes(item["request"])
            request_paths.append(path)

        def one_proof(index: int) -> tuple[int, float, float, float, float]:
            seed = int.from_bytes(
                hashlib.sha256(
                    f"f7-soak-{time.time_ns()}-{index}".encode()
                ).digest()[:8],
                "little",
            )
            if seed == 2026:
                seed = 2027
            proof_path = work / f"soak-proof-{index}.bin"
            measured = run_measured(
                [str(PROVE_BIN), str(request_paths[index]), str(proof_path), str(seed)]
            )
            if measured["returncode"] != 0:
                raise RuntimeError(
                    f"prove_request failed: {measured['stderr'].decode(errors='replace')}"
                )
            proof_bytes = proof_path.stat().st_size
            verified = run_measured(
                [str(VERIFY_BIN), str(request_paths[index]), str(proof_path)]
            )
            if verified["returncode"] != 0:
                raise RuntimeError(
                    f"verify_request rejected a fresh proof: "
                    f"{verified['stderr'].decode(errors='replace')}"
                )
            return (
                proof_bytes,
                measured["seconds"],
                verified["seconds"],
                measured["peak_rss_mib"],
                verified["peak_rss_mib"],
            )

        def transaction(index: int) -> dict:
            proved = [one_proof(0), one_proof(1)][:proofs_per_transaction]
            return {
                "proof_bytes": [item[0] for item in proved],
                "prove_seconds": [item[1] for item in proved],
                "verify_seconds": [item[2] for item in proved],
                "prove_rss_mib": [item[3] for item in proved],
                "verify_rss_mib": [item[4] for item in proved],
                "verified": [True for _ in proved],
            }

        # Warm up before the clock starts: table initialisation, page cache and the
        # subprocess path are one-off costs, not drift, so they must not be in the run.
        warmup_start = time.monotonic()
        transaction(-1)
        warmup_seconds = time.monotonic() - warmup_start

        os.environ.setdefault("PYTHONHASHSEED", "0")
        samples: list[dict] = []
        errors = 0
        started_monotonic = time.monotonic()
        deadline = started_monotonic + requested_seconds
        index = 0
        while True:
            scheduled = started_monotonic + index * interval
            if scheduled > deadline:
                break
            delay = scheduled - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            start = time.monotonic()
            sample = {
                "index": index,
                "scheduled_offset_seconds": round(scheduled - started_monotonic, 5),
                "started_offset_seconds": round(start - started_monotonic, 5),
                "parent_rss_mib": self_rss_mib(),
            }
            try:
                sample.update(transaction(index))
            except Exception as error:  # noqa: BLE001 - a failed transaction is a datum
                errors += 1
                sample.setdefault("proof_bytes", [])
                sample.setdefault("prove_seconds", [])
                sample.setdefault("verify_seconds", [])
                sample.setdefault("prove_rss_mib", [])
                sample.setdefault("verify_rss_mib", [])
                sample.setdefault("verified", [])
                sample["error"] = f"{type(error).__name__}: {error}"
            sample["completed_offset_seconds"] = round(time.monotonic() - started_monotonic, 5)
            sample["tx_seconds"] = round(
                sample["completed_offset_seconds"] - sample["started_offset_seconds"], 5
            )
            samples.append(sample)
            journal(sample)
            index += 1
            if samples[-1]["completed_offset_seconds"] > requested_seconds + 5 * interval:
                # A run that has overrun its deadline by several slots is not holding the
                # target; stop rather than silently extending the measurement.
                break
            if index % 50 == 0:
                gc.collect()

        finished_monotonic = time.monotonic()
        finished_at = datetime.now(timezone.utc).isoformat()

    result = {
        "item": "PLAN F-7 -- sustained-load soak at the declared TPS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "targets": derive_targets(envelope_bytes),
        "configuration": {
            "requested_duration_seconds": requested_seconds,
            "rate_tx_per_s": arguments.rate,
            "slot_seconds": round(interval, 4),
            "proofs_per_transaction": proofs_per_transaction,
            "journal": str(journal_path) if journal_path else None,
            "statement_reuse": (
                "the same captured 2-input statement is reused for every transaction; a "
                "real chain changes the ring each block, but the per-proof cost is identical"
            ),
            "not_tested": [
                "block mining and difficulty adjustment",
                "p2p relay and mempool admission",
                "disk persistence (save/append) and reorgs",
                "phone thermals and battery (no phone measured)",
            ],
        },
        "provenance": {
            "machine": machine,
            "modules": module_hashes(),
            "binaries": binary_provenance(),
        },
        "request_sha256": summary["request_sha256"],
        "errors_total": errors,
        **(summarise(
            samples,
            started_at=started_at,
            finished_at=finished_at,
            requested_seconds=requested_seconds,
            started_monotonic=started_monotonic,
            finished_monotonic=finished_monotonic,
            envelope_bytes=envelope_bytes,
            proof_bytes_expected=22528,
            warmup_seconds=warmup_seconds,
            machine=machine,
        )),
    }
    return result


def recompute_from_journal(result_path: Path) -> dict:
    """Re-derive an existing run's summary from its journal, leaving the measurement intact.

    Used when the *reporting* code changes (for example the projection reliability guard):
    the journal is the raw evidence, so the summary can be recomputed without re-running
    the soak. The result records that it was regenerated and from which journal, so a
    reader can tell a re-summary from a re-measurement.
    """
    existing = json.loads(result_path.read_text(encoding="utf-8"))
    journal_name = existing.get("configuration", {}).get("journal")
    if not journal_name:
        raise SystemExit(f"{result_path} has no configuration.journal to recompute from")
    journal_path = Path(journal_name)
    if not journal_path.is_absolute():
        journal_path = ROOT / journal_path
    records = [
        json.loads(line)
        for line in journal_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not records:
        raise SystemExit(f"{journal_path} has no transactions to summarise")
    summary = summarise(
        records,
        started_at=existing["run"]["started_at_utc"],
        finished_at=existing["run"]["finished_at_utc"],
        requested_seconds=existing["run"]["requested_seconds"],
        started_monotonic=0.0,
        finished_monotonic=records[-1]["completed_offset_seconds"],
        envelope_bytes=existing["sizes"]["envelope_bytes"],
        proof_bytes_expected=existing["sizes"]["proof_bytes"],
        warmup_seconds=existing["run"]["warmup_seconds"],
        machine=existing.get("machine", {}),
    )
    configuration = dict(existing.get("configuration", {}))
    # A historical key typo; renamed when a summary is regenerated.
    if "statement_statement" in configuration:
        configuration["statement_reuse"] = configuration.pop("statement_statement")
    return {
        **existing,
        **summary,
        "configuration": configuration,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "regenerated_from_journal": True,
        "regeneration_note": (
            "measurement unchanged; the summary (including the projection reliability "
            "guard) was recomputed from the committed JSONL journal"
        ),
        "errors_total": summary["criteria"]["errors"]["error_count"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--duration-seconds",
        type=float,
        default=REQUIRED_DURATION_SECONDS,
        help=f"run length; the required one is {REQUIRED_DURATION_SECONDS} s (24 h)",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=DECLARED_RATE,
        help=f"transactions per second (declared chain capacity is {DECLARED_RATE:.4f})",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="result JSON (default: experiments/f7-results/soak-<utc stamp>.json)",
    )
    parser.add_argument(
        "--journal",
        type=Path,
        default=None,
        help="JSONL journal written as each transaction completes",
    )
    parser.add_argument(
        "--recompute-from-journal",
        type=Path,
        default=None,
        help=(
            "re-derive an existing result file's summary from its journal (e.g. after a "
            "reporting-code change); no measurement is re-run"
        ),
    )
    arguments = parser.parse_args(argv)

    if arguments.recompute_from_journal is not None:
        path = arguments.recompute_from_journal
        result = recompute_from_journal(path)
        out = arguments.out or path
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "out": str(out),
                    "regenerated_from_journal": True,
                    "verdict": result["verdict"],
                    "actual_seconds": result["run"]["actual_seconds"],
                    "fraction_of_24h": result["run"]["fraction_of_24h"],
                    "projection": result["projection"],
                },
                indent=2,
            )
        )
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if arguments.out is None:
        arguments.out = RESULTS / f"soak-{stamp}.json"
    arguments.out.parent.mkdir(parents=True, exist_ok=True)

    print(
        f"soak: {arguments.duration_seconds:.0f} s at {arguments.rate:.4f} tx/s "
        f"({arguments.duration_seconds / REQUIRED_DURATION_SECONDS:.2%} of a 24 h run)"
    )
    result = run_soak(arguments)
    arguments.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "out": str(arguments.out),
                "verdict": result["verdict"],
                "verdict_text": result["verdict_text"],
                "actual_seconds": result["run"]["actual_seconds"],
                "fraction_of_24h": result["run"]["fraction_of_24h"],
                "transactions": result["run"]["transactions_completed"],
                "achieved_tx_per_s": result["run"]["achieved_tx_per_s"],
                "prove_median_seconds": result["latency"]["prove_seconds"]["median"],
                "verify_median_seconds": result["latency"]["verify_seconds"]["median"],
                "errors": result["errors_total"],
                "projection": result["projection"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
