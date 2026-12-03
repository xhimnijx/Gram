"""Measure lever 1 (slot-domain set matrix) against a captured real spend request.

The Python reference builds `P` in the slot domain and measured 3.63x on that stage
(`docs/PROOF-BUDGET.md` section 3.1). This script produces the Rust number on the same
kind of input: it captures the proving requests of a **real 2-in/2-out tagged spend**
with the shipped wallet (the same capture F-1 uses), runs the **F-1 instrumented prover**
on request 0, and runs the shipped prover/verifier on the same request. Because the
request and the prover seed are fixed, the proof bytes before and after the change must
be IDENTICAL: the set matrix is not in the proof, but it changes `x`, the commitments
and therefore every challenge, so any differing byte in `P` shows up as a completely
different proof.

Run it once on the old implementation and once on the new one, then compare:

    python experiments/set_matrix_slot_measure.py --tag before
    # port the code, rebuild
    python experiments/set_matrix_slot_measure.py --tag after --compare \
        experiments/f1-results/set-matrix-slot-before.json

The request contains the witness secret, so it is written to a temporary directory
(`%TEMP%/radix-set-matrix` by default), never into the repository. The result JSON
records only its SHA-256 digest.

The F-1 profile binary must be rebuilt after any change to `proof_rust` sources:

    python experiments/f1_prover_profile/make_profile_sources.py --check
    cargo build --release --manifest-path experiments/f1_prover_profile/Cargo.toml
    cargo build --release --manifest-path proof_rust/Cargo.toml
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

import f1_prover_profile as F1  # noqa: E402

from radix_core.candidate_b.lattice import setmembership as S  # noqa: E402
from radix_testnet.codec import decode_proof  # noqa: E402

RESULTS = ROOT / "experiments" / "f1-results"

#: Fixed prover seed: every measurement is the same proof, so the bytes can be compared.
PROOF_SEED = 271_828_182
#: F-1 profile settings, so the profile is comparable with `f1-results/prover-profile.json`.
PROFILE_RUNS = 5
PROFILE_SEED = 424_242


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(command: list[str], timeout: float = 900.0) -> dict:
    """Run a command, returning stdout/stderr/returncode/wall seconds.

    The request file carries the witness, so nothing here logs its contents.
    """
    start = time.perf_counter()
    process = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
    return {
        "command": [Path(part).name for part in command],
        "returncode": process.returncode,
        "stdout": process.stdout,
        "stderr": process.stderr,
        "seconds": time.perf_counter() - start,
    }


def work_directory(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
    else:
        path = Path(tempfile.gettempdir()) / "radix-set-matrix"
    path.mkdir(parents=True, exist_ok=True)
    return path


def capture_requests(work: Path, fresh: bool) -> tuple[dict, list[dict]]:
    """Build the real spend and write its two proving requests to the work directory.

    The spend build is **not** deterministic (the wallet blinds outputs), so the first
    capture is cached and reused: the before and after measurements must run on the same
    bytes or the proof-byte comparison means nothing. Use `--fresh-capture` for a new one.
    """
    cache = work / "capture.pkl"
    if not fresh and cache.exists():
        import pickle

        with cache.open("rb") as handle:
            summary, captured = pickle.load(handle)
        for index, item in enumerate(captured):
            path = work / f"request_{index}.bin"
            if not path.exists() or sha256(path.read_bytes()) != summary["request_sha256"][index]:
                raise SystemExit(
                    f"cached capture does not match {path}; pass --fresh-capture"
                )
        summary = dict(summary)
        summary["reused_capture"] = True
        return summary, [
            {"index": index, "path": work / f"request_{index}.bin", "item": item}
            for index, item in enumerate(captured)
        ]

    summary, captured, _build_seconds, _spend, _chain = F1.build_real_spend()
    requests = []
    for index, item in enumerate(captured):
        path = work / f"request_{index}.bin"
        path.write_bytes(item["request"])
        requests.append({"index": index, "path": path, "item": item})
    summary = dict(summary)
    summary["request_bytes"] = [len(item["request"]) for item in captured]
    summary["request_sha256"] = [sha256(item["request"]) for item in captured]
    import pickle

    with cache.open("wb") as handle:
        pickle.dump((summary, captured), handle, protocol=pickle.HIGHEST_PROTOCOL)
    summary["reused_capture"] = False
    return summary, requests


def profile_run(request_path: Path, runs: int, seed: int) -> dict:
    if not F1.PROFILE_BIN.exists():
        raise SystemExit(f"the F-1 profile binary is not built: {F1.PROFILE_BIN}")
    measured = run([str(F1.PROFILE_BIN), str(request_path), str(runs), str(seed)])
    if measured["returncode"] != 0:
        raise SystemExit(
            "f1_profile failed: " + measured["stderr"].decode(errors="replace")
        )
    try:
        return json.loads(measured["stdout"])
    except json.JSONDecodeError as error:
        raise SystemExit(f"f1_profile did not print JSON: {error}") from None


def proof_run(request_path: Path, work: Path, seed: int, repeats: int) -> dict:
    """Generate the same proof `repeats` times with the shipped prover; assert determinism."""
    if not F1.PROVE_BIN.exists():
        raise SystemExit(f"the shipped prover is not built: {F1.PROVE_BIN}")
    seconds: list[float] = []
    digests: list[str] = []
    proof_path = work / "proof.bin"
    for attempt in range(repeats):
        out = work / f"proof_{attempt}.bin"
        measured = run([str(F1.PROVE_BIN), str(request_path), str(out), str(seed)])
        if measured["returncode"] != 0:
            raise SystemExit(
                "prove_request failed: " + measured["stderr"].decode(errors="replace")
            )
        seconds.append(measured["seconds"])
        digests.append(sha256(out.read_bytes()))
        out.replace(proof_path)
    proof_bytes = proof_path.read_bytes()
    return {
        "seed": seed,
        "repeats": repeats,
        "sha256": sha256(proof_bytes),
        "bytes": len(proof_bytes),
        "prove_seconds": [round(value, 4) for value in seconds],
        "prove_median_seconds": round(statistics.median(seconds), 4),
        "identical_across_repeats": len(set(digests)) == 1,
        "path": str(proof_path),
    }


def verify_run(request_path: Path, proof_path: Path, item: dict) -> dict:
    """Verify one proof with BOTH shipped verifiers: Rust and the Python oracle."""
    rust = run([str(F1.VERIFY_BIN), str(request_path), str(proof_path)])
    python_ok = False
    python_error = None
    try:
        proof = decode_proof(
            proof_path.read_bytes(),
            depth=item["statement"].depth,
            rows=len(item["statement"].matrix),
        )
        # This is the Python REFERENCE verifier, whose `_set_matrix` is the optimised
        # slot-domain ORACLE this change ports. If the Rust P differed from it, the
        # descent would not close and this would be False.
        python_ok = S.verify(item["keys"], item["statement"], proof, item["message"])
    except Exception as error:  # noqa: BLE001 - report, do not hide
        python_error = f"{type(error).__name__}: {error}"
    return {
        "rust_verifier_returncode": rust["returncode"],
        "rust_verifier_seconds": round(rust["seconds"], 4),
        "python_verifier": python_ok,
        "python_verifier_error": python_error,
    }


def aggregate_runs(profile: dict) -> dict:
    """Aggregate per-run stage timings, exactly as `f1_prover_profile.measure_profile` does.

    The profile binary prints only the runs; the aggregate is computed by the F-1 Python
    driver, so this script must compute it the same way to be comparable with the saved
    `f1-results/prover-profile.json`.
    """
    runs = profile.get("runs", [])
    if not runs:
        return {}
    stage_count = len(runs[0]["stage_ns"])
    totals = [0] * stage_count
    enters = [0] * stage_count
    muls = [0] * stage_count
    for run in runs:
        totals = [a + b for a, b in zip(totals, run["stage_ns"])]
        enters = [a + b for a, b in zip(enters, run["stage_enters"])]
        muls = [a + b for a, b in zip(muls, run["stage_muls"])]
    grand_total = sum(totals)
    return {
        "runs": len(runs),
        "total_ns": grand_total,
        "total_attempts": sum(run["attempts"] for run in runs),
        "stage_share_percent": [
            round(100.0 * value / grand_total, 2) if grand_total else 0.0 for value in totals
        ],
        "stage_ns_per_run": [round(value / len(runs), 1) for value in totals],
        "stage_enters": enters,
        "stage_muls": muls,
        "mul_share_percent": [
            round(100.0 * value / sum(muls), 2) if sum(muls) else 0.0 for value in muls
        ],
        "alloc_peak_live_bytes": max(run["alloc_peak_live_bytes"] for run in runs),
        "alloc_calls_median": statistics.median(run["alloc_calls"] for run in runs),
        "alloc_bytes_median": statistics.median(run["alloc_bytes"] for run in runs),
    }


def profile_summary(profile: dict) -> dict:
    """The F-1 profile fields this change can move, plus their attribution."""
    aggregate = profile.get("aggregate") or aggregate_runs(profile)
    names = profile.get("stage_names", [])
    stage_ns = aggregate.get("stage_ns_per_run", [])
    stage_share = aggregate.get("stage_share_percent", [])
    enters = aggregate.get("stage_enters", [])
    stages = {}
    for index, name in enumerate(names):
        if index >= len(stage_ns):
            break
        stages[name] = {
            "ns_per_run": stage_ns[index],
            "share_percent": stage_share[index] if index < len(stage_share) else None,
            "enters": enters[index] if index < len(enters) else None,
        }
    return {
        "median_total_ms": profile.get("median_total_ms"),
        "median_verify_ms": profile.get("median_verify_ms"),
        "proof_bytes": profile.get("proof_bytes"),
        "all_verified": profile.get("all_verified"),
        "shape": profile.get("shape"),
        "micro": profile.get("micro"),
        "stages": stages,
        "aggregate": aggregate,
    }


def compare(before_path: Path, after: dict) -> dict:
    """Before/after deltas for the stages and microbenchmarks this change targets."""
    before = json.loads(before_path.read_text(encoding="utf-8"))
    old = before["profile"]
    new = after["profile"]

    def get(profile: dict, key: str) -> dict:
        return profile["stages"].get(key, {})

    old_set = get(old, "set_matrix")
    new_set = get(new, "set_matrix")
    old_total = old["median_total_ms"]
    new_total = new["median_total_ms"]
    old_verify = old["median_verify_ms"]
    new_verify = new["median_verify_ms"]
    old_micro = old["micro"]["set_matrix_ms"]
    new_micro = new["micro"]["set_matrix_ms"]
    old_mul = old["micro"]["mul_crt_hot_us"]
    new_mul = new["micro"]["mul_crt_hot_us"]
    result = {
        "request_sha256_equal": before["request"]["request_sha256"]
        == after["request"]["request_sha256"],
        "proof_sha256_equal": before["proof"]["sha256"] == after["proof"]["sha256"],
        "before_proof_sha256": before["proof"]["sha256"],
        "after_proof_sha256": after["proof"]["sha256"],
        "set_matrix_stage_ns_per_run": {
            "before": old_set.get("ns_per_run"),
            "after": new_set.get("ns_per_run"),
            "speedup": round(old_set["ns_per_run"] / new_set["ns_per_run"], 3)
            if old_set.get("ns_per_run") and new_set.get("ns_per_run")
            else None,
        },
        "set_matrix_share_percent": {
            "before": old_set.get("share_percent"),
            "after": new_set.get("share_percent"),
        },
        "set_matrix_micro_ms": {
            "before": old_micro,
            "after": new_micro,
            "speedup": round(old_micro / new_micro, 3) if old_micro and new_micro else None,
        },
        "mul_crt_hot_us_control": {"before": old_mul, "after": new_mul},
        "prover_total_ms": {
            "before": old_total,
            "after": new_total,
            "speedup": round(old_total / new_total, 3) if old_total and new_total else None,
        },
        "verify_ms": {
            "before": old_verify,
            "after": new_verify,
            "speedup": round(old_verify / new_verify, 3) if old_verify and new_verify else None,
        },
        "proof_verified_both": after["verification"]["rust_verifier_returncode"] == 0
        and after["verification"]["python_verifier"] is True,
    }
    return result


def binary_summary() -> dict:
    """Which binaries produced the measurement: path, size, mtime and SHA-256."""
    summary = {}
    for label, path in (
        ("prove_request", F1.PROVE_BIN),
        ("verify_request", F1.VERIFY_BIN),
        ("f1_profile", F1.PROFILE_BIN),
    ):
        if path.exists():
            data = path.read_bytes()
            summary[label] = {
                "path": str(path),
                "bytes": len(data),
                "mtime_utc": datetime.fromtimestamp(
                    path.stat().st_mtime, tz=timezone.utc
                ).isoformat(),
                "sha256": sha256(data),
            }
        else:
            summary[label] = {"path": str(path), "missing": True}
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True, help="label for this measurement, e.g. before/after")
    parser.add_argument("--work", default=None, help="directory for request/proof files")
    parser.add_argument("--repeats", type=int, default=3, help="proof runs (determinism check)")
    parser.add_argument("--profile-runs", type=int, default=PROFILE_RUNS)
    parser.add_argument("--profile-seed", type=int, default=PROFILE_SEED)
    parser.add_argument("--proof-seed", type=int, default=PROOF_SEED)
    parser.add_argument("--no-profile", action="store_true", help="skip the F-1 profile run")
    parser.add_argument(
        "--fresh-capture",
        action="store_true",
        help="rebuild the spend instead of reusing a cached capture in the work directory",
    )
    parser.add_argument(
        "--prove-bin", default=None, help="override the shipped prover binary (for A/B)"
    )
    parser.add_argument(
        "--verify-bin", default=None, help="override the shipped verifier binary (for A/B)"
    )
    parser.add_argument(
        "--profile-bin", default=None, help="override the F-1 profile binary (for A/B)"
    )
    parser.add_argument("--out", default=None, help="result JSON path")
    parser.add_argument("--compare", default=None, help="a previous result JSON to diff against")
    parser.add_argument("--keep", action="store_true", help="keep the request/proof work files")
    arguments = parser.parse_args(argv)

    # A/B overrides: point the measurement at saved pre-change binaries.
    if arguments.prove_bin:
        F1.PROVE_BIN = Path(arguments.prove_bin)
    if arguments.verify_bin:
        F1.VERIFY_BIN = Path(arguments.verify_bin)
    if arguments.profile_bin:
        F1.PROFILE_BIN = Path(arguments.profile_bin)

    work = work_directory(arguments.work)
    print(f"work directory: {work}")
    print("  (this directory holds the witness secret and is deleted by the caller)")

    started = datetime.now(timezone.utc)
    summary, requests = capture_requests(work, arguments.fresh_capture)
    print(
        f"{'reused' if summary.get('reused_capture') else 'captured'} "
        f"{len(requests)} requests: {summary['request_bytes']} bytes"
    )

    profile = None
    if not arguments.no_profile:
        print(f"profiling request 0 ({arguments.profile_runs} runs)...")
        profile = profile_summary(
            profile_run(
                requests[0]["path"], arguments.profile_runs, arguments.profile_seed
            )
        )
        print(
            f"  set matrix: {profile['stages']['set_matrix']['ns_per_run'] / 1e6:.3f} ms/run, "
            f"{profile['stages']['set_matrix']['share_percent']:.2f}% of prover; "
            f"micro {profile['micro']['set_matrix_ms']:.3f} ms"
        )
        print(
            f"  prover median {profile['median_total_ms']:.3f} ms, "
            f"verify median {profile['median_verify_ms']:.3f} ms, "
            f"all verified: {profile['all_verified']}"
        )

    print(f"proving request 0 ({arguments.repeats} runs, seed {arguments.proof_seed})...")
    proof = proof_run(
        requests[0]["path"], work, arguments.proof_seed, arguments.repeats
    )
    print(
        f"  proof {proof['bytes']} bytes sha256 {proof['sha256']} "
        f"({proof['prove_median_seconds']:.3f} s, identical across repeats: "
        f"{proof['identical_across_repeats']})"
    )

    verification = verify_run(requests[0]["path"], Path(proof["path"]), requests[0]["item"])
    print(
        f"  Rust verifier rc={verification['rust_verifier_returncode']}, "
        f"Python oracle verifier={verification['python_verifier']}"
    )

    result = {
        "tag": arguments.tag,
        "generated_at_utc": started.isoformat(),
        "binaries": binary_summary(),
        "request": {
            "inputs": len(requests),
            "request_bytes": summary["request_bytes"],
            "request_sha256": summary["request_sha256"],
            "request_shape": summary["request_shape"],
        },
        "proof": {key: value for key, value in proof.items() if key != "path"},
        "verification": verification,
        "profile": profile,
    }
    if arguments.compare:
        result["comparison"] = compare(Path(arguments.compare), result)

    stem = f"set-matrix-slot-{arguments.tag}"
    out = Path(arguments.out) if arguments.out else RESULTS / f"{stem}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")

    if arguments.compare:
        comparison = result["comparison"]
        print("\nbefore -> after")
        print(
            f"  set matrix stage : {comparison['set_matrix_stage_ns_per_run']['before'] / 1e6:8.3f} ms"
            f" -> {comparison['set_matrix_stage_ns_per_run']['after'] / 1e6:8.3f} ms"
            f"  ({comparison['set_matrix_stage_ns_per_run']['speedup']}x)"
        )
        print(
            f"  set matrix micro : {comparison['set_matrix_micro_ms']['before']:8.3f} ms"
            f" -> {comparison['set_matrix_micro_ms']['after']:8.3f} ms"
            f"  ({comparison['set_matrix_micro_ms']['speedup']}x)"
        )
        print(
            f"  prover median    : {comparison['prover_total_ms']['before']:8.3f} ms"
            f" -> {comparison['prover_total_ms']['after']:8.3f} ms"
            f"  ({comparison['prover_total_ms']['speedup']}x)"
        )
        print(
            f"  verify median    : {comparison['verify_ms']['before']:8.3f} ms"
            f" -> {comparison['verify_ms']['after']:8.3f} ms"
            f"  ({comparison['verify_ms']['speedup']}x)"
        )
        print(f"  request unchanged: {comparison['request_sha256_equal']}")
        print(f"  proof bytes equal: {comparison['proof_sha256_equal']}")
        print(f"  proofs verified  : {comparison['proof_verified_both']}")
        if not comparison["proof_sha256_equal"]:
            print("\nBYTE IDENTITY FAILED -- this is a bug, not an optimisation.")

    if not arguments.keep and arguments.work is None:
        # The request and proof carry the witness; only measurements belong on disk.
        for request in requests:
            request["path"].unlink(missing_ok=True)
        (work / "capture.pkl").unlink(missing_ok=True)
        for name in ("proof.bin",):
            (work / name).unlink(missing_ok=True)
        for index in range(arguments.repeats):
            (work / f"proof_{index}.bin").unlink(missing_ok=True)
    elif not arguments.keep:
        print(
            "NOTE: the explicit --work directory still holds the witness request; "
            "delete it when the measurements are done."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
