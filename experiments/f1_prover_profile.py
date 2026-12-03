"""F-1: profile the real prover and measure the device-class cost and memory floor.

PLAN F-1's done-when names a **phone-class device**, and there is no phone on this
machine. This script does the part that is measurable here, and says what it cannot:

* builds a **real 2-input, 2-output spend** with the real wallet, the real testnet
  parameters and the shipped Rust prover, and captures the exact proving requests the
  wallet hands to `prove_request.exe`;
* times the shipped `prove_request.exe` on those requests (median of N), checks each
  proof with the shipped `verify_request.exe`, and records the child's **peak working
  set** -- the memory floor of one proof;
* runs an **instrumented copy of the shipped prover** (`experiments/f1_prover_profile/`,
  generated from `proof_rust/src/prover.rs` by `make_profile_sources.py`) on the same
  request, to attribute a real proof's time across stages and operations and to measure
  the prover's own heap peak;
* times one Python-reference proof on the same statement, so the "128.5 s per spend in
  Python" figure in PLAN.md can be checked against this machine instead of quoted;
* records the machine's cache sizes and the hot-cache vs cold-cache multiplication
  ratio, which is the measured basis for the desktop-to-phone multiplier in
  `docs/F1-PROVER-DEVICE-FIT.md`.

What is deliberately not claimed: there is no phone measurement, and the phone number
in the document is an inference with a stated multiplier and sensitivity.

    python experiments/f1_prover_profile.py                # full run (~1-2 min)
    python experiments/f1_prover_profile.py --skip-python  # skip the Python reference proof

The request files contain the witness secret, so they are written to a temporary
directory and deleted; the result JSON records only their SHA-256 digests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_core.candidate_b.lattice import setmembership as S  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import prover, rust_backend  # noqa: E402
from radix_testnet.wallet import Wallet  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "f1-results"
PROFILE_BIN = HERE / "f1_prover_profile" / "target" / "release" / "f1_profile.exe"
PROVE_BIN = ROOT / "proof_rust" / "target" / "release" / "prove_request.exe"
VERIFY_BIN = ROOT / "proof_rust" / "target" / "release" / "verify_request.exe"

ALICE_SEED = b"radix-f1-device-alice-v1"
BOB_SEED = b"radix-f1-device-bob-v1"
SPEND_SEED = 17
ALICE_NOTES = (3_000, 4_000)
SPEND_VALUE = 6_000
FEE = 10


# --------------------------------------------------------------------- memory


def peak_mib(pid: int) -> float | None:
    """Peak working set of a live process, in MiB. Pure stdlib on Windows."""
    try:
        import psutil  # optional: only the experiment uses it

        process = psutil.Process(pid)
        info = process.memory_info()
        return getattr(info, "peak_wset", info.rss) / (1024 * 1024)
    except Exception:
        pass
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    handle = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)  # QUERY_INFORMATION|VM_READ
    if not handle:
        return None
    try:
        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return None
        return counters.PeakWorkingSetSize / (1024 * 1024)
    finally:
        kernel32.CloseHandle(handle)


def run_measured(command: list[str], timeout: float = 600.0, stdin_bytes: bytes | None = None) -> dict:
    """Run a child, poll its peak working set, return timing, output and memory.

    `stdin_bytes` exists because the prover takes its request on stdin: the request holds the spend secret, and
    C-10 M2/M3 removed it from the filesystem. A prover call with no stdin would block forever, so the caller
    must pass the bytes rather than letting the child inherit the terminal.
    """
    start = time.perf_counter()
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(ROOT),
    )
    if stdin_bytes is not None and process.stdin is not None:
        # The child reads the request first thing, so it drains this pipe as we write. Closing it afterwards is
        # what tells the child the request ended. Feeding it at the end instead deadlocks: the poll loop below
        # would wait for a process that is waiting for its stdin.
        process.stdin.write(stdin_bytes)
        process.stdin.close()
        process.stdin = None  # so the drain below does not try to close it twice
    observed = 0.0
    while process.poll() is None:
        value = peak_mib(process.pid)
        if value is not None and value > observed:
            observed = value
        if time.perf_counter() - start > timeout:
            process.kill()
            raise RuntimeError(f"timeout running {command}")
        time.sleep(0.002)
    # Read the (small) output after the child has exited; it fits in the pipe buffer. `communicate` is not used
    # because it would try to manage the stdin we already closed.
    stdout = process.stdout.read() if process.stdout is not None else b""
    stderr = process.stderr.read() if process.stderr is not None else b""
    process.wait()
    elapsed = time.perf_counter() - start
    return {
        "seconds": elapsed,
        "returncode": process.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "peak_rss_mib": round(observed, 1),
    }


def measure_self_peak(action) -> tuple[object, float]:
    """Run `action` in this process while sampling this process's peak working set."""
    peak = 0.0
    stop = threading.Event()

    def poll() -> None:
        nonlocal peak
        while not stop.is_set():
            value = peak_mib(os.getpid())
            if value is not None and value > peak:
                peak = value
            time.sleep(0.02)

    thread = threading.Thread(target=poll, daemon=True)
    thread.start()
    try:
        result = action()
    finally:
        stop.set()
        thread.join(timeout=2.0)
    return result, round(peak, 1)


# --------------------------------------------------------------------- spend


def build_real_spend() -> tuple[dict, list[dict], float, object, object]:
    """Build a real 2-in/2-out spend and capture the proving requests it used.

    The capture is a wrapper around `rust_backend.build_request`, which is the one
    function that serialises a proving request. Capturing there means the request
    measured below is byte-for-byte the one the wallet actually used, not one rebuilt
    from a test rig.

    Returns `(summary, captured, build_seconds, spend, chain)`; the spend and chain are
    returned so a soak harness can encode the real envelope the spend would put on the
    wire without rebuilding it.
    """
    if not rust_backend.available():
        raise SystemExit(
            f"the Rust prover is not usable: {rust_backend.stale() or PROVE_BIN}"
        )
    prover.set_backend("rust")

    parameters = P.parameters()
    alice = Wallet(seed=ALICE_SEED, parameters=parameters)
    bob = Wallet(seed=BOB_SEED, parameters=parameters)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis(
        [(alice.accounts[index].public, value) for index, value in enumerate(ALICE_NOTES)]
    )
    alice.scan(chain)

    captured: list[dict] = []
    original = rust_backend.build_request

    def capture(keys, statement, secret, index, message, relations=()):
        request = original(keys, statement, secret, index, message, relations)
        captured.append(
            {
                "request": request,
                "keys": keys,
                "statement": statement,
                "secret": secret,
                "index": index,
                "message": message,
            }
        )
        return request

    rust_backend.build_request = capture  # type: ignore[assignment]
    start = time.perf_counter()
    try:
        payee = bob.receiving_address(0)
        spend, _indices = alice.build_spend(
            chain, payee, SPEND_VALUE, FEE, random.Random(SPEND_SEED)
        )
    finally:
        rust_backend.build_request = original  # type: ignore[assignment]
    build_seconds = time.perf_counter() - start
    if len(captured) != 2:
        raise SystemExit(f"expected a 2-input spend to produce 2 proving requests, got {len(captured)}")

    summary = {
        "inputs": len(captured),
        "outputs": len(spend.outputs),
        "value_atoms": SPEND_VALUE,
        "fee_atoms": FEE,
        "wallet_build_seconds": round(build_seconds, 3),
        "wallet_build_seconds_per_input": round(build_seconds / len(captured), 3),
        "signature_bytes": [len(signature.encode()) for signature in spend.signatures],
        "request_bytes": [len(item["request"]) for item in captured],
        "request_sha256": [hashlib.sha256(item["request"]).hexdigest() for item in captured],
        "request_shape": [
            {
                "depth": item["statement"].depth,
                "rows": len(item["statement"].matrix),
                "ring": len(item["statement"].keys),
            }
            for item in captured
        ],
    }
    return summary, captured, build_seconds, spend, chain


# --------------------------------------------------------------------- measure


def measure_rust_prover(captured: list[dict], work: Path, rounds: int) -> dict:
    """Time the shipped prover on the real requests, and the shipped verifier on the proofs."""
    results = []
    for index, item in enumerate(captured):
        proofs: list[bytes] = []
        prove_seconds: list[float] = []
        prove_peaks: list[float] = []
        attempts: list[int] = []
        for run in range(rounds):
            proof_path = work / f"proof_{index}_{run}.bin"
            # C-10 C1 removed the mask seed from argv; C-10 M2/M3 removed the request file. The child derives
            # its stream from the request, which arrives on stdin.
            measured = run_measured(
                [str(PROVE_BIN), str(proof_path)], stdin_bytes=item["request"]
            )
            if measured["returncode"] != 0:
                raise RuntimeError(
                    f"prove_request failed: {measured['stderr'].decode(errors='replace')}"
                )
            proof_bytes = proof_path.read_bytes()
            proofs.append(proof_bytes)
            prove_seconds.append(measured["seconds"])
            prove_peaks.append(measured["peak_rss_mib"])
            attempts.append(_attempts_from_stderr(measured["stderr"]))

        verify_seconds = []
        verified = []
        verify_peaks = []
        # The verifier keeps the file protocol: its request is public, and this is the shape the node uses.
        verify_request_path = work / f"verify_request_{index}.bin"
        verify_request_path.write_bytes(item["request"])
        verify_path = work / f"proof_verify_{index}.bin"
        verify_path.write_bytes(proofs[0])
        for _ in range(min(rounds, 5)):
            measured = run_measured([str(VERIFY_BIN), str(verify_request_path), str(verify_path)])
            verify_seconds.append(measured["seconds"])
            verify_peaks.append(measured["peak_rss_mib"])
            verified.append(measured["returncode"] == 0)

        results.append(
            {
                "input": index,
                "prove_seconds": [round(value, 4) for value in prove_seconds],
                "prove_median_seconds": round(statistics.median(prove_seconds), 4),
                "prove_min_seconds": round(min(prove_seconds), 4),
                "prove_p95_seconds": round(_percentile(prove_seconds, 0.95), 4),
                "prove_peak_rss_mib": max(prove_peaks),
                "attempts": attempts,
                "attempts_mean": round(statistics.mean(attempts), 2),
                "proof_bytes": len(proofs[0]),
                "verify_seconds": [round(value, 4) for value in verify_seconds],
                "verify_median_seconds": round(statistics.median(verify_seconds), 4),
                "verify_peak_rss_mib": max(verify_peaks),
                "verified": verified,
            }
        )
    return {
        "inputs": results,
        "spend_median_seconds": round(sum(item["prove_median_seconds"] for item in results), 4),
        "spend_peak_rss_mib": max(item["prove_peak_rss_mib"] for item in results),
        "proof_bytes": results[0]["proof_bytes"],
    }


def measure_profile(captured: list[dict], work: Path, rounds: int) -> dict:
    """Run the instrumented prover on the captured request and parse its JSON."""
    if not PROFILE_BIN.exists():
        return {
            "error": f"{PROFILE_BIN} is not built",
            "build": "cargo build --release --manifest-path experiments/f1_prover_profile/Cargo.toml",
        }
    request_path = work / "request_0.bin"
    if not request_path.exists():
        request_path.write_bytes(captured[0]["request"])
    measured = run_measured([str(PROFILE_BIN), str(request_path), str(rounds), "424242"])
    if measured["returncode"] != 0:
        raise RuntimeError(
            f"f1_profile failed: {measured['stderr'].decode(errors='replace')}"
        )
    payload = json.loads(measured["stdout"].decode())
    payload["process_peak_rss_mib"] = measured["peak_rss_mib"]
    payload["process_seconds"] = round(measured["seconds"], 3)
    # Aggregate across the runs so stage shares are not read off one lucky attempt mix.
    runs = payload.get("runs", [])
    if runs:
        stage_count = len(runs[0]["stage_ns"])
        totals = [0] * stage_count
        enters = [0] * stage_count
        muls = [0] * stage_count
        for run in runs:
            totals = [a + b for a, b in zip(totals, run["stage_ns"])]
            enters = [a + b for a, b in zip(enters, run["stage_enters"])]
            muls = [a + b for a, b in zip(muls, run["stage_muls"])]
        grand_total = sum(totals)
        payload["aggregate"] = {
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
    return payload


def measure_attempt_distribution(captured: dict, work: Path, count: int) -> dict:
    """Run the shipped prover `count` times over DISTINCT requests and record attempt counts.

    Rejection sampling is stochastic, so a per-proof timing without its attempt count is not a
    measurement of this prover. But since C-10 C1 the mask stream is keyed by the proving request,
    which makes the prover deterministic per request: reusing one captured request for every
    sample produces a "distribution" that is a single point (measured: 16 runs of one request,
    exactly 3 attempts each). A distribution therefore needs distinct requests.

    Each sample is a fresh spend, built the same way the wallet builds one, and the request is
    captured from `build_request` -- the function that really serialises it. That costs a spend
    build per sample (~1.2 s), which is why this is a profiling tool and not a test.
    """
    attempts: list[int] = []
    seconds: list[float] = []
    requests: list[bytes] = []
    for run in range(count):
        # A distinct spend per sample, with distinct secrets and statement.
        _summary, sample_captured, _build_seconds, _spend, _chain = build_real_spend()
        request = sample_captured[0]["request"]
        if requests and request == requests[-1]:
            raise RuntimeError(
                "the profiler produced two identical requests; the attempt distribution would be a "
                "repeated measurement of one proof, which is the defect this sampling exists to avoid"
            )
        requests.append(request)
        proof_path = work / f"proof_dist_{run % 4}.bin"
        measured = run_measured(
            [str(PROVE_BIN), str(proof_path)], stdin_bytes=request
        )
        if measured["returncode"] != 0:
            raise RuntimeError(
                f"prove_request failed: {measured['stderr'].decode(errors='replace')}"
            )
        attempts.append(_attempts_from_stderr(measured["stderr"]))
        seconds.append(measured["seconds"])
    ordered_attempts = sorted(attempts)
    ordered_seconds = sorted(seconds)
    return {
        "proofs": count,
        "distinct_requests": len({request for request in requests}),
        "attempts": attempts,
        "attempts_mean": round(statistics.mean(attempts), 2),
        "attempts_median": statistics.median(attempts),
        "attempts_p95": ordered_attempts[max(0, math.ceil(0.95 * count) - 1)],
        "attempts_max": max(attempts),
        "max_attempts_allowed_by_prover": 64,
        "seconds": [round(value, 4) for value in seconds],
        "seconds_median": round(statistics.median(seconds), 4),
        "seconds_p95": round(ordered_seconds[max(0, math.ceil(0.95 * count) - 1)], 4),
        "seconds_max": round(max(seconds), 4),
    }


def measure_python(captured: dict) -> dict:
    """Time one Python-reference proof on the same captured statement.

    Rejection sampling makes one proof's cost a random variable on this implementation
    too, so the attempt count and the number of set-matrix builds are recorded with the
    time. The 2-input spend is derived as 2x and labelled as a derivation.
    """
    keys = captured["keys"]
    statement = captured["statement"]
    secret = captured["secret"]
    index = captured["index"]
    message = captured["message"]

    attempts = [0]
    set_matrices = [0]
    original_prove_once = getattr(S, "_prove_once", None)
    original_set_matrix = getattr(S, "_set_matrix", None)

    def counting_prove_once(*args, **kwargs):
        attempts[0] += 1
        return original_prove_once(*args, **kwargs)

    def counting_set_matrix(*args, **kwargs):
        set_matrices[0] += 1
        return original_set_matrix(*args, **kwargs)

    if original_prove_once is not None:
        S._prove_once = counting_prove_once  # type: ignore[attr-defined]
    if original_set_matrix is not None:
        S._set_matrix = counting_set_matrix  # type: ignore[attr-defined]

    def action():
        try:
            return S.prove(keys, statement, secret, index, message, random.Random(2026))
        finally:
            if original_prove_once is not None:
                S._prove_once = original_prove_once  # type: ignore[attr-defined]
            if original_set_matrix is not None:
                S._set_matrix = original_set_matrix  # type: ignore[attr-defined]

    start = time.perf_counter()
    proof, peak = measure_self_peak(action)
    elapsed = time.perf_counter() - start
    return {
        "one_proof_seconds": round(elapsed, 2),
        "attempts": attempts[0],
        "attempts_are_random": "rejection sampling; the same proof costs more when more attempts are needed",
        "set_matrix_builds": set_matrices[0],
        "seconds_per_attempt": round(elapsed / attempts[0], 2) if attempts[0] else None,
        "two_input_spend_seconds_derived": round(2 * elapsed, 2),
        "derivation": "2 x one measured proof; the Rust per-input timings show the cost is linear in inputs",
        "proof_bytes": proof.size_bytes,
        "process_peak_rss_mib": peak,
        "process_peak_rss_note": "peak of THIS harness process, which also holds the statement and wallet; an upper bound on the Python prover's own peak",
    }


def _attempts_from_stderr(stderr: bytes) -> int:
    text = stderr.decode(errors="replace")
    marker = "proved in "
    if marker not in text:
        return 0
    tail = text.split(marker, 1)[1]
    return int(tail.split(" ", 1)[0])


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[int(position)]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def secrets_seed(index: int, run: int) -> int:
    """A fresh per-proof prover seed. Never a constant: see rust_backend._prover_seed."""
    material = hashlib.sha256(f"f1-device-{index}-{run}".encode()).digest()
    return int.from_bytes(material[:8], "little")


# --------------------------------------------------------------------- machine


def machine_summary() -> dict:
    summary: dict = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": platform.python_version(),
        "cpu_count_logical": os.cpu_count(),
    }
    try:
        import psutil

        summary["cpu_percent_at_measurement"] = psutil.cpu_percent(interval=0.3)
        summary["ram_gib"] = round(
            psutil.virtual_memory().total / (1024**3), 2
        )
    except Exception as error:  # pragma: no cover - diagnostics only
        summary["psutil_error"] = str(error)
    if os.name == "nt":
        try:
            command = (
                "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,"
                "NumberOfLogicalProcessors,MaxClockSpeed,L2CacheSize,L3CacheSize,"
                "CurrentClockSpeed | ConvertTo-Json -Compress"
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
        try:
            command = (
                "$os = Get-CimInstance Win32_OperatingSystem; "
                "[pscustomobject]@{Caption=$os.Caption;Version=$os.Version;"
                "TotalVisibleMemorySize=$os.TotalVisibleMemorySize} | ConvertTo-Json -Compress"
            )
            output = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=30,
            )
            parsed = json.loads(output.stdout)
            summary["os"] = parsed[0] if isinstance(parsed, list) else parsed
        except Exception as error:  # pragma: no cover - diagnostics only
            summary["os_error"] = str(error)
    return summary


def binary_summary() -> dict:
    entries = {}
    for label, path in (("prove_request", PROVE_BIN), ("verify_request", VERIFY_BIN), ("f1_profile", PROFILE_BIN)):
        entries[label] = {
            "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
            "exists": path.exists(),
            "bytes": path.stat().st_size if path.exists() else None,
            "mtime_utc": (
                datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
                if path.exists()
                else None
            ),
        }
    entries["rust_backend_available"] = rust_backend.available()
    entries["rust_backend_staleness"] = rust_backend.stale()
    return entries


# --------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=15, help="shipped-prover repetitions per input")
    parser.add_argument("--profile-rounds", type=int, default=5, help="instrumented-prover repetitions")
    parser.add_argument(
        "--attempt-sweep", type=int, default=64, help="fresh-seed proofs for the attempt distribution"
    )
    parser.add_argument("--skip-python", action="store_true", help="skip the slow Python reference proof")
    parser.add_argument("--out", type=Path, default=RESULTS / "prover-profile.json")
    arguments = parser.parse_args(argv)

    RESULTS.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)

    summary, captured, build_seconds, _spend, _chain = build_real_spend()
    with tempfile.TemporaryDirectory(prefix="radix-f1-profile-") as temporary:
        work = Path(temporary)
        rust = measure_rust_prover(captured, work, arguments.rounds)
        distribution = measure_attempt_distribution(captured[0], work, arguments.attempt_sweep)
        profile = measure_profile(captured, work, arguments.profile_rounds)

    python_result = None
    if not arguments.skip_python:
        print("measuring one Python reference proof (this takes minutes)...", flush=True)
        python_result = measure_python(captured[0])

    payload = {
        "generated_at_utc": started.isoformat(),
        "item": "PLAN F-1 -- prover on target devices",
        "machine": machine_summary(),
        "binaries": binary_summary(),
        "spend": summary,
        "rust_shipped": rust,
        "attempt_distribution": distribution,
        "profile": profile,
        "python_reference": python_result,
        "notes": [
            "All seconds are wall clock. prove_request/verify_request include process start and "
            "request/proof file I/O, which is the deployed subprocess seam.",
            "Peak RSS is the child's PeakWorkingSetSize, polled every ~2 ms; it is a lower "
            "bound on the allocation-relevant peak and is taken as the max over runs.",
            "The Python figure is one measured proof; the 2-input spend is derived as 2x and "
            "labelled as a derivation.",
            "No phone was measured. Phone projections live in docs/F1-PROVER-DEVICE-FIT.md.",
        ],
    }
    arguments.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(
        {
            "out": str(arguments.out),
            "prove_median_seconds": [item["prove_median_seconds"] for item in rust["inputs"]],
            "attempts_mean": [item["attempts_mean"] for item in rust["inputs"]],
            "proof_bytes": rust["proof_bytes"],
            "prove_peak_rss_mib": [item["prove_peak_rss_mib"] for item in rust["inputs"]],
            "verify_median_seconds": [item["verify_median_seconds"] for item in rust["inputs"]],
            "wallet_build_seconds": summary["wallet_build_seconds"],
            "attempt_distribution": {
                key: distribution[key]
                for key in ("proofs", "attempts_mean", "attempts_median", "attempts_p95",
                            "attempts_max", "seconds_median", "seconds_max")
            },
            "profile_peak_rss_mib": profile.get("process_peak_rss_mib"),
            "python": python_result,
        },
        indent=2,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
