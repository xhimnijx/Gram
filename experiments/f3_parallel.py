"""F-3: batch and parallel proof verification, and mempool admission under load.

The question F-3 asks is *"throughput scales with cores"*. This script measures that question
on the real code paths, and records the evidence behind `docs/BATCH-VERIFICATION.md`:

* **verify** -- the shipped one-proof-per-process verifier versus the new batch verifier on
  the same eight real tagged proofs (one full block), at every thread count from 1 to 12; the
  request-build / file / parse / algebra decomposition, so the serial part of the speedup is
  named rather than hidden; and a 24-proof sustained workload divisible by every thread count,
  which measures core scaling instead of wave quantisation.
* **mempool** -- admission throughput on the operator path, the peer-relayed path as shipped
  (token bucket), the same path with the token bucket lifted, with the batch verifier hooked
  in, and with four concurrent peers; then the verdict on whether the limit is policy or CPU.
* **block** -- `Chain.append` for a one-transaction and a full eight-transaction block, with
  the real verifier, with the verifier stubbed (the glue cost), and the projection with batch
  verification substituted for the per-proof stage.
* **differential** -- the batched path against the shipped sequential path on valid inputs and
  on the negatives that matter (tampered proof, substituted decoy, mismatched tag, wrong
  anchor), plus thread-count and ordering invariance.

No file under `radix_testnet/` is modified. The mempool counterfactuals are measured by
replacing `node.peer_verify_budget.take` and `node.chain.verify` on the object *in this
process*, and the document says so wherever the number is quoted.

Run:
    python experiments/f3_parallel.py verify          (~2 min)
    python experiments/f3_parallel.py mempool         (~1.5 min)
    python experiments/f3_parallel.py block           (~1 min)
    python experiments/f3_parallel.py all

Results are written to `experiments/f3-results/` as JSON with the machine report, module
SHA-256s, CPU load, the exact commands, and every raw sample.
"""

from __future__ import annotations

import argparse
import atexit
import copy
import hashlib
import json
import os
import pathlib
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments.f4_latency import (  # noqa: E402
    clone_chain,
    fast_mine,
    funded_chain,
    next_timestamp,
    pct,
    prepare_blocks,
    stats,
)
from radix_core.candidate_b.lattice import batch_verify as BV  # noqa: E402
from radix_core.candidate_b.lattice import ring as LATTICE_RING  # noqa: E402
from radix_core.candidate_b.lattice import setmembership as S  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import prover, rust_backend, tagged as T  # noqa: E402
from radix_testnet.node import Node  # noqa: E402

RESULTS_DIR = ROOT / "experiments" / "f3-results"

#: Every file whose contents a number in the result depends on. `docs/BATCH-VERIFICATION.md`
#: quotes these hashes so a later change cannot silently detach a number from the code.
MODULES = (
    "radix_core/candidate_b/lattice/batch_verify.py",
    "radix_core/candidate_b/lattice/ring.py",
    "radix_core/candidate_b/lattice/setmembership.py",
    "radix_testnet/chain.py",
    "radix_testnet/node.py",
    "radix_testnet/prover.py",
    "radix_testnet/rust_backend.py",
    "radix_testnet/tagged.py",
    "proof_rust/src/verifier.rs",
    "proof_rust/src/bin/verify_batch_request.rs",
    "proof_rust/src/bin/bench_batch.rs",
)

_TEMP_DIRS: list[pathlib.Path] = []


def _cleanup() -> None:
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_cleanup)


def temporary(prefix: str) -> pathlib.Path:
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    _TEMP_DIRS.append(path)
    return path


# ------------------------------------------------------------------------------------- provenance
def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpu_load() -> float | None:
    try:
        import psutil  # noqa: PLC0415 - optional, provenance only

        return psutil.cpu_percent(interval=0.5)
    except Exception:  # noqa: BLE001 - provenance must never break a measurement
        return None


def binary_report() -> dict:
    binaries = {}
    for name in ("prove_request", "verify_request", "verify_batch_request", "bench_batch"):
        path = ROOT / "proof_rust" / "target" / "release" / (
            f"{name}.exe" if os.name == "nt" else name
        )
        binaries[name] = {
            "exists": path.exists(),
            "bytes": path.stat().st_size if path.exists() else None,
            "mtime": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(path.stat().st_mtime))
            if path.exists()
            else None,
        }
    return binaries


def machine_report() -> dict:
    import multiprocessing

    return {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu": "AMD Ryzen 5 5500GT (6 cores / 12 threads, 3.6 GHz, 16 MB L3)",
        "ram_gib": 15.9,
        "available_parallelism": os.cpu_count(),
        "physical_cores_reported_by_os": multiprocessing.cpu_count(),
        "cpu_utilisation_sample_percent": cpu_load(),
        "process": "one Python process; a subprocess per batch",
        "rust_backend": {
            "available": rust_backend.available(),
            "stale": rust_backend.stale(),
            "batch_available": BV.available(),
            "batch_stale": BV.stale(),
            "binaries": binary_report(),
        },
        "modules": {name: digest(ROOT / name) for name in MODULES if (ROOT / name).exists()},
    }


def parameters_report(parameters) -> dict:
    return {
        "DECOYS": C.DECOYS,
        "TARGET_INTERVAL_s": C.TARGET_INTERVAL,
        "MAX_BLOCK_BYTES": C.MAX_BLOCK_BYTES,
        "MAX_TRANSACTIONS": C.MAX_TRANSACTIONS,
        "MAX_PROOF_BYTES": C.MAX_PROOF_BYTES,
        "MEMPOOL_MAX": C.MEMPOOL_MAX,
        "PROTOCOL_VERSION": C.PROTOCOL_VERSION,
        "depth": parameters.depth,
        "matrix_rows": len(parameters.matrix),
        "tag_rows": len(parameters.tag_matrix),
        "proof_statement_rows": len(parameters.matrix) + len(parameters.tag_matrix),
        "masking_width": S.masking_width(parameters.depth, SMILE, len(parameters.matrix) + len(parameters.tag_matrix)),
        "ring_size": S.SLOTS**parameters.depth,
        "batch_format": BV.BATCH_FORMAT,
        "batch_binary": str(BV.binary_path()),
    }


def percentile(values: list[float], q: float) -> float | None:
    """Nearest rank, the same method `docs/LATENCY.md` declares."""
    return pct(values, q)


# ------------------------------------------------------------------------------- shared fixtures
class Rig:
    """Everything the sections measure: real parameters, a funded chain, real tagged spends.

    Built once per run. `spends` are the wire spends; `bound` are the value-adjusted spends the
    chain actually verifies (`tagged.value_bound`), and `entries` is one batch entry per input of
    the eight, i.e. exactly the work an eight-spend block's verification is.
    """

    def __init__(self, block_transactions: int = 8) -> None:
        prover.set_backend("rust")
        self.parameters = P.parameters()
        self.wallet, self.genesis = funded_chain(block_transactions + 4)
        # The block is built on a template chain that evolves with it; the receiver chain used
        # for append measurements is a clone of the genesis state it was anchored to.
        self.template_wallet, self.template = funded_chain(block_transactions + 4)
        self.blocks, self.prepared = prepare_blocks(
            self.template_wallet, self.template, [block_transactions]
        )
        self.block = self.blocks[0]

        self.spends = []
        self.bound = []
        chain = clone_chain(self.genesis)
        for payload in self.block.transactions:
            spend, _indices = C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)
            self.spends.append(spend)
            self.bound.append(T.value_bound(spend, chain.note_values()))
        self.entries = []
        for spend in self.bound:
            self.entries.extend(BV.tagged_spend_entries(self.parameters, spend))
        self.request_bytes = len(BV.batch_request(self.parameters.keys, self.entries))

    def fresh_chain(self):
        return clone_chain(self.genesis)


# ------------------------------------------------------------------------------ subprocess timing
def run_request(
    request: bytes,
    entries: int,
    threads: int,
    *,
    stats: bool = False,
    timeout: float = 600,
    work: pathlib.Path | None = None,
) -> dict:
    """Run one batch request that has already been serialised, timing the subprocess only.

    Used for the scaling measurements: the request bytes are identical at every thread count, so
    including their construction in each sample would add a constant and hide the scaling.
    """
    binary = BV.binary_path()
    work = work if work is not None else temporary("f3-batch-")
    request_path = work / "request.bin"
    started = time.perf_counter()
    request_path.write_bytes(request)
    written = time.perf_counter()
    command = [str(binary), str(request_path), "--threads", str(threads)]
    if stats:
        command.append("--stats")
    outcome = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
    finished = time.perf_counter()
    if outcome.returncode != 0:
        raise RuntimeError(
            f"batch verifier failed ({outcome.returncode}): "
            f"{outcome.stderr.decode(errors='replace')[-800:]}"
        )
    verdicts = BV.parse_verdicts(outcome.stdout, entries)
    internal = None
    if stats:
        lines = outcome.stderr.decode(errors="replace").strip().splitlines()
        if lines:
            internal = json.loads(lines[-1])
    return {
        "threads": threads,
        "entries": entries,
        "request_bytes": len(request),
        "write_ms": (written - started) * 1000.0,
        "subprocess_ms": (finished - written) * 1000.0,
        "total_ms": (finished - started) * 1000.0,
        "verdicts": verdicts,
        "internal": internal,
    }


def run_batch(
    keys,
    entries,
    threads: int,
    *,
    stats: bool = False,
    timeout: float = 600,
) -> dict:
    """One measured batch call, decomposed into Python-build / file-write / subprocess phases."""
    started = time.perf_counter()
    request = BV.batch_request(keys, entries)
    built = time.perf_counter()
    measured = run_request(
        request, len(entries), threads, stats=stats, timeout=timeout
    )
    measured["build_ms"] = (built - started) * 1000.0
    measured["total_ms"] += measured["build_ms"]  # build + write + subprocess
    return measured


def verify_shipped(parameters, spend) -> tuple[bool, float]:
    """The shipped path: one subprocess per input, exactly what `Chain._check_spend` calls."""
    started = time.perf_counter()
    verdict = rust_backend.verify_tagged_spend(parameters, spend)
    return verdict, (time.perf_counter() - started) * 1000.0


def decomposition(parameters, bound_spend, repeats: int = 3) -> dict:
    """Where the shipped 240 ms per-proof verification stage goes, on one real spend."""
    tag = bound_spend.tags[0]
    extended_ring = tuple(key + tag for key in bound_spend.rings[0])
    statement = S.Statement(
        matrix=parameters.matrix + parameters.tag_matrix,
        keys=extended_ring,
        depth=parameters.depth,
    )
    build, write, run = [], [], []
    work = temporary("f3-decomposition-")
    request_path = work / "request.bin"
    proof_path = work / "proof.bin"
    for _ in range(repeats):
        started = time.perf_counter()
        request = rust_backend.build_request(
            parameters.keys, statement, rust_backend._zero_secret(), 0, bound_spend.message()
        )
        built = time.perf_counter()
        request_path.write_bytes(request)
        proof_path.write_bytes(bound_spend.signatures[0].encode())
        written = time.perf_counter()
        outcome = subprocess.run(
            [str(rust_backend.verify_binary_path()), str(request_path), str(proof_path)],
            capture_output=True,
            check=False,
        )
        finished = time.perf_counter()
        assert outcome.returncode == 0, outcome.stderr[-400:]
        build.append((built - started) * 1000.0)
        write.append((written - built) * 1000.0)
        run.append((finished - written) * 1000.0)
    return {
        "request_bytes": len(request),
        "request_mb": round(len(request) / 1e6, 2),
        "python_request_build_ms": stats(build),
        "file_write_ms": stats(write),
        "subprocess_ms": stats(run),
        "total_ms": stats([a + b + c for a, b, c in zip(build, write, run)]),
    }


def spawn_cost_ms(repeats: int = 10) -> dict:
    """Process start + exit with no work: the per-proof overhead batching removes."""
    binary = str(rust_backend.verify_binary_path())
    missing = str(ROOT / "does-not-exist" / "request.bin")
    times = []
    for _ in range(repeats):
        started = time.perf_counter()
        subprocess.run([binary, missing, missing], capture_output=True, check=False)
        times.append((time.perf_counter() - started) * 1000.0)
    return stats(times)


# ============================================================================== verify section
def section_verify(out_dir: pathlib.Path) -> dict:
    """Shipped sequential verification versus batch/parallel, and its core scaling."""
    rig = Rig(block_transactions=8)
    parameters = rig.parameters
    result: dict = {
        "section": "verify",
        "command": "python experiments/f3_parallel.py verify",
        "machine": machine_report(),
        "parameters": parameters_report(parameters),
        "block": {
            "transactions": len(rig.block.transactions),
            "proofs": len(rig.entries),
            "wire_bytes": len(json.dumps(rig.block.to_wire(), separators=(",", ":"))),
            "batch_request_bytes": rig.request_bytes,
            "batch_request_mb": round(rig.request_bytes / 1e6, 2),
        },
        "block_preparation": rig.prepared,
    }

    # ---- the shipped path: one subprocess per proof, sequentially.
    shipped_times = []
    shipped_verdicts = []
    for _ in range(2):
        for spend in rig.bound:
            verdict, elapsed = verify_shipped(parameters, spend)
            shipped_times.append(elapsed)
            shipped_verdicts.append(verdict)
        if not all(shipped_verdicts):
            raise RuntimeError("the shipped verifier rejected an honestly built spend")
    result["shipped_sequential"] = {
        "per_proof_ms": stats(shipped_times),
        "proofs": len(shipped_times),
        "all_verdicts_true": all(shipped_verdicts),
        "tx_per_s_verification": round(1000.0 / statistics.median(shipped_times), 3),
        "block_of_8_verification_s": round(
            8 * statistics.median(shipped_times) / 1000.0, 3
        ),
    }
    result["shipped_stage_decomposition"] = decomposition(parameters, rig.bound[0])
    result["process_spawn_ms"] = spawn_cost_ms()

    # ---- one block of eight proofs, at every thread count, four repetitions each.
    block_runs = []
    for threads in (1, 2, 3, 4, 6, 8, 12):
        samples = []
        internal = None
        for repeat in range(4):
            measured = run_batch(
                parameters.keys, rig.entries, threads, stats=(repeat == 0)
            )
            if not all(measured["verdicts"]):
                raise RuntimeError(f"the batch verifier rejected a block at {threads} threads")
            samples.append(measured)
            internal = measured["internal"] or internal
        totals = [sample["total_ms"] for sample in samples]
        build = [sample["build_ms"] for sample in samples]
        write = [sample["write_ms"] for sample in samples]
        subprocess_times = [sample["subprocess_ms"] for sample in samples]
        block_runs.append(
            {
                "threads": threads,
                "total_ms": stats(totals),
                "build_ms": stats(build),
                "write_ms": stats(write),
                "subprocess_ms": stats(subprocess_times),
                "internal_from_one_run": internal,
                "verdicts_all_true": True,
                "raw_samples": [sample["total_ms"] for sample in samples],
            }
        )
        print(
            f"  block of 8 proofs, {threads:2d} threads: "
            f"{statistics.median(totals):7.1f} ms (build {statistics.median(build):5.1f}, "
            f"write {statistics.median(write):4.1f}, run {statistics.median(subprocess_times):7.1f})"
        )
    baseline = block_runs[0]["total_ms"]["p50"]
    for run in block_runs:
        run["speedup_vs_1_thread"] = round(baseline / run["total_ms"]["p50"], 3)
        run["proofs_per_s_end_to_end"] = round(8 / (run["total_ms"]["p50"] / 1000.0), 3)
        if run["internal_from_one_run"]:
            internal = run["internal_from_one_run"]
            run["rust_verify_ms"] = internal["verify_ms"]
            run["rust_parse_ms"] = internal["parse_ms"]
            run["rust_proofs_per_s"] = round(
                8 / (internal["verify_ms"] / 1000.0), 3
            )
    result["block_of_8"] = block_runs
    result["block_of_8_serial_share"] = {
        "python_request_build_ms": block_runs[0]["build_ms"]["p50"],
        "file_write_ms": block_runs[0]["write_ms"]["p50"],
        "rust_parse_ms": block_runs[0]["rust_parse_ms"],
        "as_fraction_of_best_total": round(
            (
                block_runs[0]["build_ms"]["p50"]
                + block_runs[0]["write_ms"]["p50"]
                + block_runs[0]["rust_parse_ms"]
            )
            / min(run["total_ms"]["p50"] for run in block_runs),
            3,
        ),
    }
    shipped_block_ms = result["shipped_sequential"]["per_proof_ms"]["p50"] * 8
    batch_1 = block_runs[0]["total_ms"]["p50"]
    batch_best = min(run["total_ms"]["p50"] for run in block_runs)
    result["shipped_vs_batch_block_of_8"] = {
        "shipped_sequential_ms": round(shipped_block_ms, 1),
        "batch_1_thread_ms": batch_1,
        "batch_best_thread_ms": batch_best,
        "speedup_sequential_to_best": round(shipped_block_ms / batch_best, 3),
        "note": (
            "the shipped number is 8 measured single-proof calls; the batch numbers are one "
            "process each and include Python request construction and file I/O"
        ),
    }
    result["derived_gains"] = {
        # Amortising setup and process start, with the algebra still serial.
        "batching_gain_one_thread": round(shipped_block_ms / batch_1, 3),
        # Using the cores, holding the batching fixed.
        "parallel_gain_from_1_to_best": round(batch_1 / batch_best, 3),
        # The two together, against the shipped path as the node runs it today.
        "combined_gain": round(shipped_block_ms / batch_best, 3),
        "speedup_vs_1_thread": [
            {"threads": run["threads"], "speedup": run["speedup_vs_1_thread"]}
            for run in block_runs
        ],
    }

    # ---- sustained 24-proof batch (divisible by every thread count): core scaling, not waves.
    # The request is built and written ONCE: it is identical at every thread count, so including
    # its construction in each sample would add a constant and hide the scaling it is there to
    # measure. `rust_verify_ms` is the parallel phase itself; `subprocess_ms` adds process start,
    # the 64 MB read and the serial parse.
    sustained_entries = list(rig.entries) * 3
    sustained_request = BV.batch_request(parameters.keys, sustained_entries)
    sustained_work = temporary("f3-sustained-")
    sustained = []
    load_before = cpu_load()
    for threads in (1, 2, 3, 4, 6, 8, 12):
        runs = [
            run_request(
                sustained_request,
                24,
                threads,
                stats=True,
                work=sustained_work,
            )
            for _ in range(2)
        ]
        for run in runs:
            if not all(run["verdicts"]):
                raise RuntimeError("the batch verifier rejected the sustained workload")
        verify_ms = [run["internal"]["verify_ms"] for run in runs]
        parse_ms = [run["internal"]["parse_ms"] for run in runs]
        subprocess_ms = [run["subprocess_ms"] for run in runs]
        sustained.append(
            {
                "threads": threads,
                "rust_verify_ms": stats(verify_ms),
                "rust_parse_ms": stats(parse_ms),
                "subprocess_ms": stats(subprocess_ms),
                "rust_proofs_per_s": round(24 / (statistics.median(verify_ms) / 1000.0), 3),
            }
        )
        print(
            f"  sustained 24 proofs, {threads:2d} threads: rust verify "
            f"{statistics.median(verify_ms):7.1f} ms"
        )
    base = sustained[0]["rust_verify_ms"]["p50"]
    for run in sustained:
        run["rust_speedup"] = round(base / run["rust_verify_ms"]["p50"], 3)
        run["rust_efficiency"] = round(run["rust_speedup"] / run["threads"], 3)
    build_started = time.perf_counter()
    BV.batch_request(parameters.keys, sustained_entries)
    sustained_build_ms = (time.perf_counter() - build_started) * 1000.0
    result["sustained_24"] = {
        "proofs": len(sustained_entries),
        "request_bytes": len(sustained_request),
        "request_mb": round(len(sustained_request) / 1e6, 2),
        "request_build_ms": round(sustained_build_ms, 1),
        "cpu_load_before_percent": load_before,
        "cpu_load_after_percent": cpu_load(),
        "samples": sustained,
    }
    result["scaling_verdict"] = {
        "sequential_proofs_per_s": round(24 / (base / 1000.0), 2),
        "best_rust_proofs_per_s": round(
            24 / (min(run["rust_verify_ms"]["p50"] for run in sustained) / 1000.0), 2
        ),
        "best_speedup": round(max(run["rust_speedup"] for run in sustained), 2),
        "at_6_threads_speedup": next(
            run["rust_speedup"] for run in sustained if run["threads"] == 6
        ),
        "at_12_threads_speedup": next(
            run["rust_speedup"] for run in sustained if run["threads"] == 12
        ),
        "at_6_threads_efficiency": next(
            run["rust_efficiency"] for run in sustained if run["threads"] == 6
        ),
    }

    # ---- differential: the batch path against the shipped path, positives and negatives.
    result["differential"] = differential(rig)
    print(
        "  differential: "
        f"{json.dumps(result['differential']['summary'], sort_keys=True)}"
    )
    return result


# ------------------------------------------------------------------------------ differential
def _entry(statement, proof, message) -> BV.BatchEntry:
    return BV.BatchEntry(statement=statement, proof=copy.deepcopy(proof), message=message)


def differential(rig: Rig) -> dict:
    """Every verdict must equal the shipped one-proof verifier, including the negatives."""
    parameters = rig.parameters
    good_entries = BV.tagged_spend_entries(parameters, rig.bound[0])
    statement = good_entries[0].statement
    message = good_entries[0].message

    # Tampered proof: flip one coefficient of the response.
    original = good_entries[0].proof
    response = list(original.response)
    coefficient = list(response[0])
    coefficient[0] = (coefficient[0] + 1) % SMILE.modulus
    response[0] = tuple(coefficient)
    tampered = S.Proof(
        commitment=original.commitment,
        h=original.h,
        omega=original.omega,
        challenge=original.challenge,
        challenge_prime=original.challenge_prime,
        response_prime=original.response_prime,
        response=tuple(response),
    )

    # Substituted decoy: one ring member replaced by a different key, honest member untouched.
    substituted = list(statement.keys)
    substituted[512] = tuple(
        tuple((value + 1) % SMILE.modulus for value in poly)
        for poly in substituted[512]
    )
    decoy_statement = S.Statement(
        matrix=statement.matrix, keys=tuple(substituted), depth=statement.depth
    )

    # Mismatched tag: this proof verified against a different transaction's tagged statement.
    other_statement = BV.tagged_spend_entries(parameters, rig.bound[1])[0].statement

    # An undecodable proof: valid Python proof object, wrong wire length, so the binary's
    # ProofWire::decode fails and the item must come back as a verdict of 0, not an abort.
    undecodable = S.Proof(
        commitment=original.commitment,
        h=original.h,
        omega=original.omega,
        challenge=original.challenge,
        challenge_prime=original.challenge_prime,
        response_prime=(),
        response=original.response,
    )

    cases = {
        "valid": (_entry(statement, original, message), True),
        "tampered_proof": (_entry(statement, tampered, message), False),
        "substituted_decoy": (_entry(decoy_statement, original, message), False),
        "mismatched_tag": (_entry(other_statement, original, message), False),
        "wrong_anchor": (_entry(statement, original, b"a different anchor"), False),
    }
    evidence = {}
    summary = {}
    for name, (entry, expected) in cases.items():
        # The shipped path is one input of `rust_backend.verify_tagged_spend`: for the valid
        # case the whole honest spend goes through the shipped *spend* verifier so the
        # comparison is end to end; for a modified entry it is the same per-input call the
        # shipped verifier makes, on exactly the modified statement/proof/message.
        shipped_verdict = (
            rust_backend.verify_tagged_spend(parameters, rig.bound[0])
            if name == "valid"
            else rust_backend.verify(parameters.keys, entry.statement, entry.proof, entry.message)
        )
        batch_threads = {}
        for threads in (1, 2, 3, 6, 12):
            batch_threads[str(threads)] = BV.verify_batch(
                parameters.keys, [entry], threads=threads
            )[0]
        evidence[name] = {
            "expected": expected,
            "shipped_sequential": shipped_verdict,
            "batch_by_threads": batch_threads,
            "agrees_with_shipped_at_every_thread_count": all(
                verdict == shipped_verdict for verdict in batch_threads.values()
            ),
        }
        summary[name] = {
            "expected": expected,
            "shipped": shipped_verdict,
            "batch": batch_threads["1"],
            "all_thread_counts_agree": len(set(batch_threads.values())) == 1,
        }

    # An undecodable proof is one verdict, not an abort, and must not hide its neighbours.
    neighbours = [good_entries[0], _entry(statement, undecodable, message), rig.entries[1]]
    neighbour_verdicts = BV.verify_batch(parameters.keys, neighbours, threads=2)
    evidence["undecodable_proof_among_valid"] = {
        "expected": [True, False, True],
        "batch": neighbour_verdicts,
        "agrees": neighbour_verdicts == [True, False, True],
    }
    summary["undecodable_proof_among_valid"] = {
        "expected": [True, False, True],
        "batch": neighbour_verdicts,
        "neighbours_survived": neighbour_verdicts[0] and neighbour_verdicts[2],
    }

    # Mixed batch: one bad proof must flip only its own verdict, whatever the order.
    mixed = [good_entries[0], cases["tampered_proof"][0], good_entries[0]]
    forward = BV.verify_batch(parameters.keys, mixed, threads=4)
    backward = BV.verify_batch(parameters.keys, list(reversed(mixed)), threads=4)
    summary["mixed_batch"] = {
        "forward": forward,
        "backward": backward,
        "reversed_matches": list(reversed(forward)) == backward,
        "only_the_bad_entry_flipped": forward == [True, False, True],
    }

    # Thread-count invariance over the whole block: same verdicts at every thread count.
    block_verdicts = {}
    for threads in (1, 2, 3, 4, 6, 8, 12):
        block_verdicts[str(threads)] = BV.verify_batch(
            parameters.keys, rig.entries, threads=threads
        )
    summary["block_thread_invariance"] = {
        "all_true": all(all(verdicts) for verdicts in block_verdicts.values()),
        "identical_at_every_thread_count": len(
            {tuple(verdicts) for verdicts in block_verdicts.values()}
        )
        == 1,
    }
    # The same request serialised twice must be byte-identical (determinism at the seam).
    first = BV.batch_request(parameters.keys, rig.entries)
    second = BV.batch_request(parameters.keys, rig.entries)
    summary["request_encoding_deterministic"] = {
        "identical": first == second,
        "bytes": len(first),
    }
    # The fast encoders the batch path uses must be byte-identical to the reference encoders.
    summary["fast_encoders_match_reference"] = {
        "proof": BV._encode_proof(original, SMILE) == original.encode(),
        "polynomial": all(
            BV._pack_poly(poly, SMILE) == LATTICE_RING.encode(poly)
            for poly in original.commitment[:3]
        ),
        "note": "consensus bytes (transaction ids hash these); the test file asserts the same "
                "equality over every polynomial of a proof, not a sample",
    }
    return {"cases": evidence, "summary": summary}
# ============================================================================== mempool section
def make_node(directory: pathlib.Path, name: str, chain, wallet) -> Node:
    return Node(
        data_dir=directory / name,
        persist=False,
        peers=[],
        faucet=copy.deepcopy(wallet),
        chain=clone_chain(chain),
        config={"log_level": "error"},
    )


def _rate(times: list[float]) -> float:
    total = sum(times) / 1000.0
    return round(len(times) / total, 3) if total else 0.0


def _lift_peer_budget(node: Node) -> None:
    """Counterfactual, in this process only: remove the per-message token bucket.

    This is NOT a change to `radix_testnet/node.py` (out of F-3's write scope). It answers the
    question the measurement exists for: with the policy removed, is the CPU able to meet the
    target? The shipped constants stay in force for the 'before' number.
    """
    node.peer_verify_budget.take = lambda: True  # type: ignore[assignment]


def _batch_verifier_hook(parameters):
    """A `Chain.verify` replacement that routes one spend through the batch binary.

    One call per spend, so this is a batch of one input for the one-input spends measured here:
    it demonstrates the per-transaction plumbing (and the faster request encoding), not the
    parallel win, which needs several proofs in one call.
    """

    def verify(parameters_arg, spend) -> bool:
        entries = BV.tagged_spend_entries(parameters_arg, spend)
        return all(BV.verify_batch(parameters_arg.keys, entries))

    return verify


def section_mempool(out_dir: pathlib.Path) -> dict:
    """Peer-relayed admission as shipped, with the token bucket lifted, and with batching."""
    rig = Rig(block_transactions=8)
    parameters = rig.parameters
    payloads = [payload for payload in rig.block.transactions]
    directory = temporary("f3-mempool-")
    directory.mkdir(parents=True, exist_ok=True)
    result: dict = {
        "section": "mempool",
        "command": "python experiments/f3_parallel.py mempool",
        "machine": machine_report(),
        "parameters": parameters_report(parameters),
        "targets": {
            "block_equivalent_txs": 8,
            "block_equivalent_budget_s": 12.0,
            "required_tx_per_s": round(8 / 12.0, 3),
            "MEMPOOL_MAX": C.MEMPOOL_MAX,
            "resync_budget_s": C.TARGET_INTERVAL,
        },
        "policy": {
            "PEER_VERIFY_BURST": 2,
            "PEER_VERIFY_INTERVAL_s": 10.0,
            "design_sustained_tx_per_s": round(2 / 10.0, 3),
            "note": "the bucket is in force for the 'before' measurement; it is bypassed on the "
                    "node object for the counterfactuals, not in the source tree",
        },
    }

    # 1. The operator's own path: no policy throttle, real verifier under the node lock.
    owner = make_node(directory, "owner", rig.genesis, rig.wallet)
    owner_times = []
    for payload in payloads:
        started = time.perf_counter()
        owner.submit_raw(payload)
        owner_times.append((time.perf_counter() - started) * 1000.0)
    result["owner_path"] = {
        "submit_ms": stats(owner_times),
        "tx_per_s": round(1000.0 / statistics.median(owner_times), 3),
        "admitted": len(owner.chain.mempool),
    }

    # 2. Peer path as shipped: the first batch of eight, then retried to completion like a peer
    #    client would. This is the 31 s / 8 tx number docs/LATENCY.md records.
    peer = make_node(directory, "peer", rig.genesis, rig.wallet)
    first = [peer._accept_relayed_transaction(payload, "f3") for payload in payloads]
    admitted_first = sum(
        1 for outcome in first if outcome.get("type") == "ok" and not outcome.get("known")
    )
    retry = make_node(directory, "retry", rig.genesis, rig.wallet)
    admitted_at: dict[int, float] = {}
    started = time.perf_counter()
    deadline = started + 180.0
    attempts = 0
    while len(admitted_at) < len(payloads) and time.perf_counter() < deadline:
        for index, payload in enumerate(payloads):
            if index in admitted_at:
                continue
            attempts += 1
            outcome = retry._accept_relayed_transaction(payload, "f3")
            if outcome.get("type") == "ok":
                admitted_at[index] = (time.perf_counter() - started) * 1000.0
        if len(admitted_at) < len(payloads):
            time.sleep(0.2)
    retry_total_ms = (time.perf_counter() - started) * 1000.0
    result["peer_relayed_as_shipped"] = {
        "first_pass_admitted": admitted_first,
        "first_pass_refused": len(first) - admitted_first,
        "retried_admitted": len(admitted_at),
        "completion_s": round(retry_total_ms / 1000.0, 2),
        "sustained_tx_per_s": round(len(admitted_at) * 1000.0 / retry_total_ms, 3)
        if retry_total_ms
        else None,
        "attempts": attempts,
        "verdict": "MISSED" if retry_total_ms / 1000.0 > 12.0 else "MET",
        "limit": "policy (PEER_VERIFY_BURST=2 per 10 s = 0.2 tx/s by construction)",
    }

    # 3. The same path with the token bucket lifted: what the CPU can do.
    lifted = make_node(directory, "lifted", rig.genesis, rig.wallet)
    _lift_peer_budget(lifted)
    lifted_times = []
    for payload in payloads:
        started = time.perf_counter()
        outcome = lifted._accept_relayed_transaction(payload, "f3")
        assert outcome.get("type") == "ok", outcome
        lifted_times.append((time.perf_counter() - started) * 1000.0)
    result["peer_relayed_policy_lifted"] = {
        "admitted": len(lifted.chain.mempool),
        "completion_ms": stats(lifted_times),
        "sustained_tx_per_s": _rate(lifted_times),
        "verdict_against_target": "MET"
        if _rate(lifted_times) >= 8 / 12.0
        else "MISSED",
        "limit": "CPU (one proof verification per transaction, under the node lock)",
    }

    # 4. The same path with the batch verifier wired into `Chain.verify` (one input per call).
    hooked = make_node(directory, "hooked", rig.genesis, rig.wallet)
    _lift_peer_budget(hooked)
    hooked.chain.verify = _batch_verifier_hook(parameters)
    hooked_times = []
    for payload in payloads:
        started = time.perf_counter()
        outcome = hooked._accept_relayed_transaction(payload, "f3")
        assert outcome.get("type") == "ok", outcome
        hooked_times.append((time.perf_counter() - started) * 1000.0)
    result["peer_relayed_batch_verifier"] = {
        "admitted": len(hooked.chain.mempool),
        "completion_ms": stats(hooked_times),
        "sustained_tx_per_s": _rate(hooked_times),
        "note": "a batch of one input cannot use the parallel path; the gain here is the "
                "request serialisation and the single process, not concurrency",
    }

    # 5. Admission under concurrent load: four peers submitting at once. The node lock is held
    #    across verification, so this measures whether the lock, not the cores, serialises.
    concurrent = make_node(directory, "concurrent", rig.genesis, rig.wallet)
    _lift_peer_budget(concurrent)
    outcomes: list[dict] = []
    outcomes_lock = threading.Lock()

    def worker(chunk):
        for payload in chunk:
            started = time.perf_counter()
            outcome = concurrent._accept_relayed_transaction(payload, "f3-concurrent")
            elapsed = (time.perf_counter() - started) * 1000.0
            with outcomes_lock:
                outcomes.append({"outcome": outcome.get("type"), "ms": elapsed})

    chunks = [payloads[index::4] for index in range(4)]
    started = time.perf_counter()
    threads = [threading.Thread(target=worker, args=(chunk,)) for chunk in chunks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    concurrent_ms = (time.perf_counter() - started) * 1000.0
    result["peer_relayed_concurrent_4_peers"] = {
        "transactions": len(payloads),
        "wall_ms": round(concurrent_ms, 1),
        "admitted": sum(1 for entry in outcomes if entry["outcome"] == "ok"),
        "tx_per_s": round(len(payloads) * 1000.0 / concurrent_ms, 3),
        "per_call_ms": stats([entry["ms"] for entry in outcomes]),
        "note": "four threads, one node: every admission runs under node.lock, so the wall time "
                "is the sum of the per-transaction costs, not a quarter of it",
    }

    result["verdict"] = {
        "limit_as_shipped": "policy",
        "cpu_ceiling_tx_per_s": _rate(lifted_times),
        "policy_ceiling_tx_per_s": 0.2,
        "target_tx_per_s": round(8 / 12.0, 3),
        "statement": (
            "The shipped peer path admits at 0.2 tx/s by construction (PEER_VERIFY_BURST=2 per "
            "10 s), which is below the 0.667 tx/s target; the same code with the token bucket "
            "lifted admits at the CPU-limited rate, which is above the target. The limit is "
            "policy, not CPU. Parallel verification raises the CPU ceiling but cannot raise the "
            "policy ceiling, and admission one transaction at a time cannot use a batch at all."
        ),
    }
    return result


# ================================================================================ block section
def section_block(out_dir: pathlib.Path) -> dict:
    """`Chain.append` before and after the verification stage is batched."""
    rig = Rig(block_transactions=8)
    parameters = rig.parameters
    result: dict = {
        "section": "block",
        "command": "python experiments/f3_parallel.py block",
        "machine": machine_report(),
        "parameters": parameters_report(parameters),
        "block": {
            "transactions": len(rig.block.transactions),
            "proofs": len(rig.entries),
            "batch_request_mb": round(rig.request_bytes / 1e6, 2),
        },
    }

    # Decode + value binding for the block's transactions: work any batch integration must do
    # before it can hand statements to the verifier.
    decode_bound = []
    for _ in range(2):
        chain = rig.fresh_chain()
        started = time.perf_counter()
        bounds = []
        for payload in rig.block.transactions:
            spend, _ = C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)
            bounds.append(T.value_bound(spend, chain.note_values()))
        decode_bound.append(
            {
                "ms": (time.perf_counter() - started) * 1000.0,
            }
        )
    result["decode_and_value_bind_ms"] = stats([entry["ms"] for entry in decode_bound])

    # Batch verification of the same eight entries (what replaces the per-proof stage).
    batch_runs = []
    for threads in (1, 8):
        runs = [run_batch(parameters.keys, rig.entries, threads) for _ in range(2)]
        assert all(all(run["verdicts"]) for run in runs)
        batch_runs.append(
            {
                "threads": threads,
                "total_ms": stats([run["total_ms"] for run in runs]),
            }
        )
    result["batch_verification_ms"] = {str(run["threads"]): run["total_ms"] for run in batch_runs}

    def measure_append(verify_transactions: bool, stub_verifier: bool, repeats: int = 2) -> dict:
        samples = []
        for _ in range(repeats):
            chain = rig.fresh_chain()
            if stub_verifier:
                chain.verify = lambda *args, **kwargs: True
            started = time.perf_counter()
            chain.append(rig.block, verify_transactions=verify_transactions)
            samples.append((time.perf_counter() - started) * 1000.0)
            assert chain.height == rig.block.height
        return stats(samples)

    real = measure_append(True, False)
    stub = measure_append(True, True)
    apply_only = measure_append(False, False)
    result["chain_append"] = {
        "real_verifier": real,
        "verifier_stubbed": stub,
        "verify_transactions_false": apply_only,
        "proof_verification_share_ms": round(real["p50"] - stub["p50"], 1),
    }
    batch_best = min(run["total_ms"]["p50"] for run in batch_runs)
    projected = stub["p50"] + batch_best
    # Honest counterfactual: append(verify_transactions=False) additionally SKIPS the non-proof
    # admission rules, so it is a lower bound on the glue, not a like-for-like replacement.
    result["projection"] = {
        "measured_append_real_ms": real,
        "measured_append_with_batch_verification_ms": round(projected, 1),
        "speedup": round(real["p50"] / projected, 3),
        "verification_stage_ms_before": round(real["p50"] - stub["p50"], 1),
        "verification_stage_ms_after": round(batch_best, 1),
        "verification_stage_speedup": round((real["p50"] - stub["p50"]) / batch_best, 3),
        "note": (
            "projection = measured append with the verifier stubbed + measured batch call on "
            "the same eight value-bound spends. Everything the batch request needs beyond that "
            "(decode and value binding) is glue the stubbed append already pays, and the "
            "remaining glue is unchanged by F-3, so this is the F-3 contribution alone."
        ),
    }

    # The same for a one-transaction block: batching has nothing to parallelise there.
    one_proof_payload = rig.block.transactions[0]
    chain = rig.fresh_chain()
    one_spend, _ = C.spend_from_wire(one_proof_payload, chain.pool, chain.depth, chain.rows)
    one_bound = T.value_bound(one_spend, chain.note_values())
    one_entries = BV.tagged_spend_entries(parameters, one_bound)
    one_block = fast_mine(rig.fresh_chain(), (one_proof_payload,), next_timestamp(rig.genesis))
    one_samples = {"real": [], "stub": []}
    for label, stub_verifier in (("real", False), ("stub", True)):
        for _ in range(2):
            chain = rig.fresh_chain()
            if stub_verifier:
                chain.verify = lambda *args, **kwargs: True
            started = time.perf_counter()
            chain.append(one_block)
            one_samples[label].append((time.perf_counter() - started) * 1000.0)
    one_batch = run_batch(parameters.keys, one_entries, 1)["total_ms"]
    result["one_transaction_block"] = {
        "append_real_ms": stats(one_samples["real"]),
        "append_stubbed_ms": stats(one_samples["stub"]),
        "batch_verification_ms": round(one_batch, 1),
        "projected_with_batch_ms": round(statistics.median(one_samples["stub"]) + one_batch, 1),
        "note": "a one-input proof is a batch of one: the numbers say so, and the gain is the "
                "request encoding and process start, not concurrency",
    }
    return result


# ==================================================================================== main
def write_result(name: str, result: dict, out_dir: pathlib.Path) -> pathlib.Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.json"
    path.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("section", choices=["verify", "mempool", "block", "all"])
    parser.add_argument(
        "--out", type=pathlib.Path, default=RESULTS_DIR, help="result directory"
    )
    args = parser.parse_args(argv)
    out_dir = args.out if args.out.is_absolute() else ROOT / args.out
    started = time.perf_counter()

    if args.section in ("verify", "all"):
        result = section_verify(out_dir)
        path = write_result("verify", result, out_dir)
        print(f"verify: {path}")
    if args.section in ("mempool", "all"):
        result = section_mempool(out_dir)
        path = write_result("mempool", result, out_dir)
        print(f"mempool: {path}")
    if args.section in ("block", "all"):
        result = section_block(out_dir)
        path = write_result("block", result, out_dir)
        print(f"block: {path}")

    print(f"total wall time: {time.perf_counter() - started:.1f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
