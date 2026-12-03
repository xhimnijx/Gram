"""F-1 supplementary: how long it takes to *produce a whole spend* on the deployed path.

The prover measurement in `experiments/f1_prover_profile.py` isolates the proof. The
user-facing question in PLAN F-1 is a **spend**, and a spend includes the wallet's note
selection, ring assembly, stealth output derivation, proof subprocess calls and wire
encoding. This script measures end to end, with the shipped Rust prover:

* a fresh chain, funded wallet and meta-address recipient per iteration (so no state is
  carried between measurements);
* `Wallet.build_spend` timed as the user-facing operation;
* the resulting envelope measured with the real codec (`chain.spend_to_wire`);
* the harness process's peak working set (an upper bound on the wallet-side spend path).

It writes `experiments/f1-results/spend-builds.json`, which
`docs/F1-PROVER-DEVICE-FIT.md` cites for the spend-level number. It does not re-measure
the prover profile; run the other script for that.

    python experiments/f1_spend_builds.py --count 7
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import statistics
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import prover, rust_backend  # noqa: E402
from radix_testnet.wallet import Wallet  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "f1-results"

ALICE_SEED = b"radix-f1-device-alice-v1"
BOB_SEED = b"radix-f1-device-bob-v1"
SPEND_SEED = 17
ALICE_NOTES = (3_000, 4_000)
SPEND_VALUE = 6_000
FEE = 10


def self_rss_mib() -> float | None:
    try:
        import psutil

        return psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)
    except Exception:
        return None


def self_peak_mib() -> float:
    try:
        import psutil

        return getattr(psutil.Process(os.getpid()).memory_info(), "peak_wset", 0.0) / (
            1024 * 1024
        )
    except Exception:
        return 0.0


def build_one(parameters) -> dict:
    alice = Wallet(seed=ALICE_SEED, parameters=parameters)
    bob = Wallet(seed=BOB_SEED, parameters=parameters)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis(
        [(alice.accounts[index].public, value) for index, value in enumerate(ALICE_NOTES)]
    )
    alice.scan(chain)
    payee = bob.receiving_address(0)
    started = time.perf_counter()
    spend, _indices = alice.build_spend(
        chain, payee, SPEND_VALUE, FEE, random.Random(SPEND_SEED)
    )
    seconds = time.perf_counter() - started
    envelope = C.spend_to_wire(spend, pool=chain.pool)
    wire_bytes = len(json.dumps(envelope, separators=(",", ":")).encode())
    return {
        "seconds": round(seconds, 4),
        "proofs": len(spend.signatures),
        "proof_bytes": [len(signature.encode()) for signature in spend.signatures],
        "wire_bytes": wire_bytes,
        "outputs": len(spend.outputs),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=7)
    parser.add_argument("--out", type=Path, default=RESULTS / "spend-builds.json")
    arguments = parser.parse_args(argv)

    if not rust_backend.available():
        raise SystemExit(f"the Rust prover is not usable: {rust_backend.stale()}")

    RESULTS.mkdir(parents=True, exist_ok=True)
    prover.set_backend("rust")
    parameters = P.parameters()

    # Warm up the parameters, wallet derivation and prover process before measuring.
    build_one(parameters)

    stop = threading.Event()
    peak = [self_peak_mib()]

    def poll() -> None:
        while not stop.is_set():
            value = self_peak_mib()
            if value > peak[0]:
                peak[0] = value
            time.sleep(0.02)

    thread = threading.Thread(target=poll, daemon=True)
    thread.start()
    samples = []
    try:
        for _ in range(arguments.count):
            samples.append(build_one(parameters))
    finally:
        stop.set()
        thread.join(timeout=2.0)

    seconds = [sample["seconds"] for sample in samples]
    ordered = sorted(seconds)
    payload = {
        "item": "PLAN F-1 -- whole-spend wall time on the deployed Rust path",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "machine": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count_logical": os.cpu_count(),
            "cpu": _cpu_summary(),
        },
        "binaries": {
            "prove_request_available": rust_backend.available(),
            "staleness": rust_backend.stale(),
        },
        "spend": {
            "inputs": 2,
            "outputs": samples[0]["outputs"] if samples else 0,
            "proofs": samples[0]["proofs"] if samples else 0,
            "proof_bytes": samples[0]["proof_bytes"] if samples else [],
            "wire_bytes": samples[0]["wire_bytes"] if samples else 0,
            "value_atoms": SPEND_VALUE,
            "fee_atoms": FEE,
        },
        "samples": samples,
        "seconds_median": round(statistics.median(seconds), 4) if seconds else None,
        "seconds_min": round(min(seconds), 4) if seconds else None,
        "seconds_max": round(max(seconds), 4) if seconds else None,
        "seconds_p95": round(ordered[max(0, -(-95 * len(ordered) // 100) - 1)], 4)
        if ordered
        else None,
        "peak_harness_rss_mib": round(peak[0], 2),
        "notes": [
            "Wall time of Wallet.build_spend only: note selection, ring assembly, stealth "
            "output, two prove_request subprocesses, tagged assembly. A fresh chain and "
            "wallet are used per sample.",
            "The harness process peak is an upper bound on the wallet-side path; it also "
            "holds the ledger and both wallets.",
        ],
    }
    arguments.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "out": str(arguments.out),
                "seconds_median": payload["seconds_median"],
                "seconds_min": payload["seconds_min"],
                "seconds_max": payload["seconds_max"],
                "seconds_p95": payload["seconds_p95"],
                "spend": payload["spend"],
                "peak_harness_rss_mib": payload["peak_harness_rss_mib"],
            },
            indent=2,
        )
    )
    print("samples:", [sample["seconds"] for sample in samples])
    return 0


def _cpu_summary() -> dict:
    if os.name != "nt":
        return {}
    import subprocess

    try:
        output = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,"
                "NumberOfLogicalProcessors,MaxClockSpeed,L2CacheSize,L3CacheSize | "
                "ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        parsed = json.loads(output.stdout)
        return parsed[0] if isinstance(parsed, list) else parsed
    except Exception:
        return {}


if __name__ == "__main__":
    raise SystemExit(main())
