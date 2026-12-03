"""F-5: annual storage growth and the minimum full-node hardware.

This script is the evidence behind `docs/HARDWARE.md`. It exists because F-5's headline
number (disk per year) was already measured by S-3, but "minimum full node" is not a disk
number: it is what the machine does with that state -- startup load and validation,
resident memory, replay cost while syncing, idle CPU, and the disk write pattern.

What is measured, and on what basis
-----------------------------------
The chains are **synthetic but structurally real**: each block is a `chain.Block` with a
real header, a real transaction envelope (1 input / 2 outputs, the same 1,024 key-hash ring
references and the same field layout the node emits), a real transaction Merkle root and --
for the final block -- a real `Chain.state_root()`. The only placeholder is the **proof
blob**: 22,528 zero bytes, the measured tagged-proof size. Proof bytes are fixed-size, so
they cost the same disk and memory; what they do not cost is proof *verification* time, and
that is stated separately in the result file and in the document.

No coinbase output is attached, matching S-3's measured "one 1-in-2-out transaction per
block" chain, so the per-block growth figures here are directly comparable with S-3's
186,994 B/block. A coinbase would add one output (~5.6 KB compact JSON, ~20 KB resident).

Measured per chain size (real node code paths, one worker process per measurement so RSS and
peak working set are honest):

* on-disk size: the file `store.save_chain` writes (whole-state JSON, `indent=1`), plus the
  compact JSON size of the same state;
* startup: `Node(data_dir=...)` -- JSON read, `Chain` rebuild, committed-state-root
  validation, wallet unlock + scan, and the unconditional whole-state rewrite
  (`Node._persist` on every start). Broken down per phase;
* resident memory after startup, peak working set during it, and process I/O counters;
  the largest single allocation is taken from a `tracemalloc` run;
* idle CPU with the HTTP and p2p listeners started, no peers, auto-miner off;
* replay: the real `Chain.append(..., verify_transactions=True)` path at that chain size
  with the proof verifier stubbed (the placeholder proofs), plus the per-block cost
  decomposition (`spend_from_wire` resolution, `note_values()` rebuild, `value_bound`
  ring adjustment, `state_root()`), which is what makes the scaling rule measured.

What is estimated, and says so in the result file
-------------------------------------------------
Annual figures are linear extensions of the measured per-block costs, and full-sync replay
time is an integral of the measured per-block cost curve (a year-sized replay was not run:
it is quadratic and would take days). Real proof verification cost is NOT measured here; it
is cited from F-4/C-13. Every estimate is recorded under a key whose name contains
"estimate" or "projection".

Run:
    python experiments/f5_hardware.py all
    python experiments/f5_hardware.py profile --sizes 100 400 1000
    python experiments/f5_hardware.py --worker startup --data-dir DIR --passphrase-file FILE
Writes: experiments/f5-results/hardware_profile.json
"""

from __future__ import annotations

import argparse
import atexit
import dataclasses
import hashlib
import json
import os
import pathlib
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_core.candidate_b.lattice.spend import Output  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet import tagged as T  # noqa: E402

RESULTS_DIR = ROOT / "experiments" / "f5-results"
RESULT_FILE = "hardware_profile.json"

#: The measured tagged-proof size at this revision (`docs/CONSENSUS.md` section 1, S-3).
PROOF_BYTES = 22_528
#: The transaction this chain is measured with: one input, two outputs, fee 1. Same shape as
#: S-3's growth run, so the bytes-per-block figures are comparable.
INPUT_VALUE = 1_000
OUTPUT_VALUES = (1, 998)
FEE = 1
BLOCKS_PER_DAY = 720
DAYS_PER_YEAR = 365
BLOCKS_PER_YEAR = BLOCKS_PER_DAY * DAYS_PER_YEAR
#: A 120 s block interval is consensus (`chain.TARGET_INTERVAL`); kept here as the yardstick
#: for "can this node keep up with a block it receives?".
TARGET_INTERVAL_S = C.TARGET_INTERVAL
#: Difficulty targets are lifted for the measurement, exactly as S-3 and F-4 do: at the real
#: bootstrap schedule the target at height 1000+ requires ~2^40 hashes per mined block, which
#: would spend minutes per measurement block mining a nonce that is not what is being measured.
#: A block's target is a header field; it does not change block size, memory or ledger work.
LIFTED_GENESIS_TARGET = C.MAX_TARGET


def lifted_targets() -> int:
    """Set the generation/replay genesis target to the easiest value; return the old one."""
    original = C.GENESIS_TARGET
    C.GENESIS_TARGET = LIFTED_GENESIS_TARGET
    return original


#: The machine, verified with WMI by the author. A laptop's spec is a laptop's spec; it is
#: repeated in every result file so a number cannot be quoted without it.
MACHINE = {
    "cpu": "AMD Ryzen 5 5500GT (6 cores / 12 threads, 3.6 GHz)",
    "ram_gib": 15.9,
    "os": "Windows 11 Pro 10.0.26300",
    "python": platform.python_version(),
    "process": "one Python process per startup measurement; one worker process per size",
}
#: Modules whose SHA-256 is recorded, so a result file says which code produced it.
MODULES = (
    "radix_testnet/chain.py",
    "radix_testnet/node.py",
    "radix_testnet/store.py",
    "radix_testnet/tagged.py",
    "radix_testnet/wallet.py",
    "radix_testnet/p2p.py",
)

_TEMP_DIRS: list[pathlib.Path] = []


def temp_workdir(prefix: str) -> pathlib.Path:
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    _TEMP_DIRS.append(path)
    return path


def _cleanup_temp_dirs() -> None:
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_cleanup_temp_dirs)


# ------------------------------------------------------------------------------ provenance
def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def module_hashes() -> dict:
    return {name: digest(ROOT / name) for name in MODULES if (ROOT / name).exists()}


def free_memory_bytes() -> int | None:
    try:
        import psutil  # noqa: PLC0415 - optional

        return int(psutil.virtual_memory().available)
    except Exception:  # noqa: BLE001 - provenance must never break a measurement
        return None


def load_sample() -> dict:
    """Machine load at the start of a run: this desktop is shared, and that is reported."""
    sample = {"free_memory_bytes": free_memory_bytes()}
    try:
        import psutil  # noqa: PLC0415

        sample["cpu_percent"] = psutil.cpu_percent(interval=0.5)
        sample["ram_total_gib"] = round(psutil.virtual_memory().total / 1024**3, 2)
    except Exception:  # noqa: BLE001
        sample["cpu_percent"] = None
    return sample


def machine_report() -> dict:
    report = dict(MACHINE)
    report["load_at_start"] = load_sample()
    report["modules"] = module_hashes()
    try:
        usage = shutil.disk_usage(ROOT)
        report["workspace_disk_free_gib"] = round(usage.free / 1024**3, 1)
        report["workspace_disk_total_gib"] = round(usage.total / 1024**3, 1)
    except OSError:
        pass
    return report


def _windows_process_memory() -> dict | None:
    """Working set and peak working set from the Windows process counters."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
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

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.windll.kernel32
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        process = kernel32.GetCurrentProcess()
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        if not psapi.GetProcessMemoryInfo(process, ctypes.byref(counters), counters.cb):
            return None
        return {
            "working_set_bytes": int(counters.WorkingSetSize),
            "peak_working_set_bytes": int(counters.PeakWorkingSetSize),
            "pagefile_bytes": int(counters.PagefileUsage),
            "peak_pagefile_bytes": int(counters.PeakPagefileUsage),
        }
    except Exception:  # noqa: BLE001 - memory reporting must not break a measurement
        return None


def _windows_process_io() -> dict | None:
    """Bytes this process read and wrote, from GetProcessIoCounters."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        counters = IO_COUNTERS()
        kernel32 = ctypes.windll.kernel32
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        process = kernel32.GetCurrentProcess()
        kernel32.GetProcessIoCounters.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(IO_COUNTERS),
        ]
        kernel32.GetProcessIoCounters.restype = wintypes.BOOL
        if not kernel32.GetProcessIoCounters(process, ctypes.byref(counters)):
            return None
        return {
            "read_bytes": int(counters.ReadTransferCount),
            "write_bytes": int(counters.WriteTransferCount),
            "read_operations": int(counters.ReadOperationCount),
            "write_operations": int(counters.WriteOperationCount),
        }
    except Exception:  # noqa: BLE001
        return None


def _delta_io(before: dict | None, after: dict | None) -> dict | None:
    if not before or not after:
        return None
    return {key: after[key] - before[key] for key in after}


# ------------------------------------------------------------------------- chain generator
def install_placeholder_proofs() -> None:
    """Substitute a fixed-size placeholder for the proof codec.

    The proof is 22,528 bytes of ciphertext-like data either way; generating a real one costs
    minutes per transaction, which is not the cost F-5 measures. The two callables are the
    node's own substitution hooks (`chain.py::SIGNATURE_ENCODER`/`SIGNATURE_DECODER`), so the
    transaction is the same size on the wire as a real one -- and the envelope is built by the
    node's own `spend_to_wire`, not by a copy of its field list, so a wire-format change cannot
    silently make the generator produce a shape the node no longer accepts.
    """
    C.SIGNATURE_ENCODER = lambda signature: b"\x00" * PROOF_BYTES
    C.SIGNATURE_DECODER = lambda blob, depth, rows: None


def fresh_key(rng: random.Random, ring_degree: int = SMILE.ring_degree) -> tuple:
    """A SMILE-shaped public key: uniform coefficients, the same shape a real output key has."""
    modulus = SMILE.modulus
    return tuple(
        tuple(rng.randrange(modulus) for _ in range(ring_degree))
        for _ in range(SMILE.matrix_rows)
    )


def transaction_payload(
    chain: C.Chain, anchor, rng: random.Random
) -> tuple[dict, T.TaggedSpend]:
    """One spend in the node's current envelope: real ring, outputs, tag; placeholder proof.

    The payload is produced by `chain.spend_to_wire`, the same function the wallet and the node
    use, so the generated chain has whatever fields the envelope version in this tree defines.
    """
    pool = chain.pool
    indices = rng.sample(range(len(pool)), C.DECOYS)
    ring_keys = tuple(pool[position] for position in indices)
    # One tag = k' polynomials (one row at this parameter set), each of ring_degree coefficients.
    tag = (tuple(rng.randrange(SMILE.modulus) for _ in range(SMILE.ring_degree)),)
    spend = T.TaggedSpend(
        anchor=anchor,
        input_values=(INPUT_VALUE,),
        rings=(ring_keys,),
        outputs=(
            Output(key=fresh_key(rng), value=OUTPUT_VALUES[0]),
            Output(key=fresh_key(rng), value=OUTPUT_VALUES[1]),
        ),
        fee=FEE,
        signatures=(None,),
        tags=(tag,),
    )
    return C.spend_to_wire(spend, pool=chain.pool), spend


def apply_synthetic(chain: C.Chain, spend: T.TaggedSpend) -> None:
    """The ledger bookkeeping `Chain._apply` does for one transaction, without verification.

    Mirrors the relevant part of `chain.py::_apply`: each output joins `outputs` and (once)
    the ring pool, each tag joins `spent_tags`, and the counters move exactly as they would
    for a real block. `_apply` itself is not used because it resolves the transaction, and at
    generation time the proof is a placeholder -- the point here is the state a real block
    would leave behind, not the verification.
    """
    for note in spend.outputs:
        chain.outputs[C.output_id(note)] = note
        chain.created_atoms += note.value
        if note.key not in chain.pool:
            chain.pool.append(note.key)
    for tag in spend.tag_bytes():
        chain.spent_tags.add(tag)
    chain.spent_atoms += sum(int(value) for value in spend.input_values)
    # A block with transactions but no coinbase burns its fees (`chain.py::_apply`), which is
    # why the conservation identity below balances.
    chain.burned_atoms += spend.fee


def build_chain(blocks: int) -> dict:
    """Generate a store-ready chain of `blocks` one-transaction blocks.

    Only the TIP's state root is computed: it is the only one a startup load validates
    (`node.py`, the committed-state-root check), and recomputing every intermediate root
    would make generation O(blocks^2) -- that cost is S-1's incremental-state-root problem,
    measured separately rather than paid here.
    """
    parameters = P.parameters()
    install_placeholder_proofs()
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    # The genesis note's key is a pool member (pool positions are derived, not consensus).
    genesis_key = P.genesis_allocations(parameters)[0][0]
    if genesis_key not in chain.pool:
        chain.pool.append(genesis_key)
    rng = random.Random(20261202 + blocks)
    tx_bytes: list[int] = []
    generation_started = time.perf_counter()
    previous = chain.tip.block_hash()
    original_target = lifted_targets()
    try:
        for height in range(1, blocks + 1):
            payload, spend = transaction_payload(chain, previous, rng)
            tx_bytes.append(len(C.canonical_payload(payload)))
            block = C.Block(
                height=height,
                previous=previous,
                anchor=previous,
                transactions=(payload,),
                nonce=0,
                timestamp=C.GENESIS_TIME + height * TARGET_INTERVAL_S,
                target=chain.next_target(),
            )
            previous = block.block_hash()
            apply_synthetic(chain, spend)
            chain.blocks.append(block)
    finally:
        C.GENESIS_TARGET = original_target
    generation_ms = (time.perf_counter() - generation_started) * 1000

    state_root_started = time.perf_counter()
    root = chain.state_root()
    state_root_ms = (time.perf_counter() - state_root_started) * 1000
    chain.blocks[-1] = dataclasses.replace(chain.blocks[-1], state_root=root)
    return {
        "chain": chain,
        "generation_ms": round(generation_ms, 1),
        "tip_state_root_ms": round(state_root_ms, 1),
        "tx_wire_bytes_median": int(statistics.median(tx_bytes)) if tx_bytes else None,
        "tx_wire_bytes_min": min(tx_bytes) if tx_bytes else None,
        "tx_wire_bytes_max": max(tx_bytes) if tx_bytes else None,
        "target_at_tip": chain.tip.target,
        "timestamp_at_tip": chain.tip.timestamp,
    }


# ------------------------------------------------------------------------- fast mining
def mine_block(chain: C.Chain, payload: dict, timestamp: int) -> C.Block:
    """Mine one block the way F-4's `fast_mine` does: transaction root once, then headers.

    `Chain.mine` re-encodes the whole transaction body on every nonce attempt; at a 126 KB
    transaction and a 2^50 bootstrap target that is minutes. This produces the byte-identical
    block `Chain.mine` would, by hashing only the header per attempt. The `append` under
    measurement is still the real one.
    """
    block = C.Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(payload,),
        nonce=0,
        timestamp=timestamp,
        target=chain.next_target(),
    )
    block = chain._with_prospective_state_root(block)
    transaction_root = block.transaction_root()
    prefix = b"".join(
        [
            block.version.to_bytes(2, "little"),
            block.height.to_bytes(8, "little"),
            block.previous,
            block.anchor,
        ]
    )
    suffix = b"".join(
        [
            block.timestamp.to_bytes(8, "little"),
            block.target.to_bytes(8, "little"),
            block.coinbase,
            transaction_root,
            block.state_root,
        ]
    )
    nonce = 0
    while True:
        candidate = hashlib.sha256(prefix + nonce.to_bytes(8, "little") + suffix).digest()
        if int.from_bytes(candidate[:8], "big") < block.target:
            break
        nonce += 1
        if nonce > 1 << 32:  # pragma: no cover - only if the target is impossible
            raise RuntimeError("no nonce found")
    return dataclasses.replace(block, nonce=nonce)


# ---------------------------------------------------------------------------- worker modes
def _patch_timers() -> dict:
    """Wrap the startup phases so a worker reports where its time went, without editing them."""
    timings: dict = {}

    def record(name, function):
        def wrapper(*args, **kwargs):
            started = time.perf_counter()
            try:
                return function(*args, **kwargs)
            finally:
                timings[name] = round(
                    timings.get(name, 0.0) + (time.perf_counter() - started) * 1000, 1
                )

        return wrapper

    store.load_chain = record("load_chain", store.load_chain)
    store.save_chain = record("save_chain", store.save_chain)
    C.Chain.state_root = record("state_root", C.Chain.state_root)
    from radix_testnet.node import Node  # noqa: PLC0415 - after patching imports are stable
    from radix_testnet.wallet import Wallet  # noqa: PLC0415

    Node._load_or_create_wallet = record("wallet_init", Node._load_or_create_wallet)
    Wallet.scan = record("wallet_scan", Wallet.scan)
    return timings


def worker_startup(args) -> dict:
    """One real node startup from `--data-dir`, with phase timings, RSS and I/O counters."""
    from radix_testnet.node import Node  # noqa: PLC0415

    result: dict = {"mode": "startup", "blocks": args.blocks, "modules": module_hashes()}
    timings = _patch_timers()
    rss_before = _windows_process_memory()
    io_before = _windows_process_io()
    imported = time.perf_counter()
    node = Node(
        data_dir=pathlib.Path(args.data_dir),
        persist=True,
        wallet_passphrase_file=args.passphrase_file,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    result["node_total_ms"] = round((time.perf_counter() - imported) * 1000, 1)
    result["phases_ms"] = dict(timings)
    result["rss"] = _windows_process_memory()
    result["rss_before_node"] = rss_before
    result["io"] = _delta_io(io_before, _windows_process_io())
    result["chain"] = {
        "height": node.chain.height,
        "blocks": len(node.chain.blocks),
        "outputs": len(node.chain.outputs),
        "pool": len(node.chain.pool),
        "spent_tags": len(node.chain.spent_tags),
    }
    result["committed_state_root_ok"] = bool(
        node.chain.blocks and node.chain.tip.state_root == node.chain.state_root()
    )
    return result


def worker_prepare(args) -> dict:
    """Create the wallet files on a fresh data directory (the cold, first-ever start)."""
    from radix_testnet.node import Node  # noqa: PLC0415

    started = time.perf_counter()
    Node(
        data_dir=pathlib.Path(args.data_dir),
        persist=True,
        wallet_passphrase_file=args.passphrase_file,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    return {
        "mode": "prepare",
        "wall_ms": round((time.perf_counter() - started) * 1000, 1),
        "rss": _windows_process_memory(),
        "files": sorted(path.name for path in pathlib.Path(args.data_dir).iterdir()),
    }


def worker_noop(args) -> dict:
    """Interpreter + import baseline: the memory a node pays before any chain is loaded."""
    return {
        "mode": "noop",
        "rss": _windows_process_memory(),
        "io": _windows_process_io(),
        "modules": module_hashes(),
    }


def worker_idle(args) -> dict:
    """Startup, then the listeners, then measure process CPU while nothing happens."""
    from radix_testnet import p2p  # noqa: PLC0415
    from radix_testnet.node import Node, make_server  # noqa: PLC0415

    timings = _patch_timers()
    node = Node(
        data_dir=pathlib.Path(args.data_dir),
        persist=True,
        wallet_passphrase_file=args.passphrase_file,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    server, _ = make_server("127.0.0.1", 0, node=node)
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    peer_server = p2p.Server(node, host="127.0.0.1", port=0)
    peer_server.start()
    seconds = float(args.idle_seconds)
    rmss_before = _windows_process_memory()
    cpu_before = time.process_time()
    wall_before = time.perf_counter()
    time.sleep(seconds)
    cpu_seconds = time.process_time() - cpu_before
    wall = time.perf_counter() - wall_before
    rss_after = _windows_process_memory()
    result = {
        "mode": "idle",
        "blocks": args.blocks,
        "modules": module_hashes(),
        "node_total_ms": None,
        "phases_ms": dict(timings),
        "chain": {"height": node.chain.height, "blocks": len(node.chain.blocks)},
        "idle": {
            "seconds": round(wall, 2),
            "cpu_seconds": round(cpu_seconds, 4),
            "cpu_percent_of_one_core": round(100 * cpu_seconds / wall, 2) if wall else None,
            "rss_before": rmss_before,
            "rss_after": rss_after,
            "rss_growth_bytes": (
                (rss_after["working_set_bytes"] - rmss_before["working_set_bytes"])
                if rss_after and rmss_before
                else None
            ),
            "listeners": {"http": True, "p2p": True, "peers_configured": 0},
        },
    }
    try:
        peer_server.stop()
    except Exception:  # noqa: BLE001
        pass
    server.shutdown()
    return result


def worker_replay(args) -> dict:
    """Measure the real block-validation path at this chain size, with proofs stubbed.

    This is the replay cost: `Chain.append(block, verify_transactions=True)` is exactly what
    `Chain.rebuild` calls while syncing a peer's chain (`chain.py::rebuild`). The proof
    verifier is replaced by `True` because the generated proofs are placeholders; the
    structural cost below it (wire decode + ring resolution, value-binding ring adjustment,
    `note_values()` rebuild, state root, ledger apply) is real.
    """
    from radix_testnet.node import Node  # noqa: PLC0415

    timings = _patch_timers()
    node = Node(
        data_dir=pathlib.Path(args.data_dir),
        persist=True,
        wallet_passphrase_file=args.passphrase_file,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    chain = node.chain
    chain.verify = lambda *arguments, **keywords: True
    original_target = lifted_targets()
    install_placeholder_proofs()
    rng = random.Random(2026_1202)
    result: dict = {
        "mode": "replay",
        "blocks": args.blocks,
        "modules": module_hashes(),
        "height_before": chain.height,
        "proofs": "placeholder 22,528-byte zero blobs; verification stubbed",
        "phases_ms": dict(timings),
        "state_root_ms": [],
        "note_values_ms": [],
        "spend_from_wire_ms": [],
        "value_bound_ms": [],
        "append_ms": [],
        "append_heights": [],
        "mine_prepare_ms": [],
    }
    for _ in range(args.replay_blocks):
        payload, _built_spend = transaction_payload(chain, chain.anchor, rng)
        started = time.perf_counter()
        spend, _indices = C.spend_from_wire(
            payload, chain.pool, chain.depth, chain.rows, with_positions=False
        )
        result["spend_from_wire_ms"].append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        note_values = chain.note_values()
        result["note_values_ms"].append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        T.value_bound(spend, note_values)
        result["value_bound_ms"].append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        chain.state_root()
        result["state_root_ms"].append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        block = mine_block(chain, payload, chain.tip.timestamp + TARGET_INTERVAL_S)
        result["mine_prepare_ms"].append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        chain.append(block, verify_transactions=True)
        result["append_ms"].append((time.perf_counter() - started) * 1000)
        result["append_heights"].append(block.height)
    C.GENESIS_TARGET = original_target
    result["height_after"] = chain.height
    result["rss"] = _windows_process_memory()
    return result


def worker_alloc(args) -> dict:
    """Where load's memory goes, and the largest single allocation it makes.

    This traces only the chain **load** (`store.load_chain`: read the file, parse the JSON,
    rebuild the chain), not a full `Node` startup. Tracing a whole node startup with a 100 MB
    file turns a 3 s startup into minutes -- the tracing overhead would be the measurement --
    and the startup allocations are the load's plus the save's, both of which are measured
    directly below.

    `tracemalloc` is started with a one-frame traceback because the question is "how large is
    the largest allocation", not "who called it".

    The largest allocations are known code sites and are measured exactly: `store.read_json`
    reads the whole `chain.json` into one Python `str` (`json.load` -> `fp.read()`), and the
    save path's `json.dumps` builds the whole document as one `str` before writing it. Both
    are file-sized (CPython stores ASCII compactly); `largest_single_allocations` records them
    from the measured string lengths rather than inferring them.
    """
    parameters = P.parameters()
    state_file = pathlib.Path(args.data_dir) / store.STATE_FILE
    file_bytes = state_file.stat().st_size
    started = time.perf_counter()
    text = state_file.read_text(encoding="utf-8")
    read_ms = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    payload = json.loads(text)
    parse_ms = (time.perf_counter() - started) * 1000
    del payload
    # The 1,024 deterministic decoys are a process-wide constant built once; warm them first so
    # their allocation does not dominate a cold-process trace.
    C.deterministic_decoys()
    tracemalloc.start(1)
    started = time.perf_counter()
    chain = store.load_chain(
        pathlib.Path(args.data_dir), parameters, lambda *a, **k: True
    )
    traced_load_ms = (time.perf_counter() - started) * 1000
    current, peak = tracemalloc.get_traced_memory()
    snapshot = tracemalloc.take_snapshot()
    tracemalloc.stop()
    del chain
    top = [
        {
            "size_bytes": int(stat.size),
            "count": int(stat.count),
            "site": str(stat.traceback[0]),
        }
        for stat in snapshot.statistics("lineno")[:8]
    ]
    largest = max(top, key=lambda entry: entry["size_bytes"]) if top else None
    return {
        "mode": "alloc",
        "blocks": args.blocks,
        "modules": module_hashes(),
        "state_file_bytes": file_bytes,
        "whole_file_read_ms": round(read_ms, 1),
        "whole_file_parse_ms": round(parse_ms, 1),
        "largest_single_allocations": {
            "load_whole_file_string_bytes": len(text),
            "save_whole_document_string_bytes": len(text),
            "on_disk_bytes": file_bytes,
            "newline_translation_bytes": file_bytes - len(text),
            "note": (
                "`store.read_json` -> json.load reads the whole file into one str; the save "
                "path json.dumps()s the whole document into one str before writing it. The "
                "in-memory string is len(text) characters; on Windows the file is larger "
                "because text mode writes \\r\\n, and that delta is measured, not assumed."
            ),
        },
        "tracemalloc": {
            "current_bytes": int(current),
            "peak_bytes": int(peak),
            "peak_over_state_file": round(peak / file_bytes, 3) if file_bytes else None,
            "traced_load_ms": round(traced_load_ms, 1),
            "top_sites": top,
            "largest_site": largest,
            "traceback_frames": 1,
            "note": (
                "Python heap under tracemalloc; the process peak working set (RSS) in the "
                "startup measurement includes the interpreter, extension modules and "
                "allocator fragmentation, and is the number the hardware spec uses"
            ),
        },
        "rss": _windows_process_memory(),
    }


WORKERS = {
    "startup": worker_startup,
    "prepare": worker_prepare,
    "noop": worker_noop,
    "idle": worker_idle,
    "replay": worker_replay,
    "alloc": worker_alloc,
}


# ---------------------------------------------------------------------------- parent side
def run_worker(mode: str, *extra: str, timeout: float = 1800.0) -> dict:
    """Run one measurement in its own process and parse its JSON result."""
    command = [sys.executable, str(pathlib.Path(__file__).resolve()), "--worker", mode, *extra]
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )
    wall_ms = (time.perf_counter() - started) * 1000
    if completed.returncode != 0:
        raise RuntimeError(
            f"worker {mode} failed with exit {completed.returncode}:\n"
            f"stdout:\n{completed.stdout[-4000:]}\nstderr:\n{completed.stderr[-4000:]}"
        )
    marker = "@@RESULT@@"
    for line in reversed(completed.stdout.splitlines()):
        if line.startswith(marker):
            result = json.loads(line[len(marker) :])
            result["wall_ms"] = round(wall_ms, 1)
            result["stderr_tail"] = completed.stderr.strip().splitlines()[-1:] if completed.stderr.strip() else []
            return result
    raise RuntimeError(
        f"worker {mode} produced no result marker; stdout tail:\n{completed.stdout[-4000:]}"
    )


def prepare_template(passphrase_file: pathlib.Path) -> dict:
    """Create one wallet-bearing data directory, copied for every size (unlock path measured)."""
    directory = temp_workdir("f5-template-")
    prepared = run_worker(
        "prepare", "--data-dir", str(directory), "--passphrase-file", str(passphrase_file)
    )
    return {"directory": directory, "prepared": prepared}


def copy_data_dir(template: pathlib.Path, name: str) -> pathlib.Path:
    target = temp_workdir(name)
    for path in template.iterdir():
        if path.name in {"chain.json", "node.log"}:
            continue
        destination = target / path.name
        if path.is_dir():
            shutil.copytree(path, destination)
        else:
            shutil.copy2(path, destination)
    return target


def profile_one_size(
    blocks: int,
    template: pathlib.Path,
    passphrase_file: pathlib.Path,
    startup_repeats: int,
    replay_blocks: int,
    idle_seconds: float,
    do_alloc: bool,
) -> dict:
    """Generate, write and measure one chain size. All numbers for this row come from here."""
    row: dict = {"blocks": blocks, "measured": {}, "estimated": {}}
    built = build_chain(blocks)
    chain = built["chain"]
    row["measured"]["generation_ms"] = built["generation_ms"]
    row["measured"]["tip_state_root_ms"] = built["tip_state_root_ms"]
    row["measured"]["tx_wire_bytes_median"] = built["tx_wire_bytes_median"]
    row["measured"]["chain_counts"] = {
        "height": chain.height,
        "blocks": len(chain.blocks),
        "outputs": len(chain.outputs),
        "pool": len(chain.pool),
        "spent_tags": len(chain.spent_tags),
        "distinct_pool_keys": len(chain.pool.by_hash),
    }

    data_dir = copy_data_dir(template, f"f5-{blocks:05d}-")
    started = time.perf_counter()
    store.save_chain(chain, data_dir)
    row["measured"]["write_state_file_ms"] = round((time.perf_counter() - started) * 1000, 1)
    state_file = data_dir / store.STATE_FILE
    row["measured"]["state_file_bytes"] = state_file.stat().st_size
    compact = json.dumps(store.chain_to_dict(chain), separators=(",", ":"))
    row["measured"]["compact_state_bytes"] = len(compact)
    del compact
    row["measured"]["bytes_per_block_as_written"] = round(
        row["measured"]["state_file_bytes"] / max(1, blocks), 1
    )
    row["measured"]["bytes_per_block_compact"] = round(
        row["measured"]["compact_state_bytes"] / max(1, blocks), 1
    )
    # Free the generator's state before measuring a startup: the child process should not
    # compete with the parent for RAM on a shared desktop.
    del built, chain
    import gc

    gc.collect()

    startup = [
        run_worker(
            "startup",
            "--data-dir",
            str(data_dir),
            "--passphrase-file",
            str(passphrase_file),
            "--blocks",
            str(blocks),
        )
        for _ in range(startup_repeats)
    ]
    row["measured"]["startup"] = startup
    row["measured"]["startup_median_ms"] = round(
        statistics.median(entry["wall_ms"] for entry in startup), 1
    )
    row["measured"]["startup_median_phases_ms"] = {
        phase: round(statistics.median(entry["phases_ms"].get(phase, 0.0) for entry in startup), 1)
        for phase in sorted({key for entry in startup for key in entry["phases_ms"]})
    }
    row["measured"]["rss_after_startup_bytes"] = int(
        statistics.median(entry["rss"]["working_set_bytes"] for entry in startup)
    )
    row["measured"]["peak_working_set_bytes"] = int(
        statistics.median(entry["rss"]["peak_working_set_bytes"] for entry in startup)
    )
    row["measured"]["startup_io"] = startup[-1].get("io")

    idle = run_worker(
        "idle",
        "--data-dir",
        str(data_dir),
        "--passphrase-file",
        str(passphrase_file),
        "--blocks",
        str(blocks),
        "--idle-seconds",
        str(idle_seconds),
    )
    row["measured"]["idle"] = idle["idle"]

    replay = run_worker(
        "replay",
        "--data-dir",
        str(data_dir),
        "--passphrase-file",
        str(passphrase_file),
        "--blocks",
        str(blocks),
        "--replay-blocks",
        str(replay_blocks),
    )
    row["measured"]["replay"] = replay
    row["measured"]["replay_median_append_ms"] = round(
        statistics.median(replay["append_ms"]), 1
    ) if replay["append_ms"] else None

    if do_alloc:
        alloc = run_worker(
            "alloc",
            "--data-dir",
            str(data_dir),
            "--passphrase-file",
            str(passphrase_file),
            "--blocks",
            str(blocks),
        )
        row["measured"]["alloc"] = {
            "largest_single_allocations": alloc["largest_single_allocations"],
            "whole_file_read_ms": alloc["whole_file_read_ms"],
            "whole_file_parse_ms": alloc["whole_file_parse_ms"],
            **alloc["tracemalloc"],
        }
        row["measured"]["alloc_rss"] = alloc["rss"]

    # Per-block resident cost, against the import baseline, so the runtime's own footprint is
    # not counted as chain state.
    if row.get("baseline_rss_bytes"):
        resident = row["measured"]["rss_after_startup_bytes"] - row["baseline_rss_bytes"]
        row["measured"]["resident_state_bytes"] = resident
        row["measured"]["resident_state_bytes_per_block"] = round(resident / max(1, blocks), 1)
    return row


def fit_linear(points: list[tuple[float, float]]) -> dict:
    """Least-squares y = a + b*x, with the fit and its residuals reported, not hidden."""
    points = [(float(x), float(y)) for x, y in points if x is not None and y is not None]
    if len(points) < 2:
        return {"n": len(points), "a": None, "b": None}
    mean_x = statistics.mean(x for x, _ in points)
    mean_y = statistics.mean(y for _, y in points)
    covariance = sum((x - mean_x) * (y - mean_y) for x, y in points)
    variance = sum((x - mean_x) ** 2 for x, _ in points)
    slope = covariance / variance if variance else 0.0
    intercept = mean_y - slope * mean_x
    residuals = [y - (intercept + slope * x) for x, y in points]
    total = sum((y - mean_y) ** 2 for _, y in points)
    residual = sum(value * value for value in residuals)
    return {
        "n": len(points),
        "points": [[round(x, 4), round(y, 4)] for x, y in points],
        "a": round(intercept, 6),
        "b": round(slope, 9),
        "r_squared": round(1 - residual / total, 6) if total else None,
        "max_abs_residual": round(max(abs(value) for value in residuals), 4),
        "residuals": [round(value, 4) for value in residuals],
    }


def projections(rows: list[dict], baseline: dict) -> dict:
    """Estimates from measured curves. Every key here is named `estimate` or `projection`."""
    usable = [row for row in rows if row["blocks"] > 0]
    out: dict = {"note": "estimates: linear extension of measured per-block costs"}

    # Disk: measured bytes/block at each size; the per-block figure is flat (S-3 measured the
    # growth ratio at 1.000), so the year projection is the median of the measured values.
    as_written = statistics.median(
        row["measured"]["bytes_per_block_as_written"] for row in usable
    )
    compact = statistics.median(row["measured"]["bytes_per_block_compact"] for row in usable)
    block_body = statistics.median(row["measured"]["tx_wire_bytes_median"] for row in usable)
    out["disk"] = {
        "measured_bytes_per_block_as_written": round(as_written, 1),
        "measured_bytes_per_block_compact": round(compact, 1),
        "measured_wire_bytes_per_transaction": block_body,
        "estimate_blocks_per_year": BLOCKS_PER_YEAR,
        "estimate_state_file_gib_per_year": round(
            as_written * BLOCKS_PER_YEAR / 1024**3, 2
        ),
        "estimate_compact_state_gb_per_year": round(compact * BLOCKS_PER_YEAR / 1e9, 1),
        "estimate_block_bodies_gb_per_year": round(
            block_body * BLOCKS_PER_YEAR / 1e9, 1
        ),
        "estimate_ledger_state_gb_per_year": round(
            (compact - block_body) * BLOCKS_PER_YEAR / 1e9, 1
        ),
    }

    # Memory: total resident bytes after startup vs blocks. A linear fit gives both the fixed
    # node cost (intercept) and the cost of one more block of history (slope).
    memory_fit = fit_linear(
        [
            (row["blocks"], row["measured"]["resident_state_bytes"])
            for row in usable
            if row["measured"].get("resident_state_bytes") is not None
        ]
    )
    peak_fit = fit_linear(
        [
            (row["measured"]["state_file_bytes"], row["measured"]["peak_working_set_bytes"])
            for row in usable
        ]
    )
    out["memory"] = {
        "resident_bytes_vs_blocks_fit": memory_fit,
        "peak_rss_bytes_vs_file_bytes_fit": peak_fit,
        "note": (
            "resident = RSS after startup minus an import-only process's RSS; peak RSS is the "
            "startup high-water mark, which includes the parsed JSON and the rewrite"
        ),
    }
    if memory_fit["b"] is not None:
        out["memory"]["measured_resident_bytes_per_block_at_largest"] = round(
            memory_fit["b"], 1
        )
        out["memory"]["estimate_resident_gib_at_one_year"] = round(
            (memory_fit["a"] + memory_fit["b"] * BLOCKS_PER_YEAR) / 1024**3, 1
        )
    if peak_fit["b"] is not None:
        out["memory"]["estimate_peak_rss_gib_at_one_year"] = round(
            (
                peak_fit["a"]
                + peak_fit["b"] * as_written * BLOCKS_PER_YEAR
            )
            / 1024**3,
            1,
        )

    # Save time: the whole state file is rewritten on every start and after every block
    # (`Node._persist`). The clean measurement is the parent's `store.save_chain` on a live
    # in-memory chain, which is exactly what a running node pays per block; the same call inside
    # a just-loaded process is also recorded, but on this shared 16 GiB desktop it was measured
    # 3-4x slower at the largest size when memory was tight (the doc reports that observation).
    save_live_points = [
        (row["measured"]["state_file_bytes"], row["measured"]["write_state_file_ms"])
        for row in usable
    ]
    save_live_fit = fit_linear(save_live_points)
    startup_save_fit = fit_linear(
        [
            (
                row["measured"]["state_file_bytes"],
                row["measured"]["startup_median_phases_ms"].get("save_chain", 0.0),
            )
            for row in usable
        ]
    )
    out["save"] = {
        "live_node_ms_vs_file_bytes_fit": save_live_fit,
        "startup_save_ms_vs_file_bytes_fit": startup_save_fit,
        "note": (
            "the live-node fit is the per-block save model; the startup-save fit is reported "
            "alongside it because the same call was 3-4x slower inside a just-loaded process "
            "under memory pressure at the largest size"
        ),
    }
    if save_live_fit["b"] is not None and save_live_fit["b"] > 0:
        out["save"]["measured_write_throughput_mb_per_s"] = round(
            1 / (save_live_fit["b"] * 1e6) * 1000, 1
        )
        out["save"]["estimate_save_s_at_one_year"] = round(
            (
                save_live_fit["a"]
                + save_live_fit["b"] * as_written * BLOCKS_PER_YEAR
            )
            / 1000,
            1,
        )
        out["save"]["estimate_max_file_bytes_before_save_exceeds_block_interval"] = int(
            (TARGET_INTERVAL_S * 1000 - save_live_fit["a"]) / save_live_fit["b"]
        )

    # Per-block append/replay cost vs chain size.
    append_fit = fit_linear(
        [
            (row["blocks"], row["measured"]["replay_median_append_ms"])
            for row in usable
            if row["measured"].get("replay_median_append_ms")
        ]
    )
    state_root_fit = fit_linear(
        [
            (
                row["measured"]["chain_counts"]["outputs"] + row["measured"]["chain_counts"]["spent_tags"],
                statistics.median(row["measured"]["replay"]["state_root_ms"]),
            )
            for row in usable
            if row["measured"].get("replay")
        ]
    )
    out["replay"] = {
        "append_ms_vs_blocks_fit": append_fit,
        "state_root_ms_vs_ledger_entries_fit": state_root_fit,
        "note": (
            "append is measurable only where the chain was generated; a year-sized chain is "
            "quadratic in the state-root term, so the year figure is the integral of the fit"
        ),
    }
    ledger_entries_at_year = 3 * BLOCKS_PER_YEAR
    out["replay"]["estimated_ledger_entries_at_one_year"] = ledger_entries_at_year
    out["replay"]["estimate_proof_verification_hours_at_one_year"] = round(
        0.323 * BLOCKS_PER_YEAR / 3600, 1
    )
    # The measured append includes one noisy component: the value-binding ring adjustment
    # (~168-295 ms across runs on this shared machine), which does not depend on chain size.
    # The size-dependent terms (state_root, note_values rebuild) are measured separately, so
    # the scaling rule below uses a component model and the MINIMUM observed constant overhead;
    # that separates load noise from real growth instead of fitting noise into the slope.
    component_rows = [
        row
        for row in usable
        if row["measured"].get("replay")
        and row["measured"].get("replay_median_append_ms")
    ]
    if component_rows:
        components = []
        for row in component_rows:
            replay = row["measured"]["replay"]
            state_root = statistics.median(replay["state_root_ms"])
            note_values = statistics.median(replay["note_values_ms"])
            value_bound = statistics.median(replay["value_bound_ms"])
            spend_from_wire = statistics.median(replay["spend_from_wire_ms"])
            append = row["measured"]["replay_median_append_ms"]
            components.append(
                {
                    "blocks": row["blocks"],
                    "append_ms": append,
                    "state_root_ms": round(state_root, 1),
                    "note_values_ms": round(note_values, 1),
                    "value_bound_ms": round(value_bound, 1),
                    "spend_from_wire_ms": round(spend_from_wire, 1),
                    "overhead_ms": round(
                        append - state_root - note_values - value_bound - spend_from_wire, 1
                    ),
                }
            )
        overhead_min = min(component["overhead_ms"] for component in components)
        value_bound_min = min(component["value_bound_ms"] for component in components)
        spend_min = min(component["spend_from_wire_ms"] for component in components)
        nfv_fit = fit_linear(
            [(component["blocks"], component["note_values_ms"]) for component in components]
        )
        constant_ms = overhead_min + value_bound_min + spend_min
        out["replay"]["components_measured"] = components
        out["replay"]["component_model"] = {
            "constant_overhead_plus_value_bound_plus_resolution_ms": round(constant_ms, 1),
            "note_values_rebuild_ms_vs_blocks_fit": nfv_fit,
            "note": (
                "value_bound varied with machine load across runs (168-295 ms); the minimum is "
                "used so the year model is not inflated by contention, and it is stated as the "
                "least-loaded measurement rather than a typical one. The file also carries the "
                "raw per-size components."
            ),
        }
        append_at_year = constant_ms
        sr_slope = 0.0
        sr_intercept = 0.0
        nfv_slope = 0.0
        nfv_intercept = 0.0
        if state_root_fit["b"] is not None:
            sr_intercept, sr_slope = state_root_fit["a"], state_root_fit["b"]
            append_at_year += sr_intercept + sr_slope * ledger_entries_at_year
        if nfv_fit["b"] is not None:
            nfv_intercept, nfv_slope = nfv_fit["a"], nfv_fit["b"]
            append_at_year += nfv_intercept + nfv_slope * BLOCKS_PER_YEAR
        out["replay"]["estimate_append_ms_at_one_year_component_model"] = round(
            append_at_year, 1
        )
        out["replay"]["estimate_full_replay_cpu_hours_at_one_year_component_model"] = round(
            (
                constant_ms * BLOCKS_PER_YEAR
                + sr_intercept * BLOCKS_PER_YEAR
                + sr_slope * 3 * BLOCKS_PER_YEAR**2 / 2
                + nfv_intercept * BLOCKS_PER_YEAR
                + nfv_slope * BLOCKS_PER_YEAR**2 / 2
            )
            / 1000
            / 3600,
            1,
        )
        out["replay"]["estimate_full_replay_plus_proofs_cpu_hours_at_one_year"] = round(
            out["replay"]["estimate_full_replay_cpu_hours_at_one_year_component_model"]
            + out["replay"]["estimate_proof_verification_hours_at_one_year"],
            1,
        )
        if append_at_year > 0 and state_root_fit["b"] is not None:
            state_root_at_year = (
                state_root_fit["a"] + state_root_fit["b"] * ledger_entries_at_year
            )
            out["replay"]["estimate_state_root_share_of_append_at_one_year"] = round(
                state_root_at_year / append_at_year, 3
            )
        slope_per_block = 3 * sr_slope + nfv_slope
        if slope_per_block > 0:
            fixed_ms = constant_ms + sr_intercept + nfv_intercept
            threshold_blocks = int(
                max(0, TARGET_INTERVAL_S * 1000 - fixed_ms) / slope_per_block
            )
            out["replay"]["estimate_blocks_before_append_exceeds_block_interval"] = (
                threshold_blocks
            )
            out["replay"]["estimate_days_before_append_exceeds_block_interval"] = round(
                threshold_blocks / BLOCKS_PER_DAY, 1
            )
    if append_fit["a"] is not None:
        a, b = append_fit["a"], append_fit["b"]
        out["replay"]["estimate_append_ms_at_one_year_raw_fit"] = round(
            a + b * BLOCKS_PER_YEAR, 1
        )
        out["replay"]["estimate_full_replay_cpu_hours_at_one_year_raw_fit"] = round(
            (a * BLOCKS_PER_YEAR + b * BLOCKS_PER_YEAR**2 / 2) / 1000 / 3600, 1
        )
        out["replay"]["estimated_ledger_entries_at_one_year"] = ledger_entries_at_year
        out["replay"]["estimate_proof_verification_hours_at_one_year"] = round(
            0.323 * BLOCKS_PER_YEAR / 3600, 1
        )

    # Startup time. It is decomposed from measured phases rather than fitted on the total,
    # because the total at the largest size was inflated by memory pressure in a way that
    # is not a property of the chain size: interpreter+imports and the wallet unlock are
    # constants, load and state-root cost grow with the ledger, and the startup rewrite is
    # the live save model applied to the file it just loaded.
    load_fit = fit_linear(
        [
            (row["measured"]["state_file_bytes"], row["measured"]["startup_median_phases_ms"].get("load_chain", 0.0))
            for row in usable
        ]
    )
    startup_wall_fit = fit_linear(
        [(row["measured"]["state_file_bytes"], row["measured"]["startup_median_ms"]) for row in usable]
    )
    wallet_values = [
        row["measured"]["startup_median_phases_ms"].get("wallet_init", 0.0)
        for row in usable
    ]
    import_overheads = [
        entry["wall_ms"] - entry["node_total_ms"]
        for row in usable
        for entry in row["measured"]["startup"]
    ]
    out["startup"] = {
        "load_chain_ms_vs_file_bytes_fit": load_fit,
        "total_startup_ms_vs_file_bytes_fit_contaminated": startup_wall_fit,
        "measured_import_overhead_ms_median": round(
            statistics.median(import_overheads), 1
        )
        if import_overheads
        else None,
        "measured_wallet_init_ms_median": round(statistics.median(wallet_values), 1)
        if wallet_values
        else None,
        "note": (
            "the total-startup fit is reported but not used: the largest-size run was inflated "
            "by memory pressure (save 3-4x slower than the live-node save fit). The year "
            "estimate below adds the measured constants to the fits for load, state root and "
            "save."
        ),
    }
    if (
        load_fit["b"] is not None
        and state_root_fit["b"] is not None
        and save_live_fit["b"] is not None
    ):
        file_at_year = as_written * BLOCKS_PER_YEAR
        import_ms = statistics.median(import_overheads) if import_overheads else 0.0
        wallet_ms = statistics.median(wallet_values) if wallet_values else 0.0
        state_root_at_year = (
            state_root_fit["a"] + state_root_fit["b"] * ledger_entries_at_year
        )
        year_parts = {
            "import_and_interpreter_ms": round(import_ms, 1),
            "wallet_unlock_and_derive_ms": round(wallet_ms, 1),
            "load_chain_ms": round(load_fit["a"] + load_fit["b"] * file_at_year, 1),
            "committed_state_root_validation_ms": round(state_root_at_year, 1),
            "whole_state_rewrite_ms": round(
                save_live_fit["a"] + save_live_fit["b"] * file_at_year, 1
            ),
        }
        out["startup"]["estimate_at_one_year_ms_by_phase"] = year_parts
        out["startup"]["estimate_startup_s_at_one_year"] = round(
            sum(year_parts.values()) / 1000, 1
        )

    # Idle and per-block duty cycle: what following the chain costs when caught up.
    idle_values = [
        row["measured"]["idle"]["cpu_percent_of_one_core"]
        for row in rows
        if row["measured"].get("idle")
    ]
    out["steady_state"] = {
        "idle_cpu_percent_of_one_core": idle_values,
        "measured_max_idle_cpu_percent": max(idle_values) if idle_values else None,
        "note": (
            "append cost per new block / 120 s = the CPU duty cycle a caught-up node pays; "
            "the proof-verification share is not in this measurement (placeholder proofs) and "
            "is cited from docs/LATENCY.md: one_tx_real_verifier append p50 684.6 ms vs "
            "one_tx_stub_verifier 361.5 ms, i.e. ~323 ms of proof work per transaction"
        ),
    }
    if append_fit["a"] is not None:
        out["steady_state"]["raw_append_fit_note"] = (
            "the raw measured append is dominated by the value-binding cost, which varied with "
            "machine load (168-295 ms), so its slope is not usable as a scaling rule; the "
            "component model in `replay` is"
        )
    if out["replay"].get("estimate_append_ms_at_one_year_component_model") is not None:
        out["steady_state"]["estimate_caught_up_cpu_percent_at_one_year"] = round(
            100
            * out["replay"]["estimate_append_ms_at_one_year_component_model"]
            / (TARGET_INTERVAL_S * 1000),
            1,
        )
        out["steady_state"]["estimate_caught_up_cpu_percent_with_proofs_at_one_year"] = round(
            100
            * (
                out["replay"]["estimate_append_ms_at_one_year_component_model"]
                + 0.323 * 1000
            )
            / (TARGET_INTERVAL_S * 1000),
            1,
        )

    # Disk write amplification: every save writes the whole file. At one tx/block that is
    # 720 x file size per day, which is what disk endurance actually sees.
    out["write_amplification"] = {
        "measured_state_file_bytes_at_largest_chain": usable[-1]["measured"]["state_file_bytes"],
        "measured_saves_per_day": BLOCKS_PER_DAY,
        "estimate_gib_written_per_day_at_one_year": round(
            as_written * BLOCKS_PER_YEAR * BLOCKS_PER_DAY / 1024**3, 1
        ),
        "note": "whole-state rewrite per save (S-1 open); not incremental and not append-only",
    }

    # Hardware thresholds for a commodity box, computed from the measured per-block terms.
    latencies = {}
    if memory_fit["b"] is not None and memory_fit["b"] > 0:
        for ram_gib in (16, 32, 64):
            budget = ram_gib * 1024**3
            latencies[f"{ram_gib}_gib_ram_blocks_resident"] = int(
                max(0, budget - memory_fit["a"]) / memory_fit["b"]
            )
    if save_live_fit["b"] is not None and save_live_fit["b"] > 0:
        max_file = (TARGET_INTERVAL_S * 1000 - save_live_fit["a"]) / save_live_fit["b"]
        latencies["blocks_before_save_exceeds_120s"] = int(max_file / as_written)
        latencies["days_before_save_exceeds_120s"] = round(
            latencies["blocks_before_save_exceeds_120s"] / BLOCKS_PER_DAY, 1
        )
    if append_fit["a"] is not None and append_fit["b"] and append_fit["b"] > 0:
        # Only used if the raw fit is well-behaved; the component-model threshold is the
        # authoritative one and is recorded in `replay`.
        max_blocks = (TARGET_INTERVAL_S * 1000 - append_fit["a"]) / append_fit["b"]
        latencies["blocks_before_append_exceeds_120s_raw_fit"] = int(max_blocks)
    if peak_fit["b"] is not None and peak_fit["b"] > 0:
        for ram_gib in (16, 32, 64):
            budget = ram_gib * 1024**3
            max_file = max(0, budget - peak_fit["a"]) / peak_fit["b"]
            latencies[f"{ram_gib}_gib_ram_blocks_at_startup_peak"] = int(
                max_file / as_written
            )
    if out["replay"].get("estimate_blocks_before_append_exceeds_block_interval") is not None:
        latencies["blocks_before_append_exceeds_120s"] = out["replay"][
            "estimate_blocks_before_append_exceeds_block_interval"
        ]
        latencies["days_before_append_exceeds_120s"] = out["replay"][
            "estimate_days_before_append_exceeds_block_interval"
        ]
    out["commodity_thresholds"] = latencies

    # Sync transport: one getchain message carries the whole chain and is capped at
    # p2p.MAX_MESSAGE, so the current protocol puts a hard ceiling on a synced chain.
    try:
        from radix_testnet import p2p  # noqa: PLC0415

        max_message = p2p.MAX_MESSAGE
    except Exception:  # noqa: BLE001
        max_message = None
    sync: dict = {
        "max_message_bytes": max_message,
        "measured_wire_bytes_per_transaction": block_body,
        "estimate_blocks_per_sync_message": (
            int(max_message / block_body) if max_message and block_body else None
        ),
        "note": (
            "getchain serialises every block into ONE p2p message (node.py::handle_p2p) and "
            "is capped at p2p.MAX_MESSAGE; a chain over that cap cannot be synced at all, "
            "whatever the hardware"
        ),
    }
    if sync["estimate_blocks_per_sync_message"]:
        sync["estimate_days_of_chain_that_fit_in_one_message"] = round(
            sync["estimate_blocks_per_sync_message"] / BLOCKS_PER_DAY, 2
        )
        sync["estimate_catch_up_seconds_at_10_mbit_s"] = round(
            block_body * BLOCKS_PER_YEAR * 8 / 10_000_000, 1
        )
    out["sync_transport"] = sync
    out["baseline"] = baseline
    return out


def section_profile(args) -> dict:
    """The whole F-5 measurement: one generated chain per size, everything above measured."""
    sizes = [int(value) for value in args.sizes]
    passphrase_file = temp_workdir("f5-pass-") / "passphrase.txt"
    passphrase_file.write_text("f5-measurement-passphrase", encoding="utf-8")

    result: dict = {
        "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "machine": machine_report(),
        "sizes": sizes,
        "method": {
            "chain": "synthetic, real structure, no coinbase (matches S-3 growth model)",
            "proofs": "placeholder 22,528-byte zero blobs; verification stubbed where noted",
            "envelope_version": C.ENVELOPE_VERSION,
            "state_version": store.STATE_VERSION,
            "envelope_note": (
                "the payload is built by the node's own chain.spend_to_wire, so the chain has "
                "the envelope fields this tree defines; the version is recorded so a result "
                "file is never read against the wrong wire format"
            ),
            "startup": "real Node(data_dir=...) per size, own process, wallet keystore unlocked",
            "replay": "real Chain.append(..., verify_transactions=True), verifier stubbed",
            "target_interval_s": TARGET_INTERVAL_S,
            "blocks_per_day": BLOCKS_PER_DAY,
            "blocks_per_year": BLOCKS_PER_YEAR,
            "measured_elsewhere_not_here": {
                "real_proof_verification": (
                    "docs/LATENCY.md: one_tx append real verifier p50 684.6 ms vs stub 361.5 ms"
                ),
                "proof_size": PROOF_BYTES,
            },
        },
    }

    template = prepare_template(passphrase_file)
    result["machine"]["cold_start"] = template["prepared"]
    baseline = run_worker("noop")
    result["baseline_process"] = baseline
    baseline_rss = baseline["rss"]["working_set_bytes"]

    out_dir = args.out if args.out.is_absolute() else ROOT / args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / RESULT_FILE

    def flush(rows_so_far: list[dict]) -> None:
        """Write evidence as it is produced: this desktop is shared and a run may be cut short."""
        partial = dict(result)
        partial["rows"] = rows_so_far
        partial["projections"] = (
            projections([row for row in rows_so_far if row.get("measured")], {"noop_rss_bytes": baseline_rss})
            if any(row.get("measured") for row in rows_so_far)
            else {"note": "in progress"}
        )
        path.write_text(json.dumps(partial, indent=2, sort_keys=True), encoding="utf-8")

    rows: list[dict] = []
    for index, blocks in enumerate(sizes):
        print(f"== {blocks} blocks ==", flush=True)
        load = load_sample()
        free = load.get("free_memory_bytes")
        result.setdefault("machine_load_per_size", {})[str(blocks)] = load
        if args.min_free_gib and free is not None and free < args.min_free_gib * 1024**3:
            row = {
                "blocks": blocks,
                "skipped": (
                    f"only {free / 1024**3:.1f} GiB free RAM ({args.min_free_gib} GiB safety "
                    "margin); the machine is shared and a startup of this size needs room"
                ),
            }
            rows.append(row)
            print(f"   skipped: {row['skipped']}", flush=True)
            flush(rows)
            continue
        row = profile_one_size(
            blocks,
            template["directory"],
            passphrase_file,
            startup_repeats=args.startup_repeats,
            replay_blocks=args.replay_blocks,
            idle_seconds=args.idle_seconds,
            do_alloc=(index == 0),
        )
        row["baseline_rss_bytes"] = baseline_rss
        resident = row["measured"]["rss_after_startup_bytes"] - baseline_rss
        row["measured"]["resident_state_bytes"] = resident
        row["measured"]["resident_state_bytes_per_block"] = round(
            resident / max(1, blocks), 1
        )
        rows.append(row)
        flush(rows)
        print(
            "   file {:.1f} MB, startup p50 {:.1f} s, RSS {:.0f} MB, replay append {:.0f} ms".format(
                row["measured"]["state_file_bytes"] / 1e6,
                row["measured"]["startup_median_ms"] / 1000,
                row["measured"]["rss_after_startup_bytes"] / 1e6,
                row["measured"]["replay_median_append_ms"] or 0,
            ),
            flush=True,
        )

    result["rows"] = rows
    result["projections"] = projections(rows, {"noop_rss_bytes": baseline_rss})
    return result


def section_recompute(args) -> dict:
    """Recompute the projections from committed measurements, without re-running them.

    The separation is deliberate: the measurement half is expensive (minutes) and machine
    dependent; the projection half is arithmetic on it and can be regenerated exactly from the
    committed result file. This is what `python experiments/f5_hardware.py recompute` does, so
    a correction to a projection does not need a new measurement run -- and cannot silently
    change a measured number, which is the failure mode that matters.
    """
    out_dir = args.out if args.out.is_absolute() else ROOT / args.out
    path = out_dir / RESULT_FILE
    result = json.loads(path.read_text(encoding="utf-8"))
    rows = result["rows"]
    baseline = {
        "noop_rss_bytes": (result.get("baseline_process") or {}).get("rss", {}).get(
            "working_set_bytes"
        )
    }
    result["projections"] = projections(rows, baseline)
    result["recomputed_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    path.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return result


# ------------------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "section", nargs="?", default="all", choices=["all", "profile", "recompute", "worker"]
    )
    parser.add_argument("--worker", choices=sorted(WORKERS), default=None)
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--passphrase-file", default=None)
    parser.add_argument("--blocks", type=int, default=0)
    parser.add_argument("--replay-blocks", type=int, default=3)
    parser.add_argument("--idle-seconds", type=float, default=12.0)
    parser.add_argument("--sizes", nargs="+", default=["100", "400", "1000", "2000"])
    parser.add_argument("--startup-repeats", type=int, default=2)
    parser.add_argument("--min-free-gib", type=float, default=2.5)
    parser.add_argument("--out", type=pathlib.Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)

    if args.worker:
        worker = WORKERS[args.worker]
        payload = worker(args)
        print("@@RESULT@@" + json.dumps(payload, sort_keys=True))
        return 0

    out_dir = args.out if args.out.is_absolute() else ROOT / args.out
    started = time.perf_counter()
    if args.section == "recompute":
        result = section_recompute(args)
        print(f"recomputed projections in {out_dir / RESULT_FILE}")
        print(json.dumps(result["projections"], indent=2, sort_keys=True)[:8000])
    if args.section in ("all", "profile"):
        result = section_profile(args)
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / RESULT_FILE
        path.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
        print(f"wrote {path}")
        print(json.dumps(result["projections"], indent=2, sort_keys=True)[:8000])
    print(f"total wall time: {time.perf_counter() - started:.1f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
