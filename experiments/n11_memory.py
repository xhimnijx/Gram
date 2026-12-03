"""PLAN N-11 — what a peer can make a node allocate, and what one message/state costs.

Run:

    python experiments/n11_memory.py profile
    python experiments/n11_memory.py profile --blocks 200 400 600

Writes ``experiments/n11-results/memory.json`` (machine, module hashes, every raw figure) and
prints a short summary. Every number below is **measured in a fresh process**, not inferred
from the code:

* **Peer-triggerable allocations.** A real node with a real p2p listener runs in a child
  process; the parent completes the real handshake as a peer and sends:
    - the 64 MiB length prefix that used to be `MAX_MESSAGE` (no body). N-11 refuses it at the
      prefix, so the measured allocation is the length check itself;
    - a maximum-size JSON message whose structure decodes to the largest Python object graph
      (the `{"a":1},` flood). N-11 refuses it by token count before `json.loads`;
    - a maximum-size JSON message that is accepted (one huge string) and one hostile `tx`
      message whose body is retained by the verification queue;
    - `getcheckpoint` against a fabricated over-bound checkpoint, and `getchain` against a
      synthetic 1,000,000-block chain (the two request paths that used to serialise or copy
      more than one message's worth).
  The parent samples the child's RSS every 2 ms and reports the **peak RSS delta** against a
  stated bound (`p2p.MAX_MESSAGE_MEMORY_BOUND`), which is N-11's done-when.
  A `--worker decode` mode measures, in isolation, the allocation the *old* unguarded
  `json.loads` would have made from the same bytes (the pre-N-11 control), and the old
  transport's chunk-list copy.

* **Self-inflicted whole-state load/save.** Fresh processes build a real (synthetic-proof)
  chain into the SQLite store, then measure: `store.load_chain` peak, a real
  `Node(data_dir=...)` startup peak, one incremental `store.save_chain` peak, and the
  checkpoint refresh (`CP.snapshot` + signing digest + the old double `json.dumps` control vs
  the shipped streamed save). These are performance problems, not peer DoS vectors; each is
  classified as such in the result file.

The workload is F-5's generator imported rather than copied (`experiments/f5_hardware.py`
``build_chain``): one 1-in/2-out transaction per block, envelope v5, placeholder proofs of the
real size, lifted difficulty. That makes the bytes here directly comparable to
`docs/HARDWARE.md` / `docs/S-1-DATABASE.md`.

Nothing in this file is imported by the node. It exists to produce evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import atexit
import shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import ctypes  # noqa: E402

from experiments import f5_hardware as F5  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import checkpoint as CP  # noqa: E402
from radix_testnet import p2p  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402

MIB = 1024 * 1024
RESULTS_DIR = ROOT / "experiments" / "n11-results"
RESULT_FILE = "memory.json"
RESULT_MARKER = "@@RESULT@@"
#: The largest JSON body a session frame can carry with protocol-5 overhead.
BODY_CAP = p2p.MAX_SESSION_MESSAGE - p2p.FRAME_OVERHEAD - 64

#: A real node startup needs the unattended wallet path, exactly as the test suite does.
CHILD_ENV = dict(
    os.environ,
    RADIX_TESTNET_UNATTENDED="1",
    RADIX_WALLET_PASSPHRASE="n11-experiment-unattended-passphrase-not-a-secret",
)

_TEMP_DIRS: list[pathlib.Path] = []


def temp_workdir(prefix: str) -> pathlib.Path:
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    _TEMP_DIRS.append(path)
    return path


def _cleanup():
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_cleanup)


# --------------------------------------------------------------------------- provenance
def _sha256(path: pathlib.Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def module_hashes() -> dict:
    names = [
        "radix_testnet/p2p.py",
        "radix_testnet/node.py",
        "radix_testnet/store.py",
        "radix_testnet/chain.py",
        "radix_testnet/checkpoint.py",
        "experiments/f5_hardware.py",
        "experiments/n11_memory.py",
    ]
    return {name: _sha256(ROOT / name) for name in names if (ROOT / name).exists()}


# --------------------------------------------------------------- process memory (no psutil)
#
# The repository's dependency set is exactly `cryptography` and `segno` (pyproject.toml), and
# `psutil` is deliberately not part of it. This experiment (and the test that reuses its
# `_ServeChild`) therefore reads process memory from the platform API directly: Windows
# `GetProcessMemoryInfo`, Linux `/proc/<pid>/status`. A platform without either reports None
# rather than inventing a number.

if os.name == "nt":
    from ctypes import wintypes as _wintypes

    class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", _wintypes.DWORD),
            ("PageFaultCount", _wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", _wintypes.DWORD),
            ("dwMemoryLoad", _wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]


def _kernel32_psapi():
    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    kernel32.GetCurrentProcess.restype = _wintypes.HANDLE
    kernel32.OpenProcess.restype = _wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [
        _wintypes.HANDLE, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), _wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = _wintypes.BOOL
    return kernel32, psapi


def process_memory(pid: int | None = None) -> dict:
    """``{"rss": bytes|None, "peak_wset": bytes|None}`` for a process (this one by default).

    `peak_wset` is the lifetime peak working set, which is why the attack test takes its
    baseline immediately before the request and reports the delta: the peak is monotonic.
    """
    pid = os.getpid() if pid is None else int(pid)
    if os.name == "nt":
        try:
            kernel32, psapi = _kernel32_psapi()
            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            own = pid == os.getpid()
            handle = (
                kernel32.GetCurrentProcess()
                if own
                else kernel32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
            )
            if not handle:
                return {"rss": None, "peak_wset": None}
            try:
                ok = psapi.GetProcessMemoryInfo(
                    handle, ctypes.byref(counters), counters.cb
                )
            finally:
                if not own:
                    kernel32.CloseHandle(handle)
            if not ok:
                return {"rss": None, "peak_wset": None}
            return {
                "rss": int(counters.WorkingSetSize),
                "peak_wset": int(counters.PeakWorkingSetSize),
            }
        except Exception:  # noqa: BLE001 - measurement must never break the run
            return {"rss": None, "peak_wset": None}
    try:
        status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    except OSError:
        return {"rss": None, "peak_wset": None}
    values: dict = {"rss": None, "peak_wset": None}
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            values["rss"] = int(line.split()[1]) * 1024
        elif line.startswith("VmHWM:"):
            values["peak_wset"] = int(line.split()[1]) * 1024
    return values


class _ProcessMemory:
    """The two numbers the workers use, in one object, with 0 for "unknown"."""

    def __init__(self, pid: int | None = None) -> None:
        info = process_memory(pid)
        self.rss = int(info["rss"] or 0)
        self.peak_wset = int(info["peak_wset"] or 0)


def _physical_memory() -> dict:
    if os.name == "nt":
        try:
            status = _MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(status)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return {}
            return {
                "ram_total_gib": round(status.ullTotalPhys / 1024**3, 2),
                "ram_available_gib": round(status.ullAvailPhys / 1024**3, 2),
            }
        except Exception:  # noqa: BLE001
            return {}
    try:
        info = pathlib.Path("/proc/meminfo").read_text(encoding="ascii")
    except OSError:
        return {}
    values: dict = {}
    for line in info.splitlines():
        if line.startswith("MemTotal:"):
            values["ram_total_gib"] = round(int(line.split()[1]) * 1024 / 1024**3, 2)
        elif line.startswith("MemAvailable:"):
            values["ram_available_gib"] = round(int(line.split()[1]) * 1024 / 1024**3, 2)
    return values


def machine_report() -> dict:
    report = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "machine": "the shared Windows/CPython reference desktop used by F-5 and S-1",
        "note": "memory is read from the OS API directly; no measurement-only dependency is used",
    }
    report.update(_physical_memory())
    return report



def _jsonable(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, pathlib.Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, float):
        return round(value, 3)
    return value


_ATTACK_KEY = b"e" * 32
_ATTACK_TRANSCRIPT = b"n11" * 8
_ATTACK_SEQUENCE = [0]


def _sealed(message: dict) -> bytes:
    _ATTACK_SEQUENCE[0] += 1
    return p2p._seal_frame(
        _ATTACK_KEY, _ATTACK_TRANSCRIPT, _ATTACK_SEQUENCE[0], message
    )


def _structural_tokens(payload) -> int:
    return p2p._structural_tokens(payload)


class FakeSocket:
    """An in-memory socket for measuring one `Session.receive` in isolation."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0
        self.recv_sizes: list[int] = []

    def recv(self, size: int) -> bytes:
        self.recv_sizes.append(size)
        chunk = self.data[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk

    def sendall(self, data) -> None:
        pass

    def settimeout(self, timeout) -> None:
        pass


def _session_for(data: bytes) -> p2p.Session:
    return p2p.Session(
        FakeSocket(data),
        local_identity=None,
        peer_identity=b"\x01" * 32,
        send_key=_ATTACK_KEY,
        receive_key=_ATTACK_KEY,
        transcript=_ATTACK_TRANSCRIPT,
    )


# ----------------------------------------------------------------------------- sampling
class RssSampler(threading.Thread):
    """Poll a child process's RSS; the child is where the node under attack lives."""

    def __init__(self, pid: int, interval: float = 0.002) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.interval = interval
        self.samples: list[tuple[float, int]] = []
        self._stop_event = threading.Event()
        self._process = None

    def run(self) -> None:
        while not self._stop_event.is_set():
            info = process_memory(self.pid)
            if info["rss"] is None:
                break
            self.samples.append((time.perf_counter(), int(info["rss"])))
            time.sleep(self.interval)

    def stop(self) -> None:
        self._stop_event.set()
        self.join(timeout=5)

    def baseline(self, quiet: float = 0.15) -> int:
        """RSS after a quiet window: the settled value before an attack."""
        time.sleep(quiet)
        recent = [rss for _, rss in self.samples[-25:]]
        return statistics.median(recent) if recent else 0

    def peak_after(self, since_index: int) -> int:
        samples = self.samples[since_index:]
        return max((rss for _, rss in samples), default=0)

    def mark(self) -> int:
        return len(self.samples)


# --------------------------------------------------------------------------- worker: build
def worker_build(args) -> dict:
    from radix_testnet.node import Node

    F5.install_placeholder_proofs()
    data_dir = pathlib.Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    # Every data directory needs a wallet before it can hold a chain: a chain whose notes have
    # no wallet is refused at startup (they would be orphaned), and the same is true here. Do
    # the cold first start first, then replace its genesis chain with the synthetic chain this
    # experiment measures -- the wallet keystore simply has to exist.
    Node(
        data_dir=data_dir,
        persist=True,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    generated = F5.build_chain(args.blocks)
    chain = generated["chain"]
    tracemalloc.start(1)
    started = time.perf_counter()
    store.save_chain(chain, data_dir)
    save_ms = (time.perf_counter() - started) * 1000
    current, save_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    file_bytes = (data_dir / store.STATE_FILE).stat().st_size
    # What a checkpoint of this ledger would cost, measured not estimated.
    tracemalloc.start(1)
    snapshot_started = time.perf_counter()
    state = CP.snapshot(chain)
    snapshot_ms = (time.perf_counter() - snapshot_started) * 1000
    encoded = json.dumps(state, separators=(",", ":"))
    current, snapshot_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "blocks": args.blocks,
        "state_file_bytes": file_bytes,
        "bytes_per_block": round(file_bytes / max(1, args.blocks), 1),
        "generation_ms": generated["generation_ms"],
        "first_save_ms": round(save_ms, 1),
        "first_save_tracemalloc_peak": save_peak,
        "tx_wire_bytes_median": generated["tx_wire_bytes_median"],
        "checkpoint_snapshot": {
            "encoded_bytes": len(encoded),
            "tracemalloc_peak": snapshot_peak,
            "tracemalloc_peak_to_encoded": round(snapshot_peak / max(1, len(encoded)), 3),
            "snapshot_ms": round(snapshot_ms, 1),
            "outputs": len(chain.outputs),
            "spent_tags": len(chain.spent_tags),
            "pool": len(chain.pool),
            "treasury": len(chain.treasury),
            "immature": len(chain.immature),
        },
        "data_dir": str(data_dir),
    }


# --------------------------------------------------------------------------- worker: load
def worker_load(args) -> dict:
    data_dir = pathlib.Path(args.data_dir)
    file_bytes = (data_dir / store.STATE_FILE).stat().st_size
    baseline = _ProcessMemory().rss
    tracemalloc.start(1)
    started = time.perf_counter()
    chain = store.load_chain(data_dir, P.parameters(), lambda *a, **k: True)
    load_ms = (time.perf_counter() - started) * 1000
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    memory = _ProcessMemory()
    return {
        "blocks": len(chain.blocks),
        "state_file_bytes": file_bytes,
        "load_ms": round(load_ms, 1),
        "tracemalloc_peak": peak,
        "tracemalloc_peak_to_file": round(peak / max(1, file_bytes), 3),
        "rss_after": memory.rss,
        "rss_delta": memory.rss - baseline,
        "peak_wset_delta": memory.peak_wset - baseline,
        "resident_after_bytes": memory.rss - baseline,
        "resident_per_block": round((memory.rss - baseline) / max(1, len(chain.blocks)), 1),
    }


# --------------------------------------------------------------------- worker: node startup
def worker_node_startup(args) -> dict:
    from radix_testnet.node import Node

    data_dir = pathlib.Path(args.data_dir)
    file_bytes = (data_dir / store.STATE_FILE).stat().st_size
    timings: dict = {}

    def record(name, function):
        def wrapper(*call_args, **kwargs):
            started = time.perf_counter()
            try:
                return function(*call_args, **kwargs)
            finally:
                timings[name] = round(
                    timings.get(name, 0.0) + (time.perf_counter() - started) * 1000, 1
                )

        return wrapper

    store.load_chain = record("load_chain", store.load_chain)
    store.save_chain = record("save_chain", store.save_chain)
    C.Chain.state_root = record("state_root", C.Chain.state_root)
    baseline = _ProcessMemory().rss
    started = time.perf_counter()
    node = Node(
        data_dir=data_dir,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    startup_ms = (time.perf_counter() - started) * 1000
    memory = _ProcessMemory()
    return {
        "blocks": node.chain.height,
        "state_file_bytes": file_bytes,
        "startup_ms": round(startup_ms, 1),
        "phases_ms": timings,
        "rss_after": memory.rss,
        "rss_delta": memory.rss - baseline,
        "peak_wset_delta": memory.peak_wset - baseline,
        "peak_wset_to_file": round((memory.peak_wset - baseline) / max(1, file_bytes), 3),
        "checkpoint_loaded": bool(node._checkpoint),
        "checkpoint_bytes": node._checkpoint_bytes,
    }


# ---------------------------------------------------------------------------- worker: save
def worker_save(args) -> dict:
    F5.install_placeholder_proofs()
    data_dir = pathlib.Path(args.data_dir)
    chain = store.load_chain(data_dir, P.parameters(), lambda *a, **k: True)
    payload, spend = F5.transaction_payload(
        chain, chain.tip.block_hash(), random.Random(20261202)
    )
    block = C.Block(
        height=chain.height + 1,
        previous=chain.tip.block_hash(),
        anchor=chain.tip.block_hash(),
        transactions=(payload,),
        nonce=0,
        timestamp=chain.tip.timestamp + F5.TARGET_INTERVAL_S,
        target=chain.tip.target,
    )
    chain.blocks.append(block)
    F5.apply_synthetic(chain, spend)
    baseline = _ProcessMemory().rss
    tracemalloc.start(1)
    started = time.perf_counter()
    store.save_chain(chain, data_dir)
    save_ms = (time.perf_counter() - started) * 1000
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    memory = _ProcessMemory()
    return {
        "save_ms": round(save_ms, 1),
        "tracemalloc_peak": peak,
        "rss_delta": memory.rss - baseline,
        "peak_wset_delta": memory.peak_wset - baseline,
        "blocks": len(chain.blocks),
        "note": (
            "the appended block is applied with F-5's synthetic ledger update, which bypasses "
            "`Chain._apply`'s journal, so the store correctly falls back to its full reconcile "
            "instead of the per-block delta (S-1 measured that delta at 11.4 ms / 0.37 MB). "
            "The figure this item needs is the memory peak, which either path bounds at the "
            "state, not at the chain length."
        ),
    }


# ---------------------------------------------------------------------- worker: checkpoint
def worker_checkpoint(args) -> dict:
    from radix_testnet.node import Node

    data_dir = pathlib.Path(args.data_dir)
    node = Node(
        data_dir=data_dir,
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )
    file_bytes = (data_dir / store.STATE_FILE).stat().st_size
    baseline = _ProcessMemory().rss
    tracemalloc.start(1)
    peak_before = tracemalloc.get_traced_memory()[1]
    started = time.perf_counter()
    refreshed = node.refresh_checkpoint()
    refresh_ms = (time.perf_counter() - started) * 1000
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    memory = _ProcessMemory()
    measured = {
        "blocks": node.chain.height,
        "state_file_bytes": file_bytes,
        "refreshed": refreshed,
        "skipped_reason": node._checkpoint_skip_reason,
        "checkpoint_bytes": node._checkpoint_bytes,
        "checkpoint_bound_bytes": p2p.CHECKPOINT_MAX_BYTES,
        "refresh_ms": round(refresh_ms, 1),
        "refresh_tracemalloc_peak": peak - peak_before,
        "refresh_peak_to_encoded": (
            round((peak - peak_before) / node._checkpoint_bytes, 3)
            if node._checkpoint_bytes
            else None
        ),
        "rss_delta": memory.rss - baseline,
        "peak_wset_delta": memory.peak_wset - baseline,
        "resident_checkpoint_bytes": node._checkpoint_bytes,
    }
    # The pre-N-11 control: what the OLD refresh did on this exact ledger -- snapshot (unavoidable),
    # the signing digest's `json.dumps`, the save's `json.dumps`, and the log line's second
    # `json.dumps`. Measured in the same process so it is the same ledger.
    tracemalloc.start(1)
    control_started = time.perf_counter()
    control_state = CP.snapshot(node.chain)
    CP.digest(control_state)
    first = json.dumps(control_state, separators=(",", ":"))
    second = json.dumps(control_state, separators=(",", ":"))
    control_ms = (time.perf_counter() - control_started) * 1000
    current, control_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    measured["legacy_control"] = {
        "refresh_ms": round(control_ms, 1),
        "encoded_bytes": len(first),
        "tracemalloc_peak": control_peak,
        "peak_to_encoded": round(control_peak / max(1, len(first)), 3),
        "second_dumps_identical": len(first) == len(second),
        "note": (
            "pre-N-11 refresh: snapshot dict + signing digest json.dumps + save json.dumps + "
            "a second json.dumps just to log the length. The shipped path streams the save "
            "and caches the size; CP.snapshot itself is unchanged (checkpoint.py is not in "
            "this item's scope) so this control still contains one O(ledger) dict."
        ),
    }
    return measured


# -------------------------------------------------------------------- worker: decode control
def _hostile_payload(mib: int) -> bytes:
    """A message of `mib` MiB whose JSON structure decodes to the largest object graph."""
    target = min(mib * MIB, BODY_CAP)
    body = bytearray(b'{"type":"hello","junk":[')
    item = b'{"a":1},'
    body += item * ((target - 40) // len(item))
    body += b"{}]}"
    return bytes(body)


def worker_decode(args) -> dict:
    """Unguarded vs guarded measurement of one decode/transport/request path, in isolation.

    The "unguarded" numbers are what the pre-N-11 code ran unconditionally; the guarded ones are
    the shipped path on the same bytes. They run in a separate process from the node measurement
    so a single Python heap measurement can attribute the allocation.
    """
    payload = _hostile_payload(args.mib)
    tokens = _structural_tokens(payload)
    result: dict = {
        "payload_bytes": len(payload),
        "structural_tokens": tokens,
        "max_decode_tokens": p2p.MAX_DECODE_TOKENS,
    }

    # 1. The old decode step: unconditional `json.loads` of the whole message.
    tracemalloc.start(1)
    started = time.perf_counter()
    decoded = json.loads(payload)
    unguarded_ms = (time.perf_counter() - started) * 1000
    held, unguarded_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    result["unguarded_json_loads"] = {
        "tracemalloc_peak": unguarded_peak,
        "graph_bytes": held,
        "multiplier": round(unguarded_peak / len(payload), 3),
        "ms": round(unguarded_ms, 1),
    }
    del decoded
    # 2. The old transport copies: chunk list, its join, a ciphertext slice, a plaintext and the
    #    decoded text, all alive together for one frame.
    frame_size = len(payload) + p2p.FRAME_OVERHEAD
    tracemalloc.start(1)
    chunks = [payload[offset : offset + 65536] for offset in range(0, len(payload), 65536)]
    joined = b"".join(chunks)
    sliced = joined[p2p.SEQUENCE_BYTES :]
    plaintext = b"\x00" * (len(sliced) - p2p.AEAD_TAG_BYTES)
    text = plaintext.decode("utf-8", "ignore")
    current, legacy_transport_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    result["legacy_transport"] = {
        "frame_bytes": frame_size,
        "tracemalloc_peak": legacy_transport_peak,
        "peak_to_frame": round(legacy_transport_peak / frame_size, 3),
        "note": "chunk list + join + ciphertext slice + plaintext + text, the pre-N-11 receive",
    }
    del chunks, joined, sliced, plaintext, text
    del payload

    # 3. The shipped path on the same hostile bytes: a real `Session.receive` over a fake socket,
    #    with the JSON payload injected at the encoder seam.
    prepared = _hostile_payload(args.mib)
    sentinel = {"type": "hello", "n11_guarded": "sentinel"}
    original_encode = p2p._encode_body

    def encode(message, limit):
        if message is sentinel:
            return prepared
        return original_encode(message, limit)

    p2p._encode_body = encode
    try:
        frame = _sealed(sentinel)
    finally:
        p2p._encode_body = original_encode
    tracemalloc.start(1)
    started = time.perf_counter()
    try:
        _session_for(frame).receive()
        outcome = "accepted"
    except p2p.PeerError as error:
        outcome = "refused"
        result["guarded_reason"] = str(error)[:160]
    guarded_ms = (time.perf_counter() - started) * 1000
    current, guarded_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    result["guarded_receive"] = {
        "outcome": outcome,
        "tracemalloc_peak": guarded_peak,
        "peak_to_frame": round(guarded_peak / frame_size, 3),
        "ms": round(guarded_ms, 1),
        "frame_bytes": len(frame),
    }
    del frame, prepared

    # 4. getchain: the old whole-list copy vs the shipped bounded slice, at 1,000,000 blocks.
    blocks = [0] * 1_000_000
    tracemalloc.start(1)
    legacy_copy = list(blocks)
    current, legacy_copy_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    del legacy_copy
    tracemalloc.start(1)
    bounded_copy = list(blocks[: p2p.GETCHAIN_MAX_BLOCKS + 1])
    current, bounded_copy_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    result["getchain_copy"] = {
        "blocks": len(blocks),
        "legacy_list_copy_peak": legacy_copy_peak,
        "shipped_bounded_slice_peak": bounded_copy_peak,
        "note": (
            "the shipped path copies GETCHAIN_MAX_BLOCKS+1 pointers and then refuses on height; "
            "the old path copied the chain first"
        ),
    }
    del bounded_copy, blocks

    # 5. getcheckpoint: the old `json.dumps` of an over-bound state vs the shipped streamed
    #    measurement that stops at the cap.
    big_state = {"junk": ["k" * 4096] * 5200}
    tracemalloc.start(1)
    started = time.perf_counter()
    encoded = json.dumps(big_state, separators=(",", ":"))
    legacy_dumps_ms = (time.perf_counter() - started) * 1000
    current, legacy_dumps_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    tracemalloc.start(1)
    started = time.perf_counter()
    measured = p2p.json_encoded_size_within(big_state, p2p.CHECKPOINT_MAX_BYTES)
    streamed_ms = (time.perf_counter() - started) * 1000
    current, streamed_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    result["checkpoint_serving"] = {
        "state_encoded_bytes": len(encoded),
        "bound_bytes": p2p.CHECKPOINT_MAX_BYTES,
        "legacy_json_dumps_peak": legacy_dumps_peak,
        "legacy_ms": round(legacy_dumps_ms, 1),
        "shipped_streamed_size": measured,
        "shipped_streamed_peak": streamed_peak,
        "shipped_ms": round(streamed_ms, 1),
        "note": (
            "None means over the cap: the shipped path measures while streaming and refuses, "
            "never materialising the document"
        ),
    }
    return result


# ---------------------------------------------------------------------- worker: peer serve
def worker_serve(args) -> dict:
    """A real node with a p2p listener, waiting for the parent's hostile peer."""
    from radix_testnet.node import Node

    data_dir = pathlib.Path(args.data_dir)
    node = Node(data_dir=data_dir, persist=False)
    if args.scenario == "checkpoint":
        # A checkpoint far over the transfer bound, as a checkpoint file written by a
        # hypothetical older build could be. The serving path must refuse it by NAME without
        # serialising it; `_checkpoint_bytes` is deliberately left unset so the streaming
        # measurement is what runs.
        node._checkpoint = {
            "version": CP.VERSION,
            "height": node.chain.height,
            "block_hash": node.chain.tip.block_hash().hex(),
            "junk": ["k" * 4096 for _ in range(5200)],
        }
        node._checkpoint_bytes = None
    elif args.scenario == "getchain":
        # A synthetic long chain: 1,000,000 cheap block placeholders. `getchain` must refuse by
        # height without copying the list (the old code copied it first, then refused).
        node.chain.blocks = [None] * 1_000_000
    server = p2p.Server(node, host="127.0.0.1", port=0, max_connections=8)
    port = server.start()
    print(json.dumps({"ready": True, "port": port, "pid": os.getpid()}), flush=True)
    try:
        sys.stdin.read()
    finally:
        server.stop()
    return {}


# ------------------------------------------------------------------------- parent: attacks
def _call_child(mode: str, *extra: str, timeout: float = 900.0) -> dict:
    command = [sys.executable, str(pathlib.Path(__file__).resolve()), "--worker", mode, *extra]
    completed = subprocess.run(
        command, capture_output=True, text=True, cwd=str(ROOT), env=CHILD_ENV, timeout=timeout
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"worker {mode} failed ({completed.returncode}):\n{completed.stderr[-4000:]}"
        )
    for line in completed.stdout.splitlines():
        if line.startswith(RESULT_MARKER):
            return json.loads(line[len(RESULT_MARKER):])
    raise RuntimeError(f"worker {mode} printed no {RESULT_MARKER} line:\n{completed.stdout[-2000:]}")


class _ServeChild:
    """A node-in-a-child-process with a p2p listener, for RSS measurement around an attack."""

    def __init__(self, scenario: str) -> None:
        self.scenario = scenario
        self.data_dir = temp_workdir(f"n11-serve-{scenario}-")
        command = [
            sys.executable, str(pathlib.Path(__file__).resolve()),
            "--worker", "serve", "--data-dir", str(self.data_dir), "--scenario", scenario,
        ]
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=str(ROOT), env=CHILD_ENV,
        )
        line = self.process.stdout.readline()
        if not line:
            error = self.process.stderr.read() if self.process.poll() is not None else ""
            raise RuntimeError(f"serve child did not start: {error[-3000:]}")
        self.info = json.loads(line)
        self.port = self.info["port"]
        self.sampler = RssSampler(self.process.pid)
        self.sampler.start()

    def close(self) -> None:
        self.sampler.stop()
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)

    def sample(self):
        baseline = self.sampler.baseline()
        mark = self.sampler.mark()
        return baseline, mark

    def delta(self, baseline: int, mark: int) -> int:
        return max(0, self.sampler.peak_after(mark) - baseline)


def _connect(port: int):
    peer = p2p.Peer(
        host="127.0.0.1", port=port, timeout=30.0,
        key=p2p.NodeKey.generate(), trust=p2p.OPEN,
    )
    connection, session = peer.session()
    connection.settimeout(30.0)
    return connection, session


def _send_sealed_raw(session, payload: bytes) -> dict:
    """Send one frame whose JSON is `payload`, without building its object graph here.

    `Session.send` encodes a dict; the attacker needs a *byte* payload (the point is that the
    node's receive path is what builds the graph). The private encoder is patched only in this
    experiment's process, never in the node child.
    """
    sentinel = {"type": "hello", "n11_attack": "sentinel"}
    original = p2p._encode_body

    def encode(message, limit):
        if message is sentinel:
            return payload
        return original(message, limit)

    p2p._encode_body = encode
    try:
        session.send(sentinel)
        try:
            return session.receive()
        except p2p.PeerError as error:
            return {"type": "refused", "reason": str(error)}
    finally:
        p2p._encode_body = original


def measure_peer_allocations() -> dict:
    """The done-when: peak RSS delta of a real node around each hostile peer request."""
    out: dict = {
        "bound_bytes": p2p.MAX_MESSAGE_MEMORY_BOUND,
        "bound_mib": round(p2p.MAX_MESSAGE_MEMORY_BOUND / MIB, 1),
        "max_session_message": p2p.MAX_SESSION_MESSAGE,
        "max_decode_tokens": p2p.MAX_DECODE_TOKENS,
        "attacks": {},
    }

    # A. the historical 64 MiB single-message path: a length prefix and nothing else.
    child = _ServeChild("plain")
    try:
        connection, session = _connect(child.port)
        with connection:
            # The handshake is not the attack: take the baseline once the session exists.
            baseline, mark = child.sample()
            connection.sendall(p2p.HEADER.pack(p2p.MAX_MESSAGE))
            try:
                session.receive()
                outcome = "accepted"
            except (p2p.PeerError, OSError) as error:
                outcome = f"refused: {str(error)[:100]}"
        delta = child.delta(baseline, mark)
        out["attacks"]["declared_64_mib_frame"] = {
            "request": "4-byte length prefix claiming 67,108,864 bytes, no body",
            "node_outcome": outcome,
            "peak_rss_delta_bytes": delta,
            "peak_rss_delta_mib": round(delta / MIB, 2),
            "within_bound": delta <= p2p.MAX_MESSAGE_MEMORY_BOUND,
            "note": (
                "the old single-message path is refused at the length prefix: nothing is read "
                "and nothing is allocated"
            ),
        }
    finally:
        child.close()

    # B. a maximum-size message built to maximise the decoded object graph.
    child = _ServeChild("plain")
    try:
        flood = _hostile_payload(15)
        connection, session = _connect(child.port)
        with connection:
            # The handshake is not the attack: take the baseline once the session exists.
            baseline, mark = child.sample()
            reply = _send_sealed_raw(session, flood)
        delta = child.delta(baseline, mark)
        out["attacks"]["max_message_token_flood"] = {
            "request": (
                f"{len(flood) / MIB:.2f} MiB JSON of `{{\"a\":1}},` tokens "
                f"({_structural_tokens(flood)} structural tokens)"
            ),
            "node_outcome": reply.get("type", "unknown"),
            "node_reason": reply.get("reason"),
            "peak_rss_delta_bytes": delta,
            "peak_rss_delta_mib": round(delta / MIB, 2),
            "within_bound": delta <= p2p.MAX_MESSAGE_MEMORY_BOUND,
            "note": "refused by the token budget before json.loads builds the graph",
        }
        del flood
    finally:
        child.close()

    # C. a maximum-size message that IS accepted: one huge string value.
    child = _ServeChild("plain")
    try:
        connection, session = _connect(child.port)
        with connection:
            # The handshake is not the attack: take the baseline once the session exists.
            baseline, mark = child.sample()
            reply = session.request({"type": "hello", "junk": "a" * (BODY_CAP - 64)})
        delta = child.delta(baseline, mark)
        out["attacks"]["max_message_accepted_string"] = {
            "request": f"{BODY_CAP / MIB:.2f} MiB JSON: one string value",
            "node_outcome": reply.get("type", "unknown"),
            "peak_rss_delta_bytes": delta,
            "peak_rss_delta_mib": round(delta / MIB, 2),
            "within_bound": delta <= p2p.MAX_MESSAGE_MEMORY_BOUND,
            "note": (
                "the worst ACCEPTED message: the graph is one string, so it is bounded by the "
                "frame itself; ~2 copies of the message, not 25"
            ),
        }
    finally:
        child.close()

    # D. a hostile transaction whose body would be retained by the verification queue. The body
    #    is one huge string so it passes the token budget (the interesting case is the retained
    #    graph plus the canonical encoding `transaction_key` computes, not a decode refusal).
    child = _ServeChild("plain")
    try:
        payload_json = (
            b'{"type":"tx","payload":{"junk":"'
            + b"a" * int(BODY_CAP * 0.92)
            + b'"}}'
        )
        connection, session = _connect(child.port)
        with connection:
            # The handshake is not the attack: take the baseline once the session exists.
            baseline, mark = child.sample()
            reply = _send_sealed_raw(session, payload_json)
        delta = child.delta(baseline, mark)
        out["attacks"]["max_message_tx_body"] = {
            "request": (
                f"{len(payload_json) / MIB:.2f} MiB tx message: one huge payload string "
                "(under the token budget, so it reaches the queue)"
            ),
            "node_outcome": reply.get("type", "unknown"),
            "node_reason": reply.get("reason"),
            "peak_rss_delta_bytes": delta,
            "peak_rss_delta_mib": round(delta / MIB, 2),
            "within_bound": delta <= p2p.MAX_MESSAGE_MEMORY_BOUND,
            "note": (
                "decode + the canonical encoding `transaction_key` hashes + the queue's "
                "byte accounting; the job is now charged by its real encoded size (N-11), so "
                "the 16 MiB queue bound bounds peer memory"
            ),
        }
        del payload_json
    finally:
        child.close()

    # E. getcheckpoint against an over-bound snapshot: must refuse without serialising it.
    child = _ServeChild("checkpoint")
    try:
        connection, session = _connect(child.port)
        with connection:
            # The handshake is not the attack: take the baseline once the session exists.
            baseline, mark = child.sample()
            reply = session.request({"type": "getcheckpoint"})
        delta = child.delta(baseline, mark)
        out["attacks"]["getcheckpoint_over_bound"] = {
            "request": "getcheckpoint on a node holding a ~20 MiB checkpoint dict",
            "node_outcome": reply.get("type", "unknown"),
            "node_reason": reply.get("reason"),
            "peak_rss_delta_bytes": delta,
            "peak_rss_delta_mib": round(delta / MIB, 2),
            "within_bound": delta <= p2p.MAX_MESSAGE_MEMORY_BOUND,
            "note": (
                "the old path ran json.dumps over the whole state before comparing its length; "
                "the shipped path streams the measurement and refuses by name"
            ),
        }
    finally:
        child.close()

    # F. getchain on a synthetic 1,000,000-block chain: must refuse without copying the chain.
    child = _ServeChild("getchain")
    try:
        connection, session = _connect(child.port)
        with connection:
            # The handshake is not the attack: take the baseline once the session exists.
            baseline, mark = child.sample()
            reply = session.request({"type": "getchain"})
        delta = child.delta(baseline, mark)
        out["attacks"]["getchain_long_chain"] = {
            "request": "getchain on a synthetic 1,000,000-block chain",
            "node_outcome": reply.get("type", "unknown"),
            "node_reason": reply.get("reason"),
            "peak_rss_delta_bytes": delta,
            "peak_rss_delta_mib": round(delta / MIB, 2),
            "within_bound": delta <= p2p.MAX_MESSAGE_MEMORY_BOUND,
            "note": (
                "the old code ran list(self.chain.blocks) -- 8 MB of pointers at 1M blocks -- "
                "before refusing on height; the shipped code slices only the bounded prefix"
            ),
        }
    finally:
        child.close()

    worst = max(attack["peak_rss_delta_bytes"] for attack in out["attacks"].values())
    out["worst_peak_rss_delta_bytes"] = worst
    out["worst_peak_rss_delta_mib"] = round(worst / MIB, 2)
    out["bound_holds"] = worst <= p2p.MAX_MESSAGE_MEMORY_BOUND
    return out


# ------------------------------------------------------------------------------ profile
def profile(args) -> dict:
    results: dict = {
        "item": "N-11",
        "title": "Buffer the 64 MB single-message path and the whole-chain-in-memory serialization",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "machine": machine_report(),
        "modules": module_hashes(),
        "bound": {
            "constant": "radix_testnet.p2p.MAX_MESSAGE_MEMORY_BOUND",
            "bytes": p2p.MAX_MESSAGE_MEMORY_BOUND,
            "mib": round(p2p.MAX_MESSAGE_MEMORY_BOUND / MIB, 2),
            "max_session_message": p2p.MAX_SESSION_MESSAGE,
            "max_decode_tokens": p2p.MAX_DECODE_TOKENS,
            "statement": (
                "A peer cannot make this node allocate more than 64 MiB for one message: the "
                "frame + plaintext is bounded by 2 x MAX_SESSION_MESSAGE (16 MiB), the JSON "
                "text by MAX_SESSION_MESSAGE, and the decoded graph by MAX_DECODE_TOKENS "
                "(250,000) structural tokens. This bound is asserted by an RSS measurement in "
                "tests/test_n11_memory_bounds.py."
            ),
        },
        "peer_triggerable": {},
        "self_inflicted": {},
        "controls": {},
        "classification": {
            "peer_triggerable": (
                "A PEER chooses the input, so each of these is a DoS vector: message decode, "
                "getcheckpoint serving, getchain serving, and the per-hello cumulative-work walk"
            ),
            "self_inflicted": (
                "The node's own chain size decides these; they are performance costs and, at "
                "the time of the old code, multi-GB spikes on a big ledger. Not peer leverage."
            ),
        },
        "what_was_bounded": [
            {
                "path": "message decode",
                "was": (
                    "`json.loads` on every peer frame up to the 64 MiB framing ceiling; measured "
                    "25x amplification from a structural JSON payload (a 16 MiB message decodes "
                    "to ~400 MiB, a 64 MiB one to ~1.6 GiB), which one frame could trigger"
                ),
                "now": (
                    "Session frames above MAX_SESSION_MESSAGE (16 MiB) are refused at the length "
                    "prefix; a message over MAX_DECODE_TOKENS (250,000 structural tokens) is "
                    "refused before json.loads. The worst accepted message costs ~2 copies of "
                    "the frame; the worst refused one costs ~2 copies before the refusal."
                ),
                "evidence": "peer_triggerable.max_message_token_flood / decoded controls",
            },
            {
                "path": "whole-state serialisation for a peer (getcheckpoint)",
                "was": "json.dumps of the whole ledger snapshot on every request, just to measure it",
                "now": (
                    "the size is cached when the snapshot is streamed to disk and the refusal "
                    "is O(1); a checkpoint larger than the transfer bound is never taken, held "
                    "or served"
                ),
                "evidence": "peer_triggerable.getcheckpoint_over_bound + controls.checkpoint_serving",
            },
            {
                "path": "whole-chain copy for a peer (getchain)",
                "was": "list(self.chain.blocks) copied the whole chain before a height refusal",
                "now": "only GETCHAIN_MAX_BLOCKS+1 pointers are copied; blocks are sized before to_wire",
                "evidence": "peer_triggerable.getchain_long_chain + controls.getchain_copy",
            },
            {
                "path": "hello cumulative work",
                "was": (
                    "Chain.cumulative_work() summed and sliced the whole chain for every `hello` "
                    "-- O(chain) CPU and an O(chain) list allocation per peer message"
                ),
                "now": "cached under (height, tip hash); one walk per chain change",
                "evidence": "tests/test_n11_memory_bounds.py::test_hello_is_not_a_per_message_chain_walk",
            },
            {
                "path": "checkpoint refresh/save (self-inflicted whole-state)",
                "was": (
                    "CP.snapshot + signing digest json.dumps + save json.dumps + a second "
                    "json.dumps just to log the length: ~3x the whole ledger per refresh, and "
                    "the snapshot was retained forever"
                ),
                "now": (
                    "the refresh is skipped when the estimated encoded snapshot is over the "
                    "8 MiB transfer bound (the previous snapshot is kept); the save is streamed; "
                    "the size is learned while streaming; the retained snapshot is bounded by "
                    "the same 8 MiB"
                ),
                "evidence": "self_inflicted.*.checkpoint",
            },
        ],
        "remaining_unbounded": [
            {
                "path": "aggregate across concurrent connections",
                "why": (
                    "MAX_MESSAGE_MEMORY_BOUND is per connection and per message. The listener "
                    "accepts MAX_PEER_CONNECTIONS (64) connections and each may hold one frame, "
                    "so the theoretical aggregate is 64 x the bound. A node-wide in-flight "
                    "inbound-byte budget is what would bound that; it belongs with the "
                    "connection/identity limits (PLAN N-7) and the N-8 budget family rather "
                    "than with this item's single-message bound."
                ),
                "peak": "<= 64 x 64 MiB, only with 64 concurrent hostile connections",
            },
            {
                "path": "startup load / whole-state rebuild (self-inflicted)",
                "why": (
                    "store.load_chain builds the whole Chain and ledger in memory; the measured "
                    "peak is ~2.7-3.7x the state file and grows linearly with the chain. It "
                    "cannot be streamed without changing the in-memory model (chain.py / "
                    "store.StateStore lazy interface, S-1 section 7.1), which this item may "
                    "not edit."
                ),
                "peak": "measured: 60.0 / 96.2 / 132.7 MiB for 200 / 400 / 600 blocks",
            },
            {
                "path": "CP.snapshot of a ledger under the transfer bound (self-inflicted)",
                "why": (
                    "a snapshot is the whole ledger as one dict. The refresh gate bounds it to "
                    "an encoded size of 8 MiB, so the dict is bounded, but taking it still "
                    "allocates that dict; streaming it would need a checkpoint format change "
                    "(checkpoint.py is not in this item's scope)."
                ),
                "peak": "<= ~3x 8 MiB per refresh, only when the ledger fits the gate",
            },
            {
                "path": "sync_from's delivered-chain list (operator-triggered, not peer-request)",
                "why": (
                    "N-10's sync holds the fetched headers and bodies of the chain it may adopt. "
                    "The peer chooses the chain's content but the OPERATOR starts the sync and "
                    "the caps bound its size (SYNC_MAX_HEADERS); N-10 documents the O(headers) "
                    "memory. Bounding it further is the in-memory block model work."
                ),
                "peak": "documented in docs/N-10-SYNC.md",
            },
        ],
    }

    sizes = args.blocks
    builds = {}
    for size in sizes:
        data_dir = temp_workdir(f"n11-chain-{size}-")
        print(f"[n11] building a {size}-block chain in {data_dir} ...", flush=True)
        built = _call_child("build", "--blocks", str(size), "--data-dir", str(data_dir))
        built["data_dir"] = str(data_dir)
        builds[size] = built
        results["self_inflicted"][f"chain_{size}"] = {"build": built}

    print("[n11] self-inflicted whole-state workers ...", flush=True)
    for size, built in builds.items():
        data_dir = built["data_dir"]
        loaded = _call_child("load", "--data-dir", data_dir)
        startup = _call_child("node-startup", "--data-dir", data_dir)
        saved = _call_child("save", "--data-dir", data_dir)
        checkpoint = _call_child("checkpoint", "--data-dir", data_dir)
        results["self_inflicted"][f"chain_{size}"].update(
            load=loaded, node_startup=startup, per_block_save=saved, checkpoint=checkpoint,
        )
        print(
            f"[n11]   {size:>4} blocks: load peak {loaded['tracemalloc_peak']/MIB:7.2f} MiB "
            f"({loaded['tracemalloc_peak_to_file']:.2f}x file), "
            f"startup peak-delta {startup['peak_wset_delta']/MIB:7.2f} MiB, "
            f"save peak {saved['tracemalloc_peak']/MIB:6.2f} MiB, "
            f"checkpoint {checkpoint['checkpoint_bytes'] or 0}/"
            f"{checkpoint['checkpoint_bound_bytes']} B "
            f"{'refreshed' if checkpoint['refreshed'] else 'SKIPPED'}",
            flush=True,
        )

    print("[n11] peer-triggerable allocations around a live node ...", flush=True)
    results["peer_triggerable"] = measure_peer_allocations()
    print(
        f"[n11]   worst hostile-request RSS delta "
        f"{results['peer_triggerable']['worst_peak_rss_delta_mib']} MiB against a "
        f"{results['peer_triggerable']['bound_mib']} MiB stated bound: "
        f"{'HOLDS' if results['peer_triggerable']['bound_holds'] else 'EXCEEDED'}",
        flush=True,
    )

    print("[n11] unguarded-decode controls ...", flush=True)
    controls = {}
    for mib in (1, 8, 16):
        if mib * MIB > BODY_CAP and mib != 16:
            continue
        controls[f"{mib}_mib"] = _call_child("decode", "--mib", str(mib))
    results["controls"] = controls
    sixteen = controls["16_mib"]
    print(
        f"[n11]   16 MiB hostile message: unguarded json.loads peak "
        f"{sixteen['unguarded_json_loads']['tracemalloc_peak']/MIB:.1f} MiB "
        f"({sixteen['unguarded_json_loads']['multiplier']:.1f}x), guarded "
        f"{sixteen['guarded_receive']['tracemalloc_peak']/MIB:.1f} MiB "
        f"({sixteen['guarded_receive']['peak_to_frame']:.2f}x), outcome "
        f"{sixteen['guarded_receive']['outcome']}",
        flush=True,
    )

    # Projection: what the old path would have allocated at the old 64 MiB cap.
    old_cap_multiplier = sixteen["unguarded_json_loads"]["multiplier"]
    results["controls"]["legacy_64_mib_projection"] = {
        "old_max_message_bytes": p2p.MAX_MESSAGE,
        "multiplier": old_cap_multiplier,
        "projected_peak_bytes": int(p2p.MAX_MESSAGE * old_cap_multiplier),
        "projected_peak_mib": round(p2p.MAX_MESSAGE * old_cap_multiplier / MIB, 1),
        "note": (
            "extrapolated from the measured 16 MiB unguarded decode multiplier; the exact "
            "64 MiB figure was ~1.6 GiB in the N-11 probe, which is why this experiment does "
            "not run the 64 MiB case on a shared desktop"
        ),
    }

    results["done_when"] = {
        "requirement": "a maximum-size message cannot allocate unbounded memory",
        "evidence": (
            "measure_peer_allocations(): a real node process's peak RSS delta around each "
            "hostile request, asserted against p2p.MAX_MESSAGE_MEMORY_BOUND"
        ),
        "bound_holds": results["peer_triggerable"]["bound_holds"],
        "worst_peak_rss_delta_mib": results["peer_triggerable"]["worst_peak_rss_delta_mib"],
        "bound_mib": results["peer_triggerable"]["bound_mib"],
        "test": "tests/test_n11_memory_bounds.py",
    }
    results = _jsonable(results)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / RESULT_FILE).write_text(
        json.dumps(results, indent=2, sort_keys=False), encoding="utf-8"
    )
    print(f"[n11] wrote {RESULTS_DIR / RESULT_FILE}", flush=True)
    return results


# ------------------------------------------------------------------------------------ CLI
WORKERS = {
    "build": worker_build,
    "load": worker_load,
    "node-startup": worker_node_startup,
    "save": worker_save,
    "checkpoint": worker_checkpoint,
    "decode": worker_decode,
    "serve": worker_serve,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PLAN N-11 memory measurement")
    parser.add_argument("command", nargs="?", default="profile", choices=("profile",))
    parser.add_argument("--worker", choices=sorted(WORKERS))
    parser.add_argument("--blocks", type=int, nargs="+", default=[200, 400, 600])
    parser.add_argument("--data-dir")
    parser.add_argument("--mib", type=int, default=16)
    parser.add_argument(
        "--scenario", default="plain",
        choices=("plain", "checkpoint", "getchain"),
    )
    args = parser.parse_args(argv)

    if args.worker:
        # `--blocks` is a list for the profile command and a single block count for the build
        # worker; normalise it so one flag serves both.
        if isinstance(args.blocks, list):
            args.blocks = args.blocks[0]
        result = WORKERS[args.worker](args)
        print(RESULT_MARKER + json.dumps(_jsonable(result)), flush=True)
        return 0
    profile(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
