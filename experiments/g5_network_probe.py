"""G-5 probe: how expensive is a real 100-node network in one process, really?

This script is *measurement*, not a test. It exists so the G-5 test module
(`tests/test_network_scale.py`) is designed against numbers instead of guesses:

1. node construction (in-memory, shared genesis wallet, deterministic miner key),
2. real loopback listener startup,
3. one block announcement over one real authenticated socket edge (handshake, `inv`,
   `getdata`, `block`, peer-side verification, acknowledgement),
4. `Node.sync_from` catch-up cost for chains of a few heights,
5. persisted node construction (wallet keystore + SQLite), when a restart needs real state,
6. resident memory for 100 nodes.

Run it from the repository root:

    python experiments/g5_network_probe.py

Nothing in this file is imported by the suite.
"""

from __future__ import annotations

import copy
import json
import os
import pathlib
import resource
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet.chain import GENESIS_TIME, TARGET_INTERVAL, Chain  # noqa: E402
from radix_testnet.node import Node  # noqa: E402
from radix_testnet import p2p  # noqa: E402

# Deterministic identities, exactly the chaos-suite technique (all in [0, q)).
MINER = tuple(tuple([5] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
MINER2 = tuple(tuple([7] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))


def now_ms() -> float:
    return time.perf_counter() * 1000.0


def rss_mib() -> float:
    # Windows: PeakWorkingSetSize is the peak; use current via psutil-free ctypes.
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
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    ctypes.windll.psapi.GetProcessMemoryInfo(
        ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    )
    return counters.WorkingSetSize / (1024 * 1024)


def in_memory_node(data_dir, faucet, miner_key=None):
    node = Node(
        data_dir=pathlib.Path(data_dir),
        persist=False,
        peers=[],
        faucet=copy.deepcopy(faucet),
    )
    if miner_key is not None:
        node.chain.miner_key = miner_key
    return node


def mine_empty(chain, miner_key, timestamp=None):
    chain.miner_key = miner_key
    when = chain.tip.timestamp + TARGET_INTERVAL if timestamp is None else timestamp
    return chain.mine(timestamp=when, allow_empty=True)


def start_listener(node):
    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    return server, f"127.0.0.1:{port}"


def section(name):
    print(f"\n=== {name} ===", flush=True)


def main():
    print(f"python={sys.version.split()[0]} platform={sys.platform}")
    print(f"cwd={os.getcwd()}")
    print(f"rss at start: {rss_mib():.1f} MiB", flush=True)

    section("genesis wallet (once; fixtures copy it)")
    t = time.perf_counter()
    faucet = P.genesis_wallet(P.parameters())
    print(f"genesis_wallet: {time.perf_counter() - t:.3f} s", flush=True)

    section("in-memory node construction")
    timings = []
    for index in range(100):
        t = now_ms()
        node = in_memory_node(ROOT / "build" / "g5-probe" / str(index), faucet, MINER)
        timings.append(now_ms() - t)
    print(
        f"100 nodes: total {sum(timings)/1000:.3f} s, "
        f"mean {statistics.mean(timings):.1f} ms, median {statistics.median(timings):.1f} ms, "
        f"max {max(timings):.1f} ms"
    )
    print(f"rss after 100 nodes: {rss_mib():.1f} MiB", flush=True)

    section("listener startup")
    t = now_ms()
    servers = []
    for node in nodes_holder:
        pass
    print("(placeholder)", flush=True)


if __name__ == "__main__":
    main()
