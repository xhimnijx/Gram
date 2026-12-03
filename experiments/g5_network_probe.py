"""G-5 probe: how expensive is a real 100-node network in one process, really?

This script is *measurement*, not a test. It exists so the G-5 test module
(``tests/test_network_scale.py``) is designed against numbers instead of guesses:

1. node construction (in-memory, shared genesis wallet, deterministic miner key),
2. real loopback listener startup,
3. one block announcement over one real authenticated socket edge (handshake, ``inv``,
   ``getdata``, ``block``, peer-side verification, acknowledgement),
4. ``Node.sync_from`` catch-up cost for chains of a few heights,
5. persisted node construction (wallet keystore + SQLite), when a restart needs real state,
6. fan-out cost for a 50-peer announcement,
7. resident memory for 100 nodes.

Run it from the repository root:

    python experiments/g5_network_probe.py

Nothing in this file is imported by the suite.
"""

from __future__ import annotations

import copy
import json
import os
import pathlib
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_testnet import p2p  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet.chain import TARGET_INTERVAL  # noqa: E402
from radix_testnet.node import Node  # noqa: E402

# Deterministic identities, exactly the chaos-suite technique (all in [0, q)).
MINER = tuple(tuple([5] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
MINER2 = tuple(tuple([7] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))

BUILD = ROOT / "build" / "g5-probe"


def now_ms() -> float:
    return time.perf_counter() * 1000.0


def rss_mib() -> float:
    """Working-set size on Windows, max-RSS on POSIX; diagnostic only."""
    if sys.platform == "win32":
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
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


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


def summarise(label, samples):
    print(
        f"{label}: n={len(samples)} total={sum(samples) / 1000:.3f} s "
        f"mean={statistics.mean(samples):.2f} ms median={statistics.median(samples):.2f} ms "
        f"max={max(samples):.2f} ms",
        flush=True,
    )


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    print(f"python={sys.version.split()[0]} platform={sys.platform} cwd={os.getcwd()}")
    print(f"rss at start: {rss_mib():.1f} MiB", flush=True)

    section("genesis wallet (once; fixtures deep-copy it)")
    t = time.perf_counter()
    faucet = P.genesis_wallet(P.parameters())
    print(f"genesis_wallet: {time.perf_counter() - t:.3f} s", flush=True)
    print(f"rss after wallet: {rss_mib():.1f} MiB", flush=True)

    section("in-memory node construction x100")
    nodes = []
    timings = []
    for index in range(100):
        t = now_ms()
        nodes.append(in_memory_node(BUILD / f"mem-{index}", faucet, MINER))
        timings.append(now_ms() - t)
    summarise("100 in-memory nodes", timings)
    print(f"rss after 100 nodes: {rss_mib():.1f} MiB", flush=True)

    section("listener startup x100")
    servers = []
    addresses = []
    timings = []
    for node in nodes:
        t = now_ms()
        server, address = start_listener(node)
        timings.append(now_ms() - t)
        servers.append(server)
        addresses.append(address)
    summarise("100 listeners", timings)
    print(f"first address: {addresses[0]}", flush=True)

    section("chain heights and mining cost (GENESIS_TARGET difficulty)")
    timings = []
    for _ in range(4):
        t = now_ms()
        mine_empty(nodes[0].chain, MINER)
        timings.append(now_ms() - t)
    summarise("mine empty block", timings)
    print(f"height after 4 mined: {nodes[0].chain.height}", flush=True)
    print(
        "cumulative_work(4 blocks):",
        nodes[0].chain.cumulative_work(),
        flush=True,
    )

    section("one real broadcast edge (A announces tip to B, wait=True)")
    result = nodes[1].sync_from(addresses[0])
    assert result["adopted"] is True, result
    nodes[0].peers = [addresses[1]]
    nodes[1].peers = []
    timings = []
    outcomes = None
    for _ in range(5):
        mine_empty(nodes[0].chain, MINER)
        block = nodes[0].chain.tip
        t = now_ms()
        outcomes = nodes[0].broadcast_block(block, wait=True)
        timings.append(now_ms() - t)
        assert nodes[1].chain.height == nodes[0].chain.height, (
            nodes[1].chain.height,
            nodes[0].chain.height,
        )
    summarise("one edge (handshake+inv+getdata+block+verify)", timings)
    print(f"outcome: {outcomes}", flush=True)
    print(f"height now: {nodes[0].chain.height}", flush=True)

    section("Node.sync_from catch-up (empty node -> height-9 chain)")
    sync_timings = []
    for index in range(2, 12):
        nodes[index].peers = [addresses[0]]
        t = now_ms()
        result = nodes[index].sync_from(addresses[0])
        sync_timings.append(now_ms() - t)
        assert result["adopted"] is True, result
        assert nodes[index].chain.tip.block_hash() == nodes[0].chain.tip.block_hash()
    summarise("sync_from 9 blocks", sync_timings)
    print(f"sync report: {json.dumps(result.get('sync'), sort_keys=True)}", flush=True)
    print(f"rss after 10 synced nodes: {rss_mib():.1f} MiB", flush=True)

    section("Node.sync_from at higher chain (mine 20 more on node 0)")
    timings = []
    for _ in range(20):
        t = now_ms()
        mine_empty(nodes[0].chain, MINER)
        timings.append(now_ms() - t)
    summarise("mine empty block (height 10..29)", timings)
    t = now_ms()
    result = nodes[20].sync_from(addresses[0])
    print(f"sync_from 29 blocks: {now_ms() - t:.1f} ms adopted={result['adopted']} "
          f"path={result.get('path')} sync={result.get('sync')}", flush=True)

    section("50-peer fan-out: one announcement to 50 real listeners")
    fanout = nodes[21:71]
    peer_list = addresses[21:71]
    nodes[0].peers = peer_list
    for peer in fanout:
        peer.peers = []
    t = now_ms()
    mine_empty(nodes[0].chain, MINER)
    outcomes = nodes[0].broadcast_block(nodes[0].chain.tip, wait=True)
    elapsed = now_ms() - t
    print(f"fan-out to 50 (wait=True): {elapsed:.1f} ms", flush=True)
    counts = {}
    for outcome in outcomes.values():
        counts[outcome] = counts.get(outcome, 0) + 1
    print(f"outcomes: {counts}", flush=True)
    reached = sum(
        1 for peer, address in zip(fanout, peer_list)
        if peer.chain.tip.block_hash() == nodes[0].chain.tip.block_hash()
    )
    print(f"nodes that ended on the announced tip: {reached}/50", flush=True)
    print(f"rss after fan-out: {rss_mib():.1f} MiB", flush=True)

    section("persisted node construction (restart path: keystore + SQLite)")
    os.environ.setdefault("RADIX_TESTNET_UNATTENDED", "1")
    os.environ.setdefault(
        "RADIX_WALLET_PASSPHRASE", "probe-unattended-wallet-passphrase-not-a-secret"
    )
    timings = []
    persisted = []
    for index in range(5):
        t = now_ms()
        node = Node(data_dir=BUILD / f"persist-{index}", persist=True, peers=[])
        timings.append(now_ms() - t)
        persisted.append(node)
    summarise("persisted node (first start)", timings)
    timings = []
    for node in persisted:
        t = now_ms()
        restarted = Node(data_dir=node.data_dir, persist=True, peers=[])
        timings.append(now_ms() - t)
        assert restarted.chain.height == node.chain.height
    summarise("persisted node (restart)", timings)
    print(f"rss after persisted nodes: {rss_mib():.1f} MiB", flush=True)

    section("cleanup")
    for server in servers:
        server.stop()
    print("done", flush=True)


if __name__ == "__main__":
    main()
