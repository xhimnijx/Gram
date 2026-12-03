"""PLAN O-4: measure the cost of the `/metrics` endpoint. Do not assume it is free.

The handler is reachable at the RPC's own rate limit (20 burst / 120 per minute per token,
40/240 per IP), so a scrape that walks the chain or re-serialises the mempool per call is a
DoS vector that an attacker with a token -- or an over-eager dashboard refresh -- can pull
the trigger on. This experiment measures the three costs that matter:

1. **The render**: allocation peak and elapsed time per call, warm and cold, against chain
   height and mempool depth. A `/metrics` that is O(chain) shows up here as a peak/time that
   grows with the fake-chain length rather than staying flat.
2. **The HTTP response**: the same thing through a real loopback server with a real bearer
   token, which is what an operator's Prometheus actually sees.
3. **The sampled inputs** in isolation: a forced disk walk and a cold mempool
   serialisation, so the numbers in `docs/O-4-MONITORING.md` section 4 can say which part of
   a cold scrape is the sample and which part is the exposition.

Run: ``python -m experiments.o4_metrics_cost`` (about 10 s). Output:
``experiments/o4-results/metrics-cost.json``, the numbers quoted in
`docs/O-4-MONITORING.md` section 4.

The experiment uses `persist=False` and its own throwaway data directory, so it does not
need a wallet passphrase prompt; the unattended test passphrase is set below exactly as
`tests/conftest.py` sets it for the suite.
"""

from __future__ import annotations

import json
import os
import pathlib
import platform
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc
import urllib.error
import urllib.request

os.environ.setdefault("RADIX_TESTNET_UNATTENDED", "1")
os.environ.setdefault(
    "RADIX_WALLET_PASSPHRASE", "o4-metrics-experiment-unattended-passphrase-not-a-secret"
)

REPO = pathlib.Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:  # pragma: no cover - direct execution
    sys.path.insert(0, str(REPO))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import metrics as MON  # noqa: E402
from radix_testnet import node as N  # noqa: E402

OUT = REPO / "experiments" / "o4-results" / "metrics-cost.json"
TOKEN = "o4-experiment-token-0123456789abcdefghijklmnop"


class _FakeBlock:
    """The only attributes `render_metrics` reads from a tip block."""

    __slots__ = ("height", "timestamp")

    def __init__(self, height: int) -> None:
        self.height = height
        self.timestamp = 1_700_000_000 + height * C.TARGET_INTERVAL


def make_node() -> N.Node:
    data_dir = pathlib.Path(tempfile.mkdtemp(prefix="o4-metrics-"))
    (data_dir / "rpc-token").write_text(TOKEN + "\n", encoding="utf-8")
    (data_dir / "rpc.json").write_text('{"token_file": "rpc-token"}', encoding="utf-8")
    return N.Node(
        data_dir=data_dir,
        # Persisted, so the data directory is the real one: the chain database, its WAL,
        # the keystore, the node key and node.log. An in-memory node's directory is only a
        # key file, and a disk-pressure measurement of that would be a fiction.
        persist=True,
        peers=[],
        config={"log_level": "error", "auto_open_browser": False, "port": 0},
    )


def render_once(node) -> tuple[int, int, float]:
    """``(bytes, tracemalloc peak, seconds)`` for one render."""
    import gc

    gc.collect()
    tracemalloc.start()
    started = time.perf_counter()
    try:
        body = MON.render_metrics(node)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        elapsed = time.perf_counter() - started
        tracemalloc.stop()
    return len(body), peak, elapsed


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return ordered[index]


def series(result: dict, key: str) -> dict:
    return {
        "min": min(result[key]),
        "p50": statistics.median(result[key]),
        "p95": percentile(result[key], 0.95),
        "max": max(result[key]),
    }


def measure_render(node, *, rounds: int = 100) -> dict:
    elapsed: list[float] = []
    peaks: list[int] = []
    size = 0
    for _ in range(rounds):
        size, peak, took = render_once(node)
        peaks.append(peak)
        elapsed.append(took)
    return {
        "payload_bytes": size,
        "seconds": series({"v": elapsed}, "v"),
        "tracemalloc_peak_bytes": series({"v": peaks}, "v"),
    }


def measure_http(node, *, rounds: int = 50) -> dict:
    server, node = N.make_server("127.0.0.1", 0, node=node)
    # The SHIPPED limits (20 burst / 120 per minute per token) are what an operator's
    # Prometheus lives with -- a 15 s scrape is 4/min. The measurement loop makes 50
    # requests in a second, so it raises the budgets for the duration; the auth path still
    # runs unchanged. This is stated rather than hidden because a reader comparing these
    # numbers to a real deployment should know the experiment was not throttled.
    server.rpc_limits = N.RpcRateLimits(10_000, 10_000, 10_000, 10_000)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/metrics"
    statuses: list[int] = []
    elapsed: list[float] = []
    try:
        # One unauthenticated request FIRST: the measurement is of an authorised scrape,
        # and the refusal path must not be what a warm cache is built on.
        request = urllib.request.Request(url)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:  # pragma: no cover
                statuses.append(response.status)
        except urllib.error.HTTPError as error:
            statuses.append(error.code)
        for _ in range(rounds):
            request = urllib.request.Request(url)
            request.add_header("Authorization", f"Bearer {TOKEN}")
            started = time.perf_counter()
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read()
            elapsed.append(time.perf_counter() - started)
            statuses.append(response.status)
        assert set(statuses[1:]) == {200}, statuses
        assert len(body) > 1000
    finally:
        server.shutdown()
        server.server_close()
    return {
        "unauthenticated_status": statuses[0],
        "authenticated_statuses": sorted(set(statuses[1:])),
        "seconds": series({"v": elapsed}, "v"),
        "payload_bytes": len(body),
    }


def measure_disk_sampling(node) -> dict:
    # A FRESH sampler per cold call, not `disk_interval=0`: on Windows, `time.monotonic`
    # (Python 3.12) has GetTickCount64 granularity, so two calls in a tight loop can read
    # the same timestamp and a zero interval would still hit the cache. A new sampler has
    # no cache, which is the honest cold measurement.
    samples = []
    for _ in range(20):
        sampler = MON.MetricsSampler()
        started = time.perf_counter()
        sample = sampler.disk(node.data_dir)
        samples.append(time.perf_counter() - started)
    warm_sampler = MON.MetricsSampler(disk_interval=3600.0)
    sample = warm_sampler.disk(node.data_dir)
    warm = []
    for _ in range(20):
        started = time.perf_counter()
        warm_sampler.disk(node.data_dir)
        warm.append(time.perf_counter() - started)
    return {
        "files": sample["data_dir_files"],
        "bytes": sample["data_dir_bytes"],
        "cold_seconds": series({"v": samples}, "v"),
        "cached_seconds": series({"v": warm}, "v"),
    }


def measure_mempool_sampling(node) -> dict:
    payload = {"fee": 1, "outputs": [{"value": 1, "key": []}], "proof": "a" * 100_000}
    for index in range(C.MEMPOOL_MAX):
        node.chain.mempool[bytes([index + 1]).ljust(32, b"\x00")] = payload
    sampler = MON.MetricsSampler()
    total = sampler.mempool_bytes(node.chain.mempool)
    cold = []
    peaks = []
    for _ in range(10):
        cold_sampler = MON.MetricsSampler()
        tracemalloc.start()
        started = time.perf_counter()
        try:
            computed = cold_sampler.mempool_bytes(node.chain.mempool)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            cold.append(time.perf_counter() - started)
            tracemalloc.stop()
        peaks.append(peak)
        assert computed == total
    warm = []
    for _ in range(100):
        started = time.perf_counter()
        assert sampler.mempool_bytes(node.chain.mempool) == total
        warm.append(time.perf_counter() - started)
    # Clear the synthetic mempool before the caller renders the node again.
    node.chain.mempool.clear()
    return {
        "transactions": C.MEMPOOL_MAX,
        "canonical_bytes": total,
        "cold_seconds": series({"v": cold}, "v"),
        "cold_tracemalloc_peak_bytes": series({"v": peaks}, "v"),
        "cached_seconds": series({"v": warm}, "v"),
    }


def main() -> int:
    started = time.time()
    node = make_node()
    report: dict = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "metric_families": len(MON.METRIC_SPECS),
        "worst_case_series": MON.total_series(),
        "samples": {},
        "measurements": {},
    }

    fresh = measure_render(node)
    report["measurements"]["render_fresh_node"] = fresh
    report["samples"]["fresh_node"] = {
        "height": node.chain.height,
        "mempool": len(node.chain.mempool),
        "peer_height_claims": len(node.peer_heights),
        "body_bytes": fresh["payload_bytes"],
    }

    # Chain length: fake blocks carry only what the renderer reads (see _FakeBlock). The
    # measurement is the ALLOCATION and TIME per render; if the handler walked the chain,
    # both would grow with height.
    chain_scaling = {}
    current_height = node.chain.height
    for height in (0, 1_000, 10_000, 100_000):
        if height > node.chain.height:
            node.chain.blocks.extend(
                _FakeBlock(block_height)
                for block_height in range(node.chain.height + 1, height + 1)
            )
        measured = measure_render(node, rounds=50)
        chain_scaling[str(height)] = {
            "height": node.chain.height,
            "seconds": measured["seconds"],
            "tracemalloc_peak_bytes": measured["tracemalloc_peak_bytes"],
        }
    report["measurements"]["render_vs_chain_height"] = chain_scaling

    # Peer height claims: the tip-lag table is walked per scrape, so bound the cost too.
    peer_cost = {}
    for count in (0, 64, MON.PEER_HEIGHT_MAX):
        while len(node.peer_heights) > count:
            node.peer_heights._entries.popitem(last=False)
        while len(node.peer_heights) < count:
            node.peer_heights.note(f"id:peer-{len(node.peer_heights)}", 1000 + len(node.peer_heights))
        measured = measure_render(node, rounds=50)
        peer_cost[str(count)] = {
            "claims": len(node.peer_heights),
            "seconds": measured["seconds"],
            "tracemalloc_peak_bytes": measured["tracemalloc_peak_bytes"],
        }
    report["measurements"]["render_vs_peer_height_claims"] = peer_cost

    # Return to a small chain for the HTTP and sampling measurements, so a reader can see
    # the shipped case rather than the adversarial one.
    del node.chain.blocks[1:]
    assert node.chain.height == current_height
    report["measurements"]["http_round_trip"] = measure_http(node)
    report["measurements"]["disk_sample"] = measure_disk_sampling(node)
    report["measurements"]["mempool_sample"] = measure_mempool_sampling(node)

    # A cold mempool render after the cache was built above: the whole endpoint paying the
    # serialisation once (the cache is empty only on the first scrape after restart).
    report["measurements"]["render_after_mempool_sample"] = measure_render(node, rounds=10)

    report["totals"] = {"seconds": round(time.time() - started, 2)}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
