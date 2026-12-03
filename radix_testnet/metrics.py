"""PLAN O-4: the node's Prometheus exposition, and the sampled inputs it needs.

The endpoint is `GET /rpc/v1/metrics` (also reachable as `/metrics` and `/api/metrics`,
all through the SAME bearer-token gate -- see `node.rpc_serve_v1`). This module owns the
part that must be cheap and bounded:

* **the metric set**, declared once in `METRIC_SPECS` so the HELP/TYPE lines and the
  payload cannot drift apart, and so a test can state the worst-case series count;
* **the two quantities that cannot be read for free**, exposed as cached samples with a
  stated staleness bound (`MetricsSampler`):
    - *disk pressure* needs a directory walk and a `statfs`, so it is sampled at most
      once per `DISK_SAMPLE_INTERVAL` seconds, over at most `DISK_SCAN_MAX_ENTRIES`
      filesystem entries (a data directory with a million files must not make a scrape
      cost a million syscalls);
    - *mempool bytes* needs a canonical serialisation of every pending transaction
      (~123 KB per transaction at the W-1 measured size). It is cached by the mempool's
      exact id tuple, so it is recomputed only when the mempool changes -- the cost is
      paid once per mempool state, not once per scrape. The cache value is EXACT for the
      snapshot it describes (a transaction id commits to its payload), not sampled;
* **the peer-height table** (`PeerHeightTable`) that makes tip lag possible at all. The
  node did not track advertised peer heights before O-4; it recorded one only inside a
  sync call and threw it away. This table is bounded (`PEER_HEIGHT_MAX`) and forgets a
  peer's claim after `PEER_HEIGHT_STALE_SECONDS`, so "best known peer height" is a claim
  from a peer that has spoken recently, not a number from an hour ago.

What this module deliberately does NOT do: walk the chain. Every chain figure below is a
counter the ledger already maintains (`height`, `len(blocks)`, `len(outputs)`,
`len(mempool)`) or the tip's own timestamp. If a future metric here would need an O(chain)
walk, expose it as a sampled gauge with a stated bound instead of putting the walk in a
request handler -- the endpoint is reachable at the RPC's rate limit, and a `/metrics`
that walks the chain per call is a DoS vector with a dashboards sticker on it.

Cardinality: every label has a fixed value set declared in `METRIC_SPECS`; no metric is
labelled by a peer identity, peer address, transaction id, block height or error string.
The worst-case live series count is `total_series()` (40 as written). `tests/test_o4_monitoring.py`
asserts the exposition emits exactly that many series and that no label takes a value
outside its declared set.
"""

from __future__ import annotations

import collections
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from . import chain as C
from . import store

#: The Prometheus text exposition format this endpoint speaks. Version 0.0.4 is what
#: Prometheus, VictoriaMetrics and every OpenMetrics-compatible scraper accept today;
#: OpenMetrics' `# EOF` marker is optional and is not sent.
METRICS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

#: How often the data-directory walk may run. A scrape that arrives sooner gets the
#: previous sample and reads `radix_disk_sample_age_seconds` to see how old it is. The
#: staleness bound an operator can rely on is therefore `DISK_SAMPLE_INTERVAL` plus one
#: walk (bounded below by `DISK_SCAN_MAX_ENTRIES` entries).
DISK_SAMPLE_INTERVAL = 15.0

#: The hard cap on filesystem entries one walk may visit. A data directory is normally a
#: handful of files (chain database, WAL, keystore, log, peer tables), so this is never
#: reached by a healthy node; it exists so a pathological directory cannot turn the
#: monitoring endpoint into an I/O amplifier.
DISK_SCAN_MAX_ENTRIES = 4096

#: How many peer height claims the table remembers (oldest claim evicted first). One
#: entry per inbound authenticated identity / outbound address; the node's connection
#: caps are 64, so this is several connection generations of headroom and a hard bound.
PEER_HEIGHT_MAX = 256

#: How long a peer's advertised height counts as current. A peer that has not spoken in
#: 15 minutes contributes nothing to "best known peer height"; the alternative -- keeping
#: a day-old claim -- would report a tip lag that no peer currently asserts.
PEER_HEIGHT_STALE_SECONDS = 900.0


# --------------------------------------------------------------------------- the set


@dataclass(frozen=True)
class MetricSpec:
    """One metric family: its name, type, help text and (if any) its one label."""

    name: str
    kind: str  # "gauge" or "counter"
    help: str
    label: str | None = None
    label_values: tuple[str, ...] = ()

    @property
    def series(self) -> int:
        """How many series this family contributes at most."""
        return len(self.label_values) if self.label is not None else 1


#: Every metric the endpoint emits, in emission order. `tests/test_o4_monitoring.py` is the
#: executable form of this table: it checks the exposition's HELP/TYPE lines against it,
#: checks every label value against `label_values`, and checks the series count.
#:
#: Naming follows Prometheus conventions: `radix_` prefix, `_total` counters, `_bytes`
#: sizes, `_seconds` times, `_timestamp_seconds` epoch seconds, `_info` for the labelled
#: constant 1. Units of "*atoms*" or raw counts carry no suffix.
METRIC_SPECS: tuple[MetricSpec, ...] = (
    MetricSpec(
        "radix_node_info",
        "gauge",
        "Constant 1, labelled with this build's identity: version, backend and p2p "
        "protocol (one series; see NODE_INFO_LABELS).",
    ),
    MetricSpec(
        "radix_node_start_time_seconds",
        "gauge",
        "Unix time at which this node object was constructed.",
    ),
    MetricSpec(
        "radix_node_uptime_seconds",
        "gauge",
        "Seconds since this node object was constructed; the process uptime.",
    ),
    MetricSpec("radix_chain_height", "gauge", "This node's chain height (genesis is 0)."),
    MetricSpec(
        "radix_chain_finalized_height",
        "gauge",
        "Highest height this node treats as final (height minus the finality depth, floored).",
    ),
    MetricSpec(
        "radix_chain_blocks",
        "gauge",
        "Block records held (headers plus any retained bodies).",
    ),
    MetricSpec("radix_chain_outputs", "gauge", "Ledger outputs (notes) this node holds."),
    MetricSpec(
        "radix_chain_tip_timestamp_seconds",
        "gauge",
        "The tip block's own timestamp, in Unix seconds -- the chain's clock, not wall time.",
    ),
    MetricSpec(
        "radix_chain_mempool_transactions",
        "gauge",
        "Transactions currently waiting for a block.",
    ),
    MetricSpec(
        "radix_chain_mempool_bytes",
        "gauge",
        "Canonical encoded bytes of every transaction in the mempool (exact; recomputed "
        "only when the mempool's id set changes).",
    ),
    MetricSpec(
        "radix_chain_mempool_capacity_transactions",
        "gauge",
        "The mempool's transaction capacity (chain.MEMPOOL_MAX).",
    ),
    MetricSpec(
        "radix_peer_best_height",
        "gauge",
        "Highest chain height advertised by a peer in the last "
        f"{int(PEER_HEIGHT_STALE_SECONDS)} s; 0 when no peer height is current "
        "(see radix_peer_height_samples).",
    ),
    MetricSpec(
        "radix_peer_height_samples",
        "gauge",
        "Peer height claims that are current (not older than the staleness bound).",
    ),
    MetricSpec(
        "radix_peer_best_height_age_seconds",
        "gauge",
        "How long ago the peer that supplied radix_peer_best_height spoke; 0 when none did.",
    ),
    MetricSpec(
        "radix_tip_lag_blocks",
        "gauge",
        "Local height MINUS the best current peer height: NEGATIVE means this node is "
        "behind; 0 when no peer height is known. The alert rule uses "
        "(radix_peer_best_height - radix_chain_height), which is the same number with the "
        "sign that reads as 'blocks behind'.",
    ),
    MetricSpec(
        "radix_peers",
        "gauge",
        "Peer counts by direction/state: inbound = live authenticated inbound connections "
        "(0 without a listener); outbound = addresses in this node's dial set (the transport "
        "is request/response, so these are not held-open sockets); banned = active ban records.",
        label="state",
        label_values=("inbound", "outbound", "banned"),
    ),
    MetricSpec(
        "radix_peer_store_live",
        "gauge",
        "Addresses in the persisted peer store that have succeeded at least once and are "
        "not currently considered dead (bounded at the store's capacity).",
    ),
    MetricSpec(
        "radix_peer_handshakes_total",
        "counter",
        "Successful authenticated inbound handshakes since this listener started.",
    ),
    MetricSpec(
        "radix_peer_violations_total",
        "counter",
        "Sealed-frame protocol violations observed on inbound connections since start.",
    ),
    MetricSpec(
        "radix_peer_connections_refused_total",
        "counter",
        "Inbound connections refused by the listener, by reason. `connection_cap` is the "
        "whole-listener cap; the other three are the N-7 per-identity, per-prefix and ban "
        "checks.",
        label="reason",
        label_values=("connection_cap", "identity", "prefix", "banned"),
    ),
    MetricSpec(
        "radix_verification_queue_depth",
        "gauge",
        "Peer work items waiting for the single verification worker (N-8 queue).",
    ),
    MetricSpec(
        "radix_verification_queue_active",
        "gauge",
        "Peer work items currently being verified.",
    ),
    MetricSpec(
        "radix_verification_queue_held_bytes",
        "gauge",
        "Bytes held by queued verification jobs, against the N-8 16 MiB bound.",
    ),
    MetricSpec(
        "radix_verification_queue_processed_total",
        "counter",
        "Peer work items the verification worker has completed since start.",
    ),
    MetricSpec(
        "radix_verification_queue_refused_total",
        "counter",
        "Peer work items refused because the verification queue was full (backpressure).",
    ),
    MetricSpec(
        "radix_relay_queue_refused_total",
        "counter",
        "Relay jobs dropped because their bounded queue was full (best-effort relay, N-8).",
        label="queue",
        label_values=("block", "tx"),
    ),
    MetricSpec(
        "radix_disk_data_dir_bytes",
        "gauge",
        "Bytes used by files under the node's data directory (sampled; see "
        "radix_disk_sample_age_seconds and radix_disk_scan_truncated).",
    ),
    MetricSpec(
        "radix_disk_data_dir_files",
        "gauge",
        "Filesystem entries visited by the data-directory sample.",
    ),
    MetricSpec(
        "radix_disk_free_bytes",
        "gauge",
        "Free bytes on the filesystem holding the data directory (sampled).",
    ),
    MetricSpec(
        "radix_disk_total_bytes",
        "gauge",
        "Total bytes on the filesystem holding the data directory (sampled).",
    ),
    MetricSpec(
        "radix_disk_scan_truncated",
        "gauge",
        "1 when the data-directory sample stopped at its entry cap, so its byte count is a "
        "lower bound; 0 for a complete sample.",
    ),
    MetricSpec(
        "radix_disk_sample_age_seconds",
        "gauge",
        "Age of the disk sample above. Bounded by the sampling interval plus one walk.",
    ),
    MetricSpec(
        "radix_store_chain_file_bytes",
        "gauge",
        "Size of the chain state file (chain.json, a SQLite database since S-1).",
    ),
    MetricSpec(
        "radix_store_wal_bytes",
        "gauge",
        "Size of the chain state's SQLite write-ahead log (0 when there is none).",
    ),
)


#: Extra labels on `radix_node_info`, each with its fixed value set. They are declared
#: separately because a `MetricSpec` has one label key; the validator checks each of these
#: against the exposition too, and the family still contributes exactly one series.
NODE_INFO_LABELS = ("version", "backend", "p2p_protocol")


def total_series() -> int:
    """The worst-case number of live time series this endpoint can expose."""
    return sum(spec.series for spec in METRIC_SPECS)


def metric_names() -> frozenset[str]:
    """Every metric family name, for tests and for the docs' cross-check."""
    return frozenset(spec.name for spec in METRIC_SPECS)


# ------------------------------------------------------- peer heights (best known tip)


class PeerHeightTable:
    """A bounded table of peer-advertised chain heights, for the tip-lag gauge.

    The node did not track peer heights before O-4: `sync_from` converted one advertised
    height into an int and discarded it, so "local height minus the best known peer
    height" had no input. This table is that input.

    It is deliberately NOT a per-peer metric: the table is bounded, it is never rendered
    with a peer identity or address label, and only the maximum current claim is exposed.
    A peer can lie about its height (`handle_p2p`'s `hello` is tiny and peer-triggerable);
    the alert this feeds is a prompt to investigate, never a consensus input -- sync
    decides on delivered work (N-10), and the runbook says to compare peers.
    """

    def __init__(
        self,
        maximum: int = PEER_HEIGHT_MAX,
        stale_after: float = PEER_HEIGHT_STALE_SECONDS,
        clock=time.monotonic,
    ) -> None:
        self.maximum = max(1, int(maximum))
        self.stale_after = max(1.0, float(stale_after))
        self._clock = clock
        self._entries: collections.OrderedDict[str, tuple[int, float]] = collections.OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def valid_height(value) -> int | None:
        """The height, when it is one this node accepts from a peer, else None.

        Non-integers, booleans, negatives and heights above the sync code's own per-call
        bound are not recorded. The bound is imported from `p2p` rather than copied, so a
        future change to what the node will *sync* cannot leave a stale acceptance here.
        """
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        if value < 0:
            return None
        from . import p2p

        if value > p2p.SYNC_MAX_HEADERS:
            return None
        return value

    def note(self, key, height, *, now: float | None = None) -> bool:
        """Record one peer's advertised height; False when it was not a usable claim."""
        parsed = self.valid_height(height)
        if not isinstance(key, str) or not key or parsed is None:
            return False
        moment = self._clock() if now is None else float(now)
        with self._lock:
            self._entries[key] = (parsed, moment)
            # Re-insertion after a newer hello is the recency order eviction needs.
            self._entries.move_to_end(key)
            while len(self._entries) > self.maximum:
                self._entries.popitem(last=False)
        return True

    def best(self, *, now: float | None = None) -> tuple[int, float, int]:
        """``(best height, age of that claim, number of current claims)``.

        "Current" means seen within `stale_after`. Zero/zero/zero means no current claim,
        which the exposition reports explicitly so a dashboard can tell "no peers spoke"
        apart from "peers are exactly level with us".
        """
        moment = self._clock() if now is None else float(now)
        with self._lock:
            entries = tuple(self._entries.values())
        fresh = [(height, moment - seen) for height, seen in entries if moment - seen <= self.stale_after]
        if not fresh:
            return 0, 0.0, 0
        best_height = max(height for height, _age in fresh)
        best_age = min(age for height, age in fresh if height == best_height)
        return best_height, max(0.0, best_age), len(fresh)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


# --------------------------------------------------------- sampled inputs (bounded cost)


class MetricsSampler:
    """The node's cached monitoring inputs: disk pressure and mempool bytes.

    One instance lives on the node (`node.metrics_sampler`) so its cache survives across
    scrapes. Constructing a fresh one per call would be correct but would pay the walk and
    the serialisation every time -- which is precisely the cost this class exists to bound.
    """

    def __init__(
        self,
        *,
        disk_interval: float = DISK_SAMPLE_INTERVAL,
        max_disk_entries: int = DISK_SCAN_MAX_ENTRIES,
        clock=time.monotonic,
        wall_clock=time.time,
    ) -> None:
        self.started_at = wall_clock()
        self.disk_interval = max(0.0, float(disk_interval))
        self.max_disk_entries = max(1, int(max_disk_entries))
        self._clock = clock
        self._lock = threading.Lock()
        self._disk: dict | None = None
        self._mempool_ids: tuple = ()
        self._mempool_bytes: int | None = None

    # ------------------------------------------------------------------ disk pressure

    def disk(self, data_dir) -> dict:
        """A cached sample of data-directory usage and filesystem free space.

        The walk is capped at `max_disk_entries`; when the cap is hit the byte count is a
        lower bound and `truncated` is reported. A sample is reused for `disk_interval`
        seconds; `age` is the age of the sample being returned.
        """
        now = self._clock()
        with self._lock:
            cached = self._disk
        if cached is not None and now - cached["at"] <= self.disk_interval:
            sample = dict(cached)
            sample["age"] = max(0.0, now - cached["at"])
            return sample

        base = Path(data_dir)
        used = 0
        entries_seen = 0
        truncated = False
        stack = [base]
        try:
            while stack and not truncated:
                directory = stack.pop()
                try:
                    with os.scandir(directory) as children:
                        for child in children:
                            if entries_seen >= self.max_disk_entries:
                                truncated = True
                                break
                            entries_seen += 1
                            try:
                                if child.is_dir(follow_symlinks=False):
                                    stack.append(child.path)
                                else:
                                    used += child.stat(follow_symlinks=False).st_size
                            except OSError:
                                # A file that vanished between scandir and stat costs the
                                # sample a byte or two, never the whole scrape.
                                continue
                except OSError:
                    continue
        except OSError:  # pragma: no cover - the top-level scandir already handles it
            pass

        try:
            import shutil

            usage = shutil.disk_usage(str(base))
            free, total = int(usage.free), int(usage.total)
        except (OSError, ValueError):
            free, total = 0, 0

        sample = {
            "at": now,
            "data_dir_bytes": used,
            "data_dir_files": entries_seen,
            "free_bytes": free,
            "total_bytes": total,
            "truncated": 1 if truncated else 0,
            "chain_file_bytes": _file_size(base / store.STATE_FILE),
            "wal_bytes": _file_size(base / (store.STATE_FILE + "-wal")),
        }
        with self._lock:
            self._disk = dict(sample)
        sample["age"] = 0.0
        return sample

    # ------------------------------------------------------------------- mempool bytes

    def mempool_bytes(self, mempool) -> int:
        """The canonical encoded size of the mempool, cached by its exact id tuple.

        Exactness: a transaction id is the hash of its canonical payload, so an id maps to
        exactly one payload. The tuple of ids is therefore a sound cache key; when the set
        changes the sum is recomputed. The recomputation serialises one transaction at a
        time and adds only its length, so peak allocation is bounded by the largest single
        pending transaction, not by the whole mempool (a 64 x 1 MiB mempool must not make a
        scrape allocate 64 MiB).

        `mempool.items()` is converted with a single `tuple(...)`: CPython performs that at
        C speed under the GIL, so a concurrent admission on another thread cannot produce a
        "dictionary changed size during iteration" error here. The resulting list is a
        consistent snapshot of the mapping; payloads are immutable once admitted.
        """
        items = tuple(mempool.items())
        identifiers = tuple(identifier for identifier, _payload in items)
        with self._lock:
            if identifiers == self._mempool_ids and self._mempool_bytes is not None:
                return self._mempool_bytes
        total = 0
        for _identifier, payload in items:
            try:
                total += len(C.canonical_payload(payload))
            except (TypeError, ValueError):
                # A malformed payload is not renderable; treating it as zero bytes keeps
                # the monitoring endpoint answering. Admission validates payloads, so this
                # cannot be reached by a healthy node.
                continue
        with self._lock:
            self._mempool_ids = identifiers
            self._mempool_bytes = total
        return total


def _file_size(path: Path) -> int:
    """A file's size in bytes, or 0 when it does not exist / cannot be stat'ed."""
    try:
        return int(path.stat().st_size)
    except OSError:
        return 0


# ------------------------------------------------------------------------ exposition


def _escape_help(text: str) -> str:
    """Escape a HELP string (Prometheus: backslash and newline are the only escapes)."""
    return str(text).replace("\\", "\\\\").replace("\n", "\\n")


def _escape_label(text: str) -> str:
    """Escape a label value (backslash, quote and newline)."""
    return str(text).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_number(value) -> str:
    """Render one sample value in the exposition format."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    number = float(value)
    if number != number:  # pragma: no cover - no metric here produces NaN
        return "NaN"
    text = f"{number:.6f}".rstrip("0").rstrip(".")
    return text or "0"


def _labels_text(labels: tuple[tuple[str, str], ...]) -> str:
    """`{a="b",c="d"}` for one sample (empty string for an unlabelled series)."""
    if not labels:
        return ""
    rendered = ",".join(f'{key}="{_escape_label(value)}"' for key, value in labels)
    return "{" + rendered + "}"


def _collect(node) -> dict[str, list[tuple[tuple[tuple[str, str], ...], object]]]:
    """Gather every sample for one scrape. Cheap by construction: see the module docstring."""
    from . import p2p, prover

    values: dict[str, list[tuple[tuple[tuple[str, str], ...], object]]] = {}

    def put(name: str, value, labels: dict | None = None) -> None:
        key = tuple((str(label), str(text)) for label, text in (labels or {}).items())
        values.setdefault(name, []).append((key, value))

    chain = node.chain
    height = int(chain.height)
    sampler = getattr(node, "metrics_sampler", None)
    if sampler is None:  # pragma: no cover - every real Node constructs one
        sampler = MetricsSampler()

    started = float(getattr(sampler, "started_at", time.time()))
    now = time.time()
    put("radix_node_info", 1, {
        "version": __version__,
        "backend": prover.BACKEND.value,
        "p2p_protocol": p2p.PROTOCOL_VERSION,
    })
    put("radix_node_start_time_seconds", int(started))
    put("radix_node_uptime_seconds", now - started)

    # --- chain: all O(1) maintained counters; nothing here walks blocks.
    put("radix_chain_height", height)
    put("radix_chain_finalized_height", int(chain.finalized_height()))
    put("radix_chain_blocks", len(chain.blocks))
    put("radix_chain_outputs", len(chain.outputs))
    tip_timestamp = 0
    try:
        tip_timestamp = int(chain.tip.timestamp)
    except (AttributeError, IndexError, TypeError, ValueError):  # pragma: no cover
        pass
    put("radix_chain_tip_timestamp_seconds", tip_timestamp)

    mempool = chain.mempool
    put("radix_chain_mempool_transactions", len(mempool))
    put("radix_chain_mempool_bytes", sampler.mempool_bytes(mempool))
    put("radix_chain_mempool_capacity_transactions", C.MEMPOOL_MAX)

    # --- peer height evidence (bounded table; no per-peer label leaves this process).
    heights = getattr(node, "peer_heights", None)
    if heights is not None:
        best_height, best_age, samples = heights.best()
    else:  # pragma: no cover - every real Node constructs one
        best_height, best_age, samples = 0, 0.0, 0
    put("radix_peer_best_height", best_height)
    put("radix_peer_height_samples", samples)
    put("radix_peer_best_height_age_seconds", best_age)
    put("radix_tip_lag_blocks", (height - best_height) if samples else 0)

    # --- peers: live listener counters plus the peer store's liveness view.
    listener = None
    server = getattr(node, "p2p_server", None)
    if server is not None:
        try:
            listener = server.stats()
        except Exception:  # noqa: BLE001 - a status scrape must not fail on accounting
            listener = None
    counters = (listener or {}).get("counters") or {}
    inbound = int((listener or {}).get("active_identity_connections") or 0)
    outbound = len(getattr(node, "peers", ()) or ())
    ban_store = getattr(node, "ban_store", None)
    try:
        banned = len(ban_store) if ban_store is not None else 0
    except Exception:  # noqa: BLE001
        banned = 0
    put("radix_peers", inbound, {"state": "inbound"})
    put("radix_peers", outbound, {"state": "outbound"})
    put("radix_peers", banned, {"state": "banned"})

    live = 0
    peer_store = getattr(node, "peer_store", None)
    if peer_store is not None:
        try:
            report = peer_store.report()
            live = int(report.get("live") or 0)
        except Exception:  # noqa: BLE001
            live = 0
    put("radix_peer_store_live", live)
    put("radix_peer_handshakes_total", int(counters.get("handshakes") or 0))
    put("radix_peer_violations_total", int(counters.get("violations") or 0))
    refused_identity = int(counters.get("refused_identity") or 0)
    refused_prefix = int(counters.get("refused_prefix") or 0)
    refused_banned = int(counters.get("refused_banned") or 0)
    refused_total = int(counters.get("refused_total") or 0)
    # The four reasons are disjoint checks in `p2p.Server`; the remainder is the
    # whole-listener cap, which has no dedicated counter.
    put("radix_peer_connections_refused_total", refused_identity, {"reason": "identity"})
    put("radix_peer_connections_refused_total", refused_prefix, {"reason": "prefix"})
    put("radix_peer_connections_refused_total", refused_banned, {"reason": "banned"})
    put(
        "radix_peer_connections_refused_total",
        max(0, refused_total - refused_identity - refused_prefix - refused_banned),
        {"reason": "connection_cap"},
    )

    # --- N-8 queue accounting: bounded work, bounded table.
    def queue_stats(queue) -> dict:
        if queue is None:
            return {}
        try:
            return queue.stats()
        except Exception:  # noqa: BLE001
            return {}

    verify = queue_stats(getattr(node, "verify_queue", None))
    put("radix_verification_queue_depth", int(verify.get("depth") or 0))
    put("radix_verification_queue_active", int(verify.get("active") or 0))
    put("radix_verification_queue_held_bytes", int(verify.get("held_bytes") or 0))
    put("radix_verification_queue_processed_total", int(verify.get("processed") or 0))
    put("radix_verification_queue_refused_total", int(verify.get("refused") or 0))
    for name, attribute in (("block", "block_relay_queue"), ("tx", "tx_relay_queue")):
        relay = queue_stats(getattr(node, attribute, None))
        put("radix_relay_queue_refused_total", int(relay.get("refused") or 0), {"queue": name})

    # --- disk pressure: sampled and capped (never a per-request directory walk).
    data_dir = getattr(node, "data_dir", None)
    disk = sampler.disk(data_dir if data_dir is not None else Path("."))
    put("radix_disk_data_dir_bytes", int(disk.get("data_dir_bytes") or 0))
    put("radix_disk_data_dir_files", int(disk.get("data_dir_files") or 0))
    put("radix_disk_free_bytes", int(disk.get("free_bytes") or 0))
    put("radix_disk_total_bytes", int(disk.get("total_bytes") or 0))
    put("radix_disk_scan_truncated", int(disk.get("truncated") or 0))
    put("radix_disk_sample_age_seconds", float(disk.get("age") or 0.0))
    put("radix_store_chain_file_bytes", int(disk.get("chain_file_bytes") or 0))
    put("radix_store_wal_bytes", int(disk.get("wal_bytes") or 0))

    return values


def render_metrics(node) -> bytes:
    """Render the Prometheus exposition for `node` as UTF-8 bytes."""
    values = _collect(node)
    lines: list[str] = []
    for spec in METRIC_SPECS:
        samples = values.get(spec.name)
        if not samples:  # pragma: no cover - `_collect` emits every declared family
            continue
        lines.append(f"# HELP {spec.name} {_escape_help(spec.help)}")
        lines.append(f"# TYPE {spec.name} {spec.kind}")
        for labels, value in samples:
            lines.append(f"{spec.name}{_labels_text(labels)} {_format_number(value)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def declared_label_values() -> dict[str, dict[str, tuple[str, ...]]]:
    """The fixed label value sets, for the tests that prove cardinality is bounded.

    Returns ``{metric name: {label key: allowed values}}``. `radix_node_info`'s labels are
    values of this build (one series each), so they are validated by the separate
    `NODE_INFO_LABELS` check rather than by a fixed set here.
    """
    declared: dict[str, dict[str, tuple[str, ...]]] = {}
    for spec in METRIC_SPECS:
        if spec.label is None:
            continue
        if spec.name == "radix_node_info":
            declared[spec.name] = {name: () for name in NODE_INFO_LABELS}
        else:
            declared[spec.name] = {spec.label: spec.label_values}
    return declared
