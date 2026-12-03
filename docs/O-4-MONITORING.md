# O-4 — Monitoring: metrics, dashboards, alerting, log aggregation

**Status: implemented and measured; the stack that consumes it was not deployed here.**
The item's done-when — *"an operator sees tip lag, peer count, mempool depth and disk
pressure"* — is delivered by a Prometheus endpoint that the node itself serves over its
existing authenticated RPC, a set of real alerting rules, a Grafana dashboard whose queries
are checked against the live exposition, and a Promtail configuration that ships the JSONL
log. The node-side claims (auth, cost, cardinality, metric existence) are executed by
`tests/test_o4_monitoring.py` and measured by `experiments/o4_metrics_cost.py`. The
consuming side (Prometheus, Grafana, Loki, Promtail) is **not installed in this
environment**, so the honest claim is "schema-valid, metric-checked configuration", not
"deployed and exercised against a running stack". That gap is stated in §9 rather than
hidden.

This document is the O-4 deliverable. The implementation is `radix_testnet/metrics.py`
plus the call sites in `radix_testnet/node.py`; the deployment files are in `deploy/`; the
operator procedures are `docs/RUNBOOKS.md` §15.

---

## 0. The answer, up front

| question | answer |
|---|---|
| Where is the endpoint? | `GET /rpc/v1/metrics` — and `GET /metrics` (conventional Prometheus path) and `GET /api/metrics` (its `/api` mirror), all answered by one handler. |
| Is it authenticated like the rest of the API? | Yes: bearer token, per-IP and per-token rate limits, `503 auth_not_configured` on a tokenless node, exactly the `/rpc/v1/status` gate. Measured in §5 and tested; there is no anonymous reading of peer or mempool activity. |
| What are the four signals? | tip lag = `radix_tip_lag_blocks` (local height minus best peer height), peers = `radix_peers{state=...}`, mempool = `radix_chain_mempool_transactions` + `_bytes`, disk = `radix_disk_free_bytes`/`_total_bytes`/`radix_disk_data_dir_bytes`/`radix_store_chain_file_bytes`. |
| Did peer heights exist before this? | **No.** A peer's advertised height was converted to an int inside one sync call and discarded; nothing could compute tip lag. O-4 adds a bounded 256-entry, 15-minute-staleness table (§2.1). |
| What does a scrape cost? | Warm render: **0.60 ms p50 / 1.10 ms p95** (earlier runs: 1.07/1.26 and 0.59/1.04), **34.7 KiB** tracemalloc peak, **7.1 KiB** body. Through real HTTP: **1.73 ms p50 / 2.15 ms p95**. Flat from height 0 to 100,000 (0.59→0.65 ms in that run; allocation +134 B in every run): it does not walk the chain. The cold parts are the two samples: a 6.4 MB mempool costs **10.7 ms / 246 KiB** once per mempool state (10–18 ms across runs), a disk walk **0.83 ms** every 15 s. (§4) |
| Cardinality? | **40 time series worst case** from 34 families; every label has a fixed value set and there is no per-peer, per-address, per-txid or per-error label. (§5) |
| Are the alerts real? | `deploy/alerts.yml`: 7 rules covering the five required conditions plus scrape-down; each states its threshold and links a `docs/RUNBOOKS.md` anchor. Every metric in every `expr` is checked against the live exposition by a test. (§6) |
| Is the dashboard real? | 18 panels; the JSON parses, every panel has queries, and every metric name in every query is checked against the live exposition. The four required signals each have a panel. (§7) |
| Log aggregation? | The JSONL contract (`ts`, `event`, `level`, plus event fields) is documented and enforced (§8); `deploy/promtail.yml` ships `node.log` to Loki; `deploy/logrotate.d/radix-node` bounds the one unbounded file. |

---

## 1. The endpoint, and how it fits the existing authenticated surface

The project already has an authenticated HTTP surface (`/rpc/v1`, PLAN A-1) with a bearer
token, per-IP/per-token rate limits and a fail-closed auth state. O-4 does **not** start a
second server and does **not** add a second auth path: it adds one route to the versioned
surface and dispatches it through the same `rpc_serve_v1` function.

```
GET /metrics              -> alias, rewritten to /rpc/v1/metrics
GET /rpc/v1/metrics       -> RPC_V1_ROUTES["/metrics"] (auth=True, paginated=False)
GET /api/metrics          -> /api mirror, rewritten to the same versioned route
GET /rpc/v0/metrics       -> deprecated alias -> /api/metrics -> the same route
```

All four paths are answered by `node.rpc_serve_v1`, so they share one token file, one
per-IP budget, one per-token budget and one `503 auth_not_configured` behaviour. `/metrics`
is dispatched before the DNS-rebinding `Host` check for the same reason `/rpc/v1` is: the
bearer token is the access control, not the Host header. `/api/metrics` is still behind the
legacy Host check because it lives on the legacy surface — defence in depth costs nothing.

Responses carry the versioned surface's headers (`X-Radix-RPC-Version`, `X-Request-Id`,
`Cache-Control: no-store`) and the rate-limit headers; the body is
`text/plain; version=0.0.4; charset=utf-8`.

Why not an unauthenticated `/metrics` on loopback? Because the endpoint exposes peer
identities/counts and mempool depth — the exact "peer and wallet activity" a monitoring
endpoint leaks — and the loopback interface is not one process (any local user or
container can reach it). Prometheus supports bearer tokens per scrape; the deployment
config in `deploy/prometheus.yml` uses a token **file**, so the credential is not inline in
a repository or a process listing.

The route is in the contract descriptor (`GET /rpc/v1` lists it with `auth: true`), so a
client can discover it; `docs/RPC.md` §8 and `docs/API-REFERENCE.md` §7.15 document it.

---

## 2. The four required signals and where each comes from

### 2.1 Tip lag — `radix_tip_lag_blocks`

**Before O-4 there was no peer-height state.** `sync_from` read the peer's advertised height
out of the `hello` reply, validated it, used it to bound a sync and let it go. Tip lag
needs the best height any *current* peer claims, so `metrics.PeerHeightTable` now keeps the
height from every authenticated `hello`:

* **sources:** inbound `hello` messages (keyed by authenticated node key); outbound hello
  replies in `_probe_peer`/`sync_from` (keyed by peer address, recorded only after the
  genesis check passes — a peer on the wrong network is not "a peer that is ahead").
* **bounds:** 256 entries, oldest claim evicted first; a claim older than **15 minutes**
  stops counting (`PEER_HEIGHT_STALE_SECONDS`); values that are not a non-negative integer,
  or that exceed the sync code's own per-call bound (`p2p.SYNC_MAX_HEADERS`), are ignored.
* **exposed:** `radix_peer_best_height` (max current claim, 0 when none),
  `radix_peer_height_samples` (how many claims are current — so "no peer told us a height"
  is distinguishable from "peers are level with us"), `radix_peer_best_height_age_seconds`
  (age of the winning claim), and `radix_tip_lag_blocks = local height − best peer height`.
* **sign:** the required definition is local minus best, so **negative means this node is
  behind**. The alerting expression uses `radix_peer_best_height - radix_chain_height`,
  which is the same number with the sign that reads as "blocks behind".

**Stated limitation:** a peer can lie. `hello` is tiny, peer-triggerable and its `height`
field is a claim, not a proof. Sync decides on **delivered work** (N-10), and the tip-lag
metric deliberately does not feed consensus. The alert's runbook step 1 is "check that the
signal is real" (samples > 0, age small); a malicious peer can raise this gauge and make an
operator look, but cannot make the node act. That is a monitoring-signal trade, stated.

### 2.2 Peer count — `radix_peers{state="inbound"|"outbound"|"banned"}`

* `inbound` — live authenticated inbound connections, from the listener's own accounting
  (`p2p.Server.stats()["active_identity_connections"]`). 0 when no listener is running.
* `outbound` — the number of addresses in this node's outbound **dial set** (`node.peers`).
  The transport is request/response (one handshake per conversation), so there are no
  held-open outbound sockets to count; this is the set the node will dial, documented
  rather than implied.
* `banned` — active ban records (`BanStore.__len__`, which counts unexpired bans only).
* `radix_peer_store_live` — addresses that have succeeded at least once and are not
  currently dead (the N-6 liveness view). This is the "is this node actually connected to
  the network" number; `outbound` alone could be non-empty while every address is dead.
* Listener counters: `radix_peer_handshakes_total`, `radix_peer_violations_total`,
  `radix_peer_connections_refused_total{reason=...}` (4 fixed reasons).

### 2.3 Mempool depth — `radix_chain_mempool_transactions` and `_bytes`

* Transactions: `len(chain.mempool)` — O(1) on a dict.
* Bytes: the canonical encoded size (`chain.canonical_payload`) of every pending
  transaction, which is the same measure the transaction id, admission policy and relay
  dedupe use. It is **exact**, cached by the mempool's id tuple and recomputed only when
  the set of ids changes. A transaction id commits to its payload, so no payload can change
  under an unchanged id.
* Capacity: `radix_chain_mempool_capacity_transactions` = `chain.MEMPOOL_MAX` (64).
* Cost: a cold refresh serialises the whole mempool **one transaction at a time**, so the
  peak allocation is the largest transaction, not the pool (§4.3). This is the one metric
  whose cost is proportional to real pending work, and it is paid once per mempool state,
  not once per scrape.

### 2.4 Disk pressure — `radix_disk_*` and `radix_store_*`

* `radix_disk_free_bytes` / `radix_disk_total_bytes` — `shutil.disk_usage` on the data
  directory's filesystem.
* `radix_disk_data_dir_bytes` / `radix_disk_data_dir_files` — a walk of the data
  directory, **capped at 4,096 filesystem entries**. When the cap is hit the byte count is
  a lower bound and `radix_disk_scan_truncated` is 1; a complete sample reports 0.
* `radix_store_chain_file_bytes` — `chain.json` (a SQLite database since S-1).
* `radix_store_wal_bytes` — `chain.json-wal`, because the write-ahead log is where a busy
  node's growth actually appears between checkpoints.
* **Sampled and named as such:** the walk and `statfs` run at most once per
  **15 seconds**; a scrape served sooner gets the previous sample and
  `radix_disk_sample_age_seconds` says how old it is. The staleness bound an operator can
  rely on is 15 s plus one walk; the walk itself is capped and measured at ~1.2 ms for a
  real data directory (§4.4). A capped scan means the bytes figure is a **lower bound**, so
  a disk alert based on the ratio `free/total` (not on `data_dir_bytes`) is the primary
  signal — the dashboard shows both.

---

## 3. The metric set

34 families, 40 series. Types: `g` = gauge, `c` = counter. "Cost" says whether the sample
is a direct read of maintained state, a bounded walk, or cached.

| Metric | Type | Labels | Source | Cost |
|---|---|---|---|---|
| `radix_node_info` | g | `version`, `backend`, `p2p_protocol` | build constants (1 series) | direct |
| `radix_node_start_time_seconds` | g | — | node construction time | direct |
| `radix_node_uptime_seconds` | g | — | wall clock − start | direct |
| `radix_chain_height` | g | — | `chain.height` | direct |
| `radix_chain_finalized_height` | g | — | `chain.finalized_height()` (arithmetic on height) | direct |
| `radix_chain_blocks` | g | — | `len(chain.blocks)` | direct |
| `radix_chain_outputs` | g | — | `len(chain.outputs)` | direct |
| `radix_chain_tip_timestamp_seconds` | g | — | tip block timestamp (the chain's clock) | direct |
| `radix_chain_mempool_transactions` | g | — | `len(chain.mempool)` | direct |
| `radix_chain_mempool_bytes` | g | — | canonical size of the mempool | cached per mempool state (§4.3) |
| `radix_chain_mempool_capacity_transactions` | g | — | `chain.MEMPOOL_MAX` | direct |
| `radix_peer_best_height` | g | — | max current peer-height claim | bounded table walk (≤256) |
| `radix_peer_height_samples` | g | — | current claims | same walk |
| `radix_peer_best_height_age_seconds` | g | — | age of the winning claim | same walk |
| `radix_tip_lag_blocks` | g | — | `chain.height − best peer height` (negative = behind) | arithmetic |
| `radix_peers` | g | `state` = inbound, outbound, banned | listener accounting, dial set, ban store | direct |
| `radix_peer_store_live` | g | — | peer store liveness (bounded at capacity) | bounded snapshot |
| `radix_peer_handshakes_total` | c | — | listener counter | direct |
| `radix_peer_violations_total` | c | — | listener counter | direct |
| `radix_peer_connections_refused_total` | c | `reason` = connection_cap, identity, prefix, banned | listener counters | direct |
| `radix_verification_queue_depth` | g | — | N-8 verification queue | direct |
| `radix_verification_queue_active` | g | — | N-8 verification queue | direct |
| `radix_verification_queue_held_bytes` | g | — | N-8 verification queue | direct |
| `radix_verification_queue_processed_total` | c | — | N-8 verification queue | direct |
| `radix_verification_queue_refused_total` | c | — | N-8 verification queue | direct |
| `radix_relay_queue_refused_total` | c | `queue` = block, tx | N-8 relay queues | direct |
| `radix_disk_data_dir_bytes` | g | — | capped data-directory walk | cached 15 s (§4.4) |
| `radix_disk_data_dir_files` | g | — | same walk | cached |
| `radix_disk_free_bytes` | g | — | `shutil.disk_usage` | cached with the walk |
| `radix_disk_total_bytes` | g | — | `shutil.disk_usage` | cached with the walk |
| `radix_disk_scan_truncated` | g | — | 1 when the walk hit its entry cap | cached |
| `radix_disk_sample_age_seconds` | g | — | age of the disk sample | direct |
| `radix_store_chain_file_bytes` | g | — | `stat(chain.json)` | cached with the walk |
| `radix_store_wal_bytes` | g | — | `stat(chain.json-wal)` | cached with the walk |

Nothing here walks the chain, reads the wallet, or serialises a block. `radix_node_info`
labels are per-build constants; Prometheus keeps one series per distinct
`(version, backend, protocol)` it has seen, which is one series per process generation, not
per peer.

---

## 4. Cost, measured (not assumed)

`experiments/o4_metrics_cost.py` → `experiments/o4-results/metrics-cost.json`. Environment:
Windows 11, Python 3.12.10, a persisted node in a throwaway data directory. Tracemalloc
measures Python allocation; the HTTP measurement is a real loopback server with a real
bearer token.

### 4.1 Warm render and HTTP response

| measurement | p50 | p95 | max |
|---|---|---|---|
| `render_metrics` (in-process) | **0.60 ms** | **1.10 ms** | 2.86 ms |
| `GET /metrics` over loopback HTTP (authenticated) | **1.73 ms** | **2.15 ms** | 2.27 ms |
| payload | 7,124 bytes | | |
| tracemalloc peak, per warm render | **34.7 KiB** | | |

These are the latest run in `experiments/o4-results/metrics-cost.json`; the experiment was
run three times on the same machine and the render p50 was 0.59–1.07 ms (p95 1.04–1.26 ms),
the HTTP p50 1.65–2.04 ms. Sub-millisecond timings on a shared Windows host move by a
factor of ~2 between runs; the bound that matters is the one the tests assert (50 ms median,
150 ms p95) and the fact that neither figure moves with chain height (§4.2).

The HTTP figure includes urllib, a TCP connection, the bearer-token check (constant-time
compare against one token), the rate-limit bucket and the response write. The unauthenticated
request in the same measurement returned **401**, so the number is not an auth-bypass
measurement.

### 4.2 It does not walk the chain

Fake blocks carrying only the attributes the renderer reads (height, tip timestamp) were
appended and the render re-measured. A per-call chain walk would show up as time/allocation
proportional to height; the measurement is flat:

| height | render p50 | tracemalloc peak |
|---|---|---|
| 0 | 0.59 ms | 35,487 B |
| 1,000 | 0.60 ms | 35,603 B |
| 10,000 | 0.62 ms | 35,612 B |
| 100,000 | 0.65 ms | 35,621 B |

The peer-height table is the one per-scrape walk, and it is bounded: 0 claims → 0.64 ms /
34.8 KiB; 64 → 0.73 ms / 37.8 KiB; 256 (the cap) → 0.99 ms / 49.2 KiB. That is the price of
the tip-lag signal and it is capped.

### 4.3 The cold mempool sample

64 synthetic pending transactions of ~100 KB canonical size (6,403,392 bytes total):

| measurement | value |
|---|---|
| cold `mempool_bytes` (per mempool state) | **10.7 ms p50**, 11.3 ms max (earlier runs: 10.0–17.6 ms p50) |
| cold tracemalloc peak | **246.1 KiB** — the largest transaction, not the 6.4 MB pool |
| cached `mempool_bytes` (per warm scrape) | **5.2 µs** |

The bound matters: a sampler written as `sum(len(canonical_payload(p)) for p in
mempool.values())` is fine in CPython's `sum` because each serialisation is freed, but a
sampler that built a list, or a `json.dumps` of the pool, would allocate the total. This one
holds one at a time and the test asserts the peak stays under half the pool size.
A cold mempool refresh is therefore ~18 ms once per mempool change; the shipped worst case
is one full 64-transaction mempool, i.e. this measurement.

### 4.4 The cold disk sample

| measurement | value |
|---|---|
| data directory | 9 entries, 78,603 bytes |
| cold sample (walk + `disk_usage` + two `stat`s) | **0.83 ms p50**, 1.35 ms max (earlier runs: 1.14–1.51 ms) |
| cached sample (15 s window) | **0.6 µs** |

The walk is capped at 4,096 entries; the cap is what bounds the worst case. **What was not
measured:** the duration of a walk that actually reaches 4,096 entries (a pathological
directory was not constructed). The cap bounds the *work*, not the wall time on an unknown
filesystem, and that is why the figure is presented as a measured ordinary case plus a
stated bound rather than a guarantee.

### 4.5 The stated cost envelope

A warm scrape costs ~1 ms of node CPU and ~35 KiB of allocation; a scrape that triggers
both cold samples (once per 15 s and once per mempool change) additionally costs the
measured 0.8–1.1 ms + up to ~10–20 ms for a maximum-size mempool, with a peak allocation bounded
by the largest pending transaction. At the default 15 s scrape interval that is well under
0.2 % of one core; at the RPC's own per-token limit (120/min = 2/s) a client that only
re-scrapes warm costs ~0.2 % of a core, and cannot make the node walk the chain because
nothing in the handler does.

---

## 5. Cardinality: the worst case is 40 series

Metrics endpoints go wrong at the label cardinality boundary, so the rule here is
structural, not a review note:

* **Labels are a fixed, declared set.** `radix_testnet/metrics.py::METRIC_SPECS` declares
  every family and, where a family has a label, its complete value set: `state` (3 values),
  `reason` (4), `queue` (2), and the three `radix_node_info` build labels. There is no label
  whose value is a peer key, a peer address, a transaction id, a block height, an error
  message or a route.
* **The only unbounded tables are not rendered.** The peer-height table (256) and the peer
  store (bounded at capacity) are walked to produce one number, never rendered as a series.
* **Worst case: 30 unlabelled families + 1 (`radix_node_info`) + 3 (`radix_peers`) + 4
  (`radix_peer_connections_refused_total`) + 2 (`radix_relay_queue_refused_total`) = 40
  time series** from 34 families.
* **Tested on the wire.** `tests/test_o4_monitoring.py` parses the exposition and asserts:
  the series count is exactly 40 regardless of 500 peer-height claims, 200 dial addresses and
  a full 64-transaction mempool; every label key and value is in the declared set; no label
  value looks like a 16+ hex-character identifier; every family has ONE HELP and ONE TYPE
  line. If someone later adds a per-peer label, that test fails by name and number.

A note on restarts: `radix_node_info` is one series per `(version, backend, protocol)` the
scraper has seen, so a long-lived Prometheus keeps one series per process generation. That is
the only label set that changes across restarts and it is bounded by deployment history, not
by traffic.

---

## 6. Alerts

`deploy/alerts.yml` is a Prometheus rule file (`groups` → `rules`). The design rule: every
alert names **what it means, the threshold and why that number, and the runbook section that
tells an operator what to do**. Thresholds are in the file's comments as well as below.

| Alert | Fires when | `for` | Severity | Runbook |
|---|---|---|---|---|
| `RadixTipLag` | more than **3 blocks** behind the best peer (`radix_peer_best_height - radix_chain_height > 3`, guarded by `radix_peer_height_samples > 0`) | 5 m | warning | `RUNBOOKS.md#monitoring-tip-lag` |
| `RadixNoPeers` | `sum(radix_peers{state="inbound"}) == 0` **and** `radix_peer_store_live == 0` | 10 m | warning | `#monitoring-no-peers` |
| `RadixMempoolSaturated` | more than **48** pending transactions (75 % of 64) | 10 m | warning | `#monitoring-mempool` |
| `RadixDiskLow` | free space **< 10 %** of the filesystem **or < 1 GiB** | 10 m | warning | `#monitoring-disk` |
| `RadixDiskCritical` | free space **< 5 %** **or < 512 MiB** | 5 m | critical | `#monitoring-disk` |
| `RadixNotSyncing` | >3 blocks behind **and** `changes(radix_chain_height[10m]) == 0` | 10 m | warning | `#monitoring-not-syncing` |
| `RadixNodeDown` | `up{job="radix-node"} == 0` (Prometheus's own scrape metric) | 2 m | critical | `#monitoring-node-down` |

Threshold reasoning (also in the file):

* **3 blocks** = 6 minutes at the 120 s target interval; with the 5-minute `for:` the node is
  more than ~11 minutes behind before the alert fires. A single slow block is not an incident.
* **No peers for 10 minutes**: `radix_peer_store_live` is the liveness view, so a node whose
  configured peers are all dead alerts; a deliberately standalone local node satisfies this
  by design and the runbook says to disable the rule there rather than pretend it is wired.
* **48/64** is where admission starts evicting by fee rate instead of growing; if the pool has
  been that full for 10 minutes, blocks are not being produced while transactions arrive.
* **Disk 10 %/1 GiB and 5 %/512 MiB**: the ratio catches a small filesystem, the absolute
  floor catches a huge volume at 9.9 % free. A failed state write stops the chain, which is
  why the 5 % case is a page.
* **Not syncing** requires both "behind" and "height not changing", because a static height
  alone is normal between blocks.

`deploy/prometheus.yml` loads `alerts.yml` via `rule_files:` and scrapes `/metrics` with the
bearer token from `credentials_file`. `promtool check config` validates both files; it was
not available in this environment (§9), so validation here is: a stdlib YAML-subset parser
accepts the file, PyYAML accepts it when installed, the schema tests check every rule's
fields, and every expression's metric names are checked against the live exposition.

**How the "real metrics" claim is proved.** `tests/test_o4_monitoring.py` tokenises every
`expr`: it strips string literals and label matchers, extracts the remaining identifiers,
and requires each one to be either a PromQL function/keyword/Prometheus's `up` or a metric
present in the exposition fetched from a real node. Label matchers are checked against the
metric's declared labels and values. A typo, a renamed metric, or a dashboard query for a
metric that was never emitted fails the test by name. This is the test that stops the rules
and the dashboard from becoming decoration.

---

## 7. The dashboard

`deploy/grafana/radix-node-dashboard.json` — 18 panels, one Prometheus data-source template,
`refresh: 15s` (matching the scrape interval), tags `radix`, `testnet`, `O-4`.

| Panel | Queries |
|---|---|
| Node up (last scrape) | `up{job="radix-node"}` |
| Uptime, Chain height, Live inbound peers | `radix_node_uptime_seconds`, `radix_chain_height`, `radix_peers{state="inbound"}` |
| Chain height vs best peer height | `radix_chain_height`, `radix_peer_best_height` |
| **Tip lag (blocks behind best peer)** | `clamp_min(radix_peer_best_height - radix_chain_height, 0)` with a line at 3 (orange) and 10 (red) |
| **Peers** | `radix_peers{state="inbound"\|"outbound"\|"banned"}`, `radix_peer_store_live` |
| **Mempool depth (transactions)** | `radix_chain_mempool_transactions`, `radix_chain_mempool_capacity_transactions`, threshold line at 48 |
| **Mempool bytes** | `radix_chain_mempool_bytes` |
| **Disk free (%)** | `100 * radix_disk_free_bytes / radix_disk_total_bytes`, thresholds 5/10 |
| Data directory and store size | `radix_disk_data_dir_bytes`, `radix_store_chain_file_bytes`, `radix_store_wal_bytes` |
| Verification queue | `radix_verification_queue_depth`, `_active` |
| Sampled input age (staleness) | `radix_peer_best_height_age_seconds`, `radix_disk_sample_age_seconds` |
| Peer height evidence | `radix_peer_height_samples` |
| Peer handshakes and refusals (rate 5m) | `rate(radix_peer_handshakes_total[5m])`, `rate(radix_peer_connections_refused_total[5m])` |
| Peer identity violations (rate 5m) | `rate(radix_peer_violations_total[5m])` |
| Disk sample truncated | `radix_disk_scan_truncated` |
| Chain progress | `radix_chain_finalized_height`, `radix_chain_tip_timestamp_seconds` |

**What "validated" means here, precisely.** The JSON parses (test), every panel has a
title, a unique id and at least one query (test), the four required signal words appear in
panel titles (test), counters are converted with `rate()` somewhere (test), **and every
metric identifier in every query exists in the exposition fetched from a running node**
(test). What was NOT done: opened in Grafana against a Prometheus server. That is stated in
§9; no claim is made that the dashboard has been rendered.

---

## 8. Log aggregation

### 8.1 The log contract

`radix_testnet/log.py` writes one JSON object per line, to `node.log` in the data directory
**and** to stderr (the systemd unit sends stderr to the journal). Every record has:

| Field | Meaning |
|---|---|
| `ts` | UTC, second resolution, `YYYY-MM-DDTHH:MM:SS` (no offset suffix; `time.gmtime` is UTC). |
| `event` | dotted stable name, e.g. `chain.ready`, `rpc.rate_limited`, `tx.accepted`. This is the field to filter or alert on. |
| `level` | `debug` / `info` / `warn` / `error`. **Added by O-4**: the level used to be only a filter, so an aggregator could not answer "errors in the last hour" without knowing every event name. |
| … | event-specific fields (`height`, `peer`, `reason`, `route`, …), different per call site. The schema is open: a shipper must not assume a fixed field set, and must not drop a line because an expected field is absent. |

The level is set by `config.json`'s `log_level` (default `info`; read at startup, so a
change needs a restart). `debug` adds high-volume events such as `p2p.handshake`; `info`
carries lifecycle and accepted-work events; `warn` carries refusals and degraded conditions;
`error` carries failures that need an operator. No record carries the wallet passphrase,
the bearer token or a private key (enforced by `tests/test_testnet_rpc_auth.py` and
`tests/test_testnet_no_secret_output.py`).

### 8.2 Shipping: `deploy/promtail.yml`

The real config ships `/var/lib/radix/node.log` to Loki:

* a `json` pipeline stage parses the line into fields;
* `level` and `event` become **labels** — both have code-chosen values (four severities;
  event names are string literals in the source, never peer-supplied), so neither can be
  driven to unbounded cardinality by traffic;
* a `timestamp` stage uses the record's own `ts` with `location: UTC`, so Loki's ordering is
  the node's clock rather than the shipper's read time;
* the event-specific fields stay in the line for Loki filters (`| json | height > 100`)
  rather than becoming labels, which is the correct side of the label-cardinality line.

`deploy/logrotate.d/radix-node` rotates `node.log` daily, keeps 7 compressed copies and
recreates it 0600. The node opens the file per append and closes it, so a rename-based
rotation needs no signal and no restart; `copytruncate` is deliberately not used because a
concurrent append could be truncated mid-line. The log is cosmetic (the chain and wallet are
elsewhere), so it is the safe thing to rotate — the runbook's disk procedure says exactly
that.

Useful Loki queries (also in `docs/RUNBOOKS.md` §15.7):
`{job="radix-node"} | json | level="error"`,
`{job="radix-node"} | json | event=~"p2p\\.(connection_refused|refused)"`,
`{job="radix-node"} | json | event="chain.sync_diverged"`.

**What is verified:** the field contract (a test writes at `warn` and asserts the debug/info
lines are filtered out and the remaining records carry `ts`/`event`/`level`); the Promtail
file parses and names `node.log`, JSON parsing and the timestamp stage; the logrotate file
is a real logrotate config. **What is not verified:** Promtail/Loki are not installed here,
so no line was actually shipped (§9).

---

## 9. What this document does not claim

* **No consuming stack was deployed.** Prometheus, Grafana, Loki and Promtail are not
  installed in this environment; `promtool`, `grafana-server` and `promtail -dry-run` were not
  run. The deliverables are schema-valid and metric-checked, not exercised end to end. The
  exact gap is recorded in `deploy/README.md` too.
* **PromQL correctness beyond metric existence is not proven.** The validator checks that
  every metric/label reference exists and that the syntax is what the project writes; it does
  not run PromQL through Prometheus's parser (no `promtool`). A syntactically invalid
  expression that still names real metrics would pass the reference test and be caught only
  by Prometheus at load time. `promtool check config` is the deployment step that closes this
  (see `deploy/README.md`).
* **The disk walk's worst case is bounded, not measured.** The 4,096-entry cap bounds the
  number of entries; a walk that actually hits the cap on a slow filesystem was not timed.
* **Peer heights are claims.** A malicious peer can raise `radix_peer_best_height` and make
  the tip-lag alert fire. That cannot make the node *act* (sync uses delivered work), but it
  can waste an operator's time; the runbook's first step is to check that the signal is real.
* **`radix_disk_data_dir_bytes` is a lower bound when truncated** (`radix_disk_scan_truncated
  = 1`). The primary disk alert uses the filesystem free ratio, which is not capped.
* **The metric set is a snapshot, not an atomic one.** `radix_chain_height` and the tip
  timestamp can be one block apart if a block lands between the two reads. No metric is a
  consensus value or a control input; nothing should reconcile on them.
* **Windows 3.12's `time.monotonic` has coarse (GetTickCount64) granularity**, so on Windows
  the 15 s disk cache can serve a sample a few milliseconds longer than the nominal interval.
  `radix_disk_sample_age_seconds` reports the real age; the staleness bound is the interval
  plus one walk, not a precision promise.
* **No alert has been observed firing.** The rules are checked structurally and against the
  metrics; whether a particular threshold is right for a particular network is an operations
  decision the runbook states, not a test.

---

## 10. Evidence map

| claim | where it is proved |
|---|---|
| all metric paths require the bearer token and match `/rpc/v1/status`'s gate; a tokenless node fails closed | `tests/test_o4_monitoring.py` §1 |
| the four signals exist and are fed by real node state | `tests/test_o4_monitoring.py` §2 |
| worst-case 40 series, declared labels only, no id-like label values | `tests/test_o4_monitoring.py` §3 |
| warm cost, allocation, no O(chain) behaviour, cold-mempool bound | `tests/test_o4_monitoring.py` §4; `experiments/o4_metrics_cost.py` + `experiments/o4-results/metrics-cost.json` |
| alert rules load, have thresholds/severities/runbook anchors, reference only real metrics | `tests/test_o4_monitoring.py` §5 |
| dashboard loads and every query references a real metric | `tests/test_o4_monitoring.py` §5 |
| Promtail/Prometheus/logrotate configs parse and name real paths | `tests/test_o4_monitoring.py` §5 |
| log field contract and level filter | `tests/test_o4_monitoring.py` §5 |
| this document lists every metric and the real series count; the route is in the contract | `tests/test_o4_monitoring.py` §5 |

Run them with:
`python -m pytest -q tests/test_o4_monitoring.py`
and the experiment with:
`python -m experiments.o4_metrics_cost`.
