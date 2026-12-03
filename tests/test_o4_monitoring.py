"""PLAN O-4 — the monitoring endpoint is real, cheap, and referenced by real deliverables.

What this module holds to account:

1. **Authentication.** `/metrics`, `/rpc/v1/metrics` and `/api/metrics` all go through the
   same bearer-token gate as every other `/rpc/v1` data route: 401 without a token, 401 for
   a wrong token, 503 when the node has no token configured (fail closed), the same status
   codes as `/rpc/v1/status`, and the same rate-limit headers. An unauthenticated
   monitoring endpoint would expose peer and mempool activity, so "it is probably fine on
   loopback" is not accepted here.
2. **Cost.** The response time and the allocation per call are MEASURED, warm and cold,
   and the endpoint is measured to not grow with chain length. A `/metrics` handler that
   walks the chain per call is a DoS vector; this test is how that stays true.
3. **The exposition is well formed and bounded.** HELP/TYPE for every family, declared
   labels only, exactly the declared worst-case series count, no per-peer/per-txid label
   values.
4. **The deliverables reference metrics that exist.** Every `expr` in `deploy/alerts.yml`
   and `deploy/grafana/radix-node-dashboard.json` is tokenised and every metric identifier
   must appear in the live exposition output. This is the test that stops the dashboard and
   the alert rules from becoming decoration: a query naming a metric the node does not
   expose fails here, by name.
5. **The configuration is loadable.** `deploy/alerts.yml`, `deploy/prometheus.yml` and
   `deploy/promtail.yml` are parsed by a strict subset parser (`tests/yaml_subset.py`,
   stdlib-only because PyYAML is not a CI dependency) and, when PyYAML happens to be
   installed locally, cross-checked against a real YAML parser too.
6. **The runbook is real.** Every alert's `runbook` annotation must name an anchor that
   exists in `docs/RUNBOOKS.md`, so an alert always points an operator at a procedure.
"""

from __future__ import annotations

import gc
import json
import pathlib
import re
import time
import tracemalloc

import pytest

import rpc_support
import yaml_subset
from radix_testnet import __version__
from radix_testnet import chain as C
from radix_testnet import metrics as MON
from radix_testnet import node as N
from radix_testnet import p2p
from radix_testnet.log import Log

REPO = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = REPO / "deploy"
DASHBOARD = DEPLOY / "grafana" / "radix-node-dashboard.json"
ALERTS = DEPLOY / "alerts.yml"
PROMETHEUS = DEPLOY / "prometheus.yml"
PROMTAIL = DEPLOY / "promtail.yml"
RUNBOOKS = REPO / "docs" / "RUNBOOKS.md"
RPC_DOC = REPO / "docs" / "RPC.md"
API_REFERENCE = REPO / "docs" / "API-REFERENCE.md"
CLI_DOC = REPO / "docs" / "CLI.md"
MONITORING_DOC = REPO / "docs" / "O-4-MONITORING.md"

METRICS_PATHS = ("/metrics", "/rpc/v1/metrics", "/api/metrics")

#: PromQL functions and keywords that are not metric names. Deliberately explicit: a word
#: that is neither here nor in the exposition fails the reference test instead of being
#: guessed at, which is what catches a renamed metric in a dashboard.
PROMQL_BUILTINS = frozenset(
    {
        # aggregations and functions used (or likely to be used) by the deliverables
        "sum", "min", "max", "avg", "count", "group", "stddev", "stdvar", "absent",
        "abs", "ceil", "floor", "round", "clamp", "clamp_min", "clamp_max", "exp",
        "ln", "log2", "log10", "sqrt", "rate", "irate", "increase", "delta", "idelta",
        "deriv", "predict_linear", "changes", "resets", "holt_winters", "avg_over_time",
        "min_over_time", "max_over_time", "sum_over_time", "count_over_time",
        "quantile_over_time", "stddev_over_time", "stdvar_over_time", "last_over_time",
        "present_over_time", "histogram_quantile", "label_replace", "label_join",
        "vector", "scalar", "time", "timestamp", "day_of_month", "day_of_week",
        "day_of_year", "days_in_month", "hour", "minute", "month", "year",
        # modifiers and keywords
        "by", "without", "on", "ignoring", "group_left", "group_right", "offset",
        "bool", "and", "or", "unless", "atan2", "deg", "rad",
        # Prometheus's own scrape metric (used by the node-down alert): the scrape target
        # is Prometheus, not the node, so it cannot be in the node's exposition.
        "up",
    }
)

_SAMPLE = re.compile(
    r"^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)"
    r"(?:\{(?P<labels>[^}]*)\})?"
    r" (?P<value>\S+)$"
)
_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')
_LABEL_MATCHER = re.compile(
    r'\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"((?:[^"\\]|\\.)*)"'
)


# ------------------------------------------------------------------ fixtures / helpers


@pytest.fixture
def authed(tmp_path):
    """A node with the normal deployment configuration: `rpc.json` names a token file."""
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


@pytest.fixture
def open_node(tmp_path):
    """A node with no token configured: the versioned surface fails closed."""
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


def exposition_of(server, token=rpc_support.TOKEN) -> str:
    """Fetch `/metrics` and return the text body, asserting it was served."""
    status, body, headers = rpc_support.call(server, "/metrics", token=token)
    assert status == 200, (status, body)
    assert headers["Content-Type"].startswith("text/plain"), headers["Content-Type"]
    assert isinstance(body, bytes), body
    return body.decode("utf-8")


def parse_exposition(text: str) -> dict[str, dict]:
    """Parse a Prometheus text exposition into ``{family: {help, type, samples}}``.

    Validates the wire format as it goes: every sample must belong to a family with a HELP
    and a TYPE line, labels must be well formed, values must be numbers, and a sample must
    not appear twice. It is deliberately independent of the renderer: the test should read
    what a scraper reads.
    """
    families: dict[str, dict] = {}
    order: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        assert line, f"blank line at {number}: an exposition has no blank lines"
        if line.startswith("# HELP "):
            _, _, rest = line.partition("# HELP ")
            name, _, help_text = rest.partition(" ")
            assert name not in families, f"duplicate HELP for {name}"
            families[name] = {"help": help_text, "type": None, "samples": []}
            order.append(name)
            continue
        if line.startswith("# TYPE "):
            _, _, rest = line.partition("# TYPE ")
            name, _, kind = rest.partition(" ")
            assert name in families, f"TYPE before HELP for {name} at line {number}"
            assert families[name]["type"] is None, f"duplicate TYPE for {name}"
            assert kind in ("gauge", "counter"), f"{name} has unknown type {kind!r}"
            families[name]["type"] = kind
            continue
        assert not line.startswith("#"), f"unknown comment line {number}: {line!r}"
        match = _SAMPLE.match(line)
        assert match, f"unparseable sample at line {number}: {line!r}"
        name = match.group("name")
        assert name in families, f"sample for undeclared family {name} at line {number}"
        labels: dict[str, str] = {}
        raw_labels = match.group("labels")
        if raw_labels:
            for label_match in _LABEL.finditer(raw_labels):
                key = label_match.group(1)
                assert key not in labels, f"duplicate label {key} on {name}"
                labels[key] = label_match.group(2)
            assert len(_LABEL.findall(raw_labels)) == len(
                [part for part in raw_labels.split(",") if part]
            ), f"unparseable label set on {name}: {raw_labels!r}"
        else:
            assert raw_labels is None, f"{name} has empty braces"
        value_text = match.group("value")
        if value_text == "NaN":
            value = float("nan")
        else:
            value = float(value_text)
        families[name]["samples"].append((labels, value))
    for name in order:
        assert families[name]["help"], f"{name} has an empty HELP line"
        assert families[name]["type"] is not None, f"{name} has no TYPE line"
        assert families[name]["samples"], f"{name} is declared but exposes no sample"
    return families


def samples_of(families: dict[str, dict], name: str) -> dict:
    """The single unlabelled sample value of `name`."""
    samples = families[name]["samples"]
    assert len(samples) == 1, f"{name}: expected one sample, got {samples}"
    labels, value = samples[0]
    assert labels == {}, f"{name} unexpectedly carries labels {labels}"
    return value


def labelled_samples(families: dict[str, dict], name: str) -> list[tuple[dict, float]]:
    return list(families[name]["samples"])


def render_peak(node) -> tuple[int, int]:
    """``(payload bytes, tracemalloc peak bytes)`` for one render."""
    gc.collect()
    tracemalloc.start()
    try:
        body = MON.render_metrics(node)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return len(body), peak


def promql_identifiers(expr: str) -> set[str]:
    """Every bare identifier in a PromQL expression (metric names and function names)."""
    without_strings = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)
    without_label_matchers = re.sub(r"\{[^{}]*\}", "", without_strings)
    # `metric[5m]` is a range selector: the duration is an argument, not an identifier.
    without_ranges = re.sub(r"\[[0-9]+[smhdwy]\]", "[]", without_label_matchers)
    return {
        token
        for token in re.findall(r"[A-Za-z_:][A-Za-z0-9_:]*", without_ranges)
        if not token.isdigit()
    }


def promql_label_matchers(expr: str) -> list[tuple[str, str, str]]:
    """``(metric, label, matched value)`` for every matcher on a metric selector."""
    found = []
    for selector in re.finditer(r"([A-Za-z_:][A-Za-z0-9_:]*)\{([^}]*)\}", expr):
        metric, body = selector.group(1), selector.group(2)
        for part in body.split(","):
            matcher = _LABEL_MATCHER.match(part)
            if matcher:
                found.append((metric, matcher.group(1), matcher.group(3)))
    return found


def dashboard_panels() -> tuple[dict, list[dict]]:
    data = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    panels = data.get("panels") or []
    assert panels, "the dashboard has no panels"
    return data, panels


def alert_rules() -> list[dict]:
    document = yaml_subset.loads(ALERTS.read_text(encoding="utf-8"))
    assert isinstance(document, dict) and document.get("groups"), "no rule groups"
    rules = []
    for group in document["groups"]:
        assert group.get("name"), "a rule group has no name"
        for rule in group.get("rules") or []:
            rules.append(rule)
    return rules


def assert_promql_references_exist(expr: str, exposed: set[str], where: str) -> None:
    """Prove one expression names only real metrics (and real labels/values)."""
    for identifier in promql_identifiers(expr):
        assert identifier in PROMQL_BUILTINS or identifier in exposed, (
            f"{where} references {identifier!r}, which is not in the node's exposition; "
            f"the exposition exposes {sorted(exposed)}"
        )
    for metric, label, value in promql_label_matchers(expr):
        if metric not in exposed:
            continue  # reported by the identifier check above
        declared = MON.declared_label_values().get(metric, {})
        if metric == "radix_node_info":
            assert label in MON.NODE_INFO_LABELS, f"{where} labels {metric} by {label!r}"
            continue
        assert label in declared, (
            f"{where} labels {metric} by {label!r}, but that metric's only declared label "
            f"is {sorted(declared)}"
        )
        assert value in declared[label], (
            f"{where} matches {metric}{{{label}={value!r}}}, but the declared values are "
            f"{declared[label]}"
        )


# =============================================================== 1. authentication/gating


def test_the_monitoring_endpoint_requires_the_bearer_token(authed):
    """Every path that serves metrics refuses an unauthenticated caller, and leaks nothing."""
    server, _node = authed
    for path in METRICS_PATHS:
        status, body, headers = rpc_support.call(server, path)
        assert status == 401, (path, status, body)
        assert body["error"]["code"] == "unauthenticated", (path, body)
        assert headers["WWW-Authenticate"].startswith("Bearer"), path
        assert "radix_" not in json.dumps(body), f"{path} leaked metrics in the refusal"

        status, body, _headers = rpc_support.call(server, path, token=rpc_support.TOKEN + "x")
        assert status == 401, (path, status, body)
        assert body["error"]["code"] == "invalid_token", (path, body)

        status, body, _headers = rpc_support.call(server, path, token="short")
        assert status == 401 and body["error"]["code"] == "invalid_token", (path, body)

        status, body, _headers = rpc_support.call(
            server, f"{path}?token={rpc_support.TOKEN}"
        )
        assert status == 400, (path, status, body)
        assert body["error"]["code"] == "token_in_url", (path, body)

        status, body, headers = rpc_support.call(server, path, token=rpc_support.TOKEN)
        assert status == 200, (path, status, body)
        assert headers["X-Radix-RPC-Version"] == str(N.RPC_VERSION), path
        assert headers["X-Request-Id"], path
        assert rpc_support.TOKEN.encode() not in body, f"{path} echoed the bearer token"


def test_the_monitoring_endpoint_is_gated_exactly_like_the_versioned_status_route(authed):
    """Same status codes, same error codes, same rate-limit headers as `/rpc/v1/status`."""
    server, _node = authed
    cases = ((None, 401), (rpc_support.TOKEN + "x", 401), (rpc_support.TOKEN, 200))
    for path in METRICS_PATHS:
        for token, expected in cases:
            status, body, headers = rpc_support.call(server, path, token=token)
            reference_status, reference_body, reference_headers = rpc_support.call(
                server, "/rpc/v1/status", token=token
            )
            assert status == reference_status == expected, (path, token, body)
            if status != 200:
                assert (
                    body["error"]["code"] == reference_body["error"]["code"]
                ), (path, token, body, reference_body)
            # Both routes consumed a rate-limit token and say so in the same headers.
            assert headers["RateLimit-Scope"] == reference_headers["RateLimit-Scope"], path
            assert headers["RateLimit-Limit"] == reference_headers["RateLimit-Limit"], path


def test_a_tokenless_node_fails_closed(open_node):
    """The monitoring route is not a loophole around an unconfigured token."""
    server, _node = open_node
    for path in METRICS_PATHS:
        status, body, _headers = rpc_support.call(server, path)
        assert status == 503, (path, status, body)
        assert body["error"]["code"] == "auth_not_configured", (path, body)
        # Exactly the same fail-closed answer as every other data route.
        reference_status, reference_body, _ = rpc_support.call(server, "/rpc/v1/status")
        assert (status, body["error"]["code"]) == (
            reference_status,
            reference_body["error"]["code"],
        )


def test_the_metrics_response_is_the_prometheus_text_format(authed):
    server, _node = authed
    status, body, headers = rpc_support.call(server, "/metrics", token=rpc_support.TOKEN)
    assert status == 200
    assert headers["Content-Type"] == MON.METRICS_CONTENT_TYPE
    text = body.decode("utf-8")
    assert text.startswith("# HELP radix_node_info ")
    assert "# TYPE radix_chain_height gauge" in text
    with pytest.raises(ValueError):
        json.loads(text)


def test_the_deprecated_alias_serves_the_same_body_and_says_deprecated(authed):
    """`/rpc/v0/metrics` is the `/api` mirror under a version name: same body, Deprecation."""
    server, _node = authed
    status, body, headers = rpc_support.call(server, "/rpc/v0/metrics", token=rpc_support.TOKEN)
    assert status == 200, body
    assert headers["Deprecation"] == "true"
    assert headers["X-Radix-RPC-Version"] == "0"
    assert headers["Link"].find('successor-version') != -1
    # Not byte-equal: the uptime/sample-age gauges move between two calls. The shape must match.
    aliased = parse_exposition(body.decode("utf-8"))
    direct = parse_exposition(exposition_of(server))
    assert set(aliased) == set(direct)
    for name in direct:
        assert len(aliased[name]["samples"]) == len(direct[name]["samples"]), name


# ============================================================ 2. the four required signals


def test_the_four_required_signals_are_present_and_come_from_the_node(authed):
    """Tip lag, peer count, mempool depth and disk pressure: present, and fed by real state."""
    server, node = authed
    node.peer_heights.note("id:test-peer", node.chain.height + 4)
    text = exposition_of(server)
    families = parse_exposition(text)

    # tip lag: local height minus best peer height (negative = behind), and the peer side.
    assert samples_of(families, "radix_chain_height") == node.chain.height
    assert samples_of(families, "radix_peer_best_height") == node.chain.height + 4
    assert samples_of(families, "radix_peer_height_samples") == 1
    assert samples_of(families, "radix_tip_lag_blocks") == -4.0
    assert samples_of(families, "radix_peer_best_height_age_seconds") >= 0

    # peer count: inbound/outbound/banned, all sourced from live node state.
    states = {labels["state"]: value for labels, value in labelled_samples(families, "radix_peers")}
    assert states == {"inbound": 0, "outbound": 0, "banned": 0}
    assert samples_of(families, "radix_peer_store_live") == 0

    # mempool depth: transactions and bytes, both directly checkable against the chain.
    assert samples_of(families, "radix_chain_mempool_transactions") == 0
    assert samples_of(families, "radix_chain_mempool_bytes") == 0
    assert samples_of(families, "radix_chain_mempool_capacity_transactions") == C.MEMPOOL_MAX
    payload = {"fee": 2, "outputs": [{"value": 5, "key": []}]}
    identifier = bytes(range(32))
    node.chain.mempool[identifier] = payload
    families = parse_exposition(exposition_of(server))
    assert samples_of(families, "radix_chain_mempool_transactions") == 1
    assert samples_of(families, "radix_chain_mempool_bytes") == len(C.canonical_payload(payload))

    # disk pressure: bytes used, free space and the store's own file size.
    for name in (
        "radix_disk_data_dir_bytes",
        "radix_disk_free_bytes",
        "radix_disk_total_bytes",
        "radix_store_chain_file_bytes",
        "radix_store_wal_bytes",
    ):
        assert samples_of(families, name) >= 0, name
    assert samples_of(families, "radix_disk_free_bytes") <= samples_of(
        families, "radix_disk_total_bytes"
    )
    assert samples_of(families, "radix_disk_sample_age_seconds") >= 0


def test_tip_lag_input_is_bounded_validated_and_expires(authed):
    """The peer-height table cannot be grown or poisoned into unbounded monitoring state."""
    server, node = authed
    table = node.peer_heights
    started = len(table)
    for index in range(1000):
        assert table.note(f"id:peer-{index}", index)
    assert len(table) == MON.PEER_HEIGHT_MAX, "the peer height table is not bounded"
    heights = {height for height, _age in table._entries.values()}
    assert max(heights) == 999, "eviction must keep the NEWEST claims"
    assert len(table) == started + MON.PEER_HEIGHT_MAX

    # Claims that must never enter the table.
    assert not table.note("id:bool", True)
    assert not table.note("id:negative", -1)
    assert not table.note("id:too-high", p2p.SYNC_MAX_HEADERS + 1)
    assert not table.note("id:not-an-int", "12")
    assert not table.note("", 12)

    # Staleness: a claim older than the window contributes nothing to "best known".
    manual = MON.PeerHeightTable(stale_after=10.0, clock=lambda: 1000.0)
    assert manual.note("id:a", 40)
    assert manual.best() == (40, 0.0, 1)
    assert manual.best(now=1020.0) == (0, 0.0, 0)

    # And the endpoint reports "no peer height known" as data, not as zero lag.
    families = parse_exposition(exposition_of(server))
    assert samples_of(families, "radix_peer_height_samples") > 0
    assert samples_of(families, "radix_tip_lag_blocks") < 0


def test_mempool_bytes_are_exact_and_cached_per_mempool_state(authed):
    """The sampled value is exact for its snapshot and does not allocate the whole pool."""
    _server, node = authed
    payloads = [
        {"fee": index + 1, "outputs": [{"value": index, "key": []}]} for index in range(5)
    ]
    identifiers = [bytes([index + 1]).ljust(32, b"\x00") for index in range(5)]
    expected = 0
    for identifier, payload in zip(identifiers, payloads):
        node.chain.mempool[identifier] = payload
        expected += len(C.canonical_payload(payload))

    sampler = node.metrics_sampler
    assert sampler.mempool_bytes(node.chain.mempool) == expected
    # Cached: the same id set returns the cached number without re-serialising.
    assert sampler.mempool_bytes(node.chain.mempool) == expected
    assert sampler._mempool_ids == tuple(identifiers)

    del node.chain.mempool[identifiers[0]]
    remaining = expected - len(C.canonical_payload(payloads[0]))
    assert sampler.mempool_bytes(node.chain.mempool) == remaining


def test_disk_pressure_is_sampled_and_reports_when_it_truncated(authed):
    _server, node = authed
    sample = node.metrics_sampler.disk(node.data_dir)
    assert sample["free_bytes"] > 0 and sample["total_bytes"] >= sample["free_bytes"]
    assert sample["data_dir_files"] >= 1
    assert sample["truncated"] == 0

    # A capped sample must say it is a lower bound instead of pretending to be complete.
    node.metrics_sampler = MON.MetricsSampler(max_disk_entries=1, disk_interval=0.0)
    families = parse_exposition(MON.render_metrics(node).decode("utf-8"))
    assert samples_of(families, "radix_disk_scan_truncated") == 1


# ================================================================= 3. bounded cardinality


def test_the_exposition_emits_exactly_the_declared_series_count(authed):
    """Worst-case series count is a number, not a hope: every family and label value is fixed."""
    _server, node = authed
    # Add cardinality pressure everywhere a naive exporter would leak it.
    for index in range(500):
        node.peer_heights.note(f"id:peer-{index}", index)
    for index in range(C.MEMPOOL_MAX):
        node.chain.mempool[bytes([index]).ljust(32, b"\x11")] = {"fee": index + 1}
    node.peers.extend(f"10.0.0.{index}:8643" for index in range(200))

    families = parse_exposition(MON.render_metrics(node).decode("utf-8"))
    for spec in MON.METRIC_SPECS:
        assert len(families[spec.name]["samples"]) == spec.series, spec.name
        assert families[spec.name]["type"] == spec.kind, spec.name
    total = sum(len(family["samples"]) for family in families.values())
    assert total == MON.total_series() == 40, (
        "the worst-case series count changed; update the documentation's stated number and "
        f"this test together (got {total})"
    )
    assert set(families) == MON.metric_names()


def test_no_metric_is_labelled_by_a_peer_or_transaction_identifier(authed):
    """The cardinality rule, enforced on the wire: only the declared label keys and values."""
    _server, node = authed
    for index in range(500):
        node.peer_heights.note(f"id:peer-{index}", index)
    families = parse_exposition(MON.render_metrics(node).decode("utf-8"))
    declared = MON.declared_label_values()
    hexish = re.compile(r"^[0-9a-fA-F]{16,}$")
    for name, family in families.items():
        for labels, _value in family["samples"]:
            if name == "radix_node_info":
                assert set(labels) == set(MON.NODE_INFO_LABELS), labels
                assert labels["version"] == __version__
                assert labels["backend"] in ("python", "rust")
                assert labels["p2p_protocol"] == str(p2p.PROTOCOL_VERSION)
                continue
            assert set(labels) == set(declared.get(name, {})), (name, labels)
            for key, value in labels.items():
                assert value in declared[name][key], (name, key, value)
                assert not hexish.match(value), f"{name}{{{key}={value!r}}} looks like an id"


# ============================================================== 4. cost, measured not assumed


def test_the_warm_endpoint_is_cheap(authed):
    """Response time over real HTTP and allocation per render, both bounded.

    The numbers are deliberately generous for a shared CI runner (the whole point is to
    catch a per-call chain walk or a per-call serialisation, which are milliseconds-to-
    seconds regressions, not to pin a microsecond). The published measurement is in
    `docs/O-4-MONITORING.md`; `experiments/o4_metrics_cost.py` produces it.
    """
    server, node = authed
    # The SHIPPED budgets are 20 burst / 120 per minute per token; this measurement makes
    # 23 requests in a second, so raise the budgets for the measurement only. The auth path
    # and its order are unchanged -- only the numbers are, and the test says so.
    server.rpc_limits = N.RpcRateLimits(10_000, 10_000, 10_000, 10_000)
    for _ in range(3):  # warm the sampler caches and the keep-alive path
        assert rpc_support.call(server, "/metrics", token=rpc_support.TOKEN)[0] == 200
    times = []
    for _ in range(20):
        started = time.perf_counter()
        status, _body, _headers = rpc_support.call(server, "/metrics", token=rpc_support.TOKEN)
        times.append(time.perf_counter() - started)
        assert status == 200
    times.sort()
    median = times[len(times) // 2]
    p95 = times[int(len(times) * 0.95) - 1]
    assert median < 0.050, f"median metrics response was {median * 1000:.1f} ms"
    assert p95 < 0.150, f"p95 metrics response was {p95 * 1000:.1f} ms"

    body_bytes, warm_peak = render_peak(node)
    assert body_bytes > 1000, "the exposition is suspiciously small"
    assert warm_peak < 512 * 1024, (
        f"a warm render allocated {warm_peak / 1024:.1f} KiB; the endpoint must not build a "
        "large object per call"
    )


def test_the_endpoint_does_not_walk_the_chain(authed):
    """Height 1 vs height 5,001: the render's allocation and time must not grow with the chain.

    The fake blocks are enough for this measurement because the exposition reads only the
    maintained counters and the tip's timestamp from the chain -- if it ever started walking
    blocks, this test would see the cost move.
    """
    _server, node = authed
    _bytes, small_peak = render_peak(node)
    small_time = time.perf_counter()
    for _ in range(20):
        MON.render_metrics(node)
    small_elapsed = time.perf_counter() - small_time

    node.chain.blocks.extend(rpc_support.FakeBlock(height) for height in range(1, 5001))
    _bytes, large_peak = render_peak(node)
    large_families = parse_exposition(MON.render_metrics(node).decode("utf-8"))
    large_time = time.perf_counter()
    for _ in range(20):
        MON.render_metrics(node)
    large_elapsed = time.perf_counter() - large_time

    assert samples_of(large_families, "radix_chain_height") == 5000
    # Same order of magnitude, not O(chain): the threshold is generous but a walk of 5,000
    # blocks per render would be far larger than this on any interpreter.
    assert large_peak < small_peak + 256 * 1024, (
        f"render allocation grew from {small_peak} to {large_peak} bytes with chain length"
    )
    assert large_elapsed < small_elapsed * 10 + 0.5, (
        f"render time grew from {small_elapsed * 1000:.1f} ms to "
        f"{large_elapsed * 1000:.1f} ms for 5,000 blocks"
    )


def test_a_cold_render_of_a_large_mempool_stays_bounded(authed):
    """Cold mempool sampling allocates the largest transaction, not the whole mempool.

    A 64 x ~100 KB mempool is ~6.4 MB of canonical JSON. The sampler serialises one
    transaction at a time and adds only its length, so the peak must stay near one
    transaction; a `sum(len(canonical_payload(p)) for p in mempool)` that built a list, or a
    whole-mempool `json.dumps`, would allocate the total.
    """
    _server, node = authed
    payload = {"fee": 1, "outputs": [{"value": 1, "key": []}], "proof": "a" * 100_000}
    identifier = bytes([1]).ljust(32, b"\x00")
    for index in range(C.MEMPOOL_MAX):
        node.chain.mempool[bytes([index + 1]).ljust(32, b"\x00")] = payload
    total = C.MEMPOOL_MAX * len(C.canonical_payload(payload))
    assert total > 6_000_000, "the synthetic mempool is not big enough to prove the bound"

    _body_bytes, cold_peak = render_peak(node)
    _body_bytes, warm_peak = render_peak(node)
    assert (
        node.metrics_sampler.mempool_bytes(node.chain.mempool) == total
    ), "the mempool byte metric must stay exact"
    assert cold_peak < total // 2, (
        f"a cold render allocated {cold_peak / 1024:.1f} KiB for a {total / 1024:.1f} KiB "
        "mempool; the sampler must not hold the whole serialisation"
    )
    assert warm_peak < 512 * 1024, f"a warm render allocated {warm_peak / 1024:.1f} KiB"


# ==================================================== 5. deliverables reference real metrics


def test_the_alert_rules_are_loadable_and_well_formed():
    """Structure, thresholds and runbook links of every rule in `deploy/alerts.yml`."""
    rules = alert_rules()
    names = set()
    for rule in rules:
        assert rule.get("alert"), f"a rule has no alert name: {rule}"
        assert rule["alert"] not in names, f"duplicate alert {rule['alert']}"
        names.add(rule["alert"])
        assert isinstance(rule.get("expr"), str) and rule["expr"].strip(), rule["alert"]
        assert re.match(r"^\d+[smhd]$", str(rule.get("for", ""))), rule["alert"]
        assert rule.get("labels", {}).get("severity") in ("warning", "critical"), rule["alert"]
        annotations = rule.get("annotations") or {}
        assert annotations.get("summary"), rule["alert"]
        assert annotations.get("description"), rule["alert"]
        runbook = annotations.get("runbook", "")
        assert re.match(r"^docs/RUNBOOKS\.md#[a-z0-9-]+$", runbook), (rule["alert"], runbook)
        # A stated threshold: every expression must compare against a number.
        assert re.search(r"[<>]=?\s*\d|==\s*\d", rule["expr"]), (
            f"{rule['alert']} states no numeric threshold: {rule['expr']}"
        )
    assert {
        "RadixTipLag",
        "RadixNoPeers",
        "RadixMempoolSaturated",
        "RadixDiskLow",
        "RadixNotSyncing",
    } <= names, f"the required signals are not all alerted on: {sorted(names)}"

    # Every runbook anchor must exist in the document, so the alert points at a procedure.
    document = RUNBOOKS.read_text(encoding="utf-8")
    for rule in rules:
        anchor = rule["annotations"]["runbook"].split("#", 1)[1]
        assert f'id="{anchor}"' in document, (
            f"{rule['alert']} points at docs/RUNBOOKS.md#{anchor}, which does not exist"
        )

    # Local cross-check with a real YAML parser, when one is installed (CI has no PyYAML;
    # tests/yaml_subset.py is the stdlib-only gate).
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover - CI
        return
    real = yaml.safe_load(ALERTS.read_text(encoding="utf-8"))
    assert real == yaml_subset.loads(ALERTS.read_text(encoding="utf-8"))


def test_the_alert_rules_reference_only_metrics_the_node_exposes(authed):
    """Every metric name in every alert expression must appear in the live exposition."""
    server, _node = authed
    families = parse_exposition(exposition_of(server))
    exposed = set(families)
    for rule in alert_rules():
        assert_promql_references_exist(rule["expr"], exposed, f"alert {rule['alert']}")
        # A label matcher must also use a label the metric declares with that value.
        for metric, label, value in promql_label_matchers(rule["expr"]):
            if metric not in exposed:
                continue
            samples = families[metric]["samples"]
            keys = {key for labels, _value in samples for key in labels}
            if metric != "radix_node_info":
                assert label in keys or metric in MON.declared_label_values(), (
                    f"alert {rule['alert']} labels {metric} by {label!r}, which it does not "
                    f"expose (it exposes {sorted(keys)})"
                )


def test_the_dashboard_loads_and_references_only_metrics_the_node_exposes(authed):
    """The dashboard is not decoration: parse it, then prove every query names a real metric."""
    server, _node = authed
    families = parse_exposition(exposition_of(server))
    exposed = set(families)
    data, panels = dashboard_panels()
    assert data.get("title"), "the dashboard has no title"
    assert data.get("schemaVersion"), "the dashboard has no schemaVersion"
    assert data.get("templating", {}).get("list"), "the dashboard has no Prometheus template"
    identifiers = [panel.get("id") for panel in panels]
    assert len(identifiers) == len(set(identifiers)), "duplicate panel ids"
    assert len(panels) >= 10, "the dashboard is missing panels for the required signals"

    titles = " ".join(panel.get("title", "") for panel in panels).lower()
    for signal in ("tip lag", "peer", "mempool", "disk"):
        assert signal in titles, f"the dashboard has no panel for {signal!r}"

    for panel in panels:
        targets = panel.get("targets") or []
        assert targets, f"panel {panel.get('title')!r} has no query"
        for target in targets:
            expr = target.get("expr")
            assert isinstance(expr, str) and expr.strip(), panel.get("title")
            assert_promql_references_exist(expr, exposed, f"dashboard panel {panel.get('title')!r}")

    # Instance-independent sanity: the dashboard must ask for a rate rather than raw
    # counters in at least one panel, or it shows a monotonically rising line that is noise.
    exprs = [target["expr"] for panel in panels for target in panel.get("targets") or []]
    assert any("rate(" in expr for expr in exprs), "no panel converts a counter with rate()"


def test_the_deployment_configuration_is_loadable():
    """Prometheus and Promtail configs parse and name the node's real paths and auth mode."""
    prometheus = yaml_subset.loads(PROMETHEUS.read_text(encoding="utf-8"))
    assert prometheus["rule_files"], "prometheus.yml names no rule files"
    assert any(str(path).endswith("alerts.yml") for path in prometheus["rule_files"])
    scrape = prometheus["scrape_configs"][0]
    assert scrape["metrics_path"] in ("/metrics", "/rpc/v1/metrics")
    authorization = scrape["authorization"]
    assert authorization["type"] == "Bearer"
    assert authorization.get("credentials_file"), (
        "the scrape config must read the token from a file, not inline it"
    )
    assert scrape["static_configs"][0]["targets"]

    promtail = yaml_subset.loads(PROMTAIL.read_text(encoding="utf-8"))
    assert promtail["clients"], "promtail.yml has no Loki client"
    log_scrape = promtail["scrape_configs"][0]
    path_label = log_scrape["static_configs"][0]["labels"]["__path__"]
    assert str(path_label).endswith("node.log"), "promtail must ship node.log"
    stages = log_scrape["pipeline_stages"]
    assert any("json" in stage for stage in stages), "the JSONL log must be parsed"
    assert any("timestamp" in stage for stage in stages), "the log's ts must set the timestamp"

    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover - CI
        return
    assert yaml.safe_load(PROMETHEUS.read_text(encoding="utf-8")) == prometheus
    assert yaml.safe_load(PROMTAIL.read_text(encoding="utf-8")) == promtail


def test_the_log_level_and_fields_are_documented_and_enforced(tmp_path):
    """The log contract shipping depends on: `ts`, `event`, `level`, and a working level filter."""
    logger = Log(tmp_path / "node.log", level="warn", stream=open(tmp_path / "stderr.log", "w"))
    try:
        logger.event("test.debug", level="debug", field=1)
        logger.event("test.info", level="info", field=2)
        logger.event("test.warn", level="warn", field=3)
        logger.event("test.error", level="error", field=4)
    finally:
        logger.stream.close()
    records = [
        json.loads(line)
        for line in (tmp_path / "node.log").read_text(encoding="utf-8").splitlines()
    ]
    assert [record["event"] for record in records] == ["test.warn", "test.error"]
    for record in records:
        assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$", record["ts"]), record
        assert record["level"] in ("warn", "error"), record
        assert "field" in record, record

    document = MONITORING_DOC.read_text(encoding="utf-8")
    for required in ("ts", "event", "level", "log_level", "node.log"):
        assert required in document, f"docs/O-4-MONITORING.md does not document {required!r}"
    assert "deploy/promtail.yml" in document, "the log shipper is not documented"


def test_the_documentation_matches_the_metric_set():
    """The doc lists every metric the endpoint exposes, and the stated series bound is real."""
    document = MONITORING_DOC.read_text(encoding="utf-8")
    for spec in MON.METRIC_SPECS:
        assert spec.name in document, f"docs/O-4-MONITORING.md does not list {spec.name}"
    assert str(MON.total_series()) in document, (
        f"the doc does not state the {MON.total_series()}-series worst case"
    )
    contract = RPC_DOC.read_text(encoding="utf-8")
    assert "`/rpc/v1/metrics`" in contract, "docs/RPC.md does not document the metrics route"
    reference = API_REFERENCE.read_text(encoding="utf-8")
    assert "`/rpc/v1/metrics`" in reference, "docs/API-REFERENCE.md does not document the route"
    assert "`/api/metrics`" in reference and "`/metrics`" in reference
    cli = CLI_DOC.read_text(encoding="utf-8")
    assert "`/metrics`" in cli and "`/api/metrics`" in cli


def test_the_metrics_route_is_in_the_versioned_contract(authed):
    """The endpoint is discoverable from the contract, authenticated, and not paginated."""
    server, _node = authed
    status, body, _headers = rpc_support.call(server, "/rpc/v1")
    assert status == 200
    routes = {entry["path"]: entry for entry in body["routes"]}
    assert "/rpc/v1/metrics" in routes, "the descriptor does not list the metrics route"
    entry = routes["/rpc/v1/metrics"]
    assert entry["methods"] == ["GET"]
    assert entry["auth"] is True, "monitoring data must not be a public route"
    assert entry["paginated"] is False
    assert entry["purpose"] == N.RPC_V1_ROUTES["/metrics"]["purpose"]
    assert "/rpc/v1/metrics" in body["auth"]["required"]
