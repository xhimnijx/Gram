"""F-4: the latency and mempool targets, and the committed evidence for their verdicts.

PLAN F-4's gap was that **no propagation latency or throughput target existed anywhere**: N-5
reported 469 ms and there was nothing to judge it against. `docs/LATENCY.md` now states and
derives the three targets, and `experiments/f4_latency.py` measures them with real proofs, real
blocks and real loopback listeners.

These tests do not re-run the heavy measurement (minutes of proofs and a 50-node network, and a
full-block propagation trial is ~5 minutes by itself). They pin the three things that would
otherwise rot silently:

1. **the targets are derived from the chain's own constants** -- `TARGET_INTERVAL`,
   `MAX_BLOCK_BYTES`, `MEMPOOL_MAX` and the measured wire size -- and not chosen after the fact
   to match the measurement;
2. **the committed result files still support every MET/MISSED verdict** in the document. If
   someone re-runs the experiment and a verdict flips, this test fails until the document is
   updated in the same change -- which is the only way a target stays honest across retunes;
3. **the document states the machine, the topology and the targets**, and names the evidence it
   is based on, so a reader cannot mistake a laptop's measurement for a testnet's.

To re-measure, run the commands in `docs/LATENCY.md` §9. The result files are committed because
a target with no reproducible evidence is a claim, not a measurement.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from radix_testnet import chain as C

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "experiments" / "f4-results"
DOC = ROOT / "docs" / "LATENCY.md"


#: Every number in docs/LATENCY.md comes from one of these files.
RESULT_FILES = (
    "components",
    "mempool",
    "propagation_line_10",
    "propagation_line_50",
    "propagation_star_50",
    "propagation_tree_50",
)


def load(name: str) -> dict:
    path = RESULTS / f"{name}.json"
    assert path.exists(), (
        f"{path} is missing. The F-4 evidence is committed with the document; if it was "
        f"deliberately removed, re-run experiments/f4_latency.py and commit the results."
    )
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- the derivation
def test_the_targets_are_derived_from_the_chain_parameters_not_chosen_after_the_measurement():
    """The numbers in the document follow from constants the chain already owns.

    T-1's 6 s is 5 % of `TARGET_INTERVAL` through the stale-block formula; T-2's 0.667 tx/s is
    `max(MEMPOOL_MAX / TARGET_INTERVAL, block_equivalent / 10 % of TARGET_INTERVAL)`; T-3's 12 s
    is 10 % of the interval. If any chain constant moves, these tests force the document's
    targets to be re-derived rather than quietly keeping the old numbers.
    """
    assert C.TARGET_INTERVAL == 120
    assert C.MAX_BLOCK_BYTES == 1_000_000
    assert C.MEMPOOL_MAX == 64

    # T-1: a block that is still propagating for tau seconds wastes ~tau/T of the hashrate to
    # stale races (1 - exp(-tau/T) ~ tau/T). 5 % waste gives tau = -T ln(0.95) = 6.16 s.
    target_ms = 0.05 * C.TARGET_INTERVAL * 1000
    assert round(target_ms) == 6000
    assert -C.TARGET_INTERVAL * __import__("math").log(0.95) > 6.0  # 6.16 s; 6 s is not generous

    # The line is the worst shape: 49 edges, serialised by the shipped relay, so the per-hop
    # budget is 6000/49.
    assert round(target_ms / 49, 1) == 122.4

    # T-2: the stricter of a block-equivalent batch in 10 % of the interval and a full mempool
    # resync in one interval.
    batch_rate = 8 / (0.10 * C.TARGET_INTERVAL)
    resync_rate = C.MEMPOOL_MAX / C.TARGET_INTERVAL
    assert round(max(batch_rate, resync_rate), 3) == 0.667
    assert batch_rate > resync_rate  # 0.667 beats 0.533, so the document uses the stricter one

    # T-3: 10 % of the interval.
    assert 0.10 * C.TARGET_INTERVAL == 12.0

    # The measured wire size is what makes "8 transactions per block" a fact rather than an
    # assumption: MAX_TRANSACTIONS (256) never binds, MAX_BLOCK_BYTES does.
    components = load("components")
    one_tx_block = components["block_sizes"]["one_tx_block_byte_size"]
    assert C.MAX_TRANSACTIONS == 256
    assert C.MAX_BLOCK_BYTES // one_tx_block == 8
    assert components["derived"]["transactions_per_max_block_at_measured_wire_size"] == 8
    assert components["derived"]["design_throughput_tx_per_s_current_wire"] == pytest.approx(
        round(8 / C.TARGET_INTERVAL, 4)
    )
    assert components["derived"]["per_hop_budget_ms_for_6s_over_49_edges"] == 122.4


# ------------------------------------------------------------------------------ the evidence
def test_the_committed_measurements_support_every_verdict_in_the_document():
    """Each row of the verdict table, checked against the raw result files.

    This is the guard against the thing this project has been burnt by before: defining the
    target after the measurement. The document says MISSED; if a re-measurement says otherwise,
    these assertions fail and the document must be rewritten in the same change.
    """
    line50 = load("propagation_line_50")
    line10 = load("propagation_line_10")
    components = load("components")
    mempool = load("mempool")
    star50 = load("propagation_star_50")

    # The relay is exactly-once and convergent in every trial: the measurement is of a working
    # network, not of a broken one.
    for result in (line50, line10, star50):
        for bucket in ("empty", "one_tx", "full"):
            for trial in result[bucket]:
                assert trial["all_nodes_same_tip"] is True, (result["topology"], bucket)
                assert all(
                    count == 1 for count in trial["receiver_append_counts"].values()
                ), (result["topology"], bucket, trial["receiver_append_counts"])

    budget_ms = 6000
    per_hop_budget_ms = 122.4

    # T-1: empty blocks meet even the 1 % stretch; one-spend and full blocks miss.
    assert all(t["last_arrival_ms"] < 1200 for t in line50["empty"]), [
        t["last_arrival_ms"] for t in line50["empty"]
    ]
    assert all(t["last_arrival_ms"] > budget_ms for t in line50["one_tx"])
    assert all(t["per_hop_append_ms"]["p50"] > per_hop_budget_ms for t in line50["one_tx"])
    assert line50["full"][0]["last_arrival_ms"] > 2 * C.TARGET_INTERVAL * 1000
    assert line50["full"][0]["per_hop_append_ms"]["p50"] > 4 * line50["one_tx"][0][
        "per_hop_append_ms"
    ]["p50"], "the full block must be roughly linear in proof count"

    # The announcing node's call can return before the flood has finished: the shipped
    # GOSSIP_VERIFY_TIMEOUT is 120 s and the full-block call hit it while the block kept moving.
    assert "timed out" in str(list(line50["full"][0]["broadcast_result"].values())[0])
    assert line50["full"][0]["broadcast_call_ms"] < line50["full"][0]["last_arrival_ms"]

    # The line scales with its edge count: 49 edges is ~49/9 of 9 edges. This is what makes the
    # 50-node figure a mechanism rather than a coincidence.
    ratio = line50["topology_edges"] / line10["topology_edges"]
    measured_ratio = line50["one_tx"][0]["last_arrival_ms"] / line10["one_tx"][0]["last_arrival_ms"]
    assert abs(measured_ratio - ratio) < 0.25 * ratio, (ratio, measured_ratio)

    # Topology does not rescue a block with a spend: the 50-node star is no faster than the line.
    assert star50["one_tx"], "the star one-spend trial is part of the evidence"
    assert star50["one_tx"][0]["last_arrival_ms"] > budget_ms

    # T-2: the owner path meets the target; the peer paths miss it; the shipped sync call does
    # not even fetch the whole batch.
    assert mempool["owner_path"]["tx_per_s"] >= 0.667
    assert mempool["peer_relay"]["sustained_tx_per_s_8_txs"] < 0.667
    assert mempool["peer_relay"]["first_batch_admitted"] < 8
    assert mempool["mempool_sync"]["first_call_fetched"] < 8
    assert mempool["mempool_sync"]["sustained_tx_per_s"] < 0.667
    assert mempool["python_backend"]["tx_per_s"] < 0.667

    # The bottleneck is the block path, not the verifier alone: the real append is far above the
    # per-hop budget, and the Python verifier cannot sustain the T-2 rate (one transaction takes
    # 11.9 s, so a node on it could not follow the chain at the chain's own block rate).
    assert components["append_ms"]["one_tx_real_verifier"]["p50"] > per_hop_budget_ms
    assert 1000 / components["python_backend_submit_ms"] < 0.667
    assert components["append_ms"]["one_tx_verification_share_ms"] < components["append_ms"][
        "one_tx_real_verifier"
    ]["p50"], "the Rust verifier is a minority of the per-hop cost; if that changes, re-derive"


def test_every_result_file_records_the_machine_and_the_code_it_measured():
    """A target measured on a laptop is a laptop's target: the provenance is part of the result."""
    for name in RESULT_FILES:
        result = load(name)
        machine = result["machine"]
        assert machine["cpu"].startswith("AMD Ryzen 5 5500GT"), name
        assert machine["python"], name
        assert machine["os"], name
        assert machine["rust_backend"]["available"] is True, name
        assert machine["modules"]["radix_testnet/chain.py"], name
        assert machine["modules"]["radix_testnet/node.py"], name
        if name != "components":  # the quiet components run is the low-water mark
            assert "cpu_utilisation_sample_percent" in machine, name


# -------------------------------------------------------------------------------- the doc
def test_the_document_states_the_targets_verdicts_machine_and_evidence():
    """A reader must be able to tell what was measured, where, and against what."""
    assert DOC.exists(), "docs/LATENCY.md is the F-4 deliverable"
    text = DOC.read_text(encoding="utf-8")
    for required in (
        "T-1",
        "T-2",
        "T-3",
        "6 s",
        "0.667 tx/s",
        "12 s",
        "MISSED",
        "MET",
        "AMD Ryzen 5 5500GT",
        "loopback",
        "experiments/f4_latency.py",
        "122.4",
    ):
        assert required in text, f"docs/LATENCY.md does not state {required!r}"
    for name in RESULT_FILES:
        assert f"{name}.json" in text or f"f4-results/{name}" in text, name
    for stale in ("TODO", "PLACEHOLDER", "TBD"):
        assert stale not in text, f"docs/LATENCY.md still contains {stale!r}"
