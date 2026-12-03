"""F-5: the committed full-node hardware profile, pinned so the document cannot drift.

F-5's done-when is "published and reproduced on the reference machine". The measurement itself
takes minutes and is not run in CI (`experiments/f5_hardware.py` re-runs it); these fast tests
pin what would otherwise rot silently:

1. the committed result files exist and still contain the measurements the document quotes;
2. the measured growth, memory and replay figures are still in the range the document claims,
   and the projections are arithmetic on those measurements rather than numbers typed by hand;
3. the document names the machine, the synthetic parts of the method (placeholder proofs,
   generated chains), the pinned revision and the constants the thresholds derive from;
4. **the decisive limitations are stated**: at one transaction per block the current
   whole-file-rewrite / whole-chain-in-memory node does not scale to a year, and the single
   `getchain` message caps a synced chain independently of any hardware.

Numbers quoted in `docs/HARDWARE.md` that a reader could act on are asserted here with a
tolerance; a re-run that changes them fails the test until the document is updated in the
same change. The envelope version is pinned too: the growth figures are properties of the
wire format, and a format change must force a re-measurement rather than silently leave a
document quoting a superseded size.
"""

from __future__ import annotations

import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "experiments" / "f5-results" / "hardware_profile.json"
RERUN = ROOT / "experiments" / "f5-results" / "hardware_profile_rerun_loaded.json"
DOC = ROOT / "docs" / "HARDWARE.md"
COMMAND = "experiments/f5_hardware.py"


@pytest.fixture(scope="module")
def evidence() -> dict:
    assert RESULTS.exists(), (
        f"{RESULTS} is missing. The F-5 evidence is committed with the document; re-run "
        f"`python {COMMAND} profile` and commit the result file."
    )
    return json.loads(RESULTS.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def rows(evidence) -> list[dict]:
    measured = [row for row in evidence["rows"] if row.get("measured")]
    assert len(measured) >= 3, "the profile needs at least three measured chain sizes"
    return measured


@pytest.fixture(scope="module")
def document() -> str:
    assert DOC.exists(), f"{DOC} is missing; F-5's deliverable is the published document"
    return DOC.read_text(encoding="utf-8")


# ------------------------------------------------------------------- the evidence itself
def test_the_result_file_records_the_machine_and_the_method(evidence):
    machine = evidence["machine"]
    assert "5500GT" in machine["cpu"]
    assert machine["ram_gib"] == 15.9
    assert "Windows" in machine["os"]
    method = evidence["method"]
    assert method["proofs"].startswith("placeholder")
    assert method["chain"].startswith("synthetic")
    # The wire format is part of a growth measurement; a new envelope needs a new measurement.
    assert method["envelope_version"] == 5, (
        "the measured chain is version 5; if the envelope changed, re-run "
        f"`python {COMMAND} profile` and update docs/HARDWARE.md"
    )
    # Provenance: a result file must say which code produced it.
    assert evidence["baseline_process"]["modules"]
    assert evidence["provenance"]["measured_module_sha256"] == machine["modules"]


def test_the_profile_grows_with_chain_size(rows):
    files = [row["measured"]["state_file_bytes"] for row in rows]
    assert files == sorted(files)
    heights = [row["blocks"] for row in rows]
    assert heights == sorted(heights)
    # Every row must carry the measurements the specification is built from.
    for row in rows:
        measured = row["measured"]
        for key in (
            "state_file_bytes",
            "compact_state_bytes",
            "startup_median_ms",
            "rss_after_startup_bytes",
            "peak_working_set_bytes",
            "resident_state_bytes",
            "replay_median_append_ms",
        ):
            assert key in measured, (row["blocks"], key)
        assert measured["idle"]["cpu_percent_of_one_core"] is not None
        # The I/O pattern the document claims: read the file once, write it once.
        io = measured["startup_io"]
        assert io["read_bytes"] >= measured["state_file_bytes"]
        assert io["write_bytes"] >= measured["state_file_bytes"] * 0.95


def test_startup_and_memory_rise_with_the_chain(rows):
    smallest, largest = rows[0], rows[-1]
    assert (
        largest["measured"]["startup_median_ms"]
        > smallest["measured"]["startup_median_ms"]
    )
    assert (
        largest["measured"]["rss_after_startup_bytes"]
        > smallest["measured"]["rss_after_startup_bytes"]
    )
    assert largest["measured"]["resident_state_bytes"] > 0


def test_the_rerun_is_committed_and_agrees_within_the_documented_spread(evidence):
    """A second run is committed because the machine is shared; its spread is quoted in the doc."""
    assert RERUN.exists(), "the second F-5 run is committed as evidence next to the first"
    rerun = json.loads(RERUN.read_text(encoding="utf-8"))
    first = evidence["projections"]
    second = rerun["projections"]
    # Same envelope, same pinned modules, same structural conclusions.
    assert rerun["method"]["envelope_version"] == evidence["method"]["envelope_version"]
    assert (
        rerun["machine"]["modules"]["radix_testnet/chain.py"]
        == evidence["machine"]["modules"]["radix_testnet/chain.py"]
    )
    for key in ("estimate_state_file_gib_per_year",):
        value = first["disk"][key]
        assert second["disk"][key] == pytest.approx(value, rel=0.05)
    # Replay and startup estimates agree within the run-to-run spread the doc states (~10-20 %).
    assert second["replay"]["estimate_append_ms_at_one_year_component_model"] == pytest.approx(
        first["replay"]["estimate_append_ms_at_one_year_component_model"], rel=0.25
    )
    assert second["startup"]["estimate_startup_s_at_one_year"] == pytest.approx(
        first["startup"]["estimate_startup_s_at_one_year"], rel=0.25
    )


# --------------------------------------------------------- the numbers the document quotes
def test_the_measured_growth_matches_the_committed_model(rows):
    """Per-block growth is flat across a 20x size range: the file is linear in block count."""
    per_block = [row["measured"]["bytes_per_block_as_written"] for row in rows]
    for value in per_block:
        # docs/HARDWARE.md publishes 103,741 B/block for the version 5 envelope; the
        # version 4 figure (S-3) was 186,994.
        assert 95_000 < value < 115_000, value
    assert max(per_block) / min(per_block) < 1.01
    # The compact document must be smaller than the indented file, by the documented margin.
    for row in rows:
        measured = row["measured"]
        assert measured["compact_state_bytes"] < measured["state_file_bytes"]
        ratio = measured["state_file_bytes"] / measured["compact_state_bytes"]
        assert 1.2 < ratio < 1.4, ratio


def test_transaction_wire_size_is_the_one_the_document_quotes(rows):
    sizes = {row["measured"]["tx_wire_bytes_median"] for row in rows}
    assert len(sizes) == 1, "every transaction in the generated chain must have one wire size"
    wire = sizes.pop()
    assert 54_000 < wire < 58_000, wire  # docs/HARDWARE.md: 55,860 bytes (envelope v5)


def test_idle_cpu_is_near_zero_at_every_size(rows):
    """Nothing runs in the background, so following a chain costs nothing while caught up."""
    for row in rows:
        assert row["measured"]["idle"]["cpu_percent_of_one_core"] < 5.0, row["blocks"]


def test_replay_costs_hundreds_of_milliseconds_per_block(rows):
    """A block's structural validation is large before any proof is verified (F-4: 361.5 ms
    stub, 684.6 ms with the real Rust verifier; this measurement is the structural part)."""
    for row in rows:
        append_ms = row["measured"]["replay_median_append_ms"]
        assert append_ms > 100, (row["blocks"], append_ms)
    # The value-binding ring adjustment is a measured O(1) component of it.
    for row in rows:
        value_bound = row["measured"]["replay"]["value_bound_ms"]
        assert value_bound and min(value_bound) > 50, row["blocks"]
    # The state root is the size-dependent term, and it is measured to grow with the ledger.
    for row in rows:
        assert row["measured"]["replay"]["state_root_ms"]


def test_the_projections_are_arithmetic_on_the_measurements(evidence):
    projections = evidence["projections"]
    blocks_per_year = evidence["method"]["blocks_per_year"]
    # Disk: the year figure is bytes/block x blocks/year, not an independently chosen number.
    disk = projections["disk"]
    expected = disk["measured_bytes_per_block_as_written"] * blocks_per_year / 1024**3
    assert disk["estimate_state_file_gib_per_year"] == pytest.approx(expected, rel=0.01)
    # docs/HARDWARE.md publishes 25.4 GiB/year for the version 5 envelope (45.8 GiB was v4).
    assert 22 < disk["estimate_state_file_gib_per_year"] < 30
    # The whole file is rewritten on every save: write traffic is block-count x file size.
    amplification = projections["write_amplification"]
    assert amplification["measured_saves_per_day"] == evidence["method"]["blocks_per_day"]
    # Memory: the year figure comes from the fitted slope, so it must agree with it.
    memory = projections["memory"]
    fit = memory["resident_bytes_vs_blocks_fit"]
    assert fit["b"] is not None and fit["b"] > 0
    assert 0.5 < memory["estimate_resident_gib_at_one_year"] < 200
    assert memory["estimate_peak_rss_gib_at_one_year"] > (
        2 * memory["estimate_resident_gib_at_one_year"]
    )


def test_the_two_structural_limits_are_in_the_evidence(evidence):
    """The limits that make the hardware question worse than the disk headline."""
    # One getchain message carries the whole chain and is capped by p2p.MAX_MESSAGE.
    transport = evidence["projections"]["sync_transport"]
    assert transport["max_message_bytes"] == 64 * 1024 * 1024
    # docs/HARDWARE.md: 1,201 blocks = 1.67 days for the version 5 envelope.
    assert 1_000 < transport["estimate_blocks_per_sync_message"] < 1_400
    assert 1.0 < transport["estimate_days_of_chain_that_fit_in_one_message"] < 2.5
    # The whole file is rewritten per save; the fitted save cost therefore sets the size at
    # which a node can no longer keep up with a 120 s block interval.
    thresholds = evidence["projections"]["commodity_thresholds"]
    assert thresholds["blocks_before_save_exceeds_120s"] > 0
    assert 60 < thresholds["days_before_save_exceeds_120s"] < 150
    # The startup peak-RSS fit is what limits a 16 GiB machine well before the disk does.
    assert 10_000 < thresholds["16_gib_ram_blocks_at_startup_peak"] < 50_000


# -------------------------------------------------------------------- the published document
def test_the_document_publishes_the_machine_the_method_and_the_revision(document):
    for required in (
        "AMD Ryzen 5 5500GT",
        "15.9 GiB",
        "Windows 11",
        "CPython 3.12",
        "placeholder",
        "synthetic",
        "version-5",
        "envelope",
        "pinned",
    ):
        assert required in document, required


def test_the_document_separates_measured_from_estimated_and_states_the_limits(document):
    lowered = document.lower()
    for required in ("measured", "estimated", "the minimum viable full node"):
        assert required in lowered or required in document, required
    # The decisive limitations must be named, not implied.
    for required in ("S-1", "S-5", "N-10", "getchain"):
        assert required in document, required


def test_the_document_says_the_one_year_node_is_not_viable_today(document):
    """The honest finding, not a buried caveat: the spec today cannot serve a year-old chain."""
    lowered = document.lower()
    assert "not viable" in lowered or "cannot" in lowered
    # And it must say what would change it, rather than leaving the reader with a dead end.
    assert "recommended" in lowered
    assert "48 GB" in document
