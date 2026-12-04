"""Tests for the experimental V2 conservation/mint rules (`radix_testnet/v2_conservation.py`).

These are arithmetic tests over the shipped constants and the V2 spec; they are not consensus
tests, and the module is not wired anywhere.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import chain as C
from radix_testnet import units
from radix_testnet import v2_conservation as V2

REPO = pathlib.Path(__file__).resolve().parent.parent


def test_block_reward_identity_across_the_schedule():
    at_zero = V2.block_reward_v2(0)
    assert at_zero.emission == C.INITIAL_REWARD_ATOMS
    assert at_zero.treasury == C.INITIAL_REWARD_ATOMS // 10
    assert at_zero.miner == at_zero.emission - at_zero.treasury
    assert at_zero.miner + at_zero.treasury == at_zero.created

    decay_end = V2.block_reward_v2(C.DECAY_BLOCKS)
    assert decay_end.emission == C.TAIL_REWARD_ATOMS
    assert decay_end.treasury == C.TAIL_REWARD_ATOMS // 10

    tail_end = V2.block_reward_v2(C.TAIL_END_BLOCKS)
    assert tail_end.emission == 0
    assert tail_end.miner == 0 and tail_end.treasury == 0


def test_fees_go_to_the_miner_and_never_to_the_treasury():
    without = V2.block_reward_v2(10)
    with_fees = V2.block_reward_v2(10, fees=123)
    assert with_fees.miner == without.miner + 123
    assert with_fees.treasury == without.treasury
    assert with_fees.created == without.created + 123


def test_block_reward_rejects_negative_inputs():
    with pytest.raises(V2.ConservationError):
        V2.block_reward_v2(-1)
    with pytest.raises(V2.ConservationError):
        V2.block_reward_v2(1, fees=-1)


def test_conservation_residual_and_predicate():
    assert V2.conservation_residual(1000, 100, 950, 50) == 0
    assert V2.conservation_holds(1000, 100, 950, 50) is True
    assert V2.conservation_residual(1001, 100, 950, 50) == 1
    assert V2.conservation_holds(1001, 100, 950, 50) is False


def test_no_wrap_shape_boundary():
    ok, reason = V2.no_wrap_ok(3, 2)
    assert ok, reason
    ok, reason = V2.no_wrap_ok(4, 2)
    assert not ok and "inputs" in reason
    ok, reason = V2.no_wrap_ok(3, 3)
    assert not ok and "outputs" in reason
    # The mint document's W2 vector: 2 inputs at the max, three max outputs plus a max fee would
    # wrap q; the shape rule rejects the output count before the arithmetic does.
    ok, _ = V2.no_wrap_ok(2, 3)
    assert not ok


def test_no_wrap_rejects_a_max_atom_at_or_above_q_half():
    ok, reason = V2.no_wrap_ok(1, 1, max_atom=SMILE.modulus // 2)
    assert not ok and "q/2" in reason


def test_no_wrap_rejects_malformed_inputs():
    with pytest.raises(V2.ConservationError):
        V2.no_wrap_ok(-1, 1)
    with pytest.raises(V2.ConservationError):
        V2.no_wrap_ok(1, 1, max_atom=0)


def test_shape_limits_are_the_derived_constants():
    limits = V2.shape_limits()
    assert limits["max_inputs"] == 3
    assert limits["max_outputs"] == 2
    assert limits["max_atom"] == 1 << 30
    assert limits["modulus"] == SMILE.modulus


def test_d16_supply_status_matches_the_measured_schedule():
    status = V2.supply_status()
    assert status["schedule_total_atoms"] == 570_102_000
    assert status["supply_cap_atoms"] == units.SUPPLY_CAP_ATOMS == 570_100_000
    assert status["excess_atoms"] == 2_000
    assert status["chain_halts_early"] is True
    assert status["first_cap_excess_height"] == 1_000_070
    assert status["first_cap_excess_height"] < status["tail_end_blocks"]


def _importers_of(module_name: str) -> list[str]:
    """Product-path files that actually import `module_name` (AST, not a substring)."""
    import ast

    importers = []
    for path in pathlib.Path(__file__).resolve().parent.parent.rglob("*.py"):
        relative = path.relative_to(pathlib.Path(__file__).resolve().parent.parent).as_posix()
        if relative.startswith(("tests/", "experiments/")):
            continue
        if path.name in {"v2_conservation.py", "v2_statement.py"} and relative.startswith("radix_"):
            # The experimental modules themselves are not "product paths".
            if path.name == f"{module_name}.py":
                continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found = found or any(alias.name.split(".")[-1] == module_name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[-1] == module_name:
                    found = True
                if any(alias.name == module_name for alias in node.names):
                    found = True
        if found:
            importers.append(relative)
    return importers

def test_the_module_is_not_imported_by_any_product_path():
    importers = _importers_of("v2_conservation")
    assert importers == [], f"experimental module imported by product paths: {importers}"
