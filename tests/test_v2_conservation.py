"""Tests for the experimental V2 conservation/mint rules (`radix_testnet/v2_conservation.py`).

Arithmetic over the shipped constants and the V2 spec; not consensus tests, and the module is not wired.
Findings F1-F10 of `docs/CONFIDENTIAL-V2-SLICE-REVIEW.md` are covered here.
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


def _importers_of(module_name: str) -> list[str]:
    importers = []
    for path in REPO.rglob("*.py"):
        relative = path.relative_to(REPO).as_posix()
        if relative.startswith(("tests/", "experiments/")):
            continue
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


def test_reward_identity_and_created_vs_burned():
    # F1: created is the output value (miner); the treasury share is burned, not created.
    reward = V2.block_reward_v2(1)
    assert reward.emission == 2_000
    assert reward.treasury == 200
    assert reward.miner == reward.created == 1_800
    assert reward.burned == 200
    assert reward.created + reward.burned == reward.emission + reward.fees
    assert reward.reward_note_written is True

    tail = V2.block_reward_v2(C.DECAY_BLOCKS)
    assert tail.emission == C.TAIL_REWARD_ATOMS
    assert tail.miner == C.TAIL_REWARD_ATOMS - C.TAIL_REWARD_ATOMS // 10


def test_fees_go_to_the_miner_and_are_part_of_created():
    without = V2.block_reward_v2(10)
    with_fees = V2.block_reward_v2(10, fees=123)
    assert with_fees.miner == without.miner + 123
    assert with_fees.created == without.created + 123
    assert with_fees.burned == without.burned
    assert with_fees.reward_note_written is True


def test_genesis_has_no_block_reward():
    # F8: height 0 mints nothing (genesis has no coinbase recipient).
    with pytest.raises(V2.ConservationError, match="genesis"):
        V2.block_reward_v2(0)


def test_mint5_reward_range_is_enforced():
    # F2: R < 2^30, i.e. a block fee cap; one atom over must be refused.
    cap = V2.fee_cap_for_height(1)
    assert cap == 1_073_740_023
    reward = V2.block_reward_v2(1, fees=cap)
    assert reward.miner == V2.MAX_ATOM_V2 - 1
    with pytest.raises(V2.ConservationError, match="MINT-5"):
        V2.block_reward_v2(1, fees=cap + 1)


def test_empty_coinbase_burns_fees_without_treasury():
    # Review F1: no coinbase => nothing minted, no treasury, all fees burned, no reward note.
    reward = V2.block_reward_v2(1, fees=100, has_coinbase=False)
    assert reward.emission == 2_000
    assert reward.treasury == 0
    assert reward.miner == reward.created == 0
    assert reward.burned == 100
    assert reward.created + reward.burned == reward.fees
    assert reward.has_coinbase is False
    assert reward.reward_note_written is False


def test_with_coinbase_reward_still_matches_the_mint_identity():
    reward = V2.block_reward_v2(1, fees=100)
    assert reward.has_coinbase is True
    assert reward.treasury == 200
    assert reward.miner == reward.created == 1_900
    assert reward.burned == 200
    assert reward.created + reward.burned == reward.emission + reward.fees


def test_reward_rejects_negative_inputs_and_bad_types():
    with pytest.raises(V2.ConservationError):
        V2.block_reward_v2(-1)
    with pytest.raises(V2.ConservationError):
        V2.block_reward_v2(1, fees=-1)
    with pytest.raises(V2.ConservationError):
        V2.block_reward_v2(1, fees=True)


def test_conservation_residual_and_predicate():
    assert V2.conservation_residual(1000, 100, 950, 50) == 0
    assert V2.conservation_holds(1000, 100, 950, 50) is True
    assert V2.conservation_residual(1001, 100, 950, 50) == 1
    assert V2.conservation_holds(1001, 100, 950, 50) is False
    with pytest.raises(V2.ConservationError):
        V2.conservation_residual(-1, 0, 0, 0)


def test_no_wrap_boundaries():
    ok, reason = V2.no_wrap_ok(3, 2)
    assert ok, reason
    ok, reason = V2.no_wrap_ok(4, 2)
    assert not ok and "inputs" in reason
    ok, reason = V2.no_wrap_ok(3, 3)
    assert not ok and "outputs" in reason
    ok, _ = V2.no_wrap_ok(2, 3)
    assert not ok
    # F7: the exact inequality is the rule; a larger max_atom that still fits must be accepted.
    ok, reason = V2.no_wrap_ok(1, 0, max_atom=1 << 31)
    assert ok, reason


def test_no_wrap_rejects_malformed_inputs():
    with pytest.raises(V2.ConservationError):
        V2.no_wrap_ok(-1, 1)
    with pytest.raises(V2.ConservationError):
        V2.no_wrap_ok(1, 1, max_atom=0)


def test_shape_limits_separate_hard_bound_from_recommended():
    # F6: hard consensus bound vs recommended default.
    limits = V2.shape_limits()
    assert limits["hard_max_inputs"] == 3
    assert limits["hard_max_outputs"] == 2
    assert limits["recommended_inputs"] == 2
    assert limits["recommended_outputs"] == 2
    assert limits["fee_is_public"] is True
    assert limits["modulus"] == SMILE.modulus


def test_supply_status_uses_the_minted_path():
    # F3: the minted path (heights 1..) sums to exactly the cap; the genesis emission is never minted.
    status = V2.supply_status()
    assert status["minted_schedule_atoms"] == 570_100_000
    assert status["supply_cap_atoms"] == units.SUPPLY_CAP_ATOMS == 570_100_000
    assert status["minted_reaches_cap_exactly"] is True
    assert status["minted_excess_atoms"] == 0
    assert status["chain_halts_early"] is False
    assert status["emission_function_total_atoms"] == 570_102_000
    assert status["unminted_genesis_emission_atoms"] == 2_000


def test_fee_is_public_and_stated():
    # F10: the fee leak is recorded, not hidden.
    assert V2.FEE_IS_PUBLIC is True
    assert "fee" in V2.__doc__.lower()


def test_the_module_is_not_imported_by_any_product_path():
    importers = _importers_of("v2_conservation")
    assert importers == [], f"experimental module imported by product paths: {importers}"
