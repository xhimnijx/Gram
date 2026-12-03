"""D10: the treasury is a burn, and the status report must not read like a fund.

The treasury accrues 10% of every block's emission and no rule can spend it. The NUMBER is real and worth
exposing; the danger is that a field named `treasury` makes a client believe a spendable balance exists. So
these tests assert the semantics the report must carry, not merely that a number is present.
"""

from __future__ import annotations

import pytest

from radix_testnet import chain as C
from radix_testnet import node as N
from radix_testnet import params as P


@pytest.fixture
def bare_node(tmp_path, monkeypatch):
    """A node with the proof seam stubbed, as the node tests do."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)
    created = N.Node(data_dir=tmp_path)
    created.chain.verify = lambda parameters, spend: True
    return created


def test_the_status_report_calls_it_burned_and_not_spendable(bare_node):
    """A client asking "how much money is in the fund" must come away knowing there is no fund."""
    burned = bare_node.status()["burned"]

    assert burned["spendable"] is False, "the treasury must never be reported as spendable"
    assert burned["policy"] == "burned"
    assert isinstance(burned["atoms"], int) and burned["atoms"] >= 0
    # E-8: the unit rendering is the canonical exact string, never a binary float. A float here
    # would be a second rendering of a value that already has an exact one.
    from radix_testnet import units

    assert burned["units"] == units.format_atoms(burned["atoms"])
    assert isinstance(burned["units"], str)
    # The wording is the point: it must contradict the fund assumption rather than assume the reader
    # read the docs.
    text = burned["what"].lower()
    assert "burn" in text
    assert "not a fund" in text
    assert "no rule can spend" in text


def test_the_figure_is_the_ledgers_own_accounting(bare_node):
    """It must be the chain's number, not a separate counter that could drift from it."""
    assert bare_node.status()["burned"]["atoms"] == bare_node.chain.total_supply()["treasury"]


def test_an_empty_block_pays_nothing_and_burns_nothing():
    """The treasury is a slice of EMISSION, and a block with no coinbase emits nothing.

    This is worth pinning because it is the difference between a burn that tracks issuance and a
    per-block fee that would exist even when nothing was minted.
    """
    ch = C.Chain(parameters=P.parameters(), depth=P.DEPTH)
    ch.genesis([])
    before = ch.total_supply()["treasury"]
    ch.mine(allow_empty=True)
    after = ch.total_supply()["treasury"]
    assert after == before == 0, "an empty block has no coinbase, so there is no emission to burn"


def test_minting_increases_the_burned_figure_by_ten_percent_of_emission():
    """The 10% slice is what the docs claim, measured against the emission schedule."""
    from radix_testnet import units  # noqa: F401  (ensures the atom scale is the one documented)

    miner, treasury = C.split_reward(0)
    assert treasury > 0
    assert treasury == C.emission(0) * C.TREASURY_BPS // 10000
    assert miner + treasury == C.emission(0)
    # Ten percent, to the atom, at the launch reward.
    assert treasury * 10 == C.emission(0)
