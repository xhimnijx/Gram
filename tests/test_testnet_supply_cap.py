"""The supply cap, as a consensus rule rather than a sentence in a document.

C1's ninth-pass verdict made the cap load-bearing: the trace pairing
`Tr(w4*m_in) = Tr(w4*m_out) + fee` holds modulo `q`, so the integer difference is a multiple of
`q` and is zero only if both totals stay below `q/2`. A documented cap is not a proof; the chain
has to enforce one, and it has to be below `q/2 = 2^31`.

Measured 2026-12-04: the **minted** path (heights 1..TAIL_END_BLOCKS-1) sums to exactly the cap,
**570,100,000 atoms**, so the schedule lands on the cap at the last tail block and the chain is
immortal. The emission *function*'s total over heights 0..TAIL_END_BLOCKS-1 is 570,102,000 -- 2,000
higher -- only because it includes height 0, whose reward genesis never mints. (An earlier comment here
quoted 570,093,820; a later 'D16 halt at 1,000,070' note counted the unminted genesis emission. Both are
withdrawn; the cap and the minted schedule agree.) The cap also sits below `q/2`, which the balance
argument needs.
"""

import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_core.candidate_b.lattice.params import SMILE


def test_the_cap_is_below_half_the_modulus():
    """The condition the balance argument needs, asserted rather than assumed."""
    assert C.SUPPLY_CAP_ATOMS < SMILE.modulus // 2, (
        "a cap at or above q/2 makes the trace-paired balance unsound, because the integer "
        "difference could be a non-zero multiple of q"
    )


def test_the_minted_schedule_lands_exactly_on_the_cap():
    """The minted path (heights 1..) must land exactly on the cap: genesis mints nothing."""
    minted = sum(C.emission(height) for height in range(1, C.TAIL_END_BLOCKS))
    assert minted == C.SUPPLY_CAP_ATOMS == 570_100_000, minted


def test_the_emission_function_total_includes_the_unminted_genesis_block():
    """Heights including 0 sum to 2,000 more, because height 0 is never minted."""
    total = sum(C.emission(height) for height in range(C.TAIL_END_BLOCKS))
    assert total == 570_102_000, total
    assert total - C.SUPPLY_CAP_ATOMS == C.INITIAL_REWARD_ATOMS


def test_the_cap_is_refused_above_the_bound():
    with pytest.raises(C.ChainError, match="supply cap exceeded"):
        C.check_supply(C.SUPPLY_CAP_ATOMS + 1)


def test_the_cap_accepts_exactly_the_bound():
    C.check_supply(C.SUPPLY_CAP_ATOMS)          # must not raise


def test_a_negative_mint_is_refused():
    with pytest.raises(C.ChainError, match="not be negative"):
        C.check_supply(-1)


def test_applying_blocks_accumulates_the_minted_total():
    """The count is incremented on the application path, not derived on demand."""
    parameters = P.parameters()
    chain = C.Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))

    assert chain.minted == 0, "genesis mints nothing"

    stamp = C.GENESIS_TIME
    for index in range(3):
        stamp += C.TARGET_INTERVAL
        chain.miner_key = tuple(tuple([index + 1] * 128) for _ in range(4))
        chain.mine(timestamp=stamp, allow_empty=True)

    expected = sum(C.emission(height) for height in range(1, chain.height + 1))
    assert chain.minted == expected
