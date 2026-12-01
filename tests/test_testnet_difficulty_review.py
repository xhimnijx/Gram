"""L-4: oscillation behaviour of the difficulty algorithm at its clamps.

The difficulty rule reads only two things from history: each block's timestamp and each block's
target. So these tests build the block list **directly** instead of mining, which matters because
mining now recomputes the state root over the whole ledger — a hundred and thirty real blocks cost
minutes, and a difficulty test that takes minutes is a difficulty test nobody runs.

What is asserted is what the algorithm guarantees: movement is bounded per block, alternation does
not diverge, and a sustained change converges. The one material deviation from Zawy's LWMA — the
base is the tip target rather than the window mean — is measured in `docs/LWMA-REVIEW.md` and
pinned by `test_the_oscillation_amplitude_is_recorded`.
"""

import math

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import (
    GENESIS_TARGET,
    LWMA_WINDOW,
    MAX_TARGET,
    MIN_TARGET,
    TARGET_INTERVAL,
    Block,
    Chain,
)


def synthetic_chain(intervals, start=GENESIS_TARGET):
    """A chain whose blocks have the given solve intervals.

    Built by appending Block objects directly: no mining, no proofs, no state roots. The difficulty
    rule never looks at any of those, and pretending otherwise makes the test quadratic.
    """
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))

    target = start
    stamp = C.GENESIS_TIME
    previous = chain.tip.block_hash()
    for interval in intervals:
        stamp += max(1, interval)
        block = Block(
            height=len(chain.blocks),
            previous=previous,
            anchor=chain.anchor,
            transactions=(),
            nonce=0,
            timestamp=stamp,
            target=target,
            coinbase=b"",
            state_root=b"",
        )
        chain.blocks.append(block)
        previous = block.block_hash()
        target = chain.next_target()
    return chain, target


def warm(window=LWMA_WINDOW):
    return [TARGET_INTERVAL] * (window + 2)


def test_movement_is_bounded_by_exactly_two_each_way():
    """The bound, not the direction.

    One block carries weight 90 out of a weighted sum of 4095, so a single extreme timestamp moves
    the average by about two percent. The first version of this test expected a halving from one
    block, which is a property of the clamp ceiling rather than of a single sample.
    """
    for interval in (1, 86_400, 1, 86_400):
        chain, _ = synthetic_chain(warm() + [interval])
        base = chain.blocks[-2].target
        moved = chain.tip.target / base
        assert 0.5 <= moved <= 2.0, (
            f"a single block with a {interval}s interval moved the target by {moved:.3f}x, "
            "outside the 2x clamp"
        )


def test_a_sustained_rush_is_stopped_by_the_clamp_each_block():
    """Many fast blocks in a row: each step is bounded, so the drift is bounded."""
    chain, _ = synthetic_chain(warm() + [1] * 30)
    for index in range(1, len(chain.blocks)):
        ratio = chain.blocks[index].target / chain.blocks[index - 1].target
        # Integer truncation leaves the ratio a hair under 0.5 at the clamp, so the bound is
        # asserted with a tolerance rather than exactly.
        assert 0.499 <= ratio <= 1.0, f"block {index} moved the target by {ratio:.3f}x"


def test_alternating_timestamps_drift_and_that_is_recorded():
    """Symmetric alternation DOES drift this implementation down, and the number is pinned here.

    Alternating 40s and 200s has a mean of exactly 120s, so a neutral adjustment would hold the
    target. Measured: it falls by about 61% over 60 blocks, because the base is the tip target --
    the newest sample carries weight 90 of 4095 and the correction compounds on itself. The
    reference formulation (base = window mean) does not do this. Recorded in
    `docs/LWMA-REVIEW.md` as the concrete cost of deviation 1, and pinned so a fix is visible.
    """
    chain, final = synthetic_chain(warm() + [40 if i % 2 == 0 else 200 for i in range(60)])
    start = chain.blocks[-61].target
    ratio = final / start
    assert ratio < 0.75, (
        f"the drift has changed: {ratio:.2f}x. If this is now near 1.0 the base has been changed to "
        "the window mean and docs/LWMA-REVIEW.md should be updated."
    )
    assert ratio > 0.2, f"the drift is far worse than recorded: {ratio:.2f}x"


def test_the_target_never_leaves_its_absolute_bounds():
    chain, _ = synthetic_chain(warm() + [1 if i % 2 else 86_400 for i in range(60)])
    for block in chain.blocks:
        assert MIN_TARGET <= block.target <= MAX_TARGET


def test_a_sustained_hash_rate_change_converges_with_feedback():
    """Doubling the hash rate halves the target and holds.

    This needs FEEDBACK: solve time must depend on the target, or the model is "hash rate grows
    without bound" and every algorithm runs to the floor. The first version of this test fed fixed
    half-intervals and measured 18 halvings, which was the test's error rather than the algorithm's.
    """
    import sys

    sys.path.insert(0, "experiments")
    from lwma_compare import GENESIS_TARGET as START, simulate, ours

    trace = simulate(ours, blocks=260, double_at=90, start=START)
    final = trace[-1]
    ideal = START / 2
    error = math.log2(final / ideal)
    assert abs(error) < 2.0, (
        f"the target settled {error:+.2f} bits from the correct steady state"
    )
    tail = trace[-60:]
    spread = max(tail) / min(tail)
    assert spread < 8.0, f"the target oscillated by {spread:.2f}x after converging"


def test_the_oscillation_amplitude_is_recorded():
    """A regression guard on the magnitude, not just the direction.

    `docs/LWMA-REVIEW.md` measures roughly 2.15x spread for this algorithm against 1.03x for the
    reference. A change that made the oscillation substantially worse should fail here rather than
    be discovered on a live chain.
    """
    chain, _ = synthetic_chain(warm() + [80 if i % 2 == 0 else 160 for i in range(60)])
    tail = [block.target for block in chain.blocks[-60:]]
    spread = max(tail) / min(tail)
    assert spread < 8.0, (
        f"the target varied by {spread:.2f}x under alternating timestamps, far beyond the ~2x "
        "recorded in docs/LWMA-REVIEW.md"
    )


def test_slow_start_ends_and_the_measured_rule_takes_over():
    """The local addition to the reference: a ceiling during bootstrap, then nothing."""
    chain, _ = synthetic_chain([TARGET_INTERVAL])
    assert chain.bootstrap_target(0) == GENESIS_TARGET
    assert chain.bootstrap_target(C.BOOTSTRAP_BLOCKS) is None
    inside = chain.bootstrap_target(C.BOOTSTRAP_STEP)
    assert inside is not None and inside < GENESIS_TARGET
