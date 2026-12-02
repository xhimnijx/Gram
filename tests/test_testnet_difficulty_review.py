"""L-4: independent review pins for the difficulty algorithm (custom LWMA + slow start).

Three separate things are pinned here, and they are deliberately different claims:

1. EQUALITY.  `Chain.next_target` equals an independent transcription of
   `docs/CONSENSUS-SPEC.md` section 11 (`experiments/lwma_reference.py`), atom for atom, over
   window-edge, clamp-edge, slow-start-boundary, reorg and non-monotone histories.  That is a
   statement about the code matching the documented rule.

2. DYNAMICS.  What the documented rule does under realistic mining noise, compared with two
   references (the same rule with a window-mean base, and Zawy's published LWMA-1).  This is a
   statement about the algorithm, not about the implementation.

3. DEFECT.  The timestamp rules the specification relies on do not prevent a forward-dating
   miner from driving the target to MAX_TARGET; a published-LWMA implementation resists the same
   timestamps because it sanitises timestamps monotonically before weighting.  These tests pin
   the defect so a fix shows up in a diff.  They are NOT a fix and no consensus code is changed.

Every chain here is synthetic (blocks appended directly): the difficulty rule reads only
timestamps and targets, so mining would only make these tests slower, not stronger.
"""

import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet.chain import (  # noqa: E402
    BOOTSTRAP_BLOCKS,
    FUTURE_DRIFT,
    GENESIS_TARGET,
    GENESIS_TIME,
    LWMA_WINDOW,
    MAX_TARGET,
    MIN_TARGET,
    TARGET_INTERVAL,
    Block,
    Chain,
)

import lwma_reference as R  # noqa: E402

FAKE_KEY = tuple(tuple([i % 7] * 128) for i in range(4))


# --- helpers ------------------------------------------------------------------------------

def new_chain() -> Chain:
    chain = Chain(parameters=P.parameters(), depth=2, verify=lambda *a, **k: True)
    chain.genesis([(FAKE_KEY, 1000)])
    return chain


def append(chain: Chain, timestamp: int, target: int | None = None) -> Block:
    previous = chain.tip.block_hash()
    block = Block(
        height=len(chain.blocks),
        previous=previous,
        anchor=previous,
        transactions=(),
        nonce=0,
        timestamp=timestamp,
        target=chain.next_target() if target is None else target,
    )
    chain.blocks.append(block)
    return block


def synthetic_chain(intervals, start=GENESIS_TARGET):
    """A chain whose blocks have the given solve intervals (the old tests' helper)."""
    chain = new_chain()
    target = start
    stamp = GENESIS_TIME
    for interval in intervals:
        stamp += max(1, interval)
        append(chain, stamp, target)
        target = chain.next_target()
    return chain, target


def warm(window=LWMA_WINDOW):
    return [TARGET_INTERVAL] * (window + 2)


# --- 0. The original clamp/oscillation pins (kept; the review builds on them) -------------

def test_movement_is_bounded_by_exactly_two_each_way():
    """A single block must not move the target by more than the 2x clamp."""
    for interval in (1, 86_400, 1, 86_400):
        chain, _ = synthetic_chain(warm() + [interval])
        base = chain.blocks[-2].target
        moved = chain.tip.target / base
        assert 0.5 <= moved <= 2.0, (
            f"a single block with a {interval}s interval moved the target by {moved:.3f}x, "
            "outside the 2x clamp"
        )


def test_a_sustained_rush_is_stopped_by_the_clamp_each_block():
    chain, _ = synthetic_chain(warm() + [1] * 30)
    for index in range(1, len(chain.blocks)):
        ratio = chain.blocks[index].target / chain.blocks[index - 1].target
        assert 0.499 <= ratio <= 1.0, f"block {index} moved the target by {ratio:.3f}x"


def test_the_target_never_leaves_its_absolute_bounds():
    chain, _ = synthetic_chain(warm() + [1 if i % 2 else 86_400 for i in range(60)])
    for block in chain.blocks:
        assert MIN_TARGET <= block.target <= MAX_TARGET


def test_alternating_timestamps_drift_and_that_is_recorded():
    """Symmetric alternation drifts this implementation, and the old number is pinned.

    Measured here on a COLD chain: 0.39x over 60 blocks.  `docs/LWMA-REVIEW.md` now records
    that about half of this log-drift is the slow-start ceiling and only the rest is the
    tip-base rule; see `test_alternating_timestamps_drift_and_the_old_cold_chain_number_conf
    lates_the_schedule` for the separation.
    """
    chain, final = synthetic_chain(warm() + [40 if i % 2 == 0 else 200 for i in range(60)])
    start = chain.blocks[-61].target
    ratio = final / start
    assert ratio < 0.75, (
        f"the drift has changed: {ratio:.2f}x. If this is now near 1.0 the base has been changed "
        "to the window mean and docs/LWMA-REVIEW.md should be updated."
    )
    assert ratio > 0.2, f"the drift is far worse than recorded: {ratio:.2f}x"


def test_a_sustained_hash_rate_change_converges_with_feedback():
    """Doubling the hash rate halves the target and holds (deterministic model)."""
    sys.path.insert(0, str(ROOT / "experiments"))
    from lwma_compare import GENESIS_TARGET as START, simulate, ours

    trace = simulate(ours, blocks=260, double_at=90, start=START)
    final = trace[-1]
    error = math.log2(final / (START / 2))
    assert abs(error) < 2.0, f"the target settled {error:+.2f} bits from the correct steady state"


def test_the_oscillation_amplitude_is_recorded():
    chain, _ = synthetic_chain(warm() + [80 if i % 2 == 0 else 160 for i in range(60)])
    tail = [block.target for block in chain.blocks[-60:]]
    spread = max(tail) / min(tail)
    assert spread < 8.0, f"target spread {spread:.2f}x under alternating timestamps"


def test_slow_start_ends_and_the_measured_rule_takes_over():
    chain, _ = synthetic_chain([TARGET_INTERVAL])
    assert chain.bootstrap_target(0) == GENESIS_TARGET
    assert chain.bootstrap_target(BOOTSTRAP_BLOCKS) is None
    inside = chain.bootstrap_target(C.BOOTSTRAP_STEP)
    assert inside is not None and inside < GENESIS_TARGET


# --- 1. Equality: shipped rule == independent spec reference ------------------------------

def test_the_reference_redefines_exactly_the_shipped_constants():
    assert R.GENESIS_TARGET == GENESIS_TARGET
    assert R.MIN_TARGET == MIN_TARGET
    assert R.MAX_TARGET == MAX_TARGET
    assert R.TARGET_INTERVAL == TARGET_INTERVAL
    assert R.LWMA_WINDOW == LWMA_WINDOW
    assert R.MEDIAN_WINDOW == C.MEDIAN_WINDOW
    assert R.FUTURE_DRIFT == FUTURE_DRIFT
    assert R.BOOTSTRAP_BLOCKS == BOOTSTRAP_BLOCKS
    assert R.BOOTSTRAP_STEP == C.BOOTSTRAP_STEP


def test_code_equals_independent_reference_on_adversarial_histories():
    """Prescribed (timestamp, target) histories fed to both rules, compared every block.

    Covers: window edges (2..93 blocks), the clamps' absolute targets, one-second and
    two-hour blocks, symmetric alternation in both orders, non-monotone timestamps (the
    1-second floor), 86,400-second blocks, and hashrate feedback in both directions.
    """
    rng = random.Random(20261202)

    def staged(name, intervals, targets):
        timestamps = [GENESIS_TIME]
        for interval in intervals:
            timestamps.append(timestamps[-1] + max(1, interval))
        chain = new_chain()
        # Compare from the genesis-only chain, then append prescribed blocks one at a time.
        assert chain.next_target() == R.spec_next_target(timestamps[:1], targets[0])
        for height in range(1, len(timestamps)):
            append(chain, timestamps[height], targets[height])
            expected = R.spec_next_target(timestamps[: height + 1], targets[height])
            assert chain.next_target() == expected, f"{name} diverged at height {height}"

    for length in (2, 3, 4, 5, 89, 90, 91, 92, 93):
        staged(f"steady-{length}", [TARGET_INTERVAL] * (length - 1), [GENESIS_TARGET] * length)
    staged("fast", [1] * 120, [GENESIS_TARGET] * 121)
    staged("slow", [7200] * 120, [GENESIS_TARGET] * 121)
    staged("targets-at-MIN", [120] * 120, [MIN_TARGET] * 121)
    staged("targets-at-MAX", [120] * 120, [MAX_TARGET] * 121)
    staged("non-monotone", [120, 0, -1, -7200, 1, 5000, 120] * 15, [GENESIS_TARGET] * (7 * 15 + 1))
    staged("alternation", [40, 200] * 80, [GENESIS_TARGET] * 161)
    staged("alternation-reverse", [200, 40] * 80, [GENESIS_TARGET] * 161)
    staged(
        "random",
        [rng.randint(1, 7200) for _ in range(140)],
        [rng.randint(MIN_TARGET, MAX_TARGET) for _ in range(141)],
    )

    # Hashrate feedback produced by the reference itself, in both directions.
    for rate_before, rate_after in ((1.0, 2.0), (2.0, 0.5)):
        timestamps = [GENESIS_TIME]
        targets = [GENESIS_TARGET]
        for index in range(300):
            stamp = timestamps[-1] + max(1, round(TARGET_INTERVAL * (GENESIS_TARGET / targets[-1]) /
                                                  (rate_before if index < 80 else rate_after)))
            timestamps.append(stamp)
            targets.append(R.spec_next_target(timestamps[:-1], targets[-1]))
        chain = new_chain()
        for height in range(1, len(timestamps)):
            append(chain, timestamps[height], targets[height])
            assert chain.next_target() == R.spec_next_target(timestamps[: height + 1], targets[height])


def test_code_equals_reference_across_the_slow_start_boundary():
    """Block 4000 is the only height where the spec's ambiguous `height` reading differs.

    Shipped uses the produced block's height: the ceiling is gone for block 4000.  A chain whose
    prescribed targets are MAX_TARGET makes that observable: with the ceiling it would be pinned
    to MIN_TARGET, without it it stays at MAX_TARGET.
    """
    timestamps = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4000)]
    targets = [GENESIS_TARGET] + [MAX_TARGET] * 3999
    chain = new_chain()
    for height in range(1, 4000):
        append(chain, timestamps[height], targets[height])
    assert chain.height == 3999
    actual = chain.next_target()  # target for block 4000
    assert actual == MAX_TARGET
    assert actual == R.spec_next_target(timestamps[:4000], MAX_TARGET, next_height=4000)
    assert actual != R.spec_next_target_tip_height_reading(timestamps[:4000], MAX_TARGET)
    # The block before the boundary is still capped by the schedule.
    chain = new_chain()
    for height in range(1, 3999):
        append(chain, timestamps[height], targets[height])
    assert chain.next_target() == MIN_TARGET


def test_a_reorg_recomputes_the_target_on_the_new_branch():
    """The rule is a function of the path; two branches from one prefix diverge after the fork."""
    prefix_intervals = [1] * 20 + [TARGET_INTERVAL] * 130
    timestamps = [GENESIS_TIME]
    targets = [GENESIS_TARGET]
    for interval in prefix_intervals:
        timestamps.append(timestamps[-1] + interval)
        targets.append(R.spec_next_target(timestamps[:-1], targets[-1]))
    assert targets[-1] == MIN_TARGET

    def branch(intervals):
        branch_ts = list(timestamps)
        branch_tg = list(targets)
        for interval in intervals:
            branch_ts.append(branch_ts[-1] + interval)
            branch_tg.append(R.spec_next_target(branch_ts[:-1], branch_tg[-1]))
        return branch_ts, branch_tg

    steady_ts, steady_tg = branch([TARGET_INTERVAL] * 60)
    slow_ts, slow_tg = branch([240] * 60)
    fork = len(targets)
    assert steady_ts[:fork] == slow_ts[:fork]
    # The first block after the fork has the same target (computed from the common prefix) ...
    assert steady_tg[fork] == slow_tg[fork]
    # ... and the paths diverge from the second block on, because the timestamps differ.
    assert steady_tg[fork + 1] != slow_tg[fork + 1]
    for name, (branch_ts, branch_tg) in (("steady", (steady_ts, steady_tg)), ("slow", (slow_ts, slow_tg))):
        chain = new_chain()
        for height in range(1, len(branch_ts)):
            append(chain, branch_ts[height], branch_tg[height])
            assert chain.next_target() == R.spec_next_target(branch_ts[: height + 1], branch_tg[height]), name


# --- 2. Dynamics -------------------------------------------------------------------------

def test_a_single_lying_timestamp_is_bound_by_the_2x_clamp_but_the_published_rule_is_tighter():
    """One 86,400-second interval moves the shipped target the full 2x; published moves 1.11x.

    The published rule clamps each solve time to 6*T before weighting; the shipped rule only
    floors a negative interval at 1 s, so a single lie is worth the whole 2x clamp.  The 2x
    bound is what makes that survivable, and it is a defensible choice -- but the next test
    shows why the missing per-solve clamp matters once lies can be repeated.
    """
    timestamps = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4004)]
    targets = [GENESIS_TARGET] * 4004
    lie_ts = timestamps + [timestamps[-1] + 86_400]
    lie_tg = targets + [GENESIS_TARGET]
    custom = R.spec_next_target(lie_ts, GENESIS_TARGET)
    published = R.zawy_next_target(lie_ts, lie_tg)
    assert custom == 2 * GENESIS_TARGET
    assert 1.0 < published / GENESIS_TARGET < 1.2


def test_constant_hashrate_stochastic_mining_destabilises_the_tip_base_rule():
    """A DETERMINISTIC model hides this: the tip-base rule is a delayed feedback with unity gain.

    With exponential solve times (real mining) and a CONSTANT hash rate, the shipped rule's
    target wanders over hundreds of times its equilibrium in the last 120 of 360 blocks, while
    the window-mean variant and published LWMA-1 stay inside ~1.5x.  This is the dominant
    consequence of deviation 1 and it is far larger than the 2.15x deterministic limit cycle
    the previous review recorded.
    """
    def run(rule_fn) -> list[int]:
        timestamps = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4004)]
        targets = [GENESIS_TARGET] * 4004
        rng = random.Random(4242)
        trace = []
        for _ in range(360):
            target = rule_fn(timestamps, targets)
            solve = max(1, round(rng.expovariate(1.0 / (TARGET_INTERVAL * (GENESIS_TARGET / target)))))
            timestamps.append(timestamps[-1] + solve)
            targets.append(target)
            trace.append(target)
        return trace

    custom_tail = run(lambda ts, tg: R.spec_next_target(ts, tg[-1]))[-120:]
    mean_tail = run(lambda ts, tg: R.mean_target_variant(ts, tg))[-120:]
    published_tail = run(lambda ts, tg: R.zawy_next_target(ts, tg))[-120:]

    custom_spread = max(custom_tail) / min(custom_tail)
    mean_spread = max(mean_tail) / min(mean_tail)
    published_spread = max(published_tail) / min(published_tail)
    assert custom_spread > 10, f"the tip-base wander has changed: {custom_spread:.1f}x"
    assert mean_spread < 3, f"the mean-base reference became unstable: {mean_spread:.2f}x"
    assert published_spread < 3, f"the published reference became unstable: {published_spread:.2f}x"


def test_alternating_timestamps_drift_and_the_old_cold_chain_number_conflates_the_schedule():
    """Symmetric alternation at the correct mean: the tip-base rule drifts, mean-base does not.

    Post-bootstrap (no schedule) the shipped rule drifts 0.741x for 40/200 and 1.344x for the
    mirrored order after 60 blocks, then saturates; the mean-base variant stays within 2%.
    On a COLD chain the same alternation reads 0.392x -- because the slow-start ceiling, not the
    DAA, accounts for about two-thirds of the log2-drift.  The previous review's 0.39x figure
    was that colder measurement and should not be attributed to the base alone.
    """
    def post_bootstrap(rule_fn, order) -> float:
        timestamps = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4004)]
        targets = [GENESIS_TARGET] * 4004
        start = targets[-1]
        for index in range(60):
            target = rule_fn(timestamps, targets)
            timestamps.append(timestamps[-1] + order[index % 2])
            targets.append(target)
        return targets[-1] / start

    fast_first = post_bootstrap(lambda ts, tg: R.spec_next_target(ts, tg[-1]), [40, 200])
    slow_first = post_bootstrap(lambda ts, tg: R.spec_next_target(ts, tg[-1]), [200, 40])
    mean_fast = post_bootstrap(lambda ts, tg: R.mean_target_variant(ts, tg), [40, 200])
    mean_slow = post_bootstrap(lambda ts, tg: R.mean_target_variant(ts, tg), [200, 40])
    assert fast_first < 0.8
    assert slow_first > 1.25
    assert 0.95 < mean_fast < 1.05
    assert 0.95 < mean_slow < 1.05
    assert math.log2(slow_first) > 0.3  # ~0.43 bits: a 34% easier target from timestamps alone

    # Cold chain: the same alternation, with the slow-start schedule active, reproduces the old
    # review's number and shows how much of it was the schedule.
    cold_ts = [GENESIS_TIME]
    cold_tg = [GENESIS_TARGET]
    for _ in range(LWMA_WINDOW + 2):
        cold_ts.append(cold_ts[-1] + TARGET_INTERVAL)
        cold_tg.append(GENESIS_TARGET)
    start = cold_tg[-1]
    for index in range(60):
        target = R.spec_next_target(cold_ts, cold_tg[-1])  # next_height < BOOTSTRAP_BLOCKS: ceiling live
        cold_ts.append(cold_ts[-1] + [40, 200][index % 2])
        cold_tg.append(target)
    cold_ratio = cold_tg[-1] / start
    assert 0.35 < cold_ratio < 0.45, f"cold-chain drift changed: {cold_ratio:.3f}x"


# --- 3. The defect: forward-dating the DAA collapses difficulty ---------------------------

def test_the_time_warp_attack_is_legal_and_collapses_the_shipped_rule_to_MAX_TARGET():
    """DEFECT PINNED, NOT FIXED.  A solo miner using only legal timestamps:

        every sixth block: timestamp = real_now + FUTURE_DRIFT
        the other five:    timestamp = median_time_past + 1

    The 11-block median stays near real time because at most two of the last eleven timestamps
    are forward-dated, so the jumps stay legal; the weighted average the DAA reads is ~7200/6 s
    instead of 120 s, so the target doubles every block until MAX_TARGET.  A published LWMA-1
    over the SAME timestamp sequence is not harmed, because it sanitises out-of-order timestamps
    to `previous + 1` (solves ~1 s) before weighting, and clamps solves to 6*T.
    """
    chain_ts = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4004)]
    chain_tg = [GENESIS_TARGET] * 4004
    real_now = chain_ts[-1]

    shipped_targets = []
    published_targets = []
    timestamps = list(chain_ts)
    shipped_history = list(chain_tg)
    published_history = list(chain_tg)
    for index in range(18):
        shipped_next = R.spec_next_target(timestamps, shipped_history[-1])
        published_next = R.zawy_next_target(timestamps, published_history)
        shipped_targets.append(shipped_next)
        published_targets.append(published_next)
        # Real time advances by the honest solve time at the target the rule requires.
        real_now += max(1, round(TARGET_INTERVAL * (GENESIS_TARGET / shipped_next)))
        median = R.median_time_past(timestamps)
        chosen = real_now + FUTURE_DRIFT if index % 6 == 0 else median + 1
        # This assertion is the attack's whole point: the timestamp is legal.
        assert median < chosen <= real_now + FUTURE_DRIFT
        timestamps.append(chosen)
        shipped_history.append(shipped_next)
        published_history.append(published_next)

    assert max(shipped_targets) == MAX_TARGET, (
        f"time-warp no longer reaches MAX_TARGET; reached {max(shipped_targets)}"
    )
    assert shipped_targets[-1] == MAX_TARGET
    # The published reference sees the same timestamps and does not collapse.
    assert max(published_targets) < 2 * GENESIS_TARGET
    # The maximum a legal forward-dated block buys the shipped rule is the 2x clamp per block.
    ratios = [shipped_targets[i] / shipped_targets[i - 1] for i in range(1, len(shipped_targets))]
    assert max(ratios) <= 2.0


def test_a_minority_time_warper_can_hold_difficulty_at_the_clamp():
    """A 10% miner, mining only its own share, collapses the shipped rule in a mixed chain.

    Model: fixed total hash rate, exponential solve times, the attacker timestamps each of its
    blocks at real_now + FUTURE_DRIFT, honest blocks carry real time (retried at median+1 if
    needed -- generous to the chain).  Shipped: the target sits at MAX_TARGET and the chain
    produces >100x the honest block count.  Published LWMA-1: the target stays near equilibrium.
    """
    def run(rule_fn, fraction, budget=1200):
        timestamps = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4004)]
        targets = [GENESIS_TARGET] * 4004
        rng = random.Random(20261202)
        real_now = timestamps[-1]
        start = real_now
        logs = []
        blocks = 0
        while real_now - start < budget and blocks < 20_000:
            target = rule_fn(timestamps, targets)
            real_now += max(1, round(rng.expovariate(1.0 / (TARGET_INTERVAL * (GENESIS_TARGET / target)))))
            median = R.median_time_past(timestamps)
            attacker = blocks % int(round(1 / fraction)) == 0
            chosen = real_now + FUTURE_DRIFT if attacker else real_now
            if chosen <= median:
                chosen = median + 1
            timestamps.append(chosen)
            targets.append(target)
            logs.append(math.log2(target / GENESIS_TARGET))
            blocks += 1
        return sum(logs) / len(logs), blocks

    custom_mean_log, custom_blocks = run(lambda ts, tg: R.spec_next_target(ts, tg[-1]), 0.10)
    published_mean_log, published_blocks = run(lambda ts, tg: R.zawy_next_target(ts, tg), 0.10)
    assert custom_mean_log > 6.5, f"minority time-warp effect changed: 2^{custom_mean_log:.2f}"
    assert published_mean_log < 1.0, f"published reference is now vulnerable too: 2^{published_mean_log:.2f}"
    # The shipped chain also produces far more blocks in the same wall clock.
    assert custom_blocks > 3 * published_blocks
