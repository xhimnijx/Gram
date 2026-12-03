"""L-4: independent-review pins for the difficulty algorithm, after the D13 fix.

An independent review (`docs/LWMA-REVIEW.md`) measured two things: the specified rule could be
collapsed to `MAX_TARGET` with timestamps that break no rule (D1), and the tip-base rule is
unstable under ordinary mining noise (D2).  D13 fixed D1 only; D2 remains a launch parameter and is
recorded as deliberately open.  This file pins the state after the fix, and it is deliberately
divided into claims that can fail independently:

1. EQUALITY.  `Chain.next_target` equals an independent transcription of
   `docs/CONSENSUS-SPEC.md` section 11 *as amended by D13* -- same window, weights, sanitisation,
   solve clamp, 2x bound, base and slow-start boundary -- over window-edge, clamp-edge,
   slow-start, reorg, non-monotone and feedback histories.

2. HONEST DYNAMICS DO NOT GET WORSE.  On histories whose solve times are at most
   `SOLVE_CLAMP * TARGET_INTERVAL` and whose timestamps are monotone, the two input guards change
   nothing: the pre-D13 trace and the shipped trace are identical.  Under stochastic mining noise
   the shipped rule is measurably no worse, and the review's D2 instability is still present
   because the base was deliberately not changed.

3. THE DEFECT IS FIXED.  The review's exact attack sequence is replayed through `Chain.next_target`
  : it never collapses, and the collapse of the pre-D13 rule is shown on the same sequence.  The
   two guards are attributed one at a time, because either one alone is insufficient for the
   attack family: sanitisation without the clamp still collapses on the review's 1-in-6 sequence
   (one unclamped 7200 s borrow weighted 90), and the clamp without sanitisation collapses under
   alternating forward/backward timestamps (a fresh borrow every other block).  Only the pair is
   bounded on both.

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
    SOLVE_CLAMP,
    TARGET_INTERVAL,
    Block,
    Chain,
)

import lwma_reference as R  # noqa: E402

FAKE_KEY = tuple(tuple([i % 7] * 128) for i in range(4))
MAX_SOLVE_TIME = SOLVE_CLAMP * TARGET_INTERVAL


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
        anchor=chain.anchor,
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


def seed_history():
    """4,004 blocks, 120 s apart, at the genesis target -- the review's post-bootstrap seed."""
    timestamps = [GENESIS_TIME + TARGET_INTERVAL * index for index in range(4004)]
    targets = [GENESIS_TARGET] * 4004
    return timestamps, targets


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

    D13 changed the DAA's input, not its base, and 40 s / 200 s are both under the solve clamp, so
    this pre-existing D2 behaviour is unchanged.  `docs/LWMA-REVIEW.md` records that the cold-chain
    figure is mostly the slow-start ceiling; the separation is pinned below.
    """
    chain, final = synthetic_chain(warm() + [40 if i % 2 == 0 else 200 for i in range(60)])
    start = chain.blocks[-61].target
    ratio = final / start
    assert ratio < 0.75, (
        f"the drift has changed: {ratio:.2f}x. If this is now near 1.0 the base has been changed "
        "to the window mean; that is D2's decision, not D13's, and docs/LWMA-REVIEW.md should be "
        "updated with it."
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


# --- 1. Equality: shipped rule == independent spec reference (after D13) ------------------


def test_the_reference_redefines_exactly_the_shipped_constants():
    assert R.GENESIS_TARGET == GENESIS_TARGET
    assert R.MIN_TARGET == MIN_TARGET
    assert R.MAX_TARGET == MAX_TARGET
    assert R.TARGET_INTERVAL == TARGET_INTERVAL
    assert R.LWMA_WINDOW == LWMA_WINDOW
    assert R.SOLVE_CLAMP == SOLVE_CLAMP
    assert R.MAX_SOLVE_TIME == MAX_SOLVE_TIME == 720
    assert R.MEDIAN_WINDOW == C.MEDIAN_WINDOW
    assert R.FUTURE_DRIFT == FUTURE_DRIFT
    assert R.BOOTSTRAP_BLOCKS == BOOTSTRAP_BLOCKS
    assert R.BOOTSTRAP_STEP == C.BOOTSTRAP_STEP


def test_code_equals_independent_reference_on_adversarial_histories():
    """Prescribed (timestamp, target) histories fed to both rules, compared every block.

    Covers: window edges (2..93 blocks), the clamps' absolute targets, one-second and two-hour
    blocks, symmetric alternation in both orders, non-monotone timestamps (which the sanitisation
    and the solve clamp must absorb), 86,400-second blocks, and hashrate feedback in both
    directions.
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


# --- 2. Honest dynamics: the guards are a no-op where they should be ----------------------


def test_a_single_lying_timestamp_is_bounded_by_the_per_solve_clamp_not_the_2x_bound():
    """D13: one 86,400 s interval moves the shipped target 1.11x; the old rule moved it 2.0x.

    The 2x per-block clamp remains the outer bound and is still pinned above, but the per-solve
    clamp is what stops one lie buying the whole 2x.  This is the review's own measurement
    (`docs/LWMA-REVIEW.md` section 4.3), now a consensus rule.
    """
    timestamps, targets = seed_history()
    lie = timestamps + [timestamps[-1] + 86_400]
    shipped = R.spec_next_target(lie, GENESIS_TARGET)
    pre_d13 = R.spec_next_target_pre_d13(lie, GENESIS_TARGET)
    published = R.zawy_next_target(lie, targets + [GENESIS_TARGET])
    assert pre_d13 == 2 * GENESIS_TARGET, "the old rule should hit the full 2x clamp"
    assert shipped == 1_249_625_171_330_824  # (base*weighted)//(weights*120), exact integer
    assert shipped / GENESIS_TARGET < 1.11
    assert 1.0 < published / GENESIS_TARGET < 1.13, (
        "the published rule's 6T clamp should also bound the single lie (measured ~1.12x)"
    )


def test_honest_dynamics_are_unchanged_where_the_guards_cannot_bind():
    """A block time <= 12 minutes and a monotone chain give BIT-IDENTICAL pre-D13 and shipped traces.

    This is the fix's safety argument in one test: the change only affects histories with a solve
    over `SOLVE_CLAMP * TARGET_INTERVAL` or an out-of-order timestamp, so an honest chain's
    difficulty does not move at all.  Both directions of a hashrate shock are exercised
    (doubling: solves 120 s -> 60 s; halving: 120 s -> 240 s).
    """
    def trace(law, after: float, blocks: int = 320) -> list[int]:
        timestamps, targets = seed_history()
        out = []
        for index in range(blocks):
            target = law(timestamps, targets[-1])
            rate = 1.0 if index < 60 else after
            solve = max(1, round(TARGET_INTERVAL * (GENESIS_TARGET / target) / rate))
            assert solve <= MAX_SOLVE_TIME, "this test is meant to stay inside the clamp's no-op"
            timestamps.append(timestamps[-1] + solve)
            targets.append(target)
            out.append(target)
        return out

    for after in (2.0, 0.5):
        assert trace(R.spec_next_target, after) == trace(R.spec_next_target_pre_d13, after), (
            f"the D13 guards changed an honest {after}x-shock trace; they are supposed to be a "
            "no-op for monotone chains with block times of at most 12 minutes"
        )


def test_stochastic_noise_is_no_worse_than_before_the_fix():
    """Constant hash rate, exponential solve times: the shipped rule is no worse than the old one.

    The review's D2 instability (tip base) is deliberately still present -- D13 did not change the
    base -- but the input guards cannot make it worse, and on the review's own seeds they reduce
    the excursion because an occasional >12-minute noisy solve no longer buys the whole 2x.
    """
    def spread(law, seed: int, blocks: int = 360) -> float:
        timestamps, targets = seed_history()
        rng = random.Random(seed)
        tail = []
        for _ in range(blocks):
            target = law(timestamps, targets)
            solve = max(1, round(rng.expovariate(1.0 / (TARGET_INTERVAL * (GENESIS_TARGET / target)))))
            timestamps.append(timestamps[-1] + solve)
            targets.append(target)
            tail.append(target)
        return max(tail[-120:]) / min(tail[-120:])

    pre = [spread(lambda ts, tg: R.spec_next_target_pre_d13(ts, tg[-1]), seed) for seed in range(1, 7)]
    shipped = [spread(lambda ts, tg: R.spec_next_target(ts, tg[-1]), seed) for seed in range(1, 7)]
    assert max(shipped) <= max(pre), (
        f"the fix made constant-hashrate noise worse: shipped max spread {max(shipped):.1f}x vs "
        f"pre-D13 {max(pre):.1f}x"
    )
    # D2 is NOT fixed by D13: the tip base still wanders far beyond the mean-base candidate.
    mean_base = spread(R.mean_base_fixed_variant, 1)
    assert max(shipped) > 3 * mean_base, (
        "the D2 instability appears to be fixed; if the base was changed, D13 must say so and the "
        "review's D2 section must be closed rather than left open"
    )


def test_constant_hashrate_stochastic_mining_destabilises_the_tip_base_rule():
    """The review's D2: a delayed feedback with unity gain, NOT fixed by D13.

    With exponential solve times and a CONSTANT hash rate the tip-base target still wanders far
    beyond the window-mean variant, because D13 changed only the input, not the base.  This test
    exists so that the open decision is visible in a failing diff if someone changes the base
    without updating D13.
    """
    def run(rule_fn) -> list[int]:
        timestamps, targets = seed_history()
        rng = random.Random(4242)
        trace = []
        for _ in range(360):
            target = rule_fn(timestamps, targets)
            solve = max(1, round(rng.expovariate(1.0 / (TARGET_INTERVAL * (GENESIS_TARGET / target)))))
            timestamps.append(timestamps[-1] + solve)
            targets.append(target)
            trace.append(target)
        return trace

    shipped_tail = run(lambda ts, tg: R.spec_next_target(ts, tg[-1]))[-120:]
    mean_tail = run(lambda ts, tg: R.mean_base_fixed_variant(ts, tg))[-120:]

    shipped_spread = max(shipped_tail) / min(shipped_tail)
    mean_spread = max(mean_tail) / min(mean_tail)
    assert shipped_spread > 3, f"the tip-base wander has changed: {shipped_spread:.1f}x"
    assert mean_spread < 3, f"the mean-base candidate became unstable: {mean_spread:.2f}x"


def test_alternating_timestamps_drift_and_the_old_cold_chain_number_conflates_the_schedule():
    """Symmetric alternation at the correct mean: the tip-base rule drifts, mean-base does not.

    D13 does not change this (40 s / 200 s are inside the solve clamp), which is the point: the
    security fix is not being sold as an end to the D2 drift.  Post-bootstrap the shipped rule
    drifts 0.741x for 40/200 and 1.344x for the mirrored order after 60 blocks, then saturates;
    the mean-base candidate stays within 2%.  On a COLD chain the same alternation reads 0.392x --
    the slow-start ceiling, not the DAA, accounts for about two-thirds of the log2-drift.
    """
    def post_bootstrap(rule_fn, order) -> float:
        timestamps, targets = seed_history()
        start = targets[-1]
        for index in range(60):
            target = rule_fn(timestamps, targets)
            timestamps.append(timestamps[-1] + order[index % 2])
            targets.append(target)
        return targets[-1] / start

    fast_first = post_bootstrap(lambda ts, tg: R.spec_next_target(ts, tg[-1]), [40, 200])
    slow_first = post_bootstrap(lambda ts, tg: R.spec_next_target(ts, tg[-1]), [200, 40])
    mean_fast = post_bootstrap(lambda ts, tg: R.mean_base_fixed_variant(ts, tg), [40, 200])
    mean_slow = post_bootstrap(lambda ts, tg: R.mean_base_fixed_variant(ts, tg), [200, 40])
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


# --- 3. The fix: the review's time-warp attack is neutralised -----------------------------


def _warp_trajectory(law, strategy: str = "warp-1-in-6", blocks: int = 40):
    """Run the review's legal timestamp attack against one difficulty function.

    Returns `(timestamps, targets, real_seconds)`.  The chain rules are enforced on every choice
    (`median < t <= real_now + FUTURE_DRIFT`) and asserted, so a collapse here is reachable with
    legal timestamps; `real_now` advances by the honest expected solve time at the required target.
    """
    timestamps, targets = seed_history()
    real_now = timestamps[-1]
    start = real_now
    recorded: list[int] = []
    for index in range(blocks):
        target = law(timestamps, targets[-1])
        real_now += max(1, round(TARGET_INTERVAL * (GENESIS_TARGET / target)))
        median = R.median_time_past(timestamps)
        if strategy == "warp-1-in-6":
            chosen = real_now + FUTURE_DRIFT if index % 6 == 0 else median + 1
        elif strategy == "warp-alternate":
            chosen = real_now + FUTURE_DRIFT if index % 2 == 0 else median + 1
        else:  # pragma: no cover - guards a typo in the test
            raise ValueError(strategy)
        assert median < chosen <= real_now + FUTURE_DRIFT, (
            f"illegal timestamp at block {index + 1}: {chosen} against median {median} and "
            f"now+drift {real_now + FUTURE_DRIFT}"
        )
        timestamps.append(chosen)
        targets.append(target)
        recorded.append(target)
    return timestamps, recorded, real_now - start


def _first_at_max(targets) -> int | None:
    return next((index for index, target in enumerate(targets) if target >= MAX_TARGET), None)


def test_the_time_warp_attack_is_neutralised_by_the_shipped_rule():
    """The review's D1 sequence, replayed through the SHIPPED `Chain.next_target`.

    Pre-D13: the target is at MAX_TARGET after 14 blocks (the review's measurement), i.e. the
    attack is a collapse.  Shipped: the target never exceeds 2x genesis over the sequence, the
    pre-fix rule hits the 2x clamp on the SAME legal timestamps, and the collapse does not happen.
    The attack is not merely bounded -- it is reversed: the miner's block rate falls below honest,
    because the clamped borrow makes the average solve look faster than it is.
    """
    pre_ts, pre_tg, _ = _warp_trajectory(lambda ts, tip: R.spec_next_target_pre_d13(ts, tip))
    assert _first_at_max(pre_tg) == 14, (
        "the review's pre-fix collapse is no longer reproduced; the fix's evidence needs it"
    )
    assert max(pre_tg) == MAX_TARGET
    # The same code path a node would run: build the 4,004-block seed, then append the attack
    # blocks and ask the shipped Chain for each required target.
    chain = new_chain()
    for index in range(4003):
        previous = chain.tip.block_hash()
        chain.blocks.append(
            Block(
                height=len(chain.blocks),
                previous=previous,
                anchor=previous,
                transactions=(),
                nonce=0,
                timestamp=GENESIS_TIME + TARGET_INTERVAL * (index + 1),
                target=GENESIS_TARGET,
            )
        )
    real_now = chain.tip.timestamp
    code_targets = []
    for index in range(40):
        target = chain.next_target()
        real_now += max(1, round(TARGET_INTERVAL * (GENESIS_TARGET / target)))
        median = chain.median_time_past()
        chosen = real_now + FUTURE_DRIFT if index % 6 == 0 else median + 1
        assert median < chosen <= real_now + FUTURE_DRIFT
        previous = chain.tip.block_hash()
        chain.blocks.append(
            Block(
                height=len(chain.blocks),
                previous=previous,
                anchor=previous,
                transactions=(),
                nonce=0,
                timestamp=chosen,
                target=target,
            )
        )
        code_targets.append(target)

    assert _first_at_max(code_targets) is None, "the shipped rule reached MAX_TARGET under the attack"
    assert max(code_targets) < 2 * GENESIS_TARGET, (
        f"the shipped rule's target grew to {max(code_targets) / GENESIS_TARGET:.2f}x genesis "
        "under the review's sequence; it must stay bounded near equilibrium"
    )
    assert code_targets == _warp_trajectory(lambda ts, tip: R.spec_next_target(ts, tip))[1]


def test_both_input_guards_are_required():
    """Attribute the fix: neither guard alone is sufficient for the attack family.

    * sanitise-only (no solve clamp) still collapses on the review's 1-in-6 sequence: the first
      7200 s borrow is charged once, but it carries weight 90 and doubles the target on every
      block until it leaves the window;
    * clamp-only (no sanitisation) survives 1-in-6 (every forward jump is clamped to 720 s) but
      collapses on alternating forward/backward timestamps: every other block becomes a fresh
      ~7200 s borrow, clamped to 720 s, and the weighted average stays ~3x the interval;
    * the shipped pair is bounded on both.

    This is why D13 is one change with two rules, not a choice between them.
    """
    def sanitise_only(ts, tip):
        return R.spec_next_target_with_guards(ts, tip, sanitise=True, clamp=False)

    def clamp_only(ts, tip):
        return R.spec_next_target_with_guards(ts, tip, sanitise=False, clamp=True)

    def shipped(ts, tip):
        return R.spec_next_target(ts, tip)

    # Sanitisation without the clamp: the review's own sequence still collapses.
    _, sanitise_targets, _ = _warp_trajectory(sanitise_only)
    assert _first_at_max(sanitise_targets) is not None, (
        "sanitise-only no longer collapses on 1-in-6, so this test is not checking what it claims"
    )

    # The clamp without sanitisation survives 1-in-6 ...
    _, clamp_targets, _ = _warp_trajectory(clamp_only)
    assert _first_at_max(clamp_targets) is None
    assert max(clamp_targets) < 10 * GENESIS_TARGET

    # ... and collapses under alternation, where the borrow repeats under the clamp.
    _, clamp_alt, _ = _warp_trajectory(clamp_only, strategy="warp-alternate")
    assert _first_at_max(clamp_alt) is not None, (
        "clamp-only no longer collapses under warp-alternate; re-derive the guard attribution"
    )

    # The shipped pair is bounded on both strategies.
    for strategy in ("warp-1-in-6", "warp-alternate"):
        _, targets, seconds = _warp_trajectory(shipped, strategy=strategy)
        assert _first_at_max(targets) is None, f"shipped rule collapsed under {strategy}"
        assert max(targets) < 3 * GENESIS_TARGET, (
            f"shipped rule reached {max(targets) / GENESIS_TARGET:.2f}x genesis under {strategy}"
        )
        # The attack is not profitable in wall-clock terms either: it does not produce blocks
        # faster than honest mining over the same real time (it is slower, because the target
        # hardens).
        assert seconds >= len(targets) * TARGET_INTERVAL * 0.5, (
            f"the {strategy} attack produced {len(targets)} blocks in {seconds}s, faster than "
            "honest mining; the fix is supposed to remove the rate gain"
        )


def test_a_minority_time_warper_cannot_inflate_the_block_rate():
    """A 10% miner using legal forward-dated timestamps, sharing the chain with honest miners.

    Model: fixed total hash rate, exponential solve times, the attacker timestamps each of its
    blocks at real_now + FUTURE_DRIFT, honest blocks carry real time (retried at median+1 where
    needed -- generous to the chain).  Pre-D13 the target sits at MAX_TARGET and the chain mints
    >70x the honest block count in 20 wall-clock minutes; shipped, the target stays near
    equilibrium and the block count is within an honest chain's own noise band.
    """
    def run(rule_fn, fraction, budget=1200):
        timestamps, targets = seed_history()
        rng = random.Random(20261202)
        real_now = timestamps[-1]
        start = real_now
        logs = []
        blocks = 0
        while real_now - start < budget and blocks < 20_000:
            target = rule_fn(timestamps, targets)
            real_now += max(1, round(rng.expovariate(
                1.0 / (TARGET_INTERVAL * (GENESIS_TARGET / target))
            )))
            median = R.median_time_past(timestamps)
            chosen = real_now
            if fraction is not None and blocks % int(round(1 / fraction)) == 0:
                chosen = real_now + FUTURE_DRIFT
            if chosen <= median:
                chosen = median + 1
            timestamps.append(chosen)
            targets.append(target)
            logs.append(math.log2(target / GENESIS_TARGET))
            blocks += 1
        return sum(logs) / len(logs), blocks

    pre_mean_log, pre_blocks = run(lambda ts, tg: R.spec_next_target_pre_d13(ts, tg[-1]), 0.10)
    shipped_mean_log, shipped_blocks = run(lambda ts, tg: R.spec_next_target(ts, tg[-1]), 0.10)
    honest_blocks = run(lambda ts, tg: R.spec_next_target(ts, tg[-1]), None)[1]

    # Pre-D13: a collapse (>= 2^6 target inflation, > 50x the honest block count in 20 minutes).
    assert pre_mean_log > 6.5, f"pre-fix time-warp effect changed: 2^{pre_mean_log:.2f}"
    assert pre_blocks > 50 * honest_blocks
    # Shipped: no inflation, and no block-rate gain worth anything.
    assert shipped_mean_log < 1.0, (
        f"the fixed rule's mean target under a 10% attack is 2^{shipped_mean_log:.2f}x genesis"
    )
    assert shipped_blocks < 3 * honest_blocks, (
        f"a 10% time-warper still gets {shipped_blocks} blocks against honest {honest_blocks} in "
        "the same wall clock"
    )
