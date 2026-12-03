"""L-4 dynamics: what the difficulty rule DOES, as opposed to whether it is the documented rule.

`lwma_differential.py` establishes that the shipped rule is exactly the rule written in
`docs/CONSENSUS-SPEC.md` section 11.  This file answers the other, separate question: is that
rule a good algorithm?  Equality with a nonstandard variant proves nothing about safety, so
what follows is measured behaviour against four references:

    shipped      the D13 rule: monotone timestamp sanitisation + per-solve clamp, tip-target base
    pre-fix      the rule as specified before D13 (raw intervals floored at 1 s, no solve
                 ceiling).  This is the "before" arm of every before/after table; no node runs it.
    mean-base    the shipped D13 rule with ONE further change: base = mean of the window targets.
                 This is the candidate fix for the review's D2, deliberately NOT shipped by D13.
    published    Zawy's published LWMA-1 (`zawy_next_target`): mean-difficulty base,
                 per-solve clamp to 6T, `L < N*N*T/20` floor, 99/100 factor, no 2x clamp

The point of shipping `pre-fix` and `mean-base` in the same harness is that D13 is a security fix
and only a security fix: the tables show the defect closing (pre-fix -> shipped) without claiming
the D2 instability is fixed, and show the deferred candidate's numbers so that decision can be
made on evidence rather than on the same simulation being re-derived.

All simulations are of the *rule*, not of a real network.  The mining model is
`solve_time = TARGET_INTERVAL * (GENESIS_TARGET / target) / hash_rate`, i.e. expected hashes
are proportional to 1/target.  Two solve models are reported: deterministic (rounded expected
value) and stochastic (exponential inter-arrival, the actual mining distribution).  The
stochastic model matters: it is the one in which noise amplification is visible.

DISCLOSURE about the state.  Simulations that measure behaviour *after* the slow start seed the
history with 4,004 synthetic blocks at the genesis target and a 120 s interval.  Those seed
targets are not a valid bootstrap chain (the schedule would have forced harder targets between
1800 and 4000); the difficulty rule reads only the last 90 timestamps and the tip target, so
the seed's legality is irrelevant to what is measured, but it is not a chain -- it is a
function-level experiment.  Section 6 is a real from-genesis simulation, slow start included.

Numbers printed here are cited in `docs/LWMA-REVIEW.md` (as the pre-fix measurement) and in the
D13 resolution section added to that review after the fix.
"""

from __future__ import annotations

import json
import math
import random
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

import lwma_reference as R  # noqa: E402

T = R.TARGET_INTERVAL
GENESIS = R.GENESIS_TARGET
MIN_TARGET = R.MIN_TARGET
MAX_TARGET = R.MAX_TARGET
FUTURE_DRIFT = R.FUTURE_DRIFT

#: A post-bootstrap synthetic history: 4,004 blocks, 120 s apart, at the genesis target.
#: See the module docstring for why this is a function-level seed, not a valid chain.
SEED_BLOCKS = 4004
SEED_TARGET = GENESIS
DESIGN_RATE = 2.0**18  #: mines MIN_TARGET in 120 s, i.e. the slow-start schedule's assumption


def rule_pre_fix(timestamps: list[int], targets: list[int]) -> int:
    return R.spec_next_target_pre_d13(timestamps, targets[-1])


def rule_shipped(timestamps: list[int], targets: list[int]) -> int:
    return R.spec_next_target(timestamps, targets[-1])


def rule_mean_base(timestamps: list[int], targets: list[int]) -> int:
    return R.mean_base_fixed_variant(timestamps, targets)


def rule_published(timestamps: list[int], targets: list[int]) -> int:
    return R.zawy_next_target(timestamps, targets)


RULES = {
    "pre-fix": rule_pre_fix,
    "shipped": rule_shipped,
    "mean-base": rule_mean_base,
    "published": rule_published,
}


def seed_history() -> tuple[list[int], list[int]]:
    timestamps = [R.GENESIS_TIME]
    for _ in range(SEED_BLOCKS - 1):
        timestamps.append(timestamps[-1] + T)
    return timestamps, [SEED_TARGET] * SEED_BLOCKS


def deterministic_solver(mean_solve: float) -> int:
    return max(1, round(mean_solve))


def exponential_solver(rng: random.Random):
    def solve(mean_solve: float) -> int:
        return max(1, round(rng.expovariate(1.0 / mean_solve)))

    return solve


def simulate_feedback(rule: str, hashrate_at, solver, blocks: int) -> dict:
    """Feed the rule a hashrate schedule; the rule's own output sets each block's target."""
    timestamps, targets = seed_history()
    trace: list[int] = []
    solves: list[int] = []
    for index in range(blocks):
        target = RULES[rule](timestamps, targets)
        mean_solve = T * (GENESIS / target) / max(hashrate_at(index), 1e-300)
        solve = solver(mean_solve)
        timestamps.append(timestamps[-1] + solve)
        targets.append(target)
        trace.append(target)
        solves.append(solve)
    return {"targets": trace, "solves": solves}


def log2(value: float) -> float:
    return math.log2(value)


def response_metrics(trace: list[int], solves: list[int], ideal: float, shock: int) -> dict:
    """Response time, overshoot and oscillation of a target trace after a hashrate shock."""
    errors = [log2(target / ideal) for target in trace]
    tail = trace[-100:]
    tail_errors = errors[-100:]

    def settle(band_bits: float) -> int | None:
        for index in range(shock, len(errors)):
            if all(abs(error) <= band_bits for error in errors[index:]):
                return index - shock
        return None

    crossing = next((i for i in range(shock, len(errors)) if errors[i] <= 0.0), None)
    easier_after_cross = (
        max(errors[crossing:]) if crossing is not None and crossing < len(errors) else 0.0
    )
    return {
        "settle_5pct_blocks": settle(0.072),  # log2(1.05)
        "settle_10pct_blocks": settle(0.152),  # log2(1.10)
        "max_undershoot_bits": -min(0.0, min(errors[shock:])),
        "easier_overshoot_bits_after_cross": easier_after_cross,
        "final_error_bits": errors[-1],
        "steady_spread_x": max(tail) / min(tail),
        "steady_std_bits": statistics.pstdev(tail_errors),
        "steady_mean_block_time": sum(solves[-100:]) / min(100, len(solves)),
    }


# --- 1. Clamps -----------------------------------------------------------------------------

def single_lie_move(rule: str, interval: int) -> float:
    """Target movement from ONE block carrying an extreme interval, from a warm steady state."""
    timestamps, targets = seed_history()
    target = RULES[rule](timestamps, targets)  # the next block's required target, == GENESIS
    timestamps.append(timestamps[-1] + interval)
    targets.append(target)
    return RULES[rule](timestamps, targets) / target


def hashrate_stress_report(blocks: int = 300) -> dict:
    """Closed loop with a hash rate 2^20 too high, and 2^-20 too low.

    This is the physically meaningful clamp test: the block's real solve time follows from the
    hashrate and the required target, rather than being dictated.
    """
    report = {}
    for rule in RULES:
        for label, rate in (("hashrate_x2^20", 2.0**20), ("hashrate_div2^20", 2.0**-20)):
            result = simulate_feedback(rule, lambda _i, rate=rate: rate, deterministic_solver, blocks)
            trace = result["targets"]
            ratios = [trace[i] / trace[i - 1] for i in range(1, len(trace))]
            hit = None
            for index, target in enumerate(trace, start=1):
                if (rate > 1 and target <= MIN_TARGET) or (rate < 1 and target >= MAX_TARGET):
                    hit = index
                    break
            report[f"{rule} {label}"] = {
                "blocks_to_clamp": hit,
                "max_ratio_per_block": max(ratios),
                "min_ratio_per_block": min(ratios),
                "real_seconds_to_clamp": sum(result["solves"][:hit]) if hit else None,
                "target_at_300_log2": log2(trace[-1]),
                "mean_block_time_300": sum(result["solves"][-50:]) / 50,
            }
    return report


# --- 2/3. Hashrate shock, and the no-shock noise baseline ---------------------------------

def shock_scenario(rule: str, solver_factory, before: float, after: float, warmup: int = 60, blocks: int = 320) -> dict:
    solver = solver_factory()
    hashrate_at = lambda index: before if index < warmup else after  # noqa: E731
    result = simulate_feedback(rule, hashrate_at, solver, blocks)
    ideal = GENESIS / after
    return response_metrics(result["targets"], result["solves"], ideal, warmup)


def noise_baseline(blocks: int = 360, runs: int = 12) -> dict:
    """Constant hash rate, stochastic mining: how much does the difficulty wander on its own?"""
    report = {}
    for rule in RULES:
        spreads = []
        stds = []
        block_times = []
        at_clamp = []
        beyond_2x = []
        for seed in range(1, runs + 1):
            solver = exponential_solver(random.Random(1000 + seed))
            result = simulate_feedback(rule, lambda _i: 1.0, solver, blocks)
            tail = result["targets"][-120:]
            spreads.append(max(tail) / min(tail))
            stds.append(statistics.pstdev([log2(target / GENESIS) for target in tail]))
            block_times.append(sum(result["solves"][-100:]) / 100)
            at_clamp.append(
                sum(1 for target in tail if target <= MIN_TARGET or target >= MAX_TARGET) / len(tail)
            )
            beyond_2x.append(
                sum(1 for target in tail if target > 2 * GENESIS or target < GENESIS / 2) / len(tail)
            )
        report[rule] = {
            "median_spread_x": statistics.median(spreads),
            "max_spread_x": max(spreads),
            "median_std_bits": statistics.median(stds),
            "median_mean_block_time": statistics.median(block_times),
            "median_fraction_at_absolute_clamp": statistics.median(at_clamp),
            "median_fraction_beyond_2x": statistics.median(beyond_2x),
            "spreads": spreads,
        }
    return report


def ship_code_check(blocks: int = 240, seed: int = 1) -> dict:
    """Replay one stochastic trajectory through the SHIPPED Chain.next_target, not the reference.

    The differential test already proves the two functions equal for prescribed histories.  This
    closes the loop on the dynamics: the measured trajectory is what the shipped rule produces,
    including its own feedback.
    """
    from radix_testnet import chain as C
    from radix_testnet import params as P
    from radix_testnet.chain import Block, Chain

    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    key = tuple(tuple([i % 7] * 128) for i in range(4))
    chain.genesis([(key, 1000)])
    for index in range(SEED_BLOCKS - 1):
        previous = chain.tip.block_hash()
        chain.blocks.append(
            Block(
                height=len(chain.blocks),
                previous=previous,
                anchor=previous,
                transactions=(),
                nonce=0,
                timestamp=R.GENESIS_TIME + T * (index + 1),
                target=SEED_TARGET,
            )
        )

    solver = exponential_solver(random.Random(seed))
    reference = simulate_feedback("shipped", lambda _i: 1.0, exponential_solver(random.Random(seed)), blocks)
    shipped_targets = []
    for _ in range(blocks):
        target = chain.next_target()
        solve = solver(T * (GENESIS / target))
        previous = chain.tip.block_hash()
        chain.blocks.append(
            Block(
                height=len(chain.blocks),
                previous=previous,
                anchor=previous,
                transactions=(),
                nonce=0,
                timestamp=chain.tip.timestamp + solve,
                target=target,
            )
        )
        shipped_targets.append(target)
    return {
        "blocks": blocks,
        "identical": shipped_targets == reference["targets"],
        "shipped_tail_spread_x": max(shipped_targets[-120:]) / min(shipped_targets[-120:]),
    }


# --- 4. Symmetric alternation ------------------------------------------------------------

def alternation_post_bootstrap(blocks: int = 200) -> dict:
    """A solo miner at exactly the right average rate, faking symmetric timestamps, post-bootstrap.

    Alternating 40 s / 200 s has a mean of exactly the interval, so a neutral rule holds the
    target.  Post-bootstrap there is no schedule to confuse the measurement: this is the tip-base
    deviation on its own.
    """
    report = {}
    for rule in RULES:
        for order, pattern in (("40/200", [40, 200]), ("200/40", [200, 40])):
            timestamps, targets = seed_history()
            start_target = targets[-1]
            trace = []
            for index in range(blocks):
                target = RULES[rule](timestamps, targets)
                timestamps.append(timestamps[-1] + pattern[index % 2])
                targets.append(target)
                trace.append(target)
            report[f"{rule} {order}"] = {
                "target_after_60_blocks": trace[59] / start_target,
                "target_after_200_blocks": trace[-1] / start_target,
                "max_target": max(trace) / start_target,
                "min_target": min(trace) / start_target,
            }
    return report


def alternation_during_bootstrap(blocks: int = 60) -> dict:
    """The same alternation inside the slow start, which is what the old review measured.

    The old review's 0.39x figure came from a cold chain at height ~92, where the slow-start
    schedule caps the target at GENESIS >> (height // 100) and contributes to the drift.  This
    function reproduces that setup exactly and separates the two causes: the same alternation
    with and without the slow-start ceiling.
    """
    warm_intervals = [T] * (R.LWMA_WINDOW + 2)
    timestamps = [R.GENESIS_TIME]
    targets = [GENESIS]
    for interval in warm_intervals:
        timestamps.append(timestamps[-1] + interval)
        targets.append(GENESIS)
    report = {}
    for use_ceiling in (True, False):
        run_ts = list(timestamps)
        run_tg = list(targets)
        start_target = run_tg[-1]
        trace = []
        for index in range(blocks):
            if use_ceiling:
                target = R.spec_next_target(run_ts, run_tg[-1])  # next_height = len(run_ts) < 4000
            else:
                target = R.spec_next_target(run_ts, run_tg[-1], next_height=4000)
            run_ts.append(run_ts[-1] + ([40, 200][index % 2]))
            run_tg.append(target)
            trace.append(target)
        report["with bootstrap ceiling" if use_ceiling else "without bootstrap ceiling"] = {
            "final_over_start": trace[-1] / start_target,
        }
    return report


# --- 5. Timestamp attacker ----------------------------------------------------------------

def choose_timestamp(rule: str, timestamps: list[int], targets: list[int], target: int, real_now: int, median: int, strategy: str, index: int = 0) -> int:
    future_cap = real_now + FUTURE_DRIFT
    if strategy == "honest":
        return real_now
    if strategy == "max-future":
        return future_cap
    if strategy == "warp-alternate":
        # Every second block borrows the full future drift; the block between goes as far back
        # as the median rule allows.  Both are legal timestamp choices.
        return future_cap if index % 2 == 0 else median + 1
    if strategy == "warp-1-in-6":
        # One forward jump every six blocks; five blocks at the lowest legal timestamp keeps the
        # 11-block median low enough that the jump stays legal.  Nothing here is a lie relative to
        # the rules the chain enforces -- that is the point.
        return future_cap if index % 6 == 0 else median + 1
    if strategy == "greedy":
        # One-step greedy: among legal timestamps, pick the one that makes the NEXT target the
        # easiest.  A lower bound on what an attacker can do, not the optimum.
        candidates = {median + 1, min(timestamps[-1] + 1, future_cap), real_now, future_cap, future_cap - 1}
        legal = [value for value in candidates if median < value <= future_cap]
        return max(
            legal,
            key=lambda value: (RULES[rule](timestamps + [value], targets + [target]), value),
        )
    raise ValueError(strategy)


def run_miner(rule: str, blocks: int, strategy: str) -> dict:
    """Solo miner with a fixed hash rate; `strategy` chooses each block's timestamp.

    The chain's timestamp rules are enforced on every choice: `t > median_time_past` and
    `t <= real_now + FUTURE_DRIFT`.  `real_now` advances by the block's real solve time, which
    is proportional to the target the rule requires and inversely proportional to the hash
    rate.  Hash rate is fixed at the genesis-120s rate, so an honest run mines a block every
    120 s and the manipulated run is compared in real time, not in block count.
    """
    timestamps, targets = seed_history()
    real_now = timestamps[-1]
    start_real = real_now
    trace: list[int] = []
    recorded: list[int] = []
    offsets: list[int] = []
    median_headroom: list[int] = []
    for index in range(blocks):
        target = RULES[rule](timestamps, targets)
        mean_solve = T * (GENESIS / target)
        real_now = real_now + max(1, round(mean_solve))
        median = R.median_time_past(timestamps)
        chosen = choose_timestamp(rule, timestamps, targets, target, real_now, median, strategy, index)
        assert median < chosen <= real_now + FUTURE_DRIFT, "chosen an illegal timestamp"
        trace.append(target)
        recorded.append(chosen - timestamps[-1])
        offsets.append(chosen - real_now)
        median_headroom.append(chosen - median)
        timestamps.append(chosen)
        targets.append(target)
    return {
        "real_seconds": real_now - start_real,
        "blocks": blocks,
        "minutes_per_block": (real_now - start_real) / blocks / 60.0,
        "final_target_over_genesis": trace[-1] / GENESIS,
        "max_target_over_genesis": max(trace) / GENESIS,
        "min_target_over_genesis": min(trace) / GENESIS,
        "mean_recorded_interval": sum(recorded) / len(recorded),
        "max_future_offset": max(offsets),
        "min_median_headroom": min(median_headroom),
        "first_block_at_MAX_TARGET": next(
            (index for index, target in enumerate(trace) if target >= MAX_TARGET), None
        ),
        "mean_target_over_genesis": math.exp(
            sum(math.log(target / GENESIS) for target in trace) / len(trace)
        ),
    }


def fixed_time_blocks(rule: str, strategy: str, real_budget: int = 36_000) -> int:
    """Blocks a solo miner gets in a fixed wall-clock budget, same hash rate."""
    timestamps, targets = seed_history()
    real_now = timestamps[-1]
    start = real_now
    count = 0
    while real_now - start < real_budget and count < 20_000:
        target = RULES[rule](timestamps, targets)
        mean_solve = T * (GENESIS / target)
        real_now = real_now + max(1, round(mean_solve))
        median = R.median_time_past(timestamps)
        chosen = choose_timestamp(rule, timestamps, targets, target, real_now, median, strategy, count)
        timestamps.append(chosen)
        targets.append(target)
        count += 1
    return count


def time_warp_audit(rule: str = "shipped", blocks: int = 18) -> list[dict]:
    """The first blocks of the 1-in-6 time-warp attack, with the legality of each shown.

    Every row passes both timestamp rules the specification enforces.  If this sequence were
    invalid the attack would not matter; it is not invalid, which is the finding.
    """
    timestamps, targets = seed_history()
    real_now = timestamps[-1]
    rows = []
    for index in range(blocks):
        target = RULES[rule](timestamps, targets)
        mean_solve = T * (GENESIS / target)
        real_now = real_now + max(1, round(mean_solve))
        median = R.median_time_past(timestamps)
        chosen = choose_timestamp(rule, timestamps, targets, target, real_now, median, "warp-1-in-6", index)
        rows.append(
            {
                "block": index + 1,
                "real_now": real_now,
                "timestamp": chosen,
                "offset": chosen - real_now,
                "median_time_past": median,
                "above_median_by": chosen - median,
                "recorded_interval": chosen - timestamps[-1],
                "target_over_genesis": target / GENESIS,
            }
        )
        timestamps.append(chosen)
        targets.append(target)
    return rows


def _run_warp_strategy(law, strategy: str, blocks: int) -> dict:
    """Run one legal timestamp strategy against one difficulty function.

    The chain rules are enforced on every choice (`median < t <= real_now + FUTURE_DRIFT`) and the
    call asserts it, so a collapse measured here is a collapse reachable with legal timestamps.
    `law(timestamps, tip_target)` returns the next target.
    """
    timestamps, targets = seed_history()
    real_now = timestamps[-1]
    start = real_now
    trace: list[int] = []
    for index in range(blocks):
        target = law(timestamps, targets[-1])
        real_now = real_now + max(1, round(T * (GENESIS / target)))
        median = R.median_time_past(timestamps)
        if strategy == "warp-1-in-6":
            chosen = real_now + FUTURE_DRIFT if index % 6 == 0 else median + 1
        elif strategy == "warp-alternate":
            chosen = real_now + FUTURE_DRIFT if index % 2 == 0 else median + 1
        elif strategy == "honest":
            chosen = real_now
        else:
            raise ValueError(strategy)
        assert median < chosen <= real_now + FUTURE_DRIFT, (
            f"the {strategy} strategy chose an illegal timestamp at block {index + 1}: "
            f"{chosen} against median {median} and now+drift {real_now + FUTURE_DRIFT}"
        )
        trace.append(target)
        timestamps.append(chosen)
        targets.append(target)
    first_max = next((index for index, target in enumerate(trace) if target >= MAX_TARGET), None)
    return {
        "blocks": blocks,
        "max_target_over_genesis": max(trace) / GENESIS,
        "min_target_over_genesis": min(trace) / GENESIS,
        "final_target_over_genesis": trace[-1] / GENESIS,
        "first_block_at_MAX_TARGET": first_max,
        "real_hours": (real_now - start) / 3600.0,
        "targets": trace,
    }


def guard_attribution(blocks: int = 40) -> dict:
    """Which D13 guard stops which attack: the review's sequence, one guard at a time.

    Two claims are measured here, because either guard alone looks sufficient for the *specific*
    1-in-6 sequence and only the pair is sufficient for the family:

    * `pre-fix` (neither guard) collapses to `MAX_TARGET` in 14 blocks -- the review's D1.
    * `sanitise-only` still collapses under the same sequence: sanitisation charges the first
      7200 s borrow once, but with no solve ceiling that one charge carries weight 90 and doubles
      the target on every block until it leaves the window.
    * `clamp-only` survives 1-in-6 (each forward jump is clamped to 720 s) but collapses under
      `warp-alternate`, where a forward-dated block is followed by one at median+1: without
      sanitisation every other block records a fresh ~7200 s solve, clamped to 720 s, and the
      weighted average stays ~3x the interval.
    * `shipped` (both guards) is bounded on both strategies: sanitisation makes the borrow a
      one-off, the clamp bounds the one-off to 1.11x of weighted time, and neither sequence ever
      reaches `MAX_TARGET`.

    The numbers are from the same mining model as the rest of the file (real time per block is
    proportional to the target the rule requires), not a network.
    """

    def pre_fix(ts, tip):
        return R.spec_next_target_pre_d13(ts, tip)

    def sanitise_only(ts, tip):
        return R.spec_next_target_with_guards(ts, tip, sanitise=True, clamp=False)

    def clamp_only(ts, tip):
        return R.spec_next_target_with_guards(ts, tip, sanitise=False, clamp=True)

    def shipped(ts, tip):
        return R.spec_next_target(ts, tip)

    laws = {
        "pre-fix": pre_fix,
        "sanitise-only": sanitise_only,
        "clamp-only": clamp_only,
        "shipped-both": shipped,
    }
    report = {}
    for name, law in laws.items():
        for strategy in ("warp-1-in-6", "warp-alternate"):
            report[f"{name} {strategy}"] = _run_warp_strategy(law, strategy, blocks)
    return report


def shipped_code_warp(blocks: int = 40) -> dict:
    """Replay the review's legal warp sequence through the SHIPPED `Chain.next_target`.

    The whole point of the fix is what a node actually computes, not what a reference computes.
    The blocks are appended directly (no proofs, no state roots) because the difficulty rule reads
    only timestamps and targets; every chosen timestamp is checked against the two block rules
    exactly as `Chain.append` checks them.
    """
    from radix_testnet import chain as C
    from radix_testnet import params as P
    from radix_testnet.chain import Block, Chain

    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    key = tuple(tuple([i % 7] * 128) for i in range(4))
    chain.genesis([(key, 1000)])
    for index in range(SEED_BLOCKS - 1):
        previous = chain.tip.block_hash()
        chain.blocks.append(
            Block(
                height=len(chain.blocks),
                previous=previous,
                anchor=previous,
                transactions=(),
                nonce=0,
                timestamp=R.GENESIS_TIME + T * (index + 1),
                target=SEED_TARGET,
            )
        )

    real_now = chain.tip.timestamp
    start = real_now
    trace: list[int] = []
    illegal = 0
    for index in range(blocks):
        target = chain.next_target()
        real_now = real_now + max(1, round(T * (GENESIS / target)))
        median = chain.median_time_past()
        chosen = real_now + FUTURE_DRIFT if index % 6 == 0 else median + 1
        if not (median < chosen <= real_now + FUTURE_DRIFT):
            illegal += 1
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
        trace.append(target)
    first_max = next((index for index, target in enumerate(trace) if target >= MAX_TARGET), None)
    reference = _run_warp_strategy(
        lambda ts, tip: R.spec_next_target(ts, tip), "warp-1-in-6", blocks
    )
    return {
        "blocks": blocks,
        "illegal_timestamps": illegal,
        "max_target_over_genesis": max(trace) / GENESIS,
        "final_target_over_genesis": trace[-1] / GENESIS,
        "first_block_at_MAX_TARGET": first_max,
        "real_hours": (real_now - start) / 3600.0,
        "matches_reference": trace == reference["targets"],
    }


def mixed_attacker_report(budget_seconds: int = 7200, fractions=(0.10, 0.25, 0.50)) -> dict:
    """A MINORITY time-warper sharing the chain with honest miners.

    Model: total hash rate is fixed, so the real solve time of every block is exponential with
    mean `T * GENESIS / target`; a block is produced by the attacker with probability `fraction`,
    by an honest miner otherwise.  The attacker timestamps every block it produces at
    `real_now + FUTURE_DRIFT`; honest blocks carry the honest wall clock, and when that is not
    above median-time-past the honest miner is modelled as retrying at `median + 1` (generous to
    the chain: real honest nodes would refuse their own block and wait).  This measures how much
    a MINORITY attacker gains, which is the severity question the solo case cannot answer.

    Caveat: propagation, orphan rates and the honest miners' reaction to the difficulty collapse
    are not modelled.  The timestamp rules are enforced exactly.
    """
    import random as _random

    report = {}
    for rule in RULES:
        for fraction in fractions:
            for seed in (11, 12, 13):
                rng = _random.Random(seed + int(fraction * 100))
                timestamps, targets = seed_history()
                real_now = timestamps[-1]
                start = real_now
                trace = []
                attacker_own = 0
                honest_own = 0
                while real_now - start < budget_seconds and len(trace) < 40_000:
                    target = RULES[rule](timestamps, targets)
                    mean_solve = T * (GENESIS / target)
                    real_now = real_now + max(1, round(rng.expovariate(1.0 / mean_solve)))
                    median = R.median_time_past(timestamps)
                    attacker = (len(trace) % int(round(1 / fraction)) == 0) if fraction < 1 else True
                    if attacker:
                        attacker_own += 1
                        chosen = real_now + FUTURE_DRIFT
                    else:
                        honest_own += 1
                        chosen = real_now
                    if chosen <= median:
                        chosen = median + 1
                    trace.append(target)
                    timestamps.append(chosen)
                    targets.append(target)
                key = f"{rule} f={fraction:.2f}"
                row = {
                    "mean_target_over_genesis": math.exp(
                        sum(math.log(target / GENESIS) for target in trace) / len(trace)
                    ),
                    "max_target_over_genesis": max(trace) / GENESIS,
                    "blocks_in_budget": len(trace),
                    "attacker_blocks_in_budget": attacker_own,
                    "honest_blocks_in_budget": honest_own,
                    "hours": (real_now - start) / 3600.0,
                }
                if key not in report:
                    report[key] = {"runs": []}
                report[key]["runs"].append(row)
    for key, value in report.items():
        runs = value["runs"]
        value["mean_target_over_genesis"] = statistics.median(
            row["mean_target_over_genesis"] for row in runs
        )
        value["max_target_over_genesis"] = max(row["max_target_over_genesis"] for row in runs)
        value["blocks_in_budget"] = statistics.median(row["blocks_in_budget"] for row in runs)
        value["attacker_blocks_in_budget"] = statistics.median(
            row["attacker_blocks_in_budget"] for row in runs
        )
        value["honest_blocks_in_budget"] = statistics.median(
            row["honest_blocks_in_budget"] for row in runs
        )
        value["hours"] = statistics.median(row["hours"] for row in runs)
    return report


def attacker_report() -> dict:
    report = {}
    for rule in RULES:
        for strategy in ("honest", "max-future", "greedy", "warp-alternate", "warp-1-in-6"):
            report[f"{rule} {strategy}"] = run_miner(rule, 300, strategy)
            report[f"{rule} blocks_per_10h {strategy}"] = fixed_time_blocks(rule, strategy)
    return report


# --- 6. Slow start ------------------------------------------------------------------------

def from_genesis(rate: float, blocks: int = 4000, law=None) -> dict:
    """A real from-genesis chain simulation under the shipped rule, slow start included."""
    law = R.spec_next_target if law is None else law
    timestamps = [R.GENESIS_TIME]
    targets = [GENESIS]
    block_times: list[int] = []
    for _ in range(blocks):
        target = law(timestamps, targets[-1])  # next_height = len(timestamps)
        solve = max(1, round(T * (GENESIS / target) / rate))
        timestamps.append(timestamps[-1] + solve)
        targets.append(target)
        block_times.append(solve)
    return {"timestamps": timestamps, "targets": targets, "block_times": block_times}


def slow_start_table() -> dict:
    """When does the schedule bind, and what does it cost?

    Hash rates are multiples of the rate that mines the GENESIS target at 120 s.  The schedule
    becomes harder than the measured equilibrium target after `100*log2(rate)` blocks, and
    reaches MIN_TARGET at height 1,800.  Below the design rate (2^18) that means the chain is
    forced slower than its hash rate supports; the absolute MIN_TARGET clamp then pins it.
    """
    report = {}
    for exponent in (0, 6, 9, 12, 15, 18, 24):
        rate = 2.0**exponent
        sim = from_genesis(rate)
        block_times = sim["block_times"]
        targets = sim["targets"]

        def hours_to(height: int) -> float:
            return sum(block_times[:height]) / 3600.0

        # First height from which the target stays at MIN_TARGET through height 3,999: for rates
        # at or above the design rate this is the absolute clamp, not the schedule.
        stays_at_min = None
        for index in range(3999, -1, -1):
            if targets[index] <= MIN_TARGET:
                stays_at_min = index
            else:
                break
        report[f"rate=2^{exponent}"] = {
            "block_time_at_height_500": block_times[499],
            "block_time_at_height_1000": block_times[999],
            "block_time_at_height_1800": block_times[1799],
            "block_time_at_height_3999": block_times[3998],
            "hours_to_height_1800": hours_to(1800),
            "days_to_height_4000": hours_to(4000) / 24.0,
            "target_at_1800_over_MIN": targets[1800] / MIN_TARGET,
            "stays_at_MIN_from": stays_at_min,
        }
    return report


def recovery_after_bootstrap() -> dict:
    """If the schedule held the target at MIN_TARGET, how long after height 4000 does it ease?

    Rate 2^12 is below the design rate, so the schedule binds from height 1,200 and the absolute
    floor pins the target at MIN_TARGET from 1,800.  At height 4,000 the ceiling disappears and
    the measured rule must walk the target back to the equilibrium for that hash rate.

    Measured for the pre-fix rule and the shipped rule, because the per-solve clamp *could* delay
    this: at 2^12 the honest solve time at MIN_TARGET is 7,680 s, so the clamp records 720 s where
    the pre-fix rule recorded 7,680 s.  What the table shows is that it does not delay the *onset*
    of recovery: both rules double the target for the first blocks at height 4,000 (the 2x
    per-block clamp is what binds, not the solve clamp) and first cross the equilibrium band at the
    same block.  They then diverge, because the tip base (D2, deliberately not fixed by D13) does
    not hold an equilibrium once it overshoots.  The fraction of the 400-block window that stays
    inside +/-10% is reported so that the oscillation is visible rather than averaged away.
    """
    rate = 2.0**12
    equilibrium = GENESIS / rate
    blocks = 400  # how far past the boundary to look
    report = {"rate": "2^12", "equilibrium_target_over_GENESIS": equilibrium / GENESIS,
              "target_at_3999_over_GENESIS": None, "block_time_at_4000": None, "rules": {}}
    for name, law in (("pre-fix", R.spec_next_target_pre_d13), ("shipped", R.spec_next_target)):
        sim = from_genesis(rate, blocks=4000 + blocks, law=law)
        targets = sim["targets"]
        block_times = sim["block_times"]
        window = targets[4001:]
        first = next(
            (index for index, target in enumerate(window) if abs(log2(target / equilibrium)) <= 0.152),
            None,
        )
        inside = sum(1 for target in window if abs(log2(target / equilibrium)) <= 0.152)
        report["rules"][name] = {
            "blocks_to_first_within_10pct": first,
            "wall_seconds_to_first_within_10pct": (
                sum(block_times[4000:4001 + first]) if first is not None else None
            ),
            "fraction_of_next_400_blocks_within_10pct": inside / len(window),
            "target_at_4000_over_GENESIS": targets[4000] / GENESIS,
            "target_at_4001_over_GENESIS": targets[4001] / GENESIS,
            "target_at_4400_over_GENESIS": targets[-1] / GENESIS,
            "block_time_at_4000": block_times[3999],
        }
        report["target_at_3999_over_GENESIS"] = targets[3999] / GENESIS
        report["block_time_at_4000"] = block_times[3999]
    return report


def main() -> None:
    out: dict = {}
    print("=" * 108)
    print("1a. SINGLE EXTREME INTERVAL from a warm steady state (per-block movement)")
    print("=" * 108)
    single = {}
    for rule in RULES:
        single[rule] = {
            "one_1s_block": single_lie_move(rule, 1),
            "one_86400s_block": single_lie_move(rule, 86_400),
        }
    out["single_extreme_interval"] = single
    for rule, row in single.items():
        print(f"  {rule:12s} target after one 1 s block: {row['one_1s_block']:.3f}x   "
              f"after one 86,400 s block: {row['one_86400s_block']:.3f}x")
    print()

    print("=" * 108)
    print("1b. CLOSED-LOOP HASH RATE STRESS (2^20 too high / 2^-20 too low)")
    print("=" * 108)
    stress = hashrate_stress_report()
    out["hashrate_stress"] = stress
    print(f"{'rule / stress':34s} {'blocks to clamp':>16s} {'seconds to clamp':>18s} "
          f"{'per-block target ratio':>24s}")
    for key, row in stress.items():
        ratio = f"{row['min_ratio_per_block']:.3f}-{row['max_ratio_per_block']:.3f}"
        seconds = "n/a" if row["real_seconds_to_clamp"] is None else f"{row['real_seconds_to_clamp']:,}"
        print(f"{key:34s} {str(row['blocks_to_clamp']):>16s} {seconds:>18s} {ratio:>24s}")
    print()

    print("=" * 108)
    print("2a. NO-SHOCK NOISE BASELINE (constant hash rate, exponential solve times, 360 blocks)")
    print("=" * 108)
    noise = noise_baseline()
    out["noise_baseline"] = noise
    print(f"{'rule':12s} {'spread last 120':>18s} {'worst of 12':>13s} {'std bits':>10s} "
          f"{'mean block':>11s} {'at clamp':>10s} {'beyond 2x':>10s}")
    for rule, row in noise.items():
        print(f"{rule:12s} {row['median_spread_x']:>17.2f}x {row['max_spread_x']:>12.2f}x "
              f"{row['median_std_bits']:>9.3f} {row['median_mean_block_time']:>10.1f}s "
              f"{row['median_fraction_at_absolute_clamp']:>9.1%} "
              f"{row['median_fraction_beyond_2x']:>9.1%}")
    ship = ship_code_check()
    out["ship_code_check"] = ship
    print(f"  shipped Chain.next_target replay (seed 1, 240 blocks): identical to reference = "
          f"{ship['identical']}, tail spread {ship['shipped_tail_spread_x']:.1f}x")
    print()

    print("=" * 108)
    print("2b. HASHRATE DOUBLED after 60 blocks (ideal target = GENESIS/2)")
    print("=" * 108)
    deterministic = {}
    stochastic = {}
    for rule in RULES:
        deterministic[rule] = shock_scenario(rule, lambda: deterministic_solver, 1.0, 2.0)
        runs = [
            shock_scenario(rule, lambda seed=seed: exponential_solver(random.Random(seed)), 1.0, 2.0)
            for seed in range(1, 6)
        ]
        stochastic[rule] = {
            key: (
                statistics.median(run[key] for run in runs if run[key] is not None)
                if any(run[key] is not None for run in runs)
                else None
            )
            for key in runs[0]
        }
        stochastic[rule]["runs"] = runs
    out["doubling_deterministic"] = deterministic
    out["doubling_stochastic"] = stochastic
    for label, table in (("deterministic", deterministic), ("stochastic (median of 5 seeds)", stochastic)):
        print(f"-- {label}")
        print(f"{'rule':12s} {'settle5':>8s} {'settle10':>9s} {'undershoot':>11s} {'final err':>10s} "
              f"{'spread x':>9s} {'std bits':>9s} {'mean block':>10s}")
        for rule, row in table.items():
            print(
                f"{rule:12s} {str(row['settle_5pct_blocks']):>8s} {str(row['settle_10pct_blocks']):>9s} "
                f"{row['max_undershoot_bits']:>10.2f}b {row['final_error_bits']:>+9.2f}b "
                f"{row['steady_spread_x']:>8.2f}x {row['steady_std_bits']:>9.3f} "
                f"{row['steady_mean_block_time']:>9.1f}s"
            )
        print()

    print("=" * 108)
    print("3. HASHRATE HALVED after 60 blocks (ideal target = 2*GENESIS)")
    print("=" * 108)
    deterministic = {}
    stochastic = {}
    for rule in RULES:
        deterministic[rule] = shock_scenario(rule, lambda: deterministic_solver, 1.0, 0.5)
        runs = [
            shock_scenario(rule, lambda seed=seed: exponential_solver(random.Random(100 + seed)), 1.0, 0.5)
            for seed in range(1, 6)
        ]
        stochastic[rule] = {
            key: (
                statistics.median(run[key] for run in runs if run[key] is not None)
                if any(run[key] is not None for run in runs)
                else None
            )
            for key in runs[0]
        }
        stochastic[rule]["runs"] = runs
    out["halving_deterministic"] = deterministic
    out["halving_stochastic"] = stochastic
    for label, table in (("deterministic", deterministic), ("stochastic (median of 5 seeds)", stochastic)):
        print(f"-- {label}")
        print(f"{'rule':12s} {'settle5':>8s} {'settle10':>9s} {'undershoot':>11s} {'final err':>10s} "
              f"{'spread x':>9s} {'std bits':>9s} {'mean block':>10s}")
        for rule, row in table.items():
            print(
                f"{rule:12s} {str(row['settle_5pct_blocks']):>8s} {str(row['settle_10pct_blocks']):>9s} "
                f"{row['max_undershoot_bits']:>10.2f}b {row['final_error_bits']:>+9.2f}b "
                f"{row['steady_spread_x']:>8.2f}x {row['steady_std_bits']:>9.3f} "
                f"{row['steady_mean_block_time']:>9.1f}s"
            )
        print()

    print("=" * 108)
    print("4. SYMMETRIC ALTERNATION (mean interval exactly 120 s, both legal orders)")
    print("=" * 108)
    alternation = alternation_post_bootstrap()
    out["alternation_post_bootstrap"] = alternation
    print("-- post-bootstrap: pre-fix vs shipped vs the deferred mean-base candidate")
    print(f"{'rule / order':22s} {'after 60':>10s} {'after 200':>10s} {'max':>8s} {'min':>8s}")
    for key, row in alternation.items():
        print(f"{key:22s} {row['target_after_60_blocks']:>9.3f}x {row['target_after_200_blocks']:>9.3f}x "
              f"{row['max_target']:>7.3f}x {row['min_target']:>7.3f}x")
    bootstrap = alternation_during_bootstrap()
    out["alternation_during_bootstrap"] = bootstrap
    print("-- during slow start (reproduces the old review's cold-chain measurement)")
    for key, row in bootstrap.items():
        print(f"  {key:32s} {row['final_over_start']:.3f}x after 60 blocks")
    print()

    print("=" * 108)
    print("5. TIMESTAMP ATTACKER (solo miner, same fixed hash rate; every timestamp passes the rules)")
    print("=" * 108)
    attacker = attacker_report()
    out["attacker"] = attacker
    strategies = ("honest", "max-future", "greedy", "warp-alternate", "warp-1-in-6")
    print(f"{'rule / strategy':28s} {'real hours':>10s} {'mean tgt':>9s} {'max tgt':>9s} "
          f"{'blocks/10h':>10s} {'1st @MAX':>9s} {'max offset':>11s}")
    for rule in RULES:
        for strategy in strategies:
            row = attacker[f"{rule} {strategy}"]
            print(f"{rule + ' ' + strategy:28s} {row['real_seconds']/3600:>10.2f} "
                  f"{row['mean_target_over_genesis']:>8.2f}x {row['max_target_over_genesis']:>8.2f}x "
                  f"{attacker[f'{rule} blocks_per_10h {strategy}']:>10d} "
                  f"{str(row['first_block_at_MAX_TARGET']):>9s} {row['max_future_offset']:>10d}s")
    print()
    audit = time_warp_audit()
    out["time_warp_audit"] = audit
    print("-- legality audit of the shipped rule's first 18 time-warp blocks "
          "(offset <= FUTURE_DRIFT, timestamp > median_time_past)")
    print(f"{'block':>5s} {'timestamp-real':>15s} {'above median':>13s} {'recorded interval':>18s} "
          f"{'target/genesis':>15s}")
    for row in audit[:18]:
        print(f"{row['block']:>5d} {row['offset']:>14d}s {row['above_median_by']:>12d}s "
              f"{row['recorded_interval']:>17d}s {row['target_over_genesis']:>14.4f}x")
    print()

    print("=" * 108)
    print("5b. TIME-WARP GUARD ATTRIBUTION (the review's legal 1-in-6 sequence, D13)")
    print("=" * 108)
    guards = guard_attribution()
    out["time_warp_guard_attribution"] = guards
    print(f"{'rule / attack':34s} {'max tgt':>9s} {'1st @MAX':>9s} {'final tgt':>10s} {'real h':>7s}")
    for key, row in guards.items():
        print(f"{key:34s} {row['max_target_over_genesis']:>8.2f}x "
              f"{str(row['first_block_at_MAX_TARGET']):>9s} "
              f"{row['final_target_over_genesis']:>9.2f}x {row['real_hours']:>6.2f}")
    print("  pre-fix and sanitise-only collapse on 1-in-6; clamp-only collapses on warp-alternate;")
    print("  the shipped rule (both guards) is bounded on both and never reaches MAX_TARGET.")
    code_warp = shipped_code_warp()
    out["shipped_code_warp"] = code_warp
    print(f"  SHIPPED Chain.next_target replay of the same 40-block sequence: illegal timestamps = "
          f"{code_warp['illegal_timestamps']}, max target = "
          f"{code_warp['max_target_over_genesis']:.2f}x genesis, first @MAX = "
          f"{code_warp['first_block_at_MAX_TARGET']}, matches reference = "
          f"{code_warp['matches_reference']}")
    print()

    mixed = mixed_attacker_report()
    out["mixed_attacker"] = mixed
    print("-- minority time-warper sharing the chain with honest miners (2 h wall clock)")
    print(f"{'rule / attacker share':24s} {'mean target':>12s} {'max target':>12s} "
          f"{'total blocks':>13s} {'attacker blocks':>16s}")
    for key, row in mixed.items():
        print(f"{key:24s} {row['mean_target_over_genesis']:>11.2f}x "
              f"{row['max_target_over_genesis']:>11.2f}x {row['blocks_in_budget']:>13.0f} "
              f"{row['attacker_blocks_in_budget']:>16.0f}")
    print()

    print("=" * 108)
    print("6. SLOW START (from genesis, fixed hash rate; design rate for MIN_TARGET at 120 s is 2^18)")
    print("=" * 108)
    slow = slow_start_table()
    out["slow_start"] = slow
    print(f"{'rate':9s} {'t@500':>7s} {'t@1000':>8s} {'t@1800':>9s} {'t@3999':>10s} "
          f"{'h to 1800':>11s} {'d to 4000':>11s} {'MIN from':>9s}")
    for key, row in slow.items():
        print(f"{key:9s} {row['block_time_at_height_500']:>6d}s {row['block_time_at_height_1000']:>7d}s "
              f"{row['block_time_at_height_1800']:>8d}s {row['block_time_at_height_3999']:>9d}s "
              f"{row['hours_to_height_1800']:>11.2f} {row['days_to_height_4000']:>11.2f} "
              f"{str(row['stays_at_MIN_from']):>9s}")
    print()
    print("-- recovery after the ceiling is removed at height 4,000 (rate 2^12)")
    recovery = recovery_after_bootstrap()
    out["recovery"] = recovery
    print(f"  equilibrium target = {recovery['equilibrium_target_over_GENESIS']:.3g} x genesis; "
          f"block time at MIN = {recovery['block_time_at_4000']} s")
    for name, row in recovery["rules"].items():
        print(f"  {name:9s} first within 10% at block {str(row['blocks_to_first_within_10pct']):>4s} "
              f"({row['target_at_4000_over_GENESIS']:.3g}x -> "
              f"{row['target_at_4400_over_GENESIS']:.3g}x genesis), "
              f"{row['fraction_of_next_400_blocks_within_10pct']:.0%} of the next 400 blocks "
              f"inside the band")
    print("  (the clamp does not delay the onset; the tip base does not hold the equilibrium -- D2)")
    print()

    results = ROOT / "experiments" / "lwma-results"
    results.mkdir(exist_ok=True)
    (results / "dynamics.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(f"results written to {results / 'dynamics.json'}")


if __name__ == "__main__":
    main()
