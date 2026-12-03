"""L-4 differential test: the shipped difficulty rule against an independent spec reference.

WHAT THIS RUNS
    For each staged history (timestamps + the target each block was mined at), a synthetic
    chain is built by appending `Block` objects directly -- no mining, no proofs, no state
    roots, because the difficulty rule reads only timestamps and targets.  At every height
    two values are compared for exact equality:

        shipped   Chain.next_target()                               (radix_testnet/chain.py)
        reference lwma_reference.spec_next_target(timestamps, tip)  (written from the spec prose)

    Both are fed the SAME history: targets are prescribed by the generator, not produced by
    either rule, so a disagreement is a disagreement about the function, not about who
    diverged first.  Closed-loop histories (each rule feeding itself) are staged separately
    and are the stronger end-to-end check.

WHAT THIS PROVES, AND WHAT IT DOES NOT
    Proves: over the histories below, the shipped rule is the documented rule -- same window,
    same weights, same base, same integer formula, same monotone timestamp sanitisation, same
    per-solve clamp, same 2x bound, same slow-start boundary (D13).
    Does NOT prove: that the documented rule is a good algorithm.  Equality with a spec that
    is itself a nonstandard LWMA variant is agreement about a *definition*, not about safety.
    That second question is measured in `lwma_dynamics.py`, where the same corpus of histories is
    also where the pre-D13 rule is shown to collapse and the fixed one is not.

    It also cannot prove the reference is correct in an absolute sense: both could be wrong
    the same way if the spec prose were misread.  The independent check on that is the
    *published* LWMA comparison (`zawy_next_target`) plus the dynamics, and the spec prose is
    quoted in the review so a reader can check the transcription by hand.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet.chain import Block, Chain  # noqa: E402

import lwma_reference as R  # noqa: E402

#: The fake key the existing difficulty tests use.  Only used to give `genesis` an allocation;
#: the difficulty rule never reads it, and a real allocation costs more than this test deserves.
FAKE_KEY = tuple(tuple([i % 7] * 128) for i in range(4))


def new_chain() -> Chain:
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis([(FAKE_KEY, 1000)])
    return chain


def append_block(chain: Chain, timestamp: int, target: int) -> Block:
    previous = chain.tip.block_hash()
    block = Block(
        height=len(chain.blocks),
        previous=previous,
        anchor=previous,
        transactions=(),
        nonce=0,
        timestamp=timestamp,
        target=target,
    )
    chain.blocks.append(block)
    return block


def compare_history(name: str, timestamps: list[int], targets: list[int]) -> list[dict]:
    """Run one prescribed history through both rules and return every disagreement."""
    if len(timestamps) != len(targets):
        raise ValueError(f"{name}: {len(timestamps)} timestamps against {len(targets)} targets")
    if not timestamps or timestamps[0] != C.GENESIS_TIME:
        raise ValueError(f"{name}: genesis timestamp must be GENESIS_TIME")
    if targets[0] != C.GENESIS_TARGET:
        raise ValueError(f"{name}: genesis target must be GENESIS_TARGET")

    chain = new_chain()
    mismatches: list[dict] = []

    def check(height: int) -> None:
        actual = chain.next_target()
        expected = R.spec_next_target(timestamps[: height + 1], targets[height])
        if actual != expected:
            mismatches.append(
                {
                    "history": name,
                    "height": height,
                    "expected": expected,
                    "actual": actual,
                    "delta": actual - expected,
                    "tip_target": targets[height],
                }
            )

    check(0)  # a chain of just genesis: both must return GENESIS_TARGET
    for height in range(1, len(timestamps)):
        append_block(chain, timestamps[height], targets[height])
        check(height)
    return mismatches


# --- history generators --------------------------------------------------------------------

def stamps(intervals, start: int = R.GENESIS_TIME) -> list[int]:
    times = [start]
    for interval in intervals:
        times.append(times[-1] + max(1, interval))
    return times


def constant_target_history(name: str, intervals, target: int) -> dict:
    times = stamps(intervals)
    return {"name": name, "timestamps": times, "targets": [R.GENESIS_TARGET] + [target] * (len(times) - 1)}


def slow_start_history(blocks: int = 4005) -> dict:
    """Prescribed targets of MAX_TARGET, so the slow-start ceiling is the only thing that binds.

    At every height the measured target would be as easy as it can be; the result is therefore
    `min(MAX_TARGET, schedule)`, which makes the schedule's value -- and the exact height at
    which it stops applying -- directly observable and comparable between the two rules.
    """
    times = stamps([120] * (blocks - 1))
    return {
        "name": "slow-start-cap-4005",
        "timestamps": times,
        "targets": [R.GENESIS_TARGET] + [C.MAX_TARGET] * (blocks - 1),
    }


def closed_loop_history(name: str, intervals, start_target: int = R.GENESIS_TARGET) -> dict:
    """Targets produced by the SPEC reference on fixed intervals, then replayed into the code."""
    times = [R.GENESIS_TIME]
    targets = [start_target]
    for interval in intervals:
        times.append(times[-1] + max(1, interval))
        # The target OF the new block is computed from the history BEFORE it: timestamps[:-1].
        targets.append(R.spec_next_target(times[:-1], targets[-1]))
    return {"name": name, "timestamps": times, "targets": targets}


def feedback_history(name: str, hash_rate: float, blocks: int = 300, shock: tuple[int, float] | None = None) -> dict:
    """Closed loop with the mining feedback the difficulty rule exists to handle.

    Solve time is proportional to the target and inversely proportional to the hash rate:
    `interval = T * (GENESIS_TARGET / target) / hash_rate`, floored at one second because a
    timestamp has one-second resolution.  The target is produced by the SPEC reference, so
    this is the reference's own trajectory at a given hash rate -- the code has to agree with
    it block by block.
    """
    times = [R.GENESIS_TIME]
    targets = [R.GENESIS_TARGET]
    current_rate = hash_rate
    for index in range(blocks):
        if shock is not None and index == shock[0]:
            current_rate = shock[1]
        solve = R.TARGET_INTERVAL * (R.GENESIS_TARGET / targets[-1]) / current_rate
        interval = max(1, round(solve))
        times.append(times[-1] + interval)
        targets.append(R.spec_next_target(times[:-1], targets[-1]))
    return {"name": name, "timestamps": times, "targets": targets}


def rounding_edge_history() -> dict:
    """Odd bases and windows whose weighted average does not divide evenly.

    The spec pins integer-exact arithmetic (`docs/CONSENSUS-SPEC.md` note N); a float
    implementation of the same prose can be one atom off.  These inputs sit on that edge.
    """
    intervals = [120, 121, 119, 120, 1, 2, 3, 120, 240, 120, 7, 120]
    times = stamps(intervals * 8)
    # Odd, non-round targets so floor(base * weighted / (weights * T)) has a remainder.
    values = [R.GENESIS_TARGET]
    for index in range(1, len(times)):
        values.append(R.GENESIS_TARGET + (index * 7919) % 1_000_003 + index)
    return {"name": "rounding-edges", "timestamps": times, "targets": values}


def random_target_history(seed: int) -> dict:
    rng = random.Random(seed)
    intervals = [rng.randint(1, 7200) for _ in range(140)]
    times = stamps(intervals)
    values = [R.GENESIS_TARGET]
    for _ in range(len(times) - 1):
        values.append(rng.randint(C.MIN_TARGET, C.MAX_TARGET))
    return {"name": f"random-targets-seed{seed}", "timestamps": times, "targets": values}


def non_monotone_history() -> dict:
    """Zero and negative solve times, which the floor at 1 second must absorb.

    A valid chain cannot normally produce these -- the median-time-past rule is what stops a
    block going backwards -- but a valid chain CAN contain a block whose timestamp is below its
    direct predecessor yet above the 11-block median, so the floor is reachable and the function
    must be total.  The direct-append harness feeds them without validation on purpose.
    """
    intervals = [0, -1, -7200, 1, 5000, 120, 0, 0, -30, 86400, 120]
    times = [R.GENESIS_TIME]
    for interval in intervals * 8:
        times.append(times[-1] + interval)
    values = [R.GENESIS_TARGET]
    for index in range(1, len(times)):
        values.append(C.GENESIS_TARGET * (2 if index % 3 else 1) // (3 if index % 5 else 1))
        values[-1] = max(C.MIN_TARGET, min(C.MAX_TARGET, values[-1]))
    return {"name": "non-monotone-and-floor", "timestamps": times, "targets": values}


def one_block_interval_history() -> dict:
    """Sustained one-second blocks at a prescribed target: the clamp's floor case."""
    return constant_target_history("one-second-blocks", [1] * 150, R.GENESIS_TARGET)


def alternation_history(order: str) -> dict:
    intervals = ([40, 200] * 80) if order == "fast-first" else ([200, 40] * 80)
    return constant_target_history(f"alternation-{order}", intervals, R.GENESIS_TARGET)


def reorg_histories() -> tuple[dict, dict, int]:
    """A common prefix, then two branches with different interval regimes.

    The difficulty rule is a function of the path, so a reorg must recompute it from the fork
    point.  Both branches are prescribed by the spec, and the code is compared on each.

    The prefix is 20 one-second blocks (which drives the target down to MIN_TARGET, away from
    the slow-start schedule) followed by 130 on-time blocks.  Keeping the whole scenario near
    MIN_TARGET keeps the bootstrap ceiling out of the way: the schedule is never smaller than
    MIN_TARGET, so it cannot bind on targets in [MIN_TARGET, 2*MIN_TARGET].
    """
    prefix_intervals = [1] * 20 + [120] * 130
    prefix = closed_loop_history("reorg-prefix", prefix_intervals)
    fork_time = prefix["timestamps"][-1]
    fork_target = prefix["targets"][-1]
    assert fork_target == C.MIN_TARGET, f"prefix did not reach MIN_TARGET: {fork_target}"

    def branch(name: str, intervals: list[int]) -> dict:
        times = list(prefix["timestamps"])
        targets = list(prefix["targets"])
        for interval in intervals:
            times.append(times[-1] + max(1, interval))
            targets.append(R.spec_next_target(times[:-1], targets[-1]))
        return {"name": name, "timestamps": times, "targets": targets}

    branch_a = branch("reorg-branch-A-steady", [120] * 150)
    branch_b = branch("reorg-branch-B-slow", [240] * 150)
    assert branch_a["timestamps"][: len(prefix["timestamps"])] == prefix["timestamps"]
    assert branch_a["targets"][: len(prefix["targets"])] == prefix["targets"]
    # The target of block P (the first after the fork) is computed from the common prefix, so it
    # is identical on both branches by construction; the branches diverge one block later.
    assert branch_a["timestamps"][len(prefix["timestamps"])] != branch_b["timestamps"][len(prefix["timestamps"])]
    assert branch_a["targets"][len(prefix["targets"])] == branch_b["targets"][len(prefix["targets"])]
    assert branch_a["targets"][len(prefix["targets"]) + 1] != branch_b["targets"][len(prefix["targets"]) + 1]
    assert branch_a["timestamps"][len(prefix["timestamps"]) - 1] == fork_time
    assert branch_a["targets"][len(prefix["targets"]) - 1] == fork_target
    return branch_a, branch_b, len(prefix["timestamps"]) - 1


def histories() -> list[dict]:
    stages: list[dict] = []

    # Shape of the window: n = min(90, height), so short, exactly-window and past-window runs.
    for length in (2, 3, 4, 5, 89, 90, 91, 92, 93):
        stages.append(constant_target_history(f"steady-120-len{length}", [120] * (length - 1), R.GENESIS_TARGET))

    stages.append(constant_target_history("steady-120-len200", [120] * 199, R.GENESIS_TARGET))
    stages.append(constant_target_history("steady-MIN", [120] * 120, C.MIN_TARGET))
    stages.append(constant_target_history("steady-MAX", [120] * 120, C.MAX_TARGET))
    stages.append(one_block_interval_history())
    stages.append(constant_target_history("slow-7200", [7200] * 120, R.GENESIS_TARGET))
    stages.append(alternation_history("fast-first"))
    stages.append(alternation_history("slow-first"))
    stages.append(rounding_edge_history())
    stages.append(non_monotone_history())
    for seed in (1, 2, 3):
        rng = random.Random(seed)
        intervals = [rng.randint(1, 7200) for _ in range(140)]
        stages.append(constant_target_history(f"random-intervals-seed{seed}", intervals, R.GENESIS_TARGET))
        stages.append(random_target_history(seed))

    # The slow-start ceiling, over its whole life: the cap binds until 4000 and then stops.
    stages.append(slow_start_history())

    # Realistic closed loops, including hashrate shocks, so the compiled path is exercised.
    stages.append(closed_loop_history("closed-loop-steady", [120] * 250))
    stages.append(closed_loop_history("closed-loop-fast", [40] * 250))
    stages.append(closed_loop_history("closed-loop-slow", [400] * 250))
    stages.append(feedback_history("feedback-steady", hash_rate=1.0, blocks=250))
    stages.append(feedback_history("feedback-double", hash_rate=1.0, blocks=350, shock=(150, 2.0)))
    stages.append(feedback_history("feedback-collapse", hash_rate=2.0, blocks=350, shock=(150, 0.5)))
    stages.append(feedback_history("feedback-large", hash_rate=1000.0, blocks=350))

    # Reorg: two branches from a shared prefix.
    branch_a, branch_b, _ = reorg_histories()
    stages.append(branch_a)
    stages.append(branch_b)
    return stages


def check_constants() -> list[str]:
    """Every constant the reference re-defines must equal the shipped one."""
    pairs = {
        "GENESIS_TARGET": (R.GENESIS_TARGET, C.GENESIS_TARGET),
        "MIN_TARGET": (R.MIN_TARGET, C.MIN_TARGET),
        "MAX_TARGET": (R.MAX_TARGET, C.MAX_TARGET),
        "TARGET_INTERVAL": (R.TARGET_INTERVAL, C.TARGET_INTERVAL),
        "LWMA_WINDOW": (R.LWMA_WINDOW, C.LWMA_WINDOW),
        "SOLVE_CLAMP": (R.SOLVE_CLAMP, C.SOLVE_CLAMP),
        "MEDIAN_WINDOW": (R.MEDIAN_WINDOW, C.MEDIAN_WINDOW),
        "FUTURE_DRIFT": (R.FUTURE_DRIFT, C.FUTURE_DRIFT),
        "BOOTSTRAP_BLOCKS": (R.BOOTSTRAP_BLOCKS, C.BOOTSTRAP_BLOCKS),
        "BOOTSTRAP_STEP": (R.BOOTSTRAP_STEP, C.BOOTSTRAP_STEP),
        "GENESIS_TIME": (R.GENESIS_TIME, C.GENESIS_TIME),
    }
    return [f"{name}: reference {mine} != shipped {theirs}" for name, (mine, theirs) in pairs.items() if mine != theirs]


def check_slow_start_boundary_reading() -> dict:
    """Which of the two readings of the spec's ambiguous slow-start `height` does the code use?

    The spec says "For `height < BOOTSTRAP_BLOCKS`" without saying whether that is the height of
    the block being produced or the tip height.  The readings differ at exactly one height:
    block 4000.  A chain whose prescribed targets are as easy as possible makes the difference
    observable: the next-height reading leaves block 4000 at MAX_TARGET, the tip-height reading
    still applies the schedule (MIN_TARGET) to it.
    """
    times = stamps([120] * 4000)
    targets = [R.GENESIS_TARGET] + [C.MAX_TARGET] * 4000
    chain = new_chain()
    for height in range(1, 4000):
        append_block(chain, times[height], targets[height])
    actual = chain.next_target()  # target of block 4000
    next_height_reading = R.spec_next_target(times[:4000], C.MAX_TARGET, next_height=4000)
    tip_height_reading = R.spec_next_target(times[:4000], C.MAX_TARGET, next_height=3999)
    return {
        "height": 4000,
        "actual": actual,
        "next_height_reading": next_height_reading,
        "tip_height_reading": tip_height_reading,
        "matches": ("next-height" if actual == next_height_reading else "tip-height" if actual == tip_height_reading else "neither"),
    }


def main() -> int:
    print("L-4 differential: shipped rule vs independent spec reference")
    print(f"  reference: {R.__file__}")
    print()

    constant_findings = check_constants()
    print("Constants (reference re-defines them rather than importing):")
    if constant_findings:
        for finding in constant_findings:
            print(f"  MISMATCH {finding}")
    else:
        print("  all 11 compared constants agree (D13 added SOLVE_CLAMP to the ten the review compared)")
    print()

    all_mismatches: list[dict] = []
    total_blocks = 0
    print(f"{'history':38s} {'blocks':>7s} {'mismatches':>11s}")
    print("-" * 60)
    for staged in histories():
        mismatches = compare_history(staged["name"], staged["timestamps"], staged["targets"])
        count = len(staged["timestamps"])
        total_blocks += count
        all_mismatches.extend(mismatches)
        print(f"{staged['name']:38s} {count:7d} {len(mismatches):11d}")
    print("-" * 60)
    print(f"{'TOTAL':38s} {total_blocks:7d} {len(all_mismatches):11d}")
    print()

    boundary = check_slow_start_boundary_reading()
    print("Slow-start boundary (spec leaves the `height` argument ambiguous):")
    print(f"  block {boundary['height']}: shipped={boundary['actual']} "
          f"next-height-reading={boundary['next_height_reading']} "
          f"tip-height-reading={boundary['tip_height_reading']} -> {boundary['matches']}")
    print()

    if all_mismatches:
        print("FIRST 10 MISMATCHES")
        for row in all_mismatches[:10]:
            print(f"  {row}")
        print()
        print("RESULT: the shipped rule is NOT the documented rule on these histories.")
        return 1
    print("RESULT: 0 disagreements. On every history above, the shipped rule equals the")
    print("independent transcription of docs/CONSENSUS-SPEC.md section 11 (as amended by D13:")
    print("monotone timestamp sanitisation, per-solve clamp to [1, 6*T], 2x bound, tip base),")
    print("atom for atom. This is evidence that the code matches the spec. It is not evidence")
    print("that the spec is a good algorithm; see lwma_dynamics.py for that question.")
    return 0 if not constant_findings and boundary["matches"] != "neither" else 1


if __name__ == "__main__":
    raise SystemExit(main())
