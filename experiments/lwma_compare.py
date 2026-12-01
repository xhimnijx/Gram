"""Compare our LWMA against the reference formulation, with realistic mining feedback.

Solve time is modelled as depending on the target and the hash rate, which is the whole point: a
simulation that holds solve time fixed while difficulty rises models unbounded hash rate, not a
one-off doubling, and would libel any algorithm.
"""

import math

from radix_testnet.chain import GENESIS_TARGET, MIN_TARGET, TARGET_INTERVAL


def ours(solves, targets, window=90):
    """As implemented: base = the tip target."""
    n = min(window, len(solves))
    weighted = sum((i + 1) * max(1, solves[len(solves) - n + i]) for i in range(n))
    weights = sum(range(1, n + 1))
    average = weighted / weights
    base = targets[-1]
    scaled = int(base * (average / TARGET_INTERVAL)) if average else base // 2
    return max(MIN_TARGET, max(base // 2, min(base * 2, scaled)))


def reference(solves, targets, window=90):
    """Zawy's LWMA: base = the MEAN target over the window."""
    n = min(window, len(solves), len(targets))
    weighted = sum((i + 1) * max(1, solves[len(solves) - n + i]) for i in range(n))
    weights = sum(range(1, n + 1))
    average = weighted / weights
    mean_target = sum(targets[-n:]) / n
    return max(MIN_TARGET, int(mean_target * (average / TARGET_INTERVAL)))


def simulate(rule, blocks=400, double_at=150, start=GENESIS_TARGET):
    target = start
    solves, targets, trace = [], [target], [target]
    for index in range(blocks):
        hash_rate = 2.0 if index >= double_at else 1.0
        # Solve time rises as the target FALLS: expected hashes scale as 1/target, and the
        # hash rate divides it. The first version had this inverted, which made every
        # algorithm collapse to the floor and would have libelled both of them.
        solve = TARGET_INTERVAL * (start / target) / hash_rate
        solves.append(max(1, int(solve)))
        target = rule(solves, targets)
        targets.append(target)
        trace.append(target)
    return trace


def report(name, trace, double_at=150):
    ideal = GENESIS_TARGET / 2.0          # one halving is the correct steady state
    at_50 = trace[double_at + 50]
    final = trace[-1]
    print(f"{name}:")
    print(f"  50 blocks after the doubling: 2^{math.log2(at_50):.2f}")
    print(f"  final: 2^{math.log2(final):.2f}   ideal 2^{math.log2(ideal):.2f}   "
          f"error {math.log2(final / ideal):+.2f} bits")
    tail = trace[-100:]
    print(f"  spread over the last 100 blocks: {2 ** (math.log2(max(tail)) - math.log2(min(tail))):.3f}x")


if __name__ == "__main__":
    report("ours (base = tip target)", simulate(ours))
    report("reference (base = mean target)", simulate(reference))
