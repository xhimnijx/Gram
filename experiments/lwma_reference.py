"""Independent reference implementations for the Radix difficulty rule (PLAN L-4).

Provenance.  The **spec reference** (`spec_next_target`) was written from the normative PROSE
only -- `docs/CONSENSUS-SPEC.md` sections 3 (Parameters), 10 (Timestamps) and 11 (Difficulty),
plus `docs/CONSENSUS.md` section 3.  `radix_testnet/chain.py` was **not** opened before the
first version of this file was written; writing the reference before reading the code is the
whole point of L-4, because a reference re-typed from the implementation agrees with the
implementation by construction and proves nothing.

The **published reference** (`zawy_next_target`) is transcribed from Zawy's published LWMA-1
source, `test_DAs.cpp` in https://github.com/zawy12/difficulty-algorithms (MIT licence), not
from memory:

    previous_timestamp = timestamps[0];
    for (i = 1; i <= N; i++) {
        if (timestamps[i] > previous_timestamp) this_timestamp = timestamps[i];
        else                                   this_timestamp = previous_timestamp + 1;
        L += i * min(6*T, this_timestamp - previous_timestamp);
        previous_timestamp = this_timestamp;
    }
    if (L < N*N*T/20) L = N*N*T/20;
    avg_D = (cumulative_difficulties[N] - cumulative_difficulties[0]) / N;   // mean DIFFICULTY
    next_D = avg_D * N*(N+1)*T*99 / (200*L);

Three things to know about it:

* The base is the mean of the last N **difficulties**.  Since difficulty is proportional to
  1/target, that base is the *harmonic* mean of the last N targets, not their arithmetic mean.
  Using arithmetic-mean targets as the base is a different (rarer) rule; the earlier
  `docs/LWMA-REVIEW.md` called the arithmetic-target mean "the reference", which was not
  precise.  `mean_target_variant` below isolates this.
* `min(6*T, solve)` clamps one lying timestamp; `L < N*N*T/20` floors the weighted time so one
  block can raise difficulty by at most about 10x.
* The `99/100` factor is Zawy's tuning, not "the" formula.
* There is **no explicit per-block 2x clamp** in LWMA-1: movement is bounded by the solve-time
  clamps.  The Radix rule bounds movement by exactly 2x instead.

The constants below are deliberately re-defined here rather than imported from
`radix_testnet.chain`: sharing them would hide a drifted constant.  `lwma_differential.py`
compares the two constant sets and reports any disagreement as a finding.

Two different claims live in this module and they are not interchangeable:

1. `spec_next_target` -- the custom algorithm *as specified*.  Disagreement means the code is
   not the documented consensus rule.  (Does the code match the spec?)
2. `zawy_next_target` -- the published LWMA the custom rule is a variant of.  Disagreement
   means the spec is a variation on LWMA; whether that is defensible is argued from the
   dynamics in `lwma_dynamics.py`, not from equality.  (Is the spec a good algorithm?)

An offline equality check can establish the first claim and cannot establish the second.
"""

from __future__ import annotations

from fractions import Fraction
from typing import Sequence

# --- docs/CONSENSUS-SPEC.md section 3, "Parameters" ---------------------------------------
GENESIS_TARGET = 1 << 50
MIN_TARGET = 1 << 32
MAX_TARGET = (1 << 64) - 1
TARGET_INTERVAL = 120
LWMA_WINDOW = 90
MEDIAN_WINDOW = 11
FUTURE_DRIFT = 7200
BOOTSTRAP_BLOCKS = 4000
BOOTSTRAP_STEP = 100
GENESIS_TIME = 1_700_000_000


def _weighted_solves(solve_times: Sequence[int], floor: int = 1, ceiling: int | None = None):
    """Weighted sum and weight total, oldest solve first, newest weighted heaviest.

    The window is passed oldest->newest; weight `i` is the age-inverted index (newest = n).
    """
    weighted = 0
    weights = 0
    for index, solve in enumerate(solve_times, start=1):
        value = solve
        if floor is not None:
            value = max(floor, value)
        if ceiling is not None:
            value = min(ceiling, value)
        weighted += index * value
        weights += index
    return weighted, weights


def spec_next_target(
    timestamps: Sequence[int],
    tip_target: int,
    next_height: int | None = None,
) -> int:
    """The difficulty rule of `docs/CONSENSUS-SPEC.md` section 11, transcribed literally.

    `timestamps` is every block timestamp from genesis (inclusive) to the tip (inclusive);
    `tip_target` is the target of the tip block; `next_height` is the height of the block whose
    target is produced.  When omitted it defaults to `len(timestamps)` (tip height + 1).

    The spec text is ambiguous on that argument -- "For `height < BOOTSTRAP_BLOCKS`" does not
    say whether `height` is the tip height or the produced block's height.  The two readings
    differ only at the single slow-start boundary block;
    `spec_next_target_tip_height_reading` exposes the alternative so the differential test can
    report which one the implementation implements rather than silently choosing for it.
    """
    if len(timestamps) < 2:
        # Spec: "if len(blocks) < 2: return GENESIS_TARGET"
        return GENESIS_TARGET

    n = min(LWMA_WINDOW, len(timestamps) - 1)
    window = timestamps[-(n + 1):]
    solve_times = [window[i] - window[i - 1] for i in range(1, len(window))]
    weighted, weights = _weighted_solves(solve_times, floor=1)

    base = tip_target
    # Spec, verbatim:  scaled = (base * weighted) // (weights * TARGET_INTERVAL)
    scaled = (base * weighted) // (weights * TARGET_INTERVAL)
    clamped = max(base // 2, min(base * 2, scaled))
    result = max(MIN_TARGET, min(MAX_TARGET, clamped))

    if next_height is None:
        next_height = len(timestamps)
    if next_height < BOOTSTRAP_BLOCKS:
        schedule = max(MIN_TARGET, GENESIS_TARGET >> (next_height // BOOTSTRAP_STEP))
        result = min(result, schedule)
    return result


def spec_next_target_tip_height_reading(timestamps: Sequence[int], tip_target: int) -> int:
    """Variant: the slow-start `height` is the TIP height, not the produced block's height."""
    return spec_next_target(timestamps, tip_target, next_height=len(timestamps) - 1)


def slow_start_schedule(height: int) -> int | None:
    """The bootstrap ceiling for a block at `height`, or None once the slow start is over."""
    if height >= BOOTSTRAP_BLOCKS:
        return None
    return max(MIN_TARGET, GENESIS_TARGET >> (height // BOOTSTRAP_STEP))


# --- The published LWMA this rule is a variant of -----------------------------------------

LWMA_SOLVE_CLAMP = 6          # Zawy LWMA-1: min(6*T, solve)
LWMA_TIME_FLOOR_DIVISOR = 20  # Zawy LWMA-1: L floor of N*N*T/20


def _published_weighted_time(timestamps: Sequence[int], n: int, target_interval: int) -> int:
    """L from the published LWMA-1 loop: monotone-sanitise, then clamp each solve to 6T."""
    previous = timestamps[-(n + 1)]
    weighted = 0
    for index in range(1, n + 1):
        raw = timestamps[-(n + 1) + index]
        current = raw if raw > previous else previous + 1
        solve = min(LWMA_SOLVE_CLAMP * target_interval, current - previous)
        weighted += index * solve
        previous = current
    floor = n * n * target_interval // LWMA_TIME_FLOOR_DIVISOR
    return max(weighted, floor)


def zawy_next_target(
    timestamps: Sequence[int],
    targets: Sequence[int],
    target_interval: int = TARGET_INTERVAL,
    window: int = LWMA_WINDOW,
    per_block_clamp: bool = False,
) -> int:
    """Published LWMA-1 (Zawy), computed exactly in target space.

    In difficulty space the published rule is

        avg_D       = mean of the last N difficulties      (difficulty ~ 1/target)
        L           = weighted solve times, latest heaviest, solve clamped to 6T
        next_D      = avg_D * N*(N+1)*T*99 / (200 * L)

    Inverting to targets, with D_i proportional to 1/t_i, the scale cancels and the rule is
    exactly

        next_target = 200*L / (99*(N+1)*T*sum_i(1/t_i)).

    `Fraction` is used so the comparison is not polluted by integer rounding of the reference.
    `per_block_clamp` is **off** by default because published LWMA-1 has no per-block factor
    bound; when on, it clamps to [mean_target/2, mean_target*2]-equivalent in the same style
    as the custom rule, which is useful for attributing a dynamics difference to the clamp.
    The absolute [MIN_TARGET, MAX_TARGET] bound is applied always, because a rule running
    outside the chain's target field is not comparable; callers that want the unbounded
    movement can pass per_block_clamp=True and look at the pre-clamp value via `raw=True`.
    """
    if len(timestamps) < 2:
        return GENESIS_TARGET
    n = min(window, len(timestamps) - 1, len(targets))
    weighted_time = _published_weighted_time(
        timestamps, n, target_interval
    )
    inverse_target_sum = sum(Fraction(1, t) for t in targets[-n:])
    raw = Fraction(
        200 * weighted_time,
        99 * (n + 1) * target_interval,
    ) / inverse_target_sum
    if per_block_clamp:
        # `base` for the clamp: difficulty mean inverted back to target space.
        base = Fraction(n, 1) / inverse_target_sum
        raw = max(base / 2, min(base * 2, raw))
    value = raw.numerator // raw.denominator
    return max(MIN_TARGET, min(MAX_TARGET, value))


def mean_target_variant(
    timestamps: Sequence[int],
    targets: Sequence[int],
    target_interval: int = TARGET_INTERVAL,
    window: int = LWMA_WINDOW,
) -> int:
    """The custom rule's structure with ONE change: base = arithmetic mean of window targets.

    This isolates the material deviation from the custom rule from the cosmetic ones (the
    per-solve clamp and the 2x factor bound, both of which the custom rule has its own version
    of).  It is not the published rule: no solve-time ceiling, floor at 1 s, 2x per-block
    clamp.  Comparing custom -> this -> published separates *which* difference moves the
    dynamics.
    """
    if len(timestamps) < 2:
        return GENESIS_TARGET
    n = min(window, len(timestamps) - 1, len(targets))
    window_ts = timestamps[-(n + 1):]
    solve_times = [window_ts[i] - window_ts[i - 1] for i in range(1, len(window_ts))]
    weighted, weights = _weighted_solves(solve_times, floor=1)
    base = sum(targets[-n:]) // n
    scaled = (base * weighted) // (weights * target_interval)
    clamped = max(base // 2, min(base * 2, scaled))
    return max(MIN_TARGET, min(MAX_TARGET, clamped))


# --- Timestamp rules (section 10), so adversarial histories can be valid or invalid ----------

def median_time_past(timestamps: Sequence[int], window: int = MEDIAN_WINDOW) -> int:
    """Median of the last `window` timestamps, taking index len // 2 of the sorted list."""
    tail = list(timestamps[-window:])
    tail.sort()
    return tail[len(tail) // 2]


def timestamp_is_valid(timestamps_before: Sequence[int], timestamp: int, now: int) -> bool:
    """Section 10: strictly above median time past, at most FUTURE_DRIFT ahead of now."""
    return (
        timestamp > median_time_past(timestamps_before)
        and timestamp <= now + FUTURE_DRIFT
    )


# --- Fork choice work function (section 14), used to value a target gained by manipulation --

def block_work(target: int) -> int:
    """section 14: block_work(t) = 2^256 // t for t > 0, else 0."""
    if target <= 0:
        return 0
    return (1 << 256) // target


def cumulative_work(targets: Sequence[int]) -> int:
    return sum(block_work(target) for target in targets)


if __name__ == "__main__":
    # Smoke test: the references are callable and agree on a steady 120 s history.
    stamps = [GENESIS_TIME + TARGET_INTERVAL * i for i in range(10)]
    targets = [GENESIS_TARGET] * 10
    print("spec     ", spec_next_target(stamps, GENESIS_TARGET))
    print("zawy     ", zawy_next_target(stamps, targets))
    print("mean-var ", mean_target_variant(stamps, targets))
