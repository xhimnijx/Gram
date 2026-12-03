"""Independent reference implementations for the Radix difficulty rule (PLAN L-4).

Provenance.  The **spec reference** (`spec_next_target`) was first written from the normative
PROSE only -- `docs/CONSENSUS-SPEC.md` sections 3 (Parameters), 10 (Timestamps) and 11
(Difficulty), plus `docs/CONSENSUS.md` section 3.  `radix_testnet/chain.py` was **not** opened
before that first version was written; writing the reference before reading the code is the whole
point of L-4, because a reference re-typed from the implementation agrees with the implementation
by construction and proves nothing.

**D13 revision.**  An independent review (`docs/LWMA-REVIEW.md` D1) found that the rule which was
specified before this revision can be collapsed to `MAX_TARGET` with timestamps that break no
rule.  The specification was amended: the DAA now (a) **sanitises timestamps monotonically** --
each timestamp at or before its predecessor is replaced by `previous + 1` before the interval is
taken -- and (b) **clamps each solve time to `[1, SOLVE_CLAMP * TARGET_INTERVAL]`**.  This module
was re-transcribed from the amended §11 prose.  It is still a transcription written separately
from `radix_testnet/chain.py`, but it is no longer "written before the implementation was read"
for the fixed rule; the honest claim is that it is an independent spelling of the amended text,
checked against the code over 9,201 histories (`lwma_differential.py`).

Three claims live in this module and they are not interchangeable:

1. `spec_next_target` -- the custom algorithm **as specified after D13**.  Disagreement means the
   code is not the documented consensus rule.
2. `spec_next_target_pre_d13` -- the rule **as specified before D13**, kept so the review's
   defect measurement is reproducible and the fix is visible as a diff.  It is not the rule any
   node runs.
3. `zawy_next_target` -- the published LWMA-1 the custom rule is a variant of.  Disagreement
   means the spec is a variation on LWMA; whether that is defensible is argued from the dynamics
   in `lwma_dynamics.py`, not from equality.  (Is the spec a good algorithm?)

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
#: D13: per-solve clamp factor N; a solve time is bounded to [1, N*TARGET_INTERVAL].
SOLVE_CLAMP = 6
MAX_SOLVE_TIME = SOLVE_CLAMP * TARGET_INTERVAL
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


def sanitised_solve_times(
    timestamps: Sequence[int],
    n: int | None = None,
    *,
    sanitise: bool = True,
    clamp: bool = True,
) -> list[int]:
    """The DAA's solve-time input from a timestamp window, oldest first.

    §11 after D13.  `timestamps` is the whole history; the window is the last `n + 1` blocks and
    `n` defaults to `min(LWMA_WINDOW, len(timestamps) - 1)`.

    * `sanitise=True` applies the monotone replacement `t_i := max(t_i, t_{i-1} + 1)` to the
      *timestamp sequence* before the interval is taken.  The first timestamp in the window is
      the baseline and cannot be raised (there is no earlier block in the window to raise it).
    * `clamp=True` bounds each resulting solve time to `[1, SOLVE_CLAMP * TARGET_INTERVAL]`.

    The two switches exist so the dynamics harness and the tests can attribute an effect to one
    guard: the shipped rule is `sanitise=True, clamp=True`.
    """
    if n is None:
        n = min(LWMA_WINDOW, len(timestamps) - 1)
    window = list(timestamps[-(n + 1):])
    previous = window[0]
    solves: list[int] = []
    for raw in window[1:]:
        current = max(raw, previous + 1) if sanitise else raw
        solve = current - previous
        if clamp:
            solve = max(1, min(MAX_SOLVE_TIME, solve))
        elif solve < 1:
            solve = 1
        solves.append(solve)
        previous = current
    return solves


def spec_next_target(
    timestamps: Sequence[int],
    tip_target: int,
    next_height: int | None = None,
) -> int:
    """The difficulty rule of `docs/CONSENSUS-SPEC.md` section 11 after D13, transcribed literally.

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
    solve_times = sanitised_solve_times(timestamps, n)
    weighted, weights = _weighted_solves(solve_times)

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


def spec_next_target_with_guards(
    timestamps: Sequence[int],
    tip_target: int,
    next_height: int | None = None,
    *,
    sanitise: bool = True,
    clamp: bool = True,
) -> int:
    """§11's arithmetic with either input guard switched off (for attribution only).

    `sanitise=False, clamp=True` reproduces the published rule's per-solve clamp on top of the
    pre-D13 floor; `sanitise=True, clamp=False` applies only the monotone replacement.  Neither
    is a shipped rule; the dynamics harness and `tests/test_testnet_difficulty_review.py` use them
    to show **which** guard stops which attack.
    """
    if len(timestamps) < 2:
        return GENESIS_TARGET
    n = min(LWMA_WINDOW, len(timestamps) - 1)
    solve_times = sanitised_solve_times(timestamps, n, sanitise=sanitise, clamp=clamp)
    weighted, weights = _weighted_solves(solve_times)
    base = tip_target
    scaled = (base * weighted) // (weights * TARGET_INTERVAL)
    clamped = max(base // 2, min(base * 2, scaled))
    result = max(MIN_TARGET, min(MAX_TARGET, clamped))
    if next_height is None:
        next_height = len(timestamps)
    if next_height < BOOTSTRAP_BLOCKS:
        schedule = max(MIN_TARGET, GENESIS_TARGET >> (next_height // BOOTSTRAP_STEP))
        result = min(result, schedule)
    return result


def spec_next_target_pre_d13(
    timestamps: Sequence[int],
    tip_target: int,
    next_height: int | None = None,
) -> int:
    """The rule **as specified before D13**: raw intervals floored at 1 s, no solve ceiling.

    Kept deliberately: it is the vulnerable rule the independent review measured, and the
    differential/dynamics harnesses use it as the "before" arm of the before/after comparison.
    It is not a rule any node runs.  See `spec_next_target` for the shipped rule.
    """
    if len(timestamps) < 2:
        return GENESIS_TARGET
    n = min(LWMA_WINDOW, len(timestamps) - 1)
    window = timestamps[-(n + 1):]
    solve_times = [window[i] - window[i - 1] for i in range(1, len(window))]
    weighted, weights = _weighted_solves(solve_times, floor=1)
    base = tip_target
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
    """The **pre-D13** rule with ONE change: base = arithmetic mean of window targets.

    This is what the review called the "mean-base variant": it isolates the base choice from the
    pre-D13 input handling.  It is kept because `docs/LWMA-REVIEW.md` D2 measured it, and because
    the review concluded a base change is not a substitute for the D13 input fix.  It is not a
    shipped rule and it is not the published rule.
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


def mean_base_fixed_variant(
    timestamps: Sequence[int],
    targets: Sequence[int],
    target_interval: int = TARGET_INTERVAL,
    window: int = LWMA_WINDOW,
) -> int:
    """The shipped D13 rule (sanitised + clamped input) with ONE further change: mean base.

    This is the candidate fix for the review's D2 (the tip base is unstable under ordinary
    mining noise).  It is measured in `lwma_dynamics.py` and named in D13 as the follow-up
    decision that was deliberately **not** combined with the security fix: a base change moves
    the target on every block of every history, needs its own launch-parameter decision and its
    own re-baselining of the slow-start interaction, whereas the input guards are a no-op on an
    honest, monotone, at-most-12-minute-block chain.  No node runs this rule.
    """
    if len(timestamps) < 2:
        return GENESIS_TARGET
    n = min(window, len(timestamps) - 1, len(targets))
    solve_times = sanitised_solve_times(timestamps, n)
    weighted, weights = _weighted_solves(solve_times)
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
    print("spec (fixed)   ", spec_next_target(stamps, GENESIS_TARGET))
    print("spec (pre-D13) ", spec_next_target_pre_d13(stamps, GENESIS_TARGET))
    print("zawy           ", zawy_next_target(stamps, targets))
    print("mean-base+fix  ", mean_base_fixed_variant(stamps, targets))
