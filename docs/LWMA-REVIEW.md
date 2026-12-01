# Review: the difficulty algorithm

**Item:** L-4 of `PLAN.md`. **Date:** 2026-12-01.

**Status: this is not an independent review.** The same agent wrote the algorithm and this
comparison. L-4 asks for an *independent* review, so the item stays open on that clause; what
follows is the material a reviewer needs, with the deviations already named and measured rather
than left to be discovered.

## What is implemented

`Chain.next_target`, `radix_testnet/chain.py`:

```
window   = min(90, height - 1)
average  = Σ (i · solve_i) / Σ i            over the window, solve_i >= 1
base     = **the tip target**
scaled   = base · average / 120
clamped  = max(base/2, min(base·2, scaled))  per block
result   = max(MIN_TARGET, min(MAX_TARGET, clamped))
slow start: result = min(result, bootstrap_target(height + 1))
```

## The reference: Zawy's LWMA

The linear-weighted moving average used by Bitcoin Gold, Zcash and others:

```
average  = Σ (i · solve_i) / Σ i            over the window, each solve clamped to ±6·T0
base     = **mean of the last N targets**
next     = base · average / T0
```

Two deviations, one of which matters.

### Deviation 1 (material): the base is the tip target, not the window mean

The base is what the adjustment is applied *to*. Using the tip target means the new target is
computed from the previous block's target, so a correction compounds: the next block's base is the
already-corrected value, and the same ratio is applied to it again. Using the mean over the window
gives an anchor that moves slowly, so the adjustment converges instead of chasing its own tail.

**Measured**, `experiments/lwma_compare.py`, with realistic mining feedback (solve time rises as the
target falls, and the hash rate doubles at block 150):

| | 50 blocks after the doubling | final | error vs ideal | spread over the last 100 blocks |
|---|---|---|---|---|
| ours (base = tip) | 2^49.40 | 2^49.23 | **+0.23 bits** | **2.151×** |
| reference (base = mean) | 2^49.36 | 2^49.00 | **0.00 bits** | **1.026×** |

So: both converge, ours lands about a quarter of a bit off the ideal and **oscillates at roughly 2×
amplitude**, while the reference is stable to within 3%. A 2× swing is not a catastrophe — the
per-block clamp bounds it by construction — but it means the effective hash rate is varying by a
factor of two around the target interval, which changes the orphan rate and the confirmation-time
distribution.

**Recommendation:** change `base` from `self.tip.target` to the mean of the last `window` targets.
It is a two-line change and it is consensus-breaking. It should be made before launch or not at
all, not after.

### Deviation 2 (immaterial): no per-solve-time clamp

The reference clamps each `solve_i` to `±6·T0` before weighting. This implementation clamps only the
**resulting ratio** to 2× per block, and floors a non-positive solve at 1 second. Against a single
lying timestamp the two are equivalent in effect, because the per-block clamp binds first:

| single block claiming +1 hour | target movement |
|---|---|
| ours | bounded by the 2× per-block clamp |
| reference | `solve` clamped to 6·T0, so bounded by 6× |

Ours is *tighter* here. The difference only shows with many bad timestamps at once, where the
reference's per-sample clamp degrades more gracefully.

### Addition (local): the slow-start ceiling

Not in the reference. During the first 4,000 blocks the target may be harder than the schedule,
never easier. It cannot cause oscillation because it only ever caps.

### Deviation 1, second consequence: alternation drifts downward

Measured separately, and the sharper demonstration of the same defect. Feed the algorithm a
**perfectly symmetric** alternation — 40s, 200s, 40s, 200s — whose mean is exactly the 120s target.
A neutral adjustment holds the target. This one does not:

| input | measured result |
|---|---|
| alternating 40s / 200s, 60 blocks, mean exactly 120s | target falls to **0.39×** |

An adversary does not need to be faster than the network to gain difficulty ground; it needs
timestamps that alternate around the correct mean. The reference formulation does not drift here
because the window mean anchors the adjustment.

This is pinned by `test_alternating_timestamps_drift_and_that_is_recorded`, which asserts the drift
is still present, so a fix is visible in the test diff rather than silent.

## Oscillation behaviour at the clamps

Measured in `tests/test_testnet_difficulty.py` and here:

- **Per-block movement is bounded by exactly 2×**, in both directions. A single block cannot move
  it further, whatever its timestamp.
- **Alternating fast and slow solve times do not diverge**: the weighted average of a symmetric
  alternation returns to the interval, so the target stays within ~1% of where it started rather
  than climbing or walking away.
- **The clamps are reached and recovered**: a block at 1 second and a block at a day each move the
  target by the full 2× and no more, and the next honest blocks walk it back.
- **A sustained hash-rate change converges**, as the table above shows — the concern is the
  amplitude of the approach, not the destination.

## What a reviewer should check that this cannot

1. **The interaction with the slow-start ceiling.** A cap that only tightens, combined with an
   algorithm that oscillates, may hold the chain at the schedule longer than intended. The
   interaction is untested at the boundary.
2. **The `MAX_TARGET`/`MIN_TARGET` choice.** These bound the damage but are themselves unexamined
   against a stated hash-rate assumption (E-2).
3. **The timestamp rules the DAA rests on.** A DAA is only as good as the timestamps it is fed;
   `median_time_past` and `FUTURE_DRIFT` (L-5) are the real constraints, and a reviewer should
   consider them together rather than separately.
4. **Whether the 2× clamp is the right factor** at a 120-second block time. The reference
   implementations vary between 2× and 4×.
