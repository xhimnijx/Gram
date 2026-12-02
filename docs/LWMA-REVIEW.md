# Review: the difficulty algorithm (independent review)

**Item:** L-4 of `PLAN.md`. **Date:** 2026-12-02. **Status:** the "checked against a reference"
clause is now satisfied; there are findings, including **one that requires a decision before
launch**. No consensus code was changed by this review, and none should be changed without
saying so: every fix below is a hard fork.

> **Resolution (D13, 2026-12-02, after this review).** Finding **D1 is fixed**: the difficulty
> rule now sanitises timestamps monotonically and clamps each solve time to `[1, 6·T]`, and the
> block protocol version is 2 (version 1 retired by name). `docs/DECISIONS.md` D13 records the
> decision, `docs/CONSENSUS-SPEC.md` §11 and §15 note W are normative for it, and §10 below records
> the post-fix measurements against §4's pre-fix numbers. **D2 is deliberately not fixed** (the
> tip base is unchanged) and **D3 is unchanged**; both remain launch-parameter decisions. §2's
> equality claim was re-established against the fixed rule: 9,201 histories, still 0
> disagreements. The findings and numbers in §1–§8 below are the **pre-fix** record and are kept
> as written (that is what makes the diff measurable); §10 is the only section added after the fix.

This document supersedes the 2026-12-01 version of the same file. That version was a
self-review: the agent that wrote the algorithm also wrote the comparison. This one was written
from a different context, and the reference implementation was written from the specification
prose **before** `radix_testnet/chain.py` was opened for this review, which is the only part of
"independent" that can be earned this way. It is independent in method, not a professional
audit, and the honest limits are in §8.

---

## 0. What was run, on what inputs

| Artifact | What it is |
|---|---|
| `experiments/lwma_reference.py` | Independent transcription of `docs/CONSENSUS-SPEC.md` §11 (difficulty) and §10 (timestamps), written from the prose first. Also: a faithful transcription of Zawy's published LWMA-1 source, and a one-change variant (`base = window mean`) used to attribute which difference causes what. |
| `experiments/lwma_differential.py` | 9,201 block-histories compared atom for atom: shipped `Chain.next_target()` vs the spec reference, on prescribed `(timestamp, target)` inputs. |
| `experiments/lwma_dynamics.py` | Feedback simulations of the three rules: deterministic and exponential solve times, hashrate shocks, clamps, slow start, symmetric alternation, and timestamp-attacker strategies. Output in `experiments/lwma-results/dynamics.json`. |
| `tests/test_testnet_difficulty_review.py` | 16 tests pinning the equality, the dynamics and the defect; ~3 s. |

Inputs: the shipped constants at `radix_testnet/chain.py:33-68`, the spec text at
`docs/CONSENSUS-SPEC.md:555-599` and `docs/CONSENSUS.md:90-157`, and Zawy's published LWMA-1 at
`https://github.com/zawy12/difficulty-algorithms/blob/master/test_DAs.cpp` (MIT). The shipped
rule is `radix_testnet/chain.py:2061-2113` (`Chain.next_target`) and `:2048-2059`
(`bootstrap_target`); the timestamp rules it consumes are enforced at `:2500-2506`.

Two claims are kept strictly separate in this document, because they are different claims:

* **§2: the code is exactly the documented rule.** This is a definition check.
* **§3-§5: the documented rule is a good algorithm.** This is an engineering judgement, and it
  is where the findings are.

A reference comparison can establish the first and *cannot* establish the second.

---

## 1. What the shipped rule is

```
window   = min(90, height)                       # height = number of solve times available
weighted = Σ_{i=1..n} i · max(1, t_i − t_i−1)    # newest solve carries weight n
base     = tip.target                            # NOT the window mean
scaled   = (base · weighted) // (weights · 120)  # exact integer floor
per-block clamp to [base/2, 2·base]; then clamp to [2^32, 2^64−1]
slow start, for produced-block height < 4000: result = min(result, max(2^32, 2^50 >> height/100))
```

`docs/CONSENSUS.md` §3.2 describes this in difficulty space (`next_difficulty = previous · T /
LWMA`), which is algebraically the same statement in target space; the target form above is the
one the spec pins in §11.

---

## 2. Finding 1: the code is exactly the specified rule

`experiments/lwma_differential.py` feeds the same prescribed `(timestamp, target)` history to
both the shipped rule and the independent reference and compares `Chain.next_target()` with
`spec_next_target()` at **every height**. Prescribed targets are not produced by either rule, so
a disagreement is a disagreement about the function, not about who diverged first.

| history class | blocks compared | disagreements |
|---|---|---|
| window edges (2, 3, 4, 5, 89, 90, 91, 92, 93 blocks) | 469 | **0** |
| steady 120 s, 1 s and 7,200 s blocks | 472 | **0** |
| targets pinned at `MIN_TARGET` and `MAX_TARGET` | 242 | **0** |
| symmetric alternation, both orders | 322 | **0** |
| odd bases / floor edges (`base·weighted` not divisible) | 97 | **0** |
| non-monotone timestamps (the 1 s floor) | 89 | **0** |
| random intervals and random targets, 3 seeds | 846 | **0** |
| slow start over its whole life, heights 0–4004 | 4,005 | **0** |
| closed-loop trajectories from the spec rule | 753 | **0** |
| hashrate shock feedback (steady / doubled / halved / 1,000×) | 1,304 | **0** |
| reorg: shared prefix, two branches, differing interval regimes | 602 | **0** |
| **total** | **9,201** | **0** |

Also checked and agreeing: all ten constants the reference re-defines (so it is not sharing a
drifted constant with the code); the slow-start boundary; and the reorg behaviour. The spec
word "height" in the slow-start sentence is ambiguous (tip height vs produced block's height).
The shipped code uses the produced block's height, and `spec_next_target`'s default reading was
written as the produced block's height from the prose: the boundary block 4000 is uncapped, block
3999 is still capped. This is now recorded rather than assumed.

The integer arithmetic is exact and matches the spec's required integer floor
(`docs/CONSENSUS-SPEC.md` §11 numerical note): the shipped `(base·weighted)//(weights·120)` is
bit-for-bit the reference expression, no floating point is involved, and the differential
comparison would have caught a one-atom disagreement.

**Conclusion of §2:** the shipped rule is the documented rule. Every behavioural finding below
is a property of the *specification*, not evidence that someone mis-implemented it. Conversely,
nothing in §2 defends the rule against the dynamics in §4.

---

## 3. Finding 2: the specified rule is not published LWMA

The reference used by the previous review was "Zawy's LWMA" with `base = arithmetic mean of the
window targets`. That is not the published rule. Zawy's published LWMA-1 (and the Bitcoin
Gold/Zcash-style implementations) uses:

* base = **mean of the last N difficulties**, which in target space is the *harmonic* mean of
  the last N targets (a different anchor from an arithmetic mean of targets);
* every solve time clamped to `min(6·T, ·)` after sanitising the timestamp order;
* a floor on the weighted total, `L ≥ N²T/20`, which bounds how fast difficulty can rise;
* a `99/100` tuning factor;
* **no explicit per-block x2 clamp** — movement is bounded by the solve clamp instead.

The shipped rule differs from published LWMA-1 in the places below. They are not equivalent,
and the dynamics say which of them matter:

| difference | shipped rule | published LWMA-1 | does it matter? |
|---|---|---|---|
| base | tip target | mean difficulty (harmonic mean of targets) | **Yes — dominant.** §4.1, §4.2 |
| per-solve clamp | none; non-positive solve floored at 1 s | `min(6·T, ·)` after monotone sanitising | **Yes — for a different reason than the previous review thought.** §4.5 |
| per-block bound | hard x2 either way | none in the formula | defensible: bounds one lie; published's solve clamp also bounds one lie |
| arithmetic | integer-exact | integer (with 0.99 factor) | good; consensus-critical and tested |
| slow start | local addition, schedule cap | not in published LWMA | one-way tightening; §4.6 |

The `mean-base` variant in `experiments/lwma_reference.py` is the shipped rule with the base
changed to the arithmetic mean of the window targets — *not* the published rule. Comparing
`custom -> mean-base` isolates the base choice; comparing `mean-base -> published` adds the
solve clamp, the `L` floor and the tuning factor.

---

## 4. Measured dynamics

All dynamics are simulations of the rule, not of a network. Mining is modelled as
`solve = T · (GENESIS_TARGET / target) / hashrate`; "deterministic" rounds the expected value,
"stochastic" draws exponential inter-arrival times (what real mining does). Post-slow-start
runs start from a 4,004-block synthetic history at the genesis target and 120 s spacing — the
rule reads only the last 90 timestamps and the tip target, so the seed only has to be
*fixed-point*, not a valid bootstrap chain. Section 4.6 is a real from-genesis simulation.

### 4.1 The headline: with a constant hash rate, the tip-base rule is unstable under real noise

360 blocks, constant hash rate, stochastic solve times, 12 seeds, measured over the last 120
blocks:

| rule | median spread (max/min target) | worst of 12 | std of log2(target/ideal) | blocks >2x from ideal |
|---|---|---|---|---|
| **custom (tip base)** | **595.6x** | **273,477x** (hits `MIN_TARGET`) | **2.54 bits** | **76.7%** |
| mean-base variant | 1.35x | 1.51x | 0.11 bits | 0% |
| published LWMA-1 | 1.34x | 1.52x | 0.11 bits | 0% |

The shipped `Chain.next_target` replay over one of these trajectories is identical to the
reference (`ship_code_check` = True), so this is not an artefact of the reference.

The mechanism is a delayed feedback with unity gain: `target_{k+1} = target_k ·
(weighted-average solve / T)`. When the target drifts one way, the weighted average of the last
90 solve times pulls it back, but each correction has to work through the window's weighting, so
the loop overshoots, and the overshoot is the disturbance for the next round. In a deterministic
model it settles into a **limit cycle of 2.14x** (this is the 2.15x the previous review
recorded). Exponential mining noise continuously excites that same mode, so the practical
behaviour is a random walk in log-difficulty, clamped only by `MIN_TARGET`/`MAX_TARGET`. The
deterministic 2.15x was a floor, not an estimate.

Why this is not just "hashrate changes": the hash rate here is **constant** and the chain is
seeded at the exact equilibrium. The oscillator is the rule, fed only by the stochasticity of
block discovery, which every proof-of-work chain has.

### 4.2 Response to a x2 hash-rate change, and overshoot

Deterministic / stochastic (median of 5 seeds). `settle` = blocks after the shock until the
target stays within ±5% / ±10% of the new equilibrium for the rest of the run; `undershoot` is
the maximum distance *below* the ideal target in bits.

| rule | settle 5% | settle 10% | undershoot | final error | spread, last 100 |
|---|---|---|---|---|---|
| custom, deterministic | **never** | **never** | 0.72 bits | +0.56 bits | 2.14x |
| mean-base, deterministic | 127 | 95 | 0.00 | +0.01 | 1.02x |
| published, deterministic | 128 | 89 | 0.00 | +0.02 | 1.02x |
| custom, stochastic | **never** | **never** | 3.25 bits | **+3.12 bits** | **139.6x** |
| mean-base, stochastic | 246.5 | 256 | 0.25 | +0.12 | 1.35x |
| published, stochastic | 246.5 | 255 | 0.29 | +0.13 | 1.35x |

A hash-rate **halving** shows the same picture: custom never settles (1.00 bit deterministic
undershoot, 2.68 bits stochastic, final error −0.63 / +2.29 bits); mean-base and published
settle in 75–256 blocks with final errors ≤0.2 bits.

The two reference rules are slow in absolute terms — a 90-block window mean takes roughly a
window to move — but they converge and then hold; the shipped rule oscillates forever and, once
stochastic noise is included, wanders over clamps. "Response within an hour" was the stated
reason for LWMA; the shipped rule responds fast but does not settle, which is not the property
the specification claims.

### 4.3 Clamp behaviour (the thing the old review measured)

* **Per-block movement:** exactly x2 either way, in both directions, no exception. A single
  86,400 s block moves the shipped target the full 2.000x. The published rule, because of its
  `6·T` solve clamp, moves 1.110x on the same lie. Both are bounded; the shipped bound is
  defensible and the published rule's bound is tighter for a single lie.
* **Sustained extreme hash rate (closed loop, 2^20 too high):** shipped reaches `MIN_TARGET`
  after 33 blocks / 94 s; published after 146 blocks / 414 s; mean-base not within 300 blocks.
  In the opposite direction (hash rate 2^-20 too low): shipped reaches `MAX_TARGET` in 15
  blocks, published in 288. The tip base is also what makes the rule *fast* on a large shock;
  that speed is the other face of the instability in §4.1.
* **No runaway past the absolute bounds:** the `MIN_TARGET`/`MAX_TARGET` clamps do their job.
  The testnet chain cannot leave `[2^32, 2^64−1]`.

### 4.4 Symmetric alternation: the previous review's numbers, measured on two bases

A solo miner at exactly the right average rate, faking alternating 40 s / 200 s timestamps
(mean exactly 120 s) should not move a neutral rule. Post-bootstrap (no slow-start schedule):

| rule / order | after 60 blocks | after 200 blocks |
|---|---|---|
| custom, 40/200 | 0.741x | 0.709x |
| custom, 200/40 | **1.344x** | **1.392x** |
| mean-base, 40/200 | 0.985x | 0.985x |
| mean-base, 200/40 | 1.015x | 1.015x |
| published, 40/200 | 1.005x | 1.036x |
| published, 200/40 | 1.034x | 1.067x |

Two things to say precisely:

* The drift depends on the **order** and saturates (0.709x / 1.392x). It is a one-off shift of
  the operating point, not an unbounded drift: a miner who can choose the order gets up to a
  **39% easier target** — and with it ~39% more blocks per unit of work — from timestamps whose
  average is exactly honest. The mean-base variant holds within 1.5%.
* The old review's **0.39x** figure is real but was measured on a **cold chain inside slow
  start**, where the schedule also forces the target down. Reproduced exactly: cold chain
  0.392x, same run with the slow-start ceiling removed 0.741x. The ceiling accounts for the
  factor 0.529 between them (about one halving), i.e. roughly two-thirds of the total
  log2-drift (`log2 0.392 = −1.35` vs `log2 0.741 = −0.43`), and the old text attributed all of
  it to the base. This is the same kind of error as a growth table measured on the wrong basis:
  the number is real, the attribution was not.

Post-bootstrap the published rule shows a small easing drift of its own (1.036x → 1.067x over
200 blocks): that is the `99/100` tuning factor and the harmonic-mean anchor interacting with a
rising target. It is a property of the published formulation, not of the Radix derivation, and
it is why the "reference" should be read as a reference *formulation*, not as a correctness
oracle.

### 4.5 The material timestamp finding: the time-warp attack

This is the finding that needs a decision before launch.

The chain's timestamp rules are exactly the spec's: a block must have
`median_time_past < timestamp ≤ real_now + FUTURE_DRIFT` (`chain.py:2500-2506`, spec §10).
There is no rule that a block's timestamp must be after its parent's. Against those rules:

```
every 6th block:  timestamp = real_now + FUTURE_DRIFT        (7200 s in the future)
other 5 blocks:   timestamp = median_time_past + 1
```

The 11-block median stays near real time because at most two of the last eleven timestamps are
forward-dated, so every jump remains legal. The DAA reads recorded solve times of about 7200 s
and 1 s in a 1:5 ratio, i.e. a weighted average near 1,200 s instead of 120 s, and the target
doubles every block (the clamp) until `MAX_TARGET`. The legality audit in
`experiments/lwma_dynamics.py` prints every one of the first 18 choices with its offset above
real time (≤ 7200) and its headroom above the median (≥ 1 s).

Measured (`warp-1-in-6`, solo miner, same fixed hash rate as the honest baseline):

| rule | blocks to `MAX_TARGET` | blocks per 10 h | mean target vs equilibrium | target spread |
|---|---|---|---|---|
| **custom** | **14** | **≥20,000** (20,000-block loop cap; the one-second clock allows ~36,000) | **12,855x** | to `MAX_TARGET` |
| mean-base | never (in 300 blocks) | 20,000 (cap) | 22.7x | to 306x |
| published LWMA-1 | never | 306 | 1.02x | 1.12x |

The a-priori "borrow one 2 h jump" attack is bounded and small (custom +28 blocks per 10 h; the
published rule +5, because `FUTURE_DRIFT/120 s ≈ 60` blocks is the most one jump can buy); the
*repeated* jump is not bounded, because nothing in the DAA treats the second forward jump
differently from the first.

A **minority** miner can do this on a chain that honest miners are also extending. Mixed-mining
model (fixed total hash rate, exponential solve times, attacker timestamps each of its own
blocks at `real_now + FUTURE_DRIFT`, honest blocks carry wall-clock time, retried at `median+1`
where needed — a model generous to the chain):

| attacker share | custom: mean target / blocks in 2 h | mean-base | published |
|---|---|---|---|
| 10% | **16,207x / 6,712** (honest: 60) | 7,858x / 3,302 | 0.85x / 51 |
| 25% | 16,214x / 6,989 | 8,291x / 3,562 | 1.03x / 61 |

A 10% miner therefore inflates the block rate by ~112x and holds the target at the easiest
target the chain will accept, for as long as it keeps mining a share of blocks. The published
rule is resistant because the two guards work together: it sanitises timestamps monotonically
before weighting (each out-of-order low timestamp becomes `previous + 1`, i.e. a ~1 s solve) and
clamps each solve to `6·T` (so each forward jump contributes at most 720 s). After sanitisation
the attack pattern becomes one ~720 s solve and five ~1 s solves per six blocks, which averages
back to the target; the Radix spec has neither guard, so the same pattern reads as ~1,200 s per
block.

**The previous review's "deviation 2 (immaterial): no per-solve-time clamp" is therefore
wrong.** For one lie it is immaterial because the x2 clamp bounds it. For repeated legal lies it
is the entire attack.

Notes that matter for the severity assessment:

* `median_time_past` is monotone non-decreasing, but a single forward jump does not lift it:
  the median of eleven values needs six of them forward-dated. At a minority share the median
  stays near real time, which is exactly what keeps the next jump legal.
* Fork choice limits what the attack *buys directly*: a block at `MAX_TARGET` is worth ~1 unit
  of work, so a minority time-warper cannot out-work an honest chain and reorg it. What it can
  do is inflate block production and block rewards out of schedule, grow the chain at whatever
  rate the network can validate (measured here as one block per second, bounded by the
  one-second timestamp resolution), and — at roughly half of recent blocks (6 of the last 11) —
  push the median into the future and start refusing honest miners' real-time blocks. Whether a
  minority attacker profits relative to other miners on the same collapsed chain is a
  reward-share question this model does not answer; the chain-level damage does not depend on
  it.
* The whole attack disappears if the DAA sanitises out-of-order timestamps before weighting,
  and/or if the block rule requires `timestamp > parent.timestamp`. Both are consensus changes.

### 4.6 The slow-start interaction (the previous review's open question)

From genesis, fixed hash rate, real rule, slow start included. Hash rates are multiples of the
rate that mines the genesis target in 120 s; the schedule's design point is that by height
1,800 the network mines `MIN_TARGET` in 120 s, i.e. a rate of `2^18` times that.

| launch rate | block time @500 | @1000 | @1800 | @3999 | hours to 1800 | days to 4000 | stays at `MIN_TARGET` from |
|---|---|---|---|---|---|---|---|
| 2^0 | 3,840 s | 122,880 s | 31,457,280 s | 31,457,280 s | 882,548 | 837,586 | 1800 |
| 2^6 | 112 s | 1,920 s | 491,520 s | 491,520 s | 13,806 | 13,088 | 1800 |
| 2^9 | 142 s | 240 s | 61,440 s | 61,440 s | 1,750 | 1,637 | 1800 |
| 2^12 | 136 s | 101 s | 7,680 s | 7,680 s | 252 | 206 | 1800 |
| 2^15 | 81 s | 146 s | 960 s | 960 s | 73 | 27.5 | 1800 |
| 2^18 | 120 s | 120 s | 120 s | 120 s | 59 | 5.5 | 19 |
| 2^24 | 2 s | 2 s | 2 s | 2 s | 1 | 0.09 | 19 |

What this measures:

* **The schedule is a one-way tightening with no escape.** Below the design rate the rule is
  forced harder than the hashrate supports (it caps *easiness*), so bootstrap stretches: 206
  days at 2^12, 4.5 years at 2^9, a geological time at 2^0. The chain is not broken — the
  measured rule would allow easier blocks, the ceiling forbids them — but the "bootstrap" is a
  launch-hashrate assumption written into consensus. Either that assumption is documented, or
  the ceiling needs an escape (e.g. a measured override at `MIN_TARGET`, or a time limit).
* **At or above the design rate the schedule is free**: no slowdown, 5.5 days to height 4,000
  at 2^18; at 2^24 the absolute `MIN_TARGET` clamp limits blocks to ~2 s.
* **The interaction the previous review flagged ("a cap that only tightens, combined with an
  algorithm that oscillates") does not oscillate**: the ceiling only caps, so it cannot add
  oscillation. For rates below the design rate it holds the chain at `MIN_TARGET` from height
  1,800 to 4,000, where the measured rule is fully overridden. At or above the design rate the
  absolute `MIN_TARGET` clamp reaches the floor by height ~19 instead — a different mechanism
  with the same effect on the measured rule.
* **There is no stall at the boundary**: when the ceiling disappears at height 4,000, the
  measured rule eases back. At 2^12 the target is `MIN_TARGET` through height 3,999 (7,680 s
  blocks); block 4,000 doubles it (3,840 s) and the target reaches within 10% of the rate's
  equilibrium in 199 blocks / 4.5 wall-clock hours (block time 111 s after settling). That is
  the "measured rule takes over" claim, confirmed.
* **The doc's sentence "an early miner who is honest and slow is not punished" is not what the
  formula does.** A miner slower than the schedule wants an easier target and gets the harder
  schedule instead; that is a punishment by construction. What is true is that the cap never
  forces a target *harder* than the schedule, and that the schedule is monotone. The sentence
  should be corrected even if the schedule stays.

### 4.7 What the old review's oscillation tests actually pin

`tests/test_testnet_difficulty.py` and the cold-chain tests in
`tests/test_testnet_difficulty_review.py` pin the per-block x2 bound, the absolute clamps, the
deterministic limit cycle and the cold-chain alternation drift. They are correct and they pass.
They do not pin the stochastic instability (§4.1) or the time-warp (§4.5) because neither was
known when they were written; both now have tests in
`tests/test_testnet_difficulty_review.py`.

---

## 5. Findings, ranked, with precise locations

| # | finding | where | severity |
|---|---|---|---|
| **D1** | **The time-warp attack works.** Legal forward-dated timestamps collapse the target to `MAX_TARGET` in 14 blocks; a 10% miner holds it there in a mixed chain (16,207x mean target, ~112x block rate over 2 h). The spec's claim that median-time-past stops this is false for these rules. Root cause: the DAA weights raw out-of-order timestamp differences, and `max(1, ·)` floors a negative interval at 1 s instead of sanitising the timestamp; there is no cumulative monotone replacement like published LWMA's `previous + 1`. Not fixed in this review. **FIXED by D13 — see §10.** | rule `chain.py:2061-2113`; timestamp rules `chain.py:2500-2506`; spec §10, §11, `CONSENSUS.md` §3.4 | **decision needed before launch** (D13 recorded it) |
| **D2** | **The tip base is unstable under ordinary mining noise, not merely "oscillatory".** Constant hashrate, stochastic solves: 596x median spread over the last 120 of 360 blocks, worst run 273,477x (hits `MIN_TARGET`), 76.7% of blocks >2x from the ideal target. It never settles after a 2x hashrate change (+3.12 bits final error). Window-mean base and published LWMA-1 stay within 1.35x, 0.11 bits. **D13 did NOT change the base; this remains open as a launch parameter — see §10.6.** | `base = self.tip.target`, `chain.py:2086`; spec §11 base choice | **high — launch parameter, OPEN** |
| **D3** | **The slow-start schedule is a one-way tightening with no escape, and the doc's fairness claim is wrong.** Below the design rate (2^18 × the genesis-120 s rate) bootstrap stretches: 206 days at 2^12, 4.5 years at 2^9; from height 1,800 the measured rule is fully overridden at `MIN_TARGET`. No oscillation interaction found, and recovery after height 4,000 works. | `bootstrap_target`, `chain.py:2048-2059`; `CONSENSUS.md` §3.5 | **medium — document or add an escape** |
| — | Defensible deviations: hard x2 per-block bound (bounds a single lie; published's solve clamp is tighter for one lie); integer-exact floor (better than the float spellings; pinned by vectors); slow start as an addition (intent is sound even if the schedule needs an escape). | | |
| — | §2 finding: code == spec, exactly, on 9,201 histories and all ten constants. | `docs/CONSENSUS-SPEC.md` §11 | — |

Fixing D1 and D2 is consensus-breaking in the strict sense: two nodes disagreeing about any
atom of the target split the chain permanently. **Do not apply these fixes after a chain has
value.** The review deliberately did not edit consensus code; it edits only `experiments/`,
`tests/` and this document. D13 (2026-12-02) applied the D1 fix while nothing was launched; §10
records the after state.

---

## 6. Corrections to the 2026-12-01 review

Recorded rather than smoothed over, because the project's rule is that wrong numbers are
reported as wrong numbers.

1. **"the reference: Zawy's LWMA" was not the published rule.** It used the arithmetic mean of
   targets as the base; published LWMA-1 uses the mean of difficulties (harmonic mean of
   targets), clamps each solve to `6·T`, floors `L`, and applies a `99/100` factor. The old
   comparison answered "is base=mean-target more stable than base=tip?" — a real question, but
   not "is this LWMA". This review keeps the mean-base variant for attribution and adds the
   published rule.
2. **"oscillates at roughly 2x amplitude" was a deterministic-model number.** In the
   deterministic model the rule sits in a 2.14x limit cycle; with exponential (i.e. real)
   mining noise the same rule wanders 596x in the median and hits the absolute clamps in the
   worst of 12 constant-hashrate runs. Deterministic feedback hid the dominant failure mode.
3. **"alternating 40s/200s drifts the target to 0.39x in 60 blocks" conflates two causes.**
   That is the cold-chain figure: the slow-start schedule contributes about two-thirds of the
   log2-drift (cold 0.392x vs post-bootstrap 0.741x). Post-bootstrap the rule does drift to
   0.709x/1.392x depending on the order — still a real finding, but it is bounded, not
   "downward" only, and the 0.39x attribution was wrong.
4. **"deviation 2 (no per-solve clamp) is immaterial" is wrong.** A single lie is bounded by the
   x2 clamp, but the missing timestamp sanitisation is the enabler of the time-warp attack
   (§4.5), which is the most severe finding in this review.
5. **"recommendation: change the base to the window mean" is directionally right for D2 but
   does not fix D1.** The mean-base variant is measured to collapse under the same repeated
   forward jumps (7,858x at 10% attacker share). A base change alone would fix the oscillation
   and leave a chain that can still be difficulty-warped to `MAX_TARGET`.

What the old review got right: the deviations from published LWMA were real; the clamps are
reached and recovered; per-block movement is exactly x2; and the recommendation not to change
consensus after launch is correct.

One cross-reference to fix in the same revision: `docs/CONSENSUS-SPEC.md` §11 says this
document "measures the consequence (≈2× oscillation)". The ≈2x figure is the *deterministic*
limit cycle; the consequence that matters is the stochastic measurement in §4.1 (595.6x median
spread at constant hash rate). The spec sentence should not be read as a bound.

---

## 7. Recommendations (not applied)

In an ordered, pre-launch-only form:

1. **Sanitise timestamps in the difficulty rule.** Before weighting, replace each timestamp in
   the window with `max(t_i, previous_sanitised + 1)` and derive the solve times from the
   sanitised sequence (this is published LWMA's `if t_i > previous: use it else previous + 1`),
   or add a block rule `timestamp > parent.timestamp`. One of the two is necessary regardless of
   the base choice. This is the fix for D1.
2. **Change the base to the window mean,** or to a well-tested alternative (ASERT/EMA). This is
   the fix for D2. Keep the hard x2 clamp: it is the property that makes one lying timestamp
   worth at most one halving.
3. **Re-examine the slow-start schedule.** Either document the launch hashrate it assumes
   (≥ 2^18 × the rate that mines `GENESIS_TARGET` in 120 s, i.e. the rate that mines
   `MIN_TARGET` in 120 s) or give the ceiling an escape at `MIN_TARGET`/after a timeout.
   Correct the "honest and slow is not punished" sentence.
4. **Keep the integer-exact arithmetic** and keep the slow-start boundary pinned at the produced
   block's height; both are currently right and easy to lose in a rewrite.

Fixing 1-2 together is a two-part consensus change and must be evaluated as one.

---

## 8. Honest limits of this review

* **Simulation, not a network.** The mining model is exponential solve times with a fixed
  hashrate; propagation, orphan rate, mempool, peer behaviour and adaptive miner responses are
  not modelled. The time-warp attack was measured with timestamp rules enforced exactly, but
  a real attacker would tune offsets below `FUTURE_DRIFT` for clock skew, and the measured
  "blocks per 10 h" is a model rate (here bounded by one-second timestamp resolution), not a
  network throughput prediction. The mixed-miner model deliberately gives the honest miners the
  benefit of the doubt (they retry at `median + 1` rather than refusing their own blocks).
* **Lower bound on attacker skill.** The attacker strategies are heuristics (one-step greedy,
  fixed alternation, 1-in-6 jumps). They are not optimal: an optimal controller can only gain
  more. The measured attacks are therefore a floor, not a ceiling.
* **The published reference is a transcription, not a live coin.** `zawy_next_target` follows
  Zawy's `test_DAs.cpp` LWMA-1 exactly in target space, but the `99/100` tuning and the
  difficulty/harmonic-mean mapping produce a small easing drift in these open-loop tests. That
  is a property of the published formulation under this model, and a live implementation would
  be subject to its own implementation choices. Treat it as a published-shaped reference, not as
  a statement about Bitcoin Gold's or Zcash's live behaviour.
* **Equality check ≠ proof.** 9,201 block-histories with zero disagreement is very strong
  evidence that the code is the spec's function; it is not a proof, and it cannot detect a
  misreading shared by the spec text and the reference (the spec prose is quoted here so a
  reader can check the transcription by hand). The published-rule comparison is a second,
  differently-shaped check; it cannot certify the *Radix* rule either.
* **No second independent implementation exists.** The reference here is one independent
  transcription; a second implementation written from the vectors without reading either would
  be stronger, and is the natural next step if this chain is ever to be reimplemented in Rust
  for consensus.
* **Slow start is a parameter analysis.** The hashrate table is a model, not a measurement of
  the real launch; the launch-rate assumption is the point, and the numbers are arithmetic from
  consensus constants, not observed network data.
* **This is not a professional audit.** Independence here means a separate context and a
  reference written before the implementation was read; it does not carry the process,
  tooling or accountability of an external audit.

---

## 9. Reproduce

```
python experiments/lwma_differential.py          # 9,201 histories, 0 disagreements expected
python experiments/lwma_dynamics.py              # §4 tables; writes experiments/lwma-results/dynamics.json
python experiments/lwma_reference.py             # smoke test of the references
python -m pytest -q tests/test_testnet_difficulty.py tests/test_testnet_difficulty_review.py \
    tests/test_testnet_chain.py tests/test_testnet_consensus_work.py
```

The old self-review of 2026-12-01 is superseded by this file; its claim that it was not an
independent review is resolved by this revision, and its remaining numerical claims are
re-stated (or corrected) above.

---

## 10. Resolution after D13 (the fix this review's D1 required)

Added after the review, by the D13 work. §1–§9 above are the **pre-fix** record and are not
rewritten; this section measures the same harnesses again, after the fix, and says what the fork
invalidates. Reproduce with the commands in §9 (they run the **fixed** code and the fixed reference;
the pre-fix rule is kept as the `pre-fix` arm in `experiments/lwma_reference.py` /
`experiments/lwma_dynamics.py`, explicitly labelled as a rule no node runs).

### 10.1 What changed

`Chain.next_target` (`docs/CONSENSUS-SPEC.md` §11, `docs/DECISIONS.md` D13): before weighting, the
timestamp window is **sanitised monotonically** (`t_i := max(t_i, t_{i-1} + 1)`, left to right) and
each solve time is **clamped to `[1, 6·T] = [1, 720]` seconds**. `PROTOCOL_VERSION`/`MIN_PROTOCOL_VERSION`
are 2; version 1 is retired and refused by name. The base, the 2x per-block bound, the absolute
target bounds, the slow start and the integer arithmetic are unchanged.

### 10.2 The time-warp is neutralised (`experiments/lwma_dynamics.py`, 40-block window)

| rule / strategy | max target (x genesis) | first block at MAX_TARGET |
|---|---:|---:|
| pre-fix, 1-in-6 | **16,384x** | **14** |
| pre-fix, alternate | **16,384x** | **14** |
| sanitise-only, 1-in-6 | **16,384x** | **15** |
| clamp-only, 1-in-6 | 6.01x | never |
| clamp-only, alternate | **16,384x** | **31** |
| **shipped (both guards), 1-in-6** | **1.61x** | **never** |
| **shipped (both guards), alternate** | **2.06x** | **never** |

The guard attribution is the important row: **each guard alone leaves an attack**, and they stop
different ones. Sanitisation without the clamp leaves the first 7200 s borrow charged once but
weighted 90, so the target still doubles every block until it leaves the window; the clamp without
sanitisation survives 1-in-6 but collapses when the borrow is repeated under alternate timestamps.
The shipped pair is bounded on both, and the attacker's block rate *falls below honest*: over a
300-block run at the honest hash rate the 1-in-6 miner gets **71 blocks per 10 h** against the honest
**300**, with mean target 0.10x genesis -- the attack makes mining harder, not easier. The same
sequence replayed through the shipped `Chain.next_target` (not the reference) gives 0 illegal
timestamps, max 1.61x, first block at MAX_TARGET never, and matches the fixed reference block for
block.

### 10.3 The minority attack no longer pays (`mixed_attacker_report`, 2 h wall clock)

| rule | attacker share | mean target | blocks in 2 h |
|---|---:|---:|---:|
| pre-fix | 10% | **16,207x** | **6,712** |
| shipped | 10% | 0.68x | 30 (attacker's own: 3) |
| mean-base candidate (not shipped) | 10% | 0.84x | 50 |
| published LWMA-1 | 10% | 0.85x | 51 |

The pre-fix row is §4.5's finding reproduced. The shipped row is not merely bounded: the target
hardens, so the chain produces fewer blocks than an honest-only chain would (30 vs 60 over the two
hours), and the attacker captures 3 of them. The cost is throughput under attack, not inflation --
and it is the tip-base instability (D2), not the time-warp, that turns the attack into a slowdown.

### 10.4 Honest dynamics did not get worse

* **Where the guards cannot bind, the rule is bit-identical.** For a monotone history whose solves
  are all at most 720 s (a 2x hashrate change gives 60 s blocks; a halving gives 240 s), the
  pre-D13 and shipped traces are identical, block for block (pinned in
  `tests/test_testnet_difficulty_review.py`). This is the fix's safety argument: it only sees
  histories with an out-of-order step or a solve over 12 minutes.
* **One lying 86,400 s block:** pre-fix 2.000x (the full 2x clamp), shipped **1.110x**, published
  ~1.12x. The single-lie bound got tighter, not looser.
* **Constant-hashrate stochastic noise (360 blocks, 12 seeds, last 120 measured):** pre-fix median
  spread **595.6x** (worst 273,477x), shipped **105.0x** (worst 556.9x). The guards trim the tail --
  an occasional >12-minute noisy solve no longer buys the whole 2x -- but D2 is not fixed, and the
  mean-base candidate still shows 1.34x.
* **2x hashrate change, deterministic:** identical (both sit in the 2.14x limit cycle; this is D2's
  deterministic face, unchanged). **Stochastic:** doubling 5-seed median final error +3.12 bits
  (spread 139.6x) pre-fix vs +1.62 bits (spread 72.2x) shipped; halving +2.29 bits (345.1x) vs
  +2.55 bits (40.1x). The spread is better in both, the halving median final error is marginally
  worse and the halving path still does not settle: D2, not D13. No metric is worse in a way the
  input guards caused; the stochastic medians are different random paths on the same oscillation.
* **A hash rate far above/below the chain:** reaching a clamp is unchanged upward (33 blocks at
  2^20 too high) and slower downward (pre-fix hit MAX_TARGET in 15 blocks at 2^-20 too low; shipped
  19), because the clamp stops one lie buying the whole 2x. The slow-start table (§4.6) is
  bit-identical; the post-bootstrap **onset** of recovery at rate 2^12 is identical (both cross the
  equilibrium band at the same block) and what happens after is D2's oscillation in both.

### 10.5 The differential harness still means what it meant

`experiments/lwma_reference.py` was re-transcribed from the amended §11, and
`experiments/lwma_differential.py` reports **9,201 histories, 0 disagreements**, including the
non-monotone and 86,400 s histories (which now exercise the sanitisation and the clamp). The
slow-start boundary reading is the same (`next-height`). The pre-D13 rule is kept only as
`spec_next_target_pre_d13`, so the before/after tables above are reproducible.

### 10.6 What this review's other findings became

* **D2 (tip base unstable): OPEN, deliberately.** Not a security fix and a bigger behavioural
  change; D13 records the reasoning, and `experiments/lwma_dynamics.py` now carries a fixed-guards
  `mean-base` arm as the candidate evidence (1.34x spread, settles in ~250 blocks after a 2x change,
  within 1.5% under symmetric alternation). The decision belongs before launch, as its own change.
* **D3 (slow start is a one-way tightening): OPEN.** Unchanged; D13 does not touch the schedule.
  The review's §4.6 numbers stand.
* **Invalidation, exactly.** Block protocol version 1 is retired by name, so **every block hash
  changes on every chain, genesis included** (the version is the first header field, and genesis is
  built with `version = PROTOCOL_VERSION`); the **target** additionally changes on any chain whose
  difficulty window held an out-of-order step or a solve over 720 s, and is bit-identical on a chain
  with monotone timestamps and solves ≤ 720 s even though its hashes are not; the persisted state
  schema is 10 and pre-D13 state is refused at load; the consensus vectors are regenerated with a
  new `difficulty_guards` section. `docs/DECISIONS.md` D13 states the obligation for any later change
  to either guard.
