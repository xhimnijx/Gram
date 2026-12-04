#!/usr/bin/env python3
"""Synthetic effective-anonymity model for the Confidential V2 programme (workstream A).

THIS IS A MODEL, NOT A MEASUREMENT
----------------------------------
Every number this script prints is a property of *generated* pools: a value distribution we
chose, a ring sampler we wrote, and an exact hypergeometric expectation over that sampler.
It reads no ledger, no testnet and no chain data of any kind. It cannot show that V2 is
private, and none of its numbers may be quoted as a measurement of the real chain. The one
real-chain figure it refers to is the `docs/ANONYMITY.md` genesis measurement
(`class-0 members in the ring: 1 of 1024`), which the `N = 1` row *reproduces in the model*
as a sanity check -- a model check, not a re-measurement.

WHAT IS MODELLED
----------------
Three modes over the same synthetic pool of `N` note-holding keys:

* `today` -- shipped P0-1b. A spend declares value V in the clear; the verifier derives a
  class component per ring member that is 0 only if the anchor ledger records a note of
  value V under that key, and only class-0 members can be opened. The attacker's plausible
  set is therefore `{ ring members whose key ever held a note of value V }`. Today's ring is
  1024 members sampled without replacement from the ring pool, which is 1024 deterministic,
  never-used decoy keys plus the `N` note-holding keys.
  Effective set = 1 (the spender) + sampled decoys that held V.

* `v2naive` -- values hidden, but the 1024 deterministic never-used keys are kept in the
  pool. A ring member with no note at the anchor cannot have signed, so the plausible set is
  the ring members whose key has at least one note. No value filter remains, but the ring is
  diluted by keys that are provably not signers.

* `v2` -- the proposed unfiltered policy: decoys are drawn only from note-holding keys, so
  every ring member is plausible and the effective set is the ring itself,
  `min(ring, N)` when `N < ring` the ring is the whole pool (no ineligible padding).

Entropy is `H = E[log2(effective set size)]` over a uniformly chosen spender: the entropy of
a uniform posterior over the attacker's plausible set (bits). Above the ring size the
anonymity cannot grow; below it, the set is the whole pool.

WHAT IS NOT MODELLED
--------------------
* Real note-value distributions, real pool growth and real spend-age distributions. The
  `denoms8` / `zipf16` / `reward40` families are illustrative shapes, not chain statistics.
* Age/survival heuristics, change/timing/fee/graph attacks, spent-tag and reorg effects.
  These can reduce the *entropy* below the set size even when the set is the whole ring.
* The coin-binding layer. If the V2 balance proof reveals which ring member's commitment is
  the input, the effective set collapses to 1 regardless of what this script prints.
* Non-hiding commitments. If equal values produce equal commitments, an observer can group
  notes by value without opening anything and the value filter returns from outside the
  proof system.
* The adversary's pool share `f`. `pool_share_sweep` reports the arithmetic
  `(1 - f) * min(ring, pool)` for a range of `f` and `P` (review D3); it does not measure how
  much of any real pool an attacker controls or attributes. Any report must state the share
  it assumes, or the worst observed share.

TWO AUXILIARY MODELS (neither is a measurement)
-----------------------------------------------
* `pool_share_sweep` -- the effective set `(1 - f) * min(ring, pool)` over a grid of
  adversary shares and eligible-pool sizes, with `f = 0` the unconditional ring and `f = 1`
  zero. Arithmetic over the same model; no share is observed.
* `pad_rule_leak_indices` -- a model of the verifier-visible detector for review D1
  (`docs/CONFIDENTIAL-V2-PAD-RULE.md`): given a toy coin statement and a pad, it returns the
  members whose published component is identically zero. A fresh pad returns nothing; the
  prohibited `rho_tilde = rho_iota` choice returns exactly the spender, which is the index
  leak. This is the detector's arithmetic, not the anonymity model's statistics.

The exact expectations use the hypergeometric distribution of a uniform without-replacement
sample; a small Monte Carlo cross-check verifies the exact arithmetic (`--mc-trials`, 0 to
skip).

Run:
    python experiments/confidential_v2/anonymity_simulation.py
    python experiments/confidential_v2/anonymity_simulation.py --mc-trials 500
"""

from __future__ import annotations

import argparse
import math
import random
from collections import Counter, defaultdict
from typing import Iterable, NamedTuple

DEFAULT_RING = 1024
DEFAULT_DETERMINISTIC_DECOYS = 1024
#: Sizes of the note-holding key pool (distinct keys that have ever received a note).
DEFAULT_POOL_SIZES = (1, 100, 1_000, 10_000, 100_000, 1_000_000)
#: Adversary shares swept by `pool_share_sweep`; a model input, never a measured share.
DEFAULT_ADVERSARY_SHARES = (0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0)
#: Illustrative value distributions. None of these is a claim about how amounts actually look.
DISTRIBUTIONS = ("unique", "denoms8", "zipf16", "reward40")
DEFAULT_SEED = 20261204


# --------------------------------------------------------------------------- value shapes
def generated_values(size: int, distribution: str, rng: random.Random) -> tuple[int, ...]:
    """The value of each note-holding key, from one of the synthetic families.

    * `unique`  -- every key holds a different amount: the worst case for a value class.
    * `denoms8` -- eight equally likely standard values: "few repeated values".
    * `zipf16`  -- sixteen standard values with harmonic weights: a realistic round-number skew.
    * `reward40`-- 40% of keys hold one repeated reward-like value, the rest are unique.
    """
    if size <= 0:
        raise ValueError("a pool size must be positive")
    if distribution == "unique":
        return tuple(range(1, size + 1))
    if distribution == "denoms8":
        return tuple(100 * (1 + (index % 8)) for index in range(size))
    if distribution == "zipf16":
        values = [100 * (index + 1) for index in range(16)]
        weights = [1.0 / (index + 1) for index in range(16)]
        return tuple(rng.choices(values, weights=weights, k=size))
    if distribution == "reward40":
        reward = 777  # an illustrative "everyone with this role earns the same" amount
        return tuple(reward if rng.random() < 0.40 else 100_000 + index for index in range(size))
    raise ValueError(f"unknown value distribution {distribution!r}")


# --------------------------------------------------------------------- hypergeometric maths
def _log_comb(n: int, k: int) -> float:
    if k < 0 or k > n:
        return float("-inf")
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def hypergeometric_summary(successes: int, population: int, draws: int) -> tuple[float, float]:
    """Exact `(mean decoys that are class-0, E[log2(1 + that)])` for a without-replacement sample.

    Draws `draws` members uniformly from a population of `population` containing `successes`
    "successes". Returns the mean success count and the entropy of the plausible set
    `1 + successes` (bits) for a uniform posterior. Iterates over the support of the
    hypergeometric PMF, so it is exact for the sampling model rather than Monte Carlo.
    """
    if draws <= 0 or population <= 0:
        return 0.0, 0.0
    successes = max(0, min(successes, population))
    low = max(0, draws - (population - successes))
    high = min(draws, successes)
    log_denominator = _log_comb(population, draws)
    mean = 0.0
    entropy = 0.0
    mass = 0.0
    for count in range(low, high + 1):
        log_p = (
            _log_comb(successes, count)
            + _log_comb(population - successes, draws - count)
            - log_denominator
        )
        probability = math.exp(log_p)
        mass += probability
        mean += count * probability
        entropy += probability * math.log2(1.0 + count)
    if mass <= 0.0:  # pragma: no cover - float guard, the support always has mass
        raise ArithmeticError("the hypergeometric PMF summed to zero")
    return mean / mass, entropy / mass


# ------------------------------------------------------------------------------ the modes
def todays_value_filtered(
    values: Iterable[int], ring: int, deterministic_decoys: int
) -> tuple[float, float, int]:
    """Expected plausible set under the shipped value-class filter, and its entropy.

    For a spender whose declared value V is held by `count` keys in total, the other
    `count - 1` holders are successes among the `ring - 1` decoys drawn from the pool of
    `1024 + N - 1` other keys. The spender itself is always plausible, so the effective set
    is `1 + successes`. The spender is uniform over the N note-holding keys, hence a value
    held by `count_keys` keys has probability `count_keys / N`.
    """
    values = tuple(values)
    n = len(values)
    counts = Counter(values)
    groups: dict[int, int] = defaultdict(int)
    for count in counts.values():
        groups[count] += 1  # how many distinct values are held by exactly `count` keys
    population = deterministic_decoys + n - 1
    mean = 0.0
    entropy = 0.0
    for count, values_with_count in groups.items():
        weight = (count * values_with_count) / n
        mean_extra, entropy_extra = hypergeometric_summary(
            successes=count - 1, population=population, draws=ring - 1
        )
        mean += weight * (1.0 + mean_extra)
        entropy += weight * entropy_extra
    return mean, entropy, n


def hidden_values_with_deterministic_decoys(
    n: int, ring: int, deterministic_decoys: int
) -> tuple[float, float]:
    """Values hidden, deterministic never-used keys still in the pool.

    A ring member whose key has no note cannot have signed, so the plausible set is the ring
    members that are note-holding keys: 1 (the spender) + the note-holding keys among the
    `ring - 1` sampled decoys.
    """
    mean_extra, entropy = hypergeometric_summary(
        successes=n - 1, population=deterministic_decoys + n - 1, draws=ring - 1
    )
    return 1.0 + mean_extra, entropy


def proposed_unfiltered(n: int, ring: int) -> tuple[float, float]:
    """Proposed policy: decoys drawn only from note-holding keys; the effective set is the ring.

    When the pool is smaller than the ring the ring is the whole pool (no ineligible
    padding), so the effective set is `min(ring, n)` and, under a uniform posterior, its
    entropy is `log2(min(ring, n))`.
    """
    effective = min(ring, n)
    return float(effective), math.log2(effective)


# ------------------------------------------------------------- pool share (review D3)
class PoolShareRow(NamedTuple):
    """One `(P, f)` point of the model's pool-share sweep. Arithmetic, not a measurement."""

    pool_size: int
    adversary_share: float
    effective_set: float
    entropy_bits: float


def pool_share_effective_set(pool_size: int, ring: int, adversary_share: float) -> float:
    """`(1 - f) * min(ring, pool_size)`: the attacker-visible set under adversarial pool share.

    **Arithmetic over a model, not a measurement** (review D3; `docs/ANONYMITY-V2.md` §2.1,
    `docs/CONFIDENTIAL-V2-PAD-RULE.md` §7). A uniform ring over the eligible set in which a
    fraction `f` of its keys are controlled by (or attributable to) the adversary leaves that
    adversary `(1 - f) * min(ring, pool_size)` plausible members: `f = 0` is the unconditional
    `min(R, P)` the ring-policy helpers report, `f = 1` is 0, and the set decreases in `f` and
    is non-decreasing in `pool_size`. The formula assumes the honest uniform selector of
    `docs/ANONYMITY-V2.md` §2.4 and a pool share that is *given*, not measured here.

    Raises `TypeError` for a `bool` or non-integer pool/ring, and `ValueError` for a negative
    pool, a non-positive ring limit or a share outside `[0, 1]`.
    """
    if isinstance(pool_size, bool) or not isinstance(pool_size, int):
        raise TypeError(f"pool_size must be an integer, not {type(pool_size).__name__}")
    if pool_size < 0:
        raise ValueError(f"pool_size must not be negative, not {pool_size}")
    if isinstance(ring, bool) or not isinstance(ring, int):
        raise TypeError(f"ring must be an integer, not {type(ring).__name__}")
    if ring <= 0:
        raise ValueError(f"ring must be positive, not {ring}")
    if isinstance(adversary_share, bool) or not isinstance(adversary_share, (int, float)):
        raise TypeError(
            f"adversary_share must be a number, not {type(adversary_share).__name__}"
        )
    share = float(adversary_share)
    if not 0.0 <= share <= 1.0:
        raise ValueError(f"adversary_share must be in [0, 1], not {share}")
    return (1.0 - share) * min(ring, pool_size)


def pool_share_sweep(
    ring: int,
    pool_sizes: Iterable[int],
    shares: Iterable[float] = DEFAULT_ADVERSARY_SHARES,
) -> tuple[PoolShareRow, ...]:
    """Every `(pool_size, share)` point of the pool-share sweep, in pool-then-share order.

    Reports the effective set `(1 - f) * min(ring, pool_size)` and its base-2 logarithm for a
    range of adversary shares `f` and eligible pool sizes `P`. This is **arithmetic over a
    model, not a measurement**: `f` is an input chosen by the analysis, not an observed share
    of any pool, and the formula assumes the honest uniform selector of `docs/ANONYMITY-V2.md`
    §2.4. Any report must state the `f` it assumes, or the worst observed share
    (`docs/ANONYMITY-V2.md` §2.1; review D3).
    """
    rows: list[PoolShareRow] = []
    for pool_size in pool_sizes:
        for share in shares:
            effective = pool_share_effective_set(pool_size, ring, share)
            rows.append(
                PoolShareRow(
                    pool_size=pool_size,
                    adversary_share=float(share),
                    effective_set=effective,
                    entropy_bits=0.0 if effective <= 0.0 else math.log2(effective),
                )
            )
    return tuple(rows)


# -------------------------------------------------------- pad rule (review D1, PLAN C-30)
def pad_rule_leak_indices(
    member_heads: Iterable[Iterable[int]],
    member_messages: Iterable[int],
    pad_head: Iterable[int],
    pad_message: int,
    *,
    modulus: int,
) -> tuple[int, ...]:
    """Model of the verifier-visible index leak of the pad rule (review D1, PLAN C-30).

    Given every ring member's published coin components `t_0,j`/`u_j`, the proof's published
    pad components `T_0`/`t'` (`pad_head`/`pad_message`), and the modulus, return the members
    `j` whose verifier-derived component `(t_0,j - T_0, u_j - t')` is identically zero. A
    fresh pad returns `()`; the prohibited `rho_tilde = rho_iota` choice (with the honest
    amount message) returns exactly the spender's index, which is the index published to any
    observer (`docs/CONFIDENTIAL-V2-PAD-RULE.md` §5). This mirrors
    `named_member_indices` in `experiments/confidential_v2/coin_binding.py`.

    This is a *detector of the failure mode* as arithmetic over a toy statement, not a
    defence, not a wallet-conformance check and not a measurement.
    """
    if isinstance(modulus, bool) or not isinstance(modulus, int):
        raise TypeError(f"modulus must be an integer, not {type(modulus).__name__}")
    if modulus <= 0:
        raise ValueError(f"modulus must be positive, not {modulus}")
    pad = tuple(pad_head)
    if not pad:
        raise ValueError("pad_head must contain the coin-head rows; an empty key models nothing")
    heads = tuple(tuple(head) for head in member_heads)
    messages = tuple(member_messages)
    if len(heads) != len(messages):
        raise ValueError(
            f"member_heads and member_messages must have the same length, not "
            f"{len(heads)} and {len(messages)}"
        )
    if any(len(head) != len(pad) for head in heads):
        raise ValueError("every member head must have the pad's number of rows")
    return tuple(
        index
        for index, (head, message) in enumerate(zip(heads, messages, strict=True))
        if all((a - b) % modulus == 0 for a, b in zip(head, pad, strict=True))
        and (message - pad_message) % modulus == 0
    )


# ---------------------------------------------------------------- policy self-checks
def select_v2_ring(keys: tuple[str, ...], spender_position: int, rng: random.Random) -> tuple[str, ...]:
    """The proposed selector in miniature: it sees keys and a spender position, never values.

    The real policy is the same shape: fresh randomness, uniform without replacement over the
    eligible set minus the spender, then a uniform shuffle of the ring order. The point of
    this function in the model is the API-level property tested by `value_blindness_check`:
    there is no value argument for a decoy choice to depend on.
    """
    others = [key for position, key in enumerate(keys) if position != spender_position]
    decoys = rng.sample(others, min(len(others), 1023))
    ring = [keys[spender_position], *decoys]
    rng.shuffle(ring)
    return tuple(ring)


def value_blindness_check() -> bool:
    """An API-level check that the proposed selector cannot read note values.

    This is a “no such parameter” check plus determinism, not an equality check across
    fabricated value labels (the earlier version called the same deterministic selector
    three times with identical arguments, which passes for any deterministic selector —
    review D2). `select_v2_ring` must take keys, a spender position and an RNG only, and
    two identical calls must agree. This is a property of the model's selector, not a
    proof about a future wallet implementation.
    """
    import inspect

    parameters = set(inspect.signature(select_v2_ring).parameters)
    if parameters != {"keys", "spender_position", "rng"}:
        return False
    banned = ("value", "amount", "class", "bound")
    if any(word in name.lower() for name in parameters for word in banned):
        return False
    keys = tuple(f"key-{index}" for index in range(60))
    ring_a = select_v2_ring(keys, 7, random.Random(99))
    ring_b = select_v2_ring(keys, 7, random.Random(99))
    return ring_a == ring_b


def monte_carlo_check(
    values: tuple[int, ...], ring: int, deterministic_decoys: int, trials: int, seed: int
) -> tuple[float, float]:
    """Monte Carlo estimate of today's effective set, to cross-check the exact arithmetic."""
    if trials <= 0:
        return 0.0, 0.0
    rng = random.Random(seed)
    n = len(values)
    population = deterministic_decoys + n - 1
    total = 0.0
    for _ in range(trials):
        spender_value = values[rng.randrange(n)]
        successes = sum(1 for value in values if value == spender_value) - 1
        failures = population - successes
        count = 0
        for _ in range(ring - 1):
            if successes and rng.random() * (successes + failures) < successes:
                count += 1
                successes -= 1
            else:
                failures -= 1
        total += 1.0 + count
    return total / trials, 0.0


# ------------------------------------------------------------------------------------ main
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Synthetic effective-anonymity model for Confidential V2 (not chain data)."
    )
    parser.add_argument(
        "--ring", type=int, default=DEFAULT_RING, help="ring size (default 1024)"
    )
    parser.add_argument(
        "--deterministic-decoys",
        type=int,
        default=DEFAULT_DETERMINISTIC_DECOYS,
        help="today's deterministic never-used decoy keys (default 1024)",
    )
    parser.add_argument(
        "--pool-sizes",
        default=",".join(str(size) for size in DEFAULT_POOL_SIZES),
        help="comma-separated note-holding key counts (default: 1..1e6)",
    )
    parser.add_argument(
        "--distributions",
        default=",".join(DISTRIBUTIONS),
        help=f"comma-separated value shapes, from {DISTRIBUTIONS}",
    )
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_SEED, help="seed for synthetic pools and checks"
    )
    parser.add_argument(
        "--shares",
        default=",".join(str(share) for share in DEFAULT_ADVERSARY_SHARES),
        help="comma-separated adversary pool shares in [0, 1] for the pool-share sweep "
        f"(default: {','.join(str(share) for share in DEFAULT_ADVERSARY_SHARES)})",
    )
    parser.add_argument(
        "--mc-trials",
        type=int,
        default=200,
        help="Monte Carlo trials for the arithmetic cross-check, 0 to skip (default 200)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.ring <= 0:
        raise SystemExit("--ring must be positive")
    if args.deterministic_decoys < 0:
        raise SystemExit("--deterministic-decoys must not be negative")
    sizes = [int(part) for part in args.pool_sizes.split(",") if part.strip()]
    distributions = [part.strip() for part in args.distributions.split(",") if part.strip()]
    shares = [float(part) for part in args.shares.split(",") if part.strip()]
    for distribution in distributions:
        if distribution not in DISTRIBUTIONS:
            raise SystemExit(f"unknown distribution {distribution!r}; choose from {DISTRIBUTIONS}")
    if any(size <= 0 for size in sizes):
        raise SystemExit("--pool-sizes must be positive")
    if any(not 0.0 <= share <= 1.0 for share in shares):
        raise SystemExit("--shares must be in [0, 1]")

    banner = (
        "SYNTHETIC MODEL ONLY -- generated pools, not Radix chain data.\n"
        "today = shipped value-class filter (P0-1b); v2naive = values hidden but the "
        f"{args.deterministic_decoys}\n"
        "deterministic never-used decoys kept; v2 = proposed unfiltered ring over "
        "note-holding keys only.\n"
        f"ring={args.ring}, deterministic decoys={args.deterministic_decoys}, "
        "entropy in bits = E[log2(effective set)] under a uniform posterior."
    )
    print(banner)
    print()

    # Sanity check: the model reproduces the one real-chain number that exists (genesis).
    genesis_mean, _, _ = todays_value_filtered((4000,), args.ring, args.deterministic_decoys)
    print(
        f"model check  N=1 (genesis-like): today effective set {genesis_mean:.1f} of ring "
        f"{args.ring}"
    )
    print(
        "             reproduces `docs/ANONYMITY.md`'s genesis measurement (class-0 members "
        "1 of 1024)\n"
        "             in the model; it is not a re-measurement of the chain."
    )
    print(
        "policy check value-blind selector (decoy choice sees keys/positions, never values): "
        f"{'PASS' if value_blindness_check() else 'FAIL'}"
    )
    if args.mc_trials > 0:
        rng = random.Random(args.seed)
        sample_values = generated_values(100, "denoms8", rng)
        exact_mean, _, _ = todays_value_filtered(sample_values, args.ring, args.deterministic_decoys)
        mc_mean, _ = monte_carlo_check(
            sample_values,
            args.ring,
            args.deterministic_decoys,
            args.mc_trials,
            args.seed,
        )
        relative = abs(mc_mean - exact_mean) / max(exact_mean, 1e-9)
        verdict = "PASS" if relative < 0.10 else "FAIL"
        print(
            f"arithmetic check Monte Carlo today_eff for N=100 denoms8: exact {exact_mean:.2f}, "
            f"MC({args.mc_trials} trials) {mc_mean:.2f}, relative gap {relative:.1%}: {verdict}"
        )
    print()

    header = (
        f"{'distribution':<12}{'N':>9}{'today_eff':>11}{'today_H':>9}"
        f"{'v2naive_eff':>13}{'v2_eff':>9}{'v2_H':>7}"
    )
    print(header)
    print("-" * len(header))
    rng = random.Random(args.seed)
    for distribution in distributions:
        for size in sizes:
            values = generated_values(size, distribution, rng)
            today_eff, today_h, _ = todays_value_filtered(
                values, args.ring, args.deterministic_decoys
            )
            naive_eff, _ = hidden_values_with_deterministic_decoys(
                size, args.ring, args.deterministic_decoys
            )
            v2_eff, v2_h = proposed_unfiltered(size, args.ring)
            print(
                f"{distribution:<12}{size:>9}{today_eff:>11.1f}{today_h:>9.2f}"
                f"{naive_eff:>13.1f}{v2_eff:>9.0f}{v2_h:>7.2f}"
            )
    print()
    # Review D3: the effective set is (1 - f) * min(R, P) under adversarial pool share.
    # ARITHMETIC OVER A MODEL: f is an input to the model, not an observed pool share.
    print(
        "pool-share sweep (MODEL ARITHMETIC, not a measurement): effective set = "
        f"(1 - f) * min({args.ring}, P)"
    )
    shares_header = f"{'P':>9}" + "".join(f"{share:>8.2f}" for share in shares)
    print(shares_header)
    print("-" * len(shares_header))
    sweep = pool_share_sweep(args.ring, sizes, shares)
    for position, size in enumerate(sizes):
        row = sweep[position * len(shares):(position + 1) * len(shares)]
        print(f"{size:>9}" + "".join(f"{point.effective_set:>8.1f}" for point in row))
    print(
        "f=0 gives min(R,P), f=1 gives 0; f is an input to this model, not an observed pool\n"
        "share. A report must state the share it assumes, or the worst observed share."
    )
    print()
    print(
        "Reading: today's effective set is the number of ring members whose key ever held the\n"
        "declared value, so a value held by one key gives 1 at every pool size. v2naive shows\n"
        "that hiding values while keeping never-used decoys is not enough on a young chain.\n"
        "v2 is the design target, not a result: it assumes an honest value-blind selector and\n"
        "a pool that actually grows; side channels (age, change, timing, fees, graph) and the\n"
        "coin-binding/hiding-commitment requirements are analysed in `docs/ANONYMITY-V2.md`."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
