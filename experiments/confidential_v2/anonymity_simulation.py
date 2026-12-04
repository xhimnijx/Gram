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
  `1 + (1 - f) * (min(ring, pool) - 1)` for a range of `f` and `P` (review D3, corrected in
  round 2 / finding P5); it does not measure how much of any real pool an attacker controls
  or can rule out. The signer is always in the ring, so `f = 1` leaves 1 plausible member, not
  0. Any report must state the share it assumes, or the worst observed share. Attribution to
  another user is not exclusion and must not be counted in `f`.

AUXILIARY MODELS (none is a measurement)
---------------------------------------
* `pool_share_sweep` -- the effective set `1 + (1 - f) * (min(ring, pool) - 1)` over a grid of
  adversary shares and eligible-pool sizes, with `f = 0` the unconditional ring and `f = 1`
  the signer alone. Arithmetic over the same model; no share is observed.
* `pad_rule_leak_indices` / `pad_rule_leak_view` -- a model of the verifier-visible detector
  for review D1 (`docs/CONFIDENTIAL-V2-PAD-RULE.md`): given a toy coin statement and a pad, it
  returns the members whose published component is identically zero and the modelled effective
  set/entropy. A fresh pad returns nothing and the whole ring; the prohibited
  `rho_tilde = rho_iota` choice returns exactly the spender and an effective set of 1 (0 bits).
  This is the detector's arithmetic, not the anonymity model's statistics.
* `pad_rule_builder_flags` -- a model of the wallet/proof-builder conformance check the pad
  rule requires: it flags a zero pad, a constant pad, a pad equal to the note opening, a
  public affine shift of it, and a pad reused from a previous proof. These pass the
  verifier-visible detector; that is why the rule is a wallet rule in defence in depth and not
  only a consensus check (review P1/P2/P3).
* `value_blindness_check` -- the API-level value-blindness test for the model selector, with a
  **negative control**: a deliberately value-reading fake selector with the same signature MUST
  fail it (review P5). `value_class_check` is the model of the `docs/ANONYMITY-V2.md` §2.1.1
  statement test (fresh re-commitment and pads; a class row is the negative control).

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
    """`1 + (1 - f) * (min(ring, pool_size) - 1)`: the attacker-visible set under pool share.

    **Arithmetic over a model, not a measurement** (review D3; corrected in round 2 / finding
    P5; `docs/ANONYMITY-V2.md` §2.1, `docs/CONFIDENTIAL-V2-PAD-RULE.md` §7). A uniform ring over
    the eligible set in which a fraction `f` of its keys can be ruled out by the adversary
    leaves that adversary `1 + (1 - f) * (min(ring, pool_size) - 1)` plausible members: the
    **signer is always in the ring**, so the old `(1 - f) * min(ring, pool_size)` was wrong and
    gave 0 at `f = 1`. Boundaries: `f = 0` is the unconditional `min(R, P)` the ring-policy
    helpers report, `f = 1` is 1 (the signer alone), `pool_size = 1` is 1, `pool_size = 0` is 0
    (no eligible spend). *Attribution is not exclusion*: a member attributed to another user can
    still be the signer, so attribution must not be counted in `f`; `f` is the share the
    attacker can rule out. The formula assumes the honest uniform selector of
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
    if pool_size == 0:
        return 0.0
    members = min(ring, pool_size)
    return 1.0 + (1.0 - share) * (members - 1)


def pool_share_sweep(
    ring: int,
    pool_sizes: Iterable[int],
    shares: Iterable[float] = DEFAULT_ADVERSARY_SHARES,
) -> tuple[PoolShareRow, ...]:
    """Every `(pool_size, share)` point of the pool-share sweep, in pool-then-share order.

    Reports the effective set `1 + (1 - f) * (min(ring, pool_size) - 1)` and its base-2
    logarithm for a range of adversary shares `f` and eligible pool sizes `P` (review P5: the
    signer is always in the ring, so the set never falls below 1). This is **arithmetic over a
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
class PadRuleLeak(NamedTuple):
    """One pad's verifier-visible leak profile (model arithmetic, not a measurement)."""

    indices: tuple[int, ...]
    effective_set: float
    entropy_bits: float


def pad_rule_leak_view(
    member_heads: Iterable[Iterable[int]],
    member_messages: Iterable[int],
    pad_head: Iterable[int],
    pad_message: int,
    *,
    modulus: int,
) -> PadRuleLeak:
    """`pad_rule_leak_indices` plus the modelled effective set and entropy it implies.

    If any member's verifier-derived component is identically zero, the detector names it and
    the modelled effective set is **1 (0 bits)** — the clause the pad rule requires to be
    tested (`docs/CONFIDENTIAL-V2-PAD-RULE.md` §5; review P2). Otherwise the detector narrows
    nothing and the effective set is the ring (`len(member_heads)`). This is the
    verifier-visible detector's arithmetic; it is blind to zero, constant, affine and reused
    pads, which `pad_rule_builder_flags` catches as a builder-side model.
    """
    heads = tuple(tuple(head) for head in member_heads)
    messages = tuple(member_messages)
    indices = pad_rule_leak_indices(heads, messages, pad_head, pad_message, modulus=modulus)
    if indices:
        return PadRuleLeak(indices, 1.0, 0.0)
    size = len(heads)
    return PadRuleLeak((), float(size), math.log2(size) if size else 0.0)


def pad_rule_builder_flags(
    pad: Iterable[int],
    note_opening: Iterable[int],
    *,
    previous_pads: Iterable[Iterable[int]] = (),
    public_delta: Iterable[int] | None = None,
    modulus: int,
) -> tuple[str, ...]:
    """Model of the wallet/proof-builder conformance check required by the pad rule.

    Given the pad witness and the note opening (plus the context a builder knows), return the
    violated clauses of `docs/CONFIDENTIAL-V2-PAD-RULE.md` §1. Flags:

    * `"zero-pad"` -- the all-zero pad: `t' = A`, so the amount message is published;
    * `"constant-pad"` -- every coordinate equal: deterministic, no entropy, and equal pads
      across coins publish amount differences;
    * `"note-opening-pad"` -- the pad equals `rho_iota`: the canonical verifier-visible leak;
    * `"affine-pad"` -- the pad equals `rho_iota + public_delta`: an observer recovers the
      member's coin head from `T_0 - B_c*delta`, so the index is public even though the
      zero-component detector does not fire;
    * `"reused-pad"` -- the pad equals one from a previous proof/coin; `r_comm` reuse links the
      committed messages and publishes amount differences.

    A fresh pad returns `()`. This is the builder-side model, **not** a verifier test: a
    verifier sees only `T_0`/`t'` and cannot run these checks
    (`docs/CONFIDENTIAL-V2-PAD-RULE.md` §3).
    """
    if isinstance(modulus, bool) or not isinstance(modulus, int):
        raise TypeError(f"modulus must be an integer, not {type(modulus).__name__}")
    if modulus <= 0:
        raise ValueError(f"modulus must be positive, not {modulus}")

    def coordinates(values, name: str, width: int | None = None) -> tuple[int, ...]:
        normal = tuple(values)
        if width is None:
            width = len(normal)
        if len(normal) != width:
            raise ValueError(f"{name} must have {width} coordinates, not {len(normal)}")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in normal):
            raise TypeError(f"{name} coordinates must be integers")
        return tuple(value % modulus for value in normal)

    pad_coords = coordinates(pad, "pad")
    if not pad_coords:
        raise ValueError("pad must contain the coin-opening coordinates")
    opening = coordinates(note_opening, "note_opening", len(pad_coords))
    flags: list[str] = []
    if all(coordinate == 0 for coordinate in pad_coords):
        flags.append("zero-pad")
    elif len(set(pad_coords)) == 1:
        flags.append("constant-pad")
    if pad_coords == opening:
        flags.append("note-opening-pad")
    if public_delta is not None:
        delta = coordinates(public_delta, "public_delta", len(pad_coords))
        if any(delta) and pad_coords == tuple(
            (open_coordinate + delta_coordinate) % modulus
            for open_coordinate, delta_coordinate in zip(opening, delta, strict=True)
        ):
            flags.append("affine-pad")
    for previous in previous_pads:
        if pad_coords == coordinates(previous, "previous_pad", len(pad_coords)):
            flags.append("reused-pad")
            break
    return tuple(flags)


#: Toy coin key/statement used only by `pad_rule_self_checks` (the test file has its own copy).
_PAD_DEMO_Q = 65537
_PAD_DEMO_HEAD_ROWS = ((3, 5, 7), (11, 13, 17))
_PAD_DEMO_MESSAGE_ROW = (19, 23, 29)
_PAD_DEMO_OPENINGS = ((1, 2, 3), (4, 5, 6), (7, 8, 9), (2, 4, 6))
_PAD_DEMO_VALUES = (11, 22, 33, 44)


def _pad_demo_head(opening: tuple[int, ...]) -> tuple[int, ...]:
    return tuple(
        sum(coefficient * coordinate for coefficient, coordinate in zip(row, opening))
        % _PAD_DEMO_Q
        for row in _PAD_DEMO_HEAD_ROWS
    )


def _pad_demo_message(opening: tuple[int, ...], value: int) -> int:
    return (
        sum(
            coefficient * coordinate
            for coefficient, coordinate in zip(_PAD_DEMO_MESSAGE_ROW, opening)
        )
        + value
    ) % _PAD_DEMO_Q


def _pad_demo_statement() -> tuple[tuple[tuple[int, ...], ...], tuple[int, ...]]:
    heads = tuple(_pad_demo_head(opening) for opening in _PAD_DEMO_OPENINGS)
    messages = tuple(
        _pad_demo_message(opening, value)
        for opening, value in zip(_PAD_DEMO_OPENINGS, _PAD_DEMO_VALUES, strict=True)
    )
    return heads, messages


class PadRuleChecks(NamedTuple):
    """The four pad-rule checks the model prints: each is a negative or positive control."""

    canonical_leak: bool
    fresh_clean: bool
    builder_flags: bool
    detector_blind: bool


def pad_rule_self_checks() -> PadRuleChecks:
    """Run the pad rule's positive case and its zero/constant/affine/reused negative controls."""
    heads, messages = _pad_demo_statement()
    spender = 2
    opening = _PAD_DEMO_OPENINGS[spender]
    amount = _PAD_DEMO_VALUES[spender]

    canonical = pad_rule_leak_view(
        heads, messages, heads[spender], messages[spender], modulus=_PAD_DEMO_Q
    )
    fresh = (5, 1, 4)
    fresh_view = pad_rule_leak_view(
        heads,
        messages,
        _pad_demo_head(fresh),
        _pad_demo_message(fresh, amount),
        modulus=_PAD_DEMO_Q,
    )
    zero = (0, 0, 0)
    constant = (5, 5, 5)
    delta = (1, 1, 1)
    affine = tuple(
        (open_coordinate + delta_coordinate) % _PAD_DEMO_Q
        for open_coordinate, delta_coordinate in zip(opening, delta, strict=True)
    )
    reused = (9, 4, 2)

    def flags(pad: tuple[int, ...], **kwargs) -> tuple[str, ...]:
        return pad_rule_builder_flags(pad, opening, modulus=_PAD_DEMO_Q, **kwargs)

    builder_flags = (
        flags(zero) == ("zero-pad",)
        and flags(constant) == ("constant-pad",)
        and flags(opening) == ("note-opening-pad",)
        and flags(affine, public_delta=delta) == ("affine-pad",)
        and flags(reused, previous_pads=(reused,)) == ("reused-pad",)
        and flags(fresh) == ()
    )
    detector_blind = all(
        pad_rule_leak_indices(
            heads,
            messages,
            _pad_demo_head(pad),
            _pad_demo_message(pad, amount),
            modulus=_PAD_DEMO_Q,
        )
        == ()
        for pad in (zero, constant, affine, reused)
    )
    canonical_leak = (
        canonical.indices == (spender,)
        and canonical.effective_set == 1.0
        and canonical.entropy_bits == 0.0
    )
    fresh_clean = (
        fresh_view.indices == ()
        and fresh_view.effective_set == float(len(heads))
        and fresh_view.entropy_bits == math.log2(len(heads))
    )
    return PadRuleChecks(canonical_leak, fresh_clean, builder_flags, detector_blind)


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
#: Side-table hook used ONLY to prove the value-blindness check can fail. `select_v2_ring`
#: never reads it; the deliberately value-reading fake selector below does. The probe installs
#: two different value assignments over the same keys and requires the same ring for the same
#: keys/spender/seed: a same-signature selector that consults the side table changes its ring
#: and fails the check (review P5: a check with no negative control passes such a selector).
VALUE_SIDE_TABLE: dict[str, int] = {}

#: The words a public API parameter may not contain: a value-carrying argument would be the
#: leak returning through the wallet API (`docs/ANONYMITY-V2.md` §2.1 condition 4).
_BANNED_VALUE_WORDS = ("value", "amount", "class", "bound")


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


def value_reading_fake_selector(
    keys: tuple[str, ...], spender_position: int, rng: random.Random
) -> tuple[str, ...]:
    """NEGATIVE CONTROL: the same signature, but it reads note values from a side table.

    It ranks the decoys by the value attached to each key in `VALUE_SIDE_TABLE` and picks the
    highest-valued ones, so with two different value assignments over the same keys it returns
    different rings. `value_blindness_check` MUST return False for this selector; if it returned
    True the check would be vacuous (review P5).
    """
    others = [
        key
        for position, key in enumerate(keys)
        if position != spender_position
    ]
    ranked = sorted(others, key=lambda key: VALUE_SIDE_TABLE.get(key, 0), reverse=True)
    ring = [keys[spender_position], *ranked[:1023]]
    rng.shuffle(ring)
    return tuple(ring)


def value_blindness_check(selector=None) -> bool:
    """An API-level check that the selector cannot read note values, with a negative control.

    Three requirements, all necessary and none sufficient as a proof:

    1. **API shape** -- exactly the parameters `{keys, spender_position, rng}`, with no
       value/amount/class/bound name (`docs/ANONYMITY-V2.md` §2.1 condition 4).
    2. **Determinism** -- identical calls give identical rings. This alone is what the earlier
       D2 version tested (three identical calls), and it passes any deterministic selector.
    3. **Side-table probe** -- the same keys, spender and seed must give the same ring under
       two different value assignments installed in `VALUE_SIDE_TABLE`. A same-signature
       value-reading selector changes its ring and is caught; `value_reading_fake_selector`
       is the executable negative control for exactly this (review P5).

    This is a property of the model's selector, not a proof about a future wallet
    implementation: an arbitrary hidden channel other than the declared probe is not tested.
    """
    import inspect

    selector = select_v2_ring if selector is None else selector
    parameters = inspect.signature(selector).parameters
    if set(parameters) != {"keys", "spender_position", "rng"}:
        return False
    if any(
        word in name.lower()
        for name in parameters
        for word in _BANNED_VALUE_WORDS
    ):
        return False
    keys = tuple(f"key-{index}" for index in range(60))
    if selector(keys, 7, random.Random(99)) != selector(keys, 7, random.Random(99)):
        return False
    saved = dict(VALUE_SIDE_TABLE)
    try:
        VALUE_SIDE_TABLE.clear()
        VALUE_SIDE_TABLE.update({key: index for index, key in enumerate(keys)})
        first = selector(keys, 7, random.Random(20261204))
        VALUE_SIDE_TABLE.clear()
        VALUE_SIDE_TABLE.update({key: -index for index, key in enumerate(keys)})
        second = selector(keys, 7, random.Random(20261204))
    finally:
        VALUE_SIDE_TABLE.clear()
        VALUE_SIDE_TABLE.update(saved)
    return first == second


#: Toy field and coin key for the `docs/ANONYMITY-V2.md` §2.1.1 value-class model.
_VALUE_CLASS_Q = 65537
_VALUE_CLASS_HEAD_ROWS = ((3, 5, 7), (11, 13, 17))
_VALUE_CLASS_MESSAGE_ROW = (19, 23, 29)


def _value_class_components(
    values: tuple[int, ...],
    *,
    rng: random.Random,
    pad: tuple[int, int, int],
) -> tuple[tuple[tuple[int, ...], int], ...]:
    """Per-member verifier-derived components for one synthetic V2 statement.

    Each member's coin is freshly committed (fresh hiding opening) and the input pad is fixed
    for the build, so re-running with a different `rng` and the same `pad` shows whether a
    component is determined by the value alone or needs the hidden opening.
    """
    q = _VALUE_CLASS_Q
    pad_head = tuple(
        sum(coefficient * coordinate for coefficient, coordinate in zip(row, pad)) % q
        for row in _VALUE_CLASS_HEAD_ROWS
    )
    amount = values[0]  # the modelled spender's amount message
    pad_message = (
        sum(
            coefficient * coordinate
            for coefficient, coordinate in zip(_VALUE_CLASS_MESSAGE_ROW, pad)
        )
        + amount
    ) % q
    components = []
    for value in values:
        opening = tuple(rng.randrange(q) for _ in range(3))  # fresh hiding opening
        head = tuple(
            sum(coefficient * coordinate for coefficient, coordinate in zip(row, opening))
            % q
            for row in _VALUE_CLASS_HEAD_ROWS
        )
        message = (
            sum(
                coefficient * coordinate
                for coefficient, coordinate in zip(_VALUE_CLASS_MESSAGE_ROW, opening)
            )
            + value
        ) % q
        components.append(
            (
                tuple((head[row] - pad_head[row]) % q for row in range(len(head))),
                (message - pad_message) % q,
            )
        )
    return tuple(components)


def _value_class_coordinates(
    components: tuple[tuple[tuple[int, ...], int], ...],
) -> list[tuple[int, ...]]:
    """Every verifier-visible scalar coordinate, grouped by position across the ring."""
    heads = list(zip(*(head for head, _ in components), strict=True))
    messages = [message for _, message in components]
    return [tuple(column) for column in heads] + [tuple(messages)]


def _class_bit_detected(columns, values) -> bool:
    """True when some public coordinate is exactly the class bit `[v_j == V]` for some V.

    A value class is a per-member bit an observer computes from public data and a plaintext
    value. A V2 statement has no such coordinate when its coins are hiding commitments and the
    pad is fresh (review D5/P5).
    """
    candidates = set(values)
    for column in columns:
        if not all(value in (0, 1) for value in column):
            continue
        for candidate in candidates:
            bits = tuple(1 if value == candidate else 0 for value in values)
            if bits == tuple(column) and 0 < sum(bits) < len(bits):
                return True
    return False


def value_class_check(*, include_class_row: bool = False) -> bool:
    """Model of the `docs/ANONYMITY-V2.md` §2.1.1 test: no per-member value class.

    Builds the verifier-derived components twice for two different hidden value assignments,
    each member coin freshly committed and the input pad freshly drawn, and returns True when:
    no member's component is identically zero (no index cue); re-drawing the hiding randomness
    for a fixed value and pad changes the components (so no component is a function of the
    value alone); and no public coordinate is a class bit. The **negative control**
    (`include_class_row=True`) injects the shipped class row `b_j = has_note_value(P_j, V)` and
    the check MUST return False on it — an executable test with no negative control proves
    nothing (review P5).
    """
    n = 16
    values_a = tuple(1_000 + 3 * index for index in range(n))
    values_b = tuple(2_000 + 7 * index for index in range(n))
    pad = (11, 13, 17)
    rng = random.Random(20261204)
    first = _value_class_components(values_a, rng=rng, pad=pad)
    second = _value_class_components(values_b, rng=rng, pad=pad)
    rerandomised = _value_class_components(values_a, rng=random.Random(7), pad=pad)

    def has_zero_component(components):
        return any(
            all(coordinate == 0 for coordinate in head) and message == 0
            for head, message in components
        )

    # (a) the verifier-visible zero-component detector returns nothing in either statement.
    if has_zero_component(first) or has_zero_component(second):
        return False
    # (b) re-drawing the hiding randomness changes every component: the component is not a
    #     function of the value alone (hiding), and the ring is not degenerate.
    if first == rerandomised or len(set(first)) <= 1:
        return False
    # (c) no public coordinate is a value class in either statement.
    if _class_bit_detected(_value_class_coordinates(first), values_a):
        return False
    if _class_bit_detected(_value_class_coordinates(second), values_b):
        return False
    if include_class_row:
        bits = tuple(1 if value == values_a[3] else 0 for value in values_a)
        columns = [*_value_class_coordinates(first), bits]
        return not _class_bit_detected(columns, values_a)
    return True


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
    print(
        "policy check value-blind NEGATIVE CONTROL (same-signature value-reading fake): "
        f"{'CAUGHT' if not value_blindness_check(value_reading_fake_selector) else 'MISSED'}"
    )
    print(
        "policy check value-class (ANONYMITY-V2 2.1.1 test / shipped class-row negative "
        "control): "
        f"{'PASS' if value_class_check() else 'FAIL'} / "
        f"{'CAUGHT' if not value_class_check(include_class_row=True) else 'MISSED'}"
    )
    pad_checks = pad_rule_self_checks()
    print(
        "pad rule checks (canonical leak -> effective set 1, 0 bits; fresh pad clean; "
        "zero/constant/affine/reused pads flagged by the builder model, and shown to be "
        "invisible to the verifier detector): "
        f"{'PASS' if all(pad_checks) else 'FAIL'}"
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
    # Review D3: the effective set is 1 + (1 - f) * (min(R, P) - 1) under adversary pool share
    # (round 2 / P5: the signer is always in the ring, so f = 1 leaves 1, not 0).
    # ARITHMETIC OVER A MODEL: f is an input to the model, not an observed pool share.
    print(
        "pool-share sweep (MODEL ARITHMETIC, not a measurement): effective set = "
        f"1 + (1 - f) * (min({args.ring}, P) - 1)"
    )
    shares_header = f"{'P':>9}" + "".join(f"{share:>8.2f}" for share in shares)
    print(shares_header)
    print("-" * len(shares_header))
    sweep = pool_share_sweep(args.ring, sizes, shares)
    for position, size in enumerate(sizes):
        row = sweep[position * len(shares):(position + 1) * len(shares)]
        print(f"{size:>9}" + "".join(f"{point.effective_set:>8.1f}" for point in row))
    print(
        "f=0 gives min(R,P), f=1 gives 1 (the signer is always in the ring), P=1 gives 1;\n"
        "f is an input to this model, not an observed pool share, and attribution is not\n"
        "exclusion. A report must state the share it assumes, or the worst observed share."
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
