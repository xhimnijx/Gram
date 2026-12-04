"""EXPERIMENTAL, NOT-ACTIVATED unfiltered-ring selection policy for Confidential V2 (D15).

**This module is a design sketch made executable. Nothing wires it.** It is not imported by
`radix_testnet/chain.py`, `radix_testnet/node.py`, the wallet, the verifier or any other
consensus or product path; the only consumers are `tests/test_ring_policy_v2.py` and, if
needed, experiments under `experiments/`. No protocol change is activated and no anonymity
or confidentiality claim is made until the soundness argument is written and independently
reviewed (`docs/CONFIDENTIAL-V2.md` §1, `docs/DECISIONS.md` D15).

What it implements
------------------
The wallet-side half of the unfiltered ring policy in `docs/ANONYMITY-V2.md` §2:

* `eligible_keys` -- `E(anchor)`, the plausible-only decoy set of §2.2: candidate keys from
  the anchor ledger only, with immature-reward keys and publicly burned keys removed and
  duplicates collapsed. Spent keys are deliberately **not** excluded: no shipped rule
  attributes a spent tag to a ring member, so excluding one would trade a real property for
  an efficiency (§2.2). The caller owns the "the anchor ledger records a note under this
  key" precondition; this module reads no ledger.
* `ring_size_for` -- the ring size and the wallet-side bootstrap decision of §2.3:
  `min(ring_limit, |E|)`, with an explicit refusal mode below `MIN_SPEND_POOL` (candidate 64)
  and a full ring at or above the ring limit. Nothing here pads a small ring or falls back
  to the shipped deterministic never-used decoys.
* `select_ring` -- the value-blind selector of §2.4: uniform draw without replacement over
  the eligible keys minus the spender, ring order shuffled, fresh randomness from the
  caller. No note value, amount, commitment, hint or spender secret can be passed to it by
  construction (there is no parameter for one), and `uniform` does not even read the public
  age input reserved for the unimplemented `age_weighted` policy.
* `effective_set_size` / `log2_effective_set` -- the honest anonymity-reporting numbers of
  §4 items 5 and 6: `min(ring_limit, pool)` and its base-2 logarithm. They report the true
  bootstrap figure rather than 10 bits; they are measurements, not permissions.

What it deliberately does not do
--------------------------------
* No consensus rule is written or changed. `docs/ANONYMITY-V2.md` §2.3 proposes a consensus
  size rule (`exactly min(R, |E|)` distinct eligible keys); this module only computes the
  number a future verifier and wallet might agree on. Enforcing it is a separate,
  activation-gated change.
* `age_weighted` is **not implemented**. §2.4.3 needs a measured real spend-age
  distribution, and none exists for this chain; inventing weights would be a false privacy
  claim, so the option raises `NotImplementedError` pointing at `docs/ANONYMITY-V2.md` §6.
* No multi-input disjoint-decoy draw, change policy, fee policy, timing or coin-binding
  work: those belong to the wallet and to workstream B, and several are still open
  (`docs/ANONYMITY-V2.md` §6).
* The module is standard-library only and imports no `radix_core` or `radix_testnet` code,
  so it can be tested without keys, proofs or a chain. Keys are opaque hashable objects.

Paths in this docstring, and the policy they implement, are design documents: this file is
evidence that the policy can be stated and tested, not evidence that it is private.
"""

from __future__ import annotations

import math
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol

#: Ring member keys are opaque and only need to be hashable. In the shipped chain a key is
#: a tuple of polynomials; this module never needs to know that.
Key = Hashable

#: The proposed full ring size of `docs/ANONYMITY-V2.md` §2.3 (kept from `DECOYS = 1024`).
DEFAULT_RING_SIZE = 1024

#: The proposed wallet-side minimum spendable pool of `docs/ANONYMITY-V2.md` §2.3. Under six
#: bits: a *candidate* policy constant, not a measured anonymity threshold.
DEFAULT_MIN_SPEND_POOL = 64

#: The baseline decoy policy of §2.4.2: uniform without replacement, shuffled ring order.
UNIFORM = "uniform"

#: The target decoy policy of §2.4.3. Reserved, documented, and deliberately unimplemented
#: until a measured real spend-age distribution exists (see `select_ring`).
AGE_WEIGHTED = "age_weighted"

#: `ring_size_for` modes. `MODE_REFUSED` is a wallet default, not a consensus refusal: the
#: size formula still produces `min(ring_limit, |E|)` so a caller can report the true number
#: and an explicit unsafe override can spend in testnet plumbing only (§2.3).
MODE_REFUSED = "refused"
MODE_BOOTSTRAP = "bootstrap"
MODE_FULL_RING = "full-ring"

__all__ = [
    "AGE_WEIGHTED",
    "DEFAULT_MIN_SPEND_POOL",
    "DEFAULT_RING_SIZE",
    "MODE_BOOTSTRAP",
    "MODE_FULL_RING",
    "MODE_REFUSED",
    "UNIFORM",
    "InsufficientEligibleKeys",
    "Key",
    "RingPolicyError",
    "RingSizePolicy",
    "ShuffleRandom",
    "SpenderNotEligible",
    "effective_set_size",
    "eligible_keys",
    "log2_effective_set",
    "ring_size_for",
    "select_ring",
]


class ShuffleRandom(Protocol):
    """The narrow randomness interface `select_ring` needs: an in-place `shuffle` only.

    `random.Random` and `radix_core.candidate_b.lattice.csprng.CipherRng` both provide it.
    The interface is deliberately narrow for a reason recorded in
    `tests/test_testnet_ring_rng.py`: a real spend once failed because a selector called
    `random.Random.sample` on the project's `CipherRng` stream, which had `shuffle` but not
    `sample`. A future V2 selector must use the same primitive the shipped one uses, so this
    module never calls anything but `shuffle`.
    """

    def shuffle(self, items: list) -> object:
        """Shuffle `items` in place and (optionally) return it."""


class RingPolicyError(ValueError):
    """The caller asked for a ring the policy cannot honestly produce."""


class SpenderNotEligible(RingPolicyError):
    """The spender's key is not in the eligible set, so no ring can contain it once."""


class InsufficientEligibleKeys(RingPolicyError):
    """The eligible set is smaller than the requested ring; padding is forbidden (§2.3)."""


def _require_count(value: object, name: str, *, minimum: int) -> int:
    """One integer argument, checked by name. `bool` is refused even though it is an int."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer, not {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, not {value}")
    return value


@dataclass(frozen=True)
class RingSizePolicy:
    """The proposed ring size plus the bootstrap decision of `docs/ANONYMITY-V2.md` §2.3.

    Returned by `ring_size_for`; constructed by it, not by callers. A result object rather
    than a bare integer so the refusal is part of the return type instead of an exception a
    caller can forget to catch: `ring_size` is always the size formula's answer (callers must
    never pad it), and `mode` says whether the wallet may spend by default.

    The formula, for `P = len(E)` and limit `R`:

    * ``P >= R`` -- mode `MODE_FULL_RING`, `ring_size = R` (1,024; 10.0 bits).
    * ``MIN_SPEND_POOL <= P < R`` -- mode `MODE_BOOTSTRAP`, `ring_size = P` (allowed with a
      warning and the true `log2(P)`).
    * ``P < MIN_SPEND_POOL`` -- mode `MODE_REFUSED`, `ring_size = P` (refuse by default;
      overridable only as an explicit unsafe testnet-plumbing choice).
    """

    pool_size: int
    ring_size: int
    ring_limit: int
    minimum_pool: int
    mode: str

    def __post_init__(self) -> None:
        if self.mode not in (MODE_REFUSED, MODE_BOOTSTRAP, MODE_FULL_RING):
            raise ValueError(f"unknown ring-size mode {self.mode!r}")

    @property
    def refused(self) -> bool:
        """True below `minimum_pool`: the wallet should refuse unless explicitly overridden."""
        return self.mode == MODE_REFUSED

    @property
    def bootstrap(self) -> bool:
        """True when the ring is the whole eligible pool below the full ring limit."""
        return self.mode == MODE_BOOTSTRAP

    @property
    def full_ring(self) -> bool:
        """True when the pool is large enough for the full ring limit."""
        return self.mode == MODE_FULL_RING

    @property
    def entropy_bits(self) -> float:
        """The honest uniform-posterior figure `log2(min(R, P))` for this pool (§4 item 6)."""
        return log2_effective_set(self.pool_size, self.ring_limit)


def eligible_keys(
    pool_keys: Iterable[Key],
    immature_keys: Iterable[Key],
    burned_keys: Iterable[Key],
) -> tuple[Key, ...]:
    """The `E(anchor)` eligible set from `docs/ANONYMITY-V2.md` §2.2.

    A key is eligible when all of the following hold, and `pool_keys` is expected to already
    carry the first one because this module reads no ledger:

    1. the anchor ledger records at least one note under the key -- the caller's input: pass
       the anchor's note-holding candidate keys, **not** the shipped pool of 1,024
       deterministic never-used decoys (§2.1 condition 3; keeping those keys is the
       `V2-naive` dilution the policy exists to remove);
    2. the key has no immature block reward -- `immature_keys`, as derived by
       `Chain._immature_keys` from `_immature` reward notes. Maturity is a key property
       (`COINBASE_MATURITY`), and a ring may not name an immature key
       (`docs/CONSENSUS-SPEC.md` §7.3 rule 4 and §12.1 step 5);
    3. the key is not publicly known to be unable to sign -- `burned_keys`, at least the
       shipped genesis `burned_key(0)` whose coins are unmovable by construction
       (`docs/CONSENSUS-SPEC.md` §4);
    4. members are distinct keys. Duplicates in `pool_keys` (a pool may hold a key twice) are
       collapsed; the first occurrence wins.

    Spent keys are **not** an eligibility rule: the tag `T = A'*s` is public but no shipped
    rule attributes it to a ring member, so a spent-note key is indistinguishable from an
    unspent one to an observer and stays in the pool. A wallet may drop keys it knows it
    spent as hygiene, not as consensus (§2.2).

    The result is a tuple in first-seen pool order. Membership is the real semantic; the
    order carries no consensus meaning and no anonymity claim, and exists only so a caller
    can hand the same deterministic sequence to `select_ring` (which shuffles, so selection
    is unbiased regardless of order). Keys must be hashable; unhashable ones raise
    `TypeError` from the set operations.
    """
    blocked = set(immature_keys)
    blocked.update(burned_keys)
    eligible: list[Key] = []
    seen: set[Key] = set()
    for key in pool_keys:
        if key in blocked or key in seen:
            continue
        seen.add(key)
        eligible.append(key)
    return tuple(eligible)


def ring_size_for(
    pool_size: int,
    ring_size: int = DEFAULT_RING_SIZE,
    min_spend_pool: int = DEFAULT_MIN_SPEND_POOL,
) -> RingSizePolicy:
    """The §2.3 ring size and bootstrap mode for an eligible pool of `pool_size` keys.

    `R = min(ring_size, pool_size)` is the proposed consensus size: a ring has exactly `R`
    distinct eligible keys, and when the pool is smaller than the ring the ring is the whole
    eligible set. Padding a small ring with ineligible keys is forbidden -- it costs wire,
    adds no attacker-visible anonymity and hides the true pool size from the user -- so
    `ring_size` is always capped by `pool_size`, never raised to the limit.

    Wallet-side policy is layered on that formula (proposed, not consensus):

    * ``pool_size >= ring_size``: full ring, 10.0 bits.
    * ``min_spend_pool <= pool_size < ring_size``: bootstrap; the wallet may spend with
      ring = pool, warns, and reports the true `log2(pool_size)` bits.
    * ``pool_size < min_spend_pool`` (including 0 and 1): refused by default. The formula's
      number is still returned so reporting can be honest; an explicit unsafe override is a
      testnet-plumbing decision, never a fallback this function performs.

    There is no fallback to the deterministic decoys, to a value class, to a smaller ring
    when a larger eligible pool exists, or to any ineligible member.

    Raises `TypeError` for non-integers (including `bool`) and `ValueError` for a negative
    pool, a non-positive limit or minimum, or a minimum above the full ring limit.
    """
    pool = _require_count(pool_size, "pool_size", minimum=0)
    limit = _require_count(ring_size, "ring_size", minimum=1)
    minimum = _require_count(min_spend_pool, "min_spend_pool", minimum=1)
    if minimum > limit:
        raise ValueError(
            f"min_spend_pool ({minimum}) must not exceed the full ring size ({limit}): "
            "a minimum above the ring limit can never be reached"
        )
    chosen = min(limit, pool)
    if pool >= limit:
        mode = MODE_FULL_RING
    elif pool >= minimum:
        mode = MODE_BOOTSTRAP
    else:
        mode = MODE_REFUSED
    return RingSizePolicy(
        pool_size=pool,
        ring_size=chosen,
        ring_limit=limit,
        minimum_pool=minimum,
        mode=mode,
    )


def select_ring(
    rng: ShuffleRandom,
    spender_key: Key,
    eligible: Iterable[Key],
    ring_size: int,
    *,
    decoy_policy: str = UNIFORM,
    ages: Mapping[Key, int] | None = None,
) -> tuple[Key, ...]:
    """Draw one ring of `ring_size` distinct eligible keys containing `spender_key` once.

    **Value-blind by construction.** The only inputs are public keys, the requested ring
    size, fresh randomness, and (for the unimplemented policy only) public key ages. There
    is no note value, amount, commitment, hint or spender-secret parameter, and the ring
    order is shuffled so the spender's key never has a fixed position (`docs/ANONYMITY-V2.md`
    §2.1 condition 4, §2.4).

    `decoy_policy`:

    * ``"uniform"`` -- the documented baseline of §2.4.2. Shuffle the eligible keys other
      than the spender, take `ring_size - 1` of them, put the spender in, shuffle the ring
      order. Every eligible non-spender key is equally likely, every ring member is distinct,
      and the generator is only asked for `shuffle`, so a `CipherRng` stream works as well as
      a `random.Random` (see `ShuffleRandom`). `ages` is not read at all: the uniform policy
      must not quietly become age-dependent.
    * ``"age_weighted"`` -- reserved and deliberately **not implemented**. §2.4.3 needs the
      measured real spend-age distribution to set decoy weights; no such distribution exists
      for this chain and inventing one would overstate the privacy a caller gets. Raises
      `NotImplementedError` pointing at `docs/ANONYMITY-V2.md` §6.

    The caller owns the freshness of `rng`: it must be an independent CSPRNG stream, never
    derived from the spender's key, note or secret, or selection becomes recomputable (§2.4.4,
    which also records why the node builds the ring rather than the sender). The caller also owns
    `ring_size` -- normally the value `ring_size_for` returned -- and drawing disjoint decoy
    sets across the inputs of one transaction (§2.4.2); this function draws one ring and
    does not know about sibling inputs.

    Raises `SpenderNotEligible` if the spender is absent, `InsufficientEligibleKeys` if
    `ring_size` exceeds the pool (never pad), `RingPolicyError` for duplicate eligible keys,
    `ValueError` for an unknown policy, and `TypeError` for a generator without `shuffle`.
    """
    requested = _require_count(ring_size, "ring_size", minimum=1)
    if not callable(getattr(rng, "shuffle", None)):
        raise TypeError(
            "rng must provide shuffle(items) -- the interface "
            "`radix_core.candidate_b.lattice.csprng.CipherRng` exposes; a generator with "
            "only sample/choice cannot be used here"
        )
    try:
        hash(spender_key)
    except TypeError:
        raise TypeError(f"the spender's key must be hashable, not {type(spender_key).__name__}") from None
    candidates = tuple(eligible)
    try:
        members = set(candidates)
    except TypeError:
        raise TypeError("eligible keys must be hashable; a set of keys is how membership is tested") from None
    if len(members) != len(candidates):
        raise RingPolicyError(
            "the eligible set contains a duplicate key; a ring must name distinct keys "
            f"(`docs/ANONYMITY-V2.md` §2.2), got {len(candidates) - len(members)} duplicate(s)"
        )
    if spender_key not in members:
        raise SpenderNotEligible(
            "the spender's key is not in the eligible set, so it cannot appear exactly once "
            "in the ring (`docs/ANONYMITY-V2.md` §2.2)"
        )
    if requested > len(candidates):
        raise InsufficientEligibleKeys(
            f"cannot draw a ring of {requested} from {len(candidates)} eligible keys; padding "
            "is forbidden and a smaller ring must use the whole eligible set "
            "(`docs/ANONYMITY-V2.md` §2.3)"
        )
    if decoy_policy == UNIFORM:
        return _uniform_ring(rng, spender_key, candidates, requested)
    if decoy_policy == AGE_WEIGHTED:
        raise NotImplementedError(
            "decoy_policy='age_weighted' is deliberately unimplemented: it needs a measured "
            "real spend-age distribution to choose decoy age weights, and no such measurement "
            "exists for this chain. Inventing weights would be an unsupported anonymity claim. "
            "Use decoy_policy='uniform' (the documented baseline) until calibration data exists "
            "-- see `docs/ANONYMITY-V2.md` §2.4.3 and §6."
        )
    raise ValueError(
        f"unknown decoy_policy {decoy_policy!r}; supported policies are "
        f"{UNIFORM!r} and {AGE_WEIGHTED!r}"
    )


def _uniform_ring(
    rng: ShuffleRandom,
    spender_key: Key,
    candidates: tuple[Key, ...],
    ring_size: int,
) -> tuple[Key, ...]:
    """The uniform-without-replacement draw behind `select_ring(..., decoy_policy=UNIFORM)`."""
    decoys = [key for key in candidates if key != spender_key]
    rng.shuffle(decoys)
    ring = [spender_key, *decoys[: ring_size - 1]]
    rng.shuffle(ring)
    return tuple(ring)


def effective_set_size(pool_size: int, ring_size: int = DEFAULT_RING_SIZE) -> int:
    """`min(ring_size, pool_size)`: the plausible set under the honest selector, in keys.

    This is the target of `docs/ANONYMITY-V2.md` §4 item 5 -- the attacker-computable
    plausible set is the whole ring once the pool is large enough, and the whole pool while
    the ring is the pool. It is a **reporting helper, not a permission check**: a pool below
    `MIN_SPEND_POOL` still reports its true size (0 for an empty pool) so a wallet can print
    the honest number next to a refusal; it must never be used alone to claim a spend is
    allowed. The uniform-posterior entropy of the same set is `log2_effective_set`.

    Raises `TypeError` for non-integers and `ValueError` for a negative pool or a non-positive
    ring limit.
    """
    pool = _require_count(pool_size, "pool_size", minimum=0)
    limit = _require_count(ring_size, "ring_size", minimum=1)
    return min(limit, pool)


def log2_effective_set(pool_size: int, ring_size: int = DEFAULT_RING_SIZE) -> float:
    """`log2(min(ring_size, pool_size))` bits, the §4 item 6 uniform-posterior target.

    10.0 bits at a full 1,024 ring, the true `log2(P)` during bootstrap, and 0.0 for an
    empty or one-key pool (where the spender is fully identified). Bootstrap sizes are
    reported as the value they are, never rounded up to 10.

    This is an upper figure for an honest uniform selector; age, survival, change, timing,
    fee and graph channels can lower the attacker's posterior entropy without changing this
    number (`docs/ANONYMITY-V2.md` §2.4 and §3). It is not a privacy claim.
    """
    size = effective_set_size(pool_size, ring_size)
    return 0.0 if size == 0 else math.log2(size)
