"""Tests for the experimental, not-activated V2 unfiltered-ring selection policy.

`radix_testnet/ring_policy_v2.py` states the wallet-side half of the policy in
`docs/ANONYMITY-V2.md` §2: a ring over plausible-only eligible keys, `min(1024, |E|)` members,
a bootstrap refusal below the minimum pool, and a value-blind uniform decoy draw. The module is
**experimental and not wired into consensus** (D15; `docs/CONFIDENTIAL-V2.md` §1). These tests
are its only consumer in the suite; `test_no_consensus_path_imports_the_policy` scans the whole
source tree so "not wired" is checked rather than asserted in prose.

What is pinned, and why each can fail independently:

* **Eligibility** -- immature and publicly burned keys are not plausible signers, and
  duplicate keys are not distinct ring members (`docs/ANONYMITY-V2.md` §2.2). Spent keys are
  deliberately *not* excluded; the module has no parameter for spentness at all.
* **Bootstrap ring size** -- `min(ring_limit, pool)` at every band, with an explicit refusal
  mode below `MIN_SPEND_POOL` and no padding of a small pool (`§2.3`). If this drifts, a young
  chain either cannot spend or claims anonymity it does not have.
* **Ring contents** -- the spender appears exactly once, members are distinct, and the ring is
  exactly the eligible pool at bootstrap. A duplicate would make the ring invalid and a
  padded member would be a key the attacker can rule out.
* **Value blindness** -- there is no value/amount/commitment/hint/secret parameter in the
  public API, the draw is identical for the same keys whatever labels a caller keeps on the
  side, and -- the round-2 requirement, review P5 -- a deliberately value-reading fake selector
  *with the same signature* (it reads a side table keyed by the public keys) MUST fail the
  check. An API-shape check with no negative control passes such a selector.
* **Value class (§2.1.1)** -- the executable model of the corrected statement test: fresh coin
  hiding randomness and a fresh pad leave no per-member value class, and the shipped class row
  is the negative control the model must flag (`anonymity_simulation.value_class_check`).
* **Uniform decoy distribution** -- a statistical smoke test, not a cryptographic claim: over
  a large pool, no decoy subset is favoured. It catches a fixed-sample or exclusion bug; it
  cannot prove the sampler is unbiased.
* **Determinism** -- the same eligible sequence and RNG seed select the same ring; a fresh
  seed does not. Reproducibility is what lets a bug be replayed.
* **The generator interface** -- only `shuffle` is needed, because the real spend path passes
  a `CipherRng` stream (the bug recorded in `tests/test_testnet_ring_rng.py`).
* **`age_weighted` is not invented** -- the policy needs a measured spend-age distribution
  that does not exist, so it must raise, pointing at `§6`. Implementing it from made-up
  weights would be exactly the overclaim the design documents forbid.
* **Reporting helpers** -- `min(R, P)` and `log2` report the true bootstrap number, never 10
  bits for a small pool (`§4` items 5-6).
* **Pool share (review D3, corrected in round 2 P5)** -- the model's effective set is
  `1 + (1 - f) * (min(R, P) - 1)`: the signer is always in the ring, so `f = 0` gives
  `min(R, P)`, `f = 1` gives **1** (not 0), `P = 1` gives 1, `P = 0` gives 0, and the set is
  monotone in `f` and `P`. Attribution is not exclusion. The sweep is arithmetic over a model,
  so no share is measured here.
* **Pad rule (review D1/P2)** -- the negative tests the pad rule requires: with
  `rho_tilde = rho_iota` (`rho_w = 0`, the prohibited choice) the detector returns exactly the
  spender's index and the modelled effective set is **1 (0 bits)**; with a fresh pad it returns
  nothing and the whole ring. **Negative controls:** zero, constant, affine-with-public-Δ and
  reused pads MUST be flagged by the builder-side model, and MUST be shown invisible to the
  verifier detector (which only sees an identically-zero component). A model over a toy field,
  not a wallet-conformance test (`docs/CONFIDENTIAL-V2-PAD-RULE.md` §5).
* **Ring-size caller obligation (review D4/C-30) -- OPEN GAP.** `select_ring` takes the ring
  size from its caller and does not enforce `min(R, |E|)`; the consensus rule is therefore
  *not* enforced by the selector. The obligation is pinned as an OPEN gap: one test records the
  current non-enforcement and an `xfail(strict=True)` test asserts the enforcement the consensus
  rule needs, so closing the gap turns the suite red until the marker is removed. No test claims
  the rule is enforced.
"""

from __future__ import annotations

import ast
import dataclasses
import inspect
import math
import random
import sys
from collections import Counter
from pathlib import Path

import pytest

from radix_testnet import ring_policy_v2 as policy

PROJECT_ROOT = Path(__file__).resolve().parents[1]

#: The anonymity model is a script, not an installed package; test_statement.py sets the
#: same path so the experiment modules stay importable from the repository root.
_EXPERIMENT_MODULES = PROJECT_ROOT / "experiments" / "confidential_v2"
if str(_EXPERIMENT_MODULES) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENT_MODULES))

import anonymity_simulation as anon_model  # noqa: E402  (path set above)

#: Words that must never appear in a public policy parameter, field or exported name: the
#: policy takes keys, sizes and randomness, and a value-carrying argument would be the leak
#: returning through the API (`docs/ANONYMITY-V2.md` §2.1 condition 4).
_VALUE_WORDS = ("value", "amount", "commitment", "hint", "secret", "witness", "balance")


def _keys(count: int, prefix: str = "key") -> tuple[tuple[str, int], ...]:
    """`count` opaque, hashable, deterministic keys. The policy must not know their shape."""
    return tuple((prefix, index) for index in range(count))


def _choose(
    eligible: tuple,
    spender,
    ring_size: int,
    *,
    seed: int = 0,
    **kwargs,
) -> tuple:
    """One selection with a seeded `random.Random`, the reproducible test harness."""
    return policy.select_ring(random.Random(seed), spender, eligible, ring_size, **kwargs)


# --------------------------------------------------------------------------- eligibility
def test_eligible_keys_drops_immature_burned_and_duplicate_keys():
    """Eligibility is `E(anchor)` minus immature and publicly burned keys, distinct keys only.

    A pool can hold a key twice (a historical duplicate output key; `KeyPool` keeps first
    positions), but a ring of distinct keys cannot name it twice. Immature-reward keys and
    the burned genesis key are provably unable to sign, so neither may be a decoy.
    """
    keys = _keys(12)
    pool = keys + keys[:3] + keys[4:6]  # duplicates of indices 0, 1, 2, 4, 5
    immature = {keys[2], keys[9], ("not", "in the pool")}
    burned = {keys[5], keys[11]}

    eligible = policy.eligible_keys(pool, immature, burned)

    expected = tuple(keys[index] for index in (0, 1, 3, 4, 6, 7, 8, 10))
    assert eligible == expected, "first occurrence wins and blocked keys are dropped"
    assert len(eligible) == len(set(eligible)), "a duplicate key is not a second member"
    assert set(eligible).isdisjoint(immature | burned)


def test_eligible_keys_accepts_iterables_and_deduplicates_without_exclusions():
    """Wallets pass various containers; the function must not require a list or a set."""
    pool = _keys(5) + _keys(5)
    assert policy.eligible_keys(pool, iter(()), iter(())) == _keys(5)


# ------------------------------------------------------------------------ ring-size policy
@pytest.mark.parametrize(
    ("pool_size", "expected_ring", "expected_mode", "refused"),
    [
        (0, 0, policy.MODE_REFUSED, True),
        (1, 1, policy.MODE_REFUSED, True),
        (2, 2, policy.MODE_REFUSED, True),
        (63, 63, policy.MODE_REFUSED, True),
        (64, 64, policy.MODE_BOOTSTRAP, False),
        (100, 100, policy.MODE_BOOTSTRAP, False),
        (1023, 1023, policy.MODE_BOOTSTRAP, False),
        (1024, 1024, policy.MODE_FULL_RING, False),
        (1025, 1024, policy.MODE_FULL_RING, False),
        (1_000_000, 1024, policy.MODE_FULL_RING, False),
    ],
)
def test_ring_size_across_the_bootstrap_band_and_beyond(
    pool_size: int, expected_ring: int, expected_mode: str, refused: bool
):
    """`min(1024, pool)` everywhere; refusal is explicit and starts strictly below the minimum.

    `pool_size=63` is the last refused size and `64` the first allowed bootstrap size, so the
    boundary is pinned on both sides. A full ring at exactly 1,024 pins "at or above".
    """
    result = policy.ring_size_for(pool_size)

    assert isinstance(result, policy.RingSizePolicy)
    assert result.ring_size == min(1024, pool_size) == expected_ring
    assert result.ring_size <= pool_size, "a small ring is never padded to the limit"
    assert result.mode == expected_mode
    assert result.refused is refused
    assert result.bootstrap is (expected_mode == policy.MODE_BOOTSTRAP)
    assert result.full_ring is (expected_mode == policy.MODE_FULL_RING)
    assert result.entropy_bits == pytest.approx(policy.log2_effective_set(pool_size))


def test_ring_size_honours_non_default_limits():
    """The limits are parameters, not a hard-coded policy: a smaller test ring must work."""
    bootstrap = policy.ring_size_for(4, ring_size=8, min_spend_pool=4)
    assert (bootstrap.ring_size, bootstrap.mode) == (4, policy.MODE_BOOTSTRAP)

    full = policy.ring_size_for(8, ring_size=8, min_spend_pool=4)
    assert (full.ring_size, full.mode) == (8, policy.MODE_FULL_RING)

    refused = policy.ring_size_for(3, ring_size=8, min_spend_pool=4)
    assert (refused.ring_size, refused.mode) == (3, policy.MODE_REFUSED)
    assert refused.refused


def test_d4_ring_size_rule_is_an_open_caller_obligation():
    """D4/C-30 OPEN: `ring_size_for` computes the rule; `select_ring` accepts any caller size.

    The proposed consensus rule is "exactly `min(R, |E|)` distinct eligible keys"
    (`docs/ANONYMITY-V2.md` §2.3), but `select_ring` takes the size from its caller and cannot
    tell the documented size from an arbitrary one. A wallet MUST pass
    `ring_size_for(len(E)).ring_size`; this test records that the selector does **not** enforce
    it, so C-30's done-when ("the ring-size rule is enforced by the selector") is **unmet** and
    the gap is open (round-2 review P5). The companion `xfail(strict=True)` test states the
    property the consensus rule needs; when `select_ring` starts refusing off-policy sizes the
    suite goes red until that test and this docstring are updated. No test here claims
    enforcement.
    """
    pool = _keys(5_000)
    spender = pool[7]
    documented = policy.ring_size_for(len(pool)).ring_size
    assert documented == 1024, "a full pool asks for the full ring"

    full = _choose(pool, spender, documented)
    assert len(full) == documented, "the documented size is the size a wallet must pass"

    off_policy = _choose(pool, spender, 64)
    assert len(off_policy) == 64, (
        "the selector drew an off-policy size: ring-size enforcement is an OPEN caller "
        "obligation, not the selector's (review D4/P5, C-30 done-when unmet)"
    )

    docstring = policy.select_ring.__doc__ or ""
    assert "caller also owns" in docstring and "ring_size" in docstring, (
        "select_ring must document that the caller owns the ring size, because the "
        "selector does not enforce it"
    )


@pytest.mark.xfail(
    strict=True,
    reason="D4/C-30 OPEN: select_ring does not enforce the consensus ring size min(R, |E|)",
)
def test_select_ring_enforces_the_consensus_ring_size_rule():
    """The property the consensus rule needs and the selector does not yet provide (D4 OPEN).

    A strict xfail: it records the gap as a failing expectation rather than a green claim. When
    the rule is enforced -- here, an off-policy size smaller than `min(R, |E|)` must be refused
    rather than silently drawn -- this test fails as an XPASS and the marker must be removed
    together with the open-gap wording above.
    """
    pool = _keys(5_000)
    with pytest.raises(policy.RingPolicyError):
        _choose(pool, pool[7], 64)


@pytest.mark.parametrize(
    ("call", "exception"),
    [
        (lambda: policy.ring_size_for(-1), ValueError),
        (lambda: policy.ring_size_for(10, ring_size=0), ValueError),
        (lambda: policy.ring_size_for(10, min_spend_pool=0), ValueError),
        (lambda: policy.ring_size_for(10, ring_size=32, min_spend_pool=64), ValueError),
        (lambda: policy.ring_size_for(True), TypeError),
        (lambda: policy.ring_size_for(10.0), TypeError),
        (lambda: policy.effective_set_size(-1), ValueError),
        (lambda: policy.effective_set_size(10, ring_size=0), ValueError),
        (lambda: policy.log2_effective_set(True), TypeError),
    ],
)
def test_size_helpers_refuse_incoherent_arguments(call, exception):
    """Sizes are counts: no negatives, no zero ring limit, and `bool` is not an integer here."""
    with pytest.raises(exception):
        call()


# ------------------------------------------------------------------------ ring contents
def test_ring_is_the_whole_pool_at_bootstrap_and_contains_the_spender_once():
    """Bootstrap: ring = pool, no padding, spender exactly once (`docs/ANONYMITY-V2.md` §2.3)."""
    pool = _keys(100)
    spender = pool[37]

    ring = _choose(pool, spender, policy.ring_size_for(len(pool)).ring_size)

    assert len(ring) == len(pool)
    assert set(ring) == set(pool), "the bootstrap ring is exactly the whole eligible pool"
    assert len(set(ring)) == len(ring), "a ring member is named once"
    assert ring.count(spender) == 1, "the spender must appear exactly once"


def test_full_ring_has_no_duplicate_member_and_is_drawn_from_the_eligible_set():
    """At scale the ring is a without-replacement sample of eligible keys plus the spender."""
    pool = _keys(5_000)
    spender = pool[1_234]

    ring = _choose(pool, spender, 1024)

    assert len(ring) == 1024
    assert len(set(ring)) == 1024, "the draw is without replacement"
    assert ring.count(spender) == 1
    assert set(ring) <= set(pool), "no key outside the eligible set may be selected"


def test_ring_excludes_immature_and_burned_keys_end_to_end():
    """Eligibility and selection compose: no provably-unable-to-sign key enters a ring."""
    all_keys = _keys(600)
    immature = {all_keys[1], all_keys[5]}
    burned = {all_keys[2]}
    eligible = policy.eligible_keys(all_keys, immature, burned)
    spender = all_keys[0]

    ring = _choose(eligible, spender, 512)

    assert len(ring) == 512
    assert set(ring) <= set(eligible)
    assert set(ring).isdisjoint(immature | burned)


def test_ring_order_is_shuffled_and_the_spender_has_no_fixed_position():
    """A fixed spender position would identify the signer without breaking any proof.

    The shipped `Chain.ring_for` had exactly this bug ([spender, *decoys]); this pins that
    the V2 selector shuffles the spender in rather than relying on the proof to hide a fixed
    slot.
    """
    pool = _keys(300)
    spender = pool[0]  # index 0 in the eligible sequence: the tempting fixed position

    positions = {
        _choose(pool, spender, 64, seed=seed).index(spender) for seed in range(16)
    }
    rings = {_choose(pool, spender, 64, seed=seed) for seed in range(16)}

    assert len(positions) > 1, "the spender sat at one ring position for every seed"
    assert positions != {0}, "the spender always sat at ring position 0"
    assert len(rings) > 1, "every seed produced the same ring, so the seed is ignored"


def test_selection_is_reproducible_for_the_same_seed_and_sequence():
    """Same keys + same seed = same ring; a different seed = a different ring.

    Reproducibility is what makes a decoy-selection bug replayable from a reported seed. The
    generator is deliberately a plain `random.Random` here; the CSPRNG path is covered by the
    shuffle-only test below.
    """
    pool = _keys(400)
    spender = pool[9]

    first = _choose(pool, spender, 128, seed=20261204)
    second = _choose(pool, spender, 128, seed=20261204)
    other = _choose(pool, spender, 128, seed=20261205)

    assert first == second
    assert first != other


class _ShuffleOnlyGenerator:
    """A generator exposing only `shuffle`, like `CipherRng` (no `sample`, `choice`, ...).

    `tests/test_testnet_ring_rng.py` records the real bug: the ring selector called
    `random.Random.shuffle` on a `CipherRng` that had no such method. The complementary bug
    is a selector that calls `sample`/`choice` on the stream; this fake makes that fail.
    """

    def __init__(self, seed: int) -> None:
        self._inner = random.Random(seed)

    def shuffle(self, items: list) -> list:
        self._inner.shuffle(items)
        return items


def test_selector_needs_only_shuffle_from_the_generator():
    """The real spend path will pass a `CipherRng` stream, so `sample`/`choice` would break."""
    pool = _keys(200)
    spender = pool[4]

    ring = policy.select_ring(_ShuffleOnlyGenerator(7), spender, pool, 64)

    assert len(ring) == 64
    assert ring.count(spender) == 1
    assert len(set(ring)) == 64


# ------------------------------------------------------------------------ value blindness
def test_public_api_has_no_value_amount_commitment_hint_or_secret_input():
    """The API cannot express a note value, so decoy choice cannot depend on one.

    This is the check `docs/ANONYMITY-V2.md` §4 item 4 asks for at the API boundary: if a
    value-carrying parameter or field existed here, the filter could return through the
    wallet even after the class row is retired.
    """
    for function in (
        policy.eligible_keys,
        policy.ring_size_for,
        policy.select_ring,
        policy.effective_set_size,
        policy.log2_effective_set,
    ):
        for parameter in inspect.signature(function).parameters.values():
            banned = [word for word in _VALUE_WORDS if word in parameter.name.lower()]
            assert banned == [], (
                f"{function.__name__} takes {parameter.name!r}, which looks like a "
                f"value-carrying input ({banned}); the policy must stay value-blind"
            )

    for field in dataclasses.fields(policy.RingSizePolicy):
        banned = [word for word in _VALUE_WORDS if word in field.name.lower()]
        assert banned == [], f"RingSizePolicy.{field.name} looks value-carrying ({banned})"

    for name in policy.__all__:
        banned = [word for word in _VALUE_WORDS if word in name.lower()]
        assert banned == [], f"public API name {name!r} looks value-carrying ({banned})"


def test_selection_is_value_blind_by_api_shape_and_deterministic():
    """The selector has no value parameter, and identical calls agree.

    The earlier version of this test built two label dictionaries and never passed them,
    so it would pass for any deterministic selector (review D2). The real evidence is the
    API shape: `select_ring` takes an RNG, the spender key, the eligible keys, a ring size,
    an optional decoy policy and optional ages — nothing value-like — plus determinism
    for fixed inputs (`docs/ANONYMITY-V2.md` §4 item 4). A deterministic selector is not
    a proof of value-blindness; the absence of a value channel is what the API can show.
    """
    import inspect

    parameters = set(inspect.signature(policy.select_ring).parameters)
    assert parameters == {
        "rng", "spender_key", "eligible", "ring_size", "decoy_policy", "ages",
    }, parameters
    banned = ("value", "amount", "class", "bound")
    offending = [name for name in parameters if any(word in name.lower() for word in banned)]
    assert offending == [], f"value-like selector parameter(s): {offending}"

    pool = _keys(512)
    spender = pool[11]
    ring_a = _choose(pool, spender, 256, seed=123)
    ring_b = _choose(pool, spender, 256, seed=123)
    assert ring_a == ring_b


class _UnreadableAges:
    """Mapping-like object whose every access fails: proves a policy never read it."""

    def __getitem__(self, key):
        raise AssertionError(f"the uniform policy read an age for {key!r}")

    def __iter__(self):
        raise AssertionError("the uniform policy iterated the age input")

    def __contains__(self, key):
        raise AssertionError(f"the uniform policy tested an age for {key!r}")

    def get(self, key, default=None):
        raise AssertionError(f"the uniform policy read an age for {key!r}")


def test_value_blindness_check_has_a_negative_control():
    """A same-signature value-reading selector MUST fail the check (round-2 review P5).

    The D2 version of the value-blindness test called one deterministic selector three times,
    so it passed any deterministic implementation. The corrected check probes the selector under
    two different value assignments installed in a side table, with the same keys, spender and
    seed: a value-blind selector ignores the table and returns the same ring; a deliberately
    value-reading fake with the same signature changes its ring and is caught. Without this
    negative control the check would be vacuous again -- the model's own
    `value_reading_fake_selector` is the executable proof that it can fail.
    """
    assert anon_model.value_blindness_check(), "the model's honest selector must pass"
    assert not anon_model.value_blindness_check(anon_model.value_reading_fake_selector), (
        "the check passed a same-signature selector that reads values from a side table: "
        "the negative control is missing or ineffective (review P5)"
    )
    # The honest selector is unaffected by the side-table probe, including when the table is
    # non-empty from a previous call; the check restores it.
    try:
        anon_model.VALUE_SIDE_TABLE["key-3"] = 999
        assert anon_model.value_blindness_check()
    finally:
        anon_model.VALUE_SIDE_TABLE.clear()


def test_value_class_check_has_a_negative_control():
    """The §2.1.1 model passes with no value class and flags the shipped class row (review D5/P5).

    The statement test is only defined if it can fail: `include_class_row=True` injects the
    shipped filter's per-member class bit `b_j = has_note_value(P_j, V)` (a public function of
    the member's value), and the check MUST detect it. With hiding commitments, fresh pads and
    re-randomised openings no such coordinate exists, and no member is singled out.
    """
    assert anon_model.value_class_check(), "an honest statement must carry no value class"
    assert not anon_model.value_class_check(include_class_row=True), (
        "the value-class test did not flag the injected class row, so it cannot falsify the "
        "claim it is supposed to test (review P5)"
    )


def test_uniform_policy_does_not_read_the_reserved_age_input():
    """`ages` is reserved for `age_weighted`; uniform must stay age-blind until calibrated."""
    pool = _keys(128)

    ring = policy.select_ring(
        random.Random(5), pool[3], pool, 64, ages=_UnreadableAges()
    )

    assert len(ring) == 64
    assert ring.count(pool[3]) == 1


def test_age_weighted_is_deliberately_unimplemented_and_says_why():
    """No measured spend-age distribution exists, so the option must refuse, not guess.

    `docs/ANONYMITY-V2.md` §2.4.3 makes uniform the policy until real ages can be measured;
    §6 lists spend-age calibration as an open question. Inventing weights would be a false
    anonymity claim, so the error must point at that section.
    """
    pool = _keys(128)
    ages = {key: 100 + index for index, key in enumerate(pool)}

    with pytest.raises(NotImplementedError) as excinfo:
        _choose(pool, pool[2], 64, decoy_policy=policy.AGE_WEIGHTED, ages=ages)

    message = str(excinfo.value)
    assert "docs/ANONYMITY-V2.md" in message
    assert "§6" in message
    assert "uniform" in message, "the error must name the supported fallback policy"


# --------------------------------------------------------------- uniform decoy distribution
def test_uniform_decoys_are_spread_over_the_large_pool_statistically():
    """A smoke test, **not** a cryptographic claim: no favourite decoy subset.

    Over many seeded trials every non-spender key has the same inclusion probability; a
    selector that always drew the same decoys would show a huge chi-square and empty buckets.
    A chi-square below 400 on 255 degrees of freedom is far in the tail for a uniform draw
    (mean 255, sd about 23), so this fails loudly on a gross bias without pretending to prove
    uniformity.
    """
    pool = _keys(256)
    spender = pool[0]
    ring_size = 48
    trials = 200
    rng = random.Random(20261204)

    counts: Counter = Counter()
    for _ in range(trials):
        ring = policy.select_ring(rng, spender, pool, ring_size)
        assert len(ring) == ring_size
        assert spender in ring
        counts.update(key for key in ring if key != spender)

    decoys = pool[1:]
    expected = trials * (ring_size - 1) / len(decoys)
    observed = [counts[key] for key in decoys]

    assert sum(observed) == trials * (ring_size - 1)
    assert min(observed) > 0, "some eligible decoy was never selected in 200 trials"
    chi_square = sum((count - expected) ** 2 / expected for count in observed)
    assert chi_square < 400, (
        f"decoy counts are far from uniform (chi-square {chi_square:.1f} on "
        f"{len(decoys) - 1} degrees of freedom): the draw favours a subset"
    )


# ---------------------------------------------------------------------- error behaviour
def test_selector_refuses_to_pad_duplicate_the_pool_or_misuse_the_generator():
    """Every refusal is explicit: padding, duplicate members, an absent spender, bad policy."""
    pool = _keys(50)
    spender = pool[0]

    with pytest.raises(policy.InsufficientEligibleKeys):
        _choose(pool, spender, len(pool) + 1)

    with pytest.raises(policy.RingPolicyError):
        _choose((*pool, pool[5]), spender, 10)

    with pytest.raises(policy.SpenderNotEligible):
        _choose(pool, ("not", "eligible"), 10)

    with pytest.raises(ValueError):
        _choose(pool, spender, 10, decoy_policy="favourite-keys")

    with pytest.raises(ValueError):
        _choose(pool, spender, 0)

    with pytest.raises(TypeError):
        policy.select_ring(object(), spender, pool, 10)  # no shuffle method


# --------------------------------------------------------------------- reporting helpers
@pytest.mark.parametrize(
    ("pool_size", "ring_size", "expected_size", "expected_bits"),
    [
        (0, 1024, 0, 0.0),
        (1, 1024, 1, 0.0),
        (2, 1024, 2, 1.0),
        (64, 1024, 64, math.log2(64)),
        (100, 1024, 100, math.log2(100)),
        (1024, 1024, 1024, 10.0),
        (5_000, 1024, 1024, 10.0),
        (5_000, 512, 512, 9.0),
        (7, 512, 7, math.log2(7)),
    ],
)
def test_effective_set_and_entropy_report_the_true_number(
    pool_size: int, ring_size: int, expected_size: int, expected_bits: float
):
    """`min(R, P)` keys, honest `log2`, bootstrap values never rounded up to 10 bits."""
    assert policy.effective_set_size(pool_size, ring_size) == expected_size
    assert policy.log2_effective_set(pool_size, ring_size) == pytest.approx(
        expected_bits, abs=1e-12
    )


def test_reporting_helpers_stay_honest_below_the_spend_minimum():
    """A refused pool still reports its true bits; refusing to spend is the policy object's job."""
    assert policy.effective_set_size(10) == 10
    assert policy.log2_effective_set(10) == pytest.approx(math.log2(10))
    assert policy.ring_size_for(10).refused, "the size formula reports, the policy refuses"


# -------------------------------------------------------------- pool share (review D3/P5)
def test_pool_share_effective_set_at_the_boundaries():
    """`1 + (1 - f) * (min(R, P) - 1)`: the signer is always in the ring (round-2 review P5).

    The signer is never a decoy the adversary can exclude, so the earlier `(1 - f)*min(R,P)`
    was wrong: `f = 1` leaves **1** plausible member (the signer), not 0, and `P = 1` also
    gives 1. `f = 0` is the unconditional `min(1024, P)` the policy helpers report, `P = 0`
    is 0 (no eligible spend), and a `P < R` pool caps at `P`. Attribution to another user is
    not exclusion and is not modelled as `f`. Arithmetic over a model
    (`experiments/confidential_v2/anonymity_simulation.py`), not a measurement.
    """
    assert anon_model.pool_share_effective_set(10_000, 1024, 0.0) == 1024.0
    assert anon_model.pool_share_effective_set(100, 1024, 0.0) == 100.0
    assert anon_model.pool_share_effective_set(10_000, 1024, 1.0) == 1.0
    assert anon_model.pool_share_effective_set(100, 1024, 1.0) == 1.0
    assert anon_model.pool_share_effective_set(0, 1024, 0.0) == 0.0
    assert anon_model.pool_share_effective_set(1, 1024, 0.5) == 1.0
    assert anon_model.pool_share_effective_set(100, 1024, 0.25) == pytest.approx(75.25)
    assert anon_model.pool_share_effective_set(100, 1024, 0.5) == pytest.approx(50.5)


def test_pool_share_effective_set_is_monotone_in_share_and_pool_size():
    """More adversary share never helps anonymity; a bigger pool never hurts it."""
    shares = (0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 0.99, 1.0)
    for pool_size in (0, 1, 100, 1024, 10_000):
        by_share = [
            anon_model.pool_share_effective_set(pool_size, 1024, share) for share in shares
        ]
        assert by_share == sorted(by_share, reverse=True), (
            f"effective set is not non-increasing in f for P={pool_size}: {by_share}"
        )
        assert by_share[0] == min(1024, pool_size)
        if pool_size >= 1:
            assert by_share[-1] == 1.0, (
                f"f=1 must leave the signer alone (1 member), not {by_share[-1]}"
            )

    for share in shares:
        by_pool = [
            anon_model.pool_share_effective_set(size, 1024, share)
            for size in (0, 1, 100, 1024, 10_000)
        ]
        assert by_pool == sorted(by_pool), (
            f"effective set is not non-decreasing in P for f={share}: {by_pool}"
        )


def test_pool_share_sweep_covers_every_point_with_entropy():
    """One row per (pool, share), with `log2(1 + (1-f)*(min(R,P)-1))` bits (review P5)."""
    rows = anon_model.pool_share_sweep(1024, (100, 5_000), shares=(0.0, 0.5, 1.0))

    assert [(row.pool_size, row.adversary_share) for row in rows] == [
        (100, 0.0),
        (100, 0.5),
        (100, 1.0),
        (5_000, 0.0),
        (5_000, 0.5),
        (5_000, 1.0),
    ]
    assert [row.effective_set for row in rows] == pytest.approx(
        [100.0, 50.5, 1.0, 1024.0, 512.5, 1.0]
    )
    assert rows[0].entropy_bits == pytest.approx(math.log2(100))
    assert rows[3].entropy_bits == pytest.approx(10.0)
    assert rows[-1].entropy_bits == 0.0, "one remaining member is 0 bits, not log2(0)"


@pytest.mark.parametrize(
    ("arguments", "exception"),
    [
        ((-1, 1024, 0.0), ValueError),
        ((100, 0, 0.0), ValueError),
        ((100, 1024, -0.1), ValueError),
        ((100, 1024, 1.1), ValueError),
        ((100, 1024, float("nan")), ValueError),
        ((True, 1024, 0.0), TypeError),
        ((100, True, 0.0), TypeError),
        ((100, 1024, True), TypeError),
    ],
)
def test_pool_share_effective_set_refuses_incoherent_inputs(arguments, exception):
    """A negative pool, a zero ring or a share outside `[0, 1]` is not a model point."""
    with pytest.raises(exception):
        anon_model.pool_share_effective_set(*arguments)


# ----------------------------------------------------------- pad rule (review D1, C-30)
_PAD_Q = 65537
#: A toy coin key: two head rows (`B_c`) and one message row (`b_c`) over three coordinates.
_PAD_HEAD_ROWS = ((3, 5, 7), (11, 13, 17))
_PAD_MESSAGE_ROW = (19, 23, 29)
#: One short opening and one value per modelled ring member.
_PAD_OPENINGS = ((1, 2, 3), (4, 5, 6), (7, 8, 9), (2, 4, 6))
_PAD_VALUES = (11, 22, 33, 44)


def _pad_head(opening: tuple[int, ...]) -> tuple[int, ...]:
    """`t_0 = B_c * opening` over the toy field."""
    return tuple(
        sum(coefficient * coordinate for coefficient, coordinate in zip(row, opening)) % _PAD_Q
        for row in _PAD_HEAD_ROWS
    )


def _pad_message(opening: tuple[int, ...], value: int) -> int:
    """`u = <b_c, opening> + value*e`, with slot 0 modelled by the scalar `value`."""
    return (
        sum(coefficient * coordinate for coefficient, coordinate in zip(_PAD_MESSAGE_ROW, opening))
        + value
    ) % _PAD_Q


def _pad_member_statement() -> tuple[tuple[tuple[int, ...], ...], tuple[int, ...]]:
    """The published `(t_0,j, u_j)` of every modelled ring member."""
    heads = tuple(_pad_head(opening) for opening in _PAD_OPENINGS)
    messages = tuple(
        _pad_message(opening, value)
        for opening, value in zip(_PAD_OPENINGS, _PAD_VALUES, strict=True)
    )
    return heads, messages


def test_pad_rule_detector_reveals_the_index_for_rho_tilde_equal_to_rho_iota():
    """Review D1's negative test: the prohibited pad singles the spender out; a fresh one does not.

    `rho_tilde = rho_iota` is the `rho_w = 0` choice — the shortest response, which no proof
    check forbids. It makes the true member's verifier-derived component
    `(t_0,iota - T_0,in, u_iota - t'_in)` identically zero, which is what the detector looks
    for, so the modelled effective set is 1 and the index is public
    (`docs/CONFIDENTIAL-V2-PAD-RULE.md` §2, §5). This is arithmetic over a toy field, not a
    wallet-conformance test or a measurement.
    """
    heads, messages = _pad_member_statement()
    spender = 2

    # The prohibited choice: pad = the note opening, and the honest amount message, so
    # T_0 = t_0,iota and t' = u_iota.
    forbidden_head = heads[spender]
    forbidden_message = messages[spender]
    assert anon_model.pad_rule_leak_indices(
        heads, messages, forbidden_head, forbidden_message, modulus=_PAD_Q
    ) == (spender,), "the zero component must name exactly the spender"
    rho_w = tuple(
        (opening - pad) % _PAD_Q
        for opening, pad in zip(_PAD_OPENINGS[spender], _PAD_OPENINGS[spender])
    )
    assert rho_w == (0, 0, 0), "rho_tilde = rho_iota is exactly the rho_w = 0 response"

    # The rule's compliant choice: an independent short pad from the declared distribution.
    fresh_pad = (5, 1, 4)
    fresh_head = _pad_head(fresh_pad)
    fresh_message = _pad_message(fresh_pad, _PAD_VALUES[spender])
    assert anon_model.pad_rule_leak_indices(
        heads, messages, fresh_head, fresh_message, modulus=_PAD_Q
    ) == (), "a fresh pad must single out no member"
    fresh_rho_w = tuple(
        (opening - pad) % _PAD_Q for opening, pad in zip(_PAD_OPENINGS[spender], fresh_pad)
    )
    assert fresh_rho_w != (0, 0, 0), "a fresh pad is not the shortest response"


def test_pad_rule_leak_view_models_the_canonical_effective_set_as_one():
    """Review P2's untested clause: the canonical leak collapses the modelled set to 1 (0 bits).

    `docs/CONFIDENTIAL-V2-PAD-RULE.md` §5 says the negative case's modelled effective set MUST
    be 1 (0 bits). The detector itself is the verifier-visible part; a fresh pad must narrow
    nothing (the whole ring, `log2(ring)` bits). This is a model over a toy field, not a
    wallet-conformance test or a measurement.
    """
    heads, messages = _pad_member_statement()
    spender = 2

    canonical = anon_model.pad_rule_leak_view(
        heads, messages, heads[spender], messages[spender], modulus=_PAD_Q
    )
    assert canonical.indices == (spender,)
    assert canonical.effective_set == 1.0, "the canonical leak leaves exactly the signer"
    assert canonical.entropy_bits == 0.0

    fresh = (5, 1, 4)
    fresh_view = anon_model.pad_rule_leak_view(
        heads,
        messages,
        _pad_head(fresh),
        _pad_message(fresh, _PAD_VALUES[spender]),
        modulus=_PAD_Q,
    )
    assert fresh_view.indices == ()
    assert fresh_view.effective_set == float(len(heads))
    assert fresh_view.entropy_bits == pytest.approx(math.log2(len(heads)))


def test_pad_rule_builder_model_flags_the_pads_the_verifier_detector_misses():
    """Review P2's negative controls: zero, constant, affine and reused pads MUST be flagged.

    Those pads leak (the amount, the index or amount differences) but produce a nonzero member
    component, so the verifier-visible zero-component detector returns `()` for each -- which is
    why the pad rule is a wallet/builder rule in defence in depth and not only a consensus
    check (`docs/CONFIDENTIAL-V2-PAD-RULE.md` §3, §5). A fresh pad is the positive case.
    """
    heads, messages = _pad_member_statement()
    spender = 2
    opening = _PAD_OPENINGS[spender]
    amount = _PAD_VALUES[spender]
    zero = (0, 0, 0)
    constant = (5, 5, 5)
    delta = (1, 1, 1)
    affine = tuple(
        (open_coordinate + delta_coordinate) % _PAD_Q
        for open_coordinate, delta_coordinate in zip(opening, delta, strict=True)
    )
    reused = (9, 4, 2)
    fresh = (5, 1, 4)

    def flags(pad: tuple[int, ...], **kwargs) -> tuple[str, ...]:
        return anon_model.pad_rule_builder_flags(pad, opening, modulus=_PAD_Q, **kwargs)

    assert flags(zero) == ("zero-pad",), "the zero pad publishes t' = A (the amount message)"
    assert flags(constant) == ("constant-pad",)
    assert flags(opening) == ("note-opening-pad",), "the canonical leak"
    assert flags(affine, public_delta=delta) == ("affine-pad",), (
        "an observer recovers t_0,iota = T_0 - B_c*delta"
    )
    assert flags(reused, previous_pads=(reused,)) == ("reused-pad",)
    assert flags(fresh) == (), "a fresh independent pad must not be flagged"

    for pad in (zero, constant, affine, reused):
        assert anon_model.pad_rule_leak_indices(
            heads,
            messages,
            _pad_head(pad),
            _pad_message(pad, amount),
            modulus=_PAD_Q,
        ) == (), (
            "the verifier-visible detector unexpectedly flagged a pad it cannot see; the "
            "blindness of this detector is the reason the builder-side rule is required"
        )


def test_pad_rule_detector_finds_no_leak_when_the_pad_is_not_a_member_coin():
    """Only a pad equal to some member's coin yields a zero component; others are empty."""
    heads, messages = _pad_member_statement()
    unrelated = _pad_head((17, 18, 19))

    assert anon_model.pad_rule_leak_indices(
        heads, messages, unrelated, _pad_message((17, 18, 19), _PAD_VALUES[0]), modulus=_PAD_Q
    ) == ()


@pytest.mark.parametrize(
    ("arguments", "exception"),
    [
        ({"modulus": 0}, ValueError),
        ({"modulus": -5}, ValueError),
        ({"modulus": 1.5}, TypeError),
        ({"modulus": True}, TypeError),
    ],
)
def test_pad_rule_detector_refuses_incoherent_modulus(arguments, exception):
    """The detector is arithmetic: a zero, negative or non-integer modulus is not a field."""
    heads, messages = _pad_member_statement()
    with pytest.raises(exception):
        anon_model.pad_rule_leak_indices(heads, messages, heads[0], messages[0], **arguments)


def test_pad_rule_detector_refuses_malformed_statement_shapes():
    """An empty head key or mismatched member lists cannot be a modelled coin statement."""
    heads, messages = _pad_member_statement()

    with pytest.raises(ValueError):
        anon_model.pad_rule_leak_indices(heads, messages, (), 0, modulus=_PAD_Q)
    with pytest.raises(ValueError):
        anon_model.pad_rule_leak_indices(
            heads, messages[:-1], heads[0], messages[0], modulus=_PAD_Q
        )
    with pytest.raises(ValueError):
        anon_model.pad_rule_leak_indices(heads, messages, (1, 2, 3), 0, modulus=_PAD_Q)


# ------------------------------------------------------------------ experimental / unwired
def _python_files(root: Path) -> list[Path]:
    """Every Python file in the checkout, skipping VCS, caches and build outputs."""
    skipped = {"__pycache__", ".git", ".pytest_cache", "node_modules", "target", "dist", "build"}
    files = []
    for path in root.rglob("*.py"):
        if any(part in skipped for part in path.relative_to(root).parts):
            continue
        files.append(path)
    return files


def _imports_policy(source: str) -> bool:
    """Whether one module's AST imports `ring_policy_v2` in any spelling."""
    try:
        tree = ast.parse(source)
    except SyntaxError:  # not this test's file to police
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any("ring_policy_v2" in alias.name for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            if node.module and "ring_policy_v2" in node.module:
                return True
            if any("ring_policy_v2" in alias.name for alias in node.names):
                return True
    return False


def test_no_consensus_path_imports_the_policy():
    """The policy is experimental: only `tests/` and `experiments/` may import it.

    The scan is the "grep the source tree" acceptance check made executable. Any importer
    under `radix_testnet/`, `radix_core/`, `radix_desktop/`, `sdk/`, `tools/` or anywhere else
    means the module has started to touch a consensus or product path, which D15 forbids
    before review and activation.
    """
    importers = []
    for path in _python_files(PROJECT_ROOT):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "ring_policy_v2" not in source:
            continue
        if _imports_policy(source):
            importers.append(path.relative_to(PROJECT_ROOT).as_posix())

    allowed = [name for name in importers if name.startswith(("tests/", "experiments/"))]
    offenders = [name for name in importers if not name.startswith(("tests/", "experiments/"))]

    assert allowed, "the scan found no importer at all, not even this test: check the walker"
    assert offenders == [], (
        "`radix_testnet/ring_policy_v2.py` is experimental and must stay unwired; "
        f"imported by {offenders}"
    )


def test_policy_module_is_standard_library_only_and_chain_free():
    """The module must test without keys, proofs or a chain: stdlib imports only.

    This is what keeps the policy reviewable in isolation and makes an accidental
    `radix_testnet.chain`/`radix_core` dependency a test failure rather than a surprise.
    """
    tree = ast.parse(Path(policy.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert imported <= set(sys.stdlib_module_names), (
        f"non-standard-library imports in the policy module: {sorted(imported - set(sys.stdlib_module_names))}"
    )
    assert imported.isdisjoint({"radix_core", "radix_testnet"}), (
        f"the policy module imports project code: {sorted(imported & {'radix_core', 'radix_testnet'})}"
    )


def test_module_docstring_states_experimental_not_activated_status():
    """D15 requires the status to be unmissable at the top of the module, not only in docs."""
    docstring = policy.__doc__ or ""
    assert "EXPERIMENTAL" in docstring
    assert "NOT-ACTIVATED" in docstring
    assert "D15" in docstring
    assert "docs/ANONYMITY-V2.md" in docstring
