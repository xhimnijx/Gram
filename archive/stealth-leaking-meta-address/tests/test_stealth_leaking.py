"""Archived tests for the LEAKING stealth meta-address (`stealth_leaking.py`).

This is the file that used to be `tests/test_candidate_b_stealth.py`. It is kept with
the code because it is the evidence: the interface is not merely described as leaking,
it is *demonstrated* leaking, and the demonstration is in this file.

Why the interface was withdrawn
-------------------------------
`stealth.meta_address(spend_key)` returned::

    {"spend": tuple(spend_key), "tag": A'·k}

The value under the innocuous key `"spend"` is the **secret spend key `k`**, with the
same coefficients -- not `A·k`. `sender_derive` then treated that published value as a
secret and computed `A·k`, so a payer holding the "meta-address" and the shared secret
`S` derives::

    p = k + XOF(S)

which is exactly the recipient's one-time signing secret. The payer can therefore form
the note key `P = A·p` and the tag `T = A'·p`; in other words, the payer can spend.

The test that had been the green certificate
--------------------------------------------
The original seventh test was named
`test_the_sender_never_holds_the_stealth_secret`. Its whole assertion was::

    assert "secret" not in sender

-- that the returned dict has no key literally NAMED "secret". It never checked that
the sender cannot compute the secret, and with `k` in `meta["spend"]` the sender
trivially can. That test proved nothing: it checked a key NAME rather than a
capability. It is not kept here as a passing test, because a vacuous green test is
worse than no test. It is replaced by the two demonstrations below, which assert the
leak positively.

What is in this file
--------------------
Two kinds of test, and the difference matters:

* the historical intended-behaviour tests (the sender and the recipient agree, the
  shift is short, a different shared secret gives a different key, ...). They passed
  then and they pass now; they are kept so that the archived code is known to still
  run;
* `test_the_meta_address_contains_the_secret_spend_keys_coefficients` and
  `test_the_sender_recovers_the_spend_key_and_the_stealth_secret`, which assert the
  DEFECT. They pass exactly while the archived interface leaks, which is what this
  archive exists to record. They are evidence, not regression tests.

Run (from the repository root, with the project installed):

    python -m pytest -q -o addopts="" archive/stealth-leaking-meta-address/tests
"""

import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import params as TP

import stealth_leaking as stealth

PARAMETERS = TP.parameters()


def spend_key(rng):
    return ring.sample_vector(rng, len(PARAMETERS.matrix[0]), small=True, parameters=SMILE)


# ---------------------------------------------------------------------------
# The historical intended-behaviour tests, kept unchanged. They are the algebra
# the construction got right; the interface around it is what leaked.
# ---------------------------------------------------------------------------
def test_the_sender_and_the_recipient_agree_on_the_public_key():
    rng = random.Random(1)
    key = spend_key(rng)
    shared = b"a shared secret from the KEM"
    meta = stealth.meta_address(key, PARAMETERS)

    sender = stealth.sender_derive(meta, shared, PARAMETERS)
    secret = stealth.recipient_derive(key, shared, PARAMETERS)

    assert stealth.public_of(secret, PARAMETERS) == sender["public"]
    assert stealth.tag_of(secret, PARAMETERS) == sender["tag"]


def test_a_different_shared_secret_gives_a_different_stealth_key():
    rng = random.Random(2)
    key = spend_key(rng)
    meta = stealth.meta_address(key, PARAMETERS)

    first = stealth.sender_derive(meta, b"one", PARAMETERS)
    second = stealth.sender_derive(meta, b"two", PARAMETERS)

    assert first["public"] != second["public"]
    assert first["tag"] != second["tag"]


def test_the_stealth_secret_bound_depends_on_both_distributions():
    """`p = k + delta`, so its width is the sum of the two widths.

    `delta` is CBD of width 2. The spend key here is the proof's own small sample,
    uniform in [-5, 5], so `p` reaches 7 and NOT the proof's mu = 5. That is C2's
    parameter point made concrete: with a Kyber CBD spend key of width 2, `p` reaches
    4 and fits; with a uniform-small key it does not. The bound is asserted as what
    it is rather than quietly loosened, because which of the two a wallet uses is a
    parameter decision, not an implementation detail.
    """
    rng = random.Random(4)
    worst = 0
    for index in range(4):
        key = spend_key(rng)
        secret = stealth.recipient_derive(key, b"shared" + bytes([index]), PARAMETERS)
        worst = max(worst, stealth.norm_inf(secret, PARAMETERS))
    assert worst <= 5 + stealth.SHIFT_ETA, (
        f"the stealth secret reached norm {worst}, above the sum of the two widths"
    )


def test_the_meta_address_publishes_the_tag_image():
    rng = random.Random(5)
    key = spend_key(rng)
    meta = stealth.meta_address(key, PARAMETERS)
    assert meta["tag"] == stealth.tag_of(key, PARAMETERS)


def test_an_empty_shared_secret_is_refused():
    with pytest.raises(stealth.StealthError, match="shared secret"):
        stealth.short_shift(b"", PARAMETERS)


def test_the_shift_is_short():
    shift = stealth.short_shift(b"any secret", PARAMETERS)
    assert stealth.norm_inf(shift, PARAMETERS) <= 2, "the shift must be CBD-width, not uniform"


# ---------------------------------------------------------------------------
# The demonstrations. These are the reason the archive exists.
# ---------------------------------------------------------------------------
def test_the_meta_address_contains_the_secret_spend_keys_coefficients():
    """EVIDENCE, NOT A REGRESSION TEST: the "spend" value IS the secret `k`."""
    rng = random.Random(3)
    key = spend_key(rng)
    meta = stealth.meta_address(key, PARAMETERS)

    assert set(meta) == {"spend", "tag"}
    # Not `A·k`, not a commitment, not a public key: the secret itself, coefficient
    # for coefficient. Comparing it with the public key makes the difference explicit.
    assert tuple(meta["spend"]) == tuple(key), (
        "the published 'spend' entry is not the secret spend key"
    )
    assert meta["spend"] != stealth.public_of(key, PARAMETERS), (
        "the published value is the secret, not the public key"
    )


def test_the_sender_recovers_the_spend_key_and_the_stealth_secret():
    """EVIDENCE, NOT A REGRESSION TEST: a payer forms `p = k + XOF(S)` and can spend.

    The payer is the party `sender_derive` is written for. It holds the published
    meta-address and the shared secret `S` it encapsulated to; it holds nothing else.
    From those two values it recovers `k` and forms the recipient's one-time secret
    `p`; `A·p` and `A'·p` are the note key and tag the real sender computes, so the
    capability is a spend.
    """
    rng = random.Random(3)
    key = spend_key(rng)
    shared = b"a KEM shared secret the payer itself encapsulated"
    meta = stealth.meta_address(key, PARAMETERS)

    # The attack uses only published data: `meta["spend"]` (the leaked k) and XOF(S).
    leaked = tuple(meta["spend"])
    payer_secret = tuple(
        ring.add(a, b, SMILE)
        for a, b in zip(leaked, stealth.short_shift(shared, PARAMETERS))
    )

    # It is the recipient's secret, not merely a related value.
    assert payer_secret == stealth.recipient_derive(key, shared, PARAMETERS)

    # And it is the spend capability: the note key and tag follow from it.
    sender = stealth.sender_derive(meta, shared, PARAMETERS)
    assert stealth.public_of(payer_secret, PARAMETERS) == sender["public"]
    assert stealth.tag_of(payer_secret, PARAMETERS) == sender["tag"]
