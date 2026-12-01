"""The regression the operational auditor found by trying to move funds: the wallet could not spend.

`Chain.ring_for` shuffles its decoy list, and it was calling `random.Random.shuffle` on a generator
that is now a `CipherRng`. `CipherRng` had no `shuffle`, so `Wallet.build_spend` raised
`AttributeError: 'CipherRng' object has no attribute 'shuffle'` on every attempt.

Why the suite did not catch it, which is the part worth recording: **every** existing test built a
ring by passing its own `random.Random(seed)`, which does have `shuffle`. The one path that uses the
real cryptographic generator -- the product path, the only one a user takes -- was untested. The
auditor found it in minutes by trying to spend.

These tests exist so that path is exercised cheaply. A full spend costs a proof and about a hundred
seconds; the ring selection costs nothing and is the part that broke.
"""

import random

import pytest

from radix_core.candidate_b.lattice import csprng
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import Chain
from radix_testnet.wallet import Wallet


def funded_chain():
    parameters = P.parameters()
    faucet = Wallet(seed=P.faucet_seed(), parameters=parameters)
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis([(faucet.accounts[0].public, 4000)])
    faucet.scan(chain)
    return chain, faucet


def test_the_crypto_generator_can_shuffle():
    """The primitive that was missing. This alone is the bug."""
    stream = csprng.fresh()
    items = list(range(64))
    before = list(items)
    stream.shuffle(items)

    assert sorted(items) == sorted(before), "shuffle is not a permutation"
    assert items != before, "shuffle returned the input unchanged, which cannot be right for 64 items"


def test_shuffle_is_deterministic_for_a_given_stream():
    first, second = list(range(64)), list(range(64))
    csprng.CipherRng(b"\x07" * 32).shuffle(first)
    csprng.CipherRng(b"\x07" * 32).shuffle(second)
    assert first == second, "the same stream gave different permutations"


def test_different_streams_give_different_permutations():
    seen = set()
    for seed in range(8):
        items = list(range(64))
        csprng.CipherRng(bytes([seed]) * 32).shuffle(items)
        seen.add(tuple(items))
    assert len(seen) > 1, "every stream produced the same permutation, which means shuffle ignores it"


def test_ring_for_works_with_the_real_generator():
    """The exact call that raised AttributeError.

    `Wallet.build_spend` passes `csprng.fresh()` here. If this raises, nobody can spend.
    """
    chain, faucet = funded_chain()
    indices = chain.ring_for(faucet.accounts[0].public, csprng.fresh())

    assert len(indices) == C.DECOYS
    assert len(set(indices)) == C.DECOYS, "the ring contains a duplicate index"
    assert all(0 <= index < len(chain.pool) for index in indices), "an index is outside the pool"

    mine = chain.pool.index(faucet.accounts[0].public)
    assert mine in indices, "the ring does not contain the key being spent"


def test_ring_positions_are_not_predictable():
    """A fixed position for the real key would leak which ring member is the spender."""
    chain, faucet = funded_chain()
    key = faucet.accounts[0].public
    mine = chain.pool.index(key)

    positions = {chain.ring_for(key, csprng.fresh()).index(mine) for _ in range(8)}
    assert len(positions) > 1, (
        "the real key sat at the same ring position every time, so the ring hides nothing"
    )


def test_a_plain_random_still_works_for_callers_that_pass_one():
    """The old path must keep working: tests and tools pass a seeded Random for reproducibility."""
    chain, faucet = funded_chain()
    indices = chain.ring_for(faucet.accounts[0].public, random.Random(1))
    assert len(indices) == C.DECOYS
