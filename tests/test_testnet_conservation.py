"""P0-7: the ledger-wide conservation invariant, and its honest limits.

The invariant, asserted after every block:

    notes_ever + treasury - spent_atoms == genesis + minted

where `notes_ever` is every note the chain has created. Notes are never deleted, because the
chain cannot identify which one a ring signature spent — that is what the ring hides. So the
accounting subtracts the inputs those spends *declared*.

**What this catches:** a minting bug, a reward created twice, a reward created where the cap
says otherwise, and the leak where a new state field is not restored by a snapshot. It caught
the last one immediately: `spent_atoms` was missing from the snapshot in `_with_prospective_state_root`
and the very first run after wiring the check failed with `spent 3600` against an expected `1800`.

**What it does not catch, and this is the important part:** a spend that fabricates its input
value. Such a spend is *internally* balanced — it declares one billion in, pays out one billion
less a fee, and both sides of this identity move by the same lie. `test_the_forgery_does_not_trip_this`
asserts exactly that, so nobody can read a green conservation test as evidence that the currency
cannot inflate.

PLAN P0-1 closed the hole **in the verifier**, not here: the spend proof is now checked against a
value-adjusted ring statement, so the forged spend never reaches the ledger and this invariant is
never tempted. It still cannot catch a balanced lie if one is smuggled past the verifier, which is
why the test below remains — a green accounting run is an accounting fact, not a soundness claim.
The real-crypto rejection is `tests/test_testnet_inflation_regression.py` (slow, both backends).
"""

import pathlib
import random
import tempfile

import pytest

from radix_testnet import params as P
from radix_testnet import store
from radix_testnet.chain import TARGET_INTERVAL, Chain, ChainError
from radix_testnet.wallet import Wallet, address_of


#: A miner key distinct from the spending key. Maturity is a property of the KEY (AUDIT-2 M-3),
#: so a reward paid to the faucet's spending key would freeze that key -- including its mature
#: genesis note -- until the reward matured. That is the intended consensus rule; these tests are
#: about the accounting identity, so they must not accidentally exercise the freeze.
MINER = tuple(tuple([123] * 128) for _ in range(4))


def world():
    parameters = P.parameters()
    faucet = Wallet(seed=P.faucet_seed(), parameters=parameters)
    recipient = Wallet(seed=b"conservation-recipient", parameters=parameters)
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis([(faucet.accounts[0].public, 4000)])
    faucet.scan(chain)
    chain.miner_key = MINER
    return parameters, faucet, recipient, chain


def test_genesis_is_conserved():
    _parameters, _faucet, _recipient, chain = world()
    report = chain.total_supply()
    assert report["consistent"] is True
    assert report["minted"] == 0
    assert report["circulating"] == 4000


def test_it_stays_conserved_across_a_spend():
    parameters, faucet, recipient, chain = world()
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)

    spend, indices = faucet.build_spend(
        chain, address_of(recipient.accounts[0].public), 100, 10, random.Random(3)
    )
    chain.submit(spend, indices)
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=False)

    report = chain.total_supply()
    assert report["consistent"] is True
    assert report["circulating"] == report["genesis"] + report["minted"]
    assert report["spent"] == sum(spend.input_values)


def test_circulating_supply_is_monotone_as_blocks_are_mined():
    _parameters, _faucet, _recipient, chain = world()
    seen = [chain.total_supply()["circulating"]]
    for _ in range(5):
        chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
        seen.append(chain.total_supply()["circulating"])
    assert seen == sorted(seen), f"circulating supply fell: {seen}"


def test_a_minting_bug_trips_the_invariant():
    """If the ledger creates value from nowhere, the check must fail."""
    _parameters, _faucet, _recipient, chain = world()
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
    assert chain.total_supply()["consistent"]

    # Simulate a bug: mint without a corresponding note.
    chain.minted += 500
    with pytest.raises(ChainError, match="conservation violated"):
        chain.assert_conservation()


def test_a_note_created_without_minting_trips_the_invariant():
    """The other direction: value that no mint paid for.

    `created_atoms` is a counter rather than a sum over `outputs`, because two outputs with the
    same key and value collide on `output_id` -- so the bug is simulated by creating value, which
    is what a mint that forgot to increment `minted` would look like.
    """
    _parameters, _faucet, _recipient, chain = world()
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
    assert chain.total_supply()["consistent"]

    chain.created_atoms += 1_000_000
    with pytest.raises(ChainError, match="conservation violated"):
        chain.assert_conservation()


def test_the_forgery_does_NOT_trip_this_invariant():
    """P0-7's limit, asserted so a green run cannot be mistaken for soundness.

    A spend that declares a billion-atom input against a four-thousand-atom note is internally
    balanced, so both sides of the conservation identity move by the same lie and the check
    passes. PLAN P0-1 now refuses that spend inside the verifier — this chain has the verifier
    stubbed, so the test still travels the lie through the ledger and pins the boundary: the
    accounting identity can never be the thing that stops it.
    """
    from radix_core.candidate_b.lattice.spend import Output
    from radix_testnet import tagged as T
    from radix_testnet.wallet import parse_address

    parameters, faucet, recipient, chain = world()
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)

    source = faucet.accounts[0]
    indices = (tuple(chain.ring_for(source.public, random.Random(5))),)
    ring_keys = tuple(chain.pool[index] for index in indices[0])
    forged = T.build_tagged_spend(
        parameters,
        secrets=(source.secret,),
        publics=(source.public,),
        rings=(ring_keys,),
        input_values=(1_000_000_000,),
        outputs=(
            Output(key=parse_address(address_of(recipient.accounts[0].public)), value=999_999_990),
        ),
        fee=10,
        anchor=chain.anchor,
        rng=random.Random(6),
    )
    chain.submit(forged, indices)
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=False)

    report = chain.total_supply()
    assert report["consistent"] is True, (
        "the conservation identity is an accounting check: a balanced forgery moves both sides"
    )
    assert report["circulating"] == report["genesis"] + report["minted"]


def test_a_restart_preserves_the_accounting():
    _parameters, faucet, recipient, chain = world()
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
    spend, indices = faucet.build_spend(
        chain, address_of(recipient.accounts[0].public), 50, 5, random.Random(8)
    )
    chain.submit(spend, indices)
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=False)

    before = chain.total_supply()
    work = pathlib.Path(tempfile.mkdtemp())
    store.save_chain(chain, work)
    reloaded = store.load_chain(work, P.parameters(), lambda *a, **k: True)

    assert reloaded.total_supply() == before
    reloaded.assert_conservation()


def test_the_status_rpc_reports_supply_exactly():
    from radix_testnet.node import Node

    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    supply = node.status()["supply"]
    assert supply["consistent"] is True
    assert supply["circulating"] == supply["genesis"] + supply["minted"]
