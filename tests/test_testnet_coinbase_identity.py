"""W-2: two coinbase rewards to the same key must not collapse into one.

A reward note is `(key, amount)`, and `output_id` is a hash of exactly that. So two blocks paying the
same miner the same amount produced the *same* identifier, and the second reward overwrote the first
in `outputs`: the chain paid a miner once for two blocks.

The conservation identity did not catch this, and that is the interesting part. It counts
`created_atoms` -- value created -- rather than the number of entries in a dictionary, which is the
correct way to keep the accounting honest. The same choice is why a note-identity collision was
invisible to it.

`coinbase_output_id` scopes a reward's identity by its block height, so every reward is distinct.
"""

import pathlib
import tempfile

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import Chain, coinbase_output_id, output_id
from radix_testnet.wallet import Wallet
from radix_core.candidate_b.lattice.spend import Output


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def test_the_same_key_and_amount_gets_the_same_plain_id():
    """The collision is real: this is what `output_id` does, and it is right for ordinary notes."""
    key = tuple(tuple([7] * 128) for _ in range(4))
    first, second = Output(key=key, value=1000), Output(key=key, value=1000)
    assert output_id(first) == output_id(second)


def test_a_reward_id_is_scoped_to_its_height():
    key = tuple(tuple([7] * 128) for _ in range(4))
    note = Output(key=key, value=1000)
    assert coinbase_output_id(note, 1) != coinbase_output_id(note, 2), (
        "two rewards at different heights share an identity, so the later one overwrites the earlier"
    )
    assert coinbase_output_id(note, 1) != output_id(note)


def test_two_identical_rewards_are_both_recorded():
    """The end-to-end version: mine twice to the same key and count the coins.

    The miner key is set once and the block reward is the same at the same height schedule, so this
    is exactly the case that used to collapse.
    """
    chain = fresh_chain()
    miner = tuple(tuple([11] * 128) for _ in range(4))
    chain.miner_key = miner

    rewards = []
    for _ in range(2):
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)
        rewards.append(chain.tip.height)

    held = [note for note in chain.outputs.values() if note.key == miner]
    assert len(held) == 2, (
        f"expected two reward notes, found {len(held)}; the second reward overwrote the first"
    )
    assert sum(note.value for note in held) == sum(
        C.emission(height) * 9 // 10 for height in rewards
    )


def test_the_ledger_still_balances_after_identical_rewards():
    chain = fresh_chain()
    chain.miner_key = tuple(tuple([13] * 128) for _ in range(4))
    for _ in range(3):
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)

    report = chain.total_supply()
    assert report["consistent"] is True
    chain.assert_conservation()
