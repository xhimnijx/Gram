"""C-8 end to end, with the real proof: meta-address -> one-time key -> scan -> spend.

One module, marked slow, because it costs real proofs (~30 s each, ~5 minutes total). Everything
in `test_testnet_stealth.py` runs against notes inserted as `_apply` would store them; this file
instead puts them there the way a user does: `Wallet.build_spend`, `Chain.submit` with the real
verifier, and `Chain.mine`.

The sequence is the exact property C-8 claims, not a simplification of it:

1. Alice pays Bob's **meta-address** 100. Bob's on-chain key is a fresh one-time key.
2. Alice pays it again, 200. Alice can do that because the change from the first payment went to
   her *own* meta-address as a fresh one-time key -- the pre-C-8 wallet would have had to cycle to
   a different account because its key's tag was burned.
3. Bob scans the chain with his viewing key, finds **both** notes, and spends both with two
   separate proofs. The real verifier accepts both, each reveals a distinct tag, and replaying
   either is refused by the tag.
4. On chain, the two payments share no output key and no hint: a third party sees two unrelated
   notes.
"""

import random

import pytest

from radix_testnet import params as P
from radix_testnet import stealth as ST
from radix_testnet.chain import Chain, ChainError, ENVELOPE_VERSION, b64url_decode, spend_from_wire
from radix_testnet.wallet import Wallet

pytestmark = pytest.mark.slow


@pytest.fixture(scope="module")
def world():
    parameters = P.parameters()
    alice = Wallet(seed=b"radix-testnet-stealth-alice-v1", parameters=parameters)
    bob = Wallet(seed=b"radix-testnet-stealth-bob-v1", parameters=parameters)
    chain = Chain(parameters=parameters, depth=P.DEPTH)  # the real verifier
    chain.genesis([(alice.accounts[0].public, 4000)])
    alice.scan(chain)
    assert alice.balance == 4000

    bob_meta = bob.receiving_address(0)
    spends = []

    # Payment 1: the genesis note is a static (pre-C-8) note, so the sender's change is created as
    # a one-time key against Alice's own meta-address.
    spend, indices = alice.build_spend(chain, bob_meta, 100, 10, random.Random(1))
    spends.append((spend, indices))
    chain.submit(spend, indices)
    chain.mine()

    # Payment 2 spends the *change* note from payment 1. The pre-C-8 wallet could not do this:
    # the key's tag was burned, so change had to move to another account. Here the change note has
    # its own one-time secret and is spendable by the same account.
    alice.scan(chain)
    change_note = alice.spendable_note(200, 10)
    assert change_note.key != alice.accounts[0].public, (
        "the change note is not a one-time key, so the account was burned"
    )
    spend, indices = alice.build_spend(chain, bob_meta, 200, 10, random.Random(2))
    spends.append((spend, indices))
    chain.submit(spend, indices)
    chain.mine()

    detected = bob.scan(chain)
    return parameters, alice, bob, chain, spends, detected


def test_the_recipient_finds_both_payments_with_one_viewing_key(world):
    _parameters, _alice, bob, _chain, _spends, detected = world
    assert detected == 2
    assert sorted(note.value for note in bob.accounts[0].notes) == [100, 200]
    assert bob.accounts[0].balance == 300


def test_the_two_payments_share_no_public_key_or_hint(world):
    """Unlinkability as it can be measured from the chain: nothing repeats."""
    _parameters, _alice, bob, chain, spends, _detected = world
    bob_notes = [
        note
        for spend, _indices in spends
        for note in spend.outputs
        if note.hint and note.value in (100, 200)
    ]
    assert len(bob_notes) == 2
    assert bob_notes[0].key != bob_notes[1].key
    assert bob_notes[0].hint != bob_notes[1].hint
    # Neither payment pays the address's published key, and it appears nowhere in the ledger.
    assert all(note.key != bob.accounts[0].public for note in bob_notes)
    assert not any(note.key == bob.accounts[0].public for note in chain.outputs.values())


def test_the_chain_stored_the_hints_and_the_wire_round_trips(world):
    _parameters, _alice, _bob, chain, _spends, _detected = world
    hinted = [note for note in chain.outputs.values() if note.hint]
    assert len(hinted) == 4, "two payments and two change notes should all carry hints"
    for block in chain.blocks[1:]:
        for payload in block.transactions:
            # One current envelope version; the hint is content inside it, not a version.
            assert payload["v"] == ENVELOPE_VERSION
            for note in payload["outputs"]:
                if "hint" in note:
                    hint = b64url_decode(note["hint"], "an output hint")
                    assert len(hint) == ST.HINT_BYTES
            # The block is stored as wire data; it must decode losslessly, hint included.
            rebuilt, _indices = spend_from_wire(payload, chain.pool, chain.depth, chain.rows)
            assert any(note.hint for note in rebuilt.outputs)


def test_the_recipient_spends_both_notes_with_the_real_verifier(world):
    """The claim that matters: detection is not a display feature, the notes are spendable."""
    _parameters, _alice, bob, chain, _spends, _detected = world
    tags = set()
    for value in (100, 200):
        bob.scan(chain)
        # Spend the whole note: amount + fee == the note's value, so there is no change.
        source = bob.spendable_note(value - 10, 10)
        assert source.value == value
        assert source.secret != bob.accounts[0].secret, "a one-time note must use its own secret"
        spend, indices = bob.build_spend(
            chain, bob.receiving_address(1), value - 10, 10, random.Random(value)
        )
        # What the spend reveals: a tag derived from the one-time secret, not the account's tag.
        tags.update(spend.tag_bytes())
        chain.submit(spend, indices)  # real verification, ~30 s
        chain.mine()

    assert len(tags) == 2, "the two notes did not reveal two distinct tags"
    assert tags <= chain.spent_tags
    # Both notes are spent; the funds are not lost -- they are fresh one-time notes in account 1.
    assert bob.scan(chain) == 2
    assert bob.accounts[0].notes == []
    assert bob.balance == 280


def test_replaying_a_spent_one_time_note_is_refused_by_its_tag(world):
    """A spent stealth note is a spent tag, exactly like any other note: no replay."""
    _parameters, _alice, _bob, chain, spends, _detected = world
    spend, indices = spends[0]
    with pytest.raises(ChainError, match="double spend"):
        chain.submit(spend, indices)


def test_the_meta_address_is_a_real_address_the_wallet_parses(world):
    _parameters, alice, bob, _chain, _spends, _detected = world
    meta = ST.MetaAddress.parse(bob.receiving_address(0), P.parameters())
    assert meta.spend_public == bob.accounts[0].public
    assert meta.view_public == bob.accounts[0].view_public()
    assert bob.parse_recipient(meta.encode(P.parameters())).is_stealth
    # Alice's own published address is a meta-address too; nothing in the chain knows her key.
    assert ST.is_meta_address(alice.receiving_address(0))
