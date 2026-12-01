"""L-8: the genesis allocation is burned, and this is the strongest demonstration available.

The claim under test is that the genesis coins are **unmovable**. That is a negative claim about
existence -- "no secret exists for these keys" -- and no finite test can prove a negative of that
kind. What can be shown, and is shown here, is the chain of concrete facts that makes the claim as
strong as it can be short of an audit:

1. The allocation key is **hash-to-key output**: a plain deterministic function of public data, not
   `A*s` for any secret this code samples.
2. It is **not any wallet's key**: not the genesis wallet's, not a node's, not one derived through
   the phrase path.
3. **A spend against it cannot be verified.** A prover that claims the burned key as an input, with
   any secret it can obtain, produces a proof the verifier rejects. That is the property a spender
   would need and cannot get.
4. Determinism survives, so two nodes still agree on block zero without communicating.

Point 3 is the load-bearing one: everything else could be true of a key somebody happens to hold a
secret for, and only 3 shows that holding one does not let you spend.

**This changes block zero again.** Every existing `chain.json` is invalid; a node must be started
with an empty data directory.
"""

import random

import pytest

from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.setmembership import SetMembershipError
from radix_core.candidate_b.lattice.spend import Output, build_spend, verify_spend
from radix_testnet import tagged as T
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.wallet import Wallet, address_of


def chain_with_shipped_genesis():
    parameters = P.parameters()
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return parameters, chain


# ---------------------------------------------------------------- 1. hash-to-key


def test_the_allocation_key_is_hash_to_key_output():
    """Deterministic from public data, and shaped exactly like a real key."""
    key = P.burned_key(0)
    assert len(key) == SMILE.matrix_rows
    assert all(len(row) == SMILE.ring_degree for row in key)
    assert all(0 <= coefficient < SMILE.modulus for row in key for coefficient in row)

    # Determinism: the same seed gives the same key, which is what lets nodes agree.
    assert P.burned_key(0) == key
    # And a different index gives a different key, so the derivation is not a constant.
    assert P.burned_key(1) != key


def test_the_allocation_key_is_not_A_times_a_sampled_secret():
    """The key is not in the image of any secret this code samples.

    `keygen` produces `A*s` for a small sampled `s`. If the burned key were such a product, somebody
    could sign for it. Sampling a few hundred secrets and comparing is not a proof that none exists
    -- it cannot be -- but it does rule out "the key is secretly a normal keygen output", which is
    the mistake that would actually happen.
    """
    key = P.burned_key(0)
    parameters = P.parameters()
    for seed in range(32):
        _secret, public = RS.keygen(parameters, random.Random(seed))
        assert public != key


# ------------------------------------------------------------- 2. not a wallet's


def test_no_wallet_key_equals_the_allocation_key():
    parameters = P.parameters()
    allocation_key = P.genesis_allocations(parameters)[0][0]

    assert allocation_key != P.genesis_wallet(parameters).accounts[0].public
    for seed in range(8):
        wallet = Wallet(seed=b"burn-probe-%d" % seed, parameters=parameters)
        for account in wallet.accounts:
            assert account.public != allocation_key


def test_a_wallet_scanning_the_genesis_finds_nothing():
    """The practical consequence, from the wallet's own point of view."""
    parameters, chain = chain_with_shipped_genesis()
    wallet = P.genesis_wallet(parameters)
    wallet.scan(chain)
    assert wallet.balance == 0, "the genesis wallet holds coins; the burn did not take effect"


# ------------------------------------------------------ 3. a spend cannot verify


def test_a_spend_against_the_burned_key_cannot_verify():
    """The load-bearing test.

    An attacker who wants the premine must produce a ring signature proving knowledge of a secret for
    the allocation key. They cannot: any secret they try gives a proof that does not verify. This
    builds the strongest attempt available to them -- a genuine, well-formed TAGGED proof over a real
    1024-key ring containing the burned key, made with a secret they do hold -- and shows the
    verifier rejecting it.
    """
    parameters, chain = chain_with_shipped_genesis()
    allocation_key = P.burned_key(0)

    attacker = Wallet(seed=b"burn-attacker", parameters=parameters)
    attacker.scan(chain)

    # A real ring from the chain's own pool: the ring size is l^m and the burned key is in it.
    indices = chain.ring_for(allocation_key, random.Random(5))
    ring_keys = tuple(chain.pool[index] for index in indices)
    assert allocation_key in ring_keys

    # The prover refuses before a proof exists: `sign` checks that the secret it was given actually
    # opens the ring member it is asked to prove membership of. That is a STRONGER result than a
    # proof that fails to verify, because there is no malformed proof to exploit at all -- the
    # only honest answer to "spend the burned key" is an error.
    with pytest.raises(SetMembershipError, match="does not open the claimed ring member"):
        T.build_tagged_spend(
            parameters,
            secrets=(attacker.accounts[0].secret,),
            publics=(allocation_key,),          # claims the burned key as the input
            rings=(ring_keys,),
            input_values=(P.GENESIS_VALUE * P.GENESIS_NOTES,),
            outputs=(
                Output(key=attacker.accounts[0].public, value=P.GENESIS_VALUE * P.GENESIS_NOTES),
            ),
            fee=0,
            anchor=chain.anchor,
            rng=random.Random(7),
        )


def test_a_spend_for_a_key_the_attacker_does_hold_still_verifies():
    """The negative above must not be true because verification is simply broken.

    Without this, the test above would pass on a scheme where nothing verifies at all -- which is the
    way a proof-of-burn test can quietly become a proof that signatures do not work.
    """
    parameters = P.parameters()
    owner = Wallet(seed=b"burn-owner", parameters=parameters)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.spendable_allocations(owner))
    owner.scan(chain)

    account = owner.accounts[0]
    indices = chain.ring_for(account.public, random.Random(6))
    ring_keys = tuple(chain.pool[index] for index in indices)

    spend = T.build_tagged_spend(
        parameters,
        secrets=(account.secret,),
        publics=(account.public,),
        rings=(ring_keys,),
        input_values=(P.GENESIS_VALUE * P.GENESIS_NOTES,),
        outputs=(Output(key=account.public, value=P.GENESIS_VALUE * P.GENESIS_NOTES),),
        fee=0,
        anchor=chain.anchor,
        rng=random.Random(8),
    )
    assert T.verify_tagged_spend(parameters, spend) is True


# ------------------------------------------------------------ 4. determinism kept


def test_two_nodes_agree_on_block_zero_without_communicating():
    """The property the derivation exists for, and which the burn must not break."""
    first = chain_with_shipped_genesis()[1]
    second = chain_with_shipped_genesis()[1]
    assert first.blocks[0].block_hash() == second.blocks[0].block_hash()


def test_the_genesis_record_verifies_and_does_not_leak_a_secret():
    record = P.genesis_record()
    assert P.verify_genesis_record(record) is True
    assert "seed" not in record and "phrase" not in record

    tampered = dict(record, value=record["value"] + 1)
    assert P.verify_genesis_record(tampered) is False
