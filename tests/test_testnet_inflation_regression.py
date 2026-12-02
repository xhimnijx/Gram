"""S-01 inverted by P0-1: the inflation forgery is rejected, and why.

Until P0-1 this module asserted the opposite. An independent review demonstrated that a spend
claiming a 1,000,000,000-atom input against a 4,000-atom genesis was built by the real prover,
accepted by the real verifier, admitted by `Chain.submit`, and mined into a block. The unit of
currency could be minted by anyone who could add.

The defect was not a coding slip: `input_values` were bound into the signed message, so the
prover signed the lie *honestly*. Nothing in the system had a notion of which note the values
came from. P0-1 gives the verifier one: the spend proof is checked against a **value-adjusted
ring statement** derived from the anchor state (`radix_core.candidate_b.lattice.value_binding`).
A ring member holding a note of the declared value is unchanged; every other member is shifted
by `-g*V`, so it has no openable short preimage for that value. Only a note that really holds
the declared value can be opened, so the declared value is proven rather than re-read.

What this file pins now, under **both proof backends**:

1. `test_the_forgery_is_rejected_by_the_real_verifier` -- the identical attack as before: the
   pre-P0-1 construction (no value classes supplied to the builder) makes the real prover sign
   the lie, and the real verifier refuses it once the chain derives the adjusted statement.
2. `test_the_prover_refuses_a_forgery_it_is_told_the_ledger_about` -- the stronger form when the
   builder is given the ledger's value classes: the proof is never created at all, because the
   prover checks that its secret opens the value-adjusted member.
3. `test_the_recipient_ends_up_no_richer_than_the_chain_minted` -- the consequence, stated
   numerically, so a regression is unmistakable.
4. `test_an_honest_spend_still_verifies_under_the_same_backend` -- the negative controls above
   must not pass because verification is simply broken.

The cryptography is real in every test: real proofs, the real verifier, no stubs. Marked `slow`
because one proof costs tens of seconds in Python (about a second with the Rust backend).
"""

import random

import pytest

from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import params as P
from radix_testnet import prover, rust_backend
from radix_testnet import tagged as T
from radix_testnet.chain import Chain, ChainError
from radix_testnet.wallet import Wallet, address_of, parse_address

pytestmark = pytest.mark.slow

GENESIS_ATOMS = 4000
FORGED_INPUT = 1_000_000_000
RECIPIENT_ATOMS = 999_999_990
FEE = 10


@pytest.fixture(scope="module", params=["python", "rust"])
def backend(request):
    """Run this module twice: the reference prover/verifier and the Rust port."""
    name = request.param
    if name == "rust":
        if not rust_backend.available():
            reason = rust_backend.stale()
            pytest.skip(f"the Rust backend is not built{': ' + reason if reason else ''}")
    original = prover.BACKEND
    assert prover.set_backend(name).value == name
    try:
        yield name
    finally:
        prover.set_backend(original.value)


@pytest.fixture(scope="module")
def forged_world(backend):
    """A genesis-sized wallet, and the historical forgery: a 10^9 claim on a 4,000-atom note.

    The spend is built WITHOUT the ledger's value classes -- exactly the pre-P0-1 construction,
    and exactly what a third-party wallet that has not been updated still does. The real prover
    therefore signs the lie, and the test below is about the verifier refusing it.
    """
    parameters = P.parameters()
    faucet = Wallet(seed=P.faucet_seed(), parameters=parameters)
    recipient = Wallet(seed=b"radix-testnet-forgery-recipient", parameters=parameters)
    chain = Chain(parameters=parameters, depth=P.DEPTH)  # the real verifier
    chain.genesis([(faucet.accounts[0].public, GENESIS_ATOMS)])
    faucet.scan(chain)
    assert faucet.balance == GENESIS_ATOMS, "the fixture must start poor"

    source = faucet.accounts[0]
    generator = random.Random(2026)
    # One ring's indices per input: the shape `submit` expects.
    indices = (tuple(chain.ring_for(source.public, generator)),)
    ring_keys = tuple(chain.pool[index] for index in indices[0])

    spend = T.build_tagged_spend(
        parameters,
        secrets=(source.secret,),
        publics=(source.public,),
        rings=(ring_keys,),
        # The forgery: the note is worth 4,000, the claim is 1,000,000,000.
        input_values=(FORGED_INPUT,),
        outputs=(
            Output(
                key=parse_address(address_of(recipient.accounts[0].public)),
                value=RECIPIENT_ATOMS,
            ),
        ),
        fee=FEE,
        anchor=chain.anchor,
        rng=random.Random(7),
    )
    return parameters, chain, spend, indices, recipient, faucet


def test_the_forgery_is_rejected_by_the_real_verifier(forged_world):
    """The inversion of S-01: this spend used to be accepted and mined.

    The proof is genuine -- a real prover signed the real message -- but the chain verifies it
    against the value-adjusted ring statement, and the spender's note does not hold 10^9 atoms,
    so its member has no openable preimage at that value. The refusal is the verifier's, not a
    ledger bookkeeping check that could have been fooled by a balanced lie.
    """
    _parameters, chain, spend, indices, _recipient, _faucet = forged_world

    # The lie is still internally balanced, which is what made the old defence useless.
    assert sum(spend.input_values) == sum(note.value for note in spend.outputs) + spend.fee
    assert spend.input_values[0] > GENESIS_ATOMS * 1000

    height_before = chain.height
    with pytest.raises(ChainError, match="the ring signature does not verify"):
        chain.submit(spend, indices)  # REFUSED, by the real verifier
    assert chain.mempool == {}, "a refused transaction entered the mempool"
    assert chain.height == height_before
    assert chain.spent_tags == set()

    # Nothing about the refusal depends on the proof decoding: the verifier's own verdict is
    # False against the statement the chain derives, which is the strongest statement a test can
    # make about a rejection path.
    bound = T.value_bound(spend, chain.note_values())
    assert prover.verify_tagged(chain.parameters, bound) is False


def test_the_prover_refuses_a_forgery_it_is_told_the_ledger_about(forged_world):
    """The stronger form: given the anchor state's value classes, the proof is never produced.

    `build_tagged_spend` derives the adjusted ring first, so the secret no longer opens the
    member it is asked to prove. Both backends raise from inside the prover (the Python
    reference and the Rust port implement the same pre-flight check), which means a wallet that
    tries this cannot even reach the network.
    """
    parameters, chain, _spend, _indices, recipient, faucet = forged_world
    source = faucet.accounts[0]
    generator = random.Random(2027)
    indices = (tuple(chain.ring_for(source.public, generator)),)
    ring_keys = tuple(chain.pool[index] for index in indices[0])

    with pytest.raises((S.SetMembershipError, rust_backend.RustProverError), match="does not open"):
        T.build_tagged_spend(
            parameters,
            secrets=(source.secret,),
            publics=(source.public,),
            rings=(ring_keys,),
            input_values=(FORGED_INPUT,),
            outputs=(
                Output(
                    key=parse_address(address_of(recipient.accounts[0].public)),
                    value=RECIPIENT_ATOMS,
                ),
            ),
            fee=FEE,
            anchor=chain.anchor,
            rng=random.Random(8),
            # The honest wallet passes this; the attack is asked to prove 10^9 for a 4,000 note.
            note_values=chain.note_values(),
        )


def test_the_recipient_ends_up_no_richer_than_the_chain_minted(forged_world):
    """The consequence, stated numerically so a regression is unmistakable."""
    _parameters, chain, spend, indices, recipient, _faucet = forged_world
    genesis_minted = chain.minted

    with pytest.raises(ChainError):
        chain.submit(spend, indices)

    recipient.scan(chain)
    assert recipient.balance == 0, "a refused forgery credited the recipient"
    assert chain.minted == genesis_minted, "a refused forgery minted coins"
    assert chain.created_atoms == GENESIS_ATOMS
    assert chain.total_supply()["consistent"] is True


def test_an_honest_spend_still_verifies_under_the_same_backend(forged_world):
    """The control: the refusals above must not be because nothing verifies.

    An ordinary wallet spend -- same chain, same backend, same ring construction -- is built
    with the ledger's value classes, accepted by the real verifier, mined, and seen by the
    recipient. Without this, a scheme where every proof fails would pass the tests above.
    """
    _parameters, chain, _spend, _indices, recipient, faucet = forged_world
    spend, indices = faucet.build_spend(
        chain, address_of(recipient.accounts[0].public), 100, FEE, random.Random(11)
    )
    assert spend.proof_rings is not None, "the wallet did not bind the input value to the note"

    identifier = chain.submit(spend, indices)
    assert identifier is not None
    block = chain.mine(timestamp=chain.tip.timestamp + 120, allow_empty=False)
    assert block.transactions, "the honest spend must be in the mined block"
    recipient.scan(chain)
    assert recipient.balance == 100
