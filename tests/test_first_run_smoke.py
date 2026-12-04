"""First-run smoke test: fresh data directory, real proof of work, real SMILE spend.

This is the product's slow end-to-end check, and it uses **no stubs**. It runs the
same objects a node runs:

``Chain`` -> ``Wallet`` -> the real tagged ring prover -> ``Chain.submit`` (which
runs the real verifier and the value binding) -> ``Chain.mine`` -> the real block
and ledger -> a wallet scan that sees the payment.

One first run is performed, in a fresh data directory, and every property is then
asserted in a **single test function**. That is deliberate: under the repository's
``-n auto`` xdist default, pytest distributes test *functions* across workers and
each worker runs a module-scoped fixture for the tests it received, so splitting
this file into ten tests would build ten real proofs. One test means the real
proof is produced exactly once, whatever ``-n`` is.

The run, in order:

1. a **fresh data directory** (``tmp_path``), in which the chain is persisted and
   re-loaded before the spend -- a first run that cannot read back what it wrote
   is not a first run;
2. the shipped **burned genesis** (``params.genesis_allocations``), not a
   premine: every coin in this test is mined;
3. real proof of work to **coinbase maturity**: ``COINBASE_MATURITY + 1`` empty
   blocks are mined, the first reward pays account 0 and the rest pay account 2,
   so account 0's key is re-admitted to the ring pool exactly when its reward is
   100 blocks deep. Timestamps advance by ``TARGET_INTERVAL`` so the LWMA target
   stays at ``GENESIS_TARGET``; mining them back-to-back on wall-clock time would
   correctly tighten the target to ``MIN_TARGET`` and make the test a CPU race;
4. one real **tagged ring signature over 1,024 members** (depth-2 SMILE, class
   row included), built by ``Wallet.build_spend`` and timed;
5. submission through ``Chain.submit``, whose acceptance *is* the real verifier's
   verdict (there is no stub ``verify`` installed), then a real block;
6. the recipient scans the chain and sees the note; the sender's change lands in
   the next account because a plain spend burns the source account's tag;
7. a **double spend** of the same note is refused by the tag, by name;
8. a **tampered proof** (one coefficient of the response commitment changed) is
   refused by the real verifier;
9. the ledger's accounting stays conserved.

Measured on the development machine (Python 3.12.10, reference prover, Windows,
2026-12-04). The same test was run under different load, which dominates the
timings: on a loaded box, 63-66 s for the 101 proof-of-work blocks, 133-172 s for
the tagged proof, 30-34 s for verify+admission, 24-32 s for the spend's block,
5 min 10 s - 5 min 39 s end to end; on a quiet box the whole test ran in
**2 min 10 s** (130 s). The Rust backend is the fast path (`gram doctor` reports
whether it is built); this test uses the default backend so the cryptography is
always real, and marked ``slow``.
"""

from __future__ import annotations

import dataclasses
import json
import random
import time

import pytest

from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import encoded_proof_bytes
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import prover, store
from radix_testnet import tagged as T
from radix_testnet.wallet import Wallet, address_of

pytestmark = pytest.mark.slow

PAYMENT_ATOMS = 100
FEE_ATOMS = 1
SEED = 20261204


@dataclasses.dataclass
class FirstRun:
    """Everything one real first run produced, for the assertions to check."""

    data_dir: object
    parameters: object
    chain: object
    miner: object
    recipient: object
    genesis_hash: str
    saved_anchor: bytes
    height_after_mining: int
    mature_reward_atoms: int
    immature_after_mining: int
    spend: object
    identifier: bytes
    recipient_balance: int
    sender_accounts: list
    change_atoms: int
    supply: dict
    proof_bytes: int
    timings: dict
    double_spend_refused: str
    tampered_refused: bool


def _perform_first_run(data_dir) -> FirstRun:
    timings: dict = {}
    started = time.perf_counter()
    parameters = P.parameters()

    # Real wallets, derived from fixed seeds so the test is deterministic apart
    # from ring decoy sampling and timings.
    miner = Wallet(seed=b"gram-first-run-miner-v1", parameters=parameters)
    recipient = Wallet(seed=b"gram-first-run-recipient-v1", parameters=parameters)

    # The shipped genesis: burned keys, so nothing here is spendable without mining.
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis(P.genesis_allocations(parameters))
    genesis_hash = chain.blocks[0].block_hash().hex()

    mining_started = time.perf_counter()
    for height in range(1, C.COINBASE_MATURITY + 2):
        # Block 1 pays account 0. Later blocks pay account 2: maturity is a
        # property of the KEY, so paying account 0 again would keep it frozen.
        chain.miner_key = (
            miner.accounts[0].public if height == 1 else miner.accounts[2].public
        )
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)
    timings["mine_101_blocks_s"] = round(time.perf_counter() - mining_started, 3)

    height_after_mining = chain.height
    miner.scan(chain)
    mature_reward, _treasury = C.block_reward(1, 0)
    immature_after_mining = len(chain.immature)

    # A first run must survive a restart: persist, then load the chain back.
    store.ensure_private_directory(data_dir)
    store.save_chain(chain, data_dir)
    assert (data_dir / store.STATE_FILE).is_file(), "the first run wrote no chain state"
    reloaded = store.load_chain(data_dir, parameters, prover.verify_tagged)
    assert reloaded is not None, "a chain that was just saved could not be loaded"
    saved_anchor = reloaded.anchor

    reloaded.miner_key = miner.accounts[3].public
    anchor_note_values = reloaded.note_values()

    # One real proof: wallet -> ring decoys -> SMILE tagged signature.
    miner.scan(reloaded)
    proving_started = time.perf_counter()
    spend, indices = miner.build_spend(
        reloaded,
        address_of(recipient.accounts[0].public),
        PAYMENT_ATOMS,
        FEE_ATOMS,
        random.Random(SEED),
    )
    timings["prove_s"] = round(time.perf_counter() - proving_started, 3)
    proof_bytes = len(spend.signatures[0].encode())

    # Submission runs the REAL verifier (value binding included) and admits the
    # transaction. No stub verifier is installed on this chain.
    verify_started = time.perf_counter()
    identifier = reloaded.submit(spend, indices)
    timings["verify_plus_admission_s"] = round(time.perf_counter() - verify_started, 3)

    mine_started = time.perf_counter()
    block = reloaded.mine()
    timings["mine_spend_block_s"] = round(time.perf_counter() - mine_started, 3)
    assert len(block.transactions) == 1

    recipient.scan(reloaded)
    recipient_balance = recipient.balance
    miner.scan(reloaded)
    sender_accounts = [account.balance for account in miner.accounts]
    change_atoms = mature_reward - PAYMENT_ATOMS - FEE_ATOMS

    # Negative 1: the same note again. The tag is already on chain.
    double_spend_refused = ""
    try:
        reloaded.submit(spend, indices)
    except C.ChainError as error:
        double_spend_refused = str(error)

    # Negative 2: a tampered proof must fail the REAL verifier.
    proof = spend.signatures[0]
    tampered_h = tuple(
        ((coefficient + 1) % SMILE.modulus) if position == 0 else coefficient
        for position, coefficient in enumerate(proof.h)
    )
    tampered_spend = dataclasses.replace(
        spend, signatures=(dataclasses.replace(proof, h=tampered_h),)
    )
    tampered_refused = not T.verify_tagged_spend(
        parameters, T.value_bound(tampered_spend, anchor_note_values)
    )

    supply = reloaded.total_supply()
    timings["total_s"] = round(time.perf_counter() - started, 3)
    return FirstRun(
        data_dir=data_dir,
        parameters=parameters,
        chain=reloaded,
        miner=miner,
        recipient=recipient,
        genesis_hash=genesis_hash,
        saved_anchor=saved_anchor,
        height_after_mining=height_after_mining,
        mature_reward_atoms=mature_reward,
        immature_after_mining=immature_after_mining,
        spend=spend,
        identifier=identifier,
        recipient_balance=recipient_balance,
        sender_accounts=sender_accounts,
        change_atoms=change_atoms,
        supply=supply,
        proof_bytes=proof_bytes,
        timings=timings,
        double_spend_refused=double_spend_refused,
        tampered_refused=tampered_refused,
    )


def test_first_run_real_spend_smoke(tmp_path):
    """One real first run: genesis -> PoW -> maturity -> real spend -> real refusals."""
    run = _perform_first_run(tmp_path)

    # --- 1. genesis and proof of work --------------------------------------
    assert run.chain.height == run.height_after_mining + 1 == 102
    record = P.genesis_record(run.parameters)
    assert run.genesis_hash == record["genesis_block_hash"]
    assert run.height_after_mining == C.COINBASE_MATURITY + 1

    # --- 2. coinbase maturity ----------------------------------------------
    assert run.mature_reward_atoms == C.block_reward(1, 0)[0]
    assert run.immature_after_mining == C.COINBASE_MATURITY
    immature_keys = {
        note.key
        for identifier, note in run.chain.outputs.items()
        if identifier in run.chain.immature
    }
    assert run.miner.accounts[2].public in immature_keys
    assert run.miner.accounts[2].public not in run.chain.pool, (
        "a key with an immature reward must not be ring-eligible"
    )
    # The matured reward was spendable before the spend; the change proves it.
    assert run.change_atoms == run.mature_reward_atoms - PAYMENT_ATOMS - FEE_ATOMS

    # --- 3. the fresh data directory round-trips ---------------------------
    reloaded = store.load_chain(run.data_dir, run.parameters, prover.verify_tagged)
    assert reloaded is not None
    assert reloaded.height == run.height_after_mining
    assert reloaded.anchor == run.saved_anchor

    # --- 4. one real tagged proof of the chain's own size ------------------
    assert run.proof_bytes == encoded_proof_bytes(run.parameters), (
        "the encoded proof does not have the size the chain prices a transaction input at"
    )
    assert run.proof_bytes > 10_000
    assert len(run.spend.rings) == 1 and len(run.spend.rings[0]) == C.DECOYS
    assert run.spend.fee == FEE_ATOMS
    assert sum(run.spend.input_values) == run.mature_reward_atoms
    assert run.spend.balanced

    # --- 5. the real verifier accepted it and it settled -------------------
    assert run.identifier not in run.chain.mempool, "the spend is still pending"
    assert run.recipient_balance == PAYMENT_ATOMS
    assert run.recipient.accounts[0].balance == PAYMENT_ATOMS

    # --- 6. payment and change balances ------------------------------------
    assert run.sender_accounts[0] == 0, "a spent note must not remain spendable"
    assert run.sender_accounts[1] == run.change_atoms
    assert run.sender_accounts[2] == 100 * run.mature_reward_atoms, (
        "the 100 immature mining rewards should still be visible to the wallet"
    )

    # --- 7. double spend refused by the tag --------------------------------
    assert run.double_spend_refused, "a second spend of the same note was NOT refused"
    assert "double spend" in run.double_spend_refused
    assert run.chain.mempool == {}

    # --- 8. tampered proof refused by the real verifier --------------------
    assert run.tampered_refused, "a proof with one changed coefficient verified"

    # --- 9. the ledger stays conserved -------------------------------------
    assert run.supply["consistent"] is True
    assert run.supply["minted"] > 0
    assert run.supply["spent"] == run.mature_reward_atoms
    assert run.supply["genesis"] == sum(
        value for _key, value in P.genesis_allocations(run.parameters)
    )

    # Evidence for the docs: measured, not estimated.
    print("first-run timings (seconds):", json.dumps(run.timings, sort_keys=True))
