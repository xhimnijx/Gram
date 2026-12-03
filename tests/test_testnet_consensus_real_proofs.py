"""T-1: node consensus exercised against REAL proofs and an adversarial peer.

**The gap this file closes.** Most node/chain modules stub the verifier -- `node.chain.verify =
lambda parameters, spend: True` -- and many also replace the signature codec. That is a fair trade
for testing routing, persistence or relaying, but it means a node whose consensus path never
consults a real proof would pass them. The modules that *do* use real cryptography
(`test_testnet_end_to_end.py`, `test_testnet_inflation_regression.py`,
`test_testnet_multi_input.py`, `test_testnet_ring_key_references.py`) exercise `Chain.submit` and
`Chain.mine` directly; none of them drives a **peer's block through the node's real transport**.
`test_testnet_peer_block_verification.py` builds a real spend but replaces the verifier with
`lambda *a, **k: False`, so it proves the flag is consulted, not that the proof is checked.
`tests/test_testnet_adoption.py` says outright that "a block carrying a bad proof is refused ...
needs a real transaction" and leaves it to `_check_spend`. This module supplies that missing layer.

**What is exercised.** For every attack below, the attacker's block is a *real* block: real proof
material (generated once by the selected backend), a real wire envelope, a re-mined nonce, and a
state root computed the way `Chain.mine` computes one. It is pushed to an honest node over the
actual authenticated p2p transport (`p2p.Server` + `p2p.Peer`), and the test asserts:

1. the node REFUSES it, naming the rule that refused it;
2. the node's chain fingerprint is unchanged -- nothing was adopted;
3. the node keeps serving (`hello` still answers with the unchanged tip);
4. the **honest version of the same block is ACCEPTED** by the same node over the same transport
   afterwards. Without (4), a refusal cannot be told apart from "nothing works".

Three of the five negatives are refused by the real verifier (a tampered message, a genuine proof
over a forged input value, a substituted decoy); the duplicate-tag and wrong-anchor negatives are
refused by rules that run *before* the verifier, but the transaction they carry is still a real
one, so a node that reached the verifier for those would be refusing for a different reason and the
`match=` assertion would catch it.

**Adoption.** `test_a_peer_chain_carrying_a_forged_spend_is_not_adopted` runs the same forgery at
the *sync* level: an adversarial peer serves a complete, header-valid, work-heavier chain whose only
defect is the forged spend inside its tip block. `Node.sync_from` must refuse to adopt it, leave
this node's ledger untouched, keep serving, and then adopt the honest chain through the same path.

**Why the tests are `slow`.** A real tagged proof is required, and verifying one is the expensive
half (measured on the reference machine: ~0.6 s to prove and ~0.4 s to verify with the Rust backend;
~40 s to prove and ~12 s to verify with the Python reference backend). The proof is generated ONCE in
the module-scoped `world` fixture and shared by every test. The backend is Rust when it is built and
current (`rust_backend.available()`), otherwise the Python reference implementation: the scheduled
CI job that runs `-m slow` does not build Rust, and a module that skipped there would be a job that
passes without testing anything. This is the same fallback pattern
`test_testnet_inflation_regression.py` uses, except it never skips.

**Difficulty is regtest-easy here, deliberately.** `Block.meets_power()` is evaluated before any
transaction rule, and at the real `GENESIS_TARGET` every mutated block would pay ~2^14 nonces, each
re-hashing a 57 KB transaction root -- measured 11.5 s per block at this revision, which would put
~70 s of pure hashing in front of five attacks that are about proofs. The fixture sets
`chain.GENESIS_TARGET` to `chain.MAX_TARGET` for the module (the same seam `tests/test_chaos.py`
uses for its deep-reorg chain). Only the target *value* is easy; target equality, proof of work,
links, height, timestamps, state roots, tags, anchors and proofs are all still enforced. Difficulty
itself is covered by `test_testnet_difficulty*.py` and the byzantine-peer tests in
`tests/test_chaos.py`.

**Genesis allocation.** The shipped genesis is burned (docs/GENESIS.md), so no wallet can spend
from it and no real spend can exist on it. The fixture funds a real wallet explicitly with
`P.spendable_allocations`, exactly as `tests/support.py::fund_node` does for the fast node tests.
The adoption test patches `params.genesis_allocations` so that the protocol-derived allocation
`sync_from` rebuilds from is the same funded allocation both nodes were built on; nothing else
about the adoption rules is substituted.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import json
import pathlib
import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import p2p
from radix_testnet import params as P
from radix_testnet import prover, rust_backend
from radix_testnet.chain import TARGET_INTERVAL, Block, Chain
from radix_testnet.node import Node
from radix_testnet.tagged import build_tagged_spend, value_bound
from radix_testnet.wallet import Wallet, address_of

pytestmark = pytest.mark.slow

#: The miner whose key receives the honest and adversarial blocks' rewards. Deterministic, and a
#: well-formed key of the right shape; the coinbase is an address, not a signature.
MINER = tuple(tuple([5] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))

GENESIS_ATOMS = 4_000
PAYMENT = 100
FEE = 10
#: PLAN P0-1's historical forgery: a 10^9-atom claim against a 4,000-atom note.
FORGED_INPUT = 1_000_000_000


# --------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def real_backend():
    """A REAL proof backend for the whole module; Rust when usable, else the Python reference.

    This returns the backend name rather than skipping when Rust is absent so the module still runs
    in CI's scheduled slow job, where `proof_rust` is not built. It restores the process-wide
    backend when the module finishes, so a worker that runs another module afterwards is unaffected.
    """
    original = prover.BACKEND
    name = "rust" if rust_backend.available() else "python"
    prover.set_backend(name)
    try:
        yield name
    finally:
        prover.set_backend(original.value)


@pytest.fixture(scope="module")
def regtest_difficulty(real_backend):
    """Mine at `MAX_TARGET` for this module only; see the module docstring for why.

    `real_backend` is requested so the backend and the difficulty seam are both installed before
    the world fixture builds its chains; ordering between two module-scoped fixtures is not
    something a test should have to guess at.
    """
    patch = pytest.MonkeyPatch()
    patch.setattr(C, "GENESIS_TARGET", C.MAX_TARGET)
    try:
        yield C.MAX_TARGET
    finally:
        patch.undo()


class World:
    """The real proof material every test shares.

    ``honest_block`` and ``forged_block`` build on the same genesis, so either can be pushed to a
    fresh height-0 node. Mutations are derived from ``honest_payload`` in the tests themselves.
    """

    def __init__(self, *, parameters, allocations, wallet, recipient, chain,
                 honest_spend, honest_payload, honest_block, forged_spend, forged_payload,
                 forged_block, backend):
        self.parameters = parameters
        self.allocations = allocations
        self.wallet = wallet
        self.recipient = recipient
        self.chain = chain
        self.honest_spend = honest_spend
        self.honest_payload = honest_payload
        self.honest_block = honest_block
        self.forged_spend = forged_spend
        self.forged_payload = forged_payload
        self.forged_block = forged_block
        self.backend = backend


def _encoded_key(key) -> bytes:
    return b"".join(ring.encode(poly, SMILE) for poly in key)


def _mine_block(chain, transactions, *, state_root=None):
    """A successor of ``chain`` carrying ``transactions``, with a real nonce.

    The state root is computed exactly as `Chain.mine` does -- apply on a snapshot, read the root,
    roll back -- so a block that is accepted here differs from an honestly mined one only in what
    the caller deliberately changed. ``state_root`` overrides it for blocks that are invalid by
    construction (the duplicate-tag block: `_apply` refuses to even prospectively apply it), where
    the header commitment is never reached anyway.
    """
    block = Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=tuple(transactions),
        nonce=0,
        timestamp=chain.tip.timestamp + TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=_encoded_key(MINER),
        state_root=b"",
    )
    if state_root is None:
        block = chain._with_prospective_state_root(block)
    else:
        block = dataclasses.replace(block, state_root=state_root)
    while not block.meets_power():
        block = dataclasses.replace(block, nonce=block.nonce + 1)
        if block.nonce > 1 << 32:  # pragma: no cover - the fixture's target is the easiest one
            raise AssertionError("could not mine the test block")
    return block


@pytest.fixture(scope="module")
def world(real_backend, regtest_difficulty):
    """A funded genesis, one honest real spend, one genuine proof of the P0-1 forgery.

    Two proofs are generated in total and reused by every test. The second is not a luxury: the
    P0-1 attack is only tested honestly if the prover *really signed the lie* (the pre-P0-1
    construction, `note_values` omitted), because a mere edit of signed bytes fails for the wrong
    reason. See `test_a_block_that_forges_its_input_value_is_refused`.
    """
    parameters = P.parameters()
    wallet = Wallet(seed=b"radix-t1-consensus-real-wallet", parameters=parameters)
    recipient = Wallet(seed=b"radix-t1-consensus-real-recipient", parameters=parameters)
    allocations = P.spendable_allocations(wallet, GENESIS_ATOMS)

    # `Chain` with no `verify` argument uses `prover.verify_tagged`, the node's real seam.
    chain = Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis(allocations)
    wallet.scan(chain)

    # The honest spend, built by the shipped wallet: value classes supplied, so the proof binds
    # the note's real value (PLAN P0-1).
    honest_spend, honest_indices = wallet.build_spend(
        chain, address_of(recipient.accounts[0].public), PAYMENT, FEE, random.Random(11)
    )
    honest_payload = C.spend_to_wire(honest_spend, honest_indices)
    honest_block = _mine_block(chain, [honest_payload])

    # The P0-1 forgery, built the pre-P0-1 way: `note_values` omitted, so the real prover signs
    # the raw ring statement for 10^9 atoms against a note worth 4,000. What must refuse it is the
    # chain's value-bound verifier, not the prover and not the message.
    source = wallet.accounts[0]
    forged_indices = (tuple(chain.ring_for(source.public, random.Random(5))),)
    forged_rings = (tuple(chain.pool[position] for position in forged_indices[0]),)
    forged_spend = build_tagged_spend(
        parameters,
        secrets=(source.secret,),
        publics=(source.public,),
        rings=forged_rings,
        input_values=(FORGED_INPUT,),
        outputs=(
            Output(key=recipient.accounts[0].public, value=FORGED_INPUT - FEE),
        ),
        fee=FEE,
        anchor=chain.anchor,
        rng=random.Random(7),
        # No `note_values`: this is the historical construction, which is why the proof below is
        # a genuine signature over a forgery rather than a corrupted one.
    )
    forged_payload = C.spend_to_wire(forged_spend, forged_indices)
    forged_block = _mine_block(chain, [forged_payload])

    return World(
        parameters=parameters,
        allocations=allocations,
        wallet=wallet,
        recipient=recipient,
        chain=chain,
        honest_spend=honest_spend,
        honest_payload=honest_payload,
        honest_block=honest_block,
        forged_spend=forged_spend,
        forged_payload=forged_payload,
        forged_block=forged_block,
        backend=real_backend,
    )


# --------------------------------------------------------------------------- harness


def fresh_node(world, data_dir):
    """An honest node on the world's genesis allocation, with the real verifier.

    `persist=False` keeps the node a chain plus a p2p identity: no keystore, no state file, no
    writes. The wallet is a copy because `scan` mutates it, and it is the same wallet the spends
    were built from so the node's own accounting can be inspected if a test needs it.
    """
    chain = C.Chain(parameters=world.parameters, depth=P.DEPTH)
    chain.genesis(world.allocations)
    node = Node(
        chain=chain,
        faucet=copy.deepcopy(world.wallet),
        data_dir=pathlib.Path(data_dir),
        persist=False,
        peers=[],
    )
    # T-1's premise: a consensus test must not have replaced the verifier. `Chain.__post_init__`
    # installs `prover.verify_tagged`; if a future edit stubs it, this fails loudly.
    assert node.chain.verify is prover.verify_tagged, (
        "this consensus module must run the node's real verifier, not a test double"
    )
    return node


@contextlib.contextmanager
def serving(node):
    """Run a real authenticated p2p listener for ``node`` and yield its address."""
    server = p2p.Server(node, host="127.0.0.1", port=0)
    try:
        yield f"127.0.0.1:{server.start()}"
    finally:
        server.stop()


def push_block(address, block):
    """Deliver one block exactly as a peer does: over the real transport, as a block message."""
    return p2p.Peer.parse(address).call({"type": "block", "block": block.to_wire()})


def chain_fingerprint(node):
    """Everything a refused peer message must leave unchanged, as one comparable value."""
    chain = node.chain
    return {
        "height": chain.height,
        "tip": chain.tip.block_hash().hex(),
        "state_root": chain.state_root().hex(),
        "outputs": tuple(sorted(identifier.hex() for identifier in chain.outputs)),
        "spent_tags": tuple(sorted(tag.hex() for tag in chain.spent_tags)),
        "supply": json.dumps(chain.total_supply(), sort_keys=True),
        "mempool": len(chain.mempool),
    }


def refuse_then_accept(world, node, address, bad_block, *, match):
    """T-1's negative-plus-positive-control pattern, in one place.

    Assert the bad block is refused with ``match``, the fingerprint is unchanged and the node still
    serves; then assert the HONEST version of the same block is accepted by the same node over the
    same transport. The control is what makes the refusal meaningful.
    """
    before = chain_fingerprint(node)
    with pytest.raises(p2p.PeerError, match=match) as caught:
        push_block(address, bad_block)

    assert chain_fingerprint(node) == before, "a refused block changed the node's chain"
    # The node still answers a peer after refusing a byzantine one.
    hello = p2p.Peer.parse(address).call({"type": "hello"})
    assert hello["height"] == before["height"]
    assert hello["tip"] == before["tip"]

    # POSITIVE CONTROL: the honest block, same node, same transport, same path.
    accepted = push_block(address, world.honest_block)
    assert accepted.get("type") == "ok", accepted
    assert node.chain.height == before["height"] + 1
    assert node.chain.tip.block_hash() == world.honest_block.block_hash()
    return caught


# ------------------------------------------------------------------- the honest control


def test_the_honest_real_spend_is_accepted_over_the_real_transport(world, tmp_path):
    """The positive control for every refusal below: this node, this transport, this proof.

    A funded node at height 0 receives the honest block a peer would send: a real tagged proof
    over 1,024 ring members, the real v5 envelope, a re-mined nonce and the state root of the
    ledger it produces. It must be accepted, applied and served back. If this test fails, every
    refusal below is meaningless.
    """
    node = fresh_node(world, tmp_path)
    with serving(node) as address:
        reply = push_block(address, world.honest_block)
        assert reply.get("type") == "ok", reply
        assert node.chain.height == 1
        assert node.chain.tip.block_hash() == world.honest_block.block_hash()
        assert node.chain.spent_tags == set(world.honest_spend.tag_bytes()), (
            "the accepted block did not mark its tag as spent"
        )
        # The node keeps serving the chain it just adopted.
        hello = p2p.Peer.parse(address).call({"type": "hello"})
        assert hello["height"] == 1
        assert hello["tip"] == world.honest_block.block_hash().hex()


# ---------------------------------------------------------------- attack 1: bad proof


def _with_output_message_tampered(payload):
    """The honest envelope with the transaction's signed MESSAGE changed, proof untouched.

    Moving one atom from the payment to the change keeps the balance, the tag set, the anchor, the
    ring and the fee; only the bytes the proof signs differ. A verifier that did not bind the
    message would accept it.
    """
    tampered = copy.deepcopy(payload)
    assert len(tampered["outputs"]) >= 2
    tampered["outputs"][0]["value"] -= 1
    tampered["outputs"][1]["value"] += 1
    assert tampered["outputs"] != payload["outputs"]
    return tampered


def test_a_block_with_a_bad_proof_is_refused_not_adopted(world, tmp_path):
    """A real block whose proof does not cover its message: refused by the REAL verifier."""
    node = fresh_node(world, tmp_path)
    bad_block = _mine_block(world.chain, [_with_output_message_tampered(world.honest_payload)])
    with serving(node) as address:
        caught = refuse_then_accept(
            world, node, address, bad_block, match="the ring signature does not verify"
        )
    assert "does not verify" in str(caught.value)


# ------------------------------------------------------- attack 2: forged input value


def test_a_block_that_forges_its_input_value_is_refused(world, tmp_path):
    """PLAN P0-1b, at the node and block level: a GENUINE proof over a forged value.

    The forged spend declares 10^9 atoms against a 4,000-atom note, and its proof was produced by the
    real prover over the attacker's OWN statement: every member stamped 0, so their key looks
    openable at that value. It is internally balanced, its tag is fresh and its anchor is right, so no
    bookkeeping check can catch it -- the only thing that can is the chain deriving the class
    components from the ledger, which differ from the ones the proof opens.
    """
    node = fresh_node(world, tmp_path)

    # The forgery is genuine, not a corrupted blob: the real backend accepts the proof against the
    # attacker's own statement, and the chain derives different class components, so that same proof
    # cannot apply there.
    assert prover.verify_tagged(world.parameters, world.forged_spend) is True, (
        "the fixture failed to produce a genuine proof over the forgery; this test would then be "
        "about a bad signature, not about value binding"
    )
    assert world.forged_spend.balanced
    bound = value_bound(world.forged_spend, world.chain.note_values())
    assert bound.rings == world.forged_spend.rings, (
        "P0-1b rewrites the statement, not the ring: the references must be untouched"
    )
    assert bound.class_bits != world.forged_spend.class_bits, (
        "the chain derived the same class components the attacker's proof opens; the value filter "
        "is not in effect"
    )

    with serving(node) as address:
        refuse_then_accept(
            world, node, address, world.forged_block,
            match="the ring signature does not verify",
        )


# ------------------------------------------------------ attack 3: substituted decoy


def _with_spender_substituted(payload, world):
    """The honest envelope with the spender's key reference replaced by another pool key.

    Every ring member the node resolves is a real pool key, so membership, distinctness and the
    ring length all still pass; the only thing wrong is that the sequence of keys the proof binds
    is not the sequence the transaction names. This is the substitution a proof must detect.
    """
    from radix_testnet.chain import b64url_encode, ring_key_reference

    # `ring_for` samples the spender plus 1,023 of the 1,024 decoys, so exactly one decoy is
    # outside the ring; substituting the spender with it keeps the ring distinct.
    outside = next(key for key in world.chain.pool if key not in world.honest_spend.rings[0])
    substituted = copy.deepcopy(payload)
    spender_position = world.honest_spend.rings[0].index(world.wallet.accounts[0].public)
    substituted["ring_key_hashes"][0][spender_position] = b64url_encode(
        ring_key_reference(outside)
    )
    assert substituted["ring_key_hashes"] != payload["ring_key_hashes"]
    return substituted


def test_a_block_that_substitutes_a_decoy_is_refused(world, tmp_path):
    """PLAN S-4 at the node: the proof binds the KEYS, so renaming one member must fail."""
    node = fresh_node(world, tmp_path)
    bad_block = _mine_block(world.chain, [_with_spender_substituted(world.honest_payload, world)])
    with serving(node) as address:
        refuse_then_accept(
            world, node, address, bad_block, match="the ring signature does not verify"
        )


# ------------------------------------------------------------ attack 4: duplicate tag


def _with_duplicate_tag(payload):
    """A second transaction carrying the same double-spend tag but a different transaction id.

    The fee goes up by one atom and the change down by one, so the duplicate is still internally
    BALANCED and the block carrying both is valid apart from the duplicate tag: it is a
    valid-looking second spend of the same note, not a malformed transaction some other rule could
    refuse. The proof is not valid for the changed message, of course -- but the tag rule runs
    first, and the test asserts the tag refusal by name, so a regression that let the transaction
    through to the verifier would fail on the reason.
    """
    duplicate = copy.deepcopy(payload)
    duplicate["fee"] = payload["fee"] + 1
    assert len(duplicate["outputs"]) >= 2
    duplicate["outputs"][-1]["value"] -= 1
    assert duplicate["outputs"][-1]["value"] >= 0
    assert C.transaction_id(duplicate) != C.transaction_id(payload)
    return duplicate


class _RecordingShadow(set):
    """A spent-tag set that records additions but reports nothing as already spent.

    Used only to compute the header commitment an ATTACKER's duplicate-tag block would carry if
    the rule it violates were absent. The node under test never sees this set.
    """

    def __contains__(self, item) -> bool:  # noqa: D105 - deliberately lies
        return False


def _duplicate_tag_block(chain, payload):
    """A block carrying one spend and a balanced duplicate of it.

    The state root must be the one the block WOULD produce if the duplicate were applied, or a
    node whose tag rule regressed would refuse the block on the header commitment instead and the
    test could not tell "the tag rule caught it" from "the state root caught it". The root is
    computed while `spent_tags` reports nothing spent; everything is restored afterwards.
    """
    duplicate = _with_duplicate_tag(payload)
    original_tags = chain.spent_tags
    chain.spent_tags = _RecordingShadow()
    try:
        return _mine_block(chain, [payload, duplicate])
    finally:
        chain.spent_tags = original_tags


def test_a_block_spending_one_tag_twice_is_refused(world, tmp_path):
    """The double-spend rule inside one block: the first transaction spends the tag, the second
    cannot. The block is otherwise valid (balanced, correct root), so only the tag rule can refuse
    it; it is refused, the ledger is rolled back, and the honest block still applies.
    """
    node = fresh_node(world, tmp_path)
    bad_block = _duplicate_tag_block(world.chain, world.honest_payload)
    with serving(node) as address:
        refuse_then_accept(
            world, node, address, bad_block,
            match="double spend: this tag has already been used",
        )


# ---------------------------------------------------------------- attack 5: wrong anchor


def _with_wrong_anchor(payload):
    wrong = copy.deepcopy(payload)
    wrong["anchor"] = (b"\x22" * C.HASH_BYTES).hex()
    assert wrong["anchor"] != payload["anchor"]
    return wrong


def test_a_block_anchored_to_a_different_block_is_refused(world, tmp_path):
    """The spend is anchored to a block that is not this node's tip: refused by name."""
    node = fresh_node(world, tmp_path)
    bad_block = _mine_block(world.chain, [_with_wrong_anchor(world.honest_payload)])
    with serving(node) as address:
        refuse_then_accept(
            world, node, address, bad_block,
            match="the spend is anchored to a different block",
        )


# ------------------------------------------------------- the transaction relay path


def test_a_relayed_forged_transaction_is_refused_and_the_honest_one_admitted(world, tmp_path):
    """The node's transaction path, with real proofs: forged refused, honest admitted.

    A block and a lone transaction are different node entry points -- `_accept_relayed_transaction`
    decodes the payload itself and queues it on the verification worker before `Chain.submit` sees
    it -- so a defect could live in one and not the other. The forged P0-1 payload is refused with
    the verifier's own reason, the mempool stays empty and the node keeps serving; the honest
    payload is then admitted through the same connection path, which is the positive control.
    """
    node = fresh_node(world, tmp_path)
    with serving(node) as address:
        before = chain_fingerprint(node)
        with pytest.raises(p2p.PeerError, match="the ring signature does not verify"):
            p2p.Peer.parse(address).call({"type": "tx", "payload": world.forged_payload})
        assert chain_fingerprint(node) == before, "a refused transaction changed the node's state"
        assert node.chain.mempool == {}, "a refused transaction entered the mempool"

        # POSITIVE CONTROL: the honest spend, same path.
        admitted = p2p.Peer.parse(address).call({"type": "tx", "payload": world.honest_payload})
        assert admitted.get("type") == "ok", admitted
        assert len(node.chain.mempool) == 1
        assert C.transaction_id(world.honest_payload) in node.chain.mempool


# ------------------------------------------------------------- adoption over the wire


@contextlib.contextmanager
def peer_serving(world, blocks_chain, data_dir):
    """A byzantine peer: a node that serves a chain it built without verifying its spends."""
    peer = Node(
        chain=blocks_chain,
        faucet=copy.deepcopy(world.wallet),
        data_dir=pathlib.Path(data_dir),
        persist=False,
        peers=[],
    )
    with serving(peer) as address:
        yield address


def _chain_with_block(world, block):
    """A genesis-plus-one-block chain for a peer to serve; the block is applied UNVERIFIED.

    This is the attacker's own ledger: the peer does not need to validate what it serves. Every
    header rule (`height`, link, target, proof of work, median timestamp) and the state-root
    commitment are still checked here, so the chain is genuinely valid apart from the spend inside
    the block -- which is exactly the attacker a real node must not adopt.
    """
    chain = Chain(parameters=world.parameters, depth=P.DEPTH)
    chain.genesis(world.allocations)
    chain.append(block, verify_transactions=False)
    return chain


def test_a_peer_chain_carrying_a_forged_spend_is_not_adopted(world, tmp_path, monkeypatch):
    """The adoption path, with real proofs: a heavier, header-valid chain is still refused.

    A peer serves a chain that is one block ahead (more cumulative work) and whose tip block passes
    every header rule: version, link, target, proof of work, timestamp, state root. Two such chains
    are offered: one whose only defect is the P0-1 forgery, and one whose only defect is a proof that
    does not cover its own message. `sync_from` must refuse both -- `Chain.rebuild` verifies the
    peer's transactions -- leave this node's ledger identical and keep serving. Then the honest
    chain, served the same way, must be adopted: the positive control for the refusals.
    """
    # `sync_from` derives the genesis allocation from the protocol (`P.genesis_allocations`).
    # The shipped genesis is burned, so a real spend cannot exist on it; both nodes and the rebuild
    # use the same funded allocation instead. The rule under test -- derive the allocation, verify
    # the peer's transactions -- is unchanged.
    monkeypatch.setattr(P, "genesis_allocations", lambda parameters=None: world.allocations)

    bad_proof_chain = _chain_with_block(
        world, _mine_block(world.chain, [_with_output_message_tampered(world.honest_payload)])
    )
    forged_chain = _chain_with_block(world, world.forged_block)
    honest_chain = _chain_with_block(world, world.honest_block)
    assert forged_chain.cumulative_work() > 1, forged_chain.cumulative_work()
    victim = fresh_node(world, tmp_path / "victim")
    before = chain_fingerprint(victim)

    with serving(victim) as victim_address:
        for label, chain, directory in (
            ("P0-1 forgery", forged_chain, "forged_peer"),
            ("bad proof", bad_proof_chain, "bad_proof_peer"),
        ):
            with peer_serving(world, chain, tmp_path / directory) as peer_address:
                with pytest.raises(p2p.PeerError, match="does not validate") as caught:
                    victim.sync_from(peer_address)
                assert "does not validate" in str(caught.value)
                assert chain_fingerprint(victim) == before, (
                    f"a refused chain ({label}) was partly adopted"
                )
                # The victim is still a working node afterwards.
                hello = p2p.Peer.parse(victim_address).call({"type": "hello"})
                assert hello["height"] == before["height"]
                assert hello["tip"] == victim.chain.tip.block_hash().hex()

        # POSITIVE CONTROL: the same node, the same sync path, an honest peer.
        with peer_serving(
            world, honest_chain, tmp_path / "honest_peer"
        ) as honest_address:
            result = victim.sync_from(honest_address)

    assert result["adopted"] is True, result
    assert victim.chain.height == 1
    assert victim.chain.tip.block_hash() == world.honest_block.block_hash()
    assert victim.chain.tip.state_root == world.honest_block.state_root
