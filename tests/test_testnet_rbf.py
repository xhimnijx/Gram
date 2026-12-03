"""PLAN W-8: replacing a stuck transaction (RBF), cancellation, fee honesty, history and labels.

**What determines inclusion in this chain is not the fee.** `Chain.mine` takes every entry in the
mempool and `pending_transactions` orders them by transaction id (PLAN L-2), so the next block
contains a transaction whatever it pays above `MIN_FEE_ATOMS`. A "replacement" therefore replaces
the PAYLOAD: it must spend the same tags, declare the same inputs, pay a strictly higher fee, and
evict the old payload so only one of the two can ever be mined. It cannot outbid anything, and the
node reports that (`fees`, `docs/FEES-AND-REPLACEMENT.md`) instead of inventing a market rate.

Fast by construction: the chain's verifier and the signature codec are stubbed, as the other
protocol tests do, because none of the RBF rules are about the cryptography and a real tagged
proof costs ~1-2 minutes. The wallet-builder tests replace the prover with a deterministic fake for
the same reason.
"""

import json
import random
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import radix_testnet.cli as cli
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import TARGET_INTERVAL, Chain, ChainError
from radix_testnet.node import Handler, Node, make_server
from radix_testnet.tagged import TaggedSpend
from radix_testnet.wallet import Wallet, WalletError, address_of

from support import fund_node

SOURCE = tuple(tuple([7] * 128) for _ in range(4))
DEST = tuple(tuple([11] * 128) for _ in range(4))
MINER = tuple(tuple([9] * 128) for _ in range(4))
#: One tag polynomial. The tag is `A'·secret`, so every spend of the same note carries this.
TAG = tuple([3] * 128)


@pytest.fixture(autouse=True)
def stub_signature_codec(monkeypatch):
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


# ------------------------------------------------------------------ chain helpers


def funded_chain() -> Chain:
    """A chain whose genesis pays SOURCE, so a stub-verified spend can be built."""
    chain = Chain(parameters=P.parameters(), depth=2, verify=lambda *a, **k: True)
    chain.genesis([(SOURCE, 4000)])
    return chain


def a_spend(chain, *, fee=10, salt=3, tag=TAG, input_values=None, anchor=None):
    """One tagged spend of SOURCE's note, anchored to the chain's tip unless told otherwise."""
    inputs = (1000,) if input_values is None else tuple(input_values)
    indices = (tuple(chain.ring_for(SOURCE, random.Random(salt))),)
    spend = TaggedSpend(
        anchor=chain.anchor if anchor is None else anchor,
        input_values=inputs,
        rings=tuple(tuple(chain.pool[index] for index in ring_) for ring_ in indices),
        outputs=(Output(key=DEST, value=sum(inputs) - fee),),
        fee=fee,
        signatures=("SIG",),
        tags=((tag,),),
    )
    return spend, indices


def next_timestamp(chain):
    return chain.tip.timestamp + TARGET_INTERVAL


# --------------------------------------------------------- replacement rules, chain


def test_a_pending_transaction_is_replaced_by_a_higher_fee_one_and_only_one_is_mined():
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    old_id = chain.submit(old, old_indices)

    new, new_indices = a_spend(chain, fee=25, salt=4)
    new_id = chain.replace(old_id, new, new_indices)

    assert new_id != old_id
    assert old_id not in chain.mempool, "the replaced transaction must be evicted"
    assert list(chain.mempool) == [new_id], "exactly one payload survives"
    assert chain.pending_tags == set(new.tag_bytes()), "the pending tag set names only the survivor"

    payload = chain.mempool[new_id]
    assert payload["fee"] == 25
    # The extra fee comes out of the outputs; the declared inputs are unchanged.
    assert payload["input_values"] == [1000]
    assert sum(int(note["value"]) for note in payload["outputs"]) == 975

    block = chain.mine(timestamp=next_timestamp(chain))
    assert len(block.transactions) == 1
    assert C.transaction_id(block.transactions[0]) == new_id
    assert old.tag_bytes()[0] in chain.spent_tags


@pytest.mark.parametrize("fee", [9, 10, 0])
def test_a_replacement_must_pay_a_strictly_higher_fee_and_a_refusal_changes_nothing(fee):
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    old_id = chain.submit(old, old_indices)
    before_mempool = dict(chain.mempool)
    before_tags = set(chain.pending_tags)

    worse, worse_indices = a_spend(chain, fee=fee, salt=4)
    with pytest.raises(ChainError, match="strictly higher fee"):
        chain.replace(old_id, worse, worse_indices)

    assert chain.mempool == before_mempool, "a refused replacement must not evict anything"
    assert chain.pending_tags == before_tags
    # And the original is still the thing that can be mined.
    block = chain.mine(timestamp=next_timestamp(chain))
    assert C.transaction_id(block.transactions[0]) == old_id


def test_a_replacement_must_spend_exactly_the_same_tags():
    """A different tag set is a different spend, not a replacement.

    While the original is pending, another transaction spending one of its tags is a double
    spend; one spending none of them is simply a new transaction. The chain refuses to call it a
    replacement either way, and says which rule failed.
    """
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    old_id = chain.submit(old, old_indices)

    other_tag = tuple([4] * 128)
    different, different_indices = a_spend(chain, fee=25, salt=4, tag=other_tag)
    with pytest.raises(ChainError, match="exactly the same tags"):
        chain.replace(old_id, different, different_indices)

    assert list(chain.mempool) == [old_id]
    # The ordinary submission path still refuses a real double spend of the original tag.
    other_spend, other_indices = a_spend(chain, fee=25, salt=5)
    with pytest.raises(ChainError, match="double spend"):
        chain.submit(other_spend, other_indices)


def test_a_replacement_must_declare_the_same_inputs():
    """The higher fee comes out of the outputs, not out of what is claimed to be spent."""
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    old_id = chain.submit(old, old_indices)

    cheaper_inputs, cheaper_indices = a_spend(
        chain, fee=25, salt=4, input_values=(999,)
    )
    with pytest.raises(ChainError, match="same inputs"):
        chain.replace(old_id, cheaper_inputs, cheaper_indices)
    assert list(chain.mempool) == [old_id]


def test_a_replacement_for_an_already_mined_transaction_is_refused_as_too_late():
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    mined_id = chain.submit(old, old_indices)
    chain.mine(timestamp=next_timestamp(chain))
    assert mined_id not in chain.mempool

    replacement, replacement_indices = a_spend(chain, fee=25, salt=4)
    with pytest.raises(ChainError, match="too late to replace this transaction") as error:
        chain.replace(mined_id, replacement, replacement_indices)
    assert "mined in block 1" in str(error.value), (
        "a too-late refusal must name the block that made it too late"
    )

    assert chain.mempool == {}
    assert C.transaction_id(chain.blocks[1].transactions[0]) == mined_id


def test_two_replacements_of_the_same_original_cannot_both_be_accepted():
    """After the first replacement the original is no longer pending, so the second is refused.

    The point is not only the error: exactly one payload and exactly one pending claim on the tag
    must exist afterwards, or two competing replacements could both be mined.
    """
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    original_id = chain.submit(old, old_indices)

    first, first_indices = a_spend(chain, fee=20, salt=4)
    second, second_indices = a_spend(chain, fee=30, salt=5)

    first_id = chain.replace(original_id, first, first_indices)
    with pytest.raises(ChainError, match="no pending transaction with that id"):
        chain.replace(original_id, second, second_indices)

    assert list(chain.mempool) == [first_id]
    assert chain.pending_tags == set(first.tag_bytes())
    block = chain.mine(timestamp=next_timestamp(chain))
    assert [C.transaction_id(tx) for tx in block.transactions] == [first_id]


def test_a_replacement_can_itself_be_replaced():
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    identifier = chain.submit(old, old_indices)

    for fee, salt in ((20, 4), (30, 5), (40, 6)):
        replacement, indices = a_spend(chain, fee=fee, salt=salt)
        identifier = chain.replace(identifier, replacement, indices)

    assert len(chain.mempool) == 1
    assert chain.mempool[identifier]["fee"] == 40
    block = chain.mine(timestamp=next_timestamp(chain))
    assert [C.transaction_id(tx) for tx in block.transactions] == [identifier]


def test_replacing_an_id_this_node_does_not_have_pending_is_refused():
    chain = funded_chain()
    unknown = b"\x01" * 32
    replacement, indices = a_spend(chain, fee=25)
    with pytest.raises(ChainError, match="no pending transaction with that id"):
        chain.replace(unknown, replacement, indices)
    assert chain.mempool == {}


def test_a_replacement_never_evicts_a_third_transaction_when_the_mempool_is_full():
    """The replacement takes exactly the slot the old payload occupied, no more.

    If it were admitted before the old one was removed, `admit` could evict the worst-rate entry
    (a third transaction) to make room. That would make replacement an indirect denial-of-service
    tool against somebody else's queued spend.
    """
    chain = funded_chain()
    old, old_indices = a_spend(chain, fee=10)
    old_payload = C.spend_to_wire(old, old_indices)
    old_id = C.transaction_id(old_payload)
    chain.mempool[old_id] = old_payload
    fillers = []
    for index in range(C.MEMPOOL_MAX - 1):
        identifier = b"\x02" + index.to_bytes(31, "big")
        chain.mempool[identifier] = {"fee": 50, "outputs": [], "tags": []}
        fillers.append(identifier)
    chain._sync_pending_tags()
    assert len(chain.mempool) == C.MEMPOOL_MAX

    replacement, replacement_indices = a_spend(chain, fee=20, salt=4)
    new_id = chain.replace(old_id, replacement, replacement_indices)

    assert len(chain.mempool) == C.MEMPOOL_MAX
    assert new_id in chain.mempool and old_id not in chain.mempool
    assert all(identifier in chain.mempool for identifier in fillers), (
        "a replacement evicted an unrelated transaction"
    )


# ------------------------------------------------------- wallet build + cancel


@pytest.fixture
def fake_prover(monkeypatch):
    """Replace the real tagged prover with a deterministic fake; W-8 is not about proof math.

    It mirrors the real seam's output shape for **any** number of inputs -- one signature and one
    tag per input, tags from `RS.tag_of` so a replacement reproduces the original's tags exactly --
    and accepts the P0-1 `note_values` argument the wallet now always passes (W-1).
    """
    import radix_testnet.tagged as T

    calls = []

    def fake_build(parameters, secrets, publics, rings, input_values, outputs, fee, anchor,
                   rng, params=None, note_values=None):
        calls.append({"secrets": tuple(secrets), "input_values": tuple(input_values),
                      "note_values": note_values})
        tags = tuple(RS.tag_of(parameters, secret, SMILE) for secret in secrets)
        return TaggedSpend(
            anchor=anchor,
            input_values=tuple(input_values),
            rings=tuple(rings),
            outputs=tuple(outputs),
            fee=fee,
            signatures=(None,) * len(secrets),
            tags=tags,
        )

    monkeypatch.setattr(T, "build_tagged_spend", fake_build)
    return calls


def wallet_world():
    parameters = P.parameters()
    wallet = Wallet(seed=b"radix-rbf-test-wallet-v1", parameters=parameters)
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis([(wallet.accounts[0].public, 4000)])
    wallet.scan(chain)
    return wallet, chain


def two_note_wallet_world():
    """A wallet with **two** spendable notes, in two accounts (PLAN W-1 multi-input)."""
    parameters = P.parameters()
    wallet = Wallet(seed=b"radix-rbf-test-wallet-v2", parameters=parameters)
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(
        [(wallet.accounts[0].public, 3000), (wallet.accounts[1].public, 4000)]
    )
    wallet.scan(chain)
    assert wallet.balance == 7000
    return wallet, chain


def pending_payload(wallet, chain, *, fee=10, salt=1):
    """A wire transaction this wallet signed: one note, fee `fee`, paying account 1."""
    note = wallet.accounts[0].notes[0]
    tag = RS.tag_of(wallet.parameters, note.secret, SMILE)
    indices = (tuple(chain.ring_for(note.key, random.Random(salt))),)
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(note.value,),
        rings=(tuple(chain.pool[index] for index in indices[0]),),
        outputs=(Output(key=wallet.accounts[1].public, value=note.value - fee),),
        fee=fee,
        signatures=(None,),
        tags=(tag,),
    )
    return C.spend_to_wire(spend, indices), indices


def pending_multi_payload(wallet, chain, *, fee=10, salt=1):
    """A two-input wire transaction this wallet signed (PLAN W-1): accounts 0 and 1's notes."""
    notes = (wallet.accounts[0].notes[0], wallet.accounts[1].notes[0])
    indices = tuple(tuple(chain.ring_for(note.key, random.Random(salt + position)))
                    for position, note in enumerate(notes))
    total = sum(note.value for note in notes)
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=tuple(note.value for note in notes),
        rings=tuple(tuple(chain.pool[position] for position in ring_) for ring_ in indices),
        outputs=(Output(key=wallet.accounts[2].public, value=total - fee),),
        fee=fee,
        signatures=(None,) * len(notes),
        tags=tuple(RS.tag_of(wallet.parameters, note.secret, SMILE) for note in notes),
    )
    return C.spend_to_wire(spend, indices), indices


def test_the_wallet_builds_a_replacement_with_the_same_tag_and_a_higher_fee(fake_prover):
    wallet, chain = wallet_world()
    original, original_indices = pending_payload(wallet, chain, fee=10)
    original_id = chain.submit(*_decode(chain, original))
    recipient = address_of(wallet.accounts[1].public)

    spend, indices = wallet.build_replacement(chain, original, recipient, 100, 25)

    assert spend.fee == 25
    assert spend.input_values == (4000,), "same note, same declared value"
    assert sum(note.value for note in spend.outputs) + spend.fee == 4000
    assert spend.tag_bytes() == tuple(C.payload_tags(original)), "the tag must be identical"
    assert spend.anchor == chain.anchor

    new_id = chain.replace(original_id, spend, indices)
    assert new_id in chain.mempool and original_id not in chain.mempool


def _decode(chain, payload):
    """`(spend, indices)` for a wire payload, through the same decoder the node uses."""
    return C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)


def test_the_wallet_refuses_a_replacement_that_is_not_a_higher_fee(fake_prover):
    wallet, chain = wallet_world()
    original, _ = pending_payload(wallet, chain, fee=10)
    recipient = address_of(wallet.accounts[1].public)
    with pytest.raises(WalletError, match="strictly higher fee"):
        wallet.build_replacement(chain, original, recipient, 100, 10)


def test_the_wallet_refuses_to_replace_a_transaction_it_cannot_spend(fake_prover):
    wallet, chain = wallet_world()
    stranger = Wallet(seed=b"radix-rbf-test-stranger-v1", parameters=P.parameters())
    original, _ = pending_payload(wallet, chain, fee=10)
    # A transaction whose tag belongs to a different wallet: the node's wallet must not pretend
    # it can sign for it.
    original = dict(original)
    original["tags"] = [[[5] * 128]]
    with pytest.raises(WalletError, match="no note this wallet owns"):
        wallet.build_replacement(chain, original, address_of(stranger.accounts[0].public), 100, 25)


def test_the_wallet_builds_a_multi_input_replacement_with_the_same_tags_and_inputs(fake_prover):
    """PLAN W-1: a two-input replacement is rebuildable -- same tags, same declared inputs.

    The chain's rule is that a replacement spends exactly the original's tags and declares the
    same input values, with a strictly higher fee. The wallet now finds *both* notes by their tags
    and signs both again, rather than refusing the transaction.
    """
    wallet, chain = two_note_wallet_world()
    original, _ = pending_multi_payload(wallet, chain, fee=10)
    original_id = chain.submit(*_decode(chain, original))
    recipient = address_of(wallet.accounts[2].public)

    spend, indices = wallet.build_replacement(chain, original, recipient, 6500, 25)

    assert len(spend.input_values) == len(spend.rings) == len(spend.tags) == 2
    assert spend.input_values == (3000, 4000), "same notes, same declared values"
    assert spend.tag_bytes() == tuple(C.payload_tags(original)), "identical tag list"
    assert spend.fee == 25
    assert spend.total_in == 7000
    assert sum(note.value for note in spend.outputs) + spend.fee == 7000
    # The plain-address change rule must skip account 1: its static tag is burned by this very
    # spend, so a change note paid to it could never be spent.
    assert [note.value for note in spend.outputs] == [6500, 475]
    assert spend.outputs[1].key == wallet.accounts[2].public
    assert spend.anchor == chain.anchor

    new_id = chain.replace(original_id, spend, indices)
    assert new_id in chain.mempool and original_id not in chain.mempool
    chain.mine(timestamp=next_timestamp(chain))
    assert set(spend.tag_bytes()) <= chain.spent_tags


def test_the_wallet_refuses_a_replacement_it_does_not_own_every_note_of(fake_prover):
    """Partial ownership is still a refusal: the wallet cannot sign an input it does not hold."""
    wallet, chain = two_note_wallet_world()
    original, _ = pending_multi_payload(wallet, chain, fee=10)
    # A transaction whose first tag belongs to no note this wallet owns.
    tampered = dict(original, tags=[[[5] * 128]] + list(original["tags"])[1:])
    with pytest.raises(WalletError, match="no note this wallet owns has the tags"):
        wallet.build_replacement(
            chain, tampered, address_of(wallet.accounts[2].public), 6500, 25
        )


def test_the_wallet_refuses_a_replacement_whose_declared_inputs_disagree(fake_prover):
    """The declared values are bound to the notes by the proof, so a mismatch is unbuildable."""
    wallet, chain = two_note_wallet_world()
    original, _ = pending_multi_payload(wallet, chain, fee=10)
    tampered = dict(original, input_values=[2500, 4000])
    with pytest.raises(WalletError, match="declares input values"):
        wallet.build_replacement(
            chain, tampered, address_of(wallet.accounts[2].public), 6500, 25
        )


def test_a_multi_input_cancellation_pays_the_whole_input_value_back(fake_prover):
    """Cancelling a two-input spend returns the sum of both inputs, less the higher fee."""
    wallet, chain = two_note_wallet_world()
    original, _ = pending_multi_payload(wallet, chain, fee=10)
    identifier = chain.submit(*_decode(chain, original))

    spend, indices = wallet.cancel_spend(chain, original, 25)

    assert spend.input_values == (3000, 4000)
    assert len(spend.outputs) == 1, "a cancellation keeps the whole value in one output"
    assert spend.outputs[0].value == 6975
    assert spend.outputs[0].hint, "the returned funds must land on a fresh one-time key"
    assert spend.tag_bytes() == tuple(C.payload_tags(original))

    new_id = chain.replace(identifier, spend, indices)
    block = chain.mine(timestamp=next_timestamp(chain))
    assert [C.transaction_id(tx) for tx in block.transactions] == [new_id]
    assert set(C.payload_tags(original)) <= chain.spent_tags


def test_cancel_is_a_replacement_that_pays_the_note_back_to_this_wallet(fake_prover):
    """Cancellation has one honest meaning here: pay the note back to yourself, less the fee."""
    wallet, chain = wallet_world()
    original, original_indices = pending_payload(wallet, chain, fee=10)
    identifier = chain.submit(*_decode(chain, original))

    spend, indices = wallet.cancel_spend(chain, original, 25)

    assert spend.fee == 25
    assert spend.input_values == (4000,)
    assert len(spend.outputs) == 1, "a cancellation keeps the whole value in one output"
    assert spend.outputs[0].value == 3975, "the value returns less the higher fee"
    assert spend.outputs[0].hint, (
        "the returned funds must land on a fresh one-time key with the sender's viewing hint, "
        "or the same account could not spend them"
    )
    assert spend.tag_bytes() == tuple(C.payload_tags(original))

    new_id = chain.replace(identifier, spend, indices)
    block = chain.mine(timestamp=next_timestamp(chain))
    assert [C.transaction_id(tx) for tx in block.transactions] == [new_id]
    # The tag is spent by the cancellation; the original can never be mined.
    assert original_id_tag(original) in chain.spent_tags


def original_id_tag(payload):
    return C.payload_tags(payload)[0]


# ------------------------------------------------------------ node / HTTP routes


def _get(base, path):
    try:
        with urllib.request.urlopen(base + path, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def _post(base, path, payload):
    request = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def _node_spend(node, *, fee=10, salt=3, tag=TAG):
    """A stub-valid wire transaction from the node's faucet note, so the node can accept it."""
    account = node.faucet.accounts[0]
    indices = (tuple(node.chain.ring_for(account.public, random.Random(salt))),)
    spend = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(1000,),
        rings=(tuple(node.chain.pool[index] for index in indices[0]),),
        outputs=(Output(key=node.faucet.accounts[1].public, value=1000 - fee),),
        fee=fee,
        signatures=(None,),
        tags=((tag,),),
    )
    return C.spend_to_wire(spend, indices)


@pytest.fixture
def served(tmp_path):
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    node.chain.verify = lambda parameters, spend: True
    # The shipped genesis is burned (docs/GENESIS.md), so a node starts with an empty faucet;
    # these tests are about replacement, not about who owns the premine.
    fund_node(node)
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), type("Bound", (Handler,), {"node": node})
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", node
    finally:
        server.shutdown()
        server.server_close()


def test_the_node_replaces_a_pending_transaction_over_the_api(served):
    base, node = served
    original = _node_spend(node, fee=10)
    original_id = C.transaction_id(original)
    status, body = _post(base, "/api/tx", original)
    assert status == 200, body

    replacement = _node_spend(node, fee=25, salt=4)
    replacement_id = C.transaction_id(replacement)
    status, body = _post(base, "/api/replace", {"id": original_id.hex(), "tx": replacement})
    assert status == 200, body
    assert body["txid"] == replacement_id.hex()
    assert body["replaced_txid"] == original_id.hex()
    assert body["fee"] == 25

    status, listing = _get(base, "/api/mempool")
    assert status == 200
    assert [entry["txid"] for entry in listing["mempool"]] == [replacement_id.hex()]
    assert listing["mempool"][0]["replaceable"] is True

    status, history = _get(base, "/api/history")
    assert status == 200
    pending = history["history"][0]
    assert pending["status"] == "pending"
    assert pending["txid"] == replacement_id.hex()
    assert pending["confirmations"] == 0
    assert pending["replaceable"] is True

    status, mined = _post(base, "/api/mine", {})
    assert status == 200 and mined["transactions"] == 1
    status, history = _get(base, "/api/history")
    confirmed = history["history"][0]
    assert confirmed["status"] == "confirmed"
    assert confirmed["txid"] == replacement_id.hex()
    assert confirmed["confirmations"] == 1
    assert confirmed["replaceable"] is False


def test_the_api_accepts_the_16_character_id_the_listings_print(served):
    base, node = served
    original = _node_spend(node, fee=10)
    original_id = C.transaction_id(original)
    assert _post(base, "/api/tx", original)[0] == 200
    replacement = _node_spend(node, fee=25, salt=4)
    status, body = _post(
        base, "/api/replace", {"id": original_id.hex()[:16], "tx": replacement}
    )
    assert status == 200, body
    assert body["replaced_txid"] == original_id.hex()


def test_the_api_refuses_a_lower_fee_and_leaves_the_mempool_alone(served):
    base, node = served
    original = _node_spend(node, fee=10)
    original_id = C.transaction_id(original)
    assert _post(base, "/api/tx", original)[0] == 200
    before = dict(node.chain.mempool)

    status, body = _post(
        base, "/api/replace", {"id": original_id.hex(), "tx": _node_spend(node, fee=5, salt=4)}
    )
    assert status == 400
    assert "strictly higher fee" in body["error"]
    assert node.chain.mempool == before


def test_the_api_refuses_a_replacement_for_a_mined_transaction_as_too_late(served):
    base, node = served
    original = _node_spend(node, fee=10)
    original_id = C.transaction_id(original)
    # Build the replacement payload BEFORE mining: once the block pays the miner's key a reward,
    # that key is frozen out of the ring pool until the reward matures (AUDIT-2 M-3), so a spend
    # built afterwards would fail for an unrelated reason.
    replacement = _node_spend(node, fee=25, salt=5)
    assert _post(base, "/api/tx", original)[0] == 200
    assert _post(base, "/api/mine", {})[0] == 200

    status, body = _post(
        base, "/api/replace", {"id": original_id.hex(), "tx": replacement}
    )
    assert status == 400
    assert "too late" in body["error"]
    assert "mined in block 1" in body["error"]
    assert node.chain.mempool == {}


def test_two_replacements_of_the_same_original_cannot_both_land_over_the_api(served):
    base, node = served
    original = _node_spend(node, fee=10)
    original_id = C.transaction_id(original)
    assert _post(base, "/api/tx", original)[0] == 200

    first = _node_spend(node, fee=20, salt=4)
    second = _node_spend(node, fee=30, salt=5)
    assert _post(
        base, "/api/replace", {"id": original_id.hex(), "tx": first}
    )[0] == 200
    status, body = _post(
        base, "/api/replace", {"id": original_id.hex(), "tx": second}
    )
    assert status == 400
    assert "no pending transaction with that id" in body["error"]
    assert [C.transaction_id(payload) for payload in node.chain.mempool.values()] == [
        C.transaction_id(first)
    ]


def test_a_wildcard_bound_node_refuses_the_replacement_route(tmp_path):
    """`/api/replace` signs with the wallet, so it inherits the A-2 loopback-only rule."""
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    server, _node = make_server("0.0.0.0", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        status, body = _post(
            base, "/api/replace", {"id": "ab" * 32, "cancel": True, "fee": 25}
        )
        assert status == 403, body
        assert "/api/replace" in body["error"]
        assert "loopback" in body["error"]
        assert node.chain.mempool == {}
    finally:
        server.shutdown()
        server.server_close()


def test_the_authenticated_versioned_route_replaces_a_transaction(tmp_path):
    import rpc_support

    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path, persist=False)
    node.chain.verify = lambda parameters, spend: True
    fund_node(node)
    with rpc_support.served(node) as (server, node):
        original = _node_spend(node, fee=10)
        original_id = C.transaction_id(original)
        status, body, _headers = rpc_support.call(
            server, "/rpc/v1/tx", method="POST", body=original, token=rpc_support.TOKEN
        )
        assert status == 200, body

        replacement = _node_spend(node, fee=25, salt=4)
        status, body, _headers = rpc_support.call(
            server,
            "/rpc/v1/replace",
            method="POST",
            body={"id": original_id.hex(), "tx": replacement},
            token=rpc_support.TOKEN,
        )
        assert status == 200, body
        assert body["replaced_txid"] == original_id.hex()

        # The versioned listings carry the same W-8 fields as the legacy ones.
        status, listing, _headers = rpc_support.call(
            server, "/rpc/v1/mempool", token=rpc_support.TOKEN
        )
        assert status == 200, listing
        assert [entry["txid"] for entry in listing["mempool"]] == [body["txid"]]
        assert listing["mempool"][0]["replaceable"] is True
        status, history, _headers = rpc_support.call(
            server, "/rpc/v1/history", token=rpc_support.TOKEN
        )
        assert status == 200, history
        assert history["history"][0]["txid"] == body["txid"]
        assert history["history"][0]["replaceable"] is True
        status, rich_status, _headers = rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )
        assert status == 200
        assert rich_status["fees"]["market"] is False
        assert rich_status["rpc"]["replace"]["route"] == "/rpc/v1/replace"

        # And without the token it is refused, like every other authenticated route.
        status, body, _headers = rpc_support.call(
            server,
            "/rpc/v1/replace",
            method="POST",
            body={"id": original_id.hex(), "tx": replacement},
        )
        assert status == 401, body


def test_the_node_signs_a_cancellation_through_the_api(served, fake_prover):
    """The wallet-signed form: the node re-spends its own note back to itself, less the fee."""
    base, node = served
    account = node.faucet.accounts[0]
    note = account.notes[0]
    tag = RS.tag_of(node.parameters, note.secret, SMILE)
    indices = (tuple(node.chain.ring_for(note.key, random.Random(3))),)
    original = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(note.value,),
        rings=(tuple(node.chain.pool[index] for index in indices[0]),),
        outputs=(Output(key=node.faucet.accounts[1].public, value=note.value - 10),),
        fee=10,
        signatures=(None,),
        tags=(tag,),
    )
    original_payload = C.spend_to_wire(original, indices)
    original_id = C.transaction_id(original_payload)
    assert _post(base, "/api/tx", original_payload)[0] == 200

    status, body = _post(
        base, "/api/replace", {"id": original_id.hex(), "cancel": True, "fee": 25}
    )
    assert status == 200, body
    assert body["replaced_txid"] == original_id.hex()

    entries = list(node.chain.mempool.values())
    assert len(entries) == 1
    assert entries[0]["fee"] == 25
    assert entries[0]["input_values"] == [note.value]
    assert sum(int(output["value"]) for output in entries[0]["outputs"]) == note.value - 25
    assert C.payload_tags(entries[0]) == (C.tag_to_bytes(tag),)


def test_the_node_signs_a_corrected_payment_through_the_api(served, fake_prover):
    base, node = served
    account = node.faucet.accounts[0]
    note = account.notes[0]
    tag = RS.tag_of(node.parameters, note.secret, SMILE)
    indices = (tuple(node.chain.ring_for(note.key, random.Random(3))),)
    original = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(note.value,),
        rings=(tuple(node.chain.pool[index] for index in indices[0]),),
        outputs=(Output(key=node.faucet.accounts[1].public, value=note.value - 10),),
        fee=10,
        signatures=(None,),
        tags=(tag,),
    )
    original_id = C.transaction_id(C.spend_to_wire(original, indices))
    assert _post(base, "/api/tx", C.spend_to_wire(original, indices))[0] == 200

    status, body = _post(
        base,
        "/api/replace",
        {
            "id": original_id.hex(),
            "to": address_of(node.faucet.accounts[1].public),
            "amount": 90,
            "fee": 25,
        },
    )
    assert status == 200, body
    entries = list(node.chain.mempool.values())
    assert len(entries) == 1
    assert entries[0]["fee"] == 25
    assert entries[0]["input_values"] == [note.value]
    assert sum(int(output["value"]) for output in entries[0]["outputs"]) == note.value - 25


def test_the_fee_policy_is_honest_at_the_node_and_on_the_status_route(served):
    base, node = served
    policy = node.fee_policy()
    assert policy["market"] is False, "there is no fee market; reporting one would be a lie"
    assert policy["recommended_fee_atoms"] == C.MIN_FEE_ATOMS
    assert policy["minimum_fee_atoms"] == C.MIN_FEE_ATOMS
    assert "next block" in policy["inclusion"]
    assert "transaction id" in policy["ordering"]
    assert policy["replacement"]["requires"].startswith("a strictly higher fee")
    status, body = _get(base, "/api/status")
    assert status == 200
    assert body["fees"] == policy


def test_history_labels_are_shown_and_carried_onto_a_replacement(served):
    base, node = served
    original = _node_spend(node, fee=10)
    original_id = C.transaction_id(original)
    assert _post(base, "/api/tx", original)[0] == 200
    assert _post(base, "/api/settings", {"tx_labels": {original_id.hex(): "rent"}})[0] == 200

    status, history = _get(base, "/api/history")
    assert status == 200
    assert history["history"][0]["label"] == "rent"

    replacement = _node_spend(node, fee=25, salt=4)
    replacement_id = C.transaction_id(replacement)
    assert _post(
        base, "/api/replace", {"id": original_id.hex(), "tx": replacement}
    )[0] == 200

    status, history = _get(base, "/api/history")
    assert history["history"][0]["label"] == "rent", "a label follows the replacement"
    assert history["history"][0]["txid"] == replacement_id.hex()


# ------------------------------------------------------------------------- CLI


def _cli_fake(handler):
    """Install a fake `cli._request`; `handler(url, payload)` returns the reply to print."""
    calls = []

    def fake_request(url, payload=None):
        calls.append({"url": url, "payload": payload})
        return handler(url, payload)

    return fake_request, calls


def _run(capsys, *argv):
    code = cli.main(["--backend", "python", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_the_replace_command_posts_a_cancellation(monkeypatch, capsys):
    def handler(_url, payload):
        if payload is None:
            return {}
        return {
            "id": "ab" * 8,
            "txid": "ab" * 32,
            "replaced": "cd" * 8,
            "replaced_txid": "cd" * 32,
            "fee": 25,
        }

    fake, calls = _cli_fake(handler)
    monkeypatch.setattr(cli, "_request", fake)
    code, output, _ = _run(
        capsys, "replace", "--id", "cd" * 8, "--cancel", "--fee", "25"
    )
    assert code == 0
    assert calls[-1]["payload"] == {"id": "cd" * 8, "cancel": True, "fee": 25}
    assert "1-2 minutes" in output
    assert "cancellation" in output and "replacing" in output


def test_the_replace_command_posts_a_corrected_payment(monkeypatch, capsys):
    def handler(_url, payload):
        if payload is None:
            return {}
        return {
            "id": "ab" * 8,
            "txid": "ab" * 32,
            "replaced": "cd" * 8,
            "replaced_txid": "cd" * 32,
            "fee": 25,
        }

    fake, calls = _cli_fake(handler)
    monkeypatch.setattr(cli, "_request", fake)
    code, _, _ = _run(
        capsys,
        "replace",
        "--id",
        "cd" * 8,
        "--to",
        "gramm1recipient",
        "--amount",
        "90",
        "--fee",
        "25",
    )
    assert code == 0
    assert calls[-1]["payload"] == {
        "id": "cd" * 8,
        "to": "gramm1recipient",
        "amount": 90,
        "fee": 25,
    }


def test_the_replace_command_submits_an_external_wire_transaction(monkeypatch, capsys, tmp_path):
    wire = {"v": 3, "anchor": "00", "signatures": []}
    path = tmp_path / "replacement.json"
    path.write_text(json.dumps(wire), encoding="utf-8")

    def handler(_url, payload):
        if payload is None:
            return {}
        return {
            "id": "ab" * 8,
            "txid": "ab" * 32,
            "replaced": "cd" * 8,
            "replaced_txid": "cd" * 32,
            "fee": 25,
        }

    fake, calls = _cli_fake(handler)
    monkeypatch.setattr(cli, "_request", fake)
    code, output, _ = _run(
        capsys, "replace", "--id", "cd" * 8, "--tx", str(path)
    )
    assert code == 0
    assert calls[-1]["payload"] == {"id": "cd" * 8, "tx": wire}
    assert "1-2 minutes" not in output, "--tx does not sign, so it must not warn about proving"


def test_the_replace_command_refuses_a_signing_form_without_a_fee(monkeypatch, capsys):
    fake, calls = _cli_fake(lambda _url, _payload: {})
    monkeypatch.setattr(cli, "_request", fake)
    with pytest.raises(SystemExit) as error:
        cli.main(["--backend", "python", "replace", "--id", "cd" * 8, "--cancel"])
    assert "--fee is required" in str(error.value)
    assert calls == []


def test_the_fees_command_reports_the_flat_minimum_and_no_market(monkeypatch, capsys):
    policy = {
        "atoms_per_unit": 100,
        "minimum_fee_atoms": 1,
        "recommended_fee_atoms": 1,
        "market": False,
        "inclusion": "every transaction in the mempool is included in the next block this node mines",
        "ordering": "transaction id, not fee (L-2)",
        "mempool": {"size": 2, "maximum": 64, "eviction": "only when full"},
        "replacement": {
            "requires": "a strictly higher fee",
            "why": "the fee does not determine inclusion here",
            "cancel": "pay the note back to the sender",
        },
    }
    fake, _calls = _cli_fake(lambda _url, _payload: {"fees": policy})
    monkeypatch.setattr(cli, "_request", fake)
    code, output, _ = _run(capsys, "fees")
    assert code == 0
    assert "not a fee market" in output
    assert "recommended   1 atom(s)" in output
    assert "mines" in output


def test_the_label_command_saves_a_full_transaction_id(monkeypatch, capsys):
    txid = "cd" * 32
    stored = {}

    def handler(url, payload):
        if url.endswith("/api/history"):
            return {"history": [{"txid": txid, "id": txid[:16], "status": "pending"}]}
        if url.endswith("/api/mempool"):
            return {"mempool": []}
        if payload is None:
            return {"settings": dict(stored)}
        stored.update(payload)
        return {"settings": dict(stored)}

    fake, calls = _cli_fake(handler)
    monkeypatch.setattr(cli, "_request", fake)
    code, output, _ = _run(capsys, "label", txid[:16], "rent")
    assert code == 0
    assert stored["tx_labels"] == {txid: "rent"}
    assert "labelled" in output
    assert calls[-1]["payload"] == {"tx_labels": {txid: "rent"}}


def test_the_label_command_refuses_an_ambiguous_prefix(monkeypatch, capsys):
    def handler(url, _payload):
        if url.endswith("/api/history"):
            return {
                "history": [
                    {"txid": "ab" * 32, "id": "ab" * 8},
                    {"txid": "ab" * 16 + "cd" * 16, "id": "ab" * 8},
                ]
            }
        if url.endswith("/api/mempool"):
            return {"mempool": []}
        return {"settings": {}}

    fake, _calls = _cli_fake(handler)
    monkeypatch.setattr(cli, "_request", fake)
    with pytest.raises(SystemExit) as error:
        cli.main(["--backend", "python", "label", "ab" * 8, "rent"])
    assert "matches 2 transactions" in str(error.value)


def test_the_history_command_shows_confirmations_and_a_label(monkeypatch, capsys):
    rows = [
        {
            "status": "confirmed",
            "height": 3,
            "timestamp": 1_700_000_000,
            "fee": 10,
            "value": 100,
            "outputs": 1,
            "id": "ab" * 8,
            "txid": "ab" * 32,
            "confirmations": 3,
            "label": "rent",
            "replaceable": False,
        }
    ]
    fake, _calls = _cli_fake(lambda _url, _payload: {"history": rows})
    monkeypatch.setattr(cli, "_request", fake)
    code, output, _ = _run(capsys, "history")
    assert code == 0
    assert "[rent]" in output
    assert "3 conf" in output


def test_the_mempool_command_says_which_transactions_are_replaceable(monkeypatch, capsys):
    rows = [
        {
            "id": "ab" * 8,
            "txid": "ab" * 32,
            "fee": 10,
            "value": 100,
            "outputs": 1,
            "replaceable": True,
        }
    ]
    fake, _calls = _cli_fake(lambda _url, _payload: {"mempool": rows})
    monkeypatch.setattr(cli, "_request", fake)
    code, output, _ = _run(capsys, "mempool")
    assert code == 0
    assert "replaceable" in output
    assert "fee above 10" in output
