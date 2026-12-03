"""PLAN W-1: multi-input spends, coin selection, and the input limit.

Before W-1 the wallet built exactly one input: one note, one ring, one proof. A wallet like that
cannot pay more than its largest note and cannot consolidate, which is the difference between a
demo and something usable. This module pins the three halves of the fix:

1. **Coin selection** (`Wallet.select_notes`) is deterministic: a single exact match wins, then the
   smallest single covering note, then the two-note combination with the least change, oldest first
   on every tie. No randomness participates; the `rng` a caller passes to `build_spend` picks ring
   decoys only.
2. **Multi-input spends** carry one ring, one secret, one tag and **one proof per input**, all over
   the same signed message, so `sum(input_values) == sum(outputs) + fee` covers every input at once.
   Each declared input value is separately bound to its note by the P0-1 value-adjusted statement:
   every input's ring is adjusted from *that input's* declared value against the anchor ledger, and
   every input's proof is checked against that statement independently. An honest input therefore
   cannot carry a forged one -- the forged input's own member is shifted and has no witness.
3. **The input limit** is derived, not tuned: a tagged proof is 22,528 bytes and `MAX_PROOF_BYTES`
   is 65,536, so `chain.max_inputs == 2` (2 x 22,528 = 45,056 fits; 3 x 22,528 = 67,584 does not).
   `_check_spend` refuses a transaction over the limit by name *before* verifying it, so the mempool
   cannot admit a spend this node could never mine into a valid block, and the wallet refuses to
   build one rather than producing something unminable.

The fast tests stub the proof verifier and the signature codec, as every other fast ledger harness
here does: they are about selection, the balance relation, the per-input statement, the tag rule and
the limits -- not about lattice arithmetic. The two `slow` tests at the end use the **real** prover
and verifier in both backends and are the actual "built, proven and verified" evidence for W-1.
"""

from __future__ import annotations

import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output, encoded_proof_bytes
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import prover, rust_backend
from radix_testnet import tagged as T
from radix_testnet.chain import Block, Chain, ChainError
from radix_testnet.tagged import TaggedSpend
from radix_testnet.wallet import Wallet, WalletError, address_of

PARAMETERS = P.parameters()


# ---------------------------------------------------------------------------- harness
@pytest.fixture(autouse=True)
def stub_proof_codec(monkeypatch, request):
    """Fast tests: placeholder proofs and a stub verifier, as the other ledger harnesses do.

    The `slow` tests exist to exercise the **real** encoder and prover, so they are left alone.
    """
    if request.node.get_closest_marker("slow") is not None:
        return
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


@pytest.fixture
def fake_prover(monkeypatch):
    """A deterministic stand-in for the tagged prover that records what it was asked to sign.

    It produces the real output shape -- one signature and one real `RS.tag_of` tag per input --
    so the wallet's multi-input plumbing is exercised end to end without paying for a proof.
    """
    calls = []

    def fake_build(parameters, secrets, publics, rings, input_values, outputs, fee, anchor,
                   rng, params=None, note_values=None):
        calls.append(
            {
                "secrets": tuple(secrets),
                "publics": tuple(publics),
                "rings": tuple(tuple(ring_keys) for ring_keys in rings),
                "input_values": tuple(input_values),
                "outputs": tuple(outputs),
                "fee": fee,
                "anchor": anchor,
                "note_values": note_values,
            }
        )
        tags = tuple(RS.tag_of(parameters, secret, SMILE) for secret in secrets)
        return TaggedSpend(
            anchor=anchor,
            input_values=tuple(input_values),
            rings=tuple(tuple(ring_keys) for ring_keys in rings),
            outputs=tuple(outputs),
            fee=fee,
            signatures=(None,) * len(secrets),
            tags=tags,
        )

    monkeypatch.setattr(T, "build_tagged_spend", fake_build)
    return calls


def stub_chain(allocations) -> Chain:
    chain = Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(allocations)
    return chain


def wallet_world(*values, seed: bytes = b"radix-w1-test-wallet-v1"):
    """A wallet whose account `i` was paid `values[i]` in genesis, scanned and ready to spend."""
    wallet = Wallet(seed=seed, parameters=PARAMETERS)
    allocations = [
        (wallet.accounts[index].public, value) for index, value in enumerate(values)
    ]
    chain = stub_chain(allocations)
    wallet.scan(chain)
    return wallet, chain


def synthetic_key(fill: int) -> tuple:
    """A structurally valid key distinct for every `fill` (the verifier is stubbed here)."""
    return tuple(ring.constant(fill * SMILE.matrix_rows + row + 1) for row in range(SMILE.matrix_rows))


def synthetic_tag(fill: int) -> tuple:
    return (ring.constant(fill),)


def next_timestamp(chain) -> int:
    return chain.tip.timestamp + C.TARGET_INTERVAL


def decode(chain, payload):
    return C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)


# ------------------------------------------------------------------- coin selection
def test_selection_prefers_a_single_exact_match():
    """One exact note beats any combination, even one that also sums exactly."""
    wallet, _chain = wallet_world(1_000, 2_000, 3_000)
    # 1,000 + 2,000 also matches exactly, but two inputs cost two proofs: one note wins.
    selection = wallet.select_notes(2_990, 10)

    assert [note.value for note in selection.notes] == [3_000]
    assert selection.change == 0
    assert selection.total_in == 3_000


def test_selection_prefers_the_smallest_single_covering_note():
    """One input with the least change beats a larger one -- and any two-note combination."""
    wallet, _chain = wallet_world(4_000, 5_000)
    selection = wallet.select_notes(3_890, 10)

    assert [note.value for note in selection.notes] == [4_000]
    assert selection.change == 100


def test_selection_combines_two_notes_when_no_single_note_covers():
    wallet, _chain = wallet_world(3_000, 4_000)
    selection = wallet.select_notes(6_000, 10)

    assert [note.value for note in selection.notes] == [3_000, 4_000], "oldest first"
    assert selection.total_in == 7_000
    assert selection.change == 990


def test_selection_chooses_the_pair_with_the_least_change():
    wallet, _chain = wallet_world(1_000, 1_500, 2_000)
    # 1,000 + 2,000 = 3,000 (change 400); 1,500 + 2,000 = 3,500 (change 900); 1,000 + 1,500 is short.
    selection = wallet.select_notes(2_590, 10)

    assert [note.value for note in selection.notes] == [1_000, 2_000]
    assert selection.change == 400


def test_selection_is_deterministic_and_prefers_older_notes_on_a_tie():
    """Two notes are worth the same; the older one (earlier in the chain) is chosen every time."""
    wallet, _chain = wallet_world(3_000, 3_000)
    first = wallet.select_notes(2_990, 10)
    second = wallet.select_notes(2_990, 10)

    assert [note.account for note in first.notes] == [0]
    assert [note.order for note in first.notes] == sorted(
        note.order for note in first.notes
    ), "inputs are in oldest-first order"
    assert [(note.account, note.order) for note in first.notes] == [
        (note.account, note.order) for note in second.notes
    ]


def test_selection_never_combines_two_notes_that_share_one_tag():
    """A pre-C-8 key paid twice has two notes and **one** tag: only one of them is ever spendable.

    The tag belongs to the key, so a spend publishes it once and the chain refuses a transaction
    that uses it twice; after that spend no further note under the key can be claimed. Selection
    therefore keeps only the largest note under a tag -- the value a single spend can declare --
    and never pretends the smaller one is spendable.
    """
    wallet = Wallet(seed=b"radix-w1-shared-tag-v1", parameters=PARAMETERS)
    public = wallet.accounts[0].public
    chain = stub_chain([(public, 3_000), (public, 4_000)])
    wallet.scan(chain)

    spendable = wallet._spendable_notes()
    assert len(spendable) == 1, "two notes sharing a tag are one claim, not two"
    assert spendable[0].value == 4_000, "the largest value under the tag is the one worth declaring"

    selection = wallet.select_notes(3_890, 10)
    assert [note.value for note in selection.notes] == [4_000]
    with pytest.raises(WalletError, match="at most 2 note\\(s\\)"):
        wallet.select_notes(6_990, 10)


def test_selection_refuses_an_amount_more_than_two_notes_cover():
    wallet, _chain = wallet_world(1_000, 1_000, 1_000)

    with pytest.raises(WalletError, match="at most 2 note") as error:
        wallet.select_notes(2_490, 10)
    message = str(error.value)
    assert "balance 3000" in message
    assert "consolidating" in message, "the refusal must say how to pay a larger amount"


def test_the_input_limit_is_derived_from_the_proof_budget():
    """Not a tuned constant: the budget divided by one encoded proof, so it cannot drift."""
    one = encoded_proof_bytes(PARAMETERS)
    assert one == 23_296, (
        "P0-1b: the proved matrix is [A; A'; 0], so one proof is 22,528 + 768 bytes"
    )
    assert C.max_inputs(PARAMETERS) == C.MAX_PROOF_BYTES // one == 2
    assert 2 * one <= C.MAX_PROOF_BYTES < 3 * one


def test_two_inputs_fit_a_block_and_three_inputs_could_never_be_mined():
    """The same two constants, seen from the block side: 3 inputs is an unmineable transaction."""
    chain = stub_chain([(synthetic_key(1), 1_000)])
    one = encoded_proof_bytes(PARAMETERS)

    def candidate(proofless_count: int) -> Block:
        tip = chain.tip
        return Block(
            height=tip.height + 1,
            previous=chain.anchor,
            anchor=chain.anchor,
            # One real-sized proof per input, encoded as the envelope carries it (v5: canonical
            # unpadded base64url, so a proof costs 4/3 characters per byte).
            transactions=(
                {
                    "v": C.ENVELOPE_VERSION,
                    "signatures": [C.b64url_encode(b"\xab" * one)] * proofless_count,
                },
            ),
            nonce=0,
            timestamp=next_timestamp(chain),
            target=chain.next_target(),
            coinbase=b"",
            state_root=b"",
        )

    C.check_limits(candidate(2))  # two inputs fit: must not raise
    with pytest.raises(ChainError, match="proof bytes, over the limit"):
        C.check_limits(candidate(3))


def test_the_wire_cost_of_a_two_input_transaction_is_within_a_block():
    """Measure the real encoding: two ring-reference lists, two proofs, two tags, one block check."""
    chain = stub_chain([(synthetic_key(1), 3_000), (synthetic_key(2), 4_000)])
    keys = (synthetic_key(1), synthetic_key(2))
    rings = tuple(tuple(chain.pool[position] for position in chain.ring_for(key, random.Random(fill)))
                  for fill, key in enumerate(keys))
    one = encoded_proof_bytes(PARAMETERS)
    # The shape of a real v5 2-in/2-out envelope, with proof-sized placeholder blobs: the point is
    # the wire cost of the envelope, not the proofs' contents.
    payload = {
        "v": C.ENVELOPE_VERSION,
        "anchor": chain.anchor.hex(),
        "input_values": [3_000, 4_000],
        "ring_key_hashes": [
            [C.b64url_encode(C.ring_key_reference(member)) for member in ring_keys]
            for ring_keys in rings
        ],
        "outputs": [
            {"key": C.b64url_encode(b"\x00" * (SMILE.matrix_rows * SMILE.full_element_bytes)), "value": 6_000},
            {"key": C.b64url_encode(b"\x01" * (SMILE.matrix_rows * SMILE.full_element_bytes)), "value": 990},
        ],
        "fee": 10,
        "signatures": [C.b64url_encode(b"\xab" * one)] * 2,
        "tags": [C.b64url_encode(b"\x00" * SMILE.full_element_bytes)] * 2,
    }
    size = len(C.canonical_payload(payload))

    assert C.transaction_proof_bytes(payload) == 2 * one == 46_592
    assert size < C.MAX_BLOCK_BYTES, "a two-input transaction must fit in a block"
    # The proofs are the largest field now: 46,592 raw bytes, and base64url costs 4/3 on the wire.
    assert size > 2 * one * 4 // 3
    # PLAN F-2 measured this shape at 106,054 bytes (docs/WIRE-V5.md); the D7 wire budget is
    # 120,000. The bound catches a regression to hex without pinning an exact number that test
    # key material could make brittle.
    assert size <= 120_000, f"a 2-in/2-out v5 envelope is {size} bytes, over the D7 120 KB budget"
    assert size < 110_000, f"a 2-in/2-out v5 envelope is {size} bytes, over the measured size"


# ---------------------------------------------------------------- building the spend
def test_the_wallet_builds_a_two_input_spend_and_the_chain_accepts_it(fake_prover):
    wallet, chain = wallet_world(3_000, 4_000)
    recipient = Wallet(seed=b"radix-w1-recipient-v1", parameters=PARAMETERS)
    payee = address_of(recipient.accounts[0].public)

    spend, indices = wallet.build_spend(chain, payee, 6_000, 10, random.Random(3))

    assert spend.input_values == (3_000, 4_000), "both notes, oldest first, at their real values"
    assert len(spend.rings) == len(spend.signatures) == len(spend.tags) == 2
    assert len(set(spend.tag_bytes())) == 2, "each input reveals its own tag"
    assert spend.balanced
    assert sum(note.value for note in spend.outputs) + spend.fee == 7_000
    assert [note.value for note in spend.outputs] == [6_000, 990]
    # Plain-address change cycles from the oldest input's account (0) past account 1 -- whose
    # static tag THIS spend burns -- to account 2.
    assert spend.outputs[1].key == wallet.accounts[2].public
    # One ring per input, and each ring is a real 1024-key ring containing that input's key.
    assert len(indices) == 2 and all(len(ring_indices) == C.DECOYS for ring_indices in indices)
    assert spend.rings[0].index(wallet.accounts[0].notes[0].key) >= 0
    assert spend.rings[1].index(wallet.accounts[1].notes[0].key) >= 0

    identifier = chain.submit(spend, indices)
    assert identifier in chain.mempool
    block = chain.mine(timestamp=next_timestamp(chain))
    assert [C.transaction_id(tx) for tx in block.transactions] == [identifier]
    assert set(spend.tag_bytes()) <= chain.spent_tags
    assert chain.spent_atoms == 7_000, "the ledger records the sum of both declared inputs"

    recipient.scan(chain)
    assert recipient.balance == 6_000
    wallet.scan(chain)
    assert wallet.balance == 990, "only the change is left; both spent notes are gone"


def test_the_wallet_passes_the_anchor_value_classes_for_a_multi_input_build(fake_prover):
    """P0-1 for every input: the builder must be given the anchor ledger's value classes."""
    wallet, chain = wallet_world(3_000, 4_000)
    recipient = address_of(Wallet(seed=b"radix-w1-recipient-v2", parameters=PARAMETERS).accounts[0].public)

    wallet.build_spend(chain, recipient, 6_000, 10, random.Random(4))

    assert fake_prover, "the fake prover was not called"
    (call,) = fake_prover
    assert call["note_values"] == chain.note_values()
    classes = chain.note_values()
    expected = ((wallet.accounts[0].public, 3_000), (wallet.accounts[1].public, 4_000))
    for (key, value), declared in zip(expected, call["input_values"]):
        assert value in classes[key], "a declared input value must be a value class of its own key"
        assert declared == value


def test_two_different_ring_generators_select_the_same_notes(fake_prover):
    """Selection is deterministic; the rng changes ring decoys, never what is spent."""
    wallet, chain = wallet_world(3_000, 4_000)
    payee = address_of(Wallet(seed=b"radix-w1-recipient-v3", parameters=PARAMETERS).accounts[0].public)

    first, _ = wallet.build_spend(chain, payee, 6_000, 10, random.Random(1))
    second, _ = wallet.build_spend(chain, payee, 6_000, 10, random.Random(2))

    assert first.input_values == second.input_values == (3_000, 4_000)
    assert [note.value for note in first.outputs] == [note.value for note in second.outputs]


def test_an_amount_needing_three_notes_is_refused_before_any_proof(fake_prover):
    wallet, chain = wallet_world(1_000, 1_000, 1_000)
    payee = address_of(Wallet(seed=b"radix-w1-recipient-v4", parameters=PARAMETERS).accounts[0].public)

    with pytest.raises(WalletError, match="at most 2 note"):
        wallet.build_spend(chain, payee, 2_500, 10)
    assert fake_prover == [], "the prover must not be asked to sign an unbuildable spend"


def test_a_plain_address_change_account_whose_key_is_spent_is_refused(fake_prover):
    """Change must never be paid to a key this transaction burns: the note would be unspendable."""
    wallet, chain = wallet_world(3_000, 4_000)
    payee = address_of(Wallet(seed=b"radix-w1-recipient-v5", parameters=PARAMETERS).accounts[0].public)

    with pytest.raises(WalletError, match="spent by this transaction"):
        wallet.build_spend(chain, payee, 6_000, 10, change_account=1)
    assert fake_prover == []


# ------------------------------------------- soundness: one forged entry among real inputs
def test_a_forged_input_value_is_shifted_for_its_own_input_only():
    """The per-input statement: an honest input cannot carry a forged one.

    Two inputs, one honest (declares 3,000, its note holds 3,000) and one forged (declares 10^9,
    its note holds 4,000). The chain derives each input's statement from **that input's** declared
    value: the honest input's own member carries class component 0, the forged input's carries 1
    and therefore is not in the image of the proved matrix. The lie is rejected at its own input;
    nothing about the honest input makes the forged one open.
    """
    honest_key, forged_key = synthetic_key(1), synthetic_key(2)
    chain = stub_chain([(honest_key, 3_000), (forged_key, 4_000)])
    indices = (
        tuple(chain.ring_for(honest_key, random.Random(1))),
        tuple(chain.ring_for(forged_key, random.Random(2))),
    )
    rings = tuple(tuple(chain.pool[position] for position in ring_) for ring_ in indices)
    forged = TaggedSpend(
        anchor=chain.anchor,
        input_values=(3_000, 1_000_000_000),
        rings=rings,
        outputs=(Output(key=synthetic_key(3), value=1_000_002_990),),
        fee=10,
        signatures=(None, None),
        tags=(synthetic_tag(1), synthetic_tag(2)),
    )
    assert forged.balanced, "the forgery is internally balanced, which is why the proof must catch it"

    bound = T.value_bound(forged, chain.note_values())

    honest_member = rings[0].index(honest_key)
    forged_member = rings[1].index(forged_key)
    assert bound.rings[0] == forged.rings[0], "P0-1b must not rewrite any ring reference"
    assert bound.class_bits[0][honest_member][0] == (0,) * 128, (
        "an input that holds its declared value must have class component 0"
    )
    assert bound.class_bits[1][forged_member][0] == (1,) + (0,) * 127, (
        "an input declaring a value its note does not hold must have class component 1, which "
        "puts its member outside the image of the proved matrix"
    )
    assert bound.rings[1] == forged.rings[1], "the forged input's ring is untouched too"


def test_the_prover_refuses_a_forged_value_in_a_multi_input_build():
    """Given the ledger's classes, the builder will not produce the multi-input lie at all.

    The forged input is first so the builder's value-class check fires before any real proof is
    computed -- the same cheap guarantee the single-input case has. The check is expressed
    per input, so the honest input does not shield the forged one.
    """
    secret_a, public_a = RS.keygen(PARAMETERS, random.Random(101))
    secret_b, public_b = RS.keygen(PARAMETERS, random.Random(102))
    chain = stub_chain([(public_a, 3_000), (public_b, 4_000)])
    indices = (
        tuple(chain.ring_for(public_a, random.Random(1))),
        tuple(chain.ring_for(public_b, random.Random(2))),
    )
    rings = tuple(tuple(chain.pool[position] for position in ring_) for ring_ in indices)

    previous = prover.BACKEND
    prover.set_backend("python")
    try:
        with pytest.raises(T.SpendError, match="does not hold the value this spend declares"):
            T.build_tagged_spend(
                PARAMETERS,
                secrets=(secret_a, secret_b),
                publics=(public_a, public_b),
                rings=rings,
                # One honest value, one forged value; balanced against the forged total.
                input_values=(1_000_000_000, 4_000),
                outputs=(Output(key=synthetic_key(3), value=1_000_003_990),),
                fee=10,
                anchor=chain.anchor,
                rng=random.Random(5),
                note_values=chain.note_values(),
            )
    finally:
        prover.set_backend(previous.value)


# ------------------------------------------------ the distinct-tag rule with N inputs
def test_two_inputs_cannot_claim_one_key_twice():
    """The case the tag rule exists for: one key holding two note values, claimed as two inputs.

    Two inputs with the same secret publish one tag; applying both would spend one key's value
    twice while the spent-tag set (a set) recorded it once, and the accounting identity would still
    balance because the same lie moves both sides. The chain refuses before the proof is consulted.
    """
    shared = synthetic_key(1)
    chain = stub_chain([(shared, 3_000), (shared, 4_000)])
    indices = (tuple(chain.ring_for(shared, random.Random(1))),) * 2
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(3_000, 4_000),
        rings=indices,
        outputs=(Output(key=synthetic_key(2), value=6_990),),
        fee=10,
        signatures=(None, None),
        tags=(synthetic_tag(1), synthetic_tag(1)),  # same secret => same tag
    )
    assert spend.balanced

    with pytest.raises(ChainError, match="same tag twice"):
        chain._check_spend(spend)
    with pytest.raises(ChainError, match="same tag twice"):
        chain.submit(spend, indices)
    assert chain.mempool == {}, "the refused double-claim entered the mempool"
    assert chain.spent_tags == set()


def test_the_wallet_never_builds_two_inputs_with_one_tag(fake_prover):
    """Selection collapses a shared-tag pair, so the wallet cannot build the refused shape."""
    wallet = Wallet(seed=b"radix-w1-shared-tag-v2", parameters=PARAMETERS)
    public = wallet.accounts[0].public
    chain = stub_chain([(public, 3_000), (public, 4_000)])
    wallet.scan(chain)

    selection = wallet.select_notes(3_890, 10)
    assert len({note.tag for note in selection.notes}) == len(selection.notes)
    assert len(selection.notes) == 1
    assert fake_prover == []


def test_a_three_input_spend_is_refused_by_name_before_verification():
    """Chain side of the limit: a spend that could never be mined is refused, not verified."""
    keys = (synthetic_key(1), synthetic_key(2), synthetic_key(3))
    chain = stub_chain([(key, 1_500) for key in keys])
    verified = []

    def verify(parameters, spend, *args, **kwargs):
        verified.append(spend)
        return True

    chain.verify = verify
    indices = tuple(tuple(chain.ring_for(key, random.Random(fill))) for fill, key in enumerate(keys))
    rings = tuple(tuple(chain.pool[position] for position in ring_) for ring_ in indices)
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(1_000, 1_000, 1_000),
        rings=rings,
        outputs=(Output(key=synthetic_key(9), value=2_990),),
        fee=10,
        signatures=(None, None, None),
        tags=(synthetic_tag(1), synthetic_tag(2), synthetic_tag(3)),
    )

    with pytest.raises(ChainError, match="over the limit of 2"):
        chain._check_spend(spend)
    with pytest.raises(ChainError, match="over the limit of 2"):
        chain.submit(spend, indices)
    assert verified == [], "a transaction over the proof budget must not be verified"
    assert chain.mempool == {}, "the mempool must not hold a transaction that cannot be mined"


# ------------------------------------------------------------------------- the CLI
def _data_dir_with_funded_chain(tmp_path, *values):
    """A persisted data directory whose wallet owns `values`, one note per account."""
    from radix_testnet import store
    from radix_testnet.node import Node

    node = Node(data_dir=tmp_path, persist=True, peers=[])
    chain = Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=node.chain.verify)
    chain.genesis(
        [(node.faucet.accounts[index].public, value) for index, value in enumerate(values)]
    )
    store.save_chain(chain, tmp_path)
    return node


def test_the_wallet_plan_shows_the_notes_a_spend_would_use(tmp_path, capsys):
    """`wallet --plan` is the visible half of coin selection: no proof, no node, no doubt."""
    import radix_testnet.cli as cli

    _data_dir_with_funded_chain(tmp_path, 3_000, 4_000)
    capsys.readouterr()

    assert cli.main(
        ["--data-dir", str(tmp_path), "--backend", "python", "wallet",
         "--plan", "6000", "--fee", "10"]
    ) == 0
    printed = capsys.readouterr().out

    assert "2 input(s) 3000 + 4000 atoms (oldest first)" in printed
    assert "amount 6000, fee 10, change 990" in printed
    assert "nothing was signed" in printed


def test_the_wallet_plan_reports_the_derived_input_limit(tmp_path, capsys):
    import json

    import radix_testnet.cli as cli

    _data_dir_with_funded_chain(tmp_path, 3_000, 4_000)
    capsys.readouterr()

    assert cli.main(
        ["--json", "--data-dir", str(tmp_path), "--backend", "python", "wallet",
         "--plan", "6000", "--fee", "10"]
    ) == 0
    printed = capsys.readouterr().out
    plan = json.loads(printed[printed.index("{"):])

    assert plan["input_limit"] == C.max_inputs(PARAMETERS) == 2
    assert [entry["value"] for entry in plan["inputs"]] == [3_000, 4_000]
    assert plan["total_in"] == 7_000 and plan["change"] == 990


def test_the_wallet_plan_refuses_an_amount_needing_three_notes(tmp_path, capsys):
    import radix_testnet.cli as cli

    _data_dir_with_funded_chain(tmp_path, 1_000, 1_000, 1_000)
    capsys.readouterr()

    with pytest.raises(SystemExit) as error:
        cli.main(
            ["--data-dir", str(tmp_path), "--backend", "python", "wallet",
             "--plan", "2500", "--fee", "10"]
        )
    assert "at most 2 note" in str(error.value)


# ================================================================= real cryptography (slow)
@pytest.fixture(scope="module", params=["python", "rust"])
def backend(request):
    """Run the real-crypto tests in both backends, skipping the port if it is not built."""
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


def real_world():
    """A real-verifier chain with two genesis notes, each behind its own (static) key."""
    alice = Wallet(seed=b"radix-w1-real-alice-v1", parameters=PARAMETERS)
    chain = Chain(parameters=PARAMETERS, depth=P.DEPTH)  # the real verifier
    chain.genesis(
        [(alice.accounts[0].public, 3_000), (alice.accounts[1].public, 4_000)]
    )
    alice.scan(chain)
    assert alice.balance == 7_000
    return alice, chain


@pytest.mark.slow
def test_a_two_input_spend_is_proven_and_verified_with_real_cryptography(backend):
    """W-1's done-when: a spend from two notes is built, proven and verified by the real chain.

    Real proofs, real verifier, real tags. Two inputs, two distinct tags, both noted as spent; the
    payee ends up with exactly the amount and the sender with exactly the change -- the balance
    relation holds across the whole spend, not per note.
    """
    alice, chain = real_world()
    bob = Wallet(seed=b"radix-w1-real-bob-v1", parameters=PARAMETERS)

    spend, indices = alice.build_spend(
        chain, bob.receiving_address(0), 6_000, 10, random.Random(3)
    )
    assert len(spend.input_values) == len(spend.rings) == len(spend.tags) == 2
    # P0-1b derives one class component per member instead of rewriting the rings, so the evidence
    # that the wallet built over the ledger's statement is `class_bits`, not `proof_rings`. A wallet
    # that skipped it would prove a raw statement the chain will not derive.
    assert spend.class_bits is not None, "the wallet must build over the class-row statement"
    assert len(set(spend.tag_bytes())) == 2

    payload = C.spend_to_wire(spend, indices)
    assert C.transaction_proof_bytes(payload) == 2 * encoded_proof_bytes(PARAMETERS) == 46_592

    identifier = chain.submit(spend, indices)  # real verification, both inputs
    block = chain.mine(timestamp=next_timestamp(chain))
    assert [C.transaction_id(tx) for tx in block.transactions] == [identifier]
    assert set(spend.tag_bytes()) <= chain.spent_tags

    bob.scan(chain)
    assert bob.balance == 6_000, "the payee receives the payment"
    alice.scan(chain)
    assert alice.balance == 990, "the sender keeps the change: 7,000 - 6,000 - 10"


@pytest.mark.slow
def test_an_honest_input_cannot_carry_a_forged_one(backend):
    """The soundness case W-1 must not break: combine an honest input with a forged value.

    The spend is built the pre-P0-1 way -- without the ledger's value classes -- so the real
    prover signs the lie over both inputs and the transaction is internally balanced. The real
    verifier derives a per-input statement and refuses it: the honest input's member is unchanged
    but the forged input's own member is shifted, so no accepted proof exists.
    """
    alice, chain = real_world()
    notes = (alice.accounts[0].notes[0], alice.accounts[1].notes[0])
    indices = tuple(
        tuple(chain.ring_for(note.key, random.Random(10 + position)))
        for position, note in enumerate(notes)
    )
    rings = tuple(tuple(chain.pool[position] for position in ring_) for ring_ in indices)

    forged = T.build_tagged_spend(
        PARAMETERS,
        secrets=tuple(note.secret for note in notes),
        publics=tuple(note.key for note in notes),
        rings=rings,
        # Input 1 is honest (3,000 for a 3,000 note); input 2 claims 10^9 for a 4,000 note.
        input_values=(3_000, 1_000_000_000),
        outputs=(Output(key=alice.accounts[2].public, value=1_000_002_990),),
        fee=10,
        anchor=chain.anchor,
        rng=random.Random(7),
    )
    assert forged.balanced
    assert forged.proof_rings is None, "the old construction signed the raw rings"

    with pytest.raises(ChainError, match="the ring signature does not verify"):
        chain.submit(forged, indices)
    assert chain.mempool == {}
    assert chain.spent_tags == set()
    assert prover.verify_tagged(PARAMETERS, T.value_bound(forged, chain.note_values())) is False
