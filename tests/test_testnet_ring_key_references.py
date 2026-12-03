"""PLAN S-4: ring references by key hash, not by position in a mutable pool.

THE DEFECT THIS FILE PINS
=========================
A spend used to carry `ring_indices`: one tuple of positions into `Chain.pool` per input. The
proof binds the resolved ring **keys** in order, so the positions were only ever a way to name
those keys -- and a position in a mutable list is not a stable way to do that. Two nodes can hold
the same key set in different pool orders and still agree on every block: the genesis anchor is a
digest over the allocation in canonical *sorted* order (`Chain.genesis`), while the ring pool is
built by appending the allocation in *caller* order. The audit fix (AUDIT-2 M-4 / consensus M-1)
required each position to be the first one holding its key, which closed an aliasing hole but
could not close this one: the canonical position of a key is still a function of pool order.

The reproduction below builds exactly that pair of chains. Before S-4 the same transaction
resolved to a different key set on the second node, and a proof that nothing had invalidated
failed verification. After S-4 the spend references each member by
`SHA256("radix/ring-key/v1" || encode(key))`, both nodes resolve the same ring, and the block is
accepted. `test_a_real_proof_survives_the_pool_reordering` (slow) shows the same thing with the
real lattice prover and verifier.

WHAT REPLACED THE POSITION RULES
================================
* the wire field is `ring_key_hashes`: one ordered tuple of **references** per input, in the
  order the proof binds the keys. A reference is the first `RING_REFERENCE_BYTES` (12) bytes of
  the key's SHA-256, carried as canonical unpadded base64url (PLAN F-2 shortened the wire form;
  S-4's full 32-byte hash is still what the pool and the persisted index use);
* resolution reads only the pool's *contents*, never its order (`chain.pool_reference_index`),
  so a rebuilt or reordered pool resolves the same references to the same keys;
* the position tuple is **not transmitted at all**. `spend_to_wire` ignores the caller's local
  positions and derives the payload from `spend.rings` -- the keys the proof binds -- so the wire
  and the proof cannot name different rings;
* distinctness, maturity and pool membership are stated on keys, where soundness lives.

This is a wire-format break: envelope version 5 (version 4 was S-4's 32-byte-hex form plus P0-1's
value binding; version 5 is the compact encoding of PLAN F-2). Every transaction written before
it, and every `chain.json` containing one, is invalid. The **signed message and the proof format
are unchanged**: the proof still binds the resolved ring keys, and only the way the wire *names*
those keys moved, so the Rust implementation needs no change. That is checked here by
`test_the_signed_message_is_unchanged_by_the_new_reference_form`.
"""

from __future__ import annotations

import hashlib
import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.tagged import TaggedSpend, build_tagged_spend, verify_tagged_spend

SOURCE = tuple(tuple([1] * C.SMILE.ring_degree) for _ in range(C.SMILE.matrix_rows))
DEST = tuple(tuple([2] * C.SMILE.ring_degree) for _ in range(C.SMILE.matrix_rows))
MINER = tuple(tuple([3] * C.SMILE.ring_degree) for _ in range(C.SMILE.matrix_rows))


@pytest.fixture
def codes(monkeypatch):
    """Stub the proof codec: these tests are about references, not lattice arithmetic."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def key(fill: int) -> tuple:
    return tuple(tuple([fill] * C.SMILE.ring_degree) for _ in range(C.SMILE.matrix_rows))


#: The same four notes, appended to the pool in two different orders. The genesis anchor sorts
#: the allocation, so both chains have the SAME block zero; only the pool order differs.
ORDER_A = [(key(1), 4000), (key(2), 1000), (key(3), 1000), (key(4), 1000)]
ORDER_B = [(key(4), 1000), (key(2), 1000), (key(1), 4000), (key(3), 1000)]


def statement_rings(spend, chain):
    """The value-adjusted rings the chain verifies a spend against (PLAN P0-1).

    The verifier hook in `_check_spend` is handed `tagged.value_bound(spend, note_values)`, not
    the spend as built, so a stub that reproduces the chain's ring binding must compare against
    the same statement.
    """
    from radix_testnet.tagged import value_bound

    return value_bound(spend, chain.note_values()).rings


def chain_with(allocations, *, verify=None):
    parameters = P.parameters()
    chain = C.Chain(
        parameters=parameters,
        depth=P.DEPTH,
        verify=verify if verify is not None else (lambda *args, **kwargs: True),
    )
    chain.genesis(allocations)
    return chain


def two_pool_orders(verify=None):
    return chain_with(ORDER_A, verify=verify), chain_with(ORDER_B, verify=verify)


def a_spend(chain, positions, *, value_in=4000, fee=10, tag_fill=1):
    """A balanced spend whose ring is resolved once, from `chain`, through `positions`."""
    ring_keys = tuple(chain.pool[position] for position in positions)
    return TaggedSpend(
        anchor=chain.anchor,
        input_values=(value_in,),
        rings=(ring_keys,),
        outputs=(Output(key=DEST, value=value_in - fee),),
        fee=fee,
        signatures=(None,),
        tags=((ring.constant(tag_fill),),),
    )


def wire_spend(chain, *, seed=5):
    positions = chain.ring_for(SOURCE, random.Random(seed))
    spend = a_spend(chain, positions)
    return spend, positions, C.spend_to_wire(spend, (positions,))


# ------------------------------------------------------------------ the reproduction
def test_the_reproduction_a_pool_reordering_no_longer_invalidates_a_valid_proof(codes):
    """S-4's done-when, as the exact pair of chains the defect needs.

    The two chains agree on block zero and hold the same key set; only the pool order differs.
    A spend built against the first is decoded against the second and must resolve to the same
    ring the proof binds. The verifier here is a stub that checks the one property the real
    verifier has which the defect exploits -- that it is handed the ring the proof was made over
    -- so the failure it would have shown is the real one without paying for the lattice proof.
    """
    chain_a, chain_b = two_pool_orders()
    assert chain_a.blocks[0].block_hash() == chain_b.blocks[0].block_hash(), (
        "the chains disagree on block zero, so pool order is the only difference"
    )
    assert set(chain_a.pool) == set(chain_b.pool), "the key sets differ"
    assert chain_a.pool != chain_b.pool, "this test needs two different pool orders"

    spend, positions, payload = wire_spend(chain_a)

    rebuilt, rebuilt_positions = C.spend_from_wire(
        payload, chain_b.pool, chain_b.depth, chain_b.rows
    )
    assert rebuilt.rings == spend.rings, (
        "a pool reordering changed the ring a transaction resolves to; this is the S-4 defect"
    )
    assert rebuilt.message() == spend.message()

    expected = statement_rings(spend, chain_b)
    ring_binding = lambda parameters, candidate: candidate.rings == expected
    chain_a.verify = ring_binding
    chain_b.verify = ring_binding
    identifier_b = chain_b.submit(rebuilt, rebuilt_positions)
    identifier_a = chain_a.submit(spend, (positions,))
    assert identifier_a == identifier_b == C.transaction_id(payload), (
        "the same spend has a different id on the two nodes"
    )


def test_a_block_mined_on_one_pool_order_is_accepted_by_the_other(codes):
    """The consensus consequence: a block is valid independently of the validator's pool order."""
    chain_a, chain_b = two_pool_orders()
    chain_a.miner_key = MINER
    # Difficulty is not what this test is about, and a genesis-target block would serialise the
    # 68 KB payload ~16,000 times inside the nonce loop. Both nodes are told to accept the easiest
    # target the chain ever allows, exactly as `tests/test_ledger_properties.py` does.
    chain_a.next_target = lambda: C.MAX_TARGET
    chain_b.next_target = lambda: C.MAX_TARGET
    spend, positions, _payload = wire_spend(chain_a)
    expected = statement_rings(spend, chain_b)
    ring_binding = lambda parameters, candidate: candidate.rings == expected
    chain_a.verify = ring_binding
    chain_b.verify = ring_binding

    chain_a.submit(spend, (positions,))
    block = chain_a.mine(timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL)

    chain_b.append(block)          # verifies, then enforces the block's state root
    assert chain_b.anchor == chain_a.anchor
    assert chain_b.outputs == chain_a.outputs
    assert chain_b.state_root() == chain_a.state_root()


# ------------------------------------------------------------------ the new references
def test_the_wire_names_keys_and_carries_no_positions(codes):
    chain = chain_with(ORDER_A)
    spend, _positions, payload = wire_spend(chain)

    assert payload["v"] == C.ENVELOPE_VERSION
    assert "ring_indices" not in payload
    references = payload["ring_key_hashes"]
    assert len(references) == 1 and len(references[0]) == C.DECOYS
    assert references[0] == [C.b64url_encode(C.ring_key_reference(member)) for member in spend.rings[0]]
    assert all(
        len(reference) == len(C.b64url_encode(bytes(C.RING_REFERENCE_BYTES)))
        for reference in references[0]
    )
    # A reference is the truncated key hash, not a second hash of the key: the pool's persisted
    # 32-byte identity is the same digest the reference starts with.
    assert C.ring_key_reference(spend.rings[0][0]) == C.ring_key_hash(spend.rings[0][0])[
        : C.RING_REFERENCE_BYTES
    ]


def test_the_payload_and_id_do_not_depend_on_the_callers_positions(codes):
    """`spend_to_wire` ignores its position argument; the payload is a function of the spend."""
    chain_a, chain_b = two_pool_orders()
    spend, positions_a, payload_a = wire_spend(chain_a)
    positions_b = chain_b.ring_for(SOURCE, random.Random(9))
    assert positions_a != positions_b, "the two nodes sampled the same local positions"

    payload_b = C.spend_to_wire(spend, (positions_b,))
    assert payload_b == payload_a
    assert C.transaction_id(payload_b) == C.transaction_id(payload_a)


def test_every_pool_permutation_resolves_the_same_ring(codes):
    """The done-when, exhaustively: resolution consumes the pool's contents, not its order."""
    chain = chain_with(ORDER_A)
    spend, _positions, payload = wire_spend(chain)

    rng = random.Random(11)
    for _ in range(5):
        shuffled = list(chain.pool)
        rng.shuffle(shuffled)
        assert shuffled != chain.pool
        rebuilt, _ = C.spend_from_wire(payload, shuffled, chain.depth, chain.rows)
        assert rebuilt.rings == spend.rings


def test_the_decoded_transaction_re_encodes_to_the_same_bytes_on_the_other_node(codes):
    """One spend, one id, one transaction root, whichever pool order a node holds."""
    chain_a, chain_b = two_pool_orders()
    _spend, _positions, payload = wire_spend(chain_a)

    rebuilt, rebuilt_positions = C.spend_from_wire(
        payload, chain_b.pool, chain_b.depth, chain_b.rows
    )
    assert C.spend_to_wire(rebuilt, rebuilt_positions) == payload
    assert C.transaction_id(C.spend_to_wire(rebuilt, rebuilt_positions)) == C.transaction_id(
        payload
    )


def test_the_reference_order_is_the_proofs_key_order(codes):
    """Reversing the references renames a different ring; the proof binds the sequence.

    This is why the wire field is a list and not a set: the ring signature's statement is the
    ordered sequence of keys, so a relay that reorders it has changed what is verified.
    """
    chain = chain_with(ORDER_A)
    spend, _positions, payload = wire_spend(chain)
    payload = dict(payload, ring_key_hashes=[list(reversed(payload["ring_key_hashes"][0]))])

    rebuilt, _ = C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)
    assert rebuilt.rings == (tuple(reversed(spend.rings[0])),)
    assert rebuilt.rings != spend.rings
    expected = statement_rings(spend, chain)
    chain.verify = lambda parameters, candidate: candidate.rings == expected
    with pytest.raises(C.ChainError, match="does not verify"):
        chain._check_spend(rebuilt)


def test_a_reference_that_names_no_pool_key_is_refused(codes):
    chain = chain_with(ORDER_A)
    _spend, _positions, payload = wire_spend(chain)
    payload = dict(payload, ring_key_hashes=[list(payload["ring_key_hashes"][0])])
    payload["ring_key_hashes"][0][0] = C.b64url_encode(C.ring_key_reference(key(99)))

    with pytest.raises(C.ChainError, match="not in the ring pool"):
        C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)


@pytest.mark.parametrize(
    "mangle, message",
    [
        # A reference is canonical unpadded base64url. Padding, whitespace and any non-alphabet
        # character are refused, and the decoded length must be exactly the reference width.
        (lambda reference: reference + "=", "not valid base64url"),
        (lambda reference: " " + reference, "not valid base64url"),
        (
            lambda reference: C.b64url_encode(bytes(C.RING_REFERENCE_BYTES - 1)),
            "must be 12 bytes",
        ),
        (lambda reference: "!" * 16, "not valid base64url"),
        (
            lambda reference: C.b64url_encode(bytes(C.RING_REFERENCE_BYTES + 1)),
            "must be 12 bytes",
        ),
        # A truncated spelling decodes but is not the canonical unpadded text of its bytes.
        (lambda reference: reference[:-1], "not canonical unpadded base64url"),
        (lambda reference: 5, "must be base64url text"),
    ],
)
def test_a_ring_reference_must_be_canonical_unpadded_base64url(codes, mangle, message):
    """One reference has one spelling, or one spend would have two transaction ids."""
    chain = chain_with(ORDER_A)
    _spend, _positions, payload = wire_spend(chain)
    payload = dict(payload, ring_key_hashes=[list(payload["ring_key_hashes"][0])])
    payload["ring_key_hashes"][0][0] = mangle(payload["ring_key_hashes"][0][0])

    with pytest.raises(C.ChainError, match=message):
        C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)


def test_two_keys_with_one_reference_are_refused_rather_than_guessed(codes, monkeypatch):
    """A digest collision makes resolution ambiguous; the node refuses instead of guessing.

    Unreachable with SHA-256, and cheap insurance: a guessed resolution would let two nodes verify
    different rings for the same transaction, which is the class of split this item removes.
    """
    chain = chain_with(ORDER_A)
    _spend, _positions, payload = wire_spend(chain)
    monkeypatch.setattr(
        C, "ring_key_hash", lambda candidate, p=None: b"\x00" * C.HASH_BYTES
    )
    with pytest.raises(C.ChainError, match="ambiguous"):
        C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)


def test_a_truncated_reference_collision_is_refused_even_when_the_full_hashes_differ(monkeypatch):
    """PLAN F-2's truncation has its own collision check, separate from the 32-byte hash one.

    The pool's identity is the full digest, so a truncation collision is invisible to the full-hash
    index; the wire index must detect it itself. Forced here by making the reference width zero, so
    every distinct key shares the empty prefix: the pool must refuse to build rather than resolve
    an ambiguous name. This is the branch that bounds the 12-byte choice (§docs/WIRE-V5.md §3).
    """
    monkeypatch.setattr(C, "RING_REFERENCE_BYTES", 0)
    pool = [key(1), key(2)]
    with pytest.raises(C.ChainError, match="ambiguous"):
        C.pool_reference_index(pool)
    with pytest.raises(C.ChainError, match="ambiguous"):
        C.KeyPool(pool).by_reference


def test_a_ring_reference_is_a_domain_separated_hash_of_the_encoded_key():
    encoded = C.encode_key(SOURCE)
    assert C.ring_key_hash(SOURCE) == hashlib.sha256(
        C.RING_KEY_HASH_DOMAIN + encoded
    ).digest()
    assert C.ring_key_reference(SOURCE) == C.ring_key_hash(SOURCE)[: C.RING_REFERENCE_BYTES]
    assert C.ring_key_hash(SOURCE) != hashlib.sha256(encoded).digest(), (
        "the reference is an undomained hash, so it could be confused with another 32-byte id"
    )
    assert C.ring_key_hash(SOURCE) != C.output_id(Output(key=SOURCE, value=1))
    assert C.ring_key_hash(tuple(tuple(poly) for poly in SOURCE)) == C.ring_key_hash(SOURCE)


def test_the_signed_message_is_unchanged_by_the_new_reference_form(codes):
    """The proof format did not move, only the wire's naming of the keys.

    The message a proof signs never contained the ring references; the proof binds the resolved
    keys itself. Resolving by hash therefore changes no signed byte and no proof byte, which is
    why the Rust implementation of the proof is untouched by this item.
    """
    chain = chain_with(ORDER_A)
    spend, _positions, payload = wire_spend(chain)
    rebuilt, _ = C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)

    assert rebuilt.message() == spend.message()
    assert rebuilt.tags == spend.tags
    assert rebuilt.input_values == spend.input_values
    assert rebuilt.anchor == spend.anchor


# ------------------------------------------------------------------ real cryptography
@pytest.mark.slow
def test_a_real_proof_survives_the_pool_reordering():
    """The reproduction with a real tagged proof and the real verifier -- no stubs at all.

    A proof is built over a ring sampled on the first chain, then handed to the second chain,
    which holds the same keys in a different order. Resolution by hash yields the ring the proof
    binds, so it verifies and the chain accepts it. The old positional resolution is computed too:
    with the same indices against the reordered pool the proof must fail, which is the failure
    this item exists to remove.
    """
    parameters = P.parameters()
    rng = random.Random(20261202)
    secret, public = RS.keygen(parameters, rng)
    other = [P.burned_key(1), P.burned_key(2)]
    order_a = [(public, 4000), (other[0], 1000), (other[1], 1000)]
    order_b = [(other[1], 1000), (public, 4000), (other[0], 1000)]

    chain_a = C.Chain(parameters=parameters, depth=P.DEPTH)   # real verifier
    chain_a.genesis(order_a)
    chain_b = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain_b.genesis(order_b)
    assert chain_a.blocks[0].block_hash() == chain_b.blocks[0].block_hash()
    assert set(chain_a.pool) == set(chain_b.pool)
    assert chain_a.pool != chain_b.pool

    positions = chain_a.ring_for(public, random.Random(5))
    ring_keys = tuple(chain_a.pool[position] for position in positions)
    spend = build_tagged_spend(
        parameters,
        secrets=(secret,),
        publics=(public,),
        rings=(ring_keys,),
        input_values=(4000,),
        outputs=(Output(key=P.burned_key(3), value=3990),),
        fee=10,
        anchor=chain_a.anchor,
        rng=random.Random(7),
        # PLAN P0-1: the proof binds the value-adjusted ring, derived from the anchor state's
        # value classes. Both chains hold the same notes (different pool order), so both derive
        # the same adjusted ring.
        note_values=chain_a.note_values(),
    )
    payload = C.spend_to_wire(spend, (positions,))

    rebuilt, rebuilt_positions = C.spend_from_wire(
        payload, chain_b.pool, chain_b.depth, chain_b.rows
    )
    assert rebuilt.rings == spend.rings

    # What the pre-S-4 wire would have handed this node: the same positions, a different pool order.
    old_style = TaggedSpend(
        anchor=spend.anchor,
        input_values=spend.input_values,
        rings=(tuple(chain_b.pool[position] for position in positions),),
        outputs=spend.outputs,
        fee=spend.fee,
        signatures=spend.signatures,
        tags=spend.tags,
    )
    assert old_style.rings != spend.rings, "the pool order did not actually change the ring"
    assert verify_tagged_spend(parameters, old_style) is False, (
        "the pre-fix positional resolution did not invalidate this proof, so the reproduction "
        "does not demonstrate the defect"
    )

    # A spend decoded from the wire carries no statement rings (that is derived state, and the
    # chain never trusts a peer for it), so verification applies the ledger's value classes.
    from radix_testnet.tagged import value_bound

    assert verify_tagged_spend(parameters, value_bound(rebuilt, chain_b.note_values())) is True
    identifier = chain_b.submit(rebuilt, rebuilt_positions)
    assert identifier == C.transaction_id(payload)
