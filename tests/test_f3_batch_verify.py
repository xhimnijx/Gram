"""F-3: the batch/parallel verifier must agree with the shipped sequential verifier.

Verification is a security boundary. A fast verifier that accepts what the sequential one
rejects is a catastrophe, and a batch path makes that failure mode easier to reach: N proofs
share one process, one decode, one thread pool, and one output stream. This module exists so
that the fast path cannot disagree with the shipped path quietly.

What is asserted, against **real tagged proofs** (the Rust prover, the testnet's parameters,
the value-adjusted statements `Chain._check_spend` actually verifies):

* the positive: every proof of a block verifies on both paths;
* the negatives: a tampered proof, a substituted decoy, a mismatched tag and a wrong anchor
  are each rejected by both paths, and by every thread count;
* the isolation property: one bad proof in a batch flips *only* its own verdict (a batch that
  returns a single all-or-nothing answer, or that stops at the first failure, would hide
  verdicts and is refused);
* determinism: the same request serialises byte-identically, the same entries give the same
  verdicts at 1..12 threads, and the same request run twice through two processes gives the
  same output;
* the seam: the batch path's fast encoders produce byte-identical consensus bytes to the
  reference encoders, a malformed batch *request* exits 2 rather than answering, and an
  undecodable *proof* is a verdict of 0 without taking its neighbours down;
* an independent implementation: the Python reference verifier agrees on a tagged spend.

Skipped, not failed, when the Rust binaries are not built or are stale -- the same convention
as `test_testnet_rust_backend.py`, and `stale()` is reported by name because a stale binary's
failures read as cryptographic defects.
"""

from __future__ import annotations

import hashlib
import random
import subprocess

import pytest

from radix_core.candidate_b.lattice import batch_verify as BV
from radix_core.candidate_b.lattice import ring as LATTICE_RING
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import prover, rust_backend, tagged as T
from radix_testnet.wallet import Wallet

pytestmark = pytest.mark.slow

SEED_WALLET = b"radix-f3-differential-wallet-v1"
SEED_RECIPIENT = b"radix-f3-recipient-wallet-v1"


def _require_rust(*, batch: bool) -> None:
    """Skip with the *reason* (unbuilt / stale) the way the repo's Rust seam tests do."""
    if not rust_backend.available():
        reason = rust_backend.stale()
        if reason:
            pytest.skip(f"the Rust verifier is STALE, not built: {reason}")
        pytest.skip(f"the Rust verifier is not built: {rust_backend.binary_path()}")
    if batch and not BV.available():
        reason = BV.stale()
        if reason:
            pytest.skip(f"the batch verifier is STALE, not built: {reason}")
        pytest.skip(f"the batch verifier is not built: {BV.binary_path()}")


def funded_chain(accounts: int) -> tuple[Wallet, C.Chain]:
    """A chain whose genesis pays account `i` exactly `1000 + i`, so each note is spendable once.

    The shipped genesis is burned (`params.genesis_allocations`), so a test that needs a real
    spend has to fund its wallet explicitly. Distinct values make coin selection deterministic:
    an exact target can only be one note.
    """
    parameters = P.parameters()
    wallet = Wallet(seed=SEED_WALLET, parameters=parameters)
    wallet.extend(accounts)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)  # the real Rust verifier
    allocations = [(wallet.accounts[i].public, 1000 + i) for i in range(accounts)]
    chain.genesis(allocations)
    wallet.scan(chain)
    return wallet, chain


def build_spends(count: int, *, inputs: int | None = None) -> tuple[dict, list, list]:
    """Build real tagged spends and return `(parameters, bounded_spends, payloads)`.

    `inputs=2` builds one two-input spend instead (target > one note, so coin selection must
    take two), which is the case a per-spend batch can parallelise inside one transaction.
    """
    parameters = P.parameters()
    wallet, chain = funded_chain(max(count, 6))
    recipient = Wallet(seed=SEED_RECIPIENT, parameters=parameters).receiving_address(0)
    payloads, spends, bound = [], [], []
    if inputs == 2:
        spend, indices = wallet.build_spend(chain, recipient, 1501, 1, random.Random(9100))
        payloads.append(C.spend_to_wire(spend, indices))
        spends.append(spend)
    else:
        for index in range(count):
            note_value = 1000 + index
            spend, indices = wallet.build_spend(
                chain, recipient, note_value - 1, 1, random.Random(9000 + index)
            )
            payloads.append(C.spend_to_wire(spend, indices))
            spends.append(spend)
    # The chain derives the value-adjusted statement itself; the test must verify exactly that
    # statement, not the builder's `proof_rings` copy (tagged.py's module docstring).
    note_values = chain.note_values()
    for spend in spends:
        bound.append(T.value_bound(spend, note_values))
    return parameters, bound, payloads


@pytest.fixture(scope="module")
def rig():
    """Four real one-input spends and their entries -- one full block's worth of proofs."""
    _require_rust(batch=True)
    started = prover.BACKEND
    prover.set_backend("rust")
    try:
        parameters, bound, payloads = build_spends(4)
        entries = []
        for spend in bound:
            entries.extend(BV.tagged_spend_entries(parameters, spend))
        yield {
            "parameters": parameters,
            "bound": bound,
            "payloads": payloads,
            "entries": entries,
        }
    finally:
        prover.set_backend(started.value)


@pytest.fixture(scope="module")
def two_input_rig():
    """One two-input spend: a batch of two proofs for one transaction."""
    _require_rust(batch=True)
    started = prover.BACKEND
    prover.set_backend("rust")
    try:
        parameters, bound, payloads = build_spends(1, inputs=2)
        entries = BV.tagged_spend_entries(parameters, bound[0])
        yield {"parameters": parameters, "spend": bound[0], "entries": entries}
    finally:
        prover.set_backend(started.value)


# ------------------------------------------------------------------ the seam's byte-level contract
def test_fast_encoders_match_the_reference_encoders(rig):
    """The batch path's `array`-based packers must produce the consensus bytes, not similar ones.

    A proof's encoded bytes are hashed into the transaction id and into the transaction Merkle
    root, so one wrong byte is a consensus split, not a performance regression. Every
    polynomial of a real proof is compared, not a sample.
    """
    parameters = rig["parameters"]
    proof = rig["entries"][0].proof
    assert BV._encode_proof(proof, SMILE) == proof.encode()
    polys = tuple(proof.commitment) + (proof.h, proof.omega)
    assert len(polys) == len(proof.commitment) + 2
    for index, poly in enumerate(polys):
        assert BV._pack_poly(poly, SMILE) == LATTICE_RING.encode(poly), f"poly {index}"
    assert BV._encode_bounded(proof.response_prime, SMILE) == S.encode_bounded(
        proof.response_prime
    )
    assert BV._encode_bounded(proof.response, SMILE) == S.encode_bounded(proof.response)
    # The whole request is deterministic from the same inputs.
    first = BV.batch_request(parameters.keys, rig["entries"])
    second = BV.batch_request(parameters.keys, rig["entries"])
    assert first == second
    assert len(first) > 1_000_000


def test_the_batch_binary_reports_one_verdict_per_proof(rig, tmp_path):
    """One line per proof, request order. A different count or a different alphabet is refused."""
    parameters = rig["parameters"]
    request = BV.batch_request(parameters.keys, rig["entries"])
    path = tmp_path / "request.bin"
    path.write_bytes(request)
    outcome = subprocess.run(
        [str(BV.binary_path()), str(path), "--threads", "2"], capture_output=True, check=False
    )
    assert outcome.returncode == 0, outcome.stderr[-500:]
    assert outcome.stdout == b"1\n" * len(rig["entries"])
    # The strict decoder refuses anything that is not exactly one verdict per proof.
    with pytest.raises(BV.BatchVerifyError):
        BV.parse_verdicts(b"1\n", len(rig["entries"]))
    with pytest.raises(BV.BatchVerifyError):
        BV.parse_verdicts(b"1\n2\n", 2)
    with pytest.raises(BV.BatchVerifyError):
        BV.parse_verdicts(b"yes\nno\n", 2)


def test_a_malformed_request_is_refused_not_answered(rig, tmp_path):
    """Truncation and a bad magic mean exit 2 ('the request is wrong'), not a verdict list.

    That distinction is the shipped seam's (`verify_request.rs`): a node must be able to tell
    "this proof is invalid" from "this node has a bug", and a batch that answered `0` for a
    corrupted request would blur them.
    """
    parameters = rig["parameters"]
    request = BV.batch_request(parameters.keys, rig["entries"])
    cases = {
        "bad magic": b"RADIXVB2" + request[8:],
        "truncated header": request[:20],
        "truncated body": request[: len(request) - 1000],
        "trailing bytes": request + b"junk",
    }
    for name, corrupted in cases.items():
        path = tmp_path / f"{abs(hash(name))}.bin"
        path.write_bytes(corrupted)
        outcome = subprocess.run(
            [str(BV.binary_path()), str(path)], capture_output=True, check=False
        )
        assert outcome.returncode == 2, f"{name}: exit {outcome.returncode}"
        assert outcome.stderr, f"{name}: exit 2 must say why"


def test_a_batch_is_one_parameter_set(rig):
    """The format carries the keys and the matrix once, so mixed shapes are refused loudly."""
    parameters = rig["parameters"]
    entry = rig["entries"][0]
    standard = entry.statement
    # Same shape, different last row: the batch format would have to carry two matrices, and it
    # carries one, so this must be refused rather than silently verified against the wrong A.
    altered = S.Statement(
        matrix=standard.matrix[:-1] + (standard.matrix[0],),
        keys=standard.keys,
        depth=standard.depth,
    )
    differing = BV.BatchEntry(statement=altered, proof=entry.proof, message=entry.message)
    with pytest.raises(BV.BatchShapeError):
        BV.verify_batch(parameters.keys, [entry, differing])
    # A statement whose height disagrees with the keys is refused too. A four-row parameter set
    # cannot describe a five-row tagged statement: the request carries one key height.
    smaller_keys = S.setup(random.Random(4242), 2, SMILE, row_count=4)
    with pytest.raises(BV.BatchShapeError):
        BV.verify_batch(smaller_keys, [entry])
    assert BV.verify_batch(parameters.keys, []) == []


# ------------------------------------------------------------------------- valid proofs agree
def test_every_block_proof_verifies_on_both_paths(rig):
    parameters = rig["parameters"]
    shipped = [
        rust_backend.verify(
            parameters.keys, entry.statement, entry.proof, entry.message
        )
        for entry in rig["entries"]
    ]
    assert shipped, "the fixture must have entries"
    assert all(shipped), "the shipped verifier rejected an honestly built proof"
    batch = BV.verify_batch(parameters.keys, rig["entries"], threads=4)
    assert batch == shipped


def test_verify_tagged_spends_matches_the_shipped_spend_verifier(rig):
    """The whole-spend convenience returns the shipped per-spend answer, for every spend."""
    parameters = rig["parameters"]
    shipped = [
        rust_backend.verify_tagged_spend(parameters, spend) for spend in rig["bound"]
    ]
    assert all(shipped)
    batch = BV.verify_tagged_spends(parameters, rig["bound"], threads=4)
    assert batch == shipped


def test_a_two_input_spend_is_one_batch(two_input_rig):
    """A spend's inputs are independent proofs: the batch verifies both in one call."""
    parameters = two_input_rig["parameters"]
    spend = two_input_rig["spend"]
    assert len(two_input_rig["entries"]) == 2
    assert rust_backend.verify_tagged_spend(parameters, spend) is True
    assert BV.verify_tagged_spends(parameters, [spend], threads=2) == [True]
    assert BV.verify_batch(parameters.keys, two_input_rig["entries"], threads=2) == [True, True]
    # And the negative: tamper one of the two inputs only.
    entries = list(two_input_rig["entries"])
    original = entries[0].proof
    response = list(original.response)
    coefficient = list(response[0])
    coefficient[0] = (coefficient[0] + 1) % SMILE.modulus
    response[0] = tuple(coefficient)
    entries[0] = BV.BatchEntry(
        statement=entries[0].statement,
        proof=S.Proof(
            commitment=original.commitment,
            h=original.h,
            omega=original.omega,
            challenge=original.challenge,
            challenge_prime=original.challenge_prime,
            response_prime=original.response_prime,
            response=tuple(response),
        ),
        message=entries[0].message,
    )
    assert BV.verify_batch(parameters.keys, entries, threads=2) == [False, True]


# -------------------------------------------------------------------------------- negatives
def _tampered(entry):
    original = entry.proof
    response = list(original.response)
    coefficient = list(response[0])
    coefficient[0] = (coefficient[0] + 1) % SMILE.modulus
    response[0] = tuple(coefficient)
    return BV.BatchEntry(
        statement=entry.statement,
        proof=S.Proof(
            commitment=original.commitment,
            h=original.h,
            omega=original.omega,
            challenge=original.challenge,
            challenge_prime=original.challenge_prime,
            response_prime=original.response_prime,
            response=tuple(response),
        ),
        message=entry.message,
    )


def _substituted_decoy(entry):
    substituted = list(entry.statement.keys)
    # A single decoy replaced by a different key; the honest member is untouched, so only the
    # ring binding can reject this -- and it must.
    substituted[512] = tuple(
        tuple((value + 1) % SMILE.modulus for value in poly) for poly in substituted[512]
    )
    return BV.BatchEntry(
        statement=S.Statement(
            matrix=entry.statement.matrix,
            keys=tuple(substituted),
            depth=entry.statement.depth,
        ),
        proof=entry.proof,
        message=entry.message,
    )


def _wrong_anchor(entry):
    return BV.BatchEntry(
        statement=entry.statement,
        proof=entry.proof,
        message=hashlib.shake_256(entry.message).digest(32),
    )


def test_a_tampered_proof_is_rejected_by_both_paths(rig):
    parameters = rig["parameters"]
    bad = _tampered(rig["entries"][0])
    assert rust_backend.verify(parameters.keys, bad.statement, bad.proof, bad.message) is False
    for threads in (1, 2, 3, 6, 12):
        assert BV.verify_batch(parameters.keys, [bad], threads=threads) == [False]


def test_a_substituted_decoy_is_rejected_by_both_paths(rig):
    parameters = rig["parameters"]
    bad = _substituted_decoy(rig["entries"][0])
    assert rust_backend.verify(parameters.keys, bad.statement, bad.proof, bad.message) is False
    for threads in (1, 2, 4, 8):
        assert BV.verify_batch(parameters.keys, [bad], threads=threads) == [False]


def test_a_mismatched_tag_is_rejected_by_both_paths(rig):
    """The same proof against another transaction's tagged statement: the tag is part of it."""
    parameters = rig["parameters"]
    other_statement = rig["entries"][1].statement
    first = rig["entries"][0]
    bad = BV.BatchEntry(
        statement=other_statement, proof=first.proof, message=first.message
    )
    assert rust_backend.verify(parameters.keys, bad.statement, bad.proof, bad.message) is False
    for threads in (1, 2, 4, 8):
        assert BV.verify_batch(parameters.keys, [bad], threads=threads) == [False]


def test_a_wrong_anchor_is_rejected_by_both_paths(rig):
    parameters = rig["parameters"]
    bad = _wrong_anchor(rig["entries"][0])
    assert rust_backend.verify(parameters.keys, bad.statement, bad.proof, bad.message) is False
    for threads in (1, 2, 4, 8):
        assert BV.verify_batch(parameters.keys, [bad], threads=threads) == [False]


def test_one_bad_proof_does_not_contaminate_its_neighbours(rig):
    """Per-entry verdicts, in request order. This is the property a batch check must not lose."""
    parameters = rig["parameters"]
    good_a = rig["entries"][0]
    good_b = rig["entries"][1]
    bad = _tampered(good_b)
    forward = BV.verify_batch(parameters.keys, [good_a, bad, good_b], threads=4)
    assert forward == [True, False, True]
    backward = BV.verify_batch(parameters.keys, [good_b, bad, good_a], threads=4)
    assert backward == [True, False, True]
    # A duplicate of a valid entry is a valid entry: no result is keyed by statement identity.
    assert BV.verify_batch(parameters.keys, [good_a, good_a, good_b], threads=3) == [
        True,
        True,
        True,
    ]


def test_an_undecodable_proof_is_a_verdict_not_an_abort(rig):
    """A proof whose bytes do not decode is `0`; its neighbours must still get verdicts."""
    parameters = rig["parameters"]
    original = rig["entries"][0].proof
    undecodable = S.Proof(
        commitment=original.commitment,
        h=original.h,
        omega=original.omega,
        challenge=original.challenge,
        challenge_prime=original.challenge_prime,
        response_prime=(),  # wrong wire length: ProofWire::decode must fail closed
        response=original.response,
    )
    entries = [
        rig["entries"][0],
        BV.BatchEntry(
            statement=rig["entries"][0].statement,
            proof=undecodable,
            message=rig["entries"][0].message,
        ),
        rig["entries"][2],
    ]
    assert BV.verify_batch(parameters.keys, entries, threads=2) == [True, False, True]


# ------------------------------------------------------------------------- determinism / cores
def test_verdicts_are_identical_at_every_thread_count(rig):
    """The same block must produce the same accept/reject regardless of core count or order.

    The entries include a negative, so a thread-count-dependent answer cannot hide behind
    "everything is true anyway".
    """
    parameters = rig["parameters"]
    entries = [
        rig["entries"][0],
        _tampered(rig["entries"][1]),
        rig["entries"][2],
        _wrong_anchor(rig["entries"][3]),
        rig["entries"][1],
    ]
    expected = [True, False, True, False, True]
    results = {}
    for threads in (1, 2, 3, 4, 6, 8, 12):
        results[threads] = BV.verify_batch(parameters.keys, entries, threads=threads)
        assert results[threads] == expected, f"{threads} threads changed a verdict"
    assert len({tuple(verdicts) for verdicts in results.values()}) == 1


def test_the_same_request_run_twice_answers_the_same(rig, tmp_path):
    """Two processes, same request bytes, same stdout. No time-, order- or scheduling-dependence."""
    parameters = rig["parameters"]
    request = BV.batch_request(parameters.keys, rig["entries"])
    path = tmp_path / "request.bin"
    path.write_bytes(request)
    outputs = []
    for threads in ("1", "12"):
        outcome = subprocess.run(
            [str(BV.binary_path()), str(path), "--threads", threads],
            capture_output=True,
            check=False,
        )
        assert outcome.returncode == 0, outcome.stderr[-500:]
        outputs.append(outcome.stdout)
    assert outputs[0] == outputs[1] == b"1\n" * len(rig["entries"])


def test_the_python_reference_verifier_agrees(rig):
    """The independent implementation behind the port must agree, on a real tagged spend.

    Slow (the CPython verifier is tens of seconds per depth-2 proof), which is why this is one
    input. It anchors the Rust port and the batch path to something that did not descend from
    either: the honest statement verifies; a statement whose signed message changed does not.
    """
    import dataclasses

    parameters = rig["parameters"]
    spend = rig["bound"][0]
    assert T.verify_tagged_spend(parameters, spend) is True
    entries = BV.tagged_spend_entries(parameters, spend)
    assert BV.verify_batch(parameters.keys, entries, threads=1) == [True]

    # The same spend, re-anchored: the message inside the proof no longer matches. Both the
    # reference verifier and the batch verifier must refuse it.
    different_anchor = bytes((value + 1) % 256 for value in spend.anchor)
    reanchored = dataclasses.replace(spend, anchor=different_anchor)
    assert T.verify_tagged_spend(parameters, reanchored) is False
    bad_entries = BV.tagged_spend_entries(parameters, reanchored)
    assert BV.verify_batch(parameters.keys, bad_entries, threads=1) == [False]
