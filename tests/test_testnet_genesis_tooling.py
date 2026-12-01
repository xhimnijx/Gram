"""L-8: deterministic, versioned genesis with no published wallet behind it.

The defect this closes: the genesis allocation was derived from the **BIP-39 test vector**
("abandon abandon ... about"), the phrase printed in every BIP-39 tutorial. The genesis key was
therefore the most guessable key in existence, and anyone who typed that phrase into a wallet held
the chain's first coins.

What is true now:

- the allocation is derived from a raw seed plus `GENESIS_VERSION`, not from a mnemonic, so **no
  published phrase derives the genesis key**;
- the allocation is committed by `sha256(domain || version || canonical allocation)`, so a change
  to the allocation, the seed or the version cannot be silent;
- `genesis_record()` publishes everything a third party needs — allocation, commitment, genesis
  block hash — and deliberately **not** the seed;
- an operator can replace the seed with `RADIX_GENESIS_SEED` and hold a genesis nobody else can
  spend.

What is still true, and is stated rather than hidden: with the default seed committed in this
repository, a reader can still derive the genesis key. That is a faucet, not a launch — the same
honest limitation the old docstring carried — and `docs/GENESIS.md` says what a launch must change.
"""

import os
import pathlib
import subprocess
import sys

import pytest

from radix_testnet import params as P
from radix_testnet.wallet import Wallet

REPO = pathlib.Path(__file__).resolve().parent.parent


def three_independent_derivations():
    """Three separate interpreters, each deriving the genesis from scratch."""
    script = (
        "from radix_testnet import params as P;"
        "print(P.genesis_record()['commitment']);"
        "print(P.genesis_record()['genesis_block_hash'])"
    )
    results = []
    for _ in range(3):
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            timeout=300,
            check=True,
        )
        results.append(completed.stdout.strip().splitlines())
    return results


def test_three_independent_parties_reproduce_the_same_genesis():
    """The item's done-when, taken literally: three fresh interpreters must agree.

    A single-process test would only show that the function is not random. Three processes show
    that nothing depends on import order, process state or a cached RNG.
    """
    results = three_independent_derivations()
    commitments = {entry[0] for entry in results}
    hashes = {entry[1] for entry in results}

    assert len(commitments) == 1, f"three parties derived different commitments: {commitments}"
    assert len(hashes) == 1, f"three parties derived different genesis blocks: {hashes}"
    assert commitments.pop() == P.genesis_record()["commitment"]


def test_the_genesis_is_versioned():
    assert P.GENESIS_VERSION, "a genesis with no version cannot be changed visibly"


def test_the_commitment_covers_the_version():
    """Bumping the version must change the commitment even if the allocation repeats."""
    allocations = P.genesis_allocations()
    first = P.genesis_commitment(allocations, version="v1")
    second = P.genesis_commitment(allocations, version="v2")
    assert first != second


def test_the_commitment_covers_the_allocation():
    allocations = P.genesis_allocations()
    changed = [(allocations[0][0], allocations[0][1] + 1)]
    assert P.genesis_commitment(allocations) != P.genesis_commitment(changed)


def test_the_commitment_does_not_depend_on_allocation_order():
    """A commitment over a set must not change because a list was reordered."""
    allocations = P.genesis_allocations()
    doubled = allocations + [(allocations[0][0], 5)]
    assert P.genesis_commitment(doubled) == P.genesis_commitment(list(reversed(doubled)))


def test_the_record_does_not_leak_the_seed():
    record = P.genesis_record()
    serialised = repr(record)
    assert P.genesis_seed().decode("utf-8", "ignore") not in serialised
    assert "seed" not in serialised.lower()


def test_a_good_record_verifies_and_a_tampered_one_does_not():
    record = P.genesis_record()
    assert P.verify_genesis_record(record) is True
    for field, wrong in (
        ("commitment", "00" * 32),
        ("genesis_block_hash", "11" * 32),
        ("value", record["value"] + 1),
        ("version", "v2"),
    ):
        assert P.verify_genesis_record(dict(record, **{field: wrong})) is False, field


def test_a_malformed_record_returns_false_rather_than_raising():
    assert P.verify_genesis_record({}) is False
    assert P.verify_genesis_record({"allocation": "not a list"}) is False


# ------------------------------------------------- no published mnemonic derives it


def test_the_bip39_test_vector_does_not_derive_the_genesis_key():
    """The defect in one test.

    The genesis used to be `Wallet.from_mnemonic("abandon ... about")`. If that phrase still
    derived the allocation key, the fix would be cosmetic.
    """
    phrase = (
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon about"
    )
    from_vector = Wallet.from_mnemonic(phrase, P.parameters())
    genesis_key = P.genesis_allocations()[0][0]

    assert from_vector.accounts[0].public != genesis_key, (
        "the BIP-39 test vector still derives the genesis allocation key"
    )


def test_no_mnemonic_in_the_repository_derives_the_genesis_key():
    """Stronger than the phrase above: sweep every mnemonic-shaped string in the tree.

    A phrase written into a test fixture or a docstring would be just as public as the BIP-39
    vector, so the check is over the repository rather than over one constant.

    The BIP-39 vector is always checked, so the test cannot pass by finding nothing; the sweep of
    the tree is then additional. A repository containing **no** valid mnemonic is the desired
    state, not a failed search, so the sweep requires that it examined candidates rather than that
    it found a valid phrase.
    """
    from radix_testnet import mnemonic as M

    phrase = (
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon about"
    )
    genesis_key = P.genesis_allocations()[0][0]
    parameters = P.parameters()

    candidates = {phrase}
    scanned = 0
    for path in REPO.rglob("*.py"):
        if ".git" in path.parts or "__pycache__" in path.parts:
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            for quoted in line.split('"')[1::2]:
                scanned += 1
                if quoted.count(" ") >= 11:
                    candidates.add(quoted)

    assert scanned > 100, f"the sweep examined only {scanned} quoted strings"

    checked = 0
    for candidate in candidates:
        try:
            M.to_entropy(M.normalise(candidate))
        except Exception:  # noqa: BLE001 - not a valid phrase, so it derives nothing
            continue
        checked += 1
        derived = Wallet.from_mnemonic(candidate, parameters)
        assert derived.accounts[0].public != genesis_key, (
            f"a mnemonic in the repository derives the genesis key: {candidate[:24]}..."
        )

    assert checked >= 1, "even the BIP-39 vector was not checked; the guard is broken"


# ----------------------------------------------------------- operator-controlled genesis


def test_an_operator_seed_changes_the_genesis(monkeypatch):
    """The mechanism that makes a launch different from a testnet."""
    before = P.genesis_record()["commitment"]
    monkeypatch.setenv("RADIX_GENESIS_SEED", "a seed only the operator knows")
    after = P.genesis_record()["commitment"]

    assert before != after, (
        "RADIX_GENESIS_SEED did not change the genesis, so an operator cannot control it"
    )


def test_the_default_seed_is_used_when_no_operator_seed_is_set(monkeypatch):
    monkeypatch.delenv("RADIX_GENESIS_SEED", raising=False)
    assert P.genesis_seed() == P.GENESIS_SEED


def test_the_operator_seed_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("RADIX_GENESIS_SEED", "operator-secret")
    assert P.genesis_seed() == b"operator-secret"
