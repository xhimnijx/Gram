"""Deterministic harness parameters, so a restart reproduces the same keys.

A real deployment takes its parameters from a reviewed manifest and its keys from
entropy. A harness wants neither: the node, the wallet and the tests must agree on
the same ring parameters every time they start, or nothing is reproducible.
"""

from __future__ import annotations

import hashlib
import random

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE

PARAMETER_SEED = b"radix-testnet-params-v1"
FAUCET_SEED = b"radix-testnet-faucet-v1"
DEPTH = 2
#: k' = 1. C2's third review priced both options: the tag's own collision instance is
#: 2^213 at k' = 1, 85 bits over target, while k' = 4 puts the target below
#: det^(1/n) and pays for a margin that is already there. Fewer rows also means fewer
#: module equations in s on top of pk = A s, which helps hiding. C1's original
#: recommendation of 4 was on collision grounds; C2's estimate shows 1 already clears
#: them.
TAG_ROWS = 1
#: Zero rows appended to the proved matrix (P0-1b, the value-class filter).
#:
#: One row is all it takes: the row is identically zero, so a member stamped with a non-zero
#: component on it is outside the image of the proved matrix and cannot be opened by any witness.
#: This is what binds a spend's declared value to the note it actually spends.
#:
#: It is NOT "exactly, with no hardness assumption": the step from "a proof verifies" to "a witness
#: relation exists" is SMILE's knowledge soundness (A3, assumed, not proven here), and the extracted
#: relation is relaxed by the challenge difference. An earlier version of this comment claimed
#: otherwise; the 2026-12-03 review showed it wrong. See `docs/SOUNDNESS-PROOFS.md` sections 2-3.
CLASS_ROWS = 1
GENESIS_NOTES = 4
GENESIS_VALUE = 1000


def parameters(
    seed: bytes = PARAMETER_SEED,
    depth: int = DEPTH,
    tag_rows: int = TAG_ROWS,
    class_rows: int = CLASS_ROWS,
) -> RS.Parameters:
    """The ring parameters every testnet process uses."""
    return RS.setup(random.Random(int.from_bytes(seed, "big")), depth, None, tag_rows, class_rows)


def faucet_seed(seed: bytes = FAUCET_SEED) -> bytes:
    """The seed every node derives its genesis allocation from.

    PUBLIC ON PURPOSE, and this is the honest statement of what that means: anyone who
    reads this file can derive the keys and spend the genesis coins. That is a faucet,
    not a launch. A mainnet needs an allocation specified and audited before genesis --
    a published seed is a testnet convenience, not a shortcut to be carried forward.
    """
    return seed


#: The genesis format version. Part of the committed allocation, so a change to the
#: allocation, the seed or the derivation cannot be silent -- it changes the commitment and
#: therefore block zero. A new genesis is a new version, never an edit.
GENESIS_VERSION = "v1"

#: The seed the genesis allocation is derived from.
#:
#: This used to be the BIP-39 test vector ("abandon ... about"). That was a mistake worth
#: naming: the phrase is in every BIP-39 tutorial, so the genesis key was the single most
#: guessable key in existence, and anyone who typed it into a wallet derived the funds. A
#: raw seed is not a mnemonic, so no published phrase derives it -- but see the warning
#: below, because that is not the same as being unspendable.
#:
#: An operator can replace it without touching code by setting `RADIX_GENESIS_SEED` to a
#: secret they hold. The default exists so that tests and a testnet are reproducible; a
#: launch must set it, and must not use this constant.
GENESIS_SEED = b"radix-testnet-genesis-v1"


def genesis_seed() -> bytes:
    """The seed in use: the operator's if they set one, otherwise the default.

    The environment variable is the whole difference between "a testnet anyone can spend"
    and "a genesis the operator controls", so it is read here rather than at a call site
    where it could be forgotten.
    """
    import os

    override = os.environ.get("RADIX_GENESIS_SEED", "")
    return override.encode("utf-8") if override else GENESIS_SEED


def genesis_phrase() -> str:
    """The genesis recovery phrase, **derived** rather than published.

    The node stores a phrase beside its chain and refuses to start without one, so the genesis
    wallet must have a phrase. This derives one from `genesis_seed()` instead of shipping the
    BIP-39 test vector: the difference is that no published mnemonic opens genesis, and the phrase
    is not printed in any tutorial anyone can type from memory.

    It is still derivable from this repository, which is the honest limitation recorded in
    `docs/GENESIS.md`: determinism and unspendability cannot both come from a constant in the tree.
    """
    from . import mnemonic as M

    entropy = hashlib.sha3_256(
        b"radix/genesis/phrase/" + GENESIS_VERSION.encode("ascii") + b"\x00" + genesis_seed()
    ).digest()[: M.entropy_for_word_count(12)]
    return M.to_mnemonic(entropy)


def genesis_wallet(parameters=None):
    """The wallet derived from `genesis_seed()` -- **it does not hold the genesis coins.**

    Kept because the node persists a recovery phrase and refuses to start without one, so a
    phrase must exist. Since the allocation is burned (see `genesis_allocations`), this wallet's
    balance against the shipped genesis is zero. Tests that need spendable genesis funds must use
    `spendable_allocations(wallet)` and say so.
    """
    from .wallet import Wallet

    return Wallet.from_mnemonic(
        genesis_phrase(), parameters or globals()["parameters"](), GENESIS_VERSION
    )


def burned_key(index: int = 0, p=None) -> tuple:
    """A genesis key produced by hash-to-key: **no secret exists for it.**

    `SHAKE256(domain || version || 0x00 || seed || index)` is read as `matrix_rows * ring_degree`
    little-endian u32 values, each reduced into the ring. This is the whole burn: a normal key is
    `A*s` for a sampled secret `s`, so somebody can sign for it. This key was never produced that
    way and no `s` is derived anywhere, so the coins it holds are unmovable by construction rather
    than by policy.

    Determinism is preserved -- every node computes the same key from the same seed -- which is why
    the allocation can still be derived instead of transmitted.
    """
    from radix_core.candidate_b.lattice.params import SMILE

    sm = SMILE if p is None else p
    material = (
        b"radix/genesis/key/"
        + GENESIS_VERSION.encode("ascii")
        + b"\x00"
        + genesis_seed()
        + int(index).to_bytes(4, "little")
    )
    raw = hashlib.shake_256(material).digest(sm.matrix_rows * sm.ring_degree * 4)
    values = [
        int.from_bytes(raw[offset : offset + 4], "little")
        for offset in range(0, len(raw), 4)
    ]
    q = sm.modulus
    key = tuple(
        tuple(values[row * sm.ring_degree + column] % q for column in range(sm.ring_degree))
        for row in range(sm.matrix_rows)
    )
    return key


def genesis_allocations(parameters=None):
    """The genesis allocation: **burned**, derived rather than transmitted.

    Every node computes this identically from the seed and version, so two nodes that have never
    spoken still agree on block zero. The keys come from `burned_key`, for which no secret exists,
    so nobody -- not the operator, not whoever reads this repository -- can spend genesis coins.

    This is the decision recorded in `docs/GENESIS.md`: a testnet faucet that anyone reading the
    tree can drain is worse than no faucet at all, because the first thing an auditor asks is who
    can move the premine.
    """
    return [(burned_key(0), GENESIS_VALUE * GENESIS_NOTES)]


def spendable_allocations(wallet, value: int | None = None):
    """An allocation that pays `wallet`, for **tests and examples only**.

    Deliberately named so that a reader of a test knows it is not the shipped genesis. The shipped
    genesis is burned; anything that needs to spend must be handed coins explicitly, which is what
    this does.
    """
    return [(wallet.accounts[0].public, GENESIS_VALUE * GENESIS_NOTES if value is None else value)]


def _canonical_allocation(allocations) -> bytes:
    """One serialisation of an allocation, so a commitment depends on the set not the order."""
    from radix_core.candidate_b.lattice import ring

    entries = []
    for key, value in allocations:
        encoded = b"".join(ring.encode(poly, SMILE) for poly in key)
        entries.append(encoded + int(value).to_bytes(8, "little"))
    return b"".join(sorted(entries))


def genesis_commitment(allocations=None, parameters=None, version: str | None = None) -> str:
    """The commitment every node and every third party must agree on.

    `sha256(domain || version || canonical allocation)`. It covers the version as well as
    the allocation, so bumping `GENESIS_VERSION` changes the commitment even if the
    allocation happens to repeat -- a genesis change can never be silent.
    """
    version = GENESIS_VERSION if version is None else version
    if allocations is None:
        allocations = genesis_allocations(parameters)
    material = (
        b"radix/genesis/v1"
        + version.encode("ascii")
        + b"\x00"
        + _canonical_allocation(allocations)
    )
    return hashlib.sha256(material).hexdigest()


def genesis_record(parameters=None) -> dict:
    """Everything a third party needs to reproduce and check block zero.

    Deliberately does not include the seed: a record is meant to be publishable, and the
    seed is the thing that must not be.
    """
    parameters = parameters or globals()["parameters"]()
    allocations = genesis_allocations(parameters)
    from .chain import Chain

    chain = Chain(parameters=parameters, depth=DEPTH, verify=lambda *a, **k: True)
    chain.genesis(allocations)
    return {
        "version": GENESIS_VERSION,
        "allocation": [
            [b"".join(ring.encode(poly) for poly in key).hex(), int(value)]
            for key, value in allocations
        ],
        "commitment": genesis_commitment(allocations, parameters),
        "genesis_block_hash": chain.blocks[0].block_hash().hex(),
        "value": GENESIS_VALUE * GENESIS_NOTES,
    }


def verify_genesis_record(record: dict, parameters=None) -> bool:
    """Reproduce the record from the version and seed alone, and compare.

    Returns False rather than raising: a record that does not match is a verdict, not an
    exception, and a caller checking a stranger's genesis should get a bool.
    """
    try:
        parameters = parameters or globals()["parameters"]()
        expected = genesis_record(parameters)
    except Exception:  # noqa: BLE001 - a malformed record is simply not verified
        return False
    for field in ("version", "commitment", "genesis_block_hash", "value"):
        if record.get(field) != expected[field]:
            return False
    return [list(entry) for entry in record.get("allocation", [])] == expected["allocation"]
