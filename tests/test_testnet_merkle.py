"""The Merkle tree from `docs/HEADER-COMMITMENTS.md`.

The properties that matter, tested rather than assumed:

- the root depends on the *set* of leaves, not their order;
- a promotion does not create the duplicate-last ambiguity;
- an inclusion proof verifies for a member and fails for a non-member;
- leaves are domain-separated from internal nodes.
"""

import pytest

from radix_testnet import merkle


def leaves(count: int) -> list[bytes]:
    return [merkle.leaf_hash(f"payload-{index}".encode()) for index in range(count)]


def test_order_does_not_change_the_root():
    """The reason leaves are sorted: two nodes with different arrival orders must agree."""
    sample = leaves(7)
    reversed_sample = list(reversed(sample))
    assert merkle.root(sample) == merkle.root(reversed_sample)


def test_an_empty_set_has_a_fixed_root():
    assert merkle.root([]) == merkle.empty_root()
    assert merkle.root([]) != merkle.root(leaves(1))


def test_different_sets_differ():
    assert merkle.root(leaves(3)) != merkle.root(leaves(4))
    sample = leaves(3)
    changed = [sample[0], sample[1], merkle.leaf_hash(b"different")]
    assert merkle.root(sample) != merkle.root(changed)


def test_promotion_does_not_admit_a_duplicate_last_ambiguity():
    """`[a,b,c]` and `[a,b,c,c]` must not share a root.

    Bitcoin's duplicate-last rule gives exactly that collision. This tree promotes the odd node
    instead, so a duplicated leaf is a different set and gets a different root.
    """
    sample = leaves(3)
    with_duplicate = sorted(sample) + [sorted(sample)[-1]]
    assert merkle.root(sample) != merkle.root(with_duplicate)


def test_a_leaf_cannot_be_mistaken_for_a_node():
    """Domain separation: the leaf hash of something is not the node hash of something."""
    payload = b"x" * 64
    assert merkle.leaf_hash(payload) != merkle._parent(payload[:32], payload[32:])


def test_a_short_leaf_is_refused():
    with pytest.raises(ValueError, match="32 bytes"):
        merkle.root([b"short"])


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 8, 13])
def test_an_inclusion_proof_verifies_for_every_member(count):
    sample = leaves(count)
    expected = merkle.root(sample)
    for target in sample:
        path = merkle.proof(sample, target)
        assert merkle.verify_proof(target, path, expected), f"proof failed for {target.hex()[:8]}"


def test_a_proof_for_a_non_member_fails():
    sample = leaves(5)
    expected = merkle.root(sample)
    intruder = merkle.leaf_hash(b"not in the block")
    with pytest.raises(ValueError, match="not in the tree"):
        merkle.proof(sample, intruder)
    # And a forged path does not verify.
    path = merkle.proof(sample, sample[0])
    assert not merkle.verify_proof(intruder, path, expected)


def test_a_tampered_path_fails():
    sample = leaves(6)
    expected = merkle.root(sample)
    path = merkle.proof(sample, sample[2])
    tampered = list(path)
    sibling, side = tampered[0]
    tampered[0] = (bytes([sibling[0] ^ 0xFF]) + sibling[1:], side)
    assert not merkle.verify_proof(sample[2], tampered, expected)


def test_root_of_payloads_hashes_the_payloads():
    assert merkle.root_of_payloads([b"a", b"b"]) == merkle.root(
        [merkle.leaf_hash(b"a"), merkle.leaf_hash(b"b")]
    )
