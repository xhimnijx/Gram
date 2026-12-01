"""Binary Merkle tree with sorted leaves, per `docs/HEADER-COMMITMENTS.md`.

The header used to commit to `str(len(transactions))`, so two blocks with different spends hashed
identically and proof of work secured an ordering of hashes rather than a ledger. This is the
structure that fixes it.

Two details are deliberate and both are departures from Bitcoin:

- **Leaves are sorted by hash** before the tree is built, so the root depends on the *set* of
  spends rather than on the order a block producer happened to place them. Two nodes that receive
  the same transactions in different orders build the same root.
- **An odd node is promoted, not duplicated.** Bitcoin's duplicate-last rule admits a
  second-preimage ambiguity: a tree over `[a, b, c]` and one over `[a, b, c, c]` can share a root.
  This is a new format, so the ambiguity is avoided rather than inherited.

Every hash is domain-separated (leaf, internal node, empty root) so that a leaf hash cannot be
reinterpreted as an internal node.
"""

from __future__ import annotations

import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_PREFIX = b"\x02"


def _hash(prefix: bytes, payload: bytes) -> bytes:
    return hashlib.sha3_256(prefix + payload).digest()


def leaf_hash(payload: bytes) -> bytes:
    """The hash of one committed item."""
    return _hash(LEAF_PREFIX, payload)


def empty_root() -> bytes:
    """The root of an empty set: a fixed constant, not the hash of nothing."""
    return _hash(EMPTY_PREFIX, b"")


def _parent(left: bytes, right: bytes) -> bytes:
    return _hash(NODE_PREFIX, left + right)


def root(leaves: list[bytes]) -> bytes:
    """The Merkle root of `leaves`, which must already be leaf hashes.

    Raises if a leaf is not 32 bytes: a short leaf would make the concatenation in `_parent`
    ambiguous, which is the same class of bug as an unpadded length prefix.
    """
    if not leaves:
        return empty_root()
    for leaf in leaves:
        if len(leaf) != 32:
            raise ValueError(f"a leaf must be 32 bytes, got {len(leaf)}")

    level = sorted(leaves)
    while len(level) > 1:
        next_level = []
        for index in range(0, len(level) - 1, 2):
            next_level.append(_parent(level[index], level[index + 1]))
        if len(level) % 2:
            # Promoted, not duplicated.
            next_level.append(level[-1])
        level = next_level
    return level[0]


def root_of_payloads(payloads: list[bytes]) -> bytes:
    """Convenience: hash each payload and take the root of the set."""
    return root([leaf_hash(payload) for payload in payloads])


def proof(leaves: list[bytes], target: bytes) -> list[tuple[bytes, bool]]:
    """An inclusion proof for `target`, as `(sibling, sibling_is_right)` pairs.

    The leaf's canonical position is its index in the sorted order, which is why the proof does not
    also need to carry an index: the verifier sorts nothing, it walks the path.
    """
    if target not in leaves:
        raise ValueError("the target is not in the tree")
    level = sorted(leaves)
    position = level.index(target)
    path: list[tuple[bytes, bool]] = []

    while len(level) > 1:
        if position % 2:
            sibling = level[position - 1]
            path.append((sibling, False))
        elif position + 1 < len(level):
            sibling = level[position + 1]
            path.append((sibling, True))
        else:
            # This node is promoted; it has no sibling and the level carries it up unchanged.
            path.append((b"", False))
        next_level = []
        for index in range(0, len(level) - 1, 2):
            next_level.append(_parent(level[index], level[index + 1]))
        if len(level) % 2:
            next_level.append(level[-1])
        position //= 2
        level = next_level

    return path


def verify_proof(leaf: bytes, path: list[tuple[bytes, bool]], expected: bytes) -> bool:
    """Recompute the root from a leaf and its path, and compare."""
    current = leaf
    for sibling, sibling_is_right in path:
        if sibling == b"":
            # Promoted node: it did not combine at this level.
            continue
        current = _parent(current, sibling) if sibling_is_right else _parent(sibling, current)
    return current == expected
