"""Binary SHA-256 Merkle trees with inclusion proofs.

Leaves and interior nodes are domain-separated (0x00 / 0x01 prefixes, as in
RFC 6962) so an interior node can never be passed off as a leaf. An odd node at
the end of a level is promoted unchanged (no duplication, avoiding the
duplicate-leaf ambiguity of naive trees).
"""
from __future__ import annotations

from typing import Any, Sequence

from .crypto import sha256, sha256_hex

EMPTY_ROOT = sha256_hex(b"cryptosys/merkle/empty")
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return sha256(LEAF_PREFIX + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_PREFIX + left + right)


def _levels(leaves: Sequence[bytes]) -> list[list[bytes]]:
    level = [leaf_hash(d) for d in leaves]
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
        levels.append(level)
    return levels


def merkle_root(leaves: Sequence[bytes]) -> str:
    if not leaves:
        return EMPTY_ROOT
    return _levels(leaves)[-1][0].hex()


def merkle_proof(leaves: Sequence[bytes], index: int) -> list[dict[str, str]]:
    """Audit path for leaves[index]: list of {"side": "L"|"R", "hash": hex}, leaf to root."""
    if not 0 <= index < len(leaves):
        raise IndexError(f"leaf index {index} out of range for {len(leaves)} leaves")
    path = []
    idx = index
    for level in _levels(leaves)[:-1]:
        sib = idx ^ 1
        if sib < len(level):
            path.append({"side": "L" if sib < idx else "R", "hash": level[sib].hex()})
        idx //= 2
    return path


def proof_shape(index: int, count: int) -> list[str]:
    """The sequence of sibling sides an honest proof for (index, count) must have."""
    sides = []
    idx, n = index, count
    while n > 1:
        sib = idx ^ 1
        if sib < n:
            sides.append("L" if sib < idx else "R")
        idx //= 2
        n = (n + 1) // 2
    return sides


def verify_merkle_proof(leaf: bytes, path: Any, root: str, index: Any = None, count: Any = None) -> bool:
    """Standalone light-client check that leaf is included under root.

    When index/count are supplied the path shape must also match that position.
    Never raises on malformed input.
    """
    try:
        if not isinstance(path, list):
            return False
        if index is not None or count is not None:
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in (index, count)):
                return False
            if not 0 <= index < count:
                return False
            if [step.get("side") for step in path] != proof_shape(index, count):
                return False
        h = leaf_hash(leaf)
        for step in path:
            sib = bytes.fromhex(step["hash"])
            if len(sib) != 32:
                return False
            if step["side"] == "L":
                h = node_hash(sib, h)
            elif step["side"] == "R":
                h = node_hash(h, sib)
            else:
                return False
        return h.hex() == root
    except (AttributeError, KeyError, TypeError, ValueError):
        return False
