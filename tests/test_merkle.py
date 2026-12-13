import pytest

from crypto_system.merkle import (EMPTY_ROOT, leaf_hash, merkle_proof, merkle_root, node_hash, proof_shape,
                                  verify_merkle_proof)

LEAVES = [f"leaf-{i}".encode() for i in range(17)]


def test_empty_and_single_leaf_roots():
    assert merkle_root([]) == EMPTY_ROOT
    assert merkle_root([b"x"]) == leaf_hash(b"x").hex()


def test_root_depends_on_content_and_order():
    base = merkle_root(LEAVES[:5])
    assert merkle_root(LEAVES[:4] + [b"other"]) != base
    assert merkle_root(list(reversed(LEAVES[:5]))) != base


def test_odd_node_is_promoted_not_duplicated():
    a, b, c = (leaf_hash(x) for x in (b"a", b"b", b"c"))
    assert merkle_root([b"a", b"b", b"c"]) == node_hash(node_hash(a, b), c).hex()
    assert merkle_root([b"a", b"b", b"c"]) != merkle_root([b"a", b"b", b"c", b"c"])


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 13, 17])
def test_every_leaf_proof_verifies(n):
    leaves = LEAVES[:n]
    root = merkle_root(leaves)
    for i in range(n):
        path = merkle_proof(leaves, i)
        assert [s["side"] for s in path] == proof_shape(i, n)
        assert verify_merkle_proof(leaves[i], path, root, i, n)


def test_wrong_leaf_or_root_fails():
    root = merkle_root(LEAVES)
    path = merkle_proof(LEAVES, 5)
    assert not verify_merkle_proof(b"leaf-6", path, root)
    assert not verify_merkle_proof(LEAVES[5], path, merkle_root(LEAVES[:16]))


def test_tampered_path_fails():
    root = merkle_root(LEAVES)
    path = merkle_proof(LEAVES, 9)
    path[1]["hash"] = "00" * 32
    assert not verify_merkle_proof(LEAVES[9], path, root)
    path = merkle_proof(LEAVES, 9)
    path[0]["side"] = "L" if path[0]["side"] == "R" else "R"
    assert not verify_merkle_proof(LEAVES[9], path, root)


def test_index_mismatch_fails():
    root = merkle_root(LEAVES)
    path = merkle_proof(LEAVES, 4)
    assert verify_merkle_proof(LEAVES[4], path, root, 4, 17)
    assert not verify_merkle_proof(LEAVES[4], path, root, 5, 17)
    assert not verify_merkle_proof(LEAVES[4], path, root, 4, 99)


def test_interior_node_cannot_pose_as_leaf():
    leaves = [b"a", b"b"]
    root = merkle_root(leaves)
    fake_leaf = leaf_hash(b"a") + leaf_hash(b"b")
    assert not verify_merkle_proof(fake_leaf, [], root)


def test_bad_inputs():
    with pytest.raises(IndexError):
        merkle_proof(LEAVES, 17)
    root = merkle_root(LEAVES)
    assert not verify_merkle_proof(b"x", "nope", root)
    assert not verify_merkle_proof(b"x", [{"side": "L", "hash": "zz"}], root)
    assert not verify_merkle_proof(b"x", [{"side": "L"}], root)
