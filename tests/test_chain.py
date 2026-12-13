import pytest

from conftest import DIFF, send
from crypto_system.chain import (Block, BlockHeader, Blockchain, ChainConfig, ChainError, InvalidBlock,
                                 make_genesis, meets_difficulty, mine_header, tx_root, verify_chain, work_for)
from crypto_system.crypto import KeyPair
from crypto_system.node import Node
from crypto_system.tx import sign_tx


def remine(blk):
    blk.header = mine_header(blk.header)
    return blk


def candidate(node, alice, bob):
    send(node, alice, "TRANSFER", {"to": bob.address, "amount": 10})
    return node.build_block()


def test_meets_difficulty():
    assert meets_difficulty("0" * 64, 32)
    assert meets_difficulty("0fff" + "f" * 60, 4) and not meets_difficulty("0fff" + "f" * 60, 5)
    assert meets_difficulty("f" * 64, 0)
    assert work_for(10) == 1024


def test_genesis_is_mined_and_deterministic(config):
    g1, _ = make_genesis(config)
    g2 = Blockchain(config).genesis
    assert g1.hash == g2.hash and g1.header.pow_valid() and meets_difficulty(g1.hash, DIFF)


def test_mined_block_meets_pow_and_extends(node, alice, bob):
    blk = node.mine()
    assert blk.header.pow_valid() and blk.height == 1
    assert node.chain.tip == blk.hash and node.balance(node.address) == node.config.block_reward


def test_higher_difficulty_really_requires_work(alice):
    cfg = ChainConfig(difficulty=14, allocations={alice.address: 1})
    g, _ = make_genesis(cfg)
    assert int(g.hash, 16) >> (256 - 14) == 0


def test_block_roundtrip_and_hash_tamper(node, alice, bob):
    blk = candidate(node, alice, bob)
    again = Block.from_dict(blk.to_dict())
    assert again.hash == blk.hash
    d = blk.to_dict()
    d["header"]["timestamp"] += 1
    with pytest.raises(InvalidBlock, match="block_hash"):
        Block.from_dict(d)


def test_bad_pow_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    while blk.header.pow_valid():
        blk.header.nonce += 1
    with pytest.raises(InvalidBlock, match="proof-of-work"):
        node.receive_block(blk)
    assert node.chain.height == 0


def test_wrong_difficulty_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    blk.header.difficulty = DIFF - 2
    with pytest.raises(InvalidBlock, match="difficulty"):
        node.receive_block(remine(blk))


def test_non_increasing_timestamp_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    blk.header.timestamp = node.chain.genesis.header.timestamp
    with pytest.raises(InvalidBlock, match="timestamp"):
        node.receive_block(remine(blk))


def test_bad_height_rejected_and_unknown_parent_is_orphan(node, alice, bob):
    blk = candidate(node, alice, bob)
    blk.header.height = 5
    with pytest.raises(InvalidBlock, match="height"):
        node.receive_block(remine(blk))
    blk2 = candidate(node, alice, bob)
    blk2.header.prev_hash = "11" * 32
    assert node.receive_block(remine(blk2)).status == "orphan"
    assert node.chain.height == 0


def test_tx_root_mismatch_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    blk.txs = []
    with pytest.raises(InvalidBlock, match="tx_merkle_root"):
        node.receive_block(remine(blk))


def test_state_root_mismatch_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    blk.header.state_root = "cd" * 32
    with pytest.raises(InvalidBlock, match="state_root"):
        node.receive_block(remine(blk))


def test_forged_signature_in_block_rejected(node, alice, bob, mallory):
    blk = candidate(node, alice, bob)
    blk.txs[0].signature = mallory.sign(blk.txs[0].signing_bytes())
    blk.header.tx_merkle_root = tx_root(blk.txs)
    with pytest.raises(InvalidBlock, match="invalid signature"):
        node.receive_block(remine(blk))


def test_replayed_tx_in_later_block_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    node.receive_block(blk)
    replay = node.build_block()
    replay.txs = list(blk.txs)
    replay.header.tx_merkle_root = tx_root(replay.txs)
    with pytest.raises(InvalidBlock, match="bad nonce"):
        node.receive_block(remine(replay))


def test_duplicate_tx_in_block_rejected(node, alice, bob):
    blk = candidate(node, alice, bob)
    blk.txs = blk.txs * 2
    blk.header.tx_merkle_root = tx_root(blk.txs)
    with pytest.raises(InvalidBlock, match="duplicate"):
        node.receive_block(remine(blk))


def test_insufficient_funds_tx_in_block_rejected(node, carol, alice):
    blk = node.build_block()
    blk.txs = [sign_tx(carol, 0, "TRANSFER", {"to": alice.address, "amount": 1})]
    blk.header.tx_merkle_root = tx_root(blk.txs)
    with pytest.raises(InvalidBlock, match="insufficient funds"):
        node.receive_block(remine(blk))


def test_verify_chain_full_and_detects_mid_chain_tamper(node, alice, bob):
    for i in range(4):
        send(node, alice, "TRANSFER", {"to": bob.address, "amount": i + 1})
        node.mine()
    blocks = node.chain.main_chain()
    assert verify_chain(node.config, blocks).tip == node.chain.tip
    dicts = [b.to_dict() for b in blocks]
    dicts[2]["txs"][0]["payload"]["amount"] = 99
    with pytest.raises(ChainError):
        verify_chain(node.config, dicts)
    with pytest.raises(InvalidBlock, match="link"):
        verify_chain(node.config, [blocks[0], blocks[2]])
    other = ChainConfig(difficulty=DIFF, allocations={alice.address: 1})
    with pytest.raises(InvalidBlock, match="genesis"):
        verify_chain(other, blocks)


def test_receipts_and_supply(node, alice, bob):
    tx = send(node, alice, "TRANSFER", {"to": bob.address, "amount": 7})
    node.mine()
    node.mine()
    r = node.receipt(tx.txid)
    assert r.status == "ok" and node.chain.find_tx(tx.txid)[0].height == 1
    assert node.chain.tip_state.total_supply() == 150_000 + 2 * node.config.block_reward
