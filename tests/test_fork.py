from conftest import send
from crypto_system.crypto import KeyPair
from crypto_system.node import Node


def pair(config):
    return Node("a", config, KeyPair.from_name("ma")), Node("b", config, KeyPair.from_name("mb"))


def test_longer_fork_triggers_reorg_and_state_switch(config, alice, bob):
    a, b = pair(config)
    a.mine()
    b.mine()
    b.mine()
    blocks = b.chain.main_chain()[1:]
    assert a.receive_block(blocks[0]).status == "side"
    res = a.receive_block(blocks[1])
    assert res.status == "reorg" and res.reorg.depth == 1
    assert a.chain.tip == b.chain.tip
    assert a.chain.tip_state.root() == b.chain.tip_state.root()
    assert a.balance(a.address) == 0 and a.balance(b.address) == 2 * config.block_reward


def test_orphaned_txs_return_to_mempool(config, alice, bob):
    a, b = pair(config)
    tx = send(a, alice, "TRANSFER", {"to": bob.address, "amount": 5})
    a.mine()
    assert not a.mempool
    b.mine()
    b.mine()
    for blk in b.chain.main_chain()[1:]:
        a.receive_block(blk)
    assert tx.txid in a.mempool and a.chain.find_tx(tx.txid) is None
    blk = a.mine()
    assert tx.txid in [t.txid for t in blk.txs]


def test_lighter_side_branch_does_not_move_tip(config):
    a, b = pair(config)
    a.mine()
    a.mine()
    tip = a.chain.tip
    side = b.mine()
    assert a.receive_block(side).status == "side" and a.chain.tip == tip


def test_equal_work_keeps_first_seen(config):
    a, b = pair(config)
    first = a.mine()
    other = b.mine()
    assert a.receive_block(other).status == "side"
    assert a.chain.tip == first.hash


def test_orphan_block_connects_when_parent_arrives(config):
    a, b = pair(config)
    b1 = b.mine()
    b2 = b.mine()
    assert a.receive_block(b2).status == "orphan"
    res = a.receive_block(b1)
    assert a.chain.tip == b2.hash and res.status == "extended"


def test_conflicting_nonce_pruned_after_reorg(config, alice, bob, carol):
    a, b = pair(config)
    ta = send(a, alice, "TRANSFER", {"to": bob.address, "amount": 5})
    a.mine()
    tb = send(b, alice, "TRANSFER", {"to": carol.address, "amount": 9})
    b.mine()
    b.mine()
    for blk in b.chain.main_chain()[1:]:
        a.receive_block(blk)
    assert ta.txid not in a.mempool  # same nonce already used on the winning chain
    assert a.chain.find_tx(tb.txid) is not None
    assert a.balance(carol.address) == 9 and a.reorgs[-1].orphaned_txs[0].txid == ta.txid
