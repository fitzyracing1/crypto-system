from crypto_system.crypto import KeyPair
from crypto_system.network import CryptoNetwork
from crypto_system.tx import sign_tx


def test_broadcast_tx_reaches_every_node(config, alice, bob):
    net = CryptoNetwork(config, ["a", "b", "c"])
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 1})
    net.broadcast_tx("a", tx)
    assert all(tx.txid in n.mempool for n in net.nodes.values())


def test_mined_block_propagates_and_clears_mempools(config, alice, bob):
    net = CryptoNetwork(config, ["a", "b", "c"])
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 1})
    net.broadcast_tx("b", tx)
    net.mine("c")
    assert net.converged()
    assert all(not n.mempool and n.balance(bob.address) == 50_001 for n in net.nodes.values())


def test_partition_diverges_and_heal_converges(config):
    net = CryptoNetwork(config, ["a", "b", "c"])
    net.partition(["a"], ["b", "c"])
    assert net.reachable("a") == [] and net.reachable("b") == ["c"]
    net.mine("a")
    net.mine("b")
    net.mine("c")
    assert not net.converged()
    net.heal()
    net.sync()
    assert net.converged() and net["a"].chain.height == 2
    assert net["a"].reorgs and net["a"].reorgs[-1].depth == 1


def test_competing_chains_resolve_to_most_work(config):
    net = CryptoNetwork(config, ["a", "b", "c", "d"])
    net.mine("a")
    net.partition(["a", "b"], ["c", "d"])
    for _ in range(3):
        net.mine("c")
    net.mine("a")
    winner = net["c"].chain.tip
    net.heal()
    net.sync()
    assert set(net.tips().values()) == {winner}


def test_late_joining_node_syncs_full_chain(config):
    net = CryptoNetwork(config, ["a", "b"])
    for _ in range(4):
        net.mine("a")
    late = net.add_node("late", KeyPair.from_name("late"))
    assert late.chain.height == 0
    net.sync()
    assert late.chain.tip == net["a"].chain.tip
    assert late.chain.tip_state.root() == net["a"].chain.tip_state.root()


def test_mempool_gossip_on_sync(config, alice, bob):
    net = CryptoNetwork(config, ["a", "b"])
    net.partition(["a"], ["b"])
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 3})
    net.broadcast_tx("a", tx)
    assert tx.txid not in net["b"].mempool
    net.heal()
    net.sync()
    assert tx.txid in net["b"].mempool
    net.mine("b")
    assert net["a"].chain.find_tx(tx.txid) is not None


def test_invalid_block_is_rejected_by_peers_and_logged(config):
    net = CryptoNetwork(config, ["a", "b"])
    blk = net["a"].build_block()
    blk.header.state_root = "00" * 32
    net._deliver("b", blk)
    assert net["b"].chain.height == 0 and "rejected block" in net.log[-1]
