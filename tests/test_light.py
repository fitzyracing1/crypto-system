import copy

import pytest

from conftest import send
from crypto_system.chain import ChainError, InvalidBlock
from crypto_system.crypto import KeyPair
from crypto_system.network import LightClient
from crypto_system.node import Node


@pytest.fixture()
def chain_node(node, alice, bob):
    tx = send(node, alice, "TRANSFER", {"to": bob.address, "amount": 42})
    send(node, alice, "SET", {"key": "light/hello", "value": "world"})
    node.mine()
    node.mine()
    node.tx = tx
    return node


def test_light_client_syncs_headers_only(chain_node):
    lc = LightClient(chain_node.config)
    assert lc.sync_from(chain_node) == 2
    assert lc.tip == chain_node.chain.tip and lc.height == 2
    assert not hasattr(lc, "states") and not hasattr(lc, "blocks")


def test_tx_inclusion_proof(chain_node):
    lc = LightClient(chain_node.config)
    lc.sync_from(chain_node)
    proof = chain_node.prove_tx(chain_node.tx.txid)
    assert lc.verify_tx_proof(proof)
    assert lc.verify_tx_proof(proof, min_confirmations=2)
    assert not lc.verify_tx_proof(proof, min_confirmations=3)
    bad = copy.deepcopy(proof)
    bad["tx"]["payload"]["amount"] = 43
    assert not lc.verify_tx_proof(bad)


def test_kv_and_account_proofs(chain_node, bob):
    lc = LightClient(chain_node.config)
    lc.sync_from(chain_node)
    p = chain_node.prove_kv("light/hello")
    assert lc.verify_state_proof(p)
    bad = copy.deepcopy(p)
    bad["value"] = "mars"
    assert not lc.verify_state_proof(bad)
    acct = chain_node.prove_account(bob.address)
    assert acct["balance"] == 50_042 and lc.verify_state_proof(acct)
    acct["balance"] = 10 ** 9
    assert not lc.verify_state_proof(acct)


def test_proof_for_unknown_or_orphaned_block_rejected(chain_node):
    proof = chain_node.prove_kv("light/hello")
    lc = LightClient(chain_node.config)
    assert not lc.verify_state_proof(proof)  # header not synced yet
    lc.sync_from(chain_node)
    rival = Node("rival", chain_node.config, KeyPair.from_name("rival"))
    for _ in range(4):
        rival.mine()
    lc.sync_from(rival)
    assert lc.tip == rival.chain.tip
    assert lc.confirmations(proof["block_hash"]) == 0 and not lc.verify_state_proof(proof)


def test_light_client_rejects_bad_headers(chain_node):
    lc = LightClient(chain_node.config)
    h1 = chain_node.chain.main_chain()[1].header.copy()
    h2 = chain_node.chain.main_chain()[2].header.copy()
    with pytest.raises(ChainError, match="unknown parent"):
        lc.add_header(h2)
    while h1.pow_valid():
        h1.nonce += 1
    with pytest.raises(InvalidBlock, match="proof-of-work"):
        lc.add_header(h1)
