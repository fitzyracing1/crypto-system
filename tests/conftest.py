import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from crypto_system.chain import ChainConfig
from crypto_system.crypto import KeyPair
from crypto_system.node import Node
from crypto_system.tx import sign_tx

DIFF = 6


@pytest.fixture()
def alice():
    return KeyPair.from_name("alice")


@pytest.fixture()
def bob():
    return KeyPair.from_name("bob")


@pytest.fixture()
def carol():
    return KeyPair.from_name("carol")


@pytest.fixture()
def mallory():
    return KeyPair.from_name("mallory")


@pytest.fixture()
def config(alice, bob):
    return ChainConfig(difficulty=DIFF, allocations={alice.address: 100_000, bob.address: 50_000})


@pytest.fixture()
def node(config):
    return Node("n1", config, KeyPair.from_name("miner-1"))


def send(node, kp, op, payload, **kw):
    tx = sign_tx(kp, node.pending_nonce(kp.address), op, payload, **kw)
    node.submit_tx(tx)
    return tx


@pytest.fixture()
def submit():
    return send
