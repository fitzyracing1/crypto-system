import copy

import pytest

from crypto_system.chain import ChainConfig, make_genesis
from crypto_system.state import State, apply_transaction, verify_state_proof
from crypto_system.tx import TxError, sign_tx

MINER = "cs1" + "ab" * 20


@pytest.fixture()
def st(alice, bob):
    return State.genesis({alice.address: 1000, bob.address: 10})


def test_genesis_root_deterministic(alice, bob):
    s1 = State.genesis({alice.address: 1000, bob.address: 10})
    s2 = State.genesis({bob.address: 10, alice.address: 1000})
    assert s1.root() == s2.root()
    assert State.genesis({alice.address: 1001, bob.address: 10}).root() != s1.root()


def test_transfer_moves_balance_bumps_nonce_pays_fee(st, alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 100}, fee=2)
    r = apply_transaction(st, tx, MINER)
    assert r.status == "ok" and r.fee_paid == r.gas_used * 2
    assert st.balance(bob.address) == 110
    assert st.balance(alice.address) == 900 - r.fee_paid
    assert st.balance(MINER) == r.fee_paid and st.nonce(alice.address) == 1


def test_replay_and_future_nonce_rejected(st, alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 1})
    apply_transaction(st, tx, MINER)
    root = st.root()
    with pytest.raises(TxError, match="replay"):
        apply_transaction(st, tx, MINER)
    with pytest.raises(TxError, match="future"):
        apply_transaction(st, sign_tx(alice, 5, "TRANSFER", {"to": bob.address, "amount": 1}), MINER)
    assert st.root() == root


def test_insufficient_funds_rejected_without_state_change(st, alice, bob):
    root = st.root()
    with pytest.raises(TxError, match="insufficient funds"):
        apply_transaction(st, sign_tx(bob, 0, "TRANSFER", {"to": alice.address, "amount": 5}), MINER)
    assert st.root() == root


def test_kv_set_get_del_and_owner_check(st, alice, bob):
    st.credit(bob.address, 1000)
    apply_transaction(st, sign_tx(alice, 0, "SET", {"key": "k", "value": "v1"}), MINER)
    assert st.kv["k"] == {"owner": alice.address, "value": "v1"}
    r = apply_transaction(st, sign_tx(bob, 0, "SET", {"key": "k", "value": "evil"}), MINER)
    assert r.status == "reverted" and "owned by" in r.error and st.kv["k"]["value"] == "v1"
    assert st.nonce(bob.address) == 1 and r.fee_paid > 0
    r = apply_transaction(st, sign_tx(bob, 1, "DEL", {"key": "k"}), MINER)
    assert r.status == "reverted" and "k" in st.kv
    apply_transaction(st, sign_tx(alice, 1, "DEL", {"key": "k"}), MINER)
    assert "k" not in st.kv


def test_state_root_commits_kv_and_proofs_verify(st, alice):
    r0 = st.root()
    apply_transaction(st, sign_tx(alice, 0, "SET", {"key": "color", "value": "blue"}), MINER)
    assert st.root() != r0
    p = st.prove_kv("color")
    assert verify_state_proof(p, st.root())
    acct = st.prove_account(alice.address)
    assert verify_state_proof(acct, st.root())


@pytest.mark.parametrize("field,value", [("value", "red"), ("owner", "cs1" + "00" * 20), ("index", 0),
                                         ("key", "colour"), ("kind", "nope")])
def test_tampered_state_proof_rejected(st, alice, field, value):
    apply_transaction(st, sign_tx(alice, 0, "SET", {"key": "color", "value": "blue"}), MINER)
    p = copy.deepcopy(st.prove_kv("color"))
    if p[field] == value:
        value = 3
    p[field] = value
    assert not verify_state_proof(p, st.root())


def test_reverted_tx_changes_only_nonce_and_fee(st, alice, bob):
    before = copy.deepcopy(st.to_dict())
    r = apply_transaction(st, sign_tx(alice, 0, "DEL", {"key": "missing"}), MINER)
    assert r.status == "reverted"
    after = st.to_dict()
    assert after["kv"] == before["kv"] and after["contracts"] == before["contracts"]
    assert st.balance(alice.address) == 1000 - r.fee_paid and st.nonce(alice.address) == 1


def test_genesis_block_commits_state_and_config(alice):
    c1 = ChainConfig(difficulty=4, allocations={alice.address: 5})
    c2 = ChainConfig(difficulty=4, allocations={alice.address: 5}, block_reward=51)
    g1, s1 = make_genesis(c1)
    assert g1.header.state_root == s1.root() and g1.header.prev_hash == c1.config_hash()
    assert make_genesis(c2)[0].hash != g1.hash
