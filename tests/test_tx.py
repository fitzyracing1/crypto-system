import pytest

from crypto_system.contracts import builtin_code
from crypto_system.crypto import KeyPair, contract_id
from crypto_system.tx import Transaction, TxError, sign_tx


def test_signed_tx_verifies_and_survives_roundtrip(alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 5})
    tx.check_well_formed()
    again = Transaction.from_dict(tx.to_dict())
    assert again.txid == tx.txid and again.verify_signature()
    assert tx.sender == alice.address


def test_mutated_payload_breaks_signature(alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 5})
    tx.payload["amount"] = 500
    with pytest.raises(TxError, match="invalid signature"):
        tx.check_well_formed()


def test_signature_by_other_key_rejected(alice, bob, mallory):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": mallory.address, "amount": 5})
    tx.signature = mallory.sign(tx.signing_bytes())
    assert not tx.verify_signature()


def test_changing_nonce_changes_txid_and_breaks_sig(alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 5})
    tid = tx.txid
    tx.nonce = 1
    assert tx.txid != tid and not tx.verify_signature()


def test_wrong_chain_id_rejected(alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 5}, chain_id="other-chain")
    with pytest.raises(TxError, match="chain_id"):
        tx.check_well_formed()


BOB = KeyPair.from_name("bob").address
BAD = [
    ("TRANSFER", {"to": BOB, "amount": 0}),
    ("TRANSFER", {"to": BOB, "amount": -3}),
    ("TRANSFER", {"to": BOB, "amount": True}),
    ("TRANSFER", {"to": "cs1nothex", "amount": 1}),
    ("TRANSFER", {"to": BOB, "amount": 1, "extra": 1}),
    ("SET", {"key": "has space", "value": "v"}),
    ("SET", {"key": "k", "value": "x" * 257}),
    ("DEL", {}),
    ("DEPLOY", {"code": [["NOPE"]]}),
    ("DEPLOY", {"code": [["JUMP", 5]]}),
    ("CALL", {"contract": BOB, "args": [], "value": 0}),
    ("CALL", {"contract": contract_id(BOB, 0), "args": [-1], "value": 0}),
    ("MINT", {}),
]


@pytest.mark.parametrize("op,payload", BAD)
def test_malformed_payloads_rejected(alice, op, payload):
    tx = sign_tx(alice, 0, op, payload, gas_limit=5000)
    with pytest.raises(TxError):
        tx.check_well_formed()


def test_gas_below_intrinsic_rejected(alice, bob):
    tx = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 1}, gas_limit=5)
    with pytest.raises(TxError, match="intrinsic"):
        tx.check_well_formed()


def test_from_dict_detects_sender_mismatch(alice, bob):
    d = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 1}).to_dict()
    d["sender"] = bob.address
    with pytest.raises(TxError):
        Transaction.from_dict(d)


def test_max_cost_and_deploy_ok(alice):
    tx = sign_tx(alice, 0, "CALL", {"contract": contract_id(alice.address, 0), "value": 7}, gas_limit=300, fee=3)
    assert tx.max_cost() == 907 and tx.payload["args"] == []
    sign_tx(alice, 1, "DEPLOY", {"code": builtin_code("escrow")}).check_well_formed()
