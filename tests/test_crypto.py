import hashlib

import pytest

from crypto_system.crypto import (KeyPair, address_from_public_key, canonical, contract_id, hash_obj, is_address,
                                  is_contract_id, verify_signature)


def test_canonical_is_sorted_and_compact():
    assert canonical({"b": 1, "a": [1, 2, {"d": 0, "c": "x"}]}) == b'{"a":[1,2,{"c":"x","d":0}],"b":1}'
    assert hash_obj({"x": 1, "y": 2}) == hash_obj({"y": 2, "x": 1})


def test_canonical_rejects_nan():
    with pytest.raises(ValueError):
        canonical({"x": float("nan")})


def test_dev_keys_are_deterministic_and_distinct():
    assert KeyPair.from_name("alice").address == KeyPair.from_name("alice").address
    assert KeyPair.from_name("alice").address != KeyPair.from_name("bob").address


def test_address_is_sha256_of_raw_public_key():
    kp = KeyPair.from_name("alice")
    assert kp.address == "cs1" + hashlib.sha256(kp.public_bytes).digest()[:20].hex()
    assert is_address(kp.address) and len(kp.address) == 43
    with pytest.raises(ValueError):
        address_from_public_key(b"short")


def test_sign_and_verify_roundtrip():
    kp = KeyPair.generate()
    sig = kp.sign(b"message")
    assert verify_signature(kp.public_hex, b"message", sig)


def test_verify_rejects_wrong_key_or_message():
    kp, other = KeyPair.from_name("a"), KeyPair.from_name("b")
    sig = kp.sign(b"message")
    assert not verify_signature(other.public_hex, b"message", sig)
    assert not verify_signature(kp.public_hex, b"messagf", sig)


@pytest.mark.parametrize("pub,sig", [("zz", "00"), ("00" * 32, "nothex"), ("", ""), (None, None)])
def test_verify_never_raises_on_garbage(pub, sig):
    assert verify_signature(pub, b"m", sig) is False


def test_seed_roundtrip():
    kp = KeyPair.generate()
    assert KeyPair.from_seed_hex(kp.seed_hex).address == kp.address
    with pytest.raises(ValueError):
        KeyPair.from_seed(b"x" * 31)


def test_contract_ids_deterministic_and_unique():
    a = KeyPair.from_name("alice").address
    assert contract_id(a, 3) == contract_id(a, 3)
    assert contract_id(a, 3) != contract_id(a, 4)
    assert is_contract_id(contract_id(a, 0)) and not is_address(contract_id(a, 0))
