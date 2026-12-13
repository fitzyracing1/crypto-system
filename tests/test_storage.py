import copy
import json
import sqlite3

import pytest

from conftest import send
from crypto_system.chain import ChainConfig, ChainError
from crypto_system.crypto import KeyPair
from crypto_system.storage import export_bundle, open_node, restore_bundle, sign_bundle, verify_bundle


@pytest.fixture()
def built(tmp_path, config, alice, bob):
    n = open_node(tmp_path / "c.sqlite", "n", KeyPair.from_name("m"), config)
    for i in range(3):
        send(n, alice, "TRANSFER", {"to": bob.address, "amount": i + 1})
        send(n, alice, "SET", {"key": f"k{i}", "value": f"v{i}"})
        n.mine()
    return n


def test_persistence_across_restart(tmp_path, built, alice, bob):
    pending = send(built, alice, "TRANSFER", {"to": bob.address, "amount": 9})
    tip, root = built.chain.tip, built.chain.tip_state.root()
    built.store.close()
    again = open_node(tmp_path / "c.sqlite", "n", KeyPair.from_name("m"))
    assert again.chain.tip == tip and again.chain.tip_state.root() == root
    assert pending.txid in again.mempool and again.get("k2")["value"] == "v2"
    again.mine()
    again.store.close()
    third = open_node(tmp_path / "c.sqlite")
    assert third.chain.height == 4 and not third.mempool


def test_open_requires_init_and_matching_config(tmp_path, built, alice):
    with pytest.raises(ChainError, match="init"):
        open_node(tmp_path / "missing.sqlite")
    with pytest.raises(ChainError, match="config"):
        open_node(tmp_path / "c.sqlite", config=ChainConfig(difficulty=3, allocations={alice.address: 1}))


def test_corrupted_store_detected_on_reopen(tmp_path, built):
    built.store.close()
    conn = sqlite3.connect(tmp_path / "c.sqlite")
    h, data = conn.execute("SELECT hash, data FROM blocks WHERE height = 2").fetchone()
    d = json.loads(data)
    d["txs"][0]["payload"]["amount"] = 1000
    conn.execute("UPDATE blocks SET data = ? WHERE hash = ?", (json.dumps(d), h))
    conn.commit()
    conn.close()
    with pytest.raises(ChainError, match="verification"):
        open_node(tmp_path / "c.sqlite")


def test_bundle_export_and_verify(tmp_path, built):
    signer = KeyPair.from_name("signer")
    export_bundle(built, signer, tmp_path / "b.cryptosys")
    rep = verify_bundle(tmp_path / "b.cryptosys", trusted_signers=[signer.public_hex])
    assert rep.ok and rep.height == 3 and rep.tip == built.chain.tip


@pytest.mark.parametrize("mutation", ["tx_amount", "header_nonce", "state_root_claim", "drop_block", "signature"])
def test_bundle_tamper_detected(built, mutation):
    signer = KeyPair.from_name("signer")
    b = copy.deepcopy(export_bundle(built, signer))
    if mutation == "tx_amount":
        b["blocks"][1]["txs"][0]["payload"]["amount"] = 77
    elif mutation == "header_nonce":
        b["blocks"][2]["header"]["nonce"] += 1
    elif mutation == "state_root_claim":
        b["state_root"] = "00" * 32
    elif mutation == "drop_block":
        del b["blocks"][2]
    else:
        b["signature"] = "00" * 64
    rep = verify_bundle(b, trusted_signers=[signer.public_hex])
    assert not rep.ok and "bundle signature invalid" in rep.errors


def test_resigned_tampered_bundle_still_fails_chain_replay(built):
    signer, mallory = KeyPair.from_name("signer"), KeyPair.from_name("mallory")
    b = copy.deepcopy(export_bundle(built, signer))
    b["blocks"][3]["header"]["state_root"] = "ab" * 32
    forged = sign_bundle(b, mallory)
    rep = verify_bundle(forged)  # signature itself is valid, but...
    assert not rep.ok and any("chain verification failed" in e for e in rep.errors)
    rep = verify_bundle(sign_bundle(export_bundle(built, signer), mallory), trusted_signers=[signer.public_hex])
    assert rep.errors == ["bundle signed by an untrusted key"]


def test_restore_bundle_into_fresh_node(tmp_path, built, alice):
    signer = KeyPair.from_name("signer")
    export_bundle(built, signer, tmp_path / "b.cryptosys")
    node = restore_bundle(tmp_path / "b.cryptosys", tmp_path / "r.sqlite", trusted_signers=[signer.public_hex])
    assert node.chain.tip == built.chain.tip and node.get("k1")["value"] == "v1"
    with pytest.raises(ChainError, match="exists"):
        restore_bundle(tmp_path / "b.cryptosys", tmp_path / "r.sqlite")
    bad = json.loads((tmp_path / "b.cryptosys").read_text())
    bad["blocks"][1]["txs"][0]["payload"]["amount"] = 5
    with pytest.raises(ChainError, match="refusing"):
        restore_bundle(bad, tmp_path / "r2.sqlite")
