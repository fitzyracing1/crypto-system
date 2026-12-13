"""End-to-end demo of System on a Crypto. Every line is a real, checked assertion."""
from __future__ import annotations

import copy
import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .chain import (Block, ChainConfig, InvalidBlock, meets_difficulty, mine_header, tx_root, verify_chain)
from .contracts import builtin_code
from .crypto import KeyPair, address_to_int, contract_id
from .network import CryptoNetwork, LightClient
from .state import verify_state_proof
from .storage import export_bundle, open_node, restore_bundle, sign_bundle, verify_bundle
from .tx import Transaction, TxError, sign_tx


@dataclass
class DemoResult:
    passed: int = 0
    total: int = 0
    failures: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.passed == self.total and self.total > 0


class _Checker:
    def __init__(self, out: Callable[[str], None]):
        self.out = out
        self.result = DemoResult()

    def section(self, title: str) -> None:
        self.out(f"\n== {title}")

    def __call__(self, name: str, cond: bool, detail: str = "") -> bool:
        self.result.total += 1
        if cond:
            self.result.passed += 1
            self.out(f"  [PASS] {name}" + (f"  ({detail})" if detail else ""))
        else:
            self.result.failures.append(name)
            self.out(f"  [FAIL] {name}" + (f"  ({detail})" if detail else ""))
        return bool(cond)


def _rejects(fn: Callable[[], object], exc: type[BaseException] | tuple = (TxError, InvalidBlock)) -> str:
    try:
        fn()
    except exc as e:  # type: ignore[misc]
        return str(e) or type(e).__name__
    return ""


def run_demo(workdir: str | Path | None = None, difficulty: int = 10,
             out: Callable[[str], None] = print) -> DemoResult:
    tmp = None
    if workdir is None:
        tmp = tempfile.TemporaryDirectory(prefix="cryptosys-demo-")
        workdir = tmp.name
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    try:
        return _run(work, difficulty, out)
    finally:
        if tmp is not None:
            tmp.cleanup()


def _run(work: Path, difficulty: int, out: Callable[[str], None]) -> DemoResult:
    ck = _Checker(out)
    alice, bob, carol, mallory = (KeyPair.from_name(n) for n in ("alice", "bob", "carol", "mallory"))
    config = ChainConfig(difficulty=difficulty, allocations={alice.address: 100_000})
    out(f"System on a Crypto demo - local standalone chain, PoW difficulty {difficulty} bits, "
        f"no real funds, no network I/O")

    ck.section("1. genesis")
    net = CryptoNetwork(config)
    a = net.add_node("node-a", KeyPair.from_name("miner-a"))
    b = net.add_node("node-b", KeyPair.from_name("miner-b"))
    g = a.chain.genesis
    ck("genesis block meets the proof-of-work target", g.header.pow_valid() and meets_difficulty(g.hash, difficulty),
       g.hash[:16])
    ck("both nodes derive the identical genesis from the config", a.chain.genesis.hash == b.chain.genesis.hash)
    ck("genesis state_root commits alice's 100000 allocation",
       verify_state_proof(a.prove_account(alice.address), g.header.state_root))

    ck.section("2. proof-of-work mining")
    net.mine("node-a")
    net.mine("node-a")
    ck("node-a mined 2 blocks and node-b accepted them", a.chain.height == 2 and b.chain.tip == a.chain.tip,
       f"tip {a.chain.tip[:16]}")
    ck("every block hash has the required leading zero bits",
       all(meets_difficulty(blk.hash, difficulty) for blk in a.chain.main_chain()))
    ck("block rewards credited to node-a's miner", a.balance(a.address) == 2 * config.block_reward,
       f"{a.balance(a.address)} tokens")

    ck.section("3. signed transfers, fees, replay protection")
    t1 = sign_tx(alice, 0, "TRANSFER", {"to": bob.address, "amount": 2500}, fee=2)
    net.broadcast_tx("node-a", t1)
    ck("transfer propagated to both mempools", t1.txid in a.mempool and t1.txid in b.mempool)
    net.mine("node-b")
    r1 = b.receipt(t1.txid)
    ck("transfer mined: bob +2500, alice paid amount + fee",
       r1 is not None and r1.status == "ok" and b.balance(bob.address) == 2500
       and b.balance(alice.address) == 100_000 - 2500 - r1.fee_paid, f"fee {r1.fee_paid if r1 else '?'}")
    ck("fee collected by the mining node", b.balance(b.address) == config.block_reward + r1.fee_paid)
    ck("mempools cleared after inclusion", not a.mempool and not b.mempool)
    err = _rejects(lambda: a.submit_tx(t1))
    ck("replayed transaction rejected", bool(err), err)
    err = _rejects(lambda: a.submit_tx(sign_tx(carol, 0, "TRANSFER", {"to": alice.address, "amount": 5})))
    ck("transfer from an unfunded account rejected", "insufficient funds" in err, err)
    net.broadcast_tx("node-a", sign_tx(alice, 1, "TRANSFER", {"to": carol.address, "amount": 5000}))
    net.mine("node-a")
    ck("carol funded with 5000", a.balance(carol.address) == 5000)

    ck.section("4. authenticated on-chain key-value store")

    def send(kp: KeyPair, op: str, payload: dict, **kw) -> Transaction:
        tx = sign_tx(kp, a.pending_nonce(kp.address), op, payload, **kw)
        net.broadcast_tx("node-a", tx)
        return tx

    send(alice, "SET", {"key": "greeting", "value": "hello from a system on a crypto"})
    send(alice, "SET", {"key": "config/difficulty", "value": str(difficulty)})
    net.mine("node-a")
    ck("SET then GET returns the value on both nodes",
       a.get("greeting")["value"] == b.get("greeting")["value"] == "hello from a system on a crypto")
    ck("LIST returns every key in order", [k for k, _, _ in a.list_keys()] == ["config/difficulty", "greeting"])
    steal = send(bob, "DEL", {"key": "greeting"})
    net.mine("node-a")
    rs = a.receipt(steal.txid)
    ck("non-owner DEL reverted, value kept, gas still charged",
       rs.status == "reverted" and a.get("greeting") is not None and rs.fee_paid > 0, rs.error)
    send(alice, "DEL", {"key": "config/difficulty"})
    net.mine("node-a")
    ck("owner DEL removes the key", a.get("config/difficulty") is None)

    ck.section("5. Merkle proofs and a header-only light client")
    light = LightClient(config)
    light.sync_from(b)
    ck("light client verified every header's PoW and agrees on the tip",
       light.tip == a.chain.tip and light.height == a.chain.height, f"{len(light.headers)} headers, no state")
    kvp = b.prove_kv("greeting")
    ck("KV inclusion proof verifies against the header's state_root", light.verify_state_proof(kvp),
       f"{len(kvp['path'])} hashes")
    forged = copy.deepcopy(kvp)
    forged["value"] = "hacked"
    ck("forged KV proof (altered value) rejected", not light.verify_state_proof(forged))
    ck("account proof (bob = 2500) verifies", light.verify_state_proof(a.prove_account(bob.address)))
    txp = a.prove_tx(t1.txid)
    ck("tx inclusion proof verifies against the header's tx_merkle_root", light.verify_tx_proof(txp))
    forged_tx = copy.deepcopy(txp)
    forged_tx["tx"]["payload"]["amount"] = 999_999
    ck("forged tx proof (altered amount) rejected", not light.verify_tx_proof(forged_tx))

    ck.section("6. gas-metered contract VM")
    dep = send(alice, "DEPLOY", {"code": builtin_code("counter")})
    counter = contract_id(alice.address, dep.nonce)
    calls = [send(k, "CALL", {"contract": counter, "args": [0]}) for k in (alice, bob, alice)]
    net.mine("node-a")
    ck("counter deployed and incremented three times",
       a.contract_storage(counter).get(0) == 3 and a.receipt(calls[-1].txid).return_value == 3, counter[:16])
    dep = send(alice, "DEPLOY", {"code": builtin_code("factorial")})
    fact = contract_id(alice.address, dep.nonce)
    net.mine("node-a")
    fc = send(bob, "CALL", {"contract": fact, "args": [10]})
    net.mine("node-a")
    rf = a.receipt(fc.txid)
    ck("factorial(10) = 3628800 computed on-chain", rf.return_value == 3628800, f"gas {rf.gas_used}")
    dep = send(alice, "DEPLOY", {"code": builtin_code("escrow")})
    escrow = contract_id(alice.address, dep.nonce)
    net.mine("node-a")
    bob_before = a.balance(bob.address)
    send(alice, "CALL", {"contract": escrow, "args": [0, address_to_int(bob.address)], "value": 1000})
    net.mine("node-a")
    held = a.balance(escrow)
    bad = send(bob, "CALL", {"contract": escrow, "args": [1]})
    net.mine("node-a")
    rb = a.receipt(bad.txid)
    send(alice, "CALL", {"contract": escrow, "args": [1]})
    net.mine("node-a")
    ck("escrow holds 1000, rejects non-depositor release, then pays the beneficiary",
       held == 1000 and rb.status == "reverted" and a.balance(escrow) == 0
       and a.balance(bob.address) == bob_before - rb.fee_paid + 1000)
    dep = send(alice, "DEPLOY", {"code": builtin_code("voting")})
    voting = contract_id(alice.address, dep.nonce)
    net.mine("node-a")
    for k in (alice, bob, carol):
        send(k, "CALL", {"contract": voting, "args": [0, 1 if k is not carol else 2]})
    net.mine("node-a")
    dbl = send(bob, "CALL", {"contract": voting, "args": [0, 1]})
    net.mine("node-a")
    st = a.contract_storage(voting)
    ck("voting tallies 2/1 and rejects a double vote",
       st.get(1) == 2 and st.get(2) == 1 and a.receipt(dbl.txid).status == "reverted")
    dep = send(alice, "DEPLOY", {"code": builtin_code("spin")})
    spin = contract_id(alice.address, dep.nonce)
    net.mine("node-a")
    before_storage = a.contract_storage(counter)
    bal_before = a.balance(alice.address)
    oog = send(alice, "CALL", {"contract": spin, "args": [], "value": 500}, gas_limit=1500)
    net.mine("node-a")
    ro = a.receipt(oog.txid)
    ck("infinite loop runs out of gas and reverts", ro.status == "reverted" and "out of gas" in ro.error, ro.error)
    ck("out-of-gas charged the full gas limit, refunded the call value, touched no storage",
       ro.gas_used == 1500 and a.balance(alice.address) == bal_before - 1500 and a.balance(spin) == 0
       and a.contract_storage(counter) == before_storage)

    ck.section("7. fork, longest-chain choice and reorg")
    net.sync()
    ck("network converged before the partition", net.converged())
    net.partition(["node-a"], ["node-b"])
    fork_tx = sign_tx(alice, a.pending_nonce(alice.address), "TRANSFER", {"to": carol.address, "amount": 77})
    net.broadcast_tx("node-a", fork_tx)
    net.mine("node-a")
    net.mine("node-b")
    net.mine("node-b")
    b_tip = b.chain.tip
    ck("partitioned nodes mined competing forks", a.chain.tip != b.chain.tip and a.chain.find_tx(fork_tx.txid)
       is not None)
    net.heal()
    net.sync()
    ck("after healing, both nodes adopt the heavier fork", net.converged() and a.chain.tip == b_tip)
    ck("node-a recorded a depth-1 reorg", bool(a.reorgs) and a.reorgs[-1].depth == 1)
    ck("orphaned tx returned to the mempool", fork_tx.txid in a.mempool and a.chain.find_tx(fork_tx.txid) is None)
    net.mine("node-b")
    ck("orphaned tx re-mined on the winning chain",
       a.chain.find_tx(fork_tx.txid) is not None and b.chain.find_tx(fork_tx.txid) is not None)

    ck.section("8. tamper detection")
    probe = sign_tx(alice, a.pending_nonce(alice.address), "TRANSFER", {"to": bob.address, "amount": 1})
    a.submit_tx(probe)
    good = a.build_block()
    tip_before = b.chain.tip

    def remine(blk: Block) -> Block:
        blk.header = mine_header(blk.header)
        return blk

    bad_pow = Block.from_dict(good.to_dict())
    while bad_pow.header.pow_valid():
        bad_pow.header.nonce += 1
    err = _rejects(lambda: b.receive_block(bad_pow))
    ck("block with invalid PoW rejected", "proof-of-work" in err, err)
    d = good.to_dict()
    d["txs"][0]["payload"]["amount"] = 999
    mutated = Block.from_dict(d)
    mutated.header.tx_merkle_root = tx_root(mutated.txs)
    err = _rejects(lambda: b.receive_block(remine(mutated)))
    ck("re-mined block with a mutated tx rejected (signature)", "invalid signature" in err, err)
    forged_tx = Transaction.from_dict(probe.to_dict())
    forged_tx.signature = mallory.sign(forged_tx.signing_bytes())
    fb = Block.from_dict(good.to_dict())
    fb.txs = [forged_tx]
    fb.header.tx_merkle_root = tx_root(fb.txs)
    err = _rejects(lambda: b.receive_block(remine(fb)))
    ck("tx forged with another key rejected", "invalid signature" in err, err)
    sr = Block.from_dict(good.to_dict())
    sr.header.state_root = "ab" * 32
    err = _rejects(lambda: b.receive_block(remine(sr)))
    ck("block with an altered state_root rejected", "state_root mismatch" in err, err)
    rp = Block.from_dict(good.to_dict())
    rp.txs = [t1]
    rp.header.tx_merkle_root = tx_root(rp.txs)
    err = _rejects(lambda: b.receive_block(remine(rp)))
    ck("block replaying an already-used nonce rejected", "bad nonce" in err, err)
    ck("node-b's chain unchanged by every rejected block", b.chain.tip == tip_before)
    a.receive_block(good)
    net.sync()

    ck.section("9. persistence")
    db = work / "node-a.sqlite"
    if db.exists():
        db.unlink()
    pa = open_node(db, "node-a", a.keypair, config)
    for blk in sorted(a.chain.blocks.values(), key=lambda x: x.height):
        if blk.height:
            pa.receive_block(blk)
    pa.store.close()
    reopened = open_node(db, "node-a", a.keypair)
    ck("chain persisted to SQLite and fully re-verified on restart",
       reopened.chain.tip == a.chain.tip and reopened.chain.tip_state.root() == a.chain.tip_state.root(),
       f"{reopened.store.block_count()} blocks")
    reopened.store.close()

    ck.section("10. signed tamper-evident bundle")
    signer = a.keypair
    bpath = work / "chain.cryptosys"
    export_bundle(a, signer, bpath)
    rep = verify_bundle(bpath, trusted_signers=[signer.public_hex])
    ck("signed .cryptosys bundle verifies (signature + full replay)", rep.ok, f"height {rep.height}")
    bundle = json.loads(bpath.read_text())
    tampered = copy.deepcopy(bundle)
    tampered["blocks"][3]["txs"][0]["payload"]["amount"] = 1
    rep2 = verify_bundle(tampered, trusted_signers=[signer.public_hex])
    ck("bundle with a mutated tx fails verification", not rep2.ok and "bundle signature invalid" in rep2.errors)
    resigned = sign_bundle(tampered, mallory)
    rep3 = verify_bundle(resigned, trusted_signers=[signer.public_hex])
    ck("attacker re-signed bundle still fails (untrusted key + chain replay)",
       not rep3.ok and any("untrusted" in e for e in rep3.errors)
       and any("chain verification failed" in e for e in rep3.errors))
    restored_path = work / "restored.sqlite"
    if restored_path.exists():
        restored_path.unlink()
    restored = restore_bundle(bpath, restored_path, trusted_signers=[signer.public_hex])
    ck("bundle restored into a fresh node with the same tip", restored.chain.tip == a.chain.tip)
    restored.store.close()

    ck.section("11. full verification")
    full = verify_chain(config, a.chain.main_chain())
    ck("whole chain re-verified from genesis", full.tip == a.chain.tip, f"{full.height + 1} blocks")
    supply = a.chain.tip_state.total_supply()
    ck("token supply conserved (allocations + rewards)",
       supply == 100_000 + config.block_reward * a.chain.height, f"{supply} tokens")

    res = ck.result
    out(f"\ndemo: {res.passed}/{res.total} checks passed")
    return res
