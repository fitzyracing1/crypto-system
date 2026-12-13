"""cryptosys command-line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import __version__
from .chain import BlockHeader, ChainConfig, ChainError, InvalidBlock, verify_chain, verify_tx_proof
from .contracts import SOURCES, builtin_code
from .crypto import KeyPair, address_to_int, contract_id, is_address, is_contract_id
from .network import LightClient
from .state import verify_state_proof
from .storage import export_bundle, open_node, restore_bundle, verify_bundle
from .tx import TxError, sign_tx
from .vm import CodeError, assemble, disassemble

DEFAULT_HOME = "artifacts/cryptosys"


class CliError(Exception):
    pass


def _home(args) -> Path:
    return Path(args.data or os.environ.get("CRYPTOSYS_HOME") or DEFAULT_HOME)


def _db(home: Path) -> Path:
    return home / "chain.sqlite"


def _key_path(home: Path, name: str) -> Path:
    if not name.replace("-", "").replace("_", "").isalnum():
        raise CliError(f"bad key name {name!r}")
    return home / "keys" / f"{name}.json"


def save_key(home: Path, name: str, kp: KeyPair) -> Path:
    p = _key_path(home, name)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"name": name, "address": kp.address, "public_key": kp.public_hex,
                             "seed": kp.seed_hex}, indent=1))
    os.chmod(p, 0o600)
    return p


def load_key(home: Path, name: str) -> KeyPair:
    p = _key_path(home, name)
    if not p.exists():
        raise CliError(f"no key named {name!r}; run: cryptosys keygen {name}")
    return KeyPair.from_seed_hex(json.loads(p.read_text())["seed"])


def resolve(home: Path, who: str) -> str:
    if is_address(who) or is_contract_id(who):
        return who
    return load_key(home, who).address


def _open(args, key: str | None = None):
    home = _home(args)
    kp = load_key(home, key) if key else None
    return open_node(_db(home), "cli", kp)


def _now() -> int:
    return int(time.time())


def _submit(args, op: str, payload: dict) -> int:
    home = _home(args)
    kp = load_key(home, args.key)
    node = open_node(_db(home), "cli", kp)
    tx = sign_tx(kp, node.pending_nonce(kp.address), op, payload, gas_limit=args.gas, fee=args.fee,
                 chain_id=node.config.chain_id)
    tid = node.submit_tx(tx)
    print(f"submitted {op} {tid}")
    if op == "DEPLOY":
        print(f"contract id: {contract_id(kp.address, tx.nonce)}")
    if args.no_mine:
        print(f"queued in mempool ({len(node.mempool)} pending)")
        return 0
    blk = node.mine(_now())
    r = node.receipt(tid)
    print(f"mined block #{blk.height} {blk.hash[:16]} ({len(blk.txs)} txs)")
    if r is None:
        print("warning: tx not included")
        return 1
    line = f"receipt: status={r.status} gas_used={r.gas_used} fee_paid={r.fee_paid}"
    if r.return_value is not None:
        line += f" return={r.return_value}"
    if r.error:
        line += f" error={r.error}"
    print(line)
    return 0 if r.status == "ok" else 2


def cmd_init(args) -> int:
    home = _home(args)
    db = _db(home)
    if db.exists():
        if not args.force:
            raise CliError(f"{db} already exists (use --force to replace it)")
        db.unlink()
    home.mkdir(parents=True, exist_ok=True)
    try:
        miner = load_key(home, "miner")
    except CliError:
        miner = KeyPair.generate()
        save_key(home, "miner", miner)
    allocations: dict[str, int] = {}
    for item in args.alloc or []:
        who, _, amount = item.partition("=")
        allocations[resolve(home, who)] = int(amount)
    if not allocations:
        allocations[miner.address] = 1_000_000
    config = ChainConfig(difficulty=args.difficulty, block_reward=args.reward, allocations=allocations)
    node = open_node(db, "cli", miner, config)
    print(f"initialised local chain at {db}")
    print(f"genesis {node.chain.genesis.hash}  difficulty {config.difficulty} bits")
    print(f"miner key: {miner.address}")
    return 0


def cmd_keygen(args) -> int:
    home = _home(args)
    if _key_path(home, args.name).exists():
        raise CliError(f"key {args.name!r} already exists")
    kp = KeyPair.generate()
    save_key(home, args.name, kp)
    print(f"{args.name}: {kp.address}")
    print(f"public key: {kp.public_hex}")
    return 0


def cmd_keys(args) -> int:
    d = _home(args) / "keys"
    for p in sorted(d.glob("*.json")) if d.exists() else []:
        print(f"{p.stem:12s} {json.loads(p.read_text())['address']}")
    return 0


def cmd_status(args) -> int:
    node = _open(args)
    for k, v in node.status().items():
        print(f"{k:13s} {v}")
    return 0


def cmd_balance(args) -> int:
    home = _home(args)
    node = _open(args)
    addr = resolve(home, args.who)
    print(f"{addr} balance={node.balance(addr)} nonce={node.nonce(addr)}")
    return 0


def cmd_mine(args) -> int:
    home = _home(args)
    node = open_node(_db(home), "cli", load_key(home, args.key))
    for _ in range(args.blocks):
        t0 = time.perf_counter()
        blk = node.mine(_now())
        print(f"mined block #{blk.height} {blk.hash} nonce={blk.header.nonce} txs={len(blk.txs)} "
              f"({time.perf_counter() - t0:.2f}s)")
    return 0


def cmd_transfer(args) -> int:
    return _submit(args, "TRANSFER", {"to": resolve(_home(args), args.to), "amount": args.amount})


def cmd_set(args) -> int:
    return _submit(args, "SET", {"key": args.name, "value": args.value})


def cmd_del(args) -> int:
    return _submit(args, "DEL", {"key": args.name})


def cmd_get(args) -> int:
    e = _open(args).get(args.name)
    if e is None:
        print(f"(no such key: {args.name})")
        return 1
    print(e["value"])
    return 0


def cmd_list(args) -> int:
    for k, owner, value in _open(args).list_keys(args.prefix):
        print(f"{k} = {value!r}  (owner {owner})")
    return 0


def cmd_proof(args) -> int:
    home = _home(args)
    node = _open(args)
    if args.tx:
        proof = node.prove_tx(args.tx)
    elif args.account:
        proof = node.prove_account(resolve(home, args.account))
    elif args.name:
        proof = node.prove_kv(args.name)
    else:
        raise CliError("give a KEY, --tx TXID or --account WHO")
    text = json.dumps(proof, indent=1, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text)
        print(f"wrote {proof['kind']} proof anchored at block #{proof['height']} to {args.out}")
    else:
        print(text)
    return 0


def check_proof(proof: dict) -> tuple[bool, str]:
    """Standalone check: header hash + PoW, then Merkle inclusion under the header's root."""
    try:
        header = BlockHeader.from_dict(proof["header"])
    except (InvalidBlock, KeyError, TypeError) as e:
        return False, f"bad header: {e}"
    if header.block_hash != proof.get("block_hash"):
        return False, "proof block_hash does not match header"
    if not header.pow_valid():
        return False, "header fails proof-of-work"
    if proof.get("kind") == "tx":
        ok = verify_tx_proof(proof, header.tx_merkle_root)
    else:
        ok = verify_state_proof(proof, header.state_root)
    return ok, "Merkle inclusion verified" if ok else "Merkle inclusion FAILED"


def cmd_verify_proof(args) -> int:
    try:
        proof = json.loads(Path(args.file).read_text())
    except (OSError, ValueError) as e:
        raise CliError(f"cannot read proof: {e}") from None
    ok, msg = check_proof(proof)
    print(f"{proof.get('kind', '?')} proof: {msg}")
    db = _db(_home(args))
    if ok and db.exists():
        node = _open(args)
        light = LightClient(node.config)
        light.sync_from(node)
        conf = light.confirmations(proof["block_hash"])
        if conf:
            print(f"header is on the local best chain ({conf} confirmations)")
        else:
            print("warning: header is not on the local best chain")
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


def _load_code(spec: str) -> list:
    if spec in SOURCES:
        return builtin_code(spec)
    p = Path(spec)
    if not p.exists():
        raise CliError(f"{spec!r} is neither a built-in contract ({', '.join(sorted(SOURCES))}) nor a file")
    if p.suffix == ".json":
        return json.loads(p.read_text())
    return assemble(p.read_text())


def cmd_deploy(args) -> int:
    code = _load_code(args.contract)
    if args.show:
        print(disassemble(code))
    return _submit(args, "DEPLOY", {"code": code})


def _arg_int(s: str) -> int:
    return address_to_int(s) if is_address(s) else int(s, 0)


def cmd_call(args) -> int:
    return _submit(args, "CALL", {"contract": args.contract, "args": [args.method] + [_arg_int(a) for a in args.args],
                                  "value": args.value})


def cmd_receipt(args) -> int:
    r = _open(args).receipt(args.txid)
    if r is None:
        print("(not found in the main chain)")
        return 1
    print(json.dumps(r.to_dict(), indent=1))
    return 0


def cmd_chain(args) -> int:
    node = _open(args)
    for blk in node.chain.main_chain()[-args.limit:]:
        print(f"#{blk.height:<5d} {blk.hash[:20]}  txs={len(blk.txs):<3d} miner={blk.header.miner[:14]}  "
              f"state={blk.header.state_root[:12]}")
    return 0


def cmd_verify(args) -> int:
    node = _open(args)
    t0 = time.perf_counter()
    chain = verify_chain(node.config, node.chain.main_chain())
    print(f"chain valid: {chain.height + 1} blocks re-verified from genesis "
          f"(PoW, links, signatures, nonces, balances, gas, roots) in {time.perf_counter() - t0:.2f}s")
    print(f"tip {chain.tip}")
    return 0


def cmd_snapshot(args) -> int:
    home = _home(args)
    node = _open(args)
    signer = load_key(home, args.key)
    b = export_bundle(node, signer, args.out)
    print(f"wrote {args.out}: {len(b['blocks'])} blocks, tip {b['tip'][:16]}, signed by {signer.public_hex}")
    return 0


def cmd_restore(args) -> int:
    rep = verify_bundle(args.bundle, args.trust or None)
    if not rep.ok:
        for e in rep.errors:
            print(f"  - {e}")
        print("INVALID bundle")
        return 1
    print(f"bundle valid: height {rep.height}, tip {rep.tip[:16]}, signer {rep.signer}")
    if args.verify_only:
        return 0
    target = Path(args.into) if args.into else _home(args)
    node = restore_bundle(args.bundle, _db(target), trusted_signers=args.trust or None)
    print(f"restored into {_db(target)} (height {node.chain.height})")
    return 0


def cmd_demo(args) -> int:
    from .demo import run_demo

    res = run_demo(args.workdir, difficulty=args.difficulty)
    return 0 if res.ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cryptosys", description="System on a Crypto: a local, standalone "
                                "cryptographic system (not a real cryptocurrency).")
    p.add_argument("--version", action="version", version=f"cryptosys {__version__}")
    p.add_argument("--data", help="data directory (default $CRYPTOSYS_HOME or ./artifacts/cryptosys)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def txopts(sp):
        sp.add_argument("--key", default="miner", help="signing key name (default miner)")
        sp.add_argument("--fee", type=int, default=1, help="price per gas unit")
        sp.add_argument("--gas", type=int, default=None, help="gas limit")
        sp.add_argument("--no-mine", action="store_true", help="only queue in the mempool")

    s = sub.add_parser("init", help="create a new local chain")
    s.add_argument("--difficulty", type=int, default=12, help="PoW leading zero bits (default 12)")
    s.add_argument("--reward", type=int, default=50)
    s.add_argument("--alloc", action="append", help="WHO=AMOUNT genesis allocation (repeatable)")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("keygen", help="create a named Ed25519 key")
    s.add_argument("name")
    s.set_defaults(fn=cmd_keygen)
    sub.add_parser("keys", help="list keys").set_defaults(fn=cmd_keys)
    sub.add_parser("status", help="chain status").set_defaults(fn=cmd_status)
    s = sub.add_parser("balance", help="balance and nonce of a key name or address")
    s.add_argument("who", nargs="?", default="miner")
    s.set_defaults(fn=cmd_balance)
    s = sub.add_parser("mine", help="mine block(s) from the mempool")
    s.add_argument("--key", default="miner")
    s.add_argument("--blocks", type=int, default=1)
    s.set_defaults(fn=cmd_mine)
    s = sub.add_parser("transfer", help="send tokens")
    s.add_argument("to")
    s.add_argument("amount", type=int)
    txopts(s)
    s.set_defaults(fn=cmd_transfer)
    s = sub.add_parser("set", help="on-chain SET key value")
    s.add_argument("name", metavar="KEY")
    s.add_argument("value")
    txopts(s)
    s.set_defaults(fn=cmd_set)
    s = sub.add_parser("get", help="read an on-chain key")
    s.add_argument("name", metavar="KEY")
    s.set_defaults(fn=cmd_get)
    s = sub.add_parser("del", help="on-chain DEL key (owner only)")
    s.add_argument("name", metavar="KEY")
    txopts(s)
    s.set_defaults(fn=cmd_del)
    s = sub.add_parser("list", help="list on-chain keys")
    s.add_argument("--prefix", default="")
    s.set_defaults(fn=cmd_list)
    s = sub.add_parser("proof", help="Merkle proof for a key, --tx or --account")
    s.add_argument("name", nargs="?", metavar="KEY")
    s.add_argument("--tx")
    s.add_argument("--account")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_proof)
    s = sub.add_parser("verify-proof", help="verify a proof file standalone (light-client style)")
    s.add_argument("file")
    s.set_defaults(fn=cmd_verify_proof)
    s = sub.add_parser("deploy", help="deploy a contract (built-in name, .asm or .json file)")
    s.add_argument("contract")
    s.add_argument("--show", action="store_true", help="print the disassembly")
    txopts(s)
    s.set_defaults(fn=cmd_deploy)
    s = sub.add_parser("call", help="call a contract method")
    s.add_argument("contract")
    s.add_argument("method", type=int)
    s.add_argument("args", nargs="*")
    s.add_argument("--value", type=int, default=0)
    txopts(s)
    s.set_defaults(fn=cmd_call)
    s = sub.add_parser("receipt", help="show a transaction receipt")
    s.add_argument("txid")
    s.set_defaults(fn=cmd_receipt)
    s = sub.add_parser("chain", help="list recent blocks")
    s.add_argument("--limit", type=int, default=10)
    s.set_defaults(fn=cmd_chain)
    sub.add_parser("verify", help="re-verify the whole chain from genesis").set_defaults(fn=cmd_verify)
    s = sub.add_parser("snapshot", help="export a signed .cryptosys bundle")
    s.add_argument("out")
    s.add_argument("--key", default="miner")
    s.set_defaults(fn=cmd_snapshot)
    s = sub.add_parser("restore", help="verify and restore a .cryptosys bundle")
    s.add_argument("bundle")
    s.add_argument("--into", help="target data directory (default --data)")
    s.add_argument("--trust", action="append", help="trusted signer public key hex (repeatable)")
    s.add_argument("--verify-only", action="store_true")
    s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("demo", help="run the end-to-end demo")
    s.add_argument("--difficulty", type=int, default=10)
    s.add_argument("--workdir")
    s.set_defaults(fn=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (CliError, TxError, ChainError, CodeError, KeyError, ValueError) as e:
        msg = e.args[0] if isinstance(e, KeyError) and e.args else e
        print(f"error: {msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
