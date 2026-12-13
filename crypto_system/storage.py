"""SQLite chain store and Ed25519-signed, tamper-evident .cryptosys bundles."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .chain import Block, ChainConfig, ChainError, InvalidBlock, verify_chain
from .crypto import KeyPair, canonical, verify_signature
from .node import Node
from .tx import Transaction, TxError

BUNDLE_FORMAT = "cryptosys-bundle/1"
_BUNDLE_DOMAIN = b"cryptosys/bundle/v1\n"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (hash TEXT PRIMARY KEY, height INTEGER NOT NULL, seq INTEGER NOT NULL,
                                   data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mempool (txid TEXT PRIMARY KEY, data TEXT NOT NULL);
"""


class ChainStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.executescript(_SCHEMA)

    def set_meta(self, key: str, value: Any) -> None:
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)", (key, json.dumps(value)))

    def get_meta(self, key: str) -> Any:
        row = self.conn.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def save_config(self, config: ChainConfig) -> None:
        self.set_meta("config", config.to_dict())

    def load_config(self) -> ChainConfig | None:
        d = self.get_meta("config")
        return ChainConfig.from_dict(d) if d is not None else None

    def put_block(self, block: Block) -> None:
        with self.conn:
            seq = self.conn.execute("SELECT COALESCE(MAX(seq), -1) + 1 FROM blocks").fetchone()[0]
            self.conn.execute("INSERT OR IGNORE INTO blocks (hash, height, seq, data) VALUES (?, ?, ?, ?)",
                              (block.hash, block.height, seq, json.dumps(block.to_dict())))

    def load_blocks(self) -> list[Block]:
        rows = self.conn.execute("SELECT data FROM blocks ORDER BY seq").fetchall()
        return [Block.from_dict(json.loads(r[0])) for r in rows]

    def block_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM blocks").fetchone()[0]

    def replace_mempool(self, txs: list[Transaction]) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM mempool")
            self.conn.executemany("INSERT INTO mempool (txid, data) VALUES (?, ?)",
                                  [(t.txid, json.dumps(t.to_dict())) for t in txs])

    def load_mempool(self) -> list[Transaction]:
        rows = self.conn.execute("SELECT data FROM mempool ORDER BY txid").fetchall()
        return [Transaction.from_dict(json.loads(r[0])) for r in rows]

    def close(self) -> None:
        self.conn.close()


def open_node(path: str | Path, name: str = "node", keypair: KeyPair | None = None,
              config: ChainConfig | None = None) -> Node:
    """Open (or create, when config is given) a persistent node; every stored block is re-verified."""
    store = ChainStore(path)
    stored = store.load_config()
    if stored is None:
        if config is None:
            store.close()
            raise ChainError(f"no chain at {path}; run 'cryptosys init' first")
        store.save_config(config)
        stored = config
    elif config is not None and config.to_dict() != stored.to_dict():
        store.close()
        raise ChainError("stored chain config differs from the requested config")
    node = Node(name, stored, keypair)
    try:
        blocks = store.load_blocks()
        for blk in blocks:
            if blk.height == 0:
                if blk.hash != node.chain.genesis.hash:
                    raise InvalidBlock("stored genesis does not match config")
                continue
            node.chain.add_block(blk)
        for tx in store.load_mempool():
            node.mempool[tx.txid] = tx
    except (ChainError, TxError, ValueError) as e:
        store.close()
        raise ChainError(f"stored chain failed verification: {e}") from None
    node._prune_mempool()
    node.attach_store(store)
    return node


def _bundle_message(body: dict) -> bytes:
    return _BUNDLE_DOMAIN + canonical(body)


def export_bundle(node: Node, signer: KeyPair, path: str | Path | None = None) -> dict:
    blocks = node.chain.main_chain()
    body = {"format": BUNDLE_FORMAT, "config": node.config.to_dict(), "height": node.chain.height,
            "tip": node.chain.tip, "state_root": node.chain.tip_block.header.state_root,
            "blocks": [b.to_dict() for b in blocks], "signer": signer.public_hex, "signer_address": signer.address}
    bundle = {**body, "signature": signer.sign(_bundle_message(body))}
    if path is not None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(bundle, indent=1, sort_keys=True))
    return bundle


def sign_bundle(bundle: dict, signer: KeyPair) -> dict:
    """(Re)sign a bundle body, e.g. to model an attacker re-signing tampered data."""
    body = {k: v for k, v in bundle.items() if k != "signature"}
    body["signer"] = signer.public_hex
    body["signer_address"] = signer.address
    return {**body, "signature": signer.sign(_bundle_message(body))}


@dataclass
class BundleReport:
    ok: bool
    errors: list[str] = field(default_factory=list)
    height: int | None = None
    tip: str | None = None
    state_root: str | None = None
    signer: str | None = None


def load_bundle(source: str | Path | dict) -> dict:
    if isinstance(source, dict):
        return source
    return json.loads(Path(source).read_text())


def verify_bundle(source: str | Path | dict, trusted_signers: list[str] | None = None) -> BundleReport:
    errors: list[str] = []
    try:
        bundle = load_bundle(source)
    except (OSError, ValueError) as e:
        return BundleReport(False, [f"unreadable bundle: {e}"])
    if not isinstance(bundle, dict):
        return BundleReport(False, ["bundle is not an object"])
    body = {k: v for k, v in bundle.items() if k != "signature"}
    if bundle.get("format") != BUNDLE_FORMAT:
        errors.append(f"unknown bundle format {bundle.get('format')!r}")
    signer = bundle.get("signer")
    if not verify_signature(str(signer), _bundle_message(body), str(bundle.get("signature", ""))):
        errors.append("bundle signature invalid")
    if trusted_signers is not None and signer not in trusted_signers:
        errors.append("bundle signed by an untrusted key")
    report = BundleReport(False, errors, signer=signer)
    try:
        config = ChainConfig.from_dict(bundle["config"])
        chain = verify_chain(config, bundle["blocks"])
        report.height, report.tip = chain.height, chain.tip
        report.state_root = chain.tip_block.header.state_root
        if chain.tip != bundle.get("tip"):
            errors.append("claimed tip does not match verified chain")
        if report.state_root != bundle.get("state_root"):
            errors.append("claimed state_root does not match verified chain")
        if chain.height != bundle.get("height"):
            errors.append("claimed height does not match verified chain")
    except (ChainError, TxError, KeyError, TypeError, ValueError) as e:
        errors.append(f"chain verification failed: {e}")
    report.ok = not errors
    return report


def restore_bundle(source: str | Path | dict, path: str | Path, name: str = "node",
                   keypair: KeyPair | None = None, trusted_signers: list[str] | None = None) -> Node:
    report = verify_bundle(source, trusted_signers)
    if not report.ok:
        raise ChainError("refusing to restore: " + "; ".join(report.errors))
    if Path(path).exists():
        raise ChainError(f"{path} already exists; restore into a fresh location")
    bundle = load_bundle(source)
    node = open_node(path, name, keypair, ChainConfig.from_dict(bundle["config"]))
    for d in bundle["blocks"][1:]:
        node.receive_block(Block.from_dict(d))
    return node
