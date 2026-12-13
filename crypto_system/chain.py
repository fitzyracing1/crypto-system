"""Blocks, SHA-256 proof-of-work, block execution and heaviest-chain fork choice."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .crypto import ZERO_ADDRESS, canonical, hash_obj, is_address, is_hex64
from .merkle import EMPTY_ROOT, merkle_proof, merkle_root, verify_merkle_proof
from .state import Receipt, State, apply_transaction
from .tx import CHAIN_ID, Transaction, TxError

MAX_DIFFICULTY = 32
HEADER_FIELDS = ("height", "prev_hash", "timestamp", "tx_merkle_root", "state_root", "difficulty", "nonce", "miner")
_BLOCK_DOMAIN = b"cryptosys/block/v1\n"


class ChainError(Exception):
    """Chain-level failure (bad config, corrupt store, broken chain)."""


class InvalidBlock(ChainError):
    """A block violates a consensus rule."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass
class ChainConfig:
    chain_id: str = CHAIN_ID
    difficulty: int = 12  # required leading zero bits of every block hash
    block_reward: int = 50
    genesis_timestamp: int = 1_767_225_600  # 2026-01-01T00:00:00Z
    allocations: dict = field(default_factory=dict)
    max_block_txs: int = 200
    max_block_gas: int = 2_000_000

    def to_dict(self) -> dict:
        return {"chain_id": self.chain_id, "difficulty": self.difficulty, "block_reward": self.block_reward,
                "genesis_timestamp": self.genesis_timestamp, "allocations": dict(sorted(self.allocations.items())),
                "max_block_txs": self.max_block_txs, "max_block_gas": self.max_block_gas}

    @classmethod
    def from_dict(cls, d: Any) -> "ChainConfig":
        try:
            cfg = cls(chain_id=d["chain_id"], difficulty=d["difficulty"], block_reward=d["block_reward"],
                      genesis_timestamp=d["genesis_timestamp"], allocations=dict(d["allocations"]),
                      max_block_txs=d["max_block_txs"], max_block_gas=d["max_block_gas"])
        except (KeyError, TypeError, ValueError) as e:
            raise ChainError(f"malformed chain config: {e}") from None
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if not isinstance(self.chain_id, str) or not self.chain_id:
            raise ChainError("chain_id must be a non-empty string")
        if not _is_int(self.difficulty) or not 0 <= self.difficulty <= MAX_DIFFICULTY:
            raise ChainError(f"difficulty must be 0..{MAX_DIFFICULTY} bits")
        for name in ("block_reward", "genesis_timestamp", "max_block_txs", "max_block_gas"):
            if not _is_int(getattr(self, name)) or getattr(self, name) < 0:
                raise ChainError(f"{name} must be a non-negative integer")
        for addr, amount in self.allocations.items():
            if not is_address(addr) or not _is_int(amount) or amount < 0:
                raise ChainError(f"bad allocation {addr!r}: {amount!r}")

    def config_hash(self) -> str:
        return hash_obj(self.to_dict())


def meets_difficulty(block_hash: str, difficulty: int) -> bool:
    return difficulty <= 0 or int(block_hash, 16) >> (256 - difficulty) == 0


def work_for(difficulty: int) -> int:
    return 1 << difficulty


@dataclass
class BlockHeader:
    height: int
    prev_hash: str
    timestamp: int
    tx_merkle_root: str
    state_root: str
    difficulty: int
    nonce: int
    miner: str

    def fields(self) -> dict:
        return {f: getattr(self, f) for f in HEADER_FIELDS}

    @property
    def block_hash(self) -> str:
        return hashlib.sha256(_BLOCK_DOMAIN + canonical(self.fields())).hexdigest()

    def pow_valid(self) -> bool:
        return meets_difficulty(self.block_hash, self.difficulty)

    def to_dict(self) -> dict:
        return {**self.fields(), "block_hash": self.block_hash}

    def copy(self) -> "BlockHeader":
        return BlockHeader(**self.fields())

    @classmethod
    def from_dict(cls, d: Any) -> "BlockHeader":
        try:
            h = cls(**{f: d[f] for f in HEADER_FIELDS})
        except (KeyError, TypeError) as e:
            raise InvalidBlock(f"malformed header: {e}") from None
        for f in ("height", "timestamp", "difficulty", "nonce"):
            if not _is_int(getattr(h, f)) or getattr(h, f) < 0:
                raise InvalidBlock(f"header {f} must be a non-negative integer")
        for f in ("prev_hash", "tx_merkle_root", "state_root"):
            if not is_hex64(getattr(h, f)):
                raise InvalidBlock(f"header {f} must be 64 hex chars")
        if not is_address(h.miner):
            raise InvalidBlock("header miner must be a cs1 address")
        if "block_hash" in d and d["block_hash"] != h.block_hash:
            raise InvalidBlock("block_hash does not match header contents")
        return h


def mine_header(header: BlockHeader, start_nonce: int = 0, max_tries: int | None = None) -> BlockHeader:
    """Search nonces until SHA-256(header) has header.difficulty leading zero bits."""
    fields = header.fields()
    fields["nonce"] = -1
    enc = canonical(fields)
    token = b'"nonce":-1'
    pre, _, post = enc.partition(token)
    base = hashlib.sha256(_BLOCK_DOMAIN + pre + b'"nonce":')
    limit = 1 << (256 - header.difficulty) if header.difficulty > 0 else 1 << 256
    nonce = start_nonce
    tries = 0
    while True:
        h = base.copy()
        h.update(str(nonce).encode() + post)
        if int.from_bytes(h.digest(), "big") < limit:
            out = header.copy()
            out.nonce = nonce
            return out
        nonce += 1
        tries += 1
        if max_tries is not None and tries >= max_tries:
            raise ChainError("mining gave up")


def tx_root(txs: list[Transaction]) -> str:
    return merkle_root([bytes.fromhex(t.txid) for t in txs])


@dataclass
class Block:
    header: BlockHeader
    txs: list[Transaction] = field(default_factory=list)

    @property
    def hash(self) -> str:
        return self.header.block_hash

    @property
    def height(self) -> int:
        return self.header.height

    def tx_proof(self, txid: str) -> dict:
        ids = [t.txid for t in self.txs]
        idx = ids.index(txid)
        path = merkle_proof([bytes.fromhex(i) for i in ids], idx)
        return {"kind": "tx", "tx": self.txs[idx].to_dict(), "txid": txid, "index": idx,
                "leaf_count": len(ids), "path": path, "tx_merkle_root": self.header.tx_merkle_root,
                "block_hash": self.hash, "height": self.height, "header": self.header.to_dict()}

    def to_dict(self) -> dict:
        return {"header": self.header.to_dict(), "txs": [t.to_dict() for t in self.txs]}

    @classmethod
    def from_dict(cls, d: Any) -> "Block":
        try:
            header = BlockHeader.from_dict(d["header"])
            txs = [Transaction.from_dict(t) for t in d["txs"]]
        except (KeyError, TypeError) as e:
            raise InvalidBlock(f"malformed block: {e}") from None
        except TxError as e:
            raise InvalidBlock(str(e)) from None
        return cls(header, txs)


def verify_tx_proof(proof: Any, tx_merkle_root: str) -> bool:
    """Light-client check that a signed tx is included under tx_merkle_root. Never raises."""
    try:
        tx = Transaction.from_dict(proof["tx"])
        if not tx.verify_signature():
            return False
        if proof.get("tx_merkle_root", tx_merkle_root) != tx_merkle_root:
            return False
        return verify_merkle_proof(bytes.fromhex(tx.txid), proof["path"], tx_merkle_root,
                                   proof["index"], proof["leaf_count"])
    except (KeyError, TypeError, ValueError, AttributeError, TxError):
        return False


_GENESIS_CACHE: dict[str, tuple[dict, dict]] = {}


def make_genesis(config: ChainConfig) -> tuple[Block, State]:
    """Deterministic, mined genesis. prev_hash commits to the full chain config."""
    key = config.config_hash()
    if key not in _GENESIS_CACHE:
        state = State.genesis(config.allocations)
        header = BlockHeader(height=0, prev_hash=key, timestamp=config.genesis_timestamp,
                             tx_merkle_root=EMPTY_ROOT, state_root=state.root(),
                             difficulty=config.difficulty, nonce=0, miner=ZERO_ADDRESS)
        _GENESIS_CACHE[key] = (mine_header(header).to_dict(), state.to_dict())
    hd, sd = _GENESIS_CACHE[key]
    return Block(BlockHeader.from_dict(hd), []), State.from_dict(sd)


def execute_block(config: ChainConfig, parent: BlockHeader, parent_state: State,
                  block: Block) -> tuple[State, list[Receipt]]:
    """Validate block against its parent and return (post-state, receipts). Raises InvalidBlock."""
    h = block.header
    if h.height != parent.height + 1:
        raise InvalidBlock(f"height {h.height} does not follow parent height {parent.height}")
    if h.prev_hash != parent.block_hash:
        raise InvalidBlock("prev_hash does not link to parent")
    if h.timestamp <= parent.timestamp:
        raise InvalidBlock("timestamp must increase")
    if h.difficulty != config.difficulty:
        raise InvalidBlock(f"difficulty {h.difficulty} != required {config.difficulty}")
    if not h.pow_valid():
        raise InvalidBlock("insufficient proof-of-work")
    if not is_address(h.miner):
        raise InvalidBlock("bad miner address")
    if len(block.txs) > config.max_block_txs:
        raise InvalidBlock("too many transactions")
    ids = [t.txid for t in block.txs]
    if len(set(ids)) != len(ids):
        raise InvalidBlock("duplicate transaction in block")
    if tx_root(block.txs) != h.tx_merkle_root:
        raise InvalidBlock("tx_merkle_root mismatch")
    state = parent_state.copy()
    receipts = []
    gas_total = 0
    for i, tx in enumerate(block.txs):
        try:
            r = apply_transaction(state, tx, h.miner, config.chain_id)
        except TxError as e:
            raise InvalidBlock(f"tx {i} ({tx.txid[:12]}) invalid: {e}") from None
        gas_total += r.gas_used
        receipts.append(r)
    if gas_total > config.max_block_gas:
        raise InvalidBlock("block gas limit exceeded")
    state.credit(h.miner, config.block_reward)
    root = state.root()
    if root != h.state_root:
        raise InvalidBlock(f"state_root mismatch (header {h.state_root[:12]}, computed {root[:12]})")
    return state, receipts


@dataclass
class ReorgInfo:
    old_tip: str
    new_tip: str
    fork_point: str
    disconnected: list[Block]
    connected: list[Block]
    orphaned_txs: list[Transaction]

    @property
    def depth(self) -> int:
        return len(self.disconnected)


@dataclass
class AddResult:
    status: str  # extended | reorg | side | orphan | duplicate
    block_hash: str
    height: int
    reorg: ReorgInfo | None = None


class Blockchain:
    """A block tree with per-block state, cumulative work and heaviest-chain fork choice.

    Ties keep the block seen first. Blocks whose parent is unknown are held as
    orphans and connected when the parent arrives.
    """

    def __init__(self, config: ChainConfig):
        config.validate()
        self.config = config
        g, gs = make_genesis(config)
        self.genesis = g
        self.blocks: dict[str, Block] = {g.hash: g}
        self.states: dict[str, State] = {g.hash: gs}
        self.receipts: dict[str, list[Receipt]] = {g.hash: []}
        self.work: dict[str, int] = {g.hash: work_for(g.header.difficulty)}
        self.orphans: dict[str, dict[str, Block]] = {}
        self.tip = g.hash
        self._main_key: str | None = None
        self._main: list[Block] = []
        self._tx_index: dict[str, tuple[str, int]] = {}

    @property
    def tip_block(self) -> Block:
        return self.blocks[self.tip]

    @property
    def tip_state(self) -> State:
        return self.states[self.tip]

    @property
    def height(self) -> int:
        return self.tip_block.height

    def has(self, block_hash: str) -> bool:
        return block_hash in self.blocks

    def _refresh_main(self) -> None:
        if self._main_key == self.tip:
            return
        chain = []
        h = self.tip
        while True:
            b = self.blocks[h]
            chain.append(b)
            if b.height == 0:
                break
            h = b.header.prev_hash
        chain.reverse()
        self._main = chain
        self._tx_index = {t.txid: (b.hash, i) for b in chain for i, t in enumerate(b.txs)}
        self._main_key = self.tip

    def main_chain(self) -> list[Block]:
        self._refresh_main()
        return list(self._main)

    def is_main(self, block_hash: str) -> bool:
        self._refresh_main()
        b = self.blocks.get(block_hash)
        return b is not None and b.height < len(self._main) and self._main[b.height].hash == block_hash

    def find_tx(self, txid: str) -> tuple[Block, int] | None:
        self._refresh_main()
        hit = self._tx_index.get(txid)
        return (self.blocks[hit[0]], hit[1]) if hit else None

    def receipt(self, txid: str) -> Receipt | None:
        hit = self.find_tx(txid)
        return self.receipts[hit[0].hash][hit[1]] if hit else None

    def add_block(self, block: Block) -> AddResult:
        h = block.hash
        if h in self.blocks:
            return AddResult("duplicate", h, block.height)
        if block.height == 0:
            raise InvalidBlock("foreign genesis block")
        old_tip = self.tip
        parent = self.blocks.get(block.header.prev_hash)
        if parent is None:
            self.orphans.setdefault(block.header.prev_hash, {})[h] = block
            return AddResult("orphan", h, block.height)
        self._connect(block, parent)
        if self.tip == old_tip:
            return AddResult("side", h, block.height)
        info = self._reorg_info(old_tip, self.tip)
        if info.disconnected:
            return AddResult("reorg", h, block.height, info)
        return AddResult("extended", h, block.height)

    def _connect(self, block: Block, parent: Block) -> None:
        state, receipts = execute_block(self.config, parent.header, self.states[parent.hash], block)
        h = block.hash
        self.blocks[h] = block
        self.states[h] = state
        self.receipts[h] = receipts
        self.work[h] = self.work[parent.hash] + work_for(block.header.difficulty)
        if self.work[h] > self.work[self.tip]:
            self.tip = h
        for child in sorted(self.orphans.pop(h, {}).values(), key=lambda b: b.hash):
            try:
                self._connect(child, block)
            except InvalidBlock:
                pass

    def _reorg_info(self, old: str, new: str) -> ReorgInfo:
        a, b = old, new
        dis: list[Block] = []
        con: list[Block] = []
        while self.blocks[a].height > self.blocks[b].height:
            dis.append(self.blocks[a])
            a = self.blocks[a].header.prev_hash
        while self.blocks[b].height > self.blocks[a].height:
            con.append(self.blocks[b])
            b = self.blocks[b].header.prev_hash
        while a != b:
            dis.append(self.blocks[a])
            con.append(self.blocks[b])
            a = self.blocks[a].header.prev_hash
            b = self.blocks[b].header.prev_hash
        con.reverse()
        dis.reverse()
        kept = {t.txid for blk in con for t in blk.txs}
        orphaned = [t for blk in dis for t in blk.txs if t.txid not in kept]
        return ReorgInfo(old, new, a, dis, con, orphaned)


def verify_chain(config: ChainConfig, blocks: list) -> Blockchain:
    """Re-verify a whole chain from genesis: PoW, links, signatures, nonces, balances, gas, roots."""
    if not blocks:
        raise ChainError("empty chain")
    blocks = [b if isinstance(b, Block) else Block.from_dict(b) for b in blocks]
    chain = Blockchain(config)
    if blocks[0].hash != chain.genesis.hash or blocks[0].txs:
        raise InvalidBlock("genesis block does not match chain config")
    for prev, blk in zip(blocks, blocks[1:]):
        if blk.header.prev_hash != prev.hash:
            raise InvalidBlock(f"block {blk.height} does not link to block {prev.height}")
        res = chain.add_block(blk)
        if res.status != "extended":
            raise InvalidBlock(f"block {blk.height} did not extend the chain ({res.status})")
    return chain
