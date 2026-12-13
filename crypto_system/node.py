"""A full node: block tree, mempool, mining and queries."""
from __future__ import annotations

from typing import TYPE_CHECKING

from .chain import (AddResult, Block, BlockHeader, Blockchain, ChainConfig, InvalidBlock, ReorgInfo, mine_header,
                    tx_root)
from .crypto import KeyPair
from .state import Receipt, apply_transaction
from .tx import Transaction, TxError

if TYPE_CHECKING:
    from .storage import ChainStore


class Node:
    def __init__(self, name: str, config: ChainConfig, keypair: KeyPair | None = None,
                 store: "ChainStore | None" = None):
        self.name = name
        self.config = config
        self.keypair = keypair or KeyPair.from_name(name)
        self.chain = Blockchain(config)
        self.mempool: dict[str, Transaction] = {}
        self.reorgs: list[ReorgInfo] = []
        self.store: "ChainStore | None" = None
        self._persisted: set[str] = set()
        if store is not None:
            self.attach_store(store)

    @property
    def address(self) -> str:
        return self.keypair.address

    # -- persistence hooks -------------------------------------------------------
    def attach_store(self, store: "ChainStore") -> None:
        self.store = store
        self._persist()

    def _persist(self) -> None:
        if self.store is None:
            return
        new = [b for h, b in self.chain.blocks.items() if h not in self._persisted]
        for b in sorted(new, key=lambda b: b.height):
            self.store.put_block(b)
            self._persisted.add(b.hash)
        self.store.replace_mempool(list(self.mempool.values()))

    # -- transactions ----------------------------------------------------------------
    def _pending_from(self, sender: str) -> list[Transaction]:
        return [t for t in self.mempool.values() if t.sender == sender]

    def pending_nonce(self, address: str) -> int:
        return self.chain.tip_state.nonce(address) + len(self._pending_from(address))

    def submit_tx(self, tx: Transaction) -> str:
        tid = tx.txid
        if tid in self.mempool:
            raise TxError("duplicate: already in mempool")
        if self.chain.find_tx(tid):
            raise TxError("replay: transaction already included in the chain")
        tx.check_well_formed(self.config.chain_id)
        state = self.chain.tip_state
        sender = tx.sender
        if tx.nonce < state.nonce(sender):
            raise TxError(f"replay: nonce {tx.nonce} already used (account nonce {state.nonce(sender)})")
        pending = self._pending_from(sender)
        expected = state.nonce(sender) + len(pending)
        if tx.nonce != expected:
            raise TxError(f"bad nonce: expected {expected}, got {tx.nonce}")
        need = sum(t.max_cost() for t in pending) + tx.max_cost()
        if state.balance(sender) < need:
            raise TxError(f"insufficient funds: balance {state.balance(sender)} < required {need}")
        self.mempool[tid] = tx
        self._persist()
        return tid

    def _prune_mempool(self) -> None:
        state = self.chain.tip_state
        for tid, tx in list(self.mempool.items()):
            if self.chain.find_tx(tid) or tx.nonce < state.nonce(tx.sender):
                del self.mempool[tid]

    # -- blocks ------------------------------------------------------------------------
    def build_block(self, timestamp: int | None = None, miner: str | None = None) -> Block:
        parent = self.chain.tip_block
        state = self.chain.tip_state.copy()
        miner = miner or self.address
        included: list[Transaction] = []
        gas_total = 0
        remaining = list(self.mempool.values())  # FIFO (arrival order)
        progress = True
        while progress and remaining and len(included) < self.config.max_block_txs:
            progress = False
            for tx in list(remaining):
                if len(included) >= self.config.max_block_txs:
                    break
                if gas_total + tx.gas_limit > self.config.max_block_gas:
                    continue
                try:
                    r = apply_transaction(state, tx, miner, self.config.chain_id)
                except TxError:
                    continue  # e.g. nonce gap: retried on the next pass
                included.append(tx)
                remaining.remove(tx)
                gas_total += r.gas_used
                progress = True
        state.credit(miner, self.config.block_reward)
        ts = max(parent.header.timestamp + 1, timestamp or 0)
        header = BlockHeader(height=parent.height + 1, prev_hash=parent.hash, timestamp=ts,
                             tx_merkle_root=tx_root(included), state_root=state.root(),
                             difficulty=self.config.difficulty, nonce=0, miner=miner)
        return Block(mine_header(header), included)

    def mine(self, timestamp: int | None = None) -> Block:
        block = self.build_block(timestamp)
        self.receive_block(block)
        return block

    def receive_block(self, block: Block) -> AddResult:
        res = self.chain.add_block(block)  # raises InvalidBlock; chain unchanged on failure
        if res.reorg is not None:
            self.reorgs.append(res.reorg)
            for tx in res.reorg.orphaned_txs:
                self.mempool.setdefault(tx.txid, tx)
        self._prune_mempool()
        self._persist()
        return res

    # -- queries ---------------------------------------------------------------------------
    def balance(self, who: str) -> int:
        return self.chain.tip_state.balance(who)

    def nonce(self, who: str) -> int:
        return self.chain.tip_state.nonce(who)

    def get(self, key: str) -> dict | None:
        e = self.chain.tip_state.kv.get(key)
        return dict(e) if e else None

    def list_keys(self, prefix: str = "") -> list[tuple[str, str, str]]:
        kv = self.chain.tip_state.kv
        return [(k, kv[k]["owner"], kv[k]["value"]) for k in sorted(kv) if k.startswith(prefix)]

    def contract(self, cid: str) -> dict | None:
        return self.chain.tip_state.contracts.get(cid)

    def contract_storage(self, cid: str) -> dict[int, int]:
        return self.chain.tip_state.contract_storage(cid)

    def receipt(self, txid: str) -> Receipt | None:
        return self.chain.receipt(txid)

    def _anchor(self, proof: dict) -> dict:
        tip = self.chain.tip_block
        proof.update(block_hash=tip.hash, height=tip.height, header=tip.header.to_dict())
        return proof

    def prove_kv(self, key: str) -> dict:
        return self._anchor(self.chain.tip_state.prove_kv(key))

    def prove_account(self, address: str) -> dict:
        return self._anchor(self.chain.tip_state.prove_account(address))

    def prove_tx(self, txid: str) -> dict:
        hit = self.chain.find_tx(txid)
        if hit is None:
            raise KeyError(f"transaction {txid} not in the main chain")
        return hit[0].tx_proof(txid)

    def status(self) -> dict:
        tip = self.chain.tip_block
        return {"node": self.name, "chain_id": self.config.chain_id, "height": tip.height, "tip": tip.hash,
                "state_root": tip.header.state_root, "difficulty": self.config.difficulty,
                "genesis": self.chain.genesis.hash, "mempool": len(self.mempool),
                "blocks_known": len(self.chain.blocks), "work": self.chain.work[tip.hash]}
