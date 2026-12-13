"""Deterministic in-memory multi-node network and a header-only light client."""
from __future__ import annotations

from .chain import Block, BlockHeader, ChainConfig, ChainError, InvalidBlock, make_genesis, verify_tx_proof, work_for
from .crypto import KeyPair
from .node import Node
from .state import verify_state_proof
from .tx import Transaction, TxError


class CryptoNetwork:
    """Nodes connected by links; messages are delivered synchronously in sorted order."""

    def __init__(self, config: ChainConfig, node_names: tuple[str, ...] | list[str] = ()):
        self.config = config
        self.nodes: dict[str, Node] = {}
        self.links: set[frozenset[str]] = set()
        self.log: list[str] = []
        for name in node_names:
            self.add_node(name)

    def add_node(self, name: str, keypair: KeyPair | None = None) -> Node:
        if name in self.nodes:
            raise ValueError(f"node {name!r} exists")
        node = Node(name, self.config, keypair)
        for other in self.nodes:
            self.links.add(frozenset((name, other)))
        self.nodes[name] = node
        return node

    def __getitem__(self, name: str) -> Node:
        return self.nodes[name]

    def connect(self, a: str, b: str) -> None:
        self.links.add(frozenset((a, b)))

    def disconnect(self, a: str, b: str) -> None:
        self.links.discard(frozenset((a, b)))

    def partition(self, *groups: list[str]) -> None:
        self.links = {frozenset((a, b)) for g in groups for a in g for b in g if a < b}
        self.log.append(f"partition {[sorted(g) for g in groups]}")

    def heal(self) -> None:
        names = sorted(self.nodes)
        self.links = {frozenset((a, b)) for a in names for b in names if a < b}
        self.log.append("heal")

    def peers(self, name: str) -> list[str]:
        return sorted(n for link in self.links if name in link for n in link if n != name)

    def reachable(self, name: str) -> list[str]:
        seen, todo = {name}, [name]
        while todo:
            for p in self.peers(todo.pop()):
                if p not in seen:
                    seen.add(p)
                    todo.append(p)
        return sorted(seen - {name})

    def broadcast_tx(self, origin: str, tx: Transaction) -> str:
        tid = self.nodes[origin].submit_tx(tx)  # origin rejection propagates to caller
        for name in self.reachable(origin):
            try:
                self.nodes[name].submit_tx(tx)
            except TxError as e:
                self.log.append(f"{name} rejected tx {tid[:12]}: {e}")
        self.log.append(f"{origin} broadcast tx {tid[:12]}")
        return tid

    def mine(self, name: str, timestamp: int | None = None) -> Block:
        block = self.nodes[name].mine(timestamp)
        self.log.append(f"{name} mined #{block.height} {block.hash[:12]} ({len(block.txs)} txs)")
        for other in self.reachable(name):
            self._deliver(other, block)
        return block

    def _deliver(self, name: str, block: Block) -> None:
        try:
            res = self.nodes[name].receive_block(block)
            if res.status == "reorg":
                self.log.append(f"{name} reorged to {res.block_hash[:12]} (depth {res.reorg.depth})")
        except InvalidBlock as e:
            self.log.append(f"{name} rejected block {block.hash[:12]}: {e}")

    def sync(self, max_rounds: int = 50) -> int:
        """Exchange missing blocks (in height order) and mempool txs across links until quiescent."""
        for rounds in range(1, max_rounds + 1):
            changed = False
            for link in sorted(self.links, key=sorted):
                a, b = sorted(link)
                for src, dst in ((a, b), (b, a)):
                    s, d = self.nodes[src], self.nodes[dst]
                    missing = sorted((blk for h, blk in s.chain.blocks.items() if not d.chain.has(h)),
                                     key=lambda blk: (blk.height, blk.hash))
                    for blk in missing:
                        self._deliver(dst, blk)
                        changed = True
                    for tid in sorted(s.mempool):
                        if tid not in d.mempool and not d.chain.find_tx(tid):
                            try:
                                d.submit_tx(s.mempool[tid])
                                changed = True
                            except TxError:
                                pass
            if not changed:
                return rounds
        raise ChainError("network did not converge")

    def converged(self) -> bool:
        return len({n.chain.tip for n in self.nodes.values()}) == 1

    def tips(self) -> dict[str, str]:
        return {name: n.chain.tip for name, n in sorted(self.nodes.items())}


class LightClient:
    """Holds only block headers. Verifies PoW, links and fork choice; checks Merkle proofs."""

    def __init__(self, config: ChainConfig):
        self.config = config
        g = make_genesis(config)[0].header
        self.genesis_hash = g.block_hash
        self.headers: dict[str, BlockHeader] = {g.block_hash: g}
        self.work: dict[str, int] = {g.block_hash: work_for(g.difficulty)}
        self.tip = g.block_hash

    @property
    def height(self) -> int:
        return self.headers[self.tip].height

    def add_header(self, header: BlockHeader) -> bool:
        h = header.block_hash
        if h in self.headers:
            return False
        parent = self.headers.get(header.prev_hash)
        if parent is None:
            raise ChainError("header has unknown parent")
        if header.height != parent.height + 1:
            raise InvalidBlock("bad header height")
        if header.timestamp <= parent.timestamp:
            raise InvalidBlock("header timestamp must increase")
        if header.difficulty != self.config.difficulty:
            raise InvalidBlock("header difficulty mismatch")
        if not header.pow_valid():
            raise InvalidBlock("header has insufficient proof-of-work")
        self.headers[h] = header.copy()
        self.work[h] = self.work[parent.block_hash] + work_for(header.difficulty)
        if self.work[h] > self.work[self.tip]:
            self.tip = h
        return True

    def sync_from(self, node: Node) -> int:
        added = 0
        for blk in sorted(node.chain.blocks.values(), key=lambda b: (b.height, b.hash)):
            if blk.height and self.add_header(blk.header):
                added += 1
        return added

    def main_hashes(self) -> set[str]:
        out, h = set(), self.tip
        while True:
            out.add(h)
            hd = self.headers[h]
            if hd.height == 0:
                return out
            h = hd.prev_hash

    def confirmations(self, block_hash: str) -> int:
        if block_hash not in self.main_hashes():
            return 0
        return self.height - self.headers[block_hash].height + 1

    def verify_tx_proof(self, proof: dict, min_confirmations: int = 1) -> bool:
        try:
            bh = proof["block_hash"]
            if self.confirmations(bh) < min_confirmations:
                return False
            return verify_tx_proof(proof, self.headers[bh].tx_merkle_root)
        except (KeyError, TypeError):
            return False

    def verify_state_proof(self, proof: dict, min_confirmations: int = 1) -> bool:
        try:
            bh = proof["block_hash"]
            if self.confirmations(bh) < min_confirmations:
                return False
            return verify_state_proof(proof, self.headers[bh].state_root)
        except (KeyError, TypeError):
            return False
