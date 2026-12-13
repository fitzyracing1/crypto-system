"""Deterministic state machine: token ledger, authenticated KV store, contracts.

The whole state is committed by one Merkle root over sorted leaves, so any
account, KV entry or contract slot can be proven against a block's state_root.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from . import vm
from .crypto import (address_to_int, canonical, contract_id, hash_obj, int_to_address, is_contract_id)
from .merkle import merkle_proof, merkle_root, verify_merkle_proof
from .tx import CHAIN_ID, Transaction, TxError

SET_GAS = 20
DEL_GAS = 5
DEPLOY_GAS = 32
DEPLOY_GAS_PER_INSTRUCTION = 4
CALL_GAS = 10


def account_leaf(address: str, balance: int, nonce: int) -> bytes:
    return canonical(["acct", address, balance, nonce])


def kv_leaf(key: str, owner: str, value: str) -> bytes:
    return canonical(["kv", key, owner, value])


def contract_leaf(cid: str, owner: str, code_hash: str, balance: int) -> bytes:
    return canonical(["contract", cid, owner, code_hash, balance])


def storage_leaf(cid: str, slot: int, value: int) -> bytes:
    return canonical(["cstore", cid, str(slot), str(value)])


@dataclass
class Receipt:
    txid: str
    status: str  # "ok" | "reverted"
    gas_used: int
    fee_paid: int
    error: str = ""
    return_value: int | None = None
    contract: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class ExecutionFailure(Exception):
    """The tx is valid but its execution failed: state changes revert, gas is still charged."""


class _Meter:
    def __init__(self, limit: int, used: int):
        self.limit = limit
        self.used = used
        if used > limit:
            self.used = limit
            raise ExecutionFailure("out of gas")

    @property
    def remaining(self) -> int:
        return self.limit - self.used

    def charge(self, amount: int) -> None:
        self.used += amount
        if self.used > self.limit:
            self.used = self.limit
            raise ExecutionFailure("out of gas")


class State:
    def __init__(self, accounts: dict | None = None, kv: dict | None = None, contracts: dict | None = None):
        self.accounts: dict[str, dict] = accounts or {}
        self.kv: dict[str, dict] = kv or {}
        self.contracts: dict[str, dict] = contracts or {}

    @classmethod
    def genesis(cls, allocations: dict[str, int]) -> "State":
        s = cls()
        for addr in sorted(allocations):
            s.credit(addr, allocations[addr])
        return s

    # -- copying / serialisation -------------------------------------------------
    def copy(self) -> "State":
        return State(
            {a: dict(v) for a, v in self.accounts.items()},
            {k: dict(v) for k, v in self.kv.items()},
            {c: {**v, "code": [list(i) for i in v["code"]], "storage": dict(v["storage"])}
             for c, v in self.contracts.items()},
        )

    def adopt(self, other: "State") -> None:
        self.accounts, self.kv, self.contracts = other.accounts, other.kv, other.contracts

    def to_dict(self) -> dict:
        return {"accounts": self.accounts, "kv": self.kv, "contracts": self.contracts}

    @classmethod
    def from_dict(cls, d: dict) -> "State":
        return cls(d["accounts"], d["kv"], d["contracts"]).copy()

    # -- ledger ---------------------------------------------------------------------
    def _acct(self, addr: str) -> dict:
        return self.accounts.setdefault(addr, {"balance": 0, "nonce": 0})

    def balance(self, addr: str) -> int:
        if is_contract_id(addr):
            c = self.contracts.get(addr)
            return c["balance"] if c else 0
        a = self.accounts.get(addr)
        return a["balance"] if a else 0

    def nonce(self, addr: str) -> int:
        a = self.accounts.get(addr)
        return a["nonce"] if a else 0

    def credit(self, addr: str, amount: int) -> None:
        self._acct(addr)["balance"] += amount

    def debit(self, addr: str, amount: int) -> None:
        a = self._acct(addr)
        if a["balance"] < amount:
            raise ExecutionFailure(f"insufficient balance in {addr}")
        a["balance"] -= amount

    def total_supply(self) -> int:
        return sum(a["balance"] for a in self.accounts.values()) + sum(
            c["balance"] for c in self.contracts.values())

    def contract_storage(self, cid: str) -> dict[int, int]:
        c = self.contracts.get(cid)
        return {int(k): v for k, v in c["storage"].items()} if c else {}

    # -- commitments ------------------------------------------------------------------
    def _entries(self) -> list[tuple[str, bytes]]:
        out = []
        for addr, a in self.accounts.items():
            out.append(("a:" + addr, account_leaf(addr, a["balance"], a["nonce"])))
        for key, e in self.kv.items():
            out.append(("k:" + key, kv_leaf(key, e["owner"], e["value"])))
        for cid, c in self.contracts.items():
            out.append(("c:" + cid, contract_leaf(cid, c["owner"], c["code_hash"], c["balance"])))
            for slot, v in c["storage"].items():
                out.append((f"s:{cid}:{int(slot):064x}", storage_leaf(cid, int(slot), v)))
        out.sort(key=lambda e: e[0])
        return out

    def root(self) -> str:
        return merkle_root([leaf for _, leaf in self._entries()])

    def _prove(self, sort_key: str) -> tuple[int, int, list, str]:
        entries = self._entries()
        keys = [k for k, _ in entries]
        idx = keys.index(sort_key)
        leaves = [leaf for _, leaf in entries]
        return idx, len(leaves), merkle_proof(leaves, idx), merkle_root(leaves)

    def prove_kv(self, key: str) -> dict:
        e = self.kv.get(key)
        if e is None:
            raise KeyError(f"no such key: {key}")
        idx, count, path, root = self._prove("k:" + key)
        return {"kind": "kv", "key": key, "owner": e["owner"], "value": e["value"],
                "index": idx, "leaf_count": count, "path": path, "state_root": root}

    def prove_account(self, addr: str) -> dict:
        a = self.accounts.get(addr)
        if a is None:
            raise KeyError(f"no such account: {addr}")
        idx, count, path, root = self._prove("a:" + addr)
        return {"kind": "account", "address": addr, "balance": a["balance"], "nonce": a["nonce"],
                "index": idx, "leaf_count": count, "path": path, "state_root": root}


def verify_state_proof(proof: Any, state_root: str) -> bool:
    """Light-client check of a kv/account proof against a trusted state_root. Never raises."""
    try:
        kind = proof["kind"]
        if kind == "kv":
            leaf = kv_leaf(proof["key"], proof["owner"], proof["value"])
        elif kind == "account":
            leaf = account_leaf(proof["address"], proof["balance"], proof["nonce"])
        else:
            return False
        if proof.get("state_root", state_root) != state_root:
            return False
        return verify_merkle_proof(leaf, proof["path"], state_root, proof["index"], proof["leaf_count"])
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def apply_transaction(state: State, tx: Transaction, miner: str, chain_id: str = CHAIN_ID) -> Receipt:
    """Apply tx to state in place.

    Raises TxError (state untouched) if the tx is invalid: bad shape/signature,
    wrong nonce (replay or gap), or balance below gas_limit*fee + value.
    Otherwise the tx is included: on execution failure (out of gas, revert,
    permission) its effects are rolled back, but the nonce still advances and
    gas_used * fee is paid to the miner.
    """
    tx.check_well_formed(chain_id)
    sender = tx.sender
    expected = state.nonce(sender)
    if tx.nonce != expected:
        kind = "replay/stale" if tx.nonce < expected else "future"
        raise TxError(f"bad nonce ({kind}): expected {expected}, got {tx.nonce}")
    if state.balance(sender) < tx.max_cost():
        raise TxError(f"insufficient funds: balance {state.balance(sender)} < max cost {tx.max_cost()}")
    scratch = state.copy()
    status, error, ret, cid = "ok", "", None, None
    meter = _Meter(tx.gas_limit, 0)
    try:
        meter.charge(tx.intrinsic_gas())
        ret, cid = _execute(scratch, tx, meter)
    except ExecutionFailure as f:
        status, error = "reverted", str(f)
    if status == "ok":
        state.adopt(scratch)
    gas_used = min(meter.used, tx.gas_limit)
    fee_paid = gas_used * tx.fee
    acct = state._acct(sender)
    acct["nonce"] += 1
    acct["balance"] -= fee_paid
    state.credit(miner, fee_paid)
    return Receipt(tx.txid, status, gas_used, fee_paid, error, ret if status == "ok" else None,
                   cid if status == "ok" else None)


def _execute(s: State, tx: Transaction, meter: _Meter) -> tuple[int | None, str | None]:
    p = tx.payload
    sender = tx.sender
    if tx.op == "TRANSFER":
        s.debit(sender, p["amount"])
        s.credit(p["to"], p["amount"])
        return None, None
    if tx.op == "SET":
        meter.charge(SET_GAS + (len(p["key"]) + len(p["value"])) // 4)
        cur = s.kv.get(p["key"])
        if cur is not None and cur["owner"] != sender:
            raise ExecutionFailure(f"key {p['key']!r} is owned by {cur['owner']}")
        s.kv[p["key"]] = {"owner": sender, "value": p["value"]}
        return None, None
    if tx.op == "DEL":
        meter.charge(DEL_GAS)
        cur = s.kv.get(p["key"])
        if cur is None:
            raise ExecutionFailure(f"no such key {p['key']!r}")
        if cur["owner"] != sender:
            raise ExecutionFailure(f"only the owner {cur['owner']} may delete {p['key']!r}")
        del s.kv[p["key"]]
        return None, None
    if tx.op == "DEPLOY":
        code = vm.validate_code(p["code"])
        meter.charge(DEPLOY_GAS + DEPLOY_GAS_PER_INSTRUCTION * len(code))
        cid = contract_id(sender, tx.nonce)
        if cid in s.contracts:
            raise ExecutionFailure(f"contract {cid} already exists")
        s.contracts[cid] = {"owner": sender, "code": code, "code_hash": hash_obj(code), "balance": 0,
                            "storage": {}}
        return None, cid
    # CALL
    meter.charge(CALL_GAS)
    c = s.contracts.get(p["contract"])
    if c is None:
        raise ExecutionFailure(f"no such contract {p['contract']}")
    value = p["value"]
    if value:
        s.debit(sender, value)
        c["balance"] += value
    try:
        res = vm.execute(c["code"], args=p["args"], storage={int(k): v for k, v in c["storage"].items()},
                         caller=address_to_int(sender), value=value, balance=c["balance"],
                         gas_limit=meter.remaining)
    except vm.OutOfGas as e:
        meter.used = meter.limit
        raise ExecutionFailure(str(e)) from None
    except vm.VMError as e:
        meter.used += e.gas_used
        raise ExecutionFailure(f"revert: {e}") from None
    meter.used += res.gas_used
    c["storage"] = {str(k): v for k, v in sorted(res.storage.items())}
    for to, amount in res.payouts:
        c["balance"] -= amount
        s.credit(int_to_address(to), amount)
    return res.return_value, None
