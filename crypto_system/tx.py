"""Ed25519-signed transactions."""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

from . import vm
from .crypto import (KeyPair, address_from_public_key, canonical, hash_obj, is_address, is_contract_id,
                     verify_signature)

CHAIN_ID = "cryptosys-local-1"
OPS = ("TRANSFER", "SET", "DEL", "DEPLOY", "CALL")
MAX_GAS_LIMIT = 1_000_000
MIN_FEE = 1
MAX_FEE = 10_000
MAX_AMOUNT = 10 ** 18
MAX_NONCE = 2 ** 63
KEY_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,64}$")
MAX_VALUE_LEN = 256
TX_BASE_GAS = 10
DEFAULT_GAS = {"TRANSFER": 100, "SET": 200, "DEL": 100, "DEPLOY": 2000, "CALL": 2000}
_DOMAIN = b"cryptosys/tx/v1\n"


class TxError(Exception):
    """Transaction is malformed, badly signed, or not valid against the current state."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass
class Transaction:
    sender_pub: str
    nonce: int
    op: str
    payload: dict = field(default_factory=dict)
    gas_limit: int = 100
    fee: int = 1  # price per unit of gas, paid to the block's miner
    chain_id: str = CHAIN_ID
    signature: str = ""

    @property
    def sender(self) -> str:
        try:
            return address_from_public_key(bytes.fromhex(self.sender_pub))
        except (ValueError, TypeError):
            return ""

    def body(self) -> dict:
        return {"chain_id": self.chain_id, "sender_pub": self.sender_pub, "sender": self.sender,
                "nonce": self.nonce, "op": self.op, "payload": self.payload,
                "gas_limit": self.gas_limit, "fee": self.fee}

    def signing_bytes(self) -> bytes:
        return _DOMAIN + canonical(self.body())

    @property
    def txid(self) -> str:
        return hash_obj({**self.body(), "signature": self.signature})

    def to_dict(self) -> dict:
        return copy.deepcopy({**self.body(), "signature": self.signature, "txid": self.txid})

    @classmethod
    def from_dict(cls, d: Any) -> "Transaction":
        try:
            tx = cls(sender_pub=d["sender_pub"], nonce=d["nonce"], op=d["op"], payload=copy.deepcopy(d["payload"]),
                     gas_limit=d["gas_limit"], fee=d["fee"], chain_id=d.get("chain_id", CHAIN_ID),
                     signature=d.get("signature", ""))
        except (KeyError, TypeError, AttributeError) as e:
            raise TxError(f"malformed transaction: {e}") from None
        if "sender" in d and d["sender"] != tx.sender:
            raise TxError("sender does not match sender_pub")
        return tx

    def value(self) -> int:
        if self.op == "TRANSFER":
            return self.payload.get("amount", 0)
        if self.op == "CALL":
            return self.payload.get("value", 0)
        return 0

    def max_cost(self) -> int:
        return self.gas_limit * self.fee + self.value()

    def intrinsic_gas(self) -> int:
        return TX_BASE_GAS + len(canonical(self.payload)) // 8

    def verify_signature(self) -> bool:
        return bool(self.signature) and verify_signature(self.sender_pub, self.signing_bytes(), self.signature)

    def check_well_formed(self, chain_id: str = CHAIN_ID) -> None:
        """Stateless validity: shape, limits, payload schema, intrinsic gas, signature."""
        if self.chain_id != chain_id:
            raise TxError(f"wrong chain_id {self.chain_id!r} (expected {chain_id!r})")
        if not isinstance(self.sender_pub, str) or len(self.sender_pub) != 64 or not self.sender:
            raise TxError("bad sender public key")
        for name in ("nonce", "gas_limit", "fee"):
            if not _is_int(getattr(self, name)) or getattr(self, name) < 0:
                raise TxError(f"{name} must be a non-negative integer")
        if self.nonce >= MAX_NONCE:
            raise TxError("nonce too large")
        if not 1 <= self.gas_limit <= MAX_GAS_LIMIT:
            raise TxError(f"gas_limit must be in [1, {MAX_GAS_LIMIT}]")
        if not MIN_FEE <= self.fee <= MAX_FEE:
            raise TxError(f"fee must be in [{MIN_FEE}, {MAX_FEE}]")
        if self.op not in OPS:
            raise TxError(f"unknown op {self.op!r}")
        p = self.payload
        if not isinstance(p, dict):
            raise TxError("payload must be an object")
        self._check_payload(p)
        if self.gas_limit < self.intrinsic_gas():
            raise TxError(f"gas_limit {self.gas_limit} below intrinsic gas {self.intrinsic_gas()}")
        if not self.verify_signature():
            raise TxError("invalid signature")

    def _check_payload(self, p: dict) -> None:
        def amount_ok(v: Any, minimum: int) -> bool:
            return _is_int(v) and minimum <= v <= MAX_AMOUNT

        if self.op == "TRANSFER":
            if set(p) != {"to", "amount"}:
                raise TxError("TRANSFER payload must be {to, amount}")
            if not is_address(p["to"]):
                raise TxError("TRANSFER to must be a cs1 address")
            if not amount_ok(p["amount"], 1):
                raise TxError("TRANSFER amount must be a positive integer")
        elif self.op in ("SET", "DEL"):
            want = {"key", "value"} if self.op == "SET" else {"key"}
            if set(p) != want:
                raise TxError(f"{self.op} payload must be {{{', '.join(sorted(want))}}}")
            if not isinstance(p["key"], str) or not KEY_RE.match(p["key"]):
                raise TxError("key must match [A-Za-z0-9_.:/-]{1,64}")
            if self.op == "SET" and (not isinstance(p["value"], str) or len(p["value"]) > MAX_VALUE_LEN):
                raise TxError(f"value must be a string of at most {MAX_VALUE_LEN} chars")
        elif self.op == "DEPLOY":
            if set(p) != {"code"}:
                raise TxError("DEPLOY payload must be {code}")
            try:
                vm.validate_code(p["code"])
            except vm.CodeError as e:
                raise TxError(f"bad contract code: {e}") from None
        elif self.op == "CALL":
            if set(p) != {"contract", "args", "value"}:
                raise TxError("CALL payload must be {contract, args, value}")
            if not is_contract_id(p["contract"]):
                raise TxError("CALL contract must be a ct1 id")
            args = p["args"]
            if not isinstance(args, list) or len(args) > vm.MAX_ARGS or not all(
                    _is_int(a) and 0 <= a < vm.WORD for a in args):
                raise TxError(f"CALL args must be up to {vm.MAX_ARGS} unsigned 256-bit integers")
            if not amount_ok(p["value"], 0):
                raise TxError("CALL value must be a non-negative integer")


def sign_tx(keypair: KeyPair, nonce: int, op: str, payload: dict, gas_limit: int | None = None,
            fee: int = 1, chain_id: str = CHAIN_ID) -> Transaction:
    """Build and sign a transaction. CALL payloads get default args=[] and value=0."""
    payload = dict(payload)
    if op == "CALL":
        payload.setdefault("args", [])
        payload.setdefault("value", 0)
    tx = Transaction(sender_pub=keypair.public_hex, nonce=nonce, op=op, payload=payload,
                     gas_limit=gas_limit if gas_limit is not None else DEFAULT_GAS.get(op, 100),
                     fee=fee, chain_id=chain_id)
    tx.signature = keypair.sign(tx.signing_bytes())
    return tx
