"""Cryptographic primitives: Ed25519 keys, addresses, canonical encoding, SHA-256.

Everything is deterministic and local. Keys made here sign transactions on this
standalone chain only; they are not wallets and never touch real funds.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ADDRESS_PREFIX = "cs1"
CONTRACT_PREFIX = "ct1"
ZERO_ADDRESS = ADDRESS_PREFIX + "0" * 40
_ADDR_RE = re.compile(r"^cs1[0-9a-f]{40}$")
_CONTRACT_RE = re.compile(r"^ct1[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical(obj: Any) -> bytes:
    """Deterministic JSON bytes: sorted keys, no whitespace, ASCII only, no NaN."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_obj(obj: Any) -> str:
    """SHA-256 hex digest of the canonical encoding of obj."""
    return sha256_hex(canonical(obj))


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def address_from_public_key(public_key: bytes) -> str:
    """cs1 + first 20 bytes of SHA-256(raw 32-byte Ed25519 public key), hex."""
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return ADDRESS_PREFIX + sha256(public_key)[:20].hex()


def is_address(value: Any) -> bool:
    return isinstance(value, str) and bool(_ADDR_RE.match(value))


def is_contract_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_CONTRACT_RE.match(value))


def contract_id(deployer: str, nonce: int) -> str:
    """Deterministic contract id from the deployer address and the deploy tx nonce."""
    return CONTRACT_PREFIX + sha256(canonical(["contract", deployer, nonce]))[:20].hex()


def address_to_int(address: str) -> int:
    return int(address[len(ADDRESS_PREFIX):], 16)


def int_to_address(value: int) -> str:
    return ADDRESS_PREFIX + format(value, "040x")


class KeyPair:
    """An Ed25519 keypair with a derived cs1 address."""

    __slots__ = ("_sk", "public_bytes")

    def __init__(self, private_key: Ed25519PrivateKey):
        self._sk = private_key
        self.public_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "KeyPair":
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "KeyPair":
        return cls.from_seed(bytes.fromhex(seed_hex))

    @classmethod
    def from_name(cls, name: str) -> "KeyPair":
        """Deterministic development key (for tests and the demo only)."""
        return cls.from_seed(sha256(b"cryptosys/dev-key/" + name.encode("utf-8")))

    @property
    def seed_hex(self) -> str:
        return self._sk.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        ).hex()

    @property
    def public_hex(self) -> str:
        return self.public_bytes.hex()

    @property
    def address(self) -> str:
        return address_from_public_key(self.public_bytes)

    def sign(self, message: bytes) -> str:
        return self._sk.sign(message).hex()

    def __repr__(self) -> str:
        return f"KeyPair({self.address})"


def verify_signature(public_hex: str, message: bytes, signature_hex: str) -> bool:
    """True only for a valid Ed25519 signature; never raises on garbage input."""
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        public.verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError, TypeError, AttributeError):
        return False
