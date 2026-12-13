"""System on a Crypto: a standalone, local, deterministic cryptographic system.

Ed25519-signed transactions, a gas-metered contract VM, an authenticated key-value
state committed by Merkle roots, SHA-256 proof-of-work blocks with fork choice,
multi-node sync, header-only light clients and signed tamper-evident bundles.

It is NOT a cryptocurrency: no mainnet, no wallets, no real funds, no external RPCs.
"""

__version__ = "0.1.0"
