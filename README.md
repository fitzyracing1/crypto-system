# crypto-system — a system on a crypto

Not an agent. The **whole system is cryptography**: every state change is an Ed25519-signed transaction,
every block is sealed by real SHA-256 proof-of-work, every account, key-value entry and contract slot is
committed by a Merkle root, and anyone holding only block headers can verify a fact with a Merkle proof.
Programs run in a gas-metered deterministic contract VM. Nodes gossip, fork, and converge on the heaviest
valid chain. The entire chain exports to one Ed25519-signed, tamper-evident `.cryptosys` bundle.

Pure Python + `cryptography`. No downloads, no network I/O, deterministic. Sibling of Door (radio wave),
wifi-system (Wi-Fi signal), ai-system (AI) and emulator-system (emulator).

> **Honest scope.** This is a local, standalone cryptographic system for learning and experimentation.
> It is **not a cryptocurrency**: there is no mainnet, no wallets, no real funds, no exchange value, no
> external RPCs and no peer-to-peer networking (the multi-node network is simulated in memory). Tokens are
> virtual counters inside your own SQLite file. The code is unaudited; do not use it to secure anything of value.

## Architecture

```
  cryptosys CLI / python API                                       LightClient (headers only)
        │ sign_tx(key, nonce, op, payload, gas, fee)                    │  PoW + links + fork choice
        ▼                                                              │  verify_tx_proof / verify_state_proof
 ┌─────────────── Node ────────────────┐   CryptoNetwork (in-memory) │
 │ mempool (nonce/fee/balance checks)  │◄─ broadcast_tx / mine / sync ┤
 │ build_block ─► mine_header (SHA-256 │   partition / heal           │
 │   PoW, difficulty = leading 0 bits) │                              │
 │ Blockchain: block tree, cumulative  │── headers ───────────────────┘
 │   work, heaviest-chain fork choice, │
 │   reorg ─► orphaned txs to mempool  │
 └──────────────┬──────────────────────┘
                │ execute_block: height, prev_hash, timestamp, difficulty, PoW,
                │   tx_merkle_root, every tx (sig, nonce, funds, gas), reward, state_root
                ▼
 ┌──────────── State machine (state.py) ───────────────────────────────────┐
 │ ledger: balances + nonces      KV store: SET / DEL (owner-checked)      │
 │ fees = gas_used × fee → miner  contracts: DEPLOY / CALL ──► vm.py       │
 │ failed execution: revert all effects, keep nonce bump + gas charge      │
 │ state_root = Merkle(sorted leaves: acct | kv | contract | cstore)       │
 └─────────────────────────────────────────────────────────────────────────┘
                │
                ▼
 storage.py: SQLite (meta, blocks, mempool) — every block re-verified on open
             .cryptosys = {config, blocks, tip, state_root, signer, Ed25519 signature}
```

| file | what |
|---|---|
| crypto_system/crypto.py | Ed25519 keypairs, `cs1…` addresses (SHA-256 of the raw public key), canonical JSON, SHA-256 |
| crypto_system/merkle.py | binary Merkle tree (domain-separated leaves/nodes), inclusion proofs, standalone verification |
| crypto_system/tx.py | signed transactions: sender, nonce, gas_limit, fee, op, payload, chain_id; schema + intrinsic gas |
| crypto_system/state.py | deterministic state machine, receipts, state root, KV/account proofs |
| crypto_system/vm.py | gas-metered 256-bit stack VM, assembler/disassembler |
| crypto_system/contracts.py | built-in contracts: counter, factorial, escrow, voting, spin (infinite loop) |
| crypto_system/chain.py | headers, PoW mining, block execution, block tree, fork choice, reorgs, full-chain verification |
| crypto_system/node.py | full node: mempool, block building, queries, proofs |
| crypto_system/network.py | in-memory multi-node network + header-only light client |
| crypto_system/storage.py | SQLite chain store, signed bundle export / verify / restore |
| crypto_system/cli.py, demo.py | `cryptosys` CLI, end-to-end demo |

## Consensus rules (checked on every block)

* `block_hash = SHA-256("cryptosys/block/v1\n" ‖ canonical(header))` must have `difficulty` leading zero bits,
  and `difficulty` must equal the chain config's. Genesis is mined too; its `prev_hash` commits to the whole config.
* `height = parent + 1`, `prev_hash = parent hash`, `timestamp > parent timestamp`.
* `tx_merkle_root` = Merkle root of txids; no duplicate txs; every tx well-formed and correctly signed, with
  `nonce == account nonce` (replay protection) and `balance ≥ gas_limit × fee + value`.
* Miner receives `block_reward` plus `gas_used × fee` of every tx; `state_root` must equal the recomputed root.
* Fork choice: most cumulative work (`Σ 2^difficulty`); ties keep the first block seen. On a reorg, transactions
  from disconnected blocks that are not on the new branch go back to the mempool (dropped if their nonce was used).

## Transactions and gas

| op | payload | gas (on top of intrinsic `10 + len(payload)/8`) |
|---|---|---|
| TRANSFER | `{to, amount}` | 0 |
| SET | `{key, value}` (key `[A-Za-z0-9_.:/-]{1,64}`, value ≤ 256 chars) | 20 + (len(key)+len(value))/4 |
| DEL | `{key}` (owner only) | 5 |
| DEPLOY | `{code}` (≤ 512 instructions) | 32 + 4 × instructions |
| CALL | `{contract, args, value}` | 10 + VM gas |

`fee` is the price per unit of gas. A tx that fails *validation* (bad signature, wrong nonce, can't afford its
max cost) is rejected outright. A tx that fails *execution* (out of gas, `ASSERT`/`REVERT`, KV permission) is
included with status `reverted`: all its effects (including call value) are rolled back, but the nonce advances
and the gas is paid. Out-of-gas charges the full gas limit.

## Contract VM

Unsigned 256-bit words, ≤ 256-deep stack, ≤ 256 storage slots per contract, no I/O, clock or randomness.
Opcodes: `PUSH POP DUP SWAP OVER ADD SUB MUL DIV MOD EQ LT GT NOT AND OR JUMP JZ JNZ ARG NARGS CALLER VALUE BALANCE LOAD STORE PAY ASSERT RETURN REVERT STOP`.
Write contracts in the tiny assembly language (labels, `;` comments) — see `crypto_system/contracts.py`.

## Quickstart

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q                 # full test suite
.venv/bin/cryptosys demo            # end-to-end demo, every line a checked assertion

export CRYPTOSYS_HOME=artifacts/mychain     # default: ./artifacts/cryptosys
cryptosys init --difficulty 12              # genesis + a generated "miner" key with 1,000,000 tokens
cryptosys keygen bob
cryptosys transfer bob 1000                 # signs, queues, mines a block, prints the receipt
cryptosys set hello world && cryptosys get hello && cryptosys list
cryptosys proof hello --out proof.json && cryptosys verify-proof proof.json
cryptosys deploy counter                    # prints the ct1… contract id
cryptosys call ct1… 0                       # increment → return=1
cryptosys chain && cryptosys verify && cryptosys status
cryptosys snapshot chain.cryptosys && cryptosys restore chain.cryptosys --into artifacts/copy
```

Also: `balance`, `mine --blocks N`, `del`, `receipt`, `keys`, `proof --tx TXID`, `proof --account WHO`, and every
tx command accepts `--key NAME --fee N --gas N --no-mine`. `python3 -m crypto_system` works the same.
Keys are stored as JSON under `$CRYPTOSYS_HOME/keys/` (mode 600); they only sign transactions on this local chain.

## Python API

```python
from crypto_system.chain import ChainConfig
from crypto_system.crypto import KeyPair
from crypto_system.network import CryptoNetwork, LightClient
from crypto_system.tx import sign_tx

alice, bob = KeyPair.from_name("alice"), KeyPair.from_name("bob")
net = CryptoNetwork(ChainConfig(difficulty=10, allocations={alice.address: 1000}), ["a", "b"])
net.broadcast_tx("a", sign_tx(alice, 0, "SET", {"key": "hello", "value": "world"}))
net.mine("b")
light = LightClient(net.config); light.sync_from(net["a"])
assert light.verify_state_proof(net["a"].prove_kv("hello"))
```
