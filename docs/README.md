# pqsb-rs Documentation

Documentation for **pqsb-rs**, a native Rust implementation of Espresso Systems' **PQSB-segwit** (hash-based one-time post-quantum signatures verified by standard Bitcoin Script).

## Table of Contents

| Document | Contents |
|---|---|
| [wallet.md](wallet.md) | Step-by-step Rust `Wallet` guide: create a wallet, receive a Testnet4 deposit, spend it, and recover after failure |
| [cli.md](cli.md) | Full `pqsb` CLI reference: commands, options, Esplora trust model, stdout/stderr contract, and wallet directory layout |
| [sdk.md](sdk.md) | Low-level `pqsb` Rust API: seeds, addresses, building/signing spends, custom transactions, progress/cancellation, `SpendRecord`, and errors |
| [protocol.md](protocol.md) | Lock script & witness structure, four-check ECDSA predicate, pins & arrangements, search filter, and published SegWit levels |
| [derivation.md](derivation.md) | Byte-by-byte key and commitment derivation spec, test vectors, and standalone Python reference ([scripts/derivation_reference.py](../scripts/derivation_reference.py)) |
| [architecture.md](architecture.md) | Crate boundaries, pre-signing checks, on-disk `FileRecord` & wallet protocol, memory zeroization boundaries, and Esplora trust model |


## Runnable examples

From the repository root:

```sh
# Folder-backed Rust Wallet demo (append `-- --spend` to run a level-80 search)
cargo run --release -p pqsb --features wallet --example wallet_payment

# Fast end-to-end low-level SDK demo using a test lock (< 1 s)
cargo run --release -p pqsb --features bip39,file-record --example wallet

# Derive a level-80 Testnet4 address from a raw 32-byte hex seed or BIP-39 phrase
cargo run -p pqsb --example address -- 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
cargo run -p pqsb --features bip39 --example address -- \
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" 0

# Independent Python reference matching docs/derivation.md test vectors
python3 scripts/derivation_reference.py
```
