# Receive and spend a deposit in Rust

A PQSB address accepts one deposit. Its lock can sign one transaction. The Rust `Wallet` gives you a fresh address for each deposit, verifies every spend against Bitcoin Core's script interpreter (`consensus-check`), and saves the signed spend to disk before returning it. Your application supplies the funding transaction and broadcasts the result.

> [!WARNING]
> **Experimental and unaudited. Use testnet coins only.** See the [README](../README.md) for construction limits and security caveats.

## Try the wallet

From the repository root, run the offline example:

```sh
cargo run --release -p pqsb --features wallet --example wallet_payment
```

It creates a temporary wallet, prints one `tb1q…` deposit address, and reopens the folder. Seeing `Saved addresses  1` confirms that the address survived reopening. To build and sign a spend of a fictional 100,000-satoshi deposit as well, append `-- --spend`. The level-80 search can take minutes. The example broadcasts nothing and removes its temporary wallet on exit. ([Runnable example](../crates/pqsb/examples/wallet_payment.rs))

## 1. Create a wallet and get an address

Requires **Rust 1.94.1+** and a **C++ compiler** (the `wallet` feature enables `consensus-check`, which builds `libbitcoinconsensus`). Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
pqsb = { version = "0.2", features = ["wallet"] }
bitcoin = "0.32"
```

Use a permanent folder for your application's wallet. This program creates the wallet once and issues its first deposit address:

```rust
use bitcoin::Network;
use pqsb::Wallet;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let wallet = Wallet::create("testnet-wallet", Network::Testnet4)?;
    let deposit = wallet.next_address()?;
    println!("Send one Testnet4 deposit to {deposit}");
    Ok(())
}
```

Creation generates a 24-word phrase and refuses to replace an existing wallet. The phrase is stored in the folder's `phrase` file as plain text: copy it somewhere safe. `Wallet::create_with_passphrase` adds a BIP-39 passphrase. On later runs use `Wallet::open("testnet-wallet", Network::Testnet4)?`.

Call `next_address()` for each new deposit. It saves the index before returning—even when two processes request addresses at the same time—and skips indexes already issued on sibling test networks. Call `addresses()` to list addresses you have already issued.

`next_address()` hands out the lock with pins, which takes minutes to sign. `next_tags_address()` hands out Espresso's newer lock with tags instead: it signs in seconds and its spend is about 120 vB larger, but it has had far less use. Each address is one kind, and `spend` finds which from the address, so nothing else changes.

## 2. Spend the deposit

Ask your Testnet4 node for the funding transaction and confirm that the output is confirmed and still unspent. Identify the output number (`vout`, counting from zero) that pays your deposit address. Choose the recipient and the **total fee in satoshis** before signing (for example, a 100,000-satoshi output and a 2,000-satoshi fee pay the recipient 98,000 satoshis):

```rust
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Amount, Network, Transaction};
use pqsb::{SearchControl, Wallet};

fn sign_deposit(
    funding_hex: &str,
    vout: u32,
    recipient: &str,
    fee_sat: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    let wallet = Wallet::open("testnet-wallet", Network::Testnet4)?;
    let funding: Transaction = deserialize_hex(funding_hex.trim())?;
    let signed = wallet.spend(&funding, vout, recipient, Amount::from_sat(fee_sat), &SearchControl::new())?;
    Ok(serialize_hex(&signed))
}
```

The wallet finds the issued address, derives the lock, checks the funding script, and reads the amount from that output. It sends the whole deposit, less your fee, to the recipient. Send the returned hex to your Testnet4 node for broadcast.

`spend` refuses these before the lock signs, since a signature cannot be taken back:

- a fee of zero, or of more than half the output (for a larger fee, build the transaction yourself with the [lower-level SDK](sdk.md));
- a recipient that would get less than the dust limit;
- a recipient that is the lock being spent, or another lock of this wallet that has already signed (either coin could never be spent).

To size the fee from a fee rate (sat/vB), use `max_spend_vsize` (about 1,060 vB at level 80):

```rust
let vsize = wallet.max_spend_vsize(recipient, &pqsb::LockLayout::level_80())?;
let fee = Amount::from_sat(fee_rate_sat_per_vb * vsize);
```

The search takes minutes. The `SearchControl` you pass counts tries (`tries()`) and can stop the search (`cancel()`) from another thread. A cancelled search returns `Error::Cancelled` and leaves the lock unsigned. See [Showing progress, or cancelling](sdk.md#showing-progress-or-cancelling) for a progress loop.

## 3. Restore a phrase

```rust
let wallet = Wallet::restore("restored-wallet", Network::Testnet4, phrase, "", first_unused_index)?;
```

A phrase restores keys, **not** the record of which locks have signed, and a lock that signs twice is no longer safe. A restored wallet must therefore be told where to start: `first_unused_index` is the first index the phrase has never handed out, on any account, chain, or network. The wallet issues, derives, and spends nothing below it. Pass `0` only for a phrase that was never used; if unsure, pass a number safely past anything it could have reached.

Coins at addresses below that index can only be spent from the original folder, which holds their signing record.

## 4. Retry or recover

| What happened | What to do |
|---|---|
| Broadcast failed | Send the same signed hex again. |
| The app stopped before saving the hex | Reopen the same wallet and call `spend` with the same funding transaction, output number, recipient, and fee. The wallet returns the recorded transaction without another search. |
| `spend` returned `Error::AlreadySigned` | The lock already signed a different request. Recover the original request or its signed hex. Changing the fee or recipient requires a different lock. |
| `Error::Wallet` says the phrase or passphrase "is not the one this wallet was made with" | The `phrase` or `passphrase` file was changed or removed. Put the original back: the wallet refuses to derive locks that would differ from the addresses it issued. |
| You are moving the wallet | Move the whole folder and use one active copy. The phrase and optional passphrase are plaintext secrets. The address logs track issued addresses, and `record/` holds the signing history. A phrase alone or a stale backup cannot establish which locks are safe to use again. |

## `Wallet` API quick reference

| Method | Purpose |
|---|---|
| `Wallet::create(folder, network)` | Create a new wallet with a random 24-word phrase |
| `Wallet::create_with_passphrase(folder, network, passphrase)` | Same, with a BIP-39 passphrase |
| `Wallet::restore(folder, network, phrase, passphrase, first_unused_index)` | Restore a phrase with a mandatory minimum unused index |
| `Wallet::open(folder, network)` | Open an existing wallet folder (compatible with `pqsb-cli`) |
| `wallet.next_address()` | Allocate, persist, and return the next level-80 deposit address (the lock with pins) |
| `wallet.next_tags_address()` | Same, for the level-80 lock with tags |
| `wallet.layout_of(&issued)` | Which level-80 kind an issued address is: `LockLayout::level_80()` or `LockLayout::tags_level_80()` |
| `wallet.reserve_address(account, change, index, layout)` | Issue or fetch an address for a specific account, chain, index, or custom layout |
| `wallet.addresses()` | List all addresses issued on this network |
| `wallet.max_spend_vsize(recipient, layout)` | Worst-case virtual size (vB) of a single-output spend to `recipient` |
| `wallet.spend(funding, vout, recipient, fee, control)` | Build, verify, record, and return a level-80 spend, of either kind |
| `wallet.spend_with_layout(funding, vout, recipient, fee, layout, control)` | Same, for an address issued with a custom `LockLayout` |
| `wallet.lock_secrets(position, layout)` | Derive `LockSecrets` at a position (for custom transaction builders) |
| `wallet.first_index()` | Read the restored-wallet index floor (`0` for newly created wallets) |

The CLI shares the same folder format—for example, `pqsb --home testnet-wallet --network testnet4 list` shows addresses issued by your Rust code. For multi-input or multi-output transactions, custom `SpendRecord` backends, or overriding the >50% fee guard, use the [lower-level SDK](sdk.md).

---

**Related docs:** 
- [README](../README.md)
- [Docs index](README.md)
- [CLI reference](cli.md)
- [SDK guide](sdk.md)
- [Protocol spec](protocol.md)
- [Derivation spec](derivation.md)
- [Architecture](architecture.md)
