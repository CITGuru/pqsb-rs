# Using the `pqsb` library

For a ready-made folder-backed wallet that manages BIP-39 phrases, address allocation, and signing records for you, start with the [Rust wallet guide](wallet.md).

| Use `Wallet` (`features = ["wallet"]`) when… | Use the low-level SDK (`LockSecrets` + `spend_lock`) when… |
|---|---|
| You want single-output spends from a local BIP-39 wallet folder (compatible with `pqsb-cli`) | You build multi-input or multi-output transactions, use a custom `SpendRecord` (e.g. a database), manage raw 32-byte seeds in an HSM/KMS, or use custom `LockLayout`s without a folder wallet |

This guide shows how to use the low-level `pqsb` API from Rust to:

1. [generate a seed](#1-generate-a-seed): a seed phrase, or 32 random bytes
2. [get a lock's address](#2-generate-an-address)
3. [spend the coin paid to it](#3-spend-a-coin)
4. [sign a transaction built somewhere else](#4-sign-a-transaction-built-elsewhere)

Signing always needs a *record*. [The record](#the-record) explains what it is and which one to use.

> [!WARNING]
> **Experimental and unaudited. Use testnet coins only.** See the [README](../README.md) for construction limits and security caveats.

## Three things to know first

- **A lock signs one transaction, ever.** Its security depends on it. The library enforces this with a *record* that you must keep.
- **An address takes one deposit.** Since the lock signs once, a second coin sent to the same address cannot be spent safely. Use a new address for every deposit.
- **Signing is a search.** For a real (level-80) lock it takes minutes on all cores. Nothing about the transaction can change afterwards, the fee included.

## Install

Requires **Rust 1.94.1+**. `pqsb` is not yet published on crates.io; point to a local checkout (adjust the path if your checkout is elsewhere):

```toml
[dependencies]
pqsb = { path = "../pqsb-rs/crates/pqsb", features = ["bip39", "file-record"] }
bitcoin = { version = "0.32", default-features = false, features = ["std"] }
zeroize = "1"

# Encode random entropy as a seed phrase
bip39 = "3"
# Generate entropy for a phrase or a raw seed
getrandom = "0.4"
```

- `bip39` derives locks from an English BIP-39 seed phrase (implies `bip32`).
- `file-record` provides `FileRecord`, which keeps the record of signed locks in a local folder.
- Add `"consensus-check"` if you want `spend_lock` to verify every found spend through Bitcoin Core's `libbitcoinconsensus` before recording it (requires a C++ compiler).

## Run the example

[`crates/pqsb/examples/wallet.rs`](../crates/pqsb/examples/wallet.rs) runs all of the steps below in one file:

```sh
cargo run --release -p pqsb --features bip39,file-record --example wallet
```

```text
address   tb1qncrt8cdhdcnjplczarqmzhqmv7sudfcfcvjmhnshh0k7t60zldss3wg9t2
signed    after 2081 tries, 1061 vB, fee 2122 sat
txid      f8c7ebab203cef0f98952c5bf8a504e647601cf13640085f35b6a5b9e9ad8b6f
hex       0200000000010101010101...
```

It uses a made-up coin and a fast test lock, so it finishes in under a second and sends nothing.

## 1. Generate a seed

There are two kinds of seed. Pick one:

| | Seed phrase | 32-byte seed |
|---|---|---|
| What you back up | 24 words, once | 32 bytes **for every lock** |
| Locks it gives | Any number, one at each index | Exactly one |
| Feature needed | `bip39` | None |
| Use it when | You are building a wallet for a person | You already manage keys yourself (an HSM, a KMS, your own derivation) |

### Option A: a seed phrase

`pqsb` accepts any valid English BIP-39 phrase but doesn't create them outside `Wallet`. Use the `bip39` crate:

```rust
use zeroize::Zeroizing;

let mut entropy = Zeroizing::new([0u8; 32]);
getrandom::fill(entropy.as_mut_slice())?;
let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(entropy.as_slice())?.to_string());
// 24 words. Store them safely: they are every lock in the wallet.
```

To restore a wallet, skip this and use the phrase you already have.

### Option B: a 32-byte seed

Any 32 secret random bytes are a seed. No feature and no extra crate is needed beyond a source of randomness:

```rust
use zeroize::Zeroizing;

let mut seed = Zeroizing::new([0u8; 32]);
getrandom::fill(seed.as_mut_slice())?;
// Store these 32 bytes safely: they are this one lock.
```

The bytes must come from a cryptographic random source, or from a key-derivation function over a secret you hold. Never use a password, a hash of something guessable, or the same seed for two locks.

## 2. Generate an address

### From a seed phrase

Each lock lives at an index under the phrase. Derive its seed, then the lock, then the address:

```rust
use bitcoin::Network;
use pqsb::{LockLayout, LockSecrets, build_lock_address, derive_lock_seed_from_phrase, lock_path};

let coin_type = 1;   // 1 = any test network, 0 = Bitcoin mainnet
let account = 0;
let change = false;  // false = deposit addresses, true = change addresses
let index = 0;       // use the next number for every new address

let path = lock_path(coin_type, account, change, index)?;        // m/7773'/1'/0'/0'/0'
let seed = derive_lock_seed_from_phrase(&phrase, "", &path)?;    // "" = no passphrase
let secrets = LockSecrets::derive(&seed, &LockLayout::level_80())?;

let address = build_lock_address(Network::Testnet4, secrets.script());
```

Keep track of which indexes you have handed out, so you never give the same address twice.

### From a 32-byte seed

The seed goes straight in. There is no path and no index:

```rust
use bitcoin::Network;
use pqsb::{LockLayout, LockSecrets, build_lock_address};

let secrets = LockSecrets::derive(&seed, &LockLayout::level_80())?;
let address = build_lock_address(Network::Testnet4, secrets.script());
```

One seed is one lock, and a lock takes one deposit, so **every new address needs a new 32-byte seed**. The same seed gives the same lock on every network; only the address's prefix differs.

If you have a 64-byte BIP-39 seed instead of the phrase, `LockSecrets::derive_at(&bip39_seed, &path, &layout)` (the `bip32` feature) does the phrase's derivation from there.

### Either way

`secrets` is the lock. You need it again to spend, and you can always re-derive it from the seed. From here on, spending and signing are the same for both kinds of seed.

## 3. Spend a coin

You need the coin's outpoint (`txid:vout`) and its exact value in satoshis. The library doesn't talk to the network: look these up yourself, and read the value from the funding transaction.

**Step 1: build the unsigned transaction.** Everything is final at this point, including the fee.

```rust
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{serialize, serialize_hex};
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

let coin: OutPoint = "<txid>:<vout>".parse()?;
let amount = 100_000; // what the coin is worth, in satoshis
let to = "tb1q...".parse::<Address<_>>()?.require_network(Network::Testnet4)?;

let mut tx = Transaction {
    version: Version::TWO,
    lock_time: LockTime::ZERO,
    input: vec![TxIn {
        previous_output: coin,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
        witness: Witness::new(),
    }],
    output: vec![TxOut { value: Amount::ZERO, script_pubkey: to.script_pubkey() }],
};

// The exact signed witness size isn't known yet, so size the fee for the worst case (~1,060 vB at level 80).
// `+ 2` accounts for the SegWit marker and flag bytes.
let fee_rate = 2; // sat/vB
let largest_witness = secrets.lock().layout.max_witness_bytes(secrets.script().len());
let virtual_bytes = (serialize(&tx).len() * 4 + 2 + largest_witness).div_ceil(4);
let fee = fee_rate * u64::try_from(virtual_bytes)?;
tx.output[0].value = Amount::from_sat(amount - fee);
```

**Step 2: sign it.**

```rust
use std::path::Path;
use pqsb::{FileRecord, SearchControl, spend_lock};

let mut record = FileRecord::in_folder(Path::new("/path/to/wallet/record"))?; // the folder must exist
let spend = spend_lock(&secrets, &mut tx, 0, amount, &mut record, &SearchControl::new())?;
//                                         ^ which input of `tx` is the lock's

println!("{}", serialize_hex(&tx)); // signed: broadcast this
```

`record` is where the lock's one signature is kept. `FileRecord` is used here, but it isn't the only choice: see [The record](#the-record).

`spend_lock` fills in the transaction's locktime and the lock input's sequence number and witness. It leaves everything else as you built it.

**Step 3: broadcast** the hex with any node or block explorer.

### What happens if I call `spend_lock` again?

| Call | Result |
|---|---|
| The same transaction and amount | The same signed transaction, instantly (`spend.tries == 0`). Safe to repeat after a crash or a failed broadcast |
| A different transaction (another fee, output or coin) | `Error::AlreadySigned` |

The record is what makes this work: see [The record](#the-record).

### Showing progress, or cancelling

A level-80 search takes minutes. `SearchControl` lets another thread watch it or stop it:

```rust
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

let control = SearchControl::new();
let done = AtomicBool::new(false);
let spend = std::thread::scope(|scope| {
    scope.spawn(|| {
        while !done.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
            eprint!("\r{} tries", control.tries());
            // call control.cancel() to stop the search
        }
    });
    let spend = spend_lock(&secrets, &mut tx, 0, amount, &mut record, &control);
    done.store(true, Ordering::SeqCst);
    spend
})?;
```

Cancelling returns `Error::Cancelled` and leaves the lock unsigned, so you can try again later with any transaction.

## 4. Sign a transaction built elsewhere

If another tool built the transaction (several inputs, custom outputs), sign it with the same call. Say which input is the lock's and what its coin is worth:

```rust
use bitcoin::Transaction;
use bitcoin::consensus::encode::deserialize_hex;

let mut tx: Transaction = deserialize_hex(&unsigned_hex)?;
let lock_input = 0;
spend_lock(&secrets, &mut tx, lock_input, amount, &mut record, &SearchControl::new())?;
```

With other inputs in the transaction:

- **Sign the lock's input first, the others after.** `spend_lock` changes the locktime, which would invalidate any signature already made.
- **Only one lock per transaction.** Signing a second lock would change the locktime again and break the first lock's spend. `spend_lock` refuses to sign if another input already carries a signed PQSB lock witness, and you must never try to sign two unsigned locks into the same transaction.

## The record

### What it is

A lock is only secure if it signs **one** transaction. Each signature reveals some of the lock's secrets, and two different signatures reveal enough to weaken it. So the library never signs without first checking, and then writing down, what the lock has signed. That written-down entry is the record.

`spend_lock` cannot be called without one. Around the search it does this:

1. **Reads** the lock's entry. If there is one, it returns that same signature (for the same transaction) or refuses (for any other), and no search runs.
2. **Searches** for the spend (and verifies it with `libbitcoinconsensus` if `consensus-check` is enabled).
3. **Writes** the entry, and only after the write succeeds puts the signature on your transaction.

An entry holds the signed spend itself, so a signature is never lost: after a crash or a failed broadcast, the same call gives it back.

### Which record to use

`spend_lock` takes any `&mut dyn SpendRecord`. There are three options:

| Record | Needs | Survives a restart | Use it for |
|---|---|---|---|
| `MemoryRecord` | Nothing | No | Tests and demos only |
| `FileRecord` | The `file-record` feature | Yes | A persistent testnet wallet on disk |
| Your own `SpendRecord` | You write two methods | Up to you | A shared durable store such as a database |

**`MemoryRecord`** lives in memory and is gone when the process exits. After that the lock could sign a second transaction, so never use it for anything durable.

```rust
use pqsb::{MemoryRecord, SearchControl, spend_lock};

let mut record = MemoryRecord::default();
let spend = spend_lock(&secrets, &mut tx, 0, amount, &mut record, &SearchControl::new())?;
```

**`FileRecord`** keeps one small JSON file for each lock that has signed, in a folder you choose. The folder must already exist. An entry is written to disk and synced before `spend_lock` returns.

```rust
use std::path::Path;
use pqsb::{FileRecord, SearchControl, spend_lock};

let mut record = FileRecord::in_folder(Path::new("/path/to/wallet/record"))?;
let spend = spend_lock(&secrets, &mut tx, 0, amount, &mut record, &SearchControl::new())?;
```

**Your own record** implements the `SpendRecord` trait:

```rust
pub trait SpendRecord {
    fn read(&self, lock: &[u8; 32]) -> Result<Option<RecordedSpend>, String>;
    fn write(&mut self, lock: &[u8; 32], spend: &RecordedSpend) -> Result<(), String>;
}
```

`lock` is the SHA-256 of the lock's script, which is also the 32 bytes inside its address. The whole "signs once" guarantee rests on these two methods, so they must keep three rules:

- `read` returns `Ok(None)` only when it is **certain** the lock has no entry. If the store can't be reached or an entry is damaged, return an error. An unreadable record must never look like an empty one.
- `write` returns `Ok` only once the entry is **durable**: it will still be there after a crash or power loss.
- `write` **refuses a lock that already has an entry**, atomically, so that two processes signing at once can't both succeed. In a database this is a unique key on `lock` and a plain insert.

### Looking after it

- **Keep it for as long as the wallet lives.** If an entry is lost, nothing stops that lock from signing again.
- **Use one copy.** Two machines with separate copies of the record can each sign a different transaction for the same lock. If several signers share a wallet, they must share one record.
- **Back it up with care.** Restoring an old backup forgets the locks that signed since. Treat those as spent.
- **A seed doesn't restore it.** A phrase or seed restored on a new machine comes with an empty record. Any lock that may already have signed must be treated as spent, whatever the record says.
- **It holds no seed, but it isn't public.** An entry contains the signed witness. Before the transaction is broadcast, keep it as private as the transaction itself.

## Before you call `spend_lock`

`spend_lock` refuses transactions that are plainly invalid, but it doesn't judge your choices. A mistake here can't be undone, so check these yourself:

- [ ] `amount` is the coin's real value. A wrong amount produces an invalid signature, and the lock has then signed.
- [ ] The fee is above zero and is what you meant. It can't be raised later.
- [ ] No output pays the address of the lock being spent (or another already-signed lock).
- [ ] No output is below the dust limit.
- [ ] The coin is confirmed.

## Errors from `spend_lock`

| Error | Meaning | Lock signed? |
|---|---|---|
| `Transaction(why)` | The transaction was refused before the search (for example no outputs, another input already carries a signed lock, or a single input pays out more than `amount`) | No |
| `NoSuchInput(n)` | The transaction has no input `n` | No |
| `Cancelled` | You called `control.cancel()` | No |
| `Exhausted` | No spend was found in the entire locktime/sequence search space | No |
| `Signing` | Signing the final digest with the lock's ordinary secp256k1 key failed | No |
| `Rejected` | The spend failed `libbitcoinconsensus` verification (`consensus-check` feature); indicates a bug in the crate | No |
| `AlreadySigned` | This lock already signed a different transaction | Yes, before |
| `Record(why)` | The record couldn't be read or written. Fix it and call again with the same transaction | Call again to find out |

## Public-only usage

To validate layouts, build or parse lock scripts, and compute P2WSH outputs/addresses without linking any secret-handling code, depend on `pqsb-script` alone.

---

**Related docs:** [README](../README.md) · [Docs index](README.md) · [Wallet guide](wallet.md) · [CLI reference](cli.md) · [Protocol spec](protocol.md) · [Derivation spec](derivation.md) · [Architecture](architecture.md)
