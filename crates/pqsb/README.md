# pqsb

Quantum-safe Bitcoin locks (PQSB-segwit), the signer's side: hash-based one-time signatures checked by today's Bitcoin Script, with no soft fork.

A lock is an ordinary P2WSH address. This crate derives a lock from a seed, searches for its spend, and keeps the record that stops it signing twice.

> **Experimental and unaudited. Use testnet coins only.**
> An independent implementation of [Espresso Systems' PQSB](https://github.com/EspressoSystems/PQSB), written from their paper. It is not affiliated with or endorsed by Espresso Systems. Key derivation from a seed is this crate's own unreviewed design and may change.

## Before you use it

- **A lock signs once.** A second, different spend reveals more of its secrets. `spend_lock` records a spend before returning it and refuses a second, different one.
- **One deposit per address**, and **one lock per transaction**.
- **No fee bumping.** Any change to the transaction is a different spend.
- **Signing takes minutes** at level 80 (about 3.7 billion expected tries on CPU), and a spend is about 1,060 vB. The newer lock with tags (`LockLayout::tags_level_80()`, `Wallet::next_tags_address()`) signs in seconds, for a spend of about 1,180 vB. It is a different address, and less tried.

## The wallet

The `wallet` feature gives a folder-backed `Wallet`: a seed phrase, the addresses it has handed out, and the signed-once record. It needs a C++ compiler to build.

```toml
[dependencies]
pqsb = { version = "0.2", features = ["wallet"] }
bitcoin = "0.32"
```

```rust
use bitcoin::{Amount, Network, Transaction};
use pqsb::{SearchControl, Wallet};

let wallet = Wallet::create("testnet-wallet", Network::Testnet4)?;
let deposit = wallet.next_address()?;
println!("Send one Testnet4 deposit to {deposit}");

// Later, given the confirmed funding transaction and its output index:
let signed: Transaction =
    wallet.spend(&funding_tx, vout, "tb1q...", Amount::from_sat(2_000), &SearchControl::new())?;
```

## The lower level

For custom transaction shapes, custom `SpendRecord` backends, or raw 32-byte seeds, use `LockSecrets` and `spend_lock`:

```rust
use bitcoin::{Network, Transaction};
use pqsb::{Error, LockLayout, LockSecrets, MemoryRecord, SearchControl, build_lock_address, spend_lock};

fn receive_and_spend(seed: &[u8; 32], mut tx: Transaction, amount: u64) -> Result<Transaction, Error> {
    let secrets = LockSecrets::derive(seed, &LockLayout::level_80())?;
    let address = build_lock_address(Network::Testnet4, secrets.script());
    println!("Send one coin to {address}");

    // `tx` spends that coin at input 0, with its inputs, sequence numbers and outputs final.
    // `spend_lock` sets the locktime, input 0's sequence number and its witness.
    let mut record = MemoryRecord::default(); // tests only: use `FileRecord` for anything real
    let control = SearchControl::new(); // `cancel()` and `tries()` work from another thread
    spend_lock(&secrets, &mut tx, 0, amount, &mut record, &control)?;
    Ok(tx)
}
```

## Cancelling a spend that was never broadcast

A lock signs once: `spend_lock` records its spend before returning it, gives the same spend back for the same
transaction, and refuses any other with `Error::AlreadySigned`. If the transaction it signed was never broadcast and
should not be, the spend can be cancelled:

- `cancel_spend(lock_script, Some(&request), &mut record)` wipes the recorded spend for that request (`request_digest`
  of the transaction it was asked for; `None` cancels whatever spend the lock recorded) and leaves a note that it
  did. The lock may then sign another transaction.
- `spend_lock_multi(...)` is `spend_lock` that, finding the lock signed another transaction, searches for this one's
  spend first and cancels the earlier only once it is found. A stopped search leaves the earlier spend as it was.

A spend after a cancelled one says so: `LockSpend::cancelled` counts the spends cancelled before it, and
`SpendRecord::cancelled` lists their requests.

This gives up the lock's protection against a quantum computer for its coin unless every copy of the cancelled spend
is gone: two spends of one lock for different transactions show enough of its openings to forge a third. The
record wipes its own copy; one the caller kept, sent or backed up is out of its reach. The lock's ordinary signature
still protects the coin against everything else. Cancel only a spend that was never broadcast.

`SpendRecord` implementors add `cancel` and `cancelled` (0.3.0).

## Features

| Feature | Enables |
|---|---|
| *(default)* | `LockSecrets::derive` from a 32-byte seed, `spend_lock`, `MemoryRecord`, and all of [`pqsb-script`](https://crates.io/crates/pqsb-script) |
| `bip32` | Hardened derivation at `m/7773'/coin'/account'/chain'/index'` |
| `bip39` | Derivation from an English seed phrase; implies `bip32` |
| `file-record` | `FileRecord`: the durable record, one file per lock |
| `consensus-check` | Every found spend is run through Bitcoin Core's script interpreter before it is recorded (needs a C++ compiler) |
| `wallet` | `Wallet`; implies `bip39`, `file-record` and `consensus-check` |

## More

- [Using the library](https://github.com/citguru/pqsb-rs/blob/main/docs/sdk.md): seed, address, spend and the record, step by step.
- [The wallet](https://github.com/citguru/pqsb-rs/blob/main/docs/wallet.md) and [key derivation](https://github.com/citguru/pqsb-rs/blob/main/docs/derivation.md).
- [Project README](https://github.com/citguru/pqsb-rs#readme): security levels, proof caveats, tests and live spends.
- [`pqsb-cli`](https://crates.io/crates/pqsb-cli): the same wallet as a command-line tool.

## License

[MIT](https://github.com/citguru/pqsb-rs/blob/main/LICENSE)
