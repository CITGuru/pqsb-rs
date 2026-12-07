//! Derives a level-80 lock and prints its testnet4 address. Only public data is printed: never the seed, the phrase
//! or anything derived from them but the address.
//!
//! From a raw 32-byte seed, as 64 hex characters:
//!
//! ```sh
//! cargo run --example address -- 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
//! ```
//!
//! From a seed phrase and an index (the `bip39` feature), at `m/7773'/1'/0'/0'/index'` with no passphrase:
//!
//! ```sh
//! cargo run --features bip39 --example address -- \
//!     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" 0
//! ```
//!
//! A phrase given on a command line is kept in the shell's history and shown to other processes: use a test phrase.

use bitcoin::Network;
use pqsb::{LockLayout, LockSecrets, build_lock_address};

type Failure = Box<dyn std::error::Error>;

const USAGE: &str = "usage: address <64 hex characters of seed>
       address \"<seed phrase>\" [index]   (with --features bip39)";

fn main() -> Result<(), Failure> {
    let mut arguments = std::env::args().skip(1);
    let first = arguments.next().ok_or(USAGE)?;
    let index = arguments.next();
    if arguments.next().is_some() {
        return Err(USAGE.into());
    }

    let secrets = match read_seed(first.trim()) {
        Some(seed) if index.is_none() => LockSecrets::derive(&seed, &LockLayout::level_80())?,
        _ => derive_from_phrase(&first, index.as_deref())?,
    };
    println!("{}", build_lock_address(Network::Testnet4, secrets.script()));
    Ok(())
}

fn read_seed(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut seed = [0; 32];
    for (byte, at) in seed.iter_mut().zip((0..64).step_by(2)) {
        *byte = u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()?;
    }
    Some(seed)
}

#[cfg(feature = "bip39")]
fn derive_from_phrase(phrase: &str, index: Option<&str>) -> Result<LockSecrets, Failure> {
    let index: u32 = index.unwrap_or("0").parse().map_err(|_| "the index must be a number")?;
    let seed = pqsb::derive_lock_seed_from_phrase(phrase, "", &pqsb::lock_path(1, 0, false, index)?)?;
    Ok(LockSecrets::derive(&seed, &LockLayout::level_80())?)
}

#[cfg(not(feature = "bip39"))]
fn derive_from_phrase(_phrase: &str, _index: Option<&str>) -> Result<LockSecrets, Failure> {
    Err(format!("the seed must be 64 hex characters (32 bytes); a seed phrase needs --features bip39\n{USAGE}").into())
}
