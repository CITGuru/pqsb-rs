//! Quantum-safe Bitcoin locks (PQSB-segwit): hash-based one-time signatures checked by today's Bitcoin Script, with no
//! soft fork.
//!
//! The construction is Espresso Systems' PQSB (<https://github.com/EspressoSystems/PQSB>). This crate is an
//! independent implementation written from their paper, *Practical Quantum Safe Bitcoin — Introspection Signatures:
//! Hash-Based One-Time Signatures for Bitcoin Script*, Espresso Systems, December 2026
//! (<https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf>): the distance predicate of its
//! section 5.2, the lock of its section 6 and the script of its appendix "PQSB-segwit implementation". It is not
//! affiliated with or endorsed by Espresso Systems, and it is experimental and unaudited: not for real funds.
//!
//! - [`LockLayout`], [`Lock`], [`build_lock_script`], [`read_lock_script`], [`build_lock_output`] and
//!   [`build_lock_address`] are the public side: a lock's script from its commitments, and what pays it.
//!   They are the `pqsb-script` crate's, re-exported here: code that needs only public data can depend on that crate
//!   alone and link no secret-handling code.
//! - [`LockSecrets`] derives a lock's secrets, and so the lock, from a 32-byte seed. With the `bip32` feature,
//!   `lock_path` and `derive_lock_seed` give that seed from a BIP-39 seed along a hardened path; with `bip39`,
//!   `derive_lock_seed_from_phrase` gives it from a seed phrase.
//! - [`spend_lock`] searches for the spend of a lock and gives its witness.
//!
//! There are two kinds of lock, both Espresso's: the lock with pins ([`LockLayout::level_80`]), and the newer lock
//! with tags over groups ([`LockLayout::tags_level_80`]), which takes about twenty times fewer tries to sign. They
//! are different scripts and different addresses, and everything here works on either.
//!
//! A lock signs once: a second, different spend shows more of its openings, and the lock's level holds for one. The
//! only way a spend leaves this crate is [`spend_lock`], which writes it to a [`SpendRecord`] first and refuses a
//! second, different spend of the same lock.
//!
//! A level such as 80 bits is the paper's: a count of a forger's classical tries against a spend that is unconfirmed.
//! Its bound is proved for a uniform 256-bit nonce in an `OP_RETURN` output. This crate, like Espresso's measured
//! implementation, varies the locktime and the lock input's sequence number instead, which the paper calls "outside
//! the model of the proof" (its remark "Predictable nonces; unverified").
//!
//! # Example
//!
//! ```
//! use bitcoin::absolute::LockTime;
//! use bitcoin::hashes::Hash;
//! use bitcoin::transaction::Version;
//! use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
//! use pqsb::{
//!     LockLayout, LockSecrets, MemoryRecord, SearchControl, build_lock_address, spend_lock,
//! };
//!
//! // Derive a quick test lock (59-byte short signatures; use `LockLayout::level_80()` for real locks).
//! let layout = LockLayout { lengths: vec![59; 9], ..LockLayout::level_80() };
//! let secrets = LockSecrets::derive(&[7; 32], &layout)?;
//! assert!(build_lock_address(Network::Testnet4, secrets.script()).starts_with("tb1q"));
//!
//! let mut tx = Transaction {
//!     version: Version::TWO,
//!     lock_time: LockTime::ZERO,
//!     input: vec![TxIn {
//!         previous_output: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 0 },
//!         script_sig: ScriptBuf::new(),
//!         sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
//!         witness: Witness::new(),
//!     }],
//!     output: vec![TxOut {
//!         value: Amount::from_sat(98_000),
//!         script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[9; 20]].concat()),
//!     }],
//! };
//!
//! let mut record = MemoryRecord::default();
//! let spend = spend_lock(&secrets, &mut tx, 0, 100_000, &mut record, &SearchControl::new())?;
//! assert_eq!(spend.arrangements, 120);
//! # Ok::<(), pqsb::Error>(())
//! ```

#[cfg(feature = "bip32")]
mod path;

#[cfg(feature = "wallet")]
pub mod wallet;
#[cfg(feature = "wallet")]
pub use wallet::Wallet;

mod bytes;
mod predicate;
mod record;
mod secrets;
mod spend;
mod tags;

#[cfg(feature = "bip32")]
pub use bip32::{ChildNumber, DerivationPath};
#[cfg(feature = "bip39")]
pub use path::derive_lock_seed_from_phrase;
#[cfg(feature = "bip32")]
pub use path::{LOCK_PURPOSE, derive_lock_seed, lock_path};
pub use pqsb_script::{
    Lock, LockLayout, MAX_SCRIPT_BYTES, MAX_SCRIPT_OPERATIONS, MAX_STANDARD_LOCK_SCRIPT, ScriptError, TagEvent,
    TagGroups, TagPlan, build_lock_address, build_lock_output, build_lock_script, read_lock_script,
};
#[cfg(feature = "file-record")]
pub use record::FileRecord;
pub use record::{
    MemoryRecord, RecordedSpend, SpendRecord, cancel_spend, request_digest, spend_lock, spend_lock_multi,
};
pub use secrets::LockSecrets;
pub use spend::{LockSpend, SearchControl};

impl From<ScriptError> for Error {
    fn from(error: ScriptError) -> Self {
        match error {
            ScriptError::Layout(why) => Self::Layout(why),
            ScriptError::NotALock => Self::NotALock,
            ScriptError::Lock(why) => Self::Lock(why),
            other => Self::Lock(other.to_string()),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    #[cfg(feature = "wallet")]
    #[error("wallet: {0}")]
    Wallet(String),
    #[error("a lock's path must have at least one step, every step hardened and below 2^31")]
    LockPath,
    #[error("the lock's seed couldn't be derived at that path")]
    Derivation,
    #[error("not a valid BIP-39 seed phrase")]
    Phrase,
    #[error("not a quantum-safe lock layout: {0}")]
    Layout(String),
    #[error("not a quantum-safe lock: {0}")]
    Lock(String),
    #[error("not a quantum-safe lock script")]
    NotALock,
    #[error("the lock won't sign this transaction: {0}")]
    Transaction(String),
    #[error("the transaction has no input {0}")]
    NoSuchInput(usize),
    #[error("the search was cancelled")]
    Cancelled,
    #[error("no spend was found in the whole search space")]
    Exhausted,
    #[error("signing with the lock's ordinary key failed")]
    Signing,
    #[error("this lock has already signed another transaction")]
    AlreadySigned,
    /// The spend the search found isn't one Bitcoin accepts (the `consensus-check` feature). Nothing was recorded
    /// and the lock hasn't signed. It means a bug in this crate.
    #[error("the spend that was found isn't one Bitcoin accepts, so it wasn't recorded: the lock hasn't signed")]
    Rejected,
    #[error("the record of signed locks failed: {0}")]
    Record(String),
}
