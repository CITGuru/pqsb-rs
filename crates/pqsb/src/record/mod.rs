//! The record of the locks that have signed, and the one way a spend leaves the crate: [`spend_lock`].
//!
//! [`MemoryRecord`] keeps the record in memory, and [`FileRecord`] (the `file-record` feature) in a folder.

#[cfg(feature = "file-record")]
mod file;
mod memory;

use std::collections::HashSet;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{Hash, sha256, sha256d};
use bitcoin::{Amount, ScriptBuf, Sequence, Transaction, Witness};
use zeroize::Zeroize;

use crate::Error;
use crate::secrets::LockSecrets;
use crate::spend::{LockSpend, SearchControl, find_spend};

#[cfg(feature = "file-record")]
pub use file::FileRecord;
pub use memory::MemoryRecord;

const MAX_STANDARD_WEIGHT: u64 = 400_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSpend {
    pub request: [u8; 32],
    pub locktime: u32,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
    pub arrangements: u64,
}

/// The signer's record of the locks that have signed, each named by the SHA-256 of its script (its witness program).
///
/// What [`spend_lock`] relies on:
///
/// - `write` adds an entry for a lock that has none, and refuses a lock that already has one: an entry is never
///   replaced, whoever wrote it and whatever it says, except by `cancel`.
/// - `cancel` removes the lock's entry for `request` and records that it was cancelled. It returns `Ok(true)` only
///   once that will survive a crash.
/// - `write` returns `Ok` only once the entry will survive a crash. A record that loses an entry lets a lock sign
///   twice.
/// - `read` returns an entry only if it is one that will survive a crash, `Ok(None)` only if the lock has none, and
///   an error whenever it can't tell: a record that can't be read is never an empty one.
/// - Two handles on one record see each other's entries.
pub trait SpendRecord {
    fn read(&self, lock: &[u8; 32]) -> Result<Option<RecordedSpend>, String>;
    fn write(&mut self, lock: &[u8; 32], spend: &RecordedSpend) -> Result<(), String>;
    fn cancel(&mut self, lock: &[u8; 32], request: &[u8; 32]) -> Result<bool, String>;
    /// The requests of the lock's cancelled spends, sorted.
    fn cancelled(&self, lock: &[u8; 32]) -> Result<Vec<[u8; 32]>, String>;
}

/// The digest a spend of input `input` of `tx` is recorded under ([`RecordedSpend::request`]).
pub fn request_digest(tx: &Transaction, input: usize, amount: u64) -> Result<[u8; 32], Error> {
    digest_request(tx, input, amount)
}

/// Cancels the lock's recorded spend for `request` (or any, if `None`) so the lock can sign another transaction.
/// Returns whether there was one.
///
/// Only for a spend that was never broadcast. If a copy of it survives anywhere, the next spend lets a quantum
/// attacker forge a third.
pub fn cancel_spend(
    lock_script: &[u8],
    request: Option<&[u8; 32]>,
    record: &mut dyn SpendRecord,
) -> Result<bool, Error> {
    let lock = sha256::Hash::hash(lock_script).to_byte_array();
    let request = match request {
        Some(request) => *request,
        None => match record.read(&lock).map_err(Error::Record)? {
            Some(recorded) => recorded.request,
            None => return Ok(false),
        },
    };
    record.cancel(&lock, &request).map_err(Error::Record)
}

/// [`spend_lock`], but if the lock already signed another transaction, that spend is cancelled once this one is
/// found ([`cancel_spend`]). Only for a spend that was never broadcast.
pub fn spend_lock_multi(
    secrets: &LockSecrets,
    tx: &mut Transaction,
    input: usize,
    amount: u64,
    record: &mut dyn SpendRecord,
    control: &SearchControl,
) -> Result<LockSpend, Error> {
    match spend_lock(secrets, tx, input, amount, record, control) {
        Err(Error::AlreadySigned) => {}
        other => return other,
    }
    check_request(secrets, tx, input, amount)?;
    let lock = sha256::Hash::hash(secrets.script()).to_byte_array();
    let mut spend = find_spend(secrets, tx, input, amount, control)?;
    if !accepted(secrets, tx, input, amount, &spend) {
        spend.witness.zeroize();
        return Err(Error::Rejected);
    }
    if control.is_cancelled() {
        spend.witness.zeroize();
        return Err(Error::Cancelled);
    }
    if let Some(earlier) = record.read(&lock).map_err(Error::Record)? {
        record.cancel(&lock, &earlier.request).map_err(Error::Record)?;
    }
    spend.witness.zeroize();
    spend_lock(secrets, tx, input, amount, record, control)
}

/// Spends `secrets`' lock as input `input` of `tx`, a coin of `amount` satoshis: sets the locktime, the lock input's
/// sequence number and its witness on `tx`. Everything else of `tx` is signed as it stands, so its inputs, their
/// sequence numbers and its outputs must be final.
///
/// A request Bitcoin would refuse whatever its witness is refused here first, with [`Error::Transaction`] or
/// [`Error::NoSuchInput`], and leaves the lock unsigned: no inputs or outputs, an input spent twice or a coinbase's,
/// values no coin has, a signature script on the lock's input, or a transaction too heavy to relay. What only the
/// chain knows isn't checked: that the coin exists, is this lock's and is worth `amount`, and that the fee is enough.
///
/// The lock's first request is searched for, recorded, and only then returned. The same request again returns the
/// recorded spend. A different request for a lock that has signed is refused with [`Error::AlreadySigned`]. Nothing
/// of a spend is put on `tx` unless that spend is the lock's entry in `record`.
pub fn spend_lock(
    secrets: &LockSecrets,
    tx: &mut Transaction,
    input: usize,
    amount: u64,
    record: &mut dyn SpendRecord,
    control: &SearchControl,
) -> Result<LockSpend, Error> {
    check_request(secrets, tx, input, amount)?;
    let lock = sha256::Hash::hash(secrets.script()).to_byte_array();
    let request = digest_request(tx, input, amount)?;

    let cancelled = record.cancelled(&lock).map_err(Error::Record)?.len();
    if let Some(recorded) = record.read(&lock).map_err(Error::Record)? {
        return release(tx, input, &request, recorded, cancelled);
    }

    let mut spend = find_spend(secrets, tx, input, amount, control)?;
    spend.cancelled = cancelled;
    if !accepted(secrets, tx, input, amount, &spend) {
        spend.witness.zeroize();
        return Err(Error::Rejected);
    }
    let mut recorded = RecordedSpend {
        request,
        locktime: spend.locktime,
        sequence: spend.sequence,
        witness: spend.witness.clone(),
        arrangements: spend.arrangements,
    };
    let written = if control.is_cancelled() { Err(None) } else { record.write(&lock, &recorded).map_err(Some) };
    match written {
        Ok(()) => {
            apply(tx, input, &spend)?;
            Ok(spend)
        }
        Err(why) => {
            spend.witness.zeroize();
            recorded.witness.zeroize();
            let Some(why) = why else { return Err(Error::Cancelled) };
            // Write may have failed because another handle won or a prior crash left a durable entry.
            match record.read(&lock) {
                Ok(Some(existing)) => release(tx, input, &request, existing, cancelled),
                Ok(None) | Err(_) => Err(Error::Record(why)),
            }
        }
    }
}

/// Whether Bitcoin Core's script interpreter accepts `spend` as the lock input of `tx`, a coin of `amount` paid to
/// the lock. It is the consensus rules only, and the lock's input only: the other inputs aren't signed yet.
#[cfg(feature = "consensus-check")]
fn accepted(secrets: &LockSecrets, tx: &Transaction, input: usize, amount: u64, spend: &LockSpend) -> bool {
    let mut signed = tx.clone();
    if apply(&mut signed, input, spend).is_err() {
        return false;
    }
    let paid = pqsb_script::build_lock_output(secrets.script());
    bitcoinconsensus::verify(&paid, amount, &serialize(&signed), None, input).is_ok()
}

#[cfg(not(feature = "consensus-check"))]
fn accepted(_: &LockSecrets, _: &Transaction, _: usize, _: u64, _: &LockSpend) -> bool {
    true
}

fn release(
    tx: &mut Transaction,
    input: usize,
    request: &[u8; 32],
    recorded: RecordedSpend,
    cancelled: usize,
) -> Result<LockSpend, Error> {
    if recorded.request != *request {
        return Err(Error::AlreadySigned);
    }
    let spend = LockSpend {
        locktime: recorded.locktime,
        sequence: recorded.sequence,
        witness: recorded.witness,
        arrangements: recorded.arrangements,
        tries: 0,
        cancelled,
    };
    apply(tx, input, &spend)?;
    Ok(spend)
}

fn apply(tx: &mut Transaction, input: usize, spend: &LockSpend) -> Result<(), Error> {
    let spent = tx.input.get_mut(input).ok_or(Error::NoSuchInput(input))?;
    spent.sequence = Sequence(spend.sequence);
    spent.witness = Witness::from_slice(&spend.witness);
    tx.lock_time = LockTime::from_consensus(spend.locktime);
    Ok(())
}

fn check_request(secrets: &LockSecrets, tx: &Transaction, input: usize, amount: u64) -> Result<(), Error> {
    let refuse = |why: &str| Err(Error::Transaction(why.into()));
    let most = Amount::MAX_MONEY.to_sat();
    if tx.input.is_empty() {
        return refuse("it has no inputs");
    }
    if tx.output.is_empty() {
        return refuse("it has no outputs");
    }
    let spent = tx.input.get(input).ok_or(Error::NoSuchInput(input))?;
    let mut seen = HashSet::with_capacity(tx.input.len());
    for other in &tx.input {
        if other.previous_output.is_null() {
            return refuse("an input spends no output (a coinbase's input)");
        }
        if !seen.insert(other.previous_output) {
            return refuse("two inputs spend the same output");
        }
    }
    let mut paid = 0u64;
    for output in &tx.output {
        paid = paid.saturating_add(output.value.to_sat());
        if output.value.to_sat() > most || paid > most {
            return refuse("its outputs pay more than 21 million bitcoin");
        }
    }
    if amount == 0 || amount > most {
        return refuse("the lock's coin is worth nothing, or more than 21 million bitcoin");
    }
    if tx.input.len() == 1 && paid > amount {
        return refuse("its outputs pay more than the lock's coin, its only input");
    }
    // The search sets the locktime, which every signature covers: a lock that had already signed this transaction
    // would have its spend undone, and it can't sign again. So two locks never share a transaction.
    for (at, other) in tx.input.iter().enumerate() {
        let is_a_lock = other.witness.last().is_some_and(|script| pqsb_script::read_lock_script(script).is_ok());
        if at != input && is_a_lock {
            return refuse("another input is a lock's, already signed: two locks can't spend in one transaction");
        }
    }
    if !spent.script_sig.is_empty() {
        return refuse("the lock's input has a signature script, which a witness spend must not");
    }

    if max_weight(secrets, tx, input) > MAX_STANDARD_WEIGHT {
        return refuse("it would weigh more than the 400,000 units nodes relay");
    }
    Ok(())
}

fn max_weight(secrets: &LockSecrets, tx: &Transaction, input: usize) -> u64 {
    let mut bare = tx.clone();
    for other in &mut bare.input {
        other.witness = Witness::new();
    }
    let lock_witness = secrets.lock().layout.max_witness_bytes(secrets.script().len());
    let witnesses = tx
        .input
        .iter()
        .enumerate()
        .map(|(at, other)| if at == input { lock_witness } else { other.witness.size() })
        .fold(0usize, usize::saturating_add);
    let bytes = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    bytes(serialize(&bare).len()).saturating_mul(4).saturating_add(2).saturating_add(bytes(witnesses))
}

fn digest_request(tx: &Transaction, input: usize, amount: u64) -> Result<[u8; 32], Error> {
    let mut asked = tx.clone();
    asked.lock_time = LockTime::ZERO;
    for other in &mut asked.input {
        other.script_sig = ScriptBuf::new();
        other.witness = Witness::new();
    }
    asked.input.get_mut(input).ok_or(Error::NoSuchInput(input))?.sequence = Sequence(0);
    let mut bytes = serialize(&asked);
    bytes.extend_from_slice(&u64::try_from(input).map_err(|_| Error::NoSuchInput(input))?.to_le_bytes());
    bytes.extend_from_slice(&amount.to_le_bytes());
    Ok(sha256d::Hash::hash(&bytes).to_byte_array())
}
