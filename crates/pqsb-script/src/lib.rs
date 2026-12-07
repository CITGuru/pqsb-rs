//! The public side of a quantum-safe Bitcoin lock (PQSB-segwit): its script, its output and its address.
//!
//! A lock is a P2WSH script that commits to a list of secret scalars by their hashes and to an ordinary key. This
//! crate builds that script from the commitments, reads one back, and gives its output script and address. It takes
//! no secret and links no secret-handling code: a lock's scalars, and the search for its spend, are the `pqsb`
//! crate's, which re-exports everything here.
//!
//! The construction is Espresso Systems' PQSB (<https://github.com/EspressoSystems/PQSB>). This crate is an
//! independent implementation written from their paper, *Practical Quantum Safe Bitcoin — Introspection Signatures:
//! Hash-Based One-Time Signatures for Bitcoin Script*, Espresso Systems, December 2026
//! (<https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf>): the script is the one of its
//! appendix "PQSB-segwit implementation". It is not affiliated with or endorsed by Espresso Systems, and it is
//! experimental and unaudited: not for real funds.
//!
//! Any [`LockLayout`] is checked before it is used ([`LockLayout::validate`]), but only the published layouts have
//! been compared with Espresso's own tool.
//!
//! # Example
//!
//! ```
//! use bitcoin::Network;
//! use pqsb_script::{
//!     Lock, LockLayout, build_lock_address, build_lock_script, read_lock_script,
//! };
//!
//! // One commitment, one unpinned position, and a valid compressed secp256k1 point (the generator).
//! let layout = LockLayout { commitments: 1, pins: 0, lengths: vec![59] };
//! let key = [
//!     0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
//!     0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
//!     0xf8, 0x17, 0x98,
//! ];
//! let lock = Lock { layout, commitments: vec![[0x11; 20]], key };
//!
//! let script = build_lock_script(&lock)?;
//! assert_eq!(read_lock_script(&script)?, lock);
//! assert!(build_lock_address(Network::Testnet4, &script).starts_with("tb1q"));
//! # Ok::<(), pqsb_script::ScriptError>(())
//! ```

use std::collections::HashSet;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::opcodes::all::{
    OP_2DROP, OP_ADD, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DROP, OP_EQUALVERIFY, OP_HASH160, OP_OVER,
    OP_PICK, OP_RIPEMD160, OP_ROLL, OP_SIZE,
};
use bitcoin::script::Builder;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Network, Script};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptError {
    #[error("not a quantum-safe lock layout: {0}")]
    Layout(String),
    #[error("not a quantum-safe lock: {0}")]
    Lock(String),
    #[error("not a quantum-safe lock script")]
    NotALock,
}

pub const MAX_SCRIPT_OPERATIONS: usize = 201;
pub const MAX_SCRIPT_BYTES: usize = 10_000;
pub const MAX_STANDARD_LOCK_SCRIPT: usize = 3_600;
const ECDSA_BLOCK_BYTES: usize = 15;
/// Allowed short signature lengths: 28 bytes of DER/r/sighash overhead plus 2..=31 bytes for `s` (32 leaves no cell room).
const SHORT_SIGNATURE_BYTES: std::ops::RangeInclusive<u8> = 30..=59;
const MAX_POSITIONS: usize = MAX_SCRIPT_OPERATIONS / 16;
const MAX_COMMITMENTS: usize = MAX_STANDARD_LOCK_SCRIPT / 21;

/// Shape of a lock. Call [`LockLayout::validate`] to check whether it is spendable and relayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockLayout {
    pub commitments: usize,
    pub pins: usize,
    /// Exact byte length required for each position's short signature, in execution order.
    pub lengths: Vec<u8>,
}

impl LockLayout {
    pub fn level_80() -> Self {
        Self { commitments: 79, pins: 4, lengths: [&[56][..], &[59; 8]].concat() }
    }

    pub fn positions(&self) -> usize {
        self.lengths.len()
    }

    /// Script opcode count, saturating at `usize::MAX` for unvalidated oversized layouts.
    pub fn operations(&self) -> usize {
        let pins = self.pins.saturating_mul(6).saturating_sub(1);
        self.positions()
            .saturating_mul(16)
            .saturating_add(pins)
            .saturating_add(self.unused().div_ceil(2))
            .saturating_add(1)
    }

    fn unused(&self) -> usize {
        self.commitments.saturating_sub(self.positions().saturating_add(self.pins))
    }

    /// Witness stack items before the lock script.
    pub fn witness_items(&self) -> usize {
        self.positions().saturating_mul(5).saturating_add(self.pins).saturating_add(1)
    }

    /// Maximum serialized witness size in bytes for a lock script of `script_bytes`.
    pub fn max_witness_bytes(&self, script_bytes: usize) -> usize {
        let index = if self.commitments <= 128 { 2 } else { 3 };
        let positions =
            self.lengths.iter().fold(0usize, |sum, length| sum.saturating_add(usize::from(*length) + 1 + 129 + index));
        let script_length = if script_bytes < 0xfd { 1 } else { 3 };
        (1usize + 73 + script_length)
            .saturating_add(positions)
            .saturating_add(self.pins.saturating_mul(33))
            .saturating_add(script_bytes)
    }

    /// Checks consensus, relay, and spendability bounds (pinned layouts need at least `3·pins − 1` commitments).
    pub fn validate(&self) -> Result<(), ScriptError> {
        let invalid = |why: &str| Err(ScriptError::Layout(why.into()));
        if self.lengths.is_empty() {
            return invalid("no positions");
        }
        if self.positions() > MAX_POSITIONS {
            return invalid("more positions than 201 operations allow");
        }
        if self.commitments > MAX_COMMITMENTS {
            return invalid("more commitments than a relayed script holds");
        }
        if self.pins > self.positions() {
            return invalid("more pins than positions");
        }
        if self.commitments < self.positions() + self.pins {
            return invalid("fewer commitments than a spend takes");
        }
        if self.pins > 0 && self.commitments < 3 * self.pins - 1 {
            return invalid("fewer commitments than the last pin can reach: no spend exists");
        }
        if self.lengths.iter().any(|d| !SHORT_SIGNATURE_BYTES.contains(d)) {
            return invalid("a short signature length outside 30 to 59 bytes");
        }
        if self.operations() > MAX_SCRIPT_OPERATIONS {
            return invalid("more than 201 operations");
        }
        if self.script_bytes() > MAX_STANDARD_LOCK_SCRIPT {
            return invalid("a script of more than the 3,600 bytes nodes relay");
        }
        Ok(())
    }

    /// Exact byte length of the script [`build_lock_script`] produces, saturating at `usize::MAX`.
    pub fn script_bytes(&self) -> usize {
        let number = |n: usize| match n {
            0..=16 => 1usize,
            17..=127 => 2,
            128..=32_767 => 3,
            _ => 4,
        };
        let pool = self.commitments;
        let mut bytes = pool.saturating_mul(21);
        for position in 1..=self.positions() {
            let twice = pool.saturating_add(position.saturating_mul(2));
            let selection = if position <= self.pins {
                let below = if position > 1 { number(position - 1) + 1 } else { 0 };
                number(twice.saturating_sub(2))
                    + number(twice)
                    + number(twice.saturating_sub(3))
                    + number(twice.saturating_add(1))
                    + 10
                    + below
            } else {
                let depth = pool.saturating_add(position.saturating_mul(3)).saturating_sub(self.pins.saturating_add(3));
                number(depth) + number(depth.saturating_add(1)) + 5
            };
            bytes = bytes.saturating_add(selection);
        }
        let blocks = self.lengths.iter().fold(0usize, |sum, length| sum + 13 + number(usize::from(*length)));
        bytes.saturating_add(self.unused().div_ceil(2)).saturating_add(blocks).saturating_add(35)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    pub layout: LockLayout,
    /// `HASH160` of each opening, in pool push order.
    pub commitments: Vec<[u8; 20]>,
    pub key: [u8; 33],
}

impl Lock {
    pub fn validate(&self) -> Result<(), ScriptError> {
        self.layout.validate()?;
        self.validate_parts()
    }

    fn validate_parts(&self) -> Result<(), ScriptError> {
        if self.commitments.len() != self.layout.commitments {
            return Err(ScriptError::Lock(format!(
                "a layout of {} commitments was given {}",
                self.layout.commitments,
                self.commitments.len()
            )));
        }
        let mut seen = HashSet::with_capacity(self.commitments.len());
        if !self.commitments.iter().all(|commitment| seen.insert(commitment)) {
            return Err(ScriptError::Lock("a commitment is given twice".into()));
        }
        if !matches!(self.key.first(), Some(2 | 3)) || PublicKey::from_slice(&self.key).is_err() {
            return Err(ScriptError::Lock("the key isn't a compressed point of secp256k1".into()));
        }
        Ok(())
    }
}

pub fn build_lock_script(lock: &Lock) -> Result<Vec<u8>, ScriptError> {
    lock.validate()?;
    write_lock_script(lock)
}

fn write_lock_script(lock: &Lock) -> Result<Vec<u8>, ScriptError> {
    let layout = &lock.layout;
    let depth = |n: usize| i64::try_from(n).map_err(|_| ScriptError::Layout("a stack depth out of range".into()));
    let pool = layout.commitments;
    let mut script = lock.commitments.iter().fold(Builder::new(), Builder::push_slice);

    for position in 1..=layout.positions() {
        if position <= layout.pins {
            script = script
                .push_int(depth(pool + 2 * position - 2)?)
                .push_opcode(OP_PICK)
                .push_opcode(OP_ROLL)
                .push_int(depth(pool + 2 * position)?)
                .push_opcode(OP_PICK)
                .push_opcode(OP_HASH160)
                .push_opcode(OP_EQUALVERIFY)
                .push_int(depth(pool + 2 * position - 3)?)
                .push_opcode(OP_ROLL);
            if position > 1 {
                script = script.push_int(depth(position - 1)?).push_opcode(OP_ADD);
            }
            script = script
                .push_opcode(OP_ROLL)
                .push_int(depth(pool + 2 * position + 1)?)
                .push_opcode(OP_ROLL)
                .push_opcode(OP_RIPEMD160)
                .push_opcode(OP_EQUALVERIFY);
        } else {
            script = script
                .push_int(depth(pool + 3 * position - layout.pins - 3)?)
                .push_opcode(OP_ROLL)
                .push_opcode(OP_ROLL)
                .push_int(depth(pool + 3 * position - layout.pins - 2)?)
                .push_opcode(OP_PICK)
                .push_opcode(OP_HASH160)
                .push_opcode(OP_EQUALVERIFY);
        }
    }
    for _ in 0..layout.unused() / 2 {
        script = script.push_opcode(OP_2DROP);
    }
    if !layout.unused().is_multiple_of(2) {
        script = script.push_opcode(OP_DROP);
    }

    for length in &layout.lengths {
        script = script
            .push_opcode(OP_OVER)
            .push_int(3)
            .push_opcode(OP_PICK)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_int(3)
            .push_opcode(OP_PICK)
            .push_opcode(OP_SIZE)
            .push_int(i64::from(*length))
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_OVER)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(OP_CODESEPARATOR)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(OP_CHECKSIGVERIFY);
    }
    let script = script.push_slice(lock.key).push_opcode(OP_CHECKSIG).into_bytes();
    if script.len() > MAX_STANDARD_LOCK_SCRIPT {
        return Err(ScriptError::Layout(format!("a lock script of {} bytes isn't relayed", script.len())));
    }
    Ok(script)
}

/// Parses a lock script and verifies it round-trips byte-for-byte through [`build_lock_script`].
pub fn read_lock_script(script: &[u8]) -> Result<Lock, ScriptError> {
    let not_a_lock = || ScriptError::NotALock;
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(not_a_lock());
    }

    let mut commitments = Vec::new();
    let mut rest = script;
    while let [20, commitment @ ..] = rest {
        let (commitment, after) = commitment.split_at_checked(20).ok_or_else(not_a_lock)?;
        commitments.push(<[u8; 20]>::try_from(commitment).map_err(|_| not_a_lock())?);
        rest = after;
    }

    let (body, tail) = rest.split_at_checked(rest.len().saturating_sub(35)).ok_or_else(not_a_lock)?;
    let [33, key @ .., last] = tail else { return Err(not_a_lock()) };
    if *last != OP_CHECKSIG.to_u8() {
        return Err(not_a_lock());
    }
    let key = <[u8; 33]>::try_from(key).map_err(|_| not_a_lock())?;
    let mut lengths = Vec::new();
    let mut body = body;
    while let Some((before, block)) = body.split_at_checked(body.len().wrapping_sub(ECDSA_BLOCK_BYTES)) {
        match block {
            [first, _, _, _, _, _, size, 1, length, ..] if *first == OP_OVER.to_u8() && *size == OP_SIZE.to_u8() => {
                lengths.push(*length);
                body = before;
            }
            _ => break,
        }
    }
    lengths.reverse();

    let positions = lengths.len();
    let mut lock = Lock { layout: LockLayout { commitments: commitments.len(), pins: 0, lengths }, commitments, key };
    lock.validate_parts().map_err(|_| not_a_lock())?;
    for pins in 0..=positions {
        lock.layout.pins = pins;
        if lock.layout.validate().is_ok() && write_lock_script(&lock).is_ok_and(|built| built == script) {
            return Ok(lock);
        }
    }
    Err(not_a_lock())
}

pub fn build_lock_output(lock_script: &[u8]) -> Vec<u8> {
    [&[0x00, 0x20][..], &sha256::Hash::hash(lock_script).to_byte_array()].concat()
}

pub fn build_lock_address(network: Network, lock_script: &[u8]) -> String {
    Address::p2wsh(Script::from_bytes(lock_script), network).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(commitments: usize, pins: usize, lengths: &[u8]) -> LockLayout {
        LockLayout { commitments, pins, lengths: lengths.to_vec() }
    }

    #[test]
    fn a_pinned_layout_needs_commitments_for_its_last_pin() {
        for (commitments, pins, positions, valid) in [
            (4, 2, 2, false),
            (5, 2, 2, true),
            (10, 4, 4, false),
            (11, 4, 4, true),
            (16, 6, 6, false),
            (17, 6, 6, true),
            (2, 1, 1, true),
            (1, 1, 1, false),
            (7, 3, 4, false),
            (8, 3, 4, true),
            (1, 0, 1, true),
            (0, 0, 1, false),
        ] {
            let layout = layout(commitments, pins, &vec![59; positions]);
            assert_eq!(layout.validate().is_ok(), valid, "{layout:?}");
        }
    }

    #[test]
    fn counts_of_a_layout_nothing_checked_do_not_overflow() {
        let huge = LockLayout { commitments: usize::MAX, pins: usize::MAX, lengths: vec![59; 4] };
        assert_eq!(huge.operations(), usize::MAX);
        assert_eq!(huge.witness_items(), usize::MAX);
        assert_eq!(huge.max_witness_bytes(usize::MAX), usize::MAX);
        assert!(huge.validate().is_err());
        assert!(layout(usize::MAX, 0, &[59]).validate().is_err());
        assert!(layout(172, 0, &[59]).validate().is_err());
        assert!(layout(40, 0, &[59; 13]).validate().is_err());
        assert!(
            build_lock_script(&Lock { layout: layout(usize::MAX, 0, &[59]), commitments: vec![], key: [2; 33] })
                .is_err()
        );
    }

    #[test]
    fn operations_count_an_odd_commitment_left_over() {
        assert_eq!(layout(78, 4, &[59; 9]).operations(), 144 + 23 + 33 + 1);
        assert_eq!(layout(79, 4, &[59; 9]).operations(), 144 + 23 + 33 + 1);
        assert_eq!(layout(77, 4, &[59; 9]).operations(), 144 + 23 + 32 + 1);
        assert_eq!(layout(1, 0, &[59]).operations(), 17);
    }

    #[test]
    fn an_index_past_127_takes_another_byte_of_witness() {
        let script = 3_000;
        let small = layout(128, 0, &[58]).max_witness_bytes(script);
        let large = layout(129, 0, &[58]).max_witness_bytes(script);
        assert_eq!(large, small + 1);
        assert_eq!(layout(141, 0, &[58, 58]).max_witness_bytes(script), small + 1 + 58 + 1 + 129 + 3);
    }
}
