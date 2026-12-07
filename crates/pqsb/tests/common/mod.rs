#![allow(dead_code)]

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use pqsb::{LockLayout, LockSecrets, build_lock_output};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub const COIN: u64 = 100_000;

pub fn layout(first: u8) -> LockLayout {
    LockLayout { lengths: [&[first][..], &[59; 8]].concat(), ..LockLayout::level_80() }
}

pub fn input(n: u8) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid: Txid::from_byte_array([n; 32]), vout: u32::from(n) },
        script_sig: ScriptBuf::new(),
        sequence: Sequence(0xffff_fffd),
        witness: Witness::new(),
    }
}

pub fn output(sats: u64, tag: u8) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[tag; 20]].concat()),
    }
}

pub fn spending(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: inputs, output: outputs }
}

pub fn simple() -> Transaction {
    spending(vec![input(1)], vec![output(COIN - 2_000, 9)])
}

pub fn core_accepts(secrets: &LockSecrets, tx: &Transaction, input: usize, amount: u64) -> bool {
    bitcoinconsensus::verify(&build_lock_output(secrets.script()), amount, &serialize(tx), None, input).is_ok()
}

pub fn lock_id(secrets: &LockSecrets) -> [u8; 32] {
    sha256::Hash::hash(secrets.script()).to_byte_array()
}
