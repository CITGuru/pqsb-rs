//! The whole life of a lock: a new seed phrase, the lock's address, and the signed transaction that spends its coin.
//!
//! ```sh
//! cargo run --release --features bip39,file-record --example wallet
//! ```
//!
//! Nothing is sent anywhere: the coin spent is made up, so the transaction printed is valid but spends nothing real.
//! The lock is a test lock, whose spend is found in under a second. A real one is `LockLayout::level_80()`, whose
//! spend takes minutes.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{serialize, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use pqsb::{
    FileRecord, LockLayout, LockSecrets, SearchControl, build_lock_address, derive_lock_seed_from_phrase, lock_path,
    spend_lock,
};
use zeroize::Zeroizing;

type Failure = Box<dyn std::error::Error>;

fn main() -> Result<(), Failure> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(entropy.as_mut_slice())?;
    let phrase = Zeroizing::new(bip39::Mnemonic::from_entropy(entropy.as_slice())?.to_string());

    let layout = LockLayout { lengths: vec![59; 9], ..LockLayout::level_80() };
    let path = lock_path(1, 0, false, 0)?;
    let seed = derive_lock_seed_from_phrase(&phrase, "", &path)?;
    let secrets = LockSecrets::derive(&seed, &layout)?;
    let address = build_lock_address(Network::Testnet4, secrets.script());
    println!("address   {address}");

    let coin = OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 0 };
    let amount = 100_000;

    let to: Address =
        "tb1qpyysjzgfpyysjzgfpyysjzgfpyysjzgfp83h38".parse::<Address<_>>()?.require_network(Network::Testnet4)?;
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
    let fee_rate = 2;
    let largest_witness = layout.max_witness_bytes(secrets.script().len());
    let virtual_bytes = (serialize(&tx).len() * 4 + 2 + largest_witness).div_ceil(4);
    let fee = fee_rate * u64::try_from(virtual_bytes)?;
    if let Some(output) = tx.output.first_mut() {
        output.value = Amount::from_sat(amount - fee);
    }

    let folder = tempfile::tempdir()?;
    let mut record = FileRecord::in_folder(folder.path())?;
    let spend = spend_lock(&secrets, &mut tx, 0, amount, &mut record, &SearchControl::new())?;
    println!("signed    after {} tries, {} vB, fee {fee} sat", spend.tries, tx.vsize());
    println!("txid      {}", tx.compute_txid());
    println!("hex       {}", serialize_hex(&tx));

    let again = spend_lock(&secrets, &mut tx.clone(), 0, amount, &mut record, &SearchControl::new())?;
    assert_eq!(again.tries, 0);
    let mut other = tx.clone();
    if let Some(output) = other.output.first_mut() {
        output.value = Amount::from_sat(amount - 2 * fee);
    }
    let refused = spend_lock(&secrets, &mut other, 0, amount, &mut record, &SearchControl::new());
    assert_eq!(refused, Err(pqsb::Error::AlreadySigned));
    Ok(())
}
