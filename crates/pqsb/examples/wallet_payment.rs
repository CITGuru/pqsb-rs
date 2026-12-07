//! Receive a deposit with the file-backed wallet. Pass --spend to sign a fictional funding output offline.
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, Transaction, TxIn, TxOut};
use pqsb::{SearchControl, Wallet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = tempfile::tempdir()?;
    let network = Network::Testnet4;
    let wallet = Wallet::create(folder.path(), network)?;
    let deposit = wallet.next_address()?;
    println!("Deposit address  {deposit}");

    let reopened = Wallet::open(folder.path(), network)?;
    println!("Saved addresses  {}", reopened.addresses()?.len());
    if std::env::args().nth(1).as_deref() == Some("--spend") {
        // An application gets this transaction from its node. This demo makes an offline fixture.
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: deposit.parse::<Address<_>>()?.require_network(network)?.script_pubkey(),
            }],
        };
        let to = "tb1qpyysjzgfpyysjzgfpyysjzgfpyysjzgfp83h38";
        let fee = Amount::from_sat(2_000);
        eprintln!("Signing the example output with a level-80 lock. This can take minutes.");
        let signed = reopened.spend(&funding, 0, to, fee, &SearchControl::new())?;
        println!("Signed txid      {}", signed.compute_txid());
        println!("Signed hex       {}", serialize_hex(&signed));
        assert_eq!(Wallet::open(folder.path(), network)?.spend(&funding, 0, to, fee, &SearchControl::new())?, signed);
    }
    Ok(())
}
