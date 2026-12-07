mod common;

use bitcoin::{ScriptBuf, Transaction, Witness};
use common::{COIN, TestResult, core_accepts, input, layout, lock_id, output, spending};
use pqsb::{Error, LockSecrets, MemoryRecord, SearchControl, SpendRecord, spend_lock};

const LIMIT: u64 = 400_000;

fn at_its_heaviest(secrets: &LockSecrets, tx: &Transaction) -> Transaction {
    let most = secrets.lock().layout.max_witness_bytes(secrets.script().len());
    let mut heaviest = tx.clone();
    if let Some(first) = heaviest.input.first_mut() {
        first.witness = Witness::from_slice(&[vec![0u8; most - 4]]);
        assert_eq!(first.witness.size(), most);
    }
    heaviest
}

fn weighing(secrets: &LockSecrets, weight: u64, witnesses: bool) -> Result<Transaction, Box<dyn std::error::Error>> {
    for others in 1..=6u8 {
        for extra in 0..4usize {
            let mut inputs = vec![input(1)];
            for n in 0..others {
                let mut other = input(2 + n);
                if witnesses {
                    other.witness = Witness::from_slice(&[vec![7u8; 72 + extra], vec![2u8; 33]]);
                }
                inputs.push(other);
            }
            let mut tx = spending(inputs, vec![output(COIN - 2_000, 9)]);
            if let Some(first) = tx.output.first_mut() {
                // Start past 65,535 bytes so the script-length varint stays 5 bytes when padded.
                first.script_pubkey = ScriptBuf::from_bytes(vec![0x6a; 70_000]);
            }
            let short =
                weight.checked_sub(at_its_heaviest(secrets, &tx).weight().to_wu()).ok_or("too heavy already")?;
            if short % 4 != 0 {
                continue;
            }
            if let Some(first) = tx.output.first_mut() {
                first.script_pubkey = ScriptBuf::from_bytes(vec![0x6a; 70_000 + usize::try_from(short / 4)?]);
            }
            if at_its_heaviest(secrets, &tx).weight().to_wu() == weight {
                return Ok(tx);
            }
        }
    }
    Err("no transaction of that weight".into())
}

#[test]
fn a_transaction_is_signed_up_to_the_relay_limit_and_not_one_unit_past_it() -> TestResult {
    for (seed, witnesses) in [(80u8, false), (81, true)] {
        let secrets = LockSecrets::derive(&[seed; 32], &layout(59))?;
        let mut record = MemoryRecord::default();

        let mut over = weighing(&secrets, LIMIT + 1, witnesses)?;
        assert_eq!(at_its_heaviest(&secrets, &over).weight().to_wu(), LIMIT + 1);
        assert_eq!(over.input.iter().skip(1).all(|other| other.witness.is_empty()), !witnesses);
        let before = over.clone();
        let refused = spend_lock(&secrets, &mut over, 0, COIN, &mut record, &SearchControl::new());
        assert!(matches!(refused, Err(Error::Transaction(_))), "witnesses {witnesses}: {refused:?}");
        assert_eq!(over, before);
        assert_eq!(record.read(&lock_id(&secrets))?, None);

        let mut at = weighing(&secrets, LIMIT, witnesses)?;
        assert_eq!(at_its_heaviest(&secrets, &at).weight().to_wu(), LIMIT);
        assert!(at.input.len() > 1);
        spend_lock(&secrets, &mut at, 0, COIN, &mut record, &SearchControl::new())?;
        assert!(core_accepts(&secrets, &at, 0, COIN));
        let signed = at.weight().to_wu();
        assert!(signed <= LIMIT && signed > LIMIT - 40, "witnesses {witnesses}: {signed} units");
    }
    Ok(())
}
