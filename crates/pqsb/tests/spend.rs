mod common;

use bitcoin::absolute::LockTime;
use bitcoin::{Amount, ScriptBuf, Sequence, TxOut};
use common::{COIN, TestResult, core_accepts, input, layout, output, spending};
use pqsb::{
    Error, LockLayout, LockSecrets, MemoryRecord, RecordedSpend, SearchControl, SpendRecord, build_lock_output,
    read_lock_script, spend_lock,
};

#[test]
fn bitcoin_core_accepts_a_spend_we_find() -> TestResult {
    let secrets = LockSecrets::derive(&[11; 32], &layout(59))?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;

    assert!(core_accepts(&secrets, &tx, 0, COIN));
    assert_eq!(tx.lock_time.to_consensus_u32(), spend.locktime);
    assert_eq!(tx.input[0].sequence.0, spend.sequence);
    assert!(spend.sequence & (1 << 31) != 0, "no relative time lock");
    assert!(spend.locktime >= 500_000_000, "a time long past, not a height");

    let lock = read_lock_script(spend.witness.last().ok_or("no script")?)?;
    assert_eq!(&lock, secrets.lock());
    assert_eq!(spend.witness.len(), lock.layout.witness_items() + 1);
    assert!(tx.input[0].witness.size() <= lock.layout.max_witness_bytes(secrets.script().len()));
    assert_eq!(spend.arrangements, 120);
    Ok(())
}

#[test]
fn bitcoin_core_accepts_the_eight_position_six_pin_layout() -> TestResult {
    let layout = LockLayout { commitments: 88, pins: 6, lengths: vec![59; 8], tags: None };
    let secrets = LockSecrets::derive(&[22; 32], &layout)?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));
    assert_eq!(spend.arrangements, 2);
    assert_eq!(spend.witness.len(), layout.witness_items() + 1);
    Ok(())
}

#[test]
fn a_spend_signs_exactly_one_transaction() -> TestResult {
    let secrets = LockSecrets::derive(&[12; 32], &layout(59))?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));

    let mut cheaper = tx.clone();
    cheaper.output[0].value = Amount::from_sat(COIN - 2_001);
    assert!(!core_accepts(&secrets, &cheaper, 0, COIN));

    let mut redirected = tx.clone();
    redirected.output[0] = output(COIN - 2_000, 10);
    assert!(!core_accepts(&secrets, &redirected, 0, COIN));

    assert!(!core_accepts(&secrets, &tx, 0, COIN + 1));

    let mut later = tx.clone();
    later.lock_time = LockTime::from_consensus(tx.lock_time.to_consensus_u32() + 1);
    assert!(!core_accepts(&secrets, &later, 0, COIN));

    let other = LockSecrets::derive(&[13; 32], &layout(59))?;
    assert!(!core_accepts(&other, &tx, 0, COIN));
    Ok(())
}

#[test]
fn a_lock_spends_beside_other_inputs_and_with_change() -> TestResult {
    let secrets = LockSecrets::derive(&[14; 32], &layout(59))?;
    let change = LockSecrets::derive(&[15; 32], &layout(59))?;
    let change_output = TxOut {
        value: Amount::from_sat(30_000),
        script_pubkey: ScriptBuf::from_bytes(build_lock_output(change.script())),
    };
    let mut tx = spending(vec![input(1), input(2), input(3)], vec![output(60_000, 9), change_output, output(5_000, 8)]);
    spend_lock(&secrets, &mut tx, 1, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 1, COIN));

    assert_eq!(tx.input[0].sequence.0, 0xffff_fffd);
    let mut changed = tx.clone();
    changed.input[2].sequence = Sequence(0xffff_fffe);
    assert!(!core_accepts(&secrets, &changed, 1, COIN));
    Ok(())
}

#[test]
fn level_64_is_found_and_accepted() -> TestResult {
    let secrets = LockSecrets::derive(&[16; 32], &layout(58))?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    let control = SearchControl::new();
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &control)?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));
    assert_eq!(spend.arrangements, 120);
    assert!(control.tries() > 0);
    assert_eq!(spend.witness.get(spend.witness.len() - 6).map(Vec::len), Some(58));
    Ok(())
}

#[test]
fn a_cancelled_search_releases_nothing() -> TestResult {
    let secrets = LockSecrets::derive(&[17; 32], &LockLayout::level_80())?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    let before = tx.clone();
    let control = SearchControl::new();
    control.cancel();
    assert_eq!(spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &control), Err(Error::Cancelled));
    assert_eq!(tx, before);

    assert_eq!(
        spend_lock(&secrets, &mut tx, 4, COIN, &mut MemoryRecord::default(), &SearchControl::new()),
        Err(Error::NoSuchInput(4))
    );
    Ok(())
}

#[test]
fn a_lock_signs_once() -> TestResult {
    let secrets = LockSecrets::derive(&[19; 32], &layout(59))?;
    let unsigned = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    let mut record = MemoryRecord::default();

    let mut tx = unsigned.clone();
    let first = spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));

    let mut again = unsigned.clone();
    let repeated = spend_lock(&secrets, &mut again, 0, COIN, &mut record, &SearchControl::new())?;
    assert_eq!(again, tx);
    assert_eq!(repeated.witness, first.witness);
    assert_eq!(repeated.tries, 0);

    let untouched = spending(vec![input(1)], vec![output(COIN - 3_000, 9)]);
    for (mut other, amount) in [
        (untouched.clone(), COIN),
        (spending(vec![input(1)], vec![output(COIN - 2_000, 10)]), COIN),
        (unsigned.clone(), COIN + 1),
    ] {
        let before = other.clone();
        assert_eq!(
            spend_lock(&secrets, &mut other, 0, amount, &mut record, &SearchControl::new()),
            Err(Error::AlreadySigned)
        );
        assert_eq!(other, before, "a refused request leaves the transaction as it was");
    }

    let other_lock = LockSecrets::derive(&[20; 32], &layout(59))?;
    let mut other_tx = untouched;
    spend_lock(&other_lock, &mut other_tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&other_lock, &other_tx, 0, COIN));
    Ok(())
}

struct FailingRecord;

impl SpendRecord for FailingRecord {
    fn read(&self, _: &[u8; 32]) -> Result<Option<RecordedSpend>, String> {
        Ok(None)
    }

    fn write(&mut self, _: &[u8; 32], _: &RecordedSpend) -> Result<(), String> {
        Err("no space left".into())
    }

    fn cancel(&mut self, _: &[u8; 32], _: &[u8; 32]) -> Result<bool, String> {
        Ok(false)
    }

    fn cancelled(&self, _: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
        Ok(Vec::new())
    }
}

#[test]
fn a_spend_that_cannot_be_recorded_is_not_released() -> TestResult {
    let secrets = LockSecrets::derive(&[21; 32], &layout(59))?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 2_000, 9)]);
    let before = tx.clone();
    let refused = spend_lock(&secrets, &mut tx, 0, COIN, &mut FailingRecord, &SearchControl::new());
    assert_eq!(refused, Err(Error::Record("no space left".into())));
    assert_eq!(tx, before, "nothing of the spend is on the transaction");
    Ok(())
}

#[test]
#[ignore = "the real 80-bit lock: about 2^31.8 tries, minutes on a laptop in release"]
fn level_80() -> TestResult {
    let secrets = LockSecrets::derive(&[18; 32], &LockLayout::level_80())?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 5_300, 9)]);
    let control = SearchControl::new();
    let started = std::time::Instant::now();
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &control)?;
    let seconds = started.elapsed().as_secs_f64();
    println!(
        "level 80: {} tries in {seconds:.1} s ({:.1} million a second), {} vB",
        spend.tries,
        spend.tries as f64 / seconds / 1e6,
        tx.vsize()
    );
    assert!(core_accepts(&secrets, &tx, 0, COIN));
    assert_eq!(spend.arrangements, 120);
    Ok(())
}
