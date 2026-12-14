mod common;

use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn};
use common::{COIN, TestResult, core_accepts, input, layout, lock_id, output, simple, spending};
use pqsb::{
    Error, LockSecrets, MemoryRecord, RecordedSpend, SearchControl, SpendRecord, cancel_spend, request_digest,
    spend_lock, spend_lock_multi,
};

const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

fn changed(change: impl Fn(&mut Transaction)) -> Transaction {
    let mut tx = simple();
    change(&mut tx);
    tx
}

fn set_first_output(tx: &mut Transaction, value: u64, script: Vec<u8>) {
    if let Some(first) = tx.output.first_mut() {
        first.value = Amount::from_sat(value);
        if !script.is_empty() {
            first.script_pubkey = ScriptBuf::from_bytes(script);
        }
    }
}

#[test]
fn a_transaction_bitcoin_would_refuse_is_refused_before_the_lock_signs() -> TestResult {
    let secrets = LockSecrets::derive(&[70; 32], &layout(59))?;
    let null = TxIn { previous_output: OutPoint::null(), ..input(2) };
    let cases: Vec<(&str, Transaction, u64)> = vec![
        ("no outputs", changed(|tx| tx.output.clear()), COIN),
        ("no inputs", changed(|tx| tx.input.clear()), COIN),
        ("an output spent twice", changed(|tx| tx.input.push(input(1))), COIN),
        ("a coinbase's input", changed(|tx| tx.input.push(null.clone())), COIN),
        ("an output past all the money", changed(|tx| set_first_output(tx, MAX_MONEY + 1, vec![])), COIN),
        (
            "outputs past all the money together",
            changed(|tx| {
                tx.input.push(input(2));
                tx.output = vec![output(MAX_MONEY - 5, 9), output(6, 10)];
            }),
            COIN,
        ),
        ("a coin worth nothing", simple(), 0),
        ("a coin past all the money", simple(), MAX_MONEY + 1),
        ("more paid than the only input holds", changed(|tx| set_first_output(tx, COIN + 1, vec![])), COIN),
        (
            "a signature script on the lock's input",
            changed(|tx| {
                if let Some(first) = tx.input.first_mut() {
                    first.script_sig = ScriptBuf::from_bytes(vec![0x51]);
                }
            }),
            COIN,
        ),
        ("too heavy to relay", changed(|tx| set_first_output(tx, COIN - 2_000, vec![0x6a; 99_000])), COIN),
    ];

    let mut record = MemoryRecord::default();
    for (what, mut tx, amount) in cases {
        let before = tx.clone();
        let refused = spend_lock(&secrets, &mut tx, 0, amount, &mut record, &SearchControl::new());
        assert!(matches!(refused, Err(Error::Transaction(_))), "{what}: {refused:?}");
        assert_eq!(tx, before, "{what}: the transaction is as it was");
        assert_eq!(record.read(&lock_id(&secrets))?, None, "{what}: the lock has not signed");
    }
    let mut tx = simple();
    assert_eq!(spend_lock(&secrets, &mut tx, 1, COIN, &mut record, &SearchControl::new()), Err(Error::NoSuchInput(1)));
    assert_eq!(tx, simple());
    assert_eq!(record.read(&lock_id(&secrets))?, None);

    let mut tx = simple();
    spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));
    assert!(record.read(&lock_id(&secrets))?.is_some());

    let heavy = LockSecrets::derive(&[71; 32], &layout(59))?;
    let mut tx = changed(|tx| set_first_output(tx, COIN - 2_000, vec![0x6a; 90_000]));
    spend_lock(&heavy, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&heavy, &tx, 0, COIN));
    assert!(tx.weight().to_wu() <= 400_000);
    Ok(())
}

#[test]
fn the_transaction_a_lock_signed_gets_its_spend_again_and_no_other_does() -> TestResult {
    let secrets = LockSecrets::derive(&[72; 32], &layout(59))?;
    let unsigned = spending(vec![input(1), input(2)], vec![output(COIN - 2_000, 9)]);
    let mut record = MemoryRecord::default();
    let mut tx = unsigned.clone();
    let first = spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;

    let mut signed = tx.clone();
    let again = spend_lock(&secrets, &mut signed, 0, COIN, &mut record, &SearchControl::new())?;
    assert_eq!((again.locktime, again.sequence, &again.witness), (first.locktime, first.sequence, &first.witness));
    assert_eq!(again.tries, 0);
    assert_eq!(signed, tx);

    let other_outputs = spending(vec![input(1), input(2)], vec![output(COIN - 2_000, 9), output(1_000, 10)]);
    for (mut other, at, amount) in
        [(unsigned.clone(), 1, COIN), (unsigned.clone(), 0, COIN - 1), (other_outputs, 0, COIN)]
    {
        let before = other.clone();
        assert_eq!(
            spend_lock(&secrets, &mut other, at, amount, &mut record, &SearchControl::new()),
            Err(Error::AlreadySigned)
        );
        assert_eq!(other, before);
    }
    Ok(())
}

/// Simulates a write that persists on disk but then fails its directory sync.
#[derive(Debug, Default)]
struct LateRecord {
    entries: MemoryRecord,
    stored: Option<RecordedSpend>,
}

impl SpendRecord for LateRecord {
    fn read(&self, lock: &[u8; 32]) -> Result<Option<RecordedSpend>, String> {
        self.entries.read(lock)
    }

    fn write(&mut self, lock: &[u8; 32], spend: &RecordedSpend) -> Result<(), String> {
        self.entries.write(lock, self.stored.as_ref().unwrap_or(spend))?;
        Err("the folder could not be synced".into())
    }

    fn cancel(&mut self, lock: &[u8; 32], request: &[u8; 32]) -> Result<bool, String> {
        self.entries.cancel(lock, request)
    }

    fn cancelled(&self, lock: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
        self.entries.cancelled(lock)
    }
}

#[test]
fn a_write_that_fails_is_settled_by_what_the_record_then_holds() -> TestResult {
    let secrets = LockSecrets::derive(&[73; 32], &layout(59))?;
    let mut record = LateRecord::default();
    let mut tx = simple();
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));
    let recorded = record.read(&lock_id(&secrets))?.ok_or("no entry")?;
    assert_eq!(
        (recorded.locktime, recorded.sequence, recorded.witness),
        (spend.locktime, spend.sequence, spend.witness)
    );

    let secrets = LockSecrets::derive(&[74; 32], &layout(59))?;
    let others = RecordedSpend {
        request: [9; 32],
        locktime: 500_000_001,
        sequence: 0x8000_0001,
        witness: vec![],
        arrangements: 1,
    };
    let mut record = LateRecord { stored: Some(others.clone()), ..LateRecord::default() };
    let mut tx = simple();
    assert_eq!(spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new()), Err(Error::AlreadySigned));
    assert_eq!(tx, simple());
    assert_eq!(record.read(&lock_id(&secrets))?, Some(others));
    Ok(())
}

#[test]
fn a_record_in_memory_keeps_a_locks_first_entry() -> TestResult {
    let mut record = MemoryRecord::default();
    let first = RecordedSpend { request: [1; 32], locktime: 1, sequence: 2, witness: vec![vec![3]], arrangements: 1 };
    record.write(&[7; 32], &first)?;
    assert!(record.write(&[7; 32], &RecordedSpend { request: [2; 32], ..first.clone() }).is_err());
    assert!(record.write(&[7; 32], &first).is_err());
    assert_eq!(record.read(&[7; 32])?, Some(first));
    Ok(())
}

#[cfg(feature = "file-record")]
struct Folder(tempfile::TempDir);

#[cfg(feature = "file-record")]
impl Folder {
    fn new() -> std::io::Result<Self> {
        tempfile::tempdir().map(Self)
    }

    fn path(&self) -> &std::path::Path {
        self.0.path()
    }

    fn entries(&self) -> std::io::Result<usize> {
        Ok(std::fs::read_dir(self.path())?.count())
    }
}

#[cfg(feature = "file-record")]
#[test]
fn a_lock_signs_once_through_a_record_of_files() -> TestResult {
    use pqsb::FileRecord;

    let folder = Folder::new()?;
    let secrets = LockSecrets::derive(&[75; 32], &layout(59))?;
    let mut record = FileRecord::in_folder(folder.path())?;

    let mut empty = spending(vec![input(1)], vec![]);
    assert!(matches!(
        spend_lock(&secrets, &mut empty, 0, COIN, &mut record, &SearchControl::new()),
        Err(Error::Transaction(_))
    ));
    assert_eq!(folder.entries()?, 0);

    let mut tx = simple();
    let first = spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN));
    assert_eq!(folder.entries()?, 1);

    let mut reopened = FileRecord::in_folder(folder.path())?;
    for mut again in [simple(), tx.clone()] {
        let repeated = spend_lock(&secrets, &mut again, 0, COIN, &mut reopened, &SearchControl::new())?;
        assert_eq!(again, tx);
        assert_eq!(repeated.witness, first.witness);
        assert_eq!(repeated.tries, 0);
    }

    let two = spending(vec![input(2), input(1)], vec![output(COIN - 2_000, 9)]);
    for (other, at, amount) in
        [(spending(vec![input(1)], vec![output(COIN - 3_000, 9)]), 0, COIN), (simple(), 0, COIN + 1), (two, 1, COIN)]
    {
        for handle in [&mut record, &mut reopened] {
            let mut other = other.clone();
            assert_eq!(
                spend_lock(&secrets, &mut other, at, amount, handle, &SearchControl::new()),
                Err(Error::AlreadySigned)
            );
        }
    }

    let other_lock = LockSecrets::derive(&[76; 32], &layout(59))?;
    let mut other_tx = simple();
    spend_lock(&other_lock, &mut other_tx, 0, COIN, &mut reopened, &SearchControl::new())?;
    assert!(core_accepts(&other_lock, &other_tx, 0, COIN));
    assert_eq!(folder.entries()?, 2);

    assert!(matches!(FileRecord::in_folder(&folder.path().join("missing")), Err(Error::Record(_))));
    Ok(())
}

#[cfg(feature = "file-record")]
#[test]
fn two_signers_of_one_lock_release_one_spend() -> TestResult {
    use pqsb::FileRecord;

    for round in 0..4u8 {
        let folder = Folder::new()?;
        let outcomes: Vec<Result<Transaction, Error>> = std::thread::scope(|scope| {
            let signers: Vec<_> = [2_000u64, 3_000]
                .into_iter()
                .map(|fee| {
                    let path = folder.path().to_path_buf();
                    scope.spawn(move || {
                        let secrets = LockSecrets::derive(&[77 + round; 32], &layout(59))?;
                        let mut record = FileRecord::in_folder(&path)?;
                        let mut tx = spending(vec![input(1)], vec![output(COIN - fee, 9)]);
                        spend_lock(&secrets, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
                        Ok(tx)
                    })
                })
                .collect();
            signers.into_iter().map(|s| s.join().unwrap_or(Err(Error::Record("a signer panicked".into())))).collect()
        });
        let released: Vec<&Transaction> = outcomes.iter().filter_map(|outcome| outcome.as_ref().ok()).collect();
        assert_eq!(released.len(), 1, "round {round}: {outcomes:?}");
        assert!(outcomes.contains(&Err(Error::AlreadySigned)), "round {round}: {outcomes:?}");
        assert_eq!(folder.entries()?, 1);
        let secrets = LockSecrets::derive(&[77 + round; 32], &layout(59))?;
        assert!(released.first().is_some_and(|tx| core_accepts(&secrets, tx, 0, COIN)));
    }
    Ok(())
}

#[test]
fn two_locks_never_spend_in_one_transaction() -> TestResult {
    let (first, second) = (LockSecrets::derive(&[1; 32], &layout(59))?, LockSecrets::derive(&[2; 32], &layout(59))?);
    let mut record = MemoryRecord::default();
    let mut tx = spending(vec![input(1), input(2)], vec![output(150_000, 9)]);

    spend_lock(&first, &mut tx, 0, COIN, &mut record, &SearchControl::new())?;
    assert!(core_accepts(&first, &tx, 0, COIN));
    let signed = tx.clone();

    let refused = spend_lock(&second, &mut tx, 1, COIN, &mut record, &SearchControl::new());
    assert!(matches!(refused, Err(Error::Transaction(why)) if why.contains("two locks")));
    assert_eq!(tx, signed);
    assert!(record.read(&lock_id(&second))?.is_none());
    assert!(core_accepts(&first, &tx, 0, COIN));

    assert_eq!(spend_lock(&first, &mut tx, 0, COIN, &mut record, &SearchControl::new())?.tries, 0);
    let mut other = spending(vec![input(3), input(4)], vec![output(150_000, 9)]);
    other.input[1].witness = bitcoin::Witness::from_slice(&[vec![1u8; 72], vec![2u8; 33]]);
    spend_lock(&second, &mut other, 0, COIN, &mut record, &SearchControl::new())?;
    Ok(())
}

#[test]
fn an_unbroadcast_spend_is_cancelled_and_the_lock_signs_another() -> TestResult {
    for (n, again) in [(81u8, false), (82, true)] {
        let secrets = LockSecrets::derive(&[n; 32], &layout(59))?;
        let lock = lock_id(&secrets);
        let mut record = MemoryRecord::default();
        let mut first = simple();
        let asked = request_digest(&first, 0, COIN)?;
        let spend = spend_lock(&secrets, &mut first, 0, COIN, &mut record, &SearchControl::new())?;
        assert_eq!(spend.cancelled, 0, "its first spend");

        let mut second = simple();
        second.output[0].value = bitcoin::Amount::from_sat(COIN - 3_000);
        let before = second.clone();
        assert_eq!(
            spend_lock(&secrets, &mut second.clone(), 0, COIN, &mut record, &SearchControl::new()),
            Err(Error::AlreadySigned)
        );
        let stopped = SearchControl::new();
        stopped.cancel();
        assert_eq!(
            spend_lock_multi(&secrets, &mut second.clone(), 0, COIN, &mut record, &stopped),
            Err(Error::Cancelled)
        );
        assert!(record.read(&lock)?.is_some_and(|kept| kept.request == asked));

        let next = if again {
            spend_lock_multi(&secrets, &mut second, 0, COIN, &mut record, &SearchControl::new())?
        } else {
            assert!(!cancel_spend(secrets.script(), Some(&[0; 32]), &mut record)?);
            assert!(cancel_spend(secrets.script(), Some(&asked), &mut record)?);
            assert_eq!(record.read(&lock)?, None, "nothing of the spend is left");
            spend_lock(&secrets, &mut second, 0, COIN, &mut record, &SearchControl::new())?
        };
        assert_eq!(next.cancelled, 1, "it says the lock signed before");
        assert_eq!(record.cancelled(&lock)?, vec![asked]);
        assert!(core_accepts(&secrets, &second, 0, COIN));
        assert_ne!(second, before);
        assert_eq!(
            spend_lock(&secrets, &mut simple(), 0, COIN, &mut record, &SearchControl::new()),
            Err(Error::AlreadySigned)
        );
    }
    Ok(())
}

#[cfg(feature = "file-record")]
#[test]
fn a_cancelled_spend_leaves_only_a_note_in_the_folder() -> TestResult {
    use pqsb::FileRecord;

    let folder = Folder::new()?;
    let secrets = LockSecrets::derive(&[83; 32], &layout(59))?;
    let lock = lock_id(&secrets);
    let mut record = FileRecord::in_folder(folder.path())?;
    let mut first = simple();
    let asked = request_digest(&first, 0, COIN)?;
    let spend = spend_lock(&secrets, &mut first, 0, COIN, &mut record, &SearchControl::new())?;
    let opening = spend.witness.iter().find(|item| item.len() >= 50).ok_or("an item of the spend")?.clone();

    assert!(cancel_spend(secrets.script(), None, &mut record)?);
    assert!(!cancel_spend(secrets.script(), None, &mut record)?, "nothing left to cancel");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder.path())? {
        let entry = entry?;
        files.push((entry.file_name().to_string_lossy().into_owned(), std::fs::read(entry.path())?));
    }
    assert_eq!(files.len(), 1, "{:?}", files.iter().map(|f| &f.0).collect::<Vec<_>>());
    assert!(files[0].0.contains(".cancelled-"));
    let hex: String = opening.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!String::from_utf8_lossy(&files[0].1).contains(&hex), "the note holds nothing of the spend");

    let mut reopened = FileRecord::in_folder(folder.path())?;
    assert_eq!(reopened.read(&lock)?, None);
    assert_eq!(reopened.cancelled(&lock)?, vec![asked]);
    let mut second = spending(vec![input(1)], vec![output(COIN - 3_000, 9)]);
    let next = spend_lock(&secrets, &mut second, 0, COIN, &mut reopened, &SearchControl::new())?;
    assert_eq!(next.cancelled, 1);
    assert!(core_accepts(&secrets, &second, 0, COIN));
    Ok(())
}
