//! A record of the locks that have signed, kept as files in a folder (the `file-record` feature).
//!
//! Each lock that has signed has one file, named by the SHA-256 of its script: what it was asked and the spend it
//! gave. [`crate::spend_lock`] writes it before a spend leaves the crate, returns it again for the same request, and
//! refuses any other request for that lock. A file holds nothing that isn't in the spend itself.
//!
//! No file is ever changed or replaced, and no two locks share one, so writers never wait for each other and none can
//! undo another's entry: an entry is written whole to a file of its own beside its place, synced, and then given its
//! name by an operation that fails if the name is taken. Any number of handles and processes may use one folder.
//!
//! A cancelled spend is replaced by a note, `<lock>.cancelled-<request>.json`, that holds no part of the spend.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{RecordedSpend, SpendRecord};
use crate::Error;

const MAX_ENTRY_BYTES: usize = 256 * 1024;

const PENDING_PREFIX: &str = ".pending-";
const PENDING_SUFFIX: &str = ".tmp";
/// How old a file being written must be to be taken for abandoned. A write takes milliseconds.
const ABANDONED_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

const ALREADY_RECORDED: &str = "this lock already has a recorded spend";
const CANCELLED_INFIX: &str = ".cancelled-";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancelled {
    lock: String,
    request: String,
}

#[derive(Debug)]
pub struct FileRecord {
    folder: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    lock: String,
    request: String,
    locktime: u32,
    sequence: u32,
    witness: Vec<String>,
    arrangements: u64,
}

impl FileRecord {
    pub fn in_folder(folder: &Path) -> Result<Self, Error> {
        let record = Self { folder: folder.to_path_buf() };
        record.check_folder().map_err(Error::Record)?;
        record.wipe_abandoned();
        Ok(record)
    }

    /// Wipes what a writer that was killed left behind: a spend written to a file of its own that never got its
    /// name. It is no entry, so its lock hasn't signed, but it shows that lock's openings. Only files older than
    /// [`ABANDONED_AFTER`] are touched, since a younger one may be a writer at work. Nothing here can fail a
    /// caller: a file that can't be wiped is left as it was.
    fn wipe_abandoned(&self) {
        let Ok(entries) = std::fs::read_dir(&self.folder) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !(name.starts_with(PENDING_PREFIX) && name.ends_with(PENDING_SUFFIX)) {
                continue;
            }
            let age = entry.metadata().and_then(|found| found.modified()).ok().and_then(|at| at.elapsed().ok());
            if age.is_none_or(|age| age < ABANDONED_AFTER) {
                continue;
            }
            let path = entry.path();
            if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(&path)
                && let Ok(length) = file.metadata().map(|found| found.len())
            {
                let zeros = vec![0u8; usize::try_from(length).unwrap_or(0).min(MAX_ENTRY_BYTES)];
                let _ = file.write_all(&zeros).and_then(|()| file.sync_all());
            }
            let _ = std::fs::remove_file(&path);
        }
    }

    fn check_folder(&self) -> Result<(), String> {
        match std::fs::metadata(&self.folder) {
            Ok(found) if found.is_dir() => Ok(()),
            Ok(_) => Err(format!("the record of signed locks isn't a folder: {}", self.folder.display())),
            Err(e) => Err(format!("the record of signed locks can't be opened: {}: {e}", self.folder.display())),
        }
    }

    fn entry_path(&self, lock: &[u8; 32]) -> PathBuf {
        self.folder.join(format!("{}.json", hex(lock)))
    }

    fn cancelled_path(&self, lock: &[u8; 32], request: &[u8; 32]) -> PathBuf {
        self.folder.join(format!("{}{CANCELLED_INFIX}{}.json", hex(lock), hex(request)))
    }

    /// Writes `bytes` to a synced temporary file and renames it to `path`. `Ok(false)` if `path` exists.
    fn write_new(&self, path: &Path, bytes: &[u8]) -> Result<bool, String> {
        let failed = |e: std::io::Error| format!("the record of signed locks can't be written: {e}");
        let mut file = tempfile::Builder::new()
            .prefix(PENDING_PREFIX)
            .suffix(PENDING_SUFFIX)
            .tempfile_in(&self.folder)
            .map_err(failed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file().set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(failed)?;
        }
        file.write_all(bytes).map_err(failed)?;
        file.flush().map_err(failed)?;
        file.as_file().sync_all().map_err(failed)?;
        match file.persist_noclobber(path) {
            Ok(_) => Ok(true),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(failed(e.error)),
        }
    }

    #[cfg(unix)]
    fn sync_folder(&self) -> Result<(), String> {
        File::open(&self.folder)
            .and_then(|folder| folder.sync_all())
            .map_err(|e| format!("the record of signed locks can't be made to last: {e}"))
    }

    #[cfg(not(unix))]
    fn sync_folder(&self) -> Result<(), String> {
        Ok(())
    }
}

impl SpendRecord for FileRecord {
    fn read(&self, lock: &[u8; 32]) -> Result<Option<RecordedSpend>, String> {
        let damaged = || "the record of signed locks is damaged".to_owned();
        let file = match File::open(self.entry_path(lock)) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.check_folder()?;
                return Ok(None);
            }
            Err(e) => return Err(format!("the record of signed locks can't be opened: {e}")),
        };
        // Ensure the directory entry is durable in case a previous writer crashed before syncing.
        self.sync_folder()?;

        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_ENTRY_BYTES).unwrap_or(u64::MAX).saturating_add(1);
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("the record of signed locks can't be read: {e}"))?;
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err("an entry of the record of signed locks is too large to be one".into());
        }
        let entry: Entry = serde_json::from_slice(&bytes).map_err(|_| damaged())?;
        if entry.lock != hex(lock) {
            return Err(damaged());
        }
        Ok(Some(RecordedSpend {
            request: unhex(&entry.request).and_then(|b| b.try_into().ok()).ok_or_else(damaged)?,
            locktime: entry.locktime,
            sequence: entry.sequence,
            witness: entry.witness.iter().map(|item| unhex(item)).collect::<Option<_>>().ok_or_else(damaged)?,
            arrangements: entry.arrangements,
        }))
    }

    fn write(&mut self, lock: &[u8; 32], spend: &RecordedSpend) -> Result<(), String> {
        let failed = |e: std::io::Error| format!("the record of signed locks can't be written: {e}");
        self.check_folder()?;
        let entry = Entry {
            lock: hex(lock),
            request: hex(&spend.request),
            locktime: spend.locktime,
            sequence: spend.sequence,
            witness: spend.witness.iter().map(|item| hex(item)).collect(),
            arrangements: spend.arrangements,
        };
        let bytes = serde_json::to_vec(&entry).map_err(|e| failed(std::io::Error::other(e)))?;
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err("this spend is too large to record".into());
        }

        let path = self.entry_path(lock);
        if path.symlink_metadata().is_ok() {
            return Err(ALREADY_RECORDED.into());
        }
        if !self.write_new(&path, &bytes)? {
            return Err(ALREADY_RECORDED.into());
        }
        self.sync_folder()
    }

    fn cancel(&mut self, lock: &[u8; 32], request: &[u8; 32]) -> Result<bool, String> {
        let failed = |e: std::io::Error| format!("the record of signed locks can't be changed: {e}");
        match self.read(lock)? {
            Some(spend) if spend.request == *request => {}
            _ => return Ok(false),
        }
        let note = Cancelled { lock: hex(lock), request: hex(request) };
        let note = serde_json::to_vec(&note).map_err(|e| failed(std::io::Error::other(e)))?;
        self.write_new(&self.cancelled_path(lock, request), &note)?;
        self.sync_folder()?;
        // Moved aside under a pending name, so an interrupted cancel is wiped by `in_folder`.
        let aside = self.folder.join(format!("{PENDING_PREFIX}cancelled-{}{PENDING_SUFFIX}", hex(request)));
        match std::fs::rename(self.entry_path(lock), &aside) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(failed(e)),
        }
        self.sync_folder()?;
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(&aside)
            && let Ok(length) = file.metadata().map(|found| found.len())
        {
            let zeros = vec![0u8; usize::try_from(length).unwrap_or(0).min(MAX_ENTRY_BYTES)];
            let _ = file.write_all(&zeros).and_then(|()| file.sync_all());
        }
        let _ = std::fs::remove_file(&aside);
        self.sync_folder()?;
        Ok(true)
    }

    fn cancelled(&self, lock: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
        let damaged = || "the record of signed locks is damaged".to_owned();
        let prefix = format!("{}{CANCELLED_INFIX}", hex(lock));
        let entries =
            std::fs::read_dir(&self.folder).map_err(|e| format!("the record of signed locks can't be opened: {e}"))?;
        let mut requests = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("the record of signed locks can't be read: {e}"))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(request) = name.strip_prefix(&prefix).and_then(|rest| rest.strip_suffix(".json")) else {
                continue;
            };
            let request: [u8; 32] = unhex(request).and_then(|b| b.try_into().ok()).ok_or_else(damaged)?;
            requests.push(request);
        }
        requests.sort_unstable();
        Ok(requests)
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn what_a_killed_writer_left_is_wiped_and_a_writer_at_work_is_left_alone() -> TestResult {
        let folder = tempfile::tempdir()?;
        let mut record = FileRecord::in_folder(folder.path())?;
        record.write(&[1; 32], &spend(1))?;

        let (abandoned, at_work) = (folder.path().join(".pending-old.tmp"), folder.path().join(".pending-new.tmp"));
        let other = folder.path().join("notes.tmp");
        for file in [&abandoned, &at_work, &other] {
            std::fs::write(file, b"a spend that was never recorded")?;
        }
        let long_ago = std::time::SystemTime::now() - 2 * ABANDONED_AFTER;
        for file in [&abandoned, &other] {
            File::options().write(true).open(file)?.set_modified(long_ago)?;
        }

        let reopened = FileRecord::in_folder(folder.path())?;
        assert!(!abandoned.exists());
        assert!(at_work.exists() && other.exists());
        assert_eq!(reopened.read(&[1; 32])?, Some(spend(1)));
        Ok(())
    }

    fn spend(n: u8) -> RecordedSpend {
        RecordedSpend {
            request: [n; 32],
            locktime: 500_000_000 + u32::from(n),
            sequence: 0x8000_0001,
            witness: vec![vec![n; 72], vec![], vec![n, 1, 2]],
            arrangements: 120,
        }
    }

    fn entry_file(folder: &Path, lock: &[u8; 32]) -> PathBuf {
        folder.join(format!("{}.json", hex(lock)))
    }

    #[test]
    fn a_recorded_spend_is_read_back_and_survives_a_new_handle() -> TestResult {
        let folder = tempfile::tempdir()?;
        let mut record = FileRecord::in_folder(folder.path())?;
        assert_eq!(record.read(&[1; 32])?, None);

        record.write(&[1; 32], &spend(1))?;
        record.write(&[2; 32], &spend(2))?;
        assert_eq!(record.read(&[1; 32])?, Some(spend(1)));

        let reopened = FileRecord::in_folder(folder.path())?;
        assert_eq!(reopened.read(&[2; 32])?, Some(spend(2)));
        assert_eq!(reopened.read(&[3; 32])?, None);

        let mut names: Vec<String> =
            std::fs::read_dir(folder.path())?.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect();
        names.sort();
        assert_eq!(names, [format!("{}.json", "01".repeat(32)), format!("{}.json", "02".repeat(32))]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(entry_file(folder.path(), &[1; 32]))?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        Ok(())
    }

    #[test]
    fn a_lock_keeps_its_first_entry() -> TestResult {
        let folder = tempfile::tempdir()?;
        let mut record = FileRecord::in_folder(folder.path())?;
        record.write(&[1; 32], &spend(1))?;
        assert_eq!(record.write(&[1; 32], &spend(9)), Err(ALREADY_RECORDED.into()));
        assert!(FileRecord::in_folder(folder.path())?.write(&[1; 32], &spend(9)).is_err());
        assert_eq!(record.read(&[1; 32])?, Some(spend(1)));
        Ok(())
    }

    #[test]
    fn a_folder_that_is_not_there_fails_before_any_search() -> TestResult {
        let folder = tempfile::tempdir()?;
        let missing = folder.path().join("missing");
        assert!(matches!(FileRecord::in_folder(&missing), Err(Error::Record(_))));
        let file = folder.path().join("file");
        std::fs::write(&file, b"")?;
        assert!(matches!(FileRecord::in_folder(&file), Err(Error::Record(_))));

        let gone = folder.path().join("gone");
        std::fs::create_dir(&gone)?;
        let mut record = FileRecord::in_folder(&gone)?;
        std::fs::remove_dir(&gone)?;
        assert!(record.read(&[1; 32]).is_err());
        assert!(record.write(&[1; 32], &spend(1)).is_err());
        Ok(())
    }

    #[test]
    fn a_damaged_entry_is_an_error_not_a_missing_one() -> TestResult {
        let folder = tempfile::tempdir()?;
        let mut record = FileRecord::in_folder(folder.path())?;
        let lock = [1; 32];
        let path = entry_file(folder.path(), &lock);
        record.write(&[2; 32], &spend(2))?;
        let other = std::fs::read(entry_file(folder.path(), &[2; 32]))?;

        for damage in [
            &b"{ not json"[..],
            b"",
            b"{}",
            &other,
            br#"{"lock":"0101010101010101010101010101010101010101010101010101010101010101","request":"00","locktime":1,"sequence":1,"witness":[],"arrangements":1,"more":1}"#,
            br#"{"lock":"0101010101010101010101010101010101010101010101010101010101010101","request":"00","locktime":1,"sequence":1,"witness":[],"arrangements":1}"#,
            br#"{"lock":"0101010101010101010101010101010101010101010101010101010101010101","request":"0000000000000000000000000000000000000000000000000000000000000000","locktime":1,"sequence":1,"witness":["+1"],"arrangements":1}"#,
        ] {
            std::fs::write(&path, damage)?;
            assert!(record.read(&lock).is_err(), "{}", String::from_utf8_lossy(damage));
            assert!(record.write(&lock, &spend(1)).is_err(), "a damaged entry is still an entry");
            assert_eq!(std::fs::read(&path)?, damage, "and it is left as it was found");
        }

        std::fs::write(&path, vec![b' '; MAX_ENTRY_BYTES + 1])?;
        assert!(record.read(&lock).is_err());
        assert_eq!(record.read(&[2; 32])?, Some(spend(2)));
        Ok(())
    }

    #[test]
    fn a_spend_too_large_to_record_is_refused() -> TestResult {
        let folder = tempfile::tempdir()?;
        let mut record = FileRecord::in_folder(folder.path())?;
        let large = RecordedSpend { witness: vec![vec![7; MAX_ENTRY_BYTES / 2]], ..spend(1) };
        assert!(record.write(&[1; 32], &large).is_err());
        assert_eq!(record.read(&[1; 32])?, None);
        assert_eq!(std::fs::read_dir(folder.path())?.count(), 0, "nothing is left behind");
        let heavy = RecordedSpend { witness: vec![vec![7; 80]; 100], ..spend(1) };
        record.write(&[1; 32], &heavy)?;
        assert_eq!(record.read(&[1; 32])?, Some(heavy));
        Ok(())
    }

    #[test]
    fn writers_of_different_locks_all_keep_their_entries() -> TestResult {
        for round in 0..40u8 {
            let folder = tempfile::tempdir()?;
            let path = folder.path();
            std::thread::scope(|scope| {
                let writers: Vec<_> = (0..8u8)
                    .map(|n| {
                        scope.spawn(move || {
                            let mut record = FileRecord::in_folder(path).map_err(|e| e.to_string())?;
                            record.write(&[n; 32], &spend(n))
                        })
                    })
                    .collect();
                for writer in writers {
                    assert_eq!(writer.join().ok(), Some(Ok(())), "round {round}");
                }
            });
            let record = FileRecord::in_folder(path)?;
            for n in 0..8u8 {
                assert_eq!(record.read(&[n; 32])?, Some(spend(n)), "round {round}: lock {n} lost its entry");
            }
        }
        Ok(())
    }

    #[test]
    fn of_writers_of_one_lock_exactly_one_wins() -> TestResult {
        for round in 0..40u8 {
            let folder = tempfile::tempdir()?;
            let path = folder.path();
            let outcomes: Vec<Result<(), String>> = std::thread::scope(|scope| {
                let writers: Vec<_> = (0..8u8)
                    .map(|n| {
                        scope.spawn(move || {
                            let mut record = FileRecord::in_folder(path).map_err(|e| e.to_string())?;
                            record.write(&[0xaa; 32], &spend(n))
                        })
                    })
                    .collect();
                writers.into_iter().map(|w| w.join().unwrap_or_else(|_| Err("a writer panicked".into()))).collect()
            });
            let winners: Vec<u8> =
                (0..8u8).zip(&outcomes).filter(|(_, outcome)| outcome.is_ok()).map(|(n, _)| n).collect();
            assert_eq!(winners.len(), 1, "round {round}: {outcomes:?}");
            let record = FileRecord::in_folder(path)?;
            assert_eq!(record.read(&[0xaa; 32])?, winners.first().map(|n| spend(*n)));
            assert_eq!(std::fs::read_dir(path)?.count(), 1, "the losers left nothing behind");
        }
        Ok(())
    }
}
