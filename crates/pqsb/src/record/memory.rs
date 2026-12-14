//! A record kept in memory.

use std::collections::{BTreeSet, HashMap};

use zeroize::Zeroize;

use super::{RecordedSpend, SpendRecord};

/// A record that lasts as long as the process: for tests, and for nothing that holds value.
#[derive(Debug, Default)]
pub struct MemoryRecord {
    spends: HashMap<[u8; 32], RecordedSpend>,
    cancelled: HashMap<[u8; 32], BTreeSet<[u8; 32]>>,
}

impl SpendRecord for MemoryRecord {
    fn read(&self, lock: &[u8; 32]) -> Result<Option<RecordedSpend>, String> {
        Ok(self.spends.get(lock).cloned())
    }

    fn write(&mut self, lock: &[u8; 32], spend: &RecordedSpend) -> Result<(), String> {
        if self.spends.contains_key(lock) {
            return Err("this lock already has a recorded spend".into());
        }
        self.spends.insert(*lock, spend.clone());
        Ok(())
    }

    fn cancel(&mut self, lock: &[u8; 32], request: &[u8; 32]) -> Result<bool, String> {
        if self.spends.get(lock).is_none_or(|spend| spend.request != *request) {
            return Ok(false);
        }
        if let Some(mut spend) = self.spends.remove(lock) {
            spend.witness.zeroize();
        }
        self.cancelled.entry(*lock).or_default().insert(*request);
        Ok(true)
    }

    fn cancelled(&self, lock: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
        Ok(self.cancelled.get(lock).map(|requests| requests.iter().copied().collect()).unwrap_or_default())
    }
}
