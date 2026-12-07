//! A record kept in memory.

use std::collections::HashMap;

use super::{RecordedSpend, SpendRecord};

/// A record that lasts as long as the process: for tests, and for nothing that holds value.
#[derive(Debug, Default)]
pub struct MemoryRecord(HashMap<[u8; 32], RecordedSpend>);

impl SpendRecord for MemoryRecord {
    fn read(&self, lock: &[u8; 32]) -> Result<Option<RecordedSpend>, String> {
        Ok(self.0.get(lock).cloned())
    }

    fn write(&mut self, lock: &[u8; 32], spend: &RecordedSpend) -> Result<(), String> {
        if self.0.contains_key(lock) {
            return Err("this lock already has a recorded spend".into());
        }
        self.0.insert(*lock, spend.clone());
        Ok(())
    }
}
