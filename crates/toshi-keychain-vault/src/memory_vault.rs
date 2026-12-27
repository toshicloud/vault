//! A vault that keeps its records in this process's memory and nowhere else.
//!
//! It holds what [`VaultFile`](crate::VaultFile) holds on disk, a JSON object per
//! `(owner, provider, account)`, and reads and writes the same way, but touches no file: no seal, no folder, no
//! record. Everything it holds is gone when it is dropped.

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use serde_json::{Map, Value};

/// One record's key: its owner, its provider and its account, each as the caller gave it.
type Key = (String, String, String);

/// The records one process holds, by `(owner, provider, account)`.
#[derive(Debug, Default)]
pub struct MemoryVault {
    records: RwLock<HashMap<Key, Map<String, Value>>>,
}

impl MemoryVault {
    /// A vault with no record.
    pub fn new() -> MemoryVault {
        MemoryVault::default()
    }

    /// A copy of the record kept under the key, or [`None`] when none is.
    pub fn get(&self, owner: &str, provider: &str, account: &str) -> Option<Map<String, Value>> {
        let records = self.records.read().unwrap_or_else(PoisonError::into_inner);
        records
            .get(&(owner.to_owned(), provider.to_owned(), account.to_owned()))
            .cloned()
    }

    /// Keep `record` under the key, replacing the one there. An empty record is kept as it is, as the vault file
    /// keeps one: a read of it answers an empty object, not a miss.
    pub fn put(&self, owner: &str, provider: &str, account: &str, record: Map<String, Value>) {
        let mut records = self.records.write().unwrap_or_else(PoisonError::into_inner);
        records.insert(
            (owner.to_owned(), provider.to_owned(), account.to_owned()),
            record,
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn record(value: Value) -> Map<String, Value> {
        value.as_object().expect("an object").clone()
    }

    #[test]
    fn memory_vault_reads_back_what_it_kept_and_misses_the_rest() {
        let vault = MemoryVault::new();
        assert_eq!(vault.get("acme.auth", "anthropic", "work"), None);
        vault.put(
            "acme.auth",
            "anthropic",
            "work",
            record(json!({"access": "a1"})),
        );
        assert_eq!(
            vault.get("acme.auth", "anthropic", "work"),
            Some(record(json!({"access": "a1"})))
        );
        assert_eq!(vault.get("acme.auth", "anthropic", "home"), None);
    }

    #[test]
    fn memory_vault_keys_each_part_apart() {
        let vault = MemoryVault::new();
        vault.put("a", "p", "x", record(json!({"n": 1})));
        vault.put("b", "p", "x", record(json!({"n": 2})));
        vault.put("a", "q", "x", record(json!({"n": 3})));
        vault.put("a", "p", "", record(json!({"n": 4})));
        assert_eq!(vault.get("a", "p", "x"), Some(record(json!({"n": 1}))));
        assert_eq!(vault.get("b", "p", "x"), Some(record(json!({"n": 2}))));
        assert_eq!(vault.get("a", "q", "x"), Some(record(json!({"n": 3}))));
        assert_eq!(vault.get("a", "p", ""), Some(record(json!({"n": 4}))));
        // The ids don't join into one string, so no split of one key names another's record.
        assert_eq!(vault.get("a", "px", ""), None);
    }

    #[test]
    fn memory_vault_replaces_a_record_and_keeps_an_empty_one() {
        let vault = MemoryVault::new();
        vault.put("a", "p", "x", record(json!({"n": 1})));
        vault.put("a", "p", "x", record(json!({"n": 2})));
        assert_eq!(vault.get("a", "p", "x"), Some(record(json!({"n": 2}))));
        vault.put("a", "p", "x", Map::new());
        assert_eq!(
            vault.get("a", "p", "x"),
            Some(Map::new()),
            "an empty record is kept, not dropped"
        );
    }

    #[test]
    fn memory_vault_hands_out_copies() {
        let vault = MemoryVault::new();
        vault.put("a", "p", "x", record(json!({"n": 1})));
        let mut read = vault.get("a", "p", "x").expect("kept");
        read.insert("n".into(), json!(9));
        assert_eq!(
            vault.get("a", "p", "x"),
            Some(record(json!({"n": 1}))),
            "a change to a read reached the vault"
        );
    }

    #[test]
    fn memory_vault_holds_what_threads_put_at_once() {
        let vault = MemoryVault::new();
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let vault = &vault;
                scope.spawn(move || {
                    for n in 0..100 {
                        vault.put("a", "p", &format!("{thread}-{n}"), record(json!({"n": n})));
                    }
                });
            }
        });
        for thread in 0..4 {
            for n in 0..100 {
                assert_eq!(
                    vault.get("a", "p", &format!("{thread}-{n}")),
                    Some(record(json!({"n": n})))
                );
            }
        }
    }
}
