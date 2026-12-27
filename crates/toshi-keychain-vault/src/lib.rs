#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod config;
pub mod keychain;
pub mod lock;
pub mod memory_vault;
pub mod node_key_file;
mod os;
pub mod seal_key;
mod sealed;
#[cfg(all(test, unix))]
mod test_support;
pub mod vault_file;

pub use config::{DomainError, LockConfig, SealConfig, VaultConfig};
pub use keychain::{
    FileKeychain, Item, Keychain, KeychainError, MemoryKeychain, NoKeychain, OS_KEYCHAIN_TIMEOUT,
    OsKeychain, RefError, RequiredKeychain, TimeoutKeychain,
};
pub use lock::PathFileLock;
pub use memory_vault::MemoryVault;
pub use node_key_file::{KeyFileError, NODE_KEY_FILE, NODE_KEY_SEED_LEN};
pub use seal_key::{SealError, SealKey, SealKeychain};
pub use vault_file::{Entry, VaultError, VaultFile, VaultWriteGuard};
