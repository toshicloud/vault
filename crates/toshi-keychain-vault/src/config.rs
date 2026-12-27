//! The names a home's files, keychain items, sealed bytes and locks carry.
//!
//! Every name here is part of a format: a vault opens only with the domains it was written with, a seal is found only
//! under the file names it was recorded under, and two processes hold each other off only with the same lock. An
//! application picks its names once and never changes them. One with data already on disk passes the names that data
//! was written with, each byte for byte.
//!
//! The defaults don't change between releases.

/// The cross-process lock a writer takes ([`PathFileLock`](crate::PathFileLock)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockConfig {
    /// The lock folder's name, one path component: `/tmp/<dir_name>-<euid>` on Unix, `<temp>/<dir_name>` elsewhere.
    pub dir_name: &'static str,
    /// What the locked paths are, so that two kinds of lock on one path are two locks.
    pub namespace: &'static str,
}

impl LockConfig {
    /// The default lock of a [`FileKeychain`](crate::FileKeychain)'s writes.
    pub const KEYCHAIN: LockConfig = LockConfig {
        dir_name: "toshi-keychain-vault-locks",
        namespace: "toshi-keychain-vault-keychain",
    };

    /// The default lock of a [`VaultFile`](crate::VaultFile)'s writes.
    pub const VAULT: LockConfig = LockConfig {
        dir_name: "toshi-keychain-vault-locks",
        namespace: "toshi-keychain-vault-records",
    };
}

/// Where a home's seal is kept, and what binds the keys it seals ([`SealKey`](crate::SealKey)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealConfig {
    /// The seal's file name inside the home, one path component.
    pub key_file: &'static str,
    /// The name of the file inside the home that records where its seal is kept, one path component.
    pub ref_file: &'static str,
    /// The keychain service a home's seal item is kept under. It holds to [`Item::new`](crate::Item::new)'s rules.
    pub service: &'static str,
    /// What a seal item's account starts with, before 32 random hex digits.
    pub account_prefix: &'static str,
    /// What a sealed key's associated data starts with, before the name it was sealed for. It is used as it is, so
    /// it ends in a separator of its own, such as a NUL.
    pub domain: &'static [u8],
}

impl SealConfig {
    /// The default names.
    pub const DEFAULT: SealConfig = SealConfig {
        key_file: "seal.key",
        ref_file: "seal.ref",
        service: "toshi-keychain-vault",
        account_prefix: "seal-",
        domain: b"toshi-keychain-vault.seal/v1\0",
    };
}

impl Default for SealConfig {
    fn default() -> Self {
        SealConfig::DEFAULT
    }
}

/// Where a home's records are kept, and what binds each to its name ([`VaultFile`](crate::VaultFile)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    /// The name of the records' folder inside the home, one path component.
    pub dir: &'static str,
    /// What a record's associated data starts with, before its owner, provider and account. It is used as it is.
    pub record_domain: &'static [u8],
    /// What a record's file name is a digest of, before the same three. It is used as it is.
    pub name_domain: &'static [u8],
    /// The lock the vault's writes take.
    pub lock: LockConfig,
    /// The seal the records are sealed with.
    pub seal: SealConfig,
}

impl VaultConfig {
    /// The default names.
    pub const DEFAULT: VaultConfig = VaultConfig {
        dir: "vault",
        record_domain: b"toshi-keychain-vault.record/v1\0",
        name_domain: b"toshi-keychain-vault.name/v1\0",
        lock: LockConfig::VAULT,
        seal: SealConfig::DEFAULT,
    };
}

impl Default for VaultConfig {
    fn default() -> Self {
        VaultConfig::DEFAULT
    }
}
