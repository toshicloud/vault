//! The names a home's files, keychain items, sealed bytes and locks carry.
//!
//! Every name here is part of a format: a vault opens only with the domains it was written with, a seal is found only
//! under the file names it was recorded under, and two processes hold each other off only with the same lock. An
//! application picks its names once and never changes them. One with data already on disk passes the names that data
//! was written with, each byte for byte.
//!
//! The defaults don't change between releases.

use std::fmt;

/// Why a domain is refused. A domain is one or more bytes with no NUL among them, and may end in one NUL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainError {
    /// It holds nothing, or a NUL alone.
    Empty,
    /// It holds a NUL before its last byte.
    InteriorNul,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DomainError::Empty => write!(f, "the domain is empty"),
            DomainError::InteriorNul => write!(f, "the domain holds a NUL before its last byte"),
        }
    }
}

impl std::error::Error for DomainError {}

/// `domain` ending in exactly one NUL, the only one in it. What follows it starts after the first NUL, so no two
/// domains with whatever follows them give the same bytes.
pub(crate) fn terminated(domain: &[u8]) -> Result<Vec<u8>, DomainError> {
    let name = domain.strip_suffix(b"\0").unwrap_or(domain);
    if name.is_empty() {
        return Err(DomainError::Empty);
    }
    if name.contains(&0) {
        return Err(DomainError::InteriorNul);
    }
    Ok([name, b"\0"].concat())
}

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
    /// What a sealed key's associated data starts with, before the interface it was sealed for. A NUL
    /// separates the two: one that ends the domain is that NUL, and one is added to a domain without it. It holds to
    /// [`DomainError`]'s rules.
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
    /// What a record's associated data starts with, before its owner, provider and account, separated by a
    /// NUL as [`SealConfig::domain`] is.
    pub record_domain: &'static [u8],
    /// What a record's file name is a digest of, before the same three, separated the same way.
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
