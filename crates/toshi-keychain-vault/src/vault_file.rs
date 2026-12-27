//! A vault at rest: each owner's own credential records, one file a record under `<home>/vault/`, each sealed with the
//! home's seal ([`seal_key`](crate::seal_key)), a 32-byte secret of its own.
//!
//! A record's file is a version byte, a fresh random 24-byte nonce and the record under XChaCha20-Poly1305. The
//! associated data names the record's owner, provider and account, so a file moved under another record's name, an
//! altered one, one sealed under another home's seal and one of another version open nothing. The file's name is a
//! digest of the same three, so the folder names no owner, provider or account, and nothing in it is plaintext.
//!
//! A record that doesn't open is an operator's file to look at, never a record to drop: a read of it fails, and so
//! does a write that would replace it, which leaves it as it is. A write goes to a file of its own at mode `0600`
//! first, synced, and is renamed over the record's name, so a reader finds the old record or the new one and never
//! part of either. Writes and deletes go one at a time, within a process behind a `Mutex` and across processes
//! behind an advisory `flock` kept outside the folder ([`VaultFile::lock_writes`]). A record's file is opened without
//! following a link, and one that isn't a regular file is an error, never a record.
//!
//! The folder's name, the domains of the associated data and the file names, and the lock are a [`VaultConfig`]'s.

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::{DomainError, LockConfig, VaultConfig, terminated};
use crate::keychain::Keychain;
use crate::lock::PathFileLock;
use crate::node_key_file::{KeyFileError, Seed};
use crate::seal_key::load_or_create_seal;
use crate::{os, sealed};

/// Why a record's file is refused without being opened.
const NOT_REGULAR: &str = "vault record is not a regular file";

/// Which record a read or a write is about: the owner that keeps it, for a provider and an account.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// Who keeps the record, such as a component's id.
    pub owner: &'a str,
    /// The service the record is a credential for.
    pub provider: &'a str,
    /// Which of the provider's accounts it is.
    pub account: &'a str,
}

impl Entry<'_> {
    /// The three, each after its length, so no two entries write the same bytes.
    fn framed(&self, domain: &[u8]) -> Vec<u8> {
        let parts = [self.owner, self.provider, self.account];
        let mut out = Vec::with_capacity(
            domain.len() + parts.iter().map(|part| 8 + part.len()).sum::<usize>(),
        );
        out.extend_from_slice(domain);
        for part in parts {
            out.extend_from_slice(&(part.len() as u64).to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        }
        out
    }

    /// The record's file name: a digest, so the name says nothing of whose record it is.
    fn file_name(&self, domain: &[u8]) -> String {
        let digest = Sha256::digest(self.framed(domain));
        let mut name = String::with_capacity(2 * digest.len() + 4);
        for byte in digest {
            name.push_str(&format!("{byte:02x}"));
        }
        name.push_str(".rec");
        name
    }
}

/// Why a record could not be read or kept.
#[derive(Debug)]
pub enum VaultError {
    /// The seal could not be read or made.
    Seal(KeyFileError),
    /// The configured record or name domain is refused, so nothing was read or made.
    Domain(DomainError),
    /// A record's file, or the folder around it, could not be read or written.
    Io {
        /// The file or folder the failure is about.
        path: PathBuf,
        /// Why the read or write failed.
        source: io::Error,
    },
    /// The record's file doesn't open: it was altered, cut, moved from another record's name, sealed under another
    /// seal or written in another format. It is left as it is.
    Unopened {
        /// The record's file.
        path: PathBuf,
    },
    /// The operating system's random source failed, so no nonce could be made.
    Random,
    /// The cipher refused the record.
    Cipher,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Seal(error) => write!(f, "the vault's seal: {error}"),
            VaultError::Domain(error) => write!(f, "the vault's configuration: {error}"),
            VaultError::Io { path, source } => {
                write!(f, "the vault at {}: {source}", path.display())
            }
            VaultError::Unopened { path } => write!(
                f,
                "the vault record at {} doesn't open: it was altered, moved or sealed under another seal; it is left as it is",
                path.display()
            ),
            VaultError::Random => write!(f, "the operating system's random source failed"),
            VaultError::Cipher => write!(f, "the cipher refused the record"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VaultError::Seal(error) => Some(error),
            VaultError::Domain(error) => Some(error),
            VaultError::Io { source, .. } => Some(source),
            VaultError::Unopened { .. } | VaultError::Random | VaultError::Cipher => None,
        }
    }
}

impl From<sealed::Error> for VaultError {
    fn from(error: sealed::Error) -> Self {
        match error {
            sealed::Error::Random => VaultError::Random,
            sealed::Error::Cipher => VaultError::Cipher,
        }
    }
}

/// The vault in a home: its seal, read once, and the folder its records are in.
pub struct VaultFile {
    dir: PathBuf,
    lock: LockConfig,
    record_domain: Vec<u8>,
    name_domain: Vec<u8>,
    secret: Seed,
    writes: Mutex<()>,
}

/// The vault's write locks, held: this instance's `Mutex` and the cross-process `flock` on its folder. Reads,
/// writes and deletes through it see no other writer's in between.
pub struct VaultWriteGuard<'a> {
    vault: &'a VaultFile,
    _mutex: MutexGuard<'a, ()>,
    _flock: PathFileLock,
}

impl fmt::Debug for VaultWriteGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWriteGuard")
            .field("vault", self.vault)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for VaultFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultFile")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl VaultFile {
    /// The vault in `home`, with the home's seal from where it's kept, made in `keychain` first for a new home, and in
    /// `seal.key` at mode `0600` when there's none or it doesn't answer
    /// ([`SealKey::load_or_create`](crate::SealKey::load_or_create)). The records' folder is made by the first write.
    ///
    /// # Errors
    ///
    /// A configured domain is refused ([`VaultError::Domain`]), or the seal can't be read or made
    /// ([`VaultError::Seal`]).
    pub fn open(
        home: &Path,
        keychain: Option<&dyn Keychain>,
        config: &VaultConfig,
    ) -> Result<VaultFile, VaultError> {
        let record_domain = terminated(config.record_domain).map_err(VaultError::Domain)?;
        let name_domain = terminated(config.name_domain).map_err(VaultError::Domain)?;
        let secret = load_or_create_seal(home, keychain, &config.seal).map_err(VaultError::Seal)?;
        Ok(VaultFile {
            dir: home.join(config.dir),
            lock: config.lock,
            record_domain,
            name_domain,
            secret,
            writes: Mutex::new(()),
        })
    }

    /// Whether the records' folder in `home` holds at least one record, without reading or making the seal.
    pub fn dir_has_records(home: &Path, config: &VaultConfig) -> bool {
        holds_records(&home.join(config.dir))
    }

    /// Whether the records' folder holds at least one record.
    pub fn has_records(&self) -> bool {
        holds_records(&self.dir)
    }

    /// Take the vault's write locks, waiting for any other writer in this process or another.
    ///
    /// # Errors
    ///
    /// The cross-process lock can't be taken ([`VaultError::Io`]).
    pub fn lock_writes(&self) -> Result<VaultWriteGuard<'_>, VaultError> {
        let mutex = self
            .writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let flock =
            PathFileLock::acquire(&self.lock, &self.dir).map_err(|source| VaultError::Io {
                path: self.dir.clone(),
                source,
            })?;
        Ok(VaultWriteGuard {
            vault: self,
            _mutex: mutex,
            _flock: flock,
        })
    }

    /// The file `entry`'s record is kept in.
    pub fn path(&self, entry: Entry<'_>) -> PathBuf {
        self.dir.join(entry.file_name(&self.name_domain))
    }

    /// The record kept for `entry`, or `None` when none is. A file that doesn't open as `entry`'s record is an
    /// error, never a record and never an absence.
    ///
    /// # Errors
    ///
    /// The file doesn't open or can't be read ([`VaultError`]).
    pub fn get(&self, entry: Entry<'_>) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let path = self.path(entry);
        let sealed = match read_regular(&path) {
            Ok(Some(sealed)) => sealed,
            Ok(None) => return Ok(None),
            Err(source) => return Err(VaultError::Io { path, source }),
        };
        sealed::open(&self.secret, &entry.framed(&self.record_domain), &sealed)
            .map(Some)
            .ok_or(VaultError::Unopened { path })
    }

    /// Keep `record` for `entry`, in place of the one kept there. A file there that doesn't open as `entry`'s
    /// record is not replaced: the write fails and the file is left as it is. `record` is wiped once it is sealed.
    ///
    /// # Errors
    ///
    /// The record there doesn't open, or this one can't be sealed or written ([`VaultError`]).
    pub fn put(&self, entry: Entry<'_>, record: Vec<u8>) -> Result<(), VaultError> {
        let guard = self.lock_writes()?;
        guard.put(entry, record)
    }

    /// Remove `entry`'s record: `true` when there was one, `false` when there was none. A file there that doesn't
    /// open as `entry`'s record, or isn't a regular file, is an error and is left as it is.
    ///
    /// # Errors
    ///
    /// The record doesn't open or can't be removed ([`VaultError`]).
    pub fn delete(&self, entry: Entry<'_>) -> Result<bool, VaultError> {
        let guard = self.lock_writes()?;
        guard.delete(entry)
    }
}

/// Whether `dir` holds at least one record's file: a regular file, not a link or a folder, named `*.rec`.
fn holds_records(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut entries| {
        entries.any(|entry| {
            entry.is_ok_and(|entry| {
                // `DirEntry::file_type` doesn't follow a link, so a link named `*.rec` is no record.
                entry.file_type().is_ok_and(|kind| kind.is_file())
                    && entry.file_name().to_string_lossy().ends_with(".rec")
            })
        })
    })
}

/// The bytes of the regular file at `path`, opened without following a link; `None` when there's none.
#[cfg(unix)]
fn read_regular(path: &Path) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;

    let mut file = match os::open_nofollow(path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(source),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(NOT_REGULAR));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(not(unix))]
fn read_regular(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(held) if !held.file_type().is_file() => return Err(io::Error::other(NOT_REGULAR)),
        Ok(_) => {}
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(source),
    }
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(source),
    }
}

impl VaultWriteGuard<'_> {
    /// [`VaultFile::get`], under the held locks.
    ///
    /// # Errors
    ///
    /// As [`VaultFile::get`].
    pub fn get(&self, entry: Entry<'_>) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        self.vault.get(entry)
    }

    /// [`VaultFile::put`], under the held locks.
    ///
    /// # Errors
    ///
    /// As [`VaultFile::put`].
    pub fn put(&self, entry: Entry<'_>, record: Vec<u8>) -> Result<(), VaultError> {
        let vault = self.vault;
        let record = Zeroizing::new(record);
        self.get(entry)?;
        let sealed = sealed::seal(&vault.secret, &entry.framed(&vault.record_domain), &record)?;
        let mut folder = DirBuilder::new();
        folder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            folder.mode(0o700);
        }
        folder.create(&vault.dir).map_err(|source| VaultError::Io {
            path: vault.dir.clone(),
            source,
        })?;
        let path = vault.path(entry);
        let temporary = temporary_file(&vault.dir, &entry.file_name(&vault.name_domain), &sealed)?;
        if let Err(source) = fs::rename(&temporary, &path) {
            let _ = fs::remove_file(&temporary);
            return Err(VaultError::Io { path, source });
        }
        // The folder's entry is synced too, so a record a write reported kept outlives a power cut.
        os::sync_dir(&vault.dir).map_err(|source| VaultError::Io {
            path: vault.dir.clone(),
            source,
        })
    }

    /// [`VaultFile::delete`], under the held locks. The record is opened first, so a file that isn't `entry`'s record,
    /// a link or one that doesn't open, is never removed.
    ///
    /// # Errors
    ///
    /// As [`VaultFile::delete`].
    pub fn delete(&self, entry: Entry<'_>) -> Result<bool, VaultError> {
        let vault = self.vault;
        if self.get(entry)?.is_none() {
            return Ok(false);
        }
        let path = vault.path(entry);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(source) => return Err(VaultError::Io { path, source }),
        }
        os::sync_dir(&vault.dir).map_err(|source| VaultError::Io {
            path: vault.dir.clone(),
            source,
        })?;
        Ok(true)
    }

    /// Keep `plaintext` for `entry` and read it back, so that a caller moving a record to another entry removes the
    /// old one only once the new one opens.
    ///
    /// # Errors
    ///
    /// As [`VaultFile::put`], or the record written doesn't read back.
    pub fn put_verified(&self, entry: Entry<'_>, plaintext: &[u8]) -> Result<(), VaultError> {
        self.put(entry, plaintext.to_vec())?;
        if self.get(entry)?.is_none() {
            return Err(VaultError::Cipher);
        }
        Ok(())
    }
}

/// A file in the records' folder holding `sealed` under a name of this write's own, private from its first byte and
/// synced. A name a process that is gone left behind is skipped rather than written over.
fn temporary_file(dir: &Path, name: &str, sealed: &[u8]) -> Result<PathBuf, VaultError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let path = dir.join(format!(
            "{name}.{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(VaultError::Io { path, source }),
        };
        if let Err(source) = file.write_all(sealed).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(VaultError::Io { path, source });
        }
        return Ok(path);
    }
    Err(VaultError::Io {
        path: dir.to_path_buf(),
        source: io::Error::from(io::ErrorKind::AlreadyExists),
    })
}

#[cfg(all(test, unix))]
mod tests;
