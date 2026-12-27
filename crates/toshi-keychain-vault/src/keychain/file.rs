//! File-backed stand-in [`Keychain`] implementation for environments without an OS keychain.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use zeroize::Zeroizing;

use super::{Item, Keychain, KeychainError, SCHEME};
use crate::config::LockConfig;
use crate::lock::PathFileLock;
use crate::os;

/// The most a stand-in's file may hold.
#[cfg(unix)]
const LONGEST_FILE: u64 = 1 << 20;

/// A keychain kept in one file, for a host with none: a line per item, its reference, a tab and its secret in
/// standard base64. A missing file holds no item, and the first write makes it at mode `0600`. Every call reads
/// the file again, and a write replaces it whole through a file of its own renamed over it, then syncs the folder.
/// Writes and deletes go one at a time: within a process behind a `Mutex`, and across processes behind an advisory
/// `flock` on a lock file kept outside the keychain's folder ([`PathFileLock`]), so no writer loses another's item.
///
/// Every process that writes one file must be given the same [`LockConfig`]. On a platform that isn't Unix, where the
/// file's owner and mode can't be checked, every call fails [`KeychainError::Unavailable`].
pub struct FileKeychain {
    path: PathBuf,
    lock: LockConfig,
    writes: Mutex<()>,
}

impl fmt::Debug for FileKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKeychain")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FileKeychain {
    /// The stand-in at `path`, which must be absolute with no control character, its writes serialized by
    /// `lock` ([`LockConfig::KEYCHAIN`] unless existing processes use another). The file itself is checked at each call.
    ///
    /// # Errors
    ///
    /// The path is relative, holds a control character or a `..` component.
    pub fn new(path: impl Into<PathBuf>, lock: LockConfig) -> Result<FileKeychain, KeychainError> {
        let path = path.into();
        if path.to_string_lossy().chars().any(char::is_control) {
            return Err(KeychainError::File(
                "a keychain file's path holds a control character".to_owned(),
            ));
        }
        if path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
        {
            return Err(KeychainError::File(
                "a keychain file's path may not contain '..'".to_owned(),
            ));
        }
        if !path.is_absolute() {
            return Err(KeychainError::File(format!(
                "the keychain file {} is not an absolute path",
                path.display()
            )));
        }
        Ok(FileKeychain {
            path,
            lock,
            writes: Mutex::new(()),
        })
    }

    /// The file the items are kept in.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn failed(&self, why: impl fmt::Display) -> KeychainError {
        KeychainError::File(format!("the keychain file {}: {why}", self.path.display()))
    }

    /// Every item the file holds; none when there is no file.
    fn read(&self) -> Result<BTreeMap<Item, Zeroizing<Vec<u8>>>, KeychainError> {
        use base64::Engine;

        let Some(text) = self.read_trusted()? else {
            return Ok(BTreeMap::new());
        };
        let text = std::str::from_utf8(&text).map_err(|_| self.failed("is not UTF-8"))?;
        let mut items = BTreeMap::new();
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let bad = || {
                self.failed(format_args!(
                    "line {} is not a {SCHEME}<service>/<account> reference, a tab and base64",
                    index + 1
                ))
            };
            let (reference, encoded) = line.split_once('\t').ok_or_else(bad)?;
            let item = Item::from_ref(reference).map_err(|_| bad())?;
            let secret = Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| bad())?,
            );
            items.insert(item, secret);
        }
        Ok(items)
    }

    /// The file's bytes, when it's a regular file this process's user owns with no group or other bits; `None` when
    /// there is no file.
    #[cfg(unix)]
    fn read_trusted(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let mut file = match os::open_nofollow(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
                return Err(self.failed("is a symbolic link"));
            }
            Err(error) => return Err(self.failed(error)),
        };
        let held = file.metadata().map_err(|error| self.failed(error))?;
        if !held.is_file() {
            return Err(self.failed("is not a regular file"));
        }
        if held.mode() & 0o077 != 0 {
            return Err(self.failed(format_args!(
                "is open to others than its owner (mode {:04o}); it is kept at 0600",
                held.mode() & 0o7777
            )));
        }
        let euid = os::euid();
        if held.uid() != euid {
            return Err(self.failed(format_args!(
                "belongs to uid {}, not to this process's uid {euid}",
                held.uid()
            )));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        (&mut file)
            .take(LONGEST_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| self.failed(error))?;
        if bytes.len() as u64 > LONGEST_FILE {
            return Err(self.failed(format_args!("holds more than {LONGEST_FILE} bytes")));
        }
        Ok(Some(bytes))
    }

    #[cfg(not(unix))]
    fn read_trusted(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        Err(KeychainError::Unavailable)
    }

    /// Replace the file with `items`, through a file of this call's own at mode `0600`, synced and renamed over it.
    fn write(&self, items: &BTreeMap<Item, Zeroizing<Vec<u8>>>) -> Result<(), KeychainError> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};

        use base64::Engine;

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut text = Zeroizing::new(String::new());
        for (item, secret) in items {
            text.push_str(&item.to_string());
            text.push('\t');
            text.push_str(&Zeroizing::new(
                base64::engine::general_purpose::STANDARD.encode(secret.as_slice()),
            ));
            text.push('\n');
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| self.failed("has no folder"))?;
        let mut folder = std::fs::DirBuilder::new();
        folder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            folder.mode(0o700);
        }
        folder.create(parent).map_err(|error| self.failed(error))?;
        let name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let count = NEXT.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .path
            .with_file_name(format!("{name}.{}.{count}.tmp", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let written = options.open(&temporary).and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        });
        if let Err(error) = written.and_then(|()| std::fs::rename(&temporary, &self.path)) {
            let _ = std::fs::remove_file(&temporary);
            return Err(self.failed(error));
        }
        // The folder's entry is synced too, so an item a write reported kept outlives a power cut.
        os::sync_dir(parent).map_err(|error| self.failed(error))?;
        Ok(())
    }

    /// Read the items, apply `edit` and write them back, serialized both within this process (`Mutex`) and
    /// across processes (`flock` via `std::fs::File::lock`).
    fn change(
        &self,
        edit: impl FnOnce(&mut BTreeMap<Item, Zeroizing<Vec<u8>>>),
    ) -> Result<(), KeychainError> {
        let _held = self.lock_writes()?;
        self.change_locked(edit)
    }

    /// [`FileKeychain::change`] for a caller already holding [`FileKeychain::lock_writes`].
    fn change_locked(
        &self,
        edit: impl FnOnce(&mut BTreeMap<Item, Zeroizing<Vec<u8>>>),
    ) -> Result<(), KeychainError> {
        let mut items = self.read()?;
        edit(&mut items);
        self.write(&items)
    }

    /// Both write locks: this instance's `Mutex`, then the cross-process `flock`.
    fn lock_writes(&self) -> Result<(std::sync::MutexGuard<'_, ()>, PathFileLock), KeychainError> {
        let one = self
            .writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let flock =
            PathFileLock::acquire(&self.lock, &self.path).map_err(|error| self.failed(error))?;
        Ok((one, flock))
    }
}

impl Keychain for FileKeychain {
    fn get(&self, item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        Ok(self.read()?.remove(item))
    }

    fn put(&self, item: &Item, secret: &[u8]) -> Result<(), KeychainError> {
        self.change(|items| {
            items.insert(item.clone(), Zeroizing::new(secret.to_vec()));
        })
    }

    fn delete(&self, item: &Item) -> Result<(), KeychainError> {
        // Locked before the file is looked at, so a delete never races a put that makes it; a missing file is still
        // no error and makes no file.
        let _held = self.lock_writes()?;
        if self.read_trusted()?.is_none() {
            return Ok(());
        }
        self.change_locked(|items| {
            items.remove(item);
        })
    }
}
