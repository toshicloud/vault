//! Cross-process exclusive advisory file lock keyed by canonical target path.

use std::path::{Path, PathBuf};

use crate::config::LockConfig;

/// Cross-process exclusive advisory lock (`flock` / `LockFileEx` via `std::fs::File::lock`) keyed by the SHA-256
/// digest of a namespace and a target path's canonical form, so every spelling
/// of one path, through a link, `.` or `..`, takes the same lock. Lives outside the target's folder, so an atomic
/// rename over the target never replaces the locked inode and the target's folder holds no lock file.
///
/// On Unix the lock folder is `/tmp/<dir_name>-<euid>` (`/tmp` resolved), the same for a service and a shell
/// whatever their `XDG_RUNTIME_DIR` or `TMPDIR`. It must be a folder, not a link, this process's user owns with no
/// group or other bits, and each lock file in it a regular file the same; the file is opened relative to the folder
/// already checked, so the folder can't be swapped in between. Elsewhere it is `<temp>/<dir_name>`.
///
/// The lock is advisory: it holds off only those who take it too, with the same [`LockConfig`].
#[derive(Debug)]
pub struct PathFileLock {
    file: std::fs::File,
}

impl PathFileLock {
    /// The one lock folder every namespace's locks under `dir_name` are kept in.
    pub(crate) fn lock_dir(dir_name: &str) -> PathBuf {
        #[cfg(unix)]
        {
            let tmp = std::fs::canonicalize("/tmp").unwrap_or_else(|_| PathBuf::from("/tmp"));
            tmp.join(format!("{dir_name}-{}", crate::os::euid()))
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join(dir_name)
        }
    }

    /// `target_path` with every link and `.` resolved, whether or not it exists yet: its deepest ancestor that
    /// exists, canonicalized (which resolves any `..` within it), and the components below it appended in order with
    /// `.` dropped.
    ///
    /// # Errors
    ///
    /// A `..` below the deepest existing ancestor is refused (`InvalidInput`): what it climbs out of doesn't exist,
    /// so whether it would cross a link can't be known, and two spellings of one file could take two locks.
    fn canonical_lock_key(target_path: &Path) -> std::io::Result<PathBuf> {
        use std::path::Component;

        fn unresolved(key: &mut PathBuf, suffix: &[Component<'_>]) -> std::io::Result<()> {
            for component in suffix {
                match component {
                    Component::CurDir => {}
                    Component::ParentDir => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "lock target contains an unresolved '..' component",
                        ));
                    }
                    other => key.push(other.as_os_str()),
                }
            }
            Ok(())
        }

        let absolute = if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_or_else(|_| target_path.to_path_buf(), |cwd| cwd.join(target_path))
        };
        let components: Vec<Component<'_>> = absolute.components().collect();
        for existing in (1..=components.len()).rev() {
            let ancestor: PathBuf = components[..existing].iter().collect();
            if let Ok(mut key) = std::fs::canonicalize(&ancestor) {
                unresolved(&mut key, &components[existing..])?;
                return Ok(key);
            }
        }
        // Nothing of it exists, not even its root: the components alone, held to the same rule.
        let mut key = PathBuf::new();
        unresolved(&mut key, &components)?;
        Ok(key)
    }

    /// The lock file's name for `target_path` within `namespace`: `<64 hex digits>.lock`.
    ///
    /// # Errors
    ///
    /// The target's lock key can't be made ([`PathFileLock::canonical_lock_key`]).
    pub(crate) fn lock_name(namespace: &str, target_path: &Path) -> std::io::Result<String> {
        use sha2::{Digest, Sha256};

        let key = Self::canonical_lock_key(target_path)?;
        let mut hasher = Sha256::new();
        hasher.update(format!("{namespace}\0").as_bytes());
        hasher.update(key.as_os_str().as_encoded_bytes());
        let digest = hasher.finalize();
        let mut name = String::with_capacity(digest.len() * 2 + 5);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(name, "{byte:02x}");
        }
        name.push_str(".lock");
        Ok(name)
    }

    /// Wait for and take the lock on `target_path` that `config` names, held until the value is dropped.
    ///
    /// # Errors
    ///
    /// The lock folder or file isn't private to this process's user, `target_path` has a `..` below its deepest
    /// existing ancestor (`InvalidInput`), or the lock can't be made or taken.
    pub fn acquire(config: &LockConfig, target_path: &Path) -> std::io::Result<Self> {
        Self::acquire_in_dir(
            &Self::lock_dir(config.dir_name),
            config.namespace,
            target_path,
        )
    }

    /// [`PathFileLock::acquire`], with its lock file in `dir`, made at mode `0700` when it's missing.
    ///
    /// # Errors
    ///
    /// As [`PathFileLock::acquire`].
    #[cfg(unix)]
    pub fn acquire_in_dir(
        dir: &Path,
        namespace: &str,
        target_path: &Path,
    ) -> std::io::Result<Self> {
        use rustix::fs::{Mode, OFlags, openat};
        use std::io;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};

        let euid = crate::os::euid();
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let dir_file = std::fs::File::from(toshi_dirfd::open_nofollow(dir)?);
        let held = dir_file.metadata()?;
        if !held.is_dir() || held.uid() != euid || held.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lock directory is not private (mode 0700, owned by current user)",
            ));
        }
        let name = Self::lock_name(namespace, target_path)?;
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let lock_file = std::fs::File::from(openat(
            &dir_file,
            name.as_str(),
            flags,
            Mode::RUSR | Mode::WUSR,
        )?);
        let held = lock_file.metadata()?;
        if !held.is_file() || held.uid() != euid || held.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "lock file is not private (mode 0600, owned by current user)",
            ));
        }
        lock_file.lock()?;
        Ok(Self { file: lock_file })
    }

    /// [`PathFileLock::acquire`], with its lock file in `dir`, made when it's missing.
    ///
    /// # Errors
    ///
    /// As [`PathFileLock::acquire`].
    #[cfg(not(unix))]
    pub fn acquire_in_dir(
        dir: &Path,
        namespace: &str,
        target_path: &Path,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(Self::lock_name(namespace, target_path)?))?;
        file.lock()?;
        Ok(Self { file })
    }
}

impl Drop for PathFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
