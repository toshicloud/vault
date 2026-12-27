//! A node's key at rest: `<home>/node.key` is a 32-byte seed, such as an Ed25519 signing key's, created on first use
//! with mode `0600`. Every process under one home is the same node, so each reads this file and none rewrites it: a
//! peer pins the public key, and a key that changed under it would silently unpin the node. This module keeps the seed
//! only; what key it gives is the caller's.
//!
//! A new seed is written to a file of the starter's own, at mode `0600` and synced, and only then published as
//! `node.key` by a hard link, which cannot replace a file already there. So of two processes starting at once one
//! publishes and the other reads the key it finds, and neither can see a key before all 32 bytes are on disk. A
//! file of another length is refused rather than replaced for the same reason: a short or unreadable key is an
//! operator's file to look at, not a new identity.
//!
//! [`rotate`] is the one rewrite: it replaces the seed with a new one, published
//! over the old name by a rename, so a reader finds the old key or the new one and never part of either. Every
//! peer that pinned the old key pairs again.

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use crate::config::DomainError;
use crate::keychain::{Item, RefError};
use crate::os;
use crate::seal_key::SealKeychain;

/// The usual name of the key file inside the node's home.
pub const NODE_KEY_FILE: &str = "node.key";

/// The length of a node key's seed, and of a seal, in bytes.
pub const NODE_KEY_SEED_LEN: usize = 32;

/// A 32-byte secret, zeroed when it's dropped.
pub(crate) type Seed = Zeroizing<[u8; NODE_KEY_SEED_LEN]>;

/// Why the node key or the seal at rest could not be read or made. None of these holds the secret.
#[derive(Debug)]
pub enum KeyFileError {
    /// The file, or the home around it, could not be read or written.
    Io {
        /// The file the failure is about, or the home when the folder could not be made.
        path: PathBuf,
        /// Why the read or write failed.
        source: io::Error,
    },
    /// The file is not a 32-byte seed, so it is not the key this node was known by.
    Length {
        /// The file that is not a seed.
        path: PathBuf,
        /// The bytes read, up to one past a seed.
        found: usize,
    },
    /// The operating system's random source failed, so no seed could be made.
    Random,
    /// The home keeps its seal in a keychain item, which couldn't be read or made.
    Keychain {
        /// The item the seal is kept in.
        item: Item,
        /// Why it couldn't be read or made.
        why: SealKeychain,
    },
    /// The configured keychain service and account prefix name no valid item, so no seal was made.
    Name(RefError),
    /// The configured seal domain is refused, so no seal was read or made.
    Domain(DomainError),
    /// The home's record of where its seal is kept names neither a keychain item nor the seal's file. It is left as
    /// it is, and no seal is made in its place.
    Record {
        /// The record's file.
        path: PathBuf,
        /// The seal's file name the record could have held.
        key_file: &'static str,
    },
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFileError::Io { path, source } => {
                write!(f, "the node key at {}: {source}", path.display())
            }
            KeyFileError::Length { path, found } => {
                write!(
                    f,
                    "the node key at {} is {found} bytes, not {NODE_KEY_SEED_LEN}; it is left as it is",
                    path.display()
                )
            }
            KeyFileError::Random => write!(f, "the operating system's random source failed"),
            KeyFileError::Keychain { item, why } => write!(f, "the seal in {item}: {why}"),
            KeyFileError::Name(why) => write!(f, "the seal's configured keychain item {why}"),
            KeyFileError::Domain(why) => write!(f, "the seal's configuration: {why}"),
            KeyFileError::Record { path, key_file } => write!(
                f,
                "the seal's record at {} names neither a keychain:<service>/<account> item nor {key_file}; it is left as it is",
                path.display()
            ),
        }
    }
}

impl std::error::Error for KeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KeyFileError::Io { source, .. } => Some(source),
            KeyFileError::Keychain {
                why: SealKeychain::Failed(error),
                ..
            } => Some(error),
            KeyFileError::Name(why) => Some(why),
            KeyFileError::Domain(why) => Some(why),
            KeyFileError::Length { .. }
            | KeyFileError::Random
            | KeyFileError::Keychain { .. }
            | KeyFileError::Record { .. } => None,
        }
    }
}

/// The 32-byte seed `home/<name>` holds ([`NODE_KEY_FILE`] for a node key), made there when the file is not: at mode
/// `0600`, published once and never rewritten, so every process under one home reads the same one.
///
/// The folder is made first when it is not there, so a first start under a new home needs nothing else.
///
/// # Errors
///
/// The file is not 32 bytes, which leaves it as it is, or it can't be read or made ([`KeyFileError`]).
pub fn load_or_create(
    home: &Path,
    name: &str,
) -> Result<Zeroizing<[u8; NODE_KEY_SEED_LEN]>, KeyFileError> {
    let path = home.join(name);
    match read(&path) {
        Ok(seed) => Ok(seed),
        Err(error) if io_kind(&error) == Some(io::ErrorKind::NotFound) => {
            match create(home, name, &path)? {
                Some(seed) => Ok(seed),
                // Another process published first: its secret is this node's.
                None => read(&path),
            }
        }
        Err(error) => Err(error),
    }
}

/// Replace the seed `home/<name>` holds with a fresh one, and return the new seed.
///
/// The new seed is written and synced to a file of this call's own at mode `0600`, then renamed over
/// the old name, and the home's entry is synced, so a crash leaves the old key or the new one whole. A key file
/// that is not a seed is refused and left as it is, as [`load_or_create`] leaves it; a home with no key yet gets
/// its first one.
///
/// # Errors
///
/// The file is not 32 bytes, or it can't be read or replaced ([`KeyFileError`]).
pub fn rotate(home: &Path, name: &str) -> Result<Zeroizing<[u8; NODE_KEY_SEED_LEN]>, KeyFileError> {
    let path = home.join(name);
    match read(&path) {
        Ok(_) => {}
        Err(error) if io_kind(&error) == Some(io::ErrorKind::NotFound) => {
            load_or_create(home, name)?;
        }
        Err(error) => return Err(error),
    }
    let mut seed = Zeroizing::new([0u8; NODE_KEY_SEED_LEN]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| KeyFileError::Random)?;
    let temporary = temporary_file(home, name, seed.as_slice())?;
    if let Err(source) = fs::rename(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(KeyFileError::Io { path, source });
    }
    // The rename is the rotation: synced, so a power cut can't bring the old key back after peers heard of the
    // new one.
    os::sync_dir(home).map_err(|source| KeyFileError::Io {
        path: home.to_path_buf(),
        source,
    })?;
    Ok(seed)
}

/// The seed `path` holds.
pub(crate) fn read(path: &Path) -> Result<Seed, KeyFileError> {
    let failed = |source| KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = fs::File::open(path).map_err(failed)?;
    // A seed and one byte more, so a file longer than a seed is a length and not silently a key.
    let mut bytes = Zeroizing::new(Vec::with_capacity(NODE_KEY_SEED_LEN + 1));
    (&mut file)
        .take(NODE_KEY_SEED_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() != NODE_KEY_SEED_LEN {
        return Err(KeyFileError::Length {
            path: path.to_path_buf(),
            found: bytes.len(),
        });
    }
    let mut seed = Zeroizing::new([0u8; NODE_KEY_SEED_LEN]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

/// A fresh seed published at `path`, or `None` when another process published one first.
///
/// The seed goes to a temporary file of this start's own first, and the key's name is made only once all 32
/// bytes are written and synced, so a concurrent start or a crash finds either no key or the whole one.
fn create(home: &Path, name: &str, path: &Path) -> Result<Option<Seed>, KeyFileError> {
    debug_assert_eq!(path, home.join(name));
    let mut seed = Zeroizing::new([0u8; NODE_KEY_SEED_LEN]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| KeyFileError::Random)?;
    Ok(publish_once(home, name, seed.as_slice())?.then_some(seed))
}

/// `bytes` published as `home/<name>`, once: `true` when this call published them, `false` when the name was
/// already taken, which this call leaves as it is. The home folder is made when it is missing, with mode `0700`.
///
/// The bytes go to a temporary file of this call's own at mode `0600` first, synced, and the name is made by a hard
/// link, which can't replace a file already there, so of two calls at once one publishes and a reader finds either
/// no file or the whole one.
pub(crate) fn publish_once(home: &Path, name: &str, bytes: &[u8]) -> Result<bool, KeyFileError> {
    let mut home_builder = DirBuilder::new();
    home_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        home_builder.mode(0o700);
    }
    // A home that is already there keeps the mode it has: this only decides the one this call makes.
    home_builder
        .create(home)
        .map_err(|source| KeyFileError::Io {
            path: home.to_path_buf(),
            source,
        })?;

    let path = home.join(name);
    let temporary = temporary_file(home, name, bytes)?;
    let published = match fs::hard_link(&temporary, &path) {
        Ok(()) => Ok(true),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(source) => Err(KeyFileError::Io { path, source }),
    };
    let _ = fs::remove_file(&temporary);
    published
}

/// `bytes` at `path`, a file this start makes for itself: new, and private from its first byte.
fn write(path: &Path, bytes: &[u8]) -> Result<(), KeyFileError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The mode holds from the file's first byte: the key is a secret before any peer hears the node id.
        options.mode(0o600);
    }
    let failed = |source| KeyFileError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = options.open(path).map_err(failed)?;
    // Synced before the name is published, so nothing but a complete key is ever visible under `node.key`. The
    // home folder's own entry is not synced: a key a power cut loses is one no peer has pinned yet.
    //
    // A write that fails part way leaves seed bytes in a file of this start's own, so the file goes before the
    // failure is reported: nothing is published and no partial key stays behind to be found.
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(KeyFileError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// A file in the home holding the seed under a name of this start's own, written and synced. A name a process that
/// is gone left behind is skipped rather than written over.
fn temporary_file(home: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, KeyFileError> {
    for _ in 0..16 {
        let path = home.join(temporary_name(name));
        match write(&path, bytes) {
            Ok(()) => return Ok(path),
            Err(error) => {
                let exists = matches!(&error, KeyFileError::Io { source, .. }
                    if source.kind() == io::ErrorKind::AlreadyExists);
                if !exists {
                    return Err(error);
                }
            }
        }
    }
    Err(KeyFileError::Io {
        path: home.to_path_buf(),
        source: io::Error::from(io::ErrorKind::AlreadyExists),
    })
}

/// A temporary file's name in the home, for the key file `name`: that name, this process's id and a counter the
/// process keeps, so no two starts in one process and no two processes take the same one. The seed never enters the name: it is visible in the home folder, in a file a crash leaves and in an error message, and key material must stay out of all three.
fn temporary_name(name: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let count = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{name}.{}.{count}.tmp", std::process::id())
}

fn io_kind(error: &KeyFileError) -> Option<io::ErrorKind> {
    match error {
        KeyFileError::Io { source, .. } => Some(source.kind()),
        _ => None,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::test_support::ScratchDir;

    fn load_or_create(home: &Path) -> Result<Seed, KeyFileError> {
        super::load_or_create(home, NODE_KEY_FILE)
    }

    fn rotate(home: &Path) -> Result<Seed, KeyFileError> {
        super::rotate(home, NODE_KEY_FILE)
    }

    #[test]
    fn a_first_start_writes_a_private_seed_and_the_next_start_reads_it() {
        let dir = ScratchDir::new("node-key-first-start");
        let home = dir.path().join("home");
        let first = load_or_create(&home).expect("a first start makes the key");

        let file = home.join(NODE_KEY_FILE);
        let bytes = fs::read(&file).expect("the key file");
        assert_eq!(bytes.len(), NODE_KEY_SEED_LEN, "the file is one seed");
        assert_eq!(
            fs::metadata(&file)
                .expect("the key file's mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&home)
                .expect("the home's mode")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let mut seed = [0u8; NODE_KEY_SEED_LEN];
        seed.copy_from_slice(&bytes);
        assert_eq!(*first, seed, "the file is the key just made");

        let second = load_or_create(&home).expect("a second start reads the key");
        assert_eq!(second, first, "the same home is the same node");
        assert_eq!(
            fs::read(&file).expect("the key file"),
            bytes,
            "an existing key is never rewritten"
        );
    }

    #[test]
    fn a_temporary_name_carries_no_seed_bytes_and_no_two_starts_share_one() {
        let first = temporary_name(NODE_KEY_FILE);
        let second = temporary_name(NODE_KEY_FILE);
        assert_ne!(first, second, "each start takes a name of its own");
        let counter = |name: &str| -> Option<u64> {
            name.strip_prefix(&format!("{NODE_KEY_FILE}.{}.", std::process::id()))?
                .strip_suffix(".tmp")?
                .parse()
                .ok()
        };
        assert!(
            counter(&first).is_some(),
            "the name is the key's, this process's id and a counter: {first}"
        );
        assert!(
            counter(&second).is_some(),
            "the name is the key's, this process's id and a counter: {second}"
        );
        // The name is the key's own name, this process's id, a counter and the suffix, and nothing else: no hex
        // run of a seed and no other field fits in it.
        for name in [&first, &second] {
            assert_eq!(
                name.matches('.').count(),
                4,
                "the name has no field but those: {name}"
            );
            assert!(
                name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'),
                "only letters, digits and dots: {name}"
            );
        }
    }

    #[test]
    fn starters_racing_on_an_empty_home_agree_on_one_key() {
        let dir = ScratchDir::new("node-key-first-starts");
        let home = dir.path().join("home");
        let keys: Vec<Seed> = std::thread::scope(|scope| {
            let starters: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| load_or_create(&home).expect("every starter gets a key")))
                .collect();
            starters
                .into_iter()
                .map(|starter| starter.join().expect("a starter"))
                .collect()
        });

        let file = home.join(NODE_KEY_FILE);
        let bytes = fs::read(&file).expect("the key file");
        assert_eq!(bytes.len(), NODE_KEY_SEED_LEN, "the file is one seed");
        let mut seed = [0u8; NODE_KEY_SEED_LEN];
        seed.copy_from_slice(&bytes);
        assert!(
            keys.iter().all(|key| **key == seed),
            "every starter holds the one published key, not one of its own"
        );
        assert_eq!(
            fs::metadata(&file)
                .expect("the key file's mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let leftovers: Vec<_> = fs::read_dir(&home)
            .expect("the home")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no starter leaves its temporary file: {leftovers:?}"
        );
    }

    #[test]
    fn a_seed_of_the_right_length_is_the_key() {
        // The twin of the refusal below: the same file, 32 bytes long, is read and not refused.
        let dir = ScratchDir::new("node-key-right-length");
        fs::create_dir_all(dir.path()).expect("the home");
        let mut seed = [7u8; NODE_KEY_SEED_LEN];
        seed[0] = 1;
        fs::write(dir.path().join(NODE_KEY_FILE), seed).expect("a seed on disk");
        let key = load_or_create(dir.path()).expect("32 bytes is a key");
        assert_eq!(*key, seed);
    }

    #[test]
    fn a_key_file_of_another_length_is_refused_and_left_alone() {
        let dir = ScratchDir::new("node-key-short-key");
        fs::create_dir_all(dir.path()).expect("the home");
        let file = dir.path().join(NODE_KEY_FILE);
        fs::write(&file, [3u8; NODE_KEY_SEED_LEN - 1]).expect("a short file");
        let error = load_or_create(dir.path()).expect_err("31 bytes is not a seed");
        match &error {
            KeyFileError::Length { path, found } => {
                assert_eq!(path, &file);
                assert_eq!(*found, NODE_KEY_SEED_LEN - 1);
            }
            other => panic!("a length error, not {other:?}"),
        }
        assert_eq!(
            fs::read(&file).expect("the file"),
            [3u8; NODE_KEY_SEED_LEN - 1],
            "the file it refuses is left as it is"
        );
    }

    #[test]
    fn a_rotation_publishes_a_new_private_seed_and_the_next_start_reads_it() {
        let dir = ScratchDir::new("node-key-rotate");
        let home = dir.path().join("home");
        let old = load_or_create(&home).expect("the first key");
        let new = rotate(&home).expect("the rotation");
        assert_ne!(new, old, "a rotation makes another key");
        let file = home.join(NODE_KEY_FILE);
        assert_eq!(
            fs::metadata(&file)
                .expect("the key file's mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            load_or_create(&home).expect("a later start"),
            new,
            "the new key is the node's"
        );
        let leftovers = fs::read_dir(&home)
            .expect("the home")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "no temporary file stays behind");
    }

    #[test]
    fn a_rotation_refuses_a_key_file_that_is_no_seed_and_leaves_it() {
        let dir = ScratchDir::new("node-key-rotate-short");
        fs::create_dir_all(dir.path()).expect("the home");
        let file = dir.path().join(NODE_KEY_FILE);
        fs::write(&file, [3u8; NODE_KEY_SEED_LEN - 1]).expect("a short file");
        assert!(
            matches!(rotate(dir.path()), Err(KeyFileError::Length { .. })),
            "an operator's file is not rotated over"
        );
        assert_eq!(
            fs::read(&file).expect("the file"),
            [3u8; NODE_KEY_SEED_LEN - 1]
        );
    }
}
