//! A home's seal: a 32-byte secret that seals data keys and vault records. It is not the node key: it is a secret of
//! its own at `<home>/seal.key`, made the way [`node_key_file`] makes one, at mode `0600`, published once and never
//! rewritten, so every process under one home opens what another sealed.
//!
//! A new home keeps its seal in the OS keychain when it's given one ([`SealKey::load_or_create`]), as an item
//! of its own, `keychain:<service>/seal-<32 hex digits>`, so two homes never share one. `<home>/seal.ref`
//! records where: that item's reference, or `seal.key` for the `0600` file, which is where a home with no keychain,
//! or one that doesn't answer, keeps it. The record is published once, the way `node.key` is, before any record is
//! sealed, so every process under one home finds the same seal, and a process that made an item and lost the race to
//! record it deletes its item. A home from before the record keeps its `seal.key`, which is never moved or
//! rewritten. A home whose record names an item that's gone, or a keychain that doesn't answer, is refused: a new
//! seal in its place would leave every record sealed under the old one unopened.
//!
//! A sealed key is a version byte, a fresh random 24-byte nonce and the key under XChaCha20-Poly1305. The associated
//! data names the interface the key was sealed for, so a key sealed for `store@1` opens only for `store@1`, and an
//! altered one, one made under another home's secret or one of another version opens nothing.
//!
//! The file names, the keychain service and the associated data's domain are a [`SealConfig`]'s; those above are the
//! defaults.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::config::SealConfig;
use crate::keychain::{Item, Keychain, KeychainError};
use crate::node_key_file::{
    self, KeyFileError, NODE_KEY_SEED_LEN, Seed, load_or_create, publish_once,
};
use crate::sealed;

/// The most a seal's record may hold.
const LONGEST_RECORD: u64 = 1024;

/// Why a seal kept in a keychain item couldn't be read or made. None of these holds the seal.
#[derive(Debug)]
pub enum SealKeychain {
    /// The home keeps its seal in the keychain, and this process was given none.
    NotGiven,
    /// The keychain holds no such item.
    Gone,
    /// The item holds this many bytes, not a seal's 32.
    Length(usize),
    /// The keychain couldn't be read or written.
    Failed(KeychainError),
}

impl fmt::Display for SealKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealKeychain::NotGiven => write!(
                f,
                "this home keeps its seal in the OS keychain, and this process has no keychain"
            ),
            SealKeychain::Gone => write!(
                f,
                "the keychain holds no such item; no new seal is made in its place, since no record sealed under the old one would open"
            ),
            SealKeychain::Length(found) => write!(
                f,
                "the item is {found} bytes, not {NODE_KEY_SEED_LEN}; it is left as it is"
            ),
            SealKeychain::Failed(error) => error.fmt(f),
        }
    }
}

/// Where a home keeps its seal.
enum Kept {
    Keychain(Item),
    File,
}

impl Kept {
    fn line(&self, config: &SealConfig) -> String {
        match self {
            Kept::Keychain(item) => format!("{item}\n"),
            Kept::File => format!("{}\n", config.key_file),
        }
    }
}

/// The seal of the node at `home`: from where its record says, or from `seal.key` in a home from before the record,
/// or made, in `keychain` first and in `seal.key` when there's none or it doesn't answer, and recorded.
pub(crate) fn load_or_create_seal(
    home: &Path,
    keychain: Option<&dyn Keychain>,
    config: &SealConfig,
) -> Result<Seed, KeyFileError> {
    if let Some(kept) = recorded(home, config)? {
        return follow(home, kept, keychain, config);
    }
    match node_key_file::read(&home.join(config.key_file)) {
        Ok(seed) => return Ok(seed),
        Err(KeyFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let made = match keychain {
        Some(keychain) => made_in(keychain, config)?,
        None => None,
    };
    let kept = made
        .as_ref()
        .map_or(Kept::File, |(item, _)| Kept::Keychain(item.clone()));
    let published = publish_once(home, config.ref_file, kept.line(config).as_bytes());
    match (published, made, keychain) {
        (Ok(true), Some((_, secret)), _) => Ok(secret),
        (Ok(true), None, _) => load_or_create(home, config.key_file),
        (outcome, made, keychain) => {
            // Another process recorded first, or the record couldn't be written: the item this one made goes.
            if let (Some((item, _)), Some(keychain)) = (made, keychain) {
                let _ = keychain.delete(&item);
            }
            outcome?;
            let kept = recorded(home, config)?
                .ok_or_else(|| unread_record(home.join(config.ref_file), config))?;
            follow(home, kept, keychain, config)
        }
    }
}

/// A seal this process made, and the keychain item it keeps it in.
type Made = (Item, Seed);

/// A new seal, kept in an item of its own in `keychain`, or `None` when the keychain doesn't answer.
fn made_in(keychain: &dyn Keychain, config: &SealConfig) -> Result<Option<Made>, KeyFileError> {
    let mut name = [0u8; 16];
    getrandom::fill(&mut name).map_err(|_| KeyFileError::Random)?;
    let account: String = std::iter::once(config.account_prefix.to_owned())
        .chain(name.iter().map(|byte| format!("{byte:02x}")))
        .collect();
    let item = Item::new(config.service, &account).map_err(KeyFileError::Name)?;
    let mut secret = Zeroizing::new([0u8; NODE_KEY_SEED_LEN]);
    getrandom::fill(secret.as_mut_slice()).map_err(|_| KeyFileError::Random)?;
    match keychain.put(&item, secret.as_slice()) {
        Ok(()) => Ok(Some((item, secret))),
        Err(KeychainError::Unavailable) => Ok(None),
        Err(error) => Err(KeyFileError::Keychain {
            item,
            why: SealKeychain::Failed(error),
        }),
    }
}

/// The seal where `kept` says.
fn follow(
    home: &Path,
    kept: Kept,
    keychain: Option<&dyn Keychain>,
    config: &SealConfig,
) -> Result<Seed, KeyFileError> {
    let item = match kept {
        Kept::File => return load_or_create(home, config.key_file),
        Kept::Keychain(item) => item,
    };
    let Some(keychain) = keychain else {
        return Err(KeyFileError::Keychain {
            item,
            why: SealKeychain::NotGiven,
        });
    };
    let bytes = match keychain.get(&item) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(KeyFileError::Keychain {
                item,
                why: SealKeychain::Gone,
            });
        }
        Err(error) => {
            return Err(KeyFileError::Keychain {
                item,
                why: SealKeychain::Failed(error),
            });
        }
    };
    if bytes.len() != NODE_KEY_SEED_LEN {
        return Err(KeyFileError::Keychain {
            item,
            why: SealKeychain::Length(bytes.len()),
        });
    }
    let mut seed = Zeroizing::new([0u8; NODE_KEY_SEED_LEN]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

/// The seal's record at `path` holds neither an item's reference nor the seal's file name.
fn unread_record(path: PathBuf, config: &SealConfig) -> KeyFileError {
    KeyFileError::Record {
        path,
        key_file: config.key_file,
    }
}

/// Where the record in `home` says the seal is kept, or `None` when there's no record.
fn recorded(home: &Path, config: &SealConfig) -> Result<Option<Kept>, KeyFileError> {
    let path = home.join(config.ref_file);
    let mut file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(KeyFileError::Io { path, source }),
    };
    let mut bytes = Vec::new();
    (&mut file)
        .take(LONGEST_RECORD + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| KeyFileError::Io {
            path: path.clone(),
            source,
        })?;
    let line = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'));
    match line {
        Some(line) if line == config.key_file => Ok(Some(Kept::File)),
        Some(reference) => Item::from_ref(reference)
            .map(|item| Some(Kept::Keychain(item)))
            .map_err(|_| unread_record(path, config)),
        None => Err(unread_record(path, config)),
    }
}

/// A home's seal, read from or made in it.
pub struct SealKey {
    secret: Seed,
    domain: &'static [u8],
}

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealKey(..)")
    }
}

/// Why a key could not be sealed.
#[derive(Debug, PartialEq, Eq)]
pub enum SealError {
    /// The operating system's random source failed, so no nonce could be made.
    Random,
    /// The cipher refused the key.
    Cipher,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Random => write!(f, "the operating system's random source failed"),
            SealError::Cipher => write!(f, "the cipher refused the key"),
        }
    }
}

impl std::error::Error for SealError {}

impl SealKey {
    /// The seal of `home`: where its record (`seal.ref`) says it's kept, or the one `seal.key` holds in a home from
    /// before that record. A new home's is made in `keychain` first, and in `seal.key` when there's none or it doesn't
    /// answer (the module's docs). With no keychain, a home that keeps its seal in one is refused.
    ///
    /// # Errors
    ///
    /// The seal can't be read or made ([`KeyFileError`]). None is made in the place of one that's recorded.
    pub fn load_or_create(
        home: &Path,
        keychain: Option<&dyn Keychain>,
        config: &SealConfig,
    ) -> Result<SealKey, KeyFileError> {
        load_or_create_seal(home, keychain, config).map(|secret| SealKey {
            secret,
            domain: config.domain,
        })
    }

    /// A seal over `secret`, for a caller that keeps it elsewhere. `domain` is a [`SealConfig::domain`].
    pub fn from_secret(secret: &[u8; NODE_KEY_SEED_LEN], domain: &'static [u8]) -> SealKey {
        SealKey {
            secret: Zeroizing::new(*secret),
            domain,
        }
    }

    /// `key` sealed for `interface`.
    ///
    /// # Errors
    ///
    /// The random source or the cipher failed ([`SealError`]).
    pub fn seal(&self, interface: &str, key: &[u8]) -> Result<Vec<u8>, SealError> {
        sealed::seal(&self.secret, &self.associated(interface), key)
    }

    /// The key `sealed` holds, or `None` when it was sealed for another interface, under another seal or in
    /// another format, or was altered.
    pub fn open(&self, interface: &str, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        sealed::open(&self.secret, &self.associated(interface), sealed)
    }

    /// The associated data a key sealed for `interface` carries.
    fn associated(&self, interface: &str) -> Vec<u8> {
        [self.domain, interface.as_bytes()].concat()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::config::VaultConfig;
    use crate::node_key_file::NODE_KEY_FILE;
    use crate::sealed::NONCE_LEN;
    use crate::test_support::ScratchDir;
    use crate::vault_file::VaultFile;

    const CONFIG: SealConfig = SealConfig {
        service: "acme-app",
        domain: b"acme.app.seal/v1\0",
        ..SealConfig::DEFAULT
    };
    const SEAL_KEY_FILE: &str = CONFIG.key_file;
    const SEAL_REF_FILE: &str = CONFIG.ref_file;

    fn load(home: &Path) -> Result<SealKey, KeyFileError> {
        SealKey::load_or_create(home, None, &CONFIG)
    }

    fn load_with(home: &Path, keychain: Option<&dyn Keychain>) -> Result<SealKey, KeyFileError> {
        SealKey::load_or_create(home, keychain, &CONFIG)
    }

    fn from_secret(secret: &[u8; NODE_KEY_SEED_LEN]) -> SealKey {
        SealKey::from_secret(secret, CONFIG.domain)
    }

    #[test]
    fn a_key_sealed_in_one_home_opens_after_a_restart_and_the_seal_is_not_the_node_key() {
        let dir = ScratchDir::new("seal-key-restart");
        let home = dir.path().join("home");
        let sealed = load(&home)
            .expect("a first start makes the seal")
            .seal("store@1", b"data-key")
            .expect("a seal");
        assert!(
            !sealed.windows(8).any(|w| w == b"data-key"),
            "the sealed key doesn't hold the key in the clear"
        );

        let file = home.join(SEAL_KEY_FILE);
        let bytes = fs::read(&file).expect("the seal file");
        assert_eq!(bytes.len(), NODE_KEY_SEED_LEN, "the file is one secret");
        assert_eq!(
            fs::metadata(&file)
                .expect("the seal file's mode")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let reopened = load(&home).expect("a second start reads the seal");
        assert_eq!(
            reopened
                .open("store@1", &sealed)
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"data-key"[..])
        );
        assert_eq!(
            fs::read(&file).expect("the seal file"),
            bytes,
            "an existing seal is never rewritten"
        );

        load_or_create(&home, NODE_KEY_FILE).expect("the node key");
        assert!(
            home.join(NODE_KEY_FILE).exists(),
            "the node key has a file of its own"
        );
        assert_ne!(
            fs::read(home.join(NODE_KEY_FILE)).expect("the node key's file"),
            bytes,
            "the seal is not the link key"
        );
    }

    #[test]
    fn a_sealed_key_opens_for_no_other_interface_seal_or_alteration() {
        let seal = from_secret(&[7u8; NODE_KEY_SEED_LEN]);
        let sealed = seal.seal("store@1", b"data-key").expect("a seal");
        assert!(
            seal.open("store@1", &sealed).is_some(),
            "the twin: the same interface and seal open it"
        );

        assert!(
            seal.open("index@1", &sealed).is_none(),
            "another interface opens nothing"
        );
        assert!(
            from_secret(&[8u8; NODE_KEY_SEED_LEN])
                .open("store@1", &sealed)
                .is_none(),
            "another home's seal opens nothing"
        );
        for at in [0, 1, sealed.len() - 1] {
            let mut altered = sealed.clone();
            altered[at] ^= 1;
            assert!(
                seal.open("store@1", &altered).is_none(),
                "a sealed key altered at byte {at} opens nothing"
            );
        }
        assert!(
            seal.open("store@1", &sealed[..NONCE_LEN]).is_none(),
            "a cut sealed key opens nothing"
        );
        assert!(
            seal.open("store@1", &[]).is_none(),
            "an empty one opens nothing"
        );
        assert_ne!(
            seal.seal("store@1", b"data-key").expect("a seal"),
            sealed,
            "each seal takes a fresh nonce"
        );
    }
    /// A keychain that answers and refuses every item, as one that's locked does.
    struct Refusing;

    impl Keychain for Refusing {
        fn get(&self, _item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
            Err(KeychainError::Refused)
        }

        fn put(&self, _item: &Item, _secret: &[u8]) -> Result<(), KeychainError> {
            Err(KeychainError::Refused)
        }

        fn delete(&self, _item: &Item) -> Result<(), KeychainError> {
            Err(KeychainError::Refused)
        }
    }

    fn record(home: &Path) -> String {
        fs::read_to_string(home.join(SEAL_REF_FILE)).expect("the seal's record")
    }

    /// A new home given a keychain keeps its seal in an item of its own there, records which, and makes no
    /// `seal.key`; a restart finds the same seal, and a start with no keychain is refused rather than make another.
    #[test]
    fn a_new_home_keeps_its_seal_in_the_keychain_and_a_start_without_one_is_refused() {
        let dir = ScratchDir::new("seal-key-keychain");
        let home = dir.path().join("home");
        let keychain = crate::MemoryKeychain::new();
        let sealed = load_with(&home, Some(&keychain))
            .expect("a seal")
            .seal("store@1", b"data-key")
            .expect("sealed");
        let items = keychain.items();
        assert_eq!(items.len(), 1, "one item");
        assert_eq!(items[0].service(), CONFIG.service);
        assert!(
            items[0].account().starts_with("seal-") && items[0].account().len() == 5 + 32,
            "{:?}",
            items[0]
        );
        assert_eq!(
            record(&home),
            format!("{}\n", items[0]),
            "the record names the item"
        );
        assert!(!home.join(SEAL_KEY_FILE).exists(), "no seal file");

        let reopened = load_with(&home, Some(&keychain)).expect("a restart");
        assert_eq!(
            reopened
                .open("store@1", &sealed)
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"data-key"[..])
        );
        assert_eq!(keychain.items(), items, "a restart makes no item");

        let refusal = load(&home).expect_err("no keychain").to_string();
        assert!(
            refusal.contains(&items[0].to_string()) && refusal.contains("no keychain"),
            "{refusal}"
        );
        assert!(
            !home.join(SEAL_KEY_FILE).exists(),
            "and no seal file is made in its place"
        );

        let other = ScratchDir::new("seal-key-keychain-other");
        load_with(&other.path().join("home"), Some(&keychain)).expect("another home's seal");
        assert_eq!(
            keychain.items().len(),
            2,
            "another home keeps an item of its own"
        );
    }

    /// A home from before the record keeps its `seal.key`, keychain or not, and gets no item or record; one with no
    /// keychain answering keeps `seal.key` and records that, and a keychain given later doesn't move it.
    #[test]
    fn a_seal_file_stays_where_it_is_and_a_home_with_no_keychain_answering_gets_one() {
        let dir = ScratchDir::new("seal-key-file");
        let old = dir.path().join("old");
        let sealed = load(&old)
            .expect("a seal")
            .seal("store@1", b"data-key")
            .expect("sealed");
        fs::remove_file(old.join(SEAL_REF_FILE)).expect("a home from before the record has none");
        let keychain = crate::MemoryKeychain::new();
        let reopened = load_with(&old, Some(&keychain)).expect("the file's seal");
        assert_eq!(
            reopened
                .open("store@1", &sealed)
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"data-key"[..])
        );
        assert!(
            keychain.items().is_empty() && !old.join(SEAL_REF_FILE).exists(),
            "nothing moves"
        );

        let headless = dir.path().join("headless");
        let sealed = load_with(&headless, Some(&crate::NoKeychain))
            .expect("a seal")
            .seal("store@1", b"k")
            .expect("sealed");
        assert_eq!(record(&headless), "seal.key\n");
        assert_eq!(
            fs::metadata(headless.join(SEAL_KEY_FILE))
                .expect("the seal file")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let later = load_with(&headless, Some(&keychain)).expect("the file's seal");
        assert_eq!(
            later.open("store@1", &sealed).as_deref().map(Vec::as_slice),
            Some(&b"k"[..])
        );
        assert!(
            keychain.items().is_empty(),
            "a keychain given later doesn't move it"
        );
    }

    /// A seal item that's gone, holds no seal, or a keychain that refuses or no longer answers, refuses the
    /// start, makes no seal in its place and repeats no secret; a record this build can't read is left as it is.
    /// Twin: the item there, above.
    #[test]
    fn a_seal_item_that_cannot_be_read_refuses_the_start_and_makes_no_other() {
        let dir = ScratchDir::new("seal-key-gone");
        let home = dir.path().join("home");
        let keychain = crate::MemoryKeychain::new();
        load_with(&home, Some(&keychain)).expect("a seal");
        let item = keychain.items().remove(0);
        let before = record(&home);

        keychain.put(&item, b"short").expect("a wrong length");
        let said = load_with(&home, Some(&keychain))
            .expect_err("not a seal")
            .to_string();
        assert!(
            said.contains("5 bytes") && !said.contains("short"),
            "{said}"
        );
        for (keychain, why) in [
            (&Refusing as &dyn Keychain, "refused"),
            (&crate::NoKeychain, "no OS keychain"),
        ] {
            let said = load_with(&home, Some(keychain))
                .expect_err("no seal")
                .to_string();
            assert!(said.contains(why), "{said}");
        }
        keychain.delete(&item).expect("gone");
        let said = VaultFile::open(
            &home,
            Some(&keychain),
            &VaultConfig {
                seal: CONFIG,
                ..VaultConfig::DEFAULT
            },
        )
        .expect_err("gone")
        .to_string();
        assert!(said.contains("no such item"), "{said}");
        assert!(
            keychain.items().is_empty() && !home.join(SEAL_KEY_FILE).exists(),
            "no seal is made in its place"
        );
        assert_eq!(record(&home), before, "the record is left");

        let refused = dir.path().join("refused");
        let said = load_with(&refused, Some(&Refusing))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("refused"), "{said}");
        assert!(
            !refused.join(SEAL_REF_FILE).exists() && !refused.join(SEAL_KEY_FILE).exists(),
            "nothing is recorded"
        );

        for text in [
            "",
            "seal.key",
            "keychain:acme-app\n",
            "env:SEAL\n",
            "seal.key\nmore\n",
        ] {
            let bad = dir.path().join("bad");
            fs::create_dir_all(&bad).expect("the home");
            fs::write(bad.join(SEAL_REF_FILE), text).expect("a record");
            let said = load_with(&bad, Some(&keychain))
                .expect_err("an unread record")
                .to_string();
            assert!(said.contains("names neither"), "{text:?}: {said}");
            assert_eq!(
                fs::read_to_string(bad.join(SEAL_REF_FILE)).expect("left"),
                text
            );
            assert!(
                !bad.join(SEAL_KEY_FILE).exists() && keychain.items().is_empty(),
                "{text:?}"
            );
            fs::remove_dir_all(&bad).expect("next case");
        }
    }

    /// Starts racing on a new home, some with the keychain and some without, end with one seal: every start that
    /// gets one gets the same, and the items losers made are deleted.
    #[test]
    fn starts_racing_on_a_new_home_agree_on_one_seal() {
        for round in 0..8 {
            let dir = ScratchDir::new("seal-key-race");
            let home = dir.path().join("home");
            let keychain = std::sync::Arc::new(crate::MemoryKeychain::new());
            let starts: Vec<_> = (0..8)
                .map(|n| {
                    let (home, keychain) = (home.clone(), keychain.clone());
                    std::thread::spawn(move || {
                        let given = (n % 4 != 0).then_some(&*keychain as &dyn Keychain);
                        load_with(&home, given)
                            .ok()
                            .map(|seal| seal.seal("store@1", b"data-key").expect("sealed"))
                    })
                })
                .collect();
            let sealed: Vec<Vec<u8>> = starts
                .into_iter()
                .filter_map(|start| start.join().expect("a start"))
                .collect();
            assert!(!sealed.is_empty(), "round {round}: some start gets a seal");
            let seal = load_with(&home, Some(&*keychain)).expect("the home's seal");
            for one in &sealed {
                assert!(
                    seal.open("store@1", one).is_some(),
                    "round {round}: every start sealed with the same seal"
                );
            }
            let items = keychain.items().len();
            let file = home.join(SEAL_KEY_FILE).exists();
            assert!(
                items + usize::from(file) == 1,
                "round {round}: one seal, {items} items and a file: {file}"
            );
        }
    }
}
