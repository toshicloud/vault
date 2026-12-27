use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

use super::*;
use crate::config::{LockConfig, SealConfig};
use crate::lock::PathFileLock;
use crate::node_key_file::{KeyFileError, Seed};
use crate::seal_key::{SealKey, SealKeychain};
use crate::test_support::ScratchDir;

const LOCK: LockConfig = LockConfig {
    dir_name: "toshi-keychain-vault-test-locks",
    namespace: "keychain",
};
const SEAL_KEY_FILE: &str = SealConfig::DEFAULT.key_file;
const SEAL_REF_FILE: &str = SealConfig::DEFAULT.ref_file;

fn file_keychain(path: impl Into<std::path::PathBuf>) -> Result<FileKeychain, KeychainError> {
    FileKeychain::new(path, LOCK)
}

fn keychain_lock(path: &std::path::Path) -> std::io::Result<PathFileLock> {
    PathFileLock::acquire(&LOCK, path)
}

fn load_or_create_seal(
    home: &std::path::Path,
    keychain: Option<&dyn Keychain>,
) -> Result<Seed, KeyFileError> {
    crate::seal_key::load_or_create_seal(home, keychain, &SealConfig::DEFAULT)
}

fn load_with(
    home: &std::path::Path,
    keychain: Option<&dyn Keychain>,
) -> Result<SealKey, KeyFileError> {
    SealKey::load_or_create(home, keychain, &SealConfig::DEFAULT)
}

fn item(service: &str, account: &str) -> Item {
    Item::new(service, account).expect("an item")
}

#[test]
fn a_reference_names_one_service_and_one_account() {
    let parsed = Item::from_ref("keychain:acme-app/relay").expect("a reference");
    assert_eq!((parsed.service(), parsed.account()), ("acme-app", "relay"));
    assert_eq!(parsed.to_string(), "keychain:acme-app/relay");
    assert_eq!(
        Item::from_ref("keychain:a b/c.d@e")
            .map(|i| i.to_string())
            .as_deref(),
        Ok("keychain:a b/c.d@e")
    );
}

#[test]
fn a_reference_that_is_not_service_slash_account_is_refused_and_never_repeated() {
    let long = format!("keychain:{}/a", "s".repeat(LONGEST_PART + 1));
    let cases = [
        ("env:RELAY", RefError::NotKeychain),
        ("keychain:", RefError::NoSlash),
        ("keychain:acme-app", RefError::NoSlash),
        ("keychain:/relay", RefError::Empty(Part::Service)),
        ("keychain:acme-app/", RefError::Empty(Part::Account)),
        ("keychain:/", RefError::Empty(Part::Service)),
        ("keychain:a/b/c", RefError::ExtraSlash),
        ("keychain:a//b", RefError::ExtraSlash),
        ("keychain:acme\u{1b}[2J/relay", RefError::Control),
        ("keychain:acme-app/re\nlay", RefError::Control),
        ("keychain:acme\0/relay", RefError::Control),
        (long.as_str(), RefError::TooLong(Part::Service)),
    ];
    for (text, refused) in cases {
        assert_eq!(Item::from_ref(text), Err(refused), "{text:?}");
        let said = refused.to_string();
        assert!(!said.contains("acme") && !said.contains('\u{1b}'), "{said}");
    }
    assert_eq!(
        Item::new("a", &"b".repeat(LONGEST_PART + 1)),
        Err(RefError::TooLong(Part::Account))
    );
    assert!(
        Item::new("a", &"b".repeat(LONGEST_PART)).is_ok(),
        "the longest part is allowed"
    );
}

#[test]
fn a_memory_keychain_keeps_reads_and_deletes_and_never_prints_a_secret() {
    let keychain = MemoryKeychain::new();
    let relay = item("acme-app", "relay");
    assert_eq!(keychain.get(&relay), Ok(None));
    keychain.put(&relay, b"s3cr3t").expect("kept");
    assert_eq!(
        keychain
            .get(&relay)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"s3cr3t"[..])
    );
    let shown = format!("{keychain:?}");
    assert!(
        shown.contains("keychain:acme-app/relay") && !shown.contains("s3cr3t"),
        "{shown}"
    );
    keychain.delete(&relay).expect("deleted");
    keychain
        .delete(&relay)
        .expect("a second delete is no error");
    assert_eq!(keychain.get(&relay), Ok(None));
    assert_eq!(NoKeychain.get(&relay), Err(KeychainError::Unavailable));
    assert_eq!(
        NoKeychain.put(&relay, b"x"),
        Err(KeychainError::Unavailable)
    );
}

#[test]
fn a_keychain_file_keeps_items_at_0600_and_a_missing_one_holds_none() {
    let dir = ScratchDir::new("keychain-round-trip");
    let path = dir.path().join("keychain");
    let keychain = file_keychain(&path).expect("an absolute path");
    let (relay, other) = (item("acme-app", "relay"), item("acme-app", "other"));
    assert_eq!(keychain.get(&relay), Ok(None), "no file, no item");
    keychain
        .delete(&relay)
        .expect("a delete with no file is no error");
    assert!(!path.exists(), "and makes no file");
    keychain.put(&relay, b"relay-s3cr3t").expect("kept");
    keychain
        .put(&other, &[0, 1, 2, 255])
        .expect("bytes are kept as they are");
    assert_eq!(
        std::fs::metadata(&path)
            .expect("the file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let text = std::fs::read_to_string(&path).expect("the file");
    assert!(
        !text.contains("relay-s3cr3t"),
        "the file holds the secret encoded: {text}"
    );
    let reopened = file_keychain(&path).expect("the same file");
    assert_eq!(
        reopened
            .get(&relay)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"relay-s3cr3t"[..])
    );
    assert_eq!(
        reopened
            .get(&other)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(&[0u8, 1, 2, 255][..])
    );
    reopened.delete(&relay).expect("deleted");
    assert_eq!(keychain.get(&relay), Ok(None));
    assert!(
        keychain.get(&other).expect("read").is_some(),
        "the other item stays"
    );
    assert_eq!(
        std::fs::read_dir(dir.path()).expect("the folder").count(),
        1,
        "no temporary file is left"
    );
}

#[test]
fn a_keychain_file_others_may_open_a_link_or_a_relative_path_is_refused_without_its_secrets() {
    let dir = ScratchDir::new("keychain-refused");
    assert!(
        matches!(file_keychain("keychain"), Err(KeychainError::File(why)) if why.contains("not an absolute path"))
    );
    assert!(
        file_keychain(dir.path().join("key\nchain")).is_err(),
        "a control character"
    );

    let path = dir.path().join("keychain");
    let keychain = file_keychain(&path).expect("an absolute path");
    keychain
        .put(&item("acme-app", "relay"), b"relay-s3cr3t")
        .expect("kept");
    for mode in [0o640, 0o644, 0o604] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("its mode");
        let said = keychain
            .get(&item("acme-app", "relay"))
            .expect_err("open to others")
            .to_string();
        assert!(
            said.contains("0600") && !said.contains("relay-s3cr3t"),
            "{said}"
        );
        assert!(
            keychain.put(&item("acme-app", "x"), b"y").is_err(),
            "and nothing is written over it"
        );
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("its mode");

    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).expect("the link");
    let said = file_keychain(&link)
        .expect("a path")
        .get(&item("acme-app", "relay"))
        .expect_err("a link")
        .to_string();
    assert!(
        said.contains("symbolic link") && !said.contains("relay-s3cr3t"),
        "{said}"
    );

    let bad = dir.path().join("bad");
    std::fs::write(&bad, "keychain:acme-app/relay relay-s3cr3t\n").expect("a line with no tab");
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).expect("its mode");
    let said = file_keychain(&bad)
        .expect("a path")
        .get(&item("acme-app", "relay"))
        .expect_err("no tab")
        .to_string();
    assert!(
        said.contains("line 1") && !said.contains("relay-s3cr3t"),
        "{said}"
    );
}

#[test]
fn cross_process_flock_serializes_concurrent_keychain_writes() {
    let dir = ScratchDir::new("keychain-flock");
    let path = dir.path().join("keychain");

    // Holding the OS file lock directly simulates another process inside `change()`.
    let held = keychain_lock(&path).expect("acquire flock");
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = std::sync::Arc::clone(&finished);
    let writer_path = path.clone();
    let handle = std::thread::spawn(move || {
        let kc = file_keychain(&writer_path).expect("keychain");
        kc.put(&item("acme-app", "blocked"), b"after-unlock")
            .expect("put");
        done.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        !finished.load(Ordering::SeqCst),
        "put must wait while another process holds the flock"
    );
    drop(held);
    handle.join().expect("writer finished");
    assert!(finished.load(Ordering::SeqCst));

    // Independent FileKeychain instances (separate in-process Mutexes, as across processes) writing
    // concurrently must not lose any update.
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let p = path.clone();
            std::thread::spawn(move || {
                let kc = file_keychain(&p).expect("keychain");
                kc.put(
                    &item("acme-app", &format!("acct-{i}")),
                    format!("secret-{i}").as_bytes(),
                )
                .expect("put");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread");
    }
    let check = file_keychain(&path).expect("keychain");
    assert_eq!(
        check
            .get(&item("acme-app", "blocked"))
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"after-unlock"[..])
    );
    for i in 0..8 {
        let expected = format!("secret-{i}");
        let got = check
            .get(&item("acme-app", &format!("acct-{i}")))
            .expect("read");
        assert_eq!(
            got.as_deref().map(Vec::as_slice),
            Some(expected.as_bytes()),
            "acct-{i} preserved"
        );
    }
}
/// A backend that never answers until it's released, as a keychain waiting on a prompt or a locked bus does.
struct HangingKeychain {
    released: std::sync::Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl HangingKeychain {
    fn hang(&self) {
        let (lock, wake) = &*self.released;
        let mut released = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*released {
            released = wake
                .wait(released)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

impl Keychain for HangingKeychain {
    fn get(&self, _item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        self.hang();
        Ok(None)
    }

    fn put(&self, _item: &Item, _secret: &[u8]) -> Result<(), KeychainError> {
        self.hang();
        Ok(())
    }

    fn delete(&self, _item: &Item) -> Result<(), KeychainError> {
        self.hang();
        Ok(())
    }
}

fn hanging() -> (
    TimeoutKeychain,
    std::sync::Arc<(Mutex<bool>, std::sync::Condvar)>,
) {
    let released = std::sync::Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let inner = Arc::new(HangingKeychain {
        released: std::sync::Arc::clone(&released),
    });
    (
        TimeoutKeychain::new(inner, std::time::Duration::from_millis(50)),
        released,
    )
}

fn release(released: &(Mutex<bool>, std::sync::Condvar)) {
    *released
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    released.1.notify_all();
}

#[test]
fn a_keychain_that_never_answers_times_out_on_every_call_within_its_deadline() {
    let (keychain, released) = hanging();
    let relay = item("acme-app", "relay");
    let started = std::time::Instant::now();
    assert_eq!(keychain.get(&relay), Err(KeychainError::Timeout));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "get: {:?}",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    assert_eq!(keychain.put(&relay, b"s3cr3t"), Err(KeychainError::Timeout));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "put: {:?}",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    assert_eq!(keychain.delete(&relay), Err(KeychainError::Timeout));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "delete: {:?}",
        started.elapsed()
    );
    assert_eq!(
        KeychainError::Timeout.to_string(),
        "the OS keychain did not answer in time"
    );
    let shown = format!("{keychain:?}");
    assert!(
        shown.contains("TimeoutKeychain") && !shown.contains("s3cr3t"),
        "{shown}"
    );
    release(&released);

    // The twin: a backend that answers in time is answered through.
    let memory = Arc::new(MemoryKeychain::new());
    let answering = TimeoutKeychain::new(memory, std::time::Duration::from_secs(5));
    answering.put(&relay, b"s3cr3t").expect("kept");
    assert_eq!(
        answering
            .get(&relay)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"s3cr3t"[..])
    );
    answering.delete(&relay).expect("deleted");
    assert_eq!(answering.get(&relay), Ok(None));
}

#[test]
fn a_seal_keychain_that_times_out_fails_closed_and_never_falls_back_to_seal_key() {
    // A new home: the seal's item can't be made, so the start is refused and no seal.key stands in.
    let dir = ScratchDir::new("keychain-seal-timeout-new");
    let (keychain, released) = hanging();
    let made = load_or_create_seal(dir.path(), Some(&keychain));
    assert!(
        matches!(
            made,
            Err(KeyFileError::Keychain {
                why: SealKeychain::Failed(KeychainError::Timeout),
                ..
            })
        ),
        "a new home's seal fails closed"
    );
    assert!(
        !dir.path().join(SEAL_KEY_FILE).exists(),
        "no seal.key is made in its place"
    );
    assert!(
        !dir.path().join(SEAL_REF_FILE).exists(),
        "and nothing is recorded"
    );

    // A home that keeps its seal in the keychain: a read that times out refuses the start too.
    let kept = ScratchDir::new("keychain-seal-timeout-kept");
    let memory = MemoryKeychain::new();
    load_or_create_seal(kept.path(), Some(&memory)).expect("a seal in the keychain");
    let read = load_or_create_seal(kept.path(), Some(&keychain));
    assert!(
        matches!(
            read,
            Err(KeyFileError::Keychain {
                why: SealKeychain::Failed(KeychainError::Timeout),
                ..
            })
        ),
        "a kept seal's read fails closed"
    );
    assert!(
        !kept.path().join(SEAL_KEY_FILE).exists(),
        "no seal.key is made in its place"
    );
    release(&released);

    // The twin: a keychain that's unavailable does fall back to seal.key.
    let none = ScratchDir::new("keychain-seal-unavailable");
    load_or_create_seal(none.path(), Some(&NoKeychain)).expect("a seal in seal.key");
    assert!(
        none.path().join(SEAL_KEY_FILE).exists(),
        "seal.key holds it"
    );
}

#[test]
fn concurrent_puts_and_deletes_across_keychain_files_lose_nothing() {
    let dir = ScratchDir::new("keychain-put-delete");
    let path = dir.path().join("nested").join("keychain");
    let first = file_keychain(&path).expect("keychain");
    first
        .delete(&item("acme-app", "absent"))
        .expect("a delete with no file is no error");
    assert!(!path.exists(), "a delete with no file makes no file");
    for i in 0..8 {
        first
            .put(&item("acme-app", &format!("gone-{i}")), b"old")
            .expect("put");
    }
    assert_eq!(
        std::fs::metadata(path.parent().expect("folder"))
            .expect("folder")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&path)
            .expect("the file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let handles: Vec<_> = (0..8)
        .map(|i| {
            let p = path.clone();
            std::thread::spawn(move || {
                let kc = file_keychain(&p).expect("keychain");
                kc.put(
                    &item("acme-app", &format!("kept-{i}")),
                    format!("secret-{i}").as_bytes(),
                )
                .expect("put");
                kc.delete(&item("acme-app", &format!("gone-{i}")))
                    .expect("delete");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread");
    }
    let check = file_keychain(&path).expect("keychain");
    for i in 0..8 {
        let expected = format!("secret-{i}");
        let got = check
            .get(&item("acme-app", &format!("kept-{i}")))
            .expect("read");
        assert_eq!(
            got.as_deref().map(Vec::as_slice),
            Some(expected.as_bytes()),
            "kept-{i} preserved"
        );
        assert_eq!(
            check.get(&item("acme-app", &format!("gone-{i}"))),
            Ok(None),
            "gone-{i} deleted"
        );
    }
    assert_eq!(
        std::fs::metadata(&path)
            .expect("the file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_dir(path.parent().expect("folder"))
            .expect("folder")
            .count(),
        1,
        "no temporary file is left"
    );
}

/// A cause behind a platform error, as Secret Service and the macOS Keychain chain them.
#[derive(Debug)]
struct Caused {
    text: &'static str,
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl fmt::Display for Caused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text)
    }
}

impl std::error::Error for Caused {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_deref()
            .map(|cause| cause as &(dyn std::error::Error + 'static))
    }
}

fn platform(text: &'static str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(Caused { text, cause: None })
}

/// A keychain that answers and refuses every call.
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

// Attack: a store that answered and said no, a locked collection or a dismissed prompt, is a refusal and
// never "no keychain", so a new home's seal never falls back to seal.key; a keychain the home requires refuses
// even when none answers.
#[test]
fn a_locked_or_dismissed_keychain_refuses_and_a_required_one_never_falls_back_to_seal_key() {
    for text in [
        "prompt dismissed",
        "collection is locked",
        "Permission denied",
        "User canceled the operation",
        "User interaction is not allowed",
    ] {
        assert_eq!(
            os_error(keyring::Error::NoStorageAccess(platform(text))),
            KeychainError::Refused,
            "{text}"
        );
        assert_eq!(
            os_error(keyring::Error::PlatformFailure(platform(text))),
            KeychainError::Refused,
            "{text}"
        );
    }
    let nested = Box::new(Caused {
        text: "secret service call failed",
        cause: Some(platform("the collection is locked")),
    });
    assert_eq!(
        os_error(keyring::Error::PlatformFailure(nested)),
        KeychainError::Refused,
        "a cause behind it counts"
    );
    // The twin: a store that can't be reached is unavailable.
    for text in [
        "no session bus",
        "org.freedesktop.DBus.Error.ServiceUnknown: the name org.freedesktop.secrets was not provided",
    ] {
        assert_eq!(
            os_error(keyring::Error::NoStorageAccess(platform(text))),
            KeychainError::Unavailable,
            "{text}"
        );
        assert_eq!(
            os_error(keyring::Error::PlatformFailure(platform(text))),
            KeychainError::Unavailable,
            "{text}"
        );
    }
    assert_eq!(os_error(keyring::Error::NoEntry), KeychainError::Refused);

    let dir = ScratchDir::new("keychain-required");
    for (n, inner) in [
        Arc::new(NoKeychain) as Arc<dyn Keychain>,
        Arc::new(Refusing),
    ]
    .into_iter()
    .enumerate()
    {
        let home = dir.path().join(format!("home-{n}"));
        let required = RequiredKeychain::new(inner);
        assert_eq!(
            required.put(&item("acme-app", "seal"), b"s3cr3t"),
            Err(KeychainError::Refused)
        );
        let said = load_with(&home, Some(&required))
            .expect_err("no seal")
            .to_string();
        assert!(said.contains("refused"), "{said}");
        assert!(
            !home.join(SEAL_REF_FILE).exists() && !home.join(SEAL_KEY_FILE).exists(),
            "home-{n}: nothing is made"
        );
        assert!(!format!("{required:?}").contains("s3cr3t"));
    }
    // The twin: a required keychain that answers keeps the seal, and an unrequired one with none falls back.
    let memory = Arc::new(MemoryKeychain::new());
    let kept = dir.path().join("kept");
    load_with(
        &kept,
        Some(&RequiredKeychain::new(
            Arc::clone(&memory) as Arc<dyn Keychain>
        )),
    )
    .expect("a seal");
    assert_eq!(memory.items().len(), 1);
    assert!(kept.join(SEAL_REF_FILE).exists() && !kept.join(SEAL_KEY_FILE).exists());
    let fallback = dir.path().join("fallback");
    load_with(&fallback, Some(&NoKeychain)).expect("a seal in seal.key");
    assert!(fallback.join(SEAL_KEY_FILE).exists());
}

fn drained(keychain: &TimeoutKeychain) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while keychain.inflight() != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the threads never gave their places back"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

// Attack: a keychain that never answers holds at most its bound of threads; the next call is refused at once
// as busy, which never falls back to seal.key, and the places come back once the threads end.
#[test]
fn a_keychain_that_never_answers_holds_a_bounded_number_of_threads() {
    let released = std::sync::Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let inner = Arc::new(HangingKeychain {
        released: std::sync::Arc::clone(&released),
    });
    let timeout = std::time::Duration::from_millis(50);
    let keychain = TimeoutKeychain::with_max_inflight(inner, timeout, 2);
    let relay = item("acme-app", "relay");
    assert_eq!(keychain.get(&relay), Err(KeychainError::Timeout));
    assert_eq!(keychain.delete(&relay), Err(KeychainError::Timeout));
    assert_eq!(
        keychain.inflight(),
        2,
        "both stuck threads keep their places"
    );
    let started = std::time::Instant::now();
    assert_eq!(keychain.put(&relay, b"s3cr3t"), Err(KeychainError::Busy));
    assert!(
        started.elapsed() < timeout,
        "busy is answered at once: {:?}",
        started.elapsed()
    );
    assert_eq!(keychain.inflight(), 2, "a busy call starts no thread");
    assert_eq!(
        KeychainError::Busy.to_string(),
        "the OS keychain has too many unanswered calls in flight"
    );
    assert_eq!(
        KeychainError::Thread.to_string(),
        "the OS keychain thread failed before answering"
    );

    let dir = ScratchDir::new("keychain-busy");
    let made = load_with(dir.path(), Some(&keychain));
    assert!(
        matches!(
            made,
            Err(KeyFileError::Keychain {
                why: SealKeychain::Failed(KeychainError::Busy),
                ..
            })
        ),
        "a busy keychain fails closed"
    );
    assert!(
        !dir.path().join(SEAL_REF_FILE).exists() && !dir.path().join(SEAL_KEY_FILE).exists(),
        "nothing is made"
    );

    // The twin: released, the threads end and give their places back, and the next call is answered.
    release(&released);
    drained(&keychain);
    assert_eq!(keychain.get(&relay), Ok(None));
    drained(&keychain);
}

// Attack: a thread that ends without answering is a thread failure, never "no keychain", and gives its
// place back.
#[test]
fn a_thread_that_dies_before_answering_fails_and_gives_its_place_back() {
    let count = Arc::new(AtomicUsize::new(0));
    let died = run_bounded(
        ThreadCount::Own(Arc::clone(&count)),
        1,
        std::time::Duration::from_secs(10),
        || -> Result<(), KeychainError> { panic!("the thread dies") },
    );
    assert_eq!(died, Err(KeychainError::Thread));
    assert_eq!(count.load(Ordering::Acquire), 0);
    // The twin: a thread that answers is answered through.
    let answered = run_bounded(
        ThreadCount::Own(Arc::clone(&count)),
        1,
        std::time::Duration::from_secs(10),
        || Ok(7),
    );
    assert_eq!(answered, Ok(7));
    assert_eq!(count.load(Ordering::Acquire), 0);
}

// Attack: two spellings of one path, through a linked parent or with `.` and `..`, take one lock, whether or
// not the path exists yet; the lock folder is the same whatever the environment says.
#[test]
fn every_spelling_of_one_path_takes_one_lock_in_one_folder() {
    let dir = ScratchDir::new("keychain-canonical");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).expect("the real folder");
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).expect("a linked parent");
    let ns = LOCK.namespace;
    let name = PathFileLock::lock_name(ns, &real.join("keychain")).expect("a lock name");
    for spelling in [
        alias.join("keychain"),
        real.join(".").join("keychain"),
        real.join("..").join("real").join("keychain"),
        alias.join(".").join("keychain"),
    ] {
        assert_eq!(
            PathFileLock::lock_name(ns, &spelling).expect("a lock name"),
            name,
            "{}",
            spelling.display()
        );
    }
    std::fs::write(real.join("keychain"), b"").expect("the file made");
    assert_eq!(
        PathFileLock::lock_name(ns, &alias.join("keychain")).expect("a lock name"),
        name,
        "the same once it exists"
    );
    // The twin: another path, or another namespace, takes another lock.
    assert_ne!(
        PathFileLock::lock_name(ns, &real.join("other")).expect("a lock name"),
        name
    );
    assert_ne!(
        PathFileLock::lock_name("records", &real.join("keychain")).expect("a lock name"),
        name
    );

    let euid = rustix::process::geteuid().as_raw();
    let tmp = std::fs::canonicalize("/tmp").expect("/tmp");
    assert_eq!(
        PathFileLock::lock_dir(LOCK.dir_name),
        tmp.join(format!("toshi-keychain-vault-test-locks-{euid}")),
        "no XDG_RUNTIME_DIR or TMPDIR in it"
    );

    // A writer through the linked parent waits while the real path's lock is held.
    let held = keychain_lock(&real.join("keychain")).expect("the lock");
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = std::sync::Arc::clone(&finished);
    let through = alias.join(".").join("keychain");
    std::fs::remove_file(real.join("keychain")).expect("an empty file is no keychain");
    let writer = std::thread::spawn(move || {
        file_keychain(&through)
            .expect("keychain")
            .put(&item("acme-app", "alias"), b"after")
            .expect("put");
        done.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        !finished.load(Ordering::SeqCst),
        "a write through the link waits on the real path's lock"
    );
    drop(held);
    writer.join().expect("the writer");
    assert!(finished.load(Ordering::SeqCst));
}

// Attack: a lock folder others may enter, a link in its place, or a lock file others may read is refused.
#[test]
fn a_lock_folder_or_file_others_may_open_is_refused() {
    let dir = ScratchDir::new("keychain-private");
    let locks = dir.path().join("locks");
    let target = dir.path().join("target");
    std::fs::create_dir(&locks).expect("the lock folder");
    std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o770))
        .expect("a shared folder");
    let refused =
        PathFileLock::acquire_in_dir(&locks, "ns", &target).expect_err("a 0770 folder is refused");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{refused}"
    );

    let link = dir.path().join("link");
    std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700))
        .expect("a private folder");
    std::os::unix::fs::symlink(&locks, &link).expect("a link to it");
    assert!(
        PathFileLock::acquire_in_dir(&link, "ns", &target).is_err(),
        "a linked folder is refused"
    );

    // The twin: a private folder takes the lock, at a 0600 file.
    drop(PathFileLock::acquire_in_dir(&locks, "ns", &target).expect("a private folder"));
    let file = locks.join(PathFileLock::lock_name("ns", &target).expect("a lock name"));
    assert_eq!(
        std::fs::metadata(&file)
            .expect("the lock file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))
        .expect("a readable lock file");
    let refused = PathFileLock::acquire_in_dir(&locks, "ns", &target)
        .expect_err("a 0644 lock file is refused");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{refused}"
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("private again");
    drop(PathFileLock::acquire_in_dir(&locks, "ns", &target).expect("a private file"));

    let other = dir.path().join("elsewhere");
    std::fs::write(&other, b"").expect("a file");
    std::fs::remove_file(&file).expect("the lock file");
    std::os::unix::fs::symlink(&other, &file).expect("a link in the lock file's place");
    assert!(
        PathFileLock::acquire_in_dir(&locks, "ns", &target).is_err(),
        "a linked lock file is refused"
    );
}
/// A keychain whose every call fails as the OS store would, through [`os_error`].
struct Failing(&'static str);

impl Keychain for Failing {
    fn get(&self, _item: &Item) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
        Err(os_error(keyring::Error::NoStorageAccess(platform(self.0))))
    }

    fn put(&self, _item: &Item, _secret: &[u8]) -> Result<(), KeychainError> {
        Err(os_error(keyring::Error::NoStorageAccess(platform(self.0))))
    }

    fn delete(&self, _item: &Item) -> Result<(), KeychainError> {
        Err(os_error(keyring::Error::NoStorageAccess(platform(self.0))))
    }
}

// Attack: a failure this code can't name as an absent store, a read-only one, a bare OSStatus or an unknown
// platform error, is a refusal, so a new home's seal never falls back to seal.key; only a positively absent
// Secret Service is unavailable.
#[test]
fn a_failure_not_named_absent_refuses_and_never_falls_back_to_seal_key() {
    let dir = ScratchDir::new("keychain-fail-closed");
    let texts = [
        "errSecReadOnly",
        "OSStatus -25295",
        "unexpected backend error",
        // A store that answered but names a missing backing file or a malformed bus address isn't absent.
        "backing store: no such file or directory",
        "invalid dbus_session_bus_address syntax",
        // A connection failure or a missing collection names neither an absent service nor an absent bus.
        "backing store: could not connect",
        "no default collection",
        // An unrelated, prefixed, suffixed, or wrong-case D-Bus service name is not proof that
        // org.freedesktop.secrets is absent.
        "no such service: org.example.Storage",
        "org.freedesktop.DBus.Error.ServiceUnknown: org.example.Storage",
        "org.freedesktop.DBus.Error.NameHasNoOwner: org.example.Storage",
        "org.freedesktop.DBus.Error.ServiceUnknown: org.freedesktop.secrets.Helper",
        "no such service: com.org.freedesktop.secrets",
        "The name com.org.freedesktop.secrets was not provided",
        "The name org.freedesktop.Secrets was not provided",
        // A diagnostic whose subject is a missing password (not the Secret Service itself) must fail closed.
        "org.freedesktop.secrets: master password was not provided",
        // A timed-out owner lookup does not establish absence.
        "Could not get owner of name 'org.freedesktop.secrets': timed out waiting for a reply",
    ];
    for (n, text) in texts.into_iter().enumerate() {
        assert_eq!(
            os_error(keyring::Error::NoStorageAccess(platform(text))),
            KeychainError::Refused,
            "{text}"
        );
        assert_eq!(
            os_error(keyring::Error::PlatformFailure(platform(text))),
            KeychainError::Refused,
            "{text}"
        );
        let home = dir.path().join(format!("home-{n}"));
        assert!(
            load_with(&home, Some(&Failing(text))).is_err(),
            "{text}: no seal"
        );
        assert!(
            !home.join(SEAL_REF_FILE).exists() && !home.join(SEAL_KEY_FILE).exists(),
            "{text}: nothing is made"
        );
    }
    // A refusal anywhere in the chain wins over an absence beside it, and split causes never combine to fake
    // Secret Service absence.
    let mixed = Box::new(Caused {
        text: "could not connect",
        cause: Some(platform("store is read-only")),
    });
    assert_eq!(
        os_error(keyring::Error::PlatformFailure(mixed)),
        KeychainError::Refused
    );
    let split = Box::new(Caused {
        text: "calling org.freedesktop.secrets failed",
        cause: Some(platform(
            "org.freedesktop.DBus.Error.ServiceUnknown: org.example.Helper",
        )),
    });
    assert_eq!(
        os_error(keyring::Error::NoStorageAccess(split)),
        KeychainError::Refused
    );

    // The twin: a Secret Service positively named absent is unavailable, and the seal falls back to seal.key.
    let absent = "org.freedesktop.DBus.Error.ServiceUnknown: The name org.freedesktop.secrets was not provided";
    assert_eq!(
        os_error(keyring::Error::NoStorageAccess(platform(absent))),
        KeychainError::Unavailable
    );
    let fallback = dir.path().join("fallback");
    load_with(&fallback, Some(&Failing(absent))).expect("a seal in seal.key");
    assert!(fallback.join(SEAL_KEY_FILE).exists(), "seal.key holds it");
}

// Attack: a `..` the filesystem can't resolve, below a folder that doesn't exist, could split one file's lock
// in two through a link, so it is refused, both by a keychain file's path and by the lock.
#[test]
fn an_unresolved_parent_component_is_refused_by_the_keychain_and_its_lock() {
    assert!(matches!(
        file_keychain("/tmp/a/missing/../b/keychain"),
        Err(KeychainError::File(_))
    ));

    let dir = ScratchDir::new("keychain-dotdot");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).expect("the real folder");
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).expect("a linked folder");
    let spelled = dir
        .path()
        .join("missing")
        .join("..")
        .join("alias")
        .join("keychain");
    let refused = keychain_lock(&spelled).expect_err("an unresolved '..' is refused");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::InvalidInput,
        "{refused}"
    );

    // The twin: the same file spelled without it takes its lock, and a `..` inside a folder that exists resolves.
    drop(keychain_lock(&alias.join("keychain")).expect("the lock"));
    assert!(file_keychain(real.join("keychain")).is_ok());
    assert_eq!(
        PathFileLock::lock_name(
            LOCK.namespace,
            &real.join("..").join("alias").join("keychain")
        )
        .expect("a lock name"),
        PathFileLock::lock_name(LOCK.namespace, &real.join("keychain")).expect("a lock name"),
    );
}
