use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::config::{LockConfig, SealConfig};
use crate::sealed::NONCE_LEN;
use crate::test_support::ScratchDir;

const CONFIG: VaultConfig = VaultConfig {
    lock: LockConfig {
        dir_name: "toshi-keychain-vault-test-locks",
        namespace: "records",
    },
    ..VaultConfig::DEFAULT
};
const SEAL_FILE: &str = SealConfig::DEFAULT.key_file;
const VAULT_DIR: &str = CONFIG.dir;

fn open(home: &Path) -> Result<VaultFile, VaultError> {
    VaultFile::open(home, None, &CONFIG)
}

const A: Entry<'static> = Entry {
    owner: "acme.a",
    provider: "openai",
    account: "work",
};
const B: Entry<'static> = Entry {
    owner: "acme.a",
    provider: "openai",
    account: "home",
};
const SECRET: &[u8] = br#"{"token":"sk-live-0123456789"}"#;

fn mode(path: &Path) -> u32 {
    fs::metadata(path)
        .expect("the file's mode")
        .permissions()
        .mode()
        & 0o777
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn unopened(result: Result<Option<Zeroizing<Vec<u8>>>, VaultError>) -> PathBuf {
    match result {
        Err(VaultError::Unopened { path }) => path,
        other => panic!(
            "expected a record that doesn't open, got {:?}",
            other.map(|r| r.map(|r| r.len()))
        ),
    }
}

// Twin: a record kept in one home reads back after a restart, from a 0600 file in a 0700 folder that holds no
// plaintext and names no owner, provider or account; a second write replaces it.
#[test]
fn a_record_reads_back_after_a_restart_from_a_private_file_with_no_plaintext() {
    let dir = ScratchDir::new("vault-file-restart");
    let home = dir.path().join("home");
    let vault = open(&home).expect("a first start makes the seal");
    assert_eq!(
        vault.get(A).expect("a read"),
        None,
        "nothing is kept before the first write"
    );
    vault.put(A, SECRET.to_vec()).expect("a write");

    let reopened = open(&home).expect("a second start reads the seal");
    assert_eq!(
        reopened
            .get(A)
            .expect("a read")
            .as_deref()
            .map(Vec::as_slice),
        Some(SECRET)
    );
    assert_eq!(
        reopened.get(B).expect("a read"),
        None,
        "another account's record is absent"
    );

    let path = reopened.path(A);
    let bytes = fs::read(&path).expect("the record's file");
    for plain in [
        &b"sk-live-0123456789"[..],
        b"token",
        b"openai",
        b"work",
        b"acme.a",
    ] {
        assert!(
            !contains(&bytes, plain),
            "the file holds no {:?}",
            String::from_utf8_lossy(plain)
        );
    }
    let name = path.file_name().and_then(|n| n.to_str()).expect("a name");
    assert!(
        !["openai", "work", "acme"]
            .iter()
            .any(|plain| name.contains(plain)),
        "{name}"
    );
    assert_eq!(mode(&path), 0o600, "the record's file is the user's alone");
    assert_eq!(
        mode(&home.join(VAULT_DIR)),
        0o700,
        "the records' folder is the user's alone"
    );
    assert_eq!(
        mode(&home.join(SEAL_FILE)),
        0o600,
        "the seal is the user's alone"
    );
    let names: Vec<_> = fs::read_dir(home.join(VAULT_DIR))
        .expect("the folder")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert_eq!(names.len(), 1, "no temporary file is left: {names:?}");

    reopened
        .put(A, br#"{"token":"sk-live-rotated"}"#.to_vec())
        .expect("a second write");
    assert_eq!(
        open(&home)
            .expect("a third start")
            .get(A)
            .expect("a read")
            .as_deref()
            .map(Vec::as_slice),
        Some(&br#"{"token":"sk-live-rotated"}"#[..])
    );
}

// Attack: an altered byte anywhere, a cut file, an empty one and another version each fail the read, and the
// write that would replace it fails too, leaving the file as it was.
#[test]
fn an_altered_record_fails_closed_and_is_never_replaced() {
    let dir = ScratchDir::new("vault-file-altered");
    let vault = open(&dir.path().join("home")).expect("a vault");
    vault.put(A, SECRET.to_vec()).expect("a write");
    let path = vault.path(A);
    let good = fs::read(&path).expect("the record");
    let mut cases: Vec<(String, Vec<u8>)> = [0, 1, NONCE_LEN, NONCE_LEN + 1, good.len() - 1]
        .into_iter()
        .map(|at| {
            let mut altered = good.clone();
            altered[at] ^= 1;
            (format!("byte {at} altered"), altered)
        })
        .collect();
    cases.push(("cut to its nonce".into(), good[..1 + NONCE_LEN].to_vec()));
    cases.push(("empty".into(), Vec::new()));
    for (case, bytes) in cases {
        fs::write(&path, &bytes).expect("the altered record");
        assert_eq!(unopened(vault.get(A)), path, "{case}");
        assert!(
            matches!(
                vault.put(A, b"{}".to_vec()),
                Err(VaultError::Unopened { .. })
            ),
            "{case}: the write is refused"
        );
        assert_eq!(
            fs::read(&path).expect("the file"),
            bytes,
            "{case}: the file is left as it is"
        );
    }
    // The twin: the record as it was written opens again.
    fs::write(&path, &good).expect("the record restored");
    assert_eq!(
        vault.get(A).expect("a read").as_deref().map(Vec::as_slice),
        Some(SECRET)
    );
}

// Attack: a record's file moved under another record's name opens as neither, and the record there is never
// read as the moved one; nor does another owner's record of the same provider and account.
#[test]
fn a_record_moved_under_another_name_opens_as_neither() {
    let dir = ScratchDir::new("vault-file-moved");
    let vault = open(&dir.path().join("home")).expect("a vault");
    vault.put(A, SECRET.to_vec()).expect("a write");
    vault
        .put(B, br#"{"token":"other"}"#.to_vec())
        .expect("a write");
    fs::copy(vault.path(A), vault.path(B)).expect("A's file over B's");
    assert_eq!(
        unopened(vault.get(B)),
        vault.path(B),
        "A's record under B's name doesn't open as B's"
    );

    let other = Entry {
        owner: "acme.b",
        ..A
    };
    fs::copy(vault.path(A), vault.path(other)).expect("A's file under another owner's name");
    assert_eq!(
        unopened(vault.get(other)),
        vault.path(other),
        "acme.a's record doesn't open as acme.b's"
    );
    assert_eq!(
        vault.get(A).expect("a read").as_deref().map(Vec::as_slice),
        Some(SECRET),
        "the twin: A's own still opens"
    );
}

// Attack: a home whose seal was replaced opens none of the records the old one sealed, and wipes none.
#[test]
fn a_record_under_another_seal_fails_closed_and_stays() {
    let dir = ScratchDir::new("vault-file-reseal");
    let home = dir.path().join("home");
    let vault = open(&home).expect("a vault");
    vault.put(A, SECRET.to_vec()).expect("a write");
    let kept = fs::read(vault.path(A)).expect("the record");
    fs::remove_file(home.join(SEAL_FILE)).expect("the seal removed");

    let resealed = open(&home).expect("a new seal");
    assert_eq!(unopened(resealed.get(A)), resealed.path(A));
    assert!(
        matches!(
            resealed.put(A, b"{}".to_vec()),
            Err(VaultError::Unopened { .. })
        ),
        "the write is refused"
    );
    assert_eq!(
        fs::read(resealed.path(A)).expect("the record"),
        kept,
        "the record is left as it is"
    );
}

// Attack: two entries whose parts join to the same text keep two records.
#[test]
fn entries_whose_parts_join_alike_keep_apart() {
    let dir = ScratchDir::new("vault-file-framed");
    let vault = open(&dir.path().join("home")).expect("a vault");
    let left = Entry {
        owner: "acme",
        provider: "a.b",
        account: "c",
    };
    let right = Entry {
        owner: "acme",
        provider: "a",
        account: ".bc",
    };
    assert_ne!(vault.path(left), vault.path(right));
    vault.put(left, SECRET.to_vec()).expect("a write");
    assert_eq!(vault.get(right).expect("a read"), None);
}
// Attack: a link in the records' folder is never followed, by a read or a delete; the record it points at stays.
#[test]
fn a_link_in_the_vault_is_refused_by_get_and_delete() {
    let dir = ScratchDir::new("vault-file-link");
    let vault = open(&dir.path().join("home")).expect("a vault");
    vault.put(A, SECRET.to_vec()).expect("a write");
    std::os::unix::fs::symlink(vault.path(A), vault.path(B)).expect("B's name links to A's file");
    assert!(
        matches!(vault.get(B), Err(VaultError::Io { .. })),
        "a read doesn't follow the link"
    );
    assert!(
        matches!(vault.delete(B), Err(VaultError::Io { .. })),
        "a delete refuses the link"
    );
    assert!(
        fs::symlink_metadata(vault.path(B))
            .expect("the link")
            .file_type()
            .is_symlink(),
        "the link stays"
    );
    // The twin: A's own record opens, and deletes once.
    assert_eq!(
        vault.get(A).expect("a read").as_deref().map(Vec::as_slice),
        Some(SECRET)
    );
    assert!(vault.delete(A).expect("a delete"), "A's record was there");
    assert!(!vault.delete(A).expect("a second delete"), "and is gone");
    assert_eq!(vault.get(A).expect("a read"), None);
}

#[test]
fn writes_from_independent_vaults_on_one_home_go_one_at_a_time() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let dir = ScratchDir::new("vault-file-flock");
    let home = dir.path().join("home");
    let first = open(&home).expect("a vault");
    assert!(
        !first.has_records() && !VaultFile::dir_has_records(&home, &CONFIG),
        "a new vault holds no record"
    );
    let second = open(&home).expect("the same vault");
    let held = first.lock_writes().expect("the write locks");
    let finished = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&finished);
    let writer = std::thread::spawn(move || {
        second.put(A, SECRET.to_vec()).expect("a write");
        done.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        !finished.load(Ordering::SeqCst),
        "a write waits while another vault holds the lock"
    );
    drop(held);
    writer.join().expect("the writer");
    assert!(first.has_records() && VaultFile::dir_has_records(&home, &CONFIG));

    let accounts: Vec<String> = (0..8).map(|i| format!("acct-{i}")).collect();
    let writers: Vec<_> = (0..8)
        .map(|i| {
            let vault = open(&home).expect("the same vault");
            let account = accounts[i].clone();
            std::thread::spawn(move || {
                let entry = Entry {
                    owner: "acme.a",
                    provider: "openai",
                    account: &account,
                };
                vault
                    .put(entry, format!("secret-{i}").into_bytes())
                    .expect("a write");
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("a writer");
    }
    for (i, account) in accounts.iter().enumerate() {
        let entry = Entry {
            owner: "acme.a",
            provider: "openai",
            account,
        };
        assert_eq!(
            first
                .get(entry)
                .expect("a read")
                .as_deref()
                .map(Vec::as_slice),
            Some(format!("secret-{i}").as_bytes())
        );
    }
}

fn read(vault: &VaultFile, entry: Entry<'_>) -> Option<Vec<u8>> {
    vault
        .get(entry)
        .expect("a read")
        .map(|record| record.to_vec())
}

// Attack: a delete opens the record first, so a file that's altered, or sealed under another seal, is never
// removed; its bytes stay as they were.
#[test]
fn a_delete_of_a_record_that_does_not_open_fails_and_leaves_it() {
    let dir = ScratchDir::new("vault-file-delete-unopened");
    let home = dir.path().join("home");
    let vault = open(&home).expect("a vault");
    vault.put(A, SECRET.to_vec()).expect("a write");
    let path = vault.path(A);
    let good = fs::read(&path).expect("the record");
    let mut altered = good.clone();
    altered[1 + NONCE_LEN] ^= 1;
    fs::write(&path, &altered).expect("the altered record");
    assert!(
        matches!(vault.delete(A), Err(VaultError::Unopened { .. })),
        "an altered record isn't deleted"
    );
    assert_eq!(
        fs::read(&path).expect("the file"),
        altered,
        "it is left as it is"
    );

    fs::write(&path, &good).expect("the record restored");
    fs::remove_file(home.join(SEAL_FILE)).expect("the seal removed");
    let resealed = open(&home).expect("a new seal");
    assert!(
        matches!(resealed.delete(A), Err(VaultError::Unopened { .. })),
        "another seal's record isn't deleted"
    );
    assert_eq!(
        fs::read(&path).expect("the file"),
        good,
        "it is left as it is"
    );

    // The twin: a record that opens is deleted once.
    resealed.put(B, SECRET.to_vec()).expect("a write");
    assert!(resealed.delete(B).expect("a delete"));
    assert!(!resealed.path(B).exists());
    assert!(!resealed.delete(B).expect("a second delete"));
}

// Attack: two vaults on one home, one through a linked parent, take one write lock.
#[test]
fn writes_through_a_linked_parent_take_the_same_lock() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let dir = ScratchDir::new("vault-file-flock-alias");
    let real = dir.path().join("real");
    fs::create_dir_all(&real).expect("the real folder");
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).expect("a linked parent");
    let first = open(&real.join("home")).expect("a vault");
    let second = open(&alias.join("home")).expect("the same vault through the link");
    let held = first.lock_writes().expect("the write locks");
    let finished = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&finished);
    let writer = std::thread::spawn(move || {
        second.put(A, SECRET.to_vec()).expect("a write");
        done.store(true, Ordering::SeqCst);
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(
        !finished.load(Ordering::SeqCst),
        "a write through the link waits while the real path's lock is held"
    );
    drop(held);
    writer.join().expect("the writer");
    assert_eq!(read(&first, A).as_deref(), Some(SECRET));
}

// Attack: a folder or a link named like a record is no record.
#[test]
fn a_folder_or_link_named_like_a_record_is_no_record() {
    let dir = ScratchDir::new("vault-file-has-records");
    let home = dir.path().join("home");
    let folder = home.join(VAULT_DIR);
    fs::create_dir_all(folder.join("fake.rec")).expect("a folder named like a record");
    let outside = dir.path().join("outside");
    fs::write(&outside, b"x").expect("a file outside");
    std::os::unix::fs::symlink(&outside, folder.join("link.rec"))
        .expect("a link named like a record");
    fs::write(folder.join("note.txt"), b"x").expect("another file");
    assert!(
        !VaultFile::dir_has_records(&home, &CONFIG),
        "neither counts"
    );
    // The twin: a regular file named like a record counts.
    fs::write(folder.join("real.rec"), b"x").expect("a record's file");
    assert!(VaultFile::dir_has_records(&home, &CONFIG));
}

// Attack: a domain with no terminator could run into the length after it. Each is ended by its only NUL, and one that
// is empty or holds another is refused before a seal is made.
#[test]
fn a_vault_domain_that_is_empty_or_holds_a_nul_is_refused_and_makes_nothing() {
    let dir = ScratchDir::new("vault-file-domain");
    let home = dir.path().join("home");
    for domain in [&b""[..], b"\0", b"acme\0\0", b"acme\0record"] {
        for config in [
            VaultConfig {
                record_domain: domain,
                ..CONFIG
            },
            VaultConfig {
                name_domain: domain,
                ..CONFIG
            },
        ] {
            let refused = VaultFile::open(&home, None, &config);
            assert!(matches!(refused, Err(VaultError::Domain(_))), "{domain:?}");
            assert!(!home.exists(), "{domain:?}: nothing is made");
        }
    }

    // The twin: the same domains with and without their NUL written out are one vault's.
    let bare = VaultConfig {
        record_domain: b"acme.record",
        name_domain: b"acme.name",
        ..CONFIG
    };
    let ended = VaultConfig {
        record_domain: b"acme.record\0",
        name_domain: b"acme.name\0",
        ..CONFIG
    };
    let vault = VaultFile::open(&home, None, &bare).expect("a vault");
    vault.put(A, SECRET.to_vec()).expect("a write");
    let same = VaultFile::open(&home, None, &ended).expect("the same vault");
    assert_eq!(read(&same, A).as_deref(), Some(SECRET));
    assert_eq!(same.path(A), vault.path(A));
}
