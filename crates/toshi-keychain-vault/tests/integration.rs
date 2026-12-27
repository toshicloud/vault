//! The on-disk formats, and what a caller can build on the public API alone.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use toshi_keychain_vault::{
    Entry, KeyFileError, LockConfig, MemoryKeychain, RefError, SealConfig, SealKey, VaultConfig,
    VaultError, VaultFile,
};

const WORK: Entry<'static> = Entry {
    owner: "acme.sync",
    provider: "example.com",
    account: "work",
};
const PLAIN: &[u8] = br#"{"token":"t0"}"#;

/// Names of an application's own, none of them a default.
const ACME: VaultConfig = VaultConfig {
    dir: "records",
    record_domain: b"acme.record/v1\0",
    name_domain: b"acme.name/v1\0",
    lock: LockConfig {
        dir_name: "toshi-keychain-vault-test-locks",
        namespace: "acme",
    },
    seal: SealConfig {
        key_file: "acme.key",
        ref_file: "acme.ref",
        service: "acme-app",
        account_prefix: "home-",
        domain: b"acme.seal/v1\0",
    },
};

/// An empty folder for the test named `name`.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a scratch folder");
    dir
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn seal_bytes() -> [u8; 32] {
    std::array::from_fn(|at| at as u8)
}

// Bytes made by another implementation of the documented format, under the default names: a change to a default, the
// framing, the digest or the cipher opens none of them.
#[test]
fn bytes_written_by_another_implementation_open_under_the_default_names() {
    let home = scratch("golden");
    fs::write(home.join("seal.key"), seal_bytes()).expect("the seal");
    let name = "f63fbb1b145fb2fd222a9194c393634a44e62a11af98eb15fbdf38842d48c75c.rec";
    let record = unhex(concat!(
        "016465666768696a6b6c6d6e6f707172737475767778797a7b",
        "07518ddf944be7a0bd12e90f8412dd941777f4c4101922e29ae9f512d6b4"
    ));
    fs::create_dir(home.join("vault")).expect("the records' folder");
    fs::write(home.join("vault").join(name), record).expect("a record");

    let vault = VaultFile::open(&home, None, &VaultConfig::DEFAULT).expect("the vault");
    assert_eq!(vault.path(WORK), home.join("vault").join(name));
    assert_eq!(
        vault
            .get(WORK)
            .expect("a read")
            .as_deref()
            .map(Vec::as_slice),
        Some(PLAIN)
    );

    let sealed = unhex(concat!(
        "016465666768696a6b6c6d6e6f707172737475767778797a7b",
        "18128dd1d245ecfb7025f3bc5e8dfecdee157671ba79d453"
    ));
    let seal = SealKey::load_or_create(&home, None, &SealConfig::DEFAULT).expect("the seal");
    assert_eq!(
        seal.open("store@1", &sealed).as_deref().map(Vec::as_slice),
        Some(&b"data-key"[..])
    );
    fs::remove_dir_all(&home).expect("cleaned up");
}

#[test]
fn every_configured_name_is_the_one_used() {
    let home = scratch("names");
    let keychain = MemoryKeychain::new();
    let vault = VaultFile::open(&home, Some(&keychain), &ACME).expect("a vault");
    vault.put(WORK, PLAIN.to_vec()).expect("a write");
    let items = keychain.items();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].service(), "acme-app");
    assert!(items[0].account().starts_with("home-"), "{:?}", items[0]);
    assert_eq!(
        fs::read_to_string(home.join("acme.ref")).expect("the seal's record"),
        format!("{}\n", items[0])
    );
    assert!(vault.path(WORK).starts_with(home.join("records")) && vault.path(WORK).exists());
    assert!(
        VaultFile::dir_has_records(&home, &ACME)
            && !VaultFile::dir_has_records(&home, &VaultConfig::DEFAULT)
    );

    // Another record domain finds the file and opens nothing; another name domain finds no file.
    let other = VaultConfig {
        record_domain: b"acme.record/v2\0",
        ..ACME
    };
    let other = VaultFile::open(&home, Some(&keychain), &other).expect("the same home");
    assert!(matches!(other.get(WORK), Err(VaultError::Unopened { .. })));
    let other = VaultConfig {
        name_domain: b"acme.name/v2\0",
        ..ACME
    };
    let other = VaultFile::open(&home, Some(&keychain), &other).expect("the same home");
    assert_eq!(other.get(WORK).expect("a read"), None);

    // Another seal domain opens nothing the first sealed.
    let sealed = SealKey::from_secret(&seal_bytes(), b"a\0")
        .expect("a domain")
        .seal("store@1", b"data-key")
        .expect("sealed");
    assert!(
        SealKey::from_secret(&seal_bytes(), b"a\0")
            .expect("a domain")
            .open("store@1", &sealed)
            .is_some()
    );
    assert!(
        SealKey::from_secret(&seal_bytes(), b"b\0")
            .expect("a domain")
            .open("store@1", &sealed)
            .is_none()
    );

    // With no keychain the seal's file carries its configured name too.
    let filed = home.join("filed");
    VaultFile::open(&filed, None, &ACME).expect("a vault");
    assert_eq!(
        fs::read_to_string(filed.join("acme.ref")).expect("the seal's record"),
        "acme.key\n"
    );
    assert_eq!(
        fs::read(filed.join("acme.key")).expect("the seal").len(),
        32
    );
    fs::remove_dir_all(&home).expect("cleaned up");
}

#[test]
fn a_service_that_names_no_item_is_an_error_and_makes_nothing() {
    let home = scratch("service");
    let keychain = MemoryKeychain::new();
    let config = SealConfig {
        service: "acme/app",
        ..SealConfig::DEFAULT
    };
    let refused =
        SealKey::load_or_create(&home, Some(&keychain), &config).expect_err("no such item");
    assert!(
        matches!(refused, KeyFileError::Name(RefError::ExtraSlash)),
        "{refused}"
    );
    assert!(keychain.items().is_empty());
    assert_eq!(fs::read_dir(&home).expect("the home").count(), 0);
    fs::remove_dir_all(&home).expect("cleaned up");
}

// What a caller that renames an owner does, on the public API: the records move under one lock, each kept and read
// back before the old one goes, and one that doesn't open stops the move and stays.
#[test]
fn a_caller_can_move_records_between_owners_under_one_lock() {
    let home = scratch("move");
    let vault = VaultFile::open(&home, None, &ACME).expect("a vault");
    let new = Entry {
        owner: "acme.sync2",
        ..WORK
    };
    vault.put(WORK, PLAIN.to_vec()).expect("an old record");
    {
        let guard = vault.lock_writes().expect("the locks");
        let record = guard.get(WORK).expect("a read").expect("the old record");
        guard.put_verified(new, &record).expect("the new record");
        assert!(guard.delete(WORK).expect("a delete"));
    }
    assert_eq!(
        vault
            .get(new)
            .expect("a read")
            .as_deref()
            .map(Vec::as_slice),
        Some(PLAIN)
    );
    assert!(!vault.path(WORK).exists());

    fs::write(vault.path(WORK), b"not a record").expect("an altered record");
    let guard = vault.lock_writes().expect("the locks");
    assert!(matches!(
        guard.put_verified(WORK, PLAIN),
        Err(VaultError::Unopened { .. })
    ));
    assert!(matches!(
        guard.delete(WORK),
        Err(VaultError::Unopened { .. })
    ));
    drop(guard);
    assert_eq!(
        fs::read(vault.path(WORK)).expect("the file"),
        b"not a record"
    );
    fs::remove_dir_all(&home).expect("cleaned up");
}
