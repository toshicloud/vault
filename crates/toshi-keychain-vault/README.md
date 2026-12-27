# toshi-keychain-vault

OS keychain access and an encrypted, file-backed secret vault for programs that
keep credentials in a home folder of their own.

| Primitive | What it is |
|---|---|
| `Keychain` | A store of secrets by service and account: `OsKeychain`, `FileKeychain`, `MemoryKeychain`, `NoKeychain`, and the `TimeoutKeychain` and `RequiredKeychain` wrappers. |
| `SealKey` | A home's 32-byte seal, kept in the keychain or in a `0600` file, which seals data keys. |
| `VaultFile` | Records sealed with XChaCha20-Poly1305, one file each. `MemoryVault` is its in-memory counterpart. |
| `node_key_file` | A 32-byte node key seed at rest, published once and rotated atomically. |
| `PathFileLock` | An exclusive advisory lock on a path, across processes. |

The crate has no `unsafe` code of its own.

## The vault

```rust
use toshi_keychain_vault::{Entry, MemoryKeychain, VaultConfig, VaultFile};

# let home = std::env::temp_dir().join(format!("toshi-keychain-vault-doc-{}", std::process::id()));
// A program passes `OsKeychain` here; `None` keeps the seal in `<home>/seal.key`.
let keychain = MemoryKeychain::new();
let vault = VaultFile::open(&home, Some(&keychain), &VaultConfig::DEFAULT)?;

let entry = Entry { owner: "acme.sync", provider: "example.com", account: "work" };
vault.put(entry, br#"{"token":"t0"}"#.to_vec())?;
assert_eq!(vault.get(entry)?.as_deref().map(Vec::as_slice), Some(&br#"{"token":"t0"}"#[..]));

// Several steps with no other writer in between, in this process or another.
let guard = vault.lock_writes()?;
let successor = Entry { owner: "acme.sync2", ..entry };
if let Some(record) = guard.get(entry)? {
    guard.put_verified(successor, &record)?;
    guard.delete(entry)?;
}
# drop(guard);
# assert!(vault.get(entry)?.is_none() && vault.get(successor)?.is_some());
# std::fs::remove_dir_all(&home).ok();
# Ok::<(), Box<dyn std::error::Error>>(())
```

- A record that was altered, cut, moved to another entry's name or sealed under
  another seal is an error. It is never read as absent, replaced or deleted.
- File names are digests, so the folder names no owner, provider or account.
- Record files are made at mode `0600` in a `0700` folder, synced, and renamed
  into place. A link in a record's place is refused.

## The seal

```rust
use toshi_keychain_vault::{MemoryKeychain, SealConfig, SealKey};

# let home = std::env::temp_dir().join(format!("toshi-keychain-vault-doc-seal-{}", std::process::id()));
let keychain = MemoryKeychain::new();
let seal = SealKey::load_or_create(&home, Some(&keychain), &SealConfig::DEFAULT)?;
let sealed = seal.seal("store@1", b"data key")?;
assert_eq!(seal.open("store@1", &sealed).as_deref().map(Vec::as_slice), Some(&b"data key"[..]));
assert!(seal.open("index@1", &sealed).is_none());
# std::fs::remove_dir_all(&home).ok();
# Ok::<(), Box<dyn std::error::Error>>(())
```

A new home's seal goes in the keychain, and in `seal.key` only when no keychain
answers. `seal.ref` records which, once. A keychain that is locked, refuses, is
busy or times out is an error and never a reason to fall back to the file, and a
recorded seal that is gone is never replaced. `RequiredKeychain` rules out the
file altogether.

## The lock

```rust
use toshi_keychain_vault::{LockConfig, PathFileLock};

const LOCK: LockConfig = LockConfig { dir_name: "acme-locks", namespace: "acme-index" };

# let target = std::env::temp_dir().join("toshi-keychain-vault-doc-index");
let held = PathFileLock::acquire(&LOCK, &target)?;
// Every spelling of `target`, through a link or not, waits here until `held` is dropped.
drop(held);
# Ok::<(), std::io::Error>(())
```

The lock file is kept outside the target's folder, in a private folder under
`/tmp` on Unix, so renaming over the target never replaces the locked file.

## Names are part of the format

`LockConfig`, `SealConfig` and `VaultConfig` hold every file name, keychain
service, associated-data domain and lock name. The defaults don't change between
releases. An application with names of its own picks them once; one with data
already on disk passes the names it was written with, byte for byte. Other
domains open nothing, and another lock holds no one off.

A domain is one or more bytes with no NUL among them. It is written with one NUL
after it, which may be spelled out (`b"acme.seal/v1\0"`) or left out. An empty
domain, or one with a NUL elsewhere, is an error before anything is made, and so
is sealing for an interface that is empty or holds a NUL.

```rust
use toshi_keychain_vault::{LockConfig, SealConfig, VaultConfig};

const ACME: VaultConfig = VaultConfig {
    record_domain: b"acme.vault.record/v1\0",
    name_domain: b"acme.vault.name/v1\0",
    lock: LockConfig { dir_name: "acme-locks", namespace: "acme-vault" },
    seal: SealConfig { service: "acme", domain: b"acme.seal/v1\0", ..SealConfig::DEFAULT },
    ..VaultConfig::DEFAULT
};
# assert_eq!(ACME.dir, "vault");
```

| Bytes | Layout |
|---|---|
| Sealed key, record | `0x01`, a random 24-byte nonce, then the XChaCha20-Poly1305 ciphertext and tag |
| Sealed key's associated data | `SealConfig::domain`, one NUL, then the interface it was sealed for |
| Record's associated data | `VaultConfig::record_domain`, one NUL, then the owner, provider and account, each after its length as a big-endian `u64` |
| Record's file name | The hex SHA-256 of `VaultConfig::name_domain`, one NUL and the same three, then `.rec` |

## Platforms

`OsKeychain` reaches the macOS and iOS Keychain, the Windows Credential Manager,
and the Secret Service on Linux, FreeBSD and OpenBSD. Elsewhere it answers
`Unavailable`. File modes, ownership checks and `FileKeychain` are Unix only.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your
option.
