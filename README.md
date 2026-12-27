# toshicloud/vault

Cross-platform OS keychain and XChaCha20-Poly1305 file-backed secret vault in Rust.

- **[`toshi-keychain-vault`](crates/toshi-keychain-vault/README.md)** (`crates/toshi-keychain-vault`):
  `#![forbid(unsafe_code)]` keychain trait and backends, a per-home seal key,
  an encrypted record vault, a node key file and a cross-process path lock.

```toml
[dependencies]
toshi-keychain-vault = "0.1.0"
```

```rust
use toshi_keychain_vault::{Entry, OsKeychain, VaultConfig, VaultFile};

// The seal goes in the OS keychain, or in a 0600 file when none answers.
let vault = VaultFile::open(home, Some(&OsKeychain), &VaultConfig::DEFAULT)?;
let entry = Entry { owner: "acme.sync", provider: "example.com", account: "work" };
vault.put(entry, br#"{"token":"t0"}"#.to_vec())?;
let record = vault.get(entry)?;
```

See the [crate's README](crates/toshi-keychain-vault/README.md) for each
primitive, the on-disk formats and how to open data written under other names.

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings
```

The minimum supported Rust version is 1.93.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
