# encrypted-drive

An end-to-end encrypted drive whose server can search your files without learning the words you search for, plus the attacks that show what it still leaks.

**Status: M3.** Encrypted upload, download, delete and search work from the command line. Search uses [Mitra](crates/drive-core/src/mitra.rs) (CCS 2018). A deliberately weak search is kept behind `--naive-index` so the [attack lab](attack-lab/README.md) can compare them. No login or sharing yet. Not for real data: the key file is stored unencrypted and the server has no login, so it only listens on localhost.

## Try it
```
cargo run --release -p drive-server
cargo run --release -p drive-cli -- init
cargo run --release -p drive-cli -- put notes.txt
cargo run --release -p drive-cli -- search pipeline
cargo run --release -p drive-cli -- ls
cargo run --release -p drive-cli -- get notes.txt copy.txt
```

## Where things are
- `crates/drive-core/src/crypto.rs`: key derivation, padding, encryption
- `crates/drive-core/src/mitra.rs`: the searchable index
- `crates/drive-core/src/manifest.rs`: the encrypted description of each file version
- `crates/drive-core/src/client.rs`: upload, download and search, reusing unchanged chunks
- `crates/drive-core/src/keywords.rs`: which words a file can be found by
- `crates/drive-server/src/lib.rs`: stores ciphertext, knows nothing else
- `crates/drive-server/tests/end_to_end.rs`: real client against real server

## Docs and checks

- [Threat model](docs/THREAT_MODEL.md)
- [What leaks](docs/LEAKAGE.md)

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Versions for later milestones (checked 2026-12-19)
| Crate | Version | From | Note |
|---|---|---|---|
| opaque-ke | 4.0 | M4 | Built on older crates: its cipher suite needs sha2 0.10 and argon2 0.5, not the latest |
| age | 0.13 | M5 | Needs Rust 1.87 |
