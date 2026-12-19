# encrypted-drive

An end-to-end encrypted drive whose server can search your files without learning the words you search for, plus the attacks that show what it still leaks.

**Status: M0, skeleton only.** No encryption is implemented yet. Not for real data.

- [Threat model](docs/THREAT_MODEL.md)
- [What leaks](docs/LEAKAGE.md)

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Crate versions to use (checked 2026-12-19)
| Crate | Version | From | Note |
|---|---|---|---|
| chacha20poly1305 | 0.11 | M1 | |
| blake3 | 1.8 | M1 | |
| hkdf, sha2 | 0.13, 0.11 | M1 | |
| axum | 0.8 | M1 | |
| opaque-ke | 4.0 | M4 | Built on older crates: its cipher suite needs sha2 0.10 and argon2 0.5, not the latest |
| age | 0.13 | M5 | Needs Rust 1.87 |
