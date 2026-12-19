# encrypted-drive

An end-to-end encrypted drive whose server can search your files without learning the words you search for, plus the attacks that show what it still leaks.

**Status: M5.** Accounts, encrypted upload, download, delete, search, sharing and revoking work from the command line. Search uses [Mitra](crates/drive-core/src/mitra.rs) (CCS 2018). A deliberately weak search is kept behind `--naive-index` so the [attack lab](attack-lab/README.md) can compare them.

- Login uses OPAQUE (RFC 9807), so the server never receives your password. A new device needs only the user name and password.
- **A forgotten password can't be reset**, and the files are then lost.
- Files live in spaces. Everyone has `main`; create others to share them. Members can read and search a space, and only its owner can change it.
- Revoking someone gives the space a new key, so they can't read anything added later. They may have kept what they could already read.
- Keys are shared with [age](https://age-encryption.org/) using its post-quantum key type.
- Each logged-in device keeps its keys in `drive.key`, protected only by file permissions. Keep it private.
- The server listens on localhost over plain HTTP. To reach it from elsewhere, put a TLS proxy in front; the client refuses plain `http://` to other computers. This setup has not been tested yet.

This is unaudited student work. Don't trust it with files you can't afford to leak or lose.

## Try it
```
cargo run --release -p drive-server -- --allow-signup
cargo run --release -p drive-cli -- register alice
cargo run --release -p drive-cli -- put notes.txt
cargo run --release -p drive-cli -- search pipeline
cargo run --release -p drive-cli -- ls
cargo run --release -p drive-cli -- get notes.txt copy.txt
```

Sharing, with a second account `bob` (use `--key bob.key` to be Bob on the same computer):
```
cargo run --release -p drive-cli -- create trip
cargo run --release -p drive-cli -- --space trip put plan.txt
cargo run --release -p drive-cli -- share trip bob
cargo run --release -p drive-cli -- --key bob.key --space alice/trip search pipeline
cargo run --release -p drive-cli -- revoke trip bob
```

## Where things are
- `crates/drive-core/src/crypto.rs`: key derivation, padding, encryption
- `crates/drive-core/src/mitra.rs`: the searchable index
- `crates/drive-core/src/account.rs`: login, and the encrypted keystore new devices restore
- `crates/drive-core/src/space.rs`: spaces, sharing and revoking
- `crates/drive-core/src/manifest.rs`: the encrypted description of each file version
- `crates/drive-core/src/client.rs`: upload, download and search, reusing unchanged chunks
- `crates/drive-core/src/keywords.rs`: which words a file can be found by
- `crates/drive-server/src/lib.rs`: stores ciphertext
- `crates/drive-server/src/accounts.rs`: registration, login and sessions
- `crates/drive-server/src/spaces.rs`: who may read and write each space
- `crates/drive-server/tests/end_to_end.rs`: real client against real server

## Docs and checks

- [Threat model](docs/THREAT_MODEL.md)
- [What leaks](docs/LEAKAGE.md)

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```
