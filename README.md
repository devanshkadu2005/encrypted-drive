# encrypted-drive

An end-to-end encrypted drive with full-text search, plus attacks that show what the server can still work out.

Accounts, upload, download, delete, search, sharing and revoking work in a desktop app and from the command line. There are two ways to search:
- **On your device**, the default. Each device keeps an encrypted copy of the words in your files, so the server doesn't see your searches.
- **On the server**, with `put --index-on-server` and then `search --on-server` on the command line. The app never does this. The server gets no words, but can often work them out. It uses [Mitra](crates/drive-core/src/mitra.rs), a scheme from a [2018 paper](https://obj.umiacs.umd.edu/acm_ccs18/Papamanthou_paper_CCS18.pdf), and is what the attacks below are about.

**This is unaudited student work. Don't trust it with files you can't afford to leak or lose.**

## See it work
https://github.com/user-attachments/assets/1737ca20-ba1b-455c-af2e-916100c65fc2

The video is 97 seconds long, also [in the repo](video/demo.mp4). Its screens are redrawn; the results come from `make demo`, the attack lab, the [benchmarks](BENCHMARKS.md) and a trial of the app.

```
make demo
```
It needs Rust, Python 3 and `make`. Cargo fetches the Rust packages; there is no email archive to download. Without `make`, run `cargo build --release` and then `python attack-lab/demo.py`. In about a minute after building, it stores 1,000 made-up emails, checks that none of their words can be read in the server's files, searches on the device, attacks both kinds of server search, and revokes a user.

## Does searching on the server hold up?
The server is assumed to run the right program but record everything it sees. An outsider also sends the victim 12 emails with carefully chosen words, a [published attack](https://files.usenix.org/s3fs-public/cdn/sec16_paper_zhang.pdf). How many of 500 searches does the server work out, on 5,000 real emails?

| | Weak search (one fixed code per word) | Mitra |
|---|---|---|
| Emails planted after the search | 100% | **0%** |
| The same search, made again | 100% | **100%** |
| Emails planted before the search | 100% | **100%** |
| Index entries read with no search at all | 74% | **0%** |
| Server already has a copy of every email (each different search counted once) | 100% | **99.7%** |

So Mitra protects the index and your past searches, and nothing more. It can't hide a search made after emails were planted. That is why searching on the device is the default: it gives these attacks no search to work on.

## What the server still learns
| When | What |
|---|---|
| Always | User names, who shares with whom, rounded file sizes |
| You upload, edit or delete | When, and which stored pieces belong together. With `--index-on-server` also how many words were added or removed |
| You open a space in the app, or search from the command line | Which files are new to this device, because it fetches their words |
| You search | Nothing more |
| You search with `--on-server` | How many entries match, when each was added, and whether you searched for the same word before |
| You open a result | Which file you downloaded |

The [full list](docs/LEAKAGE.md) also covers members, revoked members and other users. The [threat model](docs/THREAT_MODEL.md) says what is out of scope.

## Is searching on the server worth it?
For one person's files, no. Searching on the device is faster and tells the server nothing. What it costs is one large download on each new device:

| | On your device | Mitra |
|---|---|---|
| Download on a new device, 10,000 emails | 41 MiB | 2 MiB |
| Download on a new device, 100,000 emails | 408 MiB | 9 MiB |
| Download after one new email | 4 KiB | 2 MiB (at 10,000 emails) |
| Kept on the device, 10,000 emails | 7 MiB | nothing |
| Typical search, 10,000 emails | 2 ms | 4 ms |
| Server learns from a search | nothing | see above |

The download is large because each file's words are padded to at least 4 KiB, to hide how many there are. Times are from one laptop with no network delay. The [benchmarks](BENCHMARKS.md) have the rest, including storage (small emails take about 5 times their size, or 7 with an index on the server) and upload speed (97 to 140 MiB/s).

## Good to know
- Login uses OPAQUE (RFC 9807), so the server never receives your password. A new device needs only the user name and password.
- Signing up shows a **recovery code**, which can set a new password if you forget yours. Write it down: it is shown once, and anyone who has it can open your files. **If you lose both the password and the code, your files are lost.**
- Changing your password doesn't cancel the recovery code. If someone may have seen the code or known your old password, make a new one, which does.
- Search finds files by part of their name or folder, and by whole words in `.txt`, `.md` and `.eml` files, in any language that puts spaces between words, including Hindi and Marathi.
- Deleted files and replaced versions go to a bin, where you can get them back. Nothing leaves it by itself, so empty it now and then to save space. In a shared space, members can still open what is in the bin.
- **Gmail:** export your mail at [takeout.google.com](https://takeout.google.com) (only "Mail"), unpack the download, and add the `.mbox` file in it to the app, or use `import` on the command line. Each email becomes a file named after its date, sender and subject, which you can search. Importing a newer export adds only the new emails. Not tried with a real export yet: it was tested with 5,000 other emails in the same format. Attachments stay inside their email and aren't searched.
- In the app you can drop files and folders on the window, open folders, and download or delete a whole folder. A folder exists as long as there is a file in it.
- Files live in spaces. Everyone has `main`; create others to share them. Members can read and search a space, and only its owner can change it.
- Revoking someone gives the space a new key, so they can't read anything added later. They may have kept what they could already read.
- Keys are shared with [age](https://age-encryption.org/) using its post-quantum key type.
- If the server is restored from an old backup, your devices keep out people you had removed. Passwords and logins go back to how they were in the backup, so change your password again if you had changed it because someone knew it.
- The words of your files stay on each device, encrypted with your keys, until you log out there. They include spaces that were shared with you and later revoked.
- The app keeps your keys in the system keychain (Windows Credential Manager, or on Android an encrypted file whose key stays in the Android Keystore). The command line keeps them in `drive.key`, protected only by file permissions. Either way, any program you run can read them.
- The server listens on localhost over plain HTTP. To use the drive from another computer, put something in front that adds HTTPS, such as Tailscale: see [the guide](docs/SECOND_COMPUTER.md), which also covers backups. The client refuses plain `http://` to other computers.

## Try the app
```
cargo run --release -p drive-server -- --allow-signup
cargo run --release -p drive-app
```
On Windows, `make installer` builds `target/release/encrypted-drive-setup.exe`, which installs the app, the server and the command line for the current user. It needs [NSIS](https://nsis.sourceforge.io). The installer isn't signed, so Windows warns about it on other computers.

To try sharing on one computer, open a second one with its own login: `cargo run --release -p drive-app -- bob`. Tested on Windows 11 only. On Linux it needs `libwebkit2gtk-4.1-dev` and `libdbus-1-dev`; CI only compiles it and runs its tests there.

### On Android
The same app, for Android 7 and later. Compared with Windows: Android has no folder picker for apps, so you can only add and download single files. A file you add or download needs its size in free space for a moment. Keep the app open while it uploads. The phone needs an `https://` server, so follow [the guide](docs/SECOND_COMPUTER.md) first.

To build it you need Android Studio with its SDK, an NDK, `rustup target add aarch64-linux-android` and the Tauri command line (`npm install -g @tauri-apps/cli`). Set `ANDROID_HOME`, `NDK_HOME` and `JAVA_HOME`, and in `app/` run:
```
tauri android build --apk --target aarch64
```
The result must be [signed](https://developer.android.com/tools/apksigner) before a phone installs it. Tested on an emulator with Android 17, not on a real phone.

## Try the command line
```
cargo run --release -p drive-server -- --allow-signup
cargo run --release -p drive-cli -- register alice
cargo run --release -p drive-cli -- put notes.txt
cargo run --release -p drive-cli -- search pipeline
cargo run --release -p drive-cli -- ls
cargo run --release -p drive-cli -- get notes.txt copy.txt
cargo run --release -p drive-cli -- import "All mail Including Spam and Trash.mbox"
cargo run --release -p drive-cli -- rm notes.txt
cargo run --release -p drive-cli -- bin
```
Forgot the password? Run `logout` if you are still logged in, then `recover alice` with your recovery code. `recovery-code` makes a new code.

Sharing, with a second account `bob` (use `--key bob.key` to be Bob on the same computer):
```
cargo run --release -p drive-cli -- create trip
cargo run --release -p drive-cli -- --space trip put plan.txt
cargo run --release -p drive-cli -- share trip bob
cargo run --release -p drive-cli -- --key bob.key --space alice/trip search pipeline
cargo run --release -p drive-cli -- revoke trip bob
```

## Where things are
- `attack-lab/`: the [attacks](attack-lab/README.md) and the demo
- `video/demo.html`: the page the video is made from
- `app/src/drive.rs`: what the app can do; `app/src/lib.rs`: the commands its page may call; `app/src/android.rs`: what differs on Android; `app/ui`: the page; `app/installer.nsi`: the Windows installer; `app/gen/android`: the Android project, made by Tauri. Changed there: no backups of the login, the icon, and no access for other apps
- `crates/drive-core/src/crypto.rs`: key derivation, padding, encryption
- `crates/drive-core/src/mitra.rs`: the index for searching on the server
- `crates/drive-core/src/account.rs`: login, and the encrypted keystore new devices restore
- `crates/drive-core/src/space.rs`: spaces, sharing and revoking
- `crates/drive-core/src/manifest.rs`: the encrypted description of each file version
- `crates/drive-core/src/client.rs`: upload, download and both ways to search, reusing unchanged chunks
- `crates/drive-core/src/keywords.rs`: which words a file can be found by
- `crates/drive-core/src/mail.rs`: turns a mailbox into one file per email
- `crates/drive-server/src/lib.rs`: stores ciphertext
- `crates/drive-server/src/accounts.rs`: registration, login and sessions
- `crates/drive-server/src/spaces.rs`: who may read and write each space
- `crates/drive-server/tests/end_to_end.rs`: real client against real server

## My role
This is a solo project by Devansh Kadu.

## Checks
```
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## License
[MIT](LICENSE)
