# Benchmarks

**Short version:** for one person's files, downloading an encrypted index and searching it on the device beats Mitra on speed, traffic and leakage. Proton does this for [mail](https://proton.me/blog/engineering-message-content-search), and for file names in its [drive](https://github.com/ProtonMail/WebClients/tree/main/applications/drive/src/app/modules/search/internal). Mitra only starts to save download size at around 100,000 emails, and it saves half.

All numbers come from one laptop on 2026-12-20 with client and server on the same machine, so network delay is **not** included.

## Four ways to search
10,000 Enron emails (26 MiB, 81,076 different words), 300 searches.

| | Names only | Full text, on the device | Naive server search | **Mitra** (the default) |
|---|---|---|---|---|
| Finds words inside files | no (4% of the matches) | yes | yes | yes |
| Server learns from the stored index | nothing more | index size | **which files share a word** (the attack lab reads 74% of entries) | index size |
| Server learns from a search | **nothing** | **nothing** | the word's files, and repeats | number of matches, repeats, when each entry was added |
| [Emails planted](docs/LEAKAGE.md#attacks) after a search reveal it | no | no | 100% of searches | 0% |
| Emails planted before a search, or the search is repeated | no | no | 100% | 100% |
| Extra download on a new device | 0 | 2.0 MiB | 0 | 2.0 MiB |
| Search time, p50 / p95 | 0.8 / 1.4 ms | under 0.1 ms | 1.0 / 2.3 ms | 2.7 / 14 ms |
| Traffic per search, p50 / p95 | 0 | 0 | 5.6 / 48 KiB | 18 / 149 KiB |
| Sent again when one email is added | 0 | 2.0 MiB | under 0.01 MiB | 2.0 MiB |
| Index on the server | 0 | 2.0 MiB | 58 MiB | 60 MiB |

Every design also downloads the list of files (3.0 MiB here, 45 ms). Searching on the device sends nothing, so these attacks have no search to work on. The server still sees when files are uploaded and downloaded.

"Names only" and "full text on the device" are simple versions written for this comparison, not Proton's code. The full-text index is stored in the drive as one ordinary encrypted file and sent whole after each change. Sending only the changes would be cheaper. The same is true of Mitra's counter table.

### Why Mitra isn't cheaper
Mitra keeps one counter per word on the client, and a new device has to download that table. With 10,000 emails both take 2.0 MiB. Padding hides a difference there: the full-text index is 1.96 MiB before padding, and the table about 1.3 (81,076 words at 17 bytes or so).

## When does Mitra start to pay off?
| Emails | Different words | Full-text index | Mitra counter table | Mitra search, p50 / p95 | Traffic per search, p50 / p95 |
|---|---|---|---|---|---|
| 1,000 | 22,358 | 0.5 MiB | 0.5 MiB | 0.6 / 1.7 ms | 2 / 15 KiB |
| 10,000 | 81,076 | 2.0 MiB | 2.0 MiB | 2.7 / 14 ms | 18 / 149 KiB |
| 100,000 | 312,783 | 16 MiB | 8.0 MiB | 38 / 202 ms | 159 / 1,080 KiB |

The table grows with the number of different words, and the index with the number of matches, so the gap should keep widening. At 100,000 emails a typical search has 3,258 matches.

The file list becomes the larger problem: 30 MiB for 100,000 emails, downloaded each time a space is opened.

## Search after revoking people
Each revocation starts a new key and a new index, and a search asks all of them. 10,000 emails spread evenly over the keys:

| Revocations | Search, p50 / p95 | Counter tables |
|---|---|---|
| 0 | 2.7 / 13 ms | 2.0 MiB |
| 1 | 2.9 / 13 ms | 2.0 MiB |
| 5 | 3.8 / 14 ms | 3.5 MiB |

(Middle of 3 alternating runs for no revocation, 6 for the others.)

Rebuilding the index on each revocation would close the [known leak](docs/LEAKAGE.md#to-a-revoked-member). It would mean sending every entry again: about 46 MiB for 10,000 emails, 446 MiB for 100,000. Loading those indexes took 9 and 198 seconds.

## Files and login
| | |
|---|---|
| Upload, 512 MiB file | 97 to 140 MiB/s |
| Download, 512 MiB file | 213 to 229 MiB/s |
| Login (Argon2id, 64 MiB, 3 passes) | 110 ms p50, 142 ms p95 |
| New device until the first search answer, 10,000 emails | about 0.2 s |

## Storage
26 MiB of emails take **about 180 MiB** on the server, 7 times as much:

| | MiB |
|---|---|
| File contents, each padded to at least 4 KiB | 70 |
| Mitra index, about 98 entries per email | 58 |
| Word list of each file, padded to at least 4 KiB | 45 |
| Manifests and counters | 6 |

This is the worst case. The emails average 2.7 KiB, and padding rounds each up. A large file grows by less than half a MiB, and isn't indexed unless it is text.

## What measuring changed
| Found | Before | After |
|---|---|---|
| Listing files also downloaded every file's keywords. The client already held a full-text index, which made Mitra pointless | 4.1 MiB for 1,000 emails | 0.3 MiB |
| Every search downloaded the whole counter table | 514 KiB per search | 1.8 KiB |
| The server closed the connection on uploads it refused, so the client sometimes got a network error and not the reason | | fixed |

## Method
- Emails: 100,000 distinct ones picked at random from all folders of the [CMU Enron release](https://www.cs.cmu.edu/~enron/). The 1,000 and 10,000 are the first of those.
- Searches: 300 single words, drawn by frequency from the 3,000 most common. Frequent words have many matches, so this is harder than average. The [attack lab](attack-lab/README.md) uses a different set: 5,000 sent emails.
- Every answer of every search was compared with a plaintext index.
- Real client, real server, HTTP over localhost. Traffic counts request and answer bodies.
- The index setups were loaded without file contents, which searches never touch. File storage comes from a setup with real uploads.
- Laptop: Intel Core i5-1145G7, 16 GB, SSD, Windows 11, Rust 1.97.

```
python attack-lab/prepare_bench.py
cargo run --release -p drive-server --example bench -- load
cargo run --release -p drive-server --example bench -- measure
cargo run --release -p drive-server --example bench -- files
```
Loading takes about 7 minutes and needs the Enron archive (see the [attack lab](attack-lab/README.md)).
