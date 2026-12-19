# What leaks (v1)

Design-time list. Each row gets a measured number or a test when its milestone lands.

## To the server: at rest
| Leak | Detail |
|---|---|
| File size, rounded | Full 1 MiB chunks plus a last chunk padded to a power of two (minimum 4 KiB) |
| File structure | Which blobs make up a version, and version numbers |
| Manifest size, rounded | Padded to a power of two (minimum 4 KiB). Grows with the number of chunks and the length of the name |
| Index size | One entry per keyword per add or delete. It never shrinks, because v1 has no clean-up |
| Sharing graph | Members of each space, when each joined or was revoked, number of epochs |

## To the server: on upload, edit and delete
| Leak | Detail |
|---|---|
| Keywords per file | Number of index entries sent. Batching several files blurs it |
| Keywords changed per edit | Number of entries added and removed |
| Changed chunk positions | An edit re-uploads only the changed chunks |
| Timing | When each upload, download, edit and delete happens |

## To the server: on search
| Leak | Detail |
|---|---|
| Entries per keyword | Number of addresses requested, across all epochs |
| Search pattern | Whether a search repeats an earlier one |
| Access pattern | Which manifests and files the client then fetches |
| Update history | Timestamps of every past add and delete of the searched keyword: Updates(w) in Mitra's Theorem 3.1 |

## Naive search (only with `--naive-index`)
Each word always becomes the same token, so the server can also tell:
- which files share a word, without any search;
- how many files each word is in, and which words appear together;
- which files any search returns;
- whether a new file contains a word searched earlier.

## To space members
- Keywords of files deleted before they joined, and the order of adds and deletes, for every epoch they hold a key for.

## Attacks
Share of searches recovered. 5,000 sent Enron emails, 500 searches drawn by word frequency from the victim's 3,000 most common words, 12 planted emails. Setup: [attack-lab](../attack-lab/README.md).

| Attack | Naive scheme (B) | Mitra (C) |
|---|---|---|
| Adaptive file injection, before the query repeats | **100%** (96% if the attacker guesses the words) | expected to fail; measured at M3 |
| Adaptive file injection, after the query repeats | same as above | expected to work; measured at M3 |
| Non-adaptive file injection | **100%** (96% if the attacker guesses the words) | expected to work; measured at M3 |
| Words read from the index with no search at all | **74%** of entries (72% with guessed words) | expected to fail; measured at M3 |
| Count, attacker already has every email | **100%** of distinct searches | not measured yet |

Searches drawn by frequency favour common words, which are the easiest to guess.
