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

## To space members
- Keywords of files deleted before they joined, and the order of adds and deletes, for every epoch they hold a key for.

## Attacks
| Attack | Naive scheme (B) | Mitra (C) | Measured |
|---|---|---|---|
| Adaptive file injection, before the query repeats | expected to work | expected to fail | M3 |
| Adaptive file injection, after the query repeats | expected to work | expected to work | M3 |
| Non-adaptive file injection | expected to work | expected to work | M3 |
