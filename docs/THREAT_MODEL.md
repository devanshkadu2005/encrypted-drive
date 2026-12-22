# Threat model (v1)

## What is protected
File contents, file names, keywords and search queries. The server must never see them in plaintext.

## Adversaries
1. **The server, honest but curious.** It follows the protocol but records everything it stores and receives: blobs, encrypted manifests, the encrypted index if there is one, search tokens, results, timing, sizes. It may also hold outside knowledge, such as keyword frequencies or some known files.
2. **A revoked member who also has the server's stored data.** Must not read or search anything added after the revocation.
3. **An outside sender who injects content.** The owner imports mail written by others through the normal upload path, so an attacker can choose the text of some indexed files. The server may cooperate with the sender.

## Trusted
- The owner's device and any device they log in on, including the login file kept there.
- Wherever the owner keeps the recovery code. It opens everything, like the password.
- Current members, with the space's whole index history, including the keywords of deleted files (see LEAKAGE.md).

## Out of scope for v1
- A malicious server: one that tampers, rolls back, drops entries or lies about results. One case is covered: if the server goes back to a time before the owner ended someone's access, each of the owner's devices that knew about it ends it again, with a new key, before uploading anything. A device that logs in afterwards can't know.
- Query privacy over epochs from before a revocation, if the server and the revoked member collude. The revoked member already held those keys. A search they decode this way also shows which newer index entries contain the same word (see LEAKAGE.md).
- Files a revoked member could already read. Revocation protects new data only.
- Compromised devices, keyloggers, weak passwords beyond what OPAQUE with Argon2 gives.
- Hiding network metadata such as IP addresses and online times.

## Goals
| Goal | Mechanism | Tested at |
|---|---|---|
| The server can't tell what is searched for | Searching on the device, which is the default | after M7 |
| Contents and names are unreadable to the server | XChaCha20-Poly1305 per chunk, encrypted manifests | M1 |
| A new file can't be linked to past `--on-server` searches (forward privacy) | Mitra | M3 |
| Deleted entries aren't revealed by later searches beyond Type-II leakage | Mitra | M3 |
| The server never sees the password | OPAQUE with Argon2 | M4 |
| The server never sees the recovery code, or anything that opens the keys | 128 random bits; HKDF gives the server a proof and keeps the key on the device | after M7 |
| A revoked member can't read new data, even with a full server dump | New space key per epoch; the server refuses uploads under an old one | M5 |
| Restoring an old backup doesn't let a revoked member read new data, if the owner's device knew of the revocation | The device remembers who has access and starts a new epoch | improvements |
| The server can't swap in a key of its own when a space is shared | Both people compare a short code; the owner keeps the key from then on | M5 |

## Not goals
For `--on-server` searches, forward privacy does **not** stop these, and the README must say so:
- Non-adaptive file injection.
- Adaptive injection once a query repeats.

Never claim "secure". Claim "these attacks fail, these succeed at X%, and this leaks".
