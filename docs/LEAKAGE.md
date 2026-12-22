# What leaks (v1)

Design-time list. Each row gets a measured number or a test when its milestone lands.

## To the server: at rest
| Leak | Detail |
|---|---|
| File size, rounded | Full 1 MiB chunks plus a last chunk padded to a power of two (minimum 4 KiB) |
| File structure | Which blobs make up a version, and version numbers |
| Manifest size, rounded | Padded to a power of two (minimum 256 bytes). Grows with the number of chunks and the length of the name |
| Number of keywords per file, rounded | Each file's word list is stored apart from its manifest, padded to a power of two (minimum 4 KiB) |
| Index size | Only for files uploaded with `--index-on-server`. One entry per keyword per add or delete. It never shrinks, because v1 has no clean-up |
| Accounts | User names, when each device logged in, and which data belongs to whom |
| Reused file names | A name that is deleted and created again gets the same tag |
| Sharing graph | Who owns each space, its members, when each joined or was revoked, number of epochs |
| Epoch of each file version | Whether a file was last changed before or after each revocation |

## To the server: on upload, edit and delete
| Leak | Detail |
|---|---|
| Keywords per upload (`--index-on-server`) | Number of index entries sent. Files uploaded together (up to 1,000) are mixed, so only a file uploaded alone shows its own count |
| Keywords changed per edit or delete (same) | Total number of changes. Adds and deletes look the same |
| Vocabulary size, rounded (same) | The counter table is padded to a power of two |
| New blobs | Which blobs belong to which upload |
| Changed chunk positions | An edit re-uploads only the changed chunks |
| What goes into the bin and comes out | A deleted file or replaced version is stored again as a new entry, in the same step. The server can tell these apart from uploads, and sees which old chunks stay |
| Timing | When each upload, download, edit and delete happens |

Deleted files and replaced versions stay on the server, encrypted, until you empty the bin or use `rm --forever`. Until then, people you share the space with can still open them.

## To the server: when a device gets ready to search
Searching happens on the device unless you ask for `--on-server`. The device fetches the encrypted word lists it doesn't have yet: the app when it opens a space and after uploads, the command line when it searches.

| Leak | Detail |
|---|---|
| Which files are new to the device | It asks for the word list of every file whose words it doesn't have. From that the server can tell when the device last did this |
| That a search happens | Command line only, and only from the list of files and any new word lists being fetched. The app sends nothing when it searches |
| Access pattern | Which files are then downloaded |

It asks for all files, also those without words, so this doesn't show which files are searchable. Nothing depends on the words you search for. The attacks below need the server to see a search, so they have nothing to work on. A test and `make demo` check that the server saw none.

The server gets no index of these files. Until December 2026 every upload sent one. Files from then keep theirs until they are changed or deleted, and the old entries are never cleaned up. Uploading a file again also stops it being found with `--on-server`, unless you add `--index-on-server`.

## On the device
- The words of all files are kept on disk, encrypted with a key from the account's keystore. Someone with the disk but not the login learns the number of spaces, and roughly how many words each has.
- Logging out deletes them. Until then they include spaces that were later revoked.

## To the server: on search with `--on-server`
This only finds files uploaded with `--index-on-server`.

| Leak | Detail |
|---|---|
| Entries per keyword | Number of addresses requested, and how many came from each upload and epoch |
| Search pattern | Whether a search repeats an earlier one |
| Access pattern | Which files the client then downloads. The search itself does not reveal them |
| Update history | Timestamps of every past add and delete of the searched keyword: Updates(w) in Mitra's Theorem 3.1 |

## Passwords
- Someone who copies the server's data can test password guesses offline, at one Argon2id run each (64 MiB, 3 passes). A right guess opens everything.
- Changing the password doesn't change the space key. A copy of the server's data from before the change still opens with the old password.
- The server also stores a second copy of the keys, encrypted with a key made from the recovery code. The code is 128 random bits, so it can't be guessed offline. The server sees a proof made from the code when one is made or used, but can't get the key or the code from it.
- Changing the password doesn't cancel the recovery code. Someone who knew the old password may have made a code of their own. Making a new one cancels it.
- The server can tell whether an account has a recovery code, and when it is made or used. Others can't: a wrong name, a wrong code and an account without one get the same answer.
- While sign-up is open, anyone can find out whether a user name is taken. A login attempt doesn't reveal it.
- Ten failed logins lock a user name for up to 15 minutes, so a stranger can keep someone from logging in. Devices already logged in keep working, and the recovery code ends the lock.

## Naive search (only with `--naive-index`)
Each word always becomes the same token, so the server can also tell:
- which files share a word, without any search;
- how many files each word is in, and which words appear together;
- which files any search returns;
- whether a new file contains a word searched earlier.

## To space members
- Keywords of files deleted before they joined, and the order of adds and deletes, for every epoch they hold a key for.

## To a revoked member
- Everything they could read before, for as long as they kept a copy or can get one from the server's data. Revoking protects new data only.
- **With the server's stored data:** nothing added after the revocation. The test gives a revoked member the whole database and every blob.
- **Working with the server while it records searches:** more. Old files stay in the old index, so a later search for a word that is also there sends old and new addresses together. The old key turns the old addresses back into the word. The server then also knows which new entries contain that word. Words never searched again stay hidden. A test shows this leak. Closing it means rebuilding the index on every revocation.
- An upload already being sent at the moment of the revocation can still use the old key. The server refuses to store it, but a server that records everything has seen it.

## To other users
- Any logged-in user can check whether a user name exists, and can share a space with anyone without asking them.

## Attacks
Share of `--on-server` searches the server works out. 5,000 sent Enron emails, 500 searches drawn by word frequency from the victim's 3,000 most common words, 12 planted emails. Setup: [attack-lab](../attack-lab/README.md).

| Attack | Naive scheme | Mitra |
|---|---|---|
| Emails planted after the search, search not repeated (adaptive) | **100%** (96%) | **0%** (0%) |
| Same, once the search is repeated | 100% (96%) | **100%** (96%) |
| Emails planted before the search (non-adaptive) | 100% (96%) | **100%** (96%) |
| Words read from the index with no search at all | 74% (72%) of entries | **0%** |
| Count: attacker already has a copy of every email | 100% of distinct searches | **99.7%** of distinct searches |

In brackets: the attacker guesses the common words from other people's mail instead of knowing them.

What this means:
- Mitra protects searches you made in the past from emails planted later, and the index itself reveals nothing. That is what forward privacy buys, and it is all it buys here.
- It does **not** protect a search made after emails were planted.
- It does **not** protect you from someone who already has your emails. Seeing how many entries of each upload a search touches is enough.
- The planted emails were each uploaded on their own. If several arrive in one upload, the server only learns how many of them contain the word.
- Searches drawn by frequency favour common words, which are the easiest to guess.

## Rule: a counter is never used twice
Two index entries with the same word and counter would share an address, telling the server that two files contain the same word. The server sees entries even when it rejects an upload. So the client first claims counters on the server, and only then sends entries. Failed uploads leave gaps, which searches skip.

**Known gap:** restoring the server from an old backup rolls the counters back, and the next upload may reuse them. A client that is running at that moment notices and stops. A newly started one notices only if the owner had changed who has access since the backup; it then starts a new key, which has its own counters. Otherwise, re-index into a new space after restoring a backup.
