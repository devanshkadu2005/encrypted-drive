//! Sync client: encrypts on this device and talks to the server over HTTP.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{Read, Write},
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    account::Account,
    crypto::{CHUNK, Key, MAX_SEALED_CHUNK, MIN_PADDED, naive_token, open, pad, random, seal},
    http::{AT_ONCE, Http},
    keywords::{self, Term},
    manifest::{
        Binned, ChunkRef, Commit, FileChange, Id, Manifest, StoredCounters, StoredManifest,
        StoredWords, Words,
    },
    mitra::{self, Address, Op, Value},
    space::Space,
};

/// A commit is sent once it holds this many files or manifest bytes.
const BATCH_FILES: usize = 1000;
const BATCH_BYTES: usize = 16 * 1024 * 1024;
/// Word lists asked for at once. Most take 4 KiB.
const WORDS_AT_ONCE: usize = 1000;
/// Before and after each word in [`RemoteFile::words`]. Never part of a word.
const GAP: char = '\0';

/// Reads one space, and writes to it if this account owns it.
pub struct Client {
    http: Http,
    /// Address of the space on the server.
    root: String,
    owner: String,
    writable: bool,
    /// Oldest first. Everything new goes into the last one.
    epochs: Vec<Epoch>,
    space: Id,
    /// Encrypts the word lists kept on this device.
    device: Key,
}

/// The keys of one epoch.
struct Epoch {
    meta: Key,
    names: Key,
    naive: Key,
    mitra: mitra::Keys,
    /// The latest counter table seen, so that it is only downloaded again after a change.
    counters: Mutex<(u64, Arc<mitra::Counters>)>,
}

pub struct RemoteFile {
    pub id: Id,
    pub version: u64,
    pub manifest: Manifest,
    /// All words in one string, which takes far less memory than one string per word. None
    /// until [`Client::load_words`].
    words: Option<String>,
}

/// The words of one file, as kept on this device.
#[derive(Serialize, Deserialize)]
struct SavedWords {
    file: Id,
    /// Same as in the manifest, or the words are out of date.
    hash: [u8; 32],
    words: String,
}

/// Every file by name, and apart from those, the bin.
#[derive(Default)]
pub struct Files {
    files: HashMap<String, RemoteFile>,
    /// Deleted files and replaced versions. Several can have the same name.
    pub bin: HashMap<Id, RemoteFile>,
}

impl Files {
    /// What is in the bin, newest first: when it got there, and whether a newer version
    /// replaced it.
    pub fn binned(&self) -> Vec<(u64, bool, &RemoteFile)> {
        let bin = self.bin.values();
        let mut bin: Vec<_> = bin
            .filter_map(|f| f.manifest.binned.as_ref().map(|b| (b.at, b.replaced, f)))
            .collect();
        bin.sort_by_key(|(at, _, f)| (Reverse(*at), &f.manifest.name, f.id));
        bin
    }
}

impl Deref for Files {
    type Target = HashMap<String, RemoteFile>;

    fn deref(&self) -> &Self::Target {
        &self.files
    }
}

impl DerefMut for Files {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.files
    }
}

/// Where a file's words can be searched.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Index {
    /// Only on the user's devices. The server gets no index.
    Device,
    /// Also on the server, with Mitra.
    Mitra,
    /// Also on the server, with the broken naive scheme.
    Naive,
}

/// Where the contents of a file come from.
pub enum Source {
    File(PathBuf),
    Memory(Vec<u8>),
}

pub enum Change {
    Put {
        name: String,
        from: Source,
        /// Words to find the file by. Empty if it should not be searchable.
        keywords: BTreeSet<String>,
        index: Index,
        /// Put the version this replaces in the bin.
        keep_old: bool,
    },
    /// Put a file in the bin.
    Bin { name: String },
    /// Take a file out of the bin. If there is a file of that name, it goes into the bin.
    Restore { id: Id },
    /// Delete a file for good, without the bin.
    Remove { name: String },
    /// Delete something in the bin for good.
    Purge { id: Id },
}

impl Change {
    /// Upload `path` as `name`, searchable if it is text. A version it replaces is kept.
    pub fn put(name: String, path: PathBuf) -> Result<Self> {
        // ponytail: reads a searchable file whole; stream it if huge text files matter.
        let keywords = match keywords::supports(&path) {
            true => {
                let bytes = fs::read(&path).with_context(|| Unreadable::new(&path))?;
                keywords::of_file(&path, &bytes)
            }
            false => BTreeSet::new(),
        };
        Ok(Self::Put {
            name,
            from: Source::File(path),
            keywords,
            index: Index::Device,
            keep_old: true,
        })
    }
}

/// A problem with one file on this device, so the other files can still be uploaded.
#[derive(Debug)]
pub(crate) struct Unreadable(String);

impl Unreadable {
    pub(crate) fn new(path: &Path) -> Self {
        Self(path.display().to_string())
    }
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Notes a file that can't be read in `skipped`. Any other error is returned.
fn skip_unreadable<T>(result: Result<T>, skipped: &mut Vec<String>) -> Result<Option<T>> {
    match result {
        Err(e) if e.is::<Unreadable>() => {
            skipped.push(format!("{e:#}"));
            Ok(None)
        }
        other => other.map(Some),
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub changed_files: usize,
    pub new_chunks: usize,
    pub reused_chunks: usize,
    /// Files that couldn't be read, and why. In the drive, nothing about them changed.
    pub skipped: Vec<String>,
}

/// Changes whose chunks are uploaded but which are not committed yet.
#[derive(Default)]
struct Batch {
    commit: Commit,
    bytes: usize,
    updates: Vec<(String, Id, Op)>,
    /// What each name will be after the commit; None if there is no such file.
    after: HashMap<String, Option<RemoteFile>>,
    /// The same for the bin.
    bin: HashMap<Id, Option<RemoteFile>>,
    /// Blobs that something no longer uses. Something else may.
    dropped: BTreeSet<Id>,
    /// Encrypted chunks that still have to be sent before the commit.
    unsent: Vec<(Id, Vec<u8>)>,
}

impl Batch {
    /// Whether a change builds on one that is in this batch, and so not committed yet.
    fn touches(&self, files: &Files, change: &Change) -> bool {
        match change {
            Change::Put { name, .. } | Change::Bin { name } | Change::Remove { name } => {
                self.after.contains_key(name)
            }
            Change::Restore { id } | Change::Purge { id } => {
                let name = files.bin.get(id).map(|f| &f.manifest.name);
                self.bin.contains_key(id) || name.is_some_and(|n| self.after.contains_key(n))
            }
        }
    }

    fn delete(&mut self, file: &RemoteFile) {
        self.commit.files.push(FileChange {
            file: file.id,
            name: [0; 32], // the file is found by its ID
            expected_version: file.version,
            new: None,
        });
    }

    fn drop_chunks(&mut self, file: &RemoteFile) {
        self.dropped
            .extend(file.manifest.chunks.iter().map(|c| c.blob));
    }
}

impl Client {
    pub fn new(account: &Account, space: &Space) -> Result<Self> {
        let epochs = space.keys.iter().map(|key| Epoch {
            meta: key.meta(),
            names: key.names(),
            naive: key.naive_search(),
            mitra: mitra::Keys::new(key),
            counters: Mutex::default(),
        });
        Ok(Self {
            http: Http::new(&account.server, Some(account.token))?,
            root: format!("/spaces/{}", hex::encode(space.id)),
            owner: space.owner.clone(),
            writable: space.members.is_some(),
            epochs: epochs.collect(),
            space: space.id,
            device: account.keystore.device_key(),
        })
    }

    fn current(&self) -> &Epoch {
        self.epochs.last().expect("a space has at least one key")
    }

    /// Keyed by the current epoch, or revoked members could test the names of new files.
    fn name_tag(&self, name: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.current().names, name.as_bytes()).as_bytes()
    }

    // ponytail: downloads all manifests each call; page or cache them once that is slow.
    /// Keywords are not included, or every listing would download a full-text index.
    pub fn list(&self) -> Result<Files> {
        let path = format!("{}/manifests", self.root);
        let body = self.http.get(&path, u64::MAX)?;
        let mut files = Files::default();
        for s in postcard::from_bytes::<Vec<StoredManifest>>(&body)? {
            let manifest =
                Manifest::open(&self.epoch(s.epoch)?.meta, &s.file, s.version, &s.manifest)?;
            let file = RemoteFile {
                id: s.file,
                version: s.version,
                manifest,
                words: None,
            };
            match file.manifest.binned {
                Some(_) => files.bin.insert(file.id, file),
                None => files.insert(file.manifest.name.clone(), file),
            };
        }
        Ok(files)
    }

    fn epoch(&self, number: u64) -> Result<&Epoch> {
        let index = (number as usize).checked_sub(1);
        index
            .and_then(|i| self.epochs.get(i))
            .context("the space's keys have just changed; try again")
    }

    /// The words a file is indexed under.
    pub fn words(&self, file: &RemoteFile) -> Result<Words> {
        Ok(self.words_of(&[file])?.remove(0))
    }

    /// The same for many files, which must be sorted by ID.
    fn words_of(&self, files: &[&RemoteFile]) -> Result<Vec<Words>> {
        let wanted: Vec<Id> = files.iter().map(|f| f.id).collect();
        let path = format!("{}/words", self.root);
        let answers = self.http.ask(&path, &postcard::to_stdvec(&wanted)?)?;
        let answers: Vec<Option<StoredWords>> = postcard::from_bytes(&answers)?;
        ensure!(answers.len() == files.len(), "wrong number of answers");
        let open = |(file, stored): (&&RemoteFile, Option<StoredWords>)| {
            let stored = stored
                .filter(|s| s.version == file.version)
                .context("a file was changed by another upload at the same time; try again")?;
            let meta = &self.epoch(stored.epoch)?.meta;
            let words = Words::open(meta, &file.id, file.version, &stored.words)?;
            ensure!(words.hash()? == file.manifest.words, "wrong word list");
            Ok(words)
        };
        files.iter().zip(answers).map(open).collect()
    }

    /// Get the words of every file, so that [`find`] can search them on this device. Asks the
    /// server for the lists that are not in `dir` yet, and keeps them there, encrypted.
    ///
    /// It asks for the lists of all files, even those without words. Otherwise the server
    /// would learn which ones those are.
    pub fn load_words(&self, files: &mut Files, dir: &Path) -> Result<()> {
        let path = dir.join(hex::encode(self.space));
        // Missing or damaged: download everything again.
        let saved = self.read_saved(&path).unwrap_or_default();
        let mut outdated = saved.len() != files.len();
        let mut saved: HashMap<Id, SavedWords> = saved.into_iter().map(|s| (s.file, s)).collect();
        let mut missing = Vec::new();
        for file in files.values_mut() {
            let saved = saved
                .remove(&file.id)
                .filter(|s| s.hash == file.manifest.words);
            outdated |= saved.is_none();
            if file.words.is_none() {
                file.words = saved.map(|s| s.words);
            }
            if file.words.is_none() {
                missing.push(file);
            }
        }
        missing.sort_unstable_by_key(|f| f.id);
        let result = missing.chunks_mut(WORDS_AT_ONCE).try_for_each(|files| {
            let files_ref: Vec<_> = files.iter().map(|f| &**f).collect();
            let words = self.words_of(&files_ref)?;
            for (file, words) in files.iter_mut().zip(words) {
                file.words = Some(joined(&words));
            }
            Ok(())
        });
        if outdated {
            // Also after an error, so that trying again goes on from here. Failing to save
            // costs nothing but another download.
            let _ = self.save_words(files, dir, &path);
        }
        result
    }

    fn device_aad(&self) -> Vec<u8> {
        [b"device-words/v1", &self.space[..]].concat()
    }

    fn read_saved(&self, path: &Path) -> Result<Vec<SavedWords>> {
        let plain = open(&self.device, &self.device_aad(), &fs::read(path)?)?;
        Ok(postcard::from_bytes(&plain)?)
    }

    // ponytail: writes all words again after any change, about 8 MiB for 10,000 emails.
    fn save_words(&self, files: &Files, dir: &Path, path: &Path) -> Result<()> {
        let saved = files.values().filter_map(|f| {
            Some(SavedWords {
                file: f.id,
                hash: f.manifest.words,
                words: f.words.clone()?,
            })
        });
        let plain = postcard::to_stdvec(&Vec::from_iter(saved))?;
        fs::create_dir_all(dir)?;
        replace_file(path, &seal(&self.device, &self.device_aad(), &plain))
    }

    /// Apply changes in order. `files` comes from [`Client::list`] and is kept up to date.
    /// Changes are committed in batches, so after an error the earlier batches are saved.
    /// Files that can't be read are left out and listed in the summary.
    pub fn apply(
        &self,
        files: &mut Files,
        changes: impl IntoIterator<Item = Result<Change>>,
    ) -> Result<Summary> {
        ensure!(
            self.writable,
            "only {} can change files in this space",
            self.owner
        );
        let mut summary = Summary::default();
        let mut batch = Batch::default();
        for change in changes {
            let Some(change) = skip_unreadable(change, &mut summary.skipped)? else {
                continue;
            };
            if batch.touches(files, &change)
                || batch.commit.files.len() >= BATCH_FILES
                || batch.bytes >= BATCH_BYTES
            {
                self.commit(files, std::mem::take(&mut batch), &mut summary)?;
            }
            match change {
                Change::Put {
                    name,
                    from,
                    keywords,
                    index,
                    keep_old,
                } => {
                    let mut words = Words::default();
                    let list = match index {
                        Index::Device => &mut words.device,
                        Index::Mitra => &mut words.mitra,
                        Index::Naive => &mut words.naive,
                    };
                    list.extend(keywords);
                    let old = files.get(&name).map(|old| (old, keep_old));
                    let done = self.prepare_put(old, &mut batch, &mut summary, name, &from, words);
                    skip_unreadable(done, &mut summary.skipped)?;
                }
                Change::Bin { name } => {
                    let old = named(files, &name)?;
                    let words = self.words(old)?;
                    self.keep(&mut batch, old, &words, false)?;
                    self.index(&mut batch, old.id, &words, &Words::default());
                    batch.delete(old);
                    batch.after.insert(name, None);
                }
                Change::Restore { id } => {
                    let kept = binned(files, &id)?;
                    let words = self.words(kept)?;
                    let mut manifest = kept.manifest.clone();
                    manifest.binned = None;
                    let name = manifest.name.clone();
                    let restored = match files.get(&name) {
                        Some(old) => {
                            let old_words = self.words(old)?;
                            self.keep(&mut batch, old, &old_words, true)?;
                            self.index(&mut batch, old.id, &old_words, &words);
                            self.store(&mut batch, old.id, old.version, manifest, &words)?
                        }
                        None => {
                            let id = random();
                            self.index(&mut batch, id, &Words::default(), &words);
                            self.store(&mut batch, id, 0, manifest, &words)?
                        }
                    };
                    batch.after.insert(name, Some(restored));
                    batch.delete(kept);
                    batch.bin.insert(id, None);
                }
                Change::Remove { name } => {
                    let old = named(files, &name)?;
                    self.index(&mut batch, old.id, &self.words(old)?, &Words::default());
                    batch.drop_chunks(old);
                    batch.delete(old);
                    batch.after.insert(name, None);
                }
                Change::Purge { id } => {
                    let kept = binned(files, &id)?;
                    batch.drop_chunks(kept);
                    batch.delete(kept);
                    batch.bin.insert(id, None);
                }
            }
        }
        self.commit(files, batch, &mut summary)?;
        Ok(summary)
    }

    /// Puts a copy of `file` in the bin, with the same chunks. The bin isn't indexed.
    fn keep(
        &self,
        batch: &mut Batch,
        file: &RemoteFile,
        words: &Words,
        replaced: bool,
    ) -> Result<()> {
        let at = SystemTime::now().duration_since(UNIX_EPOCH);
        let at = at.unwrap_or_default().as_secs();
        let mut manifest = file.manifest.clone();
        manifest.binned = Some(Binned { at, replaced });
        let id = random();
        let kept = self.store(batch, id, 0, manifest, words)?;
        batch.bin.insert(id, Some(kept));
        Ok(())
    }

    /// Queue the version after `old_version` of a file. 0 creates it.
    fn store(
        &self,
        batch: &mut Batch,
        id: Id,
        old_version: u64,
        manifest: Manifest,
        words: &Words,
    ) -> Result<RemoteFile> {
        let version = old_version + 1;
        let meta = &self.current().meta;
        let new = (
            manifest.seal(meta, &id, version)?,
            words.seal(meta, &id, version)?,
        );
        batch.bytes += new.0.len() + new.1.len();
        let name = match manifest.binned {
            None => self.name_tag(&manifest.name),
            // Unlike any file name, and different for each.
            Some(_) => self.name_tag(&format!("\0{}", hex::encode(id))),
        };
        batch.commit.files.push(FileChange {
            file: id,
            name,
            expected_version: old_version,
            new: Some(new),
        });
        Ok(RemoteFile {
            id,
            version,
            manifest,
            words: Some(joined(words)),
        })
    }

    fn send(&self, unsent: &mut Vec<(Id, Vec<u8>)>) -> Result<()> {
        at_once(unsent, |(blob, sealed)| {
            self.http.put(&self.chunk_path(blob), sealed)
        })?;
        unsent.clear();
        Ok(())
    }

    fn chunk_path(&self, blob: &Id) -> String {
        format!("{}/chunks/{}", self.root, hex::encode(blob))
    }

    /// `old` is the version to replace, and whether to keep it in the bin.
    fn prepare_put(
        &self,
        old: Option<(&RemoteFile, bool)>,
        batch: &mut Batch,
        summary: &mut Summary,
        name: String,
        from: &Source,
        words: Words,
    ) -> Result<()> {
        let (old, keep_old) = old.map_or((None, false), |(old, keep)| (Some(old), keep));
        // Each old blob is reused at most once. Otherwise repeated chunks would end up
        // sharing a blob, and the server would learn that they are equal.
        let mut reusable: HashMap<[u8; 32], Vec<&ChunkRef>> = HashMap::new();
        for c in old.iter().flat_map(|f| &f.manifest.chunks).rev() {
            reusable.entry(c.hash).or_default().push(c);
        }
        let (size, chunks, uploaded) = self.upload(from, &mut reusable, &mut batch.unsent)?;
        summary.new_chunks += uploaded.len();
        summary.reused_chunks += chunks.len() - uploaded.len();
        batch.commit.add.extend(uploaded);

        let manifest = Manifest {
            name: name.clone(),
            size,
            chunks,
            words: words.hash()?,
            binned: None,
        };
        if old.is_some_and(|f| f.manifest == manifest) {
            return Ok(());
        }
        let (id, version) = old.map_or_else(|| (random(), 0), |f| (f.id, f.version));
        match old {
            // ponytail: one request per file; ask for many at once if big edits get slow.
            Some(old) if keep_old || old.manifest.words != manifest.words => {
                let old_words = self.words(old)?;
                if keep_old {
                    self.keep(batch, old, &old_words, true)?;
                }
                self.index(batch, id, &old_words, &words);
            }
            Some(_) => {}
            None => self.index(batch, id, &Words::default(), &words),
        }
        if let Some(old) = old {
            batch.drop_chunks(old);
        }
        let file = self.store(batch, id, version, manifest, &words)?;
        batch.after.insert(name, Some(file));
        Ok(())
    }

    /// Encrypt and upload the chunks of a file that are not in `reusable`. The last ones wait
    /// in `unsent`, to go together with those of the next files.
    /// Also returns the IDs of the new blobs.
    fn upload(
        &self,
        from: &Source,
        reusable: &mut HashMap<[u8; 32], Vec<&ChunkRef>>,
        unsent: &mut Vec<(Id, Vec<u8>)>,
    ) -> Result<(u64, Vec<ChunkRef>, Vec<Id>)> {
        let (mut input, path): (Box<dyn Read>, _) = match from {
            Source::File(path) => {
                let file = File::open(path).with_context(|| Unreadable::new(path))?;
                (Box::new(file), path.as_path())
            }
            Source::Memory(bytes) => (Box::new(&bytes[..]), Path::new("")),
        };
        let (mut size, mut chunks, mut uploaded) = (0, Vec::new(), Vec::new());
        let mut plain = Vec::with_capacity(CHUNK);
        loop {
            plain.clear();
            input
                .by_ref()
                .take(CHUNK as u64)
                .read_to_end(&mut plain)
                .with_context(|| Unreadable::new(path))?;
            if plain.is_empty() && !chunks.is_empty() {
                break;
            }
            let last = plain.len() < CHUNK;
            size += plain.len() as u64;
            let hash = *blake3::hash(&plain).as_bytes();
            if let Some(c) = reusable.get_mut(&hash).and_then(Vec::pop) {
                chunks.push(c.clone());
            } else {
                pad(&mut plain, MIN_PADDED);
                let (blob, key) = (random(), random());
                unsent.push((blob, seal(&key, &blob, &plain)));
                if unsent.len() >= AT_ONCE {
                    self.send(unsent)?;
                }
                chunks.push(ChunkRef { hash, blob, key });
                uploaded.push(blob);
            }
            if last {
                break;
            }
        }
        Ok((size, chunks, uploaded))
    }

    /// Queue index updates for the words that differ between two versions of a file.
    fn index(&self, batch: &mut Batch, id: Id, old: &Words, new: &Words) {
        let diff = |words: fn(&Words) -> &Vec<String>| {
            let before = BTreeSet::from_iter(words(old));
            let after = BTreeSet::from_iter(words(new));
            let added: Vec<_> = after.difference(&before).map(|w| w.to_string()).collect();
            let dropped: Vec<_> = before.difference(&after).map(|w| w.to_string()).collect();
            (added, dropped)
        };
        let (added, dropped) = diff(|w| &w.mitra);
        batch.bytes += (added.len() + dropped.len()) * size_of::<(Address, Value)>();
        let updates = &mut batch.updates;
        updates.extend(added.into_iter().map(|w| (w, id, Op::Add)));
        updates.extend(dropped.into_iter().map(|w| (w, id, Op::Delete)));

        let (added, dropped) = diff(|w| &w.naive);
        let token = |e: &Epoch, w: &String| (naive_token(&e.naive, w), id);
        let added = added.iter().map(|w| token(self.current(), w));
        batch.commit.naive_add.extend(added);
        // The word may have been added in any epoch.
        let dropped = dropped
            .iter()
            .flat_map(|w| self.epochs.iter().map(move |e| token(e, w)));
        batch.commit.naive_remove.extend(dropped);
    }

    fn commit(&self, files: &mut Files, mut batch: Batch, summary: &mut Summary) -> Result<()> {
        if batch.commit.files.is_empty() {
            return Ok(());
        }
        self.send(&mut batch.unsent)?;
        // Versions of a file share chunks, so delete only what nothing uses any more.
        // ponytail: two devices emptying the bin at once can leave a shared blob behind.
        let staying = files.iter().filter(|f| !batch.after.contains_key(f.0));
        let kept = files.bin.iter().filter(|f| !batch.bin.contains_key(f.0));
        let new = batch.after.values().chain(batch.bin.values()).flatten();
        let left = staying.map(|f| f.1).chain(kept.map(|f| f.1)).chain(new);
        for chunk in left.flat_map(|f| &f.manifest.chunks) {
            batch.dropped.remove(&chunk.blob);
        }
        batch.commit.delete = batch.dropped.into_iter().collect();
        batch.commit.epoch = self.epochs.len() as u64;
        batch.commit.entries = self.claim(&batch.updates)?;
        // Addresses look random, so sorting hides which entries belong to the same file.
        batch.commit.entries.sort_unstable();
        let path = format!("{}/commit", self.root);
        ensure!(
            self.http
                .post(&path, &postcard::to_stdvec(&batch.commit)?)?,
            "a file was changed by another upload at the same time, so this batch was not \
             saved; try again"
        );
        summary.changed_files += batch.after.len();
        for (name, file) in batch.after {
            match file {
                Some(file) => files.insert(name, file),
                None => files.remove(&name),
            };
        }
        for (id, file) in batch.bin {
            match file {
                Some(file) => files.bin.insert(id, file),
                None => files.bin.remove(&id),
            };
        }
        Ok(())
    }

    /// Reserve a fresh counter for every update on the server, then encrypt the updates.
    /// Only whoever wins the reservation ever uses those counters, so none is used twice,
    /// even if two clients write at once or this one crashes before committing.
    ///
    /// Call this only after reading the file versions being replaced. Then a later version of
    /// a file always has higher counters, which is what makes "last operation wins" correct.
    fn claim(&self, updates: &[(String, Id, Op)]) -> Result<Vec<(Address, Value)>> {
        if updates.is_empty() {
            return Ok(vec![]);
        }
        let (epoch, mitra) = (self.epochs.len(), &self.current().mitra);
        for _ in 0..100 {
            let (old_version, counters) = self.counters(epoch, self.current())?;
            let mut counters = mitra::Counters::clone(&counters);
            let entries = updates
                .iter()
                .map(|(word, file, op)| {
                    let n = counters.next(mitra, word);
                    mitra.encrypt(word, n, file, *op)
                })
                .collect();
            let version = old_version + 1;
            let claim = StoredCounters {
                version,
                sealed: mitra.seal_counters(&counters, version)?,
            };
            let path = format!("{}/counters/{epoch}", self.root);
            if self.http.post(&path, &postcard::to_stdvec(&claim)?)? {
                *self.current().counters.lock().unwrap() = (version, Arc::new(counters));
                return Ok(entries);
            }
        }
        bail!("too many uploads at the same time; try again")
    }

    fn counters(&self, number: usize, epoch: &Epoch) -> Result<(u64, Arc<mitra::Counters>)> {
        let known = epoch.counters.lock().unwrap().clone();
        let path = format!("{}/counters/{number}?known={}", self.root, known.0);
        let stored: StoredCounters = postcard::from_bytes(&self.http.get(&path, u64::MAX)?)?;
        if stored.version == known.0 {
            return Ok(known);
        }
        // Going on would use counters a second time.
        ensure!(
            stored.version > known.0,
            "the server went back to older data"
        );
        let counters = epoch.mitra.open_counters(stored.version, &stored.sealed)?;
        let new = (stored.version, Arc::new(counters));
        let mut latest = epoch.counters.lock().unwrap();
        if latest.0 < new.0 {
            *latest = new.clone();
        }
        Ok(new)
    }

    /// Names of the files containing each word, by asking the server through Mitra. Only finds
    /// files uploaded with [`Index::Mitra`]. The server sees less with [`find`].
    pub fn search(&self, files: &Files, words: &[String]) -> Result<Vec<Vec<String>>> {
        let epochs = (1..).zip(&self.epochs);
        let counters = epochs.map(|(n, e)| Ok((&e.mitra, self.counters(n, e)?.1)));
        let counters: Vec<_> = counters.collect::<Result<_>>()?;
        let search = |word: &String| {
            let word = word.to_lowercase();
            let counts = counters.iter().map(|(keys, c)| (*keys, c.get(keys, &word)));
            let counts: Vec<_> = counts.collect();
            let wanted = counts.iter().flat_map(|(k, n)| k.addresses(&word, *n));
            let wanted: Vec<Address> = wanted.collect();
            if wanted.is_empty() {
                return Ok(vec![]); // never indexed, so there is nothing to ask the server
            }
            let path = format!("{}/search", self.root);
            let answers = self.http.ask(&path, &postcard::to_stdvec(&wanted)?)?;
            let answers: Vec<Option<Value>> = postcard::from_bytes(&answers)?;
            ensure!(answers.len() == wanted.len(), "wrong number of answers");
            let (mut rest, mut live) = (&answers[..], BTreeSet::new());
            for (keys, count) in counts {
                let (answers, later) = rest.split_at(count as usize);
                keys.resolve(&word, answers, &mut live)?;
                rest = later;
            }
            Ok(names(files, &live))
        };
        words.iter().map(search).collect()
    }

    /// The same for one word through the naive index.
    pub fn naive_search(&self, files: &Files, word: &str) -> Result<Vec<String>> {
        let mut hits = BTreeSet::new();
        for epoch in &self.epochs {
            let token = hex::encode(naive_token(&epoch.naive, &word.to_lowercase()));
            let body = self
                .http
                .get(&format!("{}/naive/{token}", self.root), u64::MAX)?;
            hits.extend(postcard::from_bytes::<Vec<Id>>(&body)?);
        }
        Ok(names(files, &hits))
    }

    /// Download into a new file at `out`. Never overwrites, and leaves nothing on failure.
    pub fn download(&self, file: &RemoteFile, out: &Path) -> Result<()> {
        let mut output = File::create_new(out).with_context(|| format!("can't create {out:?}"))?;
        let result = self.write_chunks(&file.manifest, &mut output);
        if result.is_err() {
            drop(output);
            let _ = fs::remove_file(out);
        }
        result
    }

    fn write_chunks(&self, manifest: &Manifest, output: &mut File) -> Result<()> {
        let mut left = manifest.size;
        for chunks in manifest.chunks.chunks(AT_ONCE) {
            let plain = at_once(chunks, |c| {
                let path = self.chunk_path(&c.blob);
                let sealed = self.http.get(&path, MAX_SEALED_CHUNK as u64)?;
                open(&c.key, &c.blob, &sealed)
            })?;
            for plain in plain {
                let len = left.min(CHUNK as u64);
                let data = plain.get(..len as usize).context("chunk is too short")?;
                output.write_all(data)?;
                left -= len;
            }
        }
        output.sync_all()?;
        Ok(())
    }
}

/// Runs `f` on all items at the same time. Returns the results in order, or the first error.
// ponytail: each round waits for its slowest chunk; keep a queue going if that gets noticeable.
fn at_once<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> Result<R> + Sync) -> Result<Vec<R>> {
    thread::scope(|s| {
        let running = items.iter().map(|item| s.spawn(|| f(item)));
        let running = Vec::from_iter(running);
        let results = running.into_iter().map(|t| t.join().expect("no panic"));
        results.collect()
    })
}

/// Leaves the old file as it was if this fails.
pub(crate) fn replace_file(path: &Path, contents: &[u8]) -> Result<()> {
    let tmp = path.with_extension(hex::encode(random::<8>()));
    let written = fs::write(&tmp, contents).and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(written?)
}

/// Every file in `paths`, looking inside folders, and the folders that can't be opened, with
/// the reason. Sorted, so runs are repeatable.
pub fn walk(paths: &[PathBuf]) -> (Vec<PathBuf>, Vec<String>) {
    let (mut files, mut skipped) = (Vec::new(), Vec::new());
    for path in paths {
        if !path.is_dir() {
            files.push(path.clone());
            continue;
        }
        let entries: std::io::Result<Vec<_>> =
            fs::read_dir(path).and_then(|dir| dir.map(|e| Ok(e?.path())).collect());
        match entries {
            Ok(mut entries) => {
                entries.sort();
                let inside = walk(&entries);
                files.extend(inside.0);
                skipped.extend(inside.1);
            }
            Err(e) => skipped.push(format!("{}: {e}", path.display())),
        }
    }
    (files, skipped)
}

/// In a shared space someone else picks the file names. They must not control a terminal, or
/// use right-to-left marks to make `exe.txt` out of `txt.exe`.
pub fn printable(name: &str) -> String {
    let tricky = |c: char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    name.replace(tricky, "\u{fffd}")
}

/// Names of the files containing each word, without asking the server. Needs
/// [`Client::load_words`]. It doesn't matter which index the files were uploaded for.
pub fn find(files: &Files, words: &[String]) -> Result<Vec<Vec<String>>> {
    // ponytail: reads through all words, 8 MiB for 10,000 emails; map words to files if slow.
    let search = |word: &String| {
        let word = format!("{GAP}{}{GAP}", word.to_lowercase());
        let mut names = Vec::new();
        for (name, file) in files.iter() {
            let words = file.words.as_ref().context("the words are not loaded")?;
            if words.contains(&word) {
                names.push(name.clone());
            }
        }
        names.sort();
        Ok(names)
    };
    words.iter().map(search).collect()
}

/// Names of the files that have each term in their contents, or anywhere in their name or
/// folder. Works like [`find`] otherwise.
pub fn find_anywhere(files: &Files, terms: &[Term]) -> Result<Vec<BTreeSet<String>>> {
    let normal: Vec<_> = files.keys().map(|n| (n, keywords::normal(n))).collect();
    let search = |term: &Term| {
        let mut names = BTreeSet::new();
        if term.in_contents {
            names.extend(find(files, std::slice::from_ref(&term.text))?.remove(0));
        }
        let by_name = normal.iter().filter(|(_, n)| n.contains(&term.text));
        names.extend(by_name.map(|(name, _)| name.to_string()));
        Ok(names)
    };
    terms.iter().map(search).collect()
}

fn named<'a>(files: &'a Files, name: &str) -> Result<&'a RemoteFile> {
    let file = files.get(name);
    file.with_context(|| format!("no file named {name}"))
}

fn binned<'a>(files: &'a Files, id: &Id) -> Result<&'a RemoteFile> {
    files.bin.get(id).context("that is not in the bin any more")
}

fn joined(words: &Words) -> String {
    let mut out = String::from(GAP);
    let lists = [&words.mitra, &words.naive, &words.device];
    for word in lists.into_iter().flatten() {
        out.extend([word, GAP.encode_utf8(&mut [0; 4]) as &str]);
    }
    out
}

fn names(files: &Files, hits: &BTreeSet<Id>) -> Vec<String> {
    let found = files.iter().filter(|(_, f)| hits.contains(&f.id));
    let mut names: Vec<_> = found.map(|(name, _)| name.clone()).collect();
    names.sort();
    names
}
