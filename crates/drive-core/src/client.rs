//! Sync client: encrypts on this device and talks to the server over HTTP.

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    account::Account,
    crypto::{CHUNK, Key, MAX_SEALED_CHUNK, MIN_PADDED, naive_token, open, pad, random, seal},
    http::Http,
    keywords,
    manifest::{
        ChunkRef, Commit, FileChange, Id, Manifest, StoredCounters, StoredManifest, StoredWords,
        Words,
    },
    mitra::{self, Address, Op, Value},
    space::Space,
};

/// A commit is sent once it holds this many files or manifest bytes.
const BATCH_FILES: usize = 1000;
const BATCH_BYTES: usize = 16 * 1024 * 1024;

/// Reads one space, and writes to it if this account owns it.
pub struct Client {
    http: Http,
    /// Address of the space on the server.
    root: String,
    owner: String,
    writable: bool,
    /// Oldest first. Everything new goes into the last one.
    epochs: Vec<Epoch>,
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
}

/// Every file, by name.
pub type Files = HashMap<String, RemoteFile>;

pub enum Change {
    Put {
        name: String,
        path: PathBuf,
        /// Words to find the file by. Empty if it should not be searchable.
        keywords: BTreeSet<String>,
        /// Index the words with the broken naive scheme instead of Mitra.
        naive: bool,
    },
    Remove {
        name: String,
    },
}

impl Change {
    /// Upload `path` as `name`, searchable if it is text.
    pub fn put(name: String, path: PathBuf) -> Result<Self> {
        // ponytail: reads a searchable file whole; stream it if huge text files matter.
        let keywords = match keywords::supports(&path) {
            true => {
                let bytes = fs::read(&path).with_context(|| format!("can't read {path:?}"))?;
                keywords::of_file(&path, &bytes)
            }
            false => BTreeSet::new(),
        };
        Ok(Self::Put {
            name,
            path,
            keywords,
            naive: false,
        })
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub changed_files: usize,
    pub new_chunks: usize,
    pub reused_chunks: usize,
}

/// Changes whose chunks are uploaded but which are not committed yet.
#[derive(Default)]
struct Batch {
    commit: Commit,
    bytes: usize,
    updates: Vec<(String, Id, Op)>,
    /// What each name will be after the commit; None if deleted.
    after: HashMap<String, Option<RemoteFile>>,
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
        let mut files = HashMap::new();
        for s in postcard::from_bytes::<Vec<StoredManifest>>(&body)? {
            let manifest =
                Manifest::open(&self.epoch(s.epoch)?.meta, &s.file, s.version, &s.manifest)?;
            let file = RemoteFile {
                id: s.file,
                version: s.version,
                manifest,
            };
            files.insert(file.manifest.name.clone(), file);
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
        let path = format!("{}/words/{}", self.root, hex::encode(file.id));
        let stored: StoredWords = postcard::from_bytes(&self.http.get(&path, u64::MAX)?)?;
        ensure!(
            stored.version == file.version,
            "a file was changed by another upload at the same time; try again"
        );
        let meta = &self.epoch(stored.epoch)?.meta;
        Words::open(meta, &file.id, file.version, &stored.words)
    }

    /// Apply changes in order. `files` comes from [`Client::list`] and is kept up to date.
    /// Changes are committed in batches, so after an error the earlier batches are saved.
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
            let change = change?;
            let (Change::Put { name, .. } | Change::Remove { name }) = &change;
            if batch.after.contains_key(name)
                || batch.after.len() >= BATCH_FILES
                || batch.bytes >= BATCH_BYTES
            {
                self.commit(files, std::mem::take(&mut batch), &mut summary)?;
            }
            match change {
                Change::Put {
                    name,
                    path,
                    keywords,
                    naive,
                } => {
                    let mut words = Words::default();
                    let list = match naive {
                        true => &mut words.naive,
                        false => &mut words.mitra,
                    };
                    list.extend(keywords);
                    self.prepare_put(files, &mut batch, &mut summary, name, &path, words)?;
                }
                Change::Remove { name } => {
                    let old = files
                        .get(&name)
                        .with_context(|| format!("no file named {name}"))?;
                    let blobs = old.manifest.chunks.iter().map(|c| c.blob);
                    batch.commit.delete.extend(blobs);
                    self.index(&mut batch, old.id, &self.words(old)?, &Words::default());
                    batch.commit.files.push(FileChange {
                        file: old.id,
                        name: self.name_tag(&name),
                        expected_version: old.version,
                        new: None,
                    });
                    batch.after.insert(name, None);
                }
            }
        }
        self.commit(files, batch, &mut summary)?;
        Ok(summary)
    }

    fn prepare_put(
        &self,
        files: &Files,
        batch: &mut Batch,
        summary: &mut Summary,
        name: String,
        path: &Path,
        words: Words,
    ) -> Result<()> {
        let old = files.get(&name);
        // Each old blob is reused at most once. Otherwise repeated chunks would end up
        // sharing a blob, and the server would learn that they are equal.
        let mut reusable: HashMap<[u8; 32], Vec<&ChunkRef>> = HashMap::new();
        for c in old.iter().flat_map(|f| &f.manifest.chunks).rev() {
            reusable.entry(c.hash).or_default().push(c);
        }
        let (size, chunks, uploaded) = self.upload(path, &mut reusable)?;
        summary.new_chunks += uploaded.len();
        summary.reused_chunks += chunks.len() - uploaded.len();
        batch.commit.add.extend(uploaded);

        let manifest = Manifest {
            name: name.clone(),
            size,
            chunks,
            words: words.hash()?,
        };
        if old.is_some_and(|f| f.manifest == manifest) {
            return Ok(());
        }
        let (id, expected_version) = old.map_or_else(|| (random(), 0), |f| (f.id, f.version));
        let version = expected_version + 1;
        match old {
            // ponytail: one request per file; ask for many at once if big edits get slow.
            Some(old) if old.manifest.words != manifest.words => {
                self.index(batch, id, &self.words(old)?, &words);
            }
            Some(_) => {}
            None => self.index(batch, id, &Words::default(), &words),
        }
        let unused = reusable.into_values().flatten().map(|c| c.blob);
        batch.commit.delete.extend(unused);
        let sealed = manifest.seal(&self.current().meta, &id, version)?;
        let words = words.seal(&self.current().meta, &id, version)?;
        batch.bytes += sealed.len() + words.len();
        batch.commit.files.push(FileChange {
            file: id,
            name: self.name_tag(&name),
            expected_version,
            new: Some((sealed, words)),
        });
        let file = RemoteFile {
            id,
            version,
            manifest,
        };
        batch.after.insert(name, Some(file));
        Ok(())
    }

    /// Encrypt and upload the chunks of a file that are not in `reusable`.
    /// Also returns the IDs of the new blobs.
    fn upload(
        &self,
        path: &Path,
        reusable: &mut HashMap<[u8; 32], Vec<&ChunkRef>>,
    ) -> Result<(u64, Vec<ChunkRef>, Vec<Id>)> {
        let input = File::open(path).with_context(|| format!("can't open {path:?}"))?;
        let (mut size, mut chunks, mut uploaded) = (0, Vec::new(), Vec::new());
        let mut plain = Vec::with_capacity(CHUNK);
        loop {
            plain.clear();
            (&input)
                .take(CHUNK as u64)
                .read_to_end(&mut plain)
                .with_context(|| format!("can't read {path:?}"))?;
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
                let path = format!("{}/chunks/{}", self.root, hex::encode(blob));
                self.http.put(&path, &seal(&key, &blob, &plain))?;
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
        if batch.after.is_empty() {
            return Ok(());
        }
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

    /// Names of the files containing each word, through Mitra.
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
        for c in &manifest.chunks {
            let path = format!("{}/chunks/{}", self.root, hex::encode(c.blob));
            let sealed = self.http.get(&path, MAX_SEALED_CHUNK as u64)?;
            let plain = open(&c.key, &c.blob, &sealed)?;
            let len = left.min(CHUNK as u64);
            let data = plain.get(..len as usize).context("chunk is too short")?;
            output.write_all(data)?;
            left -= len;
        }
        output.sync_all()?;
        Ok(())
    }
}

/// Every file in `paths`, looking inside folders. Sorted, so runs are repeatable.
pub fn walk(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_dir() {
            let entries: std::io::Result<Vec<_>> =
                fs::read_dir(path)?.map(|e| Ok(e?.path())).collect();
            let mut entries = entries?;
            entries.sort();
            files.extend(walk(&entries)?);
        } else {
            files.push(path.clone());
        }
    }
    Ok(files)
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

fn names(files: &Files, hits: &BTreeSet<Id>) -> Vec<String> {
    let found = files.iter().filter(|(_, f)| hits.contains(&f.id));
    let mut names: Vec<_> = found.map(|(name, _)| name.clone()).collect();
    names.sort();
    names
}
