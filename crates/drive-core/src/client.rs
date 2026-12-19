//! Sync client: encrypts on this device and talks to the server over HTTP.

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    account::Account,
    crypto::{CHUNK, Key, MAX_SEALED_CHUNK, naive_token, open, pad, random, seal},
    http::Http,
    manifest::{ChunkRef, Commit, FileChange, Id, Manifest, StoredCounters, StoredManifest},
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
    pub fn list(&self) -> Result<Files> {
        let path = format!("{}/manifests", self.root);
        let body = self.http.get(&path, u64::MAX)?;
        let mut files = HashMap::new();
        for s in postcard::from_bytes::<Vec<StoredManifest>>(&body)? {
            let index = (s.epoch as usize).checked_sub(1);
            let epoch = index
                .and_then(|i| self.epochs.get(i))
                .context("the space's keys have just changed; try again")?;
            let manifest = Manifest::open(&epoch.meta, &s.file, s.version, &s.manifest)?;
            let file = RemoteFile {
                id: s.file,
                version: s.version,
                manifest,
            };
            files.insert(file.manifest.name.clone(), file);
        }
        Ok(files)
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
                    let keywords = Vec::from_iter(keywords);
                    let words = match naive {
                        true => (vec![], keywords),
                        false => (keywords, vec![]),
                    };
                    self.prepare_put(files, &mut batch, &mut summary, name, &path, words)?;
                }
                Change::Remove { name } => {
                    let old = files
                        .get(&name)
                        .with_context(|| format!("no file named {name}"))?;
                    let blobs = old.manifest.chunks.iter().map(|c| c.blob);
                    batch.commit.delete.extend(blobs);
                    self.index(&mut batch, old.id, Some(&old.manifest), None);
                    batch.commit.files.push(FileChange {
                        file: old.id,
                        name: self.name_tag(&name),
                        expected_version: old.version,
                        manifest: None,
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
        (keywords, naive_keywords): (Vec<String>, Vec<String>),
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
            keywords,
            naive_keywords,
        };
        if old.is_some_and(|f| f.manifest == manifest) {
            return Ok(());
        }
        let (id, expected_version) = old.map_or_else(|| (random(), 0), |f| (f.id, f.version));
        let version = expected_version + 1;
        self.index(batch, id, old.map(|f| &f.manifest), Some(&manifest));
        let unused = reusable.into_values().flatten().map(|c| c.blob);
        batch.commit.delete.extend(unused);
        let sealed = manifest.seal(&self.current().meta, &id, version)?;
        batch.bytes += sealed.len();
        batch.commit.files.push(FileChange {
            file: id,
            name: self.name_tag(&name),
            expected_version,
            manifest: Some(sealed),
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
                pad(&mut plain);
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
    fn index(&self, batch: &mut Batch, id: Id, old: Option<&Manifest>, new: Option<&Manifest>) {
        let diff = |words: fn(&Manifest) -> &Vec<String>| {
            let before: BTreeSet<_> = old.into_iter().flat_map(words).collect();
            let after: BTreeSet<_> = new.into_iter().flat_map(words).collect();
            let added: Vec<_> = after.difference(&before).map(|w| w.to_string()).collect();
            let dropped: Vec<_> = before.difference(&after).map(|w| w.to_string()).collect();
            (added, dropped)
        };
        let (added, dropped) = diff(|m| &m.keywords);
        let updates = &mut batch.updates;
        updates.extend(added.into_iter().map(|w| (w, id, Op::Add)));
        updates.extend(dropped.into_iter().map(|w| (w, id, Op::Delete)));

        let (added, dropped) = diff(|m| &m.naive_keywords);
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
            let (old_version, mut counters) = self.counters(epoch, mitra)?;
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
                return Ok(entries);
            }
        }
        bail!("too many uploads at the same time; try again")
    }

    fn counters(&self, epoch: usize, keys: &mitra::Keys) -> Result<(u64, mitra::Counters)> {
        let path = format!("{}/counters/{epoch}", self.root);
        let stored: StoredCounters = postcard::from_bytes(&self.http.get(&path, u64::MAX)?)?;
        let counters = match stored.version {
            0 => mitra::Counters::default(),
            v => keys.open_counters(v, &stored.sealed)?,
        };
        Ok((stored.version, counters))
    }

    /// Names of the files containing each word, through Mitra.
    pub fn search(&self, files: &Files, words: &[String]) -> Result<Vec<Vec<String>>> {
        // ponytail: old tables never change, so cache them if fetching one per epoch gets slow.
        let epochs = (1..).zip(&self.epochs);
        let counters = epochs.map(|(n, e)| Ok((&e.mitra, self.counters(n, &e.mitra)?.1)));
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

fn names(files: &Files, hits: &BTreeSet<Id>) -> Vec<String> {
    let found = files.iter().filter(|(_, f)| hits.contains(&f.id));
    let mut names: Vec<_> = found.map(|(name, _)| name.clone()).collect();
    names.sort();
    names
}
