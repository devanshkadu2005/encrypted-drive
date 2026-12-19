//! Sync client: encrypts on this device and talks to the server over HTTP.

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};

use crate::{
    crypto::{CHUNK, Key, MAX_SEALED_CHUNK, SpaceKey, naive_token, open, pad, random, seal},
    manifest::{ChunkRef, Commit, FileChange, Id, Manifest, StoredCounters, StoredManifest},
    mitra::{self, Address, Op, Value},
};

/// A commit is sent once it holds this many files or manifest bytes.
const BATCH_FILES: usize = 1000;
const BATCH_BYTES: usize = 16 * 1024 * 1024;

pub struct Client {
    http: ureq::Agent,
    server: String,
    meta: Key,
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
    pub fn new(server: &str, space: &SpaceKey) -> Self {
        Self {
            http: ureq::agent(),
            server: server.trim_end_matches('/').to_owned(),
            meta: space.meta(),
            naive: space.naive_search(),
            mitra: mitra::Keys::new(space),
        }
    }

    // ponytail: downloads all manifests each call; page or cache them once that is slow.
    pub fn list(&self) -> Result<Files> {
        let body = self.get("/manifests", u64::MAX)?;
        let mut files = HashMap::new();
        for s in postcard::from_bytes::<Vec<StoredManifest>>(&body)? {
            let manifest = Manifest::open(&self.meta, &s.file, s.version, &s.manifest)?;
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
        let (size, chunks, new_chunks) = self.upload(path, &mut reusable)?;
        summary.new_chunks += new_chunks;
        summary.reused_chunks += chunks.len() - new_chunks;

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
        let sealed = manifest.seal(&self.meta, &id, version)?;
        batch.bytes += sealed.len();
        batch.commit.files.push(FileChange {
            file: id,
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
    fn upload(
        &self,
        path: &Path,
        reusable: &mut HashMap<[u8; 32], Vec<&ChunkRef>>,
    ) -> Result<(u64, Vec<ChunkRef>, usize)> {
        let input = File::open(path).with_context(|| format!("can't open {path:?}"))?;
        let (mut size, mut chunks, mut new_chunks) = (0, Vec::new(), 0);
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
                self.http
                    .put(format!("{}/chunks/{}", self.server, hex::encode(blob)))
                    .send(&seal(&key, &blob, &plain)[..])
                    .context("chunk upload failed")?;
                chunks.push(ChunkRef { hash, blob, key });
                new_chunks += 1;
            }
            if last {
                break;
            }
        }
        Ok((size, chunks, new_chunks))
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
        let token = |w: String| (naive_token(&self.naive, &w), id);
        batch.commit.naive_add.extend(added.into_iter().map(token));
        let dropped = dropped.into_iter().map(token);
        batch.commit.naive_remove.extend(dropped);
    }

    fn commit(&self, files: &mut Files, mut batch: Batch, summary: &mut Summary) -> Result<()> {
        if batch.after.is_empty() {
            return Ok(());
        }
        batch.commit.entries = self.claim(&batch.updates)?;
        // Addresses look random, so sorting hides which entries belong to the same file.
        batch.commit.entries.sort_unstable();
        ensure!(
            self.post("/commit", &postcard::to_stdvec(&batch.commit)?)?,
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
        for _ in 0..100 {
            let (old_version, mut counters) = self.counters()?;
            let entries = updates
                .iter()
                .map(|(word, file, op)| {
                    let n = counters.next(&self.mitra, word);
                    self.mitra.encrypt(word, n, file, *op)
                })
                .collect();
            let version = old_version + 1;
            let claim = StoredCounters {
                version,
                sealed: self.mitra.seal_counters(&counters, version)?,
            };
            if self.post("/counters", &postcard::to_stdvec(&claim)?)? {
                return Ok(entries);
            }
        }
        bail!("too many uploads at the same time; try again")
    }

    fn counters(&self) -> Result<(u64, mitra::Counters)> {
        let stored: StoredCounters = postcard::from_bytes(&self.get("/counters", u64::MAX)?)?;
        let counters = match stored.version {
            0 => mitra::Counters::default(),
            v => self.mitra.open_counters(v, &stored.sealed)?,
        };
        Ok((stored.version, counters))
    }

    /// Names of the files containing each word, through Mitra.
    pub fn search(&self, files: &Files, words: &[String]) -> Result<Vec<Vec<String>>> {
        let (_, counters) = self.counters()?;
        let search = |word: &String| {
            let word = word.to_lowercase();
            let count = counters.get(&self.mitra, &word);
            if count == 0 {
                return Ok(vec![]); // never indexed, so there is nothing to ask the server
            }
            let wanted = postcard::to_stdvec(&self.mitra.addresses(&word, count))?;
            let mut response = self
                .http
                .post(format!("{}/search", self.server))
                .send(&wanted[..])
                .context("search failed")?;
            let body = response.body_mut().with_config().limit(u64::MAX);
            let answers: Vec<Option<Value>> = postcard::from_bytes(&body.read_to_vec()?)?;
            ensure!(answers.len() == count as usize, "wrong number of answers");
            Ok(names(files, &self.mitra.resolve(&word, &answers)?))
        };
        words.iter().map(search).collect()
    }

    /// The same for one word through the naive index.
    pub fn naive_search(&self, files: &Files, word: &str) -> Result<Vec<String>> {
        let token = naive_token(&self.naive, &word.to_lowercase());
        let body = self.get(&format!("/naive/{}", hex::encode(token)), u64::MAX)?;
        let hits: Vec<Id> = postcard::from_bytes(&body)?;
        Ok(names(files, &hits.into_iter().collect()))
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
            let path = format!("/chunks/{}", hex::encode(c.blob));
            let sealed = self.get(&path, MAX_SEALED_CHUNK as u64)?;
            let plain = open(&c.key, &c.blob, &sealed)?;
            let len = left.min(CHUNK as u64);
            let data = plain.get(..len as usize).context("chunk is too short")?;
            output.write_all(data)?;
            left -= len;
        }
        output.sync_all()?;
        Ok(())
    }

    fn get(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let mut response = self
            .http
            .get(format!("{}{path}", self.server))
            .call()
            .context("request to the server failed")?;
        Ok(response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()?)
    }

    /// Returns false if the server reports a conflict with another writer.
    fn post(&self, path: &str, body: &[u8]) -> Result<bool> {
        match self.http.post(format!("{}{path}", self.server)).send(body) {
            Ok(_) => Ok(true),
            Err(ureq::Error::StatusCode(409)) => Ok(false),
            Err(e) => Err(e).context("saving to the server failed"),
        }
    }
}

fn names(files: &Files, hits: &BTreeSet<Id>) -> Vec<String> {
    let found = files.iter().filter(|(_, f)| hits.contains(&f.id));
    let mut names: Vec<_> = found.map(|(name, _)| name.clone()).collect();
    names.sort();
    names
}
