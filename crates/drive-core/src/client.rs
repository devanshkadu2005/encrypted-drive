//! Sync client: encrypts on this device and talks to the server over HTTP.

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

use anyhow::{Context, Result, bail};

use crate::{
    crypto::{CHUNK, Key, MAX_SEALED_CHUNK, SpaceKey, naive_token, open, pad, random, seal},
    manifest::{ChunkRef, Commit, Id, Manifest, StoredManifest},
};

pub struct Client {
    http: ureq::Agent,
    server: String,
    meta: Key,
    naive: Key,
}

pub struct RemoteFile {
    id: Id,
    pub version: u64,
    pub manifest: Manifest,
}

#[derive(Debug, PartialEq)]
pub struct Uploaded {
    pub new_chunks: usize,
    pub reused_chunks: usize,
}

impl Client {
    pub fn new(server: &str, space: &SpaceKey) -> Self {
        Self {
            http: ureq::agent(),
            server: server.trim_end_matches('/').to_owned(),
            meta: space.meta(),
            naive: space.naive_search(),
        }
    }

    /// Every file, by name.
    // ponytail: downloads all manifests each call; page or cache them once that is slow.
    pub fn list(&self) -> Result<HashMap<String, RemoteFile>> {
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

    /// Upload `path` as `name`, searchable by `keywords` through the naive index.
    /// `files` comes from [`Client::list`] and is kept up to date.
    pub fn put(
        &self,
        files: &mut HashMap<String, RemoteFile>,
        name: &str,
        path: &Path,
        keywords: BTreeSet<String>,
    ) -> Result<Uploaded> {
        let input = File::open(path).with_context(|| format!("can't open {path:?}"))?;
        let old = files.get(name);
        // Each old blob is reused at most once. Otherwise repeated chunks would end up
        // sharing a blob, and the server would learn that they are equal.
        let mut reusable: HashMap<[u8; 32], Vec<&ChunkRef>> = HashMap::new();
        for c in old.iter().flat_map(|f| &f.manifest.chunks).rev() {
            reusable.entry(c.hash).or_default().push(c);
        }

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

        let uploaded = Uploaded {
            new_chunks,
            reused_chunks: chunks.len() - new_chunks,
        };
        let manifest = Manifest {
            name: name.to_owned(),
            size,
            chunks,
            keywords: keywords.into_iter().collect(),
        };
        if old.is_some_and(|f| f.manifest == manifest) {
            return Ok(uploaded);
        }

        let before: BTreeSet<_> = old.iter().flat_map(|f| &f.manifest.keywords).collect();
        let after: BTreeSet<_> = manifest.keywords.iter().collect();
        let token = |w: &&String| naive_token(&self.naive, w);
        let delete = reusable.into_values().flatten().map(|c| c.blob).collect();
        let (id, expected_version) = old.map_or_else(|| (random(), 0), |f| (f.id, f.version));
        let version = expected_version + 1;
        let commit = Commit {
            expected_version,
            manifest: manifest.seal(&self.meta, &id, version)?,
            delete,
            naive_add: after.difference(&before).map(token).collect(),
            naive_remove: before.difference(&after).map(token).collect(),
        };
        let sent = self
            .http
            .post(format!("{}/manifests/{}", self.server, hex::encode(id)))
            .send(&postcard::to_stdvec(&commit)?[..]);
        match sent {
            Err(ureq::Error::StatusCode(409)) => {
                bail!("{name} was changed by another upload at the same time; try again")
            }
            other => other.context("saving the file version failed")?,
        };
        let file = RemoteFile {
            id,
            version,
            manifest,
        };
        files.insert(name.to_owned(), file);
        Ok(uploaded)
    }

    /// Names of the files containing `word`, found by the server through the naive index.
    pub fn search(&self, files: &HashMap<String, RemoteFile>, word: &str) -> Result<Vec<String>> {
        let token = naive_token(&self.naive, &word.to_lowercase());
        let hits: Vec<Id> =
            postcard::from_bytes(&self.get(&format!("/naive/{}", hex::encode(token)), u64::MAX)?)?;
        let hits: BTreeSet<Id> = hits.into_iter().collect();
        let mut names: Vec<_> = files
            .iter()
            .filter(|(_, f)| hits.contains(&f.id))
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        Ok(names)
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
}
