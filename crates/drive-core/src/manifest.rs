//! A manifest describes one version of one file. The server only sees it encrypted.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{CHUNK, Key, open, pad, seal},
    mitra::{Address, Value},
};

pub type Id = [u8; 16];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ChunkRef {
    /// BLAKE3 of the unpadded plaintext. Finds unchanged chunks on the next upload.
    pub hash: [u8; 32],
    pub blob: Id,
    pub key: Key,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub name: String,
    pub size: u64,
    pub chunks: Vec<ChunkRef>,
    /// Sorted words this version is indexed under. Empty if it is not searchable.
    pub keywords: Vec<String>,
    /// The same for the naive index.
    pub naive_keywords: Vec<String>,
}

/// Binds a manifest to its file and version, so the server can't swap them around.
fn aad(file: &Id, version: u64) -> Vec<u8> {
    [&b"manifest/v3"[..], file, &version.to_be_bytes()].concat()
}

impl Manifest {
    pub fn seal(&self, meta: &Key, file: &Id, version: u64) -> Result<Vec<u8>> {
        let mut plain = postcard::to_stdvec(self)?;
        pad(&mut plain); // otherwise the length reveals the name's length
        Ok(seal(meta, &aad(file, version), &plain))
    }

    pub fn open(meta: &Key, file: &Id, version: u64, sealed: &[u8]) -> Result<Self> {
        let plain = open(meta, &aad(file, version), sealed)?;
        let (manifest, _padding) = postcard::take_from_bytes::<Self>(&plain)?;
        let want = manifest.size.div_ceil(CHUNK as u64).max(1);
        ensure!(
            manifest.chunks.len() as u64 == want,
            "manifest has the wrong number of chunks"
        );
        Ok(manifest)
    }
}

/// Body of `POST /spaces/{space}/commit`. The server applies all of it or none of it.
#[derive(Serialize, Deserialize, Default)]
pub struct Commit {
    /// Refused unless this is the space's current epoch. Otherwise a device that missed a
    /// revocation would upload files the revoked member can read.
    pub epoch: u64,
    pub files: Vec<FileChange>,
    /// Newly uploaded blobs. Blobs no commit ever names are cleaned up.
    pub add: Vec<Id>,
    /// Blobs that only replaced or deleted versions used.
    pub delete: Vec<Id>,
    /// New Mitra entries of all files together, sorted by address.
    pub entries: Vec<(Address, Value)>,
    /// Naive search tokens added and dropped.
    pub naive_add: Vec<([u8; 32], Id)>,
    pub naive_remove: Vec<([u8; 32], Id)>,
}

#[derive(Serialize, Deserialize)]
pub struct FileChange {
    pub file: Id,
    /// Keyed hash of the file name. The server allows one file per name.
    pub name: [u8; 32],
    /// Version being replaced; 0 for a new file.
    pub expected_version: u64,
    /// None deletes the file.
    pub manifest: Option<Vec<u8>>,
}

/// The encrypted counter table of one epoch. Version 0 means there is none yet.
#[derive(Serialize, Deserialize, Default)]
pub struct StoredCounters {
    pub version: u64,
    pub sealed: Vec<u8>,
}

/// One row of `GET /spaces/{space}/manifests`.
#[derive(Serialize, Deserialize)]
pub struct StoredManifest {
    pub file: Id,
    pub version: u64,
    /// Whose key the manifest is encrypted with.
    pub epoch: u64,
    pub manifest: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random;

    #[test]
    fn bound_to_file_and_version() {
        let (meta, file) = (random(), random());
        let chunk = ChunkRef {
            hash: random(),
            blob: random(),
            key: random(),
        };
        let m = Manifest {
            name: "a.txt".into(),
            size: 3,
            chunks: vec![chunk],
            keywords: vec!["pipeline".into()],
            naive_keywords: vec![],
        };
        let sealed = m.seal(&meta, &file, 1).unwrap();
        assert_eq!(Manifest::open(&meta, &file, 1, &sealed).unwrap(), m);
        assert!(Manifest::open(&meta, &file, 2, &sealed).is_err());
        assert!(Manifest::open(&meta, &random(), 1, &sealed).is_err());
    }
}
