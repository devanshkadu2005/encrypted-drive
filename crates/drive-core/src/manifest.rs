//! A manifest describes one version of one file. The server only sees it encrypted.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::crypto::{CHUNK, Key, open, pad, seal};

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
}

/// Binds a manifest to its file and version, so the server can't swap them around.
fn aad(file: &Id, version: u64) -> Vec<u8> {
    [&b"manifest/v2"[..], file, &version.to_be_bytes()].concat()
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

/// Body of `POST /manifests/{file}`: one new file version.
#[derive(Serialize, Deserialize)]
pub struct Commit {
    /// Version being replaced; 0 for a new file.
    pub expected_version: u64,
    pub manifest: Vec<u8>,
    /// Blobs only the replaced version used.
    pub delete: Vec<Id>,
    /// Naive search tokens this version adds and drops.
    pub naive_add: Vec<[u8; 32]>,
    pub naive_remove: Vec<[u8; 32]>,
}

/// One row of `GET /manifests`.
#[derive(Serialize, Deserialize)]
pub struct StoredManifest {
    pub file: Id,
    pub version: u64,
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
        };
        let sealed = m.seal(&meta, &file, 1).unwrap();
        assert_eq!(Manifest::open(&meta, &file, 1, &sealed).unwrap(), m);
        assert!(Manifest::open(&meta, &file, 2, &sealed).is_err());
        assert!(Manifest::open(&meta, &random(), 1, &sealed).is_err());
    }
}
