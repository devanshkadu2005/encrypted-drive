//! A manifest describes one version of one file. The server only sees it encrypted.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{CHUNK, Key, MIN_PADDED, open, pad, seal},
    mitra::{Address, Value},
};

pub type Id = [u8; 16];

/// Smallest padded manifest. Small, because listing a space downloads every manifest. Enough
/// for a file of one chunk with a name of about 130 bytes.
const MIN_MANIFEST: usize = 256;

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
    /// [`Words::hash`] of the words this version is indexed under.
    pub words: [u8; 32],
    /// None unless it is in the bin. Must stay last, see [`Manifest::open`].
    pub binned: Option<Binned>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Binned {
    /// In seconds since 1970, by the clock of the device that did it.
    pub at: u64,
    /// True if a newer version took its place, false if it was deleted.
    pub replaced: bool,
}

/// The sorted words of one version of a file, by where they can be searched. Every list can be
/// searched on the device, and changing or deleting the file needs them to update the server's
/// indexes. They are stored apart from the manifest, so listing a space doesn't download them.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Words {
    pub mitra: Vec<String>,
    pub naive: Vec<String>,
    /// Only on the device. Must stay last, see [`Words::open`].
    pub device: Vec<String>,
}

impl Words {
    pub fn hash(&self) -> Result<[u8; 32]> {
        let mut plain = postcard::to_stdvec(self)?;
        if self.device.is_empty() {
            plain.pop(); // as it was before there was this list
        }
        Ok(*blake3::hash(&plain).as_bytes())
    }

    pub fn seal(&self, meta: &Key, file: &Id, version: u64) -> Result<Vec<u8>> {
        let mut plain = postcard::to_stdvec(self)?;
        pad(&mut plain, MIN_PADDED);
        Ok(seal(meta, &aad(b"words/v1", file, version), &plain))
    }

    pub fn open(meta: &Key, file: &Id, version: u64, sealed: &[u8]) -> Result<Self> {
        let mut plain = open(meta, &aad(b"words/v1", file, version), sealed)?;
        // Word lists from before there was `device` end before it. A zero reads as none.
        plain.push(0);
        Ok(postcard::take_from_bytes(&plain)?.0)
    }
}

/// Binds a manifest to its file and version, so the server can't swap them around.
fn aad(kind: &[u8], file: &Id, version: u64) -> Vec<u8> {
    [kind, file, &version.to_be_bytes()].concat()
}

impl Manifest {
    pub fn seal(&self, meta: &Key, file: &Id, version: u64) -> Result<Vec<u8>> {
        let mut plain = postcard::to_stdvec(self)?;
        pad(&mut plain, MIN_MANIFEST); // otherwise the length reveals the name's length
        Ok(seal(meta, &aad(b"manifest/v4", file, version), &plain))
    }

    pub fn open(meta: &Key, file: &Id, version: u64, sealed: &[u8]) -> Result<Self> {
        let mut plain = open(meta, &aad(b"manifest/v4", file, version), sealed)?;
        // Manifests from before there was a bin end before `binned`. A zero reads as None.
        plain.push(0);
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
    /// The encrypted manifest and words. None deletes the file.
    pub new: Option<(Vec<u8>, Vec<u8>)>,
}

/// The encrypted counter table of one epoch. Version 0 means there is none yet. `sealed` is
/// empty if the client said it already has this version.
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

/// Part of the answer of `POST /spaces/{space}/words`.
#[derive(Serialize, Deserialize)]
pub struct StoredWords {
    pub version: u64,
    pub epoch: u64,
    pub words: Vec<u8>,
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
            words: Words::default().hash().unwrap(),
            binned: None,
        };
        let sealed = m.seal(&meta, &file, 1).unwrap();
        assert_eq!(Manifest::open(&meta, &file, 1, &sealed).unwrap(), m);
        assert!(Manifest::open(&meta, &file, 2, &sealed).is_err());
        assert!(Manifest::open(&meta, &random(), 1, &sealed).is_err());
        assert!(Words::open(&meta, &file, 1, &sealed).is_err());

        let words = Words {
            mitra: vec!["pipeline".into()],
            naive: vec![],
            device: vec!["gas".into()],
        };
        let sealed = words.seal(&meta, &file, 1).unwrap();
        assert_eq!(Words::open(&meta, &file, 1, &sealed).unwrap(), words);
        assert!(Words::open(&meta, &file, 2, &sealed).is_err());
        assert!(Words::open(&meta, &random(), 1, &sealed).is_err());
    }

    /// Whatever the length of the name, so also when there is no padding.
    #[test]
    fn files_from_earlier_versions_still_open() {
        let (meta, file) = (random(), random());
        for len in 0..400 {
            let chunk = ChunkRef {
                hash: random(),
                blob: random(),
                key: random(),
            };
            let old = ("x".repeat(len), 3_u64, vec![chunk], [7_u8; 32]);
            let mut plain = postcard::to_stdvec(&old).unwrap();
            pad(&mut plain, MIN_MANIFEST);
            let sealed = seal(&meta, &aad(b"manifest/v4", &file, 1), &plain);
            let new = Manifest::open(&meta, &file, 1, &sealed).unwrap();
            assert_eq!((new.name, new.size, new.chunks, new.words), old);
            assert_eq!(new.binned, None);

            let old = (vec!["y".repeat(len + 1); 10], vec!["z".to_string()]);
            let mut plain = postcard::to_stdvec(&old).unwrap();
            let hash = *blake3::hash(&plain).as_bytes();
            pad(&mut plain, 64);
            let sealed = seal(&meta, &aad(b"words/v1", &file, 1), &plain);
            let new = Words::open(&meta, &file, 1, &sealed).unwrap();
            assert_eq!(new.hash().unwrap(), hash);
            assert_eq!((new.mitra, new.naive), old);
            assert!(new.device.is_empty());
        }
    }
}
