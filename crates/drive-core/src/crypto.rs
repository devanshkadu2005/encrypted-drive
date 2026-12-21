//! Keys and authenticated encryption. Every primitive comes from a library.

use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

pub const CHUNK: usize = 1024 * 1024;
/// Smallest padded size of file contents, word lists and counter tables.
pub const MIN_PADDED: usize = 4096;
const NONCE: usize = 24;
const TAG: usize = 16;
/// Size of the largest encrypted chunk: nonce, padded plaintext, tag.
pub const MAX_SEALED_CHUNK: usize = NONCE + CHUNK + TAG;

pub type Key = [u8; 32];

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).expect("the OS random generator failed");
    out
}

/// One random key per space and epoch. Purpose keys are derived from it and never stored.
#[derive(Serialize, Deserialize, Clone)]
pub struct SpaceKey(pub Key);

impl SpaceKey {
    /// K_meta: encrypts file manifests, which hold names and chunk keys.
    pub fn meta(&self) -> Key {
        self.derive(b"encrypted-drive/v1/meta")
    }

    /// Key for Mitra addresses and masks.
    pub fn mitra_search(&self) -> Key {
        self.derive(b"encrypted-drive/v1/mitra-search")
    }

    /// Key for looking words up in the counter table.
    pub fn mitra_counters(&self) -> Key {
        self.derive(b"encrypted-drive/v1/mitra-counters")
    }

    /// Key for the tag that stops two devices from creating the same file name.
    pub fn names(&self) -> Key {
        self.derive(b"encrypted-drive/v1/names")
    }

    /// Encrypts the key of the epoch before this one.
    pub fn chain(&self) -> Key {
        self.derive(b"encrypted-drive/v1/chain")
    }

    /// Key for the naive search tokens.
    pub fn naive_search(&self) -> Key {
        self.derive(b"encrypted-drive/v1/naive-search")
    }

    fn derive(&self, purpose: &[u8]) -> Key {
        derive(&self.0, purpose)
    }
}

/// HKDF-SHA256. `secret` must already be hard to guess.
pub fn derive(secret: &[u8], purpose: &[u8]) -> Key {
    let mut out = [0; 32];
    Hkdf::<Sha256>::new(None, secret)
        .expand(purpose, &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

/// The strawman search: each word always gives the same token. That is the weakness the
/// attack lab exploits, so nothing uses this unless it is asked for.
pub fn naive_token(key: &Key, word: &str) -> [u8; 32] {
    *blake3::keyed_hash(key, word.as_bytes()).as_bytes()
}

/// Zero-pad to the next power of two (at least `min`) so only a rounded size leaks.
pub fn pad(data: &mut Vec<u8>, min: usize) {
    data.resize(data.len().max(min).next_power_of_two(), 0);
}

/// Returns nonce || ciphertext || tag. `aad` is authenticated but not stored.
pub fn seal(key: &Key, aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE] = random();
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(&XNonce::from(nonce), Payload { msg, aad })
        .expect("message is far below the cipher's length limit");
    [&nonce[..], &sealed].concat()
}

pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(sealed.len() >= NONCE + TAG, "ciphertext too short");
    let (nonce, msg) = sealed.split_at(NONCE);
    let nonce: [u8; NONCE] = nonce.try_into()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(&XNonce::from(nonce), Payload { msg, aad })
        .map_err(|_| anyhow!("decryption failed: wrong key or tampered data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_rejects_any_change() {
        let key = random();
        let sealed = seal(&key, b"id", b"hello");
        assert_eq!(open(&key, b"id", &sealed).unwrap(), b"hello");
        assert!(open(&key, b"other", &sealed).is_err());
        assert!(open(&random(), b"id", &sealed).is_err());
        assert!(open(&key, b"id", &sealed[..10]).is_err());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, b"id", &bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn padding_sizes() {
        for (len, want) in [
            (0, 4096),
            (4096, 4096),
            (4097, 8192),
            (CHUNK - 1, CHUNK),
            (CHUNK, CHUNK),
        ] {
            let mut data = vec![1; len];
            pad(&mut data, MIN_PADDED);
            assert_eq!(data.len(), want);
        }
    }

    #[test]
    fn every_purpose_has_its_own_key() {
        let space = SpaceKey(random());
        let keys = [
            space.0,
            space.meta(),
            space.mitra_search(),
            space.mitra_counters(),
            space.names(),
            space.chain(),
            space.naive_search(),
        ];
        assert_eq!(std::collections::BTreeSet::from(keys).len(), keys.len());
        assert_eq!(space.meta(), SpaceKey(space.0).meta());
    }
}
