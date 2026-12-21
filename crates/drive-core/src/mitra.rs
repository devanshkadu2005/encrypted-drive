//! Mitra, a searchable encryption scheme with forward privacy and Type-II backward privacy.
//! Ghareh Chamani, Papadopoulos, Papamanthou, Jalili: "New Constructions for Forward and
//! Backward Private Symmetric Searchable Encryption", CCS 2018, section 3.
//!
//! Update n of word w is stored at address G(w, n, 0) with value (file, op) xor G(w, n, 1).
//! To search, the client asks for the addresses of updates 1..=count(w) and decrypts the
//! answers itself.
//!
//! **A counter must never be used twice.** Two entries under one (w, n) share an address and a
//! mask, which tells the server that two files contain the same word. The server sees an entry
//! even if it then rejects the upload, so counters are claimed on the server before any entry
//! is sent (see `Client::claim`). A failed upload leaves a gap, and searches skip gaps.

use std::collections::{BTreeSet, HashMap};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{Key, MIN_PADDED, SpaceKey, open, pad, seal},
    manifest::Id,
};

pub type Address = [u8; 32];
/// File ID and operation, masked.
pub type Value = [u8; 17];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Op {
    Add = 1,
    Delete = 2,
}

pub struct Keys {
    search: Key,
    counters: Key,
    meta: Key,
}

impl Keys {
    pub fn new(space: &SpaceKey) -> Self {
        Self {
            search: space.mitra_search(),
            counters: space.mitra_counters(),
            meta: space.meta(),
        }
    }

    /// The PRF G. Each word gets its own key, and one call with update number `n` yields
    /// both the address and the mask. Neither the word nor its key is ever sent.
    fn entry(&self, word: &str, n: u32) -> (Address, Value) {
        let word_key = blake3::keyed_hash(&self.search, word.as_bytes());
        let mut out = blake3::Hasher::new_keyed(word_key.as_bytes())
            .update(&n.to_be_bytes())
            .finalize_xof();
        let (mut address, mut mask) = ([0; 32], [0; 17]);
        out.fill(&mut address);
        out.fill(&mut mask);
        (address, mask)
    }

    pub fn encrypt(&self, word: &str, n: u32, file: &Id, op: Op) -> (Address, Value) {
        let (address, mut value) = self.entry(word, n);
        for (v, plain) in value.iter_mut().zip(file.iter().chain([&(op as u8)])) {
            *v ^= plain;
        }
        (address, value)
    }

    /// The addresses to look up for `word`, oldest update first.
    pub fn addresses(&self, word: &str, count: u32) -> Vec<Address> {
        (1..=count).map(|n| self.entry(word, n).0).collect()
    }

    /// Decrypt the answers to [`Keys::addresses`] and apply them to `live`, the result of all
    /// earlier epochs. The last operation on a file wins.
    pub fn resolve(
        &self,
        word: &str,
        answers: &[Option<Value>],
        live: &mut BTreeSet<Id>,
    ) -> Result<()> {
        for (n, answer) in (1..).zip(answers) {
            let Some(value) = answer else { continue };
            let mask = self.entry(word, n).1;
            let plain: Value = std::array::from_fn(|i| value[i] ^ mask[i]);
            let [file @ .., op] = plain;
            if op == Op::Add as u8 {
                live.insert(file);
            } else if op == Op::Delete as u8 {
                live.remove(&file);
            } else {
                bail!("corrupt search index entry");
            }
        }
        Ok(())
    }

    pub fn seal_counters(&self, counters: &Counters, version: u64) -> Result<Vec<u8>> {
        let mut plain = postcard::to_stdvec(&counters.0)?;
        pad(&mut plain, MIN_PADDED); // otherwise the length reveals how many new words each upload had
        Ok(seal(&self.meta, &counters_aad(version), &plain))
    }

    pub fn open_counters(&self, version: u64, sealed: &[u8]) -> Result<Counters> {
        let plain = open(&self.meta, &counters_aad(version), sealed)?;
        Ok(Counters(postcard::take_from_bytes(&plain)?.0))
    }
}

fn counters_aad(version: u64) -> Vec<u8> {
    [&b"counters/v1"[..], &version.to_be_bytes()].concat()
}

/// How many updates each word has had, counting claimed ones that never arrived.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Counters(HashMap<[u8; 16], u32>);

impl Counters {
    fn key(keys: &Keys, word: &str) -> [u8; 16] {
        let hash = blake3::keyed_hash(&keys.counters, word.as_bytes());
        hash.as_bytes()[..16].try_into().expect("16 of 32 bytes")
    }

    pub fn get(&self, keys: &Keys, word: &str) -> u32 {
        self.0.get(&Self::key(keys, word)).copied().unwrap_or(0)
    }

    /// The number for the next update of `word`.
    pub fn next(&mut self, keys: &Keys, word: &str) -> u32 {
        let n = self.0.entry(Self::key(keys, word)).or_default();
        *n = n.checked_add(1).expect("over 4 billion updates of a word");
        *n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_operation_wins_and_gaps_are_skipped() {
        let keys = Keys::new(&SpaceKey([7; 32]));
        let (a, b) = ([1; 16], [2; 16]);
        let log = [
            (a, Op::Add),
            (b, Op::Add),
            (a, Op::Delete),
            (a, Op::Add),
            (b, Op::Delete),
        ];
        let mut answers: Vec<_> = (1..)
            .zip(log)
            .map(|(n, (file, op))| Some(keys.encrypt("w", n, &file, op).1))
            .collect();
        let resolve = |answers: &[_], mut live| keys.resolve("w", answers, &mut live).map(|_| live);
        assert_eq!(resolve(&answers, [].into()).unwrap(), [a].into());
        answers[3] = None; // the second add of `a` never arrived
        assert!(resolve(&answers, [].into()).unwrap().is_empty());
        // Files found in an earlier epoch stay, unless this epoch deletes them.
        let c = [3; 16];
        assert_eq!(resolve(&answers, [a, b, c].into()).unwrap(), [c].into());
        answers[0] = Some([0; 17]);
        assert!(resolve(&answers, [].into()).is_err());
    }

    #[test]
    fn every_word_and_update_gets_its_own_address_and_mask() {
        let keys = Keys::new(&SpaceKey([7; 32]));
        let mut seen = BTreeSet::new();
        for word in ["a", "b", "ab", ""] {
            for n in 1..=300 {
                let (address, value) = keys.encrypt(word, n, &[0; 16], Op::Add);
                assert!(seen.insert(address[..17].to_vec()));
                assert!(seen.insert(value.to_vec()));
            }
        }
    }

    #[test]
    fn counters_survive_storage_and_are_bound_to_their_version() {
        let keys = Keys::new(&SpaceKey([7; 32]));
        let mut counters = Counters::default();
        assert_eq!(
            (counters.next(&keys, "x"), counters.next(&keys, "x")),
            (1, 2)
        );
        let sealed = keys.seal_counters(&counters, 5).unwrap();
        let back = keys.open_counters(5, &sealed).unwrap();
        assert_eq!((back.get(&keys, "x"), back.get(&keys, "y")), (2, 0));
        assert!(keys.open_counters(4, &sealed).is_err());
    }
}
