//! The real client against the real server, over HTTP.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use drive_core::{
    client::{Change, Client, Files, Summary},
    crypto::{CHUNK, Key, SpaceKey, random},
    keywords,
};
use tempfile::TempDir;

struct Setup {
    dir: TempDir,
    url: String,
    key: Key,
    _server: tokio::runtime::Runtime,
}

impl Setup {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let server = tokio::runtime::Runtime::new().unwrap();
        let app = drive_server::app(&dir.path().join("server"), true).unwrap();
        let listener = server
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        server.spawn(async { axum::serve(listener, app).await });
        Self {
            dir,
            url,
            key: random(),
            _server: server,
        }
    }

    fn client(&self) -> Client {
        Client::new(&self.url, &SpaceKey(self.key))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Upload `data` as `name` from a client that knows only the key.
    fn put(&self, name: &str, data: &[u8]) -> Summary {
        self.put_indexed(name, data, "")
    }

    /// Same, searchable by the words in `text`.
    fn put_indexed(&self, name: &str, data: &[u8], text: &str) -> Summary {
        let client = self.client();
        let put = self.change(name, data, text, false);
        client.apply(&mut client.list().unwrap(), [put]).unwrap()
    }

    fn change(&self, name: &str, data: &[u8], text: &str, naive: bool) -> anyhow::Result<Change> {
        let path = self.path(&format!("input-{}", hex::encode(random::<8>())));
        fs::write(&path, data)?;
        Ok(Change::Put {
            name: name.into(),
            path,
            keywords: keywords::of_text(text),
            naive,
        })
    }

    fn remove(&self, name: &str) {
        let client = self.client();
        let change = Change::Remove { name: name.into() };
        client
            .apply(&mut client.list().unwrap(), [Ok(change)])
            .unwrap();
    }

    fn search(&self, word: &str) -> Vec<String> {
        let client = self.client();
        let found = client.search(&client.list().unwrap(), &[word.into()]);
        found.unwrap().remove(0)
    }

    /// Addresses the server saw, in order: in uploads, accepted or not, or in searches.
    fn seen(&self, table: &str) -> Vec<[u8; 32]> {
        let db = rusqlite::Connection::open(self.path("server/drive.db")).unwrap();
        let sql = format!("SELECT address FROM {table} ORDER BY seq");
        let mut query = db.prepare(&sql).unwrap();
        let rows = query.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    fn get(&self, name: &str) -> anyhow::Result<Vec<u8>> {
        let out = self.path("output");
        let client = self.client();
        client.download(&client.list()?[name], &out)?;
        let data = fs::read(&out)?;
        fs::remove_file(&out)?;
        Ok(data)
    }

    fn blobs(&self) -> Vec<PathBuf> {
        files_in(&self.path("server/blobs"))
    }
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    entries.filter(|p| p.is_file()).collect()
}

/// Bytes with no two equal chunks.
fn data(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    blake3::Hasher::new().finalize_xof().fill(&mut out);
    out
}

fn uploaded(new_chunks: usize, reused_chunks: usize) -> Summary {
    Summary {
        changed_files: (new_chunks > 0) as usize,
        new_chunks,
        reused_chunks,
    }
}

#[test]
fn round_trip_at_size_boundaries() {
    let s = Setup::new();
    let sizes = [0, 1, 4096, 4097, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5];
    for len in sizes {
        s.put(&format!("{len}.bin"), &data(len));
    }
    for len in sizes {
        assert!(s.get(&format!("{len}.bin")).unwrap() == data(len), "{len}");
    }
}

#[test]
fn only_changed_chunks_are_uploaded() {
    let s = Setup::new();
    let mut v = data(4 * CHUNK + 100);
    assert_eq!(s.put("f", &v), uploaded(5, 0));
    assert_eq!(s.put("f", &v), uploaded(0, 5));

    v[2 * CHUNK + 7] ^= 1; // edit in place
    assert_eq!(s.put("f", &v), uploaded(1, 4));
    v.extend(b"appended");
    assert_eq!(s.put("f", &v), uploaded(1, 4));
    assert!(s.get("f").unwrap() == v);
    assert_eq!(s.blobs().len(), 5, "replaced blobs are deleted");

    v.truncate(CHUNK);
    assert_eq!(s.put("f", &v).changed_files, 1);
    assert!(s.get("f").unwrap() == v);
    assert_eq!(s.blobs().len(), 1);
    assert_eq!(s.client().list().unwrap()["f"].version, 4);
}

#[test]
fn equal_chunks_never_share_a_blob() {
    let s = Setup::new();
    let mut v = vec![0; 3 * CHUNK];
    s.put("zeros", &v);
    assert_eq!(s.blobs().len(), 3);
    v.resize(5 * CHUNK, 0);
    assert_eq!(s.put("zeros", &v), uploaded(2, 3));
    assert_eq!(s.blobs().len(), 5);
    assert!(s.get("zeros").unwrap() == v);
}

#[test]
fn server_stores_no_plaintext_and_only_padded_sizes() {
    let s = Setup::new();
    let secret = b"the-secret-word";
    s.put_indexed("secret-name.txt", &secret.repeat(1000), "pipeline");

    let mut stored = s.blobs();
    assert_eq!(fs::metadata(&stored[0]).unwrap().len(), 16384 + 24 + 16);
    stored.extend(files_in(&s.path("server")));
    assert!(stored.len() >= 2);
    for path in stored {
        let bytes = fs::read(&path).unwrap();
        for needle in [&secret[..], b"secret-name", b"pipeline", &s.key] {
            let found = bytes.windows(needle.len()).any(|w| w == needle);
            assert!(!found, "plaintext in {path:?}");
        }
    }
}

#[test]
fn tampering_is_detected_and_leaves_no_output() {
    let s = Setup::new();
    s.put("f", &data(2 * CHUNK));
    let blobs = s.blobs();

    // Swap two valid blobs, then flip one bit in each.
    let (a, b) = (fs::read(&blobs[0]).unwrap(), fs::read(&blobs[1]).unwrap());
    fs::write(&blobs[0], &b).unwrap();
    fs::write(&blobs[1], &a).unwrap();
    assert!(s.get("f").is_err());
    for (path, mut bytes) in blobs.iter().zip([a, b]) {
        bytes[100] ^= 1;
        fs::write(path, bytes).unwrap();
    }
    assert!(s.get("f").is_err());
    assert!(!s.path("output").exists());
}

#[test]
fn wrong_key_reads_nothing() {
    let s = Setup::new();
    s.put("f", b"hello");
    assert!(Client::new(&s.url, &SpaceKey(random())).list().is_err());
}

#[test]
fn stale_client_cannot_overwrite_a_newer_version() {
    let s = Setup::new();
    s.put("f", b"one");
    let stale = s.client();
    let mut stale_files = stale.list().unwrap();
    s.put("f", b"two");
    let result = stale.apply(&mut stale_files, [s.change("f", b"three", "", false)]);
    assert!(result.unwrap_err().to_string().contains("try again"));
    assert_eq!(s.get("f").unwrap(), b"two");
}

#[test]
fn download_never_overwrites() {
    let s = Setup::new();
    s.put("f", b"new");
    fs::write(s.path("output"), b"precious").unwrap();
    assert!(s.get("f").is_err());
    assert_eq!(fs::read(s.path("output")).unwrap(), b"precious");
}

#[test]
fn search_follows_edits_and_deletes() {
    let s = Setup::new();
    s.put_indexed("a", b"1", "gas pipeline");
    s.put_indexed("b", b"2", "pipeline price");
    assert_eq!(s.search("Pipeline"), ["a", "b"]);
    assert_eq!(s.search("gas"), ["a"]);
    assert!(s.search("unknown").is_empty());

    s.put_indexed("a", b"1", "gas price"); // only the words changed
    assert_eq!(s.search("pipeline"), ["b"]);
    assert_eq!(s.search("price"), ["a", "b"]);
    s.remove("b");
    assert!(s.search("pipeline").is_empty());
    assert_eq!(s.search("price"), ["a"]);
    assert!(!s.client().list().unwrap().contains_key("b"));
    assert_eq!(s.blobs().len(), 1, "the deleted file's blob is gone");

    s.put_indexed("b", b"2", "pipeline price"); // the same content again
    assert_eq!(s.search("pipeline"), ["b"]);
}

#[test]
fn naive_search_follows_edits_and_deletes() {
    let s = Setup::new();
    let client = s.client();
    let mut files = client.list().unwrap();
    let mut apply = |changes: Vec<anyhow::Result<Change>>, word| {
        client.apply(&mut files, changes).unwrap();
        client.naive_search(&files, word).unwrap()
    };
    let puts = vec![
        s.change("a", b"1", "gas", true),
        s.change("b", b"2", "gas", true),
    ];
    assert_eq!(apply(puts, "gas"), ["a", "b"]);
    assert_eq!(apply(vec![s.change("a", b"1", "oil", true)], "gas"), ["b"]);
    assert!(apply(vec![Ok(Change::Remove { name: "b".into() })], "gas").is_empty());
    // Switching a file to Mitra takes it out of the naive index.
    assert!(apply(vec![s.change("a", b"1", "oil", false)], "oil").is_empty());
    assert_eq!(s.search("oil"), ["a"]);
}

/// Small deterministic generator, so a failing seed can be replayed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        ((self.0 >> 33) % n as u64) as usize
    }
}

const WORDS: [&str; 8] = [
    "gas", "oil", "pipeline", "price", "deal", "meeting", "enron", "power",
];

/// Random uploads, edits, deletes and re-uploads, in batches, with rejected uploads from a
/// stale client mixed in. After every step, each search must equal a plaintext index.
fn random_history(seed: u64, steps: usize) {
    let s = Setup::new();
    let mut rng = Rng(seed);
    let mut plain: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let (mut rejected, mut deleted) = (0, 0);
    let all = WORDS.map(String::from);
    for step in 0..steps {
        let client = s.client();
        let mut files = client.list().unwrap();
        let mut stale: Files = s.client().list().unwrap();
        let mut changes = Vec::new();
        for _ in 0..=rng.below(4) {
            let name = format!("file{}", rng.below(6));
            if plain.contains_key(&name) && rng.below(3) == 0 {
                plain.remove(&name);
                deleted += 1;
                changes.push(Ok(Change::Remove { name }));
            } else {
                let words: BTreeSet<_> = WORDS.into_iter().filter(|_| rng.below(3) == 0).collect();
                let text = Vec::from_iter(words.iter().copied()).join(" ");
                changes.push(s.change(&name, text.as_bytes(), &text, false));
                plain.insert(name, words);
            }
        }
        client.apply(&mut files, changes).unwrap();

        if rng.below(3) == 0 {
            // Claims counters and sends entries, but the server may reject the batch.
            let name = format!("file{}", rng.below(6));
            let data = format!("stale {step}");
            let put = s.change(&name, data.as_bytes(), "gas oil deal", false);
            // A name unknown to the stale client would be a new file, which is no conflict.
            if stale.contains_key(&name) {
                let before = (stale[&name].id, stale[&name].version);
                let current = files.get(&name).map(|f| (f.id, f.version));
                let result = client.apply(&mut stale, [put]);
                assert_eq!(result.is_ok(), current == Some(before));
                match result {
                    Ok(_) => drop(plain.insert(name, ["gas", "oil", "deal"].into())),
                    Err(_) => rejected += 1,
                }
            }
        }

        let reader = s.client();
        let found = reader.search(&reader.list().unwrap(), &all).unwrap();
        for (word, found) in WORDS.iter().zip(found) {
            let has = |(_, words): &(&String, &BTreeSet<&str>)| words.contains(word);
            let want: Vec<_> = plain.iter().filter(has).map(|(n, _)| n.clone()).collect();
            assert_eq!(found, want, "seed {seed}, step {step}, word {word}");
        }
    }
    assert!(rejected > 0 && deleted > 0, "seed {seed} tested too little");
    let seen = s.seen("seen_entries");
    assert_eq!(
        BTreeSet::from_iter(&seen).len(),
        seen.len(),
        "address reused"
    );
}

#[test]
fn random_histories_match_a_plaintext_index() {
    std::thread::scope(|scope| {
        for seed in 1..=8 {
            scope.spawn(move || random_history(seed, 40));
        }
    });
}

#[test]
fn parallel_uploads_never_reuse_an_address() {
    let s = Setup::new();
    std::thread::scope(|scope| {
        for writer in 0..6 {
            let s = &s;
            scope.spawn(move || {
                for i in 0..5 {
                    s.put_indexed(&format!("{writer}-{i}"), b"x", "gas pipeline");
                }
            });
        }
    });
    assert_eq!(s.search("gas").len(), 30);
    assert_eq!(s.search("pipeline").len(), 30);
    let seen = s.seen("seen_entries");
    assert_eq!(seen.len(), 60);
    assert_eq!(BTreeSet::from_iter(&seen).len(), 60);
}

/// Forward privacy: what a search reveals says nothing about files added later.
#[test]
fn new_entries_cannot_be_linked_to_earlier_searches() {
    let s = Setup::new();
    s.put_indexed("old", b"1", "gas");
    s.search("gas");
    let asked = BTreeSet::from_iter(s.seen("seen_lookups"));
    assert_eq!(asked.len(), 1);
    s.put_indexed("new", b"2", "gas");
    let added = s.seen("seen_entries")[1];
    assert!(!asked.contains(&added));
    s.search("gas"); // only repeating the search links them
    assert!(s.seen("seen_lookups").contains(&added));
}
