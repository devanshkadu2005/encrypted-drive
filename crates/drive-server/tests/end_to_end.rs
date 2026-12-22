//! The real client against the real server, over HTTP.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering::SeqCst},
    },
    time::{Duration, SystemTime},
};

use axum::{extract::Request, http::StatusCode, middleware, response::IntoResponse};
use drive_core::{
    account::{self, Account, Hello},
    client::{Change, Client, Files, Index, Source, Summary, find},
    crypto::{CHUNK, MAX_SEALED_CHUNK, SpaceKey, derive, random},
    keywords,
    mail::Mailbox,
    manifest::{Commit, StoredCounters, StoredWords},
    space::{MAIN, Space},
};
use drive_server::Options;
use tempfile::TempDir;

const PASSWORD: &str = "correct horse battery";

struct Setup {
    dir: TempDir,
    account: Account,
    crash: Arc<Crash>,
    _server: tokio::runtime::Runtime,
}

/// Makes one request fail, as if the client had died around it.
#[derive(Default)]
struct Crash {
    /// How many more requests succeed first. Negative: no crash.
    after_requests: AtomicI64,
    /// The server still does the work, and only the answer is lost.
    answer_lost: AtomicBool,
}

fn start(data: &Path, options: Options, crash: &Arc<Crash>) -> (String, tokio::runtime::Runtime) {
    let crash = crash.clone();
    let layer = middleware::from_fn(move |request: Request, next: middleware::Next| {
        let dies = crash.after_requests.fetch_sub(1, SeqCst) == 0;
        let answer_lost = crash.answer_lost.load(SeqCst);
        async move {
            if dies && !answer_lost {
                // Or the connection closes, and a later request that reuses it fails too.
                let _ = axum::body::to_bytes(request.into_body(), usize::MAX).await;
                return StatusCode::IM_A_TEAPOT.into_response();
            }
            let response = next.run(request).await;
            match dies {
                true => StatusCode::IM_A_TEAPOT.into_response(),
                false => response,
            }
        }
    });
    let app = drive_server::app(data, options).unwrap().layer(layer);
    let server = tokio::runtime::Runtime::new().unwrap();
    let listener = server
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    server.spawn(async { axum::serve(listener, app).await });
    (url, server)
}

impl Setup {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let crash = Arc::new(Crash::default());
        crash.after_requests.store(-1, SeqCst);
        let options = Options {
            allow_signup: true,
            curious: true,
        };
        let (url, server) = start(&dir.path().join("server"), options, &crash);
        Self {
            dir,
            account: account::register(&url, "owner", PASSWORD).unwrap(),
            crash,
            _server: server,
        }
    }

    /// Stop the server and start it on the same data, with sign-up closed.
    fn restart(mut self) -> Self {
        let (url, server) = start(&self.path("server"), Options::default(), &self.crash);
        self._server = server;
        self.account.server = url;
        self
    }

    fn client(&self) -> Client {
        open(&self.account, MAIN)
    }

    fn space(&self) -> Space {
        self.account.space(MAIN).unwrap()
    }

    /// Address of the owner's main space.
    fn root(&self) -> String {
        format!("/spaces/{}", hex::encode(self.space().id))
    }

    fn user(&self, name: &str) -> Account {
        account::register(&self.account.server, name, PASSWORD).unwrap()
    }

    fn share(&self, user: &str) {
        let member = self.account.look_up(user).unwrap();
        self.account.share(&self.space(), member).unwrap();
    }

    fn revoke(&self, user: &str) {
        self.account.revoke(&self.space(), user).unwrap();
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.path("server/drive.db")).unwrap()
    }

    /// A raw request, for what the real client would never send.
    fn status(&self, method: &str, path: &str, token: Option<[u8; 32]>, body: &[u8]) -> u16 {
        let token = token.map_or(String::new(), hex::encode);
        let request = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.account.server))
            .header("Authorization", format!("Bearer {token}"));
        match ureq::run(request.body(body).unwrap()) {
            Ok(response) => response.status().as_u16(),
            Err(ureq::Error::StatusCode(code)) => code,
            Err(e) => panic!("{e}"),
        }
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
            from: Source::File(path),
            keywords: keywords::of_text(text),
            index: if naive { Index::Naive } else { Index::Mitra },
            keep_old: false,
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
        search(&self.client(), word)
    }

    /// Addresses the server saw, in order: in uploads, accepted or not, or in searches.
    fn seen(&self, table: &str) -> Vec<[u8; 32]> {
        let db = self.db();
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

fn open(account: &Account, space: &str) -> Client {
    Client::new(account, &account.space(space).unwrap()).unwrap()
}

fn search(client: &Client, word: &str) -> Vec<String> {
    let found = client.search(&client.list().unwrap(), &[word.into()]);
    found.unwrap().remove(0)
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
        skipped: Vec::new(),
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
        for needle in [
            &secret[..],
            b"secret-name",
            b"pipeline",
            &s.space().keys[0].0,
        ] {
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
    let mut space = s.space();
    space.keys = vec![SpaceKey(random())];
    assert!(Client::new(&s.account, &space).unwrap().list().is_err());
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
fn unreadable_files_are_skipped() {
    let s = Setup::new();
    s.put("gone", b"old contents");
    let client = s.client();
    let mut files = client.list().unwrap();
    let missing = |name: &str, path: &str| Change::Put {
        name: name.into(),
        from: Source::File(s.path(path)),
        keywords: BTreeSet::new(),
        index: Index::Device,
        keep_old: true,
    };
    let changes = [
        s.change("a", b"1", "gas", false),
        Ok(missing("gone", "no-such-file")),
        Change::put("text".into(), s.path("no-such.txt")),
        s.change("b", b"2", "oil", false),
    ];
    let done = client.apply(&mut files, changes).unwrap();
    assert_eq!((done.changed_files, done.skipped.len()), (2, 2));
    assert!(done.skipped[0].contains("no-such-file"));
    assert!(done.skipped[1].contains("no-such.txt"));
    for (name, data) in [("a", &b"1"[..]), ("gone", b"old contents"), ("b", b"2")] {
        assert_eq!(s.get(name).unwrap(), data);
    }

    // Trouble with the server is not trouble with one file.
    let mut nowhere = s.account.clone();
    nowhere.server = "http://127.0.0.1:1".into();
    let offline = Client::new(&nowhere, &s.space()).unwrap();
    let change = s.change("c", b"3", "", false);
    assert!(offline.apply(&mut files, [change]).is_err());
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
    let (mut rejected, mut deleted, mut revoked) = (0, 0, 0);
    let bob = s.user("bob");
    let mut shared = false;
    let all = WORDS.map(String::from);
    let (mine, bobs) = (s.path("words"), s.path("bobs words"));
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

        if rng.below(4) == 0 {
            match shared {
                true => s.revoke("bob"),
                false => s.share("bob"),
            }
            revoked += shared as usize;
            shared = !shared;
        }
        assert_eq!(bob.space("owner/main").is_ok(), shared);

        let readers = [
            Some((s.client(), &mine)),
            shared.then(|| (open(&bob, "owner/main"), &bobs)),
        ];
        for (reader, saved) in readers.into_iter().flatten() {
            let mut files = reader.list().unwrap();
            let found = reader.search(&files, &all).unwrap();
            reader.load_words(&mut files, saved).unwrap();
            assert_eq!(
                find(&files, &all).unwrap(),
                found,
                "seed {seed}, step {step}"
            );
            for (word, found) in WORDS.iter().zip(found) {
                let has = |(_, words): &(&String, &BTreeSet<&str>)| words.contains(word);
                let want: Vec<_> = plain.iter().filter(has).map(|(n, _)| n.clone()).collect();
                assert_eq!(found, want, "seed {seed}, step {step}, word {word}");
            }
        }
    }
    assert!(
        rejected > 0 && deleted > 0 && revoked > 0,
        "seed {seed} tested too little"
    );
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

/// Closing the connection on an unread body would hide the reason from the client.
#[test]
fn a_refused_upload_gets_the_reason() {
    let s = Setup::new();
    let path = format!("{}/chunks/{}", s.root(), hex::encode([9; 16]));
    for _ in 0..30 {
        assert_eq!(s.status("PUT", &path, None, &data(CHUNK)), 401);
    }
    let too_big = data(MAX_SEALED_CHUNK + 1);
    assert_eq!(s.status("PUT", &path, Some(s.account.token), &too_big), 413);
}

/// Otherwise the client would hold a full-text index already, and Mitra would be pointless.
#[test]
fn listing_does_not_download_the_keywords() {
    let s = Setup::new();
    let text: String = (0..5000).map(|i| format!("word{i} ")).collect();
    s.put_indexed("a", b"1", &text);
    let sealed: i64 = s
        .db()
        .query_row("SELECT length(manifest) FROM manifests", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sealed, 256 + 24 + 16);
    let client = s.client();
    let files = client.list().unwrap();
    assert_eq!(client.words(&files["a"]).unwrap().mitra.len(), 5000);

    // Keywords of a version this client hasn't seen must not be mixed up with the old ones.
    s.put_indexed("a", b"2", "gas");
    let error = client.words(&files["a"]).unwrap_err();
    assert!(error.to_string().contains("changed by another"), "{error}");
}

/// Files with their words, and how many requests getting the words took.
fn loaded(s: &Setup, client: &Client, dir: &Path) -> anyhow::Result<(Files, i64)> {
    let mut files = client.list()?;
    s.crash.after_requests.store(1_000_000, SeqCst);
    let result = client.load_words(&mut files, dir);
    let left = s.crash.after_requests.swap(-1, SeqCst);
    result.map(|()| (files, 1_000_000 - left))
}

fn found(files: &Files, word: &str) -> Vec<String> {
    find(files, &[word.into()]).unwrap().remove(0)
}

#[test]
fn searching_on_the_device_tells_the_server_nothing() {
    let s = Setup::new();
    let (client, dir) = (s.client(), s.path("words"));
    s.put_indexed("a", b"1", "gas pipeline");
    s.put_indexed("photo", b"2", "");
    let naive = s.change("weak", b"3", "gas", true);
    client.apply(&mut client.list().unwrap(), [naive]).unwrap();
    let files = client.list().unwrap();
    assert!(
        find(&files, &["gas".into()]).is_err(),
        "not an empty answer"
    );

    let (files, requests) = loaded(&s, &client, &dir).unwrap();
    assert_eq!(requests, 1);
    assert_eq!(found(&files, "GAS"), ["a", "weak"]);
    assert_eq!(found(&files, "pipeline"), ["a"]);
    for part in ["pipe", "line", "gas pipeline", "", "price"] {
        assert!(found(&files, part).is_empty(), "{part:?}");
    }
    assert!(s.seen("seen_lookups").is_empty());

    // What stays on the disk is encrypted, and enough for the next time.
    let saved = files_in(&dir);
    assert_eq!(saved.len(), 1);
    let bytes = fs::read(&saved[0]).unwrap();
    assert!(!bytes.windows(3).any(|w| w == b"gas"));
    assert!(!bytes.windows(8).any(|w| w == b"pipeline"));
    let (files, requests) = loaded(&s, &s.client(), &dir).unwrap();
    assert_eq!((requests, found(&files, "gas").len()), (0, 2));

    // Only new versions are asked for. The other lists are broken now, which nobody notices.
    let other = "file != (SELECT file FROM manifests WHERE version = 2)";
    s.put_indexed("a", b"1", "oil");
    let broken = format!("UPDATE words SET words = x'00' WHERE {other}");
    assert_eq!(s.db().execute(&broken, []).unwrap(), 2);
    let (files, requests) = loaded(&s, &client, &dir).unwrap();
    assert_eq!((requests, found(&files, "gas")), (1, vec!["weak".into()]));
    assert_eq!(found(&files, "oil"), ["a"]);
    assert_eq!(loaded(&s, &client, &dir).unwrap().1, 0, "it was saved");

    // A damaged copy, or someone else's, is not used: everything is asked for again.
    let good = fs::read(&saved[0]).unwrap();
    let mut bad = good.clone();
    bad[100] ^= 1;
    for bad in [bad, vec![], b"x".repeat(100)] {
        fs::write(&saved[0], bad).unwrap();
        assert!(loaded(&s, &client, &dir).is_err(), "broken lists");
        fs::write(&saved[0], &good).unwrap();
        assert_eq!(loaded(&s, &client, &dir).unwrap().1, 0);
    }

    // Files that are gone are forgotten here too.
    s.db().execute("DELETE FROM words", []).unwrap();
    s.db().execute("DELETE FROM manifests", []).unwrap();
    assert!(found(&loaded(&s, &client, &dir).unwrap().0, "oil").is_empty());
    assert!(fs::read(&saved[0]).unwrap().len() < 50);
}

/// The second version 2 of a file must not be searched by the words of the first.
#[test]
fn a_restored_server_does_not_leave_old_words_on_the_device() {
    let s = Setup::new();
    let (client, dir) = (s.client(), s.path("words"));
    s.put_indexed("a", b"1", "gas");
    let copy = "CREATE TABLE m AS SELECT * FROM manifests; CREATE TABLE w AS SELECT * FROM words";
    s.db().execute_batch(copy).unwrap();
    s.put_indexed("a", b"1", "oil");
    let files = loaded(&s, &client, &dir).unwrap().0;
    assert_eq!((files["a"].version, found(&files, "oil").len()), (2, 1));
    let restore = "DELETE FROM manifests; INSERT INTO manifests SELECT * FROM m;
                   DELETE FROM words; INSERT INTO words SELECT * FROM w";
    s.db().execute_batch(restore).unwrap();
    s.put_indexed("a", b"1", "price");
    let files = loaded(&s, &client, &dir).unwrap().0;
    assert_eq!((files["a"].version, found(&files, "price").len()), (2, 1));
    assert!(found(&files, "oil").is_empty());
}

#[test]
fn a_cut_off_download_of_words_goes_on_where_it_stopped() {
    let s = Setup::new();
    let (client, dir) = (s.client(), s.path("words"));
    let word = |i: usize| if i.is_multiple_of(2) { "gas" } else { "" };
    let changes = (0..1001).map(|i| s.change(&format!("{i}"), b"", word(i), false));
    client.apply(&mut client.list().unwrap(), changes).unwrap();
    let mut files = client.list().unwrap();
    s.crash.after_requests.store(1, SeqCst);
    assert!(client.load_words(&mut files, &dir).is_err());
    assert!(find(&files, &["gas".into()]).is_err(), "not half an answer");

    // Someone changes a file between listing and loading: an error, never a wrong answer.
    let (files, requests) = loaded(&s, &client, &dir).unwrap();
    assert_eq!((requests, found(&files, "gas").len()), (1, 501));
    let mut stale = client.list().unwrap();
    s.put_indexed("0", b"", "oil");
    let error = client.load_words(&mut stale, &s.path("new")).unwrap_err();
    assert!(error.to_string().contains("changed by another"), "{error}");
    let mut stale = client.list().unwrap();
    s.remove("0");
    assert!(client.load_words(&mut stale, &s.path("new")).is_err());
}

#[test]
fn a_device_knows_the_words_it_uploaded_itself() {
    let s = Setup::new();
    let (client, dir) = (s.client(), s.path("words"));
    let mut files = loaded(&s, &client, &dir).unwrap().0;
    let new = [("a", "gas"), ("b", "gas oil")].map(|(n, t)| s.change(n, b"x", t, false));
    client.apply(&mut files, new).unwrap();
    assert_eq!(found(&files, "gas"), ["a", "b"]);
    client
        .apply(&mut files, [Ok(Change::Remove { name: "a".into() })])
        .unwrap();
    assert_eq!(found(&files, "gas"), ["b"]);
    s.crash.after_requests.store(0, SeqCst); // any request would fail
    client.load_words(&mut files, &dir).unwrap();
    s.crash.after_requests.store(-1, SeqCst);
    assert_eq!(loaded(&s, &client, &dir).unwrap().1, 0, "it was saved");
}

#[test]
fn a_client_keeps_its_counter_table_until_it_changes() {
    let s = Setup::new();
    s.put_indexed("a", b"1", "gas");
    let client = s.client();
    assert_eq!(search(&client, "gas"), ["a"]);
    // Damage the stored table: a client that has this version doesn't ask for it again.
    let set = |sql: &str| assert_eq!(s.db().execute(sql, []).unwrap(), 1);
    let sealed: Vec<u8> = s
        .db()
        .query_row("SELECT sealed FROM counters", [], |r| r.get(0))
        .unwrap();
    set("UPDATE counters SET sealed = x'00'");
    assert_eq!(search(&client, "gas"), ["a"]);
    let update = "UPDATE counters SET sealed = ?1";
    s.db().execute(update, [&sealed]).unwrap();

    // Another device uploads, and this one notices.
    s.put_indexed("b", b"2", "gas");
    assert_eq!(search(&client, "gas"), ["a", "b"]);

    // A server restored from a backup would make it use counters twice, so it stops.
    set("UPDATE counters SET version = version - 1");
    let files = client.list().unwrap();
    let error = client.search(&files, &["gas".into()]).unwrap_err();
    assert!(error.to_string().contains("older data"), "{error}");
}

/// What the app and the command line do unless told otherwise.
#[test]
fn the_server_gets_no_index_by_default() {
    let s = Setup::new();
    let client = s.client();
    let mut files = client.list().unwrap();
    let put = |text: &str| {
        let path = s.path("f.txt");
        fs::write(&path, text).unwrap();
        Change::put("f".into(), path)
    };
    let stored = || {
        let sql = "SELECT (SELECT count(*) FROM mitra_index) + (SELECT count(*) FROM counters)
                   + (SELECT count(*) FROM naive_index) + (SELECT count(*) FROM seen_entries)";
        s.db().query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap()
    };
    client.apply(&mut files, [put("gas")]).unwrap();
    client.apply(&mut files, [put("gas oil")]).unwrap();
    let id = *files.bin.keys().next().unwrap();
    let change = Change::Restore { id };
    client.apply(&mut files, [Ok(change)]).unwrap();
    let change = Change::Bin { name: "f".into() };
    client.apply(&mut files, [Ok(change)]).unwrap();
    client.apply(&mut files, [put("coal")]).unwrap();
    assert_eq!(stored(), 0);
    let (files, _) = loaded(&s, &client, &s.path("words")).unwrap();
    assert_eq!(found(&files, "coal"), ["f"]);
    assert!(s.search("coal").is_empty());

    // A file that was in the server's index leaves it when it is uploaded without.
    s.put_indexed("g", b"1", "wind");
    assert_eq!(s.search("wind"), ["g"]);
    let path = s.path("g.txt");
    fs::write(&path, "wind").unwrap();
    let mut files = client.list().unwrap();
    let change = Change::put("g".into(), path);
    client.apply(&mut files, [change]).unwrap();
    assert!(s.search("wind").is_empty());
    let (files, _) = loaded(&s, &client, &s.path("words")).unwrap();
    assert_eq!(found(&files, "wind"), ["g"]);
}

#[test]
fn a_mailbox_becomes_one_file_per_email() {
    let s = Setup::new();
    let client = s.client();
    let mut files = client.list().unwrap();
    let mail = |id: &str, from: &str, body: &str| {
        format!(
            "From 1@xxx Tue Mar 05 10:20:30 +0000 2024\nX-Gmail-Labels: Inbox\nMessage-ID: <{id}>\n\
             From: {from} <x@example.com>\nDate: Tue, 5 Mar 2024 10:20:30 +0530\nSubject: Hi\n\n{body}\n\n"
        )
    };
    let path = s.path("all.mbox");
    let mut import = |text: String| {
        fs::write(&path, text).unwrap();
        let mut mailbox = Mailbox::open(&path, "Mail", &files).unwrap();
        let done = client.apply(&mut files, &mut mailbox).unwrap();
        assert!(done.skipped.is_empty());
        assert_eq!(done.changed_files, mailbox.added);
        (mailbox.added, mailbox.known)
    };
    let two = mail("a", "Asha", "the gas pipeline") + &mail("b", "Ravi", "oil");
    assert_eq!(import(two.clone()), (2, 0));
    // A later export: a label changed, one email is new, and one pretends to be another.
    let later = two.replace("Inbox", "Work") + &mail("c", "Asha", "coal");
    assert_eq!(import(later.clone()), (1, 2));
    let fake = later + &mail("a", "Asha", "a different pipeline");
    assert_eq!(import(fake.clone()), (1, 3));
    assert_eq!(import(fake), (0, 4));
    assert_eq!(import(String::new()), (0, 0));

    let (files, _) = loaded(&s, &client, &s.path("words")).unwrap();
    assert_eq!(found(&files, "pipeline").len(), 2);
    let ravi = found(&files, "oil").remove(0);
    assert!(
        ravi.starts_with("Mail/2024/2024-03-05 Ravi - Hi ["),
        "{ravi}"
    );
    client.download(&files[&ravi], &s.path("ravi")).unwrap();
    let sent = fs::read_to_string(s.path("ravi")).unwrap();
    assert_eq!(sent.split_once("\n\n").unwrap().1, "oil\n");
    assert!(
        sent.starts_with("X-Gmail-Labels: Inbox\n"),
        "the first version stays"
    );

    fs::write(&path, "PK junk").unwrap();
    assert!(Mailbox::open(&path, "Mail", &files).is_err());
}

/// The server keeps exactly the chunks that some file or something in the bin uses.
fn check_blobs(s: &Setup, files: &Files) {
    let used = files.values().chain(files.bin.values());
    let used = used.flat_map(|f| f.manifest.chunks.iter().map(|c| c.blob.to_vec()));
    let db = s.db();
    let mut stored = db
        .prepare("SELECT id FROM blobs WHERE committed = 1")
        .unwrap();
    let stored = stored.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap();
    let stored: rusqlite::Result<BTreeSet<_>> = stored.collect();
    assert_eq!(BTreeSet::from_iter(used), stored.unwrap());
}

#[test]
fn the_bin_keeps_deleted_files_and_old_versions() {
    let s = Setup::new();
    let client = s.client();
    let mut files = client.list().unwrap();
    // Both versions share their first chunk.
    let one = [vec![1; CHUNK], b"one".to_vec()].concat();
    let two = [vec![1; CHUNK], b"two".to_vec()].concat();
    let put = |data: &[u8], text: &str| {
        let mut change = s.change("f", data, text, false).unwrap();
        if let Change::Put { keep_old, .. } = &mut change {
            *keep_old = true;
        }
        Ok(change)
    };
    let done = client.apply(&mut files, [put(&one, "gas")]).unwrap();
    assert_eq!((done.new_chunks, files.bin.len()), (2, 0));
    let done = client.apply(&mut files, [put(&two, "oil")]).unwrap();
    assert_eq!((done.new_chunks, done.reused_chunks), (1, 1));
    client.apply(&mut files, [put(&two, "oil")]).unwrap(); // no change, so no new version
    assert_eq!((files.len(), files.bin.len()), (1, 1));
    assert_eq!((s.search("gas"), s.search("oil").len()), (vec![], 1));
    check_blobs(&s, &files);

    // The old version takes the place of the new one, which is kept in turn. Twice.
    for (now, then, word, other) in [(&one, &two, "gas", "oil"), (&two, &one, "oil", "gas")] {
        let id = *files.bin.keys().next().unwrap();
        let mut files_elsewhere = s.client().list().unwrap();
        let back = || [Ok(Change::Restore { id })];
        client.apply(&mut files, back()).unwrap();
        assert_eq!(s.get("f").unwrap(), *now);
        assert_eq!((s.search(word).len(), s.search(other).len()), (1, 0));
        assert_eq!((files.len(), files.bin.len()), (1, 1));
        let out = s.path(&format!("old {word}"));
        client
            .download(files.bin.values().next().unwrap(), &out)
            .unwrap();
        assert_eq!(fs::read(out).unwrap(), *then);
        assert!(client.apply(&mut files, back()).is_err(), "it is gone");
        let stale = s.client().apply(&mut files_elsewhere, back());
        assert!(stale.is_err(), "another device was faster");
        check_blobs(&s, &files);
    }

    // Delete it, so that both versions are in the bin, and purge one. The shared chunk stays.
    let gone = Change::Bin { name: "f".into() };
    client.apply(&mut files, [Ok(gone)]).unwrap();
    assert_eq!((files.len(), files.bin.len()), (0, 2));
    assert!(!s.client().list().unwrap().contains_key("f") && s.search("oil").is_empty());
    let mut files = s.client().list().unwrap(); // what another device sees
    let bin = files.binned();
    assert_eq!(bin.iter().filter(|b| b.1).count(), 1);
    let (_, _, replaced) = bin.iter().find(|b| b.1).unwrap();
    let (old, new) = (replaced.id, bin.iter().find(|b| !b.1).unwrap().2.id);
    let purge = |id| Ok(Change::Purge { id });
    client.apply(&mut files, [purge(old)]).unwrap();
    check_blobs(&s, &files);
    client
        .apply(&mut files, [Ok(Change::Restore { id: new })])
        .unwrap();
    assert_eq!(s.get("f").unwrap(), two);
    assert_eq!(s.search("oil"), ["f"]);

    // Several versions at once, sharing chunks, in one batch.
    client.apply(&mut files, [put(&one, "gas")]).unwrap();
    let gone = Change::Bin { name: "f".into() };
    client.apply(&mut files, [Ok(gone)]).unwrap();
    let ids = Vec::from_iter(files.bin.keys().copied());
    assert_eq!(ids.len(), 2);
    client
        .apply(&mut files, ids.into_iter().map(purge))
        .unwrap();
    assert!(files.is_empty() && files.bin.is_empty());
    check_blobs(&s, &files);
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

/// Crash at a random point of an upload, then look at the drive from a fresh client: the
/// upload happened completely or not at all, search agrees, and every file downloads.
fn crashing_history(seed: u64, steps: usize) -> (usize, usize) {
    let s = Setup::new();
    let mut rng = Rng(seed);
    let mut plain: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let (mut lost, mut saved_unseen) = (0, 0);
    let all = WORDS.map(String::from);
    for step in 0..steps {
        let client = s.client();
        let mut files = client.list().unwrap();
        let mut after = plain.clone();
        let mut changes = BTreeMap::new();
        for _ in 0..=rng.below(3) {
            let name = format!("file{}", rng.below(6));
            if plain.contains_key(&name) && rng.below(3) == 0 {
                after.remove(&name);
                let change = match rng.below(2) {
                    0 => Change::Remove { name: name.clone() },
                    _ => Change::Bin { name: name.clone() },
                };
                changes.insert(name, Ok(change));
            } else if let Some(old) = files.bin.values().find(|f| f.manifest.name == name)
                && rng.below(2) == 0
            {
                let words = client.words(old).unwrap().mitra;
                let words = WORDS.into_iter().filter(|w| words.iter().any(|o| o == w));
                after.insert(name.clone(), words.collect());
                changes.insert(name, Ok(Change::Restore { id: old.id }));
            } else {
                let words: BTreeSet<_> = WORDS.into_iter().filter(|_| rng.below(3) == 0).collect();
                let text = Vec::from_iter(words.iter().copied()).join(" ");
                // The step keeps the content new, so every upload has something to commit.
                let data = format!("{step} {text}");
                let mut put = s.change(&name, data.as_bytes(), &text, false);
                if let Ok(Change::Put { keep_old, .. }) = &mut put {
                    *keep_old = rng.below(2) == 0;
                }
                changes.insert(name.clone(), put);
                after.insert(name, words);
            }
        }
        s.crash.answer_lost.store(rng.below(2) == 0, SeqCst);
        s.crash.after_requests.store(rng.below(9) as i64, SeqCst);
        let crashed = client.apply(&mut files, changes.into_values()).is_err();
        s.crash.after_requests.store(-1, SeqCst);

        let reader = s.client();
        let mut files = reader.list().unwrap();
        let stored: i64 = s
            .db()
            .query_row("SELECT count(*) FROM manifests", [], |r| r.get(0))
            .unwrap();
        let listed = files.len() + files.bin.len();
        assert_eq!(stored as usize, listed, "a file is stored twice");
        check_blobs(&s, &files);
        let now: BTreeMap<_, BTreeSet<_>> = files
            .iter()
            .map(|(name, f)| {
                let words = reader.words(f).unwrap().mitra;
                (name.clone(), words.into_iter().collect())
            })
            .collect();
        let same = |plain: &BTreeMap<String, BTreeSet<&str>>| {
            let owned = |words: &BTreeSet<&str>| words.iter().map(|w| w.to_string()).collect();
            now == plain.iter().map(|(n, w)| (n.clone(), owned(w))).collect()
        };
        match (crashed, same(&after)) {
            (true, true) => saved_unseen += 1,
            (true, false) => {
                assert!(same(&plain), "seed {seed}, step {step}: half an upload");
                lost += 1;
                after = plain;
            }
            (false, saved) => assert!(saved, "seed {seed}, step {step}"),
        }
        plain = after;
        let found = reader.search(&files, &all).unwrap();
        reader.load_words(&mut files, &s.path("words")).unwrap();
        assert_eq!(
            find(&files, &all).unwrap(),
            found,
            "seed {seed}, step {step}"
        );
        for (word, found) in WORDS.iter().zip(found) {
            let has = |(_, words): &(&String, &BTreeSet<&str>)| words.contains(word);
            let want: Vec<_> = plain.iter().filter(has).map(|(n, _)| n.clone()).collect();
            assert_eq!(found, want, "seed {seed}, step {step}, word {word}");
        }
        for name in plain.keys() {
            s.get(name).unwrap();
        }
    }
    let seen = s.seen("seen_entries");
    assert_eq!(
        BTreeSet::from_iter(&seen).len(),
        seen.len(),
        "address reused"
    );
    (lost, saved_unseen)
}

#[test]
fn a_crash_never_leaves_half_an_upload() {
    let crashes = std::thread::scope(|scope| {
        let start = |seed| scope.spawn(move || crashing_history(seed, 40));
        let histories = Vec::from_iter((1..=6).map(start));
        let crashes = histories.into_iter().map(|h| h.join().unwrap());
        crashes.fold((0, 0), |sum, n| (sum.0 + n.0, sum.1 + n.1))
    });
    println!("lost, saved but unanswered: {crashes:?}");
    assert!(crashes.0 > 30 && crashes.1 > 10, "too few: {crashes:?}");
}

#[test]
fn two_devices_cannot_create_the_same_file_name() {
    let s = Setup::new();
    let (a, b) = (s.client(), s.client());
    let (mut files_a, mut files_b) = (a.list().unwrap(), b.list().unwrap());
    a.apply(&mut files_a, [s.change("f", b"a", "gas", false)])
        .unwrap();
    assert!(
        b.apply(&mut files_b, [s.change("f", b"b", "oil", false)])
            .is_err()
    );
    assert_eq!(s.get("f").unwrap(), b"a");
    assert_eq!(s.search("gas"), ["f"]);
    assert!(s.search("oil").is_empty());
}

#[test]
fn a_new_device_needs_only_the_password() {
    let mut s = Setup::new();
    s.put_indexed("a", b"hello", "gas pipeline");
    let url = s.account.server.clone();
    for (user, password) in [("owner", "wrong horse battery"), ("nobody", PASSWORD)] {
        let error = account::login(&url, user, password).err().unwrap();
        assert_eq!(error.to_string(), "wrong user name or password");
    }
    let first = s.account.clone();
    s.account = account::login(&url, "owner", PASSWORD).unwrap();
    assert_ne!(s.account.token, first.token);
    assert_eq!(s.search("pipeline"), ["a"]);
    assert_eq!(s.get("a").unwrap(), b"hello");
    s.put_indexed("b", b"2", "gas"); // and it can write what the first device then finds
    s.account.logout().unwrap();
    assert!(s.account.spaces().is_err());
    s.account = first;
    assert_eq!(s.search("gas"), ["a", "b"]);
}

#[test]
fn changing_the_password_keeps_the_files_and_ends_other_logins() {
    let mut s = Setup::new();
    s.put_indexed("a", b"hello", "gas");
    let other = account::login(&s.account.server, "owner", PASSWORD).unwrap();
    let new = "a completely new one";
    assert!(s.account.change_password("not the old one", new).is_err());
    assert!(s.account.change_password(PASSWORD, "short").is_err());
    assert!(other.spaces().is_ok());

    let changed = s.account.change_password(PASSWORD, new).unwrap();
    for old in [&s.account, &other] {
        assert!(old.spaces().is_err());
    }
    assert!(account::login(&s.account.server, "owner", PASSWORD).is_err());
    s.account = changed;
    assert_eq!(s.search("gas"), ["a"]);
    s.account = account::login(&s.account.server, "owner", new).unwrap();
    assert_eq!(s.get("a").unwrap(), b"hello");
}

#[test]
fn a_forgotten_password_can_be_replaced_with_the_recovery_code() {
    let mut s = Setup::new();
    let url = s.account.server.clone();
    s.put_indexed("a", b"hello", "gas");
    let bob = s.user("bob");
    s.share("bob");
    let new = "a completely new one";
    let refused = |user: &str, code: &str| {
        let error = account::recover(&url, user, code, new).err().unwrap();
        assert_eq!(error.to_string(), "wrong user name or recovery code");
    };

    refused("owner", &"0".repeat(32)); // there is no code yet
    assert!(s.account.new_recovery_code("not the password").is_err());
    let first = s.account.new_recovery_code(PASSWORD).unwrap();
    let code = s.account.new_recovery_code(PASSWORD).unwrap();
    let bobs = bob.new_recovery_code(PASSWORD).unwrap();
    refused("owner", &first);
    refused("owner", &bobs);
    refused("bob", &code);
    refused("nobody", &code);
    assert!(account::recover(&url, "owner", &code, "short").is_err());
    assert!(s.client().list().is_ok(), "nothing has changed so far");

    // Whoever forgot the password has tried a few first. That must not block the way back.
    let guess = || account::login(&url, "owner", "wrong horse battery").err();
    while !guess().unwrap().to_string().contains("too many") {}
    let identity = s.account.me().unwrap().code();
    let recovered = account::recover(&url, "owner", &code, new).unwrap();
    assert!(s.account.spaces().is_err(), "old logins have ended");
    assert!(account::login(&url, "owner", PASSWORD).is_err());
    s.account = recovered;
    assert_eq!(s.account.me().unwrap().code(), identity);
    assert_eq!(s.search("gas"), ["a"]);
    assert_eq!(s.get("a").unwrap(), b"hello");
    let shared = open(&bob, "owner/main");
    assert_eq!(search(&shared, "gas"), ["a"], "sharing is not affected");

    // The code outlives password changes, until there is a new one.
    s.account.change_password(new, PASSWORD).unwrap();
    s.account = account::recover(&url, "owner", &code, new).unwrap();
    s.account.new_recovery_code(new).unwrap();
    refused("owner", &code);
}

#[test]
fn a_cut_off_recovery_can_be_repeated() {
    let s = Setup::new();
    s.put_indexed("a", b"hello", "gas");
    let code = s.account.new_recovery_code(PASSWORD).unwrap();
    for answer_lost in [false, true] {
        s.crash.answer_lost.store(answer_lost, SeqCst);
        let mut cut_off = 0;
        loop {
            let password = format!("new password {answer_lost} {cut_off}");
            s.crash.after_requests.store(cut_off, SeqCst);
            let result = account::recover(&s.account.server, "owner", &code, &password);
            s.crash.after_requests.store(-1, SeqCst);
            if result.is_ok() {
                break;
            }
            cut_off += 1;
            let again = account::recover(&s.account.server, "owner", &code, PASSWORD).unwrap();
            assert_eq!(search(&open(&again, MAIN), "gas"), ["a"]);
        }
        assert!(cut_off >= 5, "only {cut_off} requests were cut off");
    }
}

#[test]
fn accounts_from_before_recovery_codes_can_get_one() {
    let s = Setup::new();
    s.db().execute("DROP TABLE recovery", []).unwrap();
    let s = s.restart();
    let code = s.account.new_recovery_code(PASSWORD).unwrap();
    account::recover(&s.account.server, "owner", &code, "a completely new one").unwrap();
}

#[test]
fn old_sessions_expire_and_cannot_change_the_password() {
    let s = Setup::new();
    let age = |seconds: i64| {
        let sql = "UPDATE sessions SET created = unixepoch() - ?1";
        s.db().execute(sql, [seconds]).unwrap();
    };
    let token = Some(s.account.token);
    for path in ["/password/start", "/password/finish", "/recovery/new"] {
        age(0);
        assert_eq!(s.status("POST", path, token, b"junk"), 400);
        age(10 * 60);
        assert_eq!(s.status("POST", path, token, b"junk"), 403);
    }
    age(29 * 24 * 3600);
    assert_eq!(s.status("GET", "/spaces", token, b""), 200);
    age(31 * 24 * 3600);
    assert_eq!(s.status("GET", "/spaces", token, b""), 401);
}

#[test]
fn guessing_passwords_is_limited() {
    let s = Setup::new();
    let url = &s.account.server;
    for user in ["owner", "nobody"] {
        for i in 0..11 {
            // Only start each login, as a guesser would: that already tells right from wrong.
            let start =
                opaque_ke::ClientLogin::<account::Suite>::start(&mut rand::rngs::OsRng, b"x");
            let hello = Hello {
                user: user.into(),
                message: start.unwrap().message.serialize().to_vec(),
            };
            let body = postcard::to_stdvec(&hello).unwrap();
            let want = if i < 10 { 200 } else { 429 };
            assert_eq!(s.status("POST", "/login/start", None, &body), want);
        }
    }
    let error = account::login(url, "owner", PASSWORD).err().unwrap();
    assert!(error.to_string().contains("too many"), "{error}");
    // Registration must not be a way around the limit.
    let hello = Hello {
        user: "owner".into(),
        message: vec![0; 32],
    };
    let body = postcard::to_stdvec(&hello).unwrap();
    assert_eq!(s.status("POST", "/register/start", None, &body), 409);
    assert!(s.client().list().is_ok(), "logged-in devices keep working");
}

#[test]
fn every_data_route_needs_a_login() {
    let s = Setup::new();
    let (id, root) = (hex::encode([0; 16]), s.root());
    for (method, path) in [
        ("GET", "/spaces".into()),
        ("POST", "/spaces".into()),
        ("POST", "/users/key".into()),
        ("PUT", format!("{root}/chunks/{id}")),
        ("GET", format!("{root}/chunks/{id}")),
        ("GET", format!("{root}/manifests")),
        ("POST", format!("{root}/words")),
        ("POST", format!("{root}/commit")),
        ("GET", format!("{root}/counters/1")),
        ("POST", format!("{root}/counters/1")),
        ("POST", format!("{root}/search")),
        ("GET", format!("{root}/naive/{id}{id}")),
        ("POST", "/password/start".into()),
        ("POST", "/password/finish".into()),
        ("POST", "/recovery/new".into()),
        ("POST", "/logout".into()),
    ] {
        for token in [None, Some([7; 32])] {
            assert_eq!(s.status(method, &path, token, b""), 401, "{method} {path}");
        }
    }
    assert!(s.blobs().is_empty());
}

#[test]
fn users_cannot_touch_each_other() {
    let s = Setup::new();
    s.put_indexed("a", b"hello", "gas");
    let mallory = s.user("mallory");
    let client = open(&mallory, MAIN);
    let mut files = client.list().unwrap();
    assert!(files.is_empty());
    // The same space name, file name and words are fine, and stay separate.
    client
        .apply(&mut files, [s.change("a", b"mine", "gas", false)])
        .unwrap();
    assert_eq!(s.search("gas"), ["a"]);
    assert_eq!(s.get("a").unwrap(), b"hello");

    // Mallory's client, pointed at the owner's space: the server treats it as missing.
    let owners = s.space();
    assert!(Client::new(&mallory, &owners).unwrap().list().is_err());
    assert!(mallory.revoke(&owners, "owner").is_err());
    let mut update = owners.clone();
    update.members = Some(vec![]);
    assert!(
        mallory
            .share(&update, s.account.look_up("mallory").unwrap())
            .is_err()
    );
    let error = mallory.share(&update, s.account.me().unwrap());
    assert!(error.unwrap_err().to_string().contains("nothing by that"));

    let file = postcard::to_stdvec(&[s.client().list().unwrap()["a"].id].to_vec()).unwrap();
    let words = |root: &str| s.status("POST", &format!("{root}/words"), Some(mallory.token), &file);
    assert_eq!(words(&s.root()), 404);
    // Nor through a space of her own.
    let url = &mallory.server;
    let own = hex::encode(mallory.space(MAIN).unwrap().id);
    let request = ureq::post(format!("{url}/spaces/{own}/words")).header(
        "Authorization",
        format!("Bearer {}", hex::encode(mallory.token)),
    );
    let answer = request.send(&file).unwrap().body_mut().read_to_vec();
    let nothing = postcard::to_stdvec(&vec![None::<StoredWords>]).unwrap();
    assert_eq!(answer.unwrap(), nothing);
    // Asking for one file many times over could fill the server's memory.
    let id = s.client().list().unwrap()["a"].id;
    let twice = postcard::to_stdvec(&vec![id, id]).unwrap();
    let path = format!("{}/words", s.root());
    assert_eq!(s.status("POST", &path, Some(s.account.token), &twice), 400);

    let blob = s.client().list().unwrap()["a"].manifest.chunks[0].blob;
    let mine = format!("/spaces/{}", hex::encode(mallory.space(MAIN).unwrap().id));
    let token = Some(mallory.token);
    for root in [s.root(), mine.clone()] {
        let path = format!("{root}/chunks/{}", hex::encode(blob));
        assert_eq!(s.status("GET", &path, token, b""), 404);
    }
    let path = format!("{mine}/chunks/{}", hex::encode(blob));
    assert_eq!(s.status("PUT", &path, token, b"x"), 409);
    let mut commit = Commit {
        epoch: 1,
        delete: vec![blob],
        ..Commit::default()
    };
    let send = |c: &Commit| {
        let body = postcard::to_stdvec(c).unwrap();
        s.status("POST", &format!("{mine}/commit"), token, &body)
    };
    assert_eq!(send(&commit), 200); // ignored, because the blob isn't in Mallory's space
    commit.add = vec![blob];
    assert_eq!(send(&commit), 410);
    assert_eq!(s.get("a").unwrap(), b"hello");
}

#[test]
fn abandoned_uploads_are_cleaned_up() {
    let s = Setup::new();
    s.put("kept", b"kept");
    let token = Some(s.account.token);
    let [old, recent] = [[1; 16], [2; 16]];
    for id in [old, recent] {
        let path = format!("{}/chunks/{}", s.root(), hex::encode(id));
        assert_eq!(s.status("PUT", &path, token, b"x"), 200);
    }
    fs::write(s.path("server/blobs/half.tmp"), b"x").unwrap();
    assert_eq!(s.blobs().len(), 4);
    // Make everything except `recent` eight days old.
    let eight_days = 8 * 24 * 3600;
    let sql = "UPDATE blobs SET created = created - ?1 WHERE id != ?2";
    s.db().execute(sql, (eight_days as i64, recent)).unwrap();
    for path in s.blobs() {
        if !path.ends_with(hex::encode(recent)) {
            let file = fs::File::options().write(true).open(path).unwrap();
            let then = SystemTime::now() - Duration::from_secs(eight_days);
            file.set_modified(then).unwrap();
        }
    }
    let s = s.restart();
    assert_eq!(s.blobs().len(), 2);
    assert_eq!(s.get("kept").unwrap(), b"kept");
    // A commit that comes too late is refused instead of pointing at nothing.
    for (id, want) in [(old, 410), (recent, 200)] {
        let commit = Commit {
            epoch: 1,
            add: vec![id],
            ..Commit::default()
        };
        let body = postcard::to_stdvec(&commit).unwrap();
        let path = format!("{}/commit", s.root());
        assert_eq!(s.status("POST", &path, token, &body), want);
    }
}

#[test]
fn signup_can_be_closed_and_names_are_unique() {
    let s = Setup::new();
    assert!(account::register(&s.account.server, "owner", PASSWORD).is_err());
    let s = s.restart();
    assert!(account::register(&s.account.server, "new", PASSWORD).is_err());
    // Logins and sessions survive a restart.
    assert!(s.client().list().is_ok());
    assert!(account::login(&s.account.server, "owner", PASSWORD).is_ok());
}

#[test]
fn the_server_never_stores_the_password_or_a_usable_key() {
    let s = Setup::new();
    s.put_indexed("a", b"hello", "gas");
    s.user("bob");
    s.share("bob");
    s.revoke("bob");
    let keys = s.space().keys;
    let code = s.account.new_recovery_code(PASSWORD).unwrap();
    let code = hex::decode(code.replace('-', "")).unwrap();
    let proof = derive(&code, b"encrypted-drive/v1/recovery-proof");
    let recovery = derive(&code, b"encrypted-drive/v1/recovery-key");
    // The server has a hash of the proof, so these really are the values in use.
    assert!(dump(&s).contains(blake3::hash(&proof).as_bytes().as_slice()));
    // The keystore holds the private key as text, then 32 secret bytes.
    let keystore = postcard::to_stdvec(&s.account.keystore).unwrap();
    let (private, secret) = keystore.split_at(keystore.len() - 32);
    let secrets = [
        PASSWORD.as_bytes(),
        &keys[0].0,
        &keys[1].0,
        &s.account.token,
        &private[2..],
        secret,
        &code,
        &proof,
        &recovery,
    ];
    for path in files_in(&s.path("server")).iter().filter(|p| p.is_file()) {
        let data = fs::read(path).unwrap();
        for secret in secrets {
            assert!(!data.windows(secret.len()).any(|w| w == secret), "{path:?}");
        }
    }
}

#[test]
fn a_member_can_read_and_search_but_not_write() {
    let s = Setup::new();
    s.put_indexed("a", b"hello", "gas pipeline");
    let bob = s.user("bob");
    s.share("bob");
    let client = open(&bob, "owner/main");
    let mut files = client.list().unwrap();
    assert_eq!(search(&client, "gas"), ["a"]);
    client.download(&files["a"], &s.path("bobs")).unwrap();
    assert_eq!(fs::read(s.path("bobs")).unwrap(), b"hello");

    let change = s.change("a", b"changed", "", false);
    let error = client.apply(&mut files, [change]).unwrap_err();
    assert!(error.to_string().contains("only owner"), "{error}");
    let eve = s.user("eve").me().unwrap();
    let space = bob.space("owner/main").unwrap();
    assert!(bob.share(&space, eve).is_err());
    assert!(bob.revoke(&space, "bob").is_err());

    // The server refuses too, whatever the client does.
    let root = s.root();
    let commit = postcard::to_stdvec(&Commit::default()).unwrap();
    let claim = postcard::to_stdvec(&StoredCounters::default()).unwrap();
    for (method, path, body) in [
        (
            "PUT",
            format!("{root}/chunks/{}", hex::encode([9; 16])),
            &commit,
        ),
        ("POST", format!("{root}/commit"), &commit),
        ("POST", format!("{root}/counters/1"), &claim),
    ] {
        assert_eq!(
            s.status(method, &path, Some(bob.token), body),
            403,
            "{path}"
        );
    }
    let mut forged = space;
    forged.members = Some(vec![]);
    assert!(bob.share(&forged, s.user("x").me().unwrap()).is_err());

    s.put_indexed("b", b"2", "gas"); // the owner keeps writing, and Bob sees it
    assert_eq!(search(&client, "gas"), ["a", "b"]);
    assert_eq!(bob.space(MAIN).unwrap().label(), MAIN, "Bob has his own");
}

#[test]
fn sharing_one_space_leaves_the_others_private() {
    let s = Setup::new();
    s.put_indexed("private", b"1", "gas");
    assert!(s.account.create_space("trip").unwrap());
    assert!(!s.account.create_space("trip").unwrap());
    let trip = s.account.space("trip").unwrap();
    let bob = s.user("bob");
    s.account.share(&trip, bob.me().unwrap()).unwrap();
    let writer = open(&s.account, "trip");
    writer
        .apply(
            &mut Files::default(),
            [s.change("plan", b"2", "gas", false)],
        )
        .unwrap();

    let labels: Vec<_> = bob.spaces().unwrap().readable;
    let labels: Vec<_> = labels.iter().map(Space::label).collect();
    assert_eq!(labels, ["main", "owner/trip"]);
    assert_eq!(search(&open(&bob, "owner/trip"), "gas"), ["plan"]);
    assert_eq!(s.search("gas"), ["private"]);
    let path = format!("{}/manifests", s.root());
    assert_eq!(s.status("GET", &path, Some(bob.token), b""), 404);
}

/// Every distinct blob value stored anywhere in the server's database, and every blob file.
fn dump(s: &Setup) -> BTreeSet<Vec<u8>> {
    let db = s.db();
    let mut tables = db
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
        .unwrap();
    let tables = tables.query_map([], |r| r.get::<_, String>(0)).unwrap();
    let mut out = BTreeSet::new();
    for table in tables {
        let table = table.unwrap();
        let mut rows = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = rows.column_count();
        let mut rows = rows.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for i in 0..columns {
                if let rusqlite::types::ValueRef::Blob(b) = row.get_ref(i).unwrap() {
                    out.insert(b.to_vec());
                }
            }
        }
    }
    out.extend(s.blobs().iter().map(|p| fs::read(p).unwrap()));
    out
}

/// Bob kept all his keys, and gets a full copy of the server, including what a curious server
/// records. He still can't open, recognise or confirm anything added after he was revoked.
#[test]
fn a_revoked_member_with_a_full_server_copy_reads_nothing_new() {
    use drive_core::{manifest::Manifest, mitra};

    let s = Setup::new();
    let bob = s.user("bob");
    s.share("bob");
    let before = dump(&s);
    s.put_indexed("old", b"old secret", "gas pipeline");
    let bobs = bob.space("owner/main").unwrap();
    let old_client = Client::new(&bob, &bobs).unwrap();
    let old_files = old_client.list().unwrap();
    let known = dump(&s);

    s.revoke("bob");
    assert!(bob.space("owner/main").is_err());
    assert!(old_client.list().is_err(), "the server lets him in");
    assert!(
        old_client
            .download(&old_files["old"], &s.path("x"))
            .is_err()
    );
    s.put_indexed("old", b"old secret, appended", "gas price");
    s.put_indexed("new", b"new secret", "gas pipeline");
    s.remove("new");
    s.put_indexed("new", b"new secret", "gas pipeline");
    let after = dump(&s);

    // Everything Bob could try: his space keys and what is derived from them, the chunk keys
    // he saw, and his private key.
    let bob_key = bobs.keys[0].clone();
    let mut keys = vec![
        bob_key.0,
        bob_key.meta(),
        bob_key.chain(),
        bob_key.names(),
        bob_key.mitra_search(),
        bob_key.mitra_counters(),
        bob_key.naive_search(),
    ];
    let chunks = &old_files["old"].manifest.chunks;
    keys.extend(chunks.iter().map(|c| c.key));
    // XChaCha20-Poly1305 without the tag check, so a wrong guess of the bound data can't
    // make this test pass by accident.
    let reads = |key: &[u8; 32], sealed: &[u8], secret: &[u8]| {
        use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
        let Some((nonce, body)) = sealed.split_at_checked(24) else {
            return false;
        };
        let nonce: [u8; 24] = nonce.try_into().unwrap();
        let mut plain = body.to_vec();
        let mut cipher = chacha20::XChaCha20::new(key.into(), &nonce.into());
        cipher.seek(64u32);
        cipher.apply_keystream(&mut plain);
        plain.windows(secret.len()).any(|w| w == secret)
    };
    let readable = |rows: &BTreeSet<Vec<u8>>, secrets: &[&[u8]]| {
        let tries = |row: &Vec<u8>| {
            keys.iter()
                .any(|k| secrets.iter().any(|secret| reads(k, row, secret)))
        };
        rows.iter().filter(|row| tries(row)).count()
    };
    let old_rows: BTreeSet<_> = known.difference(&before).cloned().collect();
    let new_rows: BTreeSet<_> = after.difference(&known).cloned().collect();
    // The method works: it finds the old file's words and the old chunk.
    assert_eq!(readable(&old_rows, &[b"pipeline"]), 1);
    assert_eq!(readable(&old_rows, &[b"old secret"]), 1);
    let current = &s.space().keys[1];
    let secrets: [&[u8]; 5] = [
        b"pipeline",
        b"price",
        b"appended",
        b"new secret",
        &current.0,
    ];
    assert!(new_rows.len() > 10);
    assert_eq!(readable(&new_rows, &secrets), 0);
    // The proper way in, through the library, fails as well.
    for f in s.client().list().unwrap().values() {
        let sealed = f.manifest.seal(&current.meta(), &f.id, f.version).unwrap();
        assert!(Manifest::open(&bob_key.meta(), &f.id, f.version, &sealed).is_err());
    }

    // Index entries, counters and names under Bob's keys: present before, absent after.
    let index = mitra::Keys::new(&bob_key);
    let guesses = |rows: &BTreeSet<Vec<u8>>| {
        let words = ["gas", "pipeline", "price"];
        let mut found = 0;
        for word in words {
            let mine = index.addresses(word, 50);
            found += mine.iter().filter(|a| rows.contains(&a[..])).count();
        }
        for name in ["old", "new"] {
            let tag = blake3::keyed_hash(&bob_key.names(), name.as_bytes());
            found += rows.contains(&tag.as_bytes()[..]) as usize;
        }
        found
    };
    assert_eq!(guesses(&old_rows), 3, "two words and a name");
    assert_eq!(guesses(&new_rows), 0);
    let opens = |rows: &BTreeSet<Vec<u8>>| {
        let opens = |row: &&Vec<u8>| (1..50).any(|v| index.open_counters(v, row).is_ok());
        rows.iter().filter(opens).count()
    };
    assert_eq!((opens(&old_rows), opens(&new_rows)), (1, 0));
}

#[test]
fn a_member_added_after_a_revocation_sees_old_files_and_later_deletes() {
    let s = Setup::new();
    s.put_indexed("kept", b"1", "gas");
    s.put_indexed("dropped", b"2", "gas oil");
    s.user("bob");
    s.share("bob");
    for _ in 0..3 {
        s.revoke("bob");
        s.share("bob");
    }
    assert_eq!(s.space().epoch(), 4);
    s.remove("dropped"); // indexed in epoch 1, deleted in epoch 4
    s.put_indexed("edited", b"3", "gas");

    let carol = s.user("carol");
    s.share("carol");
    for client in [s.client(), open(&carol, "owner/main")] {
        assert_eq!(search(&client, "gas"), ["edited", "kept"]);
        assert!(search(&client, "oil").is_empty());
        let out = s.path(&hex::encode(random::<8>()));
        client
            .download(&client.list().unwrap()["kept"], &out)
            .unwrap();
        assert_eq!(fs::read(out).unwrap(), b"1");
    }
    // Others keep their access when one person is revoked.
    s.revoke("bob");
    s.put_indexed("later", b"4", "gas");
    assert_eq!(
        search(&open(&carol, "owner/main"), "gas"),
        ["edited", "kept", "later"]
    );
}

#[test]
fn naive_search_works_across_epochs() {
    let s = Setup::new();
    s.user("bob");
    let put = |name: &str, text: &str| {
        let client = s.client();
        let change = s.change(name, text.as_bytes(), text, true);
        client.apply(&mut client.list().unwrap(), [change]).unwrap();
    };
    let find = |word: &str| {
        let client = s.client();
        let found = client.naive_search(&client.list().unwrap(), word);
        found.unwrap()
    };
    put("a", "gas oil");
    s.share("bob");
    s.revoke("bob");
    put("a", "gas"); // `oil` goes; `gas` stays under its old token
    put("b", "gas");
    assert_eq!(find("gas"), ["a", "b"]);
    assert!(find("oil").is_empty());
    s.remove("a");
    assert_eq!(find("gas"), ["b"]);
    let left = "SELECT count(*) FROM naive_index";
    let left: i64 = s.db().query_row(left, [], |r| r.get(0)).unwrap();
    assert_eq!(left, 1);
}

/// The owner's other device still has the old key. It must not upload anything with it.
#[test]
fn a_device_that_missed_a_revocation_cannot_write() {
    let s = Setup::new();
    s.put_indexed("a", b"1", "gas");
    s.user("bob");
    s.share("bob");
    let stale = s.client();
    let mut files = stale.list().unwrap();
    s.revoke("bob");
    let entries = s.seen("seen_entries").len();
    for words in ["gas", ""] {
        // With words the claim is refused, so no index entry is ever sent. Without, the commit.
        for name in ["a", "b"] {
            let result = stale.apply(&mut files, [s.change(name, b"2", words, false)]);
            let error = result.unwrap_err().to_string();
            assert!(error.contains("sharing was changed"), "{error}");
        }
    }
    let gone = Change::Remove { name: "a".into() };
    assert!(stale.apply(&mut files, [Ok(gone)]).is_err());
    assert_eq!(s.seen("seen_entries").len(), entries);
    assert_eq!(s.get("a").unwrap(), b"1");
    s.put_indexed("b", b"2", "gas");
    assert!(stale.list().is_err(), "it can't read the new epoch either");
    assert_eq!(s.search("gas"), ["a", "b"]);
}

#[test]
fn two_devices_changing_members_at_once_never_undo_each_other() {
    let s = Setup::new();
    let (bob, carol) = (s.user("bob"), s.user("carol"));
    s.share("bob");
    let stale = s.space();
    s.revoke("bob");
    // A device that still thinks Bob is a member adds Carol. That must not bring Bob back.
    let error = s.account.share(&stale, carol.me().unwrap()).unwrap_err();
    assert!(error.to_string().contains("try again"), "{error}");
    assert!(s.account.revoke(&stale, "bob").is_err());
    assert!(bob.space("owner/main").is_err());
    s.share("carol");
    assert!(bob.space("owner/main").is_err());
    assert!(carol.space("owner/main").is_ok());

    // The server revokes, but its answer is lost.
    let space = s.space();
    s.crash.answer_lost.store(true, SeqCst);
    s.crash.after_requests.store(0, SeqCst);
    assert!(s.account.revoke(&space, "carol").is_err());
    assert_eq!(s.space().members, Some(vec![]));
    s.put_indexed("a", b"1", "gas");
    assert_eq!(s.search("gas"), ["a"]);
}

#[test]
fn a_restored_backup_lets_nobody_back_in() {
    let mut s = Setup::new();
    let phone = s.account.clone(); // remembers nothing
    s.account.device = Some(s.path("device"));
    let (bob, carol) = (s.user("bob"), s.user("carol"));
    s.share("bob");
    s.share("carol");
    s.put("old", b"1");
    let backup = s.path("backup.db");
    let backup = backup.to_str().unwrap();
    s.db().execute("VACUUM INTO ?1", [backup]).unwrap();
    let restore = || {
        let db = s.db();
        db.execute("ATTACH ?1 AS backup", [backup]).unwrap();
        let sql = "SELECT name FROM backup.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'";
        let mut tables = db.prepare(sql).unwrap();
        for table in tables.query_map([], |r| r.get::<_, String>(0)).unwrap() {
            let table = table.unwrap();
            db.execute_batch(&format!(
                "DELETE FROM {table}; INSERT INTO {table} SELECT * FROM backup.{table};"
            ))
            .unwrap();
        }
    };
    let get = |user: &Account, name: &str| {
        let client = Client::new(user, &user.space("owner/main")?)?;
        let file = client.list()?.remove(name);
        anyhow::ensure!(file.is_some());
        anyhow::Ok(())
    };

    s.revoke("bob");
    assert!(get(&bob, "old").is_err());
    restore();
    assert!(get(&bob, "old").is_ok(), "the server let bob in again");

    // The first use says so, and by then bob is out and there is a new key.
    let error = s.account.space(MAIN).err().unwrap().to_string();
    assert!(error.contains("older data"), "{error}");
    assert!(get(&bob, "old").is_err());
    let space = s.space();
    let names = Vec::from_iter(space.members.iter().flatten().map(|m| m.user.as_str()));
    assert_eq!((names, space.epoch()), (vec!["carol"], 2));
    s.put("new", b"2");
    assert!(get(&bob, "new").is_err());
    assert!(get(&carol, "new").is_ok() && get(&carol, "old").is_ok());

    // Nothing is repaired twice, neither here nor on a device that knew the lost state.
    assert!(s.account.spaces().unwrap().rolled_back.is_empty());
    assert_eq!(s.space().epoch(), 2);

    // Another device makes changes after a restore, up to the version this one knows already.
    restore();
    phone.revoke(&phone.space(MAIN).unwrap(), "carol").unwrap();
    let carol = phone.look_up("carol").unwrap();
    phone.share(&phone.space(MAIN).unwrap(), carol).unwrap();
    assert_eq!(s.account.spaces().unwrap().rolled_back, [MAIN]);
    assert!(get(&bob, "old").is_err());

    // A damaged file on this device doesn't lock anyone out.
    fs::write(s.path("device/spaces"), "rubbish").unwrap();
    assert!(s.account.spaces().unwrap().rolled_back.is_empty());
}

#[test]
fn sharing_mistakes_are_refused() {
    let s = Setup::new();
    let bob = s.user("bob").me().unwrap();
    assert!(s.account.look_up("nobody").is_err());
    assert_eq!(s.account.look_up("bob").unwrap().code(), bob.code());
    let share = |member| s.account.share(&s.space(), member);
    assert!(share(s.account.me().unwrap()).is_err(), "with yourself");
    share(bob.clone()).unwrap();
    assert!(share(bob).is_err(), "twice");
    assert!(s.account.revoke(&s.space(), "carol").is_err());
    assert_eq!(s.space().epoch(), 1, "a failed revoke changes nothing");
    assert!(s.account.create_space("a/b").is_err());
}

/// After Bob is added, a server that swaps his key for its own gains nothing.
#[test]
fn key_changes_use_the_public_key_from_when_the_member_was_added() {
    let s = Setup::new();
    let (bob, _) = (s.user("bob"), s.user("carol"));
    let server = s.user("server");
    s.share("bob");
    s.share("carol");
    let swap = "UPDATE users SET public = ?1 WHERE name = 'bob'";
    let evil = server.me().unwrap().public;
    s.db().execute(swap, [&evil]).unwrap();
    s.revoke("carol");
    s.put_indexed("a", b"1", "gas");
    assert_eq!(search(&open(&bob, "owner/main"), "gas"), ["a"]);
    // Someone adding Bob only now sees a code that isn't his.
    let claimed = s.account.look_up("bob").unwrap();
    assert_eq!(claimed.public, evil);
    assert_ne!(claimed.code(), bob.me().unwrap().code());
}

#[test]
fn rubbish_shared_by_a_stranger_does_not_lock_anyone_out() {
    let s = Setup::new();
    s.put("a", b"hello");
    let mallory = s.user("mallory");
    let target = s.account.look_up("owner").unwrap();
    mallory
        .share(&mallory.space(MAIN).unwrap(), target)
        .unwrap();
    assert_eq!(s.account.spaces().unwrap().readable.len(), 2);
    s.db()
        .execute("UPDATE members SET wrapped = x'00'", [])
        .unwrap();
    let spaces = s.account.spaces().unwrap();
    assert_eq!(spaces.unreadable, ["mallory"]);
    assert_eq!(spaces.readable.len(), 1);
    assert_eq!(s.get("a").unwrap(), b"hello");
}

/// Known limit, see LEAKAGE.md. A later search for a word that is also in the old index sends
/// old and new addresses together. Someone with the old key who watches the server learns the
/// word, and then which new entries match it.
#[test]
fn known_leak_later_searches_label_new_entries_for_a_revoked_member() {
    let s = Setup::new();
    s.put_indexed("old", b"1", "gas");
    let bob = s.user("bob");
    s.share("bob");
    let key = bob.space("owner/main").unwrap().keys[0].clone();
    s.revoke("bob");
    s.put_indexed("new", b"2", "gas");
    let index = drive_core::mitra::Keys::new(&key);
    let gas = index.addresses("gas", 1)[0];
    let added = s.seen("seen_entries")[1];
    assert!(
        s.seen("seen_lookups").is_empty(),
        "without a search, nothing"
    );
    s.search("gas");
    assert_eq!(s.seen("seen_lookups"), [gas, added]);
}
