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
    client::{Change, Client, Files, Summary},
    crypto::{CHUNK, SpaceKey, random},
    keywords,
    manifest::Commit,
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
        Client::new(&self.account).unwrap()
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
        for needle in [&secret[..], b"secret-name", b"pipeline", &s.account.space.0] {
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
    let mut account = s.account.clone();
    account.space = SpaceKey(random());
    assert!(Client::new(&account).unwrap().list().is_err());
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

/// Crash at a random point of an upload, then look at the drive from a fresh client: the
/// upload happened completely or not at all, search agrees, and every file downloads.
fn crashing_history(seed: u64, steps: usize) {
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
                changes.insert(name.clone(), Ok(Change::Remove { name }));
            } else {
                let words: BTreeSet<_> = WORDS.into_iter().filter(|_| rng.below(3) == 0).collect();
                let text = Vec::from_iter(words.iter().copied()).join(" ");
                // The step keeps the content new, so every upload has something to commit.
                let data = format!("{step} {text}");
                let put = s.change(&name, data.as_bytes(), &text, false);
                changes.insert(name.clone(), put);
                after.insert(name, words);
            }
        }
        s.crash.answer_lost.store(rng.below(2) == 0, SeqCst);
        s.crash.after_requests.store(rng.below(7) as i64, SeqCst);
        let crashed = client.apply(&mut files, changes.into_values()).is_err();
        s.crash.after_requests.store(-1, SeqCst);

        let reader = s.client();
        let files = reader.list().unwrap();
        let stored: i64 = s
            .db()
            .query_row("SELECT count(*) FROM manifests", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored as usize, files.len(), "a file is stored twice");
        let now: BTreeMap<_, BTreeSet<_>> = files
            .iter()
            .map(|(name, f)| (name.clone(), f.manifest.keywords.iter().cloned().collect()))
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
        for (word, found) in WORDS.iter().zip(found) {
            let has = |(_, words): &(&String, &BTreeSet<&str>)| words.contains(word);
            let want: Vec<_> = plain.iter().filter(has).map(|(n, _)| n.clone()).collect();
            assert_eq!(found, want, "seed {seed}, step {step}, word {word}");
        }
        for name in plain.keys() {
            s.get(name).unwrap();
        }
    }
    assert!(
        lost > 0 && saved_unseen > 0,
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
fn a_crash_never_leaves_half_an_upload() {
    std::thread::scope(|scope| {
        for seed in 1..=6 {
            scope.spawn(move || crashing_history(seed, 40));
        }
    });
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
    assert!(s.client().list().is_err());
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
    assert!(Client::new(&other).unwrap().list().is_ok());

    let changed = s.account.change_password(PASSWORD, new).unwrap();
    for old in [&s.account, &other] {
        assert!(Client::new(old).unwrap().list().is_err());
    }
    assert!(account::login(&s.account.server, "owner", PASSWORD).is_err());
    s.account = changed;
    assert_eq!(s.search("gas"), ["a"]);
    s.account = account::login(&s.account.server, "owner", new).unwrap();
    assert_eq!(s.get("a").unwrap(), b"hello");
}

#[test]
fn old_sessions_expire_and_cannot_change_the_password() {
    let s = Setup::new();
    let age = |seconds: i64| {
        let sql = "UPDATE sessions SET created = unixepoch() - ?1";
        s.db().execute(sql, [seconds]).unwrap();
    };
    let token = Some(s.account.token);
    for path in ["/password/start", "/password/finish"] {
        age(0);
        assert_eq!(s.status("POST", path, token, b"junk"), 400);
        age(10 * 60);
        assert_eq!(s.status("POST", path, token, b"junk"), 403);
    }
    age(29 * 24 * 3600);
    assert_eq!(s.status("GET", "/manifests", token, b""), 200);
    age(31 * 24 * 3600);
    assert_eq!(s.status("GET", "/manifests", token, b""), 401);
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
    let id = hex::encode([0; 16]);
    for (method, path) in [
        ("PUT", format!("/chunks/{id}")),
        ("GET", format!("/chunks/{id}")),
        ("GET", "/manifests".into()),
        ("POST", "/commit".into()),
        ("GET", "/counters".into()),
        ("POST", "/counters".into()),
        ("POST", "/search".into()),
        ("GET", format!("/naive/{id}{id}")),
        ("POST", "/password/start".into()),
        ("POST", "/password/finish".into()),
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
    let mallory = account::register(&s.account.server, "mallory", PASSWORD).unwrap();
    let client = Client::new(&mallory).unwrap();
    let mut files = client.list().unwrap();
    assert!(files.is_empty());
    // The same file name and words are fine, and stay separate.
    client
        .apply(&mut files, [s.change("a", b"mine", "gas", false)])
        .unwrap();
    assert_eq!(s.search("gas"), ["a"]);
    assert_eq!(s.get("a").unwrap(), b"hello");

    let owned = &s.client().list().unwrap()["a"];
    let blob = owned.manifest.chunks[0].blob;
    let path = format!("/chunks/{}", hex::encode(blob));
    assert_eq!(s.status("GET", &path, Some(mallory.token), b""), 404);
    assert_eq!(s.status("PUT", &path, Some(mallory.token), b"x"), 409);
    let mut commit = Commit {
        delete: vec![blob],
        ..Commit::default()
    };
    let send = |c: &Commit| {
        let body = postcard::to_stdvec(c).unwrap();
        s.status("POST", "/commit", Some(mallory.token), &body)
    };
    assert_eq!(send(&commit), 200); // ignored, because the blob isn't Mallory's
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
        let path = format!("/chunks/{}", hex::encode(id));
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
            add: vec![id],
            ..Commit::default()
        };
        let body = postcard::to_stdvec(&commit).unwrap();
        assert_eq!(s.status("POST", "/commit", token, &body), want);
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
    let secrets = [PASSWORD.as_bytes(), &s.account.space.0, &s.account.token];
    for path in files_in(&s.path("server")).iter().filter(|p| p.is_file()) {
        let data = fs::read(path).unwrap();
        for secret in secrets {
            assert!(!data.windows(secret.len()).any(|w| w == secret), "{path:?}");
        }
    }
}
