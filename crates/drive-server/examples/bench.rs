//! Speed, traffic and storage with real emails. Results and method: BENCHMARKS.md.
//!
//! `load` fills one server per setup (slow, once). `measure` only reads them.
//! Needs attack-lab/data/bench/mail.pack from attack-lab/prepare_bench.py.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use axum::{
    body::{Body, HttpBody, to_bytes},
    extract::Request,
    middleware,
};
use drive_core::{
    account::{self, Account},
    client::{self, Change, Client, Files, find},
    crypto::{CHUNK, naive_token, random},
    keywords,
    manifest::{ChunkRef, Commit, FileChange, Manifest, StoredCounters, Words},
    mitra,
    space::MAIN,
};
use drive_server::Options;

const DATA: &str = "attack-lab/data/bench";
const PASSWORD: &str = "only for this benchmark";
const VOCABULARY: usize = 3000;
const SEARCHES: usize = 300;
const THREADS: usize = 4;

#[derive(Clone, Copy, PartialEq)]
enum Index {
    None,
    Naive,
    Mitra,
}

/// Name, emails, index, how many times someone is revoked while loading.
const SETUPS: [(&str, usize, Index, usize); 7] = [
    ("no-index-10k", 10_000, Index::None, 0),
    ("naive-10k", 10_000, Index::Naive, 0),
    ("mitra-1k", 1_000, Index::Mitra, 0),
    ("mitra-10k", 10_000, Index::Mitra, 0),
    ("mitra-100k", 100_000, Index::Mitra, 0),
    ("mitra-10k-1-revoked", 10_000, Index::Mitra, 1),
    ("mitra-10k-5-revoked", 10_000, Index::Mitra, 5),
];

struct Mail {
    name: String,
    raw: Vec<u8>,
}

impl Mail {
    fn words(&self) -> BTreeSet<String> {
        keywords::of_file(Path::new(&self.name), &self.raw)
    }
}

/// A server in this process that counts the bytes of every request and answer body.
struct Server {
    url: String,
    sent: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
    _runtime: tokio::runtime::Runtime,
}

impl Server {
    fn start(dir: &Path) -> Result<Self> {
        let (sent, received) = (Arc::<AtomicU64>::default(), Arc::<AtomicU64>::default());
        let (up, down) = (sent.clone(), received.clone());
        let count = middleware::from_fn(move |request: Request, next: middleware::Next| {
            let (up, down) = (up.clone(), down.clone());
            async move {
                up.fetch_add(request.body().size_hint().lower(), SeqCst);
                let (head, body) = next.run(request).await.into_parts();
                let body = to_bytes(body, usize::MAX).await.expect("body is in memory");
                down.fetch_add(body.len() as u64, SeqCst);
                axum::response::Response::from_parts(head, Body::from(body))
            }
        });
        let options = Options {
            allow_signup: true,
            curious: false,
        };
        let app = drive_server::app(dir, options)?.layer(count);
        let runtime = tokio::runtime::Runtime::new()?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let url = format!("http://{}", listener.local_addr()?);
        runtime.spawn(async { axum::serve(listener, app).await });
        Ok(Self {
            url,
            sent,
            received,
            _runtime: runtime,
        })
    }

    /// Runs `f`. Returns its result, milliseconds, bytes sent and bytes received.
    fn cost<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<(T, f64, u64, u64)> {
        let (up, down) = (self.sent.load(SeqCst), self.received.load(SeqCst));
        let start = Instant::now();
        let out = f()?;
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        let up = self.sent.load(SeqCst) - up;
        Ok((out, ms, up, self.received.load(SeqCst) - down))
    }
}

fn read_mail() -> Result<Vec<Mail>> {
    let pack = fs::read(Path::new(DATA).join("mail.pack")).context("run prepare_bench.py first")?;
    let (mut rest, mut mails) = (&pack[..], Vec::new());
    let mut field = || -> Option<Vec<u8>> {
        let (len, tail) = rest.split_first_chunk::<4>()?;
        let (data, tail) = tail.split_at_checked(u32::from_le_bytes(*len) as usize)?;
        rest = tail;
        Some(data.to_vec())
    };
    while let Some(name) = field() {
        let name = String::from_utf8(name)?;
        let raw = field().context("the mail pack is cut off")?;
        mails.push(Mail { name, raw });
    }
    Ok(mails)
}

fn main() -> Result<()> {
    let command = std::env::args().nth(1).unwrap_or_default();
    let only = std::env::args().nth(2).unwrap_or_default();
    let setups = SETUPS.iter().filter(|s| s.0.contains(&only));
    match command.as_str() {
        "load" => {
            let mails = read_mail()?;
            for &(name, count, index, revoked) in setups {
                load(name, &mails[..count], index, revoked)?;
            }
        }
        "measure" => {
            let mails = read_mail()?;
            for &(name, count, index, _) in setups {
                measure(name, &mails[..count], index)?;
            }
        }
        "files" => big_file()?,
        _ => anyhow::bail!("usage: bench load|measure [setup], or bench files"),
    }
    Ok(())
}

fn load(name: &str, mails: &[Mail], index: Index, revoked: usize) -> Result<()> {
    let dir = Path::new(DATA).join(name);
    if dir.join("done").exists() {
        println!("{name}: already loaded");
        return Ok(());
    }
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    let server = Server::start(&dir)?;
    let owner = account::register(&server.url, "owner", PASSWORD)?;
    if revoked > 0 {
        account::register(&server.url, "bob", PASSWORD)?;
    }
    let start = Instant::now();
    let parts: Vec<_> = mails.chunks(mails.len().div_ceil(revoked + 1)).collect();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            owner.share(&owner.space(MAIN)?, owner.look_up("bob")?)?;
            owner.revoke(&owner.space(MAIN)?, "bob")?;
        }
        match index {
            Index::None => upload_files(&owner, &dir, part)?,
            _ => upload_index(&owner, part, index)?,
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    println!(
        "{name}: {} emails in {seconds:.0} s, {:.0}/s",
        mails.len(),
        mails.len() as f64 / seconds
    );
    Ok(fs::write(dir.join("done"), "")?)
}

/// The normal way, with several devices at once.
fn upload_files(owner: &Account, dir: &Path, mails: &[Mail]) -> Result<()> {
    let upload = |mails: &[Mail]| {
        let client = Client::new(owner, &owner.space(MAIN)?)?;
        let path = dir.join(format!("upload-{}", hex::encode(random::<8>())));
        let changes = mails.iter().map(|mail| {
            // The client reads the file before it asks for the next change.
            fs::write(&path, &mail.raw)?;
            Ok(Change::Put {
                name: mail.name.clone(),
                from: client::Source::File(path.clone()),
                keywords: BTreeSet::new(),
                index: client::Index::Device,
                keep_old: false,
            })
        });
        client.apply(&mut Files::default(), changes)?;
        anyhow::Ok(fs::remove_file(&path)?)
    };
    std::thread::scope(|scope| {
        let slices = mails.chunks(mails.len().div_ceil(THREADS));
        let threads: Vec<_> = slices.map(|m| scope.spawn(move || upload(m))).collect();
        let mut done = threads.into_iter().map(|t| t.join().expect("no panic"));
        done.try_for_each(|result| result)
    })
}

/// Sends what the client would send, except the file contents. Searching never touches those,
/// and they take most of the time.
fn upload_index(owner: &Account, mails: &[Mail], index: Index) -> Result<()> {
    let space = owner.space(MAIN)?;
    let key = space.keys.last().context("a space has a key")?;
    let (meta, mitra, epoch) = (key.meta(), mitra::Keys::new(key), space.epoch());
    let post = |path: &str, body: Vec<u8>| {
        let url = format!("{}/spaces/{}/{path}", owner.server, hex::encode(space.id));
        let token = format!("Bearer {}", hex::encode(owner.token));
        ureq::post(url).header("Authorization", token).send(&body)
    };
    let mut counters = mitra::Counters::default();
    for (version, mails) in (1..).zip(mails.chunks(1000)) {
        let mut commit = Commit {
            epoch,
            ..Commit::default()
        };
        for mail in mails {
            let (file, mut words) = (random(), Words::default());
            for word in mail.words() {
                if index == Index::Naive {
                    let token = naive_token(&key.naive_search(), &word);
                    commit.naive_add.push((token, file));
                    words.naive.push(word);
                } else {
                    let n = counters.next(&mitra, &word);
                    commit
                        .entries
                        .push(mitra.encrypt(&word, n, &file, mitra::Op::Add));
                    words.mitra.push(word);
                }
            }
            let manifest = Manifest {
                name: mail.name.clone(),
                size: mail.raw.len() as u64,
                chunks: (0..mail.raw.len().div_ceil(CHUNK).max(1))
                    .map(|_| ChunkRef {
                        hash: random(),
                        blob: random(),
                        key: random(),
                    })
                    .collect(),
                words: words.hash()?,
                binned: None,
            };
            commit.files.push(FileChange {
                file,
                name: random(),
                expected_version: 0,
                new: Some((
                    manifest.seal(&meta, &file, 1)?,
                    words.seal(&meta, &file, 1)?,
                )),
            });
        }
        commit.entries.sort_unstable();
        let claim = StoredCounters {
            version,
            sealed: mitra.seal_counters(&counters, version)?,
        };
        post(&format!("counters/{epoch}"), postcard::to_stdvec(&claim)?)?;
        post("commit", postcard::to_stdvec(&commit)?)?;
    }
    Ok(())
}

fn percentiles(mut values: Vec<f64>) -> (f64, f64) {
    values.sort_by(f64::total_cmp);
    let at = |p: f64| values[((values.len() - 1) as f64 * p).round() as usize];
    (at(0.5), at(0.95))
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / 1024.0 / 1024.0
}

/// Word -> positions of the emails that contain it.
type Plain<'a> = BTreeMap<String, Vec<usize>>;

/// Searches drawn by word frequency from the most common words, as in the attack lab.
fn searches(plain: &Plain) -> Vec<String> {
    let mut common: Vec<_> = plain.iter().map(|(w, files)| (files.len(), w)).collect();
    common.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
    common.truncate(VOCABULARY);
    let total: usize = common.iter().map(|(n, _)| n).sum();
    // A fixed random sequence, so that every run and every setup asks the same.
    let mut noise = vec![0; SEARCHES * 8];
    let mut seed = blake3::Hasher::new();
    seed.update(b"searches").finalize_xof().fill(&mut noise);
    let draw = |bytes: &[u8]| {
        let at = u64::from_le_bytes(bytes.try_into().expect("8 bytes")) as usize % total;
        let mut left = at;
        let hit = common.iter().find(|(n, _)| {
            let found = left < *n;
            left = left.saturating_sub(*n);
            found
        });
        hit.expect("below the total").1.clone()
    };
    noise.chunks(8).map(draw).collect()
}

fn measure(name: &str, mails: &[Mail], index: Index) -> Result<()> {
    let dir = Path::new(DATA).join(name);
    ensure!(dir.join("done").exists(), "run `bench load` first");
    let server = Server::start(&dir)?;
    println!("\n== {name}");

    let mut plain = Plain::new();
    for (i, mail) in mails.iter().enumerate() {
        for word in mail.words() {
            plain.entry(word).or_default().push(i);
        }
    }
    let queries = searches(&plain);
    let matches = queries.iter().map(|w| plain[w].len() as f64).collect();
    let (m50, m95) = percentiles(matches);
    println!(
        "{} words; matches per search p50 {m50} p95 {m95}",
        plain.len()
    );

    // What a new device does before it can show the files.
    let (owner, login, ..) = server.cost(|| account::login(&server.url, "owner", PASSWORD))?;
    let (client, open, ..) = server.cost(|| Client::new(&owner, &owner.space(MAIN)?))?;
    let (files, list, _, down) = server.cost(|| client.list())?;
    println!("login {login:.0} ms, open space {open:.0} ms");
    println!("list {list:.0} ms, {:.2} MiB down", mib(down));
    ensure!(files.len() == mails.len(), "{} files listed", files.len());

    let check = |word: &str, found: &[String]| {
        let want: BTreeSet<_> = plain[word].iter().map(|i| &mails[*i].name).collect();
        ensure!(
            found.iter().collect::<BTreeSet<_>>() == want,
            "wrong answer for {word}"
        );
        Ok(())
    };
    let remote = |word: &String| match index {
        Index::Naive => client.naive_search(&files, word),
        _ => Ok(client.search(&files, std::slice::from_ref(word))?.remove(0)),
    };
    if index != Index::None {
        let (_, ms, up, down) = server.cost(|| remote(&queries[0]))?;
        println!("first search {ms:.0} ms, {:.3} MiB", mib(up + down));
        let mut costs = Vec::new();
        for word in &queries {
            let (found, ms, up, down) = server.cost(|| remote(word))?;
            check(word, &found)?;
            costs.push((ms, (up + down) as f64 / 1024.0));
        }
        report("search", costs);
        if index == Index::Mitra {
            on_device(&server, &client, &dir, &queries, check)?;
        }
        // Leaves the setup as it was, except for about 200 more index entries.
        let mut files = client.list()?;
        let path = dir.join("one-more.eml");
        fs::write(&path, &mails[0].raw)?;
        let put = Change::Put {
            name: "one more.eml".into(),
            from: client::Source::File(path.clone()),
            keywords: mails[0].words(),
            index: match index {
                Index::Naive => client::Index::Naive,
                _ => client::Index::Mitra,
            },
            keep_old: false,
        };
        let (_, ms, up, down) = server.cost(|| client.apply(&mut files, [Ok(put)]))?;
        fs::remove_file(&path)?;
        println!(
            "adding one email: {ms:.0} ms, {:.3} MiB up, {:.3} down",
            mib(up),
            mib(down)
        );
        let name = "one more.eml".into();
        client.apply(&mut files, [Ok(Change::Remove { name })])?;
    } else {
        local_search(&server, &owner, &client, &dir, mails, &plain, &queries)?;
    }
    drop(server);
    storage(&dir, mails)
}

fn report(what: &str, costs: Vec<(f64, f64)>) {
    let (ms, kib): (Vec<_>, Vec<_>) = costs.into_iter().unzip();
    let ((a, b), (c, d)) = (percentiles(ms), percentiles(kib));
    println!("{what}: p50 {a:.2} ms, p95 {b:.2} ms; traffic p50 {c:.1} KiB, p95 {d:.1} KiB");
}

/// What the app does, and the command line by default.
fn on_device(
    server: &Server,
    client: &Client,
    dir: &Path,
    queries: &[String],
    check: impl Fn(&str, &[String]) -> Result<()>,
) -> Result<()> {
    let words = dir.join("words");
    for device in ["new", "known"] {
        let mut files = client.list()?;
        let load = || client.load_words(&mut files, &words);
        let ((), ms, up, down) = server.cost(load)?;
        println!(
            "on a {device} device: ready to search in {ms:.0} ms, {:.2} MiB",
            mib(up + down)
        );
        let mut costs = Vec::new();
        for word in queries {
            let search = || find(&files, std::slice::from_ref(word));
            let (found, ms, up, down) = server.cost(search)?;
            check(word, &found[0])?;
            costs.push((ms, (up + down) as f64 / 1024.0));
        }
        report("search on the device", costs);
    }
    let saved = fs::read_dir(&words)?.next().context("nothing saved")??;
    println!(
        "kept on the device: {:.2} MiB",
        mib(saved.metadata()?.len())
    );
    Ok(fs::remove_dir_all(&words)?)
}

/// Alternatives that search on the device: by name only, and with a full-text index that
/// is stored in the drive as an ordinary encrypted file.
fn local_search(
    server: &Server,
    owner: &Account,
    client: &Client,
    dir: &Path,
    mails: &[Mail],
    plain: &Plain,
    queries: &[String],
) -> Result<()> {
    let files = client.list()?;
    let (mut costs, mut found, mut want) = (Vec::new(), 0, 0);
    for word in queries {
        let start = Instant::now();
        let hits = files.keys().filter(|n| n.to_lowercase().contains(word));
        let hits: BTreeSet<_> = hits.collect();
        costs.push((start.elapsed().as_secs_f64() * 1000.0, 0.0));
        want += plain[word].len();
        let right = |i: &&usize| hits.contains(&mails[**i].name);
        found += plain[word].iter().filter(right).count();
    }
    report("names only", costs);
    println!(
        "names only finds {:.1}% of what full text finds",
        100.0 * found as f64 / want as f64
    );

    owner.create_space("index")?;
    let store = Client::new(owner, &owner.space("index")?)?;
    for size in [1_000, 10_000, 100_000] {
        let all;
        let mails = match size <= mails.len() {
            true => &mails[..size],
            false => {
                all = read_mail()?;
                &all[..size]
            }
        };
        let path = dir.join("index.bin");
        let mut stored = store.list()?;
        let mut sent = 0;
        // First without the last email, to see what adding one costs.
        for mails in [&mails[..size - 1], mails] {
            fs::write(&path, full_text_index(mails)?)?;
            let put = Change::Put {
                name: "index".into(),
                from: client::Source::File(path.clone()),
                keywords: BTreeSet::new(),
                index: client::Index::Device,
                keep_old: false,
            };
            sent = server.cost(|| store.apply(&mut stored, [Ok(put)]))?.2;
        }
        let exact = fs::metadata(&path)?.len();
        fs::remove_file(&path)?;
        let (index, ms, _, down) = server.cost(|| {
            store.download(&stored["index"], &path)?;
            let index: FullText = postcard::from_bytes(&fs::read(&path)?)?;
            Ok(index.into_iter().collect::<HashMap<_, _>>())
        })?;
        fs::remove_file(&path)?;
        println!(
            "full-text index of {size}: {:.2} MiB, {:.2} down, ready in {ms:.0} ms; \
             adding one email sends {:.2} again",
            mib(exact),
            mib(down),
            mib(sent)
        );
        let mut costs = Vec::new();
        for word in queries {
            let start = Instant::now();
            let mut at = 0;
            let hits = index.get(word).into_iter().flatten();
            let hits: Vec<_> = hits.map(|gap| (at, at += gap).0 + gap).collect();
            costs.push((start.elapsed().as_secs_f64() * 1000.0, 0.0));
            if size == files.len() {
                let same = hits
                    .iter()
                    .map(|i| *i as usize)
                    .eq(plain[word].iter().copied());
                ensure!(same, "wrong answer for {word}");
            }
        }
        report("full text", costs);
    }
    Ok(())
}

/// Gaps between positions, because small numbers take one byte.
type FullText = Vec<(String, Vec<u32>)>;

fn full_text_index(mails: &[Mail]) -> Result<Vec<u8>> {
    let mut index: BTreeMap<String, (u32, Vec<u32>)> = BTreeMap::new();
    for (i, mail) in (0..).zip(mails) {
        for word in mail.words() {
            let (last, gaps) = index.entry(word).or_default();
            gaps.push(i - *last);
            *last = i;
        }
    }
    let index: FullText = index.into_iter().map(|(w, (_, gaps))| (w, gaps)).collect();
    Ok(postcard::to_stdvec(&index)?)
}

fn storage(dir: &Path, mails: &[Mail]) -> Result<()> {
    let plain: usize = mails.iter().map(|m| m.raw.len()).sum();
    println!("plaintext {:.1} MiB", mib(plain as u64));
    let db = rusqlite::Connection::open(dir.join("drive.db"))?;
    let mut tables = db.prepare("SELECT name, sum(pgsize) FROM dbstat GROUP BY name")?;
    let rows = tables.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut blobs = 0;
    for entry in fs::read_dir(dir.join("blobs"))? {
        blobs += entry?.metadata()?.len();
    }
    print!("server: files {:.1} MiB", mib(blobs));
    for row in rows {
        let (name, bytes) = row?;
        if bytes > 100_000 {
            print!(", {name} {:.1}", mib(bytes as u64));
        }
    }
    println!();
    Ok(())
}

fn big_file() -> Result<()> {
    let dir = PathBuf::from(DATA).join("files");
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    let server = Server::start(&dir)?;
    let owner = account::register(&server.url, "owner", PASSWORD)?;
    let client = Client::new(&owner, &owner.space(MAIN)?)?;
    let (path, copy) = (dir.join("input"), dir.join("output"));
    let mut data = vec![0; 512 * 1024 * 1024];
    blake3::Hasher::new().finalize_xof().fill(&mut data);
    fs::write(&path, &data)?;
    let mut files = Files::default();
    for run in 1..=3 {
        let put = Change::Put {
            name: format!("run {run}"),
            from: client::Source::File(path.clone()),
            keywords: BTreeSet::new(),
            index: client::Index::Device,
            keep_old: false,
        };
        let (_, up, ..) = server.cost(|| client.apply(&mut files, [Ok(put)]))?;
        let file = &files[&format!("run {run}")];
        let (_, down, ..) = server.cost(|| client.download(file, &copy))?;
        ensure!(fs::read(&copy)? == data, "the copy differs");
        fs::remove_file(&copy)?;
        println!(
            "512 MiB: up {:.0} MiB/s, down {:.0} MiB/s",
            512_000.0 / up,
            512_000.0 / down
        );
    }
    let mut logins = Vec::new();
    for _ in 0..10 {
        logins.push(
            server
                .cost(|| account::login(&server.url, "owner", PASSWORD))?
                .1,
        );
    }
    let (p50, p95) = percentiles(logins);
    println!("login p50 {p50:.0} ms, p95 {p95:.0} ms");
    drop(server);
    Ok(fs::remove_dir_all(&dir)?)
}
