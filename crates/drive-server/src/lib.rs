//! Stores ciphertext. It never holds a key, a file name or plaintext.
//! It speaks plain HTTP on localhost only; put a TLS proxy in front to reach it from elsewhere.

mod accounts;
mod spaces;

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    accounts::Accounts,
    spaces::{Reader, Writer},
};
use axum::{
    Router,
    body::{Body, Bytes, HttpBody},
    extract::{DefaultBodyLimit, Path as UrlPath, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post, put},
};
use drive_core::{
    crypto::MAX_SEALED_CHUNK,
    manifest::{Commit, Id, StoredCounters, StoredManifest, StoredWords},
    mitra::{Address, Value},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// Enough for a full batch of changes, or the manifest of a file of about 600 GB.
const MAX_BODY: usize = 64 * 1024 * 1024;

/// How long an uploaded blob may wait for its commit before it counts as abandoned.
const ABANDONED: Duration = Duration::from_secs(7 * 24 * 3600);
/// Bumped when stored data changes in a way old code or old data can't handle.
const SCHEMA: i64 = 3;

#[derive(Default)]
pub struct Options {
    /// Let anyone who can reach the server create an account.
    pub allow_signup: bool,
    /// Keep a record of what arrives, as a curious server would. For the attack lab.
    pub curious: bool,
}

pub struct Store {
    // ponytail: one lock around one connection; use a pool if requests queue up.
    db: Mutex<Connection>,
    blobs: PathBuf,
    curious: bool,
    accounts: Accounts,
}

type Shared = State<Arc<Store>>;
type Reply<T> = Result<T, StatusCode>;

pub fn app(data: &Path, options: Options) -> anyhow::Result<Router> {
    let blobs = data.join("blobs");
    fs::create_dir_all(&blobs)?;
    let db = Connection::open(data.join("drive.db"))?;
    let schema: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let tables: i64 = db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    anyhow::ensure!(
        schema == SCHEMA || (schema == 0 && tables == 0),
        "{data:?} was written by another version of the server"
    );
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA cache_size = -65536; -- 64 MiB: index addresses are random, so reads hit all of it
         CREATE TABLE IF NOT EXISTS manifests (
             space INTEGER NOT NULL, file BLOB NOT NULL, name BLOB NOT NULL,
             version INTEGER NOT NULL, epoch INTEGER NOT NULL, manifest BLOB NOT NULL,
             PRIMARY KEY (space, file), UNIQUE (space, name)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS words (
             space INTEGER NOT NULL, file BLOB NOT NULL, words BLOB NOT NULL,
             PRIMARY KEY (space, file)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS blobs (
             id BLOB PRIMARY KEY, space INTEGER NOT NULL, created INTEGER NOT NULL,
             committed INTEGER NOT NULL DEFAULT 0
         ) STRICT;
         CREATE TABLE IF NOT EXISTS mitra_index (
             space INTEGER NOT NULL, address BLOB NOT NULL, value BLOB NOT NULL,
             PRIMARY KEY (space, address)
         ) STRICT, WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS counters (
             space INTEGER NOT NULL, epoch INTEGER NOT NULL, version INTEGER NOT NULL,
             sealed BLOB NOT NULL, PRIMARY KEY (space, epoch)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS naive_index (
             space INTEGER NOT NULL, token BLOB NOT NULL, file BLOB NOT NULL,
             PRIMARY KEY (space, token, file)
         ) STRICT, WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS seen_naive_searches (
             seq INTEGER PRIMARY KEY, token BLOB NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS seen_entries (
             seq INTEGER PRIMARY KEY, upload INTEGER NOT NULL, address BLOB NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS seen_lookups (
             seq INTEGER PRIMARY KEY, search INTEGER NOT NULL, address BLOB NOT NULL
         ) STRICT;",
    )?;
    spaces::create_tables(&db)?;
    let accounts = Accounts::load(&db, options.allow_signup)?;
    db.pragma_update(None, "user_version", SCHEMA)?;
    let store = Arc::new(Store {
        db: Mutex::new(db),
        blobs,
        curious: options.curious,
        accounts,
    });
    store.clean_up()?;
    let weak = Arc::downgrade(&store);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(24 * 3600));
            let Some(store) = weak.upgrade() else { break };
            if let Err(e) = store.clean_up() {
                eprintln!("clean-up failed: {e}");
            }
        }
    });
    let chunks = put(put_chunk).layer(DefaultBodyLimit::max(MAX_SEALED_CHUNK));
    Ok(Router::new()
        .route("/spaces/{space}/chunks/{id}", chunks.get(get_chunk))
        .route("/spaces/{space}/manifests", get(list))
        .route("/spaces/{space}/words", post(get_words))
        .route("/spaces/{space}/commit", post(commit))
        .route(
            "/spaces/{space}/counters/{epoch}",
            get(get_counters).post(claim_counters),
        )
        .route("/spaces/{space}/search", post(search))
        .route("/spaces/{space}/naive/{token}", get(naive_search))
        .merge(spaces::router())
        .merge(accounts::router())
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(read_to_the_end))
        .with_state(store))
}

/// How long a refused client may take to finish sending.
const REFUSED: Duration = Duration::from_secs(10);

/// If a request is refused before its body was read, read and forget the rest. Otherwise the
/// connection closes while the client is still sending, and it may never see the answer.
async fn read_to_the_end(request: Request, next: Next) -> Response {
    let (head, body) = request.into_parts();
    let body = SharedBody(Arc::new(Mutex::new(body)));
    let mut rest = body.clone();
    let response = next.run(Request::from_parts(head, Body::new(body))).await;
    let mut left = MAX_BODY;
    let finish = std::future::poll_fn(|cx| {
        while let Poll::Ready(frame) = Pin::new(&mut rest).poll_frame(cx) {
            let Some(Ok(frame)) = frame else {
                return Poll::Ready(());
            };
            let len = frame.data_ref().map_or(0, Bytes::len);
            match left.checked_sub(len) {
                Some(less) => left = less,
                None => return Poll::Ready(()),
            }
        }
        Poll::Pending
    });
    let _ = tokio::time::timeout(REFUSED, finish).await;
    response
}

#[derive(Clone)]
struct SharedBody(Arc<Mutex<Body>>);

impl HttpBody for SharedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0.lock().unwrap().is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.0.lock().unwrap().size_hint()
    }
}

async fn put_chunk(
    State(s): Shared,
    access: Writer,
    UrlPath((_, id)): UrlPath<(String, String)>,
    body: Bytes,
) -> Reply<()> {
    let id = parse_hex(&id)?;
    blocking(move || {
        let path = s.blob(&id);
        if path.exists() {
            return Err(StatusCode::CONFLICT);
        }
        // Write, flush, then rename: a crash never leaves half a chunk under its real name.
        let tmp = path.with_extension("tmp");
        let mut file = File::create(&tmp).map_err(internal)?;
        file.write_all(&body).map_err(internal)?;
        file.sync_all().map_err(internal)?;
        drop(file);
        fs::rename(&tmp, &path).map_err(internal)?;
        let db = s.db.lock().unwrap();
        db.prepare_cached("INSERT INTO blobs (id, space, created) VALUES (?1, ?2, ?3)")
            .and_then(|mut q| q.execute((id, access.space, now())))
            .map_err(internal)?;
        Ok(())
    })
    .await
}

async fn get_chunk(
    State(s): Shared,
    access: Reader,
    UrlPath((_, id)): UrlPath<(String, String)>,
) -> Reply<Vec<u8>> {
    let id = parse_hex(&id)?;
    blocking(move || {
        s.owns(access.space, &id)?;
        fs::read(s.blob(&id)).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            _ => internal(e),
        })
    })
    .await
}

async fn list(State(s): Shared, access: Reader) -> Reply<Vec<u8>> {
    blocking(move || {
        let rows = s.list(access.space).map_err(internal)?;
        postcard::to_stdvec(&rows).map_err(internal)
    })
    .await
}

async fn get_words(State(s): Shared, access: Reader, body: Bytes) -> Reply<Vec<u8>> {
    let files: Vec<Id> = parse(&body)?;
    // Sorted, so that asking for one file a million times can't fill the memory.
    if !files.is_sorted_by(|a, b| a < b) {
        return Err(StatusCode::BAD_REQUEST);
    }
    blocking(move || {
        let words = s.words(access.space, &files).map_err(internal)?;
        postcard::to_stdvec(&words).map_err(internal)
    })
    .await
}

async fn naive_search(
    State(s): Shared,
    access: Reader,
    UrlPath((_, token)): UrlPath<(String, String)>,
) -> Reply<Vec<u8>> {
    let token = parse_hex(&token)?;
    blocking(move || {
        let files = s.naive_search(access.space, &token).map_err(internal)?;
        postcard::to_stdvec(&files).map_err(internal)
    })
    .await
}

async fn search(State(s): Shared, access: Reader, body: Bytes) -> Reply<Vec<u8>> {
    let wanted: Vec<Address> = parse(&body)?;
    blocking(move || {
        let values = s.search(access.space, &wanted).map_err(internal)?;
        postcard::to_stdvec(&values).map_err(internal)
    })
    .await
}

#[derive(serde::Deserialize)]
struct Known {
    /// The version the client already has.
    #[serde(default)]
    known: i64,
}

async fn get_counters(
    State(s): Shared,
    access: Reader,
    UrlPath((_, epoch)): UrlPath<(String, i64)>,
    Query(Known { known }): Query<Known>,
) -> Reply<Vec<u8>> {
    blocking(move || {
        let counters = s.counters(access.space, epoch, known).map_err(internal)?;
        postcard::to_stdvec(&counters).map_err(internal)
    })
    .await
}

async fn claim_counters(
    State(s): Shared,
    access: Writer,
    UrlPath((_, epoch)): UrlPath<(String, i64)>,
    body: Bytes,
) -> Reply<()> {
    let new: StoredCounters = parse(&body)?;
    blocking(move || s.claim_counters(access.space, epoch, &new)).await
}

async fn commit(State(s): Shared, access: Writer, body: Bytes) -> Reply<()> {
    let c: Commit = parse(&body)?;
    blocking(move || {
        for id in s.commit(access.space, &c)? {
            // The change is already saved. If this fails, `clean_up` retries it later.
            let _ = fs::remove_file(s.blob(&id));
        }
        Ok(())
    })
    .await
}

impl Store {
    fn blob(&self, id: &Id) -> PathBuf {
        self.blobs.join(hex::encode(id))
    }

    fn owns(&self, space: i64, blob: &Id) -> Reply<()> {
        let db = self.db.lock().unwrap();
        let found = db
            .prepare_cached("SELECT 1 FROM blobs WHERE id = ?1 AND space = ?2")
            .and_then(|mut q| q.exists((blob, space)))
            .map_err(internal)?;
        if found {
            Ok(())
        } else {
            Err(StatusCode::NOT_FOUND)
        }
    }

    /// Forget uploads that were never committed, then delete old files nothing refers to.
    fn clean_up(&self) -> anyhow::Result<()> {
        let mut old = Vec::new();
        for entry in fs::read_dir(&self.blobs)? {
            let entry = entry?;
            let age = entry.metadata()?.modified()?.elapsed().unwrap_or_default();
            if age > ABANDONED {
                old.push(entry);
            }
        }
        let known: HashSet<String> = {
            let db = self.db.lock().unwrap();
            let before = now() - ABANDONED.as_secs() as i64;
            db.execute(
                "DELETE FROM blobs WHERE committed = 0 AND created < ?1",
                [before],
            )?;
            let mut query = db.prepare("SELECT lower(hex(id)) FROM blobs")?;
            let ids = query.query_map([], |r| r.get(0))?;
            ids.collect::<rusqlite::Result<_>>()?
        };
        for entry in old {
            if !known.contains(&*entry.file_name().to_string_lossy()) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn list(&self, space: i64) -> rusqlite::Result<Vec<StoredManifest>> {
        let db = self.db.lock().unwrap();
        let mut query = db.prepare_cached(
            "SELECT file, version, epoch, manifest FROM manifests WHERE space = ?1",
        )?;
        let rows = query.query_map([space], |r| {
            Ok(StoredManifest {
                file: r.get(0)?,
                version: r.get::<_, i64>(1)? as u64,
                epoch: r.get::<_, i64>(2)? as u64,
                manifest: r.get(3)?,
            })
        })?;
        rows.collect()
    }

    /// One answer per file, in order. None if there is no such file.
    fn words(&self, space: i64, files: &[Id]) -> rusqlite::Result<Vec<Option<StoredWords>>> {
        let db = self.db.lock().unwrap();
        let mut query = db.prepare_cached(
            "SELECT version, epoch, words FROM manifests JOIN words USING (space, file)
             WHERE space = ?1 AND file = ?2",
        )?;
        let mut words = |file| {
            query
                .query_row((space, file), |r| {
                    Ok(StoredWords {
                        version: r.get::<_, i64>(0)? as u64,
                        epoch: r.get::<_, i64>(1)? as u64,
                        words: r.get(2)?,
                    })
                })
                .optional()
        };
        files.iter().map(&mut words).collect()
    }

    fn naive_search(&self, space: i64, token: &[u8; 32]) -> rusqlite::Result<Vec<Id>> {
        let db = self.db.lock().unwrap();
        if self.curious {
            db.execute(
                "INSERT INTO seen_naive_searches (token) VALUES (?1)",
                [token],
            )?;
        }
        db.prepare_cached("SELECT file FROM naive_index WHERE space = ?1 AND token = ?2")?
            .query_map((space, token), |r| r.get(0))?
            .collect()
    }

    /// One answer per address, in order. None if nothing is stored there.
    fn search(&self, space: i64, wanted: &[Address]) -> rusqlite::Result<Vec<Option<Value>>> {
        let mut db = self.db.lock().unwrap();
        if self.curious {
            let tx = db.transaction()?;
            let last = "SELECT coalesce(max(search), 0) FROM seen_lookups";
            let last: i64 = tx.query_row(last, [], |r| r.get(0))?;
            for address in wanted {
                tx.prepare_cached("INSERT INTO seen_lookups (search, address) VALUES (?1, ?2)")?
                    .execute((last + 1, address))?;
            }
            tx.commit()?;
        }
        let mut query =
            db.prepare_cached("SELECT value FROM mitra_index WHERE space = ?1 AND address = ?2")?;
        let answers = wanted.iter();
        answers
            .map(|a| query.query_row((space, a), |r| r.get(0)).optional())
            .collect()
    }

    fn counters(&self, space: i64, epoch: i64, known: i64) -> rusqlite::Result<StoredCounters> {
        let db = self.db.lock().unwrap();
        let row = db.query_row(
            "SELECT version, CASE version WHEN ?3 THEN x'' ELSE sealed END FROM counters
             WHERE space = ?1 AND epoch = ?2",
            (space, epoch, known),
            |r| {
                Ok(StoredCounters {
                    version: r.get::<_, i64>(0)? as u64,
                    sealed: r.get(1)?,
                })
            },
        );
        Ok(row.optional()?.unwrap_or_default())
    }

    /// Refused unless `new` directly follows the stored version, in the current epoch.
    fn claim_counters(&self, space: i64, epoch: i64, new: &StoredCounters) -> Reply<()> {
        let db = self.db.lock().unwrap();
        if current_epoch(&db, space).map_err(internal)? != epoch {
            return Err(StatusCode::PRECONDITION_FAILED);
        }
        let changed = db.execute(
            "INSERT INTO counters (space, epoch, version, sealed) SELECT ?3, ?4, ?1, ?2
             WHERE ?1 = 1 + coalesce(
                 (SELECT version FROM counters WHERE space = ?3 AND epoch = ?4), 0)
             ON CONFLICT DO UPDATE SET version = excluded.version, sealed = excluded.sealed",
            (new.version as i64, &new.sealed, space, epoch),
        );
        match changed.map_err(internal)? {
            1 => Ok(()),
            _ => Err(StatusCode::CONFLICT),
        }
    }

    /// All or nothing. Returns the blobs whose files can now be deleted.
    fn commit(&self, space: i64, c: &Commit) -> Reply<Vec<Id>> {
        let result = self.try_commit(space, c).map_err(internal)?;
        result.map_err(|refused| match refused {
            Refused::Conflict => StatusCode::CONFLICT,
            Refused::BlobGone => StatusCode::GONE,
            Refused::OldEpoch => StatusCode::PRECONDITION_FAILED,
        })
    }

    fn try_commit(&self, space: i64, c: &Commit) -> rusqlite::Result<Result<Vec<Id>, Refused>> {
        let mut db = self.db.lock().unwrap();
        if self.curious {
            // Before any check: a curious server also learns from uploads it rejects.
            let tx = db.transaction()?;
            let last = "SELECT coalesce(max(upload), 0) FROM seen_entries";
            let last: i64 = tx.query_row(last, [], |r| r.get(0))?;
            for (address, _) in &c.entries {
                tx.prepare_cached("INSERT INTO seen_entries (upload, address) VALUES (?1, ?2)")?
                    .execute((last + 1, address))?;
            }
            tx.commit()?;
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let epoch = current_epoch(&tx, space)?;
        if c.epoch != epoch as u64 {
            return Ok(Err(Refused::OldEpoch));
        }
        for change in &c.files {
            let current = tx
                .prepare_cached("SELECT version FROM manifests WHERE space = ?1 AND file = ?2")?
                .query_row((space, change.file), |r| r.get::<_, i64>(0))
                .optional()?
                .unwrap_or(0);
            if current as u64 != change.expected_version {
                return Ok(Err(Refused::Conflict));
            }
            let changed = match &change.new {
                // Does nothing if another device has just created a file with this name.
                Some((manifest, _)) if current == 0 => tx
                    .prepare_cached(
                        "INSERT INTO manifests (space, file, name, version, epoch, manifest)
                         VALUES (?1, ?2, ?3, 1, ?4, ?5) ON CONFLICT DO NOTHING",
                    )?
                    .execute((space, change.file, change.name, epoch, manifest))?,
                Some((manifest, _)) => tx
                    .prepare_cached(
                        "UPDATE manifests SET version = version + 1, epoch = ?3, manifest = ?4
                         WHERE space = ?1 AND file = ?2",
                    )?
                    .execute((space, change.file, epoch, manifest))?,
                None => tx
                    .prepare_cached("DELETE FROM manifests WHERE space = ?1 AND file = ?2")?
                    .execute((space, change.file))?,
            };
            if changed != 1 {
                return Ok(Err(Refused::Conflict));
            }
            match &change.new {
                Some((_, words)) => tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO words (space, file, words) VALUES (?1, ?2, ?3)",
                    )?
                    .execute((space, change.file, words))?,
                None => tx
                    .prepare_cached("DELETE FROM words WHERE space = ?1 AND file = ?2")?
                    .execute((space, change.file))?,
            };
        }
        for blob in &c.add {
            let changed = tx
                .prepare_cached("UPDATE blobs SET committed = 1 WHERE id = ?1 AND space = ?2")?
                .execute((blob, space))?;
            if changed != 1 {
                return Ok(Err(Refused::BlobGone));
            }
        }
        let mut deleted = Vec::new();
        for blob in &c.delete {
            let changed = tx
                .prepare_cached("DELETE FROM blobs WHERE id = ?1 AND space = ?2")?
                .execute((blob, space))?;
            if changed == 1 {
                deleted.push(*blob);
            }
        }
        for (address, value) in &c.entries {
            // The primary key refuses a second entry at the same address.
            tx.prepare_cached(
                "INSERT INTO mitra_index (space, address, value) VALUES (?1, ?2, ?3)",
            )?
            .execute((space, address, value))?;
        }
        for (token, file) in &c.naive_add {
            tx.prepare_cached("INSERT INTO naive_index (space, token, file) VALUES (?1, ?2, ?3)")?
                .execute((space, token, file))?;
        }
        for (token, file) in &c.naive_remove {
            tx.prepare_cached(
                "DELETE FROM naive_index WHERE space = ?1 AND token = ?2 AND file = ?3",
            )?
            .execute((space, token, file))?;
        }
        tx.commit()?;
        Ok(Ok(deleted))
    }
}

/// Only a writer reaches this, so the space exists.
fn current_epoch(db: &Connection, space: i64) -> rusqlite::Result<i64> {
    db.prepare_cached("SELECT epoch FROM spaces WHERE id = ?1")?
        .query_row([space], |r| r.get(0))
}

enum Refused {
    /// The client has not noticed that someone was revoked.
    OldEpoch,
    /// A file is no longer at the version the client replaced, or its name is taken.
    Conflict,
    /// An uploaded blob was cleaned up before this commit, or belongs to someone else.
    BlobGone,
}

/// Seconds since 1970.
fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.expect("the clock is set before 1970").as_secs() as i64
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Reply<T> {
    postcard::from_bytes(body).map_err(|_| StatusCode::BAD_REQUEST)
}

/// Only hex of the exact length is accepted, so an ID can never point outside the blob folder.
fn parse_hex<const N: usize>(s: &str) -> Reply<[u8; N]> {
    let mut id = [0; N];
    hex::decode_to_slice(s, &mut id).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(id)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Reply<T> + Send + 'static) -> Reply<T> {
    tokio::task::spawn_blocking(f).await.map_err(internal)?
}

fn internal(e: impl std::fmt::Display) -> StatusCode {
    eprintln!("error: {e}");
    StatusCode::INTERNAL_SERVER_ERROR
}
