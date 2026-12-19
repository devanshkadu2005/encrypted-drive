//! Stores ciphertext. It never holds a key, a file name or plaintext.
//! There is no login before M4, so it must only listen on localhost.

use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as UrlPath, State},
    http::StatusCode,
    routing::{get, post, put},
};
use drive_core::{
    crypto::MAX_SEALED_CHUNK,
    manifest::{Commit, Id, StoredCounters, StoredManifest},
    mitra::{Address, Value},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// Enough for a full batch of changes, or the manifest of a file of about 600 GB.
const MAX_BODY: usize = 64 * 1024 * 1024;

struct Store {
    // ponytail: one lock around one connection; use a pool if requests queue up.
    db: Mutex<Connection>,
    blobs: PathBuf,
    /// Keep a record of what arrives, as a curious server would. For the attack lab.
    curious: bool,
}

type Shared = State<Arc<Store>>;
type Reply<T> = Result<T, StatusCode>;

pub fn app(data: &Path, curious: bool) -> anyhow::Result<Router> {
    let blobs = data.join("blobs");
    fs::create_dir_all(&blobs)?;
    let db = Connection::open(data.join("drive.db"))?;
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS manifests (
             file BLOB PRIMARY KEY, version INTEGER NOT NULL, manifest BLOB NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS mitra_index (
             address BLOB PRIMARY KEY, value BLOB NOT NULL
         ) STRICT, WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS counters (
             id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, sealed BLOB NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS naive_index (
             token BLOB NOT NULL, file BLOB NOT NULL, PRIMARY KEY (token, file)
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
    let store = Arc::new(Store {
        db: Mutex::new(db),
        blobs,
        curious,
    });
    let chunks = put(put_chunk).layer(DefaultBodyLimit::max(MAX_SEALED_CHUNK));
    Ok(Router::new()
        .route("/chunks/{id}", chunks.get(get_chunk))
        .route("/manifests", get(list))
        .route("/commit", post(commit))
        .route("/counters", get(get_counters).post(claim_counters))
        .route("/search", post(search))
        .route("/naive/{token}", get(naive_search))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(store))
}

async fn put_chunk(State(s): Shared, UrlPath(id): UrlPath<String>, body: Bytes) -> Reply<()> {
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
        fs::rename(&tmp, &path).map_err(internal)
    })
    .await
}

async fn get_chunk(State(s): Shared, UrlPath(id): UrlPath<String>) -> Reply<Vec<u8>> {
    let id = parse_hex(&id)?;
    blocking(move || {
        fs::read(s.blob(&id)).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            _ => internal(e),
        })
    })
    .await
}

async fn list(State(s): Shared) -> Reply<Vec<u8>> {
    blocking(move || {
        let rows = s.list().map_err(internal)?;
        postcard::to_stdvec(&rows).map_err(internal)
    })
    .await
}

async fn naive_search(State(s): Shared, UrlPath(token): UrlPath<String>) -> Reply<Vec<u8>> {
    let token = parse_hex(&token)?;
    blocking(move || {
        let files = s.naive_search(&token).map_err(internal)?;
        postcard::to_stdvec(&files).map_err(internal)
    })
    .await
}

async fn search(State(s): Shared, body: Bytes) -> Reply<Vec<u8>> {
    let wanted: Vec<Address> = parse(&body)?;
    blocking(move || {
        let values = s.search(&wanted).map_err(internal)?;
        postcard::to_stdvec(&values).map_err(internal)
    })
    .await
}

async fn get_counters(State(s): Shared) -> Reply<Vec<u8>> {
    blocking(move || {
        let counters = s.counters().map_err(internal)?;
        postcard::to_stdvec(&counters).map_err(internal)
    })
    .await
}

async fn claim_counters(State(s): Shared, body: Bytes) -> Reply<()> {
    let new: StoredCounters = parse(&body)?;
    blocking(move || match s.claim_counters(&new).map_err(internal)? {
        true => Ok(()),
        false => Err(StatusCode::CONFLICT),
    })
    .await
}

async fn commit(State(s): Shared, body: Bytes) -> Reply<()> {
    let c: Commit = parse(&body)?;
    blocking(move || {
        if !s.commit(&c).map_err(internal)? {
            return Err(StatusCode::CONFLICT);
        }
        for id in &c.delete {
            // The change is already saved. A failed delete only wastes space.
            let _ = fs::remove_file(s.blob(id));
        }
        Ok(())
    })
    .await
}

impl Store {
    fn blob(&self, id: &Id) -> PathBuf {
        self.blobs.join(hex::encode(id))
    }

    fn list(&self) -> rusqlite::Result<Vec<StoredManifest>> {
        let db = self.db.lock().unwrap();
        let mut query = db.prepare_cached("SELECT file, version, manifest FROM manifests")?;
        let rows = query.query_map([], |r| {
            Ok(StoredManifest {
                file: r.get(0)?,
                version: r.get::<_, i64>(1)? as u64,
                manifest: r.get(2)?,
            })
        })?;
        rows.collect()
    }

    fn naive_search(&self, token: &[u8; 32]) -> rusqlite::Result<Vec<Id>> {
        let db = self.db.lock().unwrap();
        if self.curious {
            db.execute(
                "INSERT INTO seen_naive_searches (token) VALUES (?1)",
                [token],
            )?;
        }
        db.prepare_cached("SELECT file FROM naive_index WHERE token = ?1")?
            .query_map([token], |r| r.get(0))?
            .collect()
    }

    /// One answer per address, in order. None if nothing is stored there.
    fn search(&self, wanted: &[Address]) -> rusqlite::Result<Vec<Option<Value>>> {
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
        let mut query = db.prepare_cached("SELECT value FROM mitra_index WHERE address = ?1")?;
        let answers = wanted.iter();
        answers
            .map(|a| query.query_row([a], |r| r.get(0)).optional())
            .collect()
    }

    fn counters(&self) -> rusqlite::Result<StoredCounters> {
        let db = self.db.lock().unwrap();
        let row = db.query_row("SELECT version, sealed FROM counters", [], |r| {
            Ok(StoredCounters {
                version: r.get::<_, i64>(0)? as u64,
                sealed: r.get(1)?,
            })
        });
        Ok(row.optional()?.unwrap_or_default())
    }

    /// Returns false unless `new` directly follows the stored version.
    fn claim_counters(&self, new: &StoredCounters) -> rusqlite::Result<bool> {
        let changed = self.db.lock().unwrap().execute(
            "INSERT INTO counters (id, version, sealed) SELECT 1, ?1, ?2
             WHERE ?1 = 1 + coalesce((SELECT version FROM counters), 0)
             ON CONFLICT (id) DO UPDATE SET version = excluded.version, sealed = excluded.sealed",
            (new.version as i64, &new.sealed),
        )?;
        Ok(changed == 1)
    }

    /// All or nothing. Returns false if a file is no longer at the version the client replaced.
    fn commit(&self, c: &Commit) -> rusqlite::Result<bool> {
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
        for change in &c.files {
            let current = tx
                .prepare_cached("SELECT version FROM manifests WHERE file = ?1")?
                .query_row([change.file], |r| r.get::<_, i64>(0))
                .optional()?
                .unwrap_or(0);
            if current as u64 != change.expected_version {
                return Ok(false);
            }
            match &change.manifest {
                Some(manifest) => tx
                    .prepare_cached(
                        "INSERT OR REPLACE INTO manifests (file, version, manifest)
                         VALUES (?1, ?2, ?3)",
                    )?
                    .execute((change.file, current + 1, manifest))?,
                None => tx.execute("DELETE FROM manifests WHERE file = ?1", [change.file])?,
            };
        }
        for (address, value) in &c.entries {
            // The primary key refuses a second entry at the same address.
            tx.prepare_cached("INSERT INTO mitra_index (address, value) VALUES (?1, ?2)")?
                .execute((address, value))?;
        }
        for (token, file) in &c.naive_add {
            tx.prepare_cached("INSERT INTO naive_index (token, file) VALUES (?1, ?2)")?
                .execute((token, file))?;
        }
        for (token, file) in &c.naive_remove {
            tx.prepare_cached("DELETE FROM naive_index WHERE token = ?1 AND file = ?2")?
                .execute((token, file))?;
        }
        tx.commit()?;
        Ok(true)
    }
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
