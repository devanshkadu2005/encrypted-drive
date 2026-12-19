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
    manifest::{Commit, Id, StoredManifest},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// Enough for the manifest of a file of about 600 GB.
const MAX_COMMIT: usize = 64 * 1024 * 1024;

struct Store {
    // ponytail: one lock around one connection; use a pool if requests queue up.
    db: Mutex<Connection>,
    blobs: PathBuf,
}

type Shared = State<Arc<Store>>;
type Reply<T> = Result<T, StatusCode>;

pub fn app(data: &Path) -> anyhow::Result<Router> {
    let blobs = data.join("blobs");
    fs::create_dir_all(&blobs)?;
    let db = Connection::open(data.join("drive.db"))?;
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS manifests (
             file BLOB PRIMARY KEY, version INTEGER NOT NULL, manifest BLOB NOT NULL
         ) STRICT;",
    )?;
    let store = Arc::new(Store {
        db: Mutex::new(db),
        blobs,
    });
    let chunks = put(put_chunk).layer(DefaultBodyLimit::max(MAX_SEALED_CHUNK));
    let commits = post(commit).layer(DefaultBodyLimit::max(MAX_COMMIT));
    Ok(Router::new()
        .route("/chunks/{id}", chunks.get(get_chunk))
        .route("/manifests", get(list))
        .route("/manifests/{file}", commits)
        .with_state(store))
}

async fn put_chunk(State(s): Shared, UrlPath(id): UrlPath<String>, body: Bytes) -> Reply<()> {
    let id = parse_id(&id)?;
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
    let id = parse_id(&id)?;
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

async fn commit(State(s): Shared, UrlPath(file): UrlPath<String>, body: Bytes) -> Reply<()> {
    let file = parse_id(&file)?;
    let c: Commit = postcard::from_bytes(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    blocking(move || {
        if !s.commit(&file, &c).map_err(internal)? {
            return Err(StatusCode::CONFLICT);
        }
        for id in &c.delete {
            // The new version is already saved. A failed delete only wastes space.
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

    /// Returns false if the file is no longer at the version the client replaced.
    fn commit(&self, file: &Id, c: &Commit) -> rusqlite::Result<bool> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                "SELECT version FROM manifests WHERE file = ?1",
                [file],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        if current as u64 != c.expected_version {
            return Ok(false);
        }
        tx.execute(
            "INSERT OR REPLACE INTO manifests (file, version, manifest) VALUES (?1, ?2, ?3)",
            (file, current + 1, &c.manifest),
        )?;
        tx.commit()?;
        Ok(true)
    }
}

/// Only 32 hex digits are accepted, so an ID can never point outside the blob folder.
fn parse_id(s: &str) -> Reply<Id> {
    let mut id = [0; 16];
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
