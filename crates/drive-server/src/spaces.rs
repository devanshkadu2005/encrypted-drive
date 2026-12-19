//! Spaces and who may use them. Every data route goes through [`Reader`] or [`Writer`].

use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{FromRequestParts, RawPathParams, State},
    http::{StatusCode, request::Parts},
    routing::{get, post},
};
use drive_core::{
    manifest::Id,
    space::{SpaceUpdate, StoredSpace},
};
use rusqlite::{Connection, OptionalExtension, Transaction};

use crate::{Reply, Shared, Store, accounts::Session, blocking, internal, parse, parse_hex};

pub fn router() -> Router<Arc<Store>> {
    Router::new()
        .route("/spaces", get(list).post(update))
        .route("/users/key", post(user_key))
}

pub fn create_tables(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS spaces (
             id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
             owner INTEGER NOT NULL, version INTEGER NOT NULL, epoch INTEGER NOT NULL,
             name BLOB NOT NULL, own BLOB NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS members (
             space INTEGER NOT NULL, user INTEGER NOT NULL, wrapped BLOB NOT NULL,
             PRIMARY KEY (space, user)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS links (
             space INTEGER NOT NULL, epoch INTEGER NOT NULL, link BLOB NOT NULL,
             PRIMARY KEY (space, epoch)
         ) STRICT;",
    )
}

/// Proof that the logged-in user may read the space in the address: its owner or a member.
pub struct Reader {
    pub space: i64,
}

/// Proof that they own it.
pub struct Writer {
    pub space: i64,
}

impl FromRequestParts<Arc<Store>> for Reader {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<Store>) -> Reply<Self> {
        Ok(Self {
            space: access(parts, s).await?.0,
        })
    }
}

impl FromRequestParts<Arc<Store>> for Writer {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<Store>) -> Reply<Self> {
        match access(parts, s).await? {
            (space, true) => Ok(Self { space }),
            _ => Err(StatusCode::FORBIDDEN),
        }
    }
}

/// The space's internal ID, and whether the user owns it. Strangers can't tell a space they
/// have no access to from one that doesn't exist.
async fn access(parts: &mut Parts, s: &Arc<Store>) -> Reply<(i64, bool)> {
    let session = Session::from_request_parts(parts, s).await?;
    let params = RawPathParams::from_request_parts(parts, s)
        .await
        .map_err(internal)?;
    let (_, id) = params
        .iter()
        .find(|(name, _)| *name == "space")
        .ok_or_else(|| internal("route without a space"))?;
    let id: Id = parse_hex(id)?;
    let s = s.clone();
    blocking(move || {
        let db = s.db.lock().unwrap();
        db.prepare_cached(
            "SELECT id, owner = ?2 FROM spaces WHERE public_id = ?1 AND (owner = ?2
             OR EXISTS (SELECT 1 FROM members WHERE space = spaces.id AND user = ?2))",
        )
        .and_then(|mut q| {
            q.query_row((id, session.user), |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()
        })
        .map_err(internal)?
        .ok_or(StatusCode::NOT_FOUND)
    })
    .await
}

async fn list(State(s): Shared, session: Session) -> Reply<Vec<u8>> {
    blocking(move || {
        let spaces = s.spaces(session.user).map_err(internal)?;
        postcard::to_stdvec(&spaces).map_err(internal)
    })
    .await
}

async fn update(State(s): Shared, session: Session, body: Bytes) -> Reply<()> {
    let new: SpaceUpdate = parse(&body)?;
    blocking(move || {
        let mut db = s.db.lock().unwrap();
        // Dropping the transaction without a commit undoes it.
        let tx = db.transaction().map_err(internal)?;
        apply(&tx, session.user, &new).map_err(internal)??;
        tx.commit().map_err(internal)
    })
    .await
}

/// Takes the name in the body, because addresses end up in the logs of proxies.
async fn user_key(State(s): Shared, _session: Session, body: Bytes) -> Reply<Vec<u8>> {
    let user: String = parse(&body)?;
    blocking(move || {
        let db = s.db.lock().unwrap();
        let sql = "SELECT public FROM users WHERE name = ?1";
        let key = db.query_row(sql, [user], |r| r.get::<_, String>(0));
        let key = key.optional().map_err(internal)?;
        postcard::to_stdvec(&key.ok_or(StatusCode::NOT_FOUND)?).map_err(internal)
    })
    .await
}

fn apply(tx: &Transaction, user: i64, new: &SpaceUpdate) -> rusqlite::Result<Reply<()>> {
    let (version, epoch) = (new.version as i64, new.epoch as i64);
    let space = if version == 1 {
        if epoch != 1 || new.link.is_some() {
            return Ok(Err(StatusCode::BAD_REQUEST));
        }
        let added = tx.execute(
            "INSERT INTO spaces (public_id, owner, version, epoch, name, own)
             VALUES (?1, ?2, 1, 1, ?3, ?4) ON CONFLICT DO NOTHING",
            (new.id, user, &new.name, &new.own),
        )?;
        if added != 1 {
            return Ok(Err(StatusCode::CONFLICT));
        }
        tx.last_insert_rowid()
    } else {
        let found = tx
            .query_row(
                "SELECT id, version, epoch FROM spaces WHERE public_id = ?1 AND owner = ?2",
                (new.id, user),
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((space, old_version, old_epoch)) = found else {
            return Ok(Err(StatusCode::NOT_FOUND));
        };
        if version - 1 != old_version {
            return Ok(Err(StatusCode::CONFLICT));
        }
        if epoch - old_epoch != new.link.is_some() as i64 {
            return Ok(Err(StatusCode::BAD_REQUEST));
        }
        tx.execute(
            "UPDATE spaces SET version = ?2, epoch = ?3, name = ?4, own = ?5 WHERE id = ?1",
            (space, version, epoch, &new.name, &new.own),
        )?;
        if let Some(link) = &new.link {
            tx.execute(
                "INSERT INTO links VALUES (?1, ?2, ?3)",
                (space, epoch, link),
            )?;
        }
        tx.execute("DELETE FROM members WHERE space = ?1", [space])?;
        space
    };
    for (name, wrapped) in &new.members {
        let added = tx.execute(
            "INSERT INTO members SELECT ?1, id, ?3 FROM users WHERE name = ?2 AND id != ?4
             ON CONFLICT DO NOTHING",
            (space, name, wrapped, user),
        )?;
        if added != 1 {
            return Ok(Err(StatusCode::BAD_REQUEST));
        }
    }
    Ok(Ok(()))
}

impl Store {
    fn spaces(&self, user: i64) -> rusqlite::Result<Vec<StoredSpace>> {
        let db = self.db.lock().unwrap();
        // The owner gets `own`, a member only their wrapped key.
        let mut query = db.prepare_cached(
            "SELECT s.id, s.public_id, u.name, s.version, s.epoch, s.name,
                    CASE WHEN s.owner = ?1 THEN s.own ELSE m.wrapped END
             FROM spaces s JOIN users u ON u.id = s.owner
             LEFT JOIN members m ON m.space = s.id AND m.user = ?1
             WHERE s.owner = ?1 OR m.user = ?1",
        )?;
        let mut links =
            db.prepare_cached("SELECT link FROM links WHERE space = ?1 ORDER BY epoch")?;
        let rows = query.query_map([user], |r| {
            let links = links.query_map([r.get::<_, i64>(0)?], |r| r.get(0))?;
            Ok(StoredSpace {
                id: r.get(1)?,
                owner: r.get(2)?,
                version: r.get::<_, i64>(3)? as u64,
                epoch: r.get::<_, i64>(4)? as u64,
                name: r.get(5)?,
                key: r.get(6)?,
                links: links.collect::<rusqlite::Result<_>>()?,
            })
        })?;
        rows.collect()
    }
}
