//! Registration, login and sessions. The server never receives a password.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
    routing::post,
};
use drive_core::{
    account::{
        Answer, Finish, Hello, Recover, Recovered, Recovery, Registration, Suite,
        server_parameters, session_token, valid_user,
    },
    crypto::{Key, random},
    manifest::Id,
};
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerRegistration, ServerSetup,
};
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension};

use crate::{Reply, Shared, Store, blocking, internal, now, parse};

const SESSION_SECONDS: i64 = 30 * 24 * 3600;
/// Changing the password or the recovery code needs a login this recent.
const FRESH_SECONDS: i64 = 5 * 60;
/// Login attempts per user name in one window. A successful login resets the count.
const MAX_ATTEMPTS: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Bounds the memory that strangers can use up.
const MAX_TRACKED: usize = 10_000;
const MAX_BODY: usize = 16 * 1024;

pub struct Accounts {
    setup: ServerSetup<Suite>,
    allow_signup: bool,
    logins: Mutex<Logins>,
}

// ponytail: in memory, so a restart forgets failed attempts. Store them if that matters.
#[derive(Default)]
struct Logins {
    pending: HashMap<Id, Pending>,
    attempts: HashMap<String, (u32, Instant)>,
}

struct Pending {
    state: ServerLogin<Suite>,
    name: String,
    credential: Vec<u8>,
    started: Instant,
}

pub fn router() -> Router<Arc<Store>> {
    Router::new()
        .route("/register/start", post(register_start))
        .route("/register/finish", post(register_finish))
        .route("/login/start", post(login_start))
        .route("/login/finish", post(login_finish))
        .route("/password/start", post(password_start))
        .route("/password/finish", post(password_finish))
        .route("/recovery/new", post(recovery_new))
        .route("/recovery/use", post(recovery_use))
        .route("/logout", post(logout))
        .layer(DefaultBodyLimit::max(MAX_BODY))
}

/// A valid login. Handlers of data in a space take a `Reader` or `Writer`, which need one.
pub struct Session {
    pub user: i64,
    created: i64,
    hash: [u8; 32],
}

impl FromRequestParts<Arc<Store>> for Session {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<Store>) -> Reply<Self> {
        let header = parts.headers.get(AUTHORIZATION);
        let token = header
            .and_then(|h| h.to_str().ok()?.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let token: Key = crate::parse_hex(token).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let s = s.clone();
        blocking(move || {
            let hash = token_hash(&token);
            let db = s.db.lock().unwrap();
            db.prepare_cached("SELECT user, created FROM sessions WHERE hash = ?1 AND created > ?2")
                .map_err(internal)?
                .query_row((hash, now() - SESSION_SECONDS), |r| {
                    Ok(Session {
                        user: r.get(0)?,
                        created: r.get(1)?,
                        hash,
                    })
                })
                .optional()
                .map_err(internal)?
                .ok_or(StatusCode::UNAUTHORIZED)
        })
        .await
    }
}

/// Only a hash is stored, so a copy of the database can't be used to log in.
fn token_hash(token: &Key) -> [u8; 32] {
    *blake3::hash(token).as_bytes()
}

impl Accounts {
    pub fn load(db: &Connection, allow_signup: bool) -> anyhow::Result<Self> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS server (
                 id INTEGER PRIMARY KEY CHECK (id = 1), opaque_setup BLOB NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS users (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
                 credential BLOB NOT NULL UNIQUE, record BLOB NOT NULL, keystore BLOB NOT NULL,
                 public TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS sessions (
                 hash BLOB PRIMARY KEY, user INTEGER NOT NULL, created INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS recovery (
                 user INTEGER PRIMARY KEY, proof BLOB NOT NULL, keystore BLOB NOT NULL
             ) STRICT;",
        )?;
        let fresh = ServerSetup::<Suite>::new(&mut OsRng).serialize().to_vec();
        db.execute("INSERT OR IGNORE INTO server VALUES (1, ?1)", [fresh])?;
        let setup: Vec<u8> = db.query_row("SELECT opaque_setup FROM server", [], |r| r.get(0))?;
        let setup = ServerSetup::deserialize(&setup)
            .map_err(|e| anyhow::anyhow!("corrupt login keys: {e:?}"))?;
        Ok(Self {
            setup,
            allow_signup,
            logins: Mutex::default(),
        })
    }

    /// Answers for a new random credential, never for an existing one. Otherwise anyone could
    /// test password guesses here and go around the limit on logins.
    fn begin_registration(&self, message: &[u8]) -> Reply<Vec<u8>> {
        let id: Id = random();
        let request = RegistrationRequest::deserialize(message).map_err(bad)?;
        let start = ServerRegistration::start(&self.setup, request, &id).map_err(bad)?;
        encode(&Answer {
            id,
            message: start.message.serialize().to_vec(),
        })
    }

    /// Count the attempt up front: the client already learns from the first answer whether
    /// its password was right, so a limit on finished logins would stop nobody.
    fn count_attempt(&self, user: &str) -> Reply<()> {
        let mut logins = self.logins.lock().unwrap();
        logins
            .attempts
            .retain(|_, (_, since)| since.elapsed() < WINDOW);
        logins
            .pending
            .retain(|_, p| p.started.elapsed() < LOGIN_TIMEOUT);
        if logins.attempts.len() >= MAX_TRACKED || logins.pending.len() >= MAX_TRACKED {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let attempts = logins.attempts.entry(user.into());
        let (count, _) = attempts.or_insert((0, Instant::now()));
        if *count >= MAX_ATTEMPTS {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        *count += 1;
        Ok(())
    }
}

async fn register_start(State(s): Shared, body: Bytes) -> Reply<Vec<u8>> {
    let hello: Hello = parse(&body)?;
    blocking(move || {
        s.check_signup(&hello.user)?;
        s.accounts.begin_registration(&hello.message)
    })
    .await
}

async fn register_finish(State(s): Shared, body: Bytes) -> Reply<Vec<u8>> {
    let new: Registration = parse(&body)?;
    blocking(move || {
        s.check_signup(&new.user)?;
        let record = check_record(&new.record)?;
        let added = s.db.lock().unwrap().execute(
            "INSERT INTO users (name, credential, record, keystore, public)
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
            (
                &new.user,
                new.credential,
                record,
                &new.keystore,
                &new.public,
            ),
        );
        match added.map_err(internal)? {
            1 => encode(&()),
            _ => Err(StatusCode::CONFLICT),
        }
    })
    .await
}

async fn login_start(State(s): Shared, body: Bytes) -> Reply<Vec<u8>> {
    let hello: Hello = parse(&body)?;
    if !valid_user(&hello.user) {
        return Err(StatusCode::BAD_REQUEST);
    }
    blocking(move || {
        let request = CredentialRequest::deserialize(&hello.message).map_err(bad)?;
        s.accounts.count_attempt(&hello.user)?;
        let setup = &s.accounts.setup;
        let known = s.db.lock().unwrap().query_row(
            "SELECT credential, record FROM users WHERE name = ?1",
            [&hello.user],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
        );
        let (credential, record) = match known.optional().map_err(internal)? {
            Some((credential, record)) => {
                let record = ServerRegistration::deserialize(&record).map_err(internal)?;
                (credential, Some(record))
            }
            // Unknown names get a convincing answer, always the same credential for one name.
            None => {
                let secret = blake3::hash(&setup.serialize());
                let fake = blake3::keyed_hash(secret.as_bytes(), hello.user.as_bytes());
                (fake.as_bytes()[..16].to_vec(), None)
            }
        };
        let parameters = server_parameters(&hello.user);
        let start = ServerLogin::start(&mut OsRng, setup, record, request, &credential, parameters)
            .map_err(bad)?;
        let id: Id = random();
        let pending = Pending {
            state: start.state,
            name: hello.user,
            credential,
            started: Instant::now(),
        };
        let mut logins = s.accounts.logins.lock().unwrap();
        logins.pending.insert(id, pending);
        encode(&Answer {
            id,
            message: start.message.serialize().to_vec(),
        })
    })
    .await
}

async fn login_finish(State(s): Shared, body: Bytes) -> Reply<Vec<u8>> {
    let finish: Finish = parse(&body)?;
    blocking(move || {
        let pending = s
            .accounts
            .logins
            .lock()
            .unwrap()
            .pending
            .remove(&finish.login);
        let login = pending
            .filter(|p| p.started.elapsed() < LOGIN_TIMEOUT)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let message = CredentialFinalization::deserialize(&finish.message).map_err(bad)?;
        let done = login
            .state
            .finish(message, server_parameters(&login.name))
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let hash = token_hash(&session_token(&done.session_key));
        let db = s.db.lock().unwrap();
        // Matching the credential rejects a login that began before a password change.
        let (user, keystore): (i64, Vec<u8>) = db
            .query_row(
                "SELECT id, keystore FROM users WHERE name = ?1 AND credential = ?2",
                (&login.name, &login.credential),
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(internal)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        add_session(&db, hash, user)?;
        drop(db);
        let mut logins = s.accounts.logins.lock().unwrap();
        logins.attempts.remove(&login.name);
        encode(&keystore)
    })
    .await
}

fn add_session(db: &Connection, hash: [u8; 32], user: i64) -> Reply<()> {
    let expired = now() - SESSION_SECONDS;
    db.execute("DELETE FROM sessions WHERE created <= ?1", [expired])
        .map_err(internal)?;
    db.execute(
        "INSERT INTO sessions VALUES (?1, ?2, ?3)",
        (hash, user, now()),
    )
    .map_err(internal)?;
    Ok(())
}

async fn recovery_new(State(s): Shared, session: Session, body: Bytes) -> Reply<Vec<u8>> {
    session.check_fresh()?;
    let new: Recovery = parse(&body)?;
    blocking(move || {
        let db = s.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO recovery VALUES (?1, ?2, ?3)",
            (session.user, token_hash(&new.proof), &new.keystore),
        )
        .map_err(internal)?;
        encode(&())
    })
    .await
}

/// A login by recovery code. Guesses aren't limited, because nobody can guess 128 random bits,
/// and a limit would let strangers block the owner. The answer to a wrong name, a wrong code and
/// an account without a code is the same.
async fn recovery_use(State(s): Shared, body: Bytes) -> Reply<Vec<u8>> {
    let request: Recover = parse(&body)?;
    blocking(move || {
        let db = s.db.lock().unwrap();
        let found = db.query_row(
            "SELECT u.id, r.keystore FROM users u JOIN recovery r ON r.user = u.id
             WHERE u.name = ?1 AND r.proof = ?2",
            (&request.user, token_hash(&request.proof)),
            |r| Ok((r.get(0)?, r.get(1)?)),
        );
        let Some((user, keystore)) = found.optional().map_err(internal)? else {
            return encode(&None::<Recovered>);
        };
        let token: Key = random();
        add_session(&db, token_hash(&token), user)?;
        drop(db);
        // Whoever forgot the password has probably used up the attempts, and logs in next.
        let mut logins = s.accounts.logins.lock().unwrap();
        logins.attempts.remove(&request.user);
        encode(&Some(Recovered { token, keystore }))
    })
    .await
}

async fn password_start(State(s): Shared, session: Session, body: Bytes) -> Reply<Vec<u8>> {
    session.check_fresh()?;
    let hello: Hello = parse(&body)?;
    blocking(move || s.accounts.begin_registration(&hello.message)).await
}

async fn password_finish(State(s): Shared, session: Session, body: Bytes) -> Reply<Vec<u8>> {
    session.check_fresh()?;
    let new: Registration = parse(&body)?;
    blocking(move || {
        let record = check_record(&new.record)?;
        let mut db = s.db.lock().unwrap();
        let tx = db.transaction().map_err(internal)?;
        tx.execute(
            "UPDATE users SET credential = ?1, record = ?2, keystore = ?3 WHERE id = ?4",
            (new.credential, record, &new.keystore, session.user),
        )
        .map_err(internal)?;
        tx.execute("DELETE FROM sessions WHERE user = ?1", [session.user])
            .map_err(internal)?;
        tx.commit().map_err(internal)?;
        encode(&())
    })
    .await
}

async fn logout(State(s): Shared, session: Session) -> Reply<Vec<u8>> {
    blocking(move || {
        let db = s.db.lock().unwrap();
        db.execute("DELETE FROM sessions WHERE hash = ?1", [session.hash])
            .map_err(internal)?;
        encode(&())
    })
    .await
}

impl Session {
    fn check_fresh(&self) -> Reply<()> {
        match now() - self.created < FRESH_SECONDS {
            true => Ok(()),
            false => Err(StatusCode::FORBIDDEN),
        }
    }
}

impl Store {
    fn check_signup(&self, user: &str) -> Reply<()> {
        if !self.accounts.allow_signup {
            return Err(StatusCode::FORBIDDEN);
        }
        if !valid_user(user) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let db = self.db.lock().unwrap();
        let taken = db.query_row("SELECT 1 FROM users WHERE name = ?1", [user], |_| Ok(()));
        match taken.optional().map_err(internal)? {
            Some(()) => Err(StatusCode::CONFLICT),
            None => Ok(()),
        }
    }
}

/// Reject a broken record now. Stored, it would lock the user out.
fn check_record(upload: &[u8]) -> Reply<Vec<u8>> {
    let upload = RegistrationUpload::<Suite>::deserialize(upload).map_err(bad)?;
    Ok(ServerRegistration::finish(upload).serialize().to_vec())
}

fn encode(value: &impl serde::Serialize) -> Reply<Vec<u8>> {
    postcard::to_stdvec(value).map_err(internal)
}

fn bad<E>(_: E) -> StatusCode {
    StatusCode::BAD_REQUEST
}
