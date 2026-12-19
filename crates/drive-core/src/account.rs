//! Accounts: OPAQUE login (RFC 9807) and the encrypted keystore that a new device restores.
//!
//! password --OPAQUE--> export key (never leaves the device) --HKDF--> account key, which
//! encrypts the keystore. Its secrets open the keys of each space (see `space.rs`). The server stores the keystore and can't open it. Someone who steals
//! the server's data can test password guesses offline, at the price of one Argon2id run each.

use anyhow::{Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, ServerLoginParameters, TripleDh,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    crypto::{Key, derive, open, seal},
    http::Http,
    manifest::Id,
    space::{Keystore, MAIN},
};

pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_010::Sha512>;
    type Ksf = Argon2<'static>;
}

const CONTEXT: &[u8] = b"encrypted-drive/v1";
const MIN_PASSWORD: usize = 12;

/// RFC 9106's second recommended option: Argon2id, 64 MiB, 3 passes, 4 lanes.
/// Changing this locks everyone out, so a new setting needs a migration.
fn stretch() -> Argon2<'static> {
    let params = Params::new(64 * 1024, 3, 4, None).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn identifiers(user: &str) -> Identifiers<'_> {
    Identifiers {
        client: Some(user.as_bytes()),
        server: None,
    }
}

/// What the server must pass to OPAQUE so that both sides agree.
pub fn server_parameters(user: &str) -> ServerLoginParameters<'_, '_> {
    ServerLoginParameters {
        context: Some(CONTEXT),
        identifiers: identifiers(user),
    }
}

pub fn valid_user(user: &str) -> bool {
    let allowed = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c);
    (1..=64).contains(&user.len()) && user.bytes().all(allowed)
}

/// Both sides derive the session token from OPAQUE's session key, so it isn't sent at login.
pub fn session_token(session_key: &[u8]) -> Key {
    derive(session_key, b"encrypted-drive/v1/session")
}

/// First message of a registration or a login.
#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub user: String,
    pub message: Vec<u8>,
}

/// The server's answer. `id` names the new credential, or the login in progress.
#[derive(Serialize, Deserialize)]
pub struct Answer {
    pub id: Id,
    pub message: Vec<u8>,
}

/// A password record and the keystore encrypted under that password.
#[derive(Serialize, Deserialize)]
pub struct Registration {
    pub user: String,
    pub credential: Id,
    pub record: Vec<u8>,
    pub keystore: Vec<u8>,
    /// For others to share spaces with this user. A password change doesn't change it.
    pub public: String,
}

#[derive(Serialize, Deserialize)]
pub struct Finish {
    pub login: Id,
    pub message: Vec<u8>,
}

/// A logged-in device. It can read everything, so whoever stores it must protect it.
#[derive(Serialize, Deserialize, Clone)]
pub struct Account {
    pub server: String,
    pub user: String,
    pub token: Key,
    pub keystore: Keystore,
}

/// Create an account with fresh keys, and log in.
pub fn register(server: &str, user: &str, password: &str) -> Result<Account> {
    ensure!(valid_user(user), "a user name is 1 to 64 of: a-z 0-9 . _ -");
    let http = Http::new(server, None)?;
    let new = new_password(&http, "/register/start", user, password, &Keystore::new())?;
    ensure!(
        http.post("/register/finish", &postcard::to_stdvec(&new)?)?,
        "that user name is taken"
    );
    login(server, user, password)
}

pub fn login(server: &str, user: &str, password: &str) -> Result<Account> {
    let http = Http::new(server, None)?;
    let start = ClientLogin::<Suite>::start(&mut OsRng, password.as_bytes()).map_err(failed)?;
    let hello = Hello {
        user: user.into(),
        message: start.message.serialize().to_vec(),
    };
    let answer: Answer = ask(&http, "/login/start", &hello)?;
    let response = CredentialResponse::deserialize(&answer.message).map_err(failed)?;
    let ksf = stretch();
    let parameters = ClientLoginFinishParameters::new(Some(CONTEXT), identifiers(user), Some(&ksf));
    let finish = start
        .state
        .finish(&mut OsRng, password.as_bytes(), response, parameters)
        .map_err(|_| anyhow!("wrong user name or password"))?;
    let finalization = Finish {
        login: answer.id,
        message: finish.message.serialize().to_vec(),
    };
    let sealed: Vec<u8> = ask(&http, "/login/finish", &finalization)?;
    let keystore = open(
        &account_key(&finish.export_key),
        &keystore_aad(user),
        &sealed,
    )?;
    let account = Account {
        server: server.into(),
        user: user.into(),
        token: session_token(&finish.session_key),
        keystore: postcard::from_bytes(&keystore)?,
    };
    // Does nothing except at the first login, or the next one if that was cut off.
    account.create_space(MAIN)?;
    Ok(account)
}

impl Account {
    /// Change the password and log every other device out. The keystore stays the same.
    pub fn change_password(&self, old: &str, new: &str) -> Result<Account> {
        // The server wants a session from the last few minutes, so a stolen one is not enough.
        let fresh = login(&self.server, &self.user, old)?;
        let http = Http::new(&self.server, Some(fresh.token))?;
        let new_record = new_password(&http, "/password/start", &self.user, new, &fresh.keystore)?;
        ask::<()>(&http, "/password/finish", &new_record)?;
        login(&self.server, &self.user, new)
    }

    /// End this session on the server.
    pub fn logout(&self) -> Result<()> {
        ask(&Http::new(&self.server, Some(self.token))?, "/logout", &())
    }
}

fn new_password(
    http: &Http,
    path: &str,
    user: &str,
    password: &str,
    keystore: &Keystore,
) -> Result<Registration> {
    ensure!(
        password.chars().count() >= MIN_PASSWORD,
        "use a password of at least {MIN_PASSWORD} characters"
    );
    let start =
        ClientRegistration::<Suite>::start(&mut OsRng, password.as_bytes()).map_err(failed)?;
    let hello = Hello {
        user: user.into(),
        message: start.message.serialize().to_vec(),
    };
    let answer: Answer = ask(http, path, &hello)?;
    let response = RegistrationResponse::deserialize(&answer.message).map_err(failed)?;
    let ksf = stretch();
    let parameters = ClientRegistrationFinishParameters::new(identifiers(user), Some(&ksf));
    let finish = start
        .state
        .finish(&mut OsRng, password.as_bytes(), response, parameters)
        .map_err(failed)?;
    let plain = postcard::to_stdvec(keystore)?;
    Ok(Registration {
        user: user.into(),
        credential: answer.id,
        record: finish.message.serialize().to_vec(),
        keystore: seal(
            &account_key(&finish.export_key),
            &keystore_aad(user),
            &plain,
        ),
        public: keystore.public()?,
    })
}

fn account_key(export_key: &[u8]) -> Key {
    derive(export_key, b"encrypted-drive/v1/account")
}

fn keystore_aad(user: &str) -> Vec<u8> {
    [b"keystore/v2/", user.as_bytes()].concat()
}

pub(crate) fn ask<T: DeserializeOwned>(
    http: &Http,
    path: &str,
    message: &impl Serialize,
) -> Result<T> {
    let answer = http.ask(path, &postcard::to_stdvec(message)?)?;
    Ok(postcard::from_bytes(&answer)?)
}

fn failed(e: opaque_ke::errors::ProtocolError) -> anyhow::Error {
    anyhow!("login protocol error: {e:?}")
}

#[cfg(test)]
mod tests {
    use opaque_ke::{ServerLogin, ServerRegistration, ServerSetup};

    use super::*;

    /// Register and log in without a network, stretching the password with the given functions.
    fn round_trip(register: &Argon2<'static>, login: &Argon2<'static>) -> bool {
        let (pw, id) = (b"password", b"credential");
        let setup = ServerSetup::<Suite>::new(&mut OsRng);
        let start = ClientRegistration::<Suite>::start(&mut OsRng, pw).unwrap();
        let answer = ServerRegistration::start(&setup, start.message, id).unwrap();
        let parameters = ClientRegistrationFinishParameters::new(identifiers("u"), Some(register));
        let state = start.state;
        let upload = state.finish(&mut OsRng, pw, answer.message, parameters);
        let record = ServerRegistration::finish(upload.unwrap().message);

        let start = ClientLogin::<Suite>::start(&mut OsRng, pw).unwrap();
        let parameters = server_parameters("u");
        let request = start.message;
        let answer =
            ServerLogin::start(&mut OsRng, &setup, Some(record), request, id, parameters).unwrap();
        let parameters =
            ClientLoginFinishParameters::new(Some(CONTEXT), identifiers("u"), Some(login));
        let finish = start
            .state
            .finish(&mut OsRng, pw, answer.message, parameters);
        finish.is_ok()
    }

    #[test]
    fn passwords_go_through_argon2id_at_the_recommended_cost() {
        let ours = stretch();
        let p = ours.params();
        assert_eq!((p.m_cost(), p.t_cost(), p.p_cost()), (64 * 1024, 3, 4));
        assert!(round_trip(&ours, &ours));
        // With `Identity`, or if the parameters were ignored, this would log in too.
        let cheap = Params::new(8 * 1024, 1, 1, None).unwrap();
        let cheap = Argon2::new(Algorithm::Argon2id, Version::V0x13, cheap);
        assert!(!round_trip(&ours, &cheap));
    }

    #[test]
    fn user_names() {
        assert!(valid_user("a.b-c_9"));
        for bad in ["", "A", "a b", "é", &"a".repeat(65)] {
            assert!(!valid_user(bad), "{bad}");
        }
    }
}
