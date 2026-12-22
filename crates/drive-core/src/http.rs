//! Requests to the server, with the session token.

use std::{env, ffi::OsString, fs, sync::LazyLock, time::Duration};

use anyhow::{Context, Error, Result, anyhow, bail, ensure};
use ureq::{
    Body,
    http::{Response, Uri},
    tls::{PemItem, TlsConfig, parse_pem},
};

use crate::crypto::Key;

/// How many chunks to send or fetch at the same time, so that a server far away doesn't make
/// every small file wait for the one before.
pub const AT_ONCE: usize = 16;

/// Shared by everything in the process, so that connections are reused. One connection per
/// `Http` can use up every local port on a busy computer.
static AGENT: LazyLock<Result<ureq::Agent, String>> =
    LazyLock::new(|| agent(SILENCE, env::var_os("DRIVE_CA_FILE")).map_err(|e| format!("{e:#}")));

/// How long the server may stay silent. Big transfers may take longer, as long as they move.
const SILENCE: Duration = Duration::from_secs(60);
const CONNECT: Duration = Duration::from_secs(20);

/// Trusts only the certificates in `ca_file`, if there is one. Otherwise those of the web.
fn agent(silence: Duration, ca_file: Option<OsString>) -> Result<ureq::Agent> {
    let mut tls = TlsConfig::builder();
    if let Some(path) = ca_file {
        let context = || format!("can't use the certificates in {path:?} (DRIVE_CA_FILE)");
        let pem = fs::read(&path).with_context(context)?;
        let mut trusted = Vec::new();
        for item in parse_pem(&pem) {
            if let PemItem::Certificate(certificate) = item.with_context(context)? {
                trusted.push(certificate);
            }
        }
        ensure!(!trusted.is_empty(), "no certificate in {path:?}");
        tls = tls.root_certs(trusted.into_iter().into());
    }
    let config = ureq::Agent::config_builder()
        .tls_config(tls.build())
        .max_idle_connections(100)
        .max_idle_connections_per_host(AT_ONCE)
        .timeout_resolve(Some(CONNECT))
        .timeout_connect(Some(CONNECT))
        .timeout_per_read(Some(silence))
        .timeout_per_write(Some(silence));
    Ok(config.build().into())
}

pub struct Http {
    agent: ureq::Agent,
    server: String,
    authorization: String,
}

impl Http {
    pub fn new(server: &str, token: Option<Key>) -> Result<Self> {
        check_transport(server)?;
        Ok(Self {
            agent: AGENT.clone().map_err(Error::msg)?,
            server: server.trim_end_matches('/').into(),
            authorization: token.map_or(String::new(), |t| format!("Bearer {}", hex::encode(t))),
        })
    }

    pub fn get(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let request = self.agent.get(format!("{}{path}", self.server));
        let request = request.header("Authorization", &self.authorization);
        read(request.call().map_err(explain)?, limit)
    }

    pub fn put(&self, path: &str, body: &[u8]) -> Result<()> {
        let request = self.agent.put(format!("{}{path}", self.server));
        let request = request.header("Authorization", &self.authorization);
        request.send(body).map_err(explain)?;
        Ok(())
    }

    /// Returns false if the server reports a conflict with another writer.
    pub fn post(&self, path: &str, body: &[u8]) -> Result<bool> {
        match self.send(path, body) {
            Ok(_) => Ok(true),
            Err(ureq::Error::StatusCode(409)) => Ok(false),
            Err(e) => Err(explain(e)),
        }
    }

    pub fn ask(&self, path: &str, body: &[u8]) -> Result<Vec<u8>> {
        read(self.send(path, body).map_err(explain)?, u64::MAX)
    }

    fn send(&self, path: &str, body: &[u8]) -> Result<Response<Body>, ureq::Error> {
        let request = self.agent.post(format!("{}{path}", self.server));
        let request = request.header("Authorization", &self.authorization);
        request.send(body)
    }
}

fn read(mut response: Response<Body>, limit: u64) -> Result<Vec<u8>> {
    let body = response.body_mut().with_config().limit(limit);
    body.read_to_vec().map_err(explain)
}

fn explain(e: ureq::Error) -> Error {
    match e {
        ureq::Error::StatusCode(401) => anyhow!("not logged in, or the login expired"),
        ureq::Error::StatusCode(403) => anyhow!("the server doesn't allow this"),
        ureq::Error::StatusCode(404) => anyhow!("the server has nothing by that name"),
        ureq::Error::StatusCode(409) => anyhow!("that already exists"),
        ureq::Error::StatusCode(410) => {
            anyhow!("the server cleaned up part of this unfinished upload; try again")
        }
        ureq::Error::StatusCode(412) => {
            anyhow!("sharing was changed on another device, so nothing was saved; try again")
        }
        ureq::Error::StatusCode(429) => {
            anyhow!("too many logins for this user; wait 15 minutes")
        }
        // From a proxy in front of the server.
        ureq::Error::StatusCode(502..=504) => {
            anyhow!("the server is not running, or its computer is off")
        }
        ureq::Error::StatusCode(413) => {
            anyhow!("the server, or a proxy in front of it, doesn't accept this much at once")
        }
        ureq::Error::Io(_) | ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            Error::new(e).context("can't reach the server; check the address and the connection")
        }
        ureq::Error::Timeout(_) => {
            anyhow!("the server stopped answering; check the connection and try again")
        }
        e => Error::new(e).context("request to the server failed"),
    }
}

/// The session token must not cross a network unencrypted.
fn check_transport(server: &str) -> Result<()> {
    let uri: Uri = server.parse().context("bad server address")?;
    let local = matches!(uri.host(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match uri.scheme_str() {
        Some("https") => Ok(()),
        Some("http") if local => Ok(()),
        _ => bail!("use an https:// server address (http:// only works for this computer)"),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        path::Path,
        thread,
    };

    use super::*;

    #[test]
    fn a_silent_server_is_given_up_on() {
        // Silent from the start, and in the middle of an answer.
        for answer in ["", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhalf"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut http = Http::new(&format!("http://{}", listener.local_addr().unwrap()), None);
            let http = http.as_mut().unwrap();
            http.agent = agent(Duration::from_millis(200), None).unwrap();
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.write_all(answer.as_bytes()).unwrap();
                // Until the client hangs up.
                let _ = stream.read_to_end(&mut Vec::new());
            });
            let error = http.get("/", 100).unwrap_err().to_string();
            assert!(error.contains("stopped answering"), "{error}");
        }
    }

    #[test]
    fn an_unusable_certificate_file_is_an_error() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        for file in ["no such file", "Cargo.toml"] {
            assert!(agent(SILENCE, Some(here.join(file).into())).is_err());
        }
    }

    #[test]
    fn plain_http_only_to_this_computer() {
        for good in [
            "http://127.0.0.1:80",
            "http://[::1]:1",
            "https://example.com",
        ] {
            assert!(check_transport(good).is_ok(), "{good}");
        }
        for bad in [
            "http://example.com",
            "http://localhost.example.com",
            "http://127.0.0.1@example.com",
            "example.com",
        ] {
            assert!(check_transport(bad).is_err(), "{bad}");
        }
    }
}
