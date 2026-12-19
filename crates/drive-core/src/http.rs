//! Requests to the server, with the session token.

use std::sync::LazyLock;

use anyhow::{Context, Error, Result, anyhow, bail};
use ureq::{Body, http::Response, http::Uri};

use crate::crypto::Key;

/// Shared by everything in the process, so that connections are reused. One connection per
/// `Http` can use up every local port on a busy computer.
static AGENT: LazyLock<ureq::Agent> = LazyLock::new(|| {
    let config = ureq::Agent::config_builder().max_idle_connections(100);
    config.build().into()
});

pub struct Http {
    agent: ureq::Agent,
    server: String,
    authorization: String,
}

impl Http {
    pub fn new(server: &str, token: Option<Key>) -> Result<Self> {
        check_transport(server)?;
        Ok(Self {
            agent: AGENT.clone(),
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
    Ok(body.read_to_vec()?)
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
    use super::*;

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
