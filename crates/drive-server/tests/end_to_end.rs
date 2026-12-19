//! The real client against the real server, over HTTP.

use std::{
    fs,
    path::{Path, PathBuf},
};

use drive_core::{
    client::{Client, Uploaded},
    crypto::{CHUNK, Key, SpaceKey, random},
    keywords,
};
use tempfile::TempDir;

struct Setup {
    dir: TempDir,
    url: String,
    key: Key,
    _server: tokio::runtime::Runtime,
}

impl Setup {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let server = tokio::runtime::Runtime::new().unwrap();
        let app = drive_server::app(&dir.path().join("server"), false).unwrap();
        let listener = server
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        server.spawn(async { axum::serve(listener, app).await });
        Self {
            dir,
            url,
            key: random(),
            _server: server,
        }
    }

    fn client(&self) -> Client {
        Client::new(&self.url, &SpaceKey(self.key))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Upload `data` as `name` from a client that knows only the key.
    fn put(&self, name: &str, data: &[u8]) -> Uploaded {
        self.put_indexed(name, data, "")
    }

    /// Same, searchable by the words in `text`.
    fn put_indexed(&self, name: &str, data: &[u8], text: &str) -> Uploaded {
        let input = self.path("input");
        fs::write(&input, data).unwrap();
        let client = self.client();
        client
            .put(
                &mut client.list().unwrap(),
                name,
                &input,
                keywords::of_text(text),
            )
            .unwrap()
    }

    fn search(&self, word: &str) -> Vec<String> {
        let client = self.client();
        client.search(&client.list().unwrap(), word).unwrap()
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

fn uploaded(new_chunks: usize, reused_chunks: usize) -> Uploaded {
    Uploaded {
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
    assert_eq!(s.put("f", &v), uploaded(0, 1));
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
        for needle in [&secret[..], b"secret-name", b"pipeline", &s.key] {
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
    assert!(Client::new(&s.url, &SpaceKey(random())).list().is_err());
}

#[test]
fn stale_client_cannot_overwrite_a_newer_version() {
    let s = Setup::new();
    s.put("f", b"one");
    let stale = s.client();
    let mut stale_files = stale.list().unwrap();
    s.put("f", b"two");
    fs::write(s.path("input"), b"three").unwrap();
    let result = stale.put(&mut stale_files, "f", &s.path("input"), Default::default());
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
fn search_follows_edits() {
    let s = Setup::new();
    s.put_indexed("a", b"1", "gas pipeline");
    s.put_indexed("b", b"2", "pipeline price");
    assert_eq!(s.search("Pipeline"), ["a", "b"]);
    assert_eq!(s.search("gas"), ["a"]);
    assert!(s.search("unknown").is_empty());

    s.put_indexed("a", b"1", "gas price"); // only the words changed
    assert_eq!(s.search("pipeline"), ["b"]);
    assert_eq!(s.search("price"), ["a", "b"]);
    s.put("b", b"2"); // no longer searchable
    assert!(s.search("pipeline").is_empty());
    assert_eq!(s.search("price"), ["a"]);
}
