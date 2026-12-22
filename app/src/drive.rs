//! What the window can do, without the window. Keys stay on this side: the page only gets
//! names, sizes and codes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use drive_core::{
    account::Account,
    client::{Change, Client, Files, find, printable, walk},
    crypto::random,
    keywords,
    space::{Member, Space},
};
use serde::Serialize;

pub struct Drive {
    pub account: Account,
    /// Where this computer keeps the words of all files, encrypted.
    words: PathBuf,
    open: Option<Open>,
    /// Files picked in the dialog, by the name they will get.
    picked: BTreeMap<String, PathBuf>,
    /// The person whose code is on the screen. Sharing uses exactly this key.
    candidate: Option<Member>,
}

struct Open {
    space: Space,
    client: Client,
    files: Files,
}

#[derive(Serialize)]
pub struct SpaceRow {
    label: String,
    /// None if it is someone else's space.
    members: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct SpaceList {
    readable: Vec<SpaceRow>,
    /// Owners of spaces whose keys are damaged or not meant for this user.
    unreadable: Vec<String>,
}

#[derive(Serialize)]
pub struct FileRow {
    pub name: String,
    /// The name with misleading characters replaced.
    shown: String,
    size: u64,
}

#[derive(Serialize)]
pub struct Found {
    /// The words that were searched, without common and very short ones.
    pub words: Vec<String>,
    /// Names of the files that contain all of them.
    pub names: Vec<String>,
}

#[derive(Serialize)]
pub struct Picked {
    pub count: usize,
    /// Files with the same name, whose contents would be lost.
    pub replaces: Vec<String>,
}

impl Drive {
    pub fn new(account: Account, words: PathBuf) -> Self {
        Self {
            account,
            words,
            open: None,
            picked: BTreeMap::new(),
            candidate: None,
        }
    }

    pub fn spaces(&self) -> Result<SpaceList> {
        let spaces = self.account.spaces()?;
        let row = |space: &Space| SpaceRow {
            label: space.label(),
            members: space
                .members
                .as_ref()
                .map(|members| members.iter().map(|m| m.user.clone()).collect()),
        };
        Ok(SpaceList {
            readable: spaces.readable.iter().map(row).collect(),
            unreadable: spaces.unreadable,
        })
    }

    /// Open a space, or read it again.
    pub fn open(&mut self, label: &str) -> Result<Vec<FileRow>> {
        self.picked.clear();
        self.open = None;
        let space = self.account.space(label)?;
        let client = Client::new(&self.account, &space)?;
        let files = client.list()?;
        let open = self.open.insert(Open {
            space,
            client,
            files,
        });
        Ok(open.rows())
    }

    fn opened(&mut self) -> Result<&mut Open> {
        self.open.as_mut().context("no space is open")
    }

    /// Get ready to search the open space. Does nothing if it is ready already, except that
    /// words of new uploads are saved.
    pub fn prepare_search(&mut self) -> Result<()> {
        let open = self.open.as_mut().context("no space is open")?;
        open.client.load_words(&mut open.files, &self.words)
    }

    /// Asks the server nothing, unless [`Drive::prepare_search`] was skipped or failed.
    pub fn search(&mut self, text: &str) -> Result<Found> {
        let words = Vec::from_iter(keywords::of_text(text));
        ensure!(
            !words.is_empty(),
            "files can't be found by very short or very common words"
        );
        let mut found = find(&self.opened()?.files, &words);
        if found.is_err() {
            self.prepare_search()?;
            found = find(&self.opened()?.files, &words);
        }
        let mut found = found?.into_iter();
        let mut names = BTreeSet::from_iter(found.next().unwrap_or_default());
        for more in found {
            let more = BTreeSet::from_iter(more);
            names.retain(|name| more.contains(name));
        }
        Ok(Found {
            words,
            names: names.into_iter().collect(),
        })
    }

    /// Remember files and folders for [`Drive::upload`]. A folder's files are named after it.
    pub fn pick(&mut self, paths: &[PathBuf]) -> Result<Picked> {
        let mut picked = BTreeMap::new();
        for path in paths {
            let parent = path.parent().context("can't upload a whole disk")?;
            for file in walk(std::slice::from_ref(path))? {
                let name = file.strip_prefix(parent)?.to_str();
                let name = name.with_context(|| format!("{file:?} is not valid Unicode"))?;
                picked.insert(name.replace('\\', "/"), file);
            }
        }
        let files = &self.opened()?.files;
        let replaces = picked.keys().filter(|name| files.contains_key(*name));
        let replaces = replaces.map(|name| printable(name)).collect();
        self.picked = picked;
        Ok(Picked {
            count: self.picked.len(),
            replaces,
        })
    }

    /// Upload what was picked. `progress` is told how many files are done.
    pub fn upload(&mut self, progress: impl Fn(usize, usize)) -> Result<Vec<FileRow>> {
        let picked = std::mem::take(&mut self.picked);
        let total = picked.len();
        let changes = picked.into_iter().enumerate().map(|(done, (name, path))| {
            progress(done, total);
            Change::put(name, path)
        });
        let open = self.opened()?;
        open.client.apply(&mut open.files, changes)?;
        Ok(open.rows())
    }

    pub fn remove(&mut self, name: String) -> Result<Vec<FileRow>> {
        let open = self.opened()?;
        let change = Change::Remove { name };
        open.client.apply(&mut open.files, [Ok(change)])?;
        Ok(open.rows())
    }

    /// Save a file at `out`, replacing what is there only once the download is complete.
    pub fn download(&mut self, name: &str, out: &Path) -> Result<()> {
        let open = self.opened()?;
        let file = open.files.get(name).context("that file is gone")?;
        let part = out.with_file_name(format!("{}.part", hex(&random::<8>())));
        open.client.download(file, &part)?;
        let renamed = fs::rename(&part, out);
        if renamed.is_err() {
            let _ = fs::remove_file(&part);
        }
        renamed.with_context(|| format!("can't write {out:?}"))
    }

    /// The code to compare with `user` before sharing.
    pub fn look_up(&mut self, user: &str) -> Result<String> {
        let member = self.account.look_up(user)?;
        Ok(self.candidate.insert(member).code())
    }

    /// Share the open space with whoever was looked up last.
    pub fn share(&mut self) -> Result<()> {
        let member = self.candidate.take().context("look someone up first")?;
        let label = self.opened()?.space.label();
        self.account.share(&self.account.space(&label)?, member)
    }

    /// Stop sharing the open space with `user`, and open it again under its new key.
    pub fn revoke(&mut self, user: &str) -> Result<Vec<FileRow>> {
        let label = self.opened()?.space.label();
        self.account.revoke(&self.account.space(&label)?, user)?;
        self.open(&label)
    }
}

impl Open {
    fn rows(&self) -> Vec<FileRow> {
        let rows = self.files.iter().map(|(name, file)| FileRow {
            name: name.clone(),
            shown: printable(name),
            size: file.manifest.size,
        });
        let mut rows = Vec::from_iter(rows);
        rows.sort_by_cached_key(|row| row.name.to_lowercase());
        rows
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A name to suggest for saving. Never a path: someone else may have chosen it.
pub fn file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\', ':']).next().unwrap_or_default();
    printable(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use drive_core::{account::register, space::MAIN};

    const PASSWORD: &str = "correct horse battery";

    fn names(rows: &[FileRow]) -> Vec<&str> {
        rows.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn a_whole_session() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let options = drive_server::Options {
            allow_signup: true,
            curious: false,
        };
        let app = drive_server::app(&path("server"), options).unwrap();
        let server = tokio::runtime::Runtime::new().unwrap();
        let listener = server
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        server.spawn(async { axum::serve(listener, app).await });

        let mut alice = Drive::new(register(&url, "alice", PASSWORD).unwrap(), path("words"));
        assert!(alice.search("gas").is_err(), "nothing is open yet");
        assert!(alice.open(MAIN).unwrap().is_empty());

        fs::create_dir_all(path("trip/old")).unwrap();
        fs::write(path("trip/plan.txt"), "gas and oil").unwrap();
        fs::write(path("trip/old/b.txt"), "gas only").unwrap();
        let picked = alice.pick(&[path("trip")]).unwrap();
        assert_eq!((picked.count, picked.replaces.len()), (2, 0));
        let rows = alice.upload(|done, total| assert!(done < total)).unwrap();
        assert_eq!(names(&rows), ["trip/old/b.txt", "trip/plan.txt"]);

        // Every word must be in the file, and common words don't count.
        assert_eq!(alice.search("the GAS").unwrap().names.len(), 2);
        let found = alice.search("gas, oil").unwrap();
        assert_eq!(found.words, ["gas", "oil"]);
        assert_eq!(found.names, ["trip/plan.txt"]);
        assert!(alice.search("gas zebra").unwrap().names.is_empty());
        assert!(alice.search("the").is_err());

        // Replacing a file is announced first. Nothing is uploaded twice.
        assert_eq!(alice.pick(&[path("trip")]).unwrap().replaces.len(), 2);
        alice.open(MAIN).unwrap();
        assert_eq!(
            alice.upload(|_, _| panic!("picked nothing")).unwrap().len(),
            2
        );

        // The save dialog has already asked about replacing the old file.
        fs::write(path("copy"), "old").unwrap();
        alice.download("trip/plan.txt", &path("copy")).unwrap();
        assert_eq!(fs::read(path("copy")).unwrap(), b"gas and oil");
        assert!(alice.download("trip/plan.txt", &path("trip")).is_err());
        let left = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(left, 3, "server, trip and copy, but no partial download");

        // The window gets ready to search when it opens a space. After that, searching works
        // without the server.
        let mut again = Drive::new(alice.account.clone(), path("words"));
        again.open(MAIN).unwrap();
        again.prepare_search().unwrap();
        again.open.as_mut().unwrap().client = {
            let mut nowhere = again.account.clone();
            nowhere.server = "http://127.0.0.1:1".into();
            Client::new(&nowhere, &again.account.space(MAIN).unwrap()).unwrap()
        };
        assert_eq!(again.search("gas").unwrap().names.len(), 2);

        let mut bob = Drive::new(register(&url, "bob", PASSWORD).unwrap(), path("bobs"));
        assert!(alice.share().is_err(), "no code was shown");
        let code = alice.look_up("bob").unwrap();
        assert_eq!(code, bob.account.me().unwrap().code());
        alice.share().unwrap();
        assert!(alice.share().is_err(), "each share needs its own look-up");
        let spaces = alice.spaces().unwrap().readable;
        assert_eq!(spaces[0].members, Some(vec!["bob".into()]));
        assert_eq!(bob.open("alice/main").unwrap().len(), 2);
        assert!(bob.remove("trip/plan.txt".into()).is_err());

        assert_eq!(alice.revoke("bob").unwrap().len(), 2);
        assert!(bob.open("alice/main").is_err());
        assert!(bob.search("gas").is_err(), "the old list is gone");
        // The open space uses the new key at once.
        assert_eq!(alice.remove("trip/plan.txt".into()).unwrap().len(), 1);
        assert_eq!(alice.search("gas").unwrap().names, ["trip/old/b.txt"]);
    }

    #[test]
    fn suggested_names_are_never_paths() {
        assert_eq!(file_name("trip/plan.txt"), "plan.txt");
        assert_eq!(file_name("..\\..\\evil.dll"), "evil.dll");
        assert_eq!(file_name("C:evil"), "evil");
        assert_eq!(file_name("a\u{202e}txt.exe"), "a\u{fffd}txt.exe");
    }
}
