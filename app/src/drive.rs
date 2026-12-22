//! What the window can do, without the window. Keys stay on this side: the page only gets
//! names, sizes and codes.

use std::{
    collections::BTreeMap,
    fs,
    path::{MAIN_SEPARATOR, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use drive_core::{
    account::Account,
    client::{Change, Client, Files, find_anywhere, printable, walk},
    crypto::random,
    keywords,
    mail::{Mailbox, is_mailbox},
    space::{Member, ROLLED_BACK, Space},
};
use serde::Serialize;

/// Where the emails of mailboxes go.
const MAIL: &str = "Mail";

pub struct Drive {
    pub account: Account,
    /// Where this computer keeps the words of all files and who has access, encrypted.
    words: PathBuf,
    open: Option<Open>,
    /// Files picked in the dialog, by the name they will get.
    picked: BTreeMap<String, PathBuf>,
    /// Picked mailboxes, for the emails in them.
    mailboxes: Vec<PathBuf>,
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
    /// Something the user must know about the server.
    warning: Option<&'static str>,
}

#[derive(Serialize)]
pub struct FileRow {
    pub name: String,
    /// The name with misleading characters replaced.
    shown: String,
    size: u64,
}

/// A deleted file or replaced version.
#[derive(Serialize)]
pub struct BinRow {
    pub id: String,
    shown: String,
    size: u64,
    /// In seconds since 1970.
    at: u64,
    pub replaced: bool,
}

#[derive(Serialize)]
pub struct Found {
    /// The words that were searched. Common and very short ones only if there are no others.
    pub words: Vec<String>,
    /// Names of the files that have all of them, in the contents or the name.
    pub names: Vec<String>,
}

#[derive(Serialize)]
pub struct Picked {
    /// Without the mailboxes.
    pub count: usize,
    pub mailboxes: Vec<String>,
    /// Files with the same name, which would go to the bin.
    pub replaces: Vec<String>,
    /// Folders and files that can't be uploaded, and why.
    pub skipped: Vec<String>,
}

#[derive(Serialize)]
pub struct Uploaded {
    pub files: Vec<FileRow>,
    /// Emails from mailboxes: new ones, and those that were there already.
    pub emails: [usize; 2],
    /// Files that couldn't be read, and why.
    pub skipped: Vec<String>,
}

impl Drive {
    pub fn new(mut account: Account, words: PathBuf) -> Self {
        account.device = Some(words.clone());
        Self {
            account,
            words,
            open: None,
            picked: BTreeMap::new(),
            mailboxes: Vec::new(),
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
            warning: (!spaces.rolled_back.is_empty()).then_some(ROLLED_BACK),
        })
    }

    /// Open a space, or read it again.
    pub fn open(&mut self, label: &str) -> Result<Vec<FileRow>> {
        self.picked.clear();
        self.mailboxes.clear();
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
        let mut terms = keywords::terms(&[text]);
        // "the plan" is about the plan.
        let common = !terms.iter().any(|t| t.in_contents);
        terms.retain(|t| common || t.in_contents);
        let mut found = find_anywhere(&self.opened()?.files, &terms);
        if found.is_err() {
            self.prepare_search()?;
            found = find_anywhere(&self.opened()?.files, &terms);
        }
        let found = found?.into_iter();
        let names = found.reduce(|all, more| &all & &more).unwrap_or_default();
        ensure!(!common || !names.is_empty(), keywords::TOO_COMMON);
        Ok(Found {
            words: terms.into_iter().map(|t| t.text).collect(),
            names: names.into_iter().collect(),
        })
    }

    /// Remember files and folders for [`Drive::upload`], which puts them in the folder `into`.
    /// A folder's files are named after it.
    pub fn pick(&mut self, paths: &[PathBuf], into: &str) -> Result<Picked> {
        let into = match into {
            "" => String::new(),
            folder => format!("{folder}/"),
        };
        let (mut picked, mut skipped) = (BTreeMap::new(), Vec::new());
        let mut mailboxes = Vec::new();
        for path in paths {
            let parent = path.parent().context("can't upload a whole disk")?;
            let (files, unreadable) = walk(std::slice::from_ref(path));
            skipped.extend(unreadable);
            for file in files {
                if is_mailbox(&file) {
                    mailboxes.push(file);
                    continue;
                }
                match file.strip_prefix(parent)?.to_str() {
                    Some(name) => {
                        let name = name.replace(MAIN_SEPARATOR, "/");
                        picked.insert(format!("{into}{name}"), file);
                    }
                    None => skipped.push(format!("{file:?}: the name is not valid Unicode")),
                }
            }
        }
        let files = &self.opened()?.files;
        let replaces = picked.keys().filter(|name| files.contains_key(*name));
        let replaces = replaces.map(|name| printable(name)).collect();
        self.picked = picked;
        self.mailboxes = mailboxes;
        let file =
            |path: &PathBuf| printable(&path.file_name().unwrap_or_default().to_string_lossy());
        Ok(Picked {
            count: self.picked.len(),
            mailboxes: self.mailboxes.iter().map(file).collect(),
            replaces,
            skipped: skipped.iter().map(|s| printable(s)).collect(),
        })
    }

    /// Upload what was picked. `progress` is told how many files are done, and of how many if
    /// that is known. Emails in mailboxes go into the folder [`MAIL`].
    pub fn upload(&mut self, progress: impl Fn(usize, Option<usize>)) -> Result<Uploaded> {
        let mailboxes = std::mem::take(&mut self.mailboxes);
        let picked = std::mem::take(&mut self.picked);
        let total = picked.len();
        let changes = picked.into_iter().enumerate().map(|(done, (name, path))| {
            progress(done, Some(total));
            Change::put(name, path)
        });
        let open = self.opened()?;
        let mut skipped = open.client.apply(&mut open.files, changes)?.skipped;
        let mut emails = [0, 0];
        for path in mailboxes {
            let mut mailbox = match Mailbox::open(&path, MAIL, &open.files) {
                Ok(mailbox) => mailbox,
                Err(e) => {
                    skipped.push(format!("{e:#}"));
                    continue;
                }
            };
            let changes = (&mut mailbox).enumerate().map(|(n, email)| {
                progress(emails[0] + n, None);
                email
            });
            skipped.extend(open.client.apply(&mut open.files, changes)?.skipped);
            emails = [emails[0] + mailbox.added, emails[1] + mailbox.known];
        }
        Ok(Uploaded {
            files: open.rows(),
            emails,
            skipped: skipped.iter().map(|s| printable(s)).collect(),
        })
    }

    /// Move files to the bin.
    pub fn remove(&mut self, names: Vec<String>) -> Result<Vec<FileRow>> {
        let open = self.opened()?;
        let changes = names.into_iter().map(|name| Ok(Change::Bin { name }));
        open.client.apply(&mut open.files, changes)?;
        Ok(open.rows())
    }

    pub fn bin(&mut self) -> Result<Vec<BinRow>> {
        let bin = self.opened()?.files.binned();
        let rows = bin.into_iter().map(|(at, replaced, f)| BinRow {
            id: hex(&f.id),
            shown: printable(&f.manifest.name),
            size: f.manifest.size,
            at,
            replaced,
        });
        Ok(rows.collect())
    }

    pub fn restore(&mut self, id: &str) -> Result<Vec<FileRow>> {
        let open = self.opened()?;
        let id = open.files.bin.keys().find(|i| hex(*i) == id).copied();
        let id = id.context("that is not in the bin any more")?;
        open.client
            .apply(&mut open.files, [Ok(Change::Restore { id })])?;
        Ok(open.rows())
    }

    /// Delete these for good. Everything in the bin if None.
    pub fn purge(&mut self, id: Option<&str>) -> Result<()> {
        let open = self.opened()?;
        let ids = open.files.bin.keys().copied();
        let ids = Vec::from_iter(ids.filter(|i| id.is_none_or(|id| hex(i) == id)));
        let changes = ids.into_iter().map(|id| Ok(Change::Purge { id }));
        open.client.apply(&mut open.files, changes)?;
        Ok(())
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

    /// Save a folder in `parent`, and return where it is. Never touches files that are there.
    pub fn download_folder(
        &mut self,
        folder: &str,
        parent: &Path,
        progress: impl Fn(usize, usize),
    ) -> Result<PathBuf> {
        let open = self.opened()?;
        let inside = |name: &String| Some(name.strip_prefix(folder)?.strip_prefix('/')?.to_owned());
        let files = open.files.iter();
        let mut files = Vec::from_iter(files.filter_map(|(name, f)| Some((inside(name)?, f))));
        ensure!(!files.is_empty(), "that folder is gone");
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let top = unused(
            parent,
            &safe_part(folder.rsplit('/').next().unwrap_or(folder)),
        );
        for (done, (name, file)) in files.iter().enumerate() {
            progress(done, files.len());
            let mut parts = Vec::from_iter(name.split('/').map(safe_part));
            let last = parts.pop().context("a file without a name")?;
            let dir = parts.iter().fold(top.clone(), |dir, part| dir.join(part));
            fs::create_dir_all(&dir)
                .map_err(Into::into)
                .and_then(|()| open.client.download(file, &unused(&dir, &last)))
                .with_context(|| format!("stopped at {}, after {done} files", printable(name)))?;
        }
        Ok(top)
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

/// One part of a path, usable on every system. Someone else may have chosen it.
fn safe_part(part: &str) -> String {
    let bad = |c| {
        matches!(
            c,
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\u{fffd}'
        )
    };
    let part = printable(part).replace(bad, "_");
    let part = part.trim_end_matches(['.', ' ']);
    // Windows reads these as devices, whatever comes after the first dot.
    let stem = part.split('.').next().unwrap_or_default().trim_end();
    let stem = stem.to_uppercase();
    let numbered = |s: &str| matches!(s, "COM" | "LPT");
    let device = matches!(&*stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || stem
            .char_indices()
            .nth(3)
            .is_some_and(|(i, _)| numbered(&stem[..i]) && stem[i..].chars().count() == 1);
    match part.is_empty() || device {
        true => format!("_{part}"),
        false => part.into(),
    }
}

/// `name` in `dir`, with a number if something is there already.
pub fn unused(dir: &Path, name: &str) -> PathBuf {
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, format!(".{extension}")),
        _ => (name, String::new()),
    };
    let numbered = (2..).map(|n| dir.join(format!("{stem} ({n}){extension}")));
    let mut names = std::iter::once(dir.join(name)).chain(numbered);
    names
        .find(|path| fs::symlink_metadata(path).is_err())
        .expect("never ends")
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
        let picked = alice.pick(&[path("trip")], "").unwrap();
        assert_eq!((picked.count, picked.replaces.len()), (2, 0));
        let done = alice
            .upload(|done, total| assert!(done < total.unwrap()))
            .unwrap();
        assert_eq!(names(&done.files), ["trip/old/b.txt", "trip/plan.txt"]);
        assert!(done.skipped.is_empty());

        // A file that is gone by the time it is read doesn't stop the others.
        let picked = [path("trip"), path("gone.jpg")];
        assert_eq!(alice.pick(&picked, "").unwrap().count, 3);
        let done = alice.upload(|_, _| ()).unwrap();
        assert_eq!((done.files.len(), done.skipped.len()), (2, 1));
        assert!(done.skipped[0].contains("gone.jpg"));

        // Every word must be in the file, and common words don't count.
        assert_eq!(alice.search("the GAS").unwrap().names.len(), 2);
        let found = alice.search("gas, oil").unwrap();
        assert_eq!(found.words, ["gas", "oil"]);
        assert_eq!(found.names, ["trip/plan.txt"]);
        assert!(alice.search("gas zebra").unwrap().names.is_empty());
        assert!(alice.search("the").is_err());

        // Names count too, also partly, and together with the contents.
        assert_eq!(alice.search("TRIP").unwrap().names.len(), 2);
        assert_eq!(alice.search("pla").unwrap().names, ["trip/plan.txt"]);
        assert_eq!(alice.search("old gas").unwrap().names, ["trip/old/b.txt"]);
        assert_eq!(alice.search("b.").unwrap().names, ["trip/old/b.txt"]);
        assert!(alice.search("old oil").unwrap().names.is_empty());

        // Replacing a file is announced first. Nothing is uploaded twice.
        assert_eq!(alice.pick(&[path("trip")], "").unwrap().replaces.len(), 2);
        alice.open(MAIN).unwrap();
        assert_eq!(
            alice
                .upload(|_, _| panic!("picked nothing"))
                .unwrap()
                .files
                .len(),
            2
        );

        // The save dialog has already asked about replacing the old file.
        fs::write(path("copy"), "old").unwrap();
        alice.download("trip/plan.txt", &path("copy")).unwrap();
        assert_eq!(fs::read(path("copy")).unwrap(), b"gas and oil");
        assert!(alice.download("trip/plan.txt", &path("trip")).is_err());
        let left = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(
            left, 4,
            "server, words, trip and copy, but no partial download"
        );

        // A folder comes back as it was, next to what is there.
        let progress = |done, total| assert!(done < total);
        let at = alice.download_folder("trip", dir.path(), progress).unwrap();
        assert_eq!(at, path("trip (2)"));
        assert_eq!(fs::read(at.join("plan.txt")).unwrap(), b"gas and oil");
        assert_eq!(fs::read(at.join("old/b.txt")).unwrap(), b"gas only");
        let at = alice.download_folder("trip/old", &at, progress).unwrap();
        assert_eq!(at, path("trip (2)/old (2)"));
        assert_eq!(fs::read_dir(at).unwrap().count(), 1);
        for none in ["tri", "trip/plan.txt", ""] {
            assert!(alice.download_folder(none, dir.path(), progress).is_err());
        }

        // Emails in a mailbox come one by one, and only once.
        let mail = "From 1@xxx Tue Mar 05 10:20:30 +0000 2024\nFrom: Asha <a@b.c>\nSubject: Solar\n\nhi\n\n";
        fs::write(path("all.MBOX"), mail).unwrap();
        fs::write(path("bad.mbox"), "junk").unwrap();
        let picked = alice
            .pick(&[path("all.MBOX"), path("bad.mbox")], "trip")
            .unwrap();
        assert_eq!((picked.count, picked.mailboxes.len()), (0, 2));
        let done = alice.upload(|_, total| assert!(total.is_none())).unwrap();
        assert_eq!((done.emails, done.skipped.len()), ([1, 0], 1));
        let found = alice.search("solar asha").unwrap().names;
        assert!(found[0].starts_with("Mail/no date/Asha - Solar ["));
        alice.pick(&[path("all.MBOX")], "").unwrap();
        assert_eq!(alice.upload(|_, _| ()).unwrap().emails, [0, 1]);
        alice.remove(found).unwrap();

        // Uploading into a folder, and deleting one.
        let picked = alice
            .pick(&[path("trip/old"), path("copy")], "trip")
            .unwrap();
        assert_eq!(picked.replaces, ["trip/old/b.txt"]);
        let rows = alice.upload(|_, _| ()).unwrap().files;
        assert_eq!(
            names(&rows),
            ["trip/copy", "trip/old/b.txt", "trip/plan.txt"]
        );
        alice.pick(&[path("copy")], "x/y").unwrap();
        assert_eq!(alice.upload(|_, _| ()).unwrap().files.len(), 4);
        let both = vec!["x/y/copy".into(), "trip/copy".into()];
        assert_eq!(alice.remove(both).unwrap().len(), 2);
        alice.purge(None).unwrap();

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
        assert!(bob.remove(vec!["trip/plan.txt".into()]).is_err());

        assert_eq!(alice.revoke("bob").unwrap().len(), 2);
        assert!(bob.open("alice/main").is_err());
        assert!(bob.search("gas").is_err(), "the old list is gone");
        // The open space uses the new key at once.
        assert_eq!(alice.remove(vec!["trip/plan.txt".into()]).unwrap().len(), 1);
        assert_eq!(alice.search("gas").unwrap().names, ["trip/old/b.txt"]);

        // From the bin and back, and then for good.
        let bin = alice.bin().unwrap();
        assert_eq!((bin.len(), bin[0].replaced), (1, false));
        assert_eq!(alice.restore(&bin[0].id).unwrap().len(), 2);
        assert_eq!(alice.search("gas").unwrap().names.len(), 2);
        assert!(alice.restore(&bin[0].id).is_err() && alice.bin().unwrap().is_empty());
        fs::write(path("trip/plan.txt"), "coal").unwrap();
        alice.pick(&[path("trip")], "").unwrap();
        assert_eq!(alice.upload(|_, _| ()).unwrap().files.len(), 2);
        alice.remove(vec!["trip/plan.txt".into()]).unwrap();
        let bin = alice.bin().unwrap();
        assert_eq!(bin.iter().filter(|b| b.replaced).count(), 1);
        alice.purge(Some(&bin[0].id)).unwrap();
        assert_eq!(alice.bin().unwrap().len(), 1);
        alice.purge(None).unwrap();
        assert!(alice.bin().unwrap().is_empty());
    }

    #[test]
    fn folder_downloads_stay_in_their_folder() {
        for (name, safe) in [
            ("plan.txt", "plan.txt"),
            ("..", "_"),
            (".", "_"),
            ("", "_"),
            ("..\\..\\evil.dll", ".._.._evil.dll"),
            ("C:evil", "C_evil"),
            ("a. . ", "a"),
            ("nul.txt", "_nul.txt"),
            ("com1", "_com1"),
            ("COM\u{b9}.x", "_COM\u{b9}.x"),
            ("common", "common"),
            ("\u{939}\u{93f}.txt", "\u{939}\u{93f}.txt"),
        ] {
            assert_eq!(safe_part(name), safe, "{name:?}");
        }
    }

    #[test]
    fn suggested_names_are_never_paths() {
        assert_eq!(file_name("trip/plan.txt"), "plan.txt");
        assert_eq!(file_name("..\\..\\evil.dll"), "evil.dll");
        assert_eq!(file_name("C:evil"), "evil");
        assert_eq!(file_name("a\u{202e}txt.exe"), "a\u{fffd}txt.exe");
    }
}
