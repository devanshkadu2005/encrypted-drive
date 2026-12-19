use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{IsTerminal, Write, stdin},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use drive_core::{
    account::{self, Account},
    client::{Change, Client},
    keywords,
};

/// End-to-end encrypted drive.
#[derive(Parser)]
struct Args {
    /// Where this device keeps its login. Anyone with this file can read all your files.
    #[arg(long, default_value = "drive.key")]
    key: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an account and log in. A forgotten password can't be reset
    Register(Login),
    /// Log in on this device
    Login(Login),
    /// Log out and delete the login file
    Logout,
    /// Change the password and log out every other device
    Passwd,
    /// Upload files and folders, or new versions of them
    Put {
        /// Don't make .txt, .md and .eml files searchable
        #[arg(long)]
        no_index: bool,
        /// Index with the NAIVE scheme instead. The server can recover the words (see
        /// attack-lab); do not use it for anything private.
        #[arg(long, conflicts_with = "no_index")]
        naive_index: bool,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Download a file by the name `ls` shows
    Get { name: String, out: PathBuf },
    /// Delete files
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Find files by word
    Search {
        /// Search files uploaded with --naive-index instead
        #[arg(long)]
        naive_index: bool,
        #[arg(required = true)]
        words: Vec<String>,
    },
    /// Print the words files would be indexed under, without uploading anything
    Keywords { paths: Vec<PathBuf> },
    /// List files
    Ls,
}

#[derive(clap::Args)]
struct Login {
    user: String,
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    match &args.command {
        Command::Register(Login { user, server }) => {
            check_logged_out(&args.key)?;
            let password = new_password()?;
            return save(&args.key, &account::register(server, user, &password)?);
        }
        Command::Login(Login { user, server }) => {
            check_logged_out(&args.key)?;
            let password = password("Password: ")?;
            return save(&args.key, &account::login(server, user, &password)?);
        }
        Command::Passwd => {
            let old = password("Current password: ")?;
            let account = load(&args.key)?.change_password(&old, &new_password()?)?;
            return save(&args.key, &account);
        }
        Command::Logout => {
            // Delete the file even if the server can't be reached.
            let result = load(&args.key)?.logout();
            fs::remove_file(&args.key)?;
            return result.context("logged out here, but the server still has the session");
        }
        Command::Keywords { paths } => {
            for path in walk(paths)? {
                let words = Vec::from_iter(keywords::of_file(&path, &fs::read(&path)?));
                println!("{}\t{}", path.display(), words.join(" "));
            }
            return Ok(());
        }
        _ => {}
    }
    let client = Client::new(&load(&args.key)?)?;
    let mut files = client.list()?;
    match args.command {
        Command::Register(_)
        | Command::Login(_)
        | Command::Logout
        | Command::Passwd
        | Command::Keywords { .. } => unreachable!(),
        Command::Put {
            no_index,
            naive_index,
            paths,
        } => {
            let paths = walk(&paths)?;
            let total = paths.len();
            let changes = paths.into_iter().map(|path| {
                let name = path
                    .to_str()
                    .with_context(|| format!("{path:?} is not valid Unicode"))?
                    .replace('\\', "/");
                // ponytail: reads a searchable file whole; stream it if huge text files matter.
                let keywords = match keywords::supports(&path) && !no_index {
                    true => keywords::of_file(&path, &fs::read(&path)?),
                    false => BTreeSet::new(),
                };
                Ok(Change::Put {
                    name,
                    path,
                    keywords,
                    naive: naive_index,
                })
            });
            let done = client.apply(&mut files, changes)?;
            println!(
                "{total} files, {} changed: {} chunks uploaded, {} unchanged",
                done.changed_files, done.new_chunks, done.reused_chunks
            );
        }
        Command::Rm { names } => {
            let names = BTreeSet::from_iter(names);
            let changes = names.into_iter().map(|name| Ok(Change::Remove { name }));
            client.apply(&mut files, changes)?;
        }
        Command::Get { name, out } => {
            let file = files
                .get(&name)
                .with_context(|| format!("no file named {name}"))?;
            client.download(file, &out)?;
        }
        Command::Search { naive_index, words } => {
            let found = match naive_index {
                true => words
                    .iter()
                    .map(|w| client.naive_search(&files, w))
                    .collect(),
                false => client.search(&files, &words),
            };
            for (word, names) in words.iter().zip(found?) {
                println!("{word}: {} files", names.len());
                for name in names {
                    println!("  {name}");
                }
            }
        }
        Command::Ls => {
            let mut files: Vec<_> = files.into_values().collect();
            files.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
            for f in files {
                println!(
                    "{:>12}  v{}  {}",
                    f.manifest.size, f.version, f.manifest.name
                );
            }
        }
    }
    Ok(())
}

/// Every file in `paths`, looking inside folders. Sorted, so runs are repeatable.
fn walk(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_dir() {
            let entries: std::io::Result<Vec<_>> =
                fs::read_dir(path)?.map(|e| Ok(e?.path())).collect();
            let mut entries = entries?;
            entries.sort();
            files.extend(walk(&entries)?);
        } else {
            files.push(path.clone());
        }
    }
    Ok(files)
}

/// Asks on the terminal without showing the input. In scripts, reads a line instead.
fn password(prompt: &str) -> Result<String> {
    if stdin().is_terminal() {
        return Ok(rpassword::prompt_password(prompt)?);
    }
    let mut line = String::new();
    stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

fn new_password() -> Result<String> {
    let new = password("New password (it can't be reset if you forget it): ")?;
    if stdin().is_terminal() {
        ensure!(new == password("Again: ")?, "the passwords differ");
    }
    Ok(new)
}

fn check_logged_out(path: &Path) -> Result<()> {
    ensure!(!path.exists(), "{path:?} exists; run `logout` first");
    Ok(())
}

// ponytail: protected only by file permissions, like an SSH key without a passphrase.
// The desktop app (M6) can use the system keychain.
fn save(path: &Path, account: &Account) -> Result<()> {
    let tmp = path.with_extension("key-tmp");
    let _ = fs::remove_file(&tmp); // left by a crash; a new file gets the right permissions
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&tmp)
        .with_context(|| format!("can't create {tmp:?}"))?;
    file.write_all(&postcard::to_stdvec(account)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    println!("logged in as {}", account.user);
    Ok(())
}

fn load(path: &Path) -> Result<Account> {
    let bytes = fs::read(path)
        .with_context(|| format!("can't read {path:?}; run `register` or `login` first"))?;
    postcard::from_bytes(&bytes).with_context(|| format!("{path:?} is not a login file"))
}
