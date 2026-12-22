use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{IsTerminal, Write, stdin},
    path::{MAIN_SEPARATOR, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use drive_core::{
    account::{self, Account},
    client::{self, Change, Client, Index, printable, walk},
    keywords,
    mail::Mailbox,
    space::{MAIN, ROLLED_BACK, Space},
};

/// End-to-end encrypted drive.
#[derive(Parser)]
struct Args {
    /// Where this device keeps its login. Anyone with this file can read all your files.
    #[arg(long, default_value = "drive.key")]
    key: PathBuf,
    /// Which space to use: NAME for your own, OWNER/NAME for one shared with you
    #[arg(long, default_value = MAIN, global = true)]
    space: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an account, log in, and show the recovery code
    Register(Login),
    /// Log in on this device
    Login(Login),
    /// Log out and delete the login file
    Logout,
    /// Change the password and log out every other device. The recovery code stays the same
    Passwd,
    /// Set a new password with the recovery code, and log out every other device
    Recover(Login),
    /// Make a new recovery code. An earlier one stops working
    RecoveryCode,
    /// Show your user name and the code others check before sharing with you
    Whoami,
    /// List your spaces and the ones shared with you
    Spaces,
    /// Create a space, so that you can share it without sharing your other files
    Create { space: String },
    /// Let someone read and search a space of yours. They can't change it
    Share { space: String, user: String },
    /// Stop sharing with someone. They keep whatever they could already read
    Revoke { space: String, user: String },
    /// Upload files and folders, or new versions of them
    Put {
        /// Don't make .txt, .md and .eml files searchable
        #[arg(long)]
        no_index: bool,
        /// Also give the server an encrypted index, so that `search --on-server` finds these
        /// files. It lets the server learn more (see docs/LEAKAGE.md).
        #[arg(long, conflicts_with = "no_index")]
        index_on_server: bool,
        /// Index with the NAIVE scheme instead. The server can recover the words (see
        /// attack-lab); do not use it for anything private.
        #[arg(long, conflicts_with_all = ["no_index", "index_on_server"])]
        naive_index: bool,
        /// Replace files that exist already, without asking
        #[arg(long)]
        replace: bool,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Add the emails in a mailbox from Gmail's export (.mbox), each as a searchable file.
    /// Emails that are in the drive already are left out
    Import {
        /// The folder in the drive to put them in
        #[arg(long, default_value = "Mail")]
        into: String,
        #[arg(required = true)]
        mailboxes: Vec<PathBuf>,
    },
    /// Download a file by the name `ls` shows
    Get { name: String, out: PathBuf },
    /// Delete files. They stay in the bin until you empty it
    Rm {
        /// Delete them for good at once, without the bin. Versions already in the bin stay
        #[arg(long)]
        forever: bool,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// List deleted files and replaced versions
    Bin,
    /// Take something out of the bin. A file that has its name now goes into the bin instead
    Restore {
        /// The code that `bin` shows
        id: String,
    },
    /// Delete everything in the bin for good
    EmptyBin,
    /// Find files by words in them, or by part of their name. This happens on your device, so
    /// the server doesn't see it
    Search {
        /// Let the server search the contents instead, with Mitra. It doesn't get the words, but can often
        /// work them out (see docs/LEAKAGE.md). Saves a new device a large download. Only
        /// finds files uploaded with --index-on-server
        #[arg(long)]
        on_server: bool,
        /// Let the server search the files uploaded with --naive-index
        #[arg(long, conflicts_with = "on_server")]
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
            let account = account::register(server, user, &password)?;
            save(&args.key, &account)?;
            return show_recovery_code(&account, &password)
                .context("the account works, but has no recovery code yet; run `recovery-code`");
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
        Command::Recover(Login { user, server }) => {
            check_logged_out(&args.key)?;
            let code = password("Recovery code: ")?;
            return save(
                &args.key,
                &account::recover(server, user, &code, &new_password()?)?,
            );
        }
        Command::RecoveryCode => {
            let account = load(&args.key)?;
            return show_recovery_code(&account, &password("Current password: ")?);
        }
        Command::Logout => {
            // Delete the file even if the server can't be reached.
            let result = load(&args.key)?.logout();
            fs::remove_file(&args.key)?;
            // Nobody can read them without the login, so failing to delete them does no harm.
            let _ = fs::remove_dir_all(saved_words(&args.key));
            return result.context("logged out here, but the server still has the session");
        }
        Command::Keywords { paths } => {
            let (paths, skipped) = walk(paths);
            for path in paths {
                let words = Vec::from_iter(keywords::of_file(&path, &fs::read(&path)?));
                println!("{}\t{}", path.display(), words.join(" "));
            }
            return report_skipped(&skipped);
        }
        Command::Whoami => {
            let me = load(&args.key)?.me()?;
            println!("{}\nsharing code: {}", me.user, me.code());
            return Ok(());
        }
        Command::Spaces => return list_spaces(&load(&args.key)?),
        Command::Create { space } => {
            let created = load(&args.key)?.create_space(space)?;
            ensure!(created, "you already have a space named {space}");
            return Ok(());
        }
        Command::Share { space, user } => {
            let account = load(&args.key)?;
            let space = account.space(space)?;
            return share(&account, &space, user);
        }
        Command::Revoke { space, user } => {
            let account = load(&args.key)?;
            account.revoke(&account.space(space)?, user)?;
            println!(
                "{user} can't read anything added from now on, but may have kept copies of \
                 what was there before"
            );
            return Ok(());
        }
        _ => {}
    }
    let account = load(&args.key)?;
    let client = Client::new(&account, &account.space(&args.space)?)?;
    let mut files = client.list()?;
    match args.command {
        Command::Register(_)
        | Command::Login(_)
        | Command::Logout
        | Command::Passwd
        | Command::Recover(_)
        | Command::RecoveryCode
        | Command::Whoami
        | Command::Spaces
        | Command::Create { .. }
        | Command::Share { .. }
        | Command::Revoke { .. }
        | Command::Keywords { .. } => unreachable!(),
        Command::Put {
            no_index,
            index_on_server,
            naive_index,
            replace,
            paths,
        } => {
            let mut named = Vec::new();
            let (paths, mut skipped) = walk(&paths);
            for path in paths {
                match path.to_str() {
                    Some(name) => named.push((name.replace(MAIN_SEPARATOR, "/"), path)),
                    None => skipped.push(format!("{path:?}: the name is not valid Unicode")),
                }
            }
            if !replace {
                ask_to_replace(named.iter().filter(|(name, _)| files.contains_key(name)))?;
            }
            let total = named.len();
            let changes = named.into_iter().map(|(name, path)| {
                let mut change = Change::put(name, path)?;
                if let Change::Put {
                    keywords, index, ..
                } = &mut change
                {
                    *index = match (index_on_server, naive_index) {
                        (true, _) => Index::Mitra,
                        (_, true) => Index::Naive,
                        _ => Index::Device,
                    };
                    if no_index {
                        keywords.clear();
                    }
                }
                Ok(change)
            });
            let done = client.apply(&mut files, changes)?;
            println!(
                "{} files, {} changed: {} chunks uploaded, {} unchanged",
                total - done.skipped.len(),
                done.changed_files,
                done.new_chunks,
                done.reused_chunks
            );
            skipped.extend(done.skipped);
            report_skipped(&skipped)?;
        }
        Command::Import { into, mailboxes } => {
            let mut skipped = Vec::new();
            for path in mailboxes {
                let mut mailbox = Mailbox::open(&path, &into, &files)?;
                let emails = (&mut mailbox).enumerate().map(|(n, email)| {
                    if n > 0 && n % 1000 == 0 {
                        eprintln!("{n} emails so far");
                    }
                    email
                });
                skipped.extend(client.apply(&mut files, emails)?.skipped);
                println!(
                    "{}: {} emails added to {}, {} were there already",
                    path.display(),
                    mailbox.added,
                    printable(&into),
                    mailbox.known
                );
            }
            report_skipped(&skipped)?;
        }
        Command::Rm { forever, names } => {
            let change = |name| match forever {
                true => Change::Remove { name },
                false => Change::Bin { name },
            };
            let names = BTreeSet::from_iter(names);
            client.apply(&mut files, names.into_iter().map(|name| Ok(change(name))))?;
        }
        Command::Bin => {
            for (at, replaced, f) in files.binned() {
                println!(
                    "{}  {:>12}  {} {}  {}",
                    &hex::encode(f.id)[..CODE],
                    f.manifest.size,
                    if replaced { "replaced" } else { "deleted" },
                    ago(at),
                    printable(&f.manifest.name)
                );
            }
        }
        Command::Restore { id } => {
            let ids = files.bin.keys();
            let ids = Vec::from_iter(ids.filter(|i| hex::encode(i).starts_with(&id)).copied());
            ensure!(
                !id.is_empty() && !ids.is_empty(),
                "nothing in the bin has that code"
            );
            ensure!(
                ids.len() == 1,
                "more than one thing in the bin starts with that"
            );
            let name = files.bin[&ids[0]].manifest.name.clone();
            client.apply(&mut files, [Ok(Change::Restore { id: ids[0] })])?;
            println!("restored {}", printable(&name));
        }
        Command::EmptyBin => {
            let question = format!(
                "This can't be undone. Type yes to delete {} files and old versions for good: ",
                files.bin.len()
            );
            ensure!(
                files.bin.is_empty() || yes(&question)?,
                "nothing was deleted"
            );
            let ids = Vec::from_iter(files.bin.keys().copied());
            client.apply(
                &mut files,
                ids.into_iter().map(|id| Ok(Change::Purge { id })),
            )?;
        }
        Command::Get { name, out } => {
            let file = files
                .get(&name)
                .with_context(|| format!("no file named {name}"))?;
            client.download(file, &out)?;
        }
        Command::Search {
            on_server,
            naive_index,
            words,
        } => {
            let (words, found) = if naive_index || on_server {
                let words = keywords::of_query(&words)?;
                let found = match on_server {
                    true => client.search(&files, &words)?,
                    false => words
                        .iter()
                        .map(|w| client.naive_search(&files, w))
                        .collect::<Result<_>>()?,
                };
                (words, found)
            } else {
                client.load_words(&mut files, &saved_words(&args.key))?;
                let terms = keywords::terms(&words);
                let found = client::find_anywhere(&files, &terms)?;
                let nothing = found.iter().all(BTreeSet::is_empty);
                let common = !terms.iter().any(|t| t.in_contents);
                ensure!(!(nothing && common), keywords::TOO_COMMON);
                let words = terms.into_iter().map(|t| t.text).collect();
                (words, found.into_iter().map(Vec::from_iter).collect())
            };
            for (word, names) in words.iter().zip(found) {
                println!("{word}: {} files", names.len());
                for name in names {
                    println!("  {}", printable(&name));
                }
            }
        }
        Command::Ls => {
            let mut files: Vec<_> = files.values().collect();
            files.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
            for f in files {
                println!(
                    "{:>12}  v{}  {}",
                    f.manifest.size,
                    f.version,
                    printable(&f.manifest.name)
                );
            }
        }
    }
    Ok(())
}

fn list_spaces(account: &Account) -> Result<()> {
    let spaces = account.spaces()?;
    if !spaces.rolled_back.is_empty() {
        eprintln!("{ROLLED_BACK}");
    }
    for space in &spaces.readable {
        let users = space.members.iter().flatten().map(|m| m.user.as_str());
        let users = Vec::from_iter(users).join(", ");
        let shared = match (&space.members, users.is_empty()) {
            (None, _) => "read-only".into(),
            (_, true) => "not shared".into(),
            _ => format!("shared with {users}"),
        };
        println!("{}  ({shared})", space.label());
    }
    for owner in &spaces.unreadable {
        println!("a space of {owner} can't be opened: its keys are damaged or not meant for you");
    }
    Ok(())
}

fn share(account: &Account, space: &Space, user: &str) -> Result<()> {
    let member = account.look_up(user)?;
    println!("{user}'s sharing code: {}", member.code());
    println!("Ask {user} to run `whoami`. If it shows another code, the server is cheating: stop.");
    println!(
        "{user} will be able to read every file in {}, and to find out which words files you \
         deleted from it contained. That includes files in its bin, until you empty it.",
        space.name
    );
    ensure!(
        yes("Do the codes match? Type yes to share: ")?,
        "not shared"
    );
    account.share(space, member)
}

/// Fails if anything was skipped, so that a script notices.
fn report_skipped(skipped: &[String]) -> Result<()> {
    for reason in skipped {
        eprintln!("skipped {}", printable(reason));
    }
    ensure!(skipped.is_empty(), "{} could not be read", skipped.len());
    Ok(())
}

fn ask_to_replace<'a>(existing: impl Iterator<Item = &'a (String, PathBuf)>) -> Result<()> {
    const SHOWN: usize = 10;
    let names = Vec::from_iter(existing.map(|(name, _)| printable(name)));
    if names.is_empty() {
        return Ok(());
    }
    println!("These files are in the drive already:");
    for name in names.iter().take(SHOWN) {
        println!("  {name}");
    }
    if names.len() > SHOWN {
        println!("  and {} more", names.len() - SHOWN);
    }
    let question =
        "Where the contents differ, the old ones go to the bin. Type yes to replace them: ";
    ensure!(yes(question)?, "nothing was uploaded");
    Ok(())
}

/// Characters of a file's ID that `bin` shows. Enough to tell a few thousand files apart.
const CODE: usize = 8;

fn ago(at: u64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let seconds = now.unwrap_or_default().as_secs().saturating_sub(at);
    match seconds {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", seconds / 60),
        3600..86400 => format!("{} h ago", seconds / 3600),
        _ => format!("{} days ago", seconds / 86400),
    }
}

/// Whether the answer is yes. Without anyone to answer, as in a script, it isn't.
fn yes(question: &str) -> Result<bool> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    stdin().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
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

fn show_recovery_code(account: &Account, password: &str) -> Result<()> {
    println!("recovery code: {}", account.new_recovery_code(password)?);
    println!(
        "Write it down and keep it somewhere safe. It is shown only once. Never read it out: anyone who has it can \
         open your files. Without it, a forgotten password means your files are lost."
    );
    Ok(())
}

fn new_password() -> Result<String> {
    let new = password("New password: ")?;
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
// The desktop app uses the system keychain.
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

/// The folder for the word lists and other things this device keeps, next to its login.
fn saved_words(key: &Path) -> PathBuf {
    key.with_extension("key-words")
}

fn load(path: &Path) -> Result<Account> {
    let bytes = fs::read(path)
        .with_context(|| format!("can't read {path:?}; run `register` or `login` first"))?;
    let account: Result<Account, _> = postcard::from_bytes(&bytes);
    let mut account = account.with_context(|| format!("{path:?} is not a login file"))?;
    account.device = Some(saved_words(path));
    Ok(account)
}
