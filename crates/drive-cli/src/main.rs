use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use drive_core::{
    client::{Change, Client},
    crypto::{SpaceKey, random},
    keywords,
};

/// End-to-end encrypted drive.
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    /// The space key. Anyone with this file can read everything; losing it loses everything.
    #[arg(long, default_value = "drive.key")]
    key: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new key file
    Init,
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

fn main() -> Result<()> {
    let args = Args::parse();
    match &args.command {
        Command::Init => return init(&args.key),
        Command::Keywords { paths } => {
            for path in walk(paths)? {
                let words = Vec::from_iter(keywords::of_file(&path, &fs::read(&path)?));
                println!("{}\t{}", path.display(), words.join(" "));
            }
            return Ok(());
        }
        _ => {}
    }
    let client = Client::new(&args.server, &load_key(&args.key)?);
    let mut files = client.list()?;
    match args.command {
        Command::Init | Command::Keywords { .. } => unreachable!(),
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

// ponytail: the key is stored unencrypted until M4 wraps it under the login.
fn init(path: &Path) -> Result<()> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("can't create {path:?}"))?;
    file.write_all(&random::<32>())?;
    file.sync_all()?;
    println!(
        "created {}. Back it up: without it your files are lost.",
        path.display()
    );
    Ok(())
}

fn load_key(path: &Path) -> Result<SpaceKey> {
    let bytes = fs::read(path).with_context(|| format!("can't read {path:?}; run `init` first"))?;
    let key = bytes
        .try_into()
        .map_err(|_| anyhow!("{path:?} is not a key file"))?;
    Ok(SpaceKey(key))
}
