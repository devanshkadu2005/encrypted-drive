use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use drive_core::{
    client::Client,
    crypto::{SpaceKey, random},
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
    /// Upload files, or new versions of them
    Put {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Download a file by the name `ls` shows
    Get { name: String, out: PathBuf },
    /// List files
    Ls,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Command::Init = args.command {
        return init(&args.key);
    }
    let client = Client::new(&args.server, &load_key(&args.key)?);
    let mut files = client.list()?;
    match args.command {
        Command::Init => unreachable!(),
        Command::Put { paths } => {
            for path in paths {
                let name = path
                    .to_str()
                    .with_context(|| format!("{path:?} is not valid Unicode"))?
                    .replace('\\', "/");
                let up = client.put(&mut files, &name, &path)?;
                println!(
                    "{name}: {} chunks uploaded, {} unchanged",
                    up.new_chunks, up.reused_chunks
                );
            }
        }
        Command::Get { name, out } => {
            let file = files
                .get(&name)
                .with_context(|| format!("no file named {name}"))?;
            client.download(file, &out)?;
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
