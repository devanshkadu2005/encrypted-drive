use std::path::PathBuf;

use clap::Parser;

/// Storage server. It only ever sees ciphertext.
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "server-data")]
    data: PathBuf,
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Record every search, as an honest-but-curious server would (for the attack lab)
    #[arg(long)]
    curious: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let app = drive_server::app(&args.data, args.curious)?;
    // Localhost only: there is no login until M4.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
