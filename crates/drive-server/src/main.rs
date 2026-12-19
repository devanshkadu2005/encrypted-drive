use std::path::PathBuf;

use clap::Parser;

/// Storage server. It only ever sees ciphertext.
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "server-data")]
    data: PathBuf,
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Let anyone who can reach the server create an account
    #[arg(long)]
    allow_signup: bool,
    /// Record every search, as an honest-but-curious server would (for the attack lab)
    #[arg(long)]
    curious: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let app = drive_server::app(
        &args.data,
        drive_server::Options {
            allow_signup: args.allow_signup,
            curious: args.curious,
        },
    )?;
    // Localhost only: this is plain HTTP. A TLS proxy makes it reachable from elsewhere.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
