use std::path::Path;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let data = args.next().unwrap_or_else(|| "server-data".into());
    let port: u16 = args.next().map_or(Ok(8080), |p| p.parse())?;
    let app = drive_server::app(Path::new(&data))?;
    // Localhost only: there is no login until M4.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
