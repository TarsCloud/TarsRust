use tars_core::Result;
use tars_interop::run_rust_client_suite;

#[tokio::main]
async fn main() -> Result<()> {
    let host_port = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:18081".to_string());
    run_rust_client_suite(&host_port).await?;
    println!("RUST_CLIENT_OK {}", host_port);
    Ok(())
}
