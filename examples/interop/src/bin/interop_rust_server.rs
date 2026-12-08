use tars_core::Result;
use tars_interop::interop::interop_app::InteropServiceServant;
use tars_interop::{InteropServiceImpl, SERVANT_OBJ};
use tars_rpc::Application;

#[tokio::main]
async fn main() -> Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:18081".to_string());

    let app = Application::new();
    app.add_servant(
        SERVANT_OBJ,
        InteropServiceServant::new(InteropServiceImpl::default()),
        &addr,
    )?;
    println!("READY {}", addr);
    app.run().await?;
    Ok(())
}
