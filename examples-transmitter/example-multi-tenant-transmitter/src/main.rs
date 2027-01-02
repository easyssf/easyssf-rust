//! A transmitter for each tenant, see the README of `examples-transmitter`.
//!
//! ```sh
//! cargo run -p example-multi-tenant-transmitter
//! curl -s localhost:9002/admin/tenants
//! ```

use easyssf_core::BoxError;
use example_multi_tenant_transmitter::{CONFIG, build, configuration};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ServerConfig {
    port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self { port: 9002 }
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    example_support::init_tracing("info,easyssf=debug,example_multi_tenant_transmitter=debug");
    let settings = example_support::load(&[CONFIG])?;
    let server: ServerConfig = example_support::section(&settings, "server")?;
    let application = build(&configuration()?)?;

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", server.port))
        .await
        .map_err(|error| {
            format!(
                "Could not listen on port {} ({error}); SERVER_PORT chooses another one",
                server.port
            )
        })?;
    tracing::info!(
        "The multi-tenant transmitter example listens on http://localhost:{}",
        server.port
    );
    axum::serve(listener, application.router.clone())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    application.tenants.stop().await;
    Ok(())
}
