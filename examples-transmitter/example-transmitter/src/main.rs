//! An SSF transmitter with one receiver, see the README of `examples-transmitter`.
//!
//! ```sh
//! cargo run -p example-transmitter
//! curl -s localhost:9003/.well-known/ssf-configuration
//! ```

use easyssf_core::BoxError;
use example_transmitter::{CONFIG, build, transmitter_config};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ServerConfig {
    port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self { port: 9003 }
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    example_support::init_tracing("info,easyssf=debug,example_transmitter=debug");
    let settings = example_support::load(&[CONFIG])?;
    let server: ServerConfig = example_support::section(&settings, "server")?;
    let application = build(&transmitter_config()?)?;
    application.transmitter.start();

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", server.port))
        .await
        .map_err(|error| {
            format!(
                "Could not listen on port {} ({error}); SERVER_PORT chooses another one",
                server.port
            )
        })?;
    tracing::info!(
        "The transmitter example listens on http://localhost:{}, its issuer is {}",
        server.port,
        application.transmitter.issuer()
    );
    axum::serve(listener, application.router.clone())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    application.transmitter.stop().await;
    Ok(())
}
