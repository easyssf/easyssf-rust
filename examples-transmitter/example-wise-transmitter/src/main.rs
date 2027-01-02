//! A transmitter for workload identity events, see the README of `examples-transmitter`.
//!
//! ```sh
//! cargo run -p example-wise-transmitter
//! curl -s localhost:9005/.well-known/ssf-configuration
//! ```

use easyssf_core::BoxError;
use example_wise_transmitter::{CONFIG, build, configuration};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ServerConfig {
    port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self { port: 9005 }
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    example_support::init_tracing("info,easyssf=debug,example_wise_transmitter=debug");
    let settings = example_support::load(&[CONFIG])?;
    let server: ServerConfig = example_support::section(&settings, "server")?;
    let (example, shared, transmitter) = configuration()?;
    let application = build(&example, &shared, &transmitter)?;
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
        "The WISE transmitter example listens on http://localhost:{} for the trust domain {}",
        server.port,
        example.trust_domain
    );
    axum::serve(listener, application.router.clone())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    application.transmitter.stop().await;
    Ok(())
}
