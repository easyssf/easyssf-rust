//! A receiver and a transmitter in one application, see the README of `examples-transmitter`.
//!
//! ```sh
//! cargo run -p example-relay      # behind the Keycloak of examples-receiver/keycloak
//! ```

use easyssf_core::BoxError;
use example_relay::{CONFIG, build, configuration};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ServerConfig {
    port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self { port: 8082 }
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    example_support::init_tracing("info,easyssf=debug,example_relay=debug");
    let settings = example_support::load(&[CONFIG])?;
    let server: ServerConfig = example_support::section(&settings, "server")?;
    let (shared, receiver, transmitter) = configuration()?;
    let application = build(shared, receiver, &transmitter, None)?;
    application.start();

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", server.port))
        .await
        .map_err(|error| {
            format!(
                "Could not listen on port {} ({error}); SERVER_PORT chooses another one",
                server.port
            )
        })?;
    tracing::info!(
        "The relay example listens on http://localhost:{}, its issuer is {}",
        server.port,
        application.transmitter.issuer()
    );
    axum::serve(listener, application.router.clone())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    application.shutdown().await;
    Ok(())
}
