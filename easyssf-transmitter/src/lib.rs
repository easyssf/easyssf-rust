//! A minimal OpenID Shared Signals Framework transmitter (SSF 1.0).
//!
//! **A proof of concept, not published.** Its purpose is to use the types of `easyssf-core` from
//! the producing side before easyssf 1.0 fixes them, and to be something the receiver can be
//! tested against. It is built and tested with the workspace and not released to crates.io;
//! nothing about it is stable. Everything is in memory: streams and undelivered SETs are gone
//! with the process.
//!
//! What it does:
//!
//! - publishes the transmitter metadata (SSF 1.0, section 7) and its JWK Set;
//! - lets a receiver create, read, update, replace and delete its stream, read and set its
//!   status, add and remove subjects, and ask for a verification event (section 8.1);
//! - authenticates receivers by a fixed bearer token or by a JWT access token (RFC 9068), with
//!   read or manage access (`ssf.read`, `ssf.manage`);
//! - signs one SET per event and stream (RFC 8417) and delivers it polled (RFC 8936) or pushed
//!   (RFC 8935), through an outbox: a failed push is tried again with a backoff, a receiver that
//!   answers `Retry-After` is waited for, a SET that cannot be delivered is given up and kept for
//!   a while, and a SET the receiver reports an error for is not sent again.
//!
//! ```
//! use easyssf_core::event::subjects;
//! use easyssf_core::{SsfGenericEvent, SsfSubject};
//! use easyssf_transmitter::{
//!     FixedTokenSsfReceiverAuthenticator, JwtSsfSetSigner, SsfTransmitter, SsfTransmitterEndpoints,
//!     SsfTransmitterSettings,
//! };
//!
//! # async fn example(http: impl easyssf_core::http::SsfHttpClient) -> Result<(), Box<dyn std::error::Error>> {
//! let settings = SsfTransmitterSettings {
//!     events_supported: vec!["CaepSessionRevoked".to_owned(), "CaepCredentialChange".to_owned()],
//!     ..SsfTransmitterSettings::new("https://idp.example")
//! };
//! let transmitter = SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
//!     .http_client(http)
//!     .build()?;
//! // whatever serves HTTP hands the requests to the endpoints
//! let endpoints = SsfTransmitterEndpoints::new(
//!     transmitter.clone(),
//!     FixedTokenSsfReceiverAuthenticator::new("receiver", "its-access-token"),
//! );
//! transmitter.start();
//!
//! // when a session ends
//! let event = SsfGenericEvent::of("CaepSessionRevoked", None).unwrap();
//! let subject = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
//! transmitter.publish(&event, &subject).await?;
//! # let _ = endpoints;
//! # Ok(())
//! # }
//! ```
//!
//! See the README of the crate for what it leaves out.

mod auth;
pub mod endpoints;
mod error;
mod outbox;
pub mod patterns;
mod settings;
mod signer;
mod stream;
mod subjects;
mod transmitter;

pub use auth::{
    AnyOfSsfReceiverAuthenticator, FixedTokenSsfReceiverAuthenticator, JwtSsfReceiverAuthenticator, SsfAuthentication,
    SsfAuthenticationRequest, SsfAuthorizationServerMetadata, SsfReceiverAccess, SsfReceiverAuthenticator, allows_url,
};
pub use endpoints::{SsfEndpointRequest, SsfEndpointResponse, SsfTransmitterEndpoints};
pub use error::{SsfTransmitterError, SsfTransmitterErrorReason};
pub use outbox::{SsfDeadLetterCause, SsfOutboxEntry, SsfOutboxStatus};
pub use settings::{Clock, SsfDefaultSubjects, SsfOutboxSettings, SsfTransmitterSettings};
pub use signer::{JwtSsfSetSigner, SsfSetSigner};
pub use stream::SsfEventStream;
pub use transmitter::{
    SsfDrainSummary, SsfPublication, SsfPublishError, SsfPushEndpointPolicy, SsfTransmitter, SsfTransmitterBuilder,
};
