//! How the request of a push is sent so that its receiver takes it for authorized
//! (`SsfPushAuthorizer` of the Java library).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};

use crate::registration::SsfReceiverRegistration;

/// The stream a push is for, and what the transmitter adds to the request.
#[derive(Clone)]
pub struct SsfPushContext {
    /// The issuer of the transmitter.
    pub issuer: String,
    /// The name of the receiver of the stream.
    pub receiver: String,
    /// The identifier of the stream.
    pub stream_id: String,
    /// What the transmitter knows of the receiver, `None` for one that is not registered.
    pub registration: Option<SsfReceiverRegistration>,
    pub(crate) authorization_header: Option<String>,
    /// The headers that carry the trace context of the transmitter to the receiver
    /// (`traceparent`, `tracestate`); empty unless the registration of the receiver says that
    /// its pushes carry it and the transmitter is traced. The request that is handed over has
    /// them already.
    pub trace_headers: std::collections::BTreeMap<String, String>,
}

impl SsfPushContext {
    /// The `Authorization` header the receiver named for the stream (SSF 1.0, section 6.1.1), as
    /// the [`SsfSecretStore`](crate::SsfSecretStore) of the transmitter has it; `None` if it
    /// named none.
    pub fn authorization_header(&self) -> Option<&str> {
        self.authorization_header.as_deref()
    }
}

/// Without the `Authorization` header, which is a secret.
impl fmt::Debug for SsfPushContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsfPushContext")
            .field("issuer", &self.issuer)
            .field("receiver", &self.receiver)
            .field("stream_id", &self.stream_id)
            .field("registered", &self.registration.is_some())
            .field(
                "authorization_header",
                &self.authorization_header.as_ref().map_or("(none)", |_| "(set)"),
            )
            .field("trace_headers", &self.trace_headers.keys())
            .finish()
    }
}

/// Sends the request of a push in the way its receiver takes it for authorized. SSF knows one
/// way, the `Authorization` header the receiver names for its stream (SSF 1.0, section 6.1.1),
/// which [`SsfHeaderPushAuthorizer`] adds and which is the default. RFC 8935, section 3 leaves
/// the rest to the two sides: a receiver may want an access token the transmitter gets for
/// itself, a proof of possession with a nonce it hands out (DPoP, RFC 9449), or a client
/// certificate of its own.
///
/// So an authorizer is handed the whole exchange: the request, as the transmitter made it and
/// without any authorization, the stream it is for, and the client to send it with. It may add
/// headers, send with another client (one that presents a certificate for this receiver), and
/// send again when the first answer asks for something, such as a nonce. What it returns is the
/// answer the transmitter judges the push by (RFC 8935, sections 2.2 to 2.4).
///
/// It is called for every push, with the
/// [push timeout](crate::SsfOutboxSettings::push_timeout) for all it does.
#[async_trait]
pub trait SsfPushAuthorizer: Send + Sync + 'static {
    /// Sends a push and returns the answer of the receiver.
    ///
    /// # Errors
    ///
    /// If the receiver could not be reached, or what authorizes the push could not be had: the
    /// push has failed and is tried again. An
    /// [`SsfHttpError`](easyssf_core::http::SsfHttpError) is kept with the entry of the outbox
    /// in its words; of any other error, whose text may name the push endpoint with its query,
    /// nothing is.
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError>;
}

#[async_trait]
impl<T: SsfPushAuthorizer> SsfPushAuthorizer for Arc<T> {
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        (**self).push(request, context, client).await
    }
}

#[async_trait]
impl SsfPushAuthorizer for Arc<dyn SsfPushAuthorizer> {
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        (**self).push(request, context, client).await
    }
}

/// Sends the `Authorization` header the receiver named for its stream, and none if it named
/// none: what a transmitter does unless it is given another [`SsfPushAuthorizer`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SsfHeaderPushAuthorizer;

#[async_trait]
impl SsfPushAuthorizer for SsfHeaderPushAuthorizer {
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        let request = match context.authorization_header() {
            Some(header) => request.with_header("Authorization", header),
            None => request,
        };
        client.execute(request).await
    }
}
