//! Push delivery (RFC 8935) without the HTTP: header and body in, status and body out.

use std::sync::Arc;

use easyssf_core::SsfDeliveryMethod;
use serde_json::json;
use subtle::ConstantTimeEq;

use crate::metrics::{NoopSsfReceiverMetrics, SsfReceiverMetrics, SsfSetOutcome};
use crate::set::{SsfErrorCode, SsfSetProcessingError, SsfSetProcessor, SsfSetVerificationError, unverified_issuer};

/// The response to a push request (RFC 8935, section 2.2 to 2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfPushResponse {
    /// The HTTP status.
    pub status: u16,
    /// The JSON error document, `None` if the response has no body; send it with the
    /// [`CONTENT_TYPE`](Self::CONTENT_TYPE) and [`CONTENT_LANGUAGE`](Self::CONTENT_LANGUAGE)
    /// headers.
    pub body: Option<String>,
}

impl SsfPushResponse {
    /// The content type of the body.
    pub const CONTENT_TYPE: &'static str = "application/json";
    /// The language of the description in the body, to be sent as `Content-Language` header (RFC
    /// 8935, section 2.3).
    pub const CONTENT_LANGUAGE: &'static str = "en";

    /// Whether the SET was accepted.
    pub fn is_accepted(&self) -> bool {
        self.status == 202
    }

    fn error(status: u16, code: &str, description: &str) -> Self {
        Self {
            status,
            body: Some(json!({ "err": code, "description": description }).to_string()),
        }
    }

    fn status(status: u16) -> Self {
        Self { status, body: None }
    }

    /// The response to a request whose body is larger than
    /// [`SsfPushHandler::MAX_SET_SIZE`], for an endpoint that stops reading there: `413` with
    /// `invalid_request`, as [`SsfPushHandler::handle`] answers a body of that size.
    pub fn too_large() -> Self {
        Self::error(413, SsfErrorCode::InvalidRequest.as_str(), "The SET is too large")
    }

    fn unauthenticated() -> Self {
        Self::error(
            401,
            SsfPushHandler::AUTHENTICATION_FAILED,
            "The transmitter could not be authenticated",
        )
    }
}

/// The `Authorization` header a transmitter has to send, by the issuer of its SETs.
pub type ExpectedAuthorizationHeaders = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Clone)]
enum ExpectedHeader {
    Fixed(Option<Arc<str>>),
    ByIssuer(ExpectedAuthorizationHeaders),
}

/// Handles SETs delivered using HTTP push (RFC 8935), independent of the web framework: call
/// [`handle`](Self::handle) from the endpoint the transmitter posts SETs to and send the returned
/// response.
///
/// A SET is verified and handled before it is acknowledged with `202 Accepted`. Invalid SETs are
/// rejected with `400 Bad Request` and an error document. When the SET could not be processed for
/// a reason the transmitter is not responsible for (its keys are temporarily not retrievable, an
/// event handler failed) a `5xx` status asks it to deliver the SET again.
///
/// One endpoint can serve all transmitters of a receiver, as the `iss` of a SET tells its
/// transmitter: [`handle`](Self::handle). A receiver may as well give every transmitter an
/// endpoint of its own, a path with the name of the transmitter for instance, and call
/// [`handle_for`](Self::handle_for) with the issuer of the transmitter the endpoint belongs to.
#[derive(Clone)]
pub struct SsfPushHandler {
    processor: Arc<SsfSetProcessor>,
    expected: ExpectedHeader,
    metrics: Arc<dyn SsfReceiverMetrics>,
}

impl SsfPushHandler {
    /// The maximum size of a SET in bytes. An endpoint does not need to read more than one byte
    /// beyond it.
    pub const MAX_SET_SIZE: usize = 256 * 1024;

    const AUTHENTICATION_FAILED: &'static str = "authentication_failed";

    /// A handler that expects exactly this `Authorization` header, or none.
    pub fn new(processor: Arc<SsfSetProcessor>, expected_authorization_header: Option<&str>) -> Self {
        Self {
            processor,
            expected: ExpectedHeader::Fixed(
                expected_authorization_header
                    .filter(|h| !h.trim().is_empty())
                    .map(Arc::from),
            ),
            metrics: Arc::new(NoopSsfReceiverMetrics),
        }
    }

    /// For a receiver with several transmitters: the `Authorization` header a transmitter has to
    /// send is looked up by the issuer of the SET, which is read before the SET is verified.
    pub fn by_issuer(
        processor: Arc<SsfSetProcessor>,
        expected_authorization_headers: ExpectedAuthorizationHeaders,
    ) -> Self {
        Self {
            processor,
            expected: ExpectedHeader::ByIssuer(expected_authorization_headers),
            metrics: Arc::new(NoopSsfReceiverMetrics),
        }
    }

    /// Records what the handler does.
    pub fn with_metrics(mut self, metrics: Arc<dyn SsfReceiverMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// The processor the SETs go to.
    pub fn processor(&self) -> &Arc<SsfSetProcessor> {
        &self.processor
    }

    /// Checks the `Authorization` header of a push request before its body is read, so that a
    /// caller that is not the transmitter cannot make the endpoint read a body of up to
    /// [`MAX_SET_SIZE`](Self::MAX_SET_SIZE). Optional: [`handle`](Self::handle) checks the header
    /// as well.
    ///
    /// Returns the response to send without reading the body, or `None` if the body is to be read
    /// and passed to [`handle`](Self::handle): the header is the expected one, none is expected,
    /// or the expected one depends on the issuer of the SET.
    pub fn authenticate(&self, authorization_header: Option<&str>) -> Option<SsfPushResponse> {
        if let ExpectedHeader::Fixed(expected) = &self.expected
            && !authenticated(expected.as_deref(), authorization_header)
        {
            self.metrics
                .set_received(None, SsfDeliveryMethod::Push, SsfSetOutcome::Unauthenticated);
            return Some(SsfPushResponse::unauthenticated());
        }
        None
    }

    /// Checks the `Authorization` header of a push request to the endpoint of one transmitter,
    /// before its body is read. An endpoint per transmitter, at a path of its own for instance,
    /// knows the transmitter without reading the SET, so the header is checked first also where
    /// the receiver has several transmitters. `transmitter_issuer` is the issuer of the
    /// transmitter the endpoint belongs to.
    ///
    /// Returns the response to send without reading the body, or `None` if the body is to be read
    /// and passed to [`handle_for`](Self::handle_for).
    pub fn authenticate_for(
        &self,
        transmitter_issuer: &str,
        authorization_header: Option<&str>,
    ) -> Option<SsfPushResponse> {
        let expected = match &self.expected {
            ExpectedHeader::Fixed(expected) => expected.as_deref().map(str::to_owned),
            ExpectedHeader::ByIssuer(headers) => headers(transmitter_issuer),
        };
        if !authenticated(expected.as_deref(), authorization_header) {
            self.metrics.set_received(
                Some(transmitter_issuer),
                SsfDeliveryMethod::Push,
                SsfSetOutcome::Unauthenticated,
            );
            return Some(SsfPushResponse::unauthenticated());
        }
        None
    }

    /// Handles a push request: the `Authorization` header of the request, if any, and the body,
    /// the SET in JWS compact serialization.
    pub async fn handle(&self, authorization_header: Option<&str>, body: &[u8]) -> SsfPushResponse {
        if let Some(unauthenticated) = self.authenticate(authorization_header) {
            return unauthenticated;
        }
        if body.len() > Self::MAX_SET_SIZE {
            return SsfPushResponse::too_large();
        }
        let Ok(encoded_set) = std::str::from_utf8(body) else {
            return SsfPushResponse::error(400, SsfErrorCode::InvalidRequest.as_str(), "The SET is not UTF-8");
        };
        let encoded_set = encoded_set.trim();
        if let ExpectedHeader::ByIssuer(headers) = &self.expected {
            let issuer = unverified_issuer(encoded_set);
            let expected = issuer.as_deref().and_then(|issuer| headers(issuer));
            if !authenticated(expected.as_deref(), authorization_header) {
                // the issuer is not verified: only the one of a transmitter of this receiver
                // becomes a metric tag
                let known = issuer
                    .as_deref()
                    .filter(|issuer| self.processor.verifier().knows_issuer(issuer));
                self.metrics
                    .set_received(known, SsfDeliveryMethod::Push, SsfSetOutcome::Unauthenticated);
                return SsfPushResponse::unauthenticated();
            }
        }
        self.process(encoded_set).await
    }

    /// Handles a push request to the endpoint of one transmitter: the header is the one of that
    /// transmitter, and the SET has to be one of that transmitter. A SET with the `iss` of another
    /// transmitter of the receiver is rejected as `invalid_issuer` although the receiver could
    /// verify it: it came to the wrong endpoint, with the header of another transmitter.
    /// `transmitter_issuer` is the issuer of the transmitter the endpoint belongs to.
    pub async fn handle_for(
        &self,
        transmitter_issuer: &str,
        authorization_header: Option<&str>,
        body: &[u8],
    ) -> SsfPushResponse {
        if let Some(unauthenticated) = self.authenticate_for(transmitter_issuer, authorization_header) {
            return unauthenticated;
        }
        if body.len() > Self::MAX_SET_SIZE {
            return SsfPushResponse::too_large();
        }
        let Ok(encoded_set) = std::str::from_utf8(body) else {
            return SsfPushResponse::error(400, SsfErrorCode::InvalidRequest.as_str(), "The SET is not UTF-8");
        };
        let encoded_set = encoded_set.trim();
        let invalid = || {
            self.metrics.set_received(
                Some(transmitter_issuer),
                SsfDeliveryMethod::Push,
                SsfSetOutcome::Invalid,
            )
        };
        let Some(issuer) = unverified_issuer(encoded_set) else {
            // RFC 8417 requires iss: not a SET
            invalid();
            return SsfPushResponse::error(
                400,
                SsfErrorCode::InvalidRequest.as_str(),
                "The SET cannot be parsed or has no issuer",
            );
        };
        if issuer != transmitter_issuer {
            tracing::debug!(
                issuer,
                transmitter = transmitter_issuer,
                "Rejecting SET at the endpoint of another transmitter"
            );
            invalid();
            return SsfPushResponse::error(
                400,
                SsfErrorCode::InvalidIssuer.as_str(),
                "The SET was not issued by the transmitter of this endpoint",
            );
        }
        self.process(encoded_set).await
    }

    async fn process(&self, encoded_set: &str) -> SsfPushResponse {
        match self.processor.process(encoded_set, SsfDeliveryMethod::Push).await {
            Ok(_) => SsfPushResponse::status(202),
            Err(SsfSetProcessingError::Verification(SsfSetVerificationError::Rejected { code, description })) => {
                tracing::debug!(code = code.as_str(), description, "Rejecting SET");
                SsfPushResponse::error(400, code.as_str(), &description)
            }
            Err(SsfSetProcessingError::Verification(SsfSetVerificationError::TransmitterUnavailable(error))) => {
                tracing::warn!(%error, "Could not verify SET, asking the transmitter to deliver it again");
                SsfPushResponse::status(503)
            }
            // temporary: the transmitter delivers the SET again
            Err(SsfSetProcessingError::InProgress) => SsfPushResponse::status(503),
            // already logged per handler
            Err(SsfSetProcessingError::Handling { .. }) => SsfPushResponse::status(500),
            Err(SsfSetProcessingError::Store(_)) => {
                // not what the store said, which may name what it was asked for
                tracing::error!("The dedup store failed, asking the transmitter to deliver the SET again");
                SsfPushResponse::status(500)
            }
        }
    }
}

fn authenticated(expected: Option<&str>, given: Option<&str>) -> bool {
    match expected {
        None => true,
        Some(expected) => {
            let given = given.unwrap_or_default();
            bool::from(expected.as_bytes().ct_eq(given.as_bytes()))
        }
    }
}
