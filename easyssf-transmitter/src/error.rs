//! Why the transmitter refuses a request.

use std::time::Duration;

/// Why a request to the transmitter is refused, with the HTTP status it is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfTransmitterErrorReason {
    /// 400: the request cannot be read or asks for what the transmitter does not do.
    InvalidRequest,
    /// 404: there is no such stream, or it is not one of the receiver.
    NotFound,
    /// 409: the receiver has a stream already (SSF 1.0, section 8.1.1.1).
    Conflict,
    /// 429: asked too often, see [`SsfTransmitterError::retry_after`].
    TooManyRequests,
    /// 503: what the transmitter keeps its state in did not answer; the request changed nothing
    /// it could not finish.
    Unavailable,
}

impl SsfTransmitterErrorReason {
    /// The HTTP status.
    pub fn status(self) -> u16 {
        match self {
            Self::InvalidRequest => 400,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::TooManyRequests => 429,
            Self::Unavailable => 503,
        }
    }

    /// The error code of the response, in lower case.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::TooManyRequests => "too_many_requests",
            Self::Unavailable => "temporarily_unavailable",
        }
    }
}

/// A request to the transmitter that is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct SsfTransmitterError {
    reason: SsfTransmitterErrorReason,
    message: String,
    retry_after: Option<Duration>,
}

impl SsfTransmitterError {
    /// An error with a message for the receiver.
    pub fn new(reason: SsfTransmitterErrorReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(SsfTransmitterErrorReason::InvalidRequest, message)
    }

    /// A store failed: logged, without what it said: a store of the application may name what
    /// it was asked for, the push endpoint of a stream for instance, and a store on a database
    /// quotes the database. The receiver is not told either.
    pub(crate) fn unavailable(what: &str, error: &(dyn std::error::Error + 'static)) -> Self {
        let _ = error;
        tracing::error!("{what}");
        Self::new(
            SsfTransmitterErrorReason::Unavailable,
            "The transmitter cannot answer right now",
        )
    }

    pub(crate) fn not_found() -> Self {
        Self::new(SsfTransmitterErrorReason::NotFound, "There is no such stream")
    }

    pub(crate) fn too_many(message: impl Into<String>, retry_after: Duration) -> Self {
        Self {
            reason: SsfTransmitterErrorReason::TooManyRequests,
            message: message.into(),
            retry_after: Some(retry_after),
        }
    }

    /// Why the request is refused.
    pub fn reason(&self) -> SsfTransmitterErrorReason {
        self.reason
    }

    /// When the receiver may ask again, for [`SsfTransmitterErrorReason::TooManyRequests`].
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }
}

/// A store that failed: the request is refused as one the transmitter cannot answer right now.
impl From<easyssf_core::BoxError> for SsfTransmitterError {
    fn from(error: easyssf_core::BoxError) -> Self {
        Self::unavailable("A store of the transmitter failed", &*error)
    }
}

impl From<easyssf_core::stream::SsfStreamRequestError> for SsfTransmitterError {
    fn from(error: easyssf_core::stream::SsfStreamRequestError) -> Self {
        Self::invalid(error.to_string())
    }
}
