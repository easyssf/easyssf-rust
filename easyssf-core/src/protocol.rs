//! The names of the delivery methods: the media type and the `typ` of a SET, the members of a
//! poll request and response (RFC 8936), the members of an error and the error codes (RFC 8935).
//! The receiver, the transmitter and the test transmitter write them from here.

/// The media type of a SET that is pushed (RFC 8935, section 2.2).
pub const SET_MEDIA_TYPE: &str = "application/secevent+jwt";
/// The `typ` header a SET is explicitly typed with (RFC 8417, section 2.3).
pub const SET_JWT_TYPE: &str = "secevent+jwt";

/// A poll request (RFC 8936, section 2.2): the most SETs the response may hold.
pub const MAX_EVENTS: &str = "maxEvents";
/// A poll request: whether the transmitter answers at once or holds the request.
pub const RETURN_IMMEDIATELY: &str = "returnImmediately";
/// A poll request: the `jti` of the SETs that are acknowledged.
pub const ACK: &str = "ack";
/// A poll request: the errors of SETs, by their `jti`.
pub const SET_ERRS: &str = "setErrs";

/// A poll response (RFC 8936, section 2.3): the SETs by their `jti`.
pub const SETS: &str = "sets";
/// A poll response: whether more SETs wait.
pub const MORE_AVAILABLE: &str = "moreAvailable";

/// An error, the response to a push that is refused (RFC 8935, section 2.3) and an entry of
/// `setErrs`: the error code.
pub const ERR: &str = "err";
/// An error: the description for a person.
pub const DESCRIPTION: &str = "description";

/// RFC 8935, section 2.4: the request or the SET could not be read.
pub const ERROR_INVALID_REQUEST: &str = "invalid_request";
/// RFC 8935, section 2.4: the SET is signed or encrypted with a key the receiver does not accept.
pub const ERROR_INVALID_KEY: &str = "invalid_key";
/// RFC 8935, section 2.4: the issuer of the SET is not one of the receiver.
pub const ERROR_INVALID_ISSUER: &str = "invalid_issuer";
/// RFC 8935, section 2.4: the SET is not addressed to the receiver.
pub const ERROR_INVALID_AUDIENCE: &str = "invalid_audience";
/// RFC 8935, section 2.4: the receiver could not authenticate the transmitter.
pub const ERROR_AUTHENTICATION_FAILED: &str = "authentication_failed";
/// RFC 8935, section 2.4: the transmitter is not authorized to deliver to the receiver.
pub const ERROR_ACCESS_DENIED: &str = "access_denied";
