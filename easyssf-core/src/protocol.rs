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
/// A verification event carries another `state` than the receiver asked with. No code of a
/// specification: SSF 1.0 says what a receiver compares (section 8.1.4.2) and not what it
/// answers, and the receiver of easyssf answers with this one.
pub const ERROR_INVALID_STATE: &str = "invalid_state";

/// The members of a poll request (RFC 8936, section 2.2).
pub const POLL_REQUEST_MEMBERS: [&str; 4] = [MAX_EVENTS, RETURN_IMMEDIATELY, ACK, SET_ERRS];
/// The members of a poll response (RFC 8936, section 2.3).
pub const POLL_RESPONSE_MEMBERS: [&str; 2] = [SETS, MORE_AVAILABLE];
/// The members of an error: of the response to a push or a poll that is refused (RFC 8935,
/// section 2.3; RFC 8936, section 2.5.1), and of an entry of [`SET_ERRS`] (RFC 8936, section
/// 2.6).
pub const ERROR_MEMBERS: [&str; 2] = [ERR, DESCRIPTION];

/// The error codes easyssf knows: the ones of RFC 8935, section 2.4, the ones an OAuth 2.0
/// protected resource or token endpoint answers with (RFC 6749, section 5.2; RFC 6750, section
/// 3.1), and the ones easyssf has besides where no specification names one, as a receiver and a
/// transmitter of easyssf may well talk to each other.
const KNOWN_ERROR_CODES: [&str; 19] = [
    // RFC 8935, section 2.4: what a receiver answers a SET with, and reports in setErrs (RFC
    // 8936, section 2.4)
    ERROR_INVALID_REQUEST,
    ERROR_INVALID_KEY,
    ERROR_INVALID_ISSUER,
    ERROR_INVALID_AUDIENCE,
    ERROR_AUTHENTICATION_FAILED,
    ERROR_ACCESS_DENIED,
    // OAuth 2.0: a protected resource (RFC 6750, section 3.1)
    "invalid_token",
    "insufficient_scope",
    // OAuth 2.0: a token endpoint (RFC 6749, section 5.2)
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    // OAuth 2.0: an authorization server that cannot answer (RFC 6749, section 4.1.2.1)
    "server_error",
    "temporarily_unavailable",
    // easyssf: what its receiver refuses a verification event with whose state is not the one
    // it asked with (SSF 1.0, section 8.1.4.2 has no code for it)
    ERROR_INVALID_STATE,
    // easyssf: what its transmitter answers a stream management request with, for which SSF 1.0
    // names no codes
    "not_found",
    "conflict",
    "too_many_requests",
];

/// The error code of an error response of the other side, for a message that is stored or shown:
/// the code if it is one easyssf knows, and `None` otherwise. What the other side puts where a
/// code belongs is text of the other side, and may be anything it was sent, a credential it
/// echoes for instance. A code that is known is a word of a specification.
pub fn known_error_code(code: &str) -> Option<&'static str> {
    KNOWN_ERROR_CODES.iter().copied().find(|known| *known == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_that_is_not_known_is_none() {
        for unknown in [
            "",
            "Invalid_Request",
            "invalid_request ",
            "Bearer s3cr3t",
            "https://receiver.example/push?token=s3cr3t",
            "jwt_parse",
        ] {
            assert_eq!(known_error_code(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn error_codes_of_the_specifications_and_of_easyssf_are_known() {
        for known in [
            ERROR_INVALID_REQUEST,
            ERROR_INVALID_KEY,
            ERROR_INVALID_ISSUER,
            ERROR_INVALID_AUDIENCE,
            ERROR_AUTHENTICATION_FAILED,
            ERROR_ACCESS_DENIED,
            ERROR_INVALID_STATE,
            "invalid_token",
            "insufficient_scope",
            "invalid_client",
            "not_found",
            "conflict",
            "too_many_requests",
        ] {
            assert_eq!(known_error_code(known), Some(known));
        }
    }

    #[test]
    fn members_are_grouped_by_the_message_they_belong_to() {
        assert_eq!(
            POLL_REQUEST_MEMBERS,
            ["maxEvents", "returnImmediately", "ack", "setErrs"]
        );
        assert_eq!(POLL_RESPONSE_MEMBERS, ["sets", "moreAvailable"]);
        assert_eq!(ERROR_MEMBERS, ["err", "description"]);
    }
}
