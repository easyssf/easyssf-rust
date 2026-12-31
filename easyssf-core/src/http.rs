//! The HTTP client a receiver calls its transmitter with, and a transmitter pushes with. All
//! calls go through [`SsfHttpClient`]; implement it to use the HTTP client of your framework, or
//! use `ReqwestSsfHttpClient` (feature `reqwest`, which `easyssf-receiver` turns on by default).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use url::Url;

use crate::BoxError;

/// An HTTP request to the transmitter.
#[derive(Clone, PartialEq, Eq)]
pub struct SsfHttpRequest {
    /// The HTTP method.
    pub method: String,
    /// The target of the request.
    pub url: Url,
    /// The request headers, in order.
    pub headers: Vec<(String, String)>,
    /// The request body, `None` for none.
    pub body: Option<String>,
    /// How long to wait for the response, `None` for the timeout of the client; a long poll (RFC
    /// 8936) waits longer than other calls.
    pub timeout: Option<Duration>,
}

impl std::fmt::Debug for SsfHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the values of the headers, of which one is the access token, nor the body, nor
        // the query of the URL, where a transmitter may have a token
        let headers: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("SsfHttpRequest")
            .field("method", &self.method)
            .field("url", &crate::uris::for_message(&self.url))
            .field("headers", &headers)
            .field("body", &self.body.as_ref().map(String::len))
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl SsfHttpRequest {
    /// A request without headers and body.
    pub fn of(method: &str, url: Url) -> Self {
        Self {
            method: method.to_owned(),
            url,
            headers: Vec::new(),
            body: None,
            timeout: None,
        }
    }

    /// A `GET` that accepts JSON.
    pub fn get(url: Url) -> Self {
        Self::of("GET", url).with_header("Accept", "application/json")
    }

    /// Adds or replaces a header.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Sets how long to wait for the response of this request, instead of the timeout of the
    /// client.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Adds an `Authorization` header with the given bearer token, if there is one.
    pub fn with_bearer_token(self, access_token: Option<&str>) -> Self {
        match access_token {
            Some(token) => self.with_header("Authorization", &format!("Bearer {token}")),
            None => self,
        }
    }

    /// Sets the body and its content type.
    pub fn with_body(mut self, content_type: &str, body: String) -> Self {
        self.body = Some(body);
        self.with_header("Content-Type", content_type)
    }

    /// Sets a JSON body.
    pub fn with_json_body(self, json: String) -> Self {
        self.with_body("application/json", json)
    }

    /// The first value of the header with the given name, ignoring its case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The response of the transmitter to an [`SsfHttpRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfHttpResponse {
    /// The HTTP status.
    pub status: u16,
    /// The response headers.
    pub headers: Vec<(String, String)>,
    /// The response body, empty if there was none.
    pub body: String,
}

impl SsfHttpResponse {
    /// How large a response body may be unless an [`SsfHttpClient`] is configured otherwise, 4
    /// MiB. The receiver reads transmitter metadata, JWK Sets, stream configurations and poll
    /// responses, none of which comes near that, so a larger response is a fault or an attack
    /// and is cut off rather than buffered. Implementations of [`SsfHttpClient`] should bound
    /// their responses as well.
    pub const DEFAULT_MAX_BODY_SIZE: usize = 4 * 1024 * 1024;

    /// A response with a status and a body and no headers.
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// Adds a header.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Whether the status is 2xx.
    pub fn is_successful(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The first value of the header with the given name, ignoring its case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A failed HTTP call as easyssf describes it: its message says what failed and names no URL of
/// the other side, which may hold a secret, a transmitter that puts a token into the URL of its
/// poll endpoint for instance. That tells it from any other error of an HTTP client, whose
/// message may quote the URL it called as it is: where a message is stored, logged or shown,
/// the last error of a poll in the health of an application for instance, the words of an
/// `SsfHttpError` are taken and the words of no other error.
///
/// An [`SsfHttpClient`] of an application that has something to say returns one of these from
/// [`execute`](SsfHttpClient::execute).
pub struct SsfHttpError {
    message: String,
    source: Option<BoxError>,
}

impl SsfHttpError {
    /// A failed call. `message` says what went wrong, without a URL of the other side.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    /// A failed call with what was underneath, which is its [source](std::error::Error::source)
    /// and whose message is not shown with this one.
    pub fn caused(message: impl Into<String>, source: impl Into<BoxError>) -> Self {
        Self {
            message: message.into(),
            source: Some(source.into()),
        }
    }

    /// What went wrong.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// What an error has to say in a message that is stored, logged or shown: its message if it
    /// is an `SsfHttpError`, and `None` for any other error, whose message is text of somebody
    /// else and may quote a URL as it is. For what an application hands in, an introspector or
    /// an HTTP client of its own, which says what went wrong with one of these.
    pub fn said_by<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a str> {
        error.downcast_ref::<Self>().map(Self::message)
    }
}

impl std::fmt::Display for SsfHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::fmt::Debug for SsfHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // not the source as it is: it is the error of somebody else, see above
        f.debug_struct("SsfHttpError")
            .field("message", &self.message)
            .field("source", &self.source.as_ref().map(|_| "(not shown)"))
            .finish()
    }
}

impl std::error::Error for SsfHttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

/// Sends HTTP requests to the transmitter. All calls of the receiver go through this trait,
/// implement it to use the HTTP client of your framework.
///
/// The library calls [`send`](Self::send), which takes the words of an [`SsfHttpError`] only:
/// an implementation that has something to say about a call that failed returns one.
#[async_trait]
pub trait SsfHttpClient: Send + Sync + 'static {
    /// Sends the request and returns the response, whatever its status. An error means no
    /// response was received.
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError>;

    /// Sends the request as [`execute`](Self::execute) does, and says a call that failed as an
    /// [`SsfHttpError`]: the one `execute` returned, or one that says no more than that the
    /// request failed. The message of another error may quote the URL that was called, with a
    /// token of the other side in its query, and what such a text holds cannot be told for
    /// certain; the error is the [source](std::error::Error::source) of what is returned, for
    /// whoever handles it, and is written to no log and no status by easyssf.
    async fn send(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, SsfHttpError> {
        match self.execute(request).await {
            Ok(response) => Ok(response),
            Err(error) => Err(match error.downcast::<SsfHttpError>() {
                Ok(said) => *said,
                Err(other) => SsfHttpError::caused("The request failed", other),
            }),
        }
    }
}

#[async_trait]
impl<T: SsfHttpClient> SsfHttpClient for Arc<T> {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        (**self).execute(request).await
    }
}

#[async_trait]
impl SsfHttpClient for Arc<dyn SsfHttpClient> {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        (**self).execute(request).await
    }
}

/// [`SsfHttpClient`] on [`reqwest`]. Feature `reqwest`.
///
/// A response body larger than [the maximum](Self::with_max_response_size) is not buffered: the
/// call fails as if no response was received.
#[cfg(feature = "reqwest")]
#[derive(Debug, Clone)]
pub struct ReqwestSsfHttpClient {
    client: reqwest::Client,
    timeout: Duration,
    max_response_size: usize,
}

#[cfg(feature = "reqwest")]
impl ReqwestSsfHttpClient {
    /// A client with 5 seconds of connect and read timeout.
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(5))
    }

    /// A client whose requests wait `timeout` for the response unless the request says
    /// otherwise.
    pub fn with_timeout(timeout: Duration) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(timeout)
            .build()
            .expect("a reqwest client with default settings");
        Self::from_client(client, timeout)
    }

    /// A client of your own, for example one with a `User-Agent`; `timeout` applies to requests
    /// that do not set their own.
    pub fn from_client(client: reqwest::Client, timeout: Duration) -> Self {
        Self {
            client,
            timeout,
            max_response_size: SsfHttpResponse::DEFAULT_MAX_BODY_SIZE,
        }
    }

    /// Sets the `User-Agent` header to send with every request.
    pub fn with_user_agent(self, user_agent: &str) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(self.timeout)
            .user_agent(user_agent)
            .build()
            .expect("a reqwest client with a user agent");
        Self { client, ..self }
    }

    /// Bounds the response bodies, [4 MiB](SsfHttpResponse::DEFAULT_MAX_BODY_SIZE) by default. A
    /// transmitter that sends more is treated as unavailable: the receiver never buffers a
    /// response of a size the transmitter chooses.
    ///
    /// # Panics
    ///
    /// If `max_response_size` is zero.
    pub fn with_max_response_size(mut self, max_response_size: usize) -> Self {
        assert!(max_response_size > 0, "max_response_size must be positive");
        self.max_response_size = max_response_size;
        self
    }

    /// The largest response body read, in bytes.
    pub fn max_response_size(&self) -> usize {
        self.max_response_size
    }
}

#[cfg(feature = "reqwest")]
impl Default for ReqwestSsfHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "reqwest")]
#[async_trait]
impl SsfHttpClient for ReqwestSsfHttpClient {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| SsfHttpError::new("The method of the request is no HTTP method"))?;
        let mut builder = self
            .client
            .request(method, request.url)
            .timeout(request.timeout.unwrap_or(self.timeout));
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        let mut response = builder.send().await.map_err(failed)?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap_or("").to_owned()))
            .collect();
        let max = self.max_response_size;
        // a response that declares its length is refused before it is read, one without
        // (chunked) is cut off while it is read; dropping the response ends the connection
        if let Some(declared) = response.content_length()
            && declared > max as u64
        {
            return Err(SsfHttpError::new(format!(
                "The response is {declared} bytes, larger than the {max} bytes accepted"
            ))
            .into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if bytes.len() + chunk.len() > max {
                return Err(SsfHttpError::new(format!(
                    "The response is larger than the {max} bytes accepted and was cut off"
                ))
                .into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let content_type = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.as_str());
        let (body, _, _) = charset_of(content_type).decode(&bytes);
        Ok(SsfHttpResponse {
            status,
            headers,
            body: body.into_owned(),
        })
    }
}

/// What reqwest says of a call that failed, in the words of easyssf: reqwest names the URL it
/// called in its error, with its query, and a transmitter may have a token there. What kind of
/// failure it was is said, and what the operating system said of the connection
/// ([`std::io::ErrorKind`]), which names nothing of the request. The error of reqwest is the
/// source, without its URL.
#[cfg(feature = "reqwest")]
fn failed(error: reqwest::Error) -> BoxError {
    let error = error.without_url();
    let what = if error.is_timeout() {
        "No response within the time the request was given"
    } else if error.is_connect() {
        "Could not connect"
    } else if error.is_body() || error.is_decode() {
        "The response could not be read"
    } else if error.is_redirect() {
        "The response redirects further than is followed"
    } else {
        "The request failed"
    };
    let mut kind = None;
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            kind = Some(io.kind());
        }
        source = cause.source();
    }
    let message = match kind {
        Some(kind) => format!("{what}: {kind}"),
        None => what.to_owned(),
    };
    SsfHttpError::caused(message, error).into()
}

/// The charset the `Content-Type` header names, UTF-8 if it names none or an unknown one.
#[cfg(feature = "reqwest")]
fn charset_of(content_type: Option<&str>) -> &'static encoding_rs::Encoding {
    content_type
        .into_iter()
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .find_map(|parameter| {
            let (name, value) = parameter.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("charset")
                .then(|| value.trim().trim_matches('"'))
        })
        .and_then(|label| encoding_rs::Encoding::for_label(label.as_bytes()))
        .unwrap_or(encoding_rs::UTF_8)
}

/// The time an HTTP date names (RFC 9110, section 5.6.7), as a `Retry-After` header may have
/// it: `Sun, 06 Nov 1994 08:49:37 GMT`. The day of the week may be left out, the day may have
/// one digit, the seconds may be missing, and the zone is `GMT`, `UT`, `UTC`, `Z` or an offset
/// such as `+0100`, as RFC 1123 has dates. `None` for any other text, and for a date that is
/// none.
pub fn parse_http_date(text: &str) -> Option<std::time::SystemTime> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let text = text.trim();
    // the day of the week says nothing the date does not
    let date = match text.split_once(',') {
        Some((weekday, rest)) if weekday.chars().all(|c| c.is_ascii_alphabetic()) => rest,
        Some(_) => return None,
        None => text,
    };
    let mut parts = date.split_ascii_whitespace();
    let day: u32 = parts.next().filter(|day| day.len() <= 2)?.parse().ok()?;
    let month = parts.next()?.to_ascii_lowercase();
    let month = MONTHS.iter().position(|known| *known == month)? as u32 + 1;
    let year: i64 = parts.next().filter(|year| year.len() == 4)?.parse().ok()?;
    let time: Vec<&str> = parts.next()?.split(':').collect();
    let field = |index: usize, max: u64| -> Option<u64> {
        let value = time.get(index).filter(|value| value.len() == 2)?.parse().ok()?;
        (value <= max).then_some(value)
    };
    let (hours, minutes) = (field(0, 23)?, field(1, 59)?);
    let seconds = match time.len() {
        2 => 0,
        // a leap second is the second after
        3 => field(2, 60)?,
        _ => return None,
    };
    let zone = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let offset_minutes: i64 = match zone {
        "GMT" | "UT" | "UTC" | "Z" => 0,
        offset if offset.len() == 5 && offset.as_bytes()[1..].iter().all(u8::is_ascii_digit) => {
            let amount = offset[1..3].parse::<i64>().ok()? * 60 + offset[3..].parse::<i64>().ok()?;
            match &offset[..1] {
                "+" => amount,
                "-" => -amount,
                _ => return None,
            }
        }
        _ => return None,
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day == 0 || day > days_in_month {
        return None;
    }
    // the days since 1970-01-01 of a date of the proleptic Gregorian calendar
    let years = if month <= 2 { year - 1 } else { year };
    let era = years.div_euclid(400);
    let year_of_era = years.rem_euclid(400);
    let month_from_march = i64::from((month + 9) % 12);
    let day_of_year = (153 * month_from_march + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let since_epoch = days * 86_400 + (hours * 3600 + minutes * 60 + seconds) as i64 - offset_minutes * 60;
    let epoch = std::time::SystemTime::UNIX_EPOCH;
    match since_epoch {
        after if after >= 0 => epoch.checked_add(Duration::from_secs(after as u64)),
        before => epoch.checked_sub(Duration::from_secs(before.unsigned_abs())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_builders_replace_headers_and_add_the_bearer_token() {
        let request = SsfHttpRequest::get(Url::parse("https://t.example/x").unwrap())
            .with_header("accept", "text/plain")
            .with_bearer_token(Some("tok"))
            .with_bearer_token(None)
            .with_json_body("{}".to_owned())
            .with_timeout(Duration::from_secs(1));
        assert_eq!(request.header("Accept"), Some("text/plain"));
        assert_eq!(request.headers.len(), 3);
        assert_eq!(request.header("authorization"), Some("Bearer tok"));
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.body.as_deref(), Some("{}"));
        assert_eq!(request.timeout, Some(Duration::from_secs(1)));
    }

    /// What an HTTP client says of a call that failed may quote the URL it called.
    #[tokio::test]
    async fn send_takes_the_words_of_an_ssf_http_error_and_of_no_other_error() {
        struct Failing(bool);
        #[async_trait]
        impl SsfHttpClient for Failing {
            async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
                match self.0 {
                    true => Err(SsfHttpError::new("The gateway is closed").into()),
                    false => Err(format!("error sending request for url ({})", request.url).into()),
                }
            }
        }
        let request = || SsfHttpRequest::get(Url::parse("https://t.example/poll?token=s3cr3t").unwrap());

        let foreign = Failing(false).send(request()).await.unwrap_err();
        assert_eq!(foreign.to_string(), "The request failed");
        assert!(!format!("{foreign:?}").contains("s3cr3t"), "{foreign:?}");
        // for whoever handles it
        assert!(
            std::error::Error::source(&foreign)
                .unwrap()
                .to_string()
                .contains("s3cr3t")
        );

        let said = Arc::new(Failing(true)).send(request()).await.unwrap_err();
        assert_eq!(said.to_string(), "The gateway is closed");
        let client: Arc<dyn SsfHttpClient> = Arc::new(Failing(true));
        assert_eq!(
            client.send(request()).await.unwrap_err().message(),
            "The gateway is closed"
        );
    }

    #[test]
    fn response_tells_success_and_headers_ignoring_case() {
        let response = SsfHttpResponse::new(204, "").with_header("Retry-After", "5");
        assert!(response.is_successful());
        assert_eq!(response.header("retry-after"), Some("5"));
        assert!(!SsfHttpResponse::new(503, "").is_successful());
    }

    #[test]
    fn http_date_is_read_as_rfc_9110_and_rfc_1123_write_it() {
        let at = |seconds: u64| Some(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        for none in [
            "",
            "soon",
            "120",
            "Sun, 06 Nov 1994 08:49:37",
            "Sun, 06 Nov 1994 08:49:37 CET",
            "Sun, 31 Nov 1994 08:49:37 GMT",
            "Sun, 29 Feb 1995 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:60:00 GMT",
            "Sun, 06 Nov 1994 08:49:37:11 GMT",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sun, 06 Brumaire 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT again",
            "06, Nov 1994 08:49:37 GMT",
        ] {
            assert_eq!(parse_http_date(none), None, "{none}");
        }
        // RFC 9110, section 5.6.7
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), at(784_111_777));
        assert_eq!(parse_http_date(" 6 nov 1994 08:49:37 UTC "), at(784_111_777));
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 09:49:37 +0100"), at(784_111_777));
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 03:19:37 -0530"), at(784_111_777));
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00 GMT"), at(0));
        assert_eq!(parse_http_date("Tue, 29 Feb 2000 23:59:59 GMT"), at(951_868_799));
        assert_eq!(parse_http_date("Wed, 01 Mar 2000 00:00:00 GMT"), at(951_868_800));
        assert_eq!(
            parse_http_date("Wed, 31 Dec 1969 23:59:59 GMT"),
            Some(std::time::SystemTime::UNIX_EPOCH - Duration::from_secs(1))
        );
    }
}
