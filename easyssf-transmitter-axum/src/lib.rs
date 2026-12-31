//! The endpoints of an [`easyssf_transmitter`] transmitter for axum: [`router`] for one
//! transmitter, [`tenants_router`] for an application with one for each tenant. A proof of
//! concept like the transmitter, built and tested with the workspace and not published.
//!
//! ```
//! # fn app(endpoints: easyssf_transmitter::SsfTransmitterEndpoints) -> axum::Router {
//! axum::Router::new()
//!     .route("/health", axum::routing::get(|| async { "up" }))
//!     .merge(easyssf_transmitter_axum::router(endpoints))
//! # }
//! ```
//!
//! The router takes every request no other route of the application takes and answers 404 for
//! what is none of the transmitter. A request is answered **below the issuer**, wherever it was
//! sent to: behind a proxy the `Host` header is not the one the receiver called, and the URL a
//! DPoP proof was made for (RFC 9449, section 4.3) is the one of the issuer.
//!
//! A request that was read is answered on a task of its own: a receiver that hangs up does not
//! leave a stream half changed.
//!
//! **Client certificates.** axum does not say which certificate a client presented. An
//! application that terminates TLS itself puts it into the request as [`SsfClientCertificate`],
//! and a token that is bound to it (RFC 8705) is then taken from its holder.

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use easyssf_transmitter::{SsfEndpointRequest, SsfEndpointResponse, SsfTransmitterEndpoints, SsfTransmittersEndpoints};
use http::{HeaderName, HeaderValue, StatusCode, header};
use url::Url;

/// The certificate a client presented in the TLS handshake, DER encoded, as a request extension:
/// what an application that terminates TLS itself tells the transmitter, for tokens that are
/// bound to a certificate (RFC 8705, section 3). Never fill it from a header a client can send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfClientCertificate(pub Vec<u8>);

/// The endpoints of a transmitter as an axum router: every request no other route takes is
/// handed to [`SsfTransmitterEndpoints::handle`], which answers 404 for what is none of its own.
/// Merge it into the router of the application. The body of a request is bounded by
/// `max_request_size` of the settings of the transmitter.
pub fn router(endpoints: SsfTransmitterEndpoints) -> Router {
    Router::new().fallback(handle).with_state(Served::One(endpoints))
}

/// The endpoints of the transmitters of an application, one for each tenant, as an axum router.
/// `base_url` is where the receivers reach the application: the issuers of the tenants are
/// below it. `max_request_size` bounds the body of a request, in bytes.
pub fn tenants_router(endpoints: SsfTransmittersEndpoints, base_url: &str, max_request_size: usize) -> Router {
    Router::new().fallback(handle).with_state(Served::Tenants {
        endpoints,
        base_url: base_url.to_owned(),
        max_request_size,
    })
}

/// What a router answers with: one transmitter, or the ones of the tenants.
#[derive(Clone)]
enum Served {
    One(SsfTransmitterEndpoints),
    Tenants {
        endpoints: SsfTransmittersEndpoints,
        base_url: String,
        max_request_size: usize,
    },
}

impl Served {
    /// Where the receivers reach the application, and the most bytes a request may have.
    fn reached_at(&self) -> (&str, usize) {
        match self {
            Self::One(endpoints) => {
                let transmitter = endpoints.transmitter();
                (transmitter.issuer(), transmitter.settings().max_request_size)
            }
            Self::Tenants {
                base_url,
                max_request_size,
                ..
            } => (base_url, *max_request_size),
        }
    }

    fn handles(&self, url: &Url) -> bool {
        match self {
            Self::One(endpoints) => endpoints.handles(url),
            Self::Tenants { endpoints, .. } => endpoints.handles(url),
        }
    }

    async fn answer(&self, request: SsfEndpointRequest) -> SsfEndpointResponse {
        match self {
            Self::One(endpoints) => endpoints.handle(request).await,
            Self::Tenants { endpoints, .. } => endpoints.handle(request).await,
        }
    }
}

async fn handle(State(served): State<Served>, request: Request) -> Response {
    let (reached_at, max_request_size) = served.reached_at();
    let (parts, body) = request.into_parts();
    // the endpoints are below the issuer, wherever the request was sent to: behind a proxy the
    // Host header is not the one the receiver called
    let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    let url = Url::parse(reached_at)
        .ok()
        .map(|issuer| issuer.origin().ascii_serialization())
        .and_then(|origin| Url::parse(&format!("{origin}{path}")).ok());
    let Some(url) = url.filter(|url| served.handles(url)) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(body) = axum::body::to_bytes(body, max_request_size).await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let Ok(body) = String::from_utf8(body.to_vec()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    // a header that is no text is a header nobody accepts: an empty one, not none
    let authorization = parts
        .headers
        .get(header::AUTHORIZATION)
        .map(|value| value.to_str().unwrap_or_default());
    // the proof of a token that is bound to a key (RFC 9449); several are none, and they are
    // handed on as several
    let proofs: Vec<&str> = parts
        .headers
        .get_all("dpop")
        .iter()
        .map(|value| value.to_str().unwrap_or_default())
        .collect();
    let proof = (!proofs.is_empty()).then(|| proofs.join(","));
    let mut endpoint_request = SsfEndpointRequest::new(parts.method.as_str(), url);
    // for the metadata and the JWK Set, which a page of another origin may read (CORS)
    for name in [
        "Origin",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ] {
        if let Some(value) = parts.headers.get(name).and_then(|value| value.to_str().ok()) {
            endpoint_request = endpoint_request.with_header(name, value);
        }
    }
    let certificate = parts.extensions.get::<SsfClientCertificate>();
    let endpoint_request = endpoint_request
        .with_authorization(authorization)
        .with_dpop(proof.as_deref())
        .with_client_certificate(certificate.map(|certificate| certificate.0.as_slice()))
        .with_body((!body.is_empty()).then_some(body.as_str()));
    // on a task of its own: a receiver that hangs up does not cancel a change of a stream
    let answer = match tokio::spawn(async move { served.answer(endpoint_request).await }).await {
        Ok(answer) => answer,
        Err(error) => {
            tracing::error!(%error, "An endpoint of the SSF transmitter failed");
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let mut response = Response::new(Body::from(answer.body.unwrap_or_default()));
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in answer.headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

fn status(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}
