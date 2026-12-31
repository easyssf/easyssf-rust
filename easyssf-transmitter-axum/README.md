# easyssf-transmitter-axum

The endpoints of [`easyssf-transmitter`](../easyssf-transmitter) for axum. A proof of concept like
the transmitter and **not published** (`publish = false`): built and tested with the workspace.

```rust
let endpoints = config.endpoints(transmitter.clone(), http)?;   // or SsfTransmitterEndpoints::new
let app = axum::Router::new()
    .route("/health", get(|| async { "up" }))
    .merge(easyssf_transmitter_axum::router(endpoints));
```

- `router(endpoints)` takes every request no other route of the application takes, and answers
  404 for what is none of the transmitter, before the body is read.
- `tenants_router(endpoints, base_url, max_request_size)` does the same for an application with a
  transmitter for each tenant (`SsfTransmittersEndpoints`).

What it does with a request:

- It is answered **below the issuer**, wherever it was sent to. Behind a proxy the `Host` header
  is not the one the receiver called, and the URL a DPoP proof was made for (RFC 9449, section
  4.3) is the one of the issuer.
- Its body is bounded by `max_request_size` of the settings (413) and has to be UTF-8 (400).
- `Authorization` and `DPoP` are handed on as they came. Several `DPoP` headers are several
  proofs, which the verifier refuses; none of them is picked.
- The certificate of a client is taken from the request extension `SsfClientCertificate`, which
  an application that terminates TLS itself fills, and never from a header.
- `Origin` and the two `Access-Control-Request-*` headers are passed on, for the metadata and the
  JWK Set, which a page of another origin may read.
- It is answered on a task of its own: a receiver that hangs up does not leave a stream half
  changed.

```sh
cargo test -p easyssf-transmitter-axum
```
