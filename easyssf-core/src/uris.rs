//! What a receiver and a transmitter ask of a URL alike.

use url::{Host, Url};

/// Whether the host of the URL is a loopback address: `localhost` and names under it (RFC 6761,
/// section 6.3), an IPv4 address in `127.0.0.0/8` (RFC 1122, section 3.2.1.3) or the IPv6
/// loopback address `::1`, also as the IPv4-mapped `::ffff:127.0.0.1`. A host name that merely
/// starts with `127.` is not: it resolves wherever its owner points it.
///
/// The `url` crate parses hosts as the WHATWG URL Standard does, so a shorthand such as `127.1`
/// is the address `127.0.0.1` here and counts as loopback, unlike in the Java and Go libraries,
/// which refuse it: the HTTP client connects to that very address.
pub fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => {
            let name = name.to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => {
            address.is_loopback() || address.to_ipv4_mapped().is_some_and(|mapped| mapped.is_loopback())
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_localhost_and_the_loopback_addresses() {
        for loopback in [
            "http://localhost:8080/x",
            "http://app.localhost",
            "http://127.0.0.1",
            "http://127.9.9.9",
            "http://[::1]:1",
        ] {
            assert!(is_loopback(&Url::parse(loopback).unwrap()), "{loopback}");
        }
        for other in [
            "http://127.example.com",
            "http://localhost.example",
            "http://10.0.0.1",
            "https://example.com",
            "mailto:a@localhost",
        ] {
            assert!(!is_loopback(&Url::parse(other).unwrap()), "{other}");
        }
    }
}
