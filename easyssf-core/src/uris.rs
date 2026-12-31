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

/// What a message says in place of a part of a URL, or of all of it.
const LEFT_OUT: &str = "(left out)";
const REST_LEFT_OUT: &str = " (the rest of the URL is left out)";

/// A URL as a message or a log may have it: scheme, host, port and path, and whether something
/// was left out. A query may hold a secret, a transmitter that puts a token into the URL of its
/// poll endpoint for instance, and so may the user information; a message ends up in logs, in
/// the health of an application and in what an error handler shows.
pub fn for_message(url: &Url) -> String {
    let Some(host) = url.host_str() else {
        // not a URL with a host: only what says of what kind it is
        return format!("{}:{LEFT_OUT}", url.scheme());
    };
    let mut shown = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        shown.push_str(&format!(":{port}"));
    }
    shown.push_str(url.path());
    let cut =
        url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() || url.password().is_some();
    if cut {
        shown.push_str(REST_LEFT_OUT);
    }
    shown
}

/// [`for_message`] for text that is a URL, is meant to be one, or is something else: a value of
/// a configuration that is refused for not being a URL, or the name of a transmitter under which
/// the same thing is kept as under a URL. The text is shown as it is written, not as a parser
/// reads it: without what follows its first `?` or `#` and without user information. Text that
/// has nothing of a URL is returned as it is.
pub fn for_message_text(text: &str) -> String {
    let cut = text.find(['?', '#']);
    let shown = cut.map_or(text, |cut| &text[..cut]);
    let Some((scheme, rest)) = shown.split_once("://") else {
        // user information, wherever a URL that cannot be read has it
        return match (shown.contains('@'), cut) {
            (true, _) => LEFT_OUT.to_owned(),
            (false, Some(_)) => format!("{shown}{REST_LEFT_OUT}"),
            (false, None) => shown.to_owned(),
        };
    };
    let (authority, path) = match rest.find(['/', '\\']) {
        Some(end) => rest.split_at(end),
        None => (rest, ""),
    };
    // RFC 3986, section 3.2.1: what is before the last @ of the authority
    let (user_information, host) = match authority.rsplit_once('@') {
        Some((_, host)) => (true, host),
        None => (false, authority),
    };
    if path.contains('@') {
        // read as user information by a parser that takes the backslash or the path otherwise
        return format!("{scheme}://{host}{REST_LEFT_OUT}");
    }
    let rest_left_out = if user_information || cut.is_some() {
        REST_LEFT_OUT
    } else {
        ""
    };
    format!("{scheme}://{host}{path}{rest_left_out}")
}

/// Whether a URL has user information (RFC 3986, section 3.2.1), `https://user:password@host/`.
/// Nothing of SSF logs in with a password in a URL: an issuer names a transmitter or an
/// authorization server, a push is authorized with the `authorization_header` of the stream (SSF
/// 1.0, section 6.1.1), a poll and the stream management with an access token. RFC 9110, section
/// 4.2.4 deprecates it, and a password in a URL ends up where URLs do.
pub fn has_user_information(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// [`has_user_information`] for a URL as it is written: an `@` in what is before its path, also
/// where nothing is before it, `https://@host/`, which a parser reads as no user information at
/// all. What ends the authority is taken as widely as a parser may take it, a backslash
/// included (WHATWG URL Standard).
pub fn has_user_information_text(text: &str) -> bool {
    let Some((_, rest)) = text.split_once("://") else {
        return false;
    };
    let authority = rest.find(['/', '\\', '?', '#']).map_or(rest, |end| &rest[..end]);
    authority.contains('@')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_in_a_message_has_no_query_fragment_or_user_information() {
        for secret in [
            "https://transmitter.example/poll?token=s3cr3t",
            "https://transmitter.example/poll#s3cr3t",
            "https://user:s3cr3t@transmitter.example/poll",
            "https://s3cr3t@transmitter.example/poll",
            "https://transmitter.example/poll?a=1&token=s3cr3t#s3cr3t",
        ] {
            assert_eq!(
                for_message(&Url::parse(secret).unwrap()),
                "https://transmitter.example/poll (the rest of the URL is left out)",
                "{secret}"
            );
            assert_eq!(
                for_message_text(secret),
                "https://transmitter.example/poll (the rest of the URL is left out)",
                "{secret}"
            );
        }
        // what holds no secret is as it was, and says nothing was left out
        let plain = "https://transmitter.example:8443/tenants/a/poll";
        assert_eq!(for_message(&Url::parse(plain).unwrap()), plain);
        assert_eq!(for_message_text(plain), plain);
        assert_eq!(
            for_message_text("https://transmitter.example"),
            "https://transmitter.example"
        );
        assert_eq!(
            for_message(&Url::parse("http://[::1]:9000/poll?x=s3cr3t").unwrap()),
            "http://[::1]:9000/poll (the rest of the URL is left out)"
        );
    }

    #[test]
    fn what_is_no_url_with_a_host_is_not_quoted() {
        assert!(!for_message(&Url::parse("urn:s3cr3t").unwrap()).contains("s3cr3t"));
        assert!(!for_message(&Url::parse("data:text/plain,s3cr3t").unwrap()).contains("s3cr3t"));
        for text in [
            "/poll?token=s3cr3t",
            "user:s3cr3t@host/poll",
            "https://not a url/?token=s3cr3t",
            "https:/host/poll?token=s3cr3t",
            "https://user:s3cr3t@",
            // read as user information where a backslash ends the authority, WHATWG URL Standard
            "https://host\\s3cr3t@other/poll",
            "https://host/s3cr3t@other?x",
        ] {
            assert!(
                !for_message_text(text).contains("s3cr3t"),
                "{text}: {}",
                for_message_text(text)
            );
        }
    }

    #[test]
    fn text_that_is_no_url_is_left_as_it_is() {
        assert_eq!(for_message_text("acme"), "acme");
        assert_eq!(for_message_text(""), "");
        assert_eq!(
            for_message_text("https://idp.example/realms/a"),
            "https://idp.example/realms/a"
        );
    }

    #[test]
    fn user_information_is_told_as_parsed_and_as_written() {
        for with in [
            "https://user:s3cr3t@host.example/push",
            "https://user@host.example",
            "https://:s3cr3t@host.example/",
        ] {
            assert!(has_user_information(&Url::parse(with).unwrap()), "{with}");
            assert!(has_user_information_text(with), "{with}");
        }
        // empty for a parser, and written all the same
        assert!(!has_user_information(&Url::parse("https://@host.example/").unwrap()));
        assert!(has_user_information_text("https://@host.example/"));
        for without in [
            "https://host.example/push",
            "https://host.example/users/a@b",
            "https://host.example?mail=a@b",
            "https://host.example#a@b",
            "https://host.example\\a@b",
            "mailto:a@b",
        ] {
            assert!(!has_user_information_text(without), "{without}");
        }
        assert!(!has_user_information(
            &Url::parse("https://host.example/users/a@b").unwrap()
        ));
    }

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
