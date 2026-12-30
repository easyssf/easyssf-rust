//! The URLs a transmitter may call without TLS, as patterns: a URL, a URL with `*` at its end,
//! or a scheme followed by `://*` for any URL of that scheme.

use url::Url;

/// Checks patterns: each is a URL with scheme, host and path, with `*` at its end at most, or a
/// scheme followed by `://*`.
///
/// # Errors
///
/// Names the pattern that is none.
pub fn validate<S: AsRef<str>>(patterns: &[S]) -> Result<(), String> {
    for pattern in patterns {
        let pattern = pattern.as_ref();
        if any_of_scheme(pattern).is_some() {
            continue;
        }
        let url = pattern.strip_suffix('*').unwrap_or(pattern);
        let fits = !url.contains('*')
            && Url::parse(url).is_ok_and(|parsed| {
                parsed.has_host()
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                    && parsed.fragment().is_none()
            });
        if !fits {
            return Err(format!(
                "A URL pattern is a URL with scheme, host and path, with * at its end at most, or a scheme followed \
                 by ://*: {pattern}"
            ));
        }
    }
    Ok(())
}

/// Whether the URL fits one of the patterns. A URL that names another place than it looks like
/// fits none: one with user information or a fragment, with dot segments, an encoded dot or a
/// backslash in its path.
pub fn matches<S: AsRef<str>>(patterns: &[S], url: &Url, as_sent: &str) -> bool {
    // the path as it was sent: the url crate removes dot segments, which would let
    // `/allowed/../other` pass for `/other` or the other way round
    let sent_path = as_sent
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|slash| &rest[slash..]))
        .unwrap_or("/");
    let sent_path = sent_path.split(['?', '#']).next().unwrap_or("/");
    let lower = sent_path.to_ascii_lowercase();
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || as_sent.contains('#')
        || as_sent.contains('@')
        || sent_path.contains("/../")
        || sent_path.ends_with("/..")
        || sent_path.contains("/./")
        || sent_path.ends_with("/.")
        || lower.contains("%2e")
        || sent_path.contains('\\')
        || lower.contains("%5c")
    {
        return false;
    }
    let path = url.path();
    let path_and_query = match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    patterns.iter().any(|pattern| {
        let pattern = pattern.as_ref();
        if let Some(scheme) = any_of_scheme(pattern) {
            return scheme.eq_ignore_ascii_case(url.scheme());
        }
        let prefix = pattern.ends_with('*');
        let Ok(allowed) = Url::parse(pattern.strip_suffix('*').unwrap_or(pattern)) else {
            return false;
        };
        if allowed.scheme() != url.scheme()
            || allowed.host_str() != url.host_str()
            || allowed.port_or_known_default() != url.port_or_known_default()
        {
            return false;
        }
        let allowed_path = match allowed.query() {
            Some(query) => format!("{}?{query}", allowed.path()),
            None => allowed.path().to_owned(),
        };
        if prefix {
            path.starts_with(&allowed_path)
        } else {
            path_and_query == allowed_path
        }
    })
}

/// The scheme of a pattern that allows any URL of a scheme, `http://*`.
fn any_of_scheme(pattern: &str) -> Option<&str> {
    let scheme = pattern.strip_suffix("://*")?;
    let mut characters = scheme.chars();
    (characters.next().is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')))
    .then_some(scheme)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fits(patterns: &[&str], url: &str) -> bool {
        Url::parse(url).is_ok_and(|parsed| matches(patterns, &parsed, url))
    }

    #[test]
    fn url_that_names_another_place_than_it_looks_like_fits_no_pattern() {
        let patterns = ["http://localhost:9001/ssf/*", "http://*"];
        for url in [
            "http://user@localhost:9001/ssf/push",
            "http://localhost:9001/ssf/../admin",
            "http://localhost:9001/ssf/..",
            "http://localhost:9001/ssf/./push",
            "http://localhost:9001/ssf/%2e%2e/admin",
            "http://localhost:9001/ssf/%2E%2E/admin",
            "http://localhost:9001/ssf\\..\\admin",
            // a dot at the end, and a backslash that some take for a slash
            "http://localhost:9001/ssf/.",
            "http://localhost:9001/ssf/push/.",
            "http://localhost:9001/ssf/..%5cadmin",
            "http://localhost:9001/ssf/%5C..%5Cadmin",
            "http://localhost:9001/ssf/push#fragment",
        ] {
            assert!(!fits(&patterns, url), "{url}");
        }
    }

    #[test]
    fn url_fits_a_pattern_by_scheme_host_port_and_path() {
        let patterns = ["http://localhost:9001/ssf/*", "http://rx.internal/push?tenant=a"];
        assert!(fits(&patterns, "http://localhost:9001/ssf/push"));
        assert!(fits(&patterns, "http://LOCALHOST:9001/ssf/push?x=1"));
        assert!(fits(&patterns, "http://rx.internal/push?tenant=a"));
        assert!(fits(&patterns, "http://rx.internal:80/push?tenant=a"));
        // another port, another host, another path, another scheme, another query
        assert!(!fits(&patterns, "http://localhost:9002/ssf/push"));
        assert!(!fits(&patterns, "http://localhost.example:9001/ssf/push"));
        assert!(!fits(&patterns, "http://localhost:9001/other"));
        assert!(!fits(&patterns, "https://localhost:9001/ssf/push"));
        assert!(!fits(&patterns, "http://rx.internal/push?tenant=b"));
        assert!(!fits(&patterns, "http://rx.internal/push"));
        // any URL of a scheme, for development
        assert!(fits(&["http://*"], "http://anything.example/x"));
        assert!(!fits(&["http://*"], "ftp://anything.example/x"));
        assert!(!fits(&[] as &[&str], "http://localhost/x"));
    }

    #[test]
    fn pattern_is_a_url_with_a_star_at_its_end_at_most() {
        assert!(validate(&["http://localhost:9001/ssf/*", "http://*", "https://rx.example/push"]).is_ok());
        for pattern in [
            "",
            "*",
            "http://*.example/push",
            "localhost/push",
            "http://user@host/push",
            "http://host/x#f",
            "://*",
        ] {
            assert!(validate(&[pattern]).is_err(), "{pattern}");
        }
    }
}
