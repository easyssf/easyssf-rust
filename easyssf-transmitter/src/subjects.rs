//! Which subjects count for the subject of an event.

use easyssf_core::SsfSubject;
use easyssf_core::event::subjects;
use serde_json::{Map, Value};

/// Says which subjects a receiver may have added to or removed from its stream that stand for the
/// subject of an event, besides that subject itself: a group for its members, a tenant for its
/// users, a trust domain for its workloads. SSF 1.0 matches a subject with itself, and a complex
/// subject with its members (section 8.1.3.1), which the transmitter does without being told;
/// what else counts is the application's to say.
///
/// A matcher does not compare: it names the subjects, and the transmitter looks for the streams
/// that registered one of them, as it does for the subject of the event. With `default_subjects`
/// `NONE` a stream that added one of the subjects gets the event; with `ALL` a stream that
/// removed one of them does not. A closure is a matcher.
pub trait SsfSubjectMatcher: Send + Sync + 'static {
    /// The subject identifiers that stand for the subject of an event, as a receiver would have
    /// registered them; empty if there are none. The subject itself needs not be among them.
    fn standing_for(&self, subject: &SsfSubject) -> Vec<Map<String, Value>>;
}

impl<F> SsfSubjectMatcher for F
where
    F: Fn(&SsfSubject) -> Vec<Map<String, Value>> + Send + Sync + 'static,
{
    fn standing_for(&self, subject: &SsfSubject) -> Vec<Map<String, Value>> {
        self(subject)
    }
}

/// A `uri` subject without a path stands for every `uri` subject under it: the origin, a scheme
/// and an authority, as the subject of a trust domain is written (`wimse://trust.example.com`
/// for `wimse://trust.example.com/workload/payment`), with and without a slash at its end.
/// Nothing stands for a subject of another format, a URI without an authority, or one that is an
/// origin itself; a path prefix (`wimse://trust.example.com/workload`) stands for nothing, and a
/// `uri` member of a complex subject is not looked at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SsfUriOriginSubjectMatcher;

impl SsfSubjectMatcher for SsfUriOriginSubjectMatcher {
    fn standing_for(&self, subject: &SsfSubject) -> Vec<Map<String, Value>> {
        let raw = subject.raw();
        let (Some("uri"), Some(uri)) = (
            raw.get("format").and_then(Value::as_str),
            raw.get("uri").and_then(Value::as_str),
        ) else {
            return Vec::new();
        };
        // as it is written: scheme, "://", authority, and a path that names something
        let Some((scheme, rest)) = uri.split_once("://") else {
            return Vec::new();
        };
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, after) = rest.split_at(authority_end);
        let path = after.split(['?', '#']).next().unwrap_or_default();
        let is_scheme = scheme.chars().next().is_some_and(|first| first.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !is_scheme || authority.is_empty() || path.is_empty() || path == "/" || uri.chars().any(char::is_whitespace)
        {
            return Vec::new();
        }
        let origin = format!("{scheme}://{authority}");
        vec![subjects::uri(&origin), subjects::uri(&format!("{origin}/"))]
    }
}

/// The subjects a registration may name that count for the subject of an event: the subject
/// itself, each member of a complex subject, and each complex subject made of some of its
/// members. Subject matching is simplified to that: the store compares whole subjects.
pub(crate) fn matching(subject: &SsfSubject) -> Vec<Map<String, Value>> {
    let mut matching = vec![subject.raw().clone()];
    let members: Vec<(&str, Map<String, Value>)> = subject
        .members()
        .map(|(name, identifier)| (name, identifier.claims().clone()))
        .collect();
    // a complex subject has seven members at most (SSF 1.0, section 3.2)
    let members = &members[..members.len().min(8)];
    for combination in 1usize..(1 << members.len()) {
        let chosen: Vec<(&str, Map<String, Value>)> = members
            .iter()
            .enumerate()
            .filter(|(index, _)| combination & (1 << index) != 0)
            .map(|(_, member)| member.clone())
            .collect();
        if let [(_, only)] = chosen.as_slice() {
            matching.push(only.clone());
        }
        matching.push(subjects::complex_members(chosen));
    }
    matching
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use std::collections::HashSet;

    use super::*;
    use crate::store::subject_key;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn registration_counts_for_a_member_of_a_complex_subject_and_for_some_of_them() {
        let user = subjects::iss_sub("https://idp", "alice");
        let session = subjects::opaque("s1");
        let complex = subjects::complex(Some(user.clone()), Some(session.clone()));
        let matching = matching(&SsfSubject::from(Some(&complex)));
        let keys: HashSet<String> = matching.iter().map(subject_key).collect();
        assert!(keys.contains(&subject_key(&complex)));
        assert!(keys.contains(&subject_key(&user)));
        assert!(keys.contains(&subject_key(&session)));
        assert!(keys.contains(&subject_key(&subjects::complex(Some(user.clone()), None))));
        // a simple subject counts for itself only
        assert_eq!(super::matching(&SsfSubject::from(Some(&user))).len(), 1);
    }

    #[test]
    fn origin_of_a_uri_subject_stands_for_what_is_under_it() {
        let standing_for =
            |subject: Value| SsfUriOriginSubjectMatcher.standing_for(&SsfSubject::from(Some(&object(subject))));
        // nothing stands for a subject of another format, a URI without an authority, an
        // origin itself, and a uri member of a complex subject
        for nothing in [
            json!({ "format": "opaque", "id": "wimse://trust.example.com/workload/payment" }),
            json!({ "format": "uri", "uri": "urn:example:workload:payment" }),
            json!({ "format": "uri", "uri": "wimse://trust.example.com" }),
            json!({ "format": "uri", "uri": "wimse://trust.example.com/" }),
            json!({ "format": "uri", "uri": "wimse:///workload/payment" }),
            json!({ "format": "uri", "uri": "not a uri://host/path" }),
            json!({ "format": "uri", "uri": 1 }),
            json!({ "user": { "format": "uri", "uri": "wimse://trust.example.com/workload/payment" } }),
        ] {
            assert!(standing_for(nothing.clone()).is_empty(), "{nothing}");
        }
        assert_eq!(
            standing_for(json!({ "format": "uri", "uri": "wimse://trust.example.com/workload/payment?x=1" })),
            [
                object(json!({ "format": "uri", "uri": "wimse://trust.example.com" })),
                object(json!({ "format": "uri", "uri": "wimse://trust.example.com/" })),
            ]
        );
        // a closure is a matcher
        let tenant = |_: &SsfSubject| vec![object(json!({ "format": "opaque", "id": "tenant-1" }))];
        assert_eq!(tenant.standing_for(&SsfSubject::empty()).len(), 1);
    }
}
