//! Which stream follows or leaves out which subject, asked from the subject.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use easyssf_core::SsfSubject;
use easyssf_core::event::subjects;
use serde_json::{Map, Value};

/// The subjects the receivers added and removed, in memory. A subject is compared as a whole:
/// two subject identifiers are the same if they have the same members with the same values,
/// whatever their order.
#[derive(Default)]
pub(crate) struct Subjects {
    /// By stream: the subjects its receiver added (`default_subjects` `NONE`) or removed (`ALL`).
    registered: Mutex<HashMap<String, HashSet<String>>>,
}

impl Subjects {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, HashSet<String>>> {
        self.registered.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn register(&self, stream_id: &str, subject: &Map<String, Value>) {
        self.lock()
            .entry(stream_id.to_owned())
            .or_default()
            .insert(key(subject));
    }

    pub(crate) fn unregister(&self, stream_id: &str, subject: &Map<String, Value>) {
        if let Some(subjects) = self.lock().get_mut(stream_id) {
            subjects.remove(&key(subject));
        }
    }

    pub(crate) fn clear(&self, stream_id: &str) {
        self.lock().remove(stream_id);
    }

    /// Whether the stream has one of the given subjects registered.
    pub(crate) fn has_any(&self, stream_id: &str, subjects: &[Map<String, Value>]) -> bool {
        let registered = self.lock();
        registered
            .get(stream_id)
            .is_some_and(|known| subjects.iter().any(|subject| known.contains(&key(subject))))
    }
}

/// A subject as text that is the same for the same members, whatever their order.
fn key(subject: &Map<String, Value>) -> String {
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(members) => {
                let mut names: Vec<&String> = members.keys().collect();
                names.sort();
                Value::Object(
                    names
                        .into_iter()
                        .map(|name| (name.clone(), canonical(&members[name])))
                        .collect(),
                )
            }
            Value::Array(elements) => Value::Array(elements.iter().map(canonical).collect()),
            other => other.clone(),
        }
    }
    canonical(&Value::Object(subject.clone())).to_string()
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

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn subject_is_compared_as_a_whole_whatever_the_order_of_its_members() {
        let subjects = Subjects::default();
        subjects.register(
            "s",
            &object(json!({ "format": "iss_sub", "iss": "https://idp", "sub": "alice" })),
        );
        assert!(subjects.has_any(
            "s",
            &[object(
                json!({ "sub": "alice", "iss": "https://idp", "format": "iss_sub" })
            )]
        ));
        assert!(!subjects.has_any(
            "s",
            &[object(
                json!({ "format": "iss_sub", "iss": "https://idp", "sub": "Alice" })
            )]
        ));
        assert!(!subjects.has_any(
            "other",
            &[object(
                json!({ "format": "iss_sub", "iss": "https://idp", "sub": "alice" })
            )]
        ));
        subjects.unregister(
            "s",
            &object(json!({ "format": "iss_sub", "sub": "alice", "iss": "https://idp" })),
        );
        assert!(!subjects.has_any(
            "s",
            &[object(
                json!({ "format": "iss_sub", "iss": "https://idp", "sub": "alice" })
            )]
        ));
    }

    #[test]
    fn registration_counts_for_a_member_of_a_complex_subject_and_for_some_of_them() {
        let user = subjects::iss_sub("https://idp", "alice");
        let session = subjects::opaque("s1");
        let complex = subjects::complex(Some(user.clone()), Some(session.clone()));
        let matching = matching(&SsfSubject::from(Some(&complex)));
        let keys: HashSet<String> = matching.iter().map(key).collect();
        assert!(keys.contains(&key(&complex)));
        assert!(keys.contains(&key(&user)));
        assert!(keys.contains(&key(&session)));
        assert!(keys.contains(&key(&subjects::complex(Some(user.clone()), None))));
        // a simple subject counts for itself only
        assert_eq!(super::matching(&SsfSubject::from(Some(&user))).len(), 1);
    }
}
