//! The transmitter configuration metadata (SSF 1.0, section 7.1).

use serde_json::{Map, Value};
use url::Url;

use crate::support::{string_member, strings_member};
use crate::{SsfDeliveryMethod, SsfVersion};

/// The transmitter configuration metadata published at `.well-known/ssf-configuration` (SSF 1.0,
/// section 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfTransmitterMetadata {
    issuer: String,
    jwks_uri: Option<Url>,
    claims: Map<String, Value>,
}

impl SsfTransmitterMetadata {
    /// The `spec_version` of the final SSF 1.0 specification.
    pub const SPEC_VERSION_1_0: &'static str = "1_0";

    /// Metadata of a transmitter: its issuer, the location of its JWK Set if any, and all members
    /// of the metadata document.
    pub fn new(issuer: impl Into<String>, jwks_uri: Option<Url>, claims: Map<String, Value>) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_uri,
            claims,
        }
    }

    /// The transmitter issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Location of the transmitter's JWK Set, `None` if the metadata has none.
    pub fn jwks_uri(&self) -> Option<&Url> {
        self.jwks_uri.as_ref()
    }

    /// All members of the metadata document.
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// The version of the specification the transmitter implements (`spec_version`), `None` if
    /// the transmitter does not say.
    pub fn spec_version(&self) -> Option<&str> {
        string_member(&self.claims, "spec_version")
    }

    /// The delivery method URIs the transmitter supports (`delivery_methods_supported`), empty if
    /// the transmitter does not say.
    pub fn delivery_methods_supported(&self) -> Vec<String> {
        strings_member(&self.claims, "delivery_methods_supported")
    }

    /// Whether the transmitter supports the delivery method; `true` as well if it does not say
    /// which methods it supports.
    pub fn supports_delivery_method(&self, method: SsfDeliveryMethod) -> bool {
        let supported = self.delivery_methods_supported();
        supported.is_empty() || supported.iter().any(|uri| uri == method.uri())
    }

    /// The members of a complex subject the transmitter requires to be understood
    /// (`critical_subject_members`), empty if none.
    pub fn critical_subject_members(&self) -> Vec<String> {
        strings_member(&self.claims, "critical_subject_members")
    }

    /// The authorization schemes of the management endpoints (`authorization_schemes`), each with
    /// a `spec_urn`, empty if the transmitter does not say.
    pub fn authorization_schemes(&self) -> Vec<Map<String, Value>> {
        match self.claims.get("authorization_schemes") {
            Some(Value::Array(schemes)) => schemes.iter().filter_map(Value::as_object).cloned().collect(),
            _ => Vec::new(),
        }
    }

    /// Which subjects a stream receives events for by default (`default_subjects`): `ALL` or
    /// `NONE`, `None` if the transmitter does not say.
    pub fn default_subjects(&self) -> Option<&str> {
        string_member(&self.claims, "default_subjects")
    }

    /// Endpoint to create, read, update and delete streams.
    pub fn configuration_endpoint(&self) -> Option<Url> {
        self.url("configuration_endpoint")
    }

    /// Endpoint to read and update the status of a stream.
    pub fn status_endpoint(&self) -> Option<Url> {
        self.url("status_endpoint")
    }

    /// Endpoint to add subjects to a stream.
    pub fn add_subject_endpoint(&self) -> Option<Url> {
        self.url("add_subject_endpoint")
    }

    /// Endpoint to remove subjects from a stream.
    pub fn remove_subject_endpoint(&self) -> Option<Url> {
        self.url("remove_subject_endpoint")
    }

    /// Endpoint to request a verification event.
    pub fn verification_endpoint(&self) -> Option<Url> {
        self.url("verification_endpoint")
    }

    fn url(&self, name: &str) -> Option<Url> {
        string_member(&self.claims, name).and_then(|value| Url::parse(value).ok())
    }

    /// Reads the metadata a transmitter published: `None` unless `issuer` is a string. Every
    /// other member is read if it is of its type and is absent otherwise; nothing else is
    /// checked.
    pub fn from_claims(claims: Map<String, Value>) -> Option<Self> {
        let issuer = string_member(&claims, "issuer")?.to_owned();
        let jwks_uri = string_member(&claims, "jwks_uri").and_then(|value| Url::parse(value).ok());
        Some(Self::new(issuer, jwks_uri, claims))
    }

    /// The version of the specification the transmitter implements: the first implementer's
    /// draft if it names none (SSF 1.0, section 7.1), `None` for a version easyssf does not know.
    pub fn version(&self) -> Option<SsfVersion> {
        SsfVersion::from_spec_version(self.spec_version())
    }

    /// Writes the metadata of a transmitter: a method for each member of SSF 1.0, section 7.1,
    /// and [`claim`](SsfTransmitterMetadataBuilder::claim) for any other.
    pub fn builder(issuer: &str) -> SsfTransmitterMetadataBuilder {
        SsfTransmitterMetadataBuilder {
            issuer: issuer.to_owned(),
            jwks_uri: None,
            members: Vec::new(),
            further: Map::new(),
        }
    }
}

/// Builds the metadata of a transmitter (SSF 1.0, section 7.1). What is not named is left out.
#[derive(Debug, Clone)]
pub struct SsfTransmitterMetadataBuilder {
    issuer: String,
    jwks_uri: Option<Url>,
    members: Vec<(&'static str, Value)>,
    further: Map<String, Value>,
}

impl SsfTransmitterMetadataBuilder {
    fn member(mut self, name: &'static str, value: Value) -> Self {
        self.members.retain(|(known, _)| *known != name);
        self.members.push((name, value));
        self
    }

    /// The `spec_version`.
    pub fn spec_version(self, version: SsfVersion) -> Self {
        self.member("spec_version", version.value().into())
    }

    /// The `jwks_uri`, where the keys the SETs are signed with are published.
    pub fn jwks_uri(mut self, jwks_uri: &Url) -> Self {
        self.jwks_uri = Some(jwks_uri.clone());
        self.member("jwks_uri", jwks_uri.as_str().into())
    }

    /// The `delivery_methods_supported`, by the names of SSF 1.0.
    pub fn delivery_methods_supported(self, methods: &[SsfDeliveryMethod]) -> Self {
        let uris: Vec<Value> = methods.iter().map(|method| method.uri().into()).collect();
        self.member("delivery_methods_supported", uris.into())
    }

    /// The `configuration_endpoint`.
    pub fn configuration_endpoint(self, endpoint: &Url) -> Self {
        self.member("configuration_endpoint", endpoint.as_str().into())
    }

    /// The `status_endpoint`.
    pub fn status_endpoint(self, endpoint: &Url) -> Self {
        self.member("status_endpoint", endpoint.as_str().into())
    }

    /// The `add_subject_endpoint`.
    pub fn add_subject_endpoint(self, endpoint: &Url) -> Self {
        self.member("add_subject_endpoint", endpoint.as_str().into())
    }

    /// The `remove_subject_endpoint`.
    pub fn remove_subject_endpoint(self, endpoint: &Url) -> Self {
        self.member("remove_subject_endpoint", endpoint.as_str().into())
    }

    /// The `verification_endpoint`.
    pub fn verification_endpoint(self, endpoint: &Url) -> Self {
        self.member("verification_endpoint", endpoint.as_str().into())
    }

    /// The `critical_subject_members`.
    pub fn critical_subject_members<S: AsRef<str>>(self, members: &[S]) -> Self {
        let members: Vec<Value> = members.iter().map(|member| member.as_ref().into()).collect();
        self.member("critical_subject_members", members.into())
    }

    /// The `authorization_schemes`, each by its `spec_urn`: `urn:ietf:rfc:6749` for OAuth 2.0.
    pub fn authorization_schemes<S: AsRef<str>>(self, spec_urns: &[S]) -> Self {
        let schemes: Vec<Value> = spec_urns
            .iter()
            .map(|urn| serde_json::json!({ "spec_urn": urn.as_ref() }))
            .collect();
        self.member("authorization_schemes", schemes.into())
    }

    /// The `default_subjects`: `ALL` or `NONE`.
    pub fn default_subjects(self, default_subjects: &str) -> Self {
        self.member("default_subjects", default_subjects.into())
    }

    /// Any other member. A value of JSON `null` takes it out.
    pub fn claim(mut self, name: &str, value: impl Into<Value>) -> Self {
        match value.into() {
            Value::Null => {
                self.further.remove(name);
            }
            value => {
                self.further.insert(name.to_owned(), value);
            }
        }
        self
    }

    /// The metadata, in the order of the specification.
    pub fn build(self) -> SsfTransmitterMetadata {
        const ORDER: [&str; 11] = [
            "spec_version",
            "issuer",
            "jwks_uri",
            "delivery_methods_supported",
            "configuration_endpoint",
            "status_endpoint",
            "add_subject_endpoint",
            "remove_subject_endpoint",
            "verification_endpoint",
            "critical_subject_members",
            "authorization_schemes",
        ];
        let mut claims = Map::new();
        for name in ORDER.into_iter().chain(["default_subjects"]) {
            if name == "issuer" {
                claims.insert(name.to_owned(), Value::String(self.issuer.clone()));
            } else if let Some((_, value)) = self.members.iter().find(|(known, _)| *known == name) {
                claims.insert(name.to_owned(), value.clone());
            }
        }
        for (name, value) in self.further {
            claims.insert(name, value);
        }
        SsfTransmitterMetadata::new(self.issuer, self.jwks_uri, claims)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn builder_writes_what_a_receiver_reads() {
        let url = |path: &str| Url::parse(&format!("https://tx.example{path}")).unwrap();
        let metadata = SsfTransmitterMetadata::builder("https://tx.example")
            .spec_version(SsfVersion::Ssf10)
            .jwks_uri(&url("/jwks"))
            .delivery_methods_supported(&[SsfDeliveryMethod::Push, SsfDeliveryMethod::Poll])
            .configuration_endpoint(&url("/streams"))
            .status_endpoint(&url("/status"))
            .add_subject_endpoint(&url("/subjects/add"))
            .remove_subject_endpoint(&url("/subjects/remove"))
            .verification_endpoint(&url("/verify"))
            .authorization_schemes(&["urn:ietf:rfc:6749"])
            .default_subjects("NONE")
            .claim("vendor", 1)
            .claim("gone", "x")
            .claim("gone", Value::Null)
            .build();
        let read = SsfTransmitterMetadata::from_claims(metadata.claims().clone()).unwrap();
        assert_eq!(read, metadata);
        assert_eq!(read.issuer(), "https://tx.example");
        assert_eq!(read.version(), Some(SsfVersion::Ssf10));
        assert_eq!(read.jwks_uri().unwrap().as_str(), "https://tx.example/jwks");
        assert!(read.supports_delivery_method(SsfDeliveryMethod::Poll));
        assert_eq!(read.add_subject_endpoint().unwrap().path(), "/subjects/add");
        assert_eq!(read.authorization_schemes()[0]["spec_urn"], "urn:ietf:rfc:6749");
        assert_eq!(read.default_subjects(), Some("NONE"));
        assert_eq!(read.claims()["vendor"], 1);
        assert!(!read.claims().contains_key("gone"));
        // in the order of the specification
        let names: Vec<&String> = read.claims().keys().take(3).collect();
        assert_eq!(names, ["spec_version", "issuer", "jwks_uri"]);
    }

    #[test]
    fn metadata_without_an_issuer_is_none_and_a_version_is_known_or_not() {
        assert!(
            SsfTransmitterMetadata::from_claims(json!({ "jwks_uri": "https://t" }).as_object().unwrap().clone())
                .is_none()
        );
        assert!(SsfTransmitterMetadata::from_claims(json!({ "issuer": 1 }).as_object().unwrap().clone()).is_none());
        let of = |claims: Value| SsfTransmitterMetadata::from_claims(claims.as_object().unwrap().clone()).unwrap();
        // no version: the first implementer's draft (SSF 1.0, section 7.1)
        assert_eq!(
            of(json!({ "issuer": "https://t" })).version(),
            Some(SsfVersion::Ssf10Id1)
        );
        assert_eq!(
            of(json!({ "issuer": "https://t", "spec_version": "1_0-ID3" })).version(),
            Some(SsfVersion::Ssf10Id3)
        );
        assert_eq!(
            of(json!({ "issuer": "https://t", "spec_version": "2_0" })).version(),
            None
        );
        assert!(SsfVersion::Ssf10Id2.is_draft() && !SsfVersion::Ssf10.is_draft());
    }

    #[test]
    fn exposes_the_members_of_the_final_specification() {
        let claims = json!({
            "issuer": "https://t.example",
            "jwks_uri": "https://t.example/jwks",
            "spec_version": "1_0",
            "delivery_methods_supported": ["urn:ietf:rfc:8935"],
            "critical_subject_members": ["tenant"],
            "authorization_schemes": [{ "spec_urn": "urn:ietf:rfc:6749" }],
            "default_subjects": "ALL",
            "configuration_endpoint": "https://t.example/streams",
            "status_endpoint": "https://t.example/status",
            "add_subject_endpoint": "https://t.example/add",
            "remove_subject_endpoint": "https://t.example/remove",
            "verification_endpoint": "https://t.example/verify"
        });
        let metadata = SsfTransmitterMetadata::new(
            "https://t.example",
            Some(Url::parse("https://t.example/jwks").unwrap()),
            claims.as_object().unwrap().clone(),
        );
        assert_eq!(metadata.issuer(), "https://t.example");
        assert_eq!(metadata.jwks_uri().unwrap().as_str(), "https://t.example/jwks");
        assert_eq!(metadata.spec_version(), Some(SsfTransmitterMetadata::SPEC_VERSION_1_0));
        assert_eq!(metadata.delivery_methods_supported(), ["urn:ietf:rfc:8935"]);
        assert!(metadata.supports_delivery_method(SsfDeliveryMethod::Push));
        assert!(!metadata.supports_delivery_method(SsfDeliveryMethod::Poll));
        assert_eq!(metadata.critical_subject_members(), ["tenant"]);
        assert_eq!(metadata.authorization_schemes()[0]["spec_urn"], "urn:ietf:rfc:6749");
        assert_eq!(metadata.default_subjects(), Some("ALL"));
        assert_eq!(
            metadata.configuration_endpoint().unwrap().as_str(),
            "https://t.example/streams"
        );
        assert_eq!(metadata.status_endpoint().unwrap().as_str(), "https://t.example/status");
        assert_eq!(
            metadata.add_subject_endpoint().unwrap().as_str(),
            "https://t.example/add"
        );
        assert_eq!(
            metadata.remove_subject_endpoint().unwrap().as_str(),
            "https://t.example/remove"
        );
        assert_eq!(
            metadata.verification_endpoint().unwrap().as_str(),
            "https://t.example/verify"
        );
    }

    #[test]
    fn absent_members_are_empty_and_every_delivery_method_is_assumed_to_be_supported() {
        let metadata = SsfTransmitterMetadata::new("https://t.example", None, Map::new());
        assert!(metadata.jwks_uri().is_none());
        assert_eq!(metadata.spec_version(), None);
        assert!(metadata.delivery_methods_supported().is_empty());
        assert!(metadata.supports_delivery_method(SsfDeliveryMethod::Poll));
        assert!(metadata.critical_subject_members().is_empty());
        assert!(metadata.authorization_schemes().is_empty());
        assert_eq!(metadata.default_subjects(), None);
        assert!(metadata.configuration_endpoint().is_none());
        assert!(metadata.verification_endpoint().is_none());
    }

    #[test]
    fn claims_are_copied() {
        let mut claims = Map::new();
        claims.insert("x".to_owned(), json!(1));
        let metadata = SsfTransmitterMetadata::new("i", None, claims.clone());
        claims.insert("y".to_owned(), json!(2));
        assert_eq!(metadata.claims().len(), 1);
    }
}
