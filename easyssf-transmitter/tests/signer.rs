//! A signer that is given its key as a JWK or its keys as a JWK Set, as a file or a secret holds
//! them. After `NimbusSsfSetSignerTests` of the Java library.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use easyssf_transmitter::{JwtSsfSetSigner, SsfSetSigner};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use serde_json::{Map, Value, json};

/// A key that is in the repository for these tests and signs nothing else.
const RSA: &str = include_str!("keys/test-only-rsa-private.jwk.json");

fn rsa() -> Map<String, Value> {
    serde_json::from_str(RSA).unwrap()
}

fn ec(curve: &str, kid: &str) -> Map<String, Value> {
    let (d, point) = match curve {
        "P-256" => {
            let key = p256::SecretKey::try_generate_from_rng(&mut getrandom::SysRng).unwrap();
            (
                key.to_bytes().to_vec(),
                key.public_key().to_sec1_point(false).as_bytes().to_vec(),
            )
        }
        _ => {
            let key = p384::SecretKey::try_generate_from_rng(&mut getrandom::SysRng).unwrap();
            (
                key.to_bytes().to_vec(),
                key.public_key().to_sec1_point(false).as_bytes().to_vec(),
            )
        }
    };
    let coordinate = (point.len() - 1) / 2;
    json!({
        "kty": "EC", "crv": curve, "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&point[1..=coordinate]),
        "y": URL_SAFE_NO_PAD.encode(&point[1 + coordinate..]),
        "d": URL_SAFE_NO_PAD.encode(d),
    })
    .as_object()
    .cloned()
    .unwrap()
}

fn text(jwk: &Map<String, Value>) -> String {
    Value::Object(jwk.clone()).to_string()
}

fn refused(jwk: &Map<String, Value>) -> String {
    let message = JwtSsfSetSigner::of_jwk(&text(jwk)).expect_err("a key that is refused");
    // nothing of the key is repeated
    for member in ["d", "p", "q", "n", "x"] {
        if let Some(value) = jwk.get(member).and_then(Value::as_str) {
            assert!(!message.contains(value), "{message}");
        }
    }
    message
}

/// The SET a signer signs is verified with the key it publishes under the `kid` of the SET.
fn verifies_what_it_signs(signer: &JwtSsfSetSigner, algorithm: Algorithm, key_id: &str) {
    let set = signer
        .sign(json!({ "iss": "https://tx.example" }).as_object().unwrap())
        .unwrap();
    let header = jsonwebtoken::decode_header(&set).unwrap();
    assert_eq!((header.alg, header.kid.as_deref()), (algorithm, Some(key_id)));
    let published = signer.jwk_set();
    let key = published["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["kid"] == key_id)
        .expect("the key that signs is published");
    for private in ["d", "p", "q", "dp", "dq", "qi"] {
        assert!(key.get(private).is_none(), "{private} is published");
    }
    let key = DecodingKey::from_jwk(&serde_json::from_value(key.clone()).unwrap()).unwrap();
    let mut validation = Validation::new(algorithm);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    jsonwebtoken::decode::<Value>(&set, &key, &validation).expect("a SET its published key verifies");
}

#[test]
fn key_that_is_none_to_sign_with_is_refused_without_repeating_it() {
    assert_eq!(JwtSsfSetSigner::of_jwk("{ \"kty\": ").err().unwrap(), "Not a JWK");
    assert_eq!(JwtSsfSetSigner::of_jwk("[]").err().unwrap(), "Not a JWK");
    let change = |change: &dyn Fn(&mut Map<String, Value>), key: Map<String, Value>| {
        let mut key = key;
        change(&mut key);
        refused(&key)
    };
    // a public key
    for key in [rsa(), ec("P-256", "k")] {
        let message = change(&|key| drop(key.remove("d")), key);
        assert_eq!(message, "The key has no private part to sign with");
    }
    // without a key id nobody finds the key
    assert_eq!(
        change(&|key| drop(key.remove("kid")), rsa()),
        "A key that signs has a key id"
    );
    // PKCS #1 needs the primes
    for member in ["p", "q", "dp", "dq", "qi"] {
        let message = change(&|key| drop(key.remove(member)), rsa());
        assert!(message.starts_with("A private RSA key has its primes"), "{message}");
    }
    assert!(change(&|key| drop(key.insert("oth".into(), json!([]))), rsa()).contains("more than two primes"));
    // an algorithm the key does not sign with
    let not_rsa = change(&|key| drop(key.insert("alg".into(), json!("ES256"))), rsa());
    assert_eq!(not_rsa, "The alg of the key is none an RSA key signs with");
    let not_the_curve = change(&|key| drop(key.insert("alg".into(), json!("ES256"))), ec("P-384", "k"));
    assert_eq!(not_the_curve, "The alg of the key is not the one of its curve");
    let none = change(&|key| drop(key.insert("alg".into(), json!("none"))), rsa());
    assert_eq!(none, "The alg of the key is no algorithm a SET is signed with");
    // a curve and a type nothing is signed with here
    let curve = change(&|key| drop(key.insert("crv".into(), json!("P-521"))), ec("P-256", "k"));
    assert_eq!(curve, "An EC key that signs is one of the curve P-256 or P-384");
    let symmetric = json!({ "kty": "oct", "kid": "k", "k": "c2VjcmV0" });
    assert_eq!(
        refused(symmetric.as_object().unwrap()),
        "A SET is signed with an RSA or an EC key"
    );
    // a key for encryption, as for a key that is handed over loaded
    assert!(change(&|key| drop(key.insert("use".into(), json!("enc"))), rsa()).contains("use is sig"));
    // RFC 7518, section 3.3
    let short = change(
        &|key| drop(key.insert("n".into(), json!(URL_SAFE_NO_PAD.encode([0xffu8; 128])))),
        rsa(),
    );
    assert_eq!(short, "An RSA key that signs has 2048 bits or more");
}

/// A private part that is not the one of the public part that would be published: every SET
/// would be signed, and none verified.
#[test]
fn key_whose_parts_do_not_belong_together_is_refused() {
    let (one, other) = (ec("P-256", "k"), ec("P-256", "k"));
    let mut mixed = one.clone();
    mixed.insert("d".into(), other["d"].clone());
    assert_eq!(refused(&mixed), "What the key signs is not verified by its public part");
    let mut rsa_mixed = rsa();
    let mut n = URL_SAFE_NO_PAD.decode(rsa_mixed["n"].as_str().unwrap()).unwrap();
    let last = n.len() - 2;
    n[last] ^= 0x01;
    rsa_mixed.insert("n".into(), json!(URL_SAFE_NO_PAD.encode(n)));
    assert_eq!(
        refused(&rsa_mixed),
        "What the key signs is not verified by its public part"
    );
}

#[test]
fn set_of_keys_without_one_to_sign_with_is_refused() {
    assert_eq!(JwtSsfSetSigner::of_jwk_set("{}").err().unwrap(), "Not a JWK Set");
    assert_eq!(
        JwtSsfSetSigner::of_jwk_set("{\"keys\": [1]}").err().unwrap(),
        "Not a JWK Set"
    );
    assert_eq!(JwtSsfSetSigner::of_jwk_set(RSA).err().unwrap(), "Not a JWK Set");
    let mut public = rsa();
    for private in ["d", "p", "q", "dp", "dq", "qi"] {
        public.remove(private);
    }
    let only_public = json!({ "keys": [public] }).to_string();
    assert_eq!(
        JwtSsfSetSigner::of_jwk_set(&only_public).err().unwrap(),
        "The JWK Set has no private key to sign with"
    );
    // two keys under one key id cannot be told apart
    let twice = json!({ "keys": [ec("P-256", "same"), ec("P-384", "same")] }).to_string();
    assert!(JwtSsfSetSigner::of_jwk_set(&twice).is_err());
}

#[test]
fn key_signs_with_its_algorithm_or_the_one_of_its_kind() {
    verifies_what_it_signs(&JwtSsfSetSigner::of_jwk(RSA).unwrap(), Algorithm::RS256, "test-rsa-1");
    let mut pss = rsa();
    pss.insert("alg".into(), json!("PS384"));
    verifies_what_it_signs(
        &JwtSsfSetSigner::of_jwk(&text(&pss)).unwrap(),
        Algorithm::PS384,
        "test-rsa-1",
    );
    for (curve, algorithm) in [("P-256", Algorithm::ES256), ("P-384", Algorithm::ES384)] {
        let signer = JwtSsfSetSigner::of_jwk(&text(&ec(curve, "ec-1"))).unwrap();
        verifies_what_it_signs(&signer, algorithm, "ec-1");
    }
}

#[test]
fn first_private_key_of_a_set_signs_and_all_keys_are_published_without_their_private_part() {
    let (before, now) = (ec("P-256", "before"), ec("P-384", "now"));
    let mut published_only = ec("P-256", "next");
    published_only.remove("d");
    let set = json!({ "keys": [published_only, now, before, rsa()] }).to_string();
    let signer = JwtSsfSetSigner::of_jwk_set(&set).unwrap();
    verifies_what_it_signs(&signer, Algorithm::ES384, "now");
    let published = signer.jwk_set();
    let keys = published["keys"].as_array().unwrap();
    let mut key_ids: Vec<&str> = keys.iter().map(|key| key["kid"].as_str().unwrap()).collect();
    key_ids.sort_unstable();
    assert_eq!(key_ids, ["before", "next", "now", "test-rsa-1"]);
    assert!(keys.iter().all(|key| {
        ["d", "p", "q", "dp", "dq", "qi"]
            .iter()
            .all(|private| key.get(*private).is_none())
    }));
}
