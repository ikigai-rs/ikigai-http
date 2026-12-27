#![cfg(feature = "pkce")]

use ikigai_http::pkce;
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/pkce_vectors.json");

#[test]
fn every_pkce_vector() {
    assert!(VECTORS.is_ascii());
    assert!(!VECTORS.contains('\r'));
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors["version"], 1);
    let cases = vectors["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(!case["source"].as_str().unwrap().is_empty());
        let verifier = case["verifier"].as_str().unwrap();
        if let Some(challenge) = case["challenge"].as_str() {
            assert!(pkce::validate_verifier(verifier).is_ok(), "{name}");
            assert_eq!(pkce::s256(verifier).unwrap(), challenge, "{name}");
        } else if case["valid"].as_bool().unwrap() {
            assert!(pkce::validate_verifier(verifier).is_ok(), "{name}");
            assert!(pkce::s256(verifier).is_ok(), "{name}");
        } else {
            let err = pkce::validate_verifier(verifier).expect_err(name);
            assert_eq!(pkce::s256(verifier).unwrap_err(), err, "{name}");
            assert!(!format!("{err} {err:?}").contains(verifier), "{name}");
            assert_eq!(
                err.to_string(),
                "The PKCE verifier must contain 43 to 128 unreserved ASCII characters."
            );
        }
    }
}
