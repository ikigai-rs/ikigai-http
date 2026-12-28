//! PKCE S256 from the `oauth2` library, checked against `tests/vectors/pkce_vectors.json`
//! (ledger #4245, step 3). The authorization code grant that will use it is not in this
//! build; this pins the library's S256 to the published vectors now.

#![cfg(feature = "oauth")]

use oauth2::{PkceCodeChallenge, PkceCodeVerifier};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/pkce_vectors.json");

fn unreserved(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

#[test]
fn the_librarys_s256_matches_every_vector_with_a_challenge() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let mut checked = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let Some(challenge) = case["challenge"].as_str() else {
            continue;
        };
        let verifier = PkceCodeVerifier::new(case["verifier"].as_str().unwrap().to_string());
        let ours = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        assert_eq!(ours.as_str(), challenge, "{}", case["name"]);
        assert_eq!(ours.method().as_str(), "S256");
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn a_verifier_the_library_generates_meets_the_vectors_rules() {
    // The library's own generator is the one a host will use: 32 random bytes, 43
    // characters of base64url, S256. The vectors' invalid cases (wrong length, a space)
    // never arise from it; `from_code_verifier_sha256` checks only the length, so a
    // verifier from elsewhere must be checked first (`ikigai_http::pkce`).
    for _ in 0..64 {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        assert!(unreserved(verifier.secret()));
        assert_eq!(challenge.method().as_str(), "S256");
        let again = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        assert_eq!(again.as_str(), challenge.as_str());
        // Neither type shows the verifier in its Debug.
        assert!(!format!("{verifier:?}").contains(verifier.secret()));
    }
}
