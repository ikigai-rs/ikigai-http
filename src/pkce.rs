//! PKCE verifier validation and S256 challenges (RFC 7636).
//!
//! The host must generate a fresh, cryptographically random verifier for each
//! authorization request. For example, base64url encoding 32 random bytes without
//! padding yields a 43-character verifier with 256 bits of entropy (RFC 7636
//! section 4.1). This module does not obtain randomness or store the verifier.
//! The host must keep it secret until it is sent to the token endpoint over TLS.

use sha2::{Digest, Sha256};
use std::fmt;

/// A verifier does not meet RFC 7636 section 4.1's length or alphabet rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifierError;

impl fmt::Display for VerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("The PKCE verifier must contain 43 to 128 unreserved ASCII characters.")
    }
}

impl std::error::Error for VerifierError {}

/// Check the length and alphabet of a supplied verifier, without assessing entropy.
pub fn validate_verifier(verifier: &str) -> Result<(), VerifierError> {
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(VerifierError);
    }
    Ok(())
}

/// Validate a verifier and compute its unpadded base64url SHA-256 challenge.
pub fn s256(verifier: &str) -> Result<String, VerifierError> {
    validate_verifier(verifier)?;
    Ok(crate::base64::encode_url(Sha256::digest(
        verifier.as_bytes(),
    )))
}
