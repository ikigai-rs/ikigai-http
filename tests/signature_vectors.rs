//! HTTP Message Signatures (RFC 9421) over ikigai-sign, ledger #4249.
//!
//! Every key here is a published test key: RFC 9421 appendix B.1.3 (`test-key-ecc-p256`) and
//! B.1.4 (`test-key-ed25519`), in `tests/vectors/rfc9421/`. None is a secret.
#![cfg(feature = "http-signatures")]

use std::sync::Arc;

use base64::Engine as _;
use futures::executor::block_on;
use futures::io::AsyncReadExt as _;
use httpsig::prelude::message_component::HttpMessageComponent;
use httpsig::prelude::{
    AlgorithmName, HttpSignatureBase, HttpSignatureParams, PublicKey, VerifyingKey as _,
};
use ikigai_core::{Capability, Exact, FnEndpoint, Kernel, ReprType, Representation};
use ikigai_http::signatures::{
    content_digest, sign, verify, Algorithm, DigestingReader, KernelSigner, Message, Parameters,
    Refusal, VerifyKey,
};

const ED_KEY: &str = "urn:test:key:rfc9421:ed25519";
const EC_KEY: &str = "urn:test:key:rfc9421:p256";

fn vector(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/vectors/rfc9421/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .unwrap()
}

/// A kernel with ikigai-sign mounted, the two RFC private keys served as resources, and both
/// named for bare-byte signing. The keys are read by ikigai-sign only.
fn kernel() -> Kernel {
    let key = |pem: String| {
        FnEndpoint::new("key", move |_| {
            Ok(Representation::new(
                ReprType::new("application/x-pem-file"),
                pem.clone().into_bytes(),
            ))
        })
    };
    let space = ikigai_sign::space_with_raw_keys([ED_KEY, EC_KEY])
        .bind(Exact::new(ED_KEY), key(vector("test-key-ed25519.pem")))
        .bind(Exact::new(EC_KEY), key(vector("test-key-ecc-p256.pem")));
    Kernel::new(Arc::new(space))
}

fn raw_cap() -> Capability {
    Capability::scoped([ikigai_sign::CAP_SIGN_RAW])
}

/// httpsig rebuilds the RFC's signature base from its own lines and parameters.
fn rfc_base(name: &str) -> (HttpSignatureBase, String) {
    let text = vector(name);
    let (lines, params) = text.rsplit_once('\n').unwrap();
    let params = params.strip_prefix("\"@signature-params\": ").unwrap();
    let components = lines
        .lines()
        .map(|l| HttpMessageComponent::try_from(l).unwrap())
        .collect::<Vec<_>>();
    let params = HttpSignatureParams::try_from(params).unwrap();
    (
        HttpSignatureBase::try_new(&components, &params).unwrap(),
        text,
    )
}

#[test]
fn rfc9421_b26_ed25519_base_and_signature_byte_for_byte() {
    let (base, text) = rfc_base("b26-ed25519.base");
    assert_eq!(base.as_bytes(), text.as_bytes(), "the signature base");

    let kernel = kernel();
    let cap = raw_cap();
    let signer = KernelSigner::new(&kernel, &cap, ED_KEY);
    let signature = block_on(ikigai_http::signatures::RawSigner::sign_raw(
        &signer,
        &base.as_bytes(),
    ))
    .unwrap();
    assert_eq!(signature, b64(&vector("b26-ed25519.signature")));
}

#[test]
fn rfc9421_b24_ecdsa_p256_signature_verifies() {
    let (base, text) = rfc_base("b24-ecdsa-p256.base");
    assert_eq!(base.as_bytes(), text.as_bytes(), "the signature base");
    let key = PublicKey::from_pem(
        &AlgorithmName::EcdsaP256Sha256,
        &vector("test-key-ecc-p256.pub.pem"),
    )
    .unwrap();
    let signature = b64(&vector("b24-ecdsa-p256.signature"));
    key.verify(&base.as_bytes(), &signature).unwrap();
    let mut changed = base.as_bytes();
    changed[1] ^= 1;
    assert!(key.verify(&changed, &signature).is_err());
}

#[test]
fn rfc9530_content_digest_streamed_and_whole() {
    // RFC 9530 §6.3: the empty body.
    assert_eq!(
        content_digest(b""),
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    );
    // RFC 9530 §6.3: `{"hello": "world"}` and a newline (Content-Length 19).
    let body = b"{\"hello\": \"world\"}\n";
    assert_eq!(
        content_digest(body),
        "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"
    );
    // Streamed in small reads, the same digest, and the body passes through unchanged.
    let mut reader = DigestingReader::new(futures::io::Cursor::new(body.to_vec()));
    let mut out = Vec::new();
    let mut chunk = [0u8; 3];
    loop {
        let n = block_on(reader.read(&mut chunk)).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(out, body);
    assert_eq!(reader.content_digest(), content_digest(body));
}

const NOW: u64 = 1_800_000_000;
const URI: &str = "https://api.example.com/items?x=1";
const BODY: &[u8] = b"{\"name\": \"item\"}";

fn params(alg: Algorithm, keyid: &str) -> Parameters {
    Parameters {
        created: NOW - 10,
        expires: NOW + 290,
        nonce: "bm9uY2UtMQ".into(),
        keyid: keyid.into(),
        alg,
    }
}

fn keys(id: &str) -> Option<VerifyKey> {
    match id {
        "test-key-ed25519" => Some(
            VerifyKey::from_spki_pem(Algorithm::Ed25519, &vector("test-key-ed25519.pub.pem"))
                .unwrap(),
        ),
        "test-key-ecc-p256" => Some(
            VerifyKey::from_spki_pem(
                Algorithm::EcdsaP256Sha256,
                &vector("test-key-ecc-p256.pub.pem"),
            )
            .unwrap(),
        ),
        _ => None,
    }
}

/// The client signs a POST with a body through ikigai-sign.
fn signed(alg: Algorithm, keyid: &str, key: &str) -> ikigai_http::signatures::SignatureFields {
    let kernel = kernel();
    let cap = raw_cap();
    let signer = KernelSigner::new(&kernel, &cap, key);
    let digest = content_digest(BODY);
    let message = Message {
        method: "POST",
        target_uri: URI,
        content_digest: Some(&digest),
    };
    block_on(sign(&message, &params(alg, keyid), &signer)).unwrap()
}

/// The server checks a POST whose body it read as `body`, carrying `Content-Digest: header`.
fn check(
    fields: &ikigai_http::signatures::SignatureFields,
    body: &[u8],
    header: &str,
    now: u64,
) -> Result<ikigai_http::signatures::Verified, Refusal> {
    let digest = content_digest(body);
    let message = Message {
        method: "POST",
        target_uri: URI,
        content_digest: Some(&digest),
    };
    verify(
        &message,
        &fields.signature_input,
        &fields.signature,
        Some(header),
        now,
        keys,
    )
}

#[test]
fn ed25519_and_ecdsa_sign_on_the_client_and_verify_on_the_server() {
    for (alg, keyid, key) in [
        (Algorithm::Ed25519, "test-key-ed25519", ED_KEY),
        (Algorithm::EcdsaP256Sha256, "test-key-ecc-p256", EC_KEY),
    ] {
        let fields = signed(alg, keyid, key);
        assert!(fields.signature_input.starts_with(
            "sig1=(\"@method\" \"@target-uri\" \"content-digest\");created=1799999990;expires=1800000290;nonce=\"bm9uY2UtMQ\""
        ), "{}", fields.signature_input);
        assert!(fields
            .signature_input
            .contains(&format!("alg=\"{}\"", alg.name())));
        let verified = check(&fields, BODY, &content_digest(BODY), NOW).unwrap();
        assert_eq!(verified.keyid, keyid);
        assert_eq!(verified.nonce, "bm9uY2UtMQ");
    }
}

#[test]
fn a_request_without_a_body_covers_method_and_target_uri() {
    let kernel = kernel();
    let cap = raw_cap();
    let signer = KernelSigner::new(&kernel, &cap, ED_KEY);
    let message = Message {
        method: "GET",
        target_uri: URI,
        content_digest: None,
    };
    let fields = block_on(sign(
        &message,
        &params(Algorithm::Ed25519, "test-key-ed25519"),
        &signer,
    ))
    .unwrap();
    assert!(fields
        .signature_input
        .starts_with("sig1=(\"@method\" \"@target-uri\");"));
    verify(
        &message,
        &fields.signature_input,
        &fields.signature,
        None,
        NOW,
        keys,
    )
    .unwrap();
}

#[test]
fn a_changed_body_is_refused() {
    let fields = signed(Algorithm::Ed25519, "test-key-ed25519", ED_KEY);
    // The body changed and its header was left alone.
    let changed = b"{\"name\": \"other\"}";
    assert_eq!(
        check(&fields, changed, &content_digest(BODY), NOW),
        Err(Refusal::BodyChanged)
    );
    // The body changed and the header was rewritten to match: the signature no longer holds.
    assert_eq!(
        check(&fields, changed, &content_digest(changed), NOW),
        Err(Refusal::BadSignature)
    );
}

#[test]
fn a_covered_component_that_is_missing_is_refused() {
    // Signed as a request without a body, then received with one: content-digest is not covered.
    let kernel = kernel();
    let cap = raw_cap();
    let signer = KernelSigner::new(&kernel, &cap, ED_KEY);
    let bare = Message {
        method: "POST",
        target_uri: URI,
        content_digest: None,
    };
    let fields = block_on(sign(
        &bare,
        &params(Algorithm::Ed25519, "test-key-ed25519"),
        &signer,
    ))
    .unwrap();
    assert_eq!(
        check(&fields, BODY, &content_digest(BODY), NOW),
        Err(Refusal::MissingComponent("content-digest".into()))
    );
    // A signature-input that drops @target-uri.
    let fields = signed(Algorithm::Ed25519, "test-key-ed25519", ED_KEY);
    let input = fields.signature_input.replace(" \"@target-uri\"", "");
    let refused = verify(
        &Message {
            method: "POST",
            target_uri: URI,
            content_digest: Some(&content_digest(BODY)),
        },
        &input,
        &fields.signature,
        Some(&content_digest(BODY)),
        NOW,
        keys,
    );
    assert_eq!(
        refused,
        Err(Refusal::MissingComponent("@target-uri".into()))
    );
}

#[test]
fn an_expired_signature_is_refused() {
    let fields = signed(Algorithm::Ed25519, "test-key-ed25519", ED_KEY);
    assert_eq!(
        check(&fields, BODY, &content_digest(BODY), NOW + 290),
        Err(Refusal::Expired)
    );
    assert!(check(&fields, BODY, &content_digest(BODY), NOW + 289).is_ok());
}

#[test]
fn an_alg_that_does_not_match_the_key_is_refused() {
    // Signed with the Ed25519 key but naming the P-256 key's keyid.
    let fields = signed(Algorithm::Ed25519, "test-key-ecc-p256", ED_KEY);
    let refused = check(&fields, BODY, &content_digest(BODY), NOW);
    assert_eq!(
        refused,
        Err(Refusal::AlgorithmMismatch {
            alg: "ed25519".into(),
            key: "ecdsa-p256-sha256"
        })
    );
    assert_eq!(
        refused.unwrap_err().to_string(),
        "the message signature says its algorithm is ed25519, but the key its keyid names is ecdsa-p256-sha256"
    );
}

#[test]
fn an_unknown_keyid_is_refused() {
    let fields = signed(Algorithm::Ed25519, "test-key-unknown", ED_KEY);
    let refused = check(&fields, BODY, &content_digest(BODY), NOW).unwrap_err();
    assert_eq!(refused, Refusal::UnknownKeyId("test-key-unknown".into()));
    assert_eq!(
        refused.to_string(),
        "no trusted key has the keyid test-key-unknown"
    );
}

#[test]
fn no_key_reaches_a_debug_or_an_error() {
    let key = keys("test-key-ed25519").unwrap();
    assert_eq!(format!("{key:?}"), "VerifyKey { alg: Ed25519 }");
    let kernel = kernel();
    let cap = raw_cap();
    let signer = KernelSigner::new(&kernel, &cap, ED_KEY);
    assert_eq!(
        format!("{signer:?}"),
        format!("KernelSigner {{ key: \"{ED_KEY}\" }}")
    );
    // Without urn:cap:sign:raw, ikigai-sign refuses, and the error holds no key.
    let none = Capability::scoped([] as [&str; 0]);
    let refused = KernelSigner::new(&kernel, &none, ED_KEY);
    let message = Message {
        method: "GET",
        target_uri: URI,
        content_digest: None,
    };
    let err = block_on(sign(&message, &params(Algorithm::Ed25519, "k"), &refused))
        .unwrap_err()
        .to_string();
    assert!(!err.contains("MC4CAQAw"), "{err}");
    assert!(!err.contains("PRIVATE KEY"), "{err}");
}
