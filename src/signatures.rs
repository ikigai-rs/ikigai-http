//! HTTP Message Signatures (RFC 9421) and `Content-Digest` (RFC 9530), behind the
//! `http-signatures` feature (off by default; ledger #4249).
//!
//! The protocol is the [`httpsig`] crate's (0.0.27): it builds the signature base, the
//! `Signature-Input` and `Signature` fields, parses them, and verifies. Nothing here
//! serializes a component line or a structured field itself.
//!
//! **Keys never leave ikigai-sign.** httpsig's [`SigningKey`] is a trait, so signing is done
//! in two steps: httpsig builds the signature base, a [`RawSigner`] (normally
//! [`KernelSigner`], which issues `urn:sign:raw` from ikigai-sign 0.7.2) signs those bytes,
//! and httpsig writes the fields from the answer. httpsig never holds a private key.
//!
//! **The shared rule** ([`covered_components`], [`REQUIRED_PARAMETERS`]): a signature covers
//! `@method`, `@target-uri`, and `content-digest` when the message has a body, and carries
//! `created`, `expires`, `nonce`, `keyid` and `alg`. [`verify`] refuses a signature that
//! covers less or carries fewer.
//!
//! **What [`verify`] adds to httpsig.** httpsig 0.0.27 verifies with whatever key it is given
//! and does not compare the signature's `alg` with it, and its own expiry check reads the
//! system clock (which panics on `wasm32-unknown-unknown`). So [`verify`] takes `now` from the
//! caller, compares `alg` with the key's algorithm, and only ever holds an asymmetric key
//! ([`VerifyKey`] has no HMAC form), so a key looked up by `keyid` can never be an HMAC key.
//!
//! ```
//! use ikigai_http::signatures::{covered_components, REQUIRED_PARAMETERS};
//! assert_eq!(covered_components(true), ["@method", "@target-uri", "content-digest"]);
//! assert_eq!(covered_components(false), ["@method", "@target-uri"]);
//! assert_eq!(REQUIRED_PARAMETERS, ["created", "expires", "nonce", "keyid", "alg"]);
//! ```

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use base64::Engine as _;
use futures_io::AsyncRead;
use httpsig::prelude::message_component::{HttpMessageComponent, HttpMessageComponentId};
use httpsig::prelude::{
    AlgorithmName, HttpSigError, HttpSigResult, HttpSignatureBase, HttpSignatureHeaders,
    HttpSignatureParams, PublicKey, SigningKey, VerifyingKey,
};
use ikigai_core::{ArgRef, Capability, Iri, Kernel, Request, Verb};
use sha2::{Digest as _, Sha256};

/// The label this module signs under (`sig1=…` in both fields).
pub const LABEL: &str = "sig1";

/// The signature parameters the shared rule requires, in the order they are written.
pub const REQUIRED_PARAMETERS: [&str; 5] = ["created", "expires", "nonce", "keyid", "alg"];

/// The covered components the shared rule names, in order.
pub fn covered_components(has_body: bool) -> &'static [&'static str] {
    if has_body {
        &["@method", "@target-uri", "content-digest"]
    } else {
        &["@method", "@target-uri"]
    }
}

/// The two algorithms signed and verified here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// `ed25519` (RFC 9421 §3.3.6).
    Ed25519,
    /// `ecdsa-p256-sha256` (RFC 9421 §3.3.4).
    EcdsaP256Sha256,
}

impl Algorithm {
    /// The RFC 9421 algorithm name.
    pub fn name(self) -> &'static str {
        self.httpsig().as_str()
    }

    fn httpsig(self) -> AlgorithmName {
        match self {
            Algorithm::Ed25519 => AlgorithmName::Ed25519,
            Algorithm::EcdsaP256Sha256 => AlgorithmName::EcdsaP256Sha256,
        }
    }
}

// ---- Content-Digest (RFC 9530) ---------------------------------------------------------

/// A `Content-Digest` (RFC 9530) computed as the body passes, `sha-256` only.
#[derive(Clone, Default)]
pub struct ContentDigest(Sha256);

impl ContentDigest {
    /// A digest of no bytes yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hash the next part of the body.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// The field value, `sha-256=:<base64>:`.
    pub fn finish(self) -> String {
        let digest = self.0.finalize();
        format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(digest)
        )
    }
}

impl fmt::Debug for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContentDigest(sha-256)")
    }
}

/// The `Content-Digest` of a whole body held in memory.
///
/// ```
/// // RFC 9530 §6.3: the empty body.
/// assert_eq!(
///     ikigai_http::signatures::content_digest(b""),
///     "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
/// );
/// ```
pub fn content_digest(body: &[u8]) -> String {
    let mut digest = ContentDigest::new();
    digest.update(body);
    digest.finish()
}

/// An [`AsyncRead`] that passes a body through unchanged and hashes it as it goes, so the
/// `Content-Digest` is ready when the body ends and the body is never held whole.
pub struct DigestingReader<R> {
    inner: R,
    digest: ContentDigest,
}

impl<R> DigestingReader<R> {
    /// Wrap a body.
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            digest: ContentDigest::new(),
        }
    }

    /// The `Content-Digest` of every byte read so far. Read to the end first.
    pub fn content_digest(&self) -> String {
        self.digest.clone().finish()
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for DigestingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.digest.update(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
}

// ---- the message and the parameters ----------------------------------------------------

/// What a signature covers, as the signer sent it or as the verifier received it.
#[derive(Clone, Debug)]
pub struct Message<'a> {
    /// The request method.
    pub method: &'a str,
    /// The full target URI (RFC 9421 §2.2.2).
    pub target_uri: &'a str,
    /// The body's `Content-Digest`, computed from the body (by [`DigestingReader`] or
    /// [`content_digest`]); `None` when there is no body.
    pub content_digest: Option<&'a str>,
}

/// The parameters a signer sets. `created` and `expires` are Unix seconds.
#[derive(Clone, Debug)]
pub struct Parameters {
    /// When the signature was made.
    pub created: u64,
    /// When it stops being accepted.
    pub expires: u64,
    /// A value the verifier can use to refuse a replay.
    pub nonce: String,
    /// The key's name for the verifier.
    pub keyid: String,
    /// The signing key's algorithm.
    pub alg: Algorithm,
}

fn http_params(message: &Message<'_>, p: &Parameters) -> HttpSigResult<HttpSignatureParams> {
    let ids = covered_components(message.content_digest.is_some())
        .iter()
        .map(|c| HttpMessageComponentId::try_from(*c))
        .collect::<HttpSigResult<Vec<_>>>()?;
    let mut params = HttpSignatureParams::try_new(&ids)?;
    params
        .set_created(p.created)
        .set_expires(p.expires)
        .set_nonce(&p.nonce)
        .set_keyid(&p.keyid)
        .set_alg(&p.alg.httpsig());
    Ok(params)
}

/// The signature base over the rule's components, built by httpsig. `None` if the message
/// lacks a component the parameters cover.
fn base(message: &Message<'_>, params: &HttpSignatureParams) -> Result<HttpSignatureBase, Refusal> {
    let mut lines = Vec::new();
    for id in &params.covered_components {
        let value = match id.to_string().trim_matches('"') {
            "@method" => message.method,
            "@target-uri" => message.target_uri,
            "content-digest" => message
                .content_digest
                .ok_or(Refusal::MissingComponent("content-digest".into()))?,
            other => return Err(Refusal::UnexpectedComponent(other.to_string())),
        };
        let line = HttpMessageComponent::try_from((id, &[value.to_string()][..]))
            .map_err(|e| Refusal::Malformed(e.to_string()))?;
        lines.push(line);
    }
    HttpSignatureBase::try_new(&lines, params).map_err(|e| Refusal::Malformed(e.to_string()))
}

/// The signature base the rule gives for this message and these parameters, as bytes.
pub fn signature_base(message: &Message<'_>, params: &Parameters) -> Result<Vec<u8>, Refusal> {
    let params = http_params(message, params).map_err(|e| Refusal::Malformed(e.to_string()))?;
    Ok(base(message, &params)?.as_bytes())
}

// ---- signing ---------------------------------------------------------------------------

/// Something that signs a signature base and holds the key itself: ikigai-sign, through
/// [`KernelSigner`]. It answers the bare signature (Ed25519 `R‖S`, ES256 `r‖s`).
#[async_trait]
pub trait RawSigner: Send + Sync {
    /// Sign `base`.
    async fn sign_raw(&self, base: &[u8]) -> Result<Vec<u8>, ikigai_core::Error>;
}

/// Signs through ikigai-sign's `urn:sign:raw` (0.7.2 and later): the kernel resolves the key
/// and ikigai-sign signs, so the key never reaches this crate. The caller's capability must
/// hold `urn:cap:sign:raw`, and the host must have named `key` in
/// `ikigai_sign::space_with_raw_keys`.
pub struct KernelSigner<'k> {
    kernel: &'k Kernel,
    capability: &'k Capability,
    key: String,
}

impl<'k> KernelSigner<'k> {
    /// `key` is the IRI of the private key resource ikigai-sign reads, not the key.
    pub fn new(kernel: &'k Kernel, capability: &'k Capability, key: impl Into<String>) -> Self {
        Self {
            kernel,
            capability,
            key: key.into(),
        }
    }
}

impl fmt::Debug for KernelSigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelSigner")
            .field("key", &self.key)
            .finish()
    }
}

#[async_trait]
impl RawSigner for KernelSigner<'_> {
    async fn sign_raw(&self, base: &[u8]) -> Result<Vec<u8>, ikigai_core::Error> {
        let iri = Iri::parse("urn:sign:raw")
            .map_err(|e| ikigai_core::Error::Endpoint(format!("urn:sign:raw: {e}")))?;
        let request = Request::new(Verb::Source, iri)
            .with_arg("in", ArgRef::Inline(base.to_vec()))
            .with_arg("key", ArgRef::Inline(self.key.as_bytes().to_vec()));
        Ok(self.kernel.issue(request, self.capability).await?.bytes)
    }
}

/// httpsig's [`SigningKey`] over a signature already made by a [`RawSigner`] for one exact
/// base. It holds no key; asked to sign any other bytes, it refuses.
struct Presigned {
    base: Vec<u8>,
    signature: Vec<u8>,
    keyid: String,
    alg: Algorithm,
}

impl SigningKey for Presigned {
    fn sign(&self, data: &[u8]) -> HttpSigResult<Vec<u8>> {
        if data == self.base.as_slice() {
            Ok(self.signature.clone())
        } else {
            Err(HttpSigError::InvalidSignature(
                "the signature was made for a different signature base".into(),
            ))
        }
    }
    fn key_id(&self) -> String {
        self.keyid.clone()
    }
    fn alg(&self) -> AlgorithmName {
        self.alg.httpsig()
    }
}

/// The two fields a signed request carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureFields {
    /// The `Signature-Input` field value.
    pub signature_input: String,
    /// The `Signature` field value.
    pub signature: String,
}

/// Sign `message` under the shared rule: httpsig builds the base, `signer` signs it, httpsig
/// writes the fields.
pub async fn sign(
    message: &Message<'_>,
    params: &Parameters,
    signer: &dyn RawSigner,
) -> Result<SignatureFields, SignError> {
    let http = http_params(message, params).map_err(|e| SignError::Base(e.to_string()))?;
    let base = base(message, &http).map_err(|e| SignError::Base(e.to_string()))?;
    let bytes = base.as_bytes();
    let signature = signer.sign_raw(&bytes).await.map_err(SignError::Signer)?;
    let key = Presigned {
        base: bytes,
        signature,
        keyid: params.keyid.clone(),
        alg: params.alg,
    };
    let headers = base
        .build_signature_headers(&key, Some(LABEL))
        .map_err(|e| SignError::Base(e.to_string()))?;
    Ok(SignatureFields {
        signature_input: headers.signature_input_header_value(),
        signature: headers.signature_header_value(),
    })
}

/// Why signing failed. It never carries a key or a signature.
#[derive(Debug)]
pub enum SignError {
    /// The signature base could not be built.
    Base(String),
    /// The signer refused or failed.
    Signer(ikigai_core::Error),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::Base(e) => write!(f, "the signature base could not be built: {e}"),
            SignError::Signer(e) => write!(f, "the signer did not sign: {e}"),
        }
    }
}

impl std::error::Error for SignError {}

// ---- verifying -------------------------------------------------------------------------

/// A public key a verifier trusts, with its algorithm. There is no symmetric form, so a key
/// found by `keyid` is never an HMAC secret.
#[derive(Clone)]
pub struct VerifyKey {
    alg: Algorithm,
    key: PublicKey,
}

impl VerifyKey {
    /// An SPKI public key in PEM, of the stated algorithm.
    pub fn from_spki_pem(alg: Algorithm, pem: &str) -> Result<Self, Refusal> {
        let key = PublicKey::from_pem(&alg.httpsig(), pem)
            .map_err(|_| Refusal::Malformed(format!("not an SPKI {} public key", alg.name())))?;
        Ok(Self { alg, key })
    }

    /// The key's algorithm.
    pub fn alg(&self) -> Algorithm {
        self.alg
    }
}

impl fmt::Debug for VerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyKey").field("alg", &self.alg).finish()
    }
}

/// What a verified signature said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The `keyid` it named.
    pub keyid: String,
    /// Its `nonce`, for the caller's replay check.
    pub nonce: String,
    /// Its `created`.
    pub created: u64,
    /// Its `expires`.
    pub expires: u64,
}

/// Why a signature was refused. The sentences name what was wrong and never echo a
/// signature or a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The fields do not parse, or there is not exactly one signature.
    Malformed(String),
    /// The rule requires a component the signature does not cover.
    MissingComponent(String),
    /// The signature covers a component the rule does not name.
    UnexpectedComponent(String),
    /// The rule requires a parameter the signature does not carry.
    MissingParameter(&'static str),
    /// `expires` is not after `now`.
    Expired,
    /// `created` is later than `now`.
    NotYetValid,
    /// No trusted key has this `keyid`.
    UnknownKeyId(String),
    /// The signature's `alg` is not the algorithm of the key its `keyid` names.
    AlgorithmMismatch {
        /// The `alg` parameter.
        alg: String,
        /// The key's algorithm.
        key: &'static str,
    },
    /// The body's digest is not the `Content-Digest` the message carries.
    BodyChanged,
    /// The signature does not verify over the message.
    BadSignature,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Malformed(e) => write!(f, "the message signature is malformed: {e}"),
            Refusal::MissingComponent(c) => write!(f, "the message signature does not cover {c}, which it must"),
            Refusal::UnexpectedComponent(c) => write!(f, "the message signature covers {c}, which the rule does not name"),
            Refusal::MissingParameter(p) => write!(f, "the message signature has no {p} parameter, which it must"),
            Refusal::Expired => f.write_str("the message signature has expired"),
            Refusal::NotYetValid => f.write_str("the message signature was created in the future"),
            Refusal::UnknownKeyId(k) => write!(f, "no trusted key has the keyid {k}"),
            Refusal::AlgorithmMismatch { alg, key } => write!(f, "the message signature says its algorithm is {alg}, but the key its keyid names is {key}"),
            Refusal::BodyChanged => f.write_str("the body does not match its Content-Digest"),
            Refusal::BadSignature => f.write_str("the message signature does not verify"),
        }
    }
}

impl std::error::Error for Refusal {}

/// Verify a received message under the shared rule.
///
/// `message` is built by the verifier from what it received, with `content_digest` computed
/// from the body it read (not copied from the header); `received_digest` is the
/// `Content-Digest` field the message carried. `keys` finds a trusted key by `keyid`.
pub fn verify(
    message: &Message<'_>,
    signature_input: &str,
    signature: &str,
    received_digest: Option<&str>,
    now: u64,
    keys: impl Fn(&str) -> Option<VerifyKey>,
) -> Result<Verified, Refusal> {
    let map = HttpSignatureHeaders::try_parse(signature, signature_input)
        .map_err(|e| Refusal::Malformed(e.to_string()))?;
    if map.len() != 1 {
        return Err(Refusal::Malformed(
            "there is not exactly one signature".into(),
        ));
    }
    let headers = map
        .values()
        .next()
        .ok_or(Refusal::Malformed("no signature".into()))?;
    let params = headers.signature_params();

    // The rule's components, exactly and in order.
    let covered: Vec<String> = params
        .covered_components
        .iter()
        .map(|id| id.to_string().trim_matches('"').to_string())
        .collect();
    let has_body = message.content_digest.is_some() || received_digest.is_some();
    for required in covered_components(has_body) {
        if !covered.iter().any(|c| c == required) {
            return Err(Refusal::MissingComponent((*required).to_string()));
        }
    }
    if covered.as_slice() != covered_components(has_body) {
        let extra = covered
            .iter()
            .find(|c| !covered_components(has_body).contains(&c.as_str()))
            .cloned()
            .unwrap_or_else(|| "its components out of order".into());
        return Err(Refusal::UnexpectedComponent(extra));
    }

    let created = params.created.ok_or(Refusal::MissingParameter("created"))?;
    let expires = params.expires.ok_or(Refusal::MissingParameter("expires"))?;
    let nonce = params
        .nonce
        .clone()
        .ok_or(Refusal::MissingParameter("nonce"))?;
    let keyid = params
        .keyid
        .clone()
        .ok_or(Refusal::MissingParameter("keyid"))?;
    let alg = params.alg.clone().ok_or(Refusal::MissingParameter("alg"))?;

    if expires <= now {
        return Err(Refusal::Expired);
    }
    if created > now {
        return Err(Refusal::NotYetValid);
    }

    let key = keys(&keyid).ok_or_else(|| Refusal::UnknownKeyId(keyid.clone()))?;
    if alg != key.alg.name() {
        return Err(Refusal::AlgorithmMismatch {
            alg,
            key: key.alg.name(),
        });
    }

    if message.content_digest != received_digest {
        return Err(Refusal::BodyChanged);
    }

    let base = base(message, params)?;
    // httpsig keeps the bytes private and shows them as base64; its own
    // `verify_signature_headers` reads the system clock, so the key's `verify` is called here.
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(headers.signature().to_string())
        .map_err(|_| Refusal::BadSignature)?;
    key.key
        .verify(&base.as_bytes(), &signature_bytes)
        .map_err(|_| Refusal::BadSignature)?;

    Ok(Verified {
        keyid,
        nonce,
        created,
        expires,
    })
}
