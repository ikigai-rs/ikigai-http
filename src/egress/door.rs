//! The egress door (ledger #3745, step 2 of `docs/egress-credentials.md`): a caller
//! sends `urn:secret:<name>` where a credential goes, and the door puts the real value
//! on the request at the wire.
//!
//! One endpoint per method, `urn:http:egress:{method}` (`get`, `head`, `post`, `put`,
//! `patch`, `delete`, `propfind`, `report`), each resolved with its method's verb as the
//! plain `urn:http:*` endpoint is. Mount them with [`door_space`], which takes all three
//! host seams: a [`RuleStore`], a [`SecretSource`] and an [`EgressAudit`]. There is no
//! way to mount the door without them, and [`crate::space`] mounts none of it.
//!
//! ## Order of checks
//!
//! 1. The arguments are parsed and the single reference found ([`Error::InvalidArgument`]):
//!    it is the whole `authorization=` value, a whole header value in `headers=`, or a
//!    whole query parameter value (after percent-decoding) of an `https` `url`. Every
//!    argument is searched for `urn:secret:`, so a reference anywhere else, a second
//!    reference, a literal credential in the same position, `max_age=`, a URL that is
//!    not `https`, and a header in `headers=` that can change the method or the address
//!    (`X-HTTP-Method-Override` and the others in `OVERRIDE_HEADERS`) are refused here.
//! 2. `urn:cap:secret:use:<name>` (an exclusion `urn:cap:secret:use:-<name>` refuses it)
//!    and a principal, before the rule store or the secret source is consulted
//!    ([`Error::Denied`]). A caller without the grant gets the same answer whether or not
//!    the secret or a rule exists.
//! 3. The rules: none names the secret, [`Error::NotFound`]; none covers this request,
//!    [`Error::Denied`]; two or more cover it, [`Error::Conflict`] (two rules could place
//!    the value differently or treat an echo differently, so the door refuses rather than
//!    choose).
//! 4. The net ACL for the first hop, under the caller's capability ([`Error::Denied`]).
//! 5. The `sending` line is written through [`EgressAudit`]. If it cannot be, nothing is
//!    fetched or sent ([`Error::Endpoint`]).
//! 6. The value is fetched from [`SecretSource`] (absent: [`Error::Conflict`], which no
//!    composition's cache keeps; see items 14 and 16 of "Where the build differs" in
//!    `docs/egress-credentials.md`) and placed
//!    through [`auth::bearer`] or [`auth::basic`], as a header value, or percent-encoded
//!    into its query parameter. A value that does not fit, is not UTF-8 or is shorter than
//!    [`MIN_SECRET_BYTES`] is [`Error::Conflict`].
//! 7. The request is sent through the plain endpoints' own send path, under the door's
//!    redirect policy, with nothing cacheable.
//! 8. The answer's headers and body are scanned for the value and its encodings, then the
//!    final use line is written and the answer returned.
//!
//! Every error the door returns passes through the same scrubber, which replaces the
//! value and each encoding of it with `[redacted urn:secret:<name>]`.
//!
//! ## What is never cached
//!
//! Every answer and every failure keeps [`Representation::new`]'s `Always` expiry: the
//! kernel serves no hit, so every use reaches the wire and writes its line.

use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ikigai_core::{
    ArgRef, ArgSpec, Description, Endpoint, EndpointSpace, Error, Exact, Expiry, FailureClass,
    Invocation, Representation, Result,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use url::Url;

use super::{covers, is_secret_name, Echo, Placement, Position, Rule, RuleStore, Uncovered, Use};
use crate::{
    auth, net_allows_port, request_headers, Caching, HttpEndpoint, HttpTransport, Method,
    Redirects, DEFAULT_MAX_RESPONSE_BYTES, ROUTING_HEADERS,
};

/// The prefix of the use scope: `urn:cap:secret:use:<name>` lets a caller have the door
/// place the secret `<name>`. It never returns the bytes, and it is independent of
/// ikigai-secret's `urn:cap:secret:read:<name>`.
pub const USE_SCOPE_PREFIX: &str = "urn:cap:secret:use:";

/// The shortest secret the door sends, in bytes (decision 8). Below it a substring
/// search for echoes gives false positives.
pub const MIN_SECRET_BYTES: usize = 16;

const SECRET_PREFIX: &str = "urn:secret:";
const XSD_ANY_URI: &str = "http://www.w3.org/2001/XMLSchema#anyURI";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// The characters a query placement escapes: everything but RFC 3986's unreserved set.
const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The door's IRI for `method`: `urn:http:egress:get` and so on.
///
/// ```
/// use ikigai_http::{egress::door_iri, Method};
/// assert_eq!(door_iri(Method::Get), "urn:http:egress:get");
/// assert_eq!(door_iri(Method::Propfind), "urn:http:egress:propfind");
/// ```
pub fn door_iri(method: Method) -> String {
    format!("urn:http:egress:{}", method.as_str().to_ascii_lowercase())
}

/// The door's id for `method`: `http-egress-get` and so on.
pub fn door_id(method: Method) -> String {
    format!("http-egress-{}", method.as_str().to_ascii_lowercase())
}

// ---------------------------------------------------------------------------------
// The seams
// ---------------------------------------------------------------------------------

/// A secret's bytes, as a [`SecretSource`] hands them to the door.
///
/// Its `Debug` is `Secret(<redacted>)` and it has no `Display` and no `Clone`, so the
/// value cannot reach a `Debug` or a log line through it. Nothing outside this crate
/// can read it back.
///
/// **It is not wiped when dropped.** No crate in this crate's dependency graph wipes
/// memory (`zeroize` is not in it), and writing a wipe here would be a second, unvetted
/// copy of one. The value, and the header or URL text the door places it in, stay in
/// freed memory until the allocator reuses it.
///
/// ```
/// let secret = ikigai_http::egress::Secret::new(b"an example secret value".to_vec());
/// assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
/// ```
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wrap a secret's bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Secret(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Secret {
    fn from(bytes: Vec<u8>) -> Self {
        Secret(bytes)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Where the door reads a secret's value: the host's seam. A host adapts it to
/// `ikigai_secret::Backend::get`. The caller never reaches it, and the door calls it
/// only after every check has passed and the use line is reserved.
///
/// An error from `get` is reported as "the secret store could not be read" and its text
/// is dropped, since the door cannot know what it holds.
///
/// The door reads through [`SecretSource::obtain`], which a source may override when a
/// value has to be fetched before it can be handed over (the OAuth 2 client, behind the
/// `oauth` feature, obtains and renews an access token there). Its default calls `get`,
/// so a source that only implements `get` needs nothing else, and no `#[async_trait]`.
#[async_trait]
pub trait SecretSource: Send + Sync {
    /// The secret named `name` (without `urn:secret:`), or `None` when it is absent.
    fn get(&self, name: &str) -> Result<Option<Secret>>;

    /// The secret named `name`, obtained if it has to be: what the door calls at step 6.
    /// The default answers [`SecretSource::get`], with any error reported as "the secret
    /// store could not be read" and its text dropped.
    async fn obtain(&self, name: &str) -> std::result::Result<Option<Secret>, Unobtained> {
        self.get(name).map_err(|_| Unobtained::unreadable())
    }
}

/// Why [`SecretSource::obtain`] has no value to hand over.
///
/// A source outside this crate can only answer [`Unobtained::unreadable()`], which the
/// door reports without any text of the source's. The crate's own OAuth 2 client says
/// in a sentence why it has no token (the authorization server refused, or the client
/// stopped after a refresh token was reused); that sentence never holds a token, a
/// client secret or any part of a token endpoint's answer.
#[derive(Debug)]
pub struct Unobtained(Unobtainable);

#[derive(Debug)]
enum Unobtainable {
    Unreadable,
    #[cfg_attr(not(feature = "oauth"), allow(dead_code))]
    Said(Error),
}

impl Unobtained {
    /// The store could not be read. The door says so and adds nothing else.
    pub fn unreadable() -> Self {
        Unobtained(Unobtainable::Unreadable)
    }

    /// A sentence this crate wrote, passed on by the door as it stands.
    #[cfg_attr(not(feature = "oauth"), allow(dead_code))]
    pub(crate) fn said(error: Error) -> Self {
        Unobtained(Unobtainable::Said(error))
    }

    /// The error the door answers for `reference` (`urn:secret:NAME`).
    fn into_error(self, reference: &str) -> Error {
        match self.0 {
            Unobtainable::Unreadable => Error::Endpoint(format!(
                "the secret store could not be read for {reference}, so the request was not sent"
            )),
            Unobtainable::Said(error) => error,
        }
    }
}

/// What a use line says happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The reservation written before the value is fetched and the request sent. A line
    /// with no final line after it is evidence that a use happened and did not finish.
    Sending,
    /// The answer was served as the origin sent it.
    Ok,
    /// The answer was served with the echoed value redacted (`echo: redact`).
    Redacted,
    /// The door refused or failed, with the error's kind (`Error::kind`, such as
    /// `denied`, `not-found` or `conflict`).
    Refused(&'static str),
}

impl Outcome {
    /// The outcome's token: `sending`, `ok`, `redacted`, or the error's kind.
    pub fn token(&self) -> &'static str {
        match self {
            Outcome::Sending => "sending",
            Outcome::Ok => "ok",
            Outcome::Redacted => "redacted",
            Outcome::Refused(kind) => kind,
        }
    }
}

/// One use line: everything the door says about a use, and nothing else. There is no
/// field for the value, a header, the query or the body, so a line cannot carry them.
///
/// `Display` writes the line without its time, which the log adds:
///
/// ```text
/// log:EgressUse urn:secret:github-token principal=urn:agent:triage rule=urn:http:egress:rule:id:github-api-read method=GET host=api.github.com path=/repos/ikigai-rs/ikigai-http/issues outcome=ok status=200
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UseLine {
    /// The reference, `urn:secret:<name>`.
    pub secret: String,
    /// The caller's principal.
    pub principal: String,
    /// The covering rule's IRI, once one is found.
    pub rule: Option<String>,
    /// The request's method.
    pub method: Method,
    /// The requested host, as the URL names it.
    pub host: String,
    /// The requested path, without its query or fragment.
    pub path: String,
    /// What happened.
    pub outcome: Outcome,
    /// The origin's status, when one was answered and the door knows it.
    pub status: Option<u16>,
}

/// The log class a use line is written as. A host declares it `rdfs:subClassOf` a log
/// class of its log's vocabulary.
pub const USE_LINE_CLASS: &str = "log:EgressUse";

impl fmt::Display for UseLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{USE_LINE_CLASS} {} principal={} rule={} method={} host={} path={} outcome={}",
            self.secret,
            self.principal,
            self.rule.as_deref().unwrap_or("none"),
            self.method.as_str(),
            self.host,
            self.path,
            self.outcome.token(),
        )?;
        if let Some(status) = self.status {
            write!(f, " status={status}")?;
        }
        Ok(())
    }
}

/// Where the door writes its use lines: the host's seam. A host adapts it to
/// ikigai-log's `LogHandle::write`, and must answer an error when the log cannot take
/// the line, including when `LogHandle::write` answers `Ok(None)` because no segment is
/// open. Logging is required: when the `sending` line cannot be written, nothing is
/// fetched or sent.
pub trait EgressAudit: Send + Sync {
    /// Write one line.
    fn write(&self, line: &UseLine) -> Result<()>;
}

// ---------------------------------------------------------------------------------
// Mounting
// ---------------------------------------------------------------------------------

struct Seams {
    transport: Arc<dyn HttpTransport>,
    rules: Arc<dyn RuleStore>,
    secrets: Arc<dyn SecretSource>,
    audit: Arc<dyn EgressAudit>,
    max_response_bytes: usize,
}

/// The eight door endpoints, `urn:http:egress:get` to `urn:http:egress:report`, over
/// the host's transport and its three seams. Mount it beside [`crate::space`] and
/// [`super::rule_space`] (usually over the same `RuleStore`); the IRIs do not overlap.
/// Responses use the 8 MiB default limit; [`door_space_with`] sets another.
///
/// A complete host (the same example is in README.md):
///
/// ```
/// use std::sync::{Arc, Mutex};
///
/// use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Request, Result, Verb};
/// use ikigai_http::egress::{
///     door_space, Approval, EgressAudit, MemoryRuleStore, Rule, RuleStore, Secret, SecretSource,
///     UseLine,
/// };
/// use ikigai_http::{HttpRequest, HttpResponse, HttpTransport};
///
/// // 1. The secret source. A real host adapts `ikigai_secret::Backend::get`; this one holds
/// //    one value, which the door alone ever reads.
/// struct Keystore;
/// impl SecretSource for Keystore {
///     fn get(&self, name: &str) -> Result<Option<Secret>> {
///         Ok((name == "github-token").then(|| Secret::new(b"an-example-token-value".to_vec())))
///     }
/// }
///
/// // 2. The audit. A real host adapts ikigai-log's `LogHandle::write` and answers an error
/// //    when it answers `Ok(None)` (no segment open): then nothing is sent.
/// #[derive(Default)]
/// struct Log(Mutex<Vec<String>>);
/// impl EgressAudit for Log {
///     fn write(&self, line: &UseLine) -> Result<()> {
///         self.0.lock().map_err(|_| Error::Unavailable("log".into()))?.push(line.to_string());
///         Ok(())
///     }
/// }
///
/// // 3. The transport: the host's HTTP client, which never follows redirects itself.
/// struct Client;
/// #[async_trait::async_trait]
/// impl HttpTransport for Client {
///     async fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, String> {
///         // The value is on the request here, and only here.
///         assert_eq!(request.headers.iter().find(|(k, _)| k == "Authorization").unwrap().1,
///                    "Bearer an-example-token-value");
///         Ok(HttpResponse { status: 200, headers: vec![], body: b"[]".to_vec().into() })
///     }
/// }
///
/// // The rules: the same store a host mounts `egress::rule_space` over, so rule edits
/// // (approved by a second person) take effect on the next use.
/// let rules = Arc::new(MemoryRuleStore::new());
/// rules.put(
///     Rule::from_json(br#"{"id": "github-api-read", "secret": "urn:secret:github-token",
///         "placement": {"authorization": "bearer"}, "host": "api.github.com",
///         "methods": ["GET", "HEAD"], "path": "/repos/ikigai-rs"}"#).unwrap(),
///     None, "urn:agent:brian", Approval::SingleOperator,
/// ).unwrap();
///
/// // All three seams, or no door.
/// let log = Arc::new(Log::default());
/// let kernel = Kernel::new(Arc::new(door_space(Arc::new(Client), rules, Arc::new(Keystore), log.clone())));
///
/// // The agent holds a use grant, a net grant and a principal; never the value.
/// let agent = Capability::scoped([
///     "urn:cap:secret:use:github-token",
///     "urn:cap:net:api.github.com",
/// ])
/// .with_principal("urn:agent:triage")
/// .unwrap();
/// let get = Request::new(Verb::Source, Iri::parse("urn:http:egress:get").unwrap())
///     .with_arg("url", ArgRef::Inline(b"https://api.github.com/repos/ikigai-rs/ikigai-http/issues".to_vec()))
///     .with_arg("authorization", ArgRef::Inline(b"urn:secret:github-token".to_vec()));
/// let answer = futures::executor::block_on(kernel.issue(get, &agent)).unwrap();
/// assert_eq!(answer.bytes, b"[]");
///
/// // One reservation and one final line, with no value in either.
/// let lines = log.0.lock().unwrap();
/// assert_eq!(lines.len(), 2);
/// assert!(lines[1].ends_with("outcome=ok status=200"));
/// ```
pub fn door_space(
    transport: Arc<dyn HttpTransport>,
    rules: Arc<dyn RuleStore>,
    secrets: Arc<dyn SecretSource>,
    audit: Arc<dyn EgressAudit>,
) -> EndpointSpace {
    door_space_with(transport, rules, secrets, audit, DEFAULT_MAX_RESPONSE_BYTES)
}

/// [`door_space`] with the host's response-body limit in bytes. A larger answer is
/// refused with `OverBudget`, never cut short and served.
pub fn door_space_with(
    transport: Arc<dyn HttpTransport>,
    rules: Arc<dyn RuleStore>,
    secrets: Arc<dyn SecretSource>,
    audit: Arc<dyn EgressAudit>,
    max_response_bytes: usize,
) -> EndpointSpace {
    let seams = Arc::new(Seams {
        transport,
        rules,
        secrets,
        audit,
        max_response_bytes,
    });
    Method::ALL
        .into_iter()
        .fold(EndpointSpace::new(), |space, method| {
            space.bind(
                Exact::new(door_iri(method)),
                Door {
                    method,
                    seams: seams.clone(),
                },
            )
        })
}

struct Door {
    method: Method,
    seams: Arc<Seams>,
}

/// The host's transport, keeping the last status the origin answered, so the final use
/// line names it when the send path turns that status into an error.
struct Answered {
    inner: Arc<dyn HttpTransport>,
    status: Arc<AtomicU32>,
}

#[async_trait]
impl HttpTransport for Answered {
    async fn send(
        &self,
        request: crate::HttpRequest,
    ) -> std::result::Result<crate::HttpResponse, String> {
        let answer = self.inner.send(request).await;
        if let Ok(response) = &answer {
            self.status
                .store(u32::from(response.status), Ordering::SeqCst);
        }
        answer
    }
}

// ---------------------------------------------------------------------------------
// Step 1: the arguments
// ---------------------------------------------------------------------------------

/// Where the request put the reference, owned.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Found {
    Authorization,
    Header(String),
    Query(String),
}

impl Found {
    fn position(&self) -> Position<'_> {
        match self {
            Found::Authorization => Position::Authorization,
            Found::Header(name) => Position::Header(name),
            Found::Query(param) => Position::Query(param),
        }
    }
}

struct Parsed {
    name: String,
    found: Found,
    url: Url,
    host: String,
    port: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Parsed {
    fn reference(&self) -> String {
        format!("{SECRET_PREFIX}{}", self.name)
    }
}

/// Why the door sends no range request: each part of an echo would be too short to
/// recognize, so two parts could carry the credential out in halves.
const NO_RANGES: &str = "the egress door does not send a range request, because each part of \
     an answer could carry part of the credential past the scan";

/// What an override header can change: the method a server acts with, or the address
/// (the path) it acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Overrides {
    Method,
    Address,
}

impl Overrides {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Overrides::Method => "method",
            Overrides::Address => "address",
        }
    }
}

/// Request headers that some servers obey in place of the request line, so a rule that
/// judged the method and path would not be judging what the server does (ledger #5345).
/// The door refuses each one in `headers=`, and a rule that places a secret in one is
/// refused when written. Compared ignoring ASCII case, with `_` read as `-`, because CGI
/// and the server interfaces built on it (WSGI, Rack, PHP's `$_SERVER`) spell both
/// `HTTP_X_HTTP_METHOD_OVERRIDE`.
///
/// Not detected: a server's own custom override header, and an override in the query or
/// the body (such as `_method`).
pub(crate) const OVERRIDE_HEADERS: [(&str, Overrides); 5] = [
    // Replaces a POST's method. Symfony's `Request::getMethod` obeys it by default
    // (https://github.com/symfony/http-foundation/blob/v8.2.2/Request.php#L1327), as do
    // Rack's `MethodOverride` and ASP.NET Core's `HttpMethodOverrideMiddleware` when
    // installed (https://github.com/rack/rack/blob/v3.2.9/lib/rack/method_override.rb).
    ("X-HTTP-Method-Override", Overrides::Method),
    // Replaces a POST's method. Scalatra's `MethodOverride` obeys it
    // (https://github.com/scalatra/scalatra/blob/v3.2.1/core/src/main/scala/org/scalatra/MethodOverride.scala#L13),
    // and SharePoint's REST interface asks for PUT and MERGE through it
    // (https://learn.microsoft.com/en-us/sharepoint/dev/sp-add-ins/complete-basic-operations-using-sharepoint-rest-endpoints).
    ("X-HTTP-Method", Overrides::Method),
    // Replaces a POST's method. Scalatra's `MethodOverride` (same source, L13) and Iris's
    // `methodoverride` middleware obey it by default
    // (https://github.com/kataras/iris/blob/v14.0.1/middleware/methodoverride/methodoverride.go#L96).
    ("X-Method-Override", Overrides::Method),
    // Replaces the path. WordPress's `wp_fix_server_vars` takes `REQUEST_URI` from it on
    // IIS (https://github.com/WordPress/wordpress-develop/blob/7.2.0/src/wp-includes/load.php#L49-L51);
    // Zend Framework 1 obeyed it always, and Symfony did until CVE-2018-14773.
    ("X-Original-URL", Overrides::Address),
    // Replaces the path. Yii2's `resolveRequestUri` reads it before `REQUEST_URI`, from
    // a trusted host (https://github.com/yiisoft/yii2/blob/2.0.56/framework/web/Request.php#L1123-L1124),
    // and WordPress on IIS reads it as it reads X-Original-URL (load.php#L52-L54).
    ("X-Rewrite-URL", Overrides::Address),
];

/// The listed name and what it changes, when `header` is an override header.
pub(crate) fn override_header(header: &str) -> Option<(&'static str, Overrides)> {
    let spelled = header.replace('_', "-");
    OVERRIDE_HEADERS
        .iter()
        .find(|(name, _)| spelled.eq_ignore_ascii_case(name))
        .copied()
}

/// The arguments the door turns into request headers.
const HEADER_ARGS: [&str; 4] = ["accept", "authorization", "content_type", "headers"];

const WHERE_A_REFERENCE_GOES: &str = "a secret reference may only be the whole authorization \
     value, a whole header value in headers, or a whole query parameter value";

fn invalid(name: &str, detail: impl Into<String>) -> Error {
    Error::InvalidArgument {
        name: name.to_string(),
        detail: detail.into(),
    }
}

/// How many times `urn:secret:` appears in `text`, ignoring ASCII case.
fn mentions(text: &str) -> usize {
    text.to_ascii_lowercase().matches(SECRET_PREFIX).count()
}

/// A URL's text with every escape decoded, so an escaped reference is seen too.
fn decoded(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

/// The name in a whole-value reference, if `value` is one.
fn whole_reference(value: &str) -> Option<&str> {
    value.strip_prefix(SECRET_PREFIX)
}

/// The query's pairs as written: (raw name, raw value or `None` for a bare name).
fn raw_pairs(query: &str) -> Vec<(&str, Option<&str>)> {
    query
        .split('&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| match piece.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (piece, None),
        })
        .collect()
}

fn parse(inv: &Invocation<'_>, method: Method) -> Result<Parsed> {
    let request = inv.request;
    if request.args.contains_key("max_age") {
        return Err(invalid(
            "max_age",
            "the egress door never caches an answer, so it takes no max_age",
        ));
    }
    for arg in ["range", "if_range"] {
        if request.args.contains_key(arg) {
            return Err(invalid(arg, NO_RANGES));
        }
    }
    // Every argument is searched, so each must be readable here.
    let mut texts: Vec<(&str, String)> = Vec::new();
    for (name, arg) in &request.args {
        let ArgRef::Inline(bytes) = arg else {
            return Err(invalid(
                name,
                "the egress door takes only inline arguments, so it can search each one for \
                 a secret reference",
            ));
        };
        texts.push((name.as_str(), String::from_utf8_lossy(bytes).into_owned()));
    }

    let url_text = inv.inline_str("url")?;
    let url = Url::parse(url_text).map_err(|e| invalid("url", format!("not a URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(invalid(
            "url",
            format!(
                "a secret is sent only over https, and this URL's scheme is {}",
                url.scheme()
            ),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(
            "url",
            "the url carries a user name or password, which some HTTP clients send as a \
             second Authorization header; name the host alone",
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| invalid("url", "the URL has no host"))?
        .to_string();
    // A control character in a header could end the header and start another.
    for arg in HEADER_ARGS {
        if let Ok(text) = inv.inline_str(arg) {
            let lines: Vec<&str> = if arg == "headers" {
                text.lines().collect()
            } else {
                vec![text]
            };
            if lines.iter().any(|line| line.chars().any(char::is_control)) {
                return Err(invalid(
                    arg,
                    format!(
                        "the {arg} argument holds a control character, which a header cannot \
                         carry"
                    ),
                ));
            }
        }
    }
    let port = url.port_or_known_default().unwrap_or(443);

    // The candidates: references in a position a placement can name.
    let mut found: Vec<(String, Found)> = Vec::new();
    if let Some(name) = inv
        .inline_str("authorization")
        .ok()
        .and_then(whole_reference)
    {
        found.push((name.to_string(), Found::Authorization));
    }
    if let Ok(block) = inv.inline_str("headers") {
        for line in block.lines() {
            if let Some((header, value)) = line.split_once(':') {
                if let Some(name) = whole_reference(value.trim()) {
                    found.push((name.to_string(), Found::Header(header.trim().to_string())));
                }
            }
        }
    }
    let query = url.query().unwrap_or("");
    for (param, value) in raw_pairs(query) {
        if let Some(value) = value {
            if let Some(name) = whole_reference(&decoded(value)) {
                found.push((name.to_string(), Found::Query(decoded(param))));
            }
        }
    }

    // Every mention of `urn:secret:` must be one of the candidates.
    let mut elsewhere: Option<(&str, String)> = None;
    for (arg, text) in &texts {
        let count = if *arg == "url" {
            mentions(&decoded(text))
        } else {
            mentions(text)
        };
        if count == 0 {
            continue;
        }
        let accepted = found
            .iter()
            .filter(|(_, f)| match f {
                Found::Authorization => *arg == "authorization",
                Found::Header(_) => *arg == "headers",
                Found::Query(_) => *arg == "url",
            })
            .count();
        if count > accepted && elsewhere.is_none() {
            elsewhere = Some((
                arg,
                if *arg == "url" {
                    let part = if mentions(&decoded(url.path())) > 0 {
                        "the path of the url"
                    } else if mentions(&decoded(url.fragment().unwrap_or(""))) > 0 {
                        "the fragment of the url"
                    } else if mentions(&decoded(query)) > 0 {
                        "the url's query, inside a longer value or a parameter name"
                    } else {
                        "the url, outside its query"
                    };
                    part.to_string()
                } else if *arg == "authorization" || *arg == "headers" {
                    format!("the {arg} argument, inside a longer value")
                } else {
                    format!("the {arg} argument")
                },
            ));
        }
    }
    if let Some((arg, place)) = elsewhere {
        return Err(invalid(
            arg,
            format!("a secret reference appears in {place}; {WHERE_A_REFERENCE_GOES}"),
        ));
    }
    let (name, found) = match found.len() {
        0 => {
            return Err(invalid(
                "url",
                format!("the call names no secret reference; {WHERE_A_REFERENCE_GOES}"),
            ))
        }
        1 => found.pop().expect("one"),
        n => {
            return Err(invalid(
                "url",
                format!("the call names {n} secret references; one call uses one secret"),
            ))
        }
    };
    if !is_secret_name(&name) {
        return Err(invalid(
            "url",
            "the secret reference does not name a valid secret; a name is 1 to 128 letters, \
             digits, dots, underscores and hyphens, and does not start with a hyphen",
        ));
    }

    let mut headers = request_headers(inv);
    if let Some((header, _)) = headers.iter().find(|(header, _)| {
        header.eq_ignore_ascii_case("range") || header.eq_ignore_ascii_case("if-range")
    }) {
        return Err(invalid("headers", format!("{NO_RANGES} ({header})")));
    }
    if let Some((header, _)) = headers.iter().find(|(header, _)| {
        ROUTING_HEADERS
            .iter()
            .any(|routing| header.eq_ignore_ascii_case(routing))
    }) {
        return Err(invalid(
            "headers",
            format!("{header} is set from the URL by the transport and cannot be supplied"),
        ));
    }
    // A header that can replace the method or the path would let the secret be used
    // for what the rule does not allow. Only its name is repeated, never its value.
    if let Some((header, (listed, changes))) = headers
        .iter()
        .find_map(|(header, _)| Some((header, override_header(header)?)))
    {
        let what = changes.word();
        let written = if header == listed {
            String::new()
        } else {
            format!(" (written {header})")
        };
        let placed_here =
            matches!(&found, Found::Header(target) if override_header(target).is_some());
        // Only a rule stored before rules were checked for this can place a secret here.
        let detail = if placed_here {
            format!(
                "the {listed} header{written} can make a server act on another {what} than \
                 the one an egress rule judges, so the door never places a secret in it and \
                 nothing was sent; an egress rule that places a secret there was written \
                 before the door refused such rules, so rewrite any such rule to place \
                 the secret in another header and send it there"
            )
        } else {
            format!(
                "the {listed} header{written} can make a server act on another {what} than \
                 the one an egress rule judges, so nothing was sent; send the real {what} \
                 instead, under an egress rule that allows it"
            )
        };
        return Err(invalid("headers", detail));
    }
    // A literal credential in the position the reference fills would be sent beside it.
    let reference = format!("{SECRET_PREFIX}{name}");
    let clash = match &found {
        Found::Authorization => headers
            .iter()
            .any(|(h, v)| h.eq_ignore_ascii_case("authorization") && v != &reference),
        Found::Header(target) => {
            headers
                .iter()
                .filter(|(h, _)| h.eq_ignore_ascii_case(target))
                .count()
                > 1
        }
        Found::Query(target) => {
            raw_pairs(query)
                .iter()
                .filter(|(param, _)| decoded(param) == *target)
                .count()
                > 1
        }
    };
    if clash {
        return Err(invalid(
            "headers",
            "a second value is given in the position the secret reference fills; the door \
             sends the secret alone there",
        ));
    }
    // The door scans the answer, so it asks for one it can read.
    headers.retain(|(h, _)| !h.eq_ignore_ascii_case("accept-encoding"));
    headers.push(("Accept-Encoding".into(), "identity".into()));

    let body = if method.sends_body() {
        inv.inline_arg("content")
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(Parsed {
        name,
        found,
        url,
        host,
        port,
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------------
// The scrubber
// ---------------------------------------------------------------------------------

/// The value and each encoding of it the door looks for, each matched in any spelling
/// (see [`spelled_at`]). `by_byte[b]` lists the needles a spelling can start with the
/// byte `b`: a needle's first byte, or for every needle an escape's first byte (`%`,
/// `\`, `&`, or `+` for a space). Its `Debug` redacts.
struct Needles {
    all: Vec<Needle>,
    by_byte: Vec<Vec<usize>>,
}

/// One text the door looks for. A run of base64 characters that depend on the value
/// alone is matched without the characters at either end that share bits with the text
/// around it; `lead` and `tail` say whether such a character exists, and a span found
/// takes it in, so a redaction leaves none of the value's bits.
struct Needle {
    text: String,
    lead: bool,
    tail: bool,
}

impl Default for Needles {
    fn default() -> Self {
        Needles::from_needles(Vec::new())
    }
}

impl fmt::Debug for Needles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Needles(<{} redacted>)", self.all.len())
    }
}

/// An answer the door cannot redact exactly: two occurrences overlap, or one is still
/// found after the replacement.
struct Inexact;

/// Both base64 alphabets, for the characters a base64 needle's span takes in.
const BASE64_CHARS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_";

/// How much matching one piece of an answer's scan does before it yields: about this
/// many steps. A step is one character of a needle tried at one place (tens of
/// nanoseconds), one byte of digits read, or [`BYTES_PER_STEP`] bytes passed over, so a
/// piece holds its thread for a few milliseconds at most.
const STEPS_PER_PIECE: usize = 1 << 17;

/// What one scan reuses from place to place, so matching allocates nothing, and how
/// much work it has done. One scratch serves one haystack.
#[derive(Default)]
struct Scratch {
    now: Vec<usize>,
    next: Vec<usize>,
    read: Reader,
}

/// The bytes passed over in search of a place where a spelling can start cost one step
/// per this many.
const BYTES_PER_STEP: usize = 16;

/// A long run of zeros is read in steps of at least this many bytes, so a piece that
/// stops inside the run still makes progress.
const LEAST_RUN_READ: usize = 4096;

/// A run of zeros at least this long is remembered, so it is read once per scan.
const REMEMBERED_RUN: usize = 64;

/// How a scan reads the haystack: the steps it has done in this piece (a character tried
/// at a place, or a byte of digits read), the reference at the place read last, and the
/// long runs of zeros read so far. A place's numeric reference or `\u{...}` is read once,
/// and each character is compared with its value; a run of leading zeros is read once
/// per scan however many places read past it.
struct Reader {
    steps: usize,
    /// When `steps` reaches it, a run of zeros stops being read (after at least
    /// [`LEAST_RUN_READ`] bytes) and `interrupted` is set.
    budget: usize,
    /// A run stopped before its end: what the place found is incomplete, so the piece
    /// ends and the next one tries the place again, carrying on where the run stopped.
    interrupted: bool,
    last: Option<Reference>,
    /// `start -> end` for runs of `0` bytes read so far, each at least
    /// [`REMEMBERED_RUN`] long.
    zeros: std::collections::BTreeMap<usize, usize>,
}

impl Default for Reader {
    fn default() -> Self {
        Reader {
            steps: 0,
            budget: usize::MAX,
            interrupted: false,
            last: None,
            zeros: std::collections::BTreeMap::new(),
        }
    }
}

/// The kind of reference that starts at a place.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `&#` and decimal digits.
    Decimal,
    /// `&#x` or `&#X` and hex digits.
    Hex,
    /// `\u{`, hex digits and `}`.
    Braced,
}

/// A numeric reference or `\u{...}` read at `at`, or the absence of one (`form` is
/// `None`).
#[derive(Clone, Copy)]
struct Reference {
    at: usize,
    form: Option<Form>,
    /// Where the first digit other than a zero is, or the end when all are zeros.
    significant: usize,
    /// Where the digits end. When there are more than 8 significant digits, where the
    /// reading stopped, before the end.
    end: usize,
    /// The digits' value; `u32::MAX`, which no character has, beyond 8 significant
    /// digits.
    value: u32,
}

impl Reference {
    fn radix(&self) -> u32 {
        if self.form == Some(Form::Decimal) {
            10
        } else {
            16
        }
    }

    /// For an HTML reference without its semicolon whose digits run on: where the first
    /// digits whose value is `code` end, when that is before the end of the digits
    /// (`&#x2d4f` is `-` followed by `4f`). Not for U+0000, whose leading zeros are
    /// taken whole.
    fn prefix(&self, haystack: &[u8], code: u32) -> Option<usize> {
        if code == 0 {
            return None;
        }
        let radix = self.radix();
        let mut width = 0;
        let mut rest = code;
        while rest > 0 {
            rest /= radix;
            width += 1;
        }
        let end = self.significant + width;
        if end >= self.end {
            return None;
        }
        let value = haystack[self.significant..end]
            .iter()
            .try_fold(0u32, |v, &b| {
                Some(v * radix + char::from(b).to_digit(radix)?)
            })?;
        (value == code).then_some(end)
    }
}

impl Reader {
    /// The numeric reference or `\u{...}` at `at`, read once per place.
    fn reference(&mut self, haystack: &[u8], at: usize) -> Option<Reference> {
        if let Some(last) = self.last.filter(|r| r.at == at) {
            return last.form.map(|_| last);
        }
        let none = Reference {
            at,
            form: None,
            significant: at,
            end: at,
            value: u32::MAX,
        };
        let (form, digits) = match haystack.get(at..haystack.len().min(at + 3)) {
            Some([b'&', b'#', b'x' | b'X']) => (Form::Hex, at + 3),
            Some([b'&', b'#', ..]) => (Form::Decimal, at + 2),
            Some([b'\\', b'u', b'{']) => (Form::Braced, at + 3),
            _ => {
                self.last = Some(none);
                return None;
            }
        };
        let significant = self.zeros_end(haystack, digits);
        let radix = if form == Form::Decimal { 10 } else { 16 };
        let mut value: u32 = 0;
        let mut end = significant;
        while let Some(digit) = haystack
            .get(end)
            .and_then(|&b| char::from(b).to_digit(radix))
        {
            if end - significant == 8 {
                value = u32::MAX;
                break;
            }
            value = value * radix + digit;
            end += 1;
        }
        self.steps = self.steps.saturating_add(end - significant);
        let found = Reference {
            form: (end > digits).then_some(form),
            significant,
            end,
            value,
            ..none
        };
        if !self.interrupted {
            // A reading a stopped run cut short is not kept.
            self.last = Some(found);
        }
        found.form.map(|_| found)
    }

    /// Where the run of `0` bytes from `from` ends. A long run is remembered, so it is
    /// read once per scan; once `budget` steps are done, the reading stops after at
    /// least [`LEAST_RUN_READ`] bytes, sets `interrupted`, and the next try carries on
    /// from there.
    fn zeros_end(&mut self, haystack: &[u8], from: usize) -> usize {
        let (start, mut at) = match self.zeros.range(..=from).next_back() {
            Some((&start, &end)) if end > from => (start, end),
            _ => (from, from),
        };
        let limit = if self.interrupted {
            0
        } else {
            self.budget.saturating_sub(self.steps).max(LEAST_RUN_READ)
        };
        let rest = haystack.get(at..).unwrap_or_default();
        let rest = &rest[..rest.len().min(limit)];
        let mut read = 0;
        for chunk in rest.as_chunks::<16>().0 {
            if chunk != b"0000000000000000" {
                break;
            }
            read += 16;
        }
        read += rest[read..].iter().take_while(|&&b| b == b'0').count();
        self.steps = self.steps.saturating_add(read);
        at += read;
        if read == rest.len() && haystack.get(at) == Some(&b'0') {
            self.interrupted = true;
        }
        if at - start >= REMEMBERED_RUN {
            self.zeros.insert(start, at);
        }
        at
    }
}

/// A future that is pending once, after waking its task, so the executor runs other
/// work before the scan carries on. It needs no runtime, so it works on every host,
/// `wasm32` included.
struct YieldNow(bool);

impl std::future::Future for YieldNow {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

impl Needles {
    /// The raw value, and for the value and a Basic value's credentials (`user:password`)
    /// in the standard and URL-safe alphabets:
    ///
    /// - the exact encoding, with and without padding, so a standalone one is replaced
    ///   whole;
    /// - the characters that depend on the text alone, with the text starting 0, 1 or 2
    ///   bytes into a base64 group: for `n` bytes at offset `k`, from `ceil(8k / 6)` to
    ///   `floor(8 (k + n) / 6)` of the encoding of `k` bytes and the text. These are
    ///   found whatever comes before or after the text in what was encoded.
    fn of(value: &str, basic: Option<&auth::Authorization>) -> Self {
        let plain = |text: String| Needle {
            text,
            lead: false,
            tail: false,
        };
        let mut all: Vec<Needle> = vec![plain(value.to_string())];
        let mut texts = vec![value.as_bytes().to_vec()];
        if let Some(credentials) =
            basic.and_then(|auth| crate::base64::decode(auth.credentials()).ok())
        {
            texts.push(credentials);
        }
        let url_safe = |form: &str| form.replace('+', "-").replace('/', "_");
        for text in &texts {
            let padded = crate::base64::encode(text);
            for form in [url_safe(&padded), padded] {
                all.push(plain(form.trim_end_matches('=').to_string()));
                all.push(plain(form));
            }
            let n = text.len();
            for k in 0..3 {
                let mut shifted = vec![0u8; k];
                shifted.extend_from_slice(text);
                let encoded = crate::base64::encode(&shifted);
                let (from, to) = ((8 * k).div_ceil(6), 8 * (k + n) / 6);
                if from >= to {
                    continue;
                }
                let run = &encoded[from..to];
                for form in [url_safe(run), run.to_string()] {
                    all.push(Needle {
                        text: form,
                        lead: (8 * k) % 6 != 0,
                        tail: (8 * (k + n)) % 6 != 0,
                    });
                }
            }
        }
        all.retain(|n| !n.text.is_empty());
        all.sort_by(|a, b| {
            b.text
                .len()
                .cmp(&a.text.len())
                .then_with(|| a.text.cmp(&b.text))
                .then_with(|| (b.lead, b.tail).cmp(&(a.lead, a.tail)))
        });
        all.dedup_by(|b, a| a.text == b.text);
        Needles::from_needles(all)
    }

    fn from_needles(all: Vec<Needle>) -> Self {
        let mut by_byte: Vec<Vec<usize>> = vec![Vec::new(); 256];
        for (i, needle) in all.iter().enumerate() {
            let first = needle.text.as_bytes()[0];
            for byte in 0..=255u8 {
                if byte == first || b"%\\&+".contains(&byte) {
                    by_byte[usize::from(byte)].push(i);
                }
            }
        }
        Needles { all, by_byte }
    }

    /// The span of the longest needle spelled at `start`, if one is, taking in the
    /// partial base64 characters at either end.
    fn at(&self, haystack: &[u8], start: usize, scratch: &mut Scratch) -> Option<(usize, usize)> {
        self.by_byte[usize::from(haystack[start])]
            .iter()
            .filter_map(|&i| {
                let needle = &self.all[i];
                let end = spelled_at(haystack, start, &needle.text, scratch)?;
                let from = if needle.lead {
                    base64_char_before(haystack, start, &mut scratch.read).unwrap_or(start)
                } else {
                    start
                };
                let to = if needle.tail {
                    base64_char_after(haystack, end, &mut scratch.read).unwrap_or(end)
                } else {
                    end
                };
                Some((from, to))
            })
            .max_by_key(|&(from, to)| (to - from, std::cmp::Reverse(from)))
    }

    /// The next place at or after `from` where a spelling can start.
    fn candidate(&self, haystack: &[u8], from: usize) -> Option<usize> {
        let rest = haystack.get(from..)?;
        rest.iter()
            .position(|&b| !self.by_byte[usize::from(b)].is_empty())
            .map(|i| from + i)
    }

    /// [`Needles::candidate`] within what is left of `read`'s budget, the bytes passed
    /// over counted at [`BYTES_PER_STEP`]: `Err` with where to go on when the budget
    /// ends first.
    fn candidate_within(
        &self,
        haystack: &[u8],
        from: usize,
        read: &mut Reader,
    ) -> std::result::Result<Option<usize>, usize> {
        let window = read
            .budget
            .saturating_sub(read.steps)
            .max(1)
            .saturating_mul(BYTES_PER_STEP);
        let end = from.saturating_add(window).min(haystack.len());
        let found = self.candidate(&haystack[..end], from);
        let passed = found.unwrap_or(end).saturating_sub(from);
        read.steps = read.steps.saturating_add(passed / BYTES_PER_STEP);
        match found {
            None if end < haystack.len() => Err(end),
            found => Ok(found),
        }
    }

    /// Scan `haystack` from `from`, pushing each occurrence found onto `out` (stopping at
    /// the first when `first_only`), until the end or until `scratch` has done `budget`
    /// steps. Answers where the next piece starts, or `None` when the scan is done. A
    /// place whose long run of zeros stopped at the budget is not finished: the next
    /// piece starts at it again, and reads on from where the run stopped.
    fn piece(
        &self,
        haystack: &[u8],
        mut from: usize,
        first_only: bool,
        budget: usize,
        scratch: &mut Scratch,
        out: &mut Vec<(usize, usize)>,
    ) -> Option<usize> {
        scratch.read.steps = 0;
        scratch.read.budget = budget;
        scratch.read.interrupted = false;
        loop {
            let start = match self.candidate_within(haystack, from, &mut scratch.read) {
                Ok(Some(start)) => start,
                Ok(None) => return None,
                Err(next) => return Some(next),
            };
            let span = self.at(haystack, start, scratch);
            if scratch.read.interrupted {
                return Some(start);
            }
            if let Some(span) = span {
                out.push(span);
                if first_only {
                    return None;
                }
            }
            from = start + 1;
            if scratch.read.steps >= budget {
                return Some(from);
            }
        }
    }

    fn found_in(&self, haystack: &[u8]) -> bool {
        let mut out = Vec::new();
        self.piece(
            haystack,
            0,
            true,
            usize::MAX,
            &mut Scratch::default(),
            &mut out,
        );
        !out.is_empty()
    }

    /// Every occurrence, as `(start, end)`, the longest at each start, in order of start
    /// and the longer first.
    fn spans(&self, haystack: &[u8]) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();
        self.piece(
            haystack,
            0,
            false,
            usize::MAX,
            &mut Scratch::default(),
            &mut spans,
        );
        sorted(spans)
    }

    /// [`Needles::spans`] (or the first occurrence alone, when `first_only`) in pieces,
    /// yielding between them so other work runs on the thread.
    async fn spans_yielding(&self, haystack: &[u8], first_only: bool) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();
        let mut scratch = Scratch::default();
        let mut from = 0;
        while let Some(next) = self.piece(
            haystack,
            from,
            first_only,
            STEPS_PER_PIECE,
            &mut scratch,
            &mut spans,
        ) {
            from = next;
            YieldNow(false).await;
        }
        sorted(spans)
    }

    /// [`Needles::found_in`], yielding between pieces.
    async fn found_in_yielding(&self, haystack: &[u8]) -> bool {
        !self.spans_yielding(haystack, true).await.is_empty()
    }

    /// Replace every occurrence with `marker`, answering the new bytes and how many
    /// were replaced, or [`Inexact`] when an occurrence cannot be replaced whole.
    /// Yields between pieces of the scan.
    async fn redact(
        &self,
        bytes: &[u8],
        marker: &[u8],
    ) -> std::result::Result<(Vec<u8>, usize), Inexact> {
        let chosen = choose(self.spans_yielding(bytes, false).await)?;
        let out = splice(bytes, &chosen, marker);
        if self.found_in_yielding(&out).await {
            return Err(Inexact);
        }
        Ok((out, chosen.len()))
    }

    /// Error text with every occurrence replaced (overlapping occurrences are replaced
    /// as one) and its backticks dropped. Dropping a backtick can join a value it split,
    /// so the text is scrubbed once more after; if anything is still found, the text is
    /// the marker alone.
    fn scrub_text(&self, text: &str, marker: &str) -> String {
        let once = |text: &str| {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (start, end) in self.spans(text.as_bytes()) {
                match merged.last_mut() {
                    Some(last) if start < last.1 => last.1 = last.1.max(end),
                    _ => merged.push((start, end)),
                }
            }
            String::from_utf8_lossy(&splice(text.as_bytes(), &merged, marker.as_bytes()))
                .into_owned()
        };
        let out = once(&once(text).replace('`', ""));
        if self.found_in(out.as_bytes()) {
            return marker.to_string();
        }
        out
    }
}

fn sorted(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));
    spans.dedup();
    spans
}

/// The spans a redaction replaces: each one not inside the one before, or [`Inexact`]
/// when two overlap without one holding the other.
fn choose(spans: Vec<(usize, usize)>) -> std::result::Result<Vec<(usize, usize)>, Inexact> {
    let mut chosen: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        match chosen.last() {
            Some(&(_, last)) if start < last && end > last => return Err(Inexact),
            Some(&(_, last)) if start < last => {}
            _ => chosen.push((start, end)),
        }
    }
    Ok(chosen)
}

/// How far back [`base64_char_before`] looks for the spelling of one character. A
/// longer spelling (a reference with many leading zeros) of the character before a
/// match is left in place; it holds at most 4 bits of the value.
const LONGEST_CHAR_BEFORE: usize = 24;

/// Where the spelling of a base64 character (either alphabet) that ends at `end`
/// starts, the longest such spelling.
fn base64_char_before(haystack: &[u8], end: usize, read: &mut Reader) -> Option<usize> {
    let mut ends = Ends::default();
    (end.saturating_sub(LONGEST_CHAR_BEFORE)..end).find(|&from| {
        BASE64_CHARS.chars().any(|c| {
            char_ends(haystack, from, c, &mut ends, read);
            ends.as_slice().contains(&end)
        })
    })
}

/// Where the spelling of a base64 character (either alphabet) at `start` ends, the
/// longest such spelling.
fn base64_char_after(haystack: &[u8], start: usize, read: &mut Reader) -> Option<usize> {
    let mut ends = Ends::default();
    BASE64_CHARS
        .chars()
        .filter_map(|c| {
            char_ends(haystack, start, c, &mut ends, read);
            ends.as_slice().iter().copied().max()
        })
        .max()
}

fn splice(bytes: &[u8], spans: &[(usize, usize)], marker: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    for &(start, end) in spans {
        out.extend_from_slice(&bytes[at..start]);
        out.extend_from_slice(marker);
        at = end;
    }
    out.extend_from_slice(&bytes[at..]);
    out
}

/// Where `needle` ends if `haystack` spells it from `start`, each character in any of
/// the spellings [`char_ends`] knows, mixed freely. The longest such spelling wins.
fn spelled_at(haystack: &[u8], start: usize, needle: &str, scratch: &mut Scratch) -> Option<usize> {
    let Scratch { now, next, read } = scratch;
    now.clear();
    now.push(start);
    let mut ends = Ends::default();
    for c in needle.chars() {
        next.clear();
        for &at in now.iter() {
            char_ends(haystack, at, c, &mut ends, read);
            for &end in ends.as_slice() {
                if !next.contains(&end) {
                    next.push(end);
                }
            }
        }
        if next.is_empty() {
            return None;
        }
        std::mem::swap(now, next);
    }
    now.iter().copied().max()
}

/// The places one character's spellings at one place end, without duplicates. Fewer
/// than 32 can exist: a character is at most 4 bytes, each spelled 1, 3 or 4 bytes
/// long, and there are 7 other forms.
#[derive(Default)]
struct Ends {
    at: [usize; 32],
    len: usize,
}

impl Ends {
    fn push(&mut self, end: usize) {
        if !self.as_slice().contains(&end) && self.len < self.at.len() {
            self.at[self.len] = end;
            self.len += 1;
        }
    }

    fn as_slice(&self) -> &[usize] {
        &self.at[..self.len]
    }
}

fn hex_value(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// HTML's named references to ASCII characters, and `&nbsp;` (WHATWG HTML, "Named character
/// references"), each as written: names are case-sensitive.
const NAMED: [(&[u8], char); 47] = [
    (b"Tab", '\t'),
    (b"NewLine", '\n'),
    (b"excl", '!'),
    (b"quot", '"'),
    (b"QUOT", '"'),
    (b"num", '#'),
    (b"dollar", '$'),
    (b"percnt", '%'),
    (b"amp", '&'),
    (b"AMP", '&'),
    (b"apos", '\''),
    (b"lpar", '('),
    (b"rpar", ')'),
    (b"ast", '*'),
    (b"midast", '*'),
    (b"plus", '+'),
    (b"comma", ','),
    (b"period", '.'),
    (b"sol", '/'),
    (b"colon", ':'),
    (b"semi", ';'),
    (b"lt", '<'),
    (b"LT", '<'),
    (b"equals", '='),
    (b"gt", '>'),
    (b"GT", '>'),
    (b"quest", '?'),
    (b"commat", '@'),
    (b"lsqb", '['),
    (b"lbrack", '['),
    (b"bsol", '\\'),
    (b"rsqb", ']'),
    (b"rbrack", ']'),
    (b"Hat", '^'),
    (b"lowbar", '_'),
    (b"UnderBar", '_'),
    (b"grave", '`'),
    (b"DiacriticalGrave", '`'),
    (b"lcub", '{'),
    (b"lbrace", '{'),
    (b"verbar", '|'),
    (b"vert", '|'),
    (b"VerticalLine", '|'),
    (b"rcub", '}'),
    (b"rbrace", '}'),
    (b"nbsp", '\u{a0}'),
    (b"NonBreakingSpace", '\u{a0}'),
];

/// The named references HTML also reads without their semicolon (the legacy ones),
/// among those in [`NAMED`].
const NAMED_WITHOUT_SEMICOLON: [&[u8]; 9] = [
    b"quot", b"QUOT", b"amp", b"AMP", b"lt", b"LT", b"gt", b"GT", b"nbsp",
];

/// Where the character `c` ends if `haystack` spells it at `at`, written into `ends`:
///
/// - its UTF-8 bytes, each as itself, a percent escape in either case, or `\xNN` in
///   either case (C), and `+` for a space (form encoding);
/// - a JSON escape: `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, or `\uXXXX` in
///   either case, a surrogate pair beyond the BMP;
/// - `\xNN` for a character up to U+00FF (Python, JavaScript) and `\u{...}` (Rust,
///   JavaScript, Swift), any number of leading zeros;
/// - an HTML character reference: decimal or hex (`x` or `X`, digits in either case)
///   with any number of leading zeros, with or without the semicolon (without it, also
///   when more digits follow the first ones whose value is the character, as in
///   `&#x2d4f`); or one of HTML's named references to an ASCII character in [`NAMED`],
///   with its semicolon, or without it for the legacy ones (`&amp`, `&lt`, `&gt`,
///   `&quot`, in lower or upper case).
///
/// A numeric reference or `\u{...}` is read once per place by `read`, which counts the
/// step and the bytes of digits it reads.
fn char_ends(haystack: &[u8], at: usize, c: char, ends: &mut Ends, read: &mut Reader) {
    ends.len = 0;
    read.steps = read.steps.saturating_add(1);
    let Some(&first) = haystack.get(at) else {
        return;
    };
    let code = u32::from(c);
    // The bytes, each literal, percent-escaped or `\xNN`.
    let mut utf8 = [0u8; 4];
    let bytes = c.encode_utf8(&mut utf8).as_bytes();
    if bytes.len() == 1 && first != b'%' && first != b'\\' {
        // The common case: one byte, and no escape here.
        if first == bytes[0] {
            ends.push(at + 1);
        }
    } else {
        let mut positions = Ends::default();
        positions.push(at);
        for &byte in bytes {
            let mut next = Ends::default();
            for &p in positions.as_slice() {
                if haystack.get(p) == Some(&byte) {
                    next.push(p + 1);
                }
                let escaped = |lead: &[u8]| {
                    haystack.get(p..p + lead.len()) == Some(lead)
                        && haystack
                            .get(p + lead.len()..p + lead.len() + 2)
                            .and_then(hex_value)
                            .is_some_and(|v| v == u32::from(byte))
                };
                if escaped(b"%") {
                    next.push(p + 3);
                }
                if escaped(b"\\x") || escaped(b"\\X") {
                    next.push(p + 4);
                }
            }
            positions = next;
        }
        for &p in positions.as_slice() {
            ends.push(p);
        }
    }
    if c == ' ' && first == b'+' {
        ends.push(at + 1);
    }
    if first == b'\\' {
        let short = match c {
            '"' => Some(b'"'),
            '\\' => Some(b'\\'),
            '/' => Some(b'/'),
            '\u{8}' => Some(b'b'),
            '\u{c}' => Some(b'f'),
            '\n' => Some(b'n'),
            '\r' => Some(b'r'),
            '\t' => Some(b't'),
            _ => None,
        };
        if short.is_some() && haystack.get(at + 1).copied() == short {
            ends.push(at + 2);
        }
        let mut units = [0u16; 2];
        let mut p = at;
        let mut matched = true;
        for unit in c.encode_utf16(&mut units).iter() {
            let escaped = haystack.get(p..p + 2) == Some(b"\\u".as_slice())
                && haystack
                    .get(p + 2..p + 6)
                    .and_then(hex_value)
                    .is_some_and(|v| v == u32::from(*unit));
            if !escaped {
                matched = false;
                break;
            }
            p += 6;
        }
        if matched {
            ends.push(p);
        }
        // `\xNN` as the character's code point, for one up to U+00FF.
        if code <= 0xff
            && matches!(haystack.get(at + 1), Some(b'x' | b'X'))
            && haystack
                .get(at + 2..at + 4)
                .and_then(hex_value)
                .is_some_and(|v| v == code)
        {
            ends.push(at + 4);
        }
        // `\u{...}`.
        if let Some(r) = read.reference(haystack, at) {
            if r.value == code && haystack.get(r.end) == Some(&b'}') {
                ends.push(r.end + 1);
            }
        }
    }
    if first == b'&' {
        // A numeric reference, with or without its semicolon.
        if let Some(r) = read.reference(haystack, at) {
            if r.value == code {
                ends.push(r.end + usize::from(haystack.get(r.end) == Some(&b';')));
            } else if let Some(end) = r.prefix(haystack, code) {
                ends.push(end);
            }
        }
        // A named one.
        for &(name, named) in &NAMED {
            if named != c || haystack.get(at + 1..at + 1 + name.len()) != Some(name) {
                continue;
            }
            let end = at + 1 + name.len();
            if haystack.get(end) == Some(&b';') {
                ends.push(end + 1);
            } else if NAMED_WITHOUT_SEMICOLON.contains(&name) {
                ends.push(end);
            }
        }
    }
}

fn marker(name: &str) -> String {
    format!("[redacted {SECRET_PREFIX}{name}]")
}

/// Every error the door returns, with the value and its encodings replaced and its
/// backticks dropped (the door's text is plain sentences).
fn scrub(error: Error, needles: &Needles, name: &str) -> Error {
    let m = marker(name);
    let s = |text: String| needles.scrub_text(&text, &m);
    match error {
        Error::InvalidArgument { name, detail } => Error::InvalidArgument {
            name,
            detail: s(detail),
        },
        Error::Endpoint(t) => Error::Endpoint(s(t)),
        Error::Denied(denial) => {
            let message = s(denial.message().to_string());
            Error::Denied(denial.reworded(message))
        }
        Error::NotFound(t) => Error::NotFound(s(t)),
        Error::Gone(t) => Error::Gone(s(t)),
        Error::Conflict(t) => Error::Conflict(s(t)),
        Error::Timeout(t) => Error::Timeout(s(t)),
        Error::Unavailable(t) => Error::Unavailable(s(t)),
        Error::Refused(t) => Error::Refused(s(t)),
        Error::RetryAfter { delay, detail } => Error::RetryAfter {
            delay,
            detail: s(detail),
        },
        Error::OverBudget { detail } => Error::OverBudget { detail: s(detail) },
        Error::Unsupported { verb, detail } => Error::Unsupported {
            verb,
            detail: s(detail),
        },
        Error::GaveUp {
            attempts,
            elapsed,
            detail,
        } => Error::GaveUp {
            attempts,
            elapsed,
            detail: s(detail),
        },
        Error::MissingArgument(t) => Error::MissingArgument(s(t)),
        // The rest carry an IRI or a number, never text from the wire.
        other => other,
    }
}

// ---------------------------------------------------------------------------------
// Steps 2 to 8
// ---------------------------------------------------------------------------------

/// What the final line needs, filled in as the use goes on.
#[derive(Default)]
struct Progress {
    rule: Option<String>,
    status: Option<u16>,
    redacted: bool,
    needles: Needles,
}

/// A request with the value placed, and what to scan its answer for.
struct Placed {
    headers: Vec<(String, String)>,
    url: Url,
    needles: Needles,
}

fn where_to(method: Method, host: &str, path: &str) -> String {
    format!("{} to {host}{path}", method.as_str())
}

impl Door {
    fn line(
        &self,
        parsed: &Parsed,
        principal: &str,
        progress: &Progress,
        outcome: Outcome,
    ) -> UseLine {
        UseLine {
            secret: parsed.reference(),
            principal: principal.to_string(),
            rule: progress.rule.clone(),
            method: self.method,
            host: parsed.host.clone(),
            path: parsed.url.path().to_string(),
            outcome,
            status: progress.status,
        }
    }

    /// The one covering rule (step 3).
    fn rule(&self, inv: &Invocation<'_>, parsed: &Parsed) -> Result<Rule> {
        let reference = parsed.reference();
        // Read before anything can fail: on a kernel with a clock this makes every later
        // failure volatile, so a composition that catches one is never cached.
        let now = inv.now();
        let named: Vec<Rule> = self
            .seams
            .rules
            .all()?
            .into_iter()
            .map(|stored| stored.rule)
            .filter(|rule| rule.secret() == parsed.name)
            .collect();
        if named.is_empty() {
            // A miss is cached by a composition that catches it, hung from what the
            // failure depended on: the thread every rule write for this secret cuts.
            inv.depends_on(super::secret_thread(&parsed.name));
            return Err(Error::NotFound(format!("no egress rule names {reference}")));
        }
        let request = Use::new(
            &parsed.name,
            parsed.found.position(),
            self.method,
            &parsed.host,
            parsed.port,
            parsed.url.path(),
            now,
        );
        let verdicts: Vec<(&Rule, std::result::Result<(), Uncovered>)> = named
            .iter()
            .map(|rule| (rule, covers(rule, &request)))
            .collect();
        let mut covering: Vec<&Rule> = verdicts
            .iter()
            .filter(|(_, verdict)| verdict.is_ok())
            .map(|(rule, _)| *rule)
            .collect();
        let to = where_to(self.method, &parsed.host, parsed.url.path());
        match covering.len() {
            0 => {
                let why = match verdicts.as_slice() {
                    [(_, Err(reason))] => format!(": {reason}"),
                    _ => String::new(),
                };
                Err(Error::Denied(
                    format!("no egress rule lets {reference} be sent with {to}{why}").into(),
                ))
            }
            1 => Ok(covering.pop().expect("one").clone()),
            n => {
                let ids: Vec<&str> = covering.iter().map(|rule| rule.id()).collect();
                Err(Error::Conflict(format!(
                    "{n} egress rules cover sending {reference} with {to} ({}), and they \
                     may place it or treat an echo differently, so the door refuses; narrow \
                     the rules until one covers it",
                    ids.join(", ")
                )))
            }
        }
    }

    /// Place the value (step 6): the header list and URL the request goes out with, and
    /// the needles the answer is scanned for.
    fn place(&self, parsed: &Parsed, rule: &Rule, secret: &Secret) -> Result<Placed> {
        let reference = parsed.reference();
        if secret.bytes().len() < MIN_SECRET_BYTES {
            return Err(Error::Conflict(format!(
                "the stored secret {reference} is shorter than {MIN_SECRET_BYTES} bytes, so \
                 the door does not send it"
            )));
        }
        let value = std::str::from_utf8(secret.bytes()).map_err(|_| {
            Error::Conflict(format!(
                "the stored secret {reference} is not UTF-8 text, so it cannot be placed in \
                 a request"
            ))
        })?;
        let cannot = |how: &str, code: &str| {
            Error::Conflict(format!(
                "the stored secret {reference} cannot be sent as {how} ({code})"
            ))
        };
        let mut headers = parsed.headers.clone();
        let mut url = parsed.url.clone();
        let mut basic = None;
        match rule.placement() {
            Placement::Bearer | Placement::Basic { .. } | Placement::BasicUserIsSecret => {
                let auth = match rule.placement() {
                    Placement::Bearer => {
                        auth::bearer(value).map_err(|e| cannot("a Bearer token", e.code()))?
                    }
                    Placement::Basic { user } => auth::basic(user, value)
                        .map_err(|e| cannot("a Basic password", e.code()))?,
                    _ => auth::basic(value, "").map_err(|e| cannot("a Basic user id", e.code()))?,
                };
                if auth.scheme() == auth::Scheme::Basic {
                    basic = Some(auth.clone());
                }
                headers.retain(|(h, _)| !h.eq_ignore_ascii_case("authorization"));
                headers.push(("Authorization".into(), auth.into_string()));
            }
            Placement::Header(name) => {
                if value.chars().any(char::is_control) || value.trim() != value {
                    return Err(cannot(
                        "a header value",
                        "a control character, or a space at either end",
                    ));
                }
                for (h, v) in headers.iter_mut() {
                    if h.eq_ignore_ascii_case(name) {
                        *v = value.to_string();
                    }
                }
            }
            Placement::Query(param) => {
                let query = url.query().unwrap_or("").to_string();
                let encoded = utf8_percent_encode(value, QUERY_VALUE).to_string();
                // Every piece as written, empty ones and a trailing `&` included.
                let rebuilt: Vec<String> = query
                    .split('&')
                    .map(|piece| match piece.split_once('=') {
                        Some((name, raw))
                            if decoded(name) == *param && decoded(raw) == reference =>
                        {
                            format!("{name}={encoded}")
                        }
                        _ => piece.to_string(),
                    })
                    .collect();
                url.set_query(Some(&rebuilt.join("&")));
            }
        }
        let needles = Needles::of(value, basic.as_ref());
        Ok(Placed {
            headers,
            url,
            needles,
        })
    }

    /// Steps 3 to 8, after the gate.
    async fn used(
        &self,
        inv: &Invocation<'_>,
        parsed: &Parsed,
        principal: &str,
        progress: &mut Progress,
    ) -> Result<Representation> {
        let reference = parsed.reference();
        let path = parsed.url.path();
        let to = where_to(self.method, &parsed.host, path);

        // 3. The one rule that covers this request.
        let rule = self.rule(inv, parsed)?;
        progress.rule = Some(rule.iri());

        // 4. The net ACL, under the caller's capability, before anything is fetched.
        if !net_allows_port(inv.capability, &parsed.host, Some(parsed.port), path) {
            return Err(Error::Denied(
                format!("the capability does not grant {to}").into(),
            ));
        }

        // 5. The reservation: if the use cannot be logged, nothing is fetched or sent.
        self.seams
            .audit
            .write(&self.line(parsed, principal, progress, Outcome::Sending))
            .map_err(|_| {
                Error::Endpoint(format!(
                    "the use of {reference} could not be logged, so the request was not sent"
                ))
            })?;

        // 6. Fetch and place.
        let secret = self
            .seams
            .secrets
            .obtain(&parsed.name)
            .await
            .map_err(|unobtained| unobtained.into_error(&reference))?
            .ok_or_else(|| {
                // Not `NotFound`: no write the kernel sees creates a secret, so a miss
                // here has no thread to hang a caught fallback from (core caches a
                // caught `NotFound`, and never a caught `Conflict`).
                Error::Conflict(format!(
                    "an egress rule covers this use, but the secret store holds no \
                     {reference}, so nothing was sent"
                ))
            })?;
        let Placed {
            headers,
            url,
            needles,
        } = self.place(parsed, &rule, &secret)?;
        drop(secret);
        progress.needles = needles;

        // 7. Send through the shared path, judging every redirect target first.
        let now = inv.now();
        let method = self.method;
        let rule_ref = &rule;
        let name = parsed.name.as_str();
        let position = parsed.found.position();
        let capability = inv.capability;
        let judge = move |next: &Url| -> Result<()> {
            let host = next.host_str().unwrap_or("");
            let target = format!("{} {host}{}", method.as_str(), next.path());
            if matches!(rule_ref.placement(), Placement::Query(_)) {
                return Err(Error::Denied(
                    format!(
                        "a secret placed in the query is never sent on to a redirect target, \
                         so the door did not follow {target}"
                    )
                    .into(),
                ));
            }
            if next.scheme() != "https" {
                return Err(Error::Denied(
                    format!(
                        "a secret is sent only over https; the redirect target {target} is {}",
                        next.scheme()
                    )
                    .into(),
                ));
            }
            if !next.username().is_empty() || next.password().is_some() {
                return Err(Error::Denied(
                    format!(
                        "the redirect target {target} carries a user name or password, so \
                         the door did not follow it"
                    )
                    .into(),
                ));
            }
            let port = next.port_or_known_default().unwrap_or(443);
            let hop = Use::new(name, position, method, host, port, next.path(), now);
            match covers(rule_ref, &hop) {
                Ok(()) => {}
                Err(Uncovered::Host | Uncovered::Port) => {
                    return Err(Error::Denied(
                        format!(
                            "the redirect target {target} is on another host or port than \
                             the egress rule for {SECRET_PREFIX}{name} allows, so nothing was \
                             sent to it"
                        )
                        .into(),
                    ))
                }
                Err(_) => {
                    return Err(Error::Denied(
                        format!(
                            "the egress rule for {SECRET_PREFIX}{name} does not cover {target}, \
                             the redirect target"
                        )
                        .into(),
                    ))
                }
            }
            if !net_allows_port(capability, host, Some(port), next.path()) {
                return Err(Error::Denied(
                    format!("the capability does not grant {target}, the redirect target").into(),
                ));
            }
            Ok(())
        };
        let answered = Arc::new(AtomicU32::new(0));
        let transport = Arc::new(Answered {
            inner: self.seams.transport.clone(),
            status: answered.clone(),
        });
        let endpoint = HttpEndpoint::new(self.method, transport)
            .with_max_response_bytes(self.seams.max_response_bytes);
        let sent = endpoint
            .send(
                inv,
                url,
                // The thread is the URL as the caller wrote it, with the reference: a
                // cut listener hears it, so it never holds the placed value.
                crate::url_thread(&parsed.url),
                headers,
                parsed.body.clone(),
                Redirects::Judged(&judge),
                Caching::Never,
            )
            .await;
        // The last status the origin answered, on an error too.
        progress.status = match answered.load(Ordering::SeqCst) {
            0 => None,
            status => u16::try_from(status).ok(),
        };
        let sent = sent.map_err(|error| match (error, progress.status) {
            // The status table's 404 and 410. Under a credential an origin's 404 can
            // mean the credential may not see the resource, and nothing the kernel
            // sees cuts a thread when that changes: core caches a caught `NotFound`
            // and never a caught `Refused`.
            (Error::NotFound(_), Some(status)) => Error::Refused(format!(
                "{} answered HTTP {status} to {to} with {reference}, so the resource is \
                 absent or the credential may not see it",
                parsed.host
            )),
            (error, _) => error,
        })?;
        let status = sent.status;

        // 8. Scan the answer.
        let withheld = |why: &str| {
            Error::Conflict(format!(
                "the request was sent and {} answered HTTP {status}, but {why}, so the answer \
                 is withheld",
                parsed.host
            ))
        };
        let encoded = sent.headers.iter().any(|(h, v)| {
            h.eq_ignore_ascii_case("content-encoding") && !v.trim().eq_ignore_ascii_case("identity")
        });
        if encoded {
            return Err(withheld(
                "the answer is compressed and a compressed answer cannot be scanned for the \
                 credential",
            ));
        }
        let named = |name: &str| {
            sent.headers
                .iter()
                .filter(|(h, _)| h.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim())
                .collect::<Vec<&str>>()
        };
        if status == 206 || !named("content-range").is_empty() {
            return Err(withheld(
                "it is part of a representation (HTTP 206 or a Content-Range), and each part \
                 could carry part of the credential past the scan",
            ));
        }
        // HEAD collects no body, and a 304's length is the selected representation's.
        let lengths = named("content-length");
        if self.method != Method::Head && status != 304 && !lengths.is_empty() {
            let arrived = sent.repr.bytes.len();
            if !lengths
                .iter()
                .all(|length| length.parse::<usize>().ok() == Some(arrived))
            {
                return Err(withheld(&format!(
                    "its Content-Length does not match the {arrived} bytes that arrived, so \
                     it may have been cut short"
                )));
            }
        }
        let echoed = |served_only: bool| {
            sent.headers.iter().any(|(h, v)| {
                (!served_only || h.eq_ignore_ascii_case("content-type"))
                    && (progress.needles.found_in(h.as_bytes())
                        || progress.needles.found_in(v.as_bytes()))
            })
        };
        let mut repr = sent.repr;
        match rule.echo() {
            Echo::Redact => {
                if echoed(true) {
                    return Err(withheld("its content type contains the credential"));
                }
                let (bytes, count) = progress
                    .needles
                    .redact(&repr.bytes, marker(&parsed.name).as_bytes())
                    .await
                    .map_err(|Inexact| {
                        withheld(
                            "the credential appears in it in a way that cannot be replaced \
                             exactly",
                        )
                    })?;
                if count > 0 {
                    progress.redacted = true;
                    repr = Representation::new(
                        repr.repr_type
                            .with_param("egress-redacted", count.to_string()),
                        bytes,
                    );
                }
            }
            _ => {
                if echoed(false) || progress.needles.found_in_yielding(&repr.bytes).await {
                    return Err(withheld("the answer contains the credential"));
                }
            }
        }
        Ok(repr.with_expiry(Expiry::Always))
    }
}

#[async_trait]
impl Endpoint for Door {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        // 1. The arguments and the one reference.
        let parsed = parse(inv, self.method)?;
        let reference = parsed.reference();

        // 2. The use grant and a principal, before any rule or secret is consulted.
        let scope = format!("{USE_SCOPE_PREFIX}{}", parsed.name);
        let excluded = format!("{USE_SCOPE_PREFIX}-{}", parsed.name);
        let held = inv.capability.allows(&scope)
            && !inv
                .capability
                .scopes()
                .is_some_and(|scopes| scopes.contains(&excluded));
        if !held {
            return Err(Error::Denied(
                format!("the capability does not grant use of {reference}").into(),
            ));
        }
        let Some(principal) = inv.capability.principal() else {
            return Err(Error::Denied(
                format!(
                    "using {reference} needs a capability that names one principal, and this \
                     one names none"
                )
                .into(),
            ));
        };

        // 3 to 8, then the final line, whatever happened.
        let mut progress = Progress::default();
        let answer = self.used(inv, &parsed, principal, &mut progress).await;
        let answer = answer.map_err(|e| scrub(e, &progress.needles, &parsed.name));
        let outcome = match &answer {
            Ok(_) if progress.redacted => Outcome::Redacted,
            Ok(_) => Outcome::Ok,
            Err(e) => Outcome::Refused(e.kind()),
        };
        let logged = self
            .seams
            .audit
            .write(&self.line(&parsed, principal, &progress, outcome));
        match (answer, logged) {
            (Ok(_), Err(_)) => Err(Error::Endpoint(format!(
                "the request was sent, but its use of {reference} could not be logged, so the \
                 answer is withheld"
            ))),
            (answer, _) => answer,
        }
    }

    fn name(&self) -> &str {
        match self.method {
            Method::Get => "http-egress-get",
            Method::Head => "http-egress-head",
            Method::Post => "http-egress-post",
            Method::Put => "http-egress-put",
            Method::Patch => "http-egress-patch",
            Method::Delete => "http-egress-delete",
            Method::Propfind => "http-egress-propfind",
            Method::Report => "http-egress-report",
        }
    }

    fn describe(&self) -> Description {
        let method = self.method.as_str();
        let header = |name: &str, summary: &str| {
            ArgSpec::new(name)
                .optional()
                .class(XSD_STRING)
                .summary(summary)
        };
        let mut description = Description::new(door_id(self.method))
            .title(format!("HTTP {method} with a stored secret"))
            .summary(format!(
                "Send an HTTP {method} over https with a stored secret placed where an egress \
                 rule allows. Pass urn:secret:NAME as the whole authorization value, a whole \
                 header value or a whole query parameter value. Needs urn:cap:secret:use:NAME, \
                 the net grant and a principal. No range requests. Never cached; every use is \
                 logged; the value never reaches the answer."
            ))
            .verb(self.method.verb())
            .requires("urn:cap:net:*")
            .requires("urn:cap:secret:use:*")
            .requires("urn:cap:principal:*")
            .output(if self.method == Method::Head {
                "text/plain"
            } else {
                "application/octet-stream"
            })
            .input(
                ArgSpec::new("url")
                    .class(XSD_ANY_URI)
                    .summary("the absolute https URL to request"),
            )
            .input(header("accept", "value for the Accept header"))
            .input(header(
                "authorization",
                "urn:secret:NAME, for a rule that places the secret in Authorization",
            ))
            .input(header(
                "headers",
                "extra request headers, one Name: Value per line; a value may be \
                 urn:secret:NAME",
            ))
            .fails(FailureClass::Transient)
            .fails(FailureClass::Unknown);
        if self.method.is_mutating() {
            description = description.requires("urn:cap:kernel:cut");
        }
        if self.method != Method::Head {
            description = description
                .fails(FailureClass::RetryAfter)
                .fails(FailureClass::OverBudget)
                .fails(FailureClass::Refused);
        }
        if self.method.sends_body() {
            description = description
                .input(header(
                    "content",
                    "the request body bytes, sent as given; never a secret reference",
                ))
                .input(header("content_type", "value for the Content-Type header"));
        }
        description
    }
}

#[cfg(test)]
#[path = "door_reference.rs"]
mod reference;

#[cfg(test)]
mod scan_tests {
    use super::*;

    const SECRET: &str = "sk-live-4f9a2c7e1b3d5a8f6c0e9d2b";

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        futures::executor::block_on(f)
    }

    /// Ordinary JSON: objects with words, numbers, URLs and the usual escapes.
    fn json_body(size: usize) -> Vec<u8> {
        let words = [
            "alpha",
            "issue",
            "state",
            "open",
            "closed",
            "labels",
            "bug",
            "user",
            "login",
            "https:\\/\\/api.example.com\\/repos\\/x",
            "a \\\"quoted\\\" word",
            "caf\\u00e9",
            "Tom &amp; Jerry",
            "100%25",
            "sk",
            "s",
            "live",
        ];
        let mut out = b"[".to_vec();
        let mut n: u64 = 7;
        while out.len() < size {
            n = n
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let w = words[(n >> 33) as usize % words.len()];
            let v = words[(n >> 45) as usize % words.len()];
            out.extend_from_slice(
                format!("{{\"id\":{},\"{w}\":\"{v}\",\"n\":{}}},", n >> 40, n % 997).as_bytes(),
            );
        }
        out.truncate(size - 1);
        out.push(b']');
        out
    }

    /// The bodies the timing reads, 8 MiB each: ordinary JSON, the review's worst (the
    /// secret's first character repeated), and others that make every place a
    /// candidate or nearly a match.
    fn timing_bodies() -> Vec<(&'static str, Vec<u8>)> {
        let size = 8 << 20;
        let repeat = |unit: &[u8]| unit.iter().copied().cycle().take(size).collect::<Vec<u8>>();
        let almost = &SECRET.as_bytes()[..SECRET.len() - 1];
        let almost_escaped: String = almost.iter().map(|b| format!("%{b:02X}")).collect();
        vec![
            ("ordinary JSON", json_body(size)),
            ("first character repeated", repeat(&SECRET.as_bytes()[..1])),
            ("all but the last character, repeated", repeat(almost)),
            (
                "the same, percent-escaped",
                repeat(almost_escaped.as_bytes()),
            ),
            ("no place a spelling can start", repeat(b" ")),
            ("ampersands", repeat(b"&")),
            ("backslashes", repeat(b"\\")),
            ("percent signs", repeat(b"%")),
            ("a reference with 8 MiB of zeros", {
                let mut b = b"&#".to_vec();
                b.resize(size - 5, b'0');
                b.extend_from_slice(b"115;");
                b
            }),
            (
                "base64 of the value, then a reference with 8 MiB of zeros",
                {
                    // The characters that depend on the value alone, so the span reaches
                    // for the character after: a reference to `A` behind 8 MiB of zeros.
                    let encoded = crate::base64::encode(SECRET.as_bytes());
                    let mut b = encoded.as_bytes()[..8 * SECRET.len() / 6].to_vec();
                    b.extend_from_slice(b"&#");
                    b.resize(size - 3, b'0');
                    b.extend_from_slice(b"65;");
                    b
                },
            ),
        ]
    }

    /// The longest stretch between two yields of `scan`, polled by hand.
    fn longest_stretch<F: std::future::Future>(scan: F) -> (std::time::Duration, F::Output) {
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut scan = std::pin::pin!(scan);
        let mut longest = std::time::Duration::ZERO;
        loop {
            let t = std::time::Instant::now();
            let polled = scan.as_mut().poll(&mut cx);
            longest = longest.max(t.elapsed());
            if let std::task::Poll::Ready(out) = polled {
                return (longest, out);
            }
        }
    }

    /// Run with `cargo test --release --lib scan_timing -- --ignored --nocapture`. Prints
    /// the old scan's time (`door_reference.rs`), the new one's, and the longest the new
    /// one holds its thread between yields.
    #[test]
    #[ignore = "a timing, not a check; run it in a release build"]
    fn scan_timing() {
        let basic = auth::basic("user", SECRET).unwrap();
        let marker = marker("api-key");
        let zeros = |name: &str| name.contains("zeros");
        let runs = timing_bodies()
            .into_iter()
            .map(|(name, body)| (name.to_string(), body, None))
            .chain(
                timing_bodies()
                    .into_iter()
                    .filter(|(name, _)| zeros(name))
                    .map(|(name, body)| (format!("{name}, Basic rule"), body, Some(&basic))),
            );
        for (name, body, basic) in runs {
            let old = reference::Needles::of(SECRET, basic);
            let new = Needles::of(SECRET, basic);
            let t = std::time::Instant::now();
            let old_found = old.found_in(&body);
            let old_refuse = t.elapsed();
            let t = std::time::Instant::now();
            let old_redacted = old.redact(&body, marker.as_bytes()).ok().map(|r| r.1);
            let old_redact = t.elapsed();
            let t = std::time::Instant::now();
            let found = block_on(new.found_in_yielding(&body));
            let refuse = t.elapsed();
            let t = std::time::Instant::now();
            let redacted = block_on(new.redact(&body, marker.as_bytes()))
                .ok()
                .map(|r| r.1);
            let redact = t.elapsed();
            let (refuse_hold, _) = longest_stretch(new.found_in_yielding(&body));
            let (redact_hold, _) = longest_stretch(new.redact(&body, marker.as_bytes()));
            println!(
                "{name}: refuse {old_refuse:.1?} -> {refuse:.1?} (longest hold \
                 {refuse_hold:.1?}); redact {old_redact:.1?} -> {redact:.1?} (longest hold \
                 {redact_hold:.1?}); found {old_found}/{found}, replaced \
                 {old_redacted:?}/{redacted:?}"
            );
        }
    }

    #[test]
    fn the_scan_yields_on_a_large_body() {
        let needles = Needles::of(SECRET, None);
        let body = vec![SECRET.as_bytes()[0]; 1 << 20];
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut scan = std::pin::pin!(needles.found_in_yielding(&body));
        let mut pendings = 0;
        while std::future::Future::poll(scan.as_mut(), &mut cx).is_pending() {
            pendings += 1;
        }
        assert!(pendings > 1, "the scan of 1 MiB never yielded");
    }

    /// Under an executor: a yield that did not wake its task would hang here.
    #[test]
    fn a_large_body_is_scanned_to_its_end_under_an_executor() {
        let needles = Needles::of(SECRET, None);
        let marker = marker("api-key");
        let mut body = vec![SECRET.as_bytes()[0]; 1 << 20];
        body.extend_from_slice(SECRET.as_bytes());
        assert!(block_on(needles.found_in_yielding(&body)));
        let (out, replaced) = block_on(needles.redact(&body, marker.as_bytes()))
            .ok()
            .unwrap();
        assert_eq!(replaced, 1);
        assert!(out.ends_with(marker.as_bytes()));
    }

    /// The review's body: base64 of the value, then a reference to `A` behind a long run
    /// of zeros. The run is read once, in pieces, and the span still takes in the `A`.
    #[test]
    fn a_long_run_of_zeros_is_read_in_pieces() {
        let encoded = crate::base64::encode(SECRET.as_bytes());
        let mut body = encoded.as_bytes()[..8 * SECRET.len() / 6].to_vec();
        body.extend_from_slice(b"&#");
        body.resize(body.len() + (1 << 20), b'0');
        body.extend_from_slice(b"65;");
        for basic in [None, auth::basic("user", SECRET).ok()] {
            let needles = Needles::of(SECRET, basic.as_ref());
            let spans = needles.spans(&body);
            assert_eq!(spans, vec![(0, body.len())]);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            let mut scan = std::pin::pin!(needles.spans_yielding(&body, false));
            let mut pendings = 0;
            let found = loop {
                match std::future::Future::poll(scan.as_mut(), &mut cx) {
                    std::task::Poll::Ready(found) => break found,
                    std::task::Poll::Pending => pendings += 1,
                }
            };
            assert_eq!(found, spans);
            assert!(pendings >= 4, "the run was read in {pendings} pieces");
        }
        // Several long runs, scanned in pieces of a few steps, find what one piece does.
        let needles = Needles::of("a/@&b", None);
        let run = |code: &str| format!("&#{}{code}", "0".repeat(10_000));
        let body = format!(
            "a{}{};{}b and a/{}&b",
            run("47"),
            run("64"),
            run("38"),
            run("64")
        );
        let spans = needles.spans(body.as_bytes());
        assert_eq!(spans.len(), 2);
        let mut rng = Rng(5347);
        for _ in 0..20 {
            assert_eq!(
                spans_in_pieces(&needles, body.as_bytes(), false, &mut rng),
                spans
            );
        }
    }

    // -----------------------------------------------------------------------------
    // The old scan against the new
    // -----------------------------------------------------------------------------

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[self.below(items.len())]
        }
    }

    /// Characters secrets and noise are made of. `wide` adds what the new spellings
    /// start with or need (`&`, `x`, `X`, `{`), which the old scan does not read.
    fn alphabet(wide: bool) -> Vec<char> {
        let mut chars: Vec<char> = "ab09AZ+/-_=%\\\"' u;#:.?é€😀\n".chars().collect();
        if wide {
            chars.extend("&xX{}0;".chars());
        }
        chars
    }

    /// One character in a random spelling the scan knows; `wide` adds the new ones.
    fn spell(rng: &mut Rng, c: char, wide: bool) -> String {
        let code = u32::from(c);
        let mut forms = vec![c.to_string()];
        let mut utf8 = [0u8; 4];
        forms.push(
            c.encode_utf8(&mut utf8)
                .bytes()
                .map(|b| format!("%{b:02x}"))
                .collect(),
        );
        forms.push(
            c.encode_utf16(&mut [0u16; 2])
                .iter()
                .map(|u| format!("\\u{u:04X}"))
                .collect(),
        );
        if c == ' ' {
            forms.push("+".into());
        }
        if c == '"' {
            forms.push("\\\"".into());
        }
        // The HTML references main read, kept in the narrow bodies too.
        if c == '/' {
            forms.push("&#47;".into());
            forms.push("&#x2f;".into());
        }
        if c == '&' {
            forms.push("&amp;".into());
        }
        if wide {
            // `\xNN` for each UTF-8 byte, and for the code point up to U+00FF.
            forms.push(
                c.encode_utf8(&mut utf8)
                    .bytes()
                    .map(|b| format!("\\x{b:02X}"))
                    .collect(),
            );
            forms.push(format!("&#{code};"));
            forms.push(format!("&#000000000000{code}"));
            forms.push(format!("&#X{code:x};"));
            forms.push(format!("\\u{{{code:x}}}"));
            if code <= 0xff {
                forms.push(format!("\\x{code:02x}"));
            }
            if let Some((name, _)) = NAMED.iter().find(|(_, n)| *n == c) {
                forms.push(format!("&{};", std::str::from_utf8(name).unwrap()));
            }
        }
        rng.pick(&forms).clone()
    }

    fn secret(rng: &mut Rng, wide: bool) -> String {
        let chars = alphabet(wide);
        let len = 1 + rng.below(10);
        (0..len).map(|_| *rng.pick(&chars)).collect()
    }

    /// A body of noise, spellings of the secret, base64 of it with bytes around it, and
    /// prefixes of it.
    fn body(rng: &mut Rng, secret: &str, wide: bool) -> Vec<u8> {
        let chars = alphabet(wide);
        let mut out = String::new();
        for _ in 0..rng.below(8) {
            match rng.below(5) {
                0 => {
                    for _ in 0..rng.below(6) {
                        out.push(*rng.pick(&chars));
                    }
                }
                1 => {
                    for c in secret.chars() {
                        out.push_str(&spell(rng, c, wide));
                    }
                }
                2 => {
                    let mut bytes: Vec<u8> = (0..rng.below(3)).map(|_| b'q').collect();
                    bytes.extend_from_slice(secret.as_bytes());
                    bytes.extend((0..rng.below(3)).map(|_| b'}'));
                    let mut encoded = crate::base64::encode(&bytes);
                    if rng.below(2) == 0 {
                        encoded = encoded.replace('+', "-").replace('/', "_");
                    }
                    for c in encoded.chars() {
                        out.push_str(&spell(rng, c, wide));
                    }
                }
                3 => {
                    let n = rng.below(secret.chars().count());
                    for c in secret.chars().take(n) {
                        out.push_str(&spell(rng, c, wide));
                    }
                }
                _ => out.push_str(rng.pick(&[
                    "`", "%", "\\", "&", "&#", "\\u", "%2", "&amp;", "&#47;", "&#x2f;",
                ])),
            }
        }
        if !wide {
            // Keep what the old scan cannot read out of the narrow bodies, but for the
            // references it read.
            let kept = [
                ("&amp;", "\u{e000}"),
                ("&#47;", "\u{e001}"),
                ("&#x2f;", "\u{e002}"),
            ];
            for (reference, held) in kept {
                out = out.replace(reference, held);
            }
            out = out.replace(['&', 'x', 'X', '{'], "");
            for (reference, held) in kept {
                out = out.replace(held, reference);
            }
        }
        out.into_bytes()
    }

    /// Every needle text has no character the narrow bodies leave out.
    fn narrow(needles: &reference::Needles, secret: &str) -> bool {
        let _ = needles;
        let mut texts = vec![secret.to_string()];
        texts.push(crate::base64::encode(secret.as_bytes()));
        for k in 1..3 {
            let mut shifted = vec![0u8; k];
            shifted.extend_from_slice(secret.as_bytes());
            texts.push(crate::base64::encode(&shifted));
        }
        !texts.iter().any(|t| t.contains(['&', 'x', 'X', '{']))
    }

    /// The scan as the old one did it, every place and every needle, but over the new
    /// spellings: the oracle for the wide bodies.
    fn exhaustive_spans(needles: &Needles, haystack: &[u8]) -> Vec<(usize, usize)> {
        let mut scratch = Scratch::default();
        let spans = (0..haystack.len())
            .filter_map(|start| {
                needles
                    .all
                    .iter()
                    .filter_map(|needle| {
                        let end = spelled_at(haystack, start, &needle.text, &mut scratch)?;
                        let from = if needle.lead {
                            base64_char_before(haystack, start, &mut scratch.read).unwrap_or(start)
                        } else {
                            start
                        };
                        let to = if needle.tail {
                            base64_char_after(haystack, end, &mut scratch.read).unwrap_or(end)
                        } else {
                            end
                        };
                        Some((from, to))
                    })
                    .max_by_key(|&(from, to)| (to - from, std::cmp::Reverse(from)))
            })
            .collect();
        sorted(spans)
    }

    /// [`Needles::spans`] (or the first span alone), scanned in pieces of a random
    /// budget from 1 to 60 steps.
    fn spans_in_pieces(
        needles: &Needles,
        haystack: &[u8],
        first_only: bool,
        rng: &mut Rng,
    ) -> Vec<(usize, usize)> {
        let mut scratch = Scratch::default();
        let mut spans = Vec::new();
        let mut from = 0;
        while let Some(next) = needles.piece(
            haystack,
            from,
            first_only,
            1 + rng.below(60),
            &mut scratch,
            &mut spans,
        ) {
            from = next;
        }
        sorted(spans)
    }

    fn basic(rng: &mut Rng, secret: &str) -> Option<auth::Authorization> {
        (rng.below(3) == 0)
            .then(|| auth::basic("user", secret).ok())
            .flatten()
    }

    #[test]
    fn fast_scan_finds_what_the_old_one_found() {
        let mut rng = Rng(0x5347_5347_5347_5347);
        let marker = "[redacted urn:secret:k]";
        let mut compared = 0;
        let mut with_a_match = 0;
        let mut with_a_reference = 0;
        while compared < 5_000 {
            let secret = secret(&mut rng, false);
            let basic = basic(&mut rng, &secret);
            let old = reference::Needles::of(&secret, basic.as_ref());
            if !narrow(&old, &secret) || basic.is_some() && secret.contains(['&', 'x', 'X']) {
                continue;
            }
            let new = Needles::of(&secret, basic.as_ref());
            let body = body(&mut rng, &secret, false);
            let spans = old.spans(&body);
            assert_eq!(new.spans(&body), spans, "secret {secret:?}, body {body:?}");
            assert_eq!(block_on(new.spans_yielding(&body, false)), spans);
            assert_eq!(
                spans_in_pieces(&new, &body, false, &mut rng),
                spans,
                "in pieces: secret {secret:?}, body {body:?}"
            );
            assert_eq!(
                spans_in_pieces(&new, &body, true, &mut rng).is_empty(),
                spans.is_empty()
            );
            assert_eq!(new.found_in(&body), old.found_in(&body));
            assert_eq!(block_on(new.found_in_yielding(&body)), old.found_in(&body));
            assert_eq!(
                block_on(new.redact(&body, marker.as_bytes())).ok(),
                old.redact(&body, marker.as_bytes()).ok()
            );
            let text = String::from_utf8_lossy(&body);
            assert_eq!(new.scrub_text(&text, marker), old.scrub_text(&text, marker));
            with_a_match += usize::from(!spans.is_empty());
            with_a_reference += usize::from(body.contains(&b'&'));
            compared += 1;
        }
        assert!(
            with_a_match > 2_500,
            "only {with_a_match} bodies held a match"
        );
        assert!(
            with_a_reference > 1_000,
            "only {with_a_reference} bodies held a reference"
        );
    }

    #[test]
    fn fast_scan_finds_what_every_place_finds() {
        let mut rng = Rng(0x0047_0026_0040_005c);
        let mut with_a_match = 0;
        for _ in 0..5_000 {
            let secret = secret(&mut rng, true);
            let basic = basic(&mut rng, &secret);
            let needles = Needles::of(&secret, basic.as_ref());
            let body = body(&mut rng, &secret, true);
            let spans = exhaustive_spans(&needles, &body);
            assert_eq!(
                needles.spans(&body),
                spans,
                "secret {secret:?}, body {body:?}"
            );
            assert_eq!(block_on(needles.spans_yielding(&body, false)), spans);
            assert_eq!(
                spans_in_pieces(&needles, &body, false, &mut rng),
                spans,
                "in pieces: secret {secret:?}, body {body:?}"
            );
            assert_eq!(
                spans_in_pieces(&needles, &body, true, &mut rng).is_empty(),
                spans.is_empty()
            );
            assert_eq!(needles.found_in(&body), !spans.is_empty());
            with_a_match += usize::from(!spans.is_empty());
        }
        assert!(
            with_a_match > 2_500,
            "only {with_a_match} bodies held a match"
        );
    }

    // -----------------------------------------------------------------------------
    // Error text and the new spellings
    // -----------------------------------------------------------------------------

    #[test]
    fn error_text_with_a_backtick_inside_the_value_is_scrubbed() {
        let needles = Needles::of(SECRET, None);
        let marker = marker("api-key");
        let (head, tail) = SECRET.split_at(7);
        for text in [
            format!("http transport: dns error for `{head}`{tail}`"),
            format!("connect to {head}`{tail}: refused"),
            format!("{head}``{tail} and {SECRET}"),
            format!("`{}`", SECRET.replace('-', "`-`")),
        ] {
            let out = needles.scrub_text(&text, &marker);
            assert!(!out.contains(head) || !out.contains(tail), "{out}");
            assert!(!needles.found_in(out.as_bytes()), "{out}");
            assert!(!out.contains('`'), "{out}");
            assert!(out.contains(&marker), "{out}");
        }
    }

    #[test]
    fn the_spellings_the_old_list_left_out_are_found() {
        let needles = Needles::of("a/@&b", None);
        for body in [
            "a&#47;@&amp;b",
            "a&#00000000000000000047;@&amp;b",
            "a&#x0000000000002F;&#64;&b",
            "a&#47&commat;&ampb",
            "a&sol;@&AMP;b",
            "a/&commat;&amp;b",
            "a\\x2f\\x40\\x26b",
            "a\\X2F@\\u{26}b",
            "a\\u{0000002f}\\u{40}&b",
            "a&#x2f&#64;&AMP&#98",
        ] {
            assert!(needles.found_in(body.as_bytes()), "{body}");
        }
        for body in [
            // A named reference without its semicolon that HTML does not read so.
            "a&sol@&b",
            // Named references are case-sensitive.
            "a&SOL;@&b",
            // Digits run on, and the first ones are not the character: U+022F.
            "a&#x22F@&b",
        ] {
            assert!(!needles.found_in(body.as_bytes()), "{body}");
        }
        // A reference without its semicolon before a digit: the first digits whose value
        // is the character end it.
        let needles = Needles::of(SECRET, None);
        let tail = &SECRET["sk-live-".len()..];
        assert!(tail.starts_with('4'));
        for body in [
            format!("sk&#x2dlive&#x2d{tail}"),
            format!("sk&#45live&#00045{tail}"),
        ] {
            assert!(needles.found_in(body.as_bytes()), "{body}");
        }
        let needles = Needles::of("a/4b", None);
        assert!(needles.found_in(b"a&#x2F4b"));
        assert!(needles.found_in(b"a&#0047&#52b"));
        // `\xNN` for a character outside ASCII: each UTF-8 byte (C), or the code point
        // up to U+00FF (Python, JavaScript).
        let needles = Needles::of("caf\u{e9}-\u{20ac}-key", None);
        for body in [
            "caf\\xc3\\xa9-\\xe2\\x82\\xac-key",
            "caf\\xE9-\\xE2\\x82\\xAC-key",
            "caf\\xc3%A9-%E2\\x82\\xac-key",
        ] {
            assert!(needles.found_in(body.as_bytes()), "{body}");
        }
        // A reference to a character with more than three digits, such as the six of an
        // emoji in decimal.
        let long = Needles::of("k\u{20ac}\u{1f600}-key", None);
        for body in [
            "k&#8364;&#128512;-key",
            "k&#x20AC;&#x1F600;-key",
            "k&#8364&#0000128512-key",
        ] {
            assert!(long.found_in(body.as_bytes()), "{body}");
        }
        // U+20AC is beyond `\xNN` as a code point; `\xAC` alone is `¬`.
        assert!(!needles.found_in(b"caf\\xe9-\\xac-key"));
    }
}
