//! Egress rules: where a secret may be sent (ledger #5305, step 1 of the egress
//! credential door; `docs/egress-credentials.md` is the design).
//!
//! A [`Rule`] says that the secret `urn:secret:<name>` may be placed in one position
//! ([`Placement`]) of a request to one exact `https` host and port, with one of a set of
//! methods, under one path prefix, inside a validity window. [`covers`] answers whether a
//! rule covers a request, and why not when it does not. The egress door (ledger #3745,
//! [`door_space`]) calls it before it reads a secret and places it; the rule endpoints
//! read and send no secret.
//!
//! ## Resources
//!
//! | IRI | Verbs | Requires |
//! |---|---|---|
//! | `urn:http:egress:rule:id:{id}` | `source` | `urn:cap:egress:rule:read` |
//! | | `sink` (create, or replace with `version=`), `delete` | `urn:cap:egress:rule:write`, `urn:cap:kernel:cut`; `sink` also a principal |
//! | `urn:http:egress:rule:secret:{name}` | `source`: the rules naming one secret | `urn:cap:egress:rule:read` |
//! | `urn:http:egress:rule:host:{host}` | `source`: the rules for one host | `urn:cap:egress:rule:read` |
//! | `urn:http:egress:rule` | `source`: every rule | `urn:cap:egress:rule:read` |
//! | `urn:http:egress:proposal:digest:{digest}` | `source`: one pending proposal | `urn:cap:egress:rule:read` |
//! | `urn:http:egress:proposal` | `source`: every pending proposal | `urn:cap:egress:rule:read` |
//! | `urn:http:egress:approval:digest:{digest}` | `sink`: approve one proposal | `urn:cap:egress:rule:approve`, `urn:cap:kernel:cut`, a principal |
//!
//! Rule reads are cacheable. The atom depends on the golden thread named by its own
//! IRI; the listings depend on `urn:http:egress:rule-set`, `…:secret:<name>` and
//! `…:host:<host>`. Every write cuts the threads of the rule it changes, before and
//! after: its id, its secret's and its host's listings, and the full listing. Proposals
//! are never cached.
//!
//! ## A second person is proven, never typed in
//!
//! A write [widens](widening) when the new rule covers a request the old one did not;
//! creating a rule widens. Under [`Review::SecondPerson`], the default, a widening write
//! changes nothing: it is kept as a [`Proposal`], named by the digest of exactly what was
//! proposed and by whom. A second request, from ANOTHER principal holding
//! `urn:cap:egress:rule:approve`, approves that digest at
//! `urn:http:egress:approval:digest:{digest}`, and only then is the rule written. The
//! stored rule's `approver` is that request's principal, read from its capability. A
//! caller can never name an approver: `approver` (and every other field the store
//! records, `version`, `writer` and `approval`) is refused in a caller's rule text. A
//! proposal whose text changes has another digest, so it needs a new approval. A
//! capability that carries no principal can neither propose nor approve.
//!
//! [`Review::SingleOperator`] is the host's switch for a host with one operator: a
//! widening write takes effect at once, and the stored rule's `approval` says
//! `single-operator`, with no `approver`.
//!
//! A write that does not widen takes effect at once and keeps the stored rule's
//! `approval` and `approver`: they say how the rule's LAST WIDENING was approved, and
//! every later write only kept or narrowed what that approval let through. `writer` is
//! always the principal of the write that made this version.
//!
//! ### What "a second person" proves
//!
//! The check proves a second PRINCIPAL, not a second human. A person who holds two
//! principals, or who runs an agent that has a principal of its own, can propose with
//! one and approve with the other. The host must give each person one principal, and
//! grant `urn:cap:egress:rule:approve` with that in mind (never to an agent acting for a
//! person who can also write rules). Principals are compared as exact text, so the host
//! must mint one spelling per principal: `urn:example:alice` and `urn:example:Alice` are
//! two principals here.
//!
//! Nothing limits how many proposals are pending, and nothing removes one except
//! applying it: a proposal stays until it is approved, however stale.
//!
//! ```
//! use ikigai_http::egress::{covers, Position, Rule, Uncovered, Use};
//! use ikigai_http::Method;
//!
//! let rule = Rule::from_json(br#"{
//!     "id": "github-api-read",
//!     "secret": "urn:secret:github-token",
//!     "placement": { "authorization": "bearer" },
//!     "host": "api.github.com",
//!     "methods": ["GET", "HEAD"],
//!     "path": "/repos/ikigai-rs"
//! }"#).unwrap();
//! // The URL's scheme is not part of a `Use`: refuse anything but https before asking.
//! let read = Use::new(
//!     "github-token",
//!     Position::Authorization,
//!     Method::Get,
//!     "API.GitHub.com",
//!     443,
//!     "/repos/ikigai-rs/ikigai-http/issues",
//!     None,
//! );
//! assert_eq!(covers(&rule, &read), Ok(()));
//! let mut write = read;
//! write.method = Method::Post;
//! assert_eq!(covers(&rule, &write), Err(Uncovered::Method));
//! let mut elsewhere = read;
//! elsewhere.path = "/repos/ikigai-rsx";
//! assert_eq!(covers(&rule, &elsewhere), Err(Uncovered::Path));
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ikigai_core::{
    ActionSpec, ArgRef, ArgSpec, ContentId, Description, Endpoint, EndpointSpace, Error, Exact,
    FailureClass, Invocation, Iri, ReprType, Representation, Request, Result, Time, UriTemplate,
    Verb,
};
use serde_json::{json, Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::Method;

mod door;
pub use door::{
    door_id, door_iri, door_space, door_space_with, EgressAudit, Outcome, Secret, SecretSource,
    Unobtained, UseLine, MIN_SECRET_BYTES, USE_LINE_CLASS, USE_SCOPE_PREFIX,
};

/// Reading a rule, a listing or a proposal.
pub const READ_SCOPE: &str = "urn:cap:egress:rule:read";
/// Creating, replacing and deleting a rule, and proposing a widening one.
pub const WRITE_SCOPE: &str = "urn:cap:egress:rule:write";
/// Approving another principal's proposal.
pub const APPROVE_SCOPE: &str = "urn:cap:egress:rule:approve";
/// The presence test for a principal, declared by the actions that need one.
const PRINCIPAL_SCOPE: &str = "urn:cap:principal:*";
/// Cutting the rule threads after a write.
const CUT_SCOPE: &str = "urn:cap:kernel:cut";

/// The rule atom's IRI prefix: `urn:http:egress:rule:id:{id}`.
pub const RULE_ID_PREFIX: &str = "urn:http:egress:rule:id:";
/// The listing of the rules naming one secret: `urn:http:egress:rule:secret:{name}`.
pub const RULE_SECRET_PREFIX: &str = "urn:http:egress:rule:secret:";
/// The listing of the rules for one host: `urn:http:egress:rule:host:{host}`.
pub const RULE_HOST_PREFIX: &str = "urn:http:egress:rule:host:";
/// The listing of every rule.
pub const RULE_IRI: &str = "urn:http:egress:rule";
/// One pending proposal: `urn:http:egress:proposal:digest:{digest}`.
pub const PROPOSAL_DIGEST_PREFIX: &str = "urn:http:egress:proposal:digest:";
/// The listing of every pending proposal.
pub const PROPOSAL_IRI: &str = "urn:http:egress:proposal";
/// Approving one proposal: `urn:http:egress:approval:digest:{digest}`.
pub const APPROVAL_DIGEST_PREFIX: &str = "urn:http:egress:approval:digest:";

const SECRET_PREFIX: &str = "urn:secret:";
const JSON: &str = "application/json";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const XSD_NON_NEGATIVE_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#nonNegativeInteger";
/// The longest rule text accepted, in bytes.
const MAX_RULE_BYTES: usize = 16 * 1024;
const MAX_ID_LEN: usize = 64;
const MAX_REASON_LEN: usize = 1024;

/// Fields the store records and a caller may never write. `approver` above all: a
/// second person is proven by a second request, never typed in.
const RECORD_FIELDS: [&str; 4] = ["version", "writer", "approver", "approval"];

// ---------------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------------

/// Where in a request the secret goes, as a rule declares it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Placement {
    /// `{"authorization": "bearer"}`: `Authorization: Bearer <secret>`.
    Bearer,
    /// `{"authorization": "basic", "user": "<literal>"}`: the secret is the password.
    Basic {
        /// The user id, a literal (it is not a secret).
        user: String,
    },
    /// `{"authorization": "basic", "user_is_secret": true}`: the secret is the user id
    /// and the password is empty, as some APIs take an API key.
    BasicUserIsSecret,
    /// `{"header": "<Name>"}`: the secret is the whole value of this header.
    Header(String),
    /// `{"query": "<param>"}`: the secret is the whole value of this query parameter.
    Query(String),
}

impl Placement {
    /// The position in a request this placement fills.
    pub fn position(&self) -> Position<'_> {
        match self {
            Placement::Bearer | Placement::Basic { .. } | Placement::BasicUserIsSecret => {
                Position::Authorization
            }
            Placement::Header(name) => Position::Header(name),
            Placement::Query(param) => Position::Query(param),
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Placement::Bearer => json!({ "authorization": "bearer" }),
            Placement::Basic { user } => json!({ "authorization": "basic", "user": user }),
            Placement::BasicUserIsSecret => {
                json!({ "authorization": "basic", "user_is_secret": true })
            }
            Placement::Header(name) => json!({ "header": name }),
            Placement::Query(param) => json!({ "query": param }),
        }
    }
}

/// The position a request puts a secret reference in: what the door found, before it
/// knows which rule applies. A bearer and a basic placement both fill `Authorization`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Position<'a> {
    /// The `authorization=` argument.
    Authorization,
    /// A header named in `headers=`; compared ignoring ASCII case.
    Header(&'a str),
    /// A query parameter of the URL; compared exactly.
    Query(&'a str),
}

/// What happens when an answer echoes the secret (the door's concern, step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Echo {
    /// Withhold the answer. The default.
    Refuse,
    /// Replace each occurrence. Moving to it widens.
    Redact,
}

/// One egress rule, as a caller writes it. The fields the store records (`version`,
/// `writer`, `approver`, `approval`) are on [`StoredRule`], never here.
///
/// A `Rule` only comes from [`Rule::from_json`] (or [`StoredRule::from_json`]), so
/// every rule has passed its checks (a stored one, all but the write-time check on
/// override headers that [`Rule::from_json`] describes): its fields are private and read by method. A rule
/// cannot be built by hand, with a host glob or an empty path that would slip past
/// them:
///
/// ```compile_fail,E0451
/// use ikigai_http::egress::Rule;
/// let rule = Rule { id: "x".into(), ..todo!() };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rule {
    id: String,
    secret: String,
    placement: Placement,
    host: String,
    port: u16,
    methods: BTreeSet<&'static str>,
    path: String,
    echo: Echo,
    valid_from: Option<Time>,
    valid_until: Option<Time>,
    owner: Option<String>,
    reason: Option<String>,
}

impl Rule {
    /// `[a-z0-9][a-z0-9-]*`, at most 64 bytes: the `{id}` key.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The secret's name, without `urn:secret:` (see [`Rule::secret_iri`]).
    pub fn secret(&self) -> &str {
        &self.secret
    }
    /// Where the secret goes.
    pub fn placement(&self) -> &Placement {
        &self.placement
    }
    /// An exact host, in the net ACL's canonical form (lowercase, A-labels, no
    /// trailing dot, a canonical IP literal).
    pub fn host(&self) -> &str {
        &self.host
    }
    /// The port. 443 when the text names none. The scheme is not a field: the rule is
    /// for `https`, and [`covers`] does not judge it.
    pub fn port(&self) -> u16 {
        self.port
    }
    /// The methods the secret may be sent with, never empty, in [`Method::ALL`] order.
    pub fn methods(&self) -> Vec<Method> {
        Method::ALL
            .into_iter()
            .filter(|m| self.methods.contains(m.as_str()))
            .collect()
    }
    /// A path prefix, matched by whole segments as the net ACL matches.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// What the door does with an echo.
    pub fn echo(&self) -> Echo {
        self.echo
    }
    /// The rule applies from this time on, on the kernel clock. `None`: no lower bound.
    pub fn valid_from(&self) -> Option<Time> {
        self.valid_from
    }
    /// The rule applies before this time. `None`: no upper bound.
    pub fn valid_until(&self) -> Option<Time> {
        self.valid_until
    }
    /// The principal who owns the rule, when the text names one. Informational: it
    /// approves nothing.
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }
    /// Why the rule exists, one sentence.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

/// Why a rule's text was refused: one sentence naming the field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleError {
    field: &'static str,
    detail: String,
}

impl RuleError {
    fn new(field: &'static str, detail: impl Into<String>) -> Self {
        RuleError {
            field,
            detail: detail.into(),
        }
    }

    /// The field at fault (`rule` for the text as a whole).
    pub fn field(&self) -> &'static str {
        self.field
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for RuleError {}

impl From<RuleError> for Error {
    fn from(e: RuleError) -> Self {
        Error::InvalidArgument {
            name: "content".to_string(),
            detail: e.detail,
        }
    }
}

/// Whether `id` is a rule id: `[a-z0-9][a-z0-9-]*`, at most 64 bytes. Never starting
/// with `-`, so a scope naming it is never read as an exclusion.
pub fn is_rule_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Whether `name` is a secret name a rule may carry: ASCII letters, digits, `.`, `_` and
/// `-`, never starting with `-` (ikigai-secret's rule: a scope naming it would read as an
/// exclusion), at most 128 bytes.
pub fn is_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn string_field<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> std::result::Result<Option<&'a str>, RuleError> {
    match object.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(RuleError::new(field, format!("{field} must be a string"))),
    }
}

fn required<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> std::result::Result<&'a str, RuleError> {
    string_field(object, field)?
        .ok_or_else(|| RuleError::new(field, format!("the rule has no {field}, which it needs")))
}

fn no_controls(field: &'static str, value: &str) -> std::result::Result<(), RuleError> {
    if value.chars().any(char::is_control) {
        return Err(RuleError::new(
            field,
            format!("{field} contains a control character"),
        ));
    }
    Ok(())
}

fn parse_time(field: &'static str, value: &str) -> std::result::Result<Time, RuleError> {
    let at = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| {
        RuleError::new(
            field,
            format!("{field} is not an RFC 3339 date and time, such as 2027-02-14T00:00:00Z"),
        )
    })?;
    let millis = at.unix_timestamp_nanos() / 1_000_000;
    u64::try_from(millis)
        .map(Time::from_millis)
        .map_err(|_| RuleError::new(field, format!("{field} is before 1970")))
}

fn format_time(at: Time) -> String {
    i128::from(at.as_millis())
        .checked_mul(1_000_000)
        .and_then(|nanos| OffsetDateTime::from_unix_timestamp_nanos(nanos).ok())
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_else(|| format!("{} ms after 1970", at.as_millis()))
}

fn parse_placement(value: &Value) -> std::result::Result<Placement, RuleError> {
    const FIELD: &str = "placement";
    let Value::Object(object) = value else {
        return Err(RuleError::new(FIELD, "placement must be an object"));
    };
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let only = |allowed: &[&str]| keys.iter().all(|k| allowed.contains(k));
    if let Some(scheme) = object.get("authorization") {
        match scheme.as_str() {
            Some("bearer") if only(&["authorization"]) => Ok(Placement::Bearer),
            Some("basic") if only(&["authorization", "user"]) && keys.contains("user") => {
                let user = object["user"].as_str().ok_or_else(|| {
                    RuleError::new(FIELD, "the basic placement's user must be a string")
                })?;
                // The one place a Basic value is checked: the auth helper's own rules
                // (RFC 7617: no colon, no control character). The password here is a
                // fixed placeholder, never a secret.
                crate::auth::basic(user, "placeholder").map_err(|e| {
                    RuleError::new(
                        FIELD,
                        format!("the basic placement's user cannot be sent ({})", e.code()),
                    )
                })?;
                Ok(Placement::Basic {
                    user: user.to_string(),
                })
            }
            Some("basic")
                if only(&["authorization", "user_is_secret"])
                    && object.get("user_is_secret") == Some(&Value::Bool(true)) =>
            {
                Ok(Placement::BasicUserIsSecret)
            }
            _ => Err(RuleError::new(
                FIELD,
                "an authorization placement is exactly one of: bearer; basic with a user; \
                 basic with user_is_secret set to true",
            )),
        }
    } else if let Some(name) = object.get("header") {
        let name = name
            .as_str()
            .filter(|_| only(&["header"]))
            .ok_or_else(|| RuleError::new(FIELD, "a header placement is one header name"))?;
        if name.is_empty() || !name.bytes().all(crate::is_tchar) {
            return Err(RuleError::new(
                FIELD,
                "the placement's header name is not a token",
            ));
        }
        if ["authorization", "proxy-authorization"]
            .iter()
            .chain(crate::ROUTING_HEADERS.iter())
            .any(|h| name.eq_ignore_ascii_case(h))
        {
            return Err(RuleError::new(
                FIELD,
                format!(
                    "a secret cannot be placed in the {name} header; use the authorization \
                     placement for Authorization"
                ),
            ));
        }
        Ok(Placement::Header(name.to_string()))
    } else if let Some(param) = object.get("query") {
        let param = param
            .as_str()
            .filter(|_| only(&["query"]))
            .ok_or_else(|| RuleError::new(FIELD, "a query placement is one parameter name"))?;
        if param.is_empty()
            || param
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || "&=#%+".contains(c))
        {
            return Err(RuleError::new(
                FIELD,
                "the placement's query parameter name is empty or holds a character a \
                 parameter name cannot",
            ));
        }
        Ok(Placement::Query(param.to_string()))
    } else {
        Err(RuleError::new(
            FIELD,
            "placement names none of authorization, header or query",
        ))
    }
}

fn parse_path(value: &str) -> std::result::Result<String, RuleError> {
    const FIELD: &str = "path";
    // A rule path has one reading: no escapes, no backslash, no dot segments, nothing
    // past the path. The net matcher reads a request path twice; a rule path that
    // reads the same both ways means the two readings agree on the prefix.
    let ok = value.starts_with('/')
        && !value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "%\\?#".contains(c))
        && value.split('/').all(|seg| seg != "." && seg != "..");
    if !ok {
        return Err(RuleError::new(
            FIELD,
            "path must start with a slash and hold no percent escape, backslash, query, \
             fragment, space or dot segment",
        ));
    }
    // A request path reaches the matcher as the URL carries it, and the URL parser
    // always escapes these (WHATWG's path percent-encode set, and every non-ASCII
    // character). A rule path holding one would never match a request, and a percent
    // escape cannot be written instead, so the rule is refused rather than kept dead.
    if value
        .chars()
        .any(|c| !c.is_ascii() || matches!(c, '"' | '<' | '>' | '`' | '{' | '}'))
    {
        return Err(RuleError::new(
            FIELD,
            "path holds a character a URL always escapes (a non-ASCII character, a quotation \
             mark, an angle bracket, a brace or a grave accent), so the rule would never \
             match a request",
        ));
    }
    Ok(value.to_string())
}

/// The text as one JSON object, refused when it is longer than `limit` bytes. The
/// limit bounds the work, and serde_json's own nesting limit (128) bounds the stack:
/// `tests/egress_rules.rs` parses text nested to the limit on a small stack.
fn json_object(text: &[u8], limit: usize) -> std::result::Result<Map<String, Value>, RuleError> {
    if text.len() > limit {
        return Err(RuleError::new(
            "rule",
            format!("the rule text is longer than {limit} bytes"),
        ));
    }
    let value: Value = serde_json::from_slice(text)
        .map_err(|_| RuleError::new("rule", "the rule text is not JSON"))?;
    let Value::Object(object) = value else {
        return Err(RuleError::new("rule", "the rule text is not a JSON object"));
    };
    Ok(object)
}

impl Rule {
    /// Parse and check a rule's JSON text, as a caller writes it. Refused: unknown
    /// fields, the fields the store records (`version`, `writer`, `approver`,
    /// `approval`), `budget` (reserved for a later version), a host glob or a host that
    /// does not parse, an empty method set, a window that ends before it starts, and a
    /// header placement in a header that can change the request's method or address
    /// (`X-HTTP-Method-Override` and the others the door refuses).
    ///
    /// That last check is made only here, when a rule is written: a rule stored before it
    /// still reads back through [`StoredRule::from_json`], and the door refuses each use
    /// of it with a sentence that says to rewrite the rule.
    pub fn from_json(text: &[u8]) -> std::result::Result<Rule, RuleError> {
        let rule = Rule::from_object(&json_object(text, MAX_RULE_BYTES)?)?;
        if let Placement::Header(name) = &rule.placement {
            if let Some((listed, changes)) = door::override_header(name) {
                return Err(RuleError::new(
                    "placement",
                    format!(
                        "a secret cannot be placed in the {listed} header, because some \
                         servers obey it as the request's {}, which the rule does not judge; \
                         place the secret in another header",
                        changes.word()
                    ),
                ));
            }
        }
        Ok(rule)
    }

    fn from_object(object: &Map<String, Value>) -> std::result::Result<Rule, RuleError> {
        for field in RECORD_FIELDS {
            if object.contains_key(field) {
                return Err(RuleError::new(
                    "rule",
                    if field == "approver" {
                        "approver cannot be written: a second person approves a proposal by \
                         its digest with a request of their own, and the store records them"
                            .to_string()
                    } else {
                        format!("{field} is recorded by the store and cannot be written")
                    },
                ));
            }
        }
        const KNOWN: [&str; 12] = [
            "id",
            "secret",
            "placement",
            "host",
            "port",
            "methods",
            "path",
            "echo",
            "valid_from",
            "valid_until",
            "owner",
            "reason",
        ];
        if object.contains_key("budget") {
            return Err(RuleError::new(
                "budget",
                "budget is reserved for a later version and cannot be set yet",
            ));
        }
        if let Some(unknown) = object.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(RuleError::new(
                "rule",
                format!("the rule has a field this version does not know: {unknown}"),
            ));
        }

        let id = required(object, "id")?;
        if !is_rule_id(id) {
            return Err(RuleError::new(
                "id",
                "id must be lowercase letters, digits and hyphens, start with a letter or \
                 digit, and be at most 64 characters",
            ));
        }

        let secret = required(object, "secret")?;
        let name = secret
            .strip_prefix(SECRET_PREFIX)
            .filter(|name| is_secret_name(name))
            .ok_or_else(|| {
                RuleError::new(
                    "secret",
                    "secret must be urn:secret: followed by a name of letters, digits, dots, \
                     underscores and hyphens that does not start with a hyphen",
                )
            })?;

        let placement = parse_placement(
            object
                .get("placement")
                .ok_or_else(|| RuleError::new("placement", "the rule has no placement"))?,
        )?;

        let host = required(object, "host")?;
        if host.contains('*') {
            return Err(RuleError::new(
                "host",
                "host must be one exact host; a secret is never sent to a glob",
            ));
        }
        let host = crate::canonical_host(host)
            .ok_or_else(|| RuleError::new("host", "host is not a host name or an IP address"))?;

        let port = match object.get("port") {
            None => 443,
            Some(value) => value
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| RuleError::new("port", "port must be a number from 1 to 65535"))?,
        };

        let methods = match object.get("methods") {
            Some(Value::Array(items)) if !items.is_empty() => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .and_then(|token| {
                            Method::ALL
                                .into_iter()
                                .find(|m| m.as_str() == token)
                                .map(Method::as_str)
                        })
                        .ok_or_else(|| {
                            RuleError::new(
                                "methods",
                                "each method must be one of GET, HEAD, POST, PUT, PATCH, \
                                 DELETE, PROPFIND or REPORT, in capitals",
                            )
                        })
                })
                .collect::<std::result::Result<BTreeSet<_>, _>>()?,
            _ => {
                return Err(RuleError::new(
                    "methods",
                    "methods must be a list of at least one method",
                ))
            }
        };

        let path = parse_path(required(object, "path")?)?;

        let echo = match string_field(object, "echo")? {
            None | Some("refuse") => Echo::Refuse,
            Some("redact") => Echo::Redact,
            Some(_) => return Err(RuleError::new("echo", "echo must be refuse or redact")),
        };

        let valid_from = string_field(object, "valid_from")?
            .map(|v| parse_time("valid_from", v))
            .transpose()?;
        let valid_until = string_field(object, "valid_until")?
            .map(|v| parse_time("valid_until", v))
            .transpose()?;
        if let (Some(from), Some(until)) = (valid_from, valid_until) {
            if until <= from {
                return Err(RuleError::new(
                    "valid_until",
                    "valid_until must be later than valid_from",
                ));
            }
        }

        let owner = string_field(object, "owner")?;
        if let Some(owner) = owner {
            ikigai_core::principal_scope(owner)
                .map_err(|_| RuleError::new("owner", "owner must be a principal IRI"))?;
        }
        let reason = string_field(object, "reason")?;
        if let Some(reason) = reason {
            no_controls("reason", reason)?;
            if reason.len() > MAX_REASON_LEN {
                return Err(RuleError::new(
                    "reason",
                    format!("reason is longer than {MAX_REASON_LEN} bytes"),
                ));
            }
        }

        Ok(Rule {
            id: id.to_string(),
            secret: name.to_string(),
            placement,
            host,
            port,
            methods,
            path,
            echo,
            valid_from,
            valid_until,
            owner: owner.map(str::to_string),
            reason: reason.map(str::to_string),
        })
    }

    /// The reference this rule declares: `urn:secret:<name>`.
    pub fn secret_iri(&self) -> String {
        format!("{SECRET_PREFIX}{}", self.secret)
    }

    /// The rule's own IRI: `urn:http:egress:rule:id:<id>`.
    pub fn iri(&self) -> String {
        format!("{RULE_ID_PREFIX}{}", self.id)
    }

    /// The rule as a `urn:cap:net` rule (`host:port/path`), judged by the net ACL's own
    /// matcher.
    fn net_rule(&self) -> String {
        format!("{}:{}{}", self.host, self.port, self.path)
    }

    fn to_object(&self) -> Map<String, Value> {
        let mut object = Map::new();
        object.insert("id".into(), json!(self.id));
        object.insert("secret".into(), json!(self.secret_iri()));
        object.insert("placement".into(), self.placement.to_json());
        object.insert("host".into(), json!(self.host));
        object.insert("port".into(), json!(self.port));
        object.insert("methods".into(), json!(self.methods_in_order()));
        object.insert("path".into(), json!(self.path));
        object.insert(
            "echo".into(),
            json!(match self.echo {
                Echo::Refuse => "refuse",
                Echo::Redact => "redact",
            }),
        );
        if let Some(from) = self.valid_from {
            object.insert("valid_from".into(), json!(format_time(from)));
        }
        if let Some(until) = self.valid_until {
            object.insert("valid_until".into(), json!(format_time(until)));
        }
        if let Some(owner) = &self.owner {
            object.insert("owner".into(), json!(owner));
        }
        if let Some(reason) = &self.reason {
            object.insert("reason".into(), json!(reason));
        }
        object
    }

    /// The methods in [`Method::ALL`] order.
    fn methods_in_order(&self) -> Vec<&'static str> {
        Method::ALL
            .into_iter()
            .map(Method::as_str)
            .filter(|m| self.methods.contains(m))
            .collect()
    }

    /// The rule as the JSON text a caller writes (no record fields), with every field
    /// stated: `port` and `echo` even when they were defaults. Parsing it gives the same
    /// rule back.
    pub fn to_json(&self) -> String {
        Value::Object(self.to_object()).to_string()
    }

    /// A canonical encoding for the proposal digest: a JSON array in a fixed order, so
    /// it does not depend on how serde_json orders an object's keys.
    fn canonical(&self) -> Value {
        json!([
            self.id,
            self.secret,
            self.placement.to_json(),
            self.host,
            self.port,
            self.methods_in_order(),
            self.path,
            matches!(self.echo, Echo::Redact),
            self.valid_from.map(Time::as_millis),
            self.valid_until.map(Time::as_millis),
            self.owner,
            self.reason,
        ])
    }
}

// ---------------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------------

/// One request the door is asked to place a secret in, as [`covers`] judges it. Build
/// one with [`Use::new`]; its fields are public to read and to change.
///
/// There is no scheme here: [`covers`] does not judge it. The caller must refuse any
/// request whose scheme is not `https` before it asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Use<'a> {
    /// The secret's name, without `urn:secret:`.
    pub secret: &'a str,
    /// Where the request put the reference.
    pub position: Position<'a>,
    /// The request's method.
    pub method: Method,
    /// The target host, in any spelling the URL parser accepts.
    pub host: &'a str,
    /// The target port.
    pub port: u16,
    /// The target path, as the URL carries it.
    pub path: &'a str,
    /// Now, on the kernel clock. `None` when the kernel has no clock: then a rule with
    /// a validity window covers nothing.
    pub now: Option<Time>,
}

impl<'a> Use<'a> {
    /// A use of the secret `secret` (its name, without `urn:secret:`), put in
    /// `position`, by a `method` request to `host`, `port` and `path`, at `now` on the
    /// kernel clock (`None` when there is no clock). The scheme is not an argument:
    /// the caller refuses anything but `https` itself.
    pub fn new(
        secret: &'a str,
        position: Position<'a>,
        method: Method,
        host: &'a str,
        port: u16,
        path: &'a str,
        now: Option<Time>,
    ) -> Self {
        Use {
            secret,
            position,
            method,
            host,
            port,
            path,
            now,
        }
    }
}

/// Why a rule does not cover a request. `Display` is one sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Uncovered {
    /// The rule is for another secret.
    Secret,
    /// The reference is in another position than the rule's placement.
    Position,
    /// The rule does not list the method.
    Method,
    /// The rule is for another host.
    Host,
    /// The rule is for another port.
    Port,
    /// The path is outside the rule's prefix.
    Path,
    /// The rule's window has not opened yet.
    NotYetValid,
    /// The rule's window has closed.
    Expired,
    /// The rule has a window and there is no clock to read it on.
    NoClock,
}

impl fmt::Display for Uncovered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Uncovered::Secret => "the rule is for another secret",
            Uncovered::Position => "the rule places the secret in another part of the request",
            Uncovered::Method => "the rule does not allow this method",
            Uncovered::Host => "the rule is for another host",
            Uncovered::Port => "the rule is for another port",
            Uncovered::Path => "the path is outside the rule's path prefix",
            Uncovered::NotYetValid => "the rule is not valid yet",
            Uncovered::Expired => "the rule is no longer valid",
            Uncovered::NoClock => {
                "the rule has a validity window and the kernel has no clock to check it"
            }
        })
    }
}

/// Whether `rule` covers `request`, and the first reason it does not.
///
/// The host, port and path are judged by the net ACL's own rule matcher (the code
/// behind [`net_allows_port`](crate::net_allows_port)), with the rule read as the net
/// rule `host:port/path`: hosts compared in canonical form, paths by whole segments and
/// on both of the ACL's readings. The window is `valid_from <= now < valid_until`.
///
/// The scheme is not judged, as the net ACL does not judge it: a rule is for `https`
/// only, and the caller must refuse any request whose scheme is not `https` before it
/// asks. A `Use` carries no scheme, so a request to `http://api.github.com/` is covered
/// exactly as one to `https://api.github.com/` is.
pub fn covers(rule: &Rule, request: &Use<'_>) -> std::result::Result<(), Uncovered> {
    if rule.secret != request.secret {
        return Err(Uncovered::Secret);
    }
    let position_matches = match (rule.placement.position(), request.position) {
        (Position::Authorization, Position::Authorization) => true,
        (Position::Header(a), Position::Header(b)) => a.eq_ignore_ascii_case(b),
        (Position::Query(a), Position::Query(b)) => a == b,
        _ => false,
    };
    if !position_matches {
        return Err(Uncovered::Position);
    }
    if !rule.methods.contains(request.method.as_str()) {
        return Err(Uncovered::Method);
    }
    if !crate::net_rule_covers(&rule.host, request.host, None, "/") {
        return Err(Uncovered::Host);
    }
    if rule.port != request.port {
        return Err(Uncovered::Port);
    }
    if !crate::net_rule_covers(
        &rule.net_rule(),
        request.host,
        Some(request.port),
        request.path,
    ) {
        return Err(Uncovered::Path);
    }
    if rule.valid_from.is_some() || rule.valid_until.is_some() {
        let now = request.now.ok_or(Uncovered::NoClock)?;
        if rule.valid_from.is_some_and(|from| now < from) {
            return Err(Uncovered::NotYetValid);
        }
        if rule.valid_until.is_some_and(|until| now >= until) {
            return Err(Uncovered::Expired);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------
// Widening
// ---------------------------------------------------------------------------------

/// One way a write lets a secret go where it could not before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Widening {
    /// There was no rule: creating one widens.
    Created,
    /// Another secret.
    Secret,
    /// Another placement.
    Placement,
    /// Another host.
    Host,
    /// Another port.
    Port,
    /// A method the old rule did not list.
    Method(&'static str),
    /// A path the old prefix did not cover (a shorter or a different prefix).
    Path,
    /// An earlier start, or no start where there was one.
    EarlierStart,
    /// A later end, or no end where there was one.
    LaterEnd,
    /// `echo` moved from `refuse` to `redact`.
    Echo,
}

impl fmt::Display for Widening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Widening::Created => f.write_str("it creates a rule"),
            Widening::Secret => f.write_str("it names another secret"),
            Widening::Placement => f.write_str("it places the secret in another way"),
            Widening::Host => f.write_str("it names another host"),
            Widening::Port => f.write_str("it names another port"),
            Widening::Method(m) => write!(f, "it adds the method {m}"),
            Widening::Path => f.write_str("it covers paths the old prefix did not"),
            Widening::EarlierStart => f.write_str("it starts earlier"),
            Widening::LaterEnd => f.write_str("it ends later"),
            Widening::Echo => f.write_str("it moves echo from refuse to redact"),
        }
    }
}

/// Every way replacing `old` with `new` widens, in field order; empty when the write
/// narrows or changes nothing that matters (`owner`, `reason`). Creating a rule
/// (`old` is `None`) is [`Widening::Created`]. The path is judged by the net ACL's
/// matcher: the write widens unless the old rule's prefix covers the new one.
pub fn widening(old: Option<&Rule>, new: &Rule) -> Vec<Widening> {
    let Some(old) = old else {
        return vec![Widening::Created];
    };
    let mut found = Vec::new();
    if old.secret != new.secret {
        found.push(Widening::Secret);
    }
    if old.placement != new.placement {
        found.push(Widening::Placement);
    }
    let same_host = crate::net_rule_covers(&old.host, &new.host, None, "/");
    if !same_host {
        found.push(Widening::Host);
    }
    if old.port != new.port {
        found.push(Widening::Port);
    }
    found.extend(
        new.methods_in_order()
            .into_iter()
            .filter(|m| !old.methods.contains(m))
            .map(Widening::Method),
    );
    if !crate::net_rule_covers(&old.net_rule(), &old.host, Some(old.port), &new.path) {
        found.push(Widening::Path);
    }
    match (old.valid_from, new.valid_from) {
        (Some(_), None) => found.push(Widening::EarlierStart),
        (Some(o), Some(n)) if n < o => found.push(Widening::EarlierStart),
        _ => {}
    }
    match (old.valid_until, new.valid_until) {
        (Some(_), None) => found.push(Widening::LaterEnd),
        (Some(o), Some(n)) if n > o => found.push(Widening::LaterEnd),
        _ => {}
    }
    if old.echo == Echo::Refuse && new.echo == Echo::Redact {
        found.push(Widening::Echo);
    }
    found
}

// ---------------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------------

/// How a stored rule's last WIDENING write was approved. Every later write to the rule
/// only kept or narrowed what that approval let through, so it carries the approval
/// forward unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Approval {
    /// A widening write another principal approved by the proposal's digest.
    SecondPerson {
        /// The approving request's principal.
        approver: String,
    },
    /// A widening write that took effect at once under [`Review::SingleOperator`]:
    /// no second person approved it.
    SingleOperator,
}

impl Approval {
    fn token(&self) -> &'static str {
        match self {
            Approval::SecondPerson { .. } => "second-person",
            Approval::SingleOperator => "single-operator",
        }
    }

    /// The approving principal, or `None` when no second person approved.
    pub fn approver(&self) -> Option<&str> {
        match self {
            Approval::SecondPerson { approver } => Some(approver),
            Approval::SingleOperator => None,
        }
    }
}

/// A rule as the store holds it: the caller's rule plus what the store records.
///
/// `writer` and `approval` are only as true as the store that keeps them: this crate
/// sets them from the requests' capabilities, and a store that loses, mixes up or lets
/// anyone edit them makes them say something else.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredRule {
    /// The rule as written.
    pub rule: Rule,
    /// Goes up by one on every write, and never repeats for an id, even after a delete.
    pub version: u64,
    /// The principal whose request wrote this version: the proposer of an approved
    /// proposal, or the writer of a write that took effect at once.
    pub writer: String,
    /// How the rule's last widening write was approved. A write that does not widen
    /// keeps the stored rule's approval: it only kept or narrowed what that approval
    /// let through.
    pub approval: Approval,
}

impl StoredRule {
    /// A stored rule, as a [`RuleStore::put`] builds the one it answers.
    pub fn new(rule: Rule, version: u64, writer: impl Into<String>, approval: Approval) -> Self {
        StoredRule {
            rule,
            version,
            writer: writer.into(),
            approval,
        }
    }

    /// The stored rule as JSON text, record fields included: the text a store keeps,
    /// and the same JSON a rule read answers. [`StoredRule::from_json`] reads it back.
    pub fn to_json(&self) -> String {
        self.to_json_value().to_string()
    }

    /// Read back what [`StoredRule::to_json`] wrote, checking the rule again exactly as
    /// [`Rule::from_json`] checks a caller's text, and the record fields too: `version`
    /// a whole number of at least 1, `writer` a principal IRI, `approval` one of
    /// `second-person` (with an `approver` that is a principal IRI) or `single-operator`
    /// (with `approver` null or absent). A store reads its rules back through this, so a
    /// rule changed at rest is refused rather than trusted.
    pub fn from_json(text: &[u8]) -> std::result::Result<StoredRule, RuleError> {
        // The record fields add at most a few hundred bytes to a rule's text.
        let mut object = json_object(text, MAX_RULE_BYTES + 2 * 1024)?;
        let version = object
            .remove("version")
            .and_then(|v| v.as_u64())
            .filter(|v| *v >= 1)
            .ok_or_else(|| {
                RuleError::new(
                    "version",
                    "a stored rule's version must be a whole number from 1",
                )
            })?;
        let principal_field = |value: Option<Value>, field: &'static str| match value {
            Some(Value::String(p)) if ikigai_core::principal_scope(&p).is_ok() => Ok(p),
            _ => Err(RuleError::new(
                field,
                format!("a stored rule's {field} must be a principal IRI"),
            )),
        };
        let writer = principal_field(object.remove("writer"), "writer")?;
        let approver = object.remove("approver").filter(|v| !v.is_null());
        let approval = match object.remove("approval").as_ref().and_then(Value::as_str) {
            Some("second-person") => Approval::SecondPerson {
                approver: principal_field(approver, "approver")?,
            },
            Some("single-operator") if approver.is_none() => Approval::SingleOperator,
            Some("single-operator") => {
                return Err(RuleError::new(
                    "approver",
                    "a stored rule approved by a single operator has no approver",
                ))
            }
            _ => {
                return Err(RuleError::new(
                    "approval",
                    "a stored rule's approval must be second-person or single-operator",
                ))
            }
        };
        Ok(StoredRule {
            rule: Rule::from_object(&object)?,
            version,
            writer,
            approval,
        })
    }

    /// The JSON a rule read answers: the rule's fields, then `version`, `writer`,
    /// `approval` and `approver` (the approving principal, or `null` when no second
    /// person approved).
    pub fn to_json_value(&self) -> Value {
        let mut object = self.rule.to_object();
        object.insert("version".into(), json!(self.version));
        object.insert("writer".into(), json!(self.writer));
        object.insert("approval".into(), json!(self.approval.token()));
        object.insert("approver".into(), json!(self.approval.approver()));
        Value::Object(object)
    }
}

/// A widening write kept until another principal approves it. Its [`digest`] covers
/// every field, so a changed proposal is another proposal.
///
/// [`digest`]: Proposal::digest
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    rule: Rule,
    base: Option<u64>,
    proposer: String,
    digest: ContentId,
}

impl Proposal {
    /// A proposal by `proposer` to write `rule` over the stored version `base` (`None`:
    /// create).
    pub fn new(rule: Rule, base: Option<u64>, proposer: impl Into<String>) -> Self {
        let proposer = proposer.into();
        let canonical = json!([
            "ikigai-http egress proposal 1",
            rule.canonical(),
            base,
            proposer,
        ]);
        let digest = ContentId::of(canonical.to_string().as_bytes());
        Proposal {
            rule,
            base,
            proposer,
            digest,
        }
    }

    /// The proposed rule.
    pub fn rule(&self) -> &Rule {
        &self.rule
    }
    /// The version it replaces, or `None` for a create.
    pub fn base(&self) -> Option<u64> {
        self.base
    }
    /// The principal who proposed it.
    pub fn proposer(&self) -> &str {
        &self.proposer
    }
    /// The BLAKE3 content address of the proposal (ikigai-core's `ContentId`, `b3:<hex>`).
    pub fn digest(&self) -> ContentId {
        self.digest
    }

    /// The JSON a proposal read answers. `current` is the rule stored under the
    /// proposal's id now: `widens` is judged against it, and `stale` says whether it is
    /// still the version the proposal was made over (a stale proposal is a `Conflict`
    /// when approved).
    fn to_json_value(&self, current: Option<&StoredRule>) -> Value {
        let digest = self.digest.to_string();
        let stale = current.map(|c| c.version) != self.base;
        let widens: Vec<String> = widening(current.map(|c| &c.rule), &self.rule)
            .iter()
            .map(ToString::to_string)
            .collect();
        json!({
            "digest": digest,
            "proposal": format!("{PROPOSAL_DIGEST_PREFIX}{digest}"),
            "approve": format!("{APPROVAL_DIGEST_PREFIX}{digest}"),
            "proposer": self.proposer,
            "base_version": self.base,
            "stale": stale,
            "widens": widens,
            "rule": Value::Object(self.rule.to_object()),
        })
    }
}

fn proposal_json(store: &dyn RuleStore, proposal: &Proposal) -> Result<Value> {
    let current = store.get(&proposal.rule().id)?;
    Ok(proposal.to_json_value(current.as_ref()))
}

/// Where the rules are kept: the seam a host fills in. [`MemoryRuleStore`] is the one
/// this crate provides, for tests and for hosts that keep rules in memory; nothing here
/// writes a file.
///
/// A store that keeps its rules as text writes [`StoredRule::to_json`] and reads back
/// through [`StoredRule::from_json`], which checks the rule again. A proposal is kept as
/// its rule's [`Rule::to_json`], its base version and its proposer, and rebuilt with
/// [`Proposal::new`], which computes the same digest.
///
/// What a store must guarantee:
///
/// - [`put`](RuleStore::put) is the one write, a compare-and-set on the version, so two
///   writers that read the same version end with one winner and one `Conflict`. It must
///   be atomic across EVERY process that shares the store, not only within one: the
///   check of the stored version and the write are one step.
/// - Versions never repeat for an id. [`remove`](RuleStore::remove) drops the rule and
///   KEEPS the highest version the id has had, so the next `put` for the id writes one
///   more than that. A replace aimed at a deleted rule then cannot land on its
///   successor, and a proposal made over the deleted version stays stale.
/// - An approval runs `put`, cuts the cached reads, then [`withdraw`](RuleStore::withdraw)s
///   the proposal. A crash (or a failed `withdraw`) after `put` leaves the applied rule
///   and the proposal still pending. That is harmless: the proposal's base version is no
///   longer the stored one, so approving it again is a `Conflict`. A leftover proposal
///   to CREATE a rule becomes approvable again only if that rule is deleted, and then
///   approving it needs another principal's approval, as every pending proposal does.
/// - Nothing limits how many proposals are pending, and nothing removes one except
///   applying it: a proposal stays until it is approved, however stale.
/// - `writer`, `approval` and `approver` are only as true as the store. This crate sets
///   them from the requests' capabilities; a store that loses them, mixes them up or
///   lets anyone edit them at rest makes them say something else, and nothing here can
///   tell.
pub trait RuleStore: Send + Sync {
    /// The rule with this id.
    fn get(&self, id: &str) -> Result<Option<StoredRule>>;
    /// Every rule, in id order.
    fn all(&self) -> Result<Vec<StoredRule>>;
    /// Write `rule` if and only if the stored version is `expected` (`None`: no rule
    /// with this id is stored). Answers the stored rule with its new version, which is
    /// one more than the highest this id has ever had, or `None` when the stored version
    /// was not `expected` (nothing is written).
    fn put(
        &self,
        rule: Rule,
        expected: Option<u64>,
        writer: &str,
        approval: Approval,
    ) -> Result<Option<StoredRule>>;
    /// Remove the rule with this id, answering it, or `None` when there was none. The
    /// store keeps the highest version the id has had, so versions never repeat.
    fn remove(&self, id: &str) -> Result<Option<StoredRule>>;
    /// Keep a proposal. Keeping one with the same digest again changes nothing.
    fn propose(&self, proposal: Proposal) -> Result<()>;
    /// The pending proposal with this digest.
    fn proposal(&self, digest: &ContentId) -> Result<Option<Proposal>>;
    /// Every pending proposal, in digest order.
    fn proposals(&self) -> Result<Vec<Proposal>>;
    /// Drop a proposal (after it is applied). If it fails, the approval still stands:
    /// the leftover proposal is stale, and approving it again is a `Conflict`.
    fn withdraw(&self, digest: &ContentId) -> Result<()>;
}

/// An in-memory [`RuleStore`]: a map behind one mutex.
#[derive(Default)]
pub struct MemoryRuleStore {
    inner: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    rules: BTreeMap<String, StoredRule>,
    /// The highest version each id has had, kept across deletes.
    last_version: BTreeMap<String, u64>,
    proposals: BTreeMap<ContentId, Proposal>,
}

impl MemoryRuleStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> Result<std::sync::MutexGuard<'_, MemoryState>> {
        self.inner
            .lock()
            .map_err(|_| Error::Endpoint("the egress rule store is unusable".into()))
    }
}

impl RuleStore for MemoryRuleStore {
    fn get(&self, id: &str) -> Result<Option<StoredRule>> {
        Ok(self.state()?.rules.get(id).cloned())
    }

    fn all(&self) -> Result<Vec<StoredRule>> {
        Ok(self.state()?.rules.values().cloned().collect())
    }

    fn put(
        &self,
        rule: Rule,
        expected: Option<u64>,
        writer: &str,
        approval: Approval,
    ) -> Result<Option<StoredRule>> {
        let mut state = self.state()?;
        let current = state.rules.get(&rule.id).map(|r| r.version);
        if current != expected {
            return Ok(None);
        }
        let version = state.last_version.get(&rule.id).copied().unwrap_or(0) + 1;
        let stored = StoredRule::new(rule, version, writer, approval);
        state.last_version.insert(stored.rule.id.clone(), version);
        state.rules.insert(stored.rule.id.clone(), stored.clone());
        Ok(Some(stored))
    }

    fn remove(&self, id: &str) -> Result<Option<StoredRule>> {
        Ok(self.state()?.rules.remove(id))
    }

    fn propose(&self, proposal: Proposal) -> Result<()> {
        self.state()?.proposals.insert(proposal.digest, proposal);
        Ok(())
    }

    fn proposal(&self, digest: &ContentId) -> Result<Option<Proposal>> {
        Ok(self.state()?.proposals.get(digest).cloned())
    }

    fn proposals(&self) -> Result<Vec<Proposal>> {
        Ok(self.state()?.proposals.values().cloned().collect())
    }

    fn withdraw(&self, digest: &ContentId) -> Result<()> {
        self.state()?.proposals.remove(digest);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------
// The endpoints
// ---------------------------------------------------------------------------------

/// Whether a widening rule write needs a second person: the host's switch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Review {
    /// A widening write is kept as a proposal until another principal approves it.
    /// The default.
    #[default]
    SecondPerson,
    /// For a host with one operator: a widening write takes effect at once, and the
    /// stored rule says no second person approved it.
    SingleOperator,
}

/// The egress rule endpoints over `store`, under `review`: the rule atom, its three
/// listings, the pending proposals and the approval. Mount it beside [`crate::space`];
/// the IRIs do not overlap.
///
/// ```
/// use std::sync::Arc;
/// use ikigai_core::{Capability, Iri, Kernel, Request, Verb, ArgRef};
/// use ikigai_http::egress::{rule_space, MemoryRuleStore, Review};
///
/// let kernel = Kernel::new(Arc::new(rule_space(Arc::new(MemoryRuleStore::new()), Review::default())));
/// let alice = Capability::scoped([
///     "urn:cap:egress:rule:write",
///     "urn:cap:egress:rule:read",
///     "urn:cap:kernel:cut",
/// ])
/// .with_principal("urn:example:alice")
/// .unwrap();
/// let text = br#"{"id":"maps","secret":"urn:secret:maps-key","placement":{"query":"key"},
///     "host":"maps.example.com","methods":["GET"],"path":"/v1"}"#;
/// let create = Request::new(Verb::Sink, Iri::parse("urn:http:egress:rule:id:maps").unwrap())
///     .with_arg("content", ArgRef::Inline(text.to_vec()));
/// let answer = futures::executor::block_on(kernel.issue(create, &alice)).unwrap();
/// // Creating widens, so it is a proposal: nothing is written until someone else approves.
/// assert_eq!(answer.repr_type.params.get("egress-outcome").map(String::as_str), Some("proposed"));
/// let read = Request::new(Verb::Source, Iri::parse("urn:http:egress:rule:id:maps").unwrap());
/// assert!(futures::executor::block_on(kernel.issue(read, &alice)).is_err());
/// ```
pub fn rule_space(store: Arc<dyn RuleStore>, review: Review) -> EndpointSpace {
    let rules = Arc::new(Rules { store, review });
    let template = |t: &str| UriTemplate::parse(t).expect("valid template");
    EndpointSpace::new()
        .bind(Exact::new(RULE_IRI), RuleListEndpoint(rules.clone()))
        .bind(
            Exact::new(PROPOSAL_IRI),
            ProposalListEndpoint(rules.clone()),
        )
        .bind(
            template("urn:http:egress:rule:id:{id}"),
            RuleEndpoint(rules.clone()),
        )
        .bind(
            template("urn:http:egress:rule:secret:{name}"),
            RuleBySecretEndpoint(rules.clone()),
        )
        .bind(
            template("urn:http:egress:rule:host:{host}"),
            RuleByHostEndpoint(rules.clone()),
        )
        .bind(
            template("urn:http:egress:proposal:digest:{digest}"),
            ProposalEndpoint(rules.clone()),
        )
        .bind(
            template("urn:http:egress:approval:digest:{digest}"),
            ApprovalEndpoint(rules),
        )
}

struct Rules {
    store: Arc<dyn RuleStore>,
    review: Review,
}

fn binding<'a>(inv: &'a Invocation<'_>, name: &str) -> Result<&'a str> {
    inv.bindings
        .get(name)
        .ok_or_else(|| Error::MissingArgument(name.to_string()))
}

fn verb_word(verb: Verb) -> String {
    format!("{verb:?}").to_lowercase()
}

fn json_answer(value: &Value) -> Representation {
    Representation::new(ReprType::new(JSON), value.to_string().into_bytes())
}

fn deny(detail: String) -> Error {
    Error::Denied(detail.into())
}

/// The scope gate behind a declared one: the kernel already checked it before
/// dispatch, and a request issued around the kernel is checked here too.
fn require(inv: &Invocation<'_>, scope: &str, what: &str) -> Result<()> {
    if inv.capability.allows(scope) {
        Ok(())
    } else {
        Err(deny(format!("{what} requires the capability {scope}")))
    }
}

/// The caller's principal, or a denial saying why one is needed.
fn principal<'a>(inv: &'a Invocation<'_>, what: &str) -> Result<&'a str> {
    inv.capability.principal().ok_or_else(|| {
        deny(format!(
            "{what} needs a capability that names one principal, and this one names none"
        ))
    })
}

/// The golden thread every listing depends on. A listing's thread is not its own
/// name: a listing takes no writes, so only a thread a rule write cuts can invalidate
/// it.
const SET_THREAD: &str = "urn:http:egress:rule-set";

fn secret_thread(name: &str) -> String {
    format!("{SET_THREAD}:secret:{name}")
}

fn host_thread(host: &str) -> String {
    format!("{SET_THREAD}:host:{host}")
}

/// The threads a write to `rule` cuts: the atom's own and the three listings' it
/// appears in.
fn rule_threads(rule: &Rule) -> [String; 4] {
    [
        rule.iri(),
        secret_thread(&rule.secret),
        host_thread(&rule.host),
        SET_THREAD.to_string(),
    ]
}

/// Cut every listing and the atom a write touched, before and after.
async fn cut(inv: &Invocation<'_>, rules: &[&Rule]) -> Result<()> {
    let threads: BTreeSet<String> = rules.iter().flat_map(|r| rule_threads(r)).collect();
    for thread in threads {
        let request = Request::new(
            Verb::Sink,
            Iri::parse("urn:kernel:cut").expect("urn:kernel:cut is a valid IRI"),
        )
        .with_arg("thread", ArgRef::Inline(thread.into_bytes()));
        inv.issue(request).await?;
    }
    Ok(())
}

fn applied(stored: &StoredRule) -> Representation {
    let repr = json_answer(&stored.to_json_value());
    let repr_type = repr
        .repr_type
        .clone()
        .with_param("egress-outcome", "applied");
    Representation::new(repr_type, repr.bytes)
}

fn stale_version(id: &str, expected: Option<u64>, found: Option<u64>) -> Error {
    Error::Conflict(match (expected, found) {
        (None, Some(v)) => format!(
            "the egress rule {id} already exists at version {v}; to replace it, send \
             version={v}"
        ),
        (Some(e), None) => {
            format!("there is no egress rule {id} at version {e} to replace; it does not exist")
        }
        (Some(e), Some(v)) => format!(
            "the egress rule {id} is at version {v}, not version {e}; read it again and \
             write over version {v}"
        ),
        (None, None) => format!("the egress rule {id} changed while it was being written"),
    })
}

fn parse_version(inv: &Invocation<'_>) -> Result<Option<u64>> {
    inv.optional_str("version")?
        .map(|v| {
            v.parse::<u64>().map_err(|_| Error::InvalidArgument {
                name: "version".to_string(),
                detail: "version must be a whole number".to_string(),
            })
        })
        .transpose()
}

fn parse_digest(inv: &Invocation<'_>) -> Result<ContentId> {
    let digest = binding(inv, "digest")?;
    ContentId::parse(digest).map_err(|_| Error::InvalidArgument {
        name: "digest".to_string(),
        detail: "the digest must be b3: followed by 64 hexadecimal digits".to_string(),
    })
}

fn id_binding<'a>(inv: &'a Invocation<'_>) -> Result<&'a str> {
    let id = binding(inv, "id")?;
    if !is_rule_id(id) {
        return Err(Error::InvalidArgument {
            name: "id".to_string(),
            detail: "a rule id is lowercase letters, digits and hyphens, starting with a \
                     letter or digit, at most 64 characters"
                .to_string(),
        });
    }
    Ok(id)
}

/// `urn:http:egress:rule:id:{id}`.
struct RuleEndpoint(Arc<Rules>);

impl RuleEndpoint {
    async fn sink(&self, inv: &Invocation<'_>, id: &str) -> Result<Representation> {
        require(inv, WRITE_SCOPE, "writing an egress rule")?;
        let writer = principal(inv, "writing an egress rule")?.to_string();
        let expected = parse_version(inv)?;
        let rule = Rule::from_json(inv.inline_arg("content")?)?;
        if rule.id != id {
            return Err(Error::InvalidArgument {
                name: "content".to_string(),
                detail: format!(
                    "the rule text names the id {}, and it is being written to {id}",
                    rule.id
                ),
            });
        }
        let current = self.0.store.get(id)?;
        let found = current.as_ref().map(|r| r.version);
        if found != expected {
            return Err(stale_version(id, expected, found));
        }
        let old = current.as_ref().map(|r| &r.rule);
        let widens = widening(old, &rule);
        let approval = if let (true, Some(current)) = (widens.is_empty(), &current) {
            // The write only keeps or narrows what the last widening let through, so it
            // keeps that widening's approval: resending the same text, or editing the
            // reason, never erases who approved the rule.
            current.approval.clone()
        } else if self.0.review == Review::SingleOperator {
            Approval::SingleOperator
        } else {
            let proposal = Proposal::new(rule, expected, writer);
            let mut answer = proposal.to_json_value(current.as_ref());
            answer["outcome"] = json!("proposed");
            self.0.store.propose(proposal)?;
            let repr = json_answer(&answer);
            let repr_type = repr
                .repr_type
                .clone()
                .with_param("egress-outcome", "proposed");
            return Ok(Representation::new(repr_type, repr.bytes));
        };
        let stored = self
            .0
            .store
            .put(rule, expected, &writer, approval)?
            .ok_or_else(|| {
                let now = self.0.store.get(id).ok().flatten().map(|r| r.version);
                stale_version(id, expected, now)
            })?;
        let mut touched = vec![&stored.rule];
        if let Some(old) = old {
            touched.push(old);
        }
        cut(inv, &touched).await?;
        Ok(applied(&stored))
    }
}

#[async_trait]
impl Endpoint for RuleEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let id = id_binding(inv)?;
        match inv.request.verb {
            Verb::Source => {
                require(inv, READ_SCOPE, "reading an egress rule")?;
                let stored = self
                    .0
                    .store
                    .get(id)?
                    .ok_or_else(|| Error::NotFound(format!("there is no egress rule {id}")))?;
                Ok(json_answer(&stored.to_json_value())
                    .cacheable()
                    .depends_on(format!("{RULE_ID_PREFIX}{id}")))
            }
            Verb::Sink => self.sink(inv, id).await,
            Verb::Delete => {
                require(inv, WRITE_SCOPE, "deleting an egress rule")?;
                let removed = self.0.store.remove(id)?;
                if let Some(old) = &removed {
                    cut(inv, &[&old.rule]).await?;
                }
                Ok(Representation::new(
                    ReprType::new("text/plain"),
                    if removed.is_some() {
                        format!("deleted the egress rule {id}")
                    } else {
                        format!("there was no egress rule {id}, so nothing changed")
                    },
                ))
            }
            other => Err(Error::Endpoint(format!(
                "an egress rule does not answer {}",
                verb_word(other)
            ))),
        }
    }

    fn name(&self) -> &str {
        "egress-rule"
    }

    fn describe(&self) -> Description {
        let id = || {
            ArgSpec::new("id")
                .class(XSD_STRING)
                .summary("the rule's id: lowercase letters, digits and hyphens")
                .binding()
        };
        Description::new("egress-rule")
            .title("Egress rule")
            .summary(
                "One egress rule: where the secret it names may be sent. Read it, create or \
                 replace it (with the version it replaces), or delete it. A write that widens \
                 is kept as a proposal until another principal approves it.",
            )
            .input(id())
            .output(JSON)
            .output("text/plain")
            .action(
                ActionSpec::new(Verb::Source)
                    .summary("read one rule, with its version, writer and approval")
                    .requires(READ_SCOPE)
                    .input(id())
                    .output(JSON),
            )
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary(
                        "create a rule, or replace one by naming the version it replaces; a \
                         widening write becomes a proposal unless the host runs with one \
                         operator",
                    )
                    .requires(WRITE_SCOPE)
                    .requires(CUT_SCOPE)
                    .requires(PRINCIPAL_SCOPE)
                    .input(id())
                    .input(
                        ArgSpec::new("content").class(XSD_STRING).summary(
                            "the rule as JSON, without version, writer, approver or approval",
                        ),
                    )
                    .input(
                        ArgSpec::new("version")
                            .optional()
                            .class(XSD_NON_NEGATIVE_INTEGER)
                            .summary("the stored version this write replaces; absent to create"),
                    )
                    .output(JSON)
                    .fails(FailureClass::Permanent),
            )
            .action(
                ActionSpec::new(Verb::Delete)
                    .summary("delete a rule; deleting one that does not exist changes nothing")
                    .requires(WRITE_SCOPE)
                    .requires(CUT_SCOPE)
                    .input(id())
                    .output("text/plain"),
            )
    }
}

fn listing(rules: Vec<StoredRule>, thread: String) -> Representation {
    let items: Vec<Value> = rules.iter().map(StoredRule::to_json_value).collect();
    json_answer(&Value::Array(items))
        .cacheable()
        .depends_on(thread)
}

fn listing_description(
    id: &str,
    title: &str,
    summary: &str,
    key: Option<(&str, &str)>,
) -> Description {
    let mut action = ActionSpec::new(Verb::Source)
        .summary(summary)
        .requires(READ_SCOPE)
        .output(JSON);
    let mut description = Description::new(id)
        .title(title)
        .summary(summary)
        .output(JSON);
    if let Some((name, about)) = key {
        let arg = || {
            ArgSpec::new(name)
                .class(XSD_STRING)
                .summary(about)
                .binding()
        };
        action = action.input(arg());
        description = description.input(arg());
    }
    description.action(action)
}

fn only_source(inv: &Invocation<'_>, what: &str) -> Result<()> {
    if inv.request.verb == Verb::Source {
        Ok(())
    } else {
        Err(Error::Endpoint(format!(
            "{what} answers only source, not {}",
            verb_word(inv.request.verb)
        )))
    }
}

/// `urn:http:egress:rule`: every rule.
struct RuleListEndpoint(Arc<Rules>);

#[async_trait]
impl Endpoint for RuleListEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        only_source(inv, "the egress rule listing")?;
        require(inv, READ_SCOPE, "listing egress rules")?;
        Ok(listing(self.0.store.all()?, SET_THREAD.to_string()))
    }
    fn name(&self) -> &str {
        "egress-rule-list"
    }
    fn describe(&self) -> Description {
        listing_description(
            "egress-rule-list",
            "Egress rules",
            "Every egress rule, as a JSON list.",
            None,
        )
    }
}

/// `urn:http:egress:rule:secret:{name}`.
struct RuleBySecretEndpoint(Arc<Rules>);

#[async_trait]
impl Endpoint for RuleBySecretEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        only_source(inv, "the egress rules for a secret")?;
        require(inv, READ_SCOPE, "listing egress rules")?;
        let name = binding(inv, "name")?;
        let name = name.strip_prefix(SECRET_PREFIX).unwrap_or(name);
        if !is_secret_name(name) {
            return Err(Error::InvalidArgument {
                name: "name".to_string(),
                detail: "a secret name is letters, digits, dots, underscores and hyphens, not \
                         starting with a hyphen"
                    .to_string(),
            });
        }
        let rules = self
            .0
            .store
            .all()?
            .into_iter()
            .filter(|r| r.rule.secret == name)
            .collect();
        Ok(listing(rules, secret_thread(name)))
    }
    fn name(&self) -> &str {
        "egress-rule-secret"
    }
    fn describe(&self) -> Description {
        listing_description(
            "egress-rule-secret",
            "Egress rules for one secret",
            "The egress rules that name one secret, as a JSON list.",
            Some(("name", "the secret's name, without urn:secret:")),
        )
    }
}

/// `urn:http:egress:rule:host:{host}`.
struct RuleByHostEndpoint(Arc<Rules>);

#[async_trait]
impl Endpoint for RuleByHostEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        only_source(inv, "the egress rules for a host")?;
        require(inv, READ_SCOPE, "listing egress rules")?;
        let host = binding(inv, "host")?;
        let host = crate::canonical_host(host).ok_or_else(|| Error::InvalidArgument {
            name: "host".to_string(),
            detail: "the host is not a host name or an IP address".to_string(),
        })?;
        let rules = self
            .0
            .store
            .all()?
            .into_iter()
            .filter(|r| r.rule.host == host)
            .collect();
        Ok(listing(rules, host_thread(&host)))
    }
    fn name(&self) -> &str {
        "egress-rule-host"
    }
    fn describe(&self) -> Description {
        listing_description(
            "egress-rule-host",
            "Egress rules for one host",
            "The egress rules for one host, as a JSON list. The host is compared in the net \
             check's canonical form.",
            Some(("host", "the host")),
        )
    }
}

/// `urn:http:egress:proposal`: every pending proposal. Never cached.
struct ProposalListEndpoint(Arc<Rules>);

#[async_trait]
impl Endpoint for ProposalListEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        only_source(inv, "the egress proposal listing")?;
        require(inv, READ_SCOPE, "listing egress proposals")?;
        let store = self.0.store.as_ref();
        let items: Vec<Value> = store
            .proposals()?
            .iter()
            .map(|proposal| proposal_json(store, proposal))
            .collect::<Result<_>>()?;
        Ok(json_answer(&Value::Array(items)))
    }
    fn name(&self) -> &str {
        "egress-proposal-list"
    }
    fn describe(&self) -> Description {
        listing_description(
            "egress-proposal-list",
            "Egress rule proposals",
            "Every widening rule write waiting for a second person, as a JSON list.",
            None,
        )
    }
}

/// `urn:http:egress:proposal:digest:{digest}`: one pending proposal. Never cached.
struct ProposalEndpoint(Arc<Rules>);

#[async_trait]
impl Endpoint for ProposalEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        only_source(inv, "an egress proposal")?;
        require(inv, READ_SCOPE, "reading an egress proposal")?;
        let digest = parse_digest(inv)?;
        let proposal = self.0.store.proposal(&digest)?.ok_or_else(|| {
            Error::NotFound(format!("there is no pending egress proposal {digest}"))
        })?;
        Ok(json_answer(&proposal_json(
            self.0.store.as_ref(),
            &proposal,
        )?))
    }
    fn name(&self) -> &str {
        "egress-proposal"
    }
    fn describe(&self) -> Description {
        listing_description(
            "egress-proposal",
            "Egress rule proposal",
            "One widening rule write waiting for a second person: the rule, who proposed \
             it, the version it replaces and how it widens.",
            Some((
                "digest",
                "the proposal's digest, b3: and 64 hexadecimal digits",
            )),
        )
    }
}

/// `urn:http:egress:approval:digest:{digest}`: approve one proposal.
struct ApprovalEndpoint(Arc<Rules>);

#[async_trait]
impl Endpoint for ApprovalEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Sink {
            return Err(Error::Endpoint(format!(
                "an egress approval answers only sink, not {}",
                verb_word(inv.request.verb)
            )));
        }
        require(inv, APPROVE_SCOPE, "approving an egress proposal")?;
        // The approver is the principal this request's capability carries, and nothing
        // else: no argument of the request is read as a name.
        let approver = principal(inv, "approving an egress proposal")?.to_string();
        let digest = parse_digest(inv)?;
        let proposal = self.0.store.proposal(&digest)?.ok_or_else(|| {
            Error::NotFound(format!("there is no pending egress proposal {digest}"))
        })?;
        if proposal.proposer() == approver {
            return Err(deny(format!(
                "the egress proposal {digest} was proposed by {approver}, and a widening \
                 rule needs a second person: another principal must approve it"
            )));
        }
        let id = proposal.rule().id.clone();
        let old = self.0.store.get(&id)?;
        let found = old.as_ref().map(|r| r.version);
        if found != proposal.base() {
            return Err(stale_version(&id, proposal.base(), found));
        }
        let stored = self
            .0
            .store
            .put(
                proposal.rule().clone(),
                proposal.base(),
                proposal.proposer(),
                Approval::SecondPerson { approver },
            )?
            .ok_or_else(|| {
                let now = self.0.store.get(&id).ok().flatten().map(|r| r.version);
                stale_version(&id, proposal.base(), now)
            })?;
        // Cut as soon as the rule is written, before anything else can fail: a cached
        // read must never outlive the write.
        let mut touched = vec![&stored.rule];
        if let Some(old) = &old {
            touched.push(&old.rule);
        }
        cut(inv, &touched).await?;
        // The rule is applied. If the proposal cannot be dropped, it is left stale (its
        // base version is gone, so approving it again is a Conflict), and the answer is
        // still the applied rule.
        let _ = self.0.store.withdraw(&digest);
        Ok(applied(&stored))
    }
    fn name(&self) -> &str {
        "egress-approval"
    }
    fn describe(&self) -> Description {
        let digest = || {
            ArgSpec::new("digest")
                .class(XSD_STRING)
                .summary("the digest of the proposal approved, b3: and 64 hexadecimal digits")
                .binding()
        };
        let summary = "Approve another principal's pending egress rule proposal by its \
                       digest. The approver is this request's principal; a proposer cannot \
                       approve their own proposal.";
        Description::new("egress-approval")
            .title("Egress rule approval")
            .summary(summary)
            .input(digest())
            .output(JSON)
            .action(
                ActionSpec::new(Verb::Sink)
                    .summary(summary)
                    .requires(APPROVE_SCOPE)
                    .requires(CUT_SCOPE)
                    .requires(PRINCIPAL_SCOPE)
                    .input(digest())
                    .output(JSON),
            )
    }
}
