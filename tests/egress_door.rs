//! The egress door (ledger #3745): the tests of `docs/egress-credentials.md`, "Tests
//! that would prove it", each named for its number (11, rule edits, is
//! `tests/egress_rules.rs`).
//!
//! Every test runs over a recording transport, a counting `SecretSource`, a counting
//! `RuleStore` and a capturing `EgressAudit`. Each test body writes everything a caller
//! can see into a [`Seen`]: answer bytes, type parameters, error text, every `Debug`, every
//! use line and the kernel trace. Each test checks its own; test 3 runs every other body
//! again into one `Seen` and checks that.
//!
//! **Test secrets are generated per run** (from the standard library's randomly keyed
//! hasher), so no value appears in this file or in any output it could print.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use futures::executor::block_on;
use ikigai_conformance::{Check, Fixture, Report, Suite};
use ikigai_core::{
    ArgRef, Capability, Clock, Endpoint, EndpointSpace, Error, Exact, Expiry, Fallback, Invocation,
    Iri, Kernel, ListenSpec, Representation, Request, Result, Space, Time, TraceEvent, Tracer,
    Verb,
};
use ikigai_http::egress::{
    door_iri, door_space, door_space_with, rule_space, Approval, EgressAudit, MemoryRuleStore,
    Outcome, Proposal, Review, Rule, RuleStore, Secret, SecretSource, StoredRule, UseLine,
};
use ikigai_http::{auth, base64, HttpBody, HttpRequest, HttpResponse, HttpTransport, Method};

// ---------------------------------------------------------------------------------
// The doubles
// ---------------------------------------------------------------------------------

fn generated(prefix: &str) -> String {
    let mut text = String::from(prefix);
    for _ in 0..2 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write(prefix.as_bytes());
        text.push_str(&format!("{:016x}", hasher.finish()));
    }
    text
}

type Responder =
    Box<dyn Fn(&HttpRequest) -> std::result::Result<HttpResponse, String> + Send + Sync>;

/// Records every request and answers through a responder.
struct Wire {
    sent: Mutex<Vec<HttpRequest>>,
    respond: Responder,
}

#[async_trait]
impl HttpTransport for Wire {
    async fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, String> {
        let answer = (self.respond)(&request);
        self.sent.lock().unwrap().push(request);
        answer
    }
}

fn ok(body: &[u8], headers: &[(&str, &str)]) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.to_vec().into(),
    }
}

struct Secrets {
    values: HashMap<String, String>,
    fetched: AtomicUsize,
}

impl SecretSource for Secrets {
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        self.fetched.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .values
            .get(name)
            .map(|v| Secret::new(v.as_bytes().to_vec())))
    }
}

/// A `RuleStore` that counts reads, over the in-memory one.
struct CountingStore {
    inner: MemoryRuleStore,
    reads: AtomicUsize,
}

impl RuleStore for CountingStore {
    fn get(&self, id: &str) -> Result<Option<StoredRule>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get(id)
    }
    fn all(&self) -> Result<Vec<StoredRule>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.all()
    }
    fn put(
        &self,
        rule: Rule,
        expected: Option<u64>,
        writer: &str,
        approval: Approval,
    ) -> Result<Option<StoredRule>> {
        self.inner.put(rule, expected, writer, approval)
    }
    fn remove(&self, id: &str) -> Result<Option<StoredRule>> {
        self.inner.remove(id)
    }
    fn propose(&self, proposal: Proposal) -> Result<()> {
        self.inner.propose(proposal)
    }
    fn proposal(&self, digest: &ikigai_core::ContentId) -> Result<Option<Proposal>> {
        self.inner.proposal(digest)
    }
    fn proposals(&self) -> Result<Vec<Proposal>> {
        self.inner.proposals()
    }
    fn withdraw(&self, digest: &ikigai_core::ContentId) -> Result<()> {
        self.inner.withdraw(digest)
    }
}

/// Captures every line; can refuse the reservation or the final line.
#[derive(Default)]
struct Lines {
    lines: Mutex<Vec<UseLine>>,
    closed: AtomicBool,
    refuse_final: AtomicBool,
}

impl EgressAudit for Lines {
    fn write(&self, line: &UseLine) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Unavailable("no log segment is open".into()));
        }
        if line.outcome != Outcome::Sending && self.refuse_final.load(Ordering::SeqCst) {
            return Err(Error::Unavailable("the log is full".into()));
        }
        self.lines.lock().unwrap().push(line.clone());
        Ok(())
    }
}

#[derive(Default)]
struct Traces(Mutex<Vec<TraceEvent>>);
impl Tracer for Traces {
    fn record(&self, event: TraceEvent) {
        self.0.lock().unwrap().push(event);
    }
    fn wants_dependencies(&self) -> bool {
        true
    }
}

struct FixedClock(AtomicU64);
impl Clock for FixedClock {
    fn now(&self) -> Time {
        Time::from_millis(self.0.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------------

const TRIAGE: &str = "urn:agent:triage";

const BEARER_RULE: &str = r#"{"id":"github-api-read","secret":"urn:secret:github-token",
    "placement":{"authorization":"bearer"},"host":"api.example.com",
    "methods":["GET","HEAD"],"path":"/repos/ikigai-rs"}"#;
const BASIC_RULE: &str = r#"{"id":"jira","secret":"urn:secret:jira-password",
    "placement":{"authorization":"basic","user":"triage-bot"},"host":"jira.example.com",
    "methods":["GET","POST"],"path":"/rest"}"#;
const KEY_USER_RULE: &str = r#"{"id":"billing","secret":"urn:secret:billing-key",
    "placement":{"authorization":"basic","user_is_secret":true},"host":"billing.example.com",
    "methods":["GET"],"path":"/v1"}"#;
const HEADER_RULE: &str = r#"{"id":"weather","secret":"urn:secret:weather-key",
    "placement":{"header":"X-Api-Key"},"host":"weather.example.com",
    "methods":["GET"],"path":"/v2"}"#;
const QUERY_RULE: &str = r#"{"id":"maps","secret":"urn:secret:maps-key",
    "placement":{"query":"key"},"host":"maps.example.com","methods":["GET"],"path":"/v1"}"#;
const REDACT_RULE: &str = r#"{"id":"whoami","secret":"urn:secret:whoami-token",
    "placement":{"authorization":"bearer"},"host":"id.example.com","methods":["GET"],
    "path":"/me","echo":"redact"}"#;

const ALL_RULES: [&str; 6] = [
    BEARER_RULE,
    BASIC_RULE,
    KEY_USER_RULE,
    HEADER_RULE,
    QUERY_RULE,
    REDACT_RULE,
];

struct World {
    kernel: Kernel,
    wire: Arc<Wire>,
    secrets: Arc<Secrets>,
    store: Arc<CountingStore>,
    audit: Arc<Lines>,
    traces: Arc<Traces>,
}

struct Setup {
    rules: Vec<&'static str>,
    secrets: Vec<(&'static str, String)>,
    limit: Option<usize>,
    extra: Option<(String, Arc<dyn Endpoint>)>,
}

impl Setup {
    fn new() -> Self {
        Setup {
            rules: ALL_RULES.to_vec(),
            secrets: Vec::new(),
            limit: None,
            extra: None,
        }
    }
    fn secret(mut self, name: &'static str, value: &str) -> Self {
        self.secrets.push((name, value.to_string()));
        self
    }
    fn build(self, respond: Responder) -> World {
        let wire = Arc::new(Wire {
            sent: Mutex::new(Vec::new()),
            respond,
        });
        let store = Arc::new(CountingStore {
            inner: MemoryRuleStore::new(),
            reads: AtomicUsize::new(0),
        });
        for text in &self.rules {
            store
                .put(
                    Rule::from_json(text.as_bytes()).unwrap(),
                    None,
                    "urn:example:alice",
                    Approval::SingleOperator,
                )
                .unwrap()
                .unwrap();
        }
        let secrets = Arc::new(Secrets {
            values: self
                .secrets
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            fetched: AtomicUsize::new(0),
        });
        let audit = Arc::new(Lines::default());
        let mut space = match self.limit {
            Some(limit) => door_space_with(
                wire.clone(),
                store.clone(),
                secrets.clone(),
                audit.clone(),
                limit,
            ),
            None => door_space(wire.clone(), store.clone(), secrets.clone(), audit.clone()),
        };
        if let Some((iri, endpoint)) = self.extra {
            space = space.bind(Exact::new(iri), ArcEndpoint(endpoint));
        }
        let traces = Arc::new(Traces::default());
        let kernel = Kernel::new(Arc::new(space))
            .with_clock(Arc::new(FixedClock(AtomicU64::new(1_800_000_000_000))));
        kernel.set_tracer(traces.clone());
        World {
            kernel,
            wire,
            secrets,
            store,
            audit,
            traces,
        }
    }
}

struct ArcEndpoint(Arc<dyn Endpoint>);
#[async_trait]
impl Endpoint for ArcEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        self.0.invoke(inv).await
    }
    fn name(&self) -> &str {
        self.0.name()
    }
    fn describe(&self) -> ikigai_core::Description {
        self.0.describe()
    }
}

fn caller(scopes: &[&str]) -> Capability {
    Capability::scoped(scopes.iter().map(|s| s.to_string()))
        .with_principal(TRIAGE)
        .unwrap()
}

fn request(method: Method, args: &[(&str, &str)]) -> Request {
    let mut request = Request::new(method.verb(), Iri::parse(door_iri(method)).unwrap());
    for (name, value) in args {
        request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
    }
    request
}

/// Everything a caller (or a log reader) could see, and the values it must never hold.
#[derive(Default)]
struct Seen {
    texts: Vec<String>,
    /// The detail of every error answered, without core's wrapper.
    details: Vec<String>,
    values: Vec<(String, Vec<String>)>,
}

impl Seen {
    fn add(&mut self, text: impl Into<String>) {
        self.texts.push(text.into());
    }

    /// The value and the encodings of it a caller must never see: base64 in both
    /// alphabets with and without padding (of the value, and of Basic credentials under
    /// `user` or with the value as the user id). Every percent, JSON and HTML spelling is
    /// caught by [`Seen::assert_clean`] decoding each text first.
    ///
    /// Each encoded text is also forbidden by the characters of its base64 that depend
    /// on it alone, starting 0, 1 or 2 bytes into a base64 group, so base64 of the value
    /// with other text before or after it is caught too.
    fn forbid(&mut self, value: &str, basic_user: Option<&str>) {
        let mut forms = vec![value.to_string()];
        let mut raw = vec![value.to_string()];
        if let Some(user) = basic_user {
            raw.push(format!("{user}:{value}"));
            raw.push(format!("{value}:"));
        }
        for text in raw {
            let standard = base64::encode(text.as_bytes());
            let mut b64 = vec![standard.trim_end_matches('=').to_string(), standard];
            for lead in 0..3 {
                b64.push(value_only(text.as_bytes(), lead));
            }
            for form in b64 {
                forms.push(form.replace('+', "-").replace('/', "_"));
                forms.push(form);
            }
        }
        self.values.push((value.to_string(), forms));
    }

    /// Issue one door request and record everything it shows.
    fn issue(
        &mut self,
        world: &World,
        request: Request,
        cap: &Capability,
    ) -> Result<Representation> {
        self.add(format!("{request:?}"));
        let answer = block_on(world.kernel.issue(request, cap));
        match &answer {
            Ok(repr) => {
                self.add(String::from_utf8_lossy(&repr.bytes).into_owned());
                self.add(format!("{:?}", repr.repr_type));
                self.add(format!("{repr:?}"));
            }
            Err(error) => {
                self.add(error.to_string());
                self.add(format!("{error:?}"));
                self.details.push(detail(error));
            }
        }
        self.record(world);
        answer
    }

    fn record(&mut self, world: &World) {
        for line in world.audit.lines.lock().unwrap().iter() {
            self.add(line.to_string());
            self.add(format!("{line:?}"));
        }
        for event in world.traces.0.lock().unwrap().iter() {
            self.add(format!("{event:?}"));
        }
        for sent in world.wire.sent.lock().unwrap().iter() {
            self.add(format!("{sent:?}"));
        }
    }

    fn assert_clean(&self) {
        assert!(!self.values.is_empty(), "a test forbids at least one value");
        for text in &self.texts {
            let views = [text.clone(), unescaped(text), unescaped(&unescaped(text))];
            for view in &views {
                for (_, forms) in &self.values {
                    for form in forms {
                        assert!(
                            !view.contains(form.as_str()),
                            "a secret or an encoding of it reached what a caller sees ({} \
                             bytes of text, {} bytes of encoding)",
                            text.len(),
                            form.len()
                        );
                    }
                }
            }
        }
    }

    fn absorb(&mut self, other: Seen) {
        self.texts.extend(other.texts);
        self.details.extend(other.details);
        self.values.extend(other.values);
    }
}

/// The characters of base64 of `lead` bytes followed by `bytes` that depend on `bytes`
/// alone: from `ceil(8 * lead / 6)` to `floor(8 * (lead + n) / 6)`.
fn value_only(bytes: &[u8], lead: usize) -> String {
    let mut text = vec![0u8; lead];
    text.extend_from_slice(bytes);
    let encoded = base64::encode(&text);
    encoded[(8 * lead).div_ceil(6)..8 * (lead + bytes.len()) / 6].to_string()
}

/// The detail an error's own endpoint wrote, without core's wrapper.
fn detail(error: &Error) -> String {
    match error {
        Error::InvalidArgument { detail, .. } => detail.clone(),
        Error::Denied(denial) => denial.message().to_string(),
        Error::Endpoint(t)
        | Error::NotFound(t)
        | Error::Conflict(t)
        | Error::Unavailable(t)
        | Error::Timeout(t) => t.clone(),
        Error::OverBudget { detail } => detail.clone(),
        other => other.to_string(),
    }
}

/// `text` with every percent escape (either case), JSON escape (`\\/`, `\\uXXXX`, surrogate
/// pairs) and HTML character reference (named, decimal, hex) decoded, so a test sees a
/// value however it was spelled.
fn unescaped(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let hex = |s: &[u8]| {
        std::str::from_utf8(s)
            .ok()
            .and_then(|s| u32::from_str_radix(s, 16).ok())
    };
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest[0] == b'%' && rest.len() >= 3 {
            if let Some(b) = hex(&rest[1..3]) {
                out.push(b as u8);
                i += 3;
                continue;
            }
        }
        if rest[0] == b'\\' && rest.len() >= 2 {
            let short = match rest[1] {
                b'/' => Some(b'/'),
                b'"' => Some(b'"'),
                b'\\' => Some(b'\\'),
                b'n' => Some(b'\n'),
                b't' => Some(b'\t'),
                b'r' => Some(b'\r'),
                _ => None,
            };
            if let Some(b) = short {
                out.push(b);
                i += 2;
                continue;
            }
            if rest[1] == b'u' && rest.len() >= 6 {
                if let Some(high) = hex(&rest[2..6]) {
                    let (code, used) = if (0xD800..0xDC00).contains(&high)
                        && rest.len() >= 12
                        && &rest[6..8] == b"\\u"
                    {
                        match hex(&rest[8..12]) {
                            Some(low) => (0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00), 12),
                            None => (high, 6),
                        }
                    } else {
                        (high, 6)
                    };
                    if let Some(c) = char::from_u32(code) {
                        out.extend_from_slice(c.to_string().as_bytes());
                        i += used;
                        continue;
                    }
                }
            }
        }
        if rest[0] == b'&' {
            if let Some(end) = rest.iter().take(12).position(|&b| b == b';') {
                let entity = &rest[1..end];
                let code = match entity {
                    b"amp" => Some('&' as u32),
                    b"lt" => Some('<' as u32),
                    b"gt" => Some('>' as u32),
                    b"quot" => Some('"' as u32),
                    b"apos" => Some('\'' as u32),
                    b"sol" => Some('/' as u32),
                    b"equals" => Some('=' as u32),
                    b"plus" => Some('+' as u32),
                    [b'#', b'x' | b'X', digits @ ..] => hex(digits),
                    [b'#', digits @ ..] => std::str::from_utf8(digits)
                        .ok()
                        .and_then(|d| d.parse().ok()),
                    _ => None,
                };
                if let Some(c) = code.and_then(char::from_u32) {
                    out.extend_from_slice(c.to_string().as_bytes());
                    i += end + 1;
                    continue;
                }
            }
        }
        out.push(rest[0]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sent(world: &World) -> usize {
    world.wire.sent.lock().unwrap().len()
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Vec<&'a str> {
    request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn always_ok() -> Responder {
    Box::new(|_| {
        Ok(ok(
            b"{\"issues\":[]}",
            &[("content-type", "application/json")],
        ))
    })
}

// ---------------------------------------------------------------------------------
// The test bodies, each writing into a `Seen`
// ---------------------------------------------------------------------------------

fn substituted_for_an_allowed_endpoint(seen: &mut Seen) {
    let github = generated("ghp_");
    let jira = generated("jira-");
    let billing = generated("bill_");
    let weather = generated("wx/");
    let maps = generated("maps key+/");
    seen.forbid(&github, None);
    seen.forbid(&jira, Some("triage-bot"));
    seen.forbid(&billing, Some(""));
    seen.forbid(&weather, None);
    seen.forbid(&maps, None);
    let world = Setup::new()
        .secret("github-token", &github)
        .secret("jira-password", &jira)
        .secret("billing-key", &billing)
        .secret("weather-key", &weather)
        .secret("maps-key", &maps)
        .build(always_ok());
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:net:jira.example.com",
        "urn:cap:net:billing.example.com",
        "urn:cap:net:weather.example.com",
        "urn:cap:net:maps.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:use:jira-password",
        "urn:cap:secret:use:billing-key",
        "urn:cap:secret:use:weather-key",
        "urn:cap:secret:use:maps-key",
    ]);

    // Bearer, through auth::bearer.
    let answer = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    (
                        "url",
                        "https://api.example.com/repos/ikigai-rs/ikigai-http/issues",
                    ),
                    ("authorization", "urn:secret:github-token"),
                ],
            ),
            &cap,
        )
        .unwrap();
    assert_eq!(
        answer.bytes, b"{\"issues\":[]}",
        "the answer is the origin's body"
    );
    assert_eq!(answer.repr_type.media_type, "application/json");
    {
        let wire = world.wire.sent.lock().unwrap();
        assert_eq!(
            header(&wire[0], "authorization"),
            [auth::bearer(&github).unwrap().as_str()]
        );
        assert_eq!(header(&wire[0], "accept-encoding"), ["identity"]);
    }

    // Basic with a literal user, and with the secret as the user id.
    seen.issue(
        &world,
        request(
            Method::Get,
            &[
                ("url", "https://jira.example.com/rest/api/2/issue/X-1"),
                ("authorization", "urn:secret:jira-password"),
            ],
        ),
        &cap,
    )
    .unwrap();
    seen.issue(
        &world,
        request(
            Method::Get,
            &[
                ("url", "https://billing.example.com/v1/invoices"),
                ("authorization", "urn:secret:billing-key"),
            ],
        ),
        &cap,
    )
    .unwrap();
    // A header.
    seen.issue(
        &world,
        request(
            Method::Get,
            &[
                ("url", "https://weather.example.com/v2/today"),
                ("headers", "X-Api-Key: urn:secret:weather-key\nX-Trace: 1"),
            ],
        ),
        &cap,
    )
    .unwrap();
    // A query parameter: every other byte of the URL stays as written.
    seen.issue(
        &world,
        request(
            Method::Get,
            &[(
                "url",
                "https://maps.example.com/v1/geocode?q=Paris%20Nord&key=urn:secret:maps-key&x",
            )],
        ),
        &cap,
    )
    .unwrap();

    let wire = world.wire.sent.lock().unwrap();
    assert_eq!(wire.len(), 5);
    assert_eq!(
        header(&wire[1], "authorization"),
        [auth::basic("triage-bot", &jira).unwrap().as_str()]
    );
    assert_eq!(
        header(&wire[2], "authorization"),
        [auth::basic(&billing, "").unwrap().as_str()]
    );
    assert_eq!(header(&wire[3], "x-api-key"), [weather.as_str()]);
    assert_eq!(header(&wire[3], "x-trace"), ["1"]);
    let encoded = percent_encoding::utf8_percent_encode(&maps, percent_encoding::NON_ALPHANUMERIC)
        .to_string();
    assert_eq!(
        wire[4].url,
        format!("https://maps.example.com/v1/geocode?q=Paris%20Nord&key={encoded}&x")
    );
    drop(wire);

    // One reservation and one final line per use, naming the rule and never the value.
    let lines = world.audit.lines.lock().unwrap();
    assert_eq!(lines.len(), 10);
    assert_eq!(
        lines[1].to_string(),
        "log:EgressUse urn:secret:github-token principal=urn:agent:triage \
         rule=urn:http:egress:rule:id:github-api-read method=GET host=api.example.com \
         path=/repos/ikigai-rs/ikigai-http/issues outcome=ok status=200"
    );
    assert_eq!(lines[0].outcome, Outcome::Sending);
}

fn refused_for_another_endpoint(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let world = Setup::new()
        .secret("github-token", &github)
        .build(always_ok());
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:net:other.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:kernel:cut",
    ]);
    for (method, url, says) in [
        (
            Method::Post,
            "https://api.example.com/repos/ikigai-rs/x",
            "the rule does not allow this method",
        ),
        (
            Method::Get,
            "https://other.example.com/repos/ikigai-rs/x",
            "the rule is for another host",
        ),
        (
            Method::Get,
            "https://api.example.com/orgs/ikigai-rs",
            "the path is outside the rule's path prefix",
        ),
    ] {
        let error = seen
            .issue(
                &world,
                request(
                    method,
                    &[("url", url), ("authorization", "urn:secret:github-token")],
                ),
                &cap,
            )
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
        let text = detail(&error);
        assert!(
            text.starts_with("no egress rule lets urn:secret:github-token"),
            "{text}"
        );
        assert!(text.contains(says), "{text}");
    }
    assert_eq!(sent(&world), 0, "nothing reached the wire");
    assert_eq!(
        world.secrets.fetched.load(Ordering::SeqCst),
        0,
        "the rule is checked before the secret is fetched"
    );
}

fn no_use_grant_is_denied(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let args = [
        ("url", "https://api.example.com/repos/ikigai-rs/x"),
        ("authorization", "urn:secret:github-token"),
    ];
    let read_only = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:read:github-token",
    ]);
    let excluded = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:use:-github-token",
    ]);
    let other = caller(&["urn:cap:net:api.example.com", "urn:cap:secret:use:maps-key"]);
    let no_principal = Capability::scoped([
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
    ]);
    for cap in [&read_only, &excluded, &other, &no_principal] {
        let mut answers = Vec::new();
        // The same answer whether or not the rule and the secret exist.
        for (rules, secret) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut setup = Setup::new();
            if !rules {
                setup.rules.clear();
            }
            if secret {
                setup = setup.secret("github-token", &github);
            }
            let world = setup.build(always_ok());
            let error = seen
                .issue(&world, request(Method::Get, &args), cap)
                .map(|_| ())
                .unwrap_err();
            assert!(matches!(error, Error::Denied(_)), "{error}");
            assert_eq!(world.store.reads.load(Ordering::SeqCst), 0);
            assert_eq!(world.secrets.fetched.load(Ordering::SeqCst), 0);
            assert_eq!(sent(&world), 0);
            assert!(
                world.audit.lines.lock().unwrap().is_empty(),
                "a refusal at the gate writes no use line"
            );
            answers.push(error.to_string());
        }
        assert!(
            answers.windows(2).all(|w| w[0] == w[1]),
            "the answer does not depend on what exists: {answers:?}"
        );
    }
}

fn never_cached(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    /// Sources the door twice.
    struct Twice;
    #[async_trait]
    impl Endpoint for Twice {
        async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
            for _ in 0..2 {
                inv.issue(request(
                    Method::Get,
                    &[
                        ("url", "https://api.example.com/repos/ikigai-rs/x"),
                        ("authorization", "urn:secret:github-token"),
                    ],
                ))
                .await?;
            }
            Ok(Representation::new(
                ikigai_core::ReprType::new("text/plain"),
                b"done".to_vec(),
            ))
        }
        fn name(&self) -> &str {
            "twice"
        }
        fn describe(&self) -> ikigai_core::Description {
            ikigai_core::Description::new("twice").verb(Verb::Source)
        }
    }
    let mut setup = Setup::new().secret("github-token", &github);
    setup.extra = Some(("urn:test:twice".to_string(), Arc::new(Twice)));
    let world = setup.build(Box::new(|_| {
        Ok(ok(
            b"fresh",
            &[
                ("cache-control", "max-age=600"),
                ("etag", "\"v1\""),
                ("content-type", "text/plain"),
            ],
        ))
    }));
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
    ]);
    let args = [
        ("url", "https://api.example.com/repos/ikigai-rs/x"),
        ("authorization", "urn:secret:github-token"),
    ];
    for _ in 0..2 {
        let answer = seen
            .issue(&world, request(Method::Get, &args), &cap)
            .unwrap();
        assert_eq!(answer.expiry, Expiry::Always);
    }
    assert_eq!(
        sent(&world),
        2,
        "two identical door GETs reach the wire twice"
    );
    let finals = |world: &World| {
        world
            .audit
            .lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.outcome == Outcome::Ok)
            .count()
    };
    assert_eq!(finals(&world), 2, "and write two use lines");

    let twice = Request::new(Verb::Source, Iri::parse("urn:test:twice").unwrap());
    let answer = seen.issue(&world, twice.clone(), &cap).unwrap();
    assert_eq!(
        answer.expiry,
        Expiry::Always,
        "a composition over the door is uncacheable"
    );
    seen.issue(&world, twice, &cap).unwrap();
    assert_eq!(
        sent(&world),
        6,
        "a composition sourcing the door twice reaches the wire twice"
    );
    assert_eq!(finals(&world), 6);

    // max_age= is refused: the door never caches.
    let error = seen
        .issue(
            &world,
            request(Method::Get, &[args[0], args[1], ("max_age", "600")]),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
}

fn redirect_to(location: &'static str) -> Responder {
    Box::new(move |request| {
        if request.url.contains("/start") {
            Ok(HttpResponse {
                status: 302,
                headers: vec![("location".into(), location.into())],
                body: HttpBody::default(),
            })
        } else {
            Ok(ok(b"landed", &[]))
        }
    })
}

fn redirects(seen: &mut Seen) {
    let github = generated("ghp_");
    let maps = generated("maps_");
    seen.forbid(&github, None);
    seen.forbid(&maps, None);
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:net:maps.example.com",
        "urn:cap:net:elsewhere.example.net",
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:use:maps-key",
    ]);
    let bearer = [
        ("url", "https://api.example.com/repos/ikigai-rs/start"),
        ("authorization", "urn:secret:github-token"),
    ];

    // Same origin, inside the rule: followed, the secret placed again.
    let world = Setup::new()
        .secret("github-token", &github)
        .build(redirect_to("/repos/ikigai-rs/landed"));
    let answer = seen
        .issue(&world, request(Method::Get, &bearer), &cap)
        .unwrap();
    assert_eq!(answer.bytes, b"landed");
    {
        let wire = world.wire.sent.lock().unwrap();
        assert_eq!(wire.len(), 2);
        assert_eq!(
            wire[1].url,
            "https://api.example.com/repos/ikigai-rs/landed"
        );
        assert_eq!(
            header(&wire[1], "authorization"),
            [auth::bearer(&github).unwrap().as_str()]
        );
    }

    for (location, says) in [
        (
            "https://elsewhere.example.net/repos/ikigai-rs/x?leak=query-text",
            "another host or port",
        ),
        (
            "https://api.example.com:8443/repos/ikigai-rs/x?leak=query-text",
            "another host or port",
        ),
        (
            "/orgs/ikigai-rs?leak=query-text",
            "does not cover GET api.example.com/orgs/ikigai-rs",
        ),
        (
            "http://api.example.com/repos/ikigai-rs/x?leak=query-text",
            "a secret is sent only over https",
        ),
    ] {
        let world = Setup::new()
            .secret("github-token", &github)
            .build(redirect_to(location));
        let error = seen
            .issue(&world, request(Method::Get, &bearer), &cap)
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
        let text = error.to_string();
        assert!(text.contains(says), "{text}");
        assert!(
            !text.contains("query-text") && !text.contains('?'),
            "{text}"
        );
        assert_eq!(sent(&world), 1, "exactly one request on the wire");
    }

    // Any redirect under a query placement.
    let world = Setup::new()
        .secret("maps-key", &maps)
        .build(redirect_to("/v1/landed"));
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[(
                    "url",
                    "https://maps.example.com/v1/start?key=urn:secret:maps-key",
                )],
            ),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(error.to_string().contains("placed in the query"), "{error}");
    assert_eq!(sent(&world), 1);
}

fn echoes(seen: &mut Seen) {
    let github = generated("ghp_");
    let jira = generated("jira-");
    let weather = generated("wx\"q\\");
    let maps = generated("maps key/");
    let whoami = generated("who_");
    seen.forbid(&github, None);
    seen.forbid(&jira, Some("triage-bot"));
    seen.forbid(&weather, None);
    seen.forbid(&maps, None);
    seen.forbid(&whoami, None);
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:net:jira.example.com",
        "urn:cap:net:weather.example.com",
        "urn:cap:net:maps.example.com",
        "urn:cap:net:id.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:use:jira-password",
        "urn:cap:secret:use:weather-key",
        "urn:cap:secret:use:maps-key",
        "urn:cap:secret:use:whoami-token",
    ]);
    let setup = || {
        Setup::new()
            .secret("github-token", &github)
            .secret("jira-password", &jira)
            .secret("weather-key", &weather)
            .secret("maps-key", &maps)
            .secret("whoami-token", &whoami)
    };
    let refused = |seen: &mut Seen, respond: Responder, args: &[(&str, &str)]| {
        let world = setup().build(respond);
        let error = seen
            .issue(&world, request(Method::Get, args), &cap)
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::Conflict(_)), "{error}");
        assert!(
            detail(&error).starts_with("the request was sent and"),
            "{error}"
        );
        error
    };
    let bearer = [
        ("url", "https://api.example.com/repos/ikigai-rs/x"),
        ("authorization", "urn:secret:github-token"),
    ];

    // The raw value in the body, and in a header.
    let reflect = github.clone();
    let error = refused(
        seen,
        Box::new(move |_| Ok(ok(format!("token={reflect}").as_bytes(), &[]))),
        &bearer,
    );
    assert!(detail(&error).contains("answered HTTP 200"), "{error}");
    let reflect = github.clone();
    refused(
        seen,
        Box::new(move |_| Ok(ok(b"{}", &[("x-echo", reflect.as_str())]))),
        &bearer,
    );
    // The Basic credentials.
    let reflect = auth::basic("triage-bot", &jira)
        .unwrap()
        .credentials()
        .to_string();
    refused(
        seen,
        Box::new(move |_| Ok(ok(reflect.as_bytes(), &[]))),
        &[
            ("url", "https://jira.example.com/rest/x"),
            ("authorization", "urn:secret:jira-password"),
        ],
    );
    // The percent-encoded value a query placement sent.
    let reflect = percent_encoding::utf8_percent_encode(&maps, percent_encoding::NON_ALPHANUMERIC)
        .to_string();
    refused(
        seen,
        Box::new(move |_| Ok(ok(format!("you sent key={reflect}").as_bytes(), &[]))),
        &[(
            "url",
            "https://maps.example.com/v1/x?key=urn:secret:maps-key",
        )],
    );
    // The JSON-escaped value.
    let json = serde_json::to_string(&weather).unwrap();
    refused(
        seen,
        Box::new(move |_| Ok(ok(format!("{{\"key\":{json}}}").as_bytes(), &[]))),
        &[
            ("url", "https://weather.example.com/v2/x"),
            ("headers", "X-Api-Key: urn:secret:weather-key"),
        ],
    );
    // A compressed answer cannot be scanned.
    let error = refused(
        seen,
        Box::new(|_| Ok(ok(b"\x1f\x8b", &[("content-encoding", "gzip")]))),
        &bearer,
    );
    assert!(detail(&error).contains("compressed"), "{error}");

    // Under redact: served, every occurrence replaced, and counted.
    let reflect = whoami.clone();
    let world = setup().build(Box::new(move |_| {
        let b64 = base64::encode(reflect.as_bytes());
        Ok(ok(
            format!("{{\"token\":\"{reflect}\",\"b64\":\"{b64}\",\"again\":\"{reflect}\"}}")
                .as_bytes(),
            &[("content-type", "application/json")],
        ))
    }));
    let answer = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://id.example.com/me"),
                    ("authorization", "urn:secret:whoami-token"),
                ],
            ),
            &cap,
        )
        .unwrap();
    assert_eq!(
        String::from_utf8(answer.bytes.clone()).unwrap(),
        "{\"token\":\"[redacted urn:secret:whoami-token]\",\"b64\":\"[redacted \
         urn:secret:whoami-token]\",\"again\":\"[redacted urn:secret:whoami-token]\"}"
    );
    assert_eq!(
        answer
            .repr_type
            .params
            .get("egress-redacted")
            .map(String::as_str),
        Some("3")
    );
    assert_eq!(answer.expiry, Expiry::Always);
    let lines = world.audit.lines.lock().unwrap();
    assert_eq!(lines.last().unwrap().outcome, Outcome::Redacted);
}

/// Hands out `chunk` bytes per read, then fails at `fail_at` with a message holding the
/// value, if set.
struct Chunked {
    data: Vec<u8>,
    at: usize,
    chunk: usize,
    fail_at: Option<(usize, String)>,
}

impl futures::io::AsyncRead for Chunked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some((at, message)) = &self.fail_at {
            if self.at >= *at {
                return Poll::Ready(Err(std::io::Error::other(message.clone())));
            }
        }
        let end = (self.at + self.chunk).min(self.data.len());
        let n = (end - self.at).min(buf.len());
        let start = self.at;
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        self.at += n;
        Poll::Ready(Ok(n))
    }
}

fn large_cut_short_or_split(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
    ]);
    let args = [
        ("url", "https://api.example.com/repos/ikigai-rs/x"),
        ("authorization", "urn:secret:github-token"),
    ];
    let body = format!("{}{github}{}", "a".repeat(5), "b".repeat(500));

    // Split so the value crosses two reads: still found.
    let text = body.clone();
    let world = Setup::new()
        .secret("github-token", &github)
        .build(Box::new(move |_| {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: HttpBody::from_reader(Chunked {
                    data: text.clone().into_bytes(),
                    at: 0,
                    chunk: 7,
                    fail_at: None,
                }),
            })
        }));
    let error = seen
        .issue(&world, request(Method::Get, &args), &cap)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");

    // Larger than the limit: refused, never served cut short.
    let mut setup = Setup::new().secret("github-token", &github);
    setup.limit = Some(64);
    let text = body.clone();
    let world = setup.build(Box::new(move |_| Ok(ok(text.as_bytes(), &[]))));
    let error = seen
        .issue(&world, request(Method::Get, &args), &cap)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::OverBudget { .. }), "{error}");

    // Cut short by a read that fails, naming the value: refused, and scrubbed.
    let text = body.clone();
    let message = format!("connection reset after {github}");
    let world = Setup::new()
        .secret("github-token", &github)
        .build(Box::new(move |_| {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: HttpBody::from_reader(Chunked {
                    data: text.clone().into_bytes(),
                    at: 0,
                    chunk: 7,
                    fail_at: Some((14, message.clone())),
                }),
            })
        }));
    let error = seen
        .issue(&world, request(Method::Get, &args), &cap)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    assert!(
        error.to_string().contains("reading HTTP response body"),
        "{error}"
    );
}

fn scrubbed_transport_errors(seen: &mut Seen) {
    let maps = generated("maps_");
    let github = generated("ghp_");
    seen.forbid(&maps, None);
    seen.forbid(&github, None);
    let cap = caller(&[
        "urn:cap:net:maps.example.com",
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:maps-key",
        "urn:cap:secret:use:github-token",
    ]);
    // The transport of tests/egress_facts.rs, naming the URL it could not reach, and
    // one that also names a header it sent.
    let world = Setup::new()
        .secret("maps-key", &maps)
        .secret("github-token", &github)
        .build(Box::new(|request| {
            Err(format!(
                "error sending request for url ({}) with {:?}: connection refused",
                request.url, request.headers
            ))
        }));
    for args in [
        &[(
            "url",
            "https://maps.example.com/v1/geocode?key=urn:secret:maps-key",
        )][..],
        &[
            ("url", "https://api.example.com/repos/ikigai-rs/x"),
            ("authorization", "urn:secret:github-token"),
        ][..],
    ] {
        let error = seen
            .issue(&world, request(Method::Get, args), &cap)
            .map(|_| ())
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("connection refused"), "{text}");
        assert!(!text.contains('`'), "{text}");
    }
    {
        let lines = world.audit.lines.lock().unwrap();
        assert_eq!(
            lines.last().unwrap().outcome,
            Outcome::Refused("unavailable")
        );
    }

    // Rework 2, point 3: a backtick that splits the value. Dropping backticks after the
    // replacement would join it again, so the text is scrubbed once more.
    let world = Setup::new()
        .secret("github-token", &github)
        .build(Box::new(|request| {
            let auth = request
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.trim_start_matches("Bearer ").to_string())
                .unwrap_or_default();
            let (a, b) = auth.split_at(auth.len() / 2);
            Err(format!("refused `{a}`{b}`, connection refused"))
        }));
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://api.example.com/repos/ikigai-rs/x"),
                    ("authorization", "urn:secret:github-token"),
                ],
            ),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    // The messages name lengths only: on failure the text holds the value.
    let text = error.to_string();
    assert!(
        text.contains("[redacted urn:secret:github-token]"),
        "the joined value was not replaced ({} bytes of text)",
        text.len()
    );
    assert!(
        !text.contains('`'),
        "a backtick ({} bytes of text)",
        text.len()
    );
}

fn logging_is_required(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
    ]);
    let args = [
        ("url", "https://api.example.com/repos/ikigai-rs/x"),
        ("authorization", "urn:secret:github-token"),
    ];
    // A closed log: nothing is fetched or sent.
    let world = Setup::new()
        .secret("github-token", &github)
        .build(always_ok());
    world.audit.closed.store(true, Ordering::SeqCst);
    let error = seen
        .issue(&world, request(Method::Get, &args), &cap)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Endpoint(_)), "{error}");
    assert_eq!(
        detail(&error),
        "the use of urn:secret:github-token could not be logged, so the request was not sent"
    );
    assert_eq!(sent(&world), 0);
    assert_eq!(world.secrets.fetched.load(Ordering::SeqCst), 0);

    // The final line fails: the request went out, and the answer is withheld.
    let world = Setup::new()
        .secret("github-token", &github)
        .build(always_ok());
    world.audit.refuse_final.store(true, Ordering::SeqCst);
    let error = seen
        .issue(&world, request(Method::Get, &args), &cap)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Endpoint(_)), "{error}");
    assert!(detail(&error).contains("the answer is withheld"), "{error}");
    assert_eq!(sent(&world), 1);
}

fn refusals_of_the_arguments(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let world = Setup::new()
        .secret("github-token", &github)
        .build(always_ok());
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:use:maps-key",
        "urn:cap:kernel:cut",
    ]);
    let url = "https://api.example.com/repos/ikigai-rs/x";
    for (method, args, says) in [
        (
            Method::Get,
            vec![(
                "url",
                "https://api.example.com/repos/urn:secret:github-token",
            )],
            "appears in the path of the url",
        ),
        (
            Method::Get,
            vec![(
                "url",
                "https://api.example.com/repos/urn%3Asecret%3Agithub-token",
            )],
            "appears in the path of the url",
        ),
        (
            Method::Get,
            vec![
                ("url", url),
                ("authorization", "Bearer urn:secret:github-token"),
            ],
            "the authorization argument, inside a longer value",
        ),
        (
            Method::Get,
            vec![("url", url), ("accept", "urn:secret:github-token")],
            "appears in the accept argument",
        ),
        (
            Method::Put,
            vec![
                ("url", url),
                ("authorization", "urn:secret:github-token"),
                ("content", "{\"t\":\"urn:secret:github-token\"}"),
            ],
            "appears in the content argument",
        ),
        (
            Method::Get,
            vec![
                ("url", url),
                ("authorization", "urn:secret:github-token"),
                ("headers", "X-Other: urn:secret:maps-key"),
            ],
            "names 2 secret references",
        ),
        (
            Method::Get,
            vec![
                ("url", url),
                ("authorization", "urn:secret:github-token"),
                ("headers", "Authorization: Bearer literal"),
            ],
            "a second value is given",
        ),
        (
            Method::Get,
            vec![
                ("url", "http://api.example.com/repos/ikigai-rs/x"),
                ("authorization", "urn:secret:github-token"),
            ],
            "only over https",
        ),
        (Method::Get, vec![("url", url)], "names no secret reference"),
        (
            Method::Get,
            vec![("url", url), ("authorization", "urn:secret:-github-token")],
            "does not name a valid secret",
        ),
    ] {
        let error = seen
            .issue(&world, request(method, &args), &cap)
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
        assert!(detail(&error).contains(says), "{says}: {error}");
    }
    assert_eq!(sent(&world), 0);
    assert_eq!(world.store.reads.load(Ordering::SeqCst), 0);
}

fn two_covering_rules_are_refused(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let mut setup = Setup::new().secret("github-token", &github);
    setup.rules.push(
        r#"{"id":"github-basic","secret":"urn:secret:github-token",
        "placement":{"authorization":"basic","user":"x"},"host":"api.example.com",
        "methods":["GET"],"path":"/repos"}"#,
    );
    let world = setup.build(always_ok());
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
    ]);
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://api.example.com/repos/ikigai-rs/x"),
                    ("authorization", "urn:secret:github-token"),
                ],
            ),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(
        detail(&error).contains("github-api-read, github-basic"),
        "{error}"
    );
    assert_eq!(world.secrets.fetched.load(Ordering::SeqCst), 0);
    assert_eq!(sent(&world), 0);

    // No rule names it at all: NotFound. The secret absent from the store: Conflict.
    let world = Setup::new().build(always_ok());
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[(
                    "url",
                    "https://maps.example.com/v1/x?key=urn:secret:unruled",
                )],
            ),
            &caller(&["urn:cap:net:maps.example.com", "urn:cap:secret:use:unruled"]),
        )
        .map(|_| ())
        .unwrap_err();
    assert_eq!(detail(&error), "no egress rule names urn:secret:unruled");
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://api.example.com/repos/ikigai-rs/x"),
                    ("authorization", "urn:secret:github-token"),
                ],
            ),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    // Absent from the store: `Conflict`, which core never caches for a caller that
    // catches it (rework 6).
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(
        detail(&error).contains("holds no urn:secret:github-token"),
        "{error}"
    );
    assert_eq!(sent(&world), 0);
    // A short secret is refused at use.
    let world = Setup::new()
        .secret("github-token", "short-value")
        .build(always_ok());
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://api.example.com/repos/ikigai-rs/x"),
                    ("authorization", "urn:secret:github-token"),
                ],
            ),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(detail(&error).contains("shorter than 16 bytes"), "{error}");
    assert_eq!(sent(&world), 0);
}

// ---------------------------------------------------------------------------------
// The first review's points (PR 64 rework), each a body test 3 also runs
// ---------------------------------------------------------------------------------

/// The capability every rework body uses: every host of the rules, every use grant, and
/// cut authority for the writes.
fn everything() -> Capability {
    caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:net:jira.example.com",
        "urn:cap:net:billing.example.com",
        "urn:cap:net:weather.example.com",
        "urn:cap:net:maps.example.com",
        "urn:cap:net:id.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:use:jira-password",
        "urn:cap:secret:use:billing-key",
        "urn:cap:secret:use:weather-key",
        "urn:cap:secret:use:maps-key",
        "urn:cap:secret:use:whoami-token",
        "urn:cap:secret:use:later",
        "urn:cap:kernel:cut",
    ])
}

/// Rework 1. An origin that echoes the credential and honors `Range` would hand it back
/// in clean pieces, each too short for the scan. `range=`, `if_range=`, and `Range` or
/// `If-Range` in `headers=` are refused; a 206 or a `Content-Range` is withheld.
fn range_cannot_rebuild_the_secret(seen: &mut Seen) {
    let github = generated("ghp_");
    let whoami = generated("who_");
    seen.forbid(&github, None);
    seen.forbid(&whoami, None);
    // Echoes the Authorization header, and serves the byte range asked for.
    let echo_ranges: fn() -> Responder = || {
        Box::new(|request: &HttpRequest| {
            let body = header(request, "authorization").concat().into_bytes();
            let range = header(request, "range").first().map(|r| r.to_string());
            Ok(
                match range.and_then(|r| {
                    let (a, b) = r.strip_prefix("bytes=")?.split_once('-')?;
                    Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                }) {
                    Some((a, b)) => {
                        let end = (b + 1).min(body.len());
                        HttpResponse {
                            status: 206,
                            headers: vec![(
                                "content-range".into(),
                                format!("bytes {a}-{}/{}", end - 1, body.len()),
                            )],
                            body: body[a..end].to_vec().into(),
                        }
                    }
                    None => ok(&body, &[]),
                },
            )
        })
    };
    let cap = everything();
    for (url, reference) in [
        (
            "https://api.example.com/repos/ikigai-rs/x",
            "urn:secret:github-token",
        ),
        ("https://id.example.com/me", "urn:secret:whoami-token"),
    ] {
        let world = Setup::new()
            .secret("github-token", &github)
            .secret("whoami-token", &whoami)
            .build(echo_ranges());
        for extra in [
            ("range", "bytes=0-24"),
            ("range", "bytes=25-200"),
            ("if_range", "\"v1\""),
            ("headers", "Range: bytes=0-24"),
            ("headers", "X-Trace: 1\nif-range: \"v1\""),
        ] {
            let error = seen
                .issue(
                    &world,
                    request(
                        Method::Get,
                        &[("url", url), ("authorization", reference), extra],
                    ),
                    &cap,
                )
                .map(|_| ())
                .unwrap_err();
            assert!(
                matches!(error, Error::InvalidArgument { .. }),
                "{:?}: {error}",
                extra.0
            );
            assert!(detail(&error).contains("range"), "{error}");
        }
        assert_eq!(sent(&world), 0, "no ranged request reaches the wire");

        // An origin that answers a part unasked, under echo: refuse and echo: redact.
        for respond in [
            Box::new(|request: &HttpRequest| {
                let body = header(request, "authorization").concat().into_bytes();
                Ok(HttpResponse {
                    status: 206,
                    headers: vec![("content-range".into(), "bytes 0-9/100".into())],
                    body: body[..10].to_vec().into(),
                })
            }) as Responder,
            Box::new(|request: &HttpRequest| {
                let body = header(request, "authorization").concat().into_bytes();
                Ok(ok(&body[..10], &[("content-range", "bytes 0-9/100")]))
            }),
        ] {
            let world = Setup::new()
                .secret("github-token", &github)
                .secret("whoami-token", &whoami)
                .build(respond);
            let error = seen
                .issue(
                    &world,
                    request(Method::Get, &[("url", url), ("authorization", reference)]),
                    &cap,
                )
                .map(|_| ())
                .unwrap_err();
            assert!(matches!(error, Error::Conflict(_)), "{error}");
            assert!(detail(&error).contains("part of"), "{error}");
        }
    }
    // The door does not describe what it refuses.
    let world = Setup::new().build(always_ok());
    for method in Method::ALL {
        let description = world
            .kernel
            .describe(&Iri::parse(door_iri(method)).unwrap())
            .unwrap();
        assert!(
            !description
                .inputs
                .iter()
                .any(|input| input.name == "range" || input.name == "if_range"),
            "{method:?}"
        );
    }
}

const QUERY_WRITE_RULE: &str = r#"{"id":"maps-write","secret":"urn:secret:maps-key",
    "placement":{"query":"key"},"host":"maps.example.com",
    "methods":["POST","PUT","PATCH","DELETE"],"path":"/v1"}"#;

/// Rework 2. A write under a query rule cuts the thread of the URL the caller wrote,
/// with the reference in it, never the URL that was sent.
fn a_query_secret_reaches_no_cut_listener(seen: &mut Seen) {
    let maps = generated("maps_");
    seen.forbid(&maps, None);
    let mut setup = Setup::new().secret("maps-key", &maps);
    setup.rules = vec![QUERY_WRITE_RULE];
    let world = setup.build(always_ok());
    let listener = world
        .kernel
        .listen(ListenSpec::new().prefix(""), &Capability::root())
        .unwrap();
    let url = "https://maps.example.com/v1/places?key=urn:secret:maps-key";
    for method in [Method::Post, Method::Put, Method::Patch, Method::Delete] {
        seen.issue(&world, request(method, &[("url", url)]), &everything())
            .unwrap();
    }
    assert_eq!(sent(&world), 4);
    let batch = listener.drain();
    let threads: Vec<String> = batch
        .events
        .iter()
        .map(|event| event.thread.as_str().to_string())
        .collect();
    for event in &batch.events {
        seen.add(format!("{event:?}"));
    }
    // The kernel cuts each door's own IRI too; the URL threads are the caller's URL.
    let urls: Vec<&String> = threads.iter().filter(|t| t.starts_with("https:")).collect();
    assert_eq!(urls.len(), 4, "four URL threads were cut");
    assert!(
        urls.iter().all(|thread| *thread == url),
        "every URL thread is the URL as the caller wrote it"
    );
}

/// Rework 3. A user name or password in `url` is refused before the gate.
fn userinfo_is_refused(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let world = Setup::new()
        .secret("github-token", &github)
        .build(always_ok());
    for url in [
        "https://user:pass@api.example.com/repos/ikigai-rs/x",
        "https://user@api.example.com/repos/ikigai-rs/x",
        "https://:pass@api.example.com/repos/ikigai-rs/x",
    ] {
        // With the use grant, and without it for this secret (one for another, so the
        // kernel's own floor for `urn:cap:secret:use:*` passes and the door decides).
        for cap in [
            everything(),
            caller(&["urn:cap:net:api.example.com", "urn:cap:secret:use:maps-key"]),
        ] {
            let error = seen
                .issue(
                    &world,
                    request(
                        Method::Get,
                        &[("url", url), ("authorization", "urn:secret:github-token")],
                    ),
                    &cap,
                )
                .map(|_| ())
                .unwrap_err();
            assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
            assert!(detail(&error).contains("user name or password"), "{error}");
            assert!(!error.to_string().contains("pass@"), "{error}");
        }
    }
    assert_eq!(sent(&world), 0);
    assert_eq!(world.store.reads.load(Ordering::SeqCst), 0);
}

/// Percent-encode every byte of `value` that `escape` picks, in upper or lower case.
fn percent(value: &str, lower: bool, escape: impl Fn(usize, u8) -> bool) -> String {
    let mut out = String::new();
    for (i, b) in value.bytes().enumerate() {
        if escape(i, b) || !b.is_ascii() {
            let e = format!("%{b:02X}");
            out.push_str(&if lower { e.to_lowercase() } else { e });
        } else {
            out.push(b as char);
        }
    }
    out
}

/// JSON-escape every character `escape` picks as `\uXXXX`, and `/` as `\/`.
fn json_spelled(value: &str, lower: bool, escape: impl Fn(char) -> bool) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if c == '/' {
            out.push_str("\\/");
        } else if c == '"' || c == '\\' || escape(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let e = format!("\\u{unit:04X}");
                out.push_str(&if lower { e.to_lowercase() } else { e });
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// HTML-escape the characters HTML escapes, and `/` as a hex reference.
fn html_spelled(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '/' => out.push_str("&#x2F;"),
            '+' => out.push_str("&#43;"),
            c => out.push(c),
        }
    }
    out
}

/// Every spelling of `value` the door must find: percent escapes in either case and for
/// any subset of characters, JSON with `\/` and `\u` escapes, base64 in both alphabets
/// with and without padding, and HTML.
fn spellings(value: &str) -> Vec<String> {
    let b64 = base64::encode(value.as_bytes());
    let url = b64.replace('+', "-").replace('/', "_");
    vec![
        percent(value, true, |_, b| !b.is_ascii_alphanumeric()),
        percent(value, false, |i, _| i % 2 == 0),
        percent(value, true, |i, _| i == 0),
        json_spelled(value, false, |c| !c.is_ascii_alphanumeric()),
        json_spelled(value, true, |c| !c.is_ascii_alphanumeric()),
        json_spelled(value, false, |_| false),
        html_spelled(value),
        b64.trim_end_matches('=').to_string(),
        url.clone(),
        url.trim_end_matches('=').to_string(),
        json_spelled(&b64, false, |_| false),
        percent(&b64, true, |_, b| !b.is_ascii_alphanumeric()),
    ]
}

/// Rework 4. Every common spelling of the value is found, in an answer and in the text
/// of a refused redirect.
fn every_spelling_is_found(seen: &mut Seen) {
    // A header value with characters every encoding treats differently, and whose
    // base64 has both `+` and `/`.
    let weather = generated("?>?>>>wx/&<\"'+= é~");
    let jira = generated("jira?>?/");
    let github = generated("ghp_");
    let whoami = generated("who+/");
    seen.forbid(&weather, None);
    seen.forbid(&jira, Some("triage-bot"));
    seen.forbid(&github, None);
    seen.forbid(&whoami, None);
    let cap = everything();
    let setup = || {
        Setup::new()
            .secret("weather-key", &weather)
            .secret("jira-password", &jira)
            .secret("github-token", &github)
            .secret("whoami-token", &whoami)
    };
    let refused = |seen: &mut Seen, body: String, args: &[(&str, &str)]| {
        let world = setup().build(Box::new(move |_| {
            Ok(ok(
                format!("{{\"echo\":\"{body}\"}}").as_bytes(),
                &[("content-type", "application/json")],
            ))
        }));
        let error = seen
            .issue(&world, request(Method::Get, args), &cap)
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::Conflict(_)), "{error}");
        assert!(
            detail(&error).contains("contains the credential"),
            "{error}"
        );
    };
    let header_args = [
        ("url", "https://weather.example.com/v2/x"),
        ("headers", "X-Api-Key: urn:secret:weather-key"),
    ];
    for spelling in spellings(&weather) {
        refused(seen, spelling, &header_args);
    }
    // Basic credentials in either alphabet, with or without padding.
    let credentials = auth::basic("triage-bot", &jira)
        .unwrap()
        .credentials()
        .to_string();
    let url_alphabet = credentials.replace('+', "-").replace('/', "_");
    for spelling in [
        credentials.trim_end_matches('=').to_string(),
        url_alphabet.clone(),
        url_alphabet.trim_end_matches('=').to_string(),
        json_spelled(&credentials, false, |_| false),
    ] {
        refused(
            seen,
            spelling,
            &[
                ("url", "https://jira.example.com/rest/x"),
                ("authorization", "urn:secret:jira-password"),
            ],
        );
    }

    // Under redact, each spelling is replaced exactly.
    let spelled: Vec<String> = spellings(&whoami);
    let body = spelled.join(" | ");
    let world = setup().build(Box::new(move |_| Ok(ok(body.as_bytes(), &[]))));
    let answer = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://id.example.com/me"),
                    ("authorization", "urn:secret:whoami-token"),
                ],
            ),
            &cap,
        )
        .unwrap();
    let marker = "[redacted urn:secret:whoami-token]";
    assert_eq!(
        String::from_utf8(answer.bytes.clone()).unwrap(),
        vec![marker; spelled.len()].join(" | ")
    );
    assert_eq!(
        answer
            .repr_type
            .params
            .get("egress-redacted")
            .map(String::as_str),
        Some(spelled.len().to_string().as_str())
    );

    // Under redact, two occurrences that overlap cannot both be replaced: withheld.
    let half = &generated("dup_")[..12];
    let periodic = format!("{half}{half}");
    seen.forbid(&periodic, None);
    let thrice = format!("{half}{half}{half}");
    let world = Setup::new()
        .secret("whoami-token", &periodic)
        .build(Box::new(move |_| Ok(ok(thrice.as_bytes(), &[]))));
    let error = seen
        .issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://id.example.com/me"),
                    ("authorization", "urn:secret:whoami-token"),
                ],
            ),
            &cap,
        )
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(
        detail(&error).contains("cannot be replaced exactly"),
        "{error}"
    );

    // A refused redirect names the target's path, partly percent-encoded: scrubbed.
    for location in [
        format!("/orgs/{}", percent(&github, false, |i, _| i == 0)),
        format!("/orgs/{}", percent(&github, true, |i, _| i % 3 == 1)),
    ] {
        let location: &'static str = Box::leak(location.into_boxed_str());
        let world = setup().build(redirect_to(location));
        let error = seen
            .issue(
                &world,
                request(
                    Method::Get,
                    &[
                        ("url", "https://api.example.com/repos/ikigai-rs/start"),
                        ("authorization", "urn:secret:github-token"),
                    ],
                ),
                &cap,
            )
            .map(|_| ())
            .unwrap_err();
        assert!(matches!(error, Error::Denied(_)), "{error}");
        assert!(
            error
                .to_string()
                .contains("[redacted urn:secret:github-token]"),
            "{error}"
        );
    }
}

/// Rework 2, point 1. Base64 of the value with other text after it (or before it, the
/// value starting 1 or 2 bytes into a base64 group): the last character of the value's
/// own encoding also holds bits of what follows, so only the characters that depend on
/// the value alone can be matched. Values of length 0, 1 and 2 mod 3, four tails, both
/// alphabets, under `echo: refuse` (header and Basic placement) and `echo: redact`.
fn base64_with_text_around(seen: &mut Seen) {
    let cap = everything();
    let marker = "[redacted urn:secret:whoami-token]";
    // 37, 38 and 39 bytes: 1, 2 and 0 mod 3.
    for prefix in ["who+/", "who+/x", "who+/xy"] {
        let value = generated(prefix);
        let n = value.len();
        seen.forbid(&value, Some("triage-bot"));
        let setup = || {
            Setup::new()
                .secret("weather-key", &value)
                .secret("jira-password", &value)
                .secret("whoami-token", &value)
        };
        let refused = |seen: &mut Seen, body: String, args: &[(&str, &str)]| {
            let world = setup().build(Box::new(move |_| Ok(ok(body.as_bytes(), &[]))));
            let error = seen
                .issue(&world, request(Method::Get, args), &cap)
                .map(|_| ())
                .unwrap_err();
            assert!(matches!(error, Error::Conflict(_)), "{error}");
            assert!(
                detail(&error).contains("contains the credential"),
                "{error}"
            );
        };
        let redacted = |seen: &mut Seen, body: String| {
            let world = setup().build(Box::new(move |_| Ok(ok(body.as_bytes(), &[]))));
            let answer = seen
                .issue(
                    &world,
                    request(
                        Method::Get,
                        &[
                            ("url", "https://id.example.com/me"),
                            ("authorization", "urn:secret:whoami-token"),
                        ],
                    ),
                    &cap,
                )
                .unwrap();
            assert_eq!(
                answer
                    .repr_type
                    .params
                    .get("egress-redacted")
                    .map(String::as_str),
                Some("1")
            );
            String::from_utf8(answer.bytes.clone()).unwrap()
        };
        for tail in ["}", ":x", "\"}", "\n"] {
            for lead in ["", "a", "ab"] {
                let raw = format!("{lead}{value}{tail}");
                let k = lead.len();
                for encoded in [base64::encode(&raw), base64::encode_url(&raw)] {
                    refused(
                        seen,
                        encoded.clone(),
                        &[
                            ("url", "https://weather.example.com/v2/x"),
                            ("headers", "X-Api-Key: urn:secret:weather-key"),
                        ],
                    );
                    // Replaced from the first character holding a bit of the value to
                    // the last, so the partial characters at either end go too.
                    let from = 8 * k / 6;
                    let to = (8 * (k + n)).div_ceil(6);
                    assert_eq!(
                        redacted(seen, encoded.clone()),
                        format!("{}{marker}{}", &encoded[..from], &encoded[to..])
                    );
                }
                let basic = base64::encode(format!("triage-bot:{lead}{value}{tail}"));
                refused(
                    seen,
                    basic,
                    &[
                        ("url", "https://jira.example.com/rest/x"),
                        ("authorization", "urn:secret:jira-password"),
                    ],
                );
            }
        }
        // An exact standalone encoding is still replaced whole, padding included.
        let exact = base64::encode(&value);
        assert_eq!(redacted(seen, format!("<{exact}>")), format!("<{marker}>"));
        assert_eq!(redacted(seen, format!("{exact}\n")), format!("{marker}\n"));
    }
}

/// Rework 5. An answer whose Content-Length differs from the bytes collected is
/// withheld, except for HEAD.
fn a_body_cut_short_is_withheld(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let world = Setup::new()
        .secret("github-token", &github)
        .build(Box::new(|request| {
            let length = if request.url.ends_with("/short") {
                "1000"
            } else {
                "13"
            };
            Ok(ok(b"{\"issues\":[]}", &[("content-length", length)]))
        }));
    let cap = everything();
    let args = |path: &str| {
        request(
            Method::Get,
            &[
                (
                    "url",
                    Box::leak(
                        format!("https://api.example.com/repos/ikigai-rs{path}").into_boxed_str(),
                    ),
                ),
                ("authorization", "urn:secret:github-token"),
            ],
        )
    };
    let error = seen
        .issue(&world, args("/short"), &cap)
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(detail(&error).contains("Content-Length"), "{error}");
    let answer = seen.issue(&world, args("/whole"), &cap).unwrap();
    assert_eq!(answer.bytes, b"{\"issues\":[]}");
    // HEAD collects no body.
    let head = request(
        Method::Head,
        &[
            ("url", "https://api.example.com/repos/ikigai-rs/short"),
            ("authorization", "urn:secret:github-token"),
        ],
    );
    assert_eq!(seen.issue(&world, head, &cap).unwrap().bytes, b"true");
}

/// A composition that sources the door and answers a cacheable fallback when it fails.
struct Fallbacks;
#[async_trait]
impl Endpoint for Fallbacks {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let url = inv.inline_str("url")?.to_string();
        let reference = inv.inline_str("ref")?.to_string();
        let answer = inv
            .issue(request(
                Method::Get,
                &[("url", &url), ("authorization", &reference)],
            ))
            .await;
        let bytes = match answer {
            Ok(repr) => repr.bytes,
            Err(error) => format!("fallback after {}", error.kind()).into_bytes(),
        };
        Ok(Representation::new(ikigai_core::ReprType::new("text/plain"), bytes).cacheable())
    }
    fn name(&self) -> &str {
        "fallbacks"
    }
    fn describe(&self) -> ikigai_core::Description {
        ikigai_core::Description::new("fallbacks").verb(Verb::Source)
    }
}

/// Rework 6. A composition that catches a door failure is never served a stale
/// fallback: no rule (until a rule write), no secret, and the origin's 404, on a kernel
/// with a clock and on one without.
fn a_caught_failure_is_never_cached(seen: &mut Seen) {
    let later = generated("later_");
    let github = generated("ghp_");
    seen.forbid(&later, None);
    seen.forbid(&github, None);
    for clock in [true, false] {
        let store = Arc::new(MemoryRuleStore::new());
        for text in ALL_RULES {
            store
                .put(
                    Rule::from_json(text.as_bytes()).unwrap(),
                    None,
                    "urn:example:alice",
                    Approval::SingleOperator,
                )
                .unwrap();
        }
        let has_secret = Arc::new(AtomicBool::new(true));
        struct Toggle(Arc<AtomicBool>, String, String);
        impl SecretSource for Toggle {
            fn get(&self, name: &str) -> Result<Option<Secret>> {
                Ok(match name {
                    "later" => Some(Secret::new(self.1.clone().into_bytes())),
                    "github-token" if self.0.load(Ordering::SeqCst) => {
                        Some(Secret::new(self.2.clone().into_bytes()))
                    }
                    _ => None,
                })
            }
        }
        let missing = Arc::new(AtomicBool::new(false));
        let gone = missing.clone();
        let wire = Arc::new(Wire {
            sent: Mutex::new(Vec::new()),
            respond: Box::new(move |_| {
                if gone.load(Ordering::SeqCst) {
                    Ok(HttpResponse {
                        status: 404,
                        headers: Vec::new(),
                        body: HttpBody::default(),
                    })
                } else {
                    Ok(ok(b"from the origin", &[]))
                }
            }),
        });
        let audit = Arc::new(Lines::default());
        let space = Fallback::new(vec![
            Arc::new(
                door_space(
                    wire.clone(),
                    store.clone(),
                    Arc::new(Toggle(has_secret.clone(), later.clone(), github.clone())),
                    audit.clone(),
                )
                .bind(Exact::new("urn:test:fallbacks"), Fallbacks),
            ) as Arc<dyn Space>,
            Arc::new(rule_space(store.clone(), Review::SingleOperator)),
        ]);
        let mut kernel = Kernel::new(Arc::new(space));
        if clock {
            kernel = kernel.with_clock(Arc::new(FixedClock(AtomicU64::new(1_800_000_000_000))));
        }
        let cap = caller(&[
            "urn:cap:net:api.example.com",
            "urn:cap:net:later.example.com",
            "urn:cap:secret:use:later",
            "urn:cap:secret:use:github-token",
            "urn:cap:egress:rule:write",
            "urn:cap:kernel:cut",
        ]);
        let composite = |url: &str, reference: &str| {
            Request::new(Verb::Source, Iri::parse("urn:test:fallbacks").unwrap())
                .with_arg("url", ArgRef::Inline(url.as_bytes().to_vec()))
                .with_arg("ref", ArgRef::Inline(reference.as_bytes().to_vec()))
        };
        let ask = |seen: &mut Seen, request: Request| {
            seen.add(format!("{request:?}"));
            let answer = block_on(kernel.issue(request, &cap)).unwrap();
            let text = String::from_utf8(answer.bytes.clone()).unwrap();
            seen.add(text.clone());
            text
        };

        // No rule names the secret: the fallback hangs from the thread a rule write cuts.
        let unruled = composite("https://later.example.com/v1/x", "urn:secret:later");
        assert_eq!(
            ask(seen, unruled.clone()),
            "fallback after not-found",
            "clock {clock}"
        );
        let rule = r#"{"id":"later","secret":"urn:secret:later",
            "placement":{"authorization":"bearer"},"host":"later.example.com",
            "methods":["GET"],"path":"/v1"}"#;
        block_on(
            kernel.issue(
                Request::new(
                    Verb::Sink,
                    Iri::parse("urn:http:egress:rule:id:later").unwrap(),
                )
                .with_arg("content", ArgRef::Inline(rule.as_bytes().to_vec())),
                &cap.clone().with_principal("urn:example:alice").unwrap(),
            ),
        )
        .unwrap();
        assert_eq!(ask(seen, unruled), "from the origin", "clock {clock}");

        // The secret absent from the store: never cached.
        has_secret.store(false, Ordering::SeqCst);
        let ruled = composite(
            "https://api.example.com/repos/ikigai-rs/x",
            "urn:secret:github-token",
        );
        let first = ask(seen, ruled.clone());
        assert!(first.starts_with("fallback after"), "{first}");
        assert!(!kernel.is_cached(&ruled, &cap), "clock {clock}: {first}");
        has_secret.store(true, Ordering::SeqCst);
        assert_eq!(ask(seen, ruled.clone()), "from the origin", "clock {clock}");

        // The origin's 404: never cached.
        missing.store(true, Ordering::SeqCst);
        let first = ask(seen, ruled.clone());
        assert!(first.starts_with("fallback after"), "{first}");
        assert!(!kernel.is_cached(&ruled, &cap), "clock {clock}: {first}");
        missing.store(false, Ordering::SeqCst);
        assert_eq!(ask(seen, ruled), "from the origin", "clock {clock}");
        for line in audit.lines.lock().unwrap().iter() {
            seen.add(line.to_string());
        }
    }
}

/// Rework 7. The final line names the origin's status on an error too.
fn error_lines_carry_the_status(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    for status in [401u16, 403, 404, 429, 500, 503] {
        let world = Setup::new()
            .secret("github-token", &github)
            .build(Box::new(move |_| {
                Ok(HttpResponse {
                    status,
                    headers: Vec::new(),
                    body: HttpBody::default(),
                })
            }));
        seen.issue(
            &world,
            request(
                Method::Get,
                &[
                    ("url", "https://api.example.com/repos/ikigai-rs/x"),
                    ("authorization", "urn:secret:github-token"),
                ],
            ),
            &everything(),
        )
        .map(|_| ())
        .unwrap_err();
        let lines = world.audit.lines.lock().unwrap();
        let last = lines.last().unwrap();
        assert_eq!(last.status, Some(status));
        assert!(
            last.to_string().ends_with(&format!(" status={status}")),
            "{last}"
        );
    }
}

/// Rework 8. Every byte of the query but the placed value is sent as written, empty
/// pieces and a trailing `&` included.
fn query_bytes_are_kept(seen: &mut Seen) {
    let maps = generated("maps_");
    seen.forbid(&maps, None);
    let world = Setup::new().secret("maps-key", &maps).build(always_ok());
    seen.issue(
        &world,
        request(
            Method::Get,
            &[(
                "url",
                "https://maps.example.com/v1/geocode?a=1&&key=urn:secret:maps-key&&b=2&",
            )],
        ),
        &everything(),
    )
    .unwrap();
    let wire = world.wire.sent.lock().unwrap();
    assert_eq!(
        wire[0].url,
        format!("https://maps.example.com/v1/geocode?a=1&&key={maps}&&b=2&")
    );
}

/// Rework 9. A control character in a header argument or a `headers=` value is refused.
fn control_characters_are_refused(seen: &mut Seen) {
    let jira = generated("jira-");
    seen.forbid(&jira, Some("triage-bot"));
    let world = Setup::new()
        .secret("jira-password", &jira)
        .build(always_ok());
    let url = ("url", "https://jira.example.com/rest/x");
    let auth = ("authorization", "urn:secret:jira-password");
    for (method, extra, named) in [
        (Method::Get, ("accept", "text/plain\u{0}"), "accept"),
        (
            Method::Get,
            ("accept", "text/plain\rX-Injected: 1"),
            "accept",
        ),
        (Method::Get, ("headers", "X-Trace: a\rb"), "headers"),
        (Method::Get, ("headers", "X-Trace: a\u{7f}b"), "headers"),
        (Method::Get, ("headers", "X-Trace: a\tb"), "headers"),
        (Method::Get, ("headers", "X-Tr\u{1}ace: a"), "headers"),
        (
            Method::Post,
            ("content_type", "text/plain\u{b}"),
            "content_type",
        ),
    ] {
        let error = seen
            .issue(&world, request(method, &[url, auth, extra]), &everything())
            .map(|_| ())
            .unwrap_err();
        match &error {
            Error::InvalidArgument { name, detail } => {
                assert_eq!(name, named, "{error}");
                assert!(detail.contains("control character"), "{error}");
            }
            other => panic!("{named}: {other}"),
        }
    }
    assert_eq!(sent(&world), 0);
}

/// Ledger #5345. The five header names some servers obey in place of the request's
/// method or path, as the door's list spells them.
const OVERRIDES: [&str; 5] = [
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
    "X-Original-URL",
    "X-Rewrite-URL",
];

/// `name` in alternating case: `x-HtTp-...`.
fn mixed_case(name: &str) -> String {
    name.chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

/// Ledger #5345. A caller's header that can change the method or the address is
/// refused, in any case and with `_` for `-`, before any rule or secret is read and
/// before anything is sent; the refusal names the header and never its value.
fn override_headers_are_refused(seen: &mut Seen) {
    let github = generated("ghp_");
    let weather = generated("wx_");
    seen.forbid(&github, None);
    seen.forbid(&weather, None);
    let cap = everything();
    for listed in OVERRIDES {
        let spellings = [
            listed.to_string(),
            mixed_case(listed),
            listed.replace('-', "_"),
            mixed_case(&listed.replace('-', "_")),
        ];
        for spelled in spellings {
            // What the header would ask for; never repeated in a refusal.
            let value = if listed.contains("URL") {
                generated("/admin/")
            } else {
                generated("DELETE")
            };
            for (url, placement) in [
                (
                    "https://api.example.com/repos/ikigai-rs/x",
                    ("authorization", "urn:secret:github-token".to_string()),
                ),
                (
                    "https://weather.example.com/v2/today",
                    ("headers", "X-Api-Key: urn:secret:weather-key".to_string()),
                ),
            ] {
                let world = Setup::new()
                    .secret("github-token", &github)
                    .secret("weather-key", &weather)
                    .build(always_ok());
                // The override before and after the reference's line, beside another.
                let headers = if placement.0 == "headers" {
                    format!("X-Trace: 1\n{spelled}: {value}\n{}", placement.1)
                } else {
                    format!("X-Trace: 1\n{spelled}: {value}")
                };
                let mut args = vec![("url", url), ("headers", headers.as_str())];
                if placement.0 == "authorization" {
                    args.push(("authorization", placement.1.as_str()));
                }
                let error = seen
                    .issue(&world, request(Method::Get, &args), &cap)
                    .map(|_| ())
                    .unwrap_err();
                let text = detail(&error);
                match &error {
                    Error::InvalidArgument { name, .. } => assert_eq!(name, "headers"),
                    other => panic!("{spelled}: {other}"),
                }
                assert!(text.contains(listed), "{spelled}: {text}");
                assert!(text.contains("nothing was sent"), "{text}");
                assert!(
                    text.contains("under an egress rule that allows it"),
                    "{text}"
                );
                let what = if listed.contains("URL") {
                    "send the real address"
                } else {
                    "send the real method"
                };
                assert!(text.contains(what), "{text}");
                assert!(!text.contains(&value), "the refusal repeats the value");
                assert!(!error.to_string().contains(&value));
                assert!(!format!("{error:?}").contains(&value));
                assert_eq!(sent(&world), 0, "{spelled}: nothing is sent");
                assert_eq!(
                    world.secrets.fetched.load(Ordering::SeqCst),
                    0,
                    "{spelled}: the secret source is never asked"
                );
                assert_eq!(world.store.reads.load(Ordering::SeqCst), 0);
                assert!(world.audit.lines.lock().unwrap().is_empty());
            }
        }
    }
}

/// Ledger #5345. A name like one on the list, but not on it, is sent as before.
fn similar_names_pass(seen: &mut Seen) {
    let github = generated("ghp_");
    seen.forbid(&github, None);
    let world = Setup::new()
        .secret("github-token", &github)
        .build(always_ok());
    let similar = [
        "X-HTTP-Method-Override-Reason",
        "X-HTTP-Methods",
        "X-Method",
        "X-Original-URI",
        "X-Rewrite-URLs",
        "X-Original",
    ];
    let headers: Vec<String> = similar
        .iter()
        .enumerate()
        .map(|(i, name)| format!("{name}: v{i}"))
        .collect();
    let headers = headers.join("\n");
    seen.issue(
        &world,
        request(
            Method::Get,
            &[
                ("url", "https://api.example.com/repos/ikigai-rs/x"),
                ("authorization", "urn:secret:github-token"),
                ("headers", headers.as_str()),
            ],
        ),
        &everything(),
    )
    .unwrap();
    let wire = world.wire.sent.lock().unwrap();
    assert_eq!(wire.len(), 1);
    for (i, name) in similar.iter().enumerate() {
        assert_eq!(header(&wire[0], name), vec![format!("v{i}").as_str()]);
    }
}

fn run(body: fn(&mut Seen)) {
    let mut seen = Seen::default();
    body(&mut seen);
    seen.assert_clean();
}

// ---------------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------------

#[test]
fn test_01_substituted_for_an_allowed_endpoint() {
    run(substituted_for_an_allowed_endpoint);
}

#[test]
fn test_02_refused_for_another_endpoint() {
    run(refused_for_another_endpoint);
}

const EVERY_OTHER: [fn(&mut Seen); 23] = [
    substituted_for_an_allowed_endpoint,
    refused_for_another_endpoint,
    no_use_grant_is_denied,
    never_cached,
    redirects,
    echoes,
    large_cut_short_or_split,
    scrubbed_transport_errors,
    logging_is_required,
    refusals_of_the_arguments,
    two_covering_rules_are_refused,
    range_cannot_rebuild_the_secret,
    a_query_secret_reaches_no_cut_listener,
    userinfo_is_refused,
    every_spelling_is_found,
    a_body_cut_short_is_withheld,
    a_caught_failure_is_never_cached,
    error_lines_carry_the_status,
    query_bytes_are_kept,
    control_characters_are_refused,
    base64_with_text_around,
    override_headers_are_refused,
    similar_names_pass,
];

/// Test 3 runs over the answers of all the others: every answer's bytes and type
/// parameters, every error's text and `Debug`, every use line, the kernel trace, and the
/// `Debug` of every request the transport received.
#[test]
fn test_03_the_caller_sees_no_secret() {
    let mut all = Seen::default();
    for body in EVERY_OTHER {
        let mut seen = Seen::default();
        body(&mut seen);
        all.absorb(seen);
    }
    assert!(all.texts.len() > 200, "{} texts", all.texts.len());
    all.assert_clean();
    // The decoding the check above runs on every text.
    assert_eq!(
        unescaped("%2f%2F&#x2F;&#47;&sol;\\/\\u002f\\u002F"),
        "////////"
    );
    // The secret's own wrapper never shows it either.
    let value = generated("ghp_");
    let shown = format!("{:?}", Secret::new(value.clone().into_bytes()));
    assert!(!shown.contains(&value));
}

#[test]
fn test_04_no_use_grant_is_denied() {
    run(no_use_grant_is_denied);
}

/// Test 5: a caller holding only `urn:cap:secret:use:github-token` cannot read the
/// secret through ikigai-secret's own face.
#[test]
fn test_05_use_does_not_grant_read() {
    struct Backend(String);
    impl ikigai_secret::Backend for Backend {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
            Ok((name == "github-token").then(|| self.0.clone().into_bytes()))
        }
        fn set(&self, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn delete(&self, _: &str) -> Result<()> {
            Ok(())
        }
    }
    let value = generated("ghp_");
    let kernel = Kernel::new(Arc::new(ikigai_secret::space(Arc::new(Backend(
        value.clone(),
    )))));
    let read = Request::new(Verb::Source, Iri::parse("urn:secret:github-token").unwrap());
    let user = caller(&[
        "urn:cap:secret:use:github-token",
        "urn:cap:net:api.example.com",
    ]);
    let error = block_on(kernel.issue(read.clone(), &user))
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(!error.to_string().contains(&value));
    // Even beside some read grant, the use grant does not reach this name.
    let other = caller(&[
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:read:another-secret",
    ]);
    let error = block_on(kernel.issue(read, &other))
        .map(|_| ())
        .unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
}

#[test]
fn test_06_never_cached() {
    run(never_cached);
}

#[test]
fn test_07_redirects() {
    run(redirects);
}

#[test]
fn test_08_echoes() {
    run(echoes);
}

/// An answer larger than the limit, cut short, or split so that the value crosses two
/// reads is still scanned or refused.
#[test]
fn test_08_an_answer_too_large_cut_short_or_split_is_scanned_or_refused() {
    run(large_cut_short_or_split);
}

#[test]
fn test_09_scrubbed_transport_errors() {
    run(scrubbed_transport_errors);
}

#[test]
fn test_10_logging_is_required() {
    run(logging_is_required);
}

#[test]
fn the_door_refuses_misplaced_references_and_literals_beside_them() {
    run(refusals_of_the_arguments);
}

#[test]
fn two_covering_rules_absent_rules_absent_and_short_secrets_are_refused() {
    run(two_covering_rules_are_refused);
}

#[test]
fn rework_01_range_cannot_rebuild_the_secret() {
    run(range_cannot_rebuild_the_secret);
}

#[test]
fn rework_02_a_query_secret_reaches_no_cut_listener() {
    run(a_query_secret_reaches_no_cut_listener);
}

#[test]
fn rework_03_userinfo_is_refused() {
    run(userinfo_is_refused);
}

#[test]
fn rework_04_every_spelling_is_found() {
    run(every_spelling_is_found);
}

#[test]
fn rework_05_a_body_cut_short_is_withheld() {
    run(a_body_cut_short_is_withheld);
}

#[test]
fn rework_06_a_caught_failure_is_never_cached() {
    run(a_caught_failure_is_never_cached);
}

#[test]
fn rework_07_error_lines_carry_the_status() {
    run(error_lines_carry_the_status);
}

#[test]
fn rework_08_query_bytes_are_kept() {
    run(query_bytes_are_kept);
}

#[test]
fn rework_09_control_characters_are_refused() {
    run(control_characters_are_refused);
}

#[test]
fn rework2_01_base64_with_text_around_is_found() {
    run(base64_with_text_around);
}

#[test]
fn override_01_headers_that_change_the_method_or_address_are_refused() {
    run(override_headers_are_refused);
}

#[test]
fn override_02_similar_names_are_sent() {
    run(similar_names_pass);
}

/// Ledger #5345: the plain `urn:http:get` endpoint does not change; it sends all five.
#[test]
fn override_03_the_plain_endpoint_sends_all_five() {
    let wire = Arc::new(Wire {
        sent: Mutex::new(Vec::new()),
        respond: always_ok(),
    });
    let kernel = Kernel::new(Arc::new(ikigai_http::space(wire.clone())));
    let headers: Vec<String> = OVERRIDES
        .iter()
        .enumerate()
        .map(|(i, name)| format!("{name}: v{i}"))
        .collect();
    let headers = headers.join("\n");
    let mut plain = Request::new(Verb::Source, Iri::parse(Method::Get.iri()).unwrap());
    for (name, value) in [
        ("url", "https://api.example.com/repos/ikigai-rs/x"),
        ("headers", headers.as_str()),
    ] {
        plain = plain.with_arg(name, ArgRef::Inline(value.as_bytes().to_vec()));
    }
    let cap = Capability::scoped(["urn:cap:net:api.example.com".to_string()]);
    block_on(kernel.issue(plain, &cap)).unwrap();
    let sent = wire.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    for (i, name) in OVERRIDES.iter().enumerate() {
        assert_eq!(header(&sent[0], name), vec![format!("v{i}").as_str()]);
    }
}

/// A rule text placing `urn:secret:weather-key` in the header `name`.
fn override_rule(name: &str) -> String {
    format!(
        r#"{{"id":"weather-override","secret":"urn:secret:weather-key",
        "placement":{{"header":"{name}"}},"host":"weather.example.com",
        "methods":["GET"],"path":"/v2"}}"#
    )
}

/// Ledger #5345: a rule that places a secret in one of the five is refused when written,
/// as a rule text and through the rule endpoint.
#[test]
fn override_04_a_rule_placing_a_secret_in_one_is_refused_when_written() {
    let writer = Capability::scoped([
        "urn:cap:egress:rule:read",
        "urn:cap:egress:rule:write",
        "urn:cap:egress:rule:approve",
        "urn:cap:kernel:cut",
    ])
    .with_principal("urn:example:alice")
    .unwrap();
    for listed in OVERRIDES {
        for spelled in [
            listed.to_string(),
            mixed_case(listed),
            listed.replace('-', "_"),
        ] {
            let text = override_rule(&spelled);
            let error = Rule::from_json(text.as_bytes()).unwrap_err();
            assert_eq!(error.field(), "placement", "{spelled}");
            assert!(error.to_string().contains(listed), "{error}");
            assert!(error.to_string().contains("another header"), "{error}");

            let store = Arc::new(MemoryRuleStore::new());
            let kernel = Kernel::new(Arc::new(rule_space(store.clone(), Review::SingleOperator)));
            let write = Request::new(
                Verb::Sink,
                Iri::parse("urn:http:egress:rule:id:weather-override").unwrap(),
            )
            .with_arg("content", ArgRef::Inline(text.into_bytes()));
            let error = block_on(kernel.issue(write, &writer))
                .map(|_| ())
                .unwrap_err();
            assert!(
                matches!(&error, Error::InvalidArgument { name, .. } if name == "content"),
                "{error}"
            );
            assert!(store.all().unwrap().is_empty(), "nothing was stored");
        }
    }
    // A similar name is still a header placement.
    Rule::from_json(override_rule("X-HTTP-Method-Override-Reason").as_bytes()).unwrap();
}

/// Ledger #5345: a rule stored before the check reads back, and the door refuses each use
/// of it with a sentence that says why, before the secret is asked for or anything sent.
#[test]
fn override_05_a_stored_rule_placing_a_secret_in_one_is_refused_at_use() {
    let weather = generated("wx_");
    for listed in OVERRIDES {
        let mut stored: serde_json::Value = serde_json::from_str(&override_rule(listed)).unwrap();
        let object = stored.as_object_mut().unwrap();
        object.insert("version".into(), 1.into());
        object.insert("writer".into(), "urn:example:alice".into());
        object.insert("approval".into(), "single-operator".into());
        let stored = StoredRule::from_json(stored.to_string().as_bytes()).unwrap();
        let mut setup = Setup::new().secret("weather-key", &weather);
        setup.rules = vec![];
        let world = setup.build(always_ok());
        world
            .store
            .put(
                stored.rule,
                None,
                "urn:example:alice",
                Approval::SingleOperator,
            )
            .unwrap()
            .unwrap();
        let headers = format!("{listed}: urn:secret:weather-key");
        let error = block_on(world.kernel.issue(
            request(
                Method::Get,
                &[
                    ("url", "https://weather.example.com/v2/today"),
                    ("headers", headers.as_str()),
                ],
            ),
            &everything(),
        ))
        .map(|_| ())
        .unwrap_err();
        let text = detail(&error);
        assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
        assert!(text.contains(listed), "{text}");
        assert!(text.contains("rewrite any such rule"), "{text}");
        assert!(text.contains("nothing was sent"), "{text}");
        assert!(!text.contains('`'), "{text}");
        assert!(!text.contains(&weather));
        assert_eq!(sent(&world), 0);
        assert_eq!(world.secrets.fetched.load(Ordering::SeqCst), 0);
    }
}

/// ACCESSIBILITY.md: every refusal the door writes is a sentence without backticks.
#[test]
fn door_refusals_are_sentences_without_backticks() {
    // Every error detail every body was answered, a sentence without backticks.
    let mut details = Vec::new();
    for body in EVERY_OTHER {
        let mut seen = Seen::default();
        body(&mut seen);
        details.extend(seen.details);
    }
    assert!(details.len() > 80, "{} details", details.len());
    // The kernel's own floor refusal ("declared by …") is core's text, recorded as a Fail
    // row in ACCESSIBILITY.md; every other detail is the door's.
    for text in details.iter().filter(|t| !t.contains("(declared by `")) {
        assert!(!text.contains('`'), "{text}");
    }
    // The door's own text: the error lines recorded by `Seen::issue` that come from
    // the door, read through `detail` by re-running the refusals.
    let github = generated("ghp_");
    let world = Setup::new()
        .secret("github-token", &github)
        .build(redirect_to("http://api.example.com/x?y"));
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
    ]);
    for args in [
        vec![
            ("url", "https://api.example.com/repos/ikigai-rs/start"),
            ("authorization", "urn:secret:github-token"),
        ],
        vec![
            ("url", "https://api.example.com/orgs"),
            ("authorization", "urn:secret:github-token"),
        ],
        vec![("url", "https://api.example.com/repos/urn:secret:x")],
    ] {
        let error = block_on(world.kernel.issue(request(Method::Get, &args), &cap))
            .map(|_| ())
            .unwrap_err();
        let text = detail(&error);
        assert!(!text.contains('`'), "{text}");
        assert!(
            text.chars().next().unwrap().is_lowercase() && text.len() > 30,
            "{text}"
        );
    }
    let lines = world.audit.lines.lock().unwrap();
    for line in lines.iter() {
        assert!(!line.to_string().contains('`'));
    }
}

// ---------------------------------------------------------------------------------
// Test 12: conformance
// ---------------------------------------------------------------------------------

const SPACE_LABEL: &str = "ikigai_http::egress::door_space(transport, rules, secrets, audit)";

#[test]
fn test_12_the_door_space_conforms() {
    let github = generated("ghp_");
    let mut setup = Setup::new().secret("github-token", &github);
    setup.rules = vec![
        r#"{"id":"all-methods","secret":"urn:secret:github-token",
        "placement":{"authorization":"bearer"},"host":"api.example.com",
        "methods":["GET","HEAD","POST","PUT","PATCH","DELETE","PROPFIND","REPORT"],
        "path":"/repos"}"#,
    ];
    let world = setup.build(Box::new(|_| Ok(ok(b"{}", &[]))));
    let space: Arc<EndpointSpace> = Arc::new(door_space(
        world.wire.clone(),
        world.store.clone(),
        world.secrets.clone(),
        world.audit.clone(),
    ));
    let kernel = Kernel::new(space.clone())
        .with_clock(Arc::new(FixedClock(AtomicU64::new(1_800_000_000_000))));
    let cap = caller(&[
        "urn:cap:net:api.example.com",
        "urn:cap:secret:use:github-token",
        "urn:cap:kernel:cut",
    ]);
    let mut suite = Suite::new()
        .required_on_mutating()
        .body_space(space.clone())
        .host_named_space(SPACE_LABEL, space.clone());
    for method in Method::ALL {
        let id = ikigai_http::egress::door_id(method);
        let mut fixture = Fixture::new(id.clone(), method.verb())
            .arg("url", "https://api.example.com/repos/ikigai-rs/x")
            .arg("authorization", "urn:secret:github-token")
            .capability(cap.clone());
        if !matches!(method, Method::Get | Method::Head) {
            fixture = fixture.arg("content", "{}");
        }
        suite = suite.fixture(fixture);
        // The suite holds `live` to the cacheable verbs only: GET and HEAD. The writes
        // are never cached either (their answers keep `Always`), which test 6 shows.
        if matches!(method, Method::Get | Method::Head) {
            suite = suite.live(id);
        }
    }
    let report: Report = suite.run_blocking(&kernel);
    eprintln!("{report}");
    report.assert_clean();
    assert_eq!(report.endpoints, 8, "{report}");
    assert_eq!(report.of(Check::Enforced).count(), 0, "{report}");
    assert_eq!(report.of(Check::Authority).count(), 0, "{report}");
    assert_eq!(report.declared.live.len(), 2, "{report}");
    assert!(report.declared.opted_out.is_empty(), "{report}");
    let mut seen = Seen::default();
    seen.forbid(&github, None);
    seen.add(format!("{report}"));
    seen.record(&world);
    seen.assert_clean();
}
