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
    ArgRef, Capability, Clock, Endpoint, EndpointSpace, Error, Exact, Expiry, Invocation, Iri,
    Kernel, Representation, Request, Result, Time, TraceEvent, Tracer, Verb,
};
use ikigai_http::egress::{
    door_iri, door_space, door_space_with, Approval, EgressAudit, MemoryRuleStore, Outcome,
    Proposal, Rule, RuleStore, Secret, SecretSource, StoredRule, UseLine,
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
    values: Vec<(String, Vec<String>)>,
}

impl Seen {
    fn add(&mut self, text: impl Into<String>) {
        self.texts.push(text.into());
    }

    /// The value and every encoding the scrubber knows, for a value placed under `user`
    /// (Basic) or alone.
    fn forbid(&mut self, value: &str, basic_user: Option<&str>) {
        let mut forms = vec![
            value.to_string(),
            base64::encode(value.as_bytes()),
            percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC)
                .to_string(),
        ];
        let json = serde_json::to_string(value).unwrap();
        forms.push(json[1..json.len() - 1].to_string());
        if let Some(user) = basic_user {
            forms.push(auth::basic(user, value).unwrap().credentials().to_string());
            forms.push(auth::basic(value, "").unwrap().credentials().to_string());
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
            for (_, forms) in &self.values {
                for form in forms {
                    assert!(
                        !text.contains(form.as_str()),
                        "a secret or an encoding of it reached what a caller sees ({} bytes of \
                         text, {} bytes of encoding)",
                        text.len(),
                        form.len()
                    );
                }
            }
        }
    }

    fn absorb(&mut self, other: Seen) {
        self.texts.extend(other.texts);
        self.values.extend(other.values);
    }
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
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");

    // Larger than the limit: refused, never served cut short.
    let mut setup = Setup::new().secret("github-token", &github);
    setup.limit = Some(64);
    let text = body.clone();
    let world = setup.build(Box::new(move |_| Ok(ok(text.as_bytes(), &[]))));
    let error = seen
        .issue(&world, request(Method::Get, &args), &cap)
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
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("connection refused"), "{text}");
        assert!(!text.contains('`'), "{text}");
    }
    let lines = world.audit.lines.lock().unwrap();
    assert_eq!(
        lines.last().unwrap().outcome,
        Outcome::Refused("unavailable")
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
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(
        detail(&error).contains("github-api-read, github-basic"),
        "{error}"
    );
    assert_eq!(world.secrets.fetched.load(Ordering::SeqCst), 0);
    assert_eq!(sent(&world), 0);

    // No rule names it at all: NotFound. The secret absent from the store: NotFound.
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
        .unwrap_err();
    assert!(matches!(error, Error::NotFound(_)), "{error}");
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
        .unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(detail(&error).contains("shorter than 16 bytes"), "{error}");
    assert_eq!(sent(&world), 0);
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

const EVERY_OTHER: [fn(&mut Seen); 11] = [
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
    let error = block_on(kernel.issue(read.clone(), &user)).unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(!error.to_string().contains(&value));
    // Even beside some read grant, the use grant does not reach this name.
    let other = caller(&[
        "urn:cap:secret:use:github-token",
        "urn:cap:secret:read:another-secret",
    ]);
    let error = block_on(kernel.issue(read, &other)).unwrap_err();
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

/// ACCESSIBILITY.md: every refusal the door writes is a sentence without backticks.
#[test]
fn door_refusals_are_sentences_without_backticks() {
    let mut texts = Vec::new();
    for body in EVERY_OTHER {
        let mut seen = Seen::default();
        body(&mut seen);
        texts.extend(seen.texts);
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
        let error = block_on(world.kernel.issue(request(Method::Get, &args), &cap)).unwrap_err();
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
