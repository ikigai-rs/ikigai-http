//! The doubles the OAuth 2 tests share: a mock authorization server and API answered in
//! this process, a clock the test moves, an audit that keeps every line, and a harness
//! that mounts the egress door over a `TokenSource`.
//!
//! **Test secrets are generated per run** (from the standard library's randomly keyed
//! hasher), so no client secret or token appears in these files.

#![allow(dead_code)]

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use ikigai_core::{ArgRef, Capability, Clock, Error, Iri, Kernel, Request, Result, Time, Verb};
use ikigai_http::egress::{
    door_space, Approval, EgressAudit, MemoryRuleStore, Rule, RuleStore, Secret, SecretSource,
    UseLine,
};
use ikigai_http::oauth::{TokenClient, TokenSource};
use ikigai_http::{base64, HttpRequest, HttpResponse, HttpTransport};

pub const TOKEN_URL: &str = "https://auth.example.com/oauth/token";
pub const CLIENT_ID: &str = "billing-agent";
pub const API_URL: &str = "https://api.example.com/invoices";
pub const DEVICE_URL: &str = "https://auth.example.com/oauth/device";
/// What the mock server writes in an error's description, besides every value it knows.
pub const SERVER_TEXT: &str = "server-text-that-must-not-reach-anyone";

pub fn generated(prefix: &str) -> String {
    let mut text = String::from(prefix);
    for _ in 0..2 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write(prefix.as_bytes());
        text.push_str(&format!("{:016x}", hasher.finish()));
    }
    text
}

pub fn b64(text: &str) -> String {
    base64::encode(text.as_bytes())
}

pub fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The form body's value for `key`, decoded.
pub fn form_value(request: &HttpRequest, key: &str) -> Option<String> {
    url::form_urlencoded::parse(&request.body)
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

// ---------------------------------------------------------------------------------
// The clock
// ---------------------------------------------------------------------------------

#[derive(Default)]
pub struct MovingClock(AtomicU64);

impl MovingClock {
    pub fn advance_secs(&self, secs: u64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
    pub fn advance_millis(&self, millis: u64) {
        self.0.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for MovingClock {
    fn now(&self) -> Time {
        Time(1_800_000_000_000 + self.0.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------------
// The mock authorization server and API
// ---------------------------------------------------------------------------------

/// How the token endpoint answers.
#[derive(Clone)]
pub enum Mode {
    /// A Bearer token, with `expires_in` when given.
    Issue(Option<u64>),
    /// A DPoP-bound token.
    Dpop,
    /// An error response with this status and code; its description echoes every value
    /// the server knows, so a test can see that none reaches an error.
    Fail(u16, &'static str),
    /// A server for sign-ins: the device authorization endpoint, and a token endpoint
    /// whose device grant answers from the script, one step per poll (`pending`,
    /// `slow_down`, `access_denied`, `expired_token`, `issue`; `pending` once it runs out).
    /// Refresh tokens it issues rotate as in `Rotate`.
    SignIn,
    /// HTTP 307 to another host.
    Redirect,
    /// HTTP 200 that is not JSON.
    Garbage,
    /// The refresh grant with rotation: each refresh token is good once; a second use
    /// answers `invalid_grant`.
    Rotate { expires_in: u64 },
    /// The refresh grant without rotation: the answer carries no refresh token.
    NoRotate { expires_in: u64 },
    /// A busy or failing server: this status, an HTML body that echoes every value the
    /// server knows, and a `Retry-After` when given.
    Busy(u16, Option<&'static str>),
}

pub struct Server {
    mode: Mode,
    slow: bool,
    late: usize,
    down_once: AtomicBool,
    pub client_secret: Mutex<String>,
    issued: Mutex<Vec<String>>,
    refresh_issued: Mutex<Vec<String>>,
    /// Refresh tokens the server accepts once.
    refresh_live: Mutex<Vec<String>>,
    token_requests: Mutex<Vec<HttpRequest>>,
    /// The device grant's answers, one per poll.
    pub script: Mutex<std::collections::VecDeque<&'static str>>,
    /// Device codes, authorization codes and verifiers this server handed out or saw.
    pub codes: Mutex<Vec<String>>,
    pub device_requests: Mutex<Vec<HttpRequest>>,
    /// Fields that replace the device authorization answer's own.
    pub device_fields: Mutex<serde_json::Map<String, serde_json::Value>>,
    /// The device authorization endpoint answers 503 with this `Retry-After` when set.
    pub device_busy: AtomicBool,
    /// How the authorization code exchange answers instead of issuing: `dpop`,
    /// `no_refresh`, `refuse` (an error whose description is the server's own text,
    /// [`SERVER_TEXT`], and every value it knows) or `down`.
    pub exchange: Mutex<Option<&'static str>>,
    /// What the token endpoint answers instead of anything else, when set.
    pub canned_token: Mutex<Option<Canned>>,
    /// What the device authorization endpoint answers instead, when set.
    pub canned_device: Mutex<Option<Canned>>,
    /// Authorization codes not yet used: code, its S256 challenge and redirect address.
    granted: Mutex<Vec<(String, String, String)>>,
    api_requests: Mutex<Vec<HttpRequest>>,
    other: Mutex<usize>,
    /// Token requests the transport is carrying now, and the most at one moment.
    in_flight: AtomicUsize,
    most_in_flight: AtomicUsize,
}

/// Counts a token request in flight until it is dropped, finished or not.
struct InFlight<'a>(&'a Server);

impl<'a> InFlight<'a> {
    fn new(server: &'a Server) -> Self {
        let now = server.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        server.most_in_flight.fetch_max(now, Ordering::SeqCst);
        InFlight(server)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    fn with_mode(mode: Mode) -> Self {
        Server {
            mode,
            slow: false,
            late: 0,
            down_once: AtomicBool::new(false),
            client_secret: Mutex::new(String::new()),
            issued: Mutex::default(),
            refresh_issued: Mutex::default(),
            refresh_live: Mutex::default(),
            token_requests: Mutex::default(),
            script: Mutex::default(),
            codes: Mutex::default(),
            device_requests: Mutex::default(),
            device_fields: Mutex::default(),
            device_busy: AtomicBool::new(false),
            exchange: Mutex::default(),
            canned_token: Mutex::default(),
            canned_device: Mutex::default(),
            granted: Mutex::default(),
            api_requests: Mutex::default(),
            other: Mutex::new(0),
            in_flight: AtomicUsize::new(0),
            most_in_flight: AtomicUsize::new(0),
        }
    }
    pub fn issuing(expires_in: u64) -> Self {
        Self::with_mode(Mode::Issue(Some(expires_in)))
    }
    pub fn issuing_without_expiry() -> Self {
        Self::with_mode(Mode::Issue(None))
    }
    pub fn issuing_dpop() -> Self {
        Self::with_mode(Mode::Dpop)
    }
    pub fn failing(status: u16, code: &'static str) -> Self {
        Self::with_mode(Mode::Fail(status, code))
    }
    pub fn redirecting() -> Self {
        Self::with_mode(Mode::Redirect)
    }
    pub fn garbage() -> Self {
        Self::with_mode(Mode::Garbage)
    }
    /// A sign-in server whose device grant answers `script`.
    pub fn signing_in(script: &[&'static str]) -> Self {
        let server = Self::with_mode(Mode::SignIn);
        server.script.lock().unwrap().extend(script.iter().copied());
        server
    }
    pub fn rotating(expires_in: u64) -> Self {
        Self::with_mode(Mode::Rotate { expires_in })
    }
    pub fn not_rotating(expires_in: u64) -> Self {
        Self::with_mode(Mode::NoRotate { expires_in })
    }
    /// Yield once before each token answer, so callers asking at once overlap.
    pub fn slow(mut self) -> Self {
        self.slow = true;
        self
    }
    /// Answer each token request (spending a refresh token, issuing a token), then be
    /// pending for `polls` polls before the answer returns: a caller dropped after one
    /// poll never reads it, and callers polled meanwhile are still waiting.
    pub fn late(mut self, polls: usize) -> Self {
        self.late = polls;
        self
    }
    pub fn busy(status: u16, retry_after: Option<&'static str>) -> Self {
        Self::with_mode(Mode::Busy(status, retry_after))
    }
    /// The first token request fails at the transport.
    pub fn down_once(self) -> Self {
        self.down_once.store(true, Ordering::SeqCst);
        self
    }
    /// Make `token` a refresh token the server accepts once.
    pub fn accept_refresh(&self, token: &str) {
        self.refresh_live.lock().unwrap().push(token.to_string());
        self.refresh_issued.lock().unwrap().push(token.to_string());
    }

    pub fn token_requests(&self) -> Vec<HttpRequest> {
        self.token_requests.lock().unwrap().clone()
    }
    pub fn api_requests(&self) -> Vec<HttpRequest> {
        self.api_requests.lock().unwrap().clone()
    }
    /// The most token requests the transport carried at one moment.
    pub fn most_in_flight(&self) -> usize {
        self.most_in_flight.load(Ordering::SeqCst)
    }
    pub fn other_requests(&self) -> usize {
        *self.other.lock().unwrap()
    }
    pub fn issued(&self) -> Vec<String> {
        self.issued.lock().unwrap().clone()
    }
    pub fn refresh_issued(&self) -> Vec<String> {
        self.refresh_issued.lock().unwrap().clone()
    }

    /// Every value this server handed out or was given, for the leak checks.
    pub fn values(&self) -> Vec<String> {
        let mut all = self.issued();
        all.extend(self.refresh_issued());
        all.push(self.client_secret.lock().unwrap().clone());
        all.extend(self.codes.lock().unwrap().iter().cloned());
        all
    }

    fn json(status: u16, body: String) -> HttpResponse {
        HttpResponse {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.into_bytes().into(),
        }
    }

    fn issue(&self, expires_in: Option<u64>, refresh: Option<String>, kind: &str) -> HttpResponse {
        let token = generated("access-");
        self.issued.lock().unwrap().push(token.clone());
        let mut body = serde_json::json!({ "access_token": token, "token_type": kind });
        if let Some(seconds) = expires_in {
            body["expires_in"] = seconds.into();
        }
        if let Some(refresh) = refresh {
            body["refresh_token"] = refresh.into();
        }
        Self::json(200, body.to_string())
    }

    fn token_answer(&self, request: &HttpRequest) -> std::result::Result<HttpResponse, String> {
        if self.down_once.swap(false, Ordering::SeqCst) {
            return Err(format!(
                "connection reset while sending {}",
                String::from_utf8_lossy(&request.body)
            ));
        }
        let echo = self.values().join(" ");
        Ok(match &self.mode {
            Mode::Issue(expires_in) => self.issue(*expires_in, None, "Bearer"),
            Mode::Dpop => self.issue(Some(3600), None, "DPoP"),
            Mode::Fail(status, code) => Self::json(
                *status,
                serde_json::json!({ "error": code, "error_description": echo }).to_string(),
            ),
            Mode::Redirect => HttpResponse {
                status: 307,
                headers: vec![(
                    "Location".into(),
                    "https://elsewhere.example.net/token".into(),
                )],
                body: Vec::new().into(),
            },
            Mode::Busy(status, retry_after) => HttpResponse {
                status: *status,
                headers: [("Content-Type".to_string(), "text/html".to_string())]
                    .into_iter()
                    .chain(retry_after.map(|v| ("Retry-After".to_string(), v.to_string())))
                    .collect(),
                body: format!("<html><p>Service Unavailable {echo}</p></html>")
                    .into_bytes()
                    .into(),
            },
            Mode::Garbage => HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: format!("<p>{echo}</p>").into_bytes().into(),
            },
            Mode::SignIn
                if form_value(request, "grant_type").as_deref()
                    == Some("urn:ietf:params:oauth:grant-type:device_code") =>
            {
                let known = form_value(request, "device_code")
                    .is_some_and(|code| self.codes.lock().unwrap().contains(&code));
                let step = if known {
                    self.script.lock().unwrap().pop_front().unwrap_or("pending")
                } else {
                    "invalid_grant"
                };
                let error = match step {
                    "issue" => return Ok(self.issue_refreshable()),
                    "dpop" => {
                        return Ok(self.issue(Some(3600), Some(generated("refresh-")), "DPoP"))
                    }
                    "no_refresh" => return Ok(self.issue(Some(3600), None, "Bearer")),
                    "down" => return Err(format!("connection reset {echo}")),
                    busy if busy.starts_with("busy") => {
                        let after = busy.strip_prefix("busy:").unwrap_or("40");
                        return Ok(HttpResponse {
                            status: 503,
                            headers: vec![("Retry-After".into(), after.into())],
                            body: format!("<p>{echo}</p>").into_bytes().into(),
                        });
                    }
                    "pending" => "authorization_pending",
                    other => other,
                };
                Self::json(
                    400,
                    serde_json::json!({ "error": error, "error_description": echo }).to_string(),
                )
            }
            Mode::SignIn
                if form_value(request, "grant_type").as_deref() == Some("authorization_code") =>
            {
                let code = form_value(request, "code").unwrap_or_default();
                match *self.exchange.lock().unwrap() {
                    Some("dpop") => {
                        return Ok(self.issue(Some(3600), Some(generated("refresh-")), "DPoP"))
                    }
                    Some("no_refresh") => return Ok(self.issue(Some(3600), None, "Bearer")),
                    Some("down") => return Err(format!("connection reset {echo}")),
                    Some("refuse") => {
                        return Ok(Self::json(
                            400,
                            serde_json::json!({
                                "error": "invalid_request",
                                "error_description": format!("{SERVER_TEXT} {code} {echo}"),
                            })
                            .to_string(),
                        ))
                    }
                    _ => {}
                }
                let verifier = form_value(request, "code_verifier").unwrap_or_default();
                self.codes.lock().unwrap().push(verifier.clone());
                let redirect = form_value(request, "redirect_uri").unwrap_or_default();
                let mut granted = self.granted.lock().unwrap();
                let at = granted.iter().position(|(c, challenge, r)| {
                    *c == code
                        && *r == redirect
                        && ikigai_http::pkce::s256(&verifier).ok().as_ref() == Some(challenge)
                });
                match at {
                    Some(at) => {
                        granted.remove(at);
                        drop(granted);
                        self.issue_refreshable()
                    }
                    None => Self::json(
                        400,
                        serde_json::json!({ "error": "invalid_grant", "error_description": echo })
                            .to_string(),
                    ),
                }
            }
            Mode::Rotate { .. } | Mode::NoRotate { .. } | Mode::SignIn => {
                let expires_in = &match self.mode {
                    Mode::Rotate { expires_in } | Mode::NoRotate { expires_in } => expires_in,
                    _ => 3600,
                };
                let presented = form_value(request, "refresh_token").unwrap_or_default();
                let mut live = self.refresh_live.lock().unwrap();
                let Some(at) = live.iter().position(|t| *t == presented) else {
                    return Ok(Self::json(
                        400,
                        serde_json::json!({ "error": "invalid_grant", "error_description": echo })
                            .to_string(),
                    ));
                };
                if matches!(self.mode, Mode::Rotate { .. } | Mode::SignIn) {
                    live.remove(at);
                    let next = generated("refresh-");
                    live.push(next.clone());
                    self.refresh_issued.lock().unwrap().push(next.clone());
                    drop(live);
                    self.issue(Some(*expires_in), Some(next), "Bearer")
                } else {
                    drop(live);
                    self.issue(Some(*expires_in), None, "Bearer")
                }
            }
        })
    }
}

impl Server {
    /// An access token with a new refresh token the server accepts once.
    fn issue_refreshable(&self) -> HttpResponse {
        let next = generated("refresh-");
        self.refresh_live.lock().unwrap().push(next.clone());
        self.refresh_issued.lock().unwrap().push(next.clone());
        self.issue(Some(3600), Some(next), "Bearer")
    }

    /// The person signs in at the authorization endpoint: answer the address the browser
    /// comes back to, with a new code, the request's `state`, and `iss` when given.
    pub fn authorize(&self, address: &str, iss: Option<&str>) -> String {
        let url = url::Url::parse(address).unwrap();
        let get = |key: &str| {
            url.query_pairs()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned())
        };
        assert_eq!(get("response_type").as_deref(), Some("code"));
        assert_eq!(get("code_challenge_method").as_deref(), Some("S256"));
        let redirect = get("redirect_uri").unwrap();
        let code = generated("code-");
        self.codes.lock().unwrap().push(code.clone());
        self.granted.lock().unwrap().push((
            code.clone(),
            get("code_challenge").unwrap(),
            redirect.clone(),
        ));
        let mut back = url::Url::parse(&redirect).unwrap();
        back.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &get("state").unwrap());
        if let Some(iss) = iss {
            back.query_pairs_mut().append_pair("iss", iss);
        }
        back.to_string()
    }

    /// The device authorization endpoint (RFC 8628 section 3.2): a code good for 60
    /// seconds, polled every 5.
    fn device_answer(&self) -> HttpResponse {
        if self.device_busy.load(Ordering::SeqCst) {
            return HttpResponse {
                status: 503,
                headers: vec![],
                body: Vec::new().into(),
            };
        }
        let device_code = generated("device-");
        self.codes.lock().unwrap().push(device_code.clone());
        let mut answer = serde_json::json!({
            "device_code": device_code,
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://auth.example.com/device",
            "expires_in": 60,
            "interval": 5,
        });
        for (key, value) in self.device_fields.lock().unwrap().iter() {
            answer[key] = value.clone();
        }
        Self::json(200, answer.to_string())
    }
}

/// An answer set by a test, for every request to one endpoint. `ECHO` in its body or
/// headers becomes [`SERVER_TEXT`] and every value the server knows.
#[derive(Clone, Debug)]
pub enum Canned {
    Answer(u16, Vec<(&'static str, String)>, String),
    /// The transport fails, with every value in its text.
    Down,
}

impl Server {
    /// The canned answer for this request, when one is set; the codes and verifier the
    /// request carries are kept for the leak checks first.
    fn canned(
        &self,
        canned: &Mutex<Option<Canned>>,
        request: &HttpRequest,
    ) -> Option<std::result::Result<HttpResponse, String>> {
        let canned = canned.lock().unwrap().clone()?;
        for key in ["code", "code_verifier", "device_code"] {
            if let Some(value) = form_value(request, key) {
                self.codes.lock().unwrap().push(value);
            }
        }
        let echo = format!("{SERVER_TEXT} {}", self.values().join(" "));
        Some(match canned {
            Canned::Down => Err(format!("connection reset {echo}")),
            Canned::Answer(status, headers, body) => Ok(HttpResponse {
                status,
                headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.replace("ECHO", &echo)))
                    .collect(),
                body: body.replace("ECHO", &echo).into_bytes().into(),
            }),
        })
    }
}

/// A future that is pending once, so a caller that holds a lock across it lets the
/// others reach the lock.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[async_trait]
impl HttpTransport for Server {
    async fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, String> {
        if request.url == TOKEN_URL {
            let _in_flight = InFlight::new(self);
            if self.slow {
                YieldOnce(false).await;
            }
            let answer = match self.canned(&self.canned_token, &request) {
                Some(answer) => answer,
                None => self.token_answer(&request),
            };
            self.token_requests.lock().unwrap().push(request);
            for _ in 0..self.late {
                YieldOnce(false).await;
            }
            return answer;
        }
        if request.url == DEVICE_URL {
            if self.slow {
                YieldOnce(false).await;
            }
            let answer = match self.canned(&self.canned_device, &request) {
                Some(answer) => answer,
                None => Ok(self.device_answer()),
            };
            self.device_requests.lock().unwrap().push(request);
            return answer;
        }
        if request.url.starts_with(API_URL) {
            self.api_requests.lock().unwrap().push(request);
            return Ok(HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: b"[\"invoice\"]".to_vec().into(),
            });
        }
        *self.other.lock().unwrap() += 1;
        Err("no such host".into())
    }
}

// ---------------------------------------------------------------------------------
// The host's own secrets and audit
// ---------------------------------------------------------------------------------

pub struct Secrets(HashMap<String, String>);

impl SecretSource for Secrets {
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        Ok(self.0.get(name).map(|v| Secret::new(v.as_bytes().to_vec())))
    }
}

#[derive(Default)]
pub struct Log(pub Mutex<Vec<String>>);

impl EgressAudit for Log {
    fn write(&self, line: &UseLine) -> Result<()> {
        self.0.lock().unwrap().push(format!("{line} {line:?}"));
        Ok(())
    }
}

// ---------------------------------------------------------------------------------
// The harness
// ---------------------------------------------------------------------------------

pub struct Harness {
    pub server: Arc<Server>,
    pub clock: Arc<MovingClock>,
    pub tokens: Arc<TokenSource>,
    pub log: Arc<Log>,
    pub rules: Arc<MemoryRuleStore>,
    pub client_secret: String,
    pub plain_key: String,
    kernel: Kernel,
    seen: Mutex<Vec<String>>,
}

fn rule(text: &str) -> Rule {
    Rule::from_json(text.as_bytes()).unwrap()
}

const API_RULE: &str = r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#;
const QUERY_RULE: &str = r#"{"id": "billing-api-query", "secret": "urn:secret:billing-api",
    "placement": {"query": "access_token"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#;
pub const CLIENT_SECRET_RULE: &str = r#"{"id": "billing-client-secret", "secret":
    "urn:secret:billing-client-secret", "placement": {"authorization": "basic", "user":
    "billing-agent"}, "host": "auth.example.com", "methods": ["POST"], "path": "/oauth/token"}"#;
const PLAIN_RULE: &str = r#"{"id": "plain-key", "secret": "urn:secret:plain-key",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#;

impl Harness {
    fn build(client: TokenClient, server: Server, rules: &[&str]) -> Self {
        Self::build_with(server, rules, |source| {
            source.with_client("urn:secret:billing-api", client)
        })
    }

    pub fn build_with(
        server: Server,
        rules: &[&str],
        register: impl FnOnce(TokenSource) -> TokenSource,
    ) -> Self {
        let client_secret = generated("client-secret-");
        let plain_key = generated("plain-key-");
        *server.client_secret.lock().unwrap() = client_secret.clone();
        let server = Arc::new(server);
        let store = Arc::new(MemoryRuleStore::new());
        for text in rules {
            store
                .put(
                    rule(text),
                    None,
                    "urn:agent:operator",
                    Approval::SingleOperator,
                )
                .unwrap();
        }
        let secrets = Arc::new(Secrets(HashMap::from([
            ("billing-client-secret".to_string(), client_secret.clone()),
            ("plain-key".to_string(), plain_key.clone()),
        ])));
        let clock = Arc::new(MovingClock::default());
        let tokens = Arc::new(register(TokenSource::new(
            secrets,
            server.clone(),
            store.clone() as Arc<dyn RuleStore>,
            clock.clone(),
        )));
        let log = Arc::new(Log::default());
        let kernel = Kernel::new(Arc::new(door_space(
            server.clone(),
            store.clone(),
            tokens.clone(),
            log.clone(),
        )));
        Harness {
            server,
            clock,
            tokens,
            log,
            rules: store,
            client_secret,
            plain_key,
            kernel,
            seen: Mutex::default(),
        }
    }

    pub fn new(client: TokenClient, server: Server) -> Self {
        Self::build(client, server, &[API_RULE, CLIENT_SECRET_RULE, PLAIN_RULE])
    }

    pub fn without_client_secret_rule(client: TokenClient, server: Server) -> Self {
        Self::build(client, server, &[API_RULE, PLAIN_RULE])
    }

    pub fn with_query_rule(client: TokenClient, server: Server) -> Self {
        Self::build(client, server, &[QUERY_RULE, CLIENT_SECRET_RULE])
    }

    pub fn agent(&self) -> Capability {
        Capability::scoped([
            "urn:cap:secret:use:billing-api",
            "urn:cap:secret:use:plain-key",
            "urn:cap:net:api.example.com",
        ])
        .with_principal("urn:agent:billing")
        .unwrap()
    }

    pub fn agent_without_use_grant(&self) -> Capability {
        Capability::scoped(["urn:cap:net:api.example.com"])
            .with_principal("urn:agent:billing")
            .unwrap()
    }

    async fn issue(&self, cap: &Capability, url: &str, auth: Option<&str>) -> Result<Vec<u8>> {
        let mut request = Request::new(Verb::Source, Iri::parse("urn:http:egress:get").unwrap())
            .with_arg("url", ArgRef::Inline(url.as_bytes().to_vec()));
        if let Some(auth) = auth {
            request = request.with_arg("authorization", ArgRef::Inline(auth.as_bytes().to_vec()));
        }
        let answer = self.kernel.issue(request, cap).await;
        match answer {
            Ok(repr) => {
                self.seen.lock().unwrap().push(format!(
                    "{:?} {}",
                    repr,
                    String::from_utf8_lossy(&repr.bytes)
                ));
                Ok(repr.bytes.to_vec())
            }
            Err(error) => {
                self.saw_error(&error);
                Err(error)
            }
        }
    }

    /// GET the API with the access token, by reference.
    pub async fn get(&self, cap: &Capability) -> Result<Vec<u8>> {
        self.issue(cap, API_URL, Some("urn:secret:billing-api"))
            .await
    }

    pub async fn get_by_query(&self, cap: &Capability) -> Result<Vec<u8>> {
        self.issue(
            cap,
            &format!("{API_URL}?access_token=urn:secret:billing-api"),
            None,
        )
        .await
    }

    pub async fn get_with_plain_secret(&self, cap: &Capability) -> Result<Vec<u8>> {
        self.issue(cap, API_URL, Some("urn:secret:plain-key")).await
    }

    pub fn saw_error(&self, error: &Error) {
        self.seen.lock().unwrap().push(format!("{error} {error:?}"));
    }

    pub fn saw(&self, text: String) {
        self.seen.lock().unwrap().push(text);
    }

    /// No answer, error, log line or `Debug` holds a token, the client secret or any
    /// refresh token, raw or in base64.
    pub fn assert_nothing_seen_holds_a_value(&self) {
        let mut seen = self.seen.lock().unwrap().clone();
        seen.extend(self.log.0.lock().unwrap().iter().cloned());
        seen.push(format!("{:?}", self.tokens));
        let mut values = self.server.values();
        values.push(self.client_secret.clone());
        for value in values.iter().filter(|v| !v.is_empty()) {
            for text in &seen {
                assert!(!text.contains(value.as_str()), "a value reached: {text}");
                assert!(
                    !text.contains(&b64(value)),
                    "a value's base64 reached: {text}"
                );
            }
        }
        assert!(!seen.is_empty());
    }
}
