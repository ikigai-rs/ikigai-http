//! Egress rules (ledger #5305): one test per row of the design's rule section
//! (`docs/egress-credentials.md`, "The rule"), one per kind of widening, and the
//! rule endpoints' writes: proposals proven by a second request, the one-operator
//! switch, version conflicts, two writers at once, and caching.
//!
//! No secret is read or sent here: a rule names a secret, it never holds one. The
//! principals are made-up `urn:example:` IRIs.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ikigai_conformance::race::{Call, Race};
use ikigai_core::{
    ArgRef, Capability, Clock, ContentId, Error, Iri, Kernel, Representation, Request, Time, Verb,
};
use ikigai_http::egress::{
    covers, rule_space, widening, Approval, Echo, MemoryRuleStore, Placement, Position, Proposal,
    Review, Rule, RuleStore, StoredRule, Uncovered, Use, Widening,
};
use ikigai_http::Method;
use serde_json::{json, Value};

// ---------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------

const ALICE: &str = "urn:example:alice";
const BOB: &str = "urn:example:bob";
const CAROL: &str = "urn:example:carol";

/// The rule the design's example shows, without its record fields.
fn base() -> Value {
    json!({
        "id": "github-api-read",
        "secret": "urn:secret:github-token",
        "placement": { "authorization": "bearer" },
        "host": "api.github.com",
        "port": 443,
        "methods": ["GET", "HEAD"],
        "path": "/repos/ikigai-rs",
        "echo": "refuse",
        "valid_from": "2026-11-14T00:00:00Z",
        "valid_until": "2027-02-14T00:00:00Z",
        "owner": "urn:example:brian",
        "reason": "The triage agent reads issues and pull requests in ikigai-rs."
    })
}

fn with(mut value: Value, field: &str, new: Value) -> Value {
    value[field] = new;
    value
}

fn without(mut value: Value, field: &str) -> Value {
    value.as_object_mut().unwrap().remove(field);
    value
}

fn rule(value: &Value) -> Rule {
    Rule::from_json(value.to_string().as_bytes()).expect("a valid rule")
}

fn refused(value: &Value) -> String {
    Rule::from_json(value.to_string().as_bytes())
        .expect_err("the rule is refused")
        .to_string()
}

fn millis(rfc3339: &str) -> Time {
    let at = time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
        .unwrap();
    Time::from_millis((at.unix_timestamp_nanos() / 1_000_000) as u64)
}

/// A clock the test moves.
#[derive(Clone)]
struct Moving(Arc<AtomicU64>);

impl Moving {
    fn at(rfc3339: &str) -> Self {
        Moving(Arc::new(AtomicU64::new(millis(rfc3339).as_millis())))
    }
    fn set(&self, rfc3339: &str) {
        self.0.store(millis(rfc3339).as_millis(), Ordering::SeqCst);
    }
}

impl Clock for Moving {
    fn now(&self) -> Time {
        Time::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// A request the base rule covers, at a time inside its window.
fn request() -> Use<'static> {
    Use::new(
        "github-token",
        Position::Authorization,
        Method::Get,
        "api.github.com",
        443,
        "/repos/ikigai-rs/ikigai-http/issues",
        Some(millis("2026-12-01T00:00:00Z")),
    )
}

// ---------------------------------------------------------------------------------
// The rule section, row by row
// ---------------------------------------------------------------------------------

#[test]
fn the_design_example_parses_and_round_trips() {
    let parsed = rule(&base());
    assert_eq!(parsed.id(), "github-api-read");
    assert_eq!(parsed.secret(), "github-token");
    assert_eq!(parsed.secret_iri(), "urn:secret:github-token");
    assert_eq!(parsed.placement(), &Placement::Bearer);
    assert_eq!(covers(&parsed, &request()), Ok(()));
    let again = Rule::from_json(parsed.to_json().as_bytes()).unwrap();
    assert_eq!(again, parsed, "to_json is the text a caller writes");
}

#[test]
fn row_id_is_lowercase_letters_digits_and_hyphens_never_a_leading_hyphen() {
    for good in ["a", "0", "github-api-read", "a-1-b"] {
        rule(&with(base(), "id", json!(good)));
    }
    for bad in ["", "-x", "Upper", "a_b", "a.b", "a b", &"a".repeat(65)] {
        let text = refused(&with(base(), "id", json!(bad)));
        assert!(text.contains("id must be"), "{bad:?}: {text}");
    }
    assert!(refused(&without(base(), "id")).contains("no id"));
}

#[test]
fn row_version_and_the_other_record_fields_are_never_written_by_a_caller() {
    for (field, value) in [
        ("version", json!(3)),
        ("writer", json!(ALICE)),
        ("approval", json!("second-person")),
    ] {
        let text = refused(&with(base(), field, value));
        assert!(text.contains("recorded by the store"), "{field}: {text}");
    }
    let text = refused(&with(base(), "approver", json!(BOB)));
    assert!(text.contains("second person approves a proposal"), "{text}");
}

#[test]
fn row_secret_is_a_urn_secret_reference_whose_name_never_starts_with_a_hyphen() {
    rule(&with(base(), "secret", json!("urn:secret:maps.key_2")));
    for bad in [
        "github-token",
        "urn:secret:",
        "urn:secret:-github-token",
        "urn:secret:a b",
        "urn:secret:a/b",
    ] {
        let text = refused(&with(base(), "secret", json!(bad)));
        assert!(text.contains("secret must be"), "{bad}: {text}");
    }
    let parsed = rule(&base());
    let other = {
        let mut r = request();
        r.secret = "other-token";
        r
    };
    assert_eq!(covers(&parsed, &other), Err(Uncovered::Secret));
}

#[test]
fn row_placement_is_exactly_one_of_five_forms() {
    let forms = [
        (json!({"authorization": "bearer"}), Placement::Bearer),
        (
            json!({"authorization": "basic", "user": "jira-bot"}),
            Placement::Basic {
                user: "jira-bot".into(),
            },
        ),
        (
            json!({"authorization": "basic", "user_is_secret": true}),
            Placement::BasicUserIsSecret,
        ),
        (
            json!({"header": "X-Api-Key"}),
            Placement::Header("X-Api-Key".into()),
        ),
        (json!({"query": "key"}), Placement::Query("key".into())),
    ];
    for (text, expected) in forms {
        assert_eq!(
            rule(&with(base(), "placement", text)).placement(),
            &expected,
            "parsed"
        );
    }
    for bad in [
        json!("bearer"),
        json!({}),
        json!({"authorization": "digest"}),
        json!({"authorization": "bearer", "user": "x"}),
        json!({"authorization": "basic"}),
        json!({"authorization": "basic", "user": "a:b"}),
        json!({"authorization": "basic", "user_is_secret": false}),
        json!({"header": "X Api"}),
        json!({"header": "Authorization"}),
        json!({"header": "host"}),
        json!({"header": "X-Api-Key", "query": "key"}),
        json!({"query": "a&b"}),
        json!({"query": ""}),
    ] {
        Rule::from_json(
            with(base(), "placement", bad.clone())
                .to_string()
                .as_bytes(),
        )
        .expect_err(&bad.to_string());
    }
}

#[test]
fn row_placement_decides_which_position_a_rule_covers() {
    let bearer = rule(&base());
    let basic = rule(&with(
        base(),
        "placement",
        json!({"authorization": "basic", "user": "u"}),
    ));
    let header = rule(&with(base(), "placement", json!({"header": "X-Api-Key"})));
    let query = rule(&with(base(), "placement", json!({"query": "key"})));
    // Bearer and basic both fill Authorization.
    assert_eq!(covers(&bearer, &request()), Ok(()));
    assert_eq!(covers(&basic, &request()), Ok(()));
    let at = |position| {
        let mut r = request();
        r.position = position;
        r
    };
    assert_eq!(
        covers(&bearer, &at(Position::Header("X-Api-Key"))),
        Err(Uncovered::Position)
    );
    // A header name ignores ASCII case; a query parameter name does not.
    assert_eq!(covers(&header, &at(Position::Header("x-api-key"))), Ok(()));
    assert_eq!(
        covers(&header, &at(Position::Header("X-Other"))),
        Err(Uncovered::Position)
    );
    assert_eq!(covers(&query, &at(Position::Query("key"))), Ok(()));
    assert_eq!(
        covers(&query, &at(Position::Query("KEY"))),
        Err(Uncovered::Position)
    );
    assert_eq!(
        covers(&query, &at(Position::Authorization)),
        Err(Uncovered::Position)
    );
}

#[test]
fn row_host_is_exact_and_normalized_as_the_net_acl_normalizes() {
    let parsed = rule(&with(base(), "host", json!("API.GitHub.com.")));
    assert_eq!(parsed.host(), "api.github.com");
    for spelling in ["api.github.com", "API.GITHUB.COM", "api.github.com."] {
        let r = {
            let mut r = request();
            r.host = spelling;
            r
        };
        assert_eq!(covers(&parsed, &r), Ok(()), "{spelling}");
    }
    for other in ["github.com", "x.api.github.com", "api.github.com.evil.com"] {
        let r = {
            let mut r = request();
            r.host = other;
            r
        };
        assert_eq!(covers(&parsed, &r), Err(Uncovered::Host), "{other}");
    }
    // An internationalized name compares in its A-label form, as the net ACL does.
    let idn = rule(&with(base(), "host", json!("bücher.de")));
    assert_eq!(idn.host(), "xn--bcher-kva.de");
    let r = {
        let mut r = request();
        r.host = "BÜCHER.de";
        r
    };
    assert_eq!(covers(&idn, &r), Ok(()));
    // An IP literal in canonical form.
    let ip = rule(&with(base(), "host", json!("[0:0::1]")));
    assert_eq!(ip.host(), "[::1]");
    let r = {
        let mut r = request();
        r.host = "[::1]";
        r
    };
    assert_eq!(covers(&ip, &r), Ok(()));
    // Globs are not allowed, and neither is a host that does not parse.
    for bad in ["*.github.com", "api.*.com", "", "api.github.com:443", "a b"] {
        let text = refused(&with(base(), "host", json!(bad)));
        assert!(text.contains("host"), "{bad}: {text}");
    }
}

#[test]
fn row_port_defaults_to_443_and_matches_exactly() {
    let default = rule(&without(base(), "port"));
    assert_eq!(default.port(), 443);
    let r = {
        let mut r = request();
        r.port = 8443;
        r
    };
    assert_eq!(covers(&default, &r), Err(Uncovered::Port));
    let other = rule(&with(base(), "port", json!(8443)));
    assert_eq!(covers(&other, &r), Ok(()));
    for bad in [json!(0), json!(65536), json!("443"), json!(-1)] {
        assert!(refused(&with(base(), "port", bad)).contains("port"));
    }
}

#[test]
fn row_methods_is_a_non_empty_set_of_method_tokens() {
    let parsed = rule(&base());
    for (method, expected) in [
        (Method::Get, Ok(())),
        (Method::Head, Ok(())),
        (Method::Post, Err(Uncovered::Method)),
        (Method::Delete, Err(Uncovered::Method)),
    ] {
        let r = {
            let mut r = request();
            r.method = method;
            r
        };
        assert_eq!(covers(&parsed, &r), expected, "{method:?}");
    }
    for bad in [json!([]), json!(["get"]), json!(["TRACE"]), json!("GET")] {
        assert!(refused(&with(base(), "methods", bad)).contains("method"));
    }
    let every = rule(&with(
        base(),
        "methods",
        json!(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "PROPFIND", "REPORT", "GET"]),
    ));
    assert_eq!(every.methods().len(), 8);
}

#[test]
fn row_path_is_a_prefix_matched_by_whole_segments_on_both_readings() {
    let parsed = rule(&with(base(), "path", json!("/api")));
    let at = |path| {
        let mut r = request();
        r.path = path;
        r
    };
    for inside in ["/api", "/api/", "/api/x", "/api/x/y"] {
        assert_eq!(covers(&parsed, &at(inside)), Ok(()), "{inside}");
    }
    for outside in [
        "/apixyz",
        "/",
        "/other/api",
        // The net ACL's decoded reading: this is /admin to an origin that decodes.
        "/api/..%2fadmin",
        "/api/../admin",
        // Both readings must pass, as in the net ACL: as written, %61pi is not api.
        "/%61pi/x",
    ] {
        assert_eq!(
            covers(&parsed, &at(outside)),
            Err(Uncovered::Path),
            "{outside}"
        );
    }
    let root = rule(&with(base(), "path", json!("/")));
    assert_eq!(covers(&root, &at("/anything/at/all")), Ok(()));
    for bad in [
        "api", "/a%2fb", "/a\\b", "/a?x=1", "/a#f", "/a/../b", "/./a", "/a b",
    ] {
        let text = refused(&with(base(), "path", json!(bad)));
        assert!(text.contains("path must"), "{bad}: {text}");
    }
    assert!(refused(&without(base(), "path")).contains("no path"));
}

#[test]
fn row_echo_is_refuse_by_default_or_redact() {
    assert_eq!(rule(&without(base(), "echo")).echo(), Echo::Refuse);
    assert_eq!(
        rule(&with(base(), "echo", json!("redact"))).echo(),
        Echo::Redact
    );
    assert!(refused(&with(base(), "echo", json!("allow"))).contains("echo"));
}

#[test]
fn row_validity_window_is_read_on_a_clock_the_test_moves() {
    let parsed = rule(&base());
    let clock = Moving::at("2026-11-13T23:59:59.999Z");
    let at = |clock: &Moving| {
        let mut r = request();
        r.now = Some(clock.now());
        r
    };
    assert_eq!(covers(&parsed, &at(&clock)), Err(Uncovered::NotYetValid));
    clock.set("2026-11-14T00:00:00Z");
    assert_eq!(
        covers(&parsed, &at(&clock)),
        Ok(()),
        "valid_from is inclusive"
    );
    clock.set("2027-02-13T23:59:59.999Z");
    assert_eq!(covers(&parsed, &at(&clock)), Ok(()));
    clock.set("2027-02-14T00:00:00Z");
    assert_eq!(
        covers(&parsed, &at(&clock)),
        Err(Uncovered::Expired),
        "valid_until is exclusive"
    );
    // No clock: a rule with a window covers nothing, and one without a window still does.
    let clockless = {
        let mut r = request();
        r.now = None;
        r
    };
    assert_eq!(covers(&parsed, &clockless), Err(Uncovered::NoClock));
    let open = rule(&without(without(base(), "valid_from"), "valid_until"));
    assert_eq!(covers(&open, &clockless), Ok(()));
    // An offset is honored, and the window must not be empty.
    let offset = rule(&with(
        base(),
        "valid_from",
        json!("2026-11-14T01:00:00+01:00"),
    ));
    assert_eq!(offset.valid_from(), Some(millis("2026-11-14T00:00:00Z")));
    for (field, bad) in [
        ("valid_from", "2026-11-14"),
        ("valid_until", "tomorrow"),
        ("valid_until", "2026-11-14T00:00:00Z"),
        ("valid_from", "1969-12-31T23:59:59Z"),
    ] {
        let text = refused(&with(base(), field, json!(bad)));
        assert!(text.contains("valid_"), "{field}={bad}: {text}");
    }
}

#[test]
fn row_owner_and_reason_are_informational_and_checked() {
    let parsed = rule(&base());
    assert_eq!(parsed.owner(), Some("urn:example:brian"));
    assert!(refused(&with(base(), "owner", json!("brian"))).contains("owner"));
    assert!(refused(&with(base(), "reason", json!("a\u{1b}[31mred"))).contains("reason"));
    assert!(refused(&with(base(), "reason", json!("x".repeat(1025)))).contains("reason"));
}

#[test]
fn unknown_fields_and_the_reserved_budget_are_refused() {
    assert!(refused(&with(base(), "scheme", json!("http"))).contains("scheme"));
    assert!(refused(&with(base(), "budget", json!(10))).contains("reserved"));
    assert!(Rule::from_json(b"[]").is_err());
    assert!(Rule::from_json(b"{").is_err());
    let huge = format!(r#"{{"reason":"{}"}}"#, "x".repeat(20_000));
    assert!(Rule::from_json(huge.as_bytes())
        .unwrap_err()
        .to_string()
        .contains("longer than"));
}

#[test]
fn a_refusal_is_a_sentence_without_backticks() {
    for text in [
        refused(&with(base(), "host", json!("*.example.com"))),
        refused(&with(base(), "approver", json!(BOB))),
        refused(&with(base(), "path", json!("/a%2f"))),
        refused(&with(base(), "path", json!("/a`b"))),
        StoredRule::from_json(base().to_string().as_bytes())
            .unwrap_err()
            .to_string(),
    ] {
        assert!(!text.contains('`'), "{text}");
    }
    for reason in [Uncovered::Path, Uncovered::Expired, Uncovered::NoClock] {
        assert!(!reason.to_string().contains('`'));
    }
}

// ---------------------------------------------------------------------------------
// Widening, one kind at a time
// ---------------------------------------------------------------------------------

fn widens(field: &str, value: Value) -> Vec<Widening> {
    widening(Some(&rule(&base())), &rule(&with(base(), field, value)))
}

#[test]
fn creating_a_rule_widens() {
    assert_eq!(widening(None, &rule(&base())), [Widening::Created]);
}

#[test]
fn the_same_rule_does_not_widen() {
    assert!(widening(Some(&rule(&base())), &rule(&base())).is_empty());
}

#[test]
fn each_kind_of_widening() {
    assert_eq!(
        widens("secret", json!("urn:secret:other")),
        [Widening::Secret]
    );
    assert_eq!(
        widens("placement", json!({"header": "X-Token"})),
        [Widening::Placement]
    );
    assert_eq!(
        widens("placement", json!({"authorization": "basic", "user": "u"})),
        [Widening::Placement]
    );
    assert_eq!(
        widens("host", json!("uploads.github.com")),
        [Widening::Host]
    );
    assert_eq!(widens("port", json!(8443)), [Widening::Port]);
    assert_eq!(
        widens("methods", json!(["GET", "POST"])),
        [Widening::Method("POST")]
    );
    assert_eq!(widens("path", json!("/repos")), [Widening::Path], "shorter");
    assert_eq!(
        widens("path", json!("/orgs")),
        [Widening::Path],
        "elsewhere"
    );
    assert_eq!(
        widens("path", json!("/repos/ikigai")),
        [Widening::Path],
        "a string prefix is not a segment prefix"
    );
    assert_eq!(
        widens("valid_from", json!("2026-11-13T00:00:00Z")),
        [Widening::EarlierStart]
    );
    assert_eq!(
        widening(Some(&rule(&base())), &rule(&without(base(), "valid_from"))),
        [Widening::EarlierStart],
        "no start where there was one"
    );
    assert_eq!(
        widens("valid_until", json!("2027-02-15T00:00:00Z")),
        [Widening::LaterEnd]
    );
    assert_eq!(
        widening(Some(&rule(&base())), &rule(&without(base(), "valid_until"))),
        [Widening::LaterEnd],
        "no end where there was one"
    );
    assert_eq!(widens("echo", json!("redact")), [Widening::Echo]);
}

#[test]
fn narrowing_and_neutral_writes_do_not_widen() {
    for (field, value) in [
        ("methods", json!(["GET"])),
        ("path", json!("/repos/ikigai-rs/ikigai-http")),
        ("valid_from", json!("2026-12-01T00:00:00Z")),
        ("valid_until", json!("2027-01-01T00:00:00Z")),
        ("owner", json!("urn:example:someone-else")),
        ("reason", json!("Another sentence.")),
        ("host", json!("API.GITHUB.COM.")),
    ] {
        assert!(widens(field, value.clone()).is_empty(), "{field}={value}");
    }
    let redacting = rule(&with(base(), "echo", json!("redact")));
    assert!(widening(Some(&redacting), &rule(&base())).is_empty());
    // A window added where there was none narrows.
    let open = rule(&without(without(base(), "valid_from"), "valid_until"));
    assert!(widening(Some(&open), &rule(&base())).is_empty());
}

#[test]
fn several_widenings_are_all_named() {
    let new = with(with(base(), "port", json!(8443)), "echo", json!("redact"));
    assert_eq!(
        widening(Some(&rule(&base())), &rule(&new)),
        [Widening::Port, Widening::Echo]
    );
}

// ---------------------------------------------------------------------------------
// The endpoints
// ---------------------------------------------------------------------------------

/// A write run inside another writer's window.
type Sneak = Box<dyn FnOnce(&MemoryRuleStore) + Send>;

/// A store that counts reads, and can run one other write between a writer's read
/// and its put (the window two writers race in).
struct Watched {
    inner: MemoryRuleStore,
    gets: AtomicUsize,
    lists: AtomicUsize,
    before_put: Mutex<Option<Sneak>>,
    fail_withdraw: std::sync::atomic::AtomicBool,
}

impl Watched {
    fn new() -> Arc<Self> {
        Arc::new(Watched {
            inner: MemoryRuleStore::new(),
            gets: AtomicUsize::new(0),
            lists: AtomicUsize::new(0),
            before_put: Mutex::new(None),
            fail_withdraw: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

impl RuleStore for Watched {
    fn get(&self, id: &str) -> ikigai_core::Result<Option<StoredRule>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.inner.get(id)
    }
    fn all(&self) -> ikigai_core::Result<Vec<StoredRule>> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.inner.all()
    }
    fn put(
        &self,
        rule: Rule,
        expected: Option<u64>,
        writer: &str,
        approval: Approval,
    ) -> ikigai_core::Result<Option<StoredRule>> {
        if let Some(sneak) = self.before_put.lock().unwrap().take() {
            sneak(&self.inner);
        }
        self.inner.put(rule, expected, writer, approval)
    }
    fn remove(&self, id: &str) -> ikigai_core::Result<Option<StoredRule>> {
        self.inner.remove(id)
    }
    fn propose(&self, proposal: Proposal) -> ikigai_core::Result<()> {
        self.inner.propose(proposal)
    }
    fn proposal(&self, digest: &ContentId) -> ikigai_core::Result<Option<Proposal>> {
        self.inner.proposal(digest)
    }
    fn proposals(&self) -> ikigai_core::Result<Vec<Proposal>> {
        self.inner.proposals()
    }
    fn withdraw(&self, digest: &ContentId) -> ikigai_core::Result<()> {
        if self.fail_withdraw.load(Ordering::SeqCst) {
            return Err(Error::Endpoint("the test store refuses to withdraw".into()));
        }
        self.inner.withdraw(digest)
    }
}

fn kernel(store: Arc<dyn RuleStore>, review: Review) -> Kernel {
    Kernel::new(Arc::new(rule_space(store, review)))
}

/// A writer, approver and reader at once, naming `principal`.
fn person(principal: &str) -> Capability {
    Capability::scoped([
        "urn:cap:egress:rule:read",
        "urn:cap:egress:rule:write",
        "urn:cap:egress:rule:approve",
        "urn:cap:kernel:cut",
    ])
    .with_principal(principal)
    .unwrap()
}

fn call(
    kernel: &Kernel,
    verb: Verb,
    iri: &str,
    args: &[(&str, &str)],
    capability: &Capability,
) -> Result<Representation, Error> {
    let mut request = Request::new(verb, Iri::parse(iri).unwrap());
    for (name, value) in args {
        request = request.with_arg(*name, ArgRef::Inline(value.as_bytes().to_vec()));
    }
    futures::executor::block_on(kernel.issue(request, capability))
}

fn body(repr: &Representation) -> Value {
    serde_json::from_slice(&repr.bytes).unwrap()
}

fn outcome(repr: &Representation) -> &str {
    repr.repr_type
        .params
        .get("egress-outcome")
        .map(String::as_str)
        .unwrap_or("none")
}

const ID: &str = "urn:http:egress:rule:id:github-api-read";

fn write(
    kernel: &Kernel,
    text: &Value,
    version: Option<u64>,
    who: &Capability,
) -> Result<Representation, Error> {
    let text = text.to_string();
    let version = version.map(|v| v.to_string());
    let mut args = vec![("content", text.as_str())];
    if let Some(v) = &version {
        args.push(("version", v.as_str()));
    }
    call(kernel, Verb::Sink, ID, &args, who)
}

fn approve(kernel: &Kernel, digest: &str, who: &Capability) -> Result<Representation, Error> {
    approve_with(kernel, digest, &[], who)
}

fn approve_with(
    kernel: &Kernel,
    digest: &str,
    args: &[(&str, &str)],
    who: &Capability,
) -> Result<Representation, Error> {
    call(
        kernel,
        Verb::Sink,
        &format!("urn:http:egress:approval:digest:{digest}"),
        args,
        who,
    )
}

fn read(kernel: &Kernel, who: &Capability) -> Result<Representation, Error> {
    call(kernel, Verb::Source, ID, &[], who)
}

/// Alice proposes the base rule; Bob approves it. Version 1 is stored.
fn created(kernel: &Kernel) -> Value {
    let proposed = write(kernel, &base(), None, &person(ALICE)).unwrap();
    let digest = body(&proposed)["digest"].as_str().unwrap().to_string();
    body(&approve(kernel, &digest, &person(BOB)).unwrap())
}

#[test]
fn a_widening_write_is_a_proposal_and_changes_nothing_until_another_principal_approves() {
    let store = Arc::new(MemoryRuleStore::new());
    let kernel = kernel(store.clone(), Review::SecondPerson);
    let proposed = write(&kernel, &base(), None, &person(ALICE)).unwrap();
    assert_eq!(outcome(&proposed), "proposed");
    let answer = body(&proposed);
    assert_eq!(answer["outcome"], "proposed");
    assert_eq!(answer["proposer"], ALICE);
    assert_eq!(answer["widens"], json!(["it creates a rule"]));
    let digest = answer["digest"].as_str().unwrap().to_string();
    assert!(digest.starts_with("b3:"), "{digest}");
    assert_eq!(
        answer["approve"],
        format!("urn:http:egress:approval:digest:{digest}")
    );
    // Nothing changed: the rule does not exist, and the proposal is listed.
    assert!(matches!(
        read(&kernel, &person(ALICE)),
        Err(Error::NotFound(_))
    ));
    assert!(store.all().unwrap().is_empty());
    let pending = call(
        &kernel,
        Verb::Source,
        "urn:http:egress:proposal",
        &[],
        &person(BOB),
    )
    .unwrap();
    assert_eq!(body(&pending)[0]["digest"], json!(digest));
    let one = call(
        &kernel,
        Verb::Source,
        &format!("urn:http:egress:proposal:digest:{digest}"),
        &[],
        &person(BOB),
    )
    .unwrap();
    assert_eq!(body(&one)["rule"]["host"], "api.github.com");

    // Bob approves the exact proposal: the rule is written, the approver is Bob's
    // request's principal, and the proposal is gone.
    let applied = approve(&kernel, &digest, &person(BOB)).unwrap();
    assert_eq!(outcome(&applied), "applied");
    let stored = body(&read(&kernel, &person(CAROL)).unwrap());
    assert_eq!(stored["version"], 1);
    assert_eq!(stored["writer"], ALICE);
    assert_eq!(stored["approver"], BOB);
    assert_eq!(stored["approval"], "second-person");
    assert!(store.proposals().unwrap().is_empty());
    // A proposal is used once.
    assert!(matches!(
        approve(&kernel, &digest, &person(CAROL)),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn the_writer_cannot_approve_their_own_proposal_whatever_name_they_send() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let proposed = write(&kernel, &base(), None, &person(ALICE)).unwrap();
    let digest = body(&proposed)["digest"].as_str().unwrap().to_string();

    // Plain self-approval.
    let err = approve(&kernel, &digest, &person(ALICE)).unwrap_err();
    assert!(matches!(err, Error::Denied(_)), "{err:?}");
    assert!(err.to_string().contains("second person"), "{err}");
    // Bob's name in every field Alice can send: arguments of every spelling, and a
    // rule text naming Bob as approver.
    let bob_rule = with(base(), "approver", json!(BOB)).to_string();
    for args in [
        vec![("approver", BOB)],
        vec![("principal", BOB)],
        vec![("by", BOB), ("as", BOB)],
        vec![("content", bob_rule.as_str())],
        vec![("headers", "X-Approver: urn:example:bob")],
    ] {
        let err = approve_with(&kernel, &digest, &args, &person(ALICE)).unwrap_err();
        assert!(matches!(err, Error::Denied(_)), "{args:?}: {err:?}");
    }
    // The approver field in Alice's own rule text is refused outright.
    let err = write(
        &kernel,
        &with(base(), "approver", json!(BOB)),
        None,
        &person(ALICE),
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument { .. }), "{err:?}");
    // A capability carrying both names carries no principal at all.
    let both = Capability::scoped([
        "urn:cap:egress:rule:approve",
        "urn:cap:kernel:cut",
        "urn:cap:principal:urn:example:alice",
        "urn:cap:principal:urn:example:bob",
    ]);
    assert_eq!(both.principal(), None);
    assert!(matches!(
        approve(&kernel, &digest, &both),
        Err(Error::Denied(_))
    ));
    // After all that, the proposal is still pending and unapplied.
    assert!(matches!(
        read(&kernel, &person(BOB)),
        Err(Error::NotFound(_))
    ));
    assert!(approve(&kernel, &digest, &person(BOB)).is_ok());
}

#[test]
fn a_capability_with_no_principal_can_neither_propose_nor_approve() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let anonymous = Capability::scoped([
        "urn:cap:egress:rule:read",
        "urn:cap:egress:rule:write",
        "urn:cap:egress:rule:approve",
        "urn:cap:kernel:cut",
    ]);
    for who in [anonymous.clone(), Capability::root()] {
        let err = write(&kernel, &base(), None, &who).unwrap_err();
        assert!(matches!(err, Error::Denied(_)), "{err:?}");
        // The kernel's floor (the declared urn:cap:principal:*) refuses the scoped one;
        // root passes the floor and the endpoint refuses it.
        assert!(err.to_string().contains("principal"), "{err}");
    }
    let proposed = write(&kernel, &base(), None, &person(ALICE)).unwrap();
    let digest = body(&proposed)["digest"].as_str().unwrap().to_string();
    for who in [anonymous, Capability::root()] {
        let err = approve(&kernel, &digest, &who).unwrap_err();
        assert!(matches!(err, Error::Denied(_)), "{err:?}");
    }
    // Even under the one-operator switch, a write needs a name.
    let single = kernel_single();
    assert!(matches!(
        write(&single, &base(), None, &Capability::root()),
        Err(Error::Denied(_))
    ));
}

fn kernel_single() -> Kernel {
    kernel(Arc::new(MemoryRuleStore::new()), Review::SingleOperator)
}

#[test]
fn a_changed_proposal_needs_a_new_approval() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let first = body(&write(&kernel, &base(), None, &person(ALICE)).unwrap());
    let changed = with(base(), "methods", json!(["GET", "HEAD", "POST"]));
    let second = body(&write(&kernel, &changed, None, &person(ALICE)).unwrap());
    assert_ne!(first["digest"], second["digest"]);
    // The same text proposed by someone else is another proposal too.
    let by_carol = body(&write(&kernel, &base(), None, &person(CAROL)).unwrap());
    assert_ne!(first["digest"], by_carol["digest"]);
    // Approving the first writes exactly the first, not the change.
    approve(&kernel, first["digest"].as_str().unwrap(), &person(BOB)).unwrap();
    let stored = body(&read(&kernel, &person(BOB)).unwrap());
    assert_eq!(stored["methods"], json!(["GET", "HEAD"]));
    // The changed proposal was a create, and the rule now exists: it is stale.
    let err = approve(&kernel, second["digest"].as_str().unwrap(), &person(BOB)).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    // A digest nobody proposed approves nothing.
    let made_up = ContentId::of(b"nothing").to_string();
    assert!(matches!(
        approve(&kernel, &made_up, &person(BOB)),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        approve(&kernel, "b3:zz", &person(BOB)),
        Err(Error::InvalidArgument { .. })
    ));
}

#[test]
fn a_proposal_over_a_version_that_moved_is_a_conflict_when_approved() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    created(&kernel);
    let wider = with(base(), "methods", json!(["GET", "HEAD", "POST"]));
    let proposal = body(&write(&kernel, &wider, Some(1), &person(ALICE)).unwrap());
    assert_eq!(proposal["base_version"], 1);
    assert_eq!(proposal["widens"], json!(["it adds the method POST"]));
    assert_eq!(proposal["stale"], false);
    // A replace is described against the stored rule wherever it is read: not as a
    // create, in the listing as in the single read.
    let digest = proposal["digest"].as_str().unwrap().to_string();
    let listed = body(
        &call(
            &kernel,
            Verb::Source,
            "urn:http:egress:proposal",
            &[],
            &person(BOB),
        )
        .unwrap(),
    );
    assert_eq!(listed[0]["widens"], json!(["it adds the method POST"]));
    let one_iri = format!("urn:http:egress:proposal:digest:{digest}");
    let one = body(&call(&kernel, Verb::Source, &one_iri, &[], &person(BOB)).unwrap());
    assert_eq!(one["widens"], json!(["it adds the method POST"]));
    // Carol narrows the rule in the meantime: one person suffices, version 2, and the
    // rule keeps Bob's approval of its last widening.
    let narrower = with(base(), "methods", json!(["GET"]));
    let applied = write(&kernel, &narrower, Some(1), &person(CAROL)).unwrap();
    assert_eq!(outcome(&applied), "applied");
    assert_eq!(body(&applied)["writer"], CAROL);
    assert_eq!(body(&applied)["approval"], "second-person");
    assert_eq!(body(&applied)["approver"], BOB);
    // Read now, the proposal says it is stale.
    let one = body(&call(&kernel, Verb::Source, &one_iri, &[], &person(BOB)).unwrap());
    assert_eq!(one["stale"], true);
    let err = approve(&kernel, &digest, &person(BOB)).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains("version 2"), "{err}");
    assert_eq!(
        body(&read(&kernel, &person(BOB)).unwrap())["methods"],
        json!(["GET"])
    );
}

#[test]
fn the_single_operator_switch_applies_a_widening_write_at_once_and_says_so() {
    let kernel = kernel_single();
    let applied = write(&kernel, &base(), None, &person(ALICE)).unwrap();
    assert_eq!(outcome(&applied), "applied");
    let stored = body(&read(&kernel, &person(ALICE)).unwrap());
    assert_eq!(stored["version"], 1);
    assert_eq!(stored["writer"], ALICE);
    assert_eq!(stored["approval"], "single-operator");
    assert_eq!(
        stored["approver"],
        Value::Null,
        "no second person approved it"
    );
    // The approver field is refused here too.
    assert!(matches!(
        write(
            &kernel,
            &with(base(), "approver", json!(BOB)),
            Some(1),
            &person(ALICE)
        ),
        Err(Error::InvalidArgument { .. })
    ));
    // A narrowing write keeps saying that no second person approved the rule.
    let narrower = with(base(), "methods", json!(["GET"]));
    let stored = body(&write(&kernel, &narrower, Some(1), &person(ALICE)).unwrap());
    assert_eq!(stored["approval"], "single-operator");
    assert_eq!(stored["approver"], Value::Null);
}

/// What a rule read, the full listing and the by-host listing say about approval.
fn approvals(kernel: &Kernel) -> Vec<(Value, Value, Value)> {
    let reader = person(CAROL);
    let one = body(&read(kernel, &reader).unwrap());
    let all = body(&call(kernel, Verb::Source, "urn:http:egress:rule", &[], &reader).unwrap());
    let host = body(
        &call(
            kernel,
            Verb::Source,
            "urn:http:egress:rule:host:api.github.com",
            &[],
            &reader,
        )
        .unwrap(),
    );
    [one, all[0].clone(), host[0].clone()]
        .into_iter()
        .map(|r| {
            (
                r["writer"].clone(),
                r["approval"].clone(),
                r["approver"].clone(),
            )
        })
        .collect()
}

#[test]
fn resending_the_same_text_keeps_a_single_operator_approval() {
    let kernel = kernel_single();
    write(&kernel, &base(), None, &person(ALICE)).unwrap();
    let again = write(&kernel, &base(), Some(1), &person(ALICE)).unwrap();
    assert_eq!(outcome(&again), "applied");
    assert_eq!(body(&again)["version"], 2);
    for seen in approvals(&kernel) {
        assert_eq!(
            seen,
            (json!(ALICE), json!("single-operator"), Value::Null),
            "the rule still says nobody else approved it"
        );
    }
}

#[test]
fn a_reason_edit_and_a_narrowing_keep_the_second_persons_approval() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    created(&kernel);
    for seen in approvals(&kernel) {
        assert_eq!(seen, (json!(ALICE), json!("second-person"), json!(BOB)));
    }
    // A third principal edits only the reason: it does not widen, so it applies at
    // once, and the rule still says Bob approved it.
    let edited = with(base(), "reason", json!("Carol says why, better."));
    let applied = write(&kernel, &edited, Some(1), &person(CAROL)).unwrap();
    assert_eq!(outcome(&applied), "applied");
    for seen in approvals(&kernel) {
        assert_eq!(seen, (json!(CAROL), json!("second-person"), json!(BOB)));
    }
    // Alice narrows it: still Bob's approval, now written by Alice.
    let narrower = with(edited, "methods", json!(["GET"]));
    let applied = write(&kernel, &narrower, Some(2), &person(ALICE)).unwrap();
    assert_eq!(outcome(&applied), "applied");
    assert_eq!(body(&applied)["version"], 3);
    for seen in approvals(&kernel) {
        assert_eq!(seen, (json!(ALICE), json!("second-person"), json!(BOB)));
    }
}

#[test]
fn the_switch_is_off_by_default() {
    assert_eq!(Review::default(), Review::SecondPerson);
}

#[test]
fn create_replace_and_delete_with_conflict_answers() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SingleOperator);
    let alice = person(ALICE);
    assert_eq!(
        body(&write(&kernel, &base(), None, &alice).unwrap())["version"],
        1
    );
    // Create over an existing id.
    let err = write(&kernel, &base(), None, &alice).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert!(err.to_string().contains("send version=1"), "{err}");
    // A stale version.
    let narrower = with(base(), "methods", json!(["GET"]));
    assert_eq!(
        body(&write(&kernel, &narrower, Some(1), &alice).unwrap())["version"],
        2
    );
    let err = write(&kernel, &narrower, Some(1), &alice).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert!(
        err.to_string().contains("version 2, not version 1"),
        "{err}"
    );
    // The text's id must be the IRI's.
    let err = write(
        &kernel,
        &with(base(), "id", json!("other")),
        Some(2),
        &alice,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument { .. }), "{err:?}");
    // Delete is idempotent and never a widening, even under second-person review.
    let reviewed = Kernel::new(Arc::new(rule_space(
        Arc::new(MemoryRuleStore::new()),
        Review::SecondPerson,
    )));
    for k in [&kernel, &reviewed] {
        for _ in 0..2 {
            let deleted = call(k, Verb::Delete, ID, &[], &alice).unwrap();
            assert_eq!(deleted.repr_type.media_type.as_str(), "text/plain");
        }
    }
    assert!(matches!(read(&kernel, &alice), Err(Error::NotFound(_))));
    // Replacing a rule that is gone is a conflict; a new create never reuses a version.
    assert!(matches!(
        write(&kernel, &narrower, Some(2), &alice),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        body(&write(&kernel, &base(), None, &alice).unwrap())["version"],
        3
    );
}

#[test]
fn scopes_are_enforced_per_action() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SingleOperator);
    created_single(&kernel);
    let reader = Capability::scoped(["urn:cap:egress:rule:read"])
        .with_principal(CAROL)
        .unwrap();
    assert!(read(&kernel, &reader).is_ok());
    assert!(matches!(
        write(&kernel, &base(), Some(1), &reader),
        Err(Error::Denied(_))
    ));
    assert!(matches!(
        call(&kernel, Verb::Delete, ID, &[], &reader),
        Err(Error::Denied(_))
    ));
    let writer_only = Capability::scoped(["urn:cap:egress:rule:write", "urn:cap:kernel:cut"])
        .with_principal(CAROL)
        .unwrap();
    assert!(matches!(read(&kernel, &writer_only), Err(Error::Denied(_))));
    // Writing without cut authority is refused before anything is stored.
    let no_cut = Capability::scoped(["urn:cap:egress:rule:write"])
        .with_principal(CAROL)
        .unwrap();
    assert!(matches!(
        write(
            &kernel,
            &with(base(), "methods", json!(["GET"])),
            Some(1),
            &no_cut
        ),
        Err(Error::Denied(_))
    ));
    assert_eq!(body(&read(&kernel, &reader).unwrap())["version"], 1);
    // Approving needs its own scope: a writer cannot approve.
    let second = kernel_reviewed_with_proposal();
    let writer = Capability::scoped(["urn:cap:egress:rule:write", "urn:cap:kernel:cut"])
        .with_principal(BOB)
        .unwrap();
    assert!(matches!(
        approve(&second.0, &second.1, &writer),
        Err(Error::Denied(_))
    ));
}

fn created_single(kernel: &Kernel) {
    write(kernel, &base(), None, &person(ALICE)).unwrap();
}

fn kernel_reviewed_with_proposal() -> (Kernel, String) {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let proposed = write(&kernel, &base(), None, &person(ALICE)).unwrap();
    let digest = body(&proposed)["digest"].as_str().unwrap().to_string();
    (kernel, digest)
}

#[test]
fn two_writers_between_read_and_put_end_with_one_winner_and_one_conflict() {
    // Forced: Carol's write lands between Alice's read of version 1 and her put.
    let store = Watched::new();
    let kernel = kernel(store.clone(), Review::SingleOperator);
    created_single(&kernel);
    let carol = with(base(), "reason", json!("Carol's edit."));
    let carol_rule = rule(&carol);
    *store.before_put.lock().unwrap() = Some(Box::new(move |inner: &MemoryRuleStore| {
        inner
            .put(carol_rule, Some(1), CAROL, Approval::SingleOperator)
            .unwrap()
            .expect("Carol wins the race");
    }));
    let alice = with(base(), "reason", json!("Alice's edit."));
    let err = write(&kernel, &alice, Some(1), &person(ALICE)).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    let stored = body(&read(&kernel, &person(BOB)).unwrap());
    assert_eq!(stored["version"], 2);
    assert_eq!(stored["reason"], "Carol's edit.");
}

#[test]
fn two_writers_at_the_same_moment_end_with_one_winner_and_one_conflict() {
    // Unforced: two replaces of version 1, released together, many rounds.
    let store = Arc::new(MemoryRuleStore::new());
    let kernel = kernel(store.clone(), Review::SingleOperator);
    let edit = with(base(), "methods", json!(["GET"])).to_string();
    Race::over(&kernel)
        .rounds(50)
        .copies(
            2,
            |kernel, _round| {
                // Reset to a fresh version-1 rule before each round.
                store.remove("github-api-read").unwrap();
                write(kernel, &base(), None, &person(ALICE)).unwrap();
                store.get("github-api-read").unwrap().unwrap().version
            },
            |version| {
                Call::new(Verb::Sink, ID)
                    .arg("content", edit.clone())
                    .arg("version", version.to_string())
                    .under(person(ALICE))
            },
            |_kernel, version, answers| {
                let won = answers.iter().filter(|a| a.is_ok()).count();
                let conflicts = answers
                    .iter()
                    .filter(|a| matches!(a, Err(Error::Conflict(_))))
                    .count();
                let now = store.get("github-api-read").unwrap().unwrap().version;
                if won == 1 && conflicts == 1 && now == *version + 1 {
                    Ok(())
                } else {
                    Err(format!(
                        "{won} won, {conflicts} conflicted, version {version} became {now}"
                    ))
                }
            },
        )
        .assert_holds();
}

#[test]
fn two_approvers_at_the_same_moment_apply_a_proposal_once() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let proposed = write(&kernel, &base(), None, &person(ALICE)).unwrap();
    let digest = body(&proposed)["digest"].as_str().unwrap().to_string();
    let iri = format!("urn:http:egress:approval:digest:{digest}");
    Race::over(&kernel)
        .rounds(1)
        .together(
            |_kernel, _round| (),
            |_| {
                vec![
                    Call::new(Verb::Sink, &iri).under(person(BOB)),
                    Call::new(Verb::Sink, &iri).under(person(CAROL)),
                ]
            },
            |_kernel, _, answers| {
                let won = answers.iter().filter(|a| a.is_ok()).count();
                if won == 1 {
                    Ok(())
                } else {
                    Err(format!("{won} approvals applied: {answers:?}"))
                }
            },
        )
        .assert_holds();
    assert_eq!(body(&read(&kernel, &person(ALICE)).unwrap())["version"], 1);
}

#[test]
fn a_rule_read_is_served_from_the_cache_until_a_write_recomputes_it() {
    let store = Watched::new();
    let kernel = kernel(store.clone(), Review::SingleOperator);
    created_single(&kernel);
    let alice = person(ALICE);
    let gets = || store.gets.load(Ordering::SeqCst);

    let first = read(&kernel, &alice).unwrap();
    let after_first = gets();
    let second = read(&kernel, &alice).unwrap();
    assert_eq!(gets(), after_first, "the second read is a cache hit");
    assert_eq!(first.bytes, second.bytes);

    let narrower = with(base(), "methods", json!(["GET"]));
    write(&kernel, &narrower, Some(1), &alice).unwrap();
    let before = gets();
    let third = read(&kernel, &alice).unwrap();
    assert!(
        gets() > before,
        "the write cut the read, so it is recomputed"
    );
    assert_eq!(body(&third)["version"], 2);
    assert_eq!(body(&third)["methods"], json!(["GET"]));

    // The delete cuts it too.
    call(&kernel, Verb::Delete, ID, &[], &alice).unwrap();
    assert!(matches!(read(&kernel, &alice), Err(Error::NotFound(_))));
}

#[test]
fn the_three_listings_are_cached_and_cut_by_writes() {
    let store = Watched::new();
    let kernel = kernel(store.clone(), Review::SingleOperator);
    let alice = person(ALICE);
    let lists = || store.lists.load(Ordering::SeqCst);
    let listings = [
        "urn:http:egress:rule",
        "urn:http:egress:rule:secret:github-token",
        "urn:http:egress:rule:host:api.github.com",
    ];
    let ids = |iri: &str| -> Vec<String> {
        body(&call(&kernel, Verb::Source, iri, &[], &alice).unwrap())
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect()
    };
    for iri in listings {
        assert!(ids(iri).is_empty(), "{iri}");
    }
    let before = lists();
    for iri in listings {
        ids(iri);
    }
    assert_eq!(lists(), before, "each listing is served from the cache");

    created_single(&kernel);
    for iri in listings {
        assert_eq!(ids(iri), ["github-api-read"], "{iri} was cut by the create");
    }
    // The host listing takes any spelling of the host.
    assert_eq!(
        ids("urn:http:egress:rule:host:API.GitHub.com."),
        ["github-api-read"]
    );
    // Moving the rule to another secret and host cuts the old and new listings.
    let moved = with(
        with(base(), "secret", json!("urn:secret:other")),
        "host",
        json!("uploads.github.com"),
    );
    write(&kernel, &moved, Some(1), &alice).unwrap();
    assert!(ids("urn:http:egress:rule:secret:github-token").is_empty());
    assert!(ids("urn:http:egress:rule:host:api.github.com").is_empty());
    assert_eq!(
        ids("urn:http:egress:rule:secret:other"),
        ["github-api-read"]
    );
    assert_eq!(
        ids("urn:http:egress:rule:host:uploads.github.com"),
        ["github-api-read"]
    );
}

#[test]
fn approval_cuts_the_cached_read() {
    let store = Arc::new(MemoryRuleStore::new());
    let kernel = kernel(store, Review::SecondPerson);
    created(&kernel);
    let bob = person(BOB);
    assert_eq!(body(&read(&kernel, &bob).unwrap())["version"], 1);
    let wider = with(base(), "port", json!(8443));
    let proposal = body(&write(&kernel, &wider, Some(1), &person(ALICE)).unwrap());
    assert_eq!(
        body(&read(&kernel, &bob).unwrap())["port"],
        443,
        "a proposal changes nothing"
    );
    approve(
        &kernel,
        proposal["digest"].as_str().unwrap(),
        &person(CAROL),
    )
    .unwrap();
    let stored = body(&read(&kernel, &bob).unwrap());
    assert_eq!(stored["port"], 8443);
    assert_eq!(stored["version"], 2);
    assert_eq!(stored["approver"], CAROL);
}

#[test]
fn a_failed_withdraw_still_applies_the_rule_and_cuts_the_cached_reads() {
    let store = Watched::new();
    let kernel = kernel(store.clone(), Review::SecondPerson);
    created(&kernel);
    let reader = person(CAROL);
    let listing =
        || body(&call(&kernel, Verb::Source, "urn:http:egress:rule", &[], &reader).unwrap());
    let wider = with(base(), "port", json!(8443));
    let proposal = body(&write(&kernel, &wider, Some(1), &person(ALICE)).unwrap());
    let digest = proposal["digest"].as_str().unwrap().to_string();
    // Between the proposal and the approval, the rule and the listing are read, and
    // read again from the cache: the store is not asked twice.
    assert_eq!(body(&read(&kernel, &reader).unwrap())["port"], 443);
    assert_eq!(listing()[0]["port"], 443);
    let (gets, lists) = (
        store.gets.load(Ordering::SeqCst),
        store.lists.load(Ordering::SeqCst),
    );
    assert_eq!(body(&read(&kernel, &reader).unwrap())["port"], 443);
    assert_eq!(listing()[0]["port"], 443);
    assert_eq!(
        store.gets.load(Ordering::SeqCst),
        gets,
        "the rule read is cached"
    );
    assert_eq!(
        store.lists.load(Ordering::SeqCst),
        lists,
        "the listing is cached"
    );

    // The store cannot drop the proposal. The approval still answers the applied rule.
    store.fail_withdraw.store(true, Ordering::SeqCst);
    let applied = approve(&kernel, &digest, &person(BOB)).unwrap();
    assert_eq!(outcome(&applied), "applied");
    assert_eq!(body(&applied)["version"], 2);
    // Both cached reads were cut: they answer the new rule.
    let stored = body(&read(&kernel, &reader).unwrap());
    assert_eq!(
        (stored["port"].clone(), stored["version"].clone()),
        (json!(8443), json!(2))
    );
    assert_eq!(listing()[0]["port"], 8443);
    // The proposal is left over, stale, and approving it again is a Conflict.
    let left = body(
        &call(
            &kernel,
            Verb::Source,
            "urn:http:egress:proposal",
            &[],
            &reader,
        )
        .unwrap(),
    );
    assert_eq!(left.as_array().unwrap().len(), 1);
    assert_eq!(left[0]["stale"], true);
    let err = approve(&kernel, &digest, &reader).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert_eq!(body(&read(&kernel, &reader).unwrap())["version"], 2);
}

#[test]
fn a_stored_rule_read_parses_back_as_a_rule_once_its_record_fields_are_dropped() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let mut stored = created(&kernel);
    for field in ["version", "writer", "approver", "approval"] {
        stored.as_object_mut().unwrap().remove(field);
    }
    assert_eq!(rule(&stored), rule(&base()));
}

#[test]
fn a_stored_rule_goes_to_text_and_back_with_its_record_fields_and_is_checked_again() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    let answered = created(&kernel);
    let stored = StoredRule::from_json(answered.to_string().as_bytes()).unwrap();
    assert_eq!(stored.rule, rule(&base()));
    assert_eq!(stored.version, 1);
    assert_eq!(stored.writer, ALICE);
    assert_eq!(stored.approval.approver(), Some(BOB));
    assert_eq!(
        StoredRule::from_json(stored.to_json().as_bytes()).unwrap(),
        stored
    );
    let single = StoredRule::new(rule(&base()), 4, CAROL, Approval::SingleOperator);
    let text = single.to_json();
    assert_eq!(StoredRule::from_json(text.as_bytes()).unwrap(), single);

    // Changed at rest: the rule and the record fields are checked again.
    let mut changed: Value = serde_json::from_str(&text).unwrap();
    let refused_at_rest = |value: &Value| {
        StoredRule::from_json(value.to_string().as_bytes())
            .expect_err("refused")
            .to_string()
    };
    for (field, value, says) in [
        ("host", json!("*.github.com"), "glob"),
        ("path", json!(""), "path must"),
        ("version", json!(0), "version"),
        ("writer", json!("alice"), "writer must be a principal"),
        ("approval", json!("not-widening"), "approval must be"),
        ("approver", json!(BOB), "has no approver"),
    ] {
        let original = changed[field].clone();
        changed[field] = value;
        let text = refused_at_rest(&changed);
        assert!(text.contains(says), "{field}: {text}");
        changed[field] = original;
    }
    changed["approval"] = json!("second-person");
    assert!(refused_at_rest(&changed).contains("approver must be a principal"));
}

#[test]
fn a_rule_path_holding_a_character_a_url_always_escapes_is_refused() {
    // A request path reaches the matcher as the URL carries it, escaped; a rule path
    // holding the unescaped character could never match it.
    for (path, escaped) in [("/é", "/%C3%A9"), ("/{x}", "/%7Bx%7D"), ("/a\"b", "/a%22b")] {
        let url = url::Url::parse(&format!("https://api.example.com{path}")).unwrap();
        assert_eq!(url.path(), escaped, "the URL parser escapes {path}");
        let text = refused(&with(base(), "path", json!(path)));
        assert!(text.contains("a URL always escapes"), "{path}: {text}");
    }
    for path in ["/a<b", "/a>b", "/a`b", "/caf\u{e9}/x", "/\u{1F600}"] {
        let text = refused(&with(base(), "path", json!(path)));
        assert!(
            text.contains("would never match a request"),
            "{path}: {text}"
        );
    }
    // What a URL carries unescaped is still a path: sub-delimiters, colon and at sign.
    for path in ["/a:b@c", "/a!$&'()*+,;=", "/~user/a-b_c.d"] {
        assert_eq!(rule(&with(base(), "path", json!(path))).path(), path);
    }
}

/// The text a nested rule is refused at: `[` and `]` nested as deep as fits in the
/// 16 KiB limit, inside the object and as the whole text.
fn nested_texts() -> Vec<Vec<u8>> {
    let depth = 16 * 1024 / 2 - 64;
    let nest = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let inside = format!("{{\"id\":\"x\",\"reason\":{nest}}}");
    assert!(inside.len() <= 16 * 1024 && nest.len() <= 16 * 1024);
    vec![nest.into_bytes(), inside.into_bytes()]
}

const NESTED_CHILD: &str = "IKIGAI_HTTP_EGRESS_NESTED_CHILD";

#[test]
fn rule_text_nested_to_the_size_limit_is_refused_on_a_small_stack() {
    if std::env::var_os(NESTED_CHILD).is_some() {
        // The child: parse on a 512 KiB stack, a quarter of a default thread's 2 MiB.
        // An unoptimized build needs about 256 KiB for serde_json's 128 levels; the
        // 8,000 levels of this text, unlimited, would need many times this.
        let worker = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                for text in nested_texts() {
                    let rule = Rule::from_json(&text).expect_err("refused");
                    assert_eq!(rule.to_string(), "the rule text is not JSON");
                    let stored = StoredRule::from_json(&text).expect_err("refused");
                    assert_eq!(stored.to_string(), "the rule text is not JSON");
                }
            })
            .unwrap();
        worker
            .join()
            .expect("the parse finished on the small stack");
        println!("nested rule text refused on a small stack");
        return;
    }
    // A stack overflow aborts the whole process and cannot be caught, so the parse runs
    // in a child process: this same test binary, running only this test.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "rule_text_nested_to_the_size_limit_is_refused_on_a_small_stack",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(NESTED_CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("nested rule text refused on a small stack"),
        "the child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn endpoint_refusals_are_sentences_without_backticks_that_name_what_was_refused() {
    let kernel = kernel(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
    created(&kernel);
    let proposed = write(
        &kernel,
        &with(base(), "port", json!(8443)),
        Some(1),
        &person(ALICE),
    )
    .unwrap();
    let digest = body(&proposed)["digest"].as_str().unwrap().to_string();
    let errors = [
        write(&kernel, &base(), None, &person(ALICE)).unwrap_err(),
        write(&kernel, &base(), Some(7), &person(ALICE)).unwrap_err(),
        approve(&kernel, &digest, &person(ALICE)).unwrap_err(),
        write(
            &kernel,
            &with(base(), "approver", json!(BOB)),
            Some(1),
            &person(ALICE),
        )
        .unwrap_err(),
        call(
            &kernel,
            Verb::Source,
            "urn:http:egress:rule:id:missing",
            &[],
            &person(ALICE),
        )
        .unwrap_err(),
    ];
    // This module's own text. Core's Display for InvalidArgument wraps the argument's
    // name in backticks (invalid argument `content`: ...); ACCESSIBILITY.md records that
    // as a Fail, so the detail is what is checked there.
    for err in &errors {
        let text = match err {
            Error::InvalidArgument { detail, .. } => detail.clone(),
            other => other.to_string(),
        };
        assert!(!text.contains('`'), "{text}");
    }
    assert!(errors[0].to_string().contains("github-api-read"));
    assert!(errors[1].to_string().contains("version 1, not version 7"));
    assert!(errors[2].to_string().contains(ALICE));
    assert!(errors[4].to_string().contains("missing"));
}
