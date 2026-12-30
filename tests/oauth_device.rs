//! The device grant (RFC 8628): how a person on a terminal signs in (ledger #5371).
//!
//! Against the mock authorization server in `oauth_common` (nothing reaches the network),
//! with a clock the test moves: the host's `sleep` here advances it instead of waiting.

#![cfg(feature = "oauth")]

mod oauth_common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::executor::block_on;
use futures::FutureExt;
use ikigai_core::Error;
use ikigai_http::egress::Secret;
use ikigai_http::oauth::{Grant, MemoryRefreshTokenStore, RefreshTokenStore, SignIn, TokenClient};
use oauth_common::*;

const RULES: &[&str] = &[
    r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#,
];

fn harness(server: Server, store: Arc<MemoryRefreshTokenStore>) -> (Harness, SignIn) {
    let grant = Grant::RefreshToken {
        store,
        name: "billing-refresh".into(),
    };
    let client = TokenClient::new(TOKEN_URL, CLIENT_ID, grant).unwrap();
    build(server, client)
}

fn build(server: Server, client: TokenClient) -> (Harness, SignIn) {
    let h = Harness::build_with(server, RULES, |source| {
        source.with_client("billing-api", client)
    });
    let sign_in = SignIn::new(h.tokens.clone(), "urn:secret:billing-api")
        .unwrap()
        .with_device_url(DEVICE_URL)
        .unwrap();
    (h, sign_in)
}

/// The host's sleep: it records each wait and moves the clock that far.
fn sleeper(
    h: &Harness,
) -> (
    Arc<Mutex<Vec<u64>>>,
    impl Fn(Duration) -> futures::future::Ready<()>,
) {
    let waits = Arc::new(Mutex::new(Vec::new()));
    let clock = h.clock.clone();
    let record = waits.clone();
    (waits, move |wait: Duration| {
        // A wait of zero is a poll with no gap: the wait must have ended before then.
        assert!(!wait.is_zero(), "a wait of zero");
        record.lock().unwrap().push(wait.as_secs());
        clock.advance_millis(u64::try_from(wait.as_millis()).unwrap());
        futures::future::ready(())
    })
}

#[test]
fn a_person_signs_in_on_another_device_honoring_interval_and_slow_down() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(
        Server::signing_in(&["pending", "slow_down", "issue"]),
        store.clone(),
    );
    let started = block_on(sign_in.start_device()).unwrap();
    assert_eq!(
        started.verification_uri().as_str(),
        "https://auth.example.com/device"
    );
    assert_eq!(started.user_code(), "WDJB-MJHT");
    assert_eq!(started.expires_in(), Duration::from_secs(60));
    h.saw(format!("{started:?} {sign_in:?}"));
    assert!(!format!("{started:?}").contains("WDJB-MJHT"));

    let (waits, sleep) = sleeper(&h);
    block_on(sign_in.wait(&started, sleep)).unwrap();
    // The interval (5 s), then five more after `slow_down` (RFC 8628 section 3.5).
    assert_eq!(*waits.lock().unwrap(), vec![5, 10]);
    assert!(store.read("billing-refresh").unwrap().is_some());
    assert_eq!(sign_in.open_count(), 0);

    // The client now refreshes with the stored token; the caller sees only the API.
    assert_eq!(block_on(h.get(&h.agent())).unwrap(), b"[\"invoice\"]");
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_stopped_client_starts_again_after_a_device_sign_in() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    // A refresh token the server does not accept stops the client.
    store.insert(
        "billing-refresh",
        Secret::new(generated("refresh-").into_bytes()),
    );
    let (h, sign_in) = harness(Server::signing_in(&["issue"]), store);
    let stopped = block_on(h.get(&h.agent())).unwrap_err();
    assert!(
        stopped.to_string().contains("a person must sign in again"),
        "{stopped}"
    );

    let started = block_on(sign_in.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    block_on(sign_in.wait(&started, sleep)).unwrap();
    assert_eq!(block_on(h.get(&h.agent())).unwrap(), b"[\"invoice\"]");
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_expired_device_code_ends_the_wait_at_the_end_of_its_life() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&[]), store.clone());
    let started = block_on(sign_in.start_device()).unwrap();
    let (waits, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "conflict: the sign-in for urn:secret:billing-api expired before the person finished \
         it; start again"
    );
    // Sixty seconds at five each: no poll after the code's life.
    assert!(waits.lock().unwrap().iter().sum::<u64>() <= 65);
    assert!(h.server.token_requests().len() <= 13);
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn the_server_saying_the_code_expired_is_refused_the_same_way() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&["pending", "expired_token"]), store);
    let started = block_on(sign_in.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(error
        .to_string()
        .contains("expired before the person finished"));
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_person_who_says_no_is_refused() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(
        Server::signing_in(&["pending", "access_denied"]),
        store.clone(),
    );
    let started = block_on(sign_in.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "denied: the person declined the sign-in for urn:secret:billing-api, so no refresh \
         token was granted"
    );
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_host_that_drops_a_waiting_sign_in_leaves_nothing_behind() {
    let server = Server::signing_in(&[]);
    let initial = generated("refresh-");
    server.accept_refresh(&initial);
    let store = Arc::new(MemoryRefreshTokenStore::new());
    store.insert("billing-refresh", Secret::new(initial.into_bytes()));
    let (h, sign_in) = harness(server, store);
    let started = block_on(sign_in.start_device()).unwrap();
    // A sleep that never ends: the host gives up and drops the wait.
    let never = |_: Duration| futures::future::pending::<()>();
    assert!(sign_in.wait(&started, never).now_or_never().is_none());
    assert_eq!(sign_in.open_count(), 0);
    // The client is not stopped and refreshes as before.
    assert_eq!(block_on(h.get(&h.agent())).unwrap(), b"[\"invoice\"]");
    // The dropped sign-in cannot be waited on again.
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("is not open"), "{error}");
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn open_sign_ins_have_a_limit_and_an_abandoned_one_is_forgotten() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&[]), store);
    let sign_in = sign_in.with_max_open(2);
    block_on(sign_in.start_device()).unwrap();
    let abandoned = block_on(sign_in.start_device()).unwrap();
    let error = block_on(sign_in.start_device()).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    assert_eq!(h.server.device_requests.lock().unwrap().len(), 2);
    // A new start forgets the abandoned ones by itself.
    h.clock.advance_secs(61);
    block_on(sign_in.start_device()).unwrap();
    block_on(sign_in.start_device()).unwrap();
    assert_eq!(sign_in.open_count(), 2);
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&abandoned, sleep)).unwrap_err();
    assert!(error.to_string().contains("is not open"), "{error}");
    h.assert_nothing_seen_holds_a_value();
}

/// A device sign-in that a host is waiting on counts against the limit until the wait ends
/// or is dropped (ledger #5371, third round, number 2).
#[test]
fn a_sign_in_being_waited_on_counts_against_the_limit() {
    let (h, sign_in) = harness(
        Server::signing_in(&[]),
        Arc::new(MemoryRefreshTokenStore::new()),
    );
    let sign_in = sign_in.with_max_open(1);
    let started = block_on(sign_in.start_device()).unwrap();
    let never = |_: Duration| futures::future::pending::<()>();
    let mut waiting = Box::pin(sign_in.wait(&started, never));
    assert!((&mut waiting).now_or_never().is_none());
    assert_eq!(sign_in.open_count(), 1);
    let error = block_on(sign_in.start_device()).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    assert_eq!(h.server.device_requests.lock().unwrap().len(), 1);
    // Dropped: the place is given back.
    drop(waiting);
    assert_eq!(sign_in.open_count(), 0);
    let again = block_on(sign_in.start_device()).unwrap();
    // A wait that ends gives the place back too.
    let (_, sleep) = sleeper(&h);
    block_on(sign_in.wait(&again, sleep)).unwrap_err();
    assert_eq!(sign_in.open_count(), 0);
    h.assert_nothing_seen_holds_a_value();
}

/// A server whose device authorization answer has these fields instead of its own.
fn answering(script: &[&'static str], fields: serde_json::Value) -> Server {
    let server = Server::signing_in(script);
    let serde_json::Value::Object(fields) = fields else {
        unreachable!()
    };
    *server.device_fields.lock().unwrap() = fields;
    server
}

fn waits_for(server: Server) -> (Vec<u64>, std::result::Result<(), Error>, Harness) {
    let (h, sign_in) = harness(server, Arc::new(MemoryRefreshTokenStore::new()));
    let started = block_on(sign_in.start_device()).unwrap();
    let (waits, sleep) = sleeper(&h);
    let result = block_on(sign_in.wait(&started, sleep));
    if let Err(error) = &result {
        h.saw_error(error);
    }
    let waits = waits.lock().unwrap().clone();
    (waits, result, h)
}

#[test]
fn a_failed_poll_never_shortens_a_long_interval() {
    // The server asks for 15 seconds; a poll that fails at the transport doubles it, and
    // never drops it to ten (what the library does by default).
    let (waits, result, h) = waits_for(answering(
        &["down", "issue"],
        serde_json::json!({"interval": 15}),
    ));
    result.unwrap();
    assert_eq!(waits, vec![30]);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_failed_poll_after_slow_down_keeps_the_longer_interval() {
    let (waits, result, h) = waits_for(Server::signing_in(&["slow_down", "down", "issue"]));
    result.unwrap();
    // 5, then 10 after `slow_down`, then twice that after the failed poll.
    assert_eq!(waits, vec![10, 20]);
    h.assert_nothing_seen_holds_a_value();
}

/// The person approves while the network is down for 320 of the code's 600 seconds: the
/// wait doubles after each failed poll up to a minute, so the sign-in still ends in
/// success soon after the network comes back (ledger #5371, third round, number 1).
#[test]
fn a_person_who_approves_during_a_long_failure_is_noticed_after_it() {
    let server = answering(&["down"], serde_json::json!({"expires_in": 600}));
    let (h, sign_in) = harness(server, Arc::new(MemoryRefreshTokenStore::new()));
    let started = block_on(sign_in.start_device()).unwrap();
    let waits = Arc::new(Mutex::new(Vec::new()));
    let elapsed = Arc::new(Mutex::new(0u64));
    let sleep = {
        let (waits, elapsed) = (waits.clone(), elapsed.clone());
        let (clock, server) = (h.clock.clone(), h.server.clone());
        move |wait: Duration| {
            assert!(!wait.is_zero(), "a wait of zero");
            let millis = u64::try_from(wait.as_millis()).unwrap();
            waits.lock().unwrap().push(wait.as_secs());
            clock.advance_millis(millis);
            let mut elapsed = elapsed.lock().unwrap();
            *elapsed += millis;
            // Down until 320 seconds; the person approved meanwhile.
            let step = if *elapsed < 320_000 { "down" } else { "issue" };
            *server.script.lock().unwrap() = [step].into_iter().collect();
            futures::future::ready(())
        }
    };
    block_on(sign_in.wait(&started, sleep)).unwrap();
    assert_eq!(*waits.lock().unwrap(), vec![10, 20, 40, 60, 60, 60, 60, 60]);
    assert_eq!(*elapsed.lock().unwrap(), 370_000);
    assert_eq!(sign_in.open_count(), 0);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_failed_poll_never_shortens_an_interval_longer_than_a_minute() {
    // 60 s, then 65 after `slow_down`: a failed poll keeps 65 rather than doubling past
    // the minute or dropping to it.
    let (waits, result, h) = waits_for(answering(
        &["slow_down", "down", "down", "issue"],
        serde_json::json!({"interval": 60, "expires_in": 600}),
    ));
    result.unwrap();
    assert_eq!(waits, vec![65, 65, 65]);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn each_wait_is_at_least_one_second() {
    let (waits, result, _) = waits_for(answering(
        &["pending", "issue"],
        serde_json::json!({"interval": 0}),
    ));
    result.unwrap();
    assert_eq!(waits, vec![1]);
}

#[test]
fn each_wait_is_at_most_the_time_left() {
    let (waits, result, h) = waits_for(answering(&[], serde_json::json!({"expires_in": 7})));
    let error = result.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("expired before the person finished"),
        "{error}"
    );
    assert_eq!(waits, vec![5, 2]);
    // Two polls, at 0 and 5 seconds; none at the end of the code's life.
    assert_eq!(h.server.token_requests().len(), 2);
}

#[test]
fn a_busy_token_endpoint_is_waited_for_until_its_retry_after() {
    let (waits, result, h) = waits_for(Server::signing_in(&["busy", "issue"]));
    result.unwrap();
    assert_eq!(waits, vec![40]);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_retry_after_is_kept_to_five_minutes() {
    let (waits, result, h) = waits_for(answering(
        &["busy:600", "issue"],
        serde_json::json!({"expires_in": 900}),
    ));
    result.unwrap();
    assert_eq!(waits, vec![300]);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_retry_after_never_shortens_the_interval() {
    // Busy doubles 5 to 10; a Retry-After of one second does not wait less.
    let (waits, result, _) = waits_for(Server::signing_in(&["busy:1", "issue"]));
    result.unwrap();
    assert_eq!(waits, vec![10]);
}

#[test]
fn a_retry_after_is_used_for_one_wait_only() {
    let (waits, result, _) = waits_for(answering(
        &["busy:40", "pending", "issue"],
        serde_json::json!({"expires_in": 600}),
    ));
    result.unwrap();
    assert_eq!(waits, vec![40, 10]);
}

#[test]
fn the_client_scopes_are_asked_for_at_the_device_endpoint() {
    let grant = Grant::RefreshToken {
        store: Arc::new(MemoryRefreshTokenStore::new()),
        name: "billing-refresh".into(),
    };
    let client = TokenClient::new(TOKEN_URL, CLIENT_ID, grant)
        .unwrap()
        .with_scopes(["invoices", "offline_access"]);
    let (h, sign_in) = build(Server::signing_in(&[]), client);
    block_on(sign_in.start_device()).unwrap();
    let sent = h.server.device_requests.lock().unwrap()[0].clone();
    assert_eq!(
        form_value(&sent, "scope").as_deref(),
        Some("invoices offline_access")
    );
}

#[test]
fn a_redirect_at_the_token_endpoint_ends_the_wait_at_once() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&[]), store.clone());
    let started = block_on(sign_in.start_device()).unwrap();
    *h.server.canned_token.lock().unwrap() = Some(Canned::Answer(
        307,
        vec![("Location", "https://elsewhere.example.net/token".into())],
        String::new(),
    ));
    let (waits, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "denied: the token endpoint auth.example.com/oauth/token answered a redirect (HTTP 307), \
         which is never followed, for urn:secret:billing-api; start the sign-in again"
    );
    assert!(waits.lock().unwrap().is_empty());
    assert_eq!(h.server.token_requests().len(), 1);
    assert_eq!(sign_in.open_count(), 0);
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_token_endpoint_down_until_the_end_says_so() {
    let (_, result, h) = waits_for(answering(
        &[
            "down", "down", "down", "down", "down", "down", "down", "down",
        ],
        serde_json::json!({"expires_in": 20}),
    ));
    let error = result.unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflict: the sign-in for urn:secret:billing-api expired while the token endpoint \
         auth.example.com/oauth/token could not be reached; start again"
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn the_life_counts_from_the_start_not_from_the_wait() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&[]), store);
    let started = block_on(sign_in.start_device()).unwrap();
    // The host shows the code and waits fifty seconds before it starts to poll.
    h.clock.advance_secs(50);
    let (waits, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    assert!(error.to_string().contains("expired before"), "{error}");
    assert_eq!(*waits.lock().unwrap(), vec![5, 5]);
}

#[test]
fn a_sign_in_expires_inside_wait() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&["issue"]), store.clone());
    let started = block_on(sign_in.start_device()).unwrap();
    // No `open_count` here: `wait` itself must see that the time ended.
    h.clock.advance_secs(61);
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("expired before"), "{error}");
    assert!(h.server.token_requests().is_empty());
    assert!(store.read("billing-refresh").unwrap().is_none());
}

#[test]
fn an_answer_beyond_the_stated_maximums_is_refused_before_it_is_used() {
    for (fields, why) in [
        (
            serde_json::json!({"interval": 61}),
            "a polling interval of 61 seconds",
        ),
        (
            serde_json::json!({"expires_in": 3601}),
            "a code that lives 3601 seconds",
        ),
        (
            serde_json::json!({"verification_uri": "http://auth.example.com/device"}),
            "not an https address",
        ),
        (
            serde_json::json!({"verification_uri_complete": "http://auth.example.com/device?c=1"}),
            "not an https address",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{202E}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\nMJHT"}),
            "visible ASCII",
        ),
        (serde_json::json!({"user_code": ""}), "empty"),
        (
            serde_json::json!({"user_code": "WDJB\u{2028}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{2029}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{200B}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{2060}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{FEFF}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{00AD}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{E0041}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{00E9}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "W".repeat(65)}),
            "longer than 64",
        ),
        (
            serde_json::json!({"user_code": "W".repeat(60_000)}),
            "longer than 64",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{061C}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{200E}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{200F}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{2066}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{2067}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{2068}MJHT"}),
            "visible ASCII",
        ),
        (
            serde_json::json!({"user_code": "WDJB\u{2069}MJHT"}),
            "visible ASCII",
        ),
    ] {
        let (h, sign_in) = harness(
            answering(&[], fields),
            Arc::new(MemoryRefreshTokenStore::new()),
        );
        let error = block_on(sign_in.start_device()).unwrap_err();
        h.saw_error(&error);
        assert!(error.to_string().contains(why), "{error}");
        assert_eq!(sign_in.open_count(), 0);
        h.assert_nothing_seen_holds_a_value();
    }
}

#[test]
fn a_user_code_of_64_visible_characters_and_spaces_is_accepted() {
    let code = format!("{} {}", "W".repeat(31), "~".repeat(32));
    let (_, sign_in) = harness(
        answering(&[], serde_json::json!({"user_code": code})),
        Arc::new(MemoryRefreshTokenStore::new()),
    );
    let started = block_on(sign_in.start_device()).unwrap();
    assert_eq!(started.user_code(), code);
}

#[test]
fn both_verification_addresses_are_returned_as_parsed() {
    let (h, sign_in) = harness(
        answering(
            &[],
            serde_json::json!({"verification_uri_complete": "https://auth.example.com/device?user_code=WDJB-MJHT"}),
        ),
        Arc::new(MemoryRefreshTokenStore::new()),
    );
    let started = block_on(sign_in.start_device()).unwrap();
    assert_eq!(started.verification_uri().scheme(), "https");
    let complete = started.verification_uri_complete().unwrap();
    assert_eq!(complete.scheme(), "https");
    assert_eq!(complete.query(), Some("user_code=WDJB-MJHT"));
    h.saw(format!("{started:?}"));
}

#[test]
fn the_second_limit_check_after_the_device_answer() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&[]).slow(), store);
    let sign_in = sign_in.with_max_open(1);
    // Both pass the first check before either answer arrives; only one may open.
    let (a, b) = block_on(futures::future::join(
        sign_in.start_device(),
        sign_in.start_device(),
    ));
    assert_eq!(h.server.device_requests.lock().unwrap().len(), 2);
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    let error = a.err().or(b.err()).unwrap();
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    assert_eq!(sign_in.open_count(), 1);
}

#[test]
fn a_device_sign_in_works_only_on_the_sign_in_that_started_it() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, first) = harness(Server::signing_in(&["issue"]), store);
    let second = SignIn::new(h.tokens.clone(), "billing-api")
        .unwrap()
        .with_device_url(DEVICE_URL)
        .unwrap();
    let mine = block_on(first.start_device()).unwrap();
    let theirs = block_on(second.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    let error = block_on(second.wait(&mine, &sleep)).unwrap_err();
    assert!(error.to_string().contains("is not open"), "{error}");
    // Neither was touched.
    assert_eq!(first.open_count(), 1);
    assert_eq!(second.open_count(), 1);
    block_on(first.wait(&mine, &sleep)).unwrap();
    drop(theirs);
}

#[test]
fn a_client_with_a_secret_is_refused_by_the_device_grant() {
    let grant = Grant::RefreshToken {
        store: Arc::new(MemoryRefreshTokenStore::new()),
        name: "billing-refresh".into(),
    };
    let client = TokenClient::new(TOKEN_URL, CLIENT_ID, grant)
        .unwrap()
        .with_client_secret("billing-client-secret");
    let (h, sign_in) = build(Server::signing_in(&[]), client);
    let error = block_on(sign_in.start_device()).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
    assert!(error.to_string().contains("for public clients"), "{error}");
    assert!(h.server.device_requests.lock().unwrap().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_failure_at_the_device_address_names_that_address() {
    let (h, sign_in) = harness(
        Server::signing_in(&[]),
        Arc::new(MemoryRefreshTokenStore::new()),
    );
    h.server
        .device_busy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let error = block_on(sign_in.start_device()).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "unavailable: the device authorization endpoint auth.example.com/oauth/device is busy \
         or failing (HTTP 503), for urn:secret:billing-api; no sign-in started; try again later"
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_token_that_is_not_bearer_is_refused_at_a_device_sign_in() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&["dpop"]), store.clone());
    let started = block_on(sign_in.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("requires DPoP"), "{error}");
    assert!(store.read("billing-refresh").unwrap().is_none());
}

#[test]
fn a_device_answer_with_no_refresh_token_is_refused() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(Server::signing_in(&["no_refresh"]), store.clone());
    let started = block_on(sign_in.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
    h.saw_error(&error);
    assert!(
        error.to_string().contains("issued no refresh token"),
        "{error}"
    );
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_server_that_answers_a_dpop_error_is_named_at_a_device_sign_in() {
    for code in ["use_dpop_nonce", "invalid_dpop_proof"] {
        let (h, sign_in) = harness(
            Server::signing_in(&[]),
            Arc::new(MemoryRefreshTokenStore::new()),
        );
        let started = block_on(sign_in.start_device()).unwrap();
        *h.server.canned_token.lock().unwrap() = Some(Canned::Answer(
            400,
            vec![("Content-Type", "application/json".into())],
            serde_json::json!({ "error": code }).to_string(),
        ));
        let (_, sleep) = sleeper(&h);
        let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
        h.saw_error(&error);
        assert!(
            error.to_string().contains("requires DPoP"),
            "{code}: {error}"
        );
        h.assert_nothing_seen_holds_a_value();
    }
}
