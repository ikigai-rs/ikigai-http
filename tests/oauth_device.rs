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
        record.lock().unwrap().push(wait.as_secs());
        clock.advance_secs(wait.as_secs());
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
        started.verification_uri(),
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
    h.clock.advance_secs(61);
    assert_eq!(sign_in.open_count(), 0);
    block_on(sign_in.start_device()).unwrap();
    let (_, sleep) = sleeper(&h);
    let error = block_on(sign_in.wait(&abandoned, sleep)).unwrap_err();
    assert!(error.to_string().contains("is not open"), "{error}");
    h.assert_nothing_seen_holds_a_value();
}
