//! What happens around a renewal, for both grants (ledger #4245, the rework of PR 66):
//! a caller who hangs up during one, a busy token endpoint, a held token the host drops,
//! and a client id that is not plain text in a rule.
//!
//! Against a mock authorization server answered in this process (nothing reaches the
//! network), with a clock the test moves. Every token is generated per run, so no value
//! is in this file.

#![cfg(feature = "oauth")]

mod oauth_common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::executor::block_on;
use futures::future::join_all;
use futures::task::noop_waker;
use ikigai_core::{Error, Result};
use ikigai_http::egress::Secret;
use ikigai_http::oauth::{Grant, MemoryRefreshTokenStore, RefreshTokenStore, TokenClient};
use oauth_common::*;

const API_RULE: &str = r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#;
const CLIENT_SECRET_RULE: &str = r#"{"id": "billing-client-secret", "secret":
    "urn:secret:billing-client-secret", "placement": {"authorization": "basic", "user":
    "billing-agent"}, "host": "auth.example.com", "methods": ["POST"], "path": "/oauth/token"}"#;

fn client_credentials() -> TokenClient {
    TokenClient::new(TOKEN_URL, CLIENT_ID, Grant::ClientCredentials)
        .unwrap()
        .with_client_secret("billing-client-secret")
}

fn refreshing(store: Arc<dyn RefreshTokenStore>) -> TokenClient {
    let grant = Grant::RefreshToken {
        store,
        name: "billing-refresh".into(),
    };
    TokenClient::new(TOKEN_URL, CLIENT_ID, grant).unwrap()
}

fn harness(server: Server, client: TokenClient) -> Harness {
    Harness::build_with(server, &[API_RULE, CLIENT_SECRET_RULE], |source| {
        source.with_client("billing-api", client)
    })
}

/// A store holding a fresh refresh token, and the server accepting it once.
fn seeded(server: &Server) -> (Arc<MemoryRefreshTokenStore>, String) {
    let initial = generated("refresh-");
    server.accept_refresh(&initial);
    let store = Arc::new(MemoryRefreshTokenStore::new());
    store.insert("billing-refresh", Secret::new(initial.clone().into_bytes()));
    (store, initial)
}

/// Whether the store holds `token` now.
fn store_holds(store: &MemoryRefreshTokenStore, token: &str) -> bool {
    let current = store.read("billing-refresh").unwrap().unwrap();
    let probe = MemoryRefreshTokenStore::new();
    probe.insert("x", Secret::new(token.as_bytes().to_vec()));
    probe
        .replace("x", &current, Secret::new(Vec::new()))
        .unwrap()
}

/// Poll a future once, as a caller does before it hangs up.
fn poll_once<F: Future>(future: &mut Pin<Box<F>>) -> Poll<F::Output> {
    let waker = noop_waker();
    future.as_mut().poll(&mut Context::from_waker(&waker))
}

// ---------------------------------------------------------------------------------
// 1. A caller who hangs up during a renewal
// ---------------------------------------------------------------------------------

#[test]
fn a_caller_dropped_during_a_refresh_leaves_it_to_the_next_caller() {
    let server = Server::rotating(3600).late(8);
    let (store, initial) = seeded(&server);
    let h = harness(server, refreshing(store.clone()));
    let agent = h.agent();

    // The server spends `initial` and answers a new refresh token; the caller hangs up
    // before it reads the answer.
    let mut first = Box::pin(h.get(&agent));
    assert!(poll_once(&mut first).is_pending());
    assert_eq!(h.server.token_requests().len(), 1);
    drop(first);

    // The next caller continues that renewal: one token request in total, and the new
    // refresh token is in the store.
    let answer = block_on(h.get(&agent)).unwrap();
    assert_eq!(answer, b"[\"invoice\"]");
    assert_eq!(h.server.token_requests().len(), 1);
    let issued = h.server.refresh_issued();
    assert_eq!(issued.len(), 2);
    assert!(!store_holds(&store, &initial));
    assert!(store_holds(&store, &issued[1]));
    assert_eq!(
        header(&h.server.api_requests()[0], "authorization").unwrap(),
        format!("Bearer {}", h.server.issued()[0])
    );

    // The next renewal presents the new refresh token, and the server accepts it.
    h.clock.advance_secs(3600);
    block_on(h.get(&agent)).unwrap();
    let requests = h.server.token_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        form_value(&requests[1], "refresh_token").as_deref(),
        Some(issued[1].as_str())
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn when_several_wait_and_the_first_hangs_up_the_others_get_the_renewal() {
    let server = Server::rotating(3600).late(8);
    let (store, _) = seeded(&server);
    let h = harness(server, refreshing(store.clone()));
    let agent = h.agent();

    let mut first = Box::pin(h.get(&agent));
    let mut waiting: Vec<_> = (0..4).map(|_| Box::pin(h.get(&agent))).collect();
    assert!(poll_once(&mut first).is_pending());
    for future in &mut waiting {
        assert!(poll_once(future).is_pending());
    }
    drop(first);

    let answers: Vec<Result<Vec<u8>>> = block_on(join_all(waiting));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.token_requests().len(), 1);
    assert!(store_holds(&store, &h.server.refresh_issued()[1]));
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_caller_dropped_during_a_client_credentials_request_leaves_it_to_the_next() {
    let h = harness(Server::issuing(3600).late(8), client_credentials());
    let agent = h.agent();
    let mut first = Box::pin(h.get(&agent));
    assert!(poll_once(&mut first).is_pending());
    drop(first);

    let mut waiting: Vec<_> = (0..3).map(|_| Box::pin(h.get(&agent))).collect();
    for future in &mut waiting {
        assert!(poll_once(future).is_pending());
    }
    let answers: Vec<Result<Vec<u8>>> = block_on(join_all(waiting));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.token_requests().len(), 1);
    assert_eq!(h.server.issued().len(), 1);
    h.assert_nothing_seen_holds_a_value();
}

// ---------------------------------------------------------------------------------
// 2. A busy token endpoint
// ---------------------------------------------------------------------------------

fn busy(status: u16) -> String {
    format!(
        "unavailable: the token endpoint auth.example.com/oauth/token is busy or failing \
         (HTTP {status}), so no access token was obtained for urn:secret:billing-api; try \
         again later"
    )
}

#[test]
fn a_busy_or_failing_server_is_said_to_be_busy_whatever_its_body() {
    for status in [429, 500, 502, 503, 504] {
        let h = harness(Server::busy(status, None), client_credentials());
        let error = block_on(h.get(&h.agent())).unwrap_err();
        assert!(
            matches!(error, Error::Unavailable(_)),
            "{status}: {error:?}"
        );
        assert_eq!(error.to_string(), busy(status));
        // Without Retry-After, the next call asks again.
        block_on(h.get(&h.agent())).unwrap_err();
        assert_eq!(h.server.token_requests().len(), 2, "{status}");
        h.saw_error(&error);
        h.assert_nothing_seen_holds_a_value();
    }
}

#[test]
fn retry_after_holds_every_caller_until_then() {
    let h = harness(Server::busy(503, Some("120")), client_credentials());
    let agent = h.agent();
    for _ in 0..21 {
        let error = block_on(h.get(&agent)).unwrap_err();
        assert!(matches!(error, Error::Unavailable(_)), "{error:?}");
        assert_eq!(error.to_string(), busy(503));
    }
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(119);
    assert_eq!(block_on(h.get(&agent)).unwrap_err().to_string(), busy(503));
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(1);
    block_on(h.get(&agent)).unwrap_err();
    assert_eq!(h.server.token_requests().len(), 2);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn retry_after_is_held_at_most_five_minutes() {
    let h = harness(Server::busy(429, Some("86400")), client_credentials());
    let agent = h.agent();
    block_on(h.get(&agent)).unwrap_err();
    h.clock.advance_secs(299);
    assert_eq!(block_on(h.get(&agent)).unwrap_err().to_string(), busy(429));
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(1);
    block_on(h.get(&agent)).unwrap_err();
    assert_eq!(h.server.token_requests().len(), 2);
}

#[test]
fn a_busy_server_does_not_stop_a_refreshing_client_or_spend_its_token() {
    let server = Server::busy(503, None);
    let (store, initial) = seeded(&server);
    let h = harness(server, refreshing(store.clone()));
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(error.to_string(), busy(503));
    block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(h.server.token_requests().len(), 2);
    assert!(store_holds(&store, &initial));
}

// ---------------------------------------------------------------------------------
// 3. A held token the host drops
// ---------------------------------------------------------------------------------

#[test]
fn forget_drops_the_held_token_so_the_next_use_asks_again() {
    let h = harness(Server::issuing(3600), client_credentials());
    let agent = h.agent();
    block_on(h.get(&agent)).unwrap();
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 1);

    // The API answered 401: the token was revoked. The host drops it.
    assert!(block_on(h.tokens.forget("urn:secret:billing-api")));
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    let issued = h.server.issued();
    assert_eq!(
        header(&h.server.api_requests()[2], "authorization").unwrap(),
        format!("Bearer {}", issued[1])
    );
    assert!(!block_on(h.tokens.forget("no-such-client")));
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn forget_never_touches_the_refresh_token() {
    let server = Server::not_rotating(3600);
    let (store, initial) = seeded(&server);
    let h = harness(server, refreshing(store.clone()));
    block_on(h.get(&h.agent())).unwrap();
    assert!(block_on(h.tokens.forget("billing-api")));
    assert!(store_holds(&store, &initial));
    block_on(h.get(&h.agent())).unwrap();
    let requests = h.server.token_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        form_value(&requests[1], "refresh_token").as_deref(),
        Some(initial.as_str())
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn forget_does_not_start_a_stopped_client() {
    let server = Server::rotating(3600);
    let store = Arc::new(MemoryRefreshTokenStore::new());
    // A refresh token the server never issued: it answers invalid_grant.
    store.insert(
        "billing-refresh",
        Secret::new(generated("refresh-").into_bytes()),
    );
    let h = harness(server, refreshing(store));
    let stopped = block_on(h.get(&h.agent())).unwrap_err();
    assert!(block_on(h.tokens.forget("billing-api")));
    let again = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(again.to_string(), stopped.to_string());
    assert_eq!(h.server.token_requests().len(), 1);
}

// ---------------------------------------------------------------------------------
// 4. invalid_grant, in words that do not alarm
// ---------------------------------------------------------------------------------

#[test]
fn a_refresh_token_no_longer_accepted_says_why_it_may_be() {
    let server = Server::rotating(3600);
    let store = Arc::new(MemoryRefreshTokenStore::new());
    store.insert(
        "billing-refresh",
        Secret::new(generated("refresh-").into_bytes()),
    );
    let h = harness(server, refreshing(store));
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        "conflict: the refresh token for urn:secret:billing-api at \
         auth.example.com/oauth/token is no longer accepted: it expired, was revoked, or was \
         used twice, so the client has stopped; a person must sign in again to grant a new \
         refresh token, and should revoke this client's tokens at the authorization server \
         if they did not expect this"
    );
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();
}

// ---------------------------------------------------------------------------------
// 5. A client id that form encoding changes
// ---------------------------------------------------------------------------------

const ODD_ID: &str = "billing agent@example";
const ODD_ID_FORM: &str = "billing+agent%40example";

fn odd_harness(rule_user: &str) -> Harness {
    let rule = format!(
        r#"{{"id": "billing-client-secret", "secret": "urn:secret:billing-client-secret",
        "placement": {{"authorization": "basic", "user": "{rule_user}"}},
        "host": "auth.example.com", "methods": ["POST"], "path": "/oauth/token"}}"#
    );
    let client = TokenClient::new(TOKEN_URL, ODD_ID, Grant::ClientCredentials)
        .unwrap()
        .with_client_secret("billing-client-secret");
    Harness::build_with(Server::issuing(3600), &[API_RULE, &rule], |source| {
        source.with_client("billing-api", client)
    })
}

#[test]
fn a_rule_names_the_client_id_in_form_encoding() {
    let h = odd_harness(ODD_ID_FORM);
    block_on(h.get(&h.agent())).unwrap();
    let request = &h.server.token_requests()[0];
    assert_eq!(
        header(request, "authorization").unwrap(),
        format!(
            "Basic {}",
            b64(&format!("{ODD_ID_FORM}:{}", h.client_secret))
        )
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_rule_with_the_plain_client_id_is_refused_naming_the_form() {
    let h = odd_harness(ODD_ID);
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "denied: no egress rule lets urn:secret:billing-client-secret be sent as the Basic \
             password of client {ODD_ID} with POST auth.example.com/oauth/token (a rule's user \
             holds the client id in form encoding, here {ODD_ID_FORM}), so no access token \
             was obtained for urn:secret:billing-api"
        )
    );
    assert!(h.server.token_requests().is_empty());
}
