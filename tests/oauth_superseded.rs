//! A token request that outlives its caller (ledger #4245, the second rework of PR 66):
//! it can be collected hours later, after a new sign-in or after the host dropped the
//! token. Its time counts from when it was sent, and `resume` and `forget` mark it as
//! superseded, so its result neither counts as new nor undoes what the host did.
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

const HOUR: u64 = 3600;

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

/// A person signs in again: the server accepts their new refresh token once, and the
/// host puts it in the store.
fn sign_in(h: &Harness, store: &MemoryRefreshTokenStore) -> String {
    let new = generated("refresh-");
    h.server.accept_refresh(&new);
    store.insert("billing-refresh", Secret::new(new.clone().into_bytes()));
    new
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

/// Start a use and hang up after one poll: the token request is sent and parked in the
/// client's state, its answer not yet read.
fn park(h: &Harness) {
    let agent = h.agent();
    let mut first = Box::pin(h.get(&agent));
    assert!(poll_once(&mut first).is_pending());
    assert_eq!(h.server.token_requests().len(), 1);
    drop(first);
}

/// The bearer token the API received in its `n`th request.
fn api_bearer(h: &Harness, n: usize) -> String {
    header(&h.server.api_requests()[n], "authorization")
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------------------
// 1. A token's time counts from when its request was sent
// ---------------------------------------------------------------------------------

#[test]
fn a_token_collected_eight_hours_late_is_not_handed_out_and_is_asked_for_again() {
    let h = harness(Server::issuing(HOUR).late(8), client_credentials());
    let agent = h.agent();
    park(&h);
    h.clock.advance_secs(8 * HOUR);

    // The answer, good for one hour eight hours ago, is not used: the same use asks
    // again, once.
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    let issued = h.server.issued();
    assert_eq!(api_bearer(&h, 0), format!("Bearer {}", issued[1]));

    // The new token is held for its own lifetime only (renewed a minute early).
    h.clock.advance_secs(HOUR - 61);
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    h.clock.advance_secs(1);
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 3);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_token_collected_late_is_held_until_its_send_time_plus_its_lifetime() {
    let h = harness(Server::issuing(HOUR).late(8), client_credentials());
    let agent = h.agent();
    park(&h);
    h.clock.advance_secs(600);

    // Still good: handed out and held, but only until an hour after it was sent.
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(HOUR - 61 - 600);
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(1);
    block_on(h.get(&agent)).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
}

#[test]
fn retry_after_counts_from_when_the_request_was_sent() {
    let h = harness(Server::busy(503, Some("120")).late(8), client_credentials());
    let agent = h.agent();
    park(&h);
    h.clock.advance_secs(60);
    let error = block_on(h.get(&agent)).unwrap_err();
    assert!(matches!(error, Error::Unavailable(_)), "{error:?}");
    h.clock.advance_secs(59);
    block_on(h.get(&agent)).unwrap_err();
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(1);
    block_on(h.get(&agent)).unwrap_err();
    assert_eq!(h.server.token_requests().len(), 2);
}

// ---------------------------------------------------------------------------------
// 2. A new sign-in while a request is parked
// ---------------------------------------------------------------------------------

/// A refreshing client's request is parked; a person signs in again and the host calls
/// `calls`; the next use must succeed with the new person's token.
fn sign_in_while_parked(calls: &[&str]) {
    let server = Server::rotating(HOUR).late(8);
    let (store, _) = seeded(&server);
    let h = harness(server, refreshing(store.clone()));
    park(&h);
    let new = sign_in(&h, &store);
    for call in calls {
        let found = match *call {
            "resume" => block_on(h.tokens.resume("urn:secret:billing-api")),
            "forget" => block_on(h.tokens.forget("urn:secret:billing-api")),
            _ => unreachable!(),
        };
        assert!(found);
    }

    let answer = block_on(h.get(&h.agent()));
    assert_eq!(answer.unwrap(), b"[\"invoice\"]", "{calls:?}");

    // The parked request ran to its end (its rotation found the store changed and stored
    // nothing), then a second request presented the new person's refresh token.
    let requests = h.server.token_requests();
    assert_eq!(requests.len(), 2, "{calls:?}");
    assert_eq!(
        form_value(&requests[1], "refresh_token").as_deref(),
        Some(new.as_str())
    );
    let issued = h.server.issued();
    assert_eq!(api_bearer(&h, 0), format!("Bearer {}", issued[1]));
    // The store holds the refresh token that followed the new one.
    let refresh = h.server.refresh_issued();
    assert_eq!(refresh.len(), 4, "{calls:?}");
    assert!(store_holds(&store, &refresh[3]), "{calls:?}");

    // The client did not stop: it goes on with the new token.
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_new_sign_in_with_resume_then_forget_is_kept() {
    sign_in_while_parked(&["resume", "forget"]);
}

#[test]
fn a_new_sign_in_with_forget_alone_is_kept() {
    sign_in_while_parked(&["forget"]);
}

#[test]
fn a_new_sign_in_with_resume_alone_is_kept() {
    sign_in_while_parked(&["resume"]);
}

#[test]
fn a_superseded_request_answered_invalid_grant_does_not_stop_the_client() {
    let server = Server::rotating(HOUR).late(8);
    let store = Arc::new(MemoryRefreshTokenStore::new());
    // A refresh token the server never issued: the parked request gets invalid_grant.
    store.insert(
        "billing-refresh",
        Secret::new(generated("refresh-").into_bytes()),
    );
    let h = harness(server, refreshing(store.clone()));
    park(&h);
    let new = sign_in(&h, &store);
    assert!(block_on(h.tokens.forget("billing-api")));

    block_on(h.get(&h.agent())).unwrap();
    let requests = h.server.token_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        form_value(&requests[1], "refresh_token").as_deref(),
        Some(new.as_str())
    );
    assert!(store_holds(
        &store,
        h.server.refresh_issued().last().unwrap()
    ));
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_retry_after_from_a_superseded_request_is_kept() {
    let h = harness(Server::busy(503, Some("120")).late(8), client_credentials());
    park(&h);
    assert!(block_on(h.tokens.forget("billing-api")));
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert!(matches!(error, Error::Unavailable(_)), "{error:?}");
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(120);
    block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(h.server.token_requests().len(), 2);
}

// ---------------------------------------------------------------------------------
// 3. forget while a request is parked
// ---------------------------------------------------------------------------------

#[test]
fn forget_with_a_parked_client_credentials_request_asks_again() {
    let h = harness(Server::issuing(HOUR).late(8), client_credentials());
    park(&h);
    assert!(block_on(h.tokens.forget("billing-api")));
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    let issued = h.server.issued();
    assert_eq!(issued.len(), 2);
    assert_eq!(api_bearer(&h, 0), format!("Bearer {}", issued[1]));
    // The second token is held.
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn callers_around_a_forget_never_cause_two_requests_at_once() {
    let h = harness(Server::issuing(HOUR).late(8), client_credentials());
    let agent = h.agent();

    // Callers waiting on the first request before the mark.
    let mut before: Vec<_> = (0..3).map(|_| Box::pin(h.get(&agent))).collect();
    for future in &mut before {
        assert!(poll_once(future).is_pending());
    }
    assert!(block_on(h.tokens.forget("billing-api")));
    // Callers arriving after the mark, while it still runs.
    let mut after: Vec<_> = (0..3).map(|_| Box::pin(h.get(&agent))).collect();
    for future in &mut after {
        assert!(poll_once(future).is_pending());
    }
    before.extend(after);

    let answers: Vec<Result<Vec<u8>>> = block_on(join_all(before));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.most_in_flight(), 1);
    assert_eq!(h.server.token_requests().len(), 2);
    // Nobody got the superseded token: every API request carried the second one.
    let issued = h.server.issued();
    for n in 0..6 {
        assert_eq!(api_bearer(&h, n), format!("Bearer {}", issued[1]));
    }
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_second_forget_during_the_second_request_still_never_overlaps() {
    let h = harness(Server::issuing(HOUR).late(8), client_credentials());
    let agent = h.agent();
    let mut callers: Vec<_> = (0..4).map(|_| Box::pin(h.get(&agent))).collect();
    for future in &mut callers {
        assert!(poll_once(future).is_pending());
    }
    assert!(block_on(h.tokens.forget("billing-api")));
    // Poll until the first request ended and the second one started, then forget again.
    while h.server.token_requests().len() < 2 {
        for future in &mut callers {
            assert!(poll_once(future).is_pending());
        }
    }
    assert!(block_on(h.tokens.forget("billing-api")));
    let answers: Vec<Result<Vec<u8>>> = block_on(join_all(callers));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.most_in_flight(), 1);
    assert_eq!(h.server.token_requests().len(), 3);
    let issued = h.server.issued();
    for n in 0..4 {
        assert_eq!(api_bearer(&h, n), format!("Bearer {}", issued[2]));
    }
}
