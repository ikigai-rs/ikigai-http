//! The OAuth 2 refresh token grant with rotation, through the egress door (ledger #4245).
//!
//! Against a mock authorization server answered in this process (nothing reaches the
//! network), with a clock the test moves. The mock server accepts each refresh token
//! once and answers a new one, as a server with rotation and reuse detection does.
//! Every token is generated per run, so no value is in this file.

#![cfg(feature = "oauth")]

mod oauth_common;

use std::sync::Arc;

use futures::executor::block_on;
use futures::future::join_all;
use ikigai_core::{Error, Result};
use ikigai_http::egress::Secret;
use ikigai_http::oauth::{Grant, MemoryRefreshTokenStore, RefreshTokenStore, TokenClient};
use oauth_common::*;

const RULES: &[&str] = &[
    r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#,
    r#"{"id": "billing-client-secret", "secret":
    "urn:secret:billing-client-secret", "placement": {"authorization": "basic", "user":
    "billing-agent"}, "host": "auth.example.com", "methods": ["POST"], "path": "/oauth/token"}"#,
];

const STOPPED: &str = "conflict: the refresh token for urn:secret:billing-api at \
    auth.example.com/oauth/token is no longer accepted: it expired, was revoked, or was used \
    twice, so the client has stopped; a person must sign in again to grant a new refresh \
    token, and should revoke this client's tokens at the authorization server if they did \
    not expect this";

/// A harness whose client refreshes from `store`, the server accepting `initial` once.
fn harness(server: Server, store: Arc<dyn RefreshTokenStore>, confidential: bool) -> Harness {
    let grant = Grant::RefreshToken {
        store,
        name: "billing-refresh".into(),
    };
    let mut client = TokenClient::new(TOKEN_URL, CLIENT_ID, grant).unwrap();
    if confidential {
        client = client.with_client_secret("billing-client-secret");
    }
    Harness::build_with(server, RULES, |source| {
        source.with_client("billing-api", client)
    })
}

/// A store holding a fresh refresh token, and a rotating server that accepts it.
fn seeded(server: Server) -> (Server, Arc<MemoryRefreshTokenStore>, String) {
    let initial = generated("refresh-");
    server.accept_refresh(&initial);
    let store = Arc::new(MemoryRefreshTokenStore::new());
    store.insert("billing-refresh", Secret::new(initial.clone().into_bytes()));
    (server, store, initial)
}

/// The refresh token the store holds, found among those the server issued.
fn holds(store: &MemoryRefreshTokenStore, server: &Server) -> String {
    let current = store.read("billing-refresh").unwrap().unwrap();
    server
        .refresh_issued()
        .into_iter()
        .find(|candidate| {
            let probe = MemoryRefreshTokenStore::new();
            probe.insert("x", Secret::new(candidate.clone().into_bytes()));
            probe
                .replace("x", &current, Secret::new(Vec::new()))
                .unwrap()
        })
        .expect("the store holds a refresh token the server issued")
}

#[test]
fn a_refresh_rotates_the_refresh_token_and_the_caller_never_sees_either() {
    let (server, store, initial) = seeded(Server::rotating(3600));
    let h = harness(server, store.clone(), false);
    let answer = block_on(h.get(&h.agent())).unwrap();
    assert_eq!(answer, b"[\"invoice\"]");

    // A public client: the grant, the old refresh token and the client id in the body,
    // no Authorization header.
    let requests = h.server.token_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        form_value(&requests[0], "grant_type").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(
        form_value(&requests[0], "refresh_token").as_deref(),
        Some(initial.as_str())
    );
    assert_eq!(
        form_value(&requests[0], "client_id").as_deref(),
        Some(CLIENT_ID)
    );
    assert!(header(&requests[0], "authorization").is_none());

    // The new refresh token replaced the old one in the store.
    let issued = h.server.refresh_issued();
    assert_eq!(issued.len(), 2);
    assert_eq!(holds(&store, &h.server), issued[1]);

    // The API got the access token as a bearer token.
    assert_eq!(
        header(&h.server.api_requests()[0], "authorization").unwrap(),
        format!("Bearer {}", h.server.issued()[0])
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn each_renewal_presents_the_refresh_token_the_last_one_answered() {
    let (server, store, _) = seeded(Server::rotating(600));
    let h = harness(server, store.clone(), true);
    for round in 1..=3 {
        block_on(h.get(&h.agent())).unwrap();
        assert_eq!(h.server.token_requests().len(), round);
        h.clock.advance_secs(600 - 60);
    }
    let issued = h.server.refresh_issued();
    let requests = h.server.token_requests();
    for (n, request) in requests.iter().enumerate() {
        assert_eq!(
            form_value(request, "refresh_token").as_deref(),
            Some(issued[n].as_str())
        );
        // A confidential client: its secret in Basic, never in the body.
        assert!(header(request, "authorization")
            .unwrap()
            .starts_with("Basic "));
        assert!(form_value(request, "client_secret").is_none());
    }
    assert_eq!(holds(&store, &h.server), issued[3]);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn callers_at_the_same_moment_refresh_once() {
    let (server, store, _) = seeded(Server::rotating(3600).slow());
    let h = harness(server, store, false);
    let agent = h.agent();
    let answers = block_on(join_all((0..8).map(|_| h.get(&agent))));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.token_requests().len(), 1);

    h.clock.advance_secs(3600 - 60);
    let answers = block_on(join_all((0..8).map(|_| h.get(&agent))));
    // A second refresh with a spent token would have stopped the client.
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.token_requests().len(), 2);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_reused_refresh_token_stops_the_client_and_says_what_to_do() {
    let (server, store, initial) = seeded(Server::rotating(3600));
    let h2 = harness(server, store.clone(), false);
    // The first refresh spends `initial` and rotates. Then the store holds `initial`
    // again, as a restore from an old copy, or a copy used elsewhere, would leave it.
    block_on(h2.get(&h2.agent())).unwrap();
    store.insert("billing-refresh", Secret::new(initial.into_bytes()));
    h2.clock.advance_secs(3600);

    let error = block_on(h2.get(&h2.agent())).unwrap_err();
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert_eq!(error.to_string(), STOPPED);
    assert_eq!(h2.server.token_requests().len(), 2);

    // Stopped: no further token request, the same sentence, nothing sent to the API.
    let again = block_on(h2.get(&h2.agent())).unwrap_err();
    assert_eq!(again.to_string(), STOPPED);
    assert_eq!(h2.server.token_requests().len(), 2);
    assert_eq!(h2.server.api_requests().len(), 1);
    h2.assert_nothing_seen_holds_a_value();

    // A person signs in again; the host stores the new token and resumes the client.
    let fresh = generated("refresh-");
    h2.server.accept_refresh(&fresh);
    store.insert("billing-refresh", Secret::new(fresh.into_bytes()));
    assert!(block_on(h2.tokens.resume("urn:secret:billing-api")));
    block_on(h2.get(&h2.agent())).unwrap();
    assert_eq!(h2.server.token_requests().len(), 3);
    h2.assert_nothing_seen_holds_a_value();
}

/// A store another process writes to between this client's read and its replace.
struct Raced(MemoryRefreshTokenStore);

impl RefreshTokenStore for Raced {
    fn read(&self, name: &str) -> Result<Option<Secret>> {
        self.0.read(name)
    }
    fn replace(&self, _: &str, _: &Secret, _: Secret) -> Result<bool> {
        Ok(false)
    }
    fn store(&self, name: &str, new: Secret) -> Result<()> {
        self.0.store(name, new)
    }
}

#[test]
fn a_refresh_token_replaced_by_someone_else_meanwhile_stops_the_client() {
    let server = Server::rotating(3600);
    let initial = generated("refresh-");
    server.accept_refresh(&initial);
    let inner = MemoryRefreshTokenStore::new();
    inner.insert("billing-refresh", Secret::new(initial.into_bytes()));
    let h = harness(server, Arc::new(Raced(inner)), false);
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflict: the refresh token for urn:secret:billing-api at auth.example.com/oauth/token \
         may have been used twice (another user of the refresh token store replaced it while \
         this client was using it), so it is treated as compromised and the client has \
         stopped; a person must sign in again to grant a new refresh token, and should revoke \
         this client's tokens at the authorization server if they did not expect this"
    );
    assert!(h.server.api_requests().is_empty());
    let again = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(again.to_string(), error.to_string());
    assert_eq!(h.server.token_requests().len(), 1);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_server_that_does_not_rotate_keeps_the_old_refresh_token() {
    let (server, store, initial) = seeded(Server::not_rotating(600));
    let h = harness(server, store.clone(), false);
    block_on(h.get(&h.agent())).unwrap();
    h.clock.advance_secs(600);
    block_on(h.get(&h.agent())).unwrap();
    let requests = h.server.token_requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(
            form_value(request, "refresh_token").as_deref(),
            Some(initial.as_str())
        );
    }
    assert_eq!(holds(&store, &h.server), initial);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_empty_store_says_a_person_must_sign_in() {
    let h = harness(
        Server::rotating(600),
        Arc::new(MemoryRefreshTokenStore::new()),
        false,
    );
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflict: the refresh token store holds no refresh token for urn:secret:billing-api; \
         a person must sign in to grant one"
    );
    assert!(h.server.token_requests().is_empty());
}

#[test]
fn a_caller_without_the_use_grant_causes_no_refresh() {
    let (server, store, _) = seeded(Server::rotating(600));
    let h = harness(server, store, false);
    let error = block_on(h.get(&h.agent_without_use_grant())).unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn the_store_and_the_grant_never_show_a_token_in_debug() {
    let (server, store, initial) = seeded(Server::rotating(600));
    let shown = format!("{store:?}");
    assert!(!shown.contains(&initial));
    let grant = Grant::RefreshToken {
        store: store.clone(),
        name: "billing-refresh".into(),
    };
    let shown = format!("{grant:?}");
    assert!(!shown.contains(&initial), "{shown}");
    let h = harness(server, store, false);
    block_on(h.get(&h.agent())).unwrap();
    h.saw(format!("{:?}", h.tokens));
    h.assert_nothing_seen_holds_a_value();
}
