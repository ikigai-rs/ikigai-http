//! The authorization code grant with PKCE, S256 only: how a person signs in through a
//! browser (ledger #5371).
//!
//! Against the mock authorization server in `oauth_common` (nothing reaches the network),
//! with a clock the test moves. The test plays the browser: it hands the address
//! `SignIn::authorize` answered to the server, and the address it comes back to to
//! `SignIn::complete`.

#![cfg(feature = "oauth")]

mod oauth_common;

use std::sync::Arc;

use futures::executor::block_on;
use ikigai_core::Error;
use ikigai_http::egress::Secret;
use ikigai_http::oauth::{Grant, MemoryRefreshTokenStore, RefreshTokenStore, SignIn, TokenClient};
use oauth_common::*;

const RULES: &[&str] = &[
    r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#,
];
const AUTHORIZE_URL: &str = "https://auth.example.com/oauth/authorize";
const REDIRECT: &str = "https://app.example.com/signed-in";
const ISSUER: &str = "https://auth.example.com";

fn harness(store: Arc<MemoryRefreshTokenStore>, sends_iss: bool) -> (Harness, SignIn) {
    let grant = Grant::RefreshToken {
        store,
        name: "billing-refresh".into(),
    };
    let client = TokenClient::new(TOKEN_URL, CLIENT_ID, grant)
        .unwrap()
        .with_scopes(["invoices", "offline_access"]);
    let h = Harness::build_with(Server::signing_in(&[]), RULES, |source| {
        source.with_client("billing-api", client)
    });
    let sign_in = SignIn::new(h.tokens.clone(), "billing-api")
        .unwrap()
        .with_authorization(AUTHORIZE_URL, REDIRECT)
        .unwrap()
        .with_issuer(ISSUER, sends_iss);
    (h, sign_in)
}

fn refused(h: &Harness, sign_in: &SignIn, back: &str, why: &str) {
    let error = block_on(sign_in.complete(back)).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(error.to_string().contains(why), "{error}");
}

#[test]
fn a_person_signs_in_through_the_browser_and_the_client_starts_again() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    store.insert(
        "billing-refresh",
        Secret::new(generated("refresh-").into_bytes()),
    );
    let (h, sign_in) = harness(store.clone(), true);
    // The stale refresh token stops the client.
    assert!(block_on(h.get(&h.agent())).is_err());

    let address = sign_in.authorize().unwrap();
    assert!(address.starts_with(AUTHORIZE_URL), "{address}");
    assert!(!address.contains("code_verifier"));
    h.saw(format!("{sign_in:?}"));
    let back = h.server.authorize(&address, Some(ISSUER));
    block_on(sign_in.complete(&back)).unwrap();
    assert_eq!(sign_in.open_count(), 0);
    assert!(store.read("billing-refresh").unwrap().is_some());
    assert_eq!(block_on(h.get(&h.agent())).unwrap(), b"[\"invoice\"]");
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_wrong_or_missing_state_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let back = h.server.authorize(&sign_in.authorize().unwrap(), None);
    let code = url::Url::parse(&back)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    refused(
        &h,
        &sign_in,
        &format!("{REDIRECT}?code={code}"),
        "it has no state",
    );
    refused(
        &h,
        &sign_in,
        &format!("{REDIRECT}?code={code}&state=forged"),
        "it matches no open sign-in",
    );
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn another_redirect_address_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let back = h.server.authorize(&sign_in.authorize().unwrap(), None);
    for elsewhere in [
        "https://evil.example.net/signed-in",
        "https://app.example.com/signed-in/x",
        "http://app.example.com/signed-in",
        "https://app.example.com:8443/signed-in",
    ] {
        let moved = back.replacen(REDIRECT, elsewhere, 1);
        refused(
            &h,
            &sign_in,
            &moved,
            "another address than the registered redirect",
        );
    }
    assert!(h.server.token_requests().is_empty());
    // The right address still works: nothing was spent.
    block_on(sign_in.complete(&back)).unwrap();
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_wrong_iss_is_refused_and_a_missing_one_when_the_server_sends_it() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), true);
    let back = h.server.authorize(
        &sign_in.authorize().unwrap(),
        Some("https://evil.example.net"),
    );
    refused(
        &h,
        &sign_in,
        &back,
        "its iss names another authorization server",
    );
    let back = h.server.authorize(&sign_in.authorize().unwrap(), None);
    refused(&h, &sign_in, &back, "it has no iss");
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_code_used_twice_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let back = h.server.authorize(&sign_in.authorize().unwrap(), None);
    block_on(sign_in.complete(&back)).unwrap();
    refused(&h, &sign_in, &back, "it matches no open sign-in");
    assert_eq!(h.server.token_requests().len(), 1);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_person_who_says_no_is_refused() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(store.clone(), false);
    let address = sign_in.authorize().unwrap();
    let state = url::Url::parse(&address)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let error =
        block_on(sign_in.complete(&format!("{REDIRECT}?error=access_denied&state={state}")))
            .unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("the person declined"), "{error}");
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_abandoned_sign_in_is_forgotten_and_open_ones_have_a_limit() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let sign_in = sign_in.with_max_open(2);
    let first = h.server.authorize(&sign_in.authorize().unwrap(), None);
    sign_in.authorize().unwrap();
    let error = sign_in.authorize().unwrap_err();
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    h.clock.advance_secs(601);
    assert_eq!(sign_in.open_count(), 0);
    refused(&h, &sign_in, &first, "it matches no open sign-in");
    sign_in.authorize().unwrap();
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_verifier_from_elsewhere_is_validated_first() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    // Long enough for the library, but not RFC 7636's alphabet.
    let error = sign_in
        .authorize_with_verifier(&"a b".repeat(20))
        .unwrap_err();
    assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
    assert!(sign_in.authorize_with_verifier("short").is_err());
    let verifier = generated("verifier-") + "-padding-to-forty-three";
    let back = h
        .server
        .authorize(&sign_in.authorize_with_verifier(&verifier).unwrap(), None);
    block_on(sign_in.complete(&back)).unwrap();
    h.assert_nothing_seen_holds_a_value();
}
