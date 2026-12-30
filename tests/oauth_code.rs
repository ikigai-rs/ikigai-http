//! The authorization code grant with PKCE, S256 only: how a person signs in through a
//! browser (ledger #5371).
//!
//! Against the mock authorization server in `oauth_common` (nothing reaches the network),
//! with a clock the test moves. The test plays the browser and the host: it hands the
//! address `SignIn::authorize` answered to the server, keeps the `state` as a host keeps
//! it in the browser's cookie, and hands both back to `SignIn::complete`.

#![cfg(feature = "oauth")]

mod oauth_common;

use std::sync::{Arc, Barrier};

use futures::executor::block_on;
use ikigai_core::{Error, Result};
use ikigai_http::egress::{RuleStore, Secret};
use ikigai_http::oauth::{
    Authorization, Grant, MemoryRefreshTokenStore, RefreshTokenStore, SignIn, TokenClient,
};
use oauth_common::*;

const API_RULE: &str = r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#;
const RULES: &[&str] = &[API_RULE];
const AUTHORIZE_URL: &str = "https://auth.example.com/oauth/authorize";
const REDIRECT: &str = "https://app.example.com/signed-in";
const ISSUER: &str = "https://auth.example.com";

fn build(store: Arc<dyn RefreshTokenStore>, secret: bool, rules: &[&str]) -> (Harness, SignIn) {
    let grant = Grant::RefreshToken {
        store,
        name: "billing-refresh".into(),
    };
    let mut client = TokenClient::new(TOKEN_URL, CLIENT_ID, grant)
        .unwrap()
        .with_scopes(["invoices", "offline_access"]);
    if secret {
        client = client.with_client_secret("billing-client-secret");
    }
    let h = Harness::build_with(Server::signing_in(&[]), rules, |source| {
        source.with_client("billing-api", client)
    });
    let sign_in = SignIn::new(h.tokens.clone(), "billing-api")
        .unwrap()
        .with_authorization(AUTHORIZE_URL, REDIRECT)
        .unwrap();
    (h, sign_in)
}

fn harness(store: Arc<MemoryRefreshTokenStore>, sends_iss: bool) -> (Harness, SignIn) {
    let (h, sign_in) = build(store, false, RULES);
    (h, sign_in.with_issuer(ISSUER, sends_iss))
}

/// The person signs in at the server, and the browser comes back.
fn browser(h: &Harness, auth: &Authorization, iss: Option<&str>) -> String {
    h.server.authorize(auth.url().as_str(), iss)
}

fn refused(h: &Harness, sign_in: &SignIn, state: &str, back: &str, why: &str) {
    let error = block_on(sign_in.complete(state, back)).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(error.to_string().contains(why), "{error}");
}

fn param(address: &str, key: &str) -> String {
    url::Url::parse(address)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
        .into_owned()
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

    let auth = sign_in.authorize().unwrap();
    assert!(auth.url().as_str().starts_with(AUTHORIZE_URL), "{auth:?}");
    assert!(!auth.url().as_str().contains("code_verifier"));
    assert_eq!(param(auth.url().as_str(), "state"), auth.state());
    assert_eq!(format!("{auth:?}"), "Authorization(<redacted>)");
    h.saw(format!("{sign_in:?} {auth:?}"));
    let back = browser(&h, &auth, Some(ISSUER));
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    assert_eq!(sign_in.open_count(), 0);
    assert!(store.read("billing-refresh").unwrap().is_some());
    assert_eq!(block_on(h.get(&h.agent())).unwrap(), b"[\"invoice\"]");
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_wrong_or_missing_state_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let code = param(&back, "code");
    refused(
        &h,
        &sign_in,
        auth.state(),
        &format!("{REDIRECT}?code={code}"),
        "it has no state",
    );
    refused(
        &h,
        &sign_in,
        auth.state(),
        &format!("{REDIRECT}?code={code}&state=forged"),
        "not the one kept for this browser",
    );
    // A state the host did not keep for any browser.
    refused(
        &h,
        &sign_in,
        "forged",
        &format!("{REDIRECT}?code={code}&state=forged"),
        "it matches no open sign-in",
    );
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_sign_in_belongs_to_the_browser_that_started_it() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    // The attacker starts a sign-in of their own and signs in as themselves...
    let theirs = sign_in.authorize().unwrap();
    let their_back = browser(&h, &theirs, None);
    // ...and lures the person, whose browser holds another state, to their answer.
    let mine = sign_in.authorize().unwrap();
    refused(
        &h,
        &sign_in,
        mine.state(),
        &their_back,
        "not the one kept for this browser",
    );
    // Nothing closed: both are open, and each finishes with its own browser.
    assert_eq!(sign_in.open_count(), 2);
    assert!(h.server.token_requests().is_empty());
    let my_back = browser(&h, &mine, None);
    block_on(sign_in.complete(mine.state(), &my_back)).unwrap();
    block_on(sign_in.complete(theirs.state(), &their_back)).unwrap();
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_repeated_parameter_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let state = auth.state();
    refused(
        &h,
        &sign_in,
        state,
        &format!("{back}&state={state}"),
        "it has more than one state",
    );
    refused(
        &h,
        &sign_in,
        state,
        &format!("{back}&code=another"),
        "it has more than one code",
    );
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn another_redirect_address_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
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
            auth.state(),
            &moved,
            "another address than the registered redirect",
        );
    }
    assert!(h.server.token_requests().is_empty());
    // The right address still works: nothing was spent.
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_wrong_iss_is_refused_and_a_missing_one_when_the_server_sends_it() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), true);
    let auth = sign_in.authorize().unwrap();
    let back1 = browser(&h, &auth, Some("https://evil.example.net"));
    refused(
        &h,
        &sign_in,
        auth.state(),
        &back1,
        "its iss names another authorization server",
    );
    let auth = sign_in.authorize().unwrap();
    let back2 = browser(&h, &auth, None);
    refused(&h, &sign_in, auth.state(), &back2, "it has no iss");
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_iss_is_refused_when_no_issuer_is_configured() {
    let (h, sign_in) = build(Arc::new(MemoryRefreshTokenStore::new()), false, RULES);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, Some(ISSUER));
    refused(
        &h,
        &sign_in,
        auth.state(),
        &back,
        "no issuer is configured to check it against",
    );
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_code_used_twice_is_refused() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    refused(
        &h,
        &sign_in,
        auth.state(),
        &back,
        "it matches no open sign-in",
    );
    assert_eq!(h.server.token_requests().len(), 1);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_person_who_says_no_is_refused() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(store.clone(), false);
    let auth = sign_in.authorize().unwrap();
    let state = auth.state();
    let error = block_on(sign_in.complete(
        state,
        &format!("{REDIRECT}?error=access_denied&state={state}"),
    ))
    .unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("the person declined"), "{error}");
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_sign_in_expires_inside_complete() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(store.clone(), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    // No `open_count` here: `complete` itself must see that the time ended.
    h.clock.advance_secs(601);
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert!(
        error
            .to_string()
            .contains("expired before the person finished"),
        "{error}"
    );
    assert!(h.server.token_requests().is_empty());
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_abandoned_sign_in_is_forgotten_and_open_ones_have_a_limit() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let sign_in = sign_in.with_max_open(2);
    let first = sign_in.authorize().unwrap();
    let first_back = browser(&h, &first, None);
    sign_in.authorize().unwrap();
    let error = sign_in.authorize().unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    // A new start forgets the abandoned ones by itself.
    h.clock.advance_secs(601);
    sign_in.authorize().unwrap();
    sign_in.authorize().unwrap();
    assert_eq!(sign_in.open_count(), 2);
    refused(
        &h,
        &sign_in,
        first.state(),
        &first_back,
        "it matches no open sign-in",
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn eight_threads_against_a_limit_of_one() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let sign_in = Arc::new(sign_in.with_max_open(1));
    for _ in 0..200 {
        let barrier = Arc::new(Barrier::new(8));
        let started: Vec<bool> = (0..8)
            .map(|_| {
                let sign_in = sign_in.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    sign_in.authorize().is_ok()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(started.iter().filter(|ok| **ok).count(), 1);
        assert_eq!(sign_in.open_count(), 1);
        h.clock.advance_secs(601);
    }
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
    let auth = sign_in.authorize_with_verifier(&verifier).unwrap();
    let back = browser(&h, &auth, None);
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_client_with_a_secret_needs_its_rule_at_authorize() {
    // Without the rule for the client secret, the sign-in does not start.
    let (h, sign_in) = build(Arc::new(MemoryRefreshTokenStore::new()), true, RULES);
    let error = sign_in.authorize().unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("no egress rule lets"), "{error}");
    assert_eq!(sign_in.open_count(), 0);

    // With it, the code is exchanged with the secret in the Basic header.
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = build(store.clone(), true, &[API_RULE, CLIENT_SECRET_RULE]);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    let sent = h.server.token_requests();
    let basic = header(&sent[0], "authorization").unwrap();
    assert_eq!(
        basic,
        format!("Basic {}", b64(&format!("{CLIENT_ID}:{}", h.client_secret)))
    );
    assert!(store.read("billing-refresh").unwrap().is_some());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_refused_exchange_says_to_sign_in_again_and_leaks_nothing() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    *h.server.exchange.lock().unwrap() = Some("refuse");
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let code = param(&back, "code");
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    let text = format!("{error} {error:?}");
    assert!(text.contains("start it again"), "{text}");
    assert!(!text.contains(&code), "{text}");
    assert!(!text.contains(SERVER_TEXT), "{text}");
    h.assert_nothing_seen_holds_a_value();

    // At the transport too: the sign-in is closed, so the advice is to start again.
    *h.server.exchange.lock().unwrap() = Some("down");
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "unavailable: the token endpoint auth.example.com/oauth/token could not be reached, for \
         urn:secret:billing-api; the sign-in is closed, so start it again"
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_token_that_is_not_bearer_is_refused_at_sign_in() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(store.clone(), false);
    *h.server.exchange.lock().unwrap() = Some("dpop");
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "denied: the authorization server at auth.example.com/oauth/token requires DPoP proof of \
         possession (RFC 9449), which this client does not send, so no access token was \
         obtained for urn:secret:billing-api"
    );
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_answer_with_no_refresh_token_is_refused() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(store.clone(), false);
    *h.server.exchange.lock().unwrap() = Some("no_refresh");
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(
        error.to_string().contains("issued no refresh token"),
        "{error}"
    );
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

/// A store that cannot keep anything.
struct Broken;

impl RefreshTokenStore for Broken {
    fn read(&self, _: &str) -> Result<Option<Secret>> {
        Ok(None)
    }
    fn replace(&self, _: &str, _: &Secret, _: Secret) -> Result<bool> {
        Ok(false)
    }
    fn store(&self, _: &str, _: Secret) -> Result<()> {
        Err(Error::Unavailable("disk full".into()))
    }
}

#[test]
fn a_store_that_fails_says_what_the_host_must_do() {
    let (h, sign_in) = build(Arc::new(Broken), false, RULES);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert_eq!(
        error.to_string(),
        "unavailable: the person signed in for urn:secret:billing-api, but the host's refresh \
         token store failed to keep the refresh token (RefreshTokenStore::store answered an \
         error), so the client was not changed; repair the store, then sign the person in again"
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_held_token_is_dropped_after_a_sign_in() {
    let server_initial = generated("refresh-");
    let store = Arc::new(MemoryRefreshTokenStore::new());
    store.insert(
        "billing-refresh",
        Secret::new(server_initial.clone().into_bytes()),
    );
    let (h, sign_in) = harness(store, false);
    h.server.accept_refresh(&server_initial);
    // The client holds an access token for the first person.
    block_on(h.get(&h.agent())).unwrap();
    let first = h.server.issued()[0].clone();
    // Another person signs in.
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    // The next use asks again, with the new person's refresh token.
    block_on(h.get(&h.agent())).unwrap();
    let api = h.server.api_requests();
    let last = header(api.last().unwrap(), "authorization").unwrap();
    assert_ne!(last, format!("Bearer {first}"));
    assert_eq!(
        last,
        format!("Bearer {}", h.server.issued().last().unwrap())
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn sign_in_new_refuses_a_client_without_the_refresh_token_grant() {
    let client = TokenClient::new(TOKEN_URL, CLIENT_ID, Grant::ClientCredentials)
        .unwrap()
        .with_client_secret("billing-client-secret");
    let h = Harness::build_with(Server::signing_in(&[]), RULES, |source| {
        source.with_client("billing-api", client)
    });
    let error = SignIn::new(h.tokens.clone(), "billing-api").unwrap_err();
    assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
    assert!(
        error
            .to_string()
            .contains("does not use the refresh token grant"),
        "{error}"
    );
    assert!(SignIn::new(h.tokens.clone(), "no-such-client").is_err());
}

#[test]
fn http_and_rewritten_addresses_are_refused() {
    let (h, _) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let new = || SignIn::new(h.tokens.clone(), "billing-api").unwrap();
    // Authorization and device endpoints: https only.
    assert!(new()
        .with_authorization("http://auth.example.com/oauth/authorize", REDIRECT)
        .is_err());
    assert!(new()
        .with_device_url("http://auth.example.com/oauth/device")
        .is_err());
    // Redirect: https, or http on a loopback address.
    assert!(new()
        .with_authorization(AUTHORIZE_URL, "http://app.example.com/signed-in")
        .is_err());
    assert!(new()
        .with_authorization(AUTHORIZE_URL, "http://127.0.0.1:8123/signed-in")
        .is_ok());
    // An address the URL standard would rewrite is refused, with the form to use.
    for (written, sent) in [
        ("https://app.example.com", "https://app.example.com/"),
        (
            "https://App.Example.com/signed-in",
            "https://app.example.com/signed-in",
        ),
        (
            "https://app.example.com:443/signed-in",
            "https://app.example.com/signed-in",
        ),
    ] {
        let error = new()
            .with_authorization(AUTHORIZE_URL, written)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("register and configure it as {sent}")),
            "{error}"
        );
    }
    assert!(new()
        .with_authorization(AUTHORIZE_URL, "https://app.example.com/")
        .is_ok());
}

#[test]
fn an_empty_state_in_the_address_matches_no_kept_one() {
    let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let code = param(&back, "code");
    refused(
        &h,
        &sign_in,
        auth.state(),
        &format!("{REDIRECT}?code={code}&state="),
        "not the one kept for this browser",
    );
    assert_eq!(sign_in.open_count(), 1);
    assert!(h.server.token_requests().is_empty());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_token_of_another_type_than_bearer_or_dpop_is_refused() {
    let store = Arc::new(MemoryRefreshTokenStore::new());
    let (h, sign_in) = harness(store.clone(), false);
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    let refresh = generated("refresh-");
    h.server.accept_refresh(&refresh);
    let body = serde_json::json!({"access_token": generated("access-"), "token_type": "mac",
        "refresh_token": refresh});
    *h.server.canned_token.lock().unwrap() = Some(Canned::Answer(
        200,
        vec![("Content-Type", "application/json".into())],
        body.to_string(),
    ));
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert!(matches!(error, Error::Conflict(_)), "{error}");
    assert!(error.to_string().contains("other than Bearer"), "{error}");
    assert!(store.read("billing-refresh").unwrap().is_none());
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn the_client_secret_is_checked_before_the_sign_in_closes() {
    let (h, sign_in) = build(
        Arc::new(MemoryRefreshTokenStore::new()),
        true,
        &[API_RULE, CLIENT_SECRET_RULE],
    );
    let auth = sign_in.authorize().unwrap();
    let back = browser(&h, &auth, None);
    // The rule is cut between the start and the answer.
    let cut = h.rules.remove("billing-client-secret").unwrap().unwrap();
    let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
    h.saw_error(&error);
    assert!(error.to_string().contains("no egress rule lets"), "{error}");
    assert_eq!(sign_in.open_count(), 1);
    assert!(h.server.token_requests().is_empty());
    // Restored, the same answer finishes the sign-in.
    h.rules
        .put(
            cut.rule,
            None,
            "urn:agent:operator",
            ikigai_http::egress::Approval::SingleOperator,
        )
        .unwrap();
    block_on(sign_in.complete(auth.state(), &back)).unwrap();
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_state_is_long_and_new_each_time() {
    let (_, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..16 {
        let auth = sign_in.authorize().unwrap();
        // 16 random bytes in base64url (RFC 6749 section 10.10).
        assert!(auth.state().len() >= 22, "{}", auth.state().len());
        assert!(seen.insert(auth.state().to_string()));
    }
}

#[test]
fn the_client_scopes_are_asked_for() {
    let (_, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let auth = sign_in.authorize().unwrap();
    assert_eq!(
        param(auth.url().as_str(), "scope"),
        "invoices offline_access"
    );
}

#[test]
fn an_authorization_endpoint_may_not_set_what_the_request_sets() {
    let (h, _) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let new = || SignIn::new(h.tokens.clone(), "billing-api").unwrap();
    for name in [
        "response_type",
        "client_id",
        "state",
        "code_challenge",
        "code_challenge_method",
        "redirect_uri",
        "scope",
    ] {
        let error = new()
            .with_authorization(&format!("{AUTHORIZE_URL}?{name}=x"), REDIRECT)
            .unwrap_err();
        assert!(matches!(error, Error::InvalidArgument { .. }), "{error}");
        assert!(
            error.to_string().contains(&format!("has {name},")),
            "{error}"
        );
    }
    // Its own parameters still go through, once each.
    let sign_in = new()
        .with_authorization(
            &format!("{AUTHORIZE_URL}?audience=https%3A%2F%2Fapi.example.com&prompt=consent"),
            REDIRECT,
        )
        .unwrap();
    let auth = sign_in.authorize().unwrap();
    let url = auth.url();
    assert_eq!(param(url.as_str(), "audience"), "https://api.example.com");
    assert_eq!(param(url.as_str(), "prompt"), "consent");
    for name in ["state", "redirect_uri", "code_challenge_method"] {
        assert_eq!(url.query_pairs().filter(|(k, _)| k == name).count(), 1);
    }
}

#[test]
fn addresses_with_a_user_name_a_query_or_a_fragment_are_refused() {
    let (h, _) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
    let new = || SignIn::new(h.tokens.clone(), "billing-api").unwrap();
    for redirect in [
        "https://app.example.com/signed-in?next=1",
        "https://app.example.com/signed-in#top",
        "https://user@app.example.com/signed-in",
        "https://user:pass@app.example.com/signed-in",
    ] {
        assert!(
            new().with_authorization(AUTHORIZE_URL, redirect).is_err(),
            "{redirect}"
        );
    }
    for endpoint in [
        "https://user@auth.example.com/oauth/authorize",
        "https://auth.example.com/oauth/authorize#top",
    ] {
        assert!(
            new().with_authorization(endpoint, REDIRECT).is_err(),
            "{endpoint}"
        );
    }
    for endpoint in [
        "https://user@auth.example.com/oauth/device",
        "https://user:pass@auth.example.com/oauth/device",
        "https://auth.example.com/oauth/device#top",
    ] {
        assert!(new().with_device_url(endpoint).is_err(), "{endpoint}");
    }
}

#[test]
fn a_server_that_answers_a_dpop_error_is_named_at_sign_in() {
    for code in ["use_dpop_nonce", "invalid_dpop_proof"] {
        let (h, sign_in) = harness(Arc::new(MemoryRefreshTokenStore::new()), false);
        let auth = sign_in.authorize().unwrap();
        let back = browser(&h, &auth, None);
        *h.server.canned_token.lock().unwrap() = Some(Canned::Answer(
            400,
            vec![("Content-Type", "application/json".into())],
            serde_json::json!({ "error": code }).to_string(),
        ));
        let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
        h.saw_error(&error);
        assert!(
            error.to_string().contains("requires DPoP"),
            "{code}: {error}"
        );
        h.assert_nothing_seen_holds_a_value();
    }
}
