//! Every failing answer, through each of the three requests a sign-in makes: the device
//! authorization request, a device poll and the authorization code exchange (ledger #5371).
//!
//! Each answer holds [`SERVER_TEXT`] and every value the mock server knows (the code, the
//! verifier, the device code, the tokens it issued) in each place a server can put text:
//! the `error` code, `error_description`, `error_uri`, a body that is not JSON, a token
//! answer's own fields, a `Location`, and a transport failure's text. No error, `Debug` or
//! log line may hold any of it. Against the mock server in `oauth_common`, with a clock the
//! test moves; nothing reaches the network.

#![cfg(feature = "oauth")]

mod oauth_common;

use std::sync::Arc;
use std::time::Duration;

use futures::executor::block_on;
use ikigai_core::Error;
use ikigai_http::oauth::{Grant, MemoryRefreshTokenStore, SignIn, TokenClient};
use oauth_common::*;

const RULES: &[&str] = &[
    r#"{"id": "billing-api-read", "secret": "urn:secret:billing-api",
    "placement": {"authorization": "bearer"}, "host": "api.example.com",
    "methods": ["GET"], "path": "/invoices"}"#,
];
const REDIRECT: &str = "https://app.example.com/signed-in";

fn sign_in() -> (Harness, SignIn) {
    let grant = Grant::RefreshToken {
        store: Arc::new(MemoryRefreshTokenStore::new()),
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
        .with_device_url(DEVICE_URL)
        .unwrap()
        .with_authorization("https://auth.example.com/oauth/authorize", REDIRECT)
        .unwrap();
    (h, sign_in)
}

/// Every failing answer: each status with each error code (RFC 6749, RFC 8628, DPoP's,
/// and one of the server's own), a body that is not JSON, an empty one, and a token answer
/// that is unusable; redirects; and a transport failure.
fn answers() -> Vec<Canned> {
    let codes = [
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        "access_denied",
        "authorization_pending",
        "slow_down",
        "expired_token",
        "use_dpop_nonce",
        "invalid_dpop_proof",
        "ECHO",
    ];
    let json = || vec![("Content-Type", "application/json".to_string())];
    let mut all = Vec::new();
    for status in [200, 400, 401, 403, 404, 429, 500, 503] {
        for code in codes {
            let body = serde_json::json!({
                "error": code,
                "error_description": "ECHO",
                "error_uri": "https://auth.example.com/ECHO",
            });
            all.push(Canned::Answer(status, json(), body.to_string()));
        }
        all.push(Canned::Answer(
            status,
            vec![("Content-Type", "text/html".to_string())],
            "<p>ECHO</p>".into(),
        ));
        all.push(Canned::Answer(status, json(), String::new()));
        // A token answer of a type this client does not use, every field the echo.
        let token = serde_json::json!({
            "access_token": "ECHO", "token_type": "ECHO", "refresh_token": "ECHO",
            "device_code": "ECHO", "user_code": "ECHO",
            "verification_uri": "https://auth.example.com/ECHO",
        });
        all.push(Canned::Answer(status, json(), token.to_string()));
    }
    for status in [302, 307] {
        all.push(Canned::Answer(
            status,
            vec![("Location", "https://elsewhere.example.net/ECHO".to_string())],
            "ECHO".into(),
        ));
    }
    all.push(Canned::Down);
    all
}

/// The error holds nothing of the answer, and nothing the harness saw holds a value.
fn holds_nothing(h: &Harness, error: &Error, answer: &Canned) {
    h.saw_error(error);
    let text = format!("{error} {error:?}");
    assert!(!text.contains(SERVER_TEXT), "{answer:?}: {text}");
    assert!(
        !text.contains("elsewhere.example.net"),
        "{answer:?}: {text}"
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn no_failing_answer_leaks_through_the_device_authorization_request() {
    for answer in answers() {
        let (h, sign_in) = sign_in();
        *h.server.canned_device.lock().unwrap() = Some(answer.clone());
        let error = block_on(sign_in.start_device()).unwrap_err();
        holds_nothing(&h, &error, &answer);
        assert_eq!(sign_in.open_count(), 0, "{answer:?}");
    }
}

#[test]
fn no_failing_answer_leaks_through_a_device_poll() {
    for answer in answers() {
        let (h, sign_in) = sign_in();
        let started = block_on(sign_in.start_device()).unwrap();
        *h.server.canned_token.lock().unwrap() = Some(answer.clone());
        let clock = h.clock.clone();
        let sleep = move |wait: Duration| {
            assert!(!wait.is_zero(), "a wait of zero");
            clock.advance_millis(u64::try_from(wait.as_millis()).unwrap());
            futures::future::ready(())
        };
        let error = block_on(sign_in.wait(&started, sleep)).unwrap_err();
        holds_nothing(&h, &error, &answer);
        assert_eq!(sign_in.open_count(), 0, "{answer:?}");
    }
}

#[test]
fn no_failing_answer_leaks_through_the_code_exchange() {
    for answer in answers() {
        let (h, sign_in) = sign_in();
        let auth = sign_in.authorize().unwrap();
        let back = h.server.authorize(auth.url().as_str(), None);
        *h.server.canned_token.lock().unwrap() = Some(answer.clone());
        let error = block_on(sign_in.complete(auth.state(), &back)).unwrap_err();
        holds_nothing(&h, &error, &answer);
        assert_eq!(sign_in.open_count(), 0, "{answer:?}");
    }
}

#[test]
fn the_error_in_the_address_that_came_back_is_not_repeated() {
    let (h, sign_in) = sign_in();
    let auth = sign_in.authorize().unwrap();
    let state = auth.state();
    let mut back = url::Url::parse(REDIRECT).unwrap();
    back.query_pairs_mut()
        .append_pair("error", SERVER_TEXT)
        .append_pair("error_description", SERVER_TEXT)
        .append_pair(
            "error_uri",
            &format!("https://auth.example.com/{SERVER_TEXT}"),
        )
        .append_pair("state", state);
    let error = block_on(sign_in.complete(state, back.as_str())).unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("the authorization server answered an error"),
        "{error}"
    );
    let canned = Canned::Down;
    holds_nothing(&h, &error, &canned);
}
