//! The OAuth 2 client credentials grant through the egress door (ledger #4245).
//!
//! Every test runs against a mock authorization server and a mock API, both answered in
//! this process by a transport double, so nothing reaches the network. The clock is one
//! the test moves. Client secrets and tokens are generated per run (from the standard
//! library's randomly keyed hasher), so no value is in this file.

#![cfg(feature = "oauth")]

mod oauth_common;

use futures::executor::block_on;
use futures::future::join_all;
use ikigai_core::Error;
use ikigai_http::oauth::{Grant, TokenClient};
use oauth_common::*;

fn client_credentials() -> TokenClient {
    TokenClient::new(TOKEN_URL, CLIENT_ID, Grant::ClientCredentials)
        .unwrap()
        .with_client_secret("billing-client-secret")
        .with_scopes(["invoices:read"])
}

#[test]
fn a_caller_with_the_grant_gets_the_answer_and_never_the_token() {
    let h = Harness::new(client_credentials(), Server::issuing(3600));
    let answer = block_on(h.get(&h.agent())).unwrap();
    assert_eq!(answer, b"[\"invoice\"]");

    // One token request: POST to the exact endpoint, the client secret in Basic, the
    // grant and the scope in the form body.
    let token_requests = h.server.token_requests();
    assert_eq!(token_requests.len(), 1);
    let request = &token_requests[0];
    assert_eq!(request.method, ikigai_http::Method::Post);
    assert_eq!(request.url, TOKEN_URL);
    assert_eq!(
        header(request, "authorization").unwrap(),
        format!("Basic {}", b64(&format!("{CLIENT_ID}:{}", h.client_secret)))
    );
    let form = String::from_utf8(request.body.clone()).unwrap();
    assert!(form.contains("grant_type=client_credentials"), "{form}");
    assert!(form.contains("scope=invoices%3Aread"), "{form}");

    // The API got the token as a bearer token.
    let api = h.server.api_requests();
    assert_eq!(api.len(), 1);
    assert_eq!(
        header(&api[0], "authorization").unwrap(),
        format!("Bearer {}", h.server.issued()[0])
    );

    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn the_token_is_kept_until_shortly_before_it_expires() {
    let h = Harness::new(client_credentials(), Server::issuing(3600));
    block_on(h.get(&h.agent())).unwrap();
    h.clock.advance_secs(3600 - 61);
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 1, "still fresh");

    // One minute before the end, it is renewed, once.
    h.clock.advance_secs(1);
    block_on(h.get(&h.agent())).unwrap();
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    let issued = h.server.issued();
    let api = h.server.api_requests();
    assert_eq!(
        header(&api[3], "authorization").unwrap(),
        format!("Bearer {}", issued[1])
    );
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_short_token_is_renewed_at_half_its_lifetime() {
    let h = Harness::new(client_credentials(), Server::issuing(60));
    block_on(h.get(&h.agent())).unwrap();
    h.clock.advance_secs(29);
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(1);
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
}

#[test]
fn a_token_without_expires_in_is_kept_for_the_assumed_lifetime() {
    let client = client_credentials().with_assumed_lifetime(std::time::Duration::from_secs(600));
    let h = Harness::new(client, Server::issuing_without_expiry());
    block_on(h.get(&h.agent())).unwrap();
    h.clock.advance_secs(539);
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 1);
    h.clock.advance_secs(1);
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
}

#[test]
fn callers_at_the_same_moment_cause_one_token_request() {
    let h = Harness::new(client_credentials(), Server::issuing(3600).slow());
    let agent = h.agent();
    let answers = block_on(join_all((0..8).map(|_| h.get(&agent))));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.token_requests().len(), 1);

    // And again when the token is near its end.
    h.clock.advance_secs(3600 - 60);
    let answers = block_on(join_all((0..8).map(|_| h.get(&agent))));
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert_eq!(h.server.token_requests().len(), 2);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_caller_without_the_use_grant_is_refused_and_no_token_is_requested() {
    let h = Harness::new(client_credentials(), Server::issuing(3600));
    let error = block_on(h.get(&h.agent_without_use_grant())).unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert!(h.server.token_requests().is_empty());
    assert!(h.server.api_requests().is_empty());
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn the_client_secret_goes_only_where_an_egress_rule_lets_it() {
    let h = Harness::without_client_secret_rule(client_credentials(), Server::issuing(3600));
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert!(matches!(error, Error::Denied(_)), "{error}");
    assert_eq!(
        error.to_string(),
        "denied: no egress rule lets urn:secret:billing-client-secret be sent as the Basic \
         password of client billing-agent with POST auth.example.com/oauth/token, so no access \
         token was obtained for urn:secret:billing-api"
    );
    assert!(h.server.token_requests().is_empty());
    assert!(h.server.api_requests().is_empty());
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_server_that_requires_dpop_is_refused_with_a_sentence_that_says_so() {
    for server in [
        Server::issuing_dpop(),
        Server::failing(400, "invalid_dpop_proof"),
    ] {
        let h = Harness::new(client_credentials(), server);
        let error = block_on(h.get(&h.agent())).unwrap_err();
        assert_eq!(
            error.to_string(),
            "denied: the authorization server at auth.example.com/oauth/token requires DPoP \
             proof of possession (RFC 9449), which this client does not send, so no access \
             token was obtained for urn:secret:billing-api"
        );
        assert!(h.server.api_requests().is_empty());
        h.saw_error(&error);
        h.assert_nothing_seen_holds_a_value();
    }
}

#[test]
fn a_refusal_names_the_code_and_never_the_servers_text() {
    let h = Harness::new(client_credentials(), Server::failing(400, "invalid_scope"));
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "denied: the authorization server at auth.example.com/oauth/token refused the token \
         request for urn:secret:billing-api with the error invalid_scope"
    );
    // The server's description echoed the client secret; nothing of it is in the error.
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();

    let h = Harness::new(client_credentials(), Server::failing(401, "invalid_client"));
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "denied: the authorization server at auth.example.com/oauth/token did not accept client \
         billing-agent; check its client secret and registration, so no access token was \
         obtained for urn:secret:billing-api"
    );
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_redirect_from_the_token_endpoint_is_never_followed() {
    let h = Harness::new(client_credentials(), Server::redirecting());
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "denied: the token endpoint auth.example.com/oauth/token answered a redirect (HTTP 307), \
         which a token request never follows, so no access token was obtained for \
         urn:secret:billing-api"
    );
    assert_eq!(h.server.token_requests().len(), 1);
    assert_eq!(h.server.other_requests(), 0);
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_answer_that_is_not_a_token_response_is_refused_without_its_text() {
    let h = Harness::new(client_credentials(), Server::garbage());
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "endpoint error: the token endpoint auth.example.com/oauth/token answered something \
         that is not a token response, so no access token was obtained for \
         urn:secret:billing-api"
    );
    h.saw_error(&error);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn an_unreachable_token_endpoint_is_unavailable_and_retried_on_the_next_call() {
    let h = Harness::new(client_credentials(), Server::issuing(3600).down_once());
    let error = block_on(h.get(&h.agent())).unwrap_err();
    assert!(matches!(error, Error::Unavailable(_)), "{error}");
    assert_eq!(
        error.to_string(),
        "unavailable: the token endpoint auth.example.com/oauth/token could not be reached, so \
         no access token was obtained for urn:secret:billing-api; try again later"
    );
    h.saw_error(&error);
    block_on(h.get(&h.agent())).unwrap();
    assert_eq!(h.server.token_requests().len(), 2);
    h.assert_nothing_seen_holds_a_value();
}

#[test]
fn a_rule_that_puts_the_token_in_a_url_is_refused() {
    let h = Harness::with_query_rule(client_credentials(), Server::issuing(3600));
    let error = block_on(h.get_by_query(&h.agent())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "denied: the egress rule billing-api-query places urn:secret:billing-api, an OAuth \
         access token, in a query parameter, and RFC 9700 keeps access tokens out of URLs; \
         rewrite the rule to place it as a bearer token"
    );
    assert!(h.server.token_requests().is_empty());
    assert!(h.server.api_requests().is_empty());
}

#[test]
fn a_token_endpoint_that_is_not_https_is_refused_when_configured() {
    for (url, detail) in [
        (
            "http://auth.example.com/oauth/token",
            "the token endpoint must be an https URL",
        ),
        (
            "https://auth.example.com/oauth/token#x",
            "the token endpoint URL has a fragment, which RFC 6749 section 3.2 forbids",
        ),
        (
            "https://user:pass@auth.example.com/oauth/token",
            "the token endpoint URL has a user name or password; a client authenticates with \
             its client secret instead",
        ),
    ] {
        let error = TokenClient::new(url, CLIENT_ID, Grant::ClientCredentials).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("invalid argument `token_url`: {detail}")
        );
    }
}

#[test]
fn other_secrets_pass_through_to_the_hosts_source() {
    let h = Harness::new(client_credentials(), Server::issuing(3600));
    let error = block_on(h.get_with_plain_secret(&h.agent())).map(|_| ());
    assert!(error.is_ok(), "{error:?}");
    assert!(h.server.token_requests().is_empty());
}
