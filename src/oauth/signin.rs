//! How a person signs in, so that the first refresh token exists (ledger #5371).
//!
//! A [`SignIn`] belongs to one client of a [`TokenSource`], registered with
//! [`Grant::RefreshToken`]. It starts a sign-in, keeps it open until the person answers or
//! its time ends, and on success puts the refresh token in the client's
//! [`RefreshTokenStore`](super::RefreshTokenStore) and starts the client again
//! ([`TokenSource::resume`] and [`TokenSource::forget`]). The protocol is the `oauth2`
//! crate's; this module carries its requests over the host's transport and keeps what is
//! open.
//!
//! Neither the host's caller nor an error sees a token, an authorization code, a PKCE
//! verifier or a device code: they live inside this module and are dropped when the sign-in
//! ends. The user code of the device grant is for a person to read, so the host gets it
//! from [`DeviceSignIn::user_code`]; its `Debug` does not print it. The `state` of an
//! authorization code sign-in is the host's to keep for the browser that started it
//! ([`Authorization::state`]); no `Debug` prints it.
//!
//! A sign-in a person abandons is forgotten when its time ends, and at most
//! [`SignIn::with_max_open`] sign-ins are open at once (16 by default).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use chrono::TimeZone;
use futures_util::future::Either;
use ikigai_core::{Clock, Error, Result, Time};
use oauth2::basic::{BasicClient, BasicErrorResponseType, BasicTokenResponse, BasicTokenType};
use oauth2::{
    AsyncHttpClient, AuthType, AuthUrl, AuthorizationCode, ClientId, CsrfToken,
    DeviceAuthorizationUrl, DeviceCodeErrorResponseType, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, RequestTokenError, Scope, StandardDeviceAuthorizationResponse, TokenResponse,
    TokenUrl,
};
use url::Url;

use super::{
    needs_dpop, Env, Grant, Managed, TokenClient, TokenSource, Wire, WireError, MAX_RETRY_AFTER,
};
use crate::egress::Secret;
use crate::HttpTransport;

/// The library's client with an authorization and a token endpoint set.
type CodeClient = BasicClient<
    oauth2::EndpointSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointNotSet,
    oauth2::EndpointSet,
>;

const DEFAULT_MAX_OPEN: usize = 16;
const DEFAULT_CODE_LIFETIME: Duration = Duration::from_secs(600);

/// The longest `interval` a device authorization answer may ask for (RFC 8628 section
/// 3.2); a longer one is refused before it is used.
pub const MAX_DEVICE_INTERVAL: Duration = Duration::from_secs(60);
/// The longest life a device authorization answer may give its code (`expires_in`); a
/// longer one is refused before it is used.
pub const MAX_DEVICE_LIFETIME: Duration = Duration::from_secs(3600);
/// The parameters an authorization request sets itself, which the authorization endpoint's
/// own query may not hold.
pub const REQUEST_PARAMETERS: &[&str] = &[
    "response_type",
    "client_id",
    "state",
    "code_challenge",
    "code_challenge_method",
    "redirect_uri",
    "scope",
];
/// The longest user code a device authorization answer may give; RFC 8628 section 6.1
/// suggests far shorter ones.
pub const MAX_USER_CODE_CHARS: usize = 64;
/// The shortest wait between two polls of the token endpoint, whatever the server says.
const MIN_POLL_WAIT: Duration = Duration::from_secs(1);

/// An authorization code sign-in, keyed by its `state`. The verifier is the library's.
struct CodeOpen {
    verifier: PkceCodeVerifier,
    until: Time,
}

/// A device sign-in, keyed by a random id the host's [`DeviceSignIn`] holds.
struct DeviceOpen {
    response: StandardDeviceAuthorizationResponse,
    until: Time,
}

/// The open sign-ins: the two grants are kept apart, so an answer for one can never
/// close the other. The limit counts both, and the device sign-ins being waited on.
#[derive(Default)]
struct Open {
    codes: BTreeMap<String, CodeOpen>,
    devices: BTreeMap<String, DeviceOpen>,
    /// Device sign-ins a host is waiting on now: out of `devices`, still counted.
    waiting: usize,
}

/// A device sign-in being waited on: it holds its place in the limit, and gives it back
/// when the wait ends or the host drops it.
struct Waiting<'a>(&'a Mutex<Open>);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut open = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        open.waiting -= 1;
    }
}

impl Open {
    /// Forget the sign-ins whose time ended.
    fn sweep(&mut self, now: Time) {
        self.codes.retain(|_, entry| entry.until > now);
        self.devices.retain(|_, entry| entry.until > now);
    }

    fn len(&self) -> usize {
        self.codes.len() + self.devices.len() + self.waiting
    }
}

/// Signs a person in for one client of a [`TokenSource`]. See the module documentation.
pub struct SignIn {
    tokens: Arc<TokenSource>,
    name: String,
    device_url: Option<Url>,
    authorize_url: Option<Url>,
    redirect: Option<Url>,
    issuer: Option<String>,
    issuer_sent: bool,
    code_lifetime: Duration,
    max_open: usize,
    open: Mutex<Open>,
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn")
            .field("name", &self.name)
            .field("open", &self.open().len())
            .finish_non_exhaustive()
    }
}

/// An authorization code sign-in that has started: the address to send the person's
/// browser to, and the `state` the host keeps for that browser (in a cookie, say) and
/// hands back to [`SignIn::complete`]. Its `Debug` prints neither.
pub struct Authorization {
    url: Url,
    state: String,
}

impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authorization(<redacted>)")
    }
}

impl Authorization {
    /// The address the person's browser opens: the authorization endpoint with the
    /// request in its query.
    pub fn url(&self) -> &Url {
        &self.url
    }
    /// The `state` of this sign-in. Keep it for the browser that started it, and only for
    /// that one; [`SignIn::complete`] refuses an answer whose `state` is not this.
    pub fn state(&self) -> &str {
        &self.state
    }
}

/// A device sign-in that has started: what a person must see, and the handle the host
/// waits on with [`SignIn::wait`]. It works only with the [`SignIn`] that started it.
pub struct DeviceSignIn {
    id: String,
    verification_uri: Url,
    verification_uri_complete: Option<Url>,
    user_code: String,
    expires_in: Duration,
}

impl fmt::Debug for DeviceSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSignIn")
            .field("verification_uri", &self.verification_uri.as_str())
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl DeviceSignIn {
    /// The address the person opens on another device: always `https`.
    pub fn verification_uri(&self) -> &Url {
        &self.verification_uri
    }
    /// The address with the code already in it, when the server sends one (for a QR
    /// code): always `https`.
    pub fn verification_uri_complete(&self) -> Option<&Url> {
        self.verification_uri_complete.as_ref()
    }
    /// The code the person types there: one to [`MAX_USER_CODE_CHARS`] characters, each
    /// visible ASCII or a space.
    pub fn user_code(&self) -> &str {
        &self.user_code
    }
    /// How long the code is valid, from when the sign-in started.
    pub fn expires_in(&self) -> Duration {
        self.expires_in
    }
}

fn after(time: Time, duration: Duration) -> Time {
    Time(
        time.0
            .saturating_add(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)),
    )
}

fn until(now: Time, end: Time) -> Duration {
    Duration::from_millis(end.0.saturating_sub(now.0))
}

impl SignIn {
    /// Sign-ins for the client registered as `name` in `tokens`. The client must use
    /// [`Grant::RefreshToken`]: the sign-in's refresh token goes into its store.
    pub fn new(tokens: Arc<TokenSource>, name: &str) -> Result<Self> {
        let name = name.trim_start_matches("urn:secret:").to_string();
        let managed = tokens
            .clients
            .get(&name)
            .ok_or_else(|| Error::InvalidArgument {
                name: "name".into(),
                detail: format!("no OAuth client is registered for urn:secret:{name}"),
            })?;
        if !matches!(managed.client.grant, Grant::RefreshToken { .. }) {
            return Err(Error::InvalidArgument {
                name: "name".into(),
                detail: format!(
                    "the client for urn:secret:{name} does not use the refresh token grant, so a \
                     sign-in has nowhere to keep its refresh token"
                ),
            });
        }
        Ok(SignIn {
            tokens,
            name,
            device_url: None,
            authorize_url: None,
            redirect: None,
            issuer: None,
            issuer_sent: false,
            code_lifetime: DEFAULT_CODE_LIFETIME,
            max_open: DEFAULT_MAX_OPEN,
            open: Mutex::new(Open::default()),
        })
    }

    /// The device authorization endpoint (RFC 8628 section 3.1): an absolute `https` URL.
    pub fn with_device_url(mut self, device_url: &str) -> Result<Self> {
        self.device_url = Some(https_url("device_url", device_url)?);
        Ok(self)
    }

    /// The authorization endpoint (an absolute `https` URL) and the exact redirect address
    /// registered for this client: `https`, or `http` on a loopback address for a native
    /// host (RFC 8252 section 7.3), without a query or a fragment.
    ///
    /// The redirect address is sent exactly as written, so it must be written as a URL is
    /// sent: an address the URL standard would change (`https://app.example.com` gains a
    /// `/`, a host in capitals is lowered, a default port is dropped) is refused, with the
    /// form to register and configure instead. A server that compares redirect addresses
    /// exactly would refuse the changed one.
    ///
    /// The authorization endpoint may carry parameters of its own in its query (`audience`,
    /// `prompt`), but none that the request itself sets ([`REQUEST_PARAMETERS`]): the
    /// request would then hold that parameter twice.
    pub fn with_authorization(mut self, authorize_url: &str, redirect: &str) -> Result<Self> {
        let endpoint = https_url("authorize_url", authorize_url)?;
        if let Some((name, _)) = endpoint
            .query_pairs()
            .find(|(name, _)| REQUEST_PARAMETERS.contains(&name.as_ref()))
        {
            return Err(Error::InvalidArgument {
                name: "authorize_url".into(),
                detail: format!(
                    "the authorization endpoint's query has {name}, which the sign-in sets \
                     itself; remove it from the address"
                ),
            });
        }
        self.authorize_url = Some(endpoint);
        let invalid = |detail: String| Error::InvalidArgument {
            name: "redirect".into(),
            detail,
        };
        let url = Url::parse(redirect)
            .map_err(|_| invalid("the address is not an absolute URL".into()))?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err(invalid(
                "the redirect address must be https, or http on a loopback address".into(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() || url.host_str().is_none() {
            return Err(invalid(
                "the redirect address must have a host and no query or fragment".into(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid(
                "the redirect address must have no user name or password".into(),
            ));
        }
        if url.as_str() != redirect {
            return Err(invalid(format!(
                "the redirect address would be sent as {url}, not as written; register and \
                 configure it as {url}"
            )));
        }
        self.redirect = Some(url);
        Ok(self)
    }

    /// The authorization server's issuer identifier (RFC 9207). An answer's `iss` must be
    /// exactly this when it has one; with `server_sends_iss` (the server's metadata says
    /// `authorization_response_iss_parameter_supported`) an answer without one is refused.
    pub fn with_issuer(mut self, issuer: &str, server_sends_iss: bool) -> Self {
        self.issuer = Some(issuer.to_string());
        self.issuer_sent = server_sends_iss;
        self
    }

    /// How long an authorization code sign-in stays open for the person to finish. Ten
    /// minutes by default.
    pub fn with_code_lifetime(mut self, lifetime: Duration) -> Self {
        self.code_lifetime = lifetime;
        self
    }

    /// At most this many sign-ins are open at once; another start is refused until one
    /// ends or its time runs out. 16 by default. A device sign-in counts from
    /// [`SignIn::start_device`] until its [`SignIn::wait`] ends or is dropped.
    pub fn with_max_open(mut self, max_open: usize) -> Self {
        self.max_open = max_open;
        self
    }

    /// How many sign-ins are open now, after forgetting those whose time ended: those
    /// started and not yet finished, and the device sign-ins being waited on.
    pub fn open_count(&self) -> usize {
        let now = self.env().now();
        let mut open = self.open();
        open.sweep(now);
        open.len()
    }

    fn open(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn env(&self) -> &Env {
        &self.tokens.env
    }

    fn managed(&self) -> &Managed {
        // `new` checked that the client is registered, and clients are never removed.
        &self.tokens.clients[&self.name]
    }

    fn client(&self) -> &TokenClient {
        &self.managed().client
    }

    fn full(&self, open: &Open) -> Error {
        Error::Unavailable(format!(
            "{} sign-ins for urn:secret:{} are already open, the most allowed; finish one or wait \
             for one to expire, then start again",
            open.len(),
            self.name
        ))
    }

    /// Forget sign-ins whose time ended, then refuse when the limit is reached. The
    /// caller adds its sign-in under the same lock.
    fn room(&self) -> Result<std::sync::MutexGuard<'_, Open>> {
        let now = self.env().now();
        let mut open = self.open();
        open.sweep(now);
        if open.len() >= self.max_open {
            return Err(self.full(&open));
        }
        Ok(open)
    }

    fn public_client(&self, grant: &str) -> Result<()> {
        if self.client().client_secret.is_some() {
            return Err(Error::InvalidArgument {
                name: "client_secret".into(),
                detail: format!(
                    "the {grant} here is for public clients, and the client for urn:secret:{} \
                     has a client secret",
                    self.name
                ),
            });
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------
    // The authorization code grant with PKCE (RFC 6749 section 4.1, RFC 7636 S256)
    // -----------------------------------------------------------------------------

    /// Start an authorization code sign-in: answer the address the host sends the
    /// person's browser to, and the `state` the host keeps for that browser. The library
    /// generates the `state` and the PKCE verifier and sends the S256 challenge; the
    /// verifier never leaves this module.
    ///
    /// A confidential client's secret must have its egress rule to the token endpoint
    /// now, so that a missing rule is found before the person signs in.
    pub fn authorize(&self) -> Result<Authorization> {
        self.begin(PkceCodeChallenge::new_random_sha256())
    }

    /// [`SignIn::authorize`] with a verifier from elsewhere. It is checked by
    /// [`crate::pkce::validate_verifier`] first, since the library checks only its length
    /// (and panics on a wrong one); prefer [`SignIn::authorize`], whose verifier is the
    /// library's own.
    pub fn authorize_with_verifier(&self, verifier: &str) -> Result<Authorization> {
        crate::pkce::validate_verifier(verifier).map_err(|error| Error::InvalidArgument {
            name: "verifier".into(),
            detail: error.to_string(),
        })?;
        let verifier = PkceCodeVerifier::new(verifier.to_string());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        self.begin((challenge, verifier))
    }

    fn code_client(&self) -> Result<(CodeClient, Url)> {
        let (Some(authorize_url), Some(redirect)) = (&self.authorize_url, &self.redirect) else {
            return Err(Error::InvalidArgument {
                name: "authorize_url".into(),
                detail: format!(
                    "no authorization endpoint and redirect address are set for the sign-in of \
                     urn:secret:{}",
                    self.name
                ),
            });
        };
        let client = self.client();
        let oauth = BasicClient::new(ClientId::new(client.client_id.clone()))
            .set_auth_type(AuthType::BasicAuth)
            .set_auth_uri(AuthUrl::from_url(authorize_url.clone()))
            .set_token_uri(TokenUrl::from_url(client.token_url.clone()))
            .set_redirect_uri(RedirectUrl::from_url(redirect.clone()));
        Ok((oauth, redirect.clone()))
    }

    fn begin(
        &self,
        (challenge, verifier): (PkceCodeChallenge, PkceCodeVerifier),
    ) -> Result<Authorization> {
        let (oauth, _) = self.code_client()?;
        // A client secret with no rule to the token endpoint is found now, not after the
        // person signed in. The value read is dropped here.
        drop(self.env().client_secret(&self.name, self.client())?);
        let mut open = self.room()?;
        let (url, state) = oauth
            .authorize_url(CsrfToken::new_random)
            .add_scopes(self.client().scopes.iter().cloned().map(Scope::new))
            .set_pkce_challenge(challenge)
            .url();
        let until = after(self.env().now(), self.code_lifetime);
        let state = state.secret().clone();
        open.codes
            .insert(state.clone(), CodeOpen { verifier, until });
        Ok(Authorization { url, state })
    }

    /// Finish an authorization code sign-in. `state` is the one [`SignIn::authorize`]
    /// answered, which the host kept for this browser; `came_back_to` is the full address
    /// the browser came back to.
    ///
    /// Checked before anything is sent: the exact redirect address, and an answer `state`
    /// equal to `state` (otherwise refused, and nothing is closed). Then the sign-in is
    /// closed, whatever follows, so a code is used once; `iss` is checked (RFC 9207), the
    /// library exchanges the code with the verifier, the refresh token goes into the store
    /// and the client starts again.
    pub async fn complete(&self, state: &str, came_back_to: &str) -> Result<()> {
        let name = self.name.clone();
        let (oauth, redirect) = self.code_client()?;
        let refused = |why: &str| {
            Error::Denied(
                format!("the sign-in answer for urn:secret:{name} was refused: {why}").into(),
            )
        };
        let answer =
            Url::parse(came_back_to).map_err(|_| refused("it is not an absolute address"))?;
        let mut bare = answer.clone();
        bare.set_query(None);
        bare.set_fragment(None);
        if bare != redirect {
            return Err(refused(
                "it came back to another address than the registered redirect",
            ));
        }
        let params: Vec<(String, String)> = answer
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let one = |key: &str| -> std::result::Result<Option<&str>, Error> {
            let mut found = params
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| v.as_str());
            let first = found.next();
            if found.next().is_some() {
                return Err(refused(&format!("it has more than one {key}")));
            }
            Ok(first)
        };
        let answered = one("state")?.ok_or_else(|| refused("it has no state"))?;
        if !same(answered, state) {
            return Err(refused(
                "its state is not the one kept for this browser, so it was not started here",
            ));
        }
        // Found before anything closes, so a fixed rule lets the same answer be used.
        let client = self.client();
        let secret = self.env().client_secret(&name, client)?;
        // Closed now, whatever follows: a state, and so a code, is used once.
        let entry = self.open().codes.remove(state);
        let Some(CodeOpen { verifier, until }) = entry else {
            return Err(refused(
                "it matches no open sign-in (its state is unknown or was used)",
            ));
        };
        if until <= self.env().now() {
            return Err(expired(&name));
        }
        match (one("iss")?, &self.issuer) {
            (Some(iss), Some(issuer)) if iss != issuer => {
                return Err(refused(
                    "its iss names another authorization server (RFC 9207)",
                ))
            }
            (Some(_), None) => {
                return Err(refused(
                    "it has an iss, and no issuer is configured to check it against (RFC 9207)",
                ))
            }
            (None, Some(_)) if self.issuer_sent => {
                return Err(refused("it has no iss, which this server sends (RFC 9207)"))
            }
            _ => {}
        }
        if let Some(error) = one("error")? {
            return Err(if error == "access_denied" {
                declined(&name)
            } else {
                refused("the authorization server answered an error")
            });
        }
        let code = one("code")?.ok_or_else(|| refused("it has no code"))?;
        let endpoint = client.endpoint();
        let mut oauth = oauth;
        if let Some(secret) = secret {
            oauth = oauth.set_client_secret(secret);
        }
        let http = Wire {
            transport: self.env().transport.clone(),
            token_url: client.token_url.clone(),
            sent: self.env().now(),
        };
        let again = "the sign-in is closed, so start it again";
        let response = oauth
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .set_pkce_verifier(verifier)
            .request_async(&http)
            .await
            .map_err(|error| match error {
                RequestTokenError::ServerResponse(answer)
                    if *answer.error() == BasicErrorResponseType::InvalidGrant =>
                {
                    Error::Denied(
                        format!(
                            "the authorization server at {endpoint} did not accept the code for \
                             urn:secret:{name}: it expired, was used, or does not match; {again}"
                        )
                        .into(),
                    )
                }
                RequestTokenError::ServerResponse(answer)
                    if *answer.error() == BasicErrorResponseType::InvalidClient =>
                {
                    Error::Denied(
                        format!(
                            "the authorization server at {endpoint} did not accept client {}; \
                             check its client secret and registration, then start the sign-in \
                             for urn:secret:{name} again",
                            client.client_id
                        )
                        .into(),
                    )
                }
                RequestTokenError::ServerResponse(answer) if dpop_error(answer.error()) => {
                    needs_dpop(&name, client)
                }
                RequestTokenError::ServerResponse(_) => Error::Denied(
                    format!(
                        "the authorization server at {endpoint} refused the code exchange for \
                         urn:secret:{name}; {again}"
                    )
                    .into(),
                ),
                RequestTokenError::Request(wire) => {
                    wire_error(wire, "the token endpoint", &endpoint, &name, again)
                }
                _ => Error::Endpoint(format!(
                    "the token endpoint {endpoint} answered something that is not a token \
                     response, so the sign-in for urn:secret:{name} did not finish; {again}"
                )),
            })?;
        self.finish(response).await
    }

    // -----------------------------------------------------------------------------
    // The device grant (RFC 8628)
    // -----------------------------------------------------------------------------

    /// Start a device sign-in: ask the device authorization endpoint for a code, and answer
    /// what a person must see. The host shows it, then calls [`SignIn::wait`].
    ///
    /// Only a public client (one without a client secret) signs in this way. An answer
    /// whose `interval` is longer than [`MAX_DEVICE_INTERVAL`], whose code lives longer
    /// than [`MAX_DEVICE_LIFETIME`], whose verification addresses are not `https`, or
    /// whose user code is empty, longer than [`MAX_USER_CODE_CHARS`], or holds a
    /// character other than visible ASCII or a space is refused.
    pub async fn start_device(&self) -> Result<DeviceSignIn> {
        let name = self.name.clone();
        let device_url = self
            .device_url
            .clone()
            .ok_or_else(|| Error::InvalidArgument {
                name: "device_url".into(),
                detail: format!(
                    "no device authorization endpoint is set for the sign-in of urn:secret:{name}"
                ),
            })?;
        self.public_client("device grant")?;
        drop(self.room()?);
        let client = self.client();
        let oauth = BasicClient::new(ClientId::new(client.client_id.clone()))
            .set_auth_type(AuthType::RequestBody)
            .set_device_authorization_url(DeviceAuthorizationUrl::from_url(device_url.clone()));
        let sent = self.env().now();
        let http = Wire {
            transport: self.env().transport.clone(),
            token_url: device_url.clone(),
            sent,
        };
        let endpoint = format!(
            "{}{}",
            device_url.host_str().unwrap_or(""),
            device_url.path()
        );
        let what = "the device authorization endpoint";
        let response: StandardDeviceAuthorizationResponse = oauth
            .exchange_device_code()
            .add_scopes(client.scopes.iter().cloned().map(Scope::new))
            .request_async(&http)
            .await
            .map_err(|error| match error {
                RequestTokenError::Request(wire) => wire_error(
                    wire,
                    what,
                    &endpoint,
                    &name,
                    "no sign-in started; try again later",
                ),
                RequestTokenError::ServerResponse(_) => Error::Denied(
                    format!("{what} {endpoint} refused to start a sign-in for urn:secret:{name}")
                        .into(),
                ),
                _ => Error::Endpoint(format!(
                    "{what} {endpoint} answered something that is not a device authorization \
                     response, so no sign-in started for urn:secret:{name}"
                )),
            })?;
        let unusable = |why: String| {
            Error::Endpoint(format!(
                "{what} {endpoint} answered {why}, so no sign-in started for urn:secret:{name}"
            ))
        };
        let expires_in = response.expires_in();
        if expires_in > MAX_DEVICE_LIFETIME {
            return Err(unusable(format!(
                "a code that lives {} seconds, longer than the {} this client allows",
                expires_in.as_secs(),
                MAX_DEVICE_LIFETIME.as_secs()
            )));
        }
        if response.interval() > MAX_DEVICE_INTERVAL {
            return Err(unusable(format!(
                "a polling interval of {} seconds, longer than the {} this client allows",
                response.interval().as_secs(),
                MAX_DEVICE_INTERVAL.as_secs()
            )));
        }
        let address = |text: &str| {
            https_url("verification_uri", text)
                .map_err(|_| unusable("a verification address that is not an https address".into()))
        };
        let verification_uri = address(response.verification_uri().as_str())?;
        let verification_uri_complete = response
            .verification_uri_complete()
            .map(|uri| address(uri.secret()))
            .transpose()?;
        let user_code = response.user_code().secret();
        if user_code.is_empty()
            || user_code.len() > MAX_USER_CODE_CHARS
            || !user_code.bytes().all(readable)
        {
            return Err(unusable(format!(
                "a user code that is empty, longer than {MAX_USER_CODE_CHARS} characters, or \
                 holds a character other than visible ASCII or a space"
            )));
        }
        let start = DeviceSignIn {
            id: CsrfToken::new_random().secret().clone(),
            verification_uri,
            verification_uri_complete,
            user_code: user_code.clone(),
            expires_in,
        };
        // Checked again, and taken, under one lock: others may have started meanwhile.
        let mut open = self.room()?;
        open.devices.insert(
            start.id.clone(),
            DeviceOpen {
                response,
                until: after(sent, expires_in),
            },
        );
        Ok(start)
    }

    /// Wait for the person to finish the device sign-in `started`, polling the token
    /// endpoint. `sleep` is the host's way to wait (this crate has no runtime), and the
    /// host's clock ends the wait when the code's life, counted from
    /// [`SignIn::start_device`], ends.
    ///
    /// The library polls; this crate decides each wait. A wait is never shorter than the
    /// current interval: the server's `interval`, five seconds more at each `slow_down`,
    /// and twice as long after a poll that failed at the transport, up to a minute (an
    /// interval already longer stays as it is), so a person who approves while the network
    /// is down is noticed soon after it comes back. A 429 or 5xx with a
    /// `Retry-After` (at most five minutes) waits at least that long. Each wait is at least
    /// one second and at most the time left. A redirect at the token endpoint, which
    /// another poll cannot mend, ends the wait at once.
    ///
    /// The sign-in is taken out of the open ones when the wait starts, so it is waited on
    /// once, and still counts against [`SignIn::with_max_open`] until the wait ends. A host
    /// that drops this future gives its place back and leaves nothing else behind; the
    /// client is not touched. On success the
    /// refresh token is in the store and the client has started again.
    pub async fn wait<S, F>(&self, started: &DeviceSignIn, sleep: S) -> Result<()>
    where
        S: Fn(Duration) -> F,
        F: Future<Output = ()>,
    {
        let name = self.name.clone();
        let entry = {
            let mut open = self.open();
            let entry = open.devices.remove(&started.id);
            open.waiting += usize::from(entry.is_some());
            entry
        };
        let Some(DeviceOpen {
            response,
            until: end,
        }) = entry
        else {
            return Err(Error::Conflict(format!(
                "this device sign-in for urn:secret:{name} is not open: it ended, expired, is \
                 already being waited on, or was started by another SignIn; start again"
            )));
        };
        // Taken out of the open ones, so it cannot be waited on twice, and still counted
        // until this wait ends or is dropped.
        let _place = Waiting(&self.open);
        let now = self.env().now();
        if end <= now {
            return Err(expired(&name));
        }
        let client = self.client();
        let oauth = BasicClient::new(ClientId::new(client.client_id.clone()))
            .set_auth_type(AuthType::RequestBody)
            .set_token_uri(TokenUrl::from_url(client.token_url.clone()));
        let polls = Arc::new(PollState::default());
        let http = PollWire {
            transport: self.env().transport.clone(),
            token_url: client.token_url.clone(),
            clock: self.env().clock.clone(),
            state: polls.clone(),
        };
        let clock = self.env().clock.clone();
        let endpoint = client.endpoint();
        let pace = {
            let clock = clock.clone();
            let polls = polls.clone();
            // (the library's last interval, the interval kept here). The library's is read
            // only for what `slow_down` added to it; the one kept here doubles after a
            // failed poll up to `MAX_DEVICE_INTERVAL`, and never gets shorter.
            let kept = Mutex::new((response.interval(), response.interval()));
            move |interval: Duration| {
                let mut wait = {
                    let mut kept = kept.lock().unwrap_or_else(|p| p.into_inner());
                    let (last, mine) = *kept;
                    let next = if polls.last_failure().is_some() {
                        mine.max(mine.saturating_mul(2).min(MAX_DEVICE_INTERVAL))
                    } else {
                        mine.saturating_add(interval.saturating_sub(last))
                    };
                    *kept = (interval, next);
                    next.max(MIN_POLL_WAIT)
                };
                if let Some(busy) = polls.take_busy() {
                    wait = wait.max(busy.min(MAX_RETRY_AFTER));
                }
                if polls.stopped() {
                    // A failure that another poll cannot mend: `stop` below ends the wait.
                    return Either::Right(futures_util::future::pending());
                }
                Either::Left(sleep(wait.min(until(clock.now(), end))))
            }
        };
        // The library retries every failed poll; one that cannot be mended (a redirect, a
        // request that cannot be built) ends the wait here instead, at once.
        let stop = futures_util::future::poll_fn(|_| match polls.take_stop() {
            Some(wire) => Poll::Ready(wire),
            None => Poll::Pending,
        });
        let library = oauth
            .exchange_device_access_token(&response)
            // The library doubles its interval after a failed poll, to at most this; `pace`
            // keeps its own, so this only keeps the library's from growing without end.
            .set_max_backoff_interval(MAX_DEVICE_LIFETIME)
            .set_time_fn(move || {
                let millis = i64::try_from(clock.now().0).unwrap_or(i64::MAX);
                chrono::Utc
                    .timestamp_millis_opt(millis)
                    .single()
                    .unwrap_or_default()
            })
            // Ends a moment before the code does: a wait that reaches its end is the last.
            .request_async(
                &http,
                pace,
                Some(until(now, end).saturating_sub(Duration::from_millis(1))),
            );
        let answer: std::result::Result<BasicTokenResponse, _> =
            match futures_util::future::select(std::pin::pin!(library), std::pin::pin!(stop)).await
            {
                Either::Left((answer, _)) => answer,
                Either::Right((wire, _)) => {
                    return Err(wire_error(
                        wire,
                        "the token endpoint",
                        &endpoint,
                        &name,
                        "start the sign-in again",
                    ))
                }
            };
        let response = answer.map_err(|error| match error {
            RequestTokenError::ServerResponse(answer) => match answer.error() {
                DeviceCodeErrorResponseType::AccessDenied => declined(&name),
                DeviceCodeErrorResponseType::Basic(code) if dpop_error(code) => {
                    needs_dpop(&name, client)
                }
                DeviceCodeErrorResponseType::ExpiredToken => match polls.last_failure() {
                    Some(failed) => Error::Conflict(format!(
                        "the sign-in for urn:secret:{name} expired while the token endpoint \
                         {endpoint} {failed}; start again"
                    )),
                    None => expired(&name),
                },
                _ => Error::Denied(
                    format!(
                        "the authorization server at {endpoint} refused the device sign-in for \
                         urn:secret:{name}; start again"
                    )
                    .into(),
                ),
            },
            RequestTokenError::Request(wire) => wire_error(
                wire,
                "the token endpoint",
                &endpoint,
                &name,
                "start the sign-in again",
            ),
            _ => Error::Endpoint(format!(
                "the token endpoint {endpoint} answered something that is not a token response, \
                 so the device sign-in for urn:secret:{name} did not finish; start again"
            )),
        })?;
        self.finish(response).await
    }

    /// Both grants end here: the refresh token goes into the store, and the client starts
    /// again. The access token in the answer is dropped; the client asks for its own.
    async fn finish(&self, response: BasicTokenResponse) -> Result<()> {
        let name = &self.name;
        let client = self.client();
        match response.token_type() {
            BasicTokenType::Bearer => {}
            BasicTokenType::Extension(kind) if kind.eq_ignore_ascii_case("dpop") => {
                return Err(needs_dpop(name, client))
            }
            _ => {
                return Err(Error::Conflict(format!(
                    "the token endpoint {} issued a token of a type other than Bearer for \
                     urn:secret:{name}, which this client does not use, so the sign-in did not \
                     finish",
                    client.endpoint()
                )))
            }
        }
        let Some(refresh) = response.refresh_token() else {
            return Err(Error::Conflict(format!(
                "the authorization server signed the person in for urn:secret:{name} but issued \
                 no refresh token, so the client cannot keep the sign-in; ask for the scope the \
                 server issues refresh tokens for (often offline_access), then sign in again"
            )));
        };
        let Grant::RefreshToken {
            store,
            name: stored,
        } = &client.grant
        else {
            unreachable!("SignIn::new accepts only the refresh token grant");
        };
        store
            .store(stored, Secret::new(refresh.secret().as_bytes().to_vec()))
            .map_err(|_| {
                Error::Unavailable(format!(
                    "the person signed in for urn:secret:{name}, but the host's refresh token \
                     store failed to keep the refresh token (RefreshTokenStore::store answered \
                     an error), so the client was not changed; repair the store, then sign the \
                     person in again"
                ))
            })?;
        self.tokens.resume(name).await;
        self.tokens.forget(name).await;
        Ok(())
    }
}

/// The error codes a server that requires DPoP answers (RFC 9449 sections 7.1 and 8).
fn dpop_error(code: &BasicErrorResponseType) -> bool {
    matches!(code, BasicErrorResponseType::Extension(code)
        if code == "use_dpop_nonce" || code == "invalid_dpop_proof")
}

/// Two `state` values compared without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// A byte a user code may hold: visible ASCII or a space. Anything else could break a
/// line, hide itself or reorder what a person reads (a control, a line separator, a
/// zero-width or a text-direction character), or be mistaken for another letter.
fn readable(byte: u8) -> bool {
    byte == b' ' || byte.is_ascii_graphic()
}

// ---------------------------------------------------------------------------------
// Polling: the library's requests, with what a failed poll said kept for the wait
// ---------------------------------------------------------------------------------

#[derive(Default)]
struct PollState {
    /// The `Retry-After` of the last poll that answered busy, until a wait uses it.
    busy: Mutex<Option<Duration>>,
    /// How the last poll failed at the transport, when it did.
    failed: Mutex<Option<String>>,
    /// A failure another poll cannot mend, which ends the wait.
    stop: Mutex<Option<WireError>>,
}

impl PollState {
    fn take_busy(&self) -> Option<Duration> {
        self.busy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
    fn stopped(&self) -> bool {
        self.stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }
    fn take_stop(&self) -> Option<WireError> {
        self.stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
    fn last_failure(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

struct PollWire {
    transport: Arc<dyn HttpTransport>,
    token_url: Url,
    clock: Arc<dyn Clock>,
    state: Arc<PollState>,
}

type PollFuture<'c> =
    Pin<Box<dyn Future<Output = std::result::Result<oauth2::HttpResponse, WireError>> + Send + 'c>>;

impl<'c> AsyncHttpClient<'c> for PollWire {
    type Error = WireError;
    type Future = PollFuture<'c>;

    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(async move {
            // Each poll is sent now: a `Retry-After` date counts from here.
            let wire = Wire {
                transport: self.transport.clone(),
                token_url: self.token_url.clone(),
                sent: self.clock.now(),
            };
            let answer = wire.send(request).await;
            let failed = match &answer {
                Ok(_) => None,
                Err(error) => {
                    let lasting = match error {
                        WireError::Redirect(status) => Some(WireError::Redirect(*status)),
                        WireError::Address => Some(WireError::Address),
                        WireError::Unsendable => Some(WireError::Unsendable),
                        _ => None,
                    };
                    if lasting.is_some() {
                        *self
                            .state
                            .stop
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = lasting;
                    }
                    if let WireError::Busy {
                        wait: Some(wait), ..
                    } = error
                    {
                        *self
                            .state
                            .busy
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(*wait);
                    }
                    Some(error.said())
                }
            };
            *self
                .state
                .failed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = failed;
            answer
        })
    }
}

/// A request that failed at the transport, as a sentence naming the endpoint `what` at
/// `endpoint`, ending with `then`.
fn wire_error(wire: WireError, what: &str, endpoint: &str, name: &str, then: &str) -> Error {
    let said = wire.said();
    let text = format!("{what} {endpoint} {said}, for urn:secret:{name}; {then}");
    match wire {
        WireError::Address | WireError::Unsendable => Error::Endpoint(text),
        WireError::Redirect(_) => Error::Denied(text.into()),
        WireError::Busy { .. } | WireError::Unreachable | WireError::Body => {
            Error::Unavailable(text)
        }
    }
}

fn https_url(field: &str, text: &str) -> Result<Url> {
    let invalid = |detail: &str| Error::InvalidArgument {
        name: field.into(),
        detail: detail.into(),
    };
    let url = Url::parse(text).map_err(|_| invalid("the address is not an absolute URL"))?;
    if url.scheme() != "https" {
        return Err(invalid("the address must be an https URL"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(invalid("the address has no host"));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(invalid(
            "the address has a user name, a password or a fragment",
        ));
    }
    Ok(url)
}

fn declined(name: &str) -> Error {
    Error::Denied(
        format!(
            "the person declined the sign-in for urn:secret:{name}, so no refresh token was \
             granted"
        )
        .into(),
    )
}

fn expired(name: &str) -> Error {
    Error::Conflict(format!(
        "the sign-in for urn:secret:{name} expired before the person finished it; start again"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::{MemoryRuleStore, RuleStore, SecretSource};
    use crate::oauth::MemoryRefreshTokenStore;
    use futures::executor::block_on;

    struct NoSecrets;
    impl SecretSource for NoSecrets {
        fn get(&self, _: &str) -> Result<Option<Secret>> {
            Ok(None)
        }
    }

    struct Fixed;
    impl Clock for Fixed {
        fn now(&self) -> Time {
            Time(1_800_000_000_000)
        }
    }

    /// Answers every request with a device authorization answer.
    struct Device;
    #[async_trait::async_trait]
    impl HttpTransport for Device {
        async fn send(
            &self,
            _: crate::HttpRequest,
        ) -> std::result::Result<crate::HttpResponse, String> {
            Ok(crate::HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: br#"{"device_code": "dc", "user_code": "WDJB-MJHT",
                    "verification_uri": "https://auth.example.com/device", "expires_in": 60}"#
                    .to_vec()
                    .into(),
            })
        }
    }

    /// The two grants are kept apart: an authorization code answer whose `state` is a
    /// device sign-in's id closes nothing, and the device sign-in still waits.
    #[test]
    fn a_device_id_is_long_and_new_each_time() {
        let grant = Grant::RefreshToken {
            store: Arc::new(MemoryRefreshTokenStore::new()),
            name: "refresh".into(),
        };
        let client =
            TokenClient::new("https://auth.example.com/oauth/token", "agent", grant).unwrap();
        let tokens = TokenSource::new(
            Arc::new(NoSecrets),
            Arc::new(Device),
            Arc::new(MemoryRuleStore::new()) as Arc<dyn RuleStore>,
            Arc::new(Fixed),
        )
        .with_client("api", client);
        let sign_in = SignIn::new(Arc::new(tokens), "api")
            .unwrap()
            .with_device_url("https://auth.example.com/oauth/device")
            .unwrap();
        let first = block_on(sign_in.start_device()).unwrap();
        let second = block_on(sign_in.start_device()).unwrap();
        // 16 random bytes in base64url.
        assert!(first.id.len() >= 22, "{}", first.id.len());
        assert_ne!(first.id, second.id);
    }

    #[test]
    fn a_code_answer_never_closes_a_device_sign_in() {
        let grant = Grant::RefreshToken {
            store: Arc::new(MemoryRefreshTokenStore::new()),
            name: "refresh".into(),
        };
        let client =
            TokenClient::new("https://auth.example.com/oauth/token", "agent", grant).unwrap();
        let tokens = TokenSource::new(
            Arc::new(NoSecrets),
            Arc::new(Device),
            Arc::new(MemoryRuleStore::new()) as Arc<dyn RuleStore>,
            Arc::new(Fixed),
        )
        .with_client("api", client);
        let sign_in = SignIn::new(Arc::new(tokens), "api")
            .unwrap()
            .with_device_url("https://auth.example.com/oauth/device")
            .unwrap()
            .with_authorization(
                "https://auth.example.com/oauth/authorize",
                "https://app.example.com/back",
            )
            .unwrap();
        let started = block_on(sign_in.start_device()).unwrap();
        let id = started.id.clone();
        let error = block_on(sign_in.complete(
            &id,
            &format!("https://app.example.com/back?code=a&state={id}"),
        ))
        .unwrap_err();
        assert!(
            error.to_string().contains("matches no open sign-in"),
            "{error}"
        );
        assert!(sign_in.open().devices.contains_key(&id));
        assert_eq!(sign_in.open_count(), 1);
    }
}
