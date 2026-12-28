//! How a person signs in, so that the first refresh token exists (ledger #5371).
//!
//! A [`SignIn`] belongs to one client of a [`TokenSource`], registered with
//! [`Grant::RefreshToken`]. It starts a sign-in, keeps it open until the person answers or
//! its time ends, and on success puts the refresh token in the client's
//! [`RefreshTokenStore`] and starts the client again ([`TokenSource::resume`] and
//! [`TokenSource::forget`]). The protocol is the `oauth2` crate's; this module carries its
//! requests over the host's transport and keeps what is open.
//!
//! Neither the host's caller nor an error sees a token, an authorization code, a PKCE
//! verifier or a device code: they live inside this module and are dropped when the sign-in
//! ends. The user code of the device grant is for a person to read, so the host gets it
//! from [`DeviceSignIn::user_code`]; its `Debug` does not print it.
//!
//! A sign-in a person abandons is forgotten when its time ends, and at most
//! [`SignIn::with_max_open`] sign-ins are open at once (16 by default).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::TimeZone;
use ikigai_core::{Error, Result, Time};
use oauth2::basic::{BasicClient, BasicErrorResponseType, BasicTokenResponse};
use oauth2::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, CsrfToken, DeviceAuthorizationUrl,
    DeviceCodeErrorResponseType, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl,
    RequestTokenError, Scope, StandardDeviceAuthorizationResponse, TokenResponse, TokenUrl,
};
use url::Url;

use super::{Env, Grant, Managed, TokenClient, TokenSource, Wire};
use crate::egress::Secret;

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

/// What a sign-in holds while it is open.
enum Open {
    Device {
        response: StandardDeviceAuthorizationResponse,
        until: Time,
    },
    /// An authorization code sign-in, keyed by its `state`. The verifier is the library's.
    Code {
        verifier: PkceCodeVerifier,
        until: Time,
    },
}

impl Open {
    fn until(&self) -> Time {
        match self {
            Open::Device { until, .. } | Open::Code { until, .. } => *until,
        }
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
    open: Mutex<BTreeMap<String, Open>>,
    next: AtomicU64,
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn")
            .field("name", &self.name)
            .field("open", &self.open().len())
            .finish_non_exhaustive()
    }
}

/// A device sign-in that has started: what a person must see, and the handle the host
/// waits on with [`SignIn::wait`].
pub struct DeviceSignIn {
    id: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    user_code: String,
    expires_in: Duration,
}

impl fmt::Debug for DeviceSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSignIn")
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl DeviceSignIn {
    /// The address the person opens on another device.
    pub fn verification_uri(&self) -> &str {
        &self.verification_uri
    }
    /// The address with the code already in it, when the server sends one (for a QR code).
    pub fn verification_uri_complete(&self) -> Option<&str> {
        self.verification_uri_complete.as_deref()
    }
    /// The code the person types there.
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
            open: Mutex::new(BTreeMap::new()),
            next: AtomicU64::new(0),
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
    pub fn with_authorization(mut self, authorize_url: &str, redirect: &str) -> Result<Self> {
        self.authorize_url = Some(https_url("authorize_url", authorize_url)?);
        let invalid = |detail: &str| Error::InvalidArgument {
            name: "redirect".into(),
            detail: detail.into(),
        };
        let url =
            Url::parse(redirect).map_err(|_| invalid("the address is not an absolute URL"))?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err(invalid(
                "the redirect address must be https, or http on a loopback address",
            ));
        }
        if url.query().is_some() || url.fragment().is_some() || url.host_str().is_none() {
            return Err(invalid(
                "the redirect address must have a host and no query or fragment",
            ));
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
    /// ends or its time runs out. 16 by default.
    pub fn with_max_open(mut self, max_open: usize) -> Self {
        self.max_open = max_open;
        self
    }

    /// How many sign-ins are open now, after forgetting those whose time ended.
    pub fn open_count(&self) -> usize {
        let now = self.env().now();
        let mut open = self.open();
        open.retain(|_, entry| entry.until() > now);
        open.len()
    }

    fn open(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Open>> {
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

    /// Forget sign-ins whose time ended, then refuse when the limit is reached.
    fn room(&self) -> Result<()> {
        let now = self.env().now();
        let mut open = self.open();
        open.retain(|_, entry| entry.until() > now);
        if open.len() >= self.max_open {
            return Err(Error::Unavailable(format!(
                "{} sign-ins for urn:secret:{} are already open, the most allowed; finish one or \
                 wait for one to expire, then start again",
                open.len(),
                self.name
            )));
        }
        Ok(())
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

    /// Start an authorization code sign-in: answer the address the host opens (or
    /// redirects the person's browser to). The library generates the `state` and the PKCE
    /// verifier and sends the S256 challenge; the verifier never leaves this module.
    pub fn authorize(&self) -> Result<String> {
        self.begin(PkceCodeChallenge::new_random_sha256())
    }

    /// [`SignIn::authorize`] with a verifier from elsewhere. It is checked by
    /// [`crate::pkce::validate_verifier`] first, since the library checks only its length
    /// (and panics on a wrong one); prefer [`SignIn::authorize`], whose verifier is the
    /// library's own.
    pub fn authorize_with_verifier(&self, verifier: &str) -> Result<String> {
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
    ) -> Result<String> {
        let (oauth, _) = self.code_client()?;
        self.room()?;
        let (url, state) = oauth
            .authorize_url(CsrfToken::new_random)
            .add_scopes(self.client().scopes.iter().cloned().map(Scope::new))
            .set_pkce_challenge(challenge)
            .url();
        let until = after(self.env().now(), self.code_lifetime);
        self.open()
            .insert(state.secret().clone(), Open::Code { verifier, until });
        Ok(url.to_string())
    }

    /// Finish an authorization code sign-in with the full address the person's browser
    /// came back to. Checked before anything is sent: the exact redirect address, a
    /// `state` that matches an open sign-in (which is then closed, so a code is used once),
    /// and `iss` (RFC 9207). Then the library exchanges the code with the verifier, the
    /// refresh token goes into the store and the client starts again.
    pub async fn complete(&self, came_back_to: &str) -> Result<()> {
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
        let state = one("state")?.ok_or_else(|| refused("it has no state"))?;
        // Closed now, whatever follows: a state, and so a code, is used once.
        let entry = self.open().remove(state);
        let Some(Open::Code { verifier, until }) = entry else {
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
        let client = self.client();
        let endpoint = client.endpoint();
        let mut oauth = oauth;
        if let Some(secret) = self.env().client_secret(&name, client)? {
            oauth = oauth.set_client_secret(secret);
        }
        let http = Wire {
            transport: self.env().transport.clone(),
            token_url: client.token_url.clone(),
            sent: self.env().now(),
        };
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
                             urn:secret:{name}: it expired, was used, or does not match; sign in \
                             again"
                        )
                        .into(),
                    )
                }
                RequestTokenError::ServerResponse(_) => Error::Denied(
                    format!(
                        "the authorization server at {endpoint} refused the code exchange for \
                         urn:secret:{name}"
                    )
                    .into(),
                ),
                RequestTokenError::Request(wire) => wire.into_error(&name, &endpoint),
                _ => Error::Endpoint(format!(
                    "the token endpoint {endpoint} answered something that is not a token \
                     response, so the sign-in for urn:secret:{name} did not finish"
                )),
            })?;
        self.finish(response).await
    }

    // -----------------------------------------------------------------------------
    // The device grant (RFC 8628)
    // -----------------------------------------------------------------------------

    /// Start a device sign-in: ask the device authorization endpoint for a code, and answer
    /// what a person must see. The host shows it, then calls [`SignIn::wait`].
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
        self.room()?;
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
        let response: StandardDeviceAuthorizationResponse = oauth
            .exchange_device_code()
            .add_scopes(client.scopes.iter().cloned().map(Scope::new))
            .request_async(&http)
            .await
            .map_err(|error| match error {
                RequestTokenError::Request(wire) => wire.into_error(&name, &endpoint),
                RequestTokenError::ServerResponse(_) => Error::Denied(
                    format!(
                        "the device authorization endpoint {endpoint} refused to start a sign-in \
                         for urn:secret:{name}"
                    )
                    .into(),
                ),
                _ => Error::Endpoint(format!(
                    "the device authorization endpoint {endpoint} answered something that is not \
                     a device authorization response, so no sign-in started for \
                     urn:secret:{name}"
                )),
            })?;
        let expires_in = response.expires_in();
        let start = DeviceSignIn {
            id: format!("device-{}", self.next.fetch_add(1, Ordering::Relaxed)),
            verification_uri: response.verification_uri().to_string(),
            verification_uri_complete: response
                .verification_uri_complete()
                .map(|uri| uri.secret().to_string()),
            user_code: response.user_code().secret().to_string(),
            expires_in,
        };
        self.room()?;
        self.open().insert(
            start.id.clone(),
            Open::Device {
                response,
                until: after(sent, expires_in),
            },
        );
        Ok(start)
    }

    /// Wait for the person to finish the device sign-in `started`, polling the token
    /// endpoint. The library honors the server's `interval` and adds five seconds at each
    /// `slow_down`; `sleep` is the host's way to wait that long (this crate has no
    /// runtime), and the host's clock ends the wait when the code's life ends.
    ///
    /// The sign-in is taken out of the open ones when the wait starts: a host that drops
    /// this future leaves nothing behind, and the client is not touched. On success the
    /// refresh token is in the store and the client has started again.
    pub async fn wait<S, F>(&self, started: &DeviceSignIn, sleep: S) -> Result<()>
    where
        S: Fn(Duration) -> F,
        F: Future<Output = ()>,
    {
        let name = self.name.clone();
        let entry = self.open().remove(&started.id);
        let Some(Open::Device { response, until }) = entry else {
            return Err(Error::Conflict(format!(
                "this device sign-in for urn:secret:{name} is not open: it ended, expired, or is \
                 already being waited on; start again"
            )));
        };
        let now = self.env().now();
        if until <= now {
            return Err(expired(&name));
        }
        let left = Duration::from_millis(until.0 - now.0);
        let client = self.client();
        let oauth = BasicClient::new(ClientId::new(client.client_id.clone()))
            .set_auth_type(AuthType::RequestBody)
            .set_token_uri(TokenUrl::from_url(client.token_url.clone()));
        let http = Wire {
            transport: self.env().transport.clone(),
            token_url: client.token_url.clone(),
            sent: now,
        };
        let clock = self.env().clock.clone();
        let endpoint = client.endpoint();
        let answer: std::result::Result<BasicTokenResponse, _> = oauth
            .exchange_device_access_token(&response)
            .set_time_fn(move || {
                let millis = i64::try_from(clock.now().0).unwrap_or(i64::MAX);
                chrono::Utc
                    .timestamp_millis_opt(millis)
                    .single()
                    .unwrap_or_default()
            })
            .request_async(&http, sleep, Some(left))
            .await;
        let response = answer.map_err(|error| match error {
            RequestTokenError::ServerResponse(answer) => match answer.error() {
                DeviceCodeErrorResponseType::AccessDenied => declined(&name),
                DeviceCodeErrorResponseType::ExpiredToken => expired(&name),
                _ => Error::Denied(
                    format!(
                        "the authorization server at {endpoint} refused the device sign-in for \
                         urn:secret:{name}"
                    )
                    .into(),
                ),
            },
            RequestTokenError::Request(wire) => wire.into_error(&name, &endpoint),
            _ => Error::Endpoint(format!(
                "the token endpoint {endpoint} answered something that is not a token response, \
                 so the device sign-in for urn:secret:{name} did not finish"
            )),
        })?;
        self.finish(response).await
    }

    /// Both grants end here: the refresh token goes into the store, and the client starts
    /// again. The access token in the answer is dropped; the client asks for its own.
    async fn finish(&self, response: BasicTokenResponse) -> Result<()> {
        let name = &self.name;
        let Some(refresh) = response.refresh_token() else {
            return Err(Error::Conflict(format!(
                "the authorization server signed the person in for urn:secret:{name} but issued \
                 no refresh token, so the client cannot keep the sign-in; ask for the scope the \
                 server issues refresh tokens for (often offline_access)"
            )));
        };
        let Grant::RefreshToken {
            store,
            name: stored,
        } = &self.client().grant
        else {
            unreachable!("SignIn::new accepts only the refresh token grant");
        };
        store
            .store(stored, Secret::new(refresh.secret().as_bytes().to_vec()))
            .map_err(|_| {
                Error::Unavailable(format!(
                    "the person signed in for urn:secret:{name}, but the refresh token store \
                     could not keep the refresh token; sign in again"
                ))
            })?;
        self.tokens.resume(name).await;
        self.tokens.forget(name).await;
        Ok(())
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
