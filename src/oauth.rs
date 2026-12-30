//! An OAuth 2 client whose access tokens only the egress door places (ledger #4245).
//!
//! Behind the `oauth` feature, off by default. The protocol is the `oauth2` crate's
//! (5.0, default features off): it builds every token request and reads every answer.
//! This module decides when to ask, sends what the library built through the host's
//! [`HttpTransport`], and keeps the answer.
//!
//! ## How a token reaches a request
//!
//! An access token is a secret with an expiry. A host names it, say
//! `urn:secret:billing-api`, and registers a [`TokenClient`] for that name in a
//! [`TokenSource`]. The token source is the [`SecretSource`] the host hands to
//! [`door_space`](crate::egress::door_space): every other name passes through to the
//! host's own secret source, and a registered name is answered with a token the source
//! obtained from the token endpoint and keeps until shortly before it expires. A caller
//! sends `authorization=urn:secret:billing-api` to the door with a grant to use it
//! (`urn:cap:secret:use:billing-api`), as for any other secret. The door checks the
//! grant, the egress rule and the net ACL before it asks the token source, so a caller
//! without the grant never causes a token request. The caller never sees the token.
//!
//! ## The token request
//!
//! The request to the token endpoint is the client's own. It goes over the host's
//! transport, to the exact `https` URL the host configured, follows no redirect, and its
//! body and answer never reach a log line, an error or the caller: an error names the
//! token endpoint's host and path, the reference and what happened, in words.
//!
//! A client secret is read from the host's secret source by its name and placed in the
//! `Authorization: Basic` header by the library (RFC 6749 section 2.3.1). It is sent only
//! where exactly one egress rule lets it go: a rule naming the client secret, placing it
//! as the Basic password of this client's id, allowing `POST` to the token endpoint's
//! host, port and path. That is the check the door makes before it places a secret.
//!
//! The rule's `user` holds the client id **in form encoding**, as the library sends it
//! (RFC 6749 section 2.3.1): `a b` is `a+b`, `a@b` is `a%40b`. A refusal names that form
//! when it differs from the client id.
//!
//! **Never grant a caller the use of a client secret** (`urn:cap:secret:use:<client
//! secret>`): through the door they could ask the token endpoint themselves and read the
//! access token in its answer. The client secret's rule is for this module alone.
//!
//! ## Grants
//!
//! - [`Grant::ClientCredentials`] (RFC 6749 section 4.4).
//! - [`Grant::RefreshToken`] (RFC 6749 section 6), with rotation: the refresh token lives
//!   in a [`RefreshTokenStore`] the host provides, and a new one the server answers
//!   replaces the old one in one step ([`RefreshTokenStore::replace`]). A refresh token
//!   the server no longer accepts (`invalid_grant`: RFC 6749 gives that answer for one
//!   that expired, was revoked or was used twice), or one another user of the store
//!   replaced while this client was using it, stops the client: every use answers a
//!   sentence saying a person must sign in again, until the host calls
//!   [`TokenSource::resume`].
//!
//! A lost answer can still stop the client: when the connection breaks after the server
//! rotated the refresh token but before its answer arrived, the new refresh token is
//! never seen, the old one is spent, and the next refresh is refused. A person then signs
//! in again. (A caller who hangs up does not cause this: see Renewal.)
//!
//! A person signs in, so that the first refresh token exists, through [`SignIn`]: the
//! device grant (RFC 8628) for a terminal, and the authorization code grant with PKCE
//! (S256 only) for a web host. Both end with the refresh token in the client's
//! [`RefreshTokenStore`] and the client started again. There is no implicit and no
//! password grant (RFC 9700 sections 2.1.2 and 2.4), and none will be added.
//!
//! ## Where a refresh token is kept
//!
//! The host chooses. [`MemoryRefreshTokenStore`] keeps it in memory, for tests and for
//! a host that signs in again after every restart: a rotated refresh token is lost at a
//! restart, and the one the host loads again has already been used, so the server
//! refuses it and the client stops. A host that must survive a restart provides a
//! durable store whose `replace` is atomic (a compare-and-swap in one transaction).
//!
//! **Only one process may refresh a given refresh token.** Two processes that share one
//! can both send it at the same moment; the server sees the second use as a reuse,
//! refuses it, and may revoke both. `replace` detects that the other process won, but
//! only after both requests were sent.
//!
//! ## Renewal
//!
//! A token is renewed [`TokenClient::renew_before`] ahead of its `expires_in` (one minute
//! by default, at most half the token's lifetime). A token answered without `expires_in`
//! is kept for [`TokenClient::assumed_lifetime`] (five minutes by default). One request is
//! made however many callers ask at once.
//!
//! A token request, once started, belongs to the client and not to the caller who started
//! it: it is kept in the client's state, every caller awaits the same one, and a caller
//! who hangs up (a timeout, a closed connection) leaves it for the next caller to carry
//! on. So a refresh token the server rotated is stored even when the caller who asked is
//! gone. Nothing is spawned; the crate has no runtime.
//!
//! Such a request can be collected hours after it was sent, so a token's lifetime and a
//! `Retry-After` count from when it was **sent**. A token already due for renewal when it is
//! collected is not handed out: that use asks again, once.
//!
//! [`TokenSource::forget`] and [`TokenSource::resume`] mark a running request as
//! superseded. It runs to its end, so a refresh token it rotates is stored only while the
//! store still holds the old one; its token is neither held nor handed out, and its failure
//! (`invalid_grant`, or a `replace` that answers `false`) does not stop the client. Every
//! caller waiting for it, and every caller who arrives before it ends, waits for it to end
//! and then asks again; two requests never run at once for one client. A `Retry-After` it
//! brings is still kept.
//!
//! A token endpoint that answers 429 or a 5xx is busy or failing, whatever its body says:
//! the use answers `Unavailable` saying so, with the status. When the answer has a
//! `Retry-After`, no use asks again before then (at most five minutes): each answers the
//! same sentence and sends nothing.
//!
//! When the API answers 401 because a token was revoked, or after another person signed
//! in, the host calls [`TokenSource::forget`]: the held token is dropped and the next use
//! asks again. The door never calls it by itself. After a new sign-in the host puts the new
//! refresh token in the store and calls [`TokenSource::resume`] and `forget`.
//!
//! ## What this client refuses
//!
//! - A token type other than `Bearer`. A server that issues `DPoP` tokens, or that
//!   answers `invalid_dpop_proof` or `use_dpop_nonce`, is refused with a sentence that
//!   says it requires DPoP (RFC 9449), which this client does not do.
//! - An egress rule that places a token from this client in a query parameter: RFC 9700
//!   section 2.5 and RFC 6750 section 5.3 keep access tokens out of URLs. The door would
//!   place it there, so the token source refuses to hand it over.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::future::{FutureExt, Shared};
use ikigai_core::{Clock, Error, Result, Time};
use oauth2::basic::{BasicClient, BasicErrorResponseType, BasicTokenType};
use oauth2::{
    AsyncHttpClient, AuthType, ClientId, ClientSecret, RefreshToken, RequestTokenError, Scope,
    StandardErrorResponse, TokenResponse, TokenUrl,
};
use url::Url;

use crate::egress::{
    covers, Placement, Position, RuleStore, Secret, SecretSource, Unobtained, Use,
};
use crate::{HttpTransport, Method};

mod signin;
pub use signin::{
    Authorization, DeviceSignIn, SignIn, MAX_DEVICE_INTERVAL, MAX_DEVICE_LIFETIME,
    MAX_USER_CODE_CHARS, REQUEST_PARAMETERS,
};

/// The largest token endpoint answer read, in bytes. A token response is a few hundred.
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

const DEFAULT_RENEW_BEFORE: Duration = Duration::from_secs(60);
const DEFAULT_ASSUMED_LIFETIME: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------

/// How a [`TokenClient`] obtains its access token.
#[non_exhaustive]
pub enum Grant {
    /// The client credentials grant (RFC 6749 section 4.4): the client authenticates with
    /// its own secret and receives a token for itself. It needs
    /// [`TokenClient::with_client_secret`].
    ClientCredentials,
    /// The refresh token grant (RFC 6749 section 6): the refresh token named `name` in
    /// `store` is exchanged for an access token, and a new refresh token the server
    /// answers replaces it. A client secret is optional (a public client has none).
    RefreshToken {
        /// Where the refresh token is kept.
        store: Arc<dyn RefreshTokenStore>,
        /// Its name in the store.
        name: String,
    },
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Grant::ClientCredentials => f.write_str("ClientCredentials"),
            Grant::RefreshToken { name, .. } => f
                .debug_struct("RefreshToken")
                .field("name", name)
                .finish_non_exhaustive(),
        }
    }
}

/// Where a refresh token is kept: the host's seam. One [`TokenSource`] runs at most one
/// token request per client at a time, so it never calls these concurrently for a name.
///
/// **Only one process may refresh a given refresh token.** Two sources (two processes)
/// sharing a durable store may call these concurrently, and both may send the same
/// refresh token at the same moment before either `replace` runs; a server with reuse
/// detection then refuses the second and may revoke the token family. `replace` catches
/// that the other one won, but only after both were sent. Give each process its own
/// refresh token (its own sign-in), or let one process alone refresh it.
pub trait RefreshTokenStore: Send + Sync {
    /// The refresh token named `name`, or `None` when there is none.
    fn read(&self, name: &str) -> Result<Option<Secret>>;

    /// Replace the refresh token named `name` with `new`, if and only if it is still
    /// `old`, in one step: answer `true` when it was replaced, `false` when the stored
    /// token is no longer `old` (another user of the store refreshed with it first).
    fn replace(&self, name: &str, old: &Secret, new: Secret) -> Result<bool>;

    /// Put `new` under `name`, whatever is there: what a [`SignIn`] does when a person
    /// signed in. A durable store keeps it before it answers `Ok`; on an error the client
    /// is not changed (a stopped client stays stopped, a running one keeps the earlier
    /// person's token), and the [`SignIn`] says to repair the store and sign in again.
    fn store(&self, name: &str, new: Secret) -> Result<()>;
}

/// A [`RefreshTokenStore`] in memory, for tests and for a host that signs in again after
/// every restart. Everything in it is lost when the process ends.
#[derive(Default)]
pub struct MemoryRefreshTokenStore(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);

impl fmt::Debug for MemoryRefreshTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryRefreshTokenStore(<redacted>)")
    }
}

impl MemoryRefreshTokenStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Put a refresh token under `name`, replacing any: what a host does after a person
    /// signs in.
    pub fn insert(&self, name: &str, token: Secret) {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.insert(name.to_string(), token.bytes().to_vec());
    }
}

impl RefreshTokenStore for MemoryRefreshTokenStore {
    fn store(&self, name: &str, new: Secret) -> Result<()> {
        self.insert(name, new);
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Option<Secret>> {
        let map = self
            .0
            .lock()
            .map_err(|_| Error::Unavailable("the refresh token store is unusable".into()))?;
        Ok(map.get(name).map(|bytes| Secret::new(bytes.clone())))
    }

    fn replace(&self, name: &str, old: &Secret, new: Secret) -> Result<bool> {
        let mut map = self
            .0
            .lock()
            .map_err(|_| Error::Unavailable("the refresh token store is unusable".into()))?;
        match map.get_mut(name) {
            Some(current) if current.as_slice() == old.bytes() => {
                *current = new.bytes().to_vec();
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// One OAuth 2 client: its token endpoint, its id, the name of its secret, its grant and
/// the scopes it asks for. It holds names, never values.
#[derive(Debug)]
pub struct TokenClient {
    token_url: Url,
    client_id: String,
    client_secret: Option<String>,
    grant: Grant,
    scopes: Vec<String>,
    renew_before: Duration,
    assumed_lifetime: Duration,
}

impl TokenClient {
    /// A client of the token endpoint `token_url` with the id `client_id`, using `grant`.
    ///
    /// `token_url` must be an absolute `https` URL with a host, and without a user name,
    /// a password or a fragment (RFC 6749 section 3.2): otherwise `InvalidArgument`.
    pub fn new(token_url: &str, client_id: &str, grant: Grant) -> Result<Self> {
        let invalid = |detail: &str| Error::InvalidArgument {
            name: "token_url".into(),
            detail: detail.into(),
        };
        let url = Url::parse(token_url)
            .map_err(|_| invalid("the token endpoint is not an absolute URL"))?;
        if url.scheme() != "https" {
            return Err(invalid("the token endpoint must be an https URL"));
        }
        if url.host_str().is_none_or(str::is_empty) {
            return Err(invalid("the token endpoint URL has no host"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid(
                "the token endpoint URL has a user name or password; a client authenticates \
                 with its client secret instead",
            ));
        }
        if url.fragment().is_some() {
            return Err(invalid(
                "the token endpoint URL has a fragment, which RFC 6749 section 3.2 forbids",
            ));
        }
        if client_id.is_empty() || client_id.chars().any(char::is_control) {
            return Err(Error::InvalidArgument {
                name: "client_id".into(),
                detail: "the client id is empty or holds a control character".into(),
            });
        }
        Ok(TokenClient {
            token_url: url,
            client_id: client_id.to_string(),
            client_secret: None,
            grant,
            scopes: Vec::new(),
            renew_before: DEFAULT_RENEW_BEFORE,
            assumed_lifetime: DEFAULT_ASSUMED_LIFETIME,
        })
    }

    /// The client authenticates with the secret named `name` (without `urn:secret:`) in
    /// the host's secret source, sent as the Basic password of the client id.
    pub fn with_client_secret(mut self, name: &str) -> Self {
        self.client_secret = Some(name.trim_start_matches("urn:secret:").to_string());
        self
    }

    /// The scopes to ask for, sent space-separated.
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Renew this long before a token expires. One minute by default; a token whose
    /// lifetime is shorter than twice this is renewed at half its lifetime.
    pub fn with_renew_before(mut self, renew_before: Duration) -> Self {
        self.renew_before = renew_before;
        self
    }

    /// Keep a token answered without `expires_in` this long. Five minutes by default.
    pub fn with_assumed_lifetime(mut self, lifetime: Duration) -> Self {
        self.assumed_lifetime = lifetime;
        self
    }

    /// How long before expiry a token is renewed.
    pub fn renew_before(&self) -> Duration {
        self.renew_before
    }

    /// How long a token without `expires_in` is kept.
    pub fn assumed_lifetime(&self) -> Duration {
        self.assumed_lifetime
    }

    /// The token endpoint, as `host/path` for a sentence (no scheme, query or userinfo).
    fn endpoint(&self) -> String {
        format!(
            "{}{}",
            self.token_url.host_str().unwrap_or(""),
            self.token_url.path()
        )
    }
}

// ---------------------------------------------------------------------------------
// The token source
// ---------------------------------------------------------------------------------

/// The longest a `Retry-After` from the token endpoint holds the client back.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

/// What a token request ends with: the token and when to renew it, or why there is none.
type Outcome = std::result::Result<(Vec<u8>, Time), Failed>;

/// A running token request. It owns everything it needs, so it does not belong to the
/// caller who started it: a caller who hangs up leaves it in the client's state, and the
/// next caller polls it on from where it stopped. No runtime is needed, and none is used.
type Renewal = Shared<Pin<Box<dyn Future<Output = Outcome> + Send>>>;

/// What a client holds between requests.
enum State {
    /// No token yet, or the last one was dropped.
    Empty,
    /// A token, handed out until `renew_at` on the clock.
    Held { token: Vec<u8>, renew_at: Time },
    /// A token request is running. `id` tells this one from a later one. `superseded`
    /// is set by [`TokenSource::forget`] and [`TokenSource::resume`]: the request still
    /// runs to its end (so a refresh token it rotates is stored while the store holds the
    /// old one), but its token is neither held nor handed out, its failure does not stop
    /// the client, and every caller awaiting it asks again. Only its `Retry-After` counts.
    Renewing {
        renewal: Renewal,
        id: u64,
        superseded: Arc<AtomicBool>,
    },
    /// The token endpoint was busy and asked, by `Retry-After`, not to be asked again
    /// before `until`. Every use until then answers `error` and sends nothing.
    Waiting { until: Time, error: Error },
    /// The client stopped: a refresh token is no longer accepted. Every use answers this
    /// error until [`TokenSource::resume`].
    Stopped(Error),
}

/// Why a token request gave no token.
#[derive(Clone)]
enum Failed {
    /// Nothing changed; the next use asks again.
    Retry(Error),
    /// The token endpoint is busy: no use asks again before this time.
    Wait(Error, Time),
    /// The client stops.
    Stop(Error),
}

impl Failed {
    fn into_error(self) -> Error {
        match self {
            Failed::Retry(error) | Failed::Wait(error, _) | Failed::Stop(error) => error,
        }
    }
}

impl From<Error> for Failed {
    fn from(error: Error) -> Self {
        Failed::Retry(error)
    }
}

struct Managed {
    client: Arc<TokenClient>,
    state: std::sync::Mutex<State>,
    renewals: AtomicU64,
}

impl Managed {
    /// The state. It is never held across an `await`, so a poisoned lock only means a
    /// caller panicked between two plain assignments; the state is still whole.
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// What a token request needs, shared by the source and every running request.
struct Env {
    inner: Arc<dyn SecretSource>,
    transport: Arc<dyn HttpTransport>,
    rules: Arc<dyn RuleStore>,
    clock: Arc<dyn Clock>,
}

/// The [`SecretSource`] that obtains OAuth 2 access tokens: mount it as the door's secret
/// source. Names registered with [`TokenSource::with_client`] are tokens it obtains; every
/// other name is read from the host's own source, unchanged.
///
/// It needs the host's transport (the same one the door sends through), the egress rule
/// store (to check where a client secret may go and that no rule places a token in a
/// URL), and a clock. A test moves the clock; a native host passes
/// `ikigai_core::SystemClock`, a browser host a `Date.now()` clock.
pub struct TokenSource {
    env: Arc<Env>,
    clients: BTreeMap<String, Managed>,
}

impl fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSource")
            .field("clients", &self.clients.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl TokenSource {
    /// A token source over the host's own secret source `inner`, its transport, its
    /// egress rules and its clock, with no client registered yet.
    pub fn new(
        inner: Arc<dyn SecretSource>,
        transport: Arc<dyn HttpTransport>,
        rules: Arc<dyn RuleStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        TokenSource {
            env: Arc::new(Env {
                inner,
                transport,
                rules,
                clock,
            }),
            clients: BTreeMap::new(),
        }
    }

    /// Answer `urn:secret:<name>` with an access token from `client`. A second client
    /// for the same name replaces the first.
    pub fn with_client(mut self, name: &str, client: TokenClient) -> Self {
        let name = name.trim_start_matches("urn:secret:").to_string();
        self.clients.insert(
            name,
            Managed {
                client: Arc::new(client),
                state: std::sync::Mutex::new(State::Empty),
                renewals: AtomicU64::new(0),
            },
        );
        self
    }

    /// The token for `name`, obtained or renewed when it has to be.
    ///
    /// A token request, once started, is the client's and not this caller's: it sits in
    /// the client's state, every caller awaits the same one, and a caller who hangs up
    /// (a timeout, a closed connection) leaves it to the next. So a refresh token the
    /// server rotated is stored whoever reads the answer, and one request is made however
    /// many callers ask.
    ///
    /// Such a request can be collected long after it was sent. Its token's time counts
    /// from the sending, so one already due for renewal when it is collected is not handed
    /// out: this use asks again, once. A request marked superseded (by `forget` or
    /// `resume`) is awaited to its end, then this use asks again; two requests never run
    /// at once for one client.
    async fn token(&self, name: &str, managed: &Managed) -> Result<Secret> {
        self.env.refuse_query_placement(name)?;
        let mut asked_again = false;
        loop {
            let (renewal, id, mark) = {
                let mut state = managed.state();
                let now = self.env.now();
                match &*state {
                    State::Held { token, renew_at } if now < *renew_at => {
                        return Ok(Secret::new(token.clone()));
                    }
                    State::Waiting { until, error } if now < *until => return Err(error.clone()),
                    State::Stopped(error) => return Err(error.clone()),
                    State::Renewing {
                        renewal,
                        id,
                        superseded,
                    } => (renewal.clone(), *id, superseded.clone()),
                    _ => {
                        let env = self.env.clone();
                        let client = managed.client.clone();
                        let owned = name.to_string();
                        let request: Pin<Box<dyn Future<Output = Outcome> + Send>> =
                            Box::pin(async move { env.request(&owned, &client).await });
                        let renewal = request.shared();
                        let id = managed.renewals.fetch_add(1, Ordering::Relaxed);
                        let mark = Arc::new(AtomicBool::new(false));
                        *state = State::Renewing {
                            renewal: renewal.clone(),
                            id,
                            superseded: mark.clone(),
                        };
                        (renewal, id, mark)
                    }
                }
            };
            let outcome = renewal.await;
            let (superseded, stale) = {
                // The first caller to see the outcome records it; the rest find it
                // recorded. The mark is read under the lock, where `forget` and `resume`
                // set it, so a mark made up to this moment counts for every caller.
                let mut state = managed.state();
                let now = self.env.now();
                let stale = matches!(&outcome, Ok((_, renew_at)) if *renew_at <= now);
                let superseded = mark.load(Ordering::SeqCst);
                if let State::Renewing { id: current, .. } = &*state {
                    if *current == id {
                        *state = match &outcome {
                            Err(Failed::Wait(error, until)) => State::Waiting {
                                until: *until,
                                error: error.clone(),
                            },
                            _ if superseded || stale => State::Empty,
                            Ok((token, renew_at)) => State::Held {
                                token: token.clone(),
                                renew_at: *renew_at,
                            },
                            Err(Failed::Retry(_)) => State::Empty,
                            Err(Failed::Stop(error)) => State::Stopped(error.clone()),
                        };
                    }
                }
                (superseded, stale)
            };
            if superseded || (stale && !asked_again) {
                asked_again |= stale && !superseded;
                continue;
            }
            return outcome
                .map(|(token, _)| Secret::new(token))
                .map_err(Failed::into_error);
        }
    }

    /// Start a stopped client again, after a person signed in and the host put a new
    /// refresh token in the store. Answers `false` when no client has this name.
    ///
    /// A token request running at that moment (one a caller who hung up left behind,
    /// perhaps hours ago) is marked superseded: it runs to its end, so a refresh token it
    /// rotates is stored only while the store still holds the old one, but its token is not
    /// used and its failure (`invalid_grant`, or a `replace` that answers `false` because
    /// the store now holds the new sign-in's token) does not stop the client. The next use
    /// waits for it to end and then asks again with the new refresh token. A held token is
    /// not dropped ([`TokenSource::forget`] does that); a host that signed in a different
    /// person calls both.
    pub async fn resume(&self, name: &str) -> bool {
        let name = name.trim_start_matches("urn:secret:");
        let Some(managed) = self.clients.get(name) else {
            return false;
        };
        let mut state = managed.state();
        match &*state {
            State::Stopped(_) => *state = State::Empty,
            State::Renewing { superseded, .. } => superseded.store(true, Ordering::SeqCst),
            State::Empty | State::Held { .. } | State::Waiting { .. } => {}
        }
        true
    }

    /// Drop the access token held for `name`, so the next use asks the token endpoint
    /// again. Answers `false` when no client has this name.
    ///
    /// A host calls it when the API answered 401 because the token was revoked, and after
    /// a different person signed in (with [`RefreshTokenStore`] holding their refresh
    /// token): until then the held token stays in use until it expires. The door never
    /// calls it by itself on a 401, since a caller could then cause token requests at will.
    ///
    /// It never touches the refresh token, does not start a stopped client
    /// ([`TokenSource::resume`] does), and does not end a `Retry-After` wait.
    ///
    /// A token request running at that moment is marked superseded: it runs to its end,
    /// so a refresh token it rotates is stored only while the store still holds the old
    /// one, but its token is neither held nor handed out, and its failure does not stop the
    /// client. Every caller waiting for it, and every caller arriving before it ends, waits
    /// for it to end and then asks again; two requests never run at once for one client.
    /// A `Retry-After` it brings is still kept.
    pub async fn forget(&self, name: &str) -> bool {
        let name = name.trim_start_matches("urn:secret:");
        let Some(managed) = self.clients.get(name) else {
            return false;
        };
        let mut state = managed.state();
        match &*state {
            State::Held { .. } => *state = State::Empty,
            State::Renewing { superseded, .. } => superseded.store(true, Ordering::SeqCst),
            State::Empty | State::Waiting { .. } | State::Stopped(_) => {}
        }
        true
    }
}

impl Env {
    fn now(&self) -> Time {
        self.clock.now()
    }

    /// RFC 9700 section 2.5: no access token in a URL. A rule that would put it in one
    /// is refused here, before any token is obtained.
    fn refuse_query_placement(&self, name: &str) -> Result<()> {
        let rules = self.rules.all().map_err(|_| {
            Error::Endpoint(format!(
                "the egress rules could not be read for urn:secret:{name}, so no access token \
                 was obtained"
            ))
        })?;
        if let Some(stored) = rules
            .iter()
            .find(|s| s.rule.secret() == name && matches!(s.rule.placement(), Placement::Query(_)))
        {
            return Err(Error::Denied(
                format!(
                    "the egress rule {} places urn:secret:{name}, an OAuth access token, in a \
                     query parameter, and RFC 9700 keeps access tokens out of URLs; rewrite the \
                     rule to place it as a bearer token",
                    stored.rule.id()
                )
                .into(),
            ));
        }
        Ok(())
    }

    /// The client secret, after exactly one egress rule lets it go to the token endpoint.
    fn client_secret(&self, name: &str, client: &TokenClient) -> Result<Option<ClientSecret>> {
        let Some(secret_name) = client.client_secret.as_deref() else {
            return Ok(None);
        };
        let reference = format!("urn:secret:{secret_name}");
        let to = format!("POST {}", client.endpoint());
        let url = &client.token_url;
        let host = url.host_str().unwrap_or("");
        let port = url.port_or_known_default().unwrap_or(443);
        let user: String =
            url::form_urlencoded::byte_serialize(client.client_id.as_bytes()).collect();
        let request = Use::new(
            secret_name,
            Position::Authorization,
            Method::Post,
            host,
            port,
            url.path(),
            Some(self.now()),
        );
        let rules = self.rules.all().map_err(|_| {
            Error::Endpoint(format!(
                "the egress rules could not be read for {reference}, so no access token was \
                 obtained for urn:secret:{name}"
            ))
        })?;
        let covering: Vec<&str> = rules
            .iter()
            .filter(|s| covers(&s.rule, &request).is_ok())
            .filter(|s| matches!(s.rule.placement(), Placement::Basic { user: u } if *u == user))
            .map(|s| s.rule.id())
            .collect();
        match covering.as_slice() {
            [_] => {}
            [] => {
                // The library sends the client id form-encoded (RFC 6749 section 2.3.1), so
                // that is what a rule's user must hold; say so when it differs.
                let form = if user == client.client_id {
                    String::new()
                } else {
                    format!(" (a rule's user holds the client id in form encoding, here {user})")
                };
                return Err(Error::Denied(
                    format!(
                        "no egress rule lets {reference} be sent as the Basic password of client \
                         {} with {to}{form}, so no access token was obtained for \
                         urn:secret:{name}",
                        client.client_id
                    )
                    .into(),
                ));
            }
            [first, second, ..] => {
                return Err(Error::Conflict(format!(
                    "the egress rules {first} and {second} both let {reference} be sent with \
                     {to}; keep one, so no access token was obtained for urn:secret:{name}"
                )))
            }
        }
        let value = self
            .inner
            .get(secret_name)
            .map_err(|_| {
                Error::Endpoint(format!(
                    "the secret store could not be read for {reference}, so no access token was \
                     obtained for urn:secret:{name}"
                ))
            })?
            .ok_or_else(|| {
                Error::Conflict(format!(
                    "the secret store holds no {reference}, the client secret for \
                     urn:secret:{name}, so no access token was obtained"
                ))
            })?;
        let text = String::from_utf8(value.bytes().to_vec()).map_err(|_| {
            Error::Conflict(format!(
                "the client secret {reference} is not UTF-8 text, so no access token was \
                 obtained for urn:secret:{name}"
            ))
        })?;
        Ok(Some(ClientSecret::new(text)))
    }

    /// One token request, built and read by the library. Answers the token and when to
    /// renew it.
    async fn request(
        &self,
        name: &str,
        client: &TokenClient,
    ) -> std::result::Result<(Vec<u8>, Time), Failed> {
        // Everything before the transport is synchronous, so this is when the request is
        // sent. A token's lifetime and a `Retry-After` count from here, not from when a
        // caller (perhaps hours later) collects the answer.
        let sent = self.now();
        let secret = self.client_secret(name, client)?;
        let token_url = TokenUrl::from_url(client.token_url.clone());
        let mut oauth = BasicClient::new(ClientId::new(client.client_id.clone()))
            .set_auth_type(AuthType::BasicAuth)
            .set_token_uri(token_url);
        if let Some(secret) = secret {
            oauth = oauth.set_client_secret(secret);
        }
        let scopes = client.scopes.iter().cloned().map(Scope::new);
        let http = Wire {
            transport: self.transport.clone(),
            token_url: client.token_url.clone(),
            sent,
        };
        let response =
            match client.grant {
                Grant::ClientCredentials => {
                    if client.client_secret.is_none() {
                        return Err(Error::InvalidArgument {
                            name: "client_secret".into(),
                            detail: format!(
                            "the client credentials grant for urn:secret:{name} needs a client \
                             secret"
                        ),
                        }
                        .into());
                    }
                    oauth
                        .exchange_client_credentials()
                        .add_scopes(scopes)
                        .request_async(&http)
                        .await
                        .map_err(|e| failed(name, client, sent, e))?
                }
                Grant::RefreshToken {
                    ref store,
                    name: ref stored,
                } => {
                    let old = store
                        .read(stored)
                        .map_err(|_| {
                            Error::Endpoint(format!(
                                "the refresh token store could not be read for urn:secret:{name}, \
                             so no access token was obtained"
                            ))
                        })?
                        .ok_or_else(|| {
                            Error::Conflict(format!(
                                "the refresh token store holds no refresh token for \
                             urn:secret:{name}; a person must sign in to grant one"
                            ))
                        })?;
                    let text = String::from_utf8(old.bytes().to_vec()).map_err(|_| {
                        Error::Conflict(format!(
                            "the refresh token for urn:secret:{name} is not UTF-8 text; a person \
                         must sign in again to grant a new one"
                        ))
                    })?;
                    let presented = RefreshToken::new(text);
                    let response = oauth
                        .exchange_refresh_token(&presented)
                        .add_scopes(scopes)
                        .request_async(&http)
                        .await
                        .map_err(|e| match e {
                            RequestTokenError::ServerResponse(ref answer)
                                if *answer.error() == BasicErrorResponseType::InvalidGrant =>
                            {
                                Failed::Stop(not_accepted(name, client))
                            }
                            other => failed(name, client, sent, other),
                        })?;
                    // The old token is spent once the server answered: store the new one
                    // before anything else can refuse this answer.
                    if let Some(next) = response.refresh_token() {
                        let next = Secret::new(next.secret().as_bytes().to_vec());
                        match store.replace(stored, &old, next) {
                            Ok(true) => {}
                            Ok(false) => return Err(Failed::Stop(reused(
                                name,
                                client,
                                "another user of the refresh token store replaced it while this \
                                 client was using it",
                            ))),
                            Err(_) => {
                                return Err(Failed::Stop(Error::Conflict(format!(
                                    "the new refresh token for urn:secret:{name} could not be \
                                 stored, and the old one is spent, so the client has stopped; \
                                 a person must sign in again to grant a new refresh token"
                                ))))
                            }
                        }
                    }
                    response
                }
            };
        match response.token_type() {
            BasicTokenType::Bearer => {}
            BasicTokenType::Extension(kind) if kind == "dpop" => {
                return Err(Failed::Retry(needs_dpop(name, client)))
            }
            _ => {
                return Err(Failed::Retry(Error::Conflict(format!(
                    "the token endpoint {} issued a token of a type other than Bearer for \
                     urn:secret:{name}, which this client does not use",
                    client.endpoint()
                ))))
            }
        }
        let lifetime = response.expires_in().unwrap_or(client.assumed_lifetime);
        let margin = client.renew_before.min(lifetime / 2);
        let keep = lifetime.saturating_sub(margin);
        let renew_at = Time(
            sent.0
                .saturating_add(u64::try_from(keep.as_millis()).unwrap_or(u64::MAX)),
        );
        let token = response.access_token().secret().as_bytes().to_vec();
        Ok((token, renew_at))
    }
}

/// A failed token request: a busy endpoint holds callers back until its `Retry-After`
/// (at most [`MAX_RETRY_AFTER`]), counted from `sent`; anything else is retried on the
/// next use.
fn failed(
    name: &str,
    client: &TokenClient,
    sent: Time,
    error: RequestTokenError<WireError, StandardErrorResponse<BasicErrorResponseType>>,
) -> Failed {
    let wait = match &error {
        RequestTokenError::Request(WireError::Busy { wait, .. }) => *wait,
        _ => None,
    };
    let error = refused(name, client, error);
    match wait {
        Some(wait) if !wait.is_zero() => {
            let wait = wait.min(MAX_RETRY_AFTER);
            let until = Time(
                sent.0
                    .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)),
            );
            Failed::Wait(error, until)
        }
        _ => Failed::Retry(error),
    }
}

#[async_trait]
impl SecretSource for TokenSource {
    /// A registered name is answered with the token it holds while that is fresh, and
    /// `None` otherwise: obtaining one needs the transport, which only
    /// [`SecretSource::obtain`] (the door's call) can wait for. Every other name is the
    /// host's source's.
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        let Some(managed) = self.clients.get(name) else {
            return self.env.inner.get(name);
        };
        let now = self.env.now();
        let state = managed.state();
        Ok(match &*state {
            State::Held { token, renew_at } if now < *renew_at => Some(Secret::new(token.clone())),
            _ => None,
        })
    }

    async fn obtain(&self, name: &str) -> std::result::Result<Option<Secret>, Unobtained> {
        let Some(managed) = self.clients.get(name) else {
            return self.env.inner.obtain(name).await;
        };
        self.token(name, managed)
            .await
            .map(Some)
            .map_err(Unobtained::said)
    }
}

// ---------------------------------------------------------------------------------
// Errors, in words, without any part of the answer
// ---------------------------------------------------------------------------------

/// The server answered `invalid_grant` to a refresh token. RFC 6749 section 5.2 gives that
/// answer for a token that expired or was revoked as well as for one used twice, so the
/// sentence says all three.
fn not_accepted(name: &str, client: &TokenClient) -> Error {
    Error::Conflict(format!(
        "the refresh token for urn:secret:{name} at {} is no longer accepted: it expired, was \
         revoked, or was used twice, so the client has stopped; a person must sign in again to \
         grant a new refresh token, and should revoke this client's tokens at the \
         authorization server if they did not expect this",
        client.endpoint()
    ))
}

/// A refresh token was used twice, or may have been: `why` says how it was found.
fn reused(name: &str, client: &TokenClient, why: &str) -> Error {
    Error::Conflict(format!(
        "the refresh token for urn:secret:{name} at {} may have been used twice ({why}), so it \
         is treated as compromised and the client has stopped; a person must sign in again to \
         grant a new refresh token, and should revoke this client's tokens at the authorization \
         server if they did not expect this",
        client.endpoint()
    ))
}

fn needs_dpop(name: &str, client: &TokenClient) -> Error {
    Error::Denied(
        format!(
            "the authorization server at {} requires DPoP proof of possession (RFC 9449), which \
             this client does not send, so no access token was obtained for urn:secret:{name}",
            client.endpoint()
        )
        .into(),
    )
}

/// A failed token request, as a sentence. The server's `error_description`, `error_uri`
/// and body are never read into it; an `error` code is named only when RFC 6749 defines
/// it.
fn refused(
    name: &str,
    client: &TokenClient,
    error: RequestTokenError<WireError, StandardErrorResponse<BasicErrorResponseType>>,
) -> Error {
    let endpoint = client.endpoint();
    match error {
        RequestTokenError::ServerResponse(answer) => {
            let code = match answer.error() {
                BasicErrorResponseType::Extension(code)
                    if code == "invalid_dpop_proof" || code == "use_dpop_nonce" =>
                {
                    return needs_dpop(name, client)
                }
                BasicErrorResponseType::InvalidClient => {
                    return Error::Denied(
                        format!(
                            "the authorization server at {endpoint} did not accept client {}; \
                             check its client secret and registration, so no access token was \
                             obtained for urn:secret:{name}",
                            client.client_id
                        )
                        .into(),
                    )
                }
                BasicErrorResponseType::Extension(_) => {
                    "an error code RFC 6749 does not define".to_string()
                }
                known => format!("the error {}", known.as_ref()),
            };
            Error::Denied(
                format!(
                    "the authorization server at {endpoint} refused the token request for \
                     urn:secret:{name} with {code}"
                )
                .into(),
            )
        }
        RequestTokenError::Request(wire) => wire.into_error(name, &endpoint),
        RequestTokenError::Parse(..) | RequestTokenError::Other(_) => Error::Endpoint(format!(
            "the token endpoint {endpoint} answered something that is not a token response, so \
             no access token was obtained for urn:secret:{name}"
        )),
    }
}

// ---------------------------------------------------------------------------------
// The wire: the library's request over the host's transport
// ---------------------------------------------------------------------------------

/// Why the transport did not bring back a token answer. Its text is fixed: it holds
/// nothing of the request or the answer.
#[derive(Debug)]
enum WireError {
    /// The library asked for another URL than the configured token endpoint.
    Address,
    /// The request could not be carried (a header that is not text).
    Unsendable,
    /// The transport failed; its text is dropped.
    Unreachable,
    /// The endpoint answered a redirect, which is never followed.
    Redirect(u16),
    /// The answer was larger than [`MAX_TOKEN_RESPONSE_BYTES`] or could not be read.
    Body,
    /// The endpoint answered 429 or a 5xx: it is busy or failing, whatever its body says.
    /// `wait` is its `Retry-After`, when it gave one that reads.
    Busy { status: u16, wait: Option<Duration> },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the token request failed")
    }
}

impl std::error::Error for WireError {}

impl WireError {
    /// What happened, as the end of a sentence that starts with the endpoint.
    fn said(&self) -> String {
        match self {
            WireError::Address | WireError::Unsendable => {
                "could not be asked: the request could not be built, so nothing was sent".into()
            }
            WireError::Redirect(status) => {
                format!("answered a redirect (HTTP {status}), which is never followed")
            }
            WireError::Busy { status, .. } => format!("is busy or failing (HTTP {status})"),
            WireError::Unreachable => "could not be reached".into(),
            WireError::Body => {
                "answered more than such an answer holds, or it could not be read".into()
            }
        }
    }

    fn into_error(self, name: &str, endpoint: &str) -> Error {
        let what = match self {
            WireError::Address | WireError::Unsendable => {
                return Error::Endpoint(format!(
                    "the token request for urn:secret:{name} could not be built for {endpoint}, \
                     so nothing was sent"
                ))
            }
            WireError::Redirect(status) => {
                return Error::Denied(
                    format!(
                        "the token endpoint {endpoint} answered a redirect (HTTP {status}), which \
                         a token request never follows, so no access token was obtained for \
                         urn:secret:{name}"
                    )
                    .into(),
                )
            }
            WireError::Busy { status, .. } => {
                return Error::Unavailable(format!(
                    "the token endpoint {endpoint} is busy or failing (HTTP {status}), so no \
                     access token was obtained for urn:secret:{name}; try again later"
                ))
            }
            WireError::Unreachable => "could not be reached",
            WireError::Body => "answered more than a token response holds, or it could not be read",
        };
        Error::Unavailable(format!(
            "the token endpoint {endpoint} {what}, so no access token was obtained for \
             urn:secret:{name}; try again later"
        ))
    }
}

struct Wire {
    transport: Arc<dyn HttpTransport>,
    token_url: Url,
    /// When the request was sent: a `Retry-After` given as an HTTP date is read as a
    /// wait from this moment.
    sent: Time,
}

type WireFuture<'c> =
    Pin<Box<dyn Future<Output = std::result::Result<oauth2::HttpResponse, WireError>> + Send + 'c>>;

impl<'c> AsyncHttpClient<'c> for Wire {
    type Error = WireError;
    type Future = WireFuture<'c>;

    fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

impl Wire {
    async fn send(
        &self,
        request: oauth2::HttpRequest,
    ) -> std::result::Result<oauth2::HttpResponse, WireError> {
        let url = Url::parse(&request.uri().to_string()).map_err(|_| WireError::Address)?;
        if url != self.token_url || request.method() != oauth2::http::Method::POST {
            return Err(WireError::Address);
        }
        let mut headers = Vec::with_capacity(request.headers().len());
        for (name, value) in request.headers() {
            let value = value.to_str().map_err(|_| WireError::Unsendable)?;
            headers.push((name.as_str().to_string(), value.to_string()));
        }
        let outbound = crate::HttpRequest {
            method: Method::Post,
            url: url.to_string(),
            headers,
            body: request.into_body(),
        };
        let answer = self
            .transport
            .send(outbound)
            .await
            .map_err(|_| WireError::Unreachable)?;
        if (300..400).contains(&answer.status) {
            return Err(WireError::Redirect(answer.status));
        }
        if matches!(answer.status, 429 | 500..=599) {
            // The body is not read: an HTML error page says nothing a person can use here.
            let wait = answer
                .header("retry-after")
                .and_then(|value| crate::status::retry_after(value, Some(self.sent)));
            return Err(WireError::Busy {
                status: answer.status,
                wait,
            });
        }
        let status = answer.status;
        let content_type = answer.header("content-type").map(str::to_string);
        let body = answer
            .body
            .collect(MAX_TOKEN_RESPONSE_BYTES)
            .await
            .map_err(|_| WireError::Body)?;
        let mut builder = oauth2::http::Response::builder().status(status);
        if let Some(content_type) = content_type {
            builder = builder.header(oauth2::http::header::CONTENT_TYPE, content_type);
        }
        builder.body(body).map_err(|_| WireError::Body)
    }
}
