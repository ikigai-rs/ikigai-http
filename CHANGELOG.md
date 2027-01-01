# Changelog

## 0.9.1

Added how a person signs in, so that the first refresh token exists (ledger #5371), behind
the `oauth` feature:

- `oauth::SignIn::start_device` and `wait`: the device grant (RFC 8628) for terminals, for
  public clients only (a client with a client secret is refused). The host shows the
  address and the code and waits with its own sleep and clock. A wait is never shorter than
  the current interval (the server's, `slow_down`, or doubled after a failed poll up to a
  minute, so an approval during a long network failure is noticed soon after), honors a
  `Retry-After`, is at least one second and at most the time left, and ends at once on a
  redirect; the code's life counts from `start_device`. An answer with an `interval` over
  `MAX_DEVICE_INTERVAL` (60 s), a life over `MAX_DEVICE_LIFETIME` (1 h), a verification
  address that is not `https`, or a user code that is empty, over `MAX_USER_CODE_CHARS`
  (64) or not visible ASCII and spaces is refused. The verification addresses are returned
  as parsed `Url`s.
- `oauth::SignIn::authorize` and `complete`: the authorization code grant with PKCE, S256
  only. `authorize` answers an `oauth::Authorization` with the address and the `state`;
  `complete(state, address)` takes the `state` the host kept for the browser and refuses
  another before it closes anything. It checks the exact redirect address, repeated
  parameters, expiry and `iss` (RFC 9207) before the code is exchanged, once. A redirect
  address the URL standard would rewrite is refused when configured, and so is an
  authorization endpoint whose query holds a parameter the request sets
  (`REQUEST_PARAMETERS`). A client secret
  without its egress rule is refused at `authorize`. `authorize_with_verifier` takes a
  verifier from elsewhere after `pkce::validate_verifier`.
- Both put the refresh token in the client's store, start a stopped client again and drop
  a held access token. A token that is not Bearer, or an answer with no refresh token, is
  refused, and a server that answers `use_dpop_nonce` or `invalid_dpop_proof` is named as
  requiring DPoP. Open sign-ins expire and have a limit (16 by default), checked and taken under
  one lock; a device sign-in being waited on counts until its wait ends or is dropped.
- `oauth::RefreshTokenStore` gains `store`, a required method. `MemoryRefreshTokenStore`
  implements it. The `oauth` feature now turns on `pkce`, and links `chrono` (already in the
  graph through `oauth2`).

The egress door's scan is faster, yields while it reads, and finds more spellings (ledger
#5347).

- The scan finds the places a spelling of the secret can start with a table of the bytes
  one can start with, and tries there only the needles that can start so, without
  allocating. A numeric reference or `\u{...}` is read once per place, and a run of
  leading zeros once per scan. On an 11th-gen Intel Core i7-11800H, release build, 8 MiB
  of ordinary JSON: 133 ms to 47 ms under `echo: refuse`, 267 ms to 96 ms under
  `echo: redact`; a body repeating the secret's first character, 1.9 s to 141 ms and
  3.8 s to 289 ms. A test compares it with the old scan on 5,000 random bodies.
- The scan of an answer yields to the executor every 131,072 steps (a character tried at
  a place, a byte of digits read, or 16 bytes passed over), and can stop inside a long
  run of zeros, so other work runs on the thread; the longest stretch measured on any
  body is 8 ms. It needs no runtime and does the same on `wasm32`, where it lets other
  tasks on the one thread run between pieces; it does not run any faster there.
- More spellings are found: decimal and hex HTML references with any number of leading
  zeros and without their semicolon (also when digits follow, as in `&#x2d4f`, read as
  `-` and `4f`), `&AMP;` and HTML's other named references to ASCII characters
  (`&commat;`, `&bsol;`, ...), `\xNN` and `\u{...}`. An answer that holds one of these is
  now refused or redacted where it was passed before.
- A test shows that error text with a backtick inside the value is scrubbed.

Added an OAuth 2 client behind the `oauth` feature, off by default (ledger #4245): access
tokens the egress door places, obtained and renewed through the host's transport. The
protocol is `oauth2` 5.0.0 with default features off.

- `oauth::TokenSource` is a `SecretSource`: a name registered with `with_client` is
  answered with an access token it obtains and keeps until shortly before expiry, renewed
  once however many callers ask at once; every other name passes to the host's source.
- `oauth::TokenClient` holds the token endpoint (an exact `https` URL), the client id, the
  name of the client secret and the scopes. Grants: `Grant::ClientCredentials` and
  `Grant::RefreshToken` with rotation. No implicit or password grant. (A person signs in
  with the device or authorization code grant through `oauth::SignIn`, ledger #5371.)
- A client secret is sent as the Basic password only where exactly one egress rule lets it
  go to the token endpoint. A token request follows no redirect; its body and answer never
  reach an error, a log line or a caller.
- `oauth::RefreshTokenStore` (`read`, and `replace` old with new in one step) is the host's
  seam for refresh tokens; `oauth::MemoryRefreshTokenStore` keeps them in memory and loses
  them at a restart. A refused or concurrently replaced refresh token stops the client
  until `TokenSource::resume`, with a sentence that says a person must sign in again.
- A DPoP token or a server that requires DPoP is refused with a sentence that says so. A
  rule that would put an access token in a query parameter is refused.
- `egress::SecretSource` gains `obtain`, an async method with a default that calls `get`,
  and the door reads secrets through it; `egress::Unobtained` is its error. Existing
  `SecretSource` implementations compile unchanged.
- A token request belongs to the client, not to the caller who started it: a caller who
  hangs up during a renewal leaves it for the next caller to carry on, so a rotated refresh
  token is never lost that way and the client is not stopped for it.
- A token endpoint that answers 429 or a 5xx is said to be busy or failing (`Unavailable`,
  with the status), whatever its body; with a `Retry-After`, no request is made before then,
  for at most five minutes.
- A token's lifetime and a `Retry-After` count from when the token request was sent, not
  from when a later caller collects its answer; a token already due for renewal when it is
  collected is not handed out, and that use asks again, once.
- `TokenSource::forget(name)` drops a held access token, so the next use asks again: a host
  calls it after the API answers 401 for a revoked token or after another person signs in.
- `forget` and `resume` mark a running token request as superseded: it runs to its end (a
  refresh token it rotates is stored only while the store holds the old one), but its token
  is not used and its failure does not stop the client; every caller waiting for it asks
  again after it ends, and two requests never run at once for one client. A new sign-in is
  no longer undone by a request the previous session left running.
- A refresh token answered with `invalid_grant` "is no longer accepted: it expired, was
  revoked, or was used twice". A refusal for the client secret's rule names the client id's
  form encoding when it differs from the client id.

Changed: the egress door refuses headers that change a request's method or address
(ledger #5345). A rule judges the method, host, port and path, and some servers let a
header replace the method or the path, so the secret could be used for what the rule does
not allow.

- `urn:http:egress:*` refuses, with `InvalidArgument` on `headers`, a `headers=` line named
  `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` or
  `X-Rewrite-URL`, compared ignoring case and with `_` read as `-`. The refusal comes before
  any rule or secret is read and before anything is sent; it names the header and the next
  step (send the real method or address, under a rule that allows it), never the value.
- `Rule::from_json` (and so a rule write or proposal) refuses a header placement in one of
  these headers. `StoredRule::from_json` still reads such a rule back; the door refuses
  each use of it with a sentence that says to rewrite the rule.
- Not detected: a server's own custom override header, and an override in the query or
  body (such as `_method`). The plain `urn:http:*` endpoints do not change.

Added the egress door (ledger #3745), step 2 of the egress credential door
(`docs/egress-credentials.md`): an agent sends `urn:secret:<name>` where a credential
goes, and the door places the real value on the request at the wire. The value never
reaches the agent, an error, the cache or a log.

- `egress::door_space(transport, rules, secrets, audit)` binds `urn:http:egress:get`,
  `:head`, `:post`, `:put`, `:patch`, `:delete`, `:propfind` and `:report`, each with its
  method's verb. They declare `urn:cap:net:*` and `urn:cap:secret:use:*` (and
  `urn:cap:kernel:cut` for the four writes); the door checks `urn:cap:secret:use:<name>`,
  refuses its exclusion, and needs a principal. `door_space_with` sets the response limit.
- New host seams: `SecretSource` (hands the door a `Secret` by name; adapt
  `ikigai_secret::Backend::get`) and `EgressAudit` (writes a `UseLine`; adapt ikigai-log's
  `LogHandle::write`). A host mounts no door until it supplies all three seams;
  `ikigai_http::space` mounts none.
- A reference is the whole `authorization=` value, a whole header value, or a whole query
  parameter value. The secret is placed through `auth::bearer` and `auth::basic`, never a
  second copy. Two rules covering one request are refused with `Conflict`. A secret shorter
  than 16 bytes is refused at use.
- Redirects are followed only for GET and HEAD to `https` on the same host and port inside
  the same rule, never under a query rule. Answers are scanned for the value and its
  encodings (refused, or redacted with `egress-redacted=<count>`); every error is scrubbed;
  nothing is cached; and a use that cannot be logged is not sent.
- `Secret`'s `Debug` is redacted. It is **not** wiped when dropped: no crate in this
  crate's dependency graph does that.
- From the first review (PR 64 rework): the door sends no range request (`range=`,
  `if_range=`, `Range` and `If-Range` in `headers=` are refused) and withholds a 206 or any
  answer with `Content-Range`; refuses a `url` with a user name or password and a control
  character in any header argument; withholds an answer (not HEAD) whose `Content-Length`
  differs from the bytes collected; finds the value and its base64 (both alphabets, with and
  without padding) in any percent, JSON or HTML spelling, and withholds a redacted answer it
  cannot redact exactly; cuts the thread of the URL as the caller wrote it, never the URL
  with the value; keeps empty query pieces; writes `status=` on every final line after the
  origin answered; hangs "no egress rule names" from the secret's rule-set thread, and
  answers an absent secret with `Conflict` and an origin's 404 or 410 with `Refused`, so a
  composition that catches one is never served a stale fallback; and declares
  `urn:cap:principal:*`.
- From the second review (PR 64 rework 2): base64 of the value with other text after or
  before it (the value starting 0, 1 or 2 bytes into a base64 group) is found by the
  characters that depend on the value alone, for the value and for Basic credentials in
  both alphabets; under `echo: redact` the partial character at either end is replaced
  with it, and an exact encoding is still replaced whole with its padding. Error text is
  scrubbed again after its backticks are dropped, so a value a backtick split is replaced.

Changed: `HttpRequest`'s `Debug` no longer prints header values, the URL's query or
userinfo, or the body (it prints the URL by scheme, host, port and path, header names and
the body's length). The fields are unchanged. Internal: the send path of
`HttpEndpoint::invoke` is one private function shared by the plain endpoints and the door,
taking the golden-thread name apart from the URL it sends; the plain endpoints behave as
before.

New dev-dependency: `ikigai-secret` 0.6.0, for the test that a use grant does not grant
ikigai-secret's read.

Added egress rules (ledger #5305), step 1 of the egress credential door
(`docs/egress-credentials.md`): where a secret may be sent. Nothing reads or sends a
secret yet; step 2 (ledger #3745) builds the door that does.

- `egress::rule_space(store, review)` binds the rule atom `urn:http:egress:rule:id:{id}`
  (`source`; `sink` to create, or to replace with `version=`; `delete`), its listings by
  secret, by host and of everything, the pending proposals, and
  `urn:http:egress:approval:digest:{digest}`. New scopes: `urn:cap:egress:rule:read`,
  `urn:cap:egress:rule:write` and `urn:cap:egress:rule:approve`.
- `egress::covers` answers whether a rule covers a request (secret, placement, method,
  host, port, path, time) and why not, matching hosts and paths with the net ACL's own
  matcher. `egress::widening` says how a write widens.
- A widening write, creating a rule included, is kept as a proposal and changes nothing
  until a different principal approves it by its digest. The stored rule's `approver` is
  that request's principal; a caller can never write `approver`.
  `Review::SingleOperator`, off by default, lets a host with one operator skip the second
  person, and the stored rule says so.
- A write that does not widen keeps the stored rule's `approval` and `approver`: they say
  how its last widening was approved.
- `RuleStore` is the seam a host fills in; `MemoryRuleStore` keeps rules in memory.
  `StoredRule::to_json` and `StoredRule::from_json` turn a stored rule into text and back,
  record fields included, checking the rule again. An approval cuts the cached reads as
  soon as the rule is written; a failed `withdraw` after that leaves a stale proposal and
  still answers the applied rule.
- `Rule`, `StoredRule`, `Use`, `Position`, `Echo` and `Review` are `#[non_exhaustive]`.
  A `Rule` only comes from `Rule::from_json`, its fields read by method; `Use::new` and
  `StoredRule::new` build the others. A rule path holding a character a URL always escapes
  is refused.
- New dependencies: `serde_json` (from 1.0.157, already in the graph through
  ikigai-core; it was a dev-dependency) and `time` (from 0.3.47, `parsing` and
  `formatting`) for RFC 3339 validity windows.

Added an optional `pkce` feature with verifier validation and the RFC 7636 S256
challenge, plus shared rule vectors (ledger #4243). The host supplies randomness.

Updated `tests/vectors/range_vectors.json` from version 1 to 2 (ledger #5230).
The 15 new cases cover which error takes precedence in a Range list and which
If-Range dates Rust accepts. The TypeScript (`ikigai-ts`) and Python
(`ikigai-python`) packages copy this file verbatim.

### Content negotiation, preconditions and cached answers (ledger #4235, #4683)

Added shared content negotiation and entity-tag precondition functions and
RFC 9110 rule vectors, including bounded field parsing (ledger #4235).

Cacheable GET and HEAD reads stay cached when `ikigai-core` makes a read of
`Invocation::now()` an uncacheable dependency (ledger #4680, core 0.5.9). Every clock
read on those paths computes an expiry or a retry deadline, not answer content, so it
now reads `Invocation::operational_now()`, the kernel's own clock:

- the deadline a freshness window becomes, for a 200 and for a 304 refresh;
- the time used in place of a missing `Date` header when measuring freshness;
- the `Retry-After` delay on a 429 or 5xx. A successful response no longer reads the
  clock for error mapping at all.

On core 0.5.7 nothing changes for a kernel with a clock. Inside a temporal corridor, or
with a clock attached to the invocation alone, freshness deadlines are now on the
kernel's clock, which is the clock the cache already judged them on. No change to the
`ikigai-core` pin; nothing persisted changes.

## 0.9.0 (ledger #4607)

Moved to `ikigai-core` 0.5.7 (the core 0.5 cascade; 0.5.7 turns clean reuse on by
default), and the test-only `ikigai-conformance` to 0.16.0, its release on core 0.5. A
minor bump: the public API now uses core 0.5 types, so a consumer still on core 0.4
cannot mix them with this crate. The endpoints behave as before. This crate never
calls `Invocation::time_left`, so core 0.5.0's change to its meaning (operational time,
not a corridor's pinned instant) does not reach it.

## 0.8.1

Fix four places where a request went out, or an error read, differently from what the
`urn:cap:net` ACL documents:

- A path is now judged twice and must pass both readings: as written, and decoded with
  `\` as a separator and dot segments resolved. Before, `example.com` with
  `-example.com/admin` still sent `/%61dmin/users` (the same path, RFC 3986
  section 6.2.2.2), and an allow on `example.com/api` sent `/api/..%2fadmin`. An
  encoded slash inside a granted subtree (`/api/v4/projects/group%2Fname`) still goes
  out.
- A caller-supplied `Host` header, or one that frames the message (`Connection`,
  `Content-Length`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Keep-Alive`),
  is refused as `InvalidArgument` on `headers`. Before, `Host` reached the transport
  and could name a virtual host the ACL never judged.
- Only `http` and `https` URLs are sent, on the first hop and on every redirect. Before,
  `gopher:` and `file:` URLs reached the transport, and their unknown default port
  matched every port-scoped rule.
- A redirect error (a body-sending method's refused 3xx, too many redirects, an
  unparsable Location) names the Location by scheme, host, port and path only, never
  its query or userinfo.

Unchanged: an `https` request redirected to `http` is still followed with credentials
stripped.

## 0.8.0 (ledger #3899)

Re-pin to `ikigai-core` 0.4.0 (scope opacity, structured denials; the core 0.4.0
cascade, ledger #3893), and the test-only `ikigai-conformance` to 0.15.0, its release
on core 0.4.0. A minor bump: the public API now uses core 0.4 types, so a consumer
still on core 0.3 cannot mix them with this crate. The capability-ACL denial builds
the new structured `Denial` from the same text. The endpoints behave as before. Under
core 0.4.0 the kernel never caches a `Timeout` failure (ledger #3869). This covers a
408, a 504 and a timed-out transport, even though the endpoint still gives them the
default failure expiry. The test that expected a timed-out transport failure to be
cached now checks that it is refetched on every read (ledger #3878).

Add `status::response_error_for_status(&response, now, detail)` for callers that
have already checked that the status is at least 400. It returns `Error` directly
using the existing status table and `Retry-After` handling, removing the need for
an `unwrap_or(Error::Endpoint(detail))` fallback. A status below 400 answers `Error::Endpoint(detail)` rather than panicking;
`response_error` remains available for responses that have not been checked.

## 0.7.2 (ledger #1869)

Add `base64::encode_url` and `base64::decode_url` for RFC 4648 section 5
URL-safe base64 without padding. Decoding requires canonical zero unused bits
and refuses padding, whitespace, and the standard alphabet characters `+` and `/`.
The existing standard padded helpers and stable error code are unchanged.
Shared auth vectors cover both profiles.

## 0.7.1 (ledger #3767)

Security fix: a transport failure no longer repeats the request URL's query,
fragment, or userinfo into the caller's error text. Common HTTP clients name the
URL when a request fails, and the endpoints wrapped that text unchanged, so a
credential passed as `?api_key=…`, `?token=…`, or `https://user:pass@host/`
reached the error string, and from there any log, trace, or tool result that
carried it. `status::transport_error`, the one place transport text enters an
error, now cuts the URL down to its scheme, host, port, and path wherever it
appears in the message, and removes the query, fragment, and userinfo wherever
else they still appear. Other modules that call it get the same scrubbing. It also
ignores the bare host when deciding whether a failure was a timeout, so a host
named `timeout.example` cannot make its own refusal a timeout.

## 0.7.0 (ledger #1880)

POST, PUT, PATCH, and DELETE now declare `urn:cap:kernel:cut` alongside their
network grant. Before this change, a caller holding only `urn:cap:net` grants
could send a write the origin applied, then get `Denied` when the endpoint cut
the URL's cached reads, which reported failure for a write that had happened.
The kernel now denies such a caller before the request goes out, and
`urn:kernel:validate` and the manifold state the requirement. A host that grants
writes with network scopes only must add `urn:cap:kernel:cut`. Core's cut
capability is not scoped per thread, so this grant can cut any thread. Safe
methods (GET, HEAD, PROPFIND, REPORT) still need only network authority.

`Method` is now `#[non_exhaustive]`, so adding a method no longer breaks
consumers: a downstream `match` on it needs a fallback arm. The crate docs no
longer say header, body, range, and authorization arguments are still to come;
the endpoints already take them. Deprecated aliases stay bound under the
existing migration policy.

## 0.6.0

The public API now speaks core 0.3 types: the core floor is 0.3.0, the scoped
content store (ledger #2965), where held content belongs to whoever delivered it
and `ContentStore::put` and `put_replay` are root-only. This crate calls neither,
so its behavior does not change. A host on core 0.2 stays on 0.5. The conformance
dev-dependency moves to 0.14.0.

## 0.5.1

A cacheable read of a failing origin now states a failure expiry (ledger #2666):
a 5xx or a 429 uses its `Retry-After` (delay-seconds or HTTP-date, on the kernel
clock), else `DEFAULT_FAILURE_EXPIRY` (60 s); a connection failure or timeout uses
the default. Core caches the failure until then (clamped to its failure ceiling),
threaded on the URL so a cut drops it, and a composite that catches it stays
cacheable until then. A 4xx other than 429 and a denial state nothing. The core
floor is now 0.2.9, the first release with negative caching.

## 0.5.0

GET/HEAD preserve ETag and Last-Modified and send conditional requests when core
offers a stale answer. A conditional 304 serves the stored body under its own
freshness deadline; a 200 replaces it. Unsolicited or caller-conditional 304s
retain the typed empty result. no-store still forbids storage. The core dependency
floor is now 0.2.7. No RSS ttl is read.

no-cache and max-age=0, must-revalidate now produce zero deadlines, including
when the caller supplies max_age. Validator-only responses do too. With core
0.2.7 (ledger #2553) these are stored for conditional revalidation, so each read
revalidates and a 304 serves the stored body. The core floor is 0.2.7.

## 0.4.3

### Fixed: honor origin date freshness (ledger #2533)

GET/HEAD now use `Expires` when neither the caller's `max_age` nor the
response's `max-age` supplies a lifetime. Invalid or past `Expires` stays stale.
Without either explicit origin lifetime, `Last-Modified` supplies a heuristic
of 10% of its age, capped at one day. The response's `Date` (or the injected
kernel clock) anchors both calculations. `no-store` and `no-cache` still forbid
caching; zero lifetimes stay live. Responses without freshness remain uncacheable;
conditional revalidation is deferred.

### Fixed: distinguish 304 Not Modified (ledger #2531)

A 304 now returns an empty representation with `http-status=304` in its type
parameters, always uncacheable regardless of origin or caller freshness. It
never serves or caches the URL's content, reads the response body, or cuts a
mutation thread. Ordinary 200 responses retain their existing behavior.

## 0.4.2

### Security: strip credentials on cross-origin redirects (ledger #2459)

GET/HEAD redirects now remove Authorization, Proxy-Authorization, and Cookie
headers when the scheme, host, or effective port differs from the original URL.
Header matching is case-insensitive and covers convenience arguments and
`headers=`. Once removed, credentials stay removed even on a return to the
original origin. Same-origin redirects preserve credentials; other headers stay
intact. Call the target directly if it needs a credential.

## 0.4.1

### Added: host response budget through `space_with` (ledger #2442)

`space_with(transport, max_response_bytes)` applies the host's response limit to
all eight endpoints and their deprecated aliases. A 12 MiB body can now pass
with a 16 MiB limit. Overflow remains `OverBudget`, never truncation; `space()`
and `endpoints()` retain the 8 MiB default. The API documents how this limit
relates to core's separate run stream-memory budget.

## 0.4.0

### Changed: core 0.2.0 streams release (breaking API, ledger #2261)

Bump `ikigai-http` to 0.4.0 and depend on `ikigai-core` 0.2.0. Core's types
appear in the public API, so consumers must migrate together to keep one core
in their dependency graph. The previous 0.1 pin excluded 0.2.0 under Cargo's
0.x rules. Upgrade the conformance suite to 0.11.0, enabling its DATATYPES and
FAILURES checks by default. The conformance assertions now require every check
to run, replacing the old expectation that FAILURES was skipped.

### Added: shared byte range helpers and vectors (ledger #2243)

`range::{Range, ByteRange, ContentRange, IfRange}` parse and format RFC 9110
field values, with checked u64 offsets, bounded lists, strong validators and
stable refusal codes. Shared JSON vectors pin the Python and Deno wire contract.
The endpoints also accept `if_range=` for the `If-Range` request header.

### Changed: streamed transport responses with bounded collection (breaking API)

`HttpResponse::body` is an owned `HttpBody` rather than `Vec<u8>`; responses are
no longer cloneable. Canned transports use `bytes.into()`; real transports wrap
an asynchronous reader with `HttpBody::from_reader` and return before buffering.
Endpoints collect at most 8 MiB by default, configurable on `HttpEndpoint`, and
return `OverBudget` on overflow. Bounds count actual bytes, independent of headers;
HEAD, redirects and error responses drop their bodies unread. Host adapters must
migrate to streaming readers to eliminate their own unbounded pre-buffering.

### Fixed: malformed net denies fail closed (ledger #2091)

A deny with an out-of-range, nonnumeric, or empty port, or an empty host,
now refuses the whole capability check, just like a malformed host glob.
Previously these exclusions silently matched nothing, leaving other grants active.
Malformed allows still grant nothing; valid ports and bracketed IPv6 rules are unchanged.

### Added: a host glob in the net ACL, `urn:cap:net:*.<suffix>` (ledger #35)

`urn:cap:net:*.edu` grants every host strictly under `.edu` (`mit.edu`, `a.b.mit.edu`;
never `edu`, `xedu` or `mit.edu.evil.com`), as an allow or a deny, with the usual
optional `:port` and `/path-prefix`. Only a whole leftmost `*` label is a glob; any
other `*` in a host is malformed: a malformed allow grants nothing, and a malformed
deny refuses every request under that capability, so a malformed rule never widens.
A glob never matches an IP literal. Specificity: an exact host outranks every glob,
a longer glob suffix outranks a shorter one, then the longer port/path, and a deny
still breaks ties. The module docs ("The capability ACL", "Host globs") state it all.

### ⚠ Changed: hosts are compared normalized, exact rules included

The request host and every rule host are normalized by the `url` crate's WHATWG host
parser before comparison: ASCII case, one trailing dot dropped, an IDN in its A-label
(punycode) form, an IP literal canonical. So `urn:cap:net:mit.edu` now also grants
`mit.edu.`, and `urn:cap:net:bücher.de` grants `xn--bcher-kva.de`. This WIDENS exact
allows to the other spellings of the same host. It is what keeps an exact DENY whole
beside a glob: `*.edu` matches `mit.edu.`, so without it `-mit.edu` would be bypassed
by a trailing dot. A host that does not parse is compared as before (ASCII
case-insensitive), and matches no glob.

## 0.3.0

### ⚠ Changed: an origin's 401/403 is now `Error::Refused`, not `Error::Denied`

**A caller that matches `Error::Denied` to notice that an origin refused its
credential no longer sees it.** From 0.3.0 an origin's 401 or 403 is
`Error::Refused("HTTP 401")` (displayed `refused: HTTP 401`, class `refused`), and
`Error::Denied` means only what it means everywhere else in ikigai: the CAPABILITY
did not grant the call (an ungranted host, port or path, before any socket opens,
including on a redirect hop). The two have different retry rules (a denial is never
repeated; a refused credential may be renewed, once, by its holder), which is why
core 0.1.108 split them (ledger #297, #1546). At an HTTP edge a `Refused` is 502,
where a `Denied` was 403.

### Changed: one public status table, on core 0.1.108's failure classes

The status mapping is now ONE public module, `ikigai_http::status`, for every
module that talks HTTP to call instead of keeping a copy (ikigai-llm's had already
drifted). Each row, before and after:

| origin status | before (0.2.x) | 0.3.0 |
| --- | --- | --- |
| 401, 403 | `Denied` | **`Refused`** |
| 429 | `Unavailable` (transient, retried at once) | **`RetryAfter`**, `delay` from `Retry-After`; not transient |
| 503 with a usable `Retry-After` | `Unavailable` | **`RetryAfter`** with that delay |
| 503 without one | `Unavailable` | `Unavailable` (unchanged) |
| 500, 505 and every unnamed 5xx | `Unavailable` (transient) | **`Endpoint`** (class unknown, not transient) |
| 502 | `Unavailable` | `Unavailable` (unchanged) |
| 501 | `Unavailable` | **`Unsupported { verb: None }`** |
| 409, 412 | `Endpoint` | **`Conflict`** |
| 413, 414, 431 | `Endpoint` | **`OverBudget`** |
| 404, 410 | `NotFound` | unchanged |
| 408, 504 | `Timeout` | unchanged |
| other statuses | `Endpoint` | unchanged |
| a transport failure that timed out | `Unavailable` | **`Timeout`** (both transient) |
| any other transport failure | `Unavailable` | unchanged |

- `status::status_error(status, retry_after, detail)` and
  `status::response_error(&response, now, detail)` return the error for a non-success
  answer (`None` for 2xx/3xx). A 429's message is prefixed `rate-limited: `.
- `status::retry_after(value, now)` parses `Retry-After` (RFC 9110 §10.2.3):
  delay-seconds, or an HTTP-date (all three forms of §5.6.7, through the vetted
  `httpdate` crate, a new dependency) relative to the kernel's injected clock. No
  delay when the header is absent or malformed, or when an HTTP-date has no clock to
  be measured on; a past date is a zero delay.
- `status::transport_error(error, url, detail)`: the transport's failure string is
  `Timeout` when it says it timed out (the URL removed first, so a host named
  `timeout.example` cannot type its own refusals), else `Unavailable`. The client has
  no timeout of its own; the host transport's is a wait on the origin, so `Timeout`,
  not `OverBudget` (no bound of ours was exceeded).
- **Retry overlays**: a 429 and a 500 are no longer transient, so an ikigai-throttle
  `Retry`, `CircuitBreaker` or `Failover` built before core 0.1.108 stops re-issuing
  them. That is the intent: a 429 re-issued at once goes straight back into the limit,
  and an origin's 500 is no promise a repeat helps.
- HEAD (`urn:http:head`) is unchanged: any answered status but 404/410 is `true`.

### Added: declared failure classes

Every action now states what it can fail with beyond the implied classes
(`Description::fails`, core 0.1.108): GET and every method that sends a body declare
`transient`, `retry-after`, `over-budget`, `refused` and `unknown`; HEAD declares
`transient` and `unknown`. `permanent` and `denied` are implied. The manifold carries
them as `ik:mayFail`, so every action's content-addressed contract IRI moves with this
release.

### Kept: the pre-0.2.0 `urn:httpGet` … `urn:httpDelete` aliases

They were due to go in 0.3.0 and are **still bound**: ikigai-runbook's demo commands
still issue `source urn:httpGet …`, and ikigai-throttle's `RateLimit` docs use the old
name. A removed name breaks its callers at run time, not at compile time, so the
removal is a later minor of its own, once those move.

### Dependencies

- `ikigai-core` `0.1.86` → `0.1.108` (the failure-class variants and `fails`).
- new: `httpdate` `1.0.3` (already in ikigai-cli's graph).

## 0.2.2

### Added: WebDAV `PROPFIND` and `REPORT` (ledger #1875)

- **`urn:http:propfind`** (id `http-propfind`) and **`urn:http:report`** (id
  `http-report`), the methods CalDAV and CardDAV need (calendar listing, RFC 4791
  `calendar-query`, RFC 6578 `sync-collection`). Both resolve with `sink`, so the
  XML request is `content=` (and `content_type=`); `Depth` goes through `headers=`.
- **Never cached, and never a write.** They are uncacheable, like every `sink`, but
  they are safe methods: a success cuts no golden thread, so a cached `GET` of the
  same URL stays cached (`Method::is_mutating` is `false` for both).
- **Never follow a redirect**, exactly like `POST`/`PUT`/`PATCH`/`DELETE`: a 3xx with
  a `Location` is a typed `Endpoint` error naming the target, and the body is not
  replayed. Redirect-following stays GET/HEAD only. The refusal message now says
  "methods that send a body never follow redirects" (it said "mutating methods").
- **The same `urn:cap:net:<host>` ACL** as every other method, declared as
  `urn:cap:net:*` and checked per request; the same status mapping (a `207
  Multi-Status` is a success, its body passed through with the origin's bare media
  type).
- `Method::Propfind` and `Method::Report`; `Method::ALL` is now 8 long; new
  `Method::has_deprecated_iri` (`false` for the two, which never had a pre-0.2.0
  name, so `deprecated_aliases()` still holds exactly six rules and
  `Method::deprecated_iri` returns their own IRI).
- The conformance walk covers all eight endpoints; `OUTPUTS` is waived on the two new
  pass-through actions for the same reason as the other five.

⚠ **Semver, stated plainly.** `Method` is an exhaustive public enum, and the Cargo
SemVer reference counts a new variant on one as a major change: a consumer that
`match`es on `Method` without a wildcard arm stops compiling, and so does code that
names `Method::ALL`'s type as `[Method; 6]`. Every consumer was checked: the five
crates.io reverse dependencies (ikigai-browse, ikigai-dev-server, ikigai-embedded,
ikigai-llm, ikigai-meeting) and the unpublished ones (web-demo, cms-web, tutorial,
gonk). Each uses `as_str()`, `==`/`!=` or a variant as a value; none matches
exhaustively, and none names the array type.
This ships as a 0.2.x release on that evidence, so ikigai-personal can use it
without a cascade.
## 0.2.1

### Added: one Authorization-header and base64 helper (ledger #1857)

Additive; nothing existing changes.

- **`ikigai_http::auth`**: `basic(user, password)` builds an RFC 7617 `Basic` value
  (UTF-8; refuses a `:` in the user id and any control character, with a typed
  `AuthError`), `bearer(token)` an RFC 6750 `Bearer` value (refuses anything that is
  not a `b64token`), and `scheme(value)` splits an incoming `Authorization` value into
  its case-insensitive scheme and credentials. A built `Authorization` redacts itself
  in `Debug` and has no `Display`; no error carries a credential.
- **`ikigai_http::base64`**: `encode` and `decode`, RFC 4648 §4 (standard alphabet,
  padded, canonical), over the vetted `base64` crate (0.22, already in the graph of
  the adopters). The module docs give the reasoning.
- **Shared vectors** in `tests/vectors/auth_vectors.json`, hand-written from RFC 7617,
  RFC 6750, RFC 9110 and RFC 4648, with stable refusal codes; Python and Deno pin a
  byte-identical copy.

### Fixed

- The `space()` doctest compared `urn:http:get` with itself; it now describes the
  deprecated `urn:httpGet` beside `urn:http:get`, so it fails if the alias table is
  empty (ledger #1852).

## 0.2.0

### Renamed (BREAKING for anything matching on ids or tool names)

The six endpoints follow the naming convention ikigai-core's crate docs state: a
resource name is a short `kebab-case` noun, and the `Description::id` is what the MCP
projection turns into an agent's tool name (ledger #11).

| old id → new id | old IRI → new IRI |
| --- | --- |
| `httpGet` → `http-get` | `urn:httpGet` → `urn:http:get` |
| `httpHead` → `http-head` | `urn:httpHead` → `urn:http:head` |
| `httpPost` → `http-post` | `urn:httpPost` → `urn:http:post` |
| `httpPut` → `http-put` | `urn:httpPut` → `urn:http:put` |
| `httpPatch` → `http-patch` | `urn:httpPatch` → `urn:http:patch` |
| `httpDelete` → `http-delete` | `urn:httpDelete` → `urn:http:delete` |

- **The ids change outright.** An id is a name, not an IRI, and nothing resolves by
  it: MCP tool names and catalog labels move with this release.
- **The old IRIs are deprecated aliases through 0.2.x.** `urn:httpGet` resolves
  exactly as `urn:http:get`: one cache entry and one golden thread for both names,
  the new id when it describes itself, and only the new names in the catalog. So
  consumers, route configs and books migrate on their own schedule, with no flag day.
  `Method::deprecated_iri` names each one.
- **`space()` now returns core's `Alias` overlay** over the six bindings, which is how
  the aliases resolve. A host that holds it as `Arc<dyn Space>` (every known
  consumer does) is unaffected; one that names the type `EndpointSpace` changes that
  line. New: `endpoints()` (the bare `EndpointSpace`, no aliases),
  `deprecated_aliases()` (the rewrite table, for `Kernel::with_aliases` and the
  `urn:kernel:aliases` readout) and `Method::ALL`.
- `ikigai-conformance`'s `NAMES` check now runs, and is clean.

### Removal scheduled

**0.3.0 removes the deprecated aliases**, `Method::deprecated_iri` and
`deprecated_aliases()`; `urn:httpGet` … `urn:httpDelete` then miss, and `space()`
returns the `EndpointSpace` again.
