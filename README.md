# ikigai-http

An outbound **HTTP-client** module for the [ikigai](https://crates.io/crates/ikigai-core)
resolution kernel: dereference the web as ROC resources, with the kernel's caching
and capabilities applied to HTTP.

A standalone module crate (like [`ikigai-fs`](https://crates.io/crates/ikigai-fs)):
a host links it in and mounts [`space`], rather than the kernel shipping HTTP itself.
It depends only on the published `ikigai-core`.

## One endpoint per method; the verb mirrors HTTP idempotency

Each method is its own resource, resolved with the verb whose cacheability matches
the method — so "is this cached?" falls straight out of the verb:

| resolve  | IRI                 | id              | HTTP     | cacheable |
|----------|---------------------|-----------------|----------|-----------|
| `source` | `urn:http:get`      | `http-get`      | GET      | yes       |
| `exists` | `urn:http:head`     | `http-head`     | HEAD     | yes       |
| `sink`   | `urn:http:post`     | `http-post`     | POST     | no        |
| `sink`   | `urn:http:put`      | `http-put`      | PUT      | no        |
| `sink`   | `urn:http:patch`    | `http-patch`    | PATCH    | no        |
| `delete` | `urn:http:delete`   | `http-delete`   | DELETE   | no        |
| `sink`   | `urn:http:propfind` | `http-propfind` | PROPFIND | no        |
| `sink`   | `urn:http:report`   | `http-report`   | REPORT   | no        |

The URL is an argument (`url=`, an `xsd:anyURI`, the only required input), so one
binding serves every URL and the cache keys on the URL. Optional args set request
headers: `accept`, `authorization`, `range`, `if_range`, and a generic `headers=` block (one
`Name: Value` per line); every method but GET and HEAD also takes `content=` (the
body) and `content_type=`. Every input is typed in the manifold, so `urn:kernel:actions`
and the MCP projection state the contract an agent can form a call from.

The result carries the origin's `Content-Type`; the declared output
(`application/octet-stream`) is what an unlabeled response is served as. `HEAD`
always serves `text/plain` (`true`/`false`) and declares exactly that.

### WebDAV: PROPFIND and REPORT

`urn:http:propfind` (RFC 4918) and `urn:http:report` (RFC 3253) are what CalDAV and
CardDAV clients need: listing a calendar home, a `calendar-query` (RFC 4791), an RFC
6578 `sync-collection`. Both are safe methods that carry an XML body, so they
resolve with `sink` and are never cached, but they are not writes: a success cuts
no golden thread, so a cached GET of the same URL stays cached. `Depth` goes
through `headers=`; a `207 Multi-Status` is the result, with the origin's
`Content-Type`. They are gated by the same `urn:cap:net` ACL as every other
method, and never follow a redirect.

```text
sink urn:http:propfind url=https://dav.example.com/calendars/me/ headers="Depth: 1" content_type=application/xml content=<the propfind XML>
```

### Renamed in 0.2.0; the old IRIs are deprecated aliases, still bound in 0.3.x

Through 0.1.x these bound at `urn:httpGet` … `urn:httpDelete` with camelCase ids
(`httpGet` …). 0.2.0 renamed them to the kebab-case convention ikigai-core states.
**The old IRIs still resolve through 0.3.x**, as deprecated aliases: `urn:httpGet`
answers exactly as `urn:http:get` (one cache entry, one golden thread, the new id
when it describes itself), and the catalog lists only the new names. They were
due to go in 0.3.0 and **stay bound through 0.3.x**: callers still name them
(ikigai-runbook's demo commands, an example in ikigai-throttle's docs), and a removed
name breaks its callers at run time, not at compile time. Their removal is a later
minor of its own. The old ids are not kept: an id is a name, not an IRI, and nothing
resolves by it, so MCP tool names and catalog labels move now. PROPFIND and REPORT
arrived after the rename and have no old name. See
[CHANGELOG.md](CHANGELOG.md) for the full map.

## Status: one table, typed failures (0.3.0)

The endpoints never hand back an error page dressed up as the resource: a
non-success status is a typed `ikigai_core::Error`, and its `class()` (core's)
says who may repeat it. The mapping is ONE public table, `ikigai_http::status`, so
every module that talks HTTP (ikigai-llm, ikigai-meeting) calls it instead of
keeping a copy:

| origin status | error | class |
| --- | --- | --- |
| 404, 410 | `NotFound` | permanent |
| **401, 403** | **`Refused`** (was `Denied` before 0.3.0) | refused |
| 408, 504 | `Timeout` | transient |
| 409, 412 | `Conflict` | permanent |
| 413, 414, 431 | `OverBudget` | over-budget |
| **429** | **`RetryAfter`**, delay from `Retry-After` | retry-after |
| 503 with a usable `Retry-After` | `RetryAfter` | retry-after |
| 502, and 503 without one | `Unavailable` | transient |
| 501 | `Unsupported` | permanent |
| **500, other 5xx**, other statuses | **`Endpoint`** (500 was `Unavailable`) | unknown |

`Retry-After` is read in both forms: delay-seconds, or an HTTP-date measured on the
kernel's injected clock (no clock, or a malformed value, means no delay). A
transport that gives up waiting is `Timeout`; any other transport failure is
`Unavailable`. Its message names the URL by scheme, host, port and path, never its
query, fragment or userinfo. `Denied` is now only the capability floor's word: our grant did not
cover the URL. Each action declares its failure classes (`Description::fails`), so
the manifold says what can go wrong before anything does. HEAD stays lenient: any
answered status but 404/410 is `true`, except for the explicit 304 result below.

```rust
use ikigai_http::status::status_error;
let err = status_error(429, None, "HTTP 429").unwrap();
assert_eq!(err.to_string(), "retry later: rate-limited: HTTP 429");
```

## Capabilities

POST, PUT, PATCH, and DELETE additionally require `urn:cap:kernel:cut` so a
successful write invalidates cached reads of its URL. The kernel checks this
requirement before transport; network grants alone cannot invoke a write.
GET, HEAD, PROPFIND, and REPORT need no cut authority.

Calls are gated by `urn:cap:net:<host>[:<port>][/<path-prefix>]` scopes (a leading
`-` denies), matched most-specific-wins, deny-breaks-ties, segment-aware,
default-deny. A `root` capability allows everything. The host may be a leftmost-label
glob, `urn:cap:net:*.edu`, which grants every host strictly under `.edu` in one token;
an exact host outranks a glob, a longer suffix outranks a shorter one, and hosts are
compared normalized (case, trailing dot, IDN as punycode). A glob over a public suffix
(`*.com`) is very broad. The crate docs state the full grammar.

A path is judged twice and must pass both readings: as written, and decoded the way
an origin may read it (every escape decoded, `\` a separator, dot segments resolved).
So `example.com` with `-example.com/admin` refuses `/%61dmin`, and an allow on
`example.com/api` refuses `/api/..%2fadmin`. Only `http` and `https` URLs are sent, on
the first hop and on every redirect. A caller cannot supply `Host` or a header that
frames the message (`Connection`, `Content-Length`, `Transfer-Encoding`, `TE`,
`Trailer`, `Upgrade`, `Keep-Alive`) through `headers=`; each is refused as an invalid
argument, because the transport sets it from the URL the ACL judged.

The endpoint, not the transport, follows redirects, and only for GET and HEAD,
re-running the ACL on every hop. Every method that sends a body (POST, PUT, PATCH,
DELETE, PROPFIND, REPORT) refuses a 3xx with a typed error naming the target, so
the body is never replayed at an authority the caller did not vet. A redirect error
names the Location by scheme, host, port and path, never its query or userinfo.

## Caching (needs `ikigai-core` ≥ 0.1.12)

A cacheable GET/HEAD is threaded on its URL — a later mutating call to the same URL
cuts that thread and recomputes it. Its freshness lifetime comes from the caller's
`max_age=` (seconds), then `Cache-Control: max-age`, then `Expires`, then 10% of
the age since `Last-Modified` (capped at one day). Date calculations use the
response's `Date` or the injected kernel clock. Invalid or past `Expires` is
already stale. `no-store` forbids caching even with a caller lifetime.
`no-cache` and `max-age=0, must-revalidate` force a zero lifetime; validator-only
responses also receive a zero lifetime. Without a kernel clock reads stay
uncacheable. RSS `<ttl>` is left to compositions.

### Conditional requests: 304 Not Modified

GET/HEAD answers preserve `ETag` and/or `Last-Modified`. When core offers an
expired answer, the endpoint sends `If-None-Match` and/or `If-Modified-Since`.
A 304 serves the stored body without reading the transport body, using the
304's own freshness headers (the same rules as a 200). A 200 replaces the body
and validators. URL mutation invalidation still applies after revalidation.

Without an endpoint-generated condition for a stale offer, a 304 remains an
empty, uncacheable representation with `repr_type.params["http-status"] = "304"`.
HEAD uses `text/plain`; other methods use the origin's content type or fallback.
Callers sending their own validators through `headers=` must inspect this metadata
and reuse their own content.

Validator-only and zero-lifetime responses are stored for revalidation (core
0.2.7 keeps an answer that arrives already expired when it carries a
validator): every read sends a conditional request, and a 304 serves the
stored body. Positive-lifetime responses revalidate after their deadline.

## Host transport

The crate is I/O-agnostic: it defines an `HttpTransport` trait and the host supplies
the implementation — `reqwest`/`ureq` natively, `fetch` in a browser, a mock in
tests. No HTTP client (and no async runtime) is baked in; the executor is chosen at
the edge, as everywhere in ikigai.

```rust
let space = ikigai_http::space(Arc::new(MyTransport));
// mount `space` in your kernel, then: source urn:http:get url=https://example.com
```

`space` returns core's `Alias` overlay over the eight bindings (that is how the
deprecated names resolve); hold it as an `Arc<dyn Space>`. `endpoints` returns the
bare `EndpointSpace` without the aliases, and `deprecated_aliases` the rewrite table,
for a host that wants it at `urn:kernel:aliases` too (`Kernel::with_aliases`).

## Content negotiation and preconditions

`ikigai_http::conneg` selects an offered type for `Accept`, and
`ikigai_http::precondition` evaluates entity-tag conditions in request order.
Join repeated field lines with commas before calling either module. Each field
is limited to 16 KiB and 128 list members, including empty members. An
oversized `Accept` counts as absent. An oversized `If-Match` fails; an oversized
`If-None-Match` fails on writes and is ignored on GET and HEAD. Evaluate
preconditions only after normal request checks would otherwise succeed, and
apply a write atomically with the state checked. Date conditions are outside
this tag-only API. `tests/vectors/conneg_vectors.json` and
`tests/vectors/precondition_vectors.json` record the shared rules.

## Ranges and bounded response bodies

`ikigai_http::range` is the shared RFC 9110 implementation for `Range`,
`Content-Range`, and `If-Range`. Parse with `FromStr`, format with `Display`:

```rust
use ikigai_http::range::{Range, ContentRange, IfRange};
let range: Range = "bytes=0-499, -500".parse()?;
assert_eq!(range.ranges()[1].resolve(1234), Some((734, 1233)));
let content: ContentRange = "bytes 0-499/1234".parse()?;
assert_eq!(content.interval(), Some((0, 499)));
let validator: IfRange = "\"v1\"".parse()?;
# Ok::<(), ikigai_http::range::ParseError>(())
```

Positions and lengths are checked `u64`s; intervals are inclusive. Open and
suffix ranges resolve against a known length, clamping excessive ends. A suffix
of zero is syntactically valid but unsatisfiable. Order and overlap are preserved.
Unknown units, numeric overflow, inverted intervals, and invalid complete lengths
are refused with stable `ParseError::code()` values. Fields are limited to 16 KiB
and range lists to 128 members (including ignored empty members). Weak `If-Range`
tags are refused; HTTP dates use `httpdate`, including obsolete input formats,
and format as IMF-fixdate. The caller must establish that a date is a strong
validator. Multipart assembly and conditional evaluation remain caller policy.
`tests/vectors/range_vectors.json` pins these rules for Rust; Python and Deno do not
yet have copies. Decimal positions are strings so JavaScript never rounds them.
The [HTTP rules index](docs/http-rules.md) lists the shared rules and their vector coverage.

**Transport API change:** `HttpResponse::body` is now an owned `HttpBody`, and
`HttpResponse` no longer implements `Clone`. Canned responses migrate from
`body: bytes` to `body: bytes.into()`. Real transports must return headers and
`HttpBody::from_reader(reader)` before collecting the response, and stop reads
when the reader is dropped. The reader uses `futures_io::AsyncRead + Send`, with
no required executor or HTTP client. Direct consumers can call `into_reader()`
for incremental reads or `collect(limit)` for bounded collection.

Endpoints still return core's buffered `Representation`, collecting at most
8 MiB by default. `space_with(transport, max_response_bytes)` sets another limit
for all mounted endpoints; `space(transport)` keeps the default. Individual
endpoints use `HttpEndpoint::with_max_response_bytes(limit)`. These endpoints
return an already buffered representation, so core does not charge this collection
to the run’s separate `urn:cap:stream:memory:<bytes>` pool. A memory grant does
not raise the HTTP limit. Collection counts actual bytes regardless of `Content-Length`,
probes at most one extra byte, and returns typed `OverBudget` on overflow. HEAD,
redirects, and error statuses drop bodies unread. A bounded collector cannot
undo allocation inside a transport that buffers first: hosts must adopt the
reader seam to bound their network reads.

## Authorization headers and base64

Two plain-function modules, usable without mounting anything, are the ecosystem's
one implementation of what every HTTP caller needs, so no module formats a
`Basic` header or encodes base64 by hand:

```rust
use ikigai_http::auth;

// RFC 7617: UTF-8, refusing a `:` in the user id and any control character.
let value = auth::basic("Aladdin", "open sesame")?;
assert_eq!(value.as_str(), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");

// RFC 6750: the token must be a b64token.
let value = auth::bearer("mF_9.B5f-4.1JqM")?;

// An incoming value: the scheme, case-insensitive, and the credentials after it.
assert_eq!(auth::scheme("bearer tok"), Some((auth::Scheme::Bearer, "tok")));

// RFC 4648 base64, standard alphabet, padded, canonical.
assert_eq!(ikigai_http::base64::encode("foobar"), "Zm9vYmFy");
// RFC 4648 base64url, URL-safe alphabet, unpadded, canonical.
assert_eq!(ikigai_http::base64::encode_url([0xfb, 0xff]), "-_8");
assert_eq!(ikigai_http::base64::decode_url("-_8").unwrap(), [0xfb, 0xff]);
```

A built `Authorization` prints as `Authorization(Basic <redacted>)` in `Debug` and
has no `Display`, and a refusal names the rule, never the credential. The behavior
is pinned by `tests/vectors/auth_vectors.json`, hand-written from the RFCs; the
Python and Deno faces pin a byte-identical copy.

## Egress rules: where a secret may be sent

Step 1 of the egress credential door ([`docs/egress-credentials.md`](docs/egress-credentials.md),
ledger #5305). A rule says that the secret `urn:secret:<name>` may be placed in one position of
a request (`Authorization` as Bearer or Basic, one header, or one query parameter) to one exact
host and port over `https`, with a set of methods, under one path prefix, inside a validity
window. The rules read and send no secret: the egress door (next section, ledger #3745) does,
and calls `egress::covers` to decide.

```rust
use std::sync::Arc;
use ikigai_http::egress::{rule_space, MemoryRuleStore, Review};

// A host keeps the rules where it likes; MemoryRuleStore keeps them in memory.
let rules = rule_space(Arc::new(MemoryRuleStore::new()), Review::SecondPerson);
```

| IRI | Verbs | Requires |
|---|---|---|
| `urn:http:egress:rule:id:{id}` | `source`; `sink` (create, or replace with `version=`); `delete` | `urn:cap:egress:rule:read`; `urn:cap:egress:rule:write` and `urn:cap:kernel:cut`, and a principal for `sink` |
| `urn:http:egress:rule:secret:{name}`, `urn:http:egress:rule:host:{host}`, `urn:http:egress:rule` | `source`: the rules for a secret, for a host, and all of them | `urn:cap:egress:rule:read` |
| `urn:http:egress:proposal:digest:{digest}`, `urn:http:egress:proposal` | `source`: pending proposals | `urn:cap:egress:rule:read` |
| `urn:http:egress:approval:digest:{digest}` | `sink`: approve one proposal | `urn:cap:egress:rule:approve`, `urn:cap:kernel:cut`, a principal |

- **Versions.** A create fails with `Conflict` when the id exists; a replace names the version
  it replaces, or fails with `Conflict`. Two writers who read the same version end with one
  winner and one `Conflict`.
- **A second person is proven, never typed in.** A write that widens (a new rule, host, port,
  method, secret or placement, a path the old prefix did not cover, a longer window, `echo`
  moving to `redact`) is kept as a proposal and changes nothing. Another principal approves it
  by its digest with a request of their own, and the stored rule's `approver` is that
  request's principal. A rule's text may not carry `approver`, `writer`, `approval` or
  `version`. The proposer cannot approve their own proposal, and a capability without a
  principal can neither propose nor approve.
- **One operator.** `Review::SingleOperator`, off by default, applies a widening write at once,
  and the stored rule says `approval: single-operator` with no approver.
- **Approval is for the last widening.** A write that does not widen applies at once and keeps
  the stored rule's `approval` and `approver`: every later write only kept or narrowed what
  that approval let through. `writer` is always the principal of the write that made the
  version.
- **What "a second person" proves.** The check proves a second *principal*. A person who holds
  two principals, or who runs an agent with a principal of its own, can approve their own
  proposal. Give each person one principal, and grant `urn:cap:egress:rule:approve` with that
  in mind. Principals are compared as exact text, so mint one spelling per principal.
- **Pending proposals.** Nothing limits how many are pending, and nothing removes one except
  applying it.
- **The store.** `RuleStore::put` must be atomic across every process sharing the store, and
  `remove` must keep the id's highest version so versions never repeat. A store keeps a rule as
  `StoredRule::to_json` and reads it back through `StoredRule::from_json`, which checks it
  again. `writer`, `approval` and `approver` are only as true as the store.
- **Scheme.** `covers` does not judge the scheme: the caller refuses anything but `https`
  before asking. A `Rule` only comes from `Rule::from_json`, so every rule has passed its
  checks.
- **Matching.** Hosts and paths are matched by the `urn:cap:net` ACL's own code: hosts in
  canonical form, paths by whole segments on both readings. A rule host is never a glob. A rule
  path holding a character a URL always escapes (non-ASCII, `"`, `<`, `>`, a backtick, `{`,
  `}`) is refused, since it could never match a request.
- **Caching.** Rule reads and listings are cached and recomputed after any write that touches
  them. Proposals are never cached.

## The egress door: send a secret without holding it

Step 2 of [`docs/egress-credentials.md`](docs/egress-credentials.md) (ledger #3745). An agent
sends `urn:secret:<name>` where a credential goes; the door checks the agent's grant and the
rules, puts the real value on the request at the wire, and answers without the value reaching
the agent, an error, the cache or a log.

| IRI | Verb | Requires |
|---|---|---|
| `urn:http:egress:get`, `:head`, `:post`, `:put`, `:patch`, `:delete`, `:propfind`, `:report` | the method's own verb, as `urn:http:*` | `urn:cap:net:*`, `urn:cap:secret:use:*`, `urn:cap:principal:*`, plus `urn:cap:kernel:cut` for POST, PUT, PATCH and DELETE |

- **Where a reference goes.** The whole `authorization=` value (a Bearer or Basic rule), a
  whole header value in `headers=` (a header rule), or a whole query parameter value of an
  `https` URL (a query rule). A reference anywhere else, inside a longer value, two references,
  a literal credential in the same position, `max_age=`, a URL that is not `https` or that
  carries a user name or password, a range request (`range=`, `if_range=`, or `Range` or
  `If-Range` in `headers=`), and a control character in any header argument or `headers=`
  line are refused with `InvalidArgument`. Bodies are never a placement.
- **Order of checks.** The use grant `urn:cap:secret:use:<name>` (an exclusion
  `urn:cap:secret:use:-<name>` refuses it) and a principal come first, before any rule or
  secret is read: a caller without them gets the same `Denied` whether or not the rule or the
  secret exists. Then the one covering rule (none naming the secret: `NotFound`; none
  covering: `Denied`; two covering: `Conflict`), then the net ACL, then the `sending` line,
  and only then the value. The rules are read once per call: every redirect hop is judged
  against the rule read at the start, so a rule removed while a call follows a redirect
  still covers that call.
- **Headers that change the method or address are refused.** A rule judges the method,
  host, port and path, and some servers let a header replace the method or the path. The
  door refuses (`InvalidArgument`, before any rule or secret is read and before anything is
  sent) a `headers=` line named `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`, `X-Original-URL` or `X-Rewrite-URL`, in any case and with `_` for
  `-`. The refusal names the header, never its value: send the real method or address
  instead, under a rule that allows it. A rule that places a secret in one of these headers
  is refused when written; one stored earlier is refused at each use, with a sentence that
  says to rewrite it. The plain `urn:http:*` endpoints send these headers as before.
  **Not detected:** a server's own custom override header, and an override in the query or
  body (such as `_method`); a rule for an origin that honors one still grants what it can
  reach.
- **Placement.** Through `auth::bearer` and `auth::basic`, or as the header's value, or
  percent-encoded into its query parameter, leaving every other byte of the URL as written
  (empty pieces such as `a=1&&b=2` and a trailing `&` included). A
  value shorter than 16 bytes, not UTF-8, or that the helper refuses is `Conflict`.
- **Redirects.** Only GET and HEAD, only to `https` on the same host and port, only to a path
  the same rule covers, and never under a query rule. Everything else is `Denied` and nothing
  is sent to the target.
- **Echoes.** The door asks for `Accept-Encoding: identity`, refuses a compressed answer, and
  withholds (`Conflict`) a part of a representation (HTTP 206 or any `Content-Range`) and,
  except for HEAD, an answer whose `Content-Length` differs from the bytes that arrived. It
  scans the headers and the whole collected body for the value and for its base64 and a Basic
  value's credentials, in both base64 alphabets with and without padding, and by the base64
  characters that depend on the value alone, so base64 of the value with other text before
  or after it is found too (under `echo: redact` the partial character at either end is
  replaced with it), each in any
  spelling: percent escapes in either case for any subset of characters, every JSON escape
  (`\/`, `\uXXXX`), and HTML character references. Under `echo: refuse` (the default) the
  answer is withheld with `Conflict`, saying the request was sent; under `echo: redact` each
  occurrence becomes `[redacted urn:secret:<name>]` and the type carries
  `egress-redacted=<count>`, and an answer where an occurrence cannot be replaced exactly (two
  overlap) is withheld. Every error the door returns is scrubbed the same way. What the scan
  does not find is listed in the design ("Where the build differs", item 14).
- **Never cached.** Every answer and every failure keeps `Always`, so every use reaches the wire
  and is logged. A composition that catches a door failure is never served a stale fallback:
  "no egress rule names" (`NotFound`) hangs from `urn:http:egress:rule-set:secret:<name>`,
  which a rule written through the rule endpoints (`egress::rule_space`) for that secret
  cuts. A host that writes to its `RuleStore` directly must cut
  `urn:http:egress:rule-set:secret:<name>` itself, which matters most on a kernel with no
  clock; a secret absent from the store is `Conflict`
  and an origin's 404 or 410 is `Refused`, both of which core never caches for a caller that
  catches them, with or without a clock.
- **Thread names.** A write cuts the golden thread of the URL as the caller wrote it, with
  the reference in it, so a cut listener never hears a placed value.
- **Logged, or not sent.** Each use writes a `sending` line before the value is fetched and a
  final line after (`ok`, `redacted`, or the error's kind, with `status=` whenever the origin
  answered, on an error too). If the `sending` line cannot be
  written, nothing is fetched or sent; if the final line cannot, the answer is withheld.
- **The value.** `Secret` has a redacted `Debug` and no `Display`. It is **not wiped when
  dropped**: no crate in this crate's dependency graph wipes memory, and this crate does not
  write its own.

A host mounts none of this until it supplies all three seams: `door_space` takes a
`RuleStore` (the same one it mounts `egress::rule_space` over), a `SecretSource` and an
`EgressAudit`, beside its `HttpTransport`. `ikigai_http::space` mounts no door. A complete
host:

```rust
use std::sync::{Arc, Mutex};

use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Request, Result, Verb};
use ikigai_http::egress::{
    door_space, Approval, EgressAudit, MemoryRuleStore, Rule, RuleStore, Secret, SecretSource,
    UseLine,
};
use ikigai_http::{HttpRequest, HttpResponse, HttpTransport};

// 1. The secret source. A real host adapts `ikigai_secret::Backend::get`; this one holds
//    one value, which the door alone ever reads.
struct Keystore;
impl SecretSource for Keystore {
    fn get(&self, name: &str) -> Result<Option<Secret>> {
        Ok((name == "github-token").then(|| Secret::new(b"an-example-token-value".to_vec())))
    }
}

// 2. The audit. A real host adapts ikigai-log's `LogHandle::write` and answers an error
//    when it answers `Ok(None)` (no segment open): then nothing is sent.
#[derive(Default)]
struct Log(Mutex<Vec<String>>);
impl EgressAudit for Log {
    fn write(&self, line: &UseLine) -> Result<()> {
        self.0.lock().map_err(|_| Error::Unavailable("log".into()))?.push(line.to_string());
        Ok(())
    }
}

// 3. The transport: the host's HTTP client, which never follows redirects itself.
struct Client;
#[async_trait::async_trait]
impl HttpTransport for Client {
    async fn send(&self, request: HttpRequest) -> std::result::Result<HttpResponse, String> {
        // The value is on the request here, and only here.
        assert_eq!(request.headers.iter().find(|(k, _)| k == "Authorization").unwrap().1,
                   "Bearer an-example-token-value");
        Ok(HttpResponse { status: 200, headers: vec![], body: b"[]".to_vec().into() })
    }
}

// The rules: the same store a host mounts `egress::rule_space` over, so rule edits
// (approved by a second person) take effect on the next use.
// A rule put straight into a `RuleStore`, as here, cuts no golden thread: on a kernel
// without a clock, a "no egress rule names" failure cached before this put stays until
// the host cuts `urn:http:egress:rule-set:secret:github-token` itself. A rule written
// through `egress::rule_space` cuts it.
let rules = Arc::new(MemoryRuleStore::new());
rules.put(
    Rule::from_json(br#"{"id": "github-api-read", "secret": "urn:secret:github-token",
        "placement": {"authorization": "bearer"}, "host": "api.github.com",
        "methods": ["GET", "HEAD"], "path": "/repos/ikigai-rs"}"#).unwrap(),
    None, "urn:agent:brian", Approval::SingleOperator,
).unwrap();

// All three seams, or no door.
let log = Arc::new(Log::default());
let kernel = Kernel::new(Arc::new(door_space(Arc::new(Client), rules, Arc::new(Keystore), log.clone())));

// The agent holds a use grant, a net grant and a principal; never the value.
let agent = Capability::scoped([
    "urn:cap:secret:use:github-token",
    "urn:cap:net:api.github.com",
])
.with_principal("urn:agent:triage")
.unwrap();
let get = Request::new(Verb::Source, Iri::parse("urn:http:egress:get").unwrap())
    .with_arg("url", ArgRef::Inline(b"https://api.github.com/repos/ikigai-rs/ikigai-http/issues".to_vec()))
    .with_arg("authorization", ArgRef::Inline(b"urn:secret:github-token".to_vec()));
let answer = futures::executor::block_on(kernel.issue(get, &agent)).unwrap();
assert_eq!(answer.bytes, b"[]");

// One reservation and one final line, with no value in either.
let lines = log.0.lock().unwrap();
assert_eq!(lines.len(), 2);
assert!(lines[1].ends_with("outcome=ok status=200"));
```

## OAuth 2 access tokens through the door (feature `oauth`)

Off by default; turn it on with `features = ["oauth"]` (ledger #4245). An OAuth 2 access
token is a secret with an expiry: a `TokenSource` obtains it from the token endpoint, keeps it
until shortly before it expires, and hands it to the egress door as the door's `SecretSource`.
A caller names it like any other secret (`authorization=urn:secret:billing-api`) and needs the
same grant to use it (`urn:cap:secret:use:billing-api`); a caller without the grant is refused
before any token is requested, and no caller ever receives the token.

The protocol is the [`oauth2`](https://crates.io/crates/oauth2) crate's, 5.0 with its default
features (and so `reqwest`) off. Every token request goes over the host's `HttpTransport` to
the exact `https` token endpoint the host configured, follows no redirect, and its body and
answer never reach a log line, an error or the caller.

```rust,ignore
use ikigai_http::oauth::{Grant, MemoryRefreshTokenStore, TokenClient, TokenSource};

let tokens = TokenSource::new(host_secrets, transport.clone(), rules.clone(), clock)
    // Client credentials: the client secret `urn:secret:billing-client-secret` goes in the
    // Basic header, only where an egress rule lets it go (POST to the token endpoint, as
    // the Basic password of this client id).
    .with_client("billing-api", TokenClient::new(
        "https://auth.example.com/oauth/token", "billing-agent", Grant::ClientCredentials)?
        .with_client_secret("billing-client-secret")
        .with_scopes(["invoices:read"]))
    // Refresh token with rotation: the refresh token lives in a store the host provides.
    .with_client("calendar", TokenClient::new(
        "https://auth.example.com/oauth/token", "calendar-agent",
        Grant::RefreshToken { store: refresh_store, name: "calendar-refresh".into() })?);
let door = egress::door_space(transport, rules, Arc::new(tokens), audit);
```

- **Grants in this build:** client credentials, and refresh token with rotation. A person
  signs in for the first refresh token with the device grant (RFC 8628) or the authorization
  code grant with PKCE (S256 only); see [Signing a person in](#signing-a-person-in-ledger-5371).
  There is no implicit and no password grant (RFC 9700), and there will be none.
- **The client secret's egress rule.** The client secret is sent only where exactly one rule
  lets it go: `{"authorization": "basic", "user": "<client id>"}`, `POST`, the token
  endpoint's host and path. The rule's `user` must hold the client id **in form encoding**,
  as RFC 6749 section 2.3.1 has it sent: `a b` is `a+b`, `a@b` is `a%40b`. When no rule
  matches and the form differs from the client id, the refusal names the form. **Never grant a
  caller the use of a client secret** (`urn:cap:secret:use:<client secret>`): through the door
  that caller could ask the token endpoint themselves and read the access token in its answer.
  The rule is for the token source alone.
- **Renewal.** A token is renewed one minute before its `expires_in` (at most half its
  lifetime; `TokenClient::with_renew_before`), and one without `expires_in` is kept five
  minutes (`with_assumed_lifetime`). However many callers ask at once, one request is made.
  A request, once started, belongs to the client, not to the caller who started it: a caller
  who hangs up (a timeout, a closed connection) leaves it for the next caller to carry on, so a
  refresh token the server rotated is still stored. Nothing is spawned. Such a request can be
  collected hours later, so a token's lifetime, and a `Retry-After`, count from when the
  request was **sent**, not from when its answer is read: a token already due for renewal when
  it is collected is not handed out, and that use asks again, once.
- **A busy token endpoint.** A 429 or any 5xx, whatever its body, answers `Unavailable`:
  the token endpoint is busy or failing (with the status), try again later. With a
  `Retry-After`, no use asks again before then, for at most five minutes; each use in between
  answers the same sentence and sends nothing.
- **Dropping a held token: `TokenSource::forget(name)`.** The client keeps a token until
  shortly before it expires. A host calls `forget` when the API answers 401 because the token
  was revoked, and after a different person signs in (with their refresh token in the store),
  so the next use asks the token endpoint again. It never touches the refresh token, and does
  not start a stopped client (`resume` does). The door does not call it by itself on a 401:
  a caller could then cause token requests at will.
- **`forget` and `resume` supersede a running request.** A request left by a caller who hung
  up may still be running when the host calls either. It is marked superseded: it runs to its
  end, so a refresh token it rotates is stored only while the store still holds the old one,
  but its token is neither held nor handed out, and its failure (`invalid_grant`, or a
  `replace` that answers `false` because the store now holds a new sign-in's token) does not
  stop the client. Every caller waiting for it, and every caller who arrives before it ends,
  waits for it to end and then asks again; two requests never run at once for one client. A
  `Retry-After` it brings is still kept. After a new sign-in, a host puts the new refresh token
  in the store and calls `resume` and `forget`.
- **Refresh tokens are the host's to keep.** A host provides a `RefreshTokenStore`: `read`;
  `replace(name, old, new)`, which replaces the old token with the new one in one step only if
  it is still the old one; and `store(name, new)`, which puts a signed-in person's first
  refresh token there whatever is there (required, with no default). `MemoryRefreshTokenStore`
  keeps tokens in memory. **Without a
  durable store, a restart loses the rotated refresh token:** the host loads the old one
  again, which the server has already seen used, so the server refuses it, the client stops,
  and a person must sign in again. A durable store's `replace` must be atomic (a
  compare-and-swap in one transaction).
- **Only one process may refresh a given refresh token.** Two processes sharing one refresh
  token can both send it at the same moment; the server sees the second use as a reuse,
  refuses it, and may revoke the token. `replace` finds out the other process won only after
  both were sent. Give each process its own sign-in, or let one process alone refresh.
- **A refresh token no longer accepted stops the client.** When the server answers
  `invalid_grant`, the sentence says the refresh token "is no longer accepted: it expired, was
  revoked, or was used twice" (RFC 6749 gives that answer for all three). When another user of
  the store replaced it meanwhile, the sentence says so. Either way every use answers
  `Conflict` with a sentence that says a person must sign in again and should revoke the
  client's tokens if they did not expect this. After a person signs in and the host stores the
  new refresh token, `TokenSource::resume` starts the client again (and supersedes a request
  still running with the old one, as above).
- **A lost answer can still stop the client.** If the connection breaks after the server
  rotated the refresh token but before its answer arrived, the new refresh token is never
  seen and the old one is spent: the next refresh is refused, the client stops, and a person
  signs in again.
- **Refused:** a token type other than Bearer; a server that requires DPoP (RFC 9449), with a
  sentence that says so (DPoP is ledger #4247); an egress rule that would put the token in a
  query parameter (RFC 9700 keeps access tokens out of URLs).
- **What the door needed:** `SecretSource::obtain`, an async method whose default calls `get`,
  so a source can fetch a value before handing it over. A host's existing `SecretSource`
  compiles unchanged.

### Signing a person in (ledger #5371)

A refresh token client needs a first refresh token: a person signs in through
`oauth::SignIn`, built over the same `Arc<TokenSource>` and the client's name. The protocol
is `oauth2`'s; this crate carries it over your transport, checks the answer and keeps what is
open. Neither your caller nor an error ever sees a token, a code, a verifier or a device code.
On success the refresh token is in the client's `RefreshTokenStore` (through its `store`
method), a stopped client has started again, and an access token it held for someone else is
dropped. A token that is not a Bearer token is refused at sign-in, with the same sentence as
for DPoP, and nothing is stored. An answer with no refresh token is refused: ask for the scope
that brings one (often `offline_access`). When your store fails, the error says to repair it
and sign the person in again.

**A terminal host (the device grant, RFC 8628):**

1. `let sign_in = SignIn::new(tokens.clone(), "billing-api")?.with_device_url("https://auth.example.com/oauth/device")?;`
   **The client must be public: a client with a client secret is refused** (`InvalidArgument`)
   before anything is sent. Use the authorization code grant for a confidential client.
2. `let started = sign_in.start_device().await?;` An answer is refused before it is used when
   its `interval` is longer than `MAX_DEVICE_INTERVAL` (60 seconds), its code lives longer
   than `MAX_DEVICE_LIFETIME` (one hour), a verification address is not `https`, or the user
   code is empty, longer than `MAX_USER_CODE_CHARS` (64), or holds a character other than
   visible ASCII or a space. A failure names the device
   authorization endpoint.
3. Show the person `started.verification_uri()`, `started.user_code()` and how long it is
   valid (`started.expires_in()`). `verification_uri_complete()` is the address with the code
   in it, for a QR code. Both addresses are parsed `Url`s.
4. `sign_in.wait(&started, |d| your_runtime_sleep(d)).await?;` The library polls; your sleep
   does the waiting and your clock ends it when the code expires, counted from
   `start_device`. A wait is never shorter than the current interval: the server's
   `interval`, five seconds more at each `slow_down`, and twice as long after a poll that
   failed at the transport, up to a minute (a longer interval stays as it is), so a person
   who approves while the network is down is noticed soon after it is back. A 429 or 5xx with a `Retry-After` waits at least that long (at
   most five minutes). Each wait is at least one second and at most the time left. A
   redirect at the token endpoint ends the wait at once (`Denied`). A sign-in
   being waited on still counts against `with_max_open`. Dropping the future abandons the
   sign-in, gives its place back and changes nothing else. A `DeviceSignIn` works only
   with the `SignIn` that started it.
5. On `Ok(())` the client is ready. A person who said no answers `Denied`, an expired code
   `Conflict`; start again.

**A web host (the authorization code grant with PKCE, S256 only):**

Start a sign-in only for a person your host has already admitted (logged in to your own
application, say). The same advice keeps one caller from filling every open place: each
start takes one of the `with_max_open` places until it ends or expires, so an anonymous
caller who could start sign-ins at will could keep others from starting theirs.

1. `let sign_in = SignIn::new(tokens.clone(), "billing-api")?
   .with_authorization("https://auth.example.com/oauth/authorize", "https://app.example.com/signed-in")?
   .with_issuer("https://auth.example.com", true);` The redirect is the exact address
   registered at the server (`https`, or `http` on a loopback address for a native app),
   written as it is sent: an address the URL standard would rewrite, such as
   `https://app.example.com` (sent as `https://app.example.com/`), is refused with the form to
   use. The authorization endpoint may carry its own parameters (`audience`, `prompt`), but
   none that the request sets (`REQUEST_PARAMETERS`: `state`, `redirect_uri`,
   `code_challenge_method` and the others), which would then appear twice. Behind a proxy, build it from your public name, never from the `Host` the proxy
   forwards. Pass `true` when the server's metadata has
   `authorization_response_iss_parameter_supported`.
2. `let auth = sign_in.authorize()?;` A confidential client's secret must have its egress
   rule now; a missing one is refused here, before the person signs in. Keep `auth.state()`
   for this browser, in your own session for it or in a `__Host-` cookie
   (`Set-Cookie: __Host-signin_state=<state>; Secure; HttpOnly; SameSite=Lax; Path=/;
   Max-Age=600`), and redirect the browser to `auth.url()`. A browser accepts a `__Host-`
   cookie only from this exact host, with `Secure`, `Path=/` and no `Domain`; a cookie
   without the prefix can be set for the whole domain by a page on another subdomain, which
   then chooses the kept `state` and removes the binding to the browser. The library generates the
   `state` and the PKCE verifier; the verifier stays inside `SignIn`. A verifier from
   elsewhere goes through `authorize_with_verifier`, which checks it with
   `pkce::validate_verifier` first.
3. When the browser comes back to your redirect address, hand over the `state` from its
   cookie and the whole address it came back to:
   `sign_in.complete(&state_from_cookie, &full_request_url).await?;` and clear the cookie.
   Never take the kept `state` from the address that came back: doing that compiles and
   works, and removes the protection without a word. Behind a proxy, build the address for
   `complete` from your public name and the request's path and query; the address the proxy
   forwards is refused as another address. A second sign-in in the same browser replaces the
   cookie, so the first one is refused and holds its place until it expires.
   It is refused (`Denied`) before anything is sent when it came back to another address,
   a parameter appears twice, its `state` is missing or is not the one from the cookie (then
   nothing is closed), the sign-in expired, or its `iss` names another server or comes when
   no issuer is configured (RFC 9207). Once the `state` matches, the sign-in is closed, so a
   code is exchanged once; a failure after that says to start the sign-in again.
4. Show the person a page of your own saying they are signed in, or the sentence of the
   error. This crate builds no page.

**Two authorization servers need two redirect addresses** when one of them sends no `iss`
(RFC 9700, section 4.4): without `iss`, the redirect address is what tells the answers apart,
so a mix-up attack can pass one server's answer off as the other's. Give each server its own
redirect address and its own `SignIn`.

An abandoned sign-in is forgotten after its time (the code's life for the device grant, ten
minutes by default for the code grant, `with_code_lifetime`), also at each new start, and at
most 16 are open at once (`with_max_open`), checked and taken under one lock; another start
answers `Unavailable` until one ends. A device sign-in counts from `start_device` until its
`wait` ends or is dropped, so the limit holds for a host that waits at once.

One `SignIn` holds one person's token under the client's name, so a second person who signs
in through it replaces the first; a host with many people needs one client for each of them.

## Conformance

The module **passes
[`ikigai-conformance`](https://github.com/ikigai-rs/ikigai-conformance)**
(`tests/conformance.rs`): every action fires against a loopback origin on an
ephemeral port, through the smallest transport that keeps the "never follow a
redirect" contract. Two walks: over a response with no freshness signal
`http-get`/`http-head` are declared **live** and held to it (a web read is live by
default — the polarity that catches a fresh read quietly becoming cached), and
over a `Cache-Control: max-age` response the same two are declared **cacheable**
and held to a cache hit under the URL's golden thread. What the suite cannot see
is pinned beside it: under no grants — or a grant on another host — every verb is
a typed `Denied` before any socket opens (the origin counts its connections); a
redirect to a host outside the allowlist dies at the ACL before the hop; an
`ETag` alone leaves a read live (no conditional revalidation exists); and each
deprecated name answers exactly as its new one on every verb (the suite walks the
catalog, which lists only the new names, so it never sees an alias). The WebDAV
pair is pinned against the origin too: the method token, the XML body and the
`Depth` header reach the wire, a `207` is the result, two calls are two requests,
a cached GET of the same URL survives, and a redirect is refused.

`space(transport)` carries **no name of its own**, and the suite holds it to that
(`SPACE-NAME`, declared host-named). It is instance-built: its doors close over
the transport the host hands it, and a space's name is a cache claim (same name,
same doors), so only the host knows which instance it is and the host names it.

Every check runs, `NAMES` included (it was skipped through 0.1.x, while the
camelCase ids waited for the coordinated rename). One check is waived, and the
printed report says why: `OUTPUTS` is waived **per endpoint** for the seven
actions that serve the origin's own `Content-Type` — `outputs` is a closed list
in core's `Description`, so there is nothing truthful to declare beyond
`application/octet-stream`, the type served when the origin labels nothing, and
enumerating types an origin might send would pass the check by lying. The waiver
is one check on seven ids, never the whole endpoint: `ENFORCED` and `CACHEABLE`
keep running on all eight. What it gives up is pinned by hand — the origin's label
passes through, an unlabeled response gets the declared fallback, and a label
with parameters is served as its bare media type.

The egress rule space passes too (`tests/egress_conformance.rs`), with every check running and
nothing waived: all seven endpoints, the rule and its three listings declared **cacheable**,
the two proposal reads declared **live**, and `ENFORCED` and `AUTHORITY` clean, so every scope
an action declares is the scope it enforces. What the suite cannot see (self-approval, stale
versions, two writers at once, cuts) is in `tests/egress_rules.rs`.

## Accessibility

What this crate emits that people read (failures of a request, header and range errors, egress
rule refusals and answers), the
rules that text follows and how to report a barrier are in [ACCESSIBILITY.md](ACCESSIBILITY.md).

## License

MIT OR Apache-2.0.
