# The egress credential door

Status: **built.** Step 1 (ledger #5305) is the egress rules, in `src/egress.rs`: the rule
atom and its listings, `RuleStore` with an in-memory store, `egress::covers`,
`egress::widening`, and widening writes approved by a second person's own request (the PR 63
rework kept the approval across writes that do not widen, cut cached reads before an approval
withdraws its proposal, closed the public types, and stated what the second-person check
proves and what a `RuleStore` must guarantee). Step 2 (ledger #3745) is the door, in
`src/egress/door.rs`: `urn:http:egress:{method}`, mounted only by
`egress::door_space(transport, rules, secrets, audit)`, with the `SecretSource` and
`EgressAudit` seams, over the plain endpoints' send path (extracted from
`HttpEndpoint::invoke` into `HttpEndpoint::send`, which takes a redirect policy and a cache
policy). Its tests are `tests/egress_door.rs`, named by the numbers below. The design was a
spike (ledger #3751). Brian accepted its thirteen decisions on 2026-12-27, with one change, to
decision 12 (see "Decisions, as accepted"). `tests/egress_facts.rs` still pins two behaviors
of the plain endpoints that the door overrides.

### Where the build differs from this design

Read on 2026-12-27 against ikigai-core 0.5.19, ikigai-secret 0.6.0 and ikigai-log 0.16.0.

1. **Two covering rules are refused.** The design did not say which rule wins when two cover
   one request (a bearer and a basic rule both fill `Authorization`, and their `echo` may
   differ). The door refuses with `Conflict`, naming both rule ids, before the secret is read.
2. **The 16-byte minimum is checked at use only** (`Conflict`), not when a rule is created:
   `rule_space` holds no `SecretSource`, and a secret can be rotated after its rule exists.
3. **An exclusion is checked by the door itself.** `Capability::allows` (core 0.5.19) answers
   `true` for `urn:cap:secret:use:NAME` even when the capability also holds
   `urn:cap:secret:use:-NAME`; it only refuses to grant the exclusion scope itself. The door
   refuses a held exclusion explicitly. (The "use capability" section's claim that the
   exclusion "keeps working" through `allows` alone does not hold at 0.5.19.)
4. **When the lines are written.** The `sending` reservation is written after the rule and
   the net ACL (steps 3 and 4) and before the secret is fetched, so a use that cannot be
   logged fetches nothing either. A refusal at step 3 or 4 writes one final line and no
   reservation. A refusal of the arguments (step 1) writes no line, like step 2. If the final
   line cannot be written after a send, the answer is withheld with `Endpoint`.
5. **Echoes in headers.** Under `echo: refuse` an echo in any response header withholds the
   answer. Under `echo: redact` only the body is redacted; an echo in `Content-Type` (the one
   header a caller sees, as the answer's type) is still refused, and other headers never reach
   the caller.
6. **Redirects** also refuse a target carrying a user name or password. Text the shared send
   path writes (too many redirects, a body-sending method's redirect) reaches the caller with
   its backticks dropped.
7. **Arguments.** Every argument must be inline (a stored-content argument is refused,
   because the door must search it). A caller's `Accept-Encoding` is replaced by `identity`.
   A call with no reference is `InvalidArgument`. A `SecretSource` error is reported as "the
   secret store could not be read" and its text dropped.
8. **Conformance (test 12)** declares GET and HEAD `live`; `ikigai-conformance` 0.16.0 holds
   `live` to cacheable verbs only and refuses it on a write. The writes are never cached
   either: every door answer keeps `Always` (test 6).
9. **The value is not wiped when dropped.** No crate in this crate's dependency graph wipes
   memory (`zeroize` is not in it), so `Secret` only redacts its `Debug`. `HttpRequest`'s
   `Debug`, which the door's placed value passes through on its way to the transport, now
   names the URL without its query or userinfo and the headers by name only.
10. **Rules are read with `RuleStore::all`** on every use and filtered by secret. That is fine
    for a few hundred rules; a by-secret read, with a default body, waits for a measurement.
    **A rule is read once per call:** every redirect hop is judged against the rule read at
    step 3, so a rule removed or narrowed while a call follows a redirect still covers that
    call. The next call reads the store again.

The first review of PR 64 (2026-12-27) added these; each has a test in
`tests/egress_door.rs` named `rework_NN_…`, and test 3 runs over every one of them.

11. **No range requests** (rework 1). The echo scan sees only the part an origin returns, so
    `range=bytes=0-24` and then `range=bytes=25-200` against an endpoint that echoes the
    credential would return it in two halves, each too short to recognize. The door does not
    describe `range` or `if_range`, refuses them as arguments and refuses `Range` and
    `If-Range` lines in `headers=` (`InvalidArgument`), and withholds any HTTP 206 answer and
    any answer carrying `Content-Range` (`Conflict`), under `echo: refuse` and
    `echo: redact` alike.
12. **The golden thread is the caller's URL** (rework 2). The shared send path takes the
    thread name apart from the URL it sends. The door passes the URL as the caller wrote it,
    with the reference, so a write under a query rule cuts
    `https://…?key=urn:secret:NAME` and a cut listener never hears the placed value.
13. **Userinfo and control characters** (reworks 3 and 9). A `url` with a user name or
    password is refused with `InvalidArgument` before the gate, since some HTTP clients turn
    it into a second `Authorization` header. A control character (tab included) in
    `accept`, `authorization`, `content_type` or any line of `headers=` is refused with
    `InvalidArgument`.
14. **The scan matches every common spelling** (reworks 4 and 2.1). The needles are the raw
    value, its base64 and a Basic value's credentials, each in the standard and URL-safe
    alphabets, with and without padding. Base64 of a text of `n` bytes is also matched by the
    characters that depend on that text alone, `floor(8n / 6)` of them, so base64 of the value
    with anything after it (`base64(value + "}")`) is found; and the same for the text
    starting 1 or 2 bytes into a base64 group (the characters from `ceil(8k / 6)` to
    `floor(8(k + n) / 6)` of the encoding at offset `k`), so base64 of the value with anything
    before it is found too. Under `echo: redact` the replaced span takes in the character at either
    end that still holds bits of the value (up to 4), and an exact standalone encoding is
    replaced whole, padding included. Each needle matches with every character in any of these
    spellings, mixed freely: itself; its UTF-8 bytes as percent escapes in either case (any
    subset of characters escaped, `+` for a space); a JSON escape (`\"`, `\\`, `\/`, the short
    control escapes, `\uXXXX` in either case, surrogate pairs); `\xNN` in either case, for a
    byte (C) or a character up to U+00FF (Python, JavaScript), and `\u{...}` (Rust,
    JavaScript, Swift), any number of leading zeros; an HTML character reference: decimal or
    hex in either case with any number of leading zeros, with or without the semicolon
    (without it, also when more digits follow: the reference then ends after the first
    digits whose value is the character, so `&#x2d4f` is `-` and `4f`), or one of HTML's named references to an ASCII character (`&amp;`, `&AMP;`, `&commat;`,
    `&bsol;`, `&excl;`, `&dollar;`, `&lpar;`, `&Hat;`, `&grave;`, `&verbar;`, and the rest of
    that list, plus `&nbsp;`), case-sensitive as HTML reads them, the legacy `&amp`, `&AMP`,
    `&lt`, `&LT`, `&gt`, `&GT`, `&quot`, `&QUOT` and `&nbsp` without the semicolon too
    (ledger #5347). The scan finds the places a spelling can start with a table of the bytes
    one can start with (a needle's first byte, `%`, `\`, `&` and `+`), and tries there only
    the needles that can start with that byte. A numeric reference or `\u{...}` is read once
    per place and each character compared with its value; a run of leading zeros is read
    once per scan, however many places read past it. It reads an answer in pieces of about
    131,072 steps (a character tried at a place, a byte of digits read, or 16 bytes passed
    over) and yields to the executor between them; a piece can stop inside a long run of
    zeros, and the next reads on from there. The longest a scan held its thread between
    yields, on every body `scan_timing` reads (8 MiB each, an i7-11800H, release build), is
    8 ms. A caller who leaves while the scan yields (its future dropped) leaves the
    `sending` line without a final one. That is still true to the audit: the `sending` line
    is written before the value is fetched and records that it was sent, which it was; the
    answer the scan had not finished reaches no one; and a reservation without a close
    already means a use whose outcome was not recorded, as after a crash, or after a caller
    who left while the request was in flight, which was possible before.
    The same matcher scrubs every error, so a refused redirect whose path spells the value
    partly percent-encoded is scrubbed too. Error text has its backticks dropped after the
    replacement and is scrubbed once more, so a value a backtick had split is replaced too.
    Under `echo: redact`, an answer where an occurrence cannot be replaced exactly (two
    occurrences overlap, or one is still found after replacing) is withheld with `Conflict`.
    **Still not detected:** an encoding applied twice (`%2541`, JSON inside a percent-encoded
    string); named HTML references to a character outside ASCII other than `&nbsp;`
    (`&eacute;`), a named reference without its semicolon other than the legacy ones above
    (`&sol` before a letter), a named one in another case than HTML's (`&SOL;`); the escapes
    of other languages (`\N{...}`, octal `\057`); base64 broken across lines (MIME line folding),
    base32, hex, UTF-16, quoted-printable, any other compression than the refused
    `Content-Encoding` (a gzip file served as `application/octet-stream`), a change of letter
    case, a value split by inserted characters, and anything derived from the value (a hash, a
    signature, a prefix shorter than the whole). An origin that wants to leak the credential
    can; the scan catches an origin that reflects it.
15. **A body cut short is withheld** (rework 5). For every method but HEAD, an answer whose
    `Content-Length` differs from the bytes collected is withheld with `Conflict` (a 304 is
    exempt: its length is the selected representation's).
16. **Caught failures are never cached stale** (rework 6). Core caches a fallback that a
    composition builds over a caught `NotFound`, hung from the failure's threads, unless the
    failure read something volatile; on a kernel with a clock the door's own clock read makes
    it volatile, and on one without a clock nothing does. So: "no egress rule names" stays
    `NotFound` and hangs from `urn:http:egress:rule-set:secret:<name>`, the thread every rule
    written through the rule endpoints (`egress::rule_space`) for that secret cuts. A host
    that writes to its `RuleStore` directly, outside the kernel, must cut
    `urn:http:egress:rule-set:secret:<name>` itself; this matters most on a kernel with no
    clock, where nothing else makes the cached fallback stale; **a secret absent from the
    store is `Conflict`** (the design said `NotFound`: no write the kernel sees creates a
    secret, so there is no thread to hang it from); and **an origin's 404 or 410 is `Refused`** (the plain endpoints'
    `NotFound`: under a credential a 404 can mean the credential may not see the resource).
    Core never caches a caller that catches `Conflict` or `Refused`, with or without a clock.
17. **The final line names the status on an error** (rework 7): `status=` is written
    whenever the origin answered, including a 401, 403, 404, 429 or 5xx and a refused
    redirect's 3xx.
18. **Query bytes** (rework 8). A query placement keeps every other byte of the query as
    written, empty pieces (`a=1&&b=2`) and a trailing `&` included.
19. **`urn:cap:principal:*`** is declared on every door action (rework 10), as the rule
    writes declare it, so the catalog says a principal is needed; the door still checks the
    principal itself after the use grant.
20. **Headers that change the method or address are refused** (ledger #5345, decided by the
    owner on 2026-12-27; rework 11 had only documented the gap). A rule judges the request
    line: the method, host, port and path. Some servers let a header replace one of them,
    so the door refuses, with `InvalidArgument` and before any rule or secret is read or
    anything is sent, a `headers=` line named `X-HTTP-Method-Override`, `X-HTTP-Method`,
    `X-Method-Override` (each replaces the method), `X-Original-URL` or `X-Rewrite-URL`
    (each replaces the path), compared ignoring case and with `_` read as `-`. The
    refusal names the header and says to send the real method or address under a rule
    that allows it; it never repeats the header's value. A rule that places a secret in
    one of these headers is refused when written (`Rule::from_json`); one stored before
    this reads back, and every use of it is refused with a sentence that says to rewrite
    the rule. The list, with a server that obeys each name, is `OVERRIDE_HEADERS` in
    `src/egress/door.rs`. The plain `urn:http:*` endpoints send these headers as before.
    **Not detected:** a server's own custom override header, and an override in the query
    or the body (such as `_method`, which Rails, Laravel and Spring's
    `HiddenHttpMethodFilter` read from a form). A rule for an origin that honors one of
    those still grants what it can reach.
21. **The door reads a secret through `SecretSource::obtain`** (ledger #4245). The design's
    seam was a synchronous `get`; an OAuth 2 access token must sometimes be fetched from a
    token endpoint over the host's asynchronous transport before it can be handed over. So
    `SecretSource` gained `obtain`, an async method whose default calls `get` and reports
    its error as before ("the secret store could not be read", text dropped). The crate's
    own `oauth::TokenSource` overrides it and may answer one of its own sentences
    (`Unobtained`), which never hold a token, a client secret or any part of a token
    endpoint's answer. A source outside the crate can only answer the store-unreadable
    error. Step 6 is otherwise unchanged: still after the `sending` line, so a token
    request is never made for a use that could not be logged.

## The problem

An agent that calls an API needs the API's credential, and today the only way to send one is
to hold it. The endpoints take the credential as an argument: `authorization=` or a line in
`headers=` (`src/lib.rs:1293-1317`). So the value sits in the caller's context, in its tool
arguments, in the request identity the kernel hashes and caches on, and in anything that logs
or echoes those. The crate docs already say what should happen instead and leave it open: "the
agent gets 'may call host X with credential Y', never the raw token. Credential lookup and
capability-gated injection remain host concerns" (`src/lib.rs:189-191`). `auth.rs` says the
same from the other side: "a caller reads them from `ikigai-secret` by name at call time and
hands them here" (`src/auth.rs:17-18`), so the caller has to hold the value.

This document designs the missing piece: an egress door. The caller sends a REFERENCE
(`urn:secret:<name>`) where the credential goes. The door checks the caller's use grant, finds
a rule that declares this secret for this host, method and path, fetches the value, places it
over TLS through the existing `auth` helpers, and answers without the value reaching the
caller's result, error text, cache or logs. Every use writes one log line. Prior art is fnox's
credential proxy (<https://fnox.jdx.dev>), which enforces this with same-user process
boundaries. This design uses kernel capabilities instead.

## What exists today, and what the design relies on

The table was first read in this repository at `ca4e663`, against ikigai-core 0.3.5,
ikigai-secret 0.4.0 and ikigai-log 0.11.0. It was read again on 2026-12-27 for ledger #5305,
against what this repository uses today: `ikigai-core = "0.5.7"`, which Cargo resolves to
ikigai-core 0.5.19, and the latest published ikigai-secret 0.6.0 and ikigai-log 0.16.0 (this
crate depends on neither). Line numbers move between releases, so the rows now name the
item (a function, a constant) and the version it was read at. One row was wrong at today's
versions and is corrected below: core now has a way for an endpoint to issue under authority
its caller lacks. The facts step 1 relies on (the net ACL's host and path matching, the
principal, exclusions, `allows` and `satisfies`, threads and cuts, ikigai-secret's name rule)
were each checked again and hold.

| Fact | Where | What the design does with it |
|---|---|---|
| Endpoints are gated by `urn:cap:net:<host>[:<port>][/<path>]`, checked against every hop. The check takes a host, port and path. It does not take a scheme. Hosts compare in canonical form (`normalize_host`), paths by whole segments and on two readings, as written and decoded. | `net_allows_port` and `HttpEndpoint::invoke` (`src/lib.rs`) | The door runs the same check under the caller's capability. Because the check cannot see the scheme, the door enforces `https` itself. |
| The endpoint, not the transport, follows redirects, and only for GET and HEAD. Body-sending methods refuse any 3xx. | `src/lib.rs:860-933`, test `mutating_methods_never_follow_redirects` (`src/lib.rs:3008`) | The door keeps that behavior and narrows it further (see "Redirects"). |
| On a cross-origin hop the endpoint strips `Authorization`, `Proxy-Authorization` and `Cookie`, and nothing else. A downgrade from `https` to `http` on the same host counts as cross-origin, so it is followed with those three headers removed. | `src/lib.rs:934-942`; tests `cross_origin_redirect_drops_credentials` (`src/lib.rs:2902`) and `redirect_credentials_follow_origin_boundaries`, case `http://a.example/` (`src/lib.rs:2932`) | Not enough for the door. A secret placed in a custom header or a query parameter would survive that strip, so the door refuses those redirects. |
| A GET that carries `authorization=` is cached like any other read. The credential is part of the request identity. | Pinned by `a_get_carrying_a_credential_is_cached_today` (`tests/egress_facts.rs`); freshness is applied at `src/lib.rs:1038-1045` | The door cannot reuse the read path as it is. It has to make its own answers uncacheable. |
| A transport failure's text goes into the error with the request URL cut down to its scheme, host, port and path. Its query, fragment and userinfo are removed (ledger #3767). The rest of the transport's text is kept. | `status::transport_error` (`src/status.rs`); pinned by `a_transport_failure_names_the_url_without_its_query_or_userinfo` (`tests/egress_facts.rs`) | A query or userinfo placement cannot leak through a connection failure. A value placed anywhere else can, so every error the door returns still passes through the scrubber (see "Echoes"). |
| A non-success status becomes a typed error carrying only `HTTP <status>`. The origin's error body is dropped unread. | `src/lib.rs:1008-1021` | An error page that echoes the credential never reaches the caller. Only successful bodies have to be scanned. |
| `auth::basic` and `auth::bearer` are the one place a `Basic` or `Bearer` header is built. `Authorization` has no `Display`, its `Debug` redacts, and `AuthError` never carries the value. `credentials()` is the encoded form a scrubber must also look for. | `src/auth.rs:10-15`, `src/auth.rs:84-95`, `src/auth.rs:111-115`, `src/auth.rs:149-197`, `src/auth.rs:288-338` | Placement goes through these functions. No second copy is written. |
| `ikigai-secret` gates its read face per name with `urn:cap:secret:read:<name>` and checks it before it consults the keystore. A secret read is never cacheable. A name may not start with `-`. | ikigai-secret 0.6.0 `SecretEndpoint::invoke`, `refuse_deny_shaped`, `Backend::get` | Reading a secret's value is the authority the caller must NOT need. |
| A sub-request through `Invocation::issue` runs under the caller's capability, unchanged, and `issue_under` is still private. **Corrected 2026-12-27:** the design said nothing lets an endpoint issue under a stronger authority. Core now has one: `Invocation::issue_granted` issues under the authority a host bound to the endpoint's binding with `Kernel::with_grants` (ledger #3769), replacing the caller's. It is in every release from 0.5.7, this crate's floor. | ikigai-core 0.5.19 `Invocation::issue`, `Invocation::issue_granted`, `Invocation::grant` | The door still cannot fetch the value by issuing `urn:secret:<name>` under the caller: that would need the caller to hold `read`. A grant bound to the door could read it instead; decision 1 chose a host-injected `SecretSource`, and still does (see decision 1). |
| `Capability::attenuate` only narrows. `allows` is exact and never grants an exclusion. `satisfies` treats a trailing `*` as "holds some scope under this prefix". A scope whose rule part starts with `-` is an exclusion (`is_deny_scope`). | ikigai-core 0.5.19 `Capability::attenuate`, `Capability::allows`, `Capability::satisfies`, `is_deny_scope` | The use scope is declared as a wildcard and checked exactly in the door, the same pattern ikigai-secret uses. |
| A capability carries at most one principal, through `urn:cap:principal:<iri>`. Root carries none, and a capability holding two carries none. Only the trusted mint (`Capability::with_principal`, `Capability::scoped`) adds one; attenuation never does. | ikigai-core 0.5.19 `Capability::principal`, `Capability::with_principal`, `principal_scope` | The log line's `principal=` comes from here, and so does a rule's `writer` and `approver` (step 1). |
| The kernel's cache is keyed by request identity, capability fingerprint and scope fingerprint. A hit is served before the endpoint runs, and `urn:kernel:cut` on a thread drops every answer that depends on it. | ikigai-core 0.5.19 `Kernel::issue` (the cache is consulted before dispatch) and `Kernel::cut`; step 1 relies only on "a cut thread is recomputed", which `tests/egress_rules.rs` tests (`a_rule_read_is_served_from_the_cache_until_a_write_recomputes_it`) | A cached use would be a use with no log line. That is one reason substituted answers are never cacheable. |
| An answer's expiry defaults to `Always`, which means never stored. A sub-request that answers `Always`, or `Denied`, makes its caller's answer `Always` too. A grant change has no golden thread. | ikigai-core 0.5.19 `Representation::new`, `Dependencies::meet` and the `Denied` rule beside it (`src/endpoint.rs`) | This is how the door's uncacheability is enforced and how it carries into compositions. |
| The kernel enforces a declared `requires` before dispatch. Writes already declare `urn:cap:kernel:cut` this way. | `HttpEndpoint::describe` (`src/lib.rs`); test `writes_without_cut_authority_are_denied_before_transport` (`src/lib.rs`); ikigai-log 0.16.0 `src/endpoints.rs` (module docs) | The door declares its scopes the same way, so a caller without them never reaches it. |
| ikigai-log appends through `LogHandle::write`, which answers `Ok(None)` when no segment is open. Its door line (`log:Access`) keeps credentials out by construction, and a module adds entry classes with `rdfs:subClassOf`. `urn:log:write` needs `urn:cap:log:write` and refuses a caller-supplied `principal`. | ikigai-log 0.16.0 `LogHandle::write`, `src/access.rs` (module docs), `src/lib.rs` (module docs), `CAP_WRITE`, the refused-columns list beside `WRITE_IRI` | The use line is a new class, written by a host-injected seam rather than by a sub-request under the caller. |

## The shape of the solution

There are three parts, and each is a seam the host fills in, like `HttpTransport` (`src/lib.rs:771-775`):

- **`SecretSource`** hands the door a secret's bytes by name. A host adapts it to
  `ikigai_secret::Backend::get` (ikigai-secret 0.4.0 `src/lib.rs:65-71`). The caller never
  touches this path. The door calls it only after every check has passed.
- **`RuleStore`** holds the rules: the atoms below.
- **`EgressAudit`** writes one use line per call. A host adapts it to `LogHandle::write`.

The door endpoints share the existing endpoint's send path for the capability check, the
redirect loop, the status table and bounded collection. Today that path is the body of
`HttpEndpoint::invoke` (`src/lib.rs:820-1047`). The implementation extracts it into a private
function that takes a redirect policy and a cache policy. The plain endpoints keep their
current behavior, and the door uses the stricter policies. This keeps one copy of the ACL and
the redirect code, the same way `auth` keeps one copy of header building.

## Resource map

Names are singular and type-first, and every partition is keyed by name.

| IRI | Kind | Verbs | Declares |
|---|---|---|---|
| `urn:http:egress:get`, `:head`, `:post`, `:put`, `:patch`, `:delete`, `:propfind`, `:report` | composition: the door, which holds no state | each method's existing verb (`Method::verb`, `src/lib.rs:363-372`) | `urn:cap:net:*`, `urn:cap:secret:use:*`, plus `urn:cap:kernel:cut` for the four mutating methods |
| `urn:http:egress:rule:id:{id}` | **atom**: one rule, versioned | `source`, `sink` (create or replace), `delete` | `source`: `urn:cap:egress:rule:read`. `sink` and `delete`: `urn:cap:egress:rule:write` |
| `urn:http:egress:rule:secret:{name}` | composition: the rules naming one secret | `source` | `urn:cap:egress:rule:read` |
| `urn:http:egress:rule:host:{host}` | composition: the rules for one host | `source` | `urn:cap:egress:rule:read` |
| `urn:http:egress:rule` | composition: every rule, listed | `source` | `urn:cap:egress:rule:read` |
| `urn:http:egress:proposal:digest:{digest}` | one widening write kept until a second person approves it | `source` | `urn:cap:egress:rule:read` |
| `urn:http:egress:proposal` | composition: every pending proposal | `source` | `urn:cap:egress:rule:read` |
| `urn:http:egress:approval:digest:{digest}` | approving one proposal, by its digest | `sink` | `urn:cap:egress:rule:approve`, `urn:cap:kernel:cut`, `urn:cap:principal:*` |

Step 1 built every row but the first (the door), in `src/egress.rs`, mounted by
`egress::rule_space(store, review)`. The rule's `sink` and `delete` also declare
`urn:cap:kernel:cut`, because a write cuts the rule reads it changes, and the rule's `sink`
declares `urn:cap:principal:*`, because a writer must be named. The proposal and approval rows
are new since the spike: they are how a second person is proven (see "Rule edits"). The
listings' threads are `urn:http:egress:rule-set`, `urn:http:egress:rule-set:secret:{name}`
and `urn:http:egress:rule-set:host:{host}`, not their own names, because a listing takes no
writes and only a thread a rule write cuts can invalidate it.

The only state this design adds is the rules. The secret stays an atom of ikigai-secret
(`urn:secret:{name}`), and the use lines are ikigai-log's.

### The rule

A rule says: this secret may be placed here, for requests to this endpoint. Its fields:

| Field | Meaning |
|---|---|
| `id` | The `{id}` key. `[a-z0-9][a-z0-9-]*`, and never starting with `-`, so a scope naming it can never be read as an exclusion (ikigai-core 0.5.19 `is_deny_scope`). Checked by `egress::is_rule_id`. |
| `version` | A counter that goes up by one on every write. A replace must name the version it replaces. |
| `secret` | `urn:secret:<name>`. The name follows ikigai-secret's rule that it must not start with `-` (ikigai-secret 0.6.0 `refuse_deny_shaped`). Checked by `egress::is_secret_name`. |
| `placement` | Exactly one of: `{"authorization": "bearer"}`; `{"authorization": "basic", "user": "<literal>"}` (the secret is the password); `{"authorization": "basic", "user_is_secret": true}` (the secret is the user id and the password is empty, as some APIs use an API key); `{"header": "<Name>"}`; `{"query": "<param>"}`. |
| `host` | An exact host, normalized as the net ACL normalizes (`normalize_host`, through `canonical_host`, in `src/lib.rs`). Globs are not allowed. |
| `port` | Default 443. |
| `methods` | A non-empty set of the `Method` tokens (`Method::ALL`, `Method::as_str`). |
| `path` | A path prefix, matched by whole segments as the net ACL matches (`/api` does not match `/apixyz`), through `net_rule_covers` in `src/lib.rs`. It holds no percent escape, backslash, query, fragment or dot segment, and no character a URL always escapes (non-ASCII, `"`, `<`, `>`, a backtick, `{`, `}`): the request path reaches the matcher escaped, so such a rule could never match. |
| `echo` | `refuse` (the default) or `redact`. See "Echoes". |
| `valid_from`, `valid_until` | The validity window, read on the kernel clock. |
| `owner`, `reason` | A principal IRI and a sentence, as the organizational-grants model's assignments carry them. `owner` is informational: it approves nothing. |
| `writer`, `approver`, `approval` | Recorded by the store, never written by a caller. `writer` is the principal whose request wrote this version (for an approved proposal, its proposer). `approval` and `approver` say how the rule's LAST WIDENING was approved: `second-person` with the approving principal, or `single-operator` with `null`. A write that does not widen keeps them as they were, since it only kept or narrowed what that approval let through. A caller's rule text that carries any of them, or `version`, is refused with `InvalidArgument`. They are only as true as the store that keeps them. |

The scheme is not a field: it is always `https`. Example:

```json
{
  "id": "github-api-read",
  "version": 3,
  "secret": "urn:secret:github-token",
  "placement": { "authorization": "bearer" },
  "host": "api.github.com",
  "port": 443,
  "methods": ["GET", "HEAD"],
  "path": "/repos/ikigai-rs",
  "echo": "refuse",
  "valid_from": "2026-11-14T00:00:00Z",
  "valid_until": "2027-02-14T00:00:00Z",
  "owner": "urn:agent:brian",
  "reason": "The triage agent reads issues and pull requests in ikigai-rs.",
  "writer": "urn:agent:brian",
  "approval": "second-person",
  "approver": "urn:agent:reviewer"
}
```

That is the rule as a read answers it. The last three fields, and `version`, are the store's:
a caller writes the rule without them.

### Rule edits

Rule edits follow the grants model's rules (from the hub spike that drives this work: every
edit is a proposal with a diff, and widening needs a second person). As built in step 1:

- **Create** (a `sink` with no `version=`) fails with `Conflict` if the id already exists.
  **Replace** must carry `version=<n>` equal to the stored version, or it fails with
  `Conflict`. That rules out the `--force` accident in which one write replaced a whole
  grant. Versions never repeat for an id, even after a delete, so a replace aimed at a
  deleted rule cannot land on its successor. `RuleStore::put` is a compare-and-set on the
  version, so two writers that read the same version end with one winner and one
  `Conflict`.
- A write **widens** when the new rule covers a request the old one did not: creating a
  rule, a new host, port or method, a path the old prefix did not cover, an earlier start
  or a later end (or dropping either), a different secret or placement, or `echo` moving
  from `refuse` to `redact`. That is one function, `egress::widening`, and the path is
  judged by the net ACL's matcher. A write that does not widen takes effect at once and
  keeps the stored rule's `approval` and `approver`: resending the same text, or editing
  `reason`, never erases who approved the rule.
- **A second person is proven, never typed in.** The spike let the writer put a name in
  `approver`, and a writer could type anyone's. Instead, a widening write changes nothing:
  it is kept as a proposal and answered with its digest (`egress-outcome=proposed` on the
  answer's type). The digest is the BLAKE3 content address (ikigai-core's `ContentId`,
  `b3:<hex>`) of the proposed rule, the version it replaces and the proposer. A second
  request, a `sink` on `urn:http:egress:approval:digest:{digest}` by another principal
  holding `urn:cap:egress:rule:approve`, approves that exact proposal. The stored rule's
  `approver` is that request's principal, read from its capability and from nothing else it
  sends. The proposer approving their own proposal is `Denied`, whatever names their
  request carries. A changed proposal has another digest, so it needs a new approval, and a
  proposal whose base version has moved is a `Conflict` when approved. A capability with no
  principal (root, one carrying none, one carrying two) can neither propose nor approve.
- **What the check proves.** It proves a second PRINCIPAL, not a second person. A person
  who holds two principals, or who runs an agent with a principal of its own, can propose
  with one and approve with the other. The host must give each person one principal and
  grant `urn:cap:egress:rule:approve` with that in mind. Principals are compared as exact
  text, so the host must mint one spelling per principal.
- **Pending proposals.** Nothing limits how many proposals are pending, and nothing removes
  one except applying it. A limit and a way to withdraw a proposal would add to the agreed
  design, so they wait for Brian.
- **The store's contract** (`RuleStore`). `put` is a compare-and-set, atomic across every
  process that shares the store. `remove` keeps the id's highest version, so versions never
  repeat. An approval writes the rule with `put`, cuts the cached reads, and only then
  withdraws the proposal; if the withdraw fails, or the process stops between `put` and
  `withdraw`, the rule is applied and the proposal is left over. That is harmless: its base
  version is no longer the stored one, so approving it again is a `Conflict`. (A leftover
  proposal to create a rule becomes approvable again only if the rule is deleted, and then
  it still needs another principal's approval.) A store keeps a rule as
  `StoredRule::to_json` and reads it back with `StoredRule::from_json`, which checks the rule
  and its record fields again.
- **One operator.** A host with one operator mounts the space with
  `Review::SingleOperator`. A widening write then takes effect at once, and the stored rule
  says `approval: single-operator` with `approver: null`: no second person approved it.
  Later writes that do not widen keep saying so.
  The switch is off by default (`Review::SecondPerson`).
- `delete` is idempotent and is never a widening.

A secret's 16-byte minimum (decision 8) is checked when a rule is created only once step 2
can read the secret; step 1 reads no secret, so it is enforced at use, in the door.

## The use capability, and how it differs from read

| Scope | Grants |
|---|---|
| `urn:cap:secret:read:<name>` (ikigai-secret's) | The secret's bytes, returned to the caller. |
| `urn:cap:secret:use:<name>` (new) | Having the door place the secret for a request that some rule for `<name>` covers. It never returns the bytes. |

They are independent: `use` does not imply `read`, and `read` does not imply `use`. A caller
that can read a secret could send it by hand anyway, but it goes through the door like
everyone else, so the use is logged and the rule applies. The door declares
`urn:cap:secret:use:*` and checks the exact name with `Capability::allows`. This is the same
two-step pattern as ikigai-secret's read face (ikigai-secret 0.4.0 `src/lib.rs:488-497`). An
exclusion spelled `urn:cap:secret:use:-<name>` keeps working through attenuation, because
exclusions are sticky (ikigai-core 0.3.5 `src/capability.rs:379-386`).

Using a secret also needs the net grant for the target, checked under the caller's capability
exactly as today. A use grant never widens the network: the rule narrows where the secret may
go, and `urn:cap:net` still decides where the caller may go.

A use needs a principal. A capability with no principal (ikigai-core 0.3.5
`src/capability.rs:452-457`) is `Denied`, because a log line that cannot name who used a
secret does not do its job.

## How a reference is spelled

A reference is the exact text `urn:secret:<name>`, used as an entire value. It is never part
of a longer value, and no template syntax exists. It may appear only at the one position the
covering rule's `placement` names:

| Placement | Spelling | What the door sends |
|---|---|---|
| `authorization: bearer` | `authorization=urn:secret:github-token` | `Authorization: ` followed by `auth::bearer(value)` (`src/auth.rs:187`) |
| `authorization: basic` | `authorization=urn:secret:jira-password` | `auth::basic(rule.user, value)` (`src/auth.rs:149`) |
| `header: X-Api-Key` | `headers="X-Api-Key: urn:secret:maps-key"` | `X-Api-Key: <value>` |
| `query: key` | `url=https://maps.example.com/v1/geocode?q=Paris&key=urn:secret:maps-key` | The value of `key`, after percent-decoding, is the reference. The door percent-encodes the secret into that parameter and leaves every other byte of the URL as written. |

The door refuses with `InvalidArgument`:

- a reference anywhere else: in the path, the fragment, the host, another header, another
  query parameter, `content=`, or inside a longer value such as `Bearer urn:secret:x`. The door
  searches every argument for `urn:secret:`, so a reference that would otherwise be sent as
  literal text gets a sentence instead;
- more than one reference in one call (one call uses one secret);
- a literal credential in the same position as a reference, such as a second
  `Authorization` in `headers=` beside `authorization=`. The current header builder would send
  both (`src/lib.rs:1293-1317`);
- a `url` whose scheme is not `https`;
- `max_age=`, which asks for caching the door never does.

**Bodies are not a placement.** `content=` is sent exactly as given and must not contain a
reference. Substituting into a body would need an encoder for each content type (JSON string
escaping, form encoding, XML), and each encoder is one more place where the value can leak or
be mangled. The use case people reach for first, an OAuth client secret, does not need a
body: RFC 6749 §2.3.1 requires authorization servers to accept client credentials through
HTTP Basic, and `authorization: basic` covers that. Token introspection (RFC 7662) sends the
token in a form body and is therefore out of scope for the first version (decision 5).

### Order of checks

The order matters, because a refusal must not reveal more than the caller is entitled to know.

1. Parse the arguments and find the single reference. Errors are `InvalidArgument`.
2. Check `urn:cap:secret:use:<name>` and the principal, and refuse with `Denied` without
   consulting the rule store or the secret source. A caller without the grant cannot learn
   whether the rule or the secret exists, which matches ikigai-secret's own ordering
   (ikigai-secret 0.4.0 `src/lib.rs:465-470`).
3. Find a rule for `<name>` that covers this method, host, port, path and placement and is
   valid now. If no rule names the secret, the answer is `NotFound`. If rules exist but none
   covers the request, it is `Denied`.
4. Run the net ACL for the first hop under the caller's capability (`src/lib.rs:876-888`). A
   failure is `Denied`.
5. Fetch the value from `SecretSource`. An absent secret is `NotFound`. (As built it is
   `Conflict`, so a composition that catches it is never served from the cache; see "Where
   the build differs", item 16.)
6. Place it through `auth` or the header and query rules above. A value that does not fit is
   `Conflict` (see below).
7. Send, follow redirects under the door's policy, and map the status through
   `ikigai_http::status`.
8. Scan the answer for echoes, then write the use line and answer.

## Redirects

A redirect is where a placed credential most easily reaches a host nobody vetted. Today the
endpoint strips only three header names on an origin change (`src/lib.rs:934-942`), and only
for GET and HEAD. The door's policy is stricter:

| Redirect | Door's answer |
|---|---|
| Any method that sends a body | Refused, as today (`src/lib.rs:914-923`): `Endpoint`, naming the status and method. The `Location` is scrubbed. |
| GET or HEAD, same scheme, host and port, to a path the **same rule** covers, with an `authorization` or `header` placement | Followed. The secret is placed again on the new hop, the net ACL runs again, and the 5-hop limit applies. |
| The same, but the path is outside the rule | `Denied`: "the egress rule for urn:secret:NAME does not cover GET api.example.com/other, the redirect target". |
| To another host or port | `Denied`. Nothing is sent to the target. |
| Downgrade to `http`, same host or not | `Denied`: "a secret is sent only over https; the redirect target is http". The plain endpoints follow this hop after stripping three headers. The door does not follow it at all. |
| Any redirect when the placement is `query` | `Denied`. The door would have to decide whether to put the secret into a query the origin wrote, and it never does that. |

Every redirect refusal names the method, the host and the path of the target, and never its
query, because an origin that echoes the credential can echo it into a `Location`.

## Echoes

An origin can send the credential back in a token-introspection reply, a "who am I" endpoint,
a debug page or a reflected header. Error statuses are already safe, because their bodies are
dropped unread (`src/lib.rs:1008-1021`). Successful answers are scanned.

**What is scanned.** The response headers, and the body collected under the endpoint's byte
limit (`src/lib.rs:1036`). HEAD has no body to scan. The door sends `Accept-Encoding: identity`,
and an answer with any other `Content-Encoding` is refused with `Conflict`, because a
compressed body cannot be scanned.

**What it looks for.** The raw value, and each encoding of it the door itself produced or an
origin commonly reflects. (As built, each of these is matched in every common spelling, and
base64 is matched by the characters that depend on the value alone, whatever is encoded
around it; see "Where the build differs", item 14, for the full list and what is still not
detected.)

- the raw bytes;
- `Authorization::credentials()` for Basic, which is base64 of `user:password`
  (`src/auth.rs:84-95` says a scrubber must include it);
- standard base64 of the raw value (`ikigai_http::base64::encode`);
- the percent-encoded form, which is the one a query placement sent;
- the JSON-escaped form, if escaping changes the value.

**What happens.** With `echo: refuse`, the default, the answer is withheld with `Conflict`.
The message says the request was sent and which status the origin answered, because for a
write the change has already happened. 0.7.0 fixed the same kind of misreport for cut
authority (CHANGELOG.md, "0.7.0"). With `echo: redact`, each occurrence is replaced by
`[redacted urn:secret:NAME]`, and the representation carries the type parameter
`egress-redacted=<count>` so a caller can tell the answer was altered. Redaction is opt-in per
rule, for endpoints whose answers are useful apart from the echoed token.

**Error text.** Every error the door returns passes through the same scrubber, and the
transport's text in particular. `tests/egress_facts.rs` pins that this text no longer carries
the URL's query, fragment or userinfo (ledger #3767), but it still carries the rest of what
the transport said. The scrubber also covers the scrubbed `Location`, and the
message of any error raised by the shared send path.

A secret shorter than 16 bytes is refused when a rule naming it is created, and again at use
(`Conflict`). Below that length a substring search gives false positives, and the redaction
markers start to reveal where short values happen to appear.

## HTTP Basic and Bearer through the existing auth code

The door does not format a scheme itself. `authorization: bearer` calls `auth::bearer`, and
`authorization: basic` calls `auth::basic` (`src/auth.rs:149-197`). Both functions already
refuse values that cannot be sent, and their errors name the broken rule and never the value
(`src/auth.rs:288-338`). The door turns an `AuthError` into a `Conflict` that carries the
error's stable code, for example "the stored secret urn:secret:NAME cannot be sent as a Bearer
token (bearer-token-syntax)". It is a `Conflict` and not `InvalidArgument` because the fault
is in the stored state, not in anything the caller passed. A secret that is not UTF-8 is a
`Conflict` for every placement, since every placement is text. The built `Authorization`
leaves only through `into_string()` into the header list, which `src/auth.rs:10-15`
describes as the one place it goes.

## Caching

**A substituted request is never cacheable.** That holds for every method, including GET and
HEAD, and for every answer, including a cached failure. There are four reasons:

1. **Every use must be logged.** The kernel serves a hit before the endpoint runs (ikigai-core
   0.3.5 `src/kernel.rs:727-733`), so a cached answer would be a use with no line.
2. **Revocation has no thread.** Removing a use grant, editing a rule or rotating a secret
   cuts nothing, and "a grant change has no thread" (ikigai-core 0.3.5
   `src/endpoint.rs:661-662`). A cached answer would outlive the authority that produced it
   until its deadline.
3. **The answer is the secret's data.** What an API returns under a credential belongs to the
   credential's owner. Storing it puts it in the kernel's store, where nobody reviews it,
   beside answers computed with no credential at all.
4. **Today's path would cache it.** `tests/egress_facts.rs` pins that a credentialed GET is a
   cache hit on its second call. The door cannot inherit that behavior.

It is enforced in four ways:

- The door builds every answer with `Representation::new`, whose expiry defaults to `Always`
  (ikigai-core 0.3.5 `src/repr.rs:146-149`). The door's cache policy in the shared send path
  never calls `cacheable_until`, `validated_by` or `depends_on` (`src/lib.rs:1338-1350`,
  `src/lib.rs:1411-1417`), never states `failure_expires_in` (`src/lib.rs:805-815`), and
  ignores a stale offer, so it never sends `If-None-Match` (`src/lib.rs:843-858`).
- The door refuses `max_age=` (see "How a reference is spelled").
- A composition over the door is uncacheable without doing anything, because a sub-request
  that answers `Always` makes its caller `Always` (ikigai-core 0.3.5 `src/endpoint.rs:686-691`).
- Tests assert that the expiry is `Always` and that two identical calls reach the wire twice
  and write two lines. The conformance suite declares every door action live, so a door
  answer that quietly becomes cacheable fails `CACHEABLE`, which is the polarity the suite
  already uses for live reads (README.md, "Conformance").

Rule reads are cacheable. A rule answer depends on the thread `urn:http:egress:rule:id:{id}`,
and a rule write cuts that thread. The door reads rules from `RuleStore` directly and never
through the cache, so an edit takes effect on the next use.

## The use line

There is one line per door call that passed step 2, whatever the outcome. A refusal at step
2 is the kernel's or the door's `Denied`, which ikigai-log already records as
`log:CapabilityDenied` (ikigai-log 0.11.0 `src/endpoints.rs:33-51`).

```text
2026-11-14T09:14:22.031Z log:EgressUse urn:secret:github-token principal=urn:agent:triage rule=urn:http:egress:rule:id:github-api-read method=GET host=api.github.com path=/repos/ikigai-rs/ikigai-http/issues outcome=ok status=200
```

`log:EgressUse` is declared as an `rdfs:subClassOf` a log class in the vocabulary extension
(ikigai-log 0.11.0 `src/lib.rs:20-23`). It never carries the value, any encoding of it, the
query string, any request header or the body. `outcome` is `ok`, `redacted`, or the error's
kind token. `EgressAudit` takes a struct with exactly these fields, so there is nowhere to put
anything else, which is how `log:Access` keeps credentials out (ikigai-log 0.11.0
`src/access.rs:26-31`).

The seam is host-injected rather than a sub-request to `urn:log:write`. That endpoint
requires `urn:cap:log:write` (ikigai-log 0.11.0 `src/endpoints.rs:91`), and a caller should
not need log authority to use a secret. If the audit seam fails, or `LogHandle::write` answers
`Ok(None)` because no segment is open (ikigai-log 0.11.0 `src/endpoints.rs:620-641`), the door
refuses before it sends anything. The line is written in two steps: an `outcome=sending`
reservation before the request and the final line after it. A crash in between leaves a
reservation with no close, which is evidence that a use happened.

## Failures and refusals

All messages are sentences without backticks (ACCESSIBILITY.md records backticks in
refusals as a current Fail). Each names the method, host and path when there is one, and
never the value.

| Kind | When | Example text |
|---|---|---|
| `InvalidArgument` | A reference in a position no placement allows, or inside a longer value; two references; a literal credential beside a reference; a non-https `url`; `max_age=`; a malformed or deny-shaped name | "urn:secret:maps-key appears in the path; a secret reference may only be a whole header value or a whole query parameter value" |
| `Denied` | No use grant for the name; no principal; rules for the secret exist but none covers this method, host, port and path, or none is valid now; the net ACL refuses; a redirect the door's policy refuses; a widening rule write with no second person | "no egress rule lets urn:secret:github-token be sent with POST to api.github.com/repos" |
| `NotFound` | The caller holds the use grant but no rule names the secret; `urn:http:egress:rule:id:{id}` does not exist. (As built, a secret absent from the store is `Conflict` and an origin's 404 is `Refused`; see "Where the build differs", item 16.) | "no egress rule names urn:secret:github-token" |
| `Conflict` | The stored value does not fit the placement (an `AuthError`, non-UTF-8, shorter than 16 bytes); an echo under `echo: refuse`; a compressed answer; a rule write whose `version` is stale, or a create whose id exists | "the request was sent and api.example.com answered HTTP 200, but the answer contains the credential, so it is withheld" |
| `Endpoint` | The audit seam failed or logging is closed; a body-sending method got a redirect (as today) | "the use of urn:secret:NAME could not be logged, so the request was not sent" |
| status table | The origin's own status, through `ikigai_http::status` unchanged (`src/status.rs`) | "refused: HTTP 401" |

## Tests that would prove it

Each test runs over a recording transport like the existing `Record` and `Seq` doubles
(`src/lib.rs:2536-2563`, `src/lib.rs:3070-3090`), a counting `SecretSource` and a capturing
`EgressAudit`.

1. **Substituted for an allowed endpoint.** A caller with `use:github-token`, a net grant and
   a principal, matching a bearer rule, sends `authorization=urn:secret:github-token`. The
   transport sees `Authorization: Bearer <value>` built by `auth::bearer`, and the answer is the
   origin's body. The same test runs for the basic, header and query placements.
2. **Refused for another endpoint.** The same caller and rule, with POST, with another host,
   and with a path outside the prefix: each is `Denied`, the transport records nothing, and the
   secret source counts zero fetches for the host case (the rule check happens before the fetch).
3. **The caller sees no secret.** After tests 1 and 2, the value and each encoding the
   scrubber knows are absent from the answer bytes, its type parameters, every error string,
   every `Debug` output, every audit line and the kernel trace.
4. **No use grant is Denied.** A caller holding `urn:cap:secret:read:github-token` but not
   `use` is `Denied`. So is a caller holding `urn:cap:secret:use:github-token` together with
   the exclusion `urn:cap:secret:use:-github-token`. The rule store and the secret source are consulted zero times, and nothing reaches the wire.
5. **Use does not grant read.** A caller with only `use:github-token` sourcing
   `urn:secret:github-token` through ikigai-secret is `Denied`.
6. **Never cached.** Two identical door GETs against an origin answering `max-age=600` give
   two wire requests and two audit lines, and the answer's expiry is `Always`. A composition
   that sources the door twice reaches the wire twice. This is the mirror of
   `a_get_carrying_a_credential_is_cached_today`.
7. **Redirects.** A same-origin redirect inside the rule is followed with the secret placed
   again. Cross-host, out-of-rule-path, downgrade, and any redirect under a query placement are
   `Denied`, with exactly one request on the wire. The error text holds no query from the
   `Location`.
8. **Echoes.** An answer that reflects the raw value, the Basic credentials or the
   percent-encoded value is `Conflict` under `refuse`. Under `redact` it is served with every
   occurrence replaced and `egress-redacted=<n>`. A `Content-Encoding: gzip` answer is
   `Conflict`.
9. **Scrubbed transport errors.** The `NamesTheUrl` transport from `tests/egress_facts.rs`
   behind the door, with a query placement: the error text names the failure and not the value.
10. **Logging is required.** A closed log or a failing seam means nothing is sent, and the
    answer is the `Endpoint` refusal.
11. **Rule edits** (built: `tests/egress_rules.rs`). A stale `version` is `Conflict`. A
    widening write is a proposal and changes nothing; the writer approving it is `Denied`,
    also when they send another principal's name in any field; another principal's
    approval applies it. A narrowing write by one person succeeds. Two writers at once end
    with one winner and one `Conflict`. A rule read is cut by a rule write and otherwise
    served from the cache.
12. **Conformance.** `ikigai-conformance` walks the door space, with every action declared
    live and every declared scope enforced.

## Migration

Nothing published changes. The door is a new family of IRIs, new scopes, a new log class and
three new host seams, all additive, so it ships as a minor release. Step 1 adds the rule
IRIs, the three `urn:cap:egress:rule:*` scopes and the `RuleStore` seam, and does not move the
version; the release that carries it is cut separately. The existing
`urn:http:*` endpoints keep their behavior, including caching a credentialed GET and
following an https-to-http redirect without its credentials. `tests/egress_facts.rs` keeps
pinning both facts. The internal extraction of the send path from `HttpEndpoint::invoke` must
leave every existing test passing unchanged. When the door ships, ACCESSIBILITY.md's "What it
emits" gains the door's refusals and the use line, and README.md gains a section.

If decision 4 goes the other way and references are accepted by the existing endpoints, a
published behavior changes: an `authorization=urn:secret:x` that is sent literally today would
be substituted. That would need its own CHANGELOG entry and a minor release.

## Decisions, as accepted

Brian accepted all thirteen recommendations below on 2026-12-27, with one change, to
decision 12: a rule that widens needs a second person by default, and a host with one
operator can turn that off (`Review::SingleOperator`). Step 1 (ledger #5305) also replaced
the spike's typed-in `approver` with an approval proven by a second request (see "Rule
edits"). Each decision is kept as it was put, with its outcome.

Decision 1 was weighed against core as it was then. Core has since gained
`Invocation::issue_granted` (see "What exists today"), so option (c) now exists. The accepted
answer is still (a): a host-injected `SecretSource` keeps the secret out of the kernel's
request path entirely, and a grant bound to the door would let it read every secret its
grant covers, not only the one a rule names.


1. **Where the value comes from.** (a) A host-injected `SecretSource` the door calls after
   its checks, or (b) a sub-request to `urn:secret:<name>`, which runs under the caller's
   capability (ikigai-core 0.3.5 `src/endpoint.rs:1500-1506`) and so needs the caller to hold
   `read`, which is the thing this design exists to avoid, or (c) a new core feature giving an
   endpoint authority its caller lacks, which core currently rules out on purpose
   (`src/endpoint.rs:1565-1580`). **Recommend (a).** It is the same trust a host already gives
   its transport. **Accepted.**
2. **The use scope's spelling.** `urn:cap:secret:use:<name>`, where a grant lets a caller use
   the secret wherever any of its rules applies, or `urn:cap:egress:use:<rule-id>` per rule.
   **Recommend per name.** It sits beside ikigai-secret's `read:` and `write:`, an exclusion
   works the same way, and a secret that needs two audiences can be stored twice under two
   names. **Accepted.**
3. **Does use also need the net grant?** **Recommend yes.** The rule narrows where the secret
   may go, and `urn:cap:net` still decides where the caller may go. Neither widens the other. **Accepted.**
4. **A separate door, or references on the existing endpoints?** **Recommend a separate
   `urn:http:egress:*` family.** Its contract differs: never cacheable, a stricter redirect
   policy, echo scanning and a required principal. Keeping it apart changes nothing published
   and lets a host mount one without the other. **Accepted.**
5. **Bodies.** **Recommend no body placement in the first version.** OAuth client credentials
   go through Basic (RFC 6749 §2.3.1). Token introspection and other body-only APIs wait for
   a separate design with one encoder per content type. **Accepted.**
6. **Redirects.** **Recommend the table in "Redirects"**: follow only same-origin https GET
   and HEAD redirects that stay inside the same rule with a header placement, and refuse the
   rest with `Denied`. The simpler alternative, following no redirect at all, breaks APIs that
   redirect for a trailing slash. **Accepted.**
7. **The echo default.** **Recommend `refuse`**, with `redact` opt-in per rule and counted as
   a widening. **Accepted; built** (`Widening::Echo`).
8. **A minimum secret length.** **Recommend 16 bytes**, enforced when a rule is created and
   again at use. **Accepted.** Step 1 reads no secret, so the check at creation waits for
   step 2.
9. **Logging is required.** **Recommend fail-closed**: no audit seam, or a closed log, means
   no substitution. It also means using the `sending` reservation line. **Accepted.**
10. **A principal is required.** **Recommend yes.** An anonymous capability can never use a
    secret. **Accepted**, and step 1 holds rule writes and approvals to the same rule.
11. **Rule hosts are exact and https-only.** **Recommend no globs.** A secret should go to
    hosts someone named one by one. Port 443 is the default. **Accepted; built**: a glob is
    refused in a rule's host.
12. **Rule storage and review.** A host-injected `RuleStore` now, with a version precondition
    and a second person for widening. When the grants graph lands, a rule becomes an
    assignment-like node and its edits become that model's proposals. **Recommend building the
    store seam now and not waiting for the graph.** **Accepted, with one change:** a widening
    rule needs a second person by default, and a host with one operator can turn that off.
    Built in step 1 (`RuleStore`, `MemoryRuleStore`, `Review`).
13. **Budgets.** Later, a rule may carry a quantity that each use spends, refused at the door
    when it reaches zero, as the grants model's budgets are. **Recommend leaving this out of
    the first version** and keeping a place for it in the rule's shape. **Accepted**: the
    field name `budget` is reserved, and a rule text carrying it is refused until it exists.
