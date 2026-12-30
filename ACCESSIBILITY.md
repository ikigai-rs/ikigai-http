# Accessibility

What `ikigai-http` emits that people read, the rules that output follows, how it is tested, and
how to report a barrier. It is an outbound HTTP-client module: what it answers on success is the
origin's own content (except HEAD's existence answer), and it also writes error text, which a
host prints or serves. It is not a conformance claim. Adapted from the [ACCESSIBILITY.md
template](https://github.com/mgifford/ACCESSIBILITY.md) (MIT).

| Field | Value |
|---|---|
| Target | WCAG 2.2 Level AA, for any page that presents this output; this repository writes text only |
| Status | Evaluation in progress. No conformance claim. |
| Owner | the maintainers of this repository |
| Report a barrier | [a GitHub issue](https://github.com/ikigai-rs/ikigai-http/issues/new?labels=accessibility) with the `accessibility` label; anything security-sensitive through [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-http/security/advisories/new) |
| Last reviewed | 2026-12-27 |

## What it emits that people read

- **Failures of a request** (`src/lib.rs`, `src/status.rs`), as typed `ikigai_core::Error`s: a
  non-success status (`not found: HTTP 404`, `retry later: rate-limited: HTTP 429`, from the one
  table in `ikigai_http::status`), a transport failure (`http transport: …`), a capability denial
  that names the method and the host and path (and says when it was a redirect target), a
  redirect a body-sending method does not follow (naming the status, the method and the
  `Location`), too many redirects, and a URL argument that does not parse or has no host.
- **Header and encoding errors**: `AuthError` (`src/auth.rs`), sentences that cite RFC 7617 or
  RFC 6750 and never echo the credential; `Base64Error` (`src/base64.rs`); and the range
  `ParseError` (`src/range.rs`), whose `Display` is a short code (`invalid`, `too-large`,
  `unsupported-unit`) that echoes no input.
- **Existence answers**: HEAD returns the plain-text word `true` or `false` for presence
  (`src/lib.rs`); a 304 without a conditional revalidation returns empty metadata instead.
- **Egress rule refusals and answers** (`src/egress.rs`, ledger #5305): a rule text refused
  with a sentence naming the field (`RuleError`, as `InvalidArgument`); a version `Conflict`
  naming the rule's id and both versions ("the egress rule github-api-read is at version 2,
  not version 1; read it again and write over version 2"); a `Denied` naming what was needed
  (a scope, a principal, or a second person); `NotFound` naming the rule or proposal. A rule
  read answers JSON with an `approval` word (`second-person` or `single-operator`, for the
  rule's last widening); a proposal answers JSON whose `widens` list is sentences ("it adds the
  method POST"). `Uncovered` and `Widening` display one sentence each. A rule names a secret
  and never holds one, so none of this can echo a credential.
- **Egress door refusals and the use line** (`src/egress/door.rs`, ledger #3745): every
  refusal is one sentence without backticks that names the method, the host and the path when
  there is one, and never the secret's value or any encoding of it. `InvalidArgument` names
  where a misplaced reference appeared ("a secret reference appears in the path of the url; a
  secret reference may only be the whole authorization value, a whole header value in headers,
  or a whole query parameter value"); `Denied` names what was not granted or covered ("no
  egress rule lets urn:secret:github-token be sent with POST to api.example.com/repos: the rule
  does not allow this method", "a secret is sent only over https; the redirect target GET
  api.example.com/x is http"); `NotFound` names the secret ("no egress rule names
  urn:secret:maps-key"); `Conflict` says whether the request was sent ("the request was sent
  and api.example.com answered HTTP 200, but the answer contains the credential, so the answer
  is withheld"); `Endpoint` says nothing was sent when the use could not be logged. The PR 64
  rework added refusals in the same form: a range request ("the egress door does not send a
  range request, because each part of an answer could carry part of the credential past the
  scan"), a URL with a user name or password, a control character ("the headers argument
  holds a control character, which a header cannot carry"), a header that can change the
  method or the address ("the X-HTTP-Method-Override header can make a server act on
  another method than the one an egress rule judges, so nothing was sent; send the real
  method instead, under an egress rule that allows it", ledger #5345, never repeating the
  header's value), an answer that is part of a
  representation, one whose Content-Length does not match the bytes that arrived, one that
  cannot be redacted exactly, a secret the store does not hold ("an egress rule covers this
  use, but the secret store holds no urn:secret:NAME, so nothing was sent"), and an origin's
  404 ("api.example.com answered HTTP 404 to GET to api.example.com/x with urn:secret:NAME, so
  the resource is absent or the credential may not see it"). Each names its argument or the
  host, and says whether anything was sent. A
  redacted answer marks each place with the words `[redacted urn:secret:NAME]` and says how many
  in its type (`egress-redacted=3`). The use line (`UseLine`'s `Display`) is one line of
  `key=value` words: `log:EgressUse urn:secret:NAME principal=… rule=… method=GET host=…
  path=… outcome=ok status=200`, its outcome a word (`sending`, `ok`, `redacted` or the
  error's kind), never a code alone; `status=` follows whenever the origin answered, on an
  error too (`outcome=refused status=401`).
- **OAuth 2 client refusals** (`src/oauth.rs`, feature `oauth`, ledger #4245): one sentence
  each, without backticks, naming the token reference (`urn:secret:NAME`) and the token
  endpoint by host and path, never a token, a client secret, a refresh token or any part of
  the token endpoint's answer (its `error_description` is never read into a sentence; an
  `error` code is named only when RFC 6749 defines it). They say what happened and the next
  step: "no egress rule lets urn:secret:NAME be sent as the Basic password of client ID with
  POST HOST/PATH", "the authorization server at HOST/PATH requires DPoP proof of possession
  (RFC 9449), which this client does not send", "the token endpoint HOST/PATH could not be
  reached ...; try again later", "the token endpoint HOST/PATH is busy or failing (HTTP 503),
  ...; try again later" (for 429 and every 5xx, whatever the body), and, when a refresh token
  is refused, "the refresh token for urn:secret:NAME at HOST/PATH is no longer accepted: it
  expired, was revoked, or was used twice, so the client has stopped; a person must sign in
  again to grant a new refresh token, and should revoke this client's tokens at the
  authorization server if they did not expect this". When the client id is changed by form
  encoding, the refusal for the client secret's rule says so: "(a rule's user holds the
  client id in form encoding, here a+b%40c)". The door passes them on as they stand.
- **Sign-in refusals** (`src/oauth/signin.rs`, feature `oauth`, ledger #5371): one sentence
  each, naming the secret and never a token, code, verifier or device code ("the sign-in
  answer for urn:secret:billing-api was refused: it came back to another address than the
  registered redirect", "the person declined the sign-in for urn:secret:billing-api, so no
  refresh token was granted", "the sign-in for urn:secret:billing-api expired before the
  person finished it; start again"). A refusal after the sign-in closed says to start it
  again, and one about the host's own store says to repair it first. The device grant's
  user code and address are for the host to show: the address is always `https`, and a user
  code is at most 64 characters of visible ASCII or spaces; anything else (a control, a line
  separator, a zero-width or text-direction character, which could break, hide or reorder
  what a person reads) is refused. This crate builds no page.
- **Documentation**: `README.md`, this file, contributor guidance and Rust API documentation,
  read on GitHub, in an editor or through rustdoc.
- **Endpoint descriptions**: the titles and summaries of the eight method endpoints and the
  seven egress rule endpoints and the eight egress door endpoints, read in the catalog.

Not this repository's: the body an origin answers with, which is served as the origin labeled
it, and the page or terminal a host shows any of this in. Nothing here writes HTML, SVG, color or
a terminal screen.

## The rules that output follows

These are contribution rules, not a claim that every output meets them. Current results and
limitations are recorded below.

- A failure is typed, and its displayed text should explain its kind in words, never a status
  number alone; an origin's error page must not be served as if it were the resource.
- A denial names what was refused: the method, the host and the path.
- An error about a credential never repeats the credential.
- A transport failure names the URL by its scheme, host, port and path, never its query,
  fragment or userinfo. A refused or failed redirect names its Location the same way.
- A refused header or scheme names what was refused and why, in one sentence: "`Host` is
  set from the URL by the transport and cannot be supplied", "URL scheme `gopher` is not
  http or https".
- Meaning is in words, without relying on color, escape sequences or markup. Hosts must decide
  how to safely present interpolated transport errors and origin-supplied values.

## How it is tested

Every named check has a result: Pass, Fail or Blocked, with evidence. A Pass covers only the
stated check, not overall accessibility. Fail records an observed limitation, not a WCAG
conformance determination. Blocked means the check has not been completed.

The current tests and source review below ran on 2026-11-12 against main commit
[`13b8cd84fb830f121a0472cba265f40fcf20656a`](https://github.com/ikigai-rs/ikigai-http/tree/13b8cd84fb830f121a0472cba265f40fcf20656a),
before this documentation change. `cargo test` passed with Cargo 1.99.1 and rustc 1.99.1.
The repository's pull-request CI runs Rust checks via
[the CI workflow](.github/workflows/ci.yml); it does not repeat the manual source review or
assistive technology checks. The 2026-10-31 source review is historical context, not a current
Pass; the source-review rows below record a fresh inspection.

| Check | Result | Evidence |
|---|---|---|
| Historical source review (2026-10-31) | Blocked | The previous record described source inspection only; no invocation or tool version was recorded, and CI does not repeat that review. Current checks below supersede it. |
| Typed HTTP status errors and displayed kinds | Pass | `cargo test`: `src/status.rs` unit tests, including `every_row_of_the_table`, and status doctests pin typed mappings and displayed examples such as `refused: HTTP 403` and retry timing. `src/lib.rs`'s `get_maps_status_onto_the_typed_error_taxonomy` checks endpoint errors. Covers tested mappings and strings, not comprehension in a host. |
| Redirect denial identifies the refused request | Pass | `cargo test`: `src/lib.rs`'s `a_redirect_to_an_ungranted_host_is_a_typed_denial` checks the type and `redirect target` wording. Manual source review of `HttpEndpoint::invoke` confirms the denial includes method, host and path. The test does not assert all those fields or evaluate spoken output. |
| Credential errors do not echo credentials | Pass | `cargo test`: `tests/auth_vectors.rs`'s `basic_refuses_with_the_pinned_code_and_never_echoes_the_password` and `bearer_refuses_everything_else_without_echoing_it`, plus `src/base64.rs`'s `a_decode_error_never_echoes_its_input`. Manual review of `AuthError::fmt` and `Base64Error::fmt` confirms fixed explanations. Covers these helpers, not arbitrary host transport error strings. |
| Range error codes remain stable and omit input | Pass | `cargo test`: `tests/range_vectors.rs` checks shared vectors in `tests/vectors/range_vectors.json`; manual review of `src/range.rs`'s `ParseError::fmt` confirms it writes only `code()`. Does not establish that the codes are understandable. |
| HEAD existence answer uses words | Pass | `cargo test`: `src/lib.rs`'s `head_existence_is_lenient_only_404_410_are_absent`; manual review of the HEAD branch confirms plain `true` / `false` output. Does not check how a host labels that answer or presents 304 metadata. |
| Module-authored text conveys meaning without color or terminal controls | Pass | Manual source review of error construction and endpoint descriptions in `src/lib.rs`, `src/status.rs`, `src/auth.rs`, `src/base64.rs` and `src/range.rs` on 2026-11-12. Fixed text uses words and adds no color or terminal controls. This does not cover interpolated host errors, URLs, headers, origin bodies or host rendering. |
| Status errors identify which request failed and explain why | Fail | Manual review of `HttpEndpoint::invoke` on 2026-11-12: it passes only `HTTP <status>` as detail to `status::response_error` and discards the origin error body. `get_maps_status_onto_the_typed_error_taxonomy` pins examples such as `refused: HTTP 403`; no request URL or origin explanation is included. |
| Range errors explain the problem in a sentence | Fail | Manual review of `ParseError::fmt` on 2026-11-12: only a bare code such as `invalid` or `weak-validator` is displayed, as pinned by `tests/range_vectors.rs`. |
| Egress rule messages are sentences without backticks that name what was refused | Pass | 2026-12-27, `cargo test` (Cargo 1.100.1, rustc 1.100.1): `tests/egress_rules.rs`'s `a_refusal_is_a_sentence_without_backticks` (rule text refusals, including a path a URL would escape and a stored rule's record fields, and `Uncovered`) and `endpoint_refusals_are_sentences_without_backticks_that_name_what_was_refused` (create over an existing id, a stale version, self-approval, a refused `approver`, a missing rule: each names the id, the versions or the principal). Manual review of `src/egress.rs`: no backtick outside doc comments. Covers this module's text, not core's wrapping (next row). |
| Egress door refusals are sentences without backticks and never hold the value | Pass | 2026-12-27, `cargo test` (Cargo 1.100.1, rustc 1.100.1): `tests/egress_door.rs`'s `door_refusals_are_sentences_without_backticks` (a refused redirect, an uncovered path, a misplaced reference), `the_door_refuses_misplaced_references_and_literals_beside_them` (each refusal names where), and `test_03_the_caller_sees_no_secret` (no answer, error text, `Debug`, use line or trace event holds the value or an encoding of it). PR 64 rework, 2026-12-27, same toolchain: `door_refusals_are_sentences_without_backticks` now runs every `rework_01` to `rework_09` body as well (range, userinfo, control characters, Content-Length, redaction, absent secret, origin 404, status on the final line), and `test_03_the_caller_sees_no_secret` decodes percent, JSON and HTML escapes in every text before looking. The door drops backticks from text the shared send path writes. PR 64 rework 2, 2026-12-27, same toolchain: `test_09_scrubbed_transport_errors` checks that a transport error whose backtick split the value reads with the marker and no backtick (the text is scrubbed again after the backticks go), and `rework2_01_base64_with_text_around_is_found` checks that a redacted base64 answer reads as the marker with the encoded text around it kept. Ledger #5345, 2026-12-27, same toolchain: `door_refusals_are_sentences_without_backticks` runs `override_headers_are_refused` too, which checks that each refusal of an override header names the listed header and the next step (send the real method or address) and never holds the header's value; `override_05_a_stored_rule_placing_a_secret_in_one_is_refused_at_use` checks that sentence has no backtick and says to rewrite the rule. Covers the detail this crate writes, not core's wrapper (next row). |
| OAuth 2 client refusals are sentences without backticks and never hold a token, a client secret or the answer | Pass | 2026-12-27, `cargo test --features oauth` (Cargo 1.100.1, rustc 1.100.1): `tests/oauth_client_credentials.rs` and `tests/oauth_refresh_token.rs` compare each refusal to its whole expected sentence (none has a backtick), and every test ends in `assert_nothing_seen_holds_a_value`, which checks every answer, error (`Display` and `Debug`), use line and the token source's `Debug` for every issued access token, refresh token and the client secret, raw and in base64. The mock server echoes all of them in its `error_description` and in a non-JSON body, so a sentence that read the answer would fail. PR 66 rework, 2026-12-27, same toolchain: `tests/oauth_renewal.rs` compares the busy sentence for 429, 500, 502, 503 and 504 against a mock HTML body that echoes every value, the "no longer accepted" sentence, and the form-encoding refusal, each whole, and ends in the same leak check. Covers the detail this crate writes, not core's wrapper. |
| Core's wrapping of egress refusals | Fail | 2026-12-27, observed in `endpoint_refusals_are_sentences_without_backticks_that_name_what_was_refused`: ikigai-core 0.5.19's `Display` for `InvalidArgument` prints the argument name in backticks (``invalid argument `content`: …``), and the kernel's own denial of a missing declared scope does too. The test checks the detail this crate writes; the wrapper is core's to change. |
| Plain-language punctuation and redirect readability | Fail | Manual review on 2026-11-12: denial and authentication strings contain backticks; the body-sending redirect refusal in `HttpEndpoint::invoke` is one long line with a parenthetical. No spoken-output evaluation was performed. |
| Documentation and catalog presentation | Blocked | No rendered GitHub, rustdoc or host catalog evaluation was performed. Source inspection of endpoint descriptions does not establish accessible headings, navigation or reading order in those interfaces. |
| Automated accessibility checker | Blocked | No axe or equivalent checker was run. No rendered host interface was selected for this library evaluation; Rust tests do not evaluate rendered accessibility. |
| Browser and terminal rendering, zoom, reflow and contrast | Blocked | No browser or terminal presentation evaluation was performed. A host interface and rendering setup must be selected to evaluate this text in context. |
| Manual keyboard | Blocked | No person performed a keyboard pass through a host interface presenting this output; no interactive host session was used. |
| Screen reader | Blocked | No screen reader was used on this output; no screen reader session with a host was available for this review. |
| Screen magnifier | Blocked | No screen magnifier was used on this output; no magnifier session with a host was available for this review. |
| Speech input | Blocked | No speech-input software was used on this output; no speech-input session with a host was available for this review. |
| Switch access | Blocked | No switch-access software was used on this output; no switch-access session with a host was available for this review. |
| Braille display | Blocked | No braille display was used on this output; no braille display was available for this review. |

## Known limitations

The Fail rows above record the current source-level limitations: status errors omit request
context, range errors are bare codes, and some messages use backticks or long parentheticals.
The Blocked rows are evaluation gaps. No assistive technology results are inferred from Rust
tests or source inspection. Origin content and the host's page or terminal need their own
accessibility evaluation.

## Contributing

Read this file before changing any output listed above: the status table's errors, a denial, a
header or range error. Keep meaning in words, name the request a message is about, never echo a
credential, and give each check in the pull request a `Check | Result | Evidence` table row:
Pass, Fail or Blocked, with the command or test, tool and version, or why it could not run.
Keep unrun checks Blocked, including assistive technology nobody used. A historical run that
CI does not repeat is Blocked with its date, not Pass.

## Reporting a barrier

[Open an issue](https://github.com/ikigai-rs/ikigai-http/issues/new?labels=accessibility) with the
`accessibility` label (the link sets it when GitHub lets you add labels; otherwise a maintainer
adds it): what you were doing, what happened, and your terminal or browser and any assistive
technology, if you are comfortable sharing them. Anything security-sensitive goes through
[private vulnerability reporting](https://github.com/ikigai-rs/ikigai-http/security/advisories/new).
**We acknowledge a report within 7 days**, and promise nothing further.

## Change history

| Date | Change |
|---|---|
| 2026-10-31 | First version. |
| 2026-11-12 | Record current tests and source review as Pass / Fail / Blocked; make unrun host and assistive technology checks explicit. |
| 2026-12-27 | Add the egress rule endpoints' refusals and answers (ledger #5305), with a Pass row for their wording and a Fail row for core's backtick wrapping. |
| 2026-12-27 | PR 63 rework: the `approval` word now names the last widening (`not-widening` is gone), and the new refusals (a rule path a URL would escape, a stored rule changed at rest) join the no-backtick test. |
| 2026-12-27 | Add the egress door's refusals, redaction marker and use line (ledger #3745), with a Pass row for their wording. |
| 2026-12-27 | PR 64 rework: new door refusals (range requests, userinfo, control characters, a partial or short answer, an inexact redaction, an absent secret as `Conflict`, an origin's 404 as `Refused`) and `status=` on every final line after the origin answered; the Pass row's tests cover them. |
| 2026-12-27 | PR 64 rework 2: error text is scrubbed again after its backticks are dropped, and a redacted base64 answer replaces the partial character at either end with the marker; the Pass row names the tests. |
