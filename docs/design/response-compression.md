# Response compression: decision note

**Question.** Should the shared HTTP rules require servers to compress responses? The
[accepted consistency plan](../research/http-consistency.md) left this open. Recommend **identity from our servers, with optional proxy compression for public answers**.
This keeps the current origin behavior while allowing operators to save bandwidth at the edge. This is a proposal for Brian, not a recorded decision.

## What runs today

Source checked on main on 2026-12-23, at the commits in the links. Searches for `gzip`,
`compress`, `Accept-Encoding`, and `Content-Encoding` in the serving paths found no response
compression. This is source inspection, not a measurement of every deployment or framework.

- **web-lib**, the `ikigai-web` library in ikigai-cli, sends [whole or streamed bodies through
  its HTTP door](https://github.com/ikigai-rs/ikigai-cli/blob/3d26f88930dcc3dc37ee9ce901d6b6756eca07ff/crates/ikigai-web/src/door.rs#L256-L280).
  Its [streaming path](https://github.com/ikigai-rs/ikigai-cli/blob/3d26f88930dcc3dc37ee9ce901d6b6756eca07ff/crates/ikigai-web/src/stream.rs#L9-L25)
  describes validators and sends bytes without an encoding stage. **gonk** uses
  [web-lib 0.8.1](https://github.com/ikigai-rs/ikigai-gonk/blob/134c6202259ed7de73bc759fb41a37ecf77f9fef/Cargo.toml#L1249)
  for its HTTP door; its gzip backup is an archive, not HTTP content coding.
- **web-srv**, the standalone server, [writes the response body directly](https://github.com/ikigai-rs/ikigai-web/blob/79f7027753a60d501e5fb6e4cbfdfae2e7c632bb/src/serve.rs#L1557-L1577)
  and [sets an ETag and `Vary: Accept`](https://github.com/ikigai-rs/ikigai-web/blob/79f7027753a60d501e5fb6e4cbfdfae2e7c632bb/src/serve.rs#L624-L651).
  **layers** has [no HTTP-serving binary of its own](https://github.com/ikigai-rs/ikigai-layers/blob/e86c9b25041ca6e289ff933eae356bf35d1de0ea/src/lib.rs#L75-L78).
- The Python and TypeScript libraries do not serve HTTP themselves; their examples return
  [representation bytes through Falcon](https://github.com/ikigai-rs/ikigai-python/blob/01d81e32d9da6940ad70ba50cd9b332a15ae7a69/examples/falcon_app.py#L45-L55)
  or [a Hono response](https://github.com/ikigai-rs/ikigai-ts/blob/8c9adc09ff4b3d16d44959c853a1f69b2fe4a9e3/examples/hono_app.ts#L36-L45),
  without application-configured compression. A framework or deployment can add it. The .NET
  and Clojure faces have no HTTP server or client in the
  [inventory](../research/http-consistency.md#who-speaks-http-at-all).
- **ikigai-http** passes headers to a [host-supplied transport](https://github.com/ikigai-rs/ikigai-http/blob/f3be1fbf85a37f3c7e5c0f6818f4c0f16d6ee1eb/src/lib.rs#L825-L848)
  and [collects its returned body](https://github.com/ikigai-rs/ikigai-http/blob/f3be1fbf85a37f3c7e5c0f6818f4c0f16d6ee1eb/src/lib.rs#L1149-L1154);
  advertising and decoding compression depend on that transport. Gonk's outbound `ureq`
  [is built without gzip](https://github.com/ikigai-rs/ikigai-gonk/blob/134c6202259ed7de73bc759fb41a37ecf77f9fef/Cargo.toml#L1569-L1574)
  and [calls the layer descriptor](https://github.com/ikigai-rs/ikigai-gonk/blob/134c6202259ed7de73bc759fb41a37ecf77f9fef/src/feeds_join.rs#L140-L147).
  This corrects the older inventory's unqualified “ureq default.”

## Transfer samples

Bytes below are bodies, excluding HTTP headers and transport overhead, not a benchmark of live
traffic. The graph is the public [feed fixture](https://github.com/ikigai-rs/ikigai-linkeddata/blob/4eb82a7c637a891e7971000974137798d6435a8e/crates/ikigai-html/tests/fixtures/feed.ttl);
the page is the [demo page](https://github.com/ikigai-rs/ikigai-web-demo/blob/e2a29a8efe8e69a0e05d9a08b39916aa39cd85dd/dist/index.html).
The error is the [web-lib refusal](https://github.com/ikigai-rs/ikigai-cli/blob/3d26f88930dcc3dc37ee9ce901d6b6756eca07ff/crates/ikigai-web/src/door.rs#L211)
without a newline. The SPARQL JSON is a **synthetic** 1,000-row SELECT result: each row has a
number and one nonempty line of that fixture, cycling the lines. Its repetition makes its ratio
optimistic; it is not a captured server answer.

| Body | Identity | gzip | zstd |
| --- | ---: | ---: | ---: |
| Turtle graph | 767 | 341 | 350 |
| SPARQL JSON, 1,000 rows | 138,356 | 5,564 | 4,101 |
| HTML page | 31,583 | 11,101 | 11,758 |
| Plain error | 24 | 44 | 37 |

Reproduce offline after downloading the two linked files as `graph.ttl` and `page.html`:
Python 3.12.3, gzip 1.12, zstd 1.5.5; default compression levels. `gzip -n` omits file
name and timestamp. The generated result is valid SPARQL Results JSON, not an actual query.

```sh
printf 'malformed Content-Length' > error.txt
python3 -c 'import json,pathlib; p=pathlib.Path("."); a=[x for x in (p/"graph.ttl").read_text().splitlines() if x.strip()]; o={"head":{"vars":["row","line"]},"results":{"bindings":[{"row":{"type":"literal","value":str(i)},"line":{"type":"literal","value":a[i%len(a)]}} for i in range(1000)]}}; (p/"result.json").write_text(json.dumps(o,separators=(",",":"))+"\n")'
for f in graph.ttl result.json page.html error.txt; do wc -c < "$f"; gzip -n -c "$f" | wc -c; zstd -q -c "$f" | wc -c; done
```

## Alternatives and consequences

1. **Identity throughout.** Origins and managed proxies do not compress. This is the simplest
   policy and avoids a compression length side channel, but costs bandwidth even for public
   style sheets, scripts and graphs; the samples above show the possible cost.
2. **Gzip at servers.** Servers negotiate gzip or identity. This saves bandwidth without a proxy
   but adds CPU, cache variants, streaming and negotiation code, and real-socket tests. Never
   compress credentialed responses that can echo secrets: for example, an authenticated page
   or error reflecting attacker-controlled input alongside a CSRF token. Treat uncertain cases
   and streams as unsafe. TLS does not conceal compressed lengths. The
   [gzip transreptors](https://github.com/ikigai-rs/ikigai-gonk/blob/134c6202259ed7de73bc759fb41a37ecf77f9fef/Cargo.toml#L1272-L1285)
   transform data but do not implement HTTP negotiation or this exclusion.
3. **Identity at servers, optional public proxy compression (recommended).** A configured reverse
   proxy can already compress an origin's identity response; deployments differ. Permit it only
   on answers to credential-free requests that carry no credentials, such as public static files and
   graphs, and apply the same
   BREACH exclusion. Deny compression where publicness or secret safety is uncertain. This saves
   bandwidth without changing servers, but operators must configure and test the edge. A proxy
   that weakens or changes a strong ETag can cause a later strong `If-Match` using the tag read
   through it to fail with 412 at the origin. Operators should disable compression on resources
   using strong `If-Match`, unless the proxy preserves end-to-end conditional-write semantics
   for each representation.

For either compression alternative, merge `Accept-Encoding` into `Vary` on both encoded and
identity variants, including 304s. A compressed representation needs a distinct strong `ETag`;
a transformer must adjust or remove invalid validators, `Content-Length` and range metadata.
See [RFC 9110 validators](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3.3) and
[Vary](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.5). Stream identity without
buffering; a compressed stream needs incremental encoding and a flush policy, possibly delaying
output or reducing the ratio, and can omit a strong tag if it cannot compute one.

Servers today ignore `Accept-Encoding`, including `identity;q=0`, and send identity; web-lib
(and gonk through it), web-srv, and the Python and TypeScript example servers would need changes
to return 406 instead. Such a header can be sent by a client explicitly refusing identity, for
example a specialized client requiring compression; ordinary clients generally accept identity.
[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3) permits ignoring the
preference or sending 406. A 406 adds implementation and interoperability work for an unusual
request, so retain the ignored header in each origin; a compressing proxy must negotiate its own
edge response. `Accept-Encoding: identity` receives identity under the recommended policy.

**Proposed exact rules-page sentence:** “Servers send responses without content coding and ignore
`Accept-Encoding`; a managed proxy MAY compress only responses to credential-free requests that carry no credentials when it
can rule out secret-bearing reflected content, with representation-specific validators and
`Vary: Accept-Encoding`.”

## Decision for Brian

Choose identity throughout: servers and managed proxies send uncompressed responses, including
public assets.

Choose gzip at servers: implement negotiation, the BREACH exclusion, validators, streaming and
behavioral tests before rollout.

Choose identity at servers with optional public proxy compression (recommended): keep origins as
they are and configure the edge exclusion, cache variants and conditional-write protection.
