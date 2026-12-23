# Response compression: decision note

**Question.** Should the shared HTTP rules require servers to compress responses? The
[accepted consistency plan](../research/http-consistency.md) left this open. Recommend **no
HTTP response compression for now**: this preserves current server behavior, avoids a new
secret-dependent length side channel, and leaves deployment operators one less policy to keep
consistent. This is a proposal for Brian, not a recorded decision.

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

## Alternatives and consequences

1. **Identity only (recommended).** Servers send no `Content-Encoding`; they honor
   `Accept-Encoding: identity`. If identity is explicitly unacceptable and no coding is offered,
   respond 406 rather than send an unacceptable representation. Stream without buffering for a
   compressor. Cost: larger transfers, including for public text; a managed proxy must disable
   response compression too for this rule to describe what clients actually receive.
2. **Gzip only, with a BREACH exclusion.** Gzip can reduce bandwidth for public text, but costs
   CPU, adds negotiation and cache variants, and needs socket-level tests and consistent proxy
   configuration. Never compress a credentialed response that can include both a secret and
   attacker-controlled reflected input; this includes authenticated pages or errors that echo a
   request value alongside a CSRF token or other secret. Treat responses as unsafe when that
   combination cannot be ruled out, including streams. TLS does not hide compressed lengths.
   Honor `identity`, quality values and refusals; return 406 when neither identity nor gzip is
   acceptable. Streaming gzip needs incremental encoding and flush policy, not whole-body
   buffering, and may delay delivery or cost compression ratio. Existing
   [ikigai-compress gzip transreptors](https://github.com/ikigai-rs/ikigai-gonk/blob/134c6202259ed7de73bc759fb41a37ecf77f9fef/Cargo.toml#L1272-L1285)
   transform representation data; they do not implement HTTP negotiation or the exclusion.

A reverse proxy may already compress an otherwise uncompressed origin response when configured
to do so; its behavior is deployment-specific. It must follow the chosen policy at the public
edge, including the exclusion if gzip is chosen. When compression is negotiated, merge
`Accept-Encoding` into `Vary` on both encoded and identity variants, including 304 responses.
A strong `ETag` for gzip must differ from the identity tag because the representation bytes
differ; an intermediary transforming a body must adjust or remove an invalid strong validator,
length and range metadata. A streaming encoder without a known validator can omit the tag; it
must not reuse the identity strong tag for different bytes. See
[RFC 9110 on content coding and validators](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3.3)
and [Vary](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.5).

**Proposed exact rules-page sentence:** “Servers and managed proxies do not apply HTTP response
content coding; they serve identity when it is acceptable and return 406 when it is explicitly
unacceptable.”

## Decision for Brian

Choose identity-only responses for now. Yes puts the sentence above in the future rules page and
requires managed proxies to disable response compression; no selects gzip only with the exclusion
and requires negotiation, validator, cache, streaming and real-socket coverage before rollout.
