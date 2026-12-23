# Last-Modified across HTTP doors

Status: recommendation for Brian, not an adopted rule. Should ikigai's HTTP doors
emit `Last-Modified` and honor date preconditions, or deliberately leave them out?
This note checks main on 2026-12-23; source links pin the commits inspected.

## What exists

- **web-lib** (`ikigai-web` in ikigai-cli) deliberately [sends no
  `Last-Modified`](https://github.com/ikigai-rs/ikigai-cli/blob/8b49a01d96f308a4cd8068f1f525ed85d70f091e/crates/ikigai-web/src/stream.rs#L21-L31).
  Its [whole read](https://github.com/ikigai-rs/ikigai-cli/blob/8b49a01d96f308a4cd8068f1f525ed85d70f091e/crates/ikigai-web/src/lib.rs#L2709-L2737)
  uses a strong tag and `If-None-Match`; its [streamed read](https://github.com/ikigai-rs/ikigai-cli/blob/8b49a01d96f308a4cd8068f1f525ed85d70f091e/crates/ikigai-web/src/stream.rs#L105-L142)
  has a tag only when a validator is available. Its [closed endpoint header allowlist](https://github.com/ikigai-rs/ikigai-cli/blob/8b49a01d96f308a4cd8068f1f525ed85d70f091e/crates/ikigai-web/src/entity.rs#L45-L98)
  does not admit `Last-Modified` either.
- **web-srv** (the standalone server) [projects an ETag and evaluates
  `If-None-Match`](https://github.com/ikigai-rs/ikigai-web/blob/0274e9cec9b8ad96fb82992e850bd819b2524836/src/serve.rs#L557-L650),
  without a date validator in this read path. Gonk uses web-lib; the [inventory](../research/http-consistency.md#feature-by-implementation)
  records the other faces and their example-only servers. This decision concerns ikigai
  doors, including future implementations, not arbitrary origin servers.
- **ikigai-http**, the outbound client, [saves origin validators](https://github.com/ikigai-rs/ikigai-http/blob/dc63ebddb88e44dbceaf34f5d6442b156af40b9e/src/lib.rs#L1558-L1562),
  sends either or both [conditional fields on stale revalidation](https://github.com/ikigai-rs/ikigai-http/blob/dc63ebddb88e44dbceaf34f5d6442b156af40b9e/src/lib.rs#L938-L953),
  and [uses a 304 to refresh the cached body](https://github.com/ikigai-rs/ikigai-http/blob/dc63ebddb88e44dbceaf34f5d6442b156af40b9e/src/lib.rs#L1058-L1084).
  It can also use [Last-Modified for heuristic freshness](https://github.com/ikigai-rs/ikigai-http/blob/dc63ebddb88e44dbceaf34f5d6442b156af40b9e/src/lib.rs#L1520-L1540).
  Gonk's outbound call and the other faces' scope are in the inventory above; this rule
  must not remove client support for dates supplied by other origins.

## What the kernel knows

Core carries [expiry and dependency threads](https://github.com/ikigai-rs/ikigai-core/blob/2c6cf194f4683af84ddb4b129d4151e7cfd34091/crates/ikigai-core/src/repr.rs#L156-L178)
for cache validity, and [unions threads from sub-resources](https://github.com/ikigai-rs/ikigai-core/blob/2c6cf194f4683af84ddb4b129d4151e7cfd34091/crates/ikigai-core/src/repr.rs#L302-L315).
A cut invalidates an answer; neither the thread nor the expiry deadline records when its
selected representation last changed. Core can retain an [opaque origin Last-Modified](https://github.com/ikigai-rs/ikigai-core/blob/2c6cf194f4683af84ddb4b129d4151e7cfd34091/crates/ikigai-core/src/repr.rs#L242-L257)
for revalidation, but that is the origin's claim, not a timestamp core computes for a
composite. A composite could truthfully advertise a date only with reliable change times
covering every input **and** the composition and selected view; the latest input time
alone misses changes to the composition and may overstate when its output changed. If
any necessary time is unknown, omit the date rather than invent one from now or expiry.

HTTP dates have one-second precision ([RFC 9110 sections 5.6.7 and 8.8.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2.2));
two changes in one second can share a date. Content-based ETags distinguish changed
selected representations without that clock granularity and support `If-None-Match`
revalidation and `If-Match` comparisons, though not every stream has a tag and a door's
separate write check is not an atomic update guarantee.

If date conditions are implemented, [RFC 9110 section 13.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2.2)
orders evaluation after normal request checks: `If-Match`, otherwise
`If-Unmodified-Since`; then `If-None-Match`, otherwise `If-Modified-Since` for GET or
HEAD; then `If-Range` for a GET with Range. A failed condition ends evaluation as the RFC
specifies. In particular, `If-None-Match` takes precedence over `If-Modified-Since`.

## Alternatives and recommendation

1. **Omit dates at the doors (recommended).** Keep entity-tag conditions where a tag is
   available and ignore date preconditions when no last-modification date is available.
   This matches the current doors and avoids claiming a time the kernel cannot establish.
   The cost is no date-only revalidation or date-based write condition for clients of
   these doors, including streams without tags.
2. **Add dates across doors where known.** Define representation-level change-time
   provenance, including composition, view changes, unknowns, clock behavior and
   subsecond collisions; then implement the RFC order above and test it over sockets in
   every door. This helps date-only clients but costs a cross-kernel metadata contract,
   migration and ongoing tests; a date cannot safely be fabricated for unknown cases.

Proposed exact rules-page sentence:

> Ikigai HTTP doors omit `Last-Modified` and ignore `If-Modified-Since` and `If-Unmodified-Since` because the kernel does not establish a last-change time for every selected representation, including composites.

## Decision for Brian

Choose to omit date validators at ikigai doors and retain ETag-based conditions.
Acceptance makes the sentence above the shared rule and keeps outbound origin-date support;
choosing dates instead requires the provenance contract and ordered cross-door implementation
and tests described in alternative 2 before a date can be served truthfully.
