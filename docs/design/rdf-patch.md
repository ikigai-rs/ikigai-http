# PATCH for graph resources

The [HTTP consistency note, section 2](../research/http-consistency.md) settles the RDF
format, SPARQL 1.1 Update (`application/sparql-update`). This proposal lets a client patch
one declared graph using just its URL. The store applies the entire update atomically.
A separate HTTP `If-Match` check can still race another writer. The final section lists
the choices that need Brian's approval. No implementation ships with this design.

## Resource map and discovery

For example, a host registers the following binding. The names of the metadata fields
are proposed. The host owns the binding and keeps it stable through the request.

| Resource or operation | Host binding | Required authority |
|---|---|---|
| `https://example.org/graphs/notes` | Resource Meta declares `kind=graph`, `graph=urn:example:notes` (G) and its patch formats | Normal route access to discover formats. Only authorized readers see G in Meta. |
| GET or HEAD at that URL | Source for G, for example `urn:iki:store:graph-construct` with `graph=G`, serving Turtle (`text/turtle`) or N-Triples (`application/n-triples`) | `urn:cap:store:read:graph:urn:example:notes` |
| PATCH at that URL | Sink adapter calls `urn:iki:store:graph-update` once with `graph=G` and the update as `content` | `urn:cap:store:write:graph:urn:example:notes` and, for a `WHERE`, the read grant above |

Take G only from trusted routing metadata. Reject protocol dataset selectors in the URL
(400). A client can send an unqualified patch without knowing G. To use an explicit name,
read the resource's Meta through the host's catalog by URL. For direct identification the
host can publish the target URL itself as G. For indirect identification, never guess G
from the URL. Hosts that keep G private can omit it from public descriptions.

The [store's scoped write](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/README.md#L236-L316)
requires `urn:cap:store:write:graph:<G>` and, for any `WHERE`, also
`urn:cap:store:read:graph:<G>` or broad read. A declared graph resource exists even when G contains no triples; data-only edits need
only the write grant. Use the caller's grants throughout. Never retry through the broad update endpoint.
A domain resource whose invariants the transaction cannot enforce must omit this format.

[ikigai-cli PR 810](https://github.com/ikigai-rs/ikigai-cli/pull/810) advertises JSON
Merge Patch on the strength of Sink alone. Replace that inference for declared resources
with the formats their adapters actually implement. Use the same list on OPTIONS and
patch media-type errors, following [RFC 5789 section 3.1](https://www.rfc-editor.org/rfc/rfc5789#section-3.1).

| Declared editing support | Response header |
|---|---|
| Graph only, including a Turtle graph | `Accept-Patch: application/sparql-update` |
| JSON Merge Patch only | `Accept-Patch: application/merge-patch+json` |
| Both adapters for the same resource | `Accept-Patch: application/merge-patch+json, application/sparql-update` |
| Neither | Omit the header and PATCH from Allow. |

Dispatch on patch Content-Type. Offer both only if the JSON adapter can atomically edit a
defined JSON model of the same state and preserve its invariants. A JSON serialization
alone does not qualify. Never apply Merge Patch to Turtle.

## Update profile

[Graph Store HTTP Protocol section 5.7](https://www.w3.org/TR/sparql11-http-rdf-update/#http-patch)
is informative. It describes PATCH with SPARQL Update for the graph identified "directly
or indirectly" by the request and suggests 422 for changing another graph or multiple
graphs. [SPARQL 1.1 Update section 2](https://www.w3.org/TR/sparql11-update/#graphStore)
allows the service to override the default graph. For this request G is the default and
the only addressable named graph. Both examples below insert the same triple.

```sparql
INSERT DATA { <urn:s> <urn:p> "v" }
```

```sparql
INSERT DATA { GRAPH <urn:example:notes> { <urn:s> <urn:p> "v" } }
```

1. Parse the full UTF-8 Update document at the HTTP door in web-lib. Allow standard
   `BASE` and `PREFIX`. Supply the absolute target URI as the initial base, honor explicit
   declarations, and compare resolved graph IRIs exactly to G. An IRI used as a subject,
   predicate or object does not select a graph.
2. Allow `INSERT DATA`, `DELETE DATA`, `DELETE WHERE` and `DELETE` and/or `INSERT` with
   `WHERE`, in order. Allow `GRAPH <G>` and `WITH <G>` where legal. Allow a single
   `USING <G>` per modify operation. Like `WITH <G>` it supplies G for bare reads, but
   it sets only the query dataset and leaves its named graph set empty. Preserve that
   distinction, including an empty match for `GRAPH <G>` in that dataset. Templates
   still target G. Refuse repeated `USING`, `USING NAMED` and any other dataset.
3. Reject graph variables and every other graph name in data, templates and patterns,
   where retained in the parsed update, even in an unreachable branch. Walk subqueries, paths, expressions, `EXISTS` and
   `NOT EXISTS`. Reject all `SERVICE` and `LOAD`, including `SILENT`, and all `CREATE`,
   `CLEAR` and `DROP`. Limit syntax to 1.1. Exclude `LATERAL`, `ADJUST`, RDF 1.2
   terms and functions, and other extensions even when the store build accepts them.
4. A syntactically valid request with no parsed operations (including empty, comments
   or prologue only) succeeds with 204. A permitted operation that changes nothing succeeds.
   Deleting a missing triple, inserting a duplicate or matching no rows is a no-op.
   Inserted blank nodes are fresh. Serialization labels cannot name existing blank nodes.

### What the parsers must preserve

Use the parsed update from a maintained parser. [spargebra's grammar](https://docs.rs/crate/spargebra/0.4.8/source/src/parser.rs)
lowers `COPY`, `MOVE` and `ADD` into other operations, and emits none when their
endpoints are equal, including names that disappear entirely in that lowering. Refuse `LOAD`, `CLEAR`, `DROP`, `CREATE`, `SERVICE`, graph
variables and every graph name other than G throughout the parsed update. `COPY` and
`MOVE` between different graphs contain a `DROP` and are refused. `ADD` involving
another named graph is refused by name. Equal-endpoint transfers disappear; `ADD`
between the default graph and G is a no-op because they denote the same graph. These
otherwise permitted no-op transfers answer 204 instead of 422, including an equal-endpoint
transfer on an outside name that disappears from the parsed update. It has no effect;
the parsed form cannot distinguish it from an empty update. The parser exposes `LATERAL`, `ADJUST`, and RDF 1.2 terms and functions as
variants for the profile walk. Check syntax first (400), then profile rules (422).
The store's new mode must itself refuse `DROP`: `COPY DEFAULT TO <G>` lowers to
`DROP SILENT <G>` followed by a copy, and would empty G if default means G.

[Store confinement](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/src/confine.rs#L409-L435)
currently refuses bare default reads and deletes. A default insert that escapes is denied.
Scoped reads already use G as default. The confinement notes explicitly leave that
change open for updates because previously refused requests have no effects to preserve.
Add an opt-in mode to graph-update that maps default template and data destinations to G and supplies G for default reads unless a
dataset clause specifies them. Preserve explicit graph patterns and operate on one
logical graph throughout the sequence. Keep confinement checks on reads and actual effects.

Today graph-update [parses the text again](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/src/confine.rs#L225-L245)
without a base argument. Relative IRIs without a suitable in-document base would fail.
Add an optional initial base IRI argument in that mode. Pass the identical target URI and
unchanged body to both parses. Pin compatible grammar versions and test that both resolve
relative IRIs and explicit overrides identically. Until both options exist, keep the
adapter disabled. Existing store callers retain their current defaults.

## Request order and outcomes

Use the first applicable stage below. [RFC 9110 sections 13.2.1 and 13.2.2](https://www.rfc-editor.org/rfc/rfc9110#section-13.2.1)
put ordinary failures known before processing content ahead of preconditions.

1. Apply normal framing, routing, authentication and method checks. Check grants, then
   the declared resource binding. A declared graph resource exists even if G has no
   stored triples or named-graph membership. GET returns an empty graph and PATCH may
   insert its first triple. An undeclared route is 404. Authorize before reading data.
2. Reject unsupported content coding, then missing or unsupported media type, then
   excessive declared length. A framing or body limit already enforced by the transport
   can fail earlier. Only identity coding is supported.
3. Check preconditions in RFC order before parsing content. Use the view GET would select
   with the same `as=` and `Accept`. Compare `If-Match` strongly against any listed tag.
   A weak tag cannot match. The wildcard needs a current representation. An existing
   resource with no readable view fails the condition with 412. A denied or unavailable
   read keeps its own error. A matching `If-None-Match` on PATCH also yields 412.
4. Bound any remaining streamed bytes, validate UTF-8, parse, then check the profile.
   Thus an unsupported type beats a stale tag, and a stale tag beats malformed SPARQL
   or a forbidden operation. Check the entire sequence before invoking the store.
5. Execute once under the store writer. All operations see earlier changes in order.
   Commit together or roll back together, with no intermediate state visible. Invalidate
   affected cached views on success. Return 204 without counts or a body. Omit ETag
   unless it represents the committed selected view.

The separate tag read catches a change already visible at step 3. Two writers can both
pass it and commit in turn. Even without a header, graph-update already makes the patch
itself atomic. Never split it into HTTP read, local edit and replacement. If a future
guard compares an expected state inside the transaction, preserve who supplied it.

| Condition | Response | Where decided |
|---|---|---|
| Missing grant or an insert that escapes G at execution | 403 | Kernel `Denied` |
| Undeclared graph resource | 404 | Routing; a declared empty graph is not absent |
| Unsupported Content-Encoding | 415 with `Accept-Encoding: identity` | HTTP door, [RFC 9110 section 12.5.3](https://www.rfc-editor.org/rfc/rfc9110#section-12.5.3) |
| Missing or unsupported Content-Type | 415 with the resource's `Accept-Patch` | HTTP door |
| Too many request bytes | 413 | HTTP body limit |
| False HTTP precondition, including a future header-derived guard mismatch | 412 | HTTP door |
| Invalid UTF-8 or malformed update | 400 | HTTP door |
| Well-formed update outside this profile, including an explicit outside insert | 422 | HTTP door returns a local validation response before dispatch |
| Store rejects an outside or default read or delete, LOAD, SERVICE, scoped-copy size, join, algebra or nesting bound | 400 | Kernel `InvalidArgument` |
| Independent resource state argument fails | 409 | Kernel `Conflict`. This profile introduces no such argument. |
| Evaluation budget exhausted | 422 | Kernel `OverBudget` |
| Writer wait exhausts the budget | 504 | Kernel `Timeout` |
| Store unavailable | 503 | Kernel `Unavailable` |

Keep [web-lib's error_status](https://github.com/ikigai-rs/ikigai-cli/blob/3d26f88930dcc3dc37ee9ce901d6b6756eca07ff/crates/ikigai-web/src/lib.rs#L3226-L3241)
unchanged. Only `OverBudget` maps to 422 there. The earlier profile rejection uses the
door's negotiated error response directly. Never classify by matching store messages.
Describe the failed rule in words without quoting graph data or credentials. A nonmatching
`WHERE` cannot signal 409. See [RFC 5789 section 2.2](https://www.rfc-editor.org/rfc/rfc5789#section-2.2).

## Limits

- **Existing byte limits.** Web-lib defaults to 1 MiB. The store's `MAX_SPARQL_BYTES`
  is a compile-time 1 MiB ceiling. Cap this route at the lesser of the host limit and
  1,048,576 bytes, counting streamed bytes before parsing. Raising the HTTP setting cannot
  raise the store constant. Identity coding and unchanged text keep both counts equal.
- **Existing store limits.** Retain nesting depth 64, 32 join operands and 1,024 algebra
  nodes. The configurable scoped-copy bound defaults to 250,000 quads where copying is
  required for a reader. It is not a limit on every data-only write. The
  [store budget](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/README.md#L1239-L1324)
  defaults to 5 seconds. A host grant `urn:cap:store:budget:<ms>` can raise it per caller
  up to 120 seconds. A request can only lower it.
- **Proposed HTTP work limit.** Start a 5-second clock after body receipt for validation
  and execution. Keep the transport's body timeout separate. Bound parser nesting before
  recursion, run the door parser on a stack sized for its input and build, limit concurrent
  parses and charge validation time against the clock. The store measured overflow on a
  2 MiB thread at 34 nested function calls in a debug build; overflow aborts the host.
  See [store limits](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/src/limits.rs#L158-L165). On
  validation timeout return a local 422 without dispatch. Pass only the remaining time
  as a store budget, subject to any lower caller limit. A larger grant alone cannot
  extend this route's deadline. The store already refuses a commit after the caller gives up;
  [the graph-update budget test](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/tests/sparql_time_budget.rs)
  checks that a timed-out update leaves the graph unchanged. A timed-out worker may still
  consume a bounded slot.
  Measure peak memory and concurrent latency before rollout.

## Verification plan

Hand-write `tests/vectors/rdf_patch_vectors.json` in ikigai-http following
[auth_vectors.json](../../tests/vectors/auth_vectors.json), with `version` 1, ASCII using
Unicode escapes, LF only and a source section per case. Each case names the target URI,
G, graph in (N-Triples), patch text and expected graph out. For example, under SPARQL
Update section 3.1.1, start with an empty existing graph, apply
`INSERT DATA { _:a <urn:p> "v" }` and expect `_:b <urn:p> "v" .`. Compare parsed graphs
by isomorphism, preserving shared blank-node identity while ignoring labels and line order.
On refusal name the rule and require unchanged G and an unchanged neighboring graph.

Cover all allowed forms, ordered updates, no matches, duplicate inserts, fresh blank nodes,
prefixes, relative IRIs, explicit BASE, WITH and USING datasets. Include malformed syntax,
empty requests, every excluded form, nested SERVICE, identity transfers amid valid edits, `COPY DEFAULT TO <G>` (refused without emptying G),
keywords in comments and literals, and an invalid last operation after a valid first one.
Keep serving-only vectors and real-socket tests in web-lib. These are proposed checks.

## Build items

The smallest useful first release comprises items 1–7. Items 8–9 wait for the
state definition and typed answer metadata in ledger #5189. Each item can be handed
out separately; its dependencies must land first.

| Item and repository | Depends on | Acceptance test |
|---|---|---|
| 1. Write shared rule vectors in ikigai-http | Profile decision | Validate version, citations, ASCII and LF; test graph isomorphism and non-isomorphism. |
| 2. Add initial base support in ikigai-store | Base decision | Resolve relative IRIs with and without explicit BASE; preserve legacy behavior. |
| 3. Add opt-in scoped default and profile mode in ikigai-store | Item 2 and graph naming decision | Mix bare and explicit writes and reads; verify USING and isolation. Refuse DROP including lowered `COPY DEFAULT TO <G>` without changing G. |
| 4. Add resource declarations in ikigai-cli, web-lib | Discovery decision | OPTIONS and 415 show exactly the declared formats for all four combinations. |
| 5. Add bounded, stack-sized profile parsing in ikigai-cli, web-lib | Items 1–3 | Run vectors, including lowered transfers and extensions; compare both parsers' resolved names and exercise nesting and stack limits. |
| 6. Connect PATCH to graph-update in ikigai-cli, web-lib | Items 2–5 | Over sockets test grants, declared empty graphs, tags, view selection and precedence. |
| 7. Add behavioral cases in ikigai-cli, web-lib | Item 6 | Exercise status, byte boundaries, rollback, cache invalidation and simultaneous writers; force two tag checks before either commit. |
| 8. Add an expected-state argument in ikigai-store | State definition from ledger #5189 | Race two updates on one expected value; one commits and one returns Conflict. |
| 9. Map conditional headers in ikigai-cli, web-lib | Item 8 and typed answer metadata | Race edits with the same tag; one succeeds and one gets 412. An independent mismatch gets 409. |

## Upgrade from older versions

This note changes no deployed behavior. Existing graph-update calls keep their defaults.
On rollout leave undeclared legacy JSON routes on their existing path. Explicitly declare
graph routes and remove inherited Merge Patch advertising there. Enable SPARQL only after
the required store options and validator are available. Clients should consult OPTIONS
again after upgrade. No graph migration is required.

## Decisions for Brian

1. **How does a patch name G?** Requiring every operation to name G fits today's store
   but forces URL-only clients to discover it and can expose an internal name. Making G
   the default while accepting explicit G supports both clients but needs a store option
   or careful translation of parsed templates and nested reads. Unqualified-only syntax
   hides G but rejects existing explicit clients and still needs mapping.
   [Community Solid Server's SparqlUpdatePatcher](https://github.com/CommunitySolidServer/CommunitySolidServer/blob/642e4f037227424d35c296e56030b2370d28d30b/src/storage/patch/SparqlUpdatePatcher.ts#L89-L101)
   refuses GRAPH in delete and insert clauses. The [Solid Protocol](https://solidproject.org/TR/protocol)
   requires N3 Patch for RDF documents. SPARQL Update alone does not satisfy it.
   **Recommend G as default plus explicit G, with a store option.** Translating and
   serializing at the door risks dataset changes and expansion past the byte limit.
2. **When can conditional writes ship?** Waiting for a shared guard blocks all graph
   PATCH, including already atomic unconditional requests. A separate check matches
   other writes but leaves a race. Refusing conditional PATCH breaks clients that depend
   on validators. Adding an expected-state argument to graph-update gives atomic comparison
   but needs a state definition and a way to obtain it from the selected answer. A client
   can guard changes in WHERE today, but 204 drops counts. A follow-up GET can observe
   the resulting state without proving a match. Reliable acknowledgment needs a new
   result contract or a unique marker written by the matching operation and read back.
   **Recommend shipping the documented separate check** and adding the argument when
   ledger #5189 can map typed answer metadata, which the kernel does not yet provide.
3. **Who validates the profile?** A new opt-in mode inside graph-update can enforce
   the profile with one parse and no parser in web-lib. Its refusals reach clients as
   400 or 403, not 422, until the kernel has an error mapped to 422. A dedicated endpoint
   could centralize parsing but needs a typed profile error and HTTP mapping. **Recommend
   validation at the HTTP door** for precise 422 responses, accepting a parser dependency,
   duplicate CPU and memory costs, stack sizing and version coordination. The store mode
   must independently enforce confinement and refuse DROP. Data-only support would lose
   conditional edits, while vendor extensions would reduce portability.
4. **When does a graph resource exist?** An existing-only resource can distinguish an
   absent graph from an empty one, but needs a consistent GET existence check, transactional
   recheck, both grants and a separate provisioning operation that creates G before the
   first triple can be inserted. Creating an absent graph on PATCH needs an existence policy
   and can resurrect a resource after a stale edit. A declared resource can instead exist
   even with no stored triples or membership: `INSERT DATA` writes its first triple, GET
   returns empty and data-only edits need only the write grant. This cannot distinguish a
   deliberately dropped graph from an empty one while the route remains declared; removal
   requires changing the host declaration. **Recommend declared-resource existence**, so
   GET and PATCH agree and provisioning the route suffices.
5. **How are formats discovered?** Inferring from Sink is cheap but advertises unusable
   formats. Inferring from GET media types confuses serialization with edit support.
   **Recommend explicit per-resource declarations** at the cost of adapter registration.
6. **Which limits apply?** Store-only limits let privileged jobs run longer but leave the
   HTTP parse unbounded in time. A shorter fixed cap sheds work sooner but can reject
   ordinary large graphs. **Recommend the 1 MiB ceiling and shared 5-second work limit**
   pending measurements, accepting less execution time when validation is expensive.
