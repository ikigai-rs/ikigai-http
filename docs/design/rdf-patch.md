# PATCH for graph resources

Status: design recommendations for Brian, not implemented. The [HTTP consistency
note](../research/http-consistency.md) chooses SPARQL 1.1 Update and requires atomic PATCH
and selected-view `If-Match`. This design concerns a resource mapped to one **named** store
graph G. It does not define PATCH for arbitrary RDF representations or a SPARQL endpoint.
A resource with domain invariants must validate the resulting graph in the same transaction or
not offer this operation; a raw graph grant must not bypass its domain rules.

## Request and scope

Advertise `Accept-Patch: application/sparql-update` on a graph resource that supports PATCH,
including a 415 response to an unsupported patch media type. The body is a UTF-8 SPARQL 1.1
Update request, not a SPARQL Protocol form or a URL selecting a dataset. An absent or unsupported
content type gets 415. Use a maintained SPARQL parser and validate the entire parsed request,
including nested patterns, before executing any operation. Do not scan or rewrite strings:
keywords can appear in literals, comments, IRIs, and prefixes.

Recommend this deliberately narrow profile of [SPARQL 1.1 Update](https://www.w3.org/TR/sparql11-update/):

- Allow `INSERT DATA`, `DELETE DATA`, `DELETE WHERE`, and `DELETE` and/or `INSERT` with
  `WHERE`; allow multiple operations in order, with standard prefix and base declarations.
  All data, templates and graph patterns must address G explicitly through `GRAPH <G>` or,
  where SPARQL permits it, `WITH <G>`. Resolve relative IRIs before the scope check using
  an explicit `BASE` or the target resource URI as the base. Match the resolved IRI to G
  exactly; the host's resource-to-G mapping is authoritative, not client input.
- Reject `LOAD`, `SERVICE` (including `SILENT` and nested occurrences), `CREATE`, `DROP`,
  `CLEAR`, `COPY`, `MOVE`, and `ADD`. Reject `USING`, `USING NAMED`, graph variables, and
  any default-graph access or reference to a graph other than G, including in subqueries and
  `EXISTS`. Reject protocol dataset parameters. This prevents hidden reads and surprising
  whole-graph operations; deleting all triples remains possible with a scoped `DELETE WHERE`.
- Follow SPARQL semantics within that profile: a nonmatching `WHERE` and deletion of an
  absent triple are successful no-ops, not failed tests. Blank nodes in inserted data are fresh;
  clients cannot address existing blank nodes by their serialization labels. Standard syntax
  restrictions on blank nodes and variables still apply.

For example, if G is `urn:example:g`, `INSERT DATA { GRAPH <urn:example:g> { <urn:s>
<urn:p> "v" } }` is allowed. An unqualified `INSERT DATA { <urn:s> <urn:p> "v" }` is
rejected: the store update's default graph is not G. No implicit wrapping changes the meaning
of a standard request.

## Authority, transaction and preconditions

Invoke `urn:iki:store:graph-update` with `graph=G` and the validated body, under the caller's
capability. Require `urn:cap:store:write:graph:<G>`; updates with `WHERE` also require
`urn:cap:store:read:graph:<G>` (or the store's broad read grant). An `If-Match` evaluation
also requires authority to read the selected representation. Do not elevate a write-only caller
to perform a read, reveal counts, or fall back to the broad update door. Authorization failures
precede graph-dependent results and follow the host's normal denial policy.

The [store interface at ccb88c3](https://github.com/ikigai-rs/ikigai-store/blob/ccb88c377c05ea158db98ef749a2c3c7f2ec0bea/README.md#-a-per-graph-write-scope-urncapstorewritegraphiri)
confines and commits a scoped update as one transaction. Its current `graph-update` interface
has no expected-state argument. Its default graph is not G, and older released versions can
silently no-op some out-of-scope deletions and reads; the profile validation is therefore required
independently of store version. Store confinement remains a second boundary, not a substitute for
profile validation.

Evaluate HTTP preconditions in RFC 9110 order. `If-Match` uses strong comparison against the
selected representation, including `*`; a resource without a readable representation fails it
with 412. Other read failures keep their own status. The validator check, profile execution,
invariant validation, and commit must share one serialization point against **all** writers of G.
Two concurrent requests with the same tag must not both commit if the first changes the selected
representation. Even without `If-Match`, apply the whole request atomically against one state;
no reader sees an intermediate operation, and any failure rolls back all operations.

A separate HTTP read followed by today's store update does not provide this guarantee. Require a
store-supported transaction or expected-state guard covering the selected representation and its
dependencies, checked at commit. Coordinate with the deferred general header-to-guard design in
ledger #5189; do not assume it is already settled. Until this integration exists, do not advertise
this PATCH profile as available: reject it before mutation rather than claim a conditional write
is atomic. A successful commit returns 204 with no body; return a new ETag only if it is computed
for the selected representation after commit. Apply normal PATCH cache invalidation rules.

## Failures and budgets

| Condition | Response | Effect |
|---|---|---|
| Invalid UTF-8 or malformed SPARQL | 400 | No change. |
| Unsupported media type | 415 and `Accept-Patch` | No change. |
| Valid SPARQL outside the profile or an invariant-violating result | 422 | No change; describe the rule without echoing graph data or credentials. |
| `If-Match` false, including a commit-time race on that header | 412 | No change. |
| An independently supplied resource state condition fails, or a concurrent change prevents an unconditional commit | 409 | No change; distinguish this from a false header. |
| Body exceeds the limit | 413 | No change, including for a streamed body. |
| Evaluation exceeds its budget | 422 | No change; say the operation exceeded its budget. A full queue or unavailable store is 503, not a semantic conflict. |

A `WHERE` matching no rows is not 409: SPARQL Update has no JSON Patch `test` operation.
A 422 budget refusal is a deterministic policy response to this request, not a promise that the
same workload always takes the same time. Use the normal negotiated error representation and
never return a partial success. See [RFC 5789 sections 2 and 2.2](https://www.rfc-editor.org/rfc/rfc5789#section-2)
for atomicity and PATCH error handling.

Recommend a 1 MiB limit on decoded request bytes, enforced while streaming and before parsing,
and a 5 second total deadline from admission through commit, including queueing and validation.
Hosts may set lower limits; larger limits require explicit host configuration, never a client
parameter that raises them. Use the store's algebra, scoped-copy, execution and concurrency bounds
as additional ceilings, not substitutes for the HTTP body limit. Store main documents a default
250,000-quad scoped copy bound and a 5 second execution budget; the copy bound does not apply
to every write-only operation, and a timed-out evaluator can continue consuming a bounded worker
after responding. A timeout must prevent a later commit, including after client disconnect; a
transport timeout alone is insufficient. Bound decompression and parsing as well as execution,
and reject content encodings the host cannot bound. Memory and parser costs need implementation
measurement before the recommended limits are approved.

## Verification plan

Hand-write versioned ASCII, LF-only rule vectors in `ikigai-http/tests/vectors/`, each citing the
relevant specification section or this profile. Each success case supplies graph G, graph in,
patch and graph out; parse RDF and compare graphs by isomorphism, not serialized blank-node
labels or triple order. Include insert, delete, delete/insert, ordered multi-operation update,
nonmatching `WHERE`, duplicate insert, blank nodes, prefixes and resolved relative IRIs. Failure
cases state status and unchanged graph: malformed input, each rejected operation, nested
`SERVICE`, other/default/variable graph, and a valid first operation followed by an invalid one.
Include literals and comments containing forbidden keywords to catch text-based validation.

The serving-only vectors and real-socket request/response suite belong in web-lib, not this client
repository. Exercise 415 and `Accept-Patch`, missing grants, `If-Match` strong/weak/list/`*`,
selected views and write-only resources, 409 versus 412 versus 422, byte boundaries, timeouts,
and rollback. Race two same-tag requests and race an unconditional patch with another writer;
assert no lost updates, no intermediate graph and no late commit after a timeout. Test the store
version and every writer path used by the host, including domain validation and cache invalidation.
These are proposed tests, not results of an implementation.

## Decisions for Brian

1. **Profile:** Recommend the explicit-G data and WHERE forms above, with all graph-management,
   external access and dataset-selection forms refused. This is narrower than the store API.
2. **Conditional writes:** Recommend requiring a shared atomic guard before enabling PATCH;
   coordinate its mapping with #5189 rather than deciding the general metadata mechanism here.
3. **Status:** Recommend 412 for failed HTTP preconditions, 409 for independent state conflicts,
   and 422 for valid but disallowed or unapplicable updates and execution-budget exhaustion.
4. **Limits:** Recommend 1 MiB decoded body and 5 seconds end to end, subject to measurement,
   plus the store's existing bounds; no client may raise them.
5. **Authority and verification:** Recommend graph-scoped write, plus read for WHERE or a
   conditional view, and shared isomorphism vectors plus real-socket behavioral tests.
