# OAuth, OpenID Connect, JOSE and HTTP signature libraries

Status: research for Brian (ledger #4244), not an adoption or a security audit. This
compares published libraries, not running services. The [HTTP consistency
note](http-consistency.md#decisions-brian-2026-11-24) requires maintained libraries
for these protocols. Its older section 4 suggestion to implement RFC 9421 ourselves
is superseded by that decision. The four language choices below are **stacks**:
no single candidate supplies all four protocols. A provisional choice is not a
claim that every required integration is ready.

All linked sources and registry/API results were read on **2026-12-23 UTC**. Release
means latest stable registry release, not a repository prerelease. Commit dates are
latest default-branch commits, not necessarily commits to the named package in a
monorepo. Advisory links show public published advisories, including fixed historical
ones; private reports and unpublished advisories cannot be counted. An empty public
list is not evidence of an absence of vulnerabilities. [OSV](https://osv.dev/)
`/v1/query` returned no results for each named version below when queried by its
registry ecosystem and package name on that date; this is a separate database
snapshot, not a substitute for reading the linked advisories. "Unverified" means
that the source examined did not establish the requested property. `none` below is
the JOSE algorithm, not an OAuth client authentication method. RFC 9421 uses its
own algorithm identifiers, so JOSE `none` and JOSE algorithm confusion are not
applicable to those rows; an application must still bind the expected signature
algorithm and trusted key to its verification policy.

## The three jobs

These are the jobs waiting on this choice; each decision below names which library does each.

1. **OAuth 2 client in ikigai-http**: authorization code with PKCE (RFC 7636) and the device grant (RFC 8628).
2. **Resource server in the ikigai-web library**: validate JWT access tokens (RFC 9068: `typ` of `at+jwt`, `iss`, `aud`, `exp`, signature) or introspect them (RFC 7662).
3. **DPoP (RFC 9449)**: client proofs signed with ES256, and server verification with a `jti` replay cache and server nonces.

## Rust

The wasm and graph results refer to the isolated checks described after this table.
The graph counts are unique package name/version pairs, including the candidate but
excluding the empty consumer; they are standalone resolutions, not incremental
counts against ikigai's existing dependency graph.

| Library, release and license | Maintenance and public advisories | Algorithms, `none`, and key/algorithm binding | DPoP | wasm and graph |
|---|---|---|---|---|
| [`oauth2` 5.0.0, 2025-01-21; MIT OR Apache-2.0](https://crates.io/api/v1/crates/oauth2) | [Last commit 2026-02-22](https://github.com/ramosbugs/oauth2-rs/commits/main/); [public advisories](https://github.com/ramosbugs/oauth2-rs/security/advisories) empty. | OAuth protocol client, not a JWT verifier; JOSE algorithm defaults and `none` do not apply. It recommends [openidconnect for authentication](https://github.com/ramosbugs/oauth2-rs). | No built-in DPoP support verified; [oauth-dpop](https://docs.rs/oauth-dpop/0.2.0/oauth_dpop/) offers an adapter. | Pass; 83 packages, including reqwest, rand and sha2. |
| [`openidconnect` 4.1.0, 2026-10-31; MIT](https://crates.io/api/v1/crates/openidconnect) | [Last commit 2026-12-06](https://github.com/ramosbugs/openidconnect-rs/commits/main/); [public advisories](https://github.com/ramosbugs/openidconnect-rs/security/advisories) empty. | The [verifier](https://docs.rs/openidconnect/4.1.0/src/openidconnect/verification/mod.rs.html) has no default explicit allowlist; compatible supported algorithms are considered, public clients disallow symmetric signatures, and `none` is rejected. It matches key type and use and supports an explicit algorithm allowlist; the separate insecure verifier disables checks. Configure the expected algorithms rather than relying on the broad default. | Built-in proof handling not verified. It builds on `oauth2`, but compatibility of its HTTP interface with the adapter has not been tested. | Pass; 151 packages, including oauth2, rsa, p256 and ed25519-dalek. |
| [`jsonwebtoken` 12.0.0, 2026-11-13; MIT](https://crates.io/api/v1/crates/jsonwebtoken) | [Last commit 2026-12-05](https://github.com/Keats/jsonwebtoken/commits/master/); [public advisories](https://github.com/Keats/jsonwebtoken/security/advisories) include historical claim validation and HMAC-key findings; check affected versions before adoption. | Read at 12.0.0. `Validation::default()` is `Validation::new(HS256)` ([validation.rs L161-L165](https://docs.rs/crate/jsonwebtoken/12.0.0/source/src/validation.rs#161)); every `Validation` requires `exp` and checks `aud` only when the token has it ([L119-L137](https://docs.rs/crate/jsonwebtoken/12.0.0/source/src/validation.rs#119)). The header `alg` must be in `validation.algorithms`, and all allowed algorithms must belong to the key family ([decoding.rs L289, L357-L369](https://docs.rs/crate/jsonwebtoken/12.0.0/source/src/decoding.rs#357)). There is no `none` value: an unknown name fails to parse ([algorithms.rs L91](https://docs.rs/crate/jsonwebtoken/12.0.0/source/src/algorithms.rs#91)). The HMAC verifier refuses a key not made as HMAC ([hmac.rs L57-L59](https://docs.rs/crate/jsonwebtoken/12.0.0/source/src/crypto/rust_crypto/hmac.rs#57)). But `DecodingKey::from_secret` will take public-key bytes, so the caller must not build a secret from a public key. RFC 9068: no `typ` check in `Validation`; the caller must check `header.typ == "at+jwt"`, set `iss` and `aud`, and add `aud` and `iss` to `required_spec_claims`. | JOSE primitives only. | Pass with `rust_crypto` once the consumer sets getrandom 0.4 `wasm_js`; Fail without it (getrandom `compile_error`). 84 packages. |
| [`josekit` 0.11.1, 2026-11-28; MIT OR Apache-2.0](https://crates.io/api/v1/crates/josekit) | [Last commit 2026-12-13](https://github.com/hidekatsu-izuno/josekit-rs/commits/master/); [GHSA-gxvx-r3w2-mm6m](https://github.com/hidekatsu-izuno/josekit-rs/security/advisories/GHSA-gxvx-r3w2-mm6m) affects JWE through 0.10.3. | Read at tag v0.11.1. There is no default set: `decode_with_verifier` takes one verifier, and the header `alg` must equal that verifier's algorithm ([jws_context.rs L402-L410](https://github.com/hidekatsu-izuno/josekit-rs/blob/v0.11.1/src/jws/jws_context.rs#L402-L410)). `none` is accepted only by the separate `decode_unsecured` ([jwt.rs L77](https://github.com/hidekatsu-izuno/josekit-rs/blob/v0.11.1/src/jwt.rs#L77)). HMAC verifiers built from a JWK require `kty` `oct` ([hmac.rs L151-L155](https://github.com/hidekatsu-izuno/josekit-rs/blob/v0.11.1/src/jws/alg/hmac.rs#L151-L155)), but `verifier_from_bytes` takes any bytes ([L120](https://github.com/hidekatsu-izuno/josekit-rs/blob/v0.11.1/src/jws/alg/hmac.rs#L120)), so key confusion is the caller's to avoid, as in `jsonwebtoken`. RFC 9068 claim checks were not read. | JOSE primitives only. | Default `openssl`: Fail (no OpenSSL for the target). With `default-features = false` and `wasm-js` plus every `*-rustcrypto` and dalek/goldilocks feature: Pass, 120 packages. |
| [`oauth-dpop` 0.2.0, 2026-12-04; MIT OR Apache-2.0](https://crates.io/api/v1/crates/oauth-dpop) | **New:** [both versions](https://crates.io/api/v1/crates/oauth-dpop) (0.1.0 and 0.2.0) were published on 2026-12-04, about three hours apart; 30 downloads in total. One owner, the GitHub user [doxxx93](https://crates.io/api/v1/crates/oauth-dpop/owners); repository created 2026-12-04, no stars, 7 open issues ([repository API](https://api.github.com/repos/doxxx93/oauth-dpop)). [Last commit 2026-12-04](https://github.com/doxxx93/oauth-dpop/commits/main/); [public advisories](https://github.com/doxxx93/oauth-dpop/security/advisories) empty. Tests at the tag check RFC 9449 figures 2, 7 and 13 verify, and the figure 4 key thumbprint and figure 14 `ath` ([tests/rfc_vectors.rs](https://github.com/doxxx93/oauth-dpop/blob/v0.2.0/tests/rfc_vectors.rs#L114-L170)). | Read at tag v0.2.0. When the caller sets none, the verifier accepts ES256/384/512, PS256/384/512, RS256/384/512, Ed25519 and EdDSA ([alg.rs L40-L52](https://github.com/doxxx93/oauth-dpop/blob/v0.2.0/src/verifier/alg.rs#L40-L52), [mod.rs L255-L257](https://github.com/doxxx93/oauth-dpop/blob/v0.2.0/src/verifier/mod.rs#L255-L257)). `none` and HS* have no `Algorithm` value, so they are refused ([alg.rs L101-L109](https://github.com/doxxx93/oauth-dpop/blob/v0.2.0/src/verifier/alg.rs#L101-L109), [mod.rs L503-L510](https://github.com/doxxx93/oauth-dpop/blob/v0.2.0/src/verifier/mod.rs#L503-L510)). No MAC exists, so a public key cannot be used as an HMAC secret; the `jwk` must also match the `alg` key type and curve ([jwk.rs L49](https://github.com/doxxx93/oauth-dpop/blob/v0.2.0/src/verifier/jwk.rs#L49)). | Client proofs and nonces, an `oauth2` adapter, and a server verifier with replay store and nonces. Integration with our transports is unverified. | Pass with `oauth2,verifier` and the consumer setting getrandom 0.4 `wasm_js` (method below); `oauth2` itself turns on getrandom 0.2 `js` for wasm32. 119 packages. |
| [`httpsig` 0.0.27, 2026-11-17; MIT](https://crates.io/api/v1/crates/httpsig) | [Last commit 2026-11-17](https://github.com/junkurihara/httpsig-rs/commits/main/); [advisories](https://github.com/junkurihara/httpsig-rs/security/advisories) include older `httpsig` and `httpsig-hyper` versions. | [RFC 9421](https://github.com/junkurihara/httpsig-rs) supports Ed25519 and P-256, plus HMAC and P-384 by default; RSA is optional. Example selects the key algorithm explicitly. The project calls itself work in progress and says its HTTP integration is hyper-only. At 0.0.27, `verify_signature_headers` verifies with the key the caller passes; the algorithm is the key type, and the signature's `alg` parameter is exposed but not compared ([signature_base.rs L202-L223](https://docs.rs/crate/httpsig/0.0.27/source/src/signature_base.rs#202)). An HMAC key is a separate `SharedKey` type ([symmetric.rs L27](https://docs.rs/crate/httpsig/0.0.27/source/src/crypto/symmetric.rs#27)), so confusion depends on which key the caller looks up for a `keyid`. | Not a DPoP library. | Pass for the base crate; 64 packages, including sfv, p256 and ed25519-compact. The hyper integration was not checked. |

### Rust check method and limitations

On 2026-12-23, rustc 1.100.1 and cargo 1.100.1 checked six separate empty
consumer crates, each with exactly the version and features shown above; all used
`cargo check --target wasm32-unknown-unknown`. The target was installed locally.
`cargo tree --target wasm32-unknown-unknown --prefix none | sed 's/ (\*)$//' | sort -u` provided the
counts, minus the root consumer. The other four candidates used default features;
`jsonwebtoken` additionally enabled `rust_crypto`, and `oauth-dpop` enabled `oauth2`
and `verifier`. Dependencies were freshly resolved, not locked to a published
application, so transitive versions and counts can change. These are compilation
checks only: they exercise neither APIs nor browser entropy, transport, signature
verification, interoperability, binary size or an ikigai host's actual feature set.
Rework, same toolchain: `jsonwebtoken` and `oauth-dpop` were checked again with
getrandom 0.4.4's wasm backend, as its README at that version says: enable the
`wasm_js` crate feature (0.4 needs no `--cfg getrandom_backend` flag for it). The
consumer manifest added exactly:

    [target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies]
    getrandom = { version = "0.4", features = ["wasm_js"] }

No RUSTFLAGS or `.cargo/config.toml` were used. Both builds passed after `cargo clean`.
Without the lines, `jsonwebtoken` fails with getrandom's `compile_error`. getrandom's
README says libraries should not enable `wasm_js` ("We strongly recommend against
enabling this feature in libraries"), except a crate that already depends on
`wasm-bindgen` on unknown wasm targets. So in practice the final application sets it,
and an ikigai library crate should leave it to its host. `josekit` was checked again
with `default-features = false` and the features listed in its row; its build script
requires a Rust backend for every algorithm when `openssl` is off.
See the crates' linked registry metadata for manifests and dependency lists.

## Python

| Library, release and license | Maintenance and public advisories | Algorithms, `none`, and key/algorithm binding | DPoP |
|---|---|---|---|
| [Authlib 1.10.0, 2026-12-21; BSD-3-Clause](https://pypi.org/pypi/Authlib/json) | [Last commit 2026-12-21](https://github.com/authlib/authlib/commits/main/); numerous [published advisories](https://github.com/authlib/authlib/security/advisories), including JOSE and OAuth/OIDC issues affecting older versions. Read their version ranges before pinning. | The exact current default JOSE verification set and complete `none`/key-confusion refusal were not verified. [Authlib's changelog](https://docs.authlib.org/en/stable/upgrades/changelog.html) records security fixes; do not infer a safe configuration from historical defaults. Use an independently configured allowlist and trusted key types. | A dedicated [DPoP request](https://github.com/authlib/authlib/issues/315) remains open; complete built-in proof support was not verified. |
| [`joserfc` 1.8.0, 2026-11-03; BSD-3-Clause](https://pypi.org/pypi/joserfc/json) | [Last commit 2026-12-15](https://github.com/authlib/joserfc/commits/main/); [published advisories](https://github.com/authlib/joserfc/security/advisories) include key-type and claims issues in older versions. | [JWS documentation](https://jose.authlib.org/en/guide/jws/) says default serialization/deserialization accepts recommended algorithms, listing HS256, RS256 and ES256; `none` is not recommended. An explicit algorithms list can opt into more, so exclude `none`; [key types](https://jose.authlib.org/en/guide/algorithms/) must match algorithms. The [key-type advisory](https://github.com/authlib/joserfc/security/advisories/GHSA-vvgp-wfq3-pjxj) demonstrates why this requires version-specific attention and a trusted key source. | JOSE, not a verified DPoP protocol implementation. |
| [`http-message-signatures` 3.1.0, 2026-12-03; Apache-2.0](https://pypi.org/pypi/http-message-signatures/json) | [Last commit 2026-12-03](https://github.com/pyauth/http-message-signatures/commits/main/); [public advisories](https://github.com/pyauth/http-message-signatures/security/advisories) empty. | [RFC 9421 API](https://github.com/pyauth/http-message-signatures) accepts a configured verifier algorithm, including Ed25519 and P-256; verify covered components and the body digest as described there. Exact default algorithm was not verified. JOSE `none` does not apply. | Not a DPoP library. |

## TypeScript

| Library, release and license | Maintenance and public advisories | Algorithms, `none`, and key/algorithm binding | DPoP |
|---|---|---|---|
| [`oauth4webapi` 3.8.9, 2026-11-20; MIT](https://registry.npmjs.org/oauth4webapi) | [Last commit 2026-12-07](https://github.com/panva/oauth4webapi/commits/main/); [public advisories](https://github.com/panva/oauth4webapi/security/advisories) empty. | For ID tokens, [client options](https://github.com/panva/oauth4webapi/blob/main/docs/interfaces/Client.md) default to the issuer metadata's signing algorithms, or RS256 if absent; set the registered expected algorithm explicitly. The separate [application-level signature check](https://github.com/panva/oauth4webapi/blob/main/docs/functions/validateApplicationLevelSignature.md) must be called when signature verification is required. Refusal of `none` and key/algorithm confusion across all flows was not independently verified. | [DPoP handle](https://github.com/panva/oauth4webapi/blob/main/docs/README.md) generates proofs and tracks nonces; server-side verification coverage and runtime interoperability require separate evaluation. |
| [`jose` 6.3.1, 2026-12-08; MIT](https://registry.npmjs.org/jose) | [Last commit 2026-12-08](https://github.com/panva/jose/commits/main/); [public advisories](https://github.com/panva/jose/security/advisories) include historical issues in older releases. | [`jwtVerify`](https://github.com/panva/jose/blob/main/docs/jwt/verify/interfaces/JWTVerifyOptions.md) defaults to algorithms applicable to the supplied key and never accepts unsecured JWTs; [key requirements](https://github.com/panva/jose/issues/210) distinguish symmetric and asymmetric key types. Explicitly restrict `algorithms` and use trusted typed keys; runtime algorithm availability varies. | JOSE primitives, not verified DPoP protocol handling. |
| [`@hellocoop/httpsig` 2.8.0, 2026-12-07; MIT](https://registry.npmjs.org/%40hellocoop%2Fhttpsig) | [Monorepo last commit 2026-12-07](https://github.com/hellocoop/packages-js/commits/main/); [public advisories](https://github.com/hellocoop/packages-js/security/advisories) empty. | [Package documentation](https://www.npmjs.com/package/%40hellocoop/httpsig) describes RFC 9421 signing and verification, Ed25519 and P-256, and an evolving Signature-Key draft. Default algorithm selection and enforcement of trusted key binding were not verified; JOSE `none` does not apply. | Not a DPoP library. |

## .NET

| Library, release and license | Maintenance and public advisories | Algorithms, `none`, and key/algorithm binding | DPoP |
|---|---|---|---|
| [`Duende.IdentityModel` 8.1.0, 2026-03-17; Apache-2.0](https://www.nuget.org/packages/Duende.IdentityModel/8.1.0) | [Monorepo last commit 2026-12-16](https://github.com/DuendeSoftware/foss/commits/main/); [public advisories](https://github.com/DuendeSoftware/foss/security/advisories) concern other Duende packages, not verified as affecting this package. | OAuth/OIDC endpoint helpers, not by themselves a complete ID-token verifier; JOSE default and `none` checks belong to the selected token verifier. | [Request model](https://github.com/DuendeSoftware/foss/blob/main/identity-model/src/IdentityModel/Client/Messages/ProtocolRequest.cs) accepts a proof; [OidcClient extensions](https://docs.duendesoftware.com/identitymodel-oidcclient/advanced/dpop/) provide proof generation for that client. These are separate packages and server verification was not established. |
| [`Microsoft.IdentityModel.JsonWebTokens` 8.25.0, 2026-12-02; MIT](https://www.nuget.org/packages/Microsoft.IdentityModel.JsonWebTokens/8.25.0) | [Last commit 2026-12-18](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/commits/dev/); [public advisories](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/security/advisories) include historical findings across the repository. | [`ValidAlgorithms`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.tokens.tokenvalidationparameters.validalgorithms) defaults to null, with no explicit allowlist; supported algorithms depend on key and provider. [`RequireSignedTokens`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.tokens.tokenvalidationparameters.requiresignedtokens) defaults true, rejecting unsigned tokens. Set an explicit allowlist and trusted typed keys; complete key-confusion handling was not verified. | The [changelog](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/dev/CHANGELOG.md) describes a separate `Microsoft.IdentityModel.Dpop` package; release availability and integration were not verified. |
| [`NSign.Client` 1.2.9, 2026-12-04; MIT](https://www.nuget.org/packages/NSign.Client/1.2.9) | [Last commit 2026-12-04](https://github.com/Unisys/NSign/commits/main/); [public advisories](https://github.com/Unisys/NSign/security/advisories) empty. | [NSign](https://github.com/Unisys/NSign) supplies HTTP signing and verification; its separate BouncyCastle provider supplies Ed25519. P-256 support and exact default verification algorithm/policy were not verified. JOSE `none` does not apply. | Not a DPoP library. |

## The DPoP alternative

A DPoP proof is a small signed JWT. It could be made and checked with the chosen JOSE
library (`jsonwebtoken` in Rust), leaving only the claims (`htm`, `htu`, `iat`, `jti`,
`ath`, `nonce`), the `jwk` header and the replay store to us. That is our own code for a
protocol the accepted rule says a maintained library must handle: the twelve checks of RFC 9449
section 4.3 are the protocol, not glue. So the alternative **breaks the rule as written**.
`oauth-dpop` keeps the rule but is less than three weeks old, with one owner. Which risk to take
is Brian's call.

## Not done in this pass

These were not done before the worker's time ran out. Each is left open, not assumed:
NSign's verifier defaults; `Microsoft.IdentityModel.Dpop` 8.25.0 (client proofs, server
validation, replay), which still has no row; the list of Python DPoP candidates I looked
for; `jose` (npm) read at its tag; `@hellocoop/httpsig`'s value of
`SUPPORTED_ALGORITHMS`. Read in the npm 2.8.0 tarball: the verifier accepts `supportedAlgorithms
?? SUPPORTED_ALGORITHMS` (`dist/esm/verify.js` line 277). It refuses a key whose JWK `alg` is
not accepted (lines 374-380) and does not let the signature's `alg` choose the operation (lines
451-458). Also from source, but not yet in the tables above:

- **Authlib 1.10.0** ([tag v1.10.0](https://github.com/authlib/authlib/tree/v1.10.0)): the RFC 9068 validator calls joserfc's `jwt.decode` with no algorithm list ([token_validator.py L124](https://github.com/authlib/authlib/blob/v1.10.0/authlib/oauth2/rfc9068/token_validator.py#L124)), so joserfc's defaults apply. It requires `typ` of `at+jwt` or `application/at+jwt` ([claims.py L15-L21, L89-L92](https://github.com/authlib/authlib/blob/v1.10.0/authlib/oauth2/rfc9068/claims.py#L15-L21)). The deprecated `authlib.jose` ([__init__.py L34](https://github.com/authlib/authlib/blob/v1.10.0/authlib/jose/__init__.py#L34)) refuses deprecated algorithms, including `none`, when no list is given ([jws.py L270-L283](https://github.com/authlib/authlib/blob/v1.10.0/authlib/jose/rfc7515/jws.py#L270-L283), [jws_algs.py L25-L28](https://github.com/authlib/authlib/blob/v1.10.0/authlib/jose/rfc7518/jws_algs.py#L25-L28)). The only DPoP code is authorization-server metadata ([rfc9728/models.py L61-L62](https://github.com/authlib/authlib/blob/v1.10.0/authlib/oauth2/rfc9728/models.py#L61-L62)).
- **joserfc 1.8.0**: when the caller sets none, only HS256, RS256 and ES256 are accepted ([jws_algs.py L192-L206](https://github.com/authlib/joserfc/blob/1.8.0/src/joserfc/_rfc7518/jws_algs.py#L192-L206), [registry.py L77-L95](https://github.com/authlib/joserfc/blob/1.8.0/src/joserfc/_rfc7515/registry.py#L77-L95)). `none` needs an explicit list. Every algorithm checks the key type against its own ([model.py L119-L122](https://github.com/authlib/joserfc/blob/1.8.0/src/joserfc/_rfc7515/model.py#L119-L122), [jws.py L116](https://github.com/authlib/joserfc/blob/1.8.0/src/joserfc/jws.py#L116)), so an RSA key is not used as an HMAC secret.
- **`http-message-signatures` 3.1.0**: the verifier has no default; its constructor requires an algorithm class ([signatures.py L36-L56](https://github.com/pyauth/http-message-signatures/blob/v3.1.0/http_message_signatures/signatures.py#L36-L56)). A signature whose `alg` differs is refused ([L526](https://github.com/pyauth/http-message-signatures/blob/v3.1.0/http_message_signatures/signatures.py#L526)).
- **`oauth4webapi` 3.8.9**, read in the npm tarball `build/index.js` ([tarball](https://registry.npmjs.org/oauth4webapi/-/oauth4webapi-3.8.9.tgz)). `validateJwtAccessToken` (line 2308) is an RFC 9068 resource-server check: `typ` `at+jwt`, required `iss`, `exp`, `aud`, `sub`, `jti`, `iat`, `client_id`. When the caller sets none, its algorithms are PS/ES/RS 256-512, Ed25519, EdDSA and ML-DSA (`supported`, lines 1681-1701); there is no `none` and no HMAC, so a public key cannot be used as an HMAC secret. It validates a DPoP proof on DPoP-bound tokens (`validateDPoP`, line 2232): `iat`, `htm`, `htu`, `ath`, the `cnf.jkt` thumbprint and the signature. The code there neither stores `jti` for replay nor issues nonces; the caller must add both.

## Decisions for Brian

- Rust: use `oauth2` for the client (`openidconnect` on top where ID tokens matter), `jsonwebtoken` for access tokens with our `typ`, `iss` and `aud` settings, and `oauth-dpop` for DPoP if Brian accepts a three-week-old, single-owner crate; the runner-up for access tokens, `josekit`, loses because its default build needs OpenSSL and wasm needs a dozen feature flags.
- Python: use Authlib for the client and its joserfc-based RFC 9068 validator for access tokens, with no DPoP library chosen yet; the runner-up, Authlib's own `authlib.jose`, loses because Authlib deprecates it in favor of joserfc.
- TypeScript: use `oauth4webapi` for the client, access tokens and DPoP proofs and checks, with a `jti` replay store and nonces of ours on the server; the runner-up, `jose`, loses because it gives only JOSE primitives, not the RFC 9068 and RFC 9449 checks.
- .NET: use `Duende.IdentityModel` for the client and `Microsoft.IdentityModel.JsonWebTokens` with an explicit `ValidAlgorithms` for access tokens; `Microsoft.IdentityModel.Dpop` is unread here, and the runner-up, the token handler alone, loses because it has no OAuth client.

| Language | OAuth client | Access-token verifier | DPoP client | DPoP server | HTTP signatures |
|---|---|---|---|---|---|
| Rust | `oauth2` | `jsonwebtoken` | `oauth-dpop` (Brian to accept) | `oauth-dpop` (Brian to accept) | `httpsig` (provisional) |
| Python | Authlib | Authlib RFC 9068 validator (joserfc) | none yet | none yet | `http-message-signatures` |
| TypeScript | `oauth4webapi` | `oauth4webapi` | `oauth4webapi` | `oauth4webapi` plus our replay store and nonces | `@hellocoop/httpsig` (provisional) |
| .NET | `Duende.IdentityModel` | `Microsoft.IdentityModel.JsonWebTokens` | none yet (`Microsoft.IdentityModel.Dpop` unread) | none yet (`Microsoft.IdentityModel.Dpop` unread) | NSign (provisional) |
