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

## Rust

The wasm and graph results refer to the isolated checks described after this table.
The graph counts are unique package name/version pairs, including the candidate but
excluding the empty consumer; they are standalone resolutions, not incremental
counts against ikigai's existing dependency graph.

| Library, release and license | Maintenance and public advisories | Algorithms, `none`, and key/algorithm binding | DPoP | wasm and graph |
|---|---|---|---|---|
| [`oauth2` 5.0.0, 2025-01-21; MIT OR Apache-2.0](https://crates.io/api/v1/crates/oauth2) | [Last commit 2026-02-22](https://github.com/ramosbugs/oauth2-rs/commits/main/); [public advisories](https://github.com/ramosbugs/oauth2-rs/security/advisories) empty. | OAuth protocol client, not a JWT verifier; JOSE algorithm defaults and `none` do not apply. It recommends [openidconnect for authentication](https://github.com/ramosbugs/oauth2-rs). | No built-in DPoP support verified; [oauth-dpop](https://docs.rs/oauth-dpop/0.2.0/oauth_dpop/) offers an adapter. | Pass; 83 packages, including reqwest, rand and sha2. |
| [`openidconnect` 4.1.0, 2026-10-31; MIT](https://crates.io/api/v1/crates/openidconnect) | [Last commit 2026-12-06](https://github.com/ramosbugs/openidconnect-rs/commits/main/); [public advisories](https://github.com/ramosbugs/openidconnect-rs/security/advisories) empty. | The [verifier](https://docs.rs/openidconnect/4.1.0/src/openidconnect/verification/mod.rs.html) has no default explicit allowlist; compatible supported algorithms are considered, public clients disallow symmetric signatures, and `none` is rejected. It matches key type and use and supports an explicit algorithm allowlist; the separate insecure verifier disables checks. Configure the expected algorithms rather than relying on the broad default. | Built-in proof handling not verified. It builds on `oauth2`, but compatibility of its HTTP interface with the adapter has not been tested. | Pass; 151 packages, including oauth2, rsa, p256 and ed25519-dalek. |
| [`jsonwebtoken` 12.0.0, 2026-11-13; MIT](https://crates.io/api/v1/crates/jsonwebtoken) | [Last commit 2026-12-05](https://github.com/Keats/jsonwebtoken/commits/master/); [public advisories](https://github.com/Keats/jsonwebtoken/security/advisories) include historical claim validation and HMAC-key findings; check affected versions before adoption. | [`Validation::default`](https://docs.rs/jsonwebtoken/12.0.0/src/jsonwebtoken/validation.rs.html) accepts HS256; `Validation::new` selects the allowed algorithm. [`Algorithm`](https://docs.rs/jsonwebtoken/12.0.0/jsonwebtoken/enum.Algorithm.html) has no `none`; normal decoding checks the allowed algorithm and key family. Do not use dangerous unverified decoding for authorization; supplying a public key as a symmetric secret remains a caller error. | JOSE primitives only; DPoP protocol support not verified. | Fail with `rust_crypto`: getrandom 0.4 requires wasm backend configuration. 84 packages, including rsa, p256, ed25519-dalek and getrandom. Other configurations untested. |
| [`josekit` 0.11.1, 2026-11-28; MIT OR Apache-2.0](https://crates.io/api/v1/crates/josekit) | [Last commit 2026-12-13](https://github.com/hidekatsu-izuno/josekit-rs/commits/master/); [GHSA-gxvx-r3w2-mm6m](https://github.com/hidekatsu-izuno/josekit-rs/security/advisories/GHSA-gxvx-r3w2-mm6m) affects JWE through 0.10.3. | The documented [verification API](https://docs.rs/josekit/0.11.1/josekit/jwt/fn.decode_with_verifier.html) takes an explicit verifier, rather than a universal default algorithm. Whether every API refuses `none` and every key-confusion case was not verified; pin an expected verifier and trusted key. | JOSE primitives only; DPoP protocol support not verified. | Fail: OpenSSL cross-target installation unavailable. 47 packages, including openssl, flate2 and regex; a separately supplied wasm OpenSSL configuration was not tested. |
| [`oauth-dpop` 0.2.0, 2026-12-04; MIT OR Apache-2.0](https://crates.io/api/v1/crates/oauth-dpop) | [Last commit 2026-12-04](https://github.com/doxxx93/oauth-dpop/commits/main/); [public advisories](https://github.com/doxxx93/oauth-dpop/security/advisories) empty. Recent first releases make longer-term maintenance uncertain. | Its [documentation](https://docs.rs/oauth-dpop/0.2.0/oauth_dpop/) describes proof creation and a verifier. Exact default algorithm set, `none` refusal and key/algorithm binding were not independently verified. | Client proof and nonce handling, oauth2 adapter, and optional server verifier with replay detection and nonces are documented. Integration with our transports is unverified. | Fail with `oauth2,verifier` features: getrandom 0.4 wasm backend not enabled. 119 packages. |
| [`httpsig` 0.0.27, 2026-11-17; MIT](https://crates.io/api/v1/crates/httpsig) | [Last commit 2026-11-17](https://github.com/junkurihara/httpsig-rs/commits/main/); [advisories](https://github.com/junkurihara/httpsig-rs/security/advisories) include older `httpsig` and `httpsig-hyper` versions. | [RFC 9421](https://github.com/junkurihara/httpsig-rs) supports Ed25519 and P-256, plus HMAC and P-384 by default; RSA is optional. Example selects the key algorithm explicitly. The project calls itself work in progress and says its HTTP integration is hyper-only. Default verification policy and independent-key integration need verification. | Not a DPoP library. | Pass for the base crate; 64 packages, including sfv, p256 and ed25519-compact. The hyper integration was not checked. |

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
For the two getrandom failures, enabling an appropriate backend may change the
result; it was not tested. For josekit, no target OpenSSL toolchain was supplied.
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

## Decisions for Brian

- Rust: choose `openidconnect` with its `oauth2` dependency and provisionally evaluate `oauth-dpop` and `httpsig`; standalone `oauth2` is the runner-up and loses because it does not itself provide OIDC verification.
- Python: choose Authlib plus `joserfc` and `http-message-signatures`, with DPoP selection still blocked on a maintained implementation; Authlib's older bundled JOSE is the runner-up and loses because the dedicated `joserfc` exposes documented recommended-algorithm defaults.
- TypeScript: choose `oauth4webapi`, `jose`, and provisionally `@hellocoop/httpsig`; `jose` alone is the runner-up and loses because JOSE primitives alone do not provide the documented OAuth/OIDC and DPoP client flow.
- .NET: choose `Duende.IdentityModel` with `Microsoft.IdentityModel.JsonWebTokens` and provisionally NSign; `Microsoft.IdentityModel.JsonWebTokens` alone is the runner-up and loses because a token handler alone does not supply the OAuth/OIDC endpoint client.
