# SDK verification of XID JWTs

XID identity and access JWTs have one verification algorithm: ML-DSA-65. SDKs verify compact JWS with native cryptography and RFC 9964 AKP `pub` keys. Classical signatures, token-provided key material or URLs, ambiguous keys, and missing runtime support never authenticate a caller. This policy does not change inbound federation or client authentication. Verifying an access JWT is not verifying a DPoP proof or a client certificate. SDK helpers that authenticate bearer requests without checking sender proofs reject tokens with `cnf`.

ID tokens use `JWT` and are bound to the configured issuer and OIDC client. Access tokens use `at+jwt` or `application/at+jwt` and are bound to the configured issuer and resource audience. Verify signed claims before using them. Keep nonce, authorized-party, subject, session, expiration, and organization checks. Clients that forward access tokens to a resource do not authenticate requests for that resource. A client that reads an access token to establish its own local session, such as Tauri, verifies the token first and requires the configured client as audience and authorized client.

Networkless verification uses caller-supplied public trust material. Remote verification starts from a configured HTTPS issuer, checks the exact issuer in discovery, and fetches JWKS only from that origin with redirects disabled. Explicitly pinned JWKS URLs are also valid trust configuration. Cache verified key material only within its freshness window; a warm unknown `kid` can cause a bounded refresh. An expired cache never permits offline fallback when refresh fails.

An SDK runtime without native ML-DSA-65 cannot verify these JWTs. Do not restore classical acceptance to work around this. Validate each runtime before claiming SDK support. Local synthetic-key tests do not establish hosted issuer, browser, or mobile support.

## Native SDK boundary

All 13 SDKs under `sdk/` have independent XID issuer verification. Some also delegate token exchange or user-info requests; those remote calls do not replace the local signature checks.

| JWT consumed locally | SDK verification entry points                                                                                                                                                                                                                      |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Access JWT           | `go/xid/verify.go`, `python/xid/verify.py`, `java/src/main/java/dev/xid/sdk/TokenVerifier.java`, `dotnet/src/XidClient.cs`, `rust/src/token.rs`, `php/src/Jwt/JwtVerifier.php`, `ruby/lib/xid/token_verifier.rb`                                   |
| OIDC ID token        | `android/src/main/kotlin/dev/xid/sdk/token/IdTokenVerifier.kt`, `flutter/lib/src/id_token_verifier.dart`, `ios/Sources/Xid/IDTokenDecoder.swift`, `macos/Sources/Xid/IDTokenDecoder.swift`, `linux/src/token.rs`, `windows/src/IdTokenVerifier.cs` |

PKCE, webhook HMAC, client assertions and sender proofs are not XID-issued JWT signatures. Forwarding access tokens from native OIDC clients does not make them resource-server verifiers.

## Java access JWTs

Use JCA `KeyFactory` and `Signature` for `ML-DSA-65`. Wrap the canonical 1,952-byte AKP `pub` in its fixed X.509 SubjectPublicKeyInfo envelope for JCA; do not accept private members or alternate key encodings. Require a unique `kid` and reject classical signatures and token-supplied trust. Keep the configured issuer's HTTPS `/jwks` or a caller-pinned HTTPS JWKS URL, no redirects, cached keys with TTL, and one bounded refresh on a warm key miss with a two-second cooldown. An expired key set is not used if fetching fails.

Java verifies access JWTs only. Require `at+jwt` or `application/at+jwt`, an exact issuer, a configured resource audience, and valid signed XID access claims. Bearer and application-cookie request authentication reject any `cnf` because the SDK does not verify sender proofs. Exchange and webhook APIs keep their existing behavior.

Java keeps its existing Java 17 bytecode target. JWT verification requires a runtime provider exposing both ML-DSA-65 services; a missing provider fails closed. The offline suite needs an ML-DSA-capable JDK, such as JDK 25 or Temurin 21.0.13.1 with the backported provider. Go and Python remain pending: Voltaire's Go 1.24.2 has no standard ML-DSA-65 implementation and the SDK's pinned `golang-jwt/jwt/v5` is not cached. Python has `cryptography` 46.0.5 without the `mldsa` API; the SDK pins 50.x and its HTTP/test packages are absent. Revisit with a supported Go implementation and cached modules, or the Python SDK's pinned environment. Do not bridge through a subprocess or fall back to classical signatures.

The prior TypeScript slice needs native Web Crypto ML-DSA-65 **and** RFC 9964 AKP JWK import. Node 24.24.0 is the local baseline, not a claim about the workspace's Node 22 minimum, CI's Node 24.15.0, browsers, Tauri WebViews or React Native/Hermes. PKCE support does not imply ML-DSA-65 support.

## Fresh-install issuer acceptance

`apps/server/tests/smoke/pq-identity.test.mjs` is the end-to-end gate for mandatory PQ identity. It runs Core on loopback in local workerd with fresh D1 and the smoke runner's synthetic secrets. The test never seeds signing keys, never signs XID tokens itself, and never substitutes a Node issuer. It passes only when all of these hold:

- Bootstrap succeeds without ECC key material. Every provisioned `instance_signing_keys` row is ML-DSA-65, with exactly one active key.
- Discovery advertises only ML-DSA-65 for issuer-signed ID tokens. The public JWKS publishes only AKP ML-DSA-65 keys.
- A human `authorization_code` grant with PKCE S256 returns an ML-DSA-65 ID token (`JWT`) and access token (`at+jwt`). Both verify through the TypeScript SDK with keys read from the public JWKS. Nonce, issuer, audience, authorized-client and subject checks pass.
- Refresh rotates the refresh token. The reissued ID and access tokens are ML-DSA-65 and verify the same way.
- `client_credentials` for a resource without per-tenant, per-client or per-resource algorithm settings returns an ML-DSA-65 access token that verifies through the SDK.
- A classical JWT that names the issuer's kid and copies valid claims is rejected by the SDK as `unsupported_alg` and by `/userinfo` with 401.

The gate stays red until the issuer change lands. Do not weaken it to match current behavior.

Run from the repository root with Node 24.24+ and current SDK builds:

```sh
pnpm --filter @xid-kit/core --filter @xid-kit/backend build
node apps/server/scripts/run-l2-l3-smoke.mjs tests/smoke/pq-identity.test.mjs
```

## Fresh-install storage defaults

Two columns hold XID-issued signing settings per row: `applications.id_token_signed_alg` (ID tokens for one client) and `resource_servers.signing_alg` (access tokens for one audience). Every row XID writes stores `ML-DSA-65` explicitly; no row relies on the column default:

- Dynamic Client Registration accepts `id_token_signed_response_alg` only as `ML-DSA-65` on create and update, and stores `ML-DSA-65` when the request omits it.
- `POST /v1/applications` stores `ML-DSA-65`.
- Core has no code path that creates `resource_servers` rows. Any new path must store `ML-DSA-65`.

These columns do not cover settings for incoming material: client authentication (`token_endpoint_auth_method`, client `jwks`, `private_key_jwt`, mTLS), DPoP and request-object proofs, and upstream identity-provider or SAML keys. Their algorithm lists stay as they are. `instance_signing_keys.alg` and `applications.access_token_signing_alg` belong to the issuer signer: key provisioning always writes `alg`, and the signer defines what a `NULL` per-client access setting means.

Schema blocker: the released `0000_init.sql` declares `DEFAULT 'ES256'` on both columns, and on `instance_signing_keys.alg`. D1 is SQLite, which cannot change a column default in place. It needs a table rebuild that drops the original table. The migration compatibility gate (`apps/server/scripts/assert-migration-compatibility.mjs`) accepts only additive statements and rejects `DROP TABLE`. Released migrations are never edited. The DDL default therefore stays `'ES256'` and is dead: a fresh migrated D1 still declares it, but no XID write reaches it. Do not remove the blocker by adding a gate exception, a rebuild migration or a trigger. Revisit when the gate gains a reviewed table-rebuild path.

## Fresh-install key provisioning and publication

`POST /admin/bootstrap` provisions exactly one issuer signing key: an `active` ML-DSA-65 row in `instance_signing_keys` with a `pq_` kid. It is generated by native Web Crypto, envelope-encrypted under the KEK and written in the same D1 batch as the rest of bootstrap. Bootstrap provisions no classical key. A runtime without native ML-DSA-65 returns 503 `temporarily_unavailable` before any row is written, so the request stays retryable. `POST /admin/bootstrap/repair` adds an `active` ML-DSA-65 key to any active instance that has none, the same way.

Issuer metadata describes only what XID signs:

- `/jwks` publishes only the instance's `next`, `active` and `retiring` ML-DSA-65 public keys as RFC 9964 AKP JWKs (`kty`, `alg`, `pub`, `kid`, `use`). Classical rows are not published. Private members never leave the row.
- `id_token_signing_alg_values_supported` is `["ML-DSA-65"]` when the instance holds an `active` ML-DSA-65 key, and empty otherwise. It never lists a classical algorithm.

Inbound algorithm lists are separate and unchanged: `request_object_signing_alg_values_supported` (verified against client JWKS), `dpop_signing_alg_values_supported` and `token_endpoint_auth_methods_supported`.

## Token endpoint and `/userinfo` signing

`/token` signs every XID ID and access token with the TenantContext's `active` ML-DSA-65 key. This covers `authorization_code`, refresh rotation, `client_credentials`, and every other grant the endpoint serves. There is no per-tenant, per-client or per-resource switch and no classical fallback. `applications.access_token_signing_alg`, `applications.id_token_signed_alg`, `resource_servers.signing_alg` and the tenant `mlDsaClientCredentials` policy no longer gate issuance. Scope, tenant, client, resource, audience, sender-binding, claim and authorization checks are unchanged.

`/token` loads the signer after client authentication and grant selection, before the grant runs. With no `active` ML-DSA-65 key, or a runtime that cannot import it, it returns 503 `temporarily_unavailable` without consuming the code or rotating the refresh token.

Protected headers carry exactly `alg: "ML-DSA-65"`, the active `kid` and `typ`. `typ` is `at+jwt` for access tokens (RFC 9068) and `JWT` for ID tokens and signed `/userinfo` responses. Claims are unchanged.

ID tokens from `/token` omit `at_hash`. OIDC Core 3.1.3.6 derives the hash from the hash algorithm JWA defines for the ID token's `alg`, and no such hash is defined for ML-DSA-65. `at_hash` is optional for ID tokens returned from the token endpoint, so leaving it out keeps OIDC semantics without guessing a hash. `c_hash` is not issued by `/token`. Flows that require `at_hash` or `c_hash` (hybrid and implicit responses from `/authorize`) are blocked on that definition and are not moved by this change.

`/userinfo` accepts only access tokens that verify against a TenantContext ML-DSA-65 key that is `active` or `retiring`. The header may carry only `alg`, `kid` and an access-token `typ`. The signed claims need the Tenant issuer, `tenant_id` equal to the Tenant, and valid `exp`, `iat` and `nbf`. A classical JWT, including one that names the issuer's `kid`, returns 401 `invalid_token`. Audience, revocation, DPoP and mTLS checks follow verification as before. A signed response (`Accept: application/jwt`) uses the same `active` ML-DSA-65 signer and returns 503 `temporarily_unavailable` when it is missing.
