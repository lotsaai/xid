# SDK verification of XID JWTs

XID identity and access JWTs have one verification algorithm: ML-DSA-65. SDKs verify compact JWS with native cryptography and RFC 9964 AKP `pub` keys. Classical signatures, token-provided key material or URLs, ambiguous keys, and missing runtime support never authenticate a caller. This policy does not change inbound federation or client authentication. Verifying an access JWT is not verifying a DPoP proof or a client certificate. SDK helpers that authenticate bearer requests without checking sender proofs reject tokens with `cnf`.

ID tokens use `JWT` and are bound to the configured issuer and OIDC client. Access tokens use `at+jwt` or `application/at+jwt` and are bound to the configured issuer and resource audience. Verify signed claims before using them. Keep nonce, authorized-party, subject, session, expiration, and organization checks. Clients that forward access tokens to a resource do not authenticate requests for that resource. A client that reads an access token to establish its own local session, such as Tauri, verifies the token first and requires the configured client as audience and authorized client.

Networkless verification uses caller-supplied public trust material. Remote verification starts from a configured HTTPS issuer, checks the exact issuer in discovery, and fetches JWKS only from that origin with redirects disabled. Explicitly pinned JWKS URLs are also valid trust configuration. Cache verified key material only within its freshness window; a warm unknown `kid` can cause a bounded refresh. An expired cache never permits offline fallback when refresh fails.

An SDK runtime without native ML-DSA-65 cannot verify these JWTs. Do not restore classical acceptance to work around this. Validate each runtime before claiming SDK support. Local synthetic-key tests do not establish hosted issuer, browser, or mobile support.

## Native SDK boundary

All 13 SDKs under `sdk/` have local JWT verifiers. Ten of them verify XID-issued JWTs with ML-DSA-65 only. The other three, Flutter, iOS and macOS, currently verify ID tokens with classical algorithms only, so they reject XID-issued ID tokens until their migration lands ([11-native-pq-verification.md](11-native-pq-verification.md)). Some SDKs also delegate token exchange or user-info requests; those remote calls do not replace the local signature checks.

| JWT consumed locally | SDK verification entry points                                                                                                                                                                                                                      |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Access JWT           | `go/xid/verify.go`, `python/xid/verify.py`, `java/src/main/java/dev/xid/sdk/TokenVerifier.java`, `dotnet/src/XidClient.cs`, `rust/src/token.rs`, `php/src/Jwt/JwtVerifier.php`, `ruby/lib/xid/token_verifier.rb`                                   |
| OIDC ID token        | `android/src/main/kotlin/dev/xid/sdk/token/IdTokenVerifier.kt`, `flutter/lib/src/id_token_verifier.dart`, `ios/Sources/Xid/IDTokenDecoder.swift`, `macos/Sources/Xid/IDTokenDecoder.swift`, `linux/src/token.rs`, `windows/src/IdTokenVerifier.cs` |

PKCE, webhook HMAC, client assertions and sender proofs are not XID-issued JWT signatures. Forwarding access tokens from native OIDC clients does not make them resource-server verifiers.

## Java access JWTs

Use JCA `KeyFactory` and `Signature` for `ML-DSA-65`. Wrap the canonical 1,952-byte AKP `pub` in its fixed X.509 SubjectPublicKeyInfo envelope for JCA; do not accept private members or alternate key encodings. Require a unique `kid` and reject classical signatures and token-supplied trust. Keep the configured issuer's HTTPS `/jwks` or a caller-pinned HTTPS JWKS URL, no redirects, cached keys with TTL, and one bounded refresh on a warm key miss with a two-second cooldown. An expired key set is not used if fetching fails.

Java verifies access JWTs only. Require `at+jwt` or `application/at+jwt`, an exact issuer, a configured resource audience, and valid signed XID access claims. Bearer and application-cookie request authentication reject any `cnf` because the SDK does not verify sender proofs. Exchange and webhook APIs keep their existing behavior.

Java keeps its existing Java 17 bytecode target. JWT verification requires a runtime provider exposing both ML-DSA-65 services; a missing provider fails closed. The offline suite needs an ML-DSA-capable JDK, such as JDK 25 or Temurin 21.0.13.1 with the backported provider. Go verifies with `cloudflare/circl` `mldsa65` and Python with the pinned `cryptography` 50.0.0. Their offline suites require each SDK's supported, pinned environment. Do not bridge through a subprocess or fall back to classical signatures.

The TypeScript SDK needs native Web Crypto ML-DSA-65 **and** RFC 9964 AKP JWK import. Its tests ran on Node 24.15.0 and 24.24.0. Support follows those runtime capabilities, not a Node version: the workspace's Node 22 minimum, browsers, Tauri WebViews and React Native/Hermes are not claimed. PKCE support does not imply ML-DSA-65 support.

## Remote JWKS cache concurrency

An unverified JWT chooses its `kid`, so a key miss must not delay requests whose key is cached. SDK JWKS caches keep cache reads apart from refreshes:

- A lookup reads the in-memory key set under a short lock that is never held across network I/O. A fresh key set that holds the `kid` answers at once, even while another lookup is refreshing. Only that fresh hit bypasses the refresh gate; every other result, including a warm miss, is decided after the gate, because a refresh in flight may still produce the key.
- One refresh runs at a time. A lookup that needs a refresh waits for the refresh gate, then checks the cache again. If a refresh finished while it waited and did not produce its key, the lookup shares that outcome and does not fetch again, so a burst of misses or expired lookups costs one fetch.
- The five-second warm-miss interval starts when a refresh attempt ends, never before its I/O. Every warm attempt starts it on completion, including one that finds the requested key or fails; only cancellation by the caller does not. A first or expired-cache refresh starts it only when it returns a valid JWKS that lacks the requested `kid`, not when it finds the key or fails. A lookup in the interval shares the last attempt's outcome: an unknown `kid` when the refresh succeeded, or that refresh's failure. A failed fetch is a key-loading error, never evidence that the token is invalid.
- A refreshed key set is published as a whole under a short write lock. A failed refresh publishes nothing.
- The TTL, warm-miss interval length, size limit and configured HTTP timeouts are unchanged. An expired key set is never served: every lookup after expiry needs a successful refresh.
- An optional external JWKS store holds the raw JWKS and must enforce the TTL it is given on write: a read returns nothing once that entry has expired. An external snapshot that holds the requested `kid` answers that lookup only. It is not published to the in-memory cache and does not restart the in-memory TTL, so its keys are never trusted past the store's own expiry. Until an origin fetch publishes a fresh key set, each lookup reads the store again. An origin-fetched key set keeps the lifetime that starts when its fetch completed, not when the store write finished.

Rust (`rust/src/jwks.rs`) and Linux (`linux/src/jwks.rs`) use a `std::sync::RwLock` for the cache and a `tokio::sync::Mutex` as the refresh gate.

.NET and Windows share `shared/dotnet/PqJwks.cs`. Keys and their fetch time are one immutable snapshot published with a single reference write, and a `SemaphoreSlim` is the refresh gate, so cache hits never wait for origin or external-store I/O. With `HttpCompletionOption.ResponseHeadersRead`, `HttpClient.Timeout` covers only the response headers. The JWKS request therefore runs under a token linked to the caller's token that is cancelled after `HttpClient.Timeout`, including when the caller passes no token, and it bounds the headers and every body read. An injected `HttpClient` whose timeout is `Timeout.InfiniteTimeSpan` gets a 10-second bound instead. A token that is already cancelled fails the lookup, even on a cache hit. Expiry of that bound fails as a JWKS load error with a `TimeoutException` cause; cancellation by the caller still surfaces as `OperationCanceledException` and does not count as a finished refresh. The external store is read and written as before: a read or write failure fails the lookup, and keys are published only after the write succeeds. An external snapshot that holds the requested `kid` is neither published nor counted as a finished refresh, so a concurrent lookup for a `kid` the snapshot lacks still fetches the origin. A structurally invalid JWKS, such as a duplicate `kid`, fails as a JWKS load error for the lookup that fetched it and for every lookup that shares that refresh. An unknown `kid` after a well-formed JWKS stays a token verification error. A lookup that shares a failed refresh fails as a JWKS load error, not a token verification error.

## Browser cookies

An ML-DSA-65 signature alone is 4,412 base64url characters, more than the 4,096 bytes browsers commonly allow per cookie, so a signed access JWT does not fit in one browser cookie whatever name or attributes it has (browsers count those bytes differently). No TypeScript backend or framework adapter supports a single-JWT cookie as a browser transport. `jwtCookieName` is deprecated: it stays as a read-only option for non-browser callers that send a `Cookie` header themselves, and its verification is unchanged. The supported browser transports are same-origin Core `sessionTokenExchange`, `Authorization: Bearer`, and an application server-side session whose cookie holds only a small opaque ID. Core `__Host-xid.rt.*` cookies are never forwarded across origins.

## Remix session storage

An ML-DSA-65 access token is larger than the 4,096-byte browser cookie limit, so the bundled Remix adapter cannot keep tokens in the cookie. `createXidSessionStorage` uses Remix's native `createSessionStorage`: the HttpOnly cookie carries only the session ID, signed with the configured secrets, and the application supplies a required `strategy` that stores session records server-side. There is no in-memory fallback, no token-in-cookie path and no cookie chunking. Do not shorten or weaken tokens to fit a cookie. This changes Remix setup within the same breaking PQ release: every `createXidSessionStorage` call must pass a `strategy`.

The strategy must:

- `createData`: return a new ID from a CSPRNG with at least 128 bits of entropy, such as 32 random bytes from `crypto.getRandomValues`. Never derive it from user data and never reuse an ID.
- `readData`: return `null` for a missing, expired or revoked record. Apply the `expires` date it was given as the record's TTL.
- `updateData`: update only an existing live record and throw when the record is missing or expired. It must never recreate a deleted record.
- `deleteData`: delete durably so a revoked ID can never be read again.

Session records hold bearer and refresh tokens. Store them in access-controlled server storage, never log them and never return them to the browser.

A cookie whose ID has no live record yields a new empty session with no ID, so a later commit creates a fresh record and never writes a missing, expired or attacker-chosen ID. Invalid, expired and missing sessions are unauthenticated. Ordinary reads, updates and destruction keep the session's ID. On a successful callback, `handleCallback` drops the OAuth `state`, PKCE verifier and `return_to`, copies the remaining session state into a new record with the tokens, deletes the pre-login record and returns the new cookie. A storage failure fails the callback, so no session cookie is issued.

## React Native session restore

`XidSessionManager.restore()` verifies the stored ID token on every restore. `verifyNativeIdToken` throws `NativeIdTokenError`, whose `kind` separates two outcomes without matching message text:

- `unavailable`: key resolution failed (discovery or JWKS fetch failure, fetch timeout, an unusable trust document, or the JWKS refresh cooldown with no cached keys), the `kid` is not in the key set, or native ML-DSA-65 verification could not run. `unknown_kid` is unavailable because the core JWKS cache can answer from its existing key set during the refresh cooldown, so a missing `kid` does not prove the token invalid.
- `invalid`: every other verifier result (bad signature, malformed token, expiry, issuer, audience, nonce or `azp` mismatch).

On `unavailable`, `restore()` rethrows and keeps the stored record, so a later restore with working connectivity verifies and returns it. It fails closed: no access token is returned, and `XidProvider` drops its in-memory session until a restore succeeds. On `invalid`, a stored record that no longer matches the verified `sub` and `sid`, or an expired access token, `restore()` clears the record and returns `null`.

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

## Issuer key rotation

Key management is ML-DSA-65 only (chapter 00 section 7.1). `/v1/platform/signing-keys` lists, publishes and activates ML-DSA-65 keys; there is no classical management route and no `/v1/platform/pq-signing-keys`. The daily cron publishes a new ML-DSA-65 `next` key when the `active` key is older than 90 days, never a classical key, and retires classical rows left in `next`, `active` or `retiring`. A retiring key stays published and verifiable for `MAX_SIGNED_TOKEN_TTL_SEC` plus the 60-second clock tolerance plus one JWKS cache TTL, so every access, ID, session, link, logout, JARM and SET token it signed can still be verified. Discovery's KV key includes the active kid, so a newly active key is advertised without waiting for the cached metadata to expire.

## Token endpoint and `/userinfo` signing

`/token` signs every XID ID and access token with the TenantContext's `active` ML-DSA-65 key. This covers `authorization_code`, refresh rotation, `client_credentials`, and every other grant the endpoint serves. There is no per-tenant, per-client or per-resource switch and no classical fallback. `applications.access_token_signing_alg`, `applications.id_token_signed_alg` and `resource_servers.signing_alg` no longer gate issuance. The former tenant token-policy opt-in (`mlDsaClientCredentials` / `ml_dsa_client_credentials`) is removed from `TokenPolicy`: a stored value is ignored when TenantContext reads the policy and is dropped the next time `PATCH /v1/platform/settings` writes the Instance token policy. Scope, tenant, client, resource, audience, sender-binding, claim and authorization checks are unchanged.

`/token` loads the signer after client authentication and grant selection, before the grant runs. With no `active` ML-DSA-65 key, or a runtime that cannot import it, it returns 503 `temporarily_unavailable` without consuming the code or rotating the refresh token.

Protected headers carry exactly `alg: "ML-DSA-65"`, the active `kid` and `typ`. `typ` is `at+jwt` for access tokens (RFC 9068) and `JWT` for ID tokens and signed `/userinfo` responses. Claims are unchanged.

ID tokens from `/token` omit `at_hash`. OIDC Core 3.1.3.6 derives the hash from the hash algorithm JWA defines for the ID token's `alg`, and no such hash is defined for ML-DSA-65. `at_hash` is optional for ID tokens returned from the token endpoint, so leaving it out keeps OIDC semantics without guessing a hash. `c_hash` is not issued by `/token`. Flows that require `at_hash` or `c_hash` (hybrid and implicit responses from `/authorize`) are not supported; see "Authorization responses and security events".

`/userinfo` accepts only access tokens that verify against a TenantContext ML-DSA-65 key that is `active` or `retiring`. The header may carry only `alg`, `kid` and an access-token `typ`. The signed claims need the Tenant issuer, `tenant_id` equal to the Tenant, and valid `exp`, `iat` and `nbf`. A classical JWT, including one that names the issuer's `kid`, returns 401 `invalid_token`. Audience, revocation, DPoP and mTLS checks follow verification as before. A signed response (`Accept: application/jwt`) uses the same `active` ML-DSA-65 signer and returns 503 `temporarily_unavailable` when it is missing.

## Session tokens, introspection, revocation and token exchange

`POST /v1/sessions/token` signs the hosted session token with the TenantContext's `active` ML-DSA-65 key and `typ: at+jwt`. Its claims are unchanged. With no `active` key, or a runtime that cannot import it, it returns 503 `temporarily_unavailable` and signs nothing. There is no classical fallback.

ID tokens carry `tenant_id`, as access tokens do. Instance keys and the issuer are shared by every Tenant of an instance, so the issuer alone does not bind a token to one Tenant.

`/introspect` and `/revoke` verify access JWTs only through the ML-DSA-65 verifier `/userinfo` uses (chapter 03 section 11). TenantContext carries no classical keys, so a classical key still stored in `instance_signing_keys` authenticates nothing. A classical JWT introspects as `active: false`, and under the default hint order introspection then looks it up as an opaque refresh token. Revoking a classical JWT returns 200 and writes no denylist row. Opaque refresh tokens keep their lookup, family revocation and hint order. Introspection stays limited to trusted first-party clients and revocation to the client named by the token's `client_id`.

### Token exchange verification

The `subject_token` and `actor_token` of `urn:ietf:params:oauth:grant-type:token-exchange` pass the same checks for their declared type:

- **Header and key**: the header holds only `alg: "ML-DSA-65"`, `kid` and `typ`, and `kid` names a TenantContext ML-DSA-65 key that is `active` or `retiring`. The public AKP key verifies natively. Classical keys are never read.
- **Issuer and Tenant**: `iss` equals the Tenant issuer and `tenant_id` equals the Tenant.
- **Times**: `exp` and `iat` are finite numbers within the 60-second clock tolerance. `nbf` is required for access tokens and, when present on an ID token, is a finite number that is not in the future.
- **Access token type**: `typ` is `at+jwt` or `application/at+jwt`. `sub`, `client_id` and `jti` are non-empty strings, `azp` equals `client_id`, and `scope` is a string.
- **ID token type**: `typ` is `JWT`. `sub` and `jti` are non-empty strings, `aud` is a single string equal to `azp`, and there is no `client_id`.
- **Binding**: a token without `cnf` is unbound. `cnf.jkt` requires the exchange request's DPoP proof key thumbprint to be equal. `cnf["x5t#S256"]` requires the RFC 8705 thumbprint of the client certificate that `/token` reads for token binding to be equal. Any other `cnf` is rejected.
- **Revocation**: the `jti` of an access token is not in `access_token_revocations`. A denylist read failure returns `server_error`.

A failed check returns `400 invalid_grant`. A verifier failure returns `server_error`. Client gates, scope narrowing, resource checks, active-user checks and issued-token shapes are unchanged.

## One-time links and logout

XID signs every one-time link credential and every logout token with the TenantContext's `active` ML-DSA-65 key. It accepts them, and `id_token_hint`, only through the ML-DSA-65 verifier. This covers:

- Password reset and first-password setup links, from every sender: forgot password, the account portal, the Management API and the Console, and the setup link returned after Email verification. Redemption is `POST /auth/reset-password`.
- Email verification links.
- Invitation Email claim links.
- Magic links.
- Back-channel `logout_token` and the `id_token_hint` of `/end_session`.

Issuance loads the signer before it signs or stores the token. With no `active` ML-DSA-65 key, or a runtime that cannot import it, issuance returns 503 `temporarily_unavailable`. It signs nothing, persists no token row and queues no Email. A password reset signer that fails while signing is treated the same way. The public `POST /auth/forgot-password` is the exception to the 503: it keeps its opaque `200` for every recipient and logs the failure (chapter 01, section 2). A back-channel delivery without a signer is recorded as a failed delivery, like any other delivery failure. There is no classical fallback.

Link tokens carry a protected header of exactly `alg: "ML-DSA-65"`, the active `kid` and `typ: "xid-link+jwt"`. The explicit type keeps a link token from being read as an ID or access token, and the reverse (RFC 8725 3.11). `logout_token` keeps `typ: "logout+jwt"` (OIDC Back-Channel Logout 2.4). Claims and storage are unchanged: `purpose`, `tenant_id`, `iss`, `sub`, `jti`, `iat`, `exp`, the bound Email hash or row, client and continuation context, the 15-minute lifetime, the stored hash, single-use consumption and the atomic writes that consume a token. A reset link is still bound to its recipient row, and its redemption still applies the recovery eligibility and cutoff checks of section 2 of chapter 01.

A link token verifies only when all of these hold:

- The header holds only `alg`, `kid` and `typ`, `typ` is `xid-link+jwt`, and `kid` names a TenantContext ML-DSA-65 key that is `active` or `retiring`. The public AKP key verifies the signature natively. Classical keys are never read.
- `iss` equals the Tenant issuer and `tenant_id` equals the Tenant.
- `exp` is a finite number and `now <= exp + 60`. `iat`, and `nbf` when present, are finite numbers no more than 60 seconds in the future.
- The purpose-specific claim checks of each flow pass, as before.

A token past `exp` with a valid signature keeps its existing expired error (`token_expired` or `magic_link_expired`). Every other failure, including a genuine ES256 signature by a classical key still stored for the instance, is the flow's existing invalid error. A local verifier failure is `server_error`, never an invalid or expired link.

`/end_session` accepts an `id_token_hint` only when it passes the ID token check of section "Token exchange verification" without its `exp` check: RP-initiated logout allows an expired hint. A classical hint is treated as no hint, so logout requires the confirming `POST`. `logout_token` claims (`iss`, `aud`, `iat`, `exp`, `jti`, `events`, `sub`, `sid`) are unchanged.

Link sizes: an ML-DSA-65 signature is 3,309 bytes, 4,412 base64url characters. Measured with representative identifiers and the longest continuation context, link tokens are 4,925 to 5,205 characters and the Hosted UI links that carry them 4,988 to 5,259. A `logout_token` is about 4,900 characters. Links carry the token only in the URL fragment, so it never reaches a server request line or access log. No XID route caps these tokens below that size, and the Hosted UI reads them from the fragment into memory and `sessionStorage` unchanged. A GET `/end_session` with an ML-DSA-65 `id_token_hint` stays below Cloudflare's 16 KB URL limit. RPs that build longer logout URLs should use POST.

## Authorization responses and security events

### JARM

`/authorize` signs every JWT Secured Authorization Response Mode (JARM) response with the TenantContext's `active` ML-DSA-65 key. This covers successful code responses and error responses: JARM 2.1.1 wraps the error, `error_description`, `state` and `iss` in the same JWT. The supported JARM modes are the four JARM 2.3 defines:

- `query.jwt`: the JWT in the `response` query parameter.
- `fragment.jwt`: the JWT in the `response` fragment parameter.
- `form_post.jwt`: a self-submitting form that POSTs `response`.
- `jwt`: the default encoding for the response type. XID supports only `response_type=code`, whose default is `query.jwt`.

The protected header holds exactly `alg: "ML-DSA-65"`, the active `kid` and `typ: "oauth-authz-resp+jwt"`. JARM defines no `typ`; the explicit type keeps a response JWT from being accepted as an ID, access or link token (RFC 8725 3.11). The payload holds `iss`, `aud` (the client_id), `iat`, `exp` 60 seconds after `iat`, `jti`, and the response parameters. 60 seconds is within the 10-minute maximum JARM recommends.

Fail closed, before side effects:

- `/authorize` loads the signer before it writes the authorization code. With no `active` ML-DSA-65 key, or a runtime that cannot import it, no code row is written. The response is the local error page with `temporarily_unavailable` (HTTP 503).
- A JARM error response without a signer is also the local error page. XID never sends a plain query, fragment or form error to a client that asked for a signed response.
- There is no classical signer and no unsigned fallback.

Discovery advertises `authorization_signing_alg_values_supported: ["ML-DSA-65"]` and lists `query.jwt`, `fragment.jwt`, `form_post.jwt` and `jwt` in `response_modes_supported`. XID does not encrypt responses and advertises no `authorization_encryption_*` values.

Client registration: XID stores no per-client JARM algorithm. `POST /register` and `PATCH /register/:client_id` accept `authorization_signed_response_alg` only when it is `ML-DSA-65`. Any other value returns `invalid_client_metadata`. The `POST`, `GET` and `PATCH` registration responses always return `authorization_signed_response_alg: "ML-DSA-65"`, including when the request omits the field, so a client never has to infer the algorithm. JARM 3 makes RS256 the default when a client omits the field. XID cannot honour that default: a client that omits the field still receives an ML-DSA-65 response. Configure every JARM client for ML-DSA-65 against the published AKP key. This is a documented incompatibility with clients that assume RS256, not a fallback.

### Hybrid and implicit response types

OIDC Core 3.3.2.11 requires `c_hash` in the ID token returned with `response_type=code id_token` and `code id_token token`. OIDC Core 3.2.2.10 and 3.3.2.11 require `at_hash` whenever an access token is returned from the authorization endpoint (`id_token token`, `code id_token token`). Both hashes use the hash algorithm of the ID token's JOSE `alg` (OIDC Core 3.1.3.6). RFC 9964 registers `ML-DSA-65` for JOSE as pure ML-DSA with an empty context and associates no hash function with it. So there is no defined `c_hash` or `at_hash` for an ML-DSA-65 ID token.

XID does not invent one (for example SHA-256 or SHAKE256) and does not sign those ID tokens with a classical algorithm. It supports only `response_type=code`:

- `/authorize` rejects any `response_type` that contains `id_token` or `token` with `unsupported_response_type`. The check runs once `client_id` and `redirect_uri` are verified, before sign-in staging, consent, organization selection or code issuance. The error is returned by redirect, or through the requested JARM mode, with the `error_description` rendered from the request locale's `errorMessages.unsupported_response_type` descriptor. Before `redirect_uri` is verified it is the local error page.
- Discovery `response_types_supported` is `["code"]`. `claims_supported` omits `at_hash` and `c_hash`.
- `POST /register`, `PATCH /register/:client_id` and the Management API application routes reject `code id_token` with their validation error. A stored client whose allowlist still names a hybrid type gets only `code`.

Revisit when a specification defines the `at_hash` and `c_hash` hash for ML-DSA-65 ID tokens.

### Security event tokens

`@xid-kit/protocol` `signSet` signs Security Event Tokens (RFC 8417) with an ML-DSA-65 signer the caller passes in, `{ kid, privateKey }`, loaded from the TenantContext's `active` ML-DSA-65 key. The header is exactly `alg: "ML-DSA-65"`, `kid` and `typ: "secevent+jwt"` (RFC 8417 2.3). It has no classical path. No Core route emits a SET today: the Shared Signals transmitter endpoints answer 501 (chapter 03), so this changes no wire behaviour. A future transmitter must load the signer with the same fail-closed rule as other issuers.

### Classical issuer helpers removed

XID no longer has a code path that signs or verifies an XID-issued token with a classical key. The classical signer loader, the classical verification key set builder and the classical `signClaims` and `signAccessTokenClaims` helpers are removed. TenantContext loads only ML-DSA-65 rows from `instance_signing_keys`, into `pqSigningKeys`. The classical `signingKeys` field and its `ActiveSigningKeySet` type are removed, so no code can read a classical XID signing key from a TenantContext. Tests that prove verifiers reject classical tokens sign them with a test-only ES256 key that no TenantContext holds.

Out of scope and unchanged: verification of client-supplied proofs (client assertions, request objects, DPoP proofs, mTLS), upstream social and SSO ID tokens, SAML keys and the Sign in with Apple client secret, which Apple requires as ES256.
