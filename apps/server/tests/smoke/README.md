# Local issuer-to-resource smoke

From the repository root, with Node 24.24+ (native ML-DSA-65), the workspace dependencies and the
`scripts/pq-verifier` dependencies installed (`npm --prefix scripts/pq-verifier ci`). The issuer's
workerd must also support native ML-DSA-65 PKCS#8 key import and signing. Core enables this with the
`webcrypto_modern_algorithms` compatibility flag in `apps/server/wrangler.jsonc`; the pinned workerd
1.20261001.1 signs with it. The smoke fails on issuer 503 rather than substituting Node-signed
tokens.

Run:

```sh
pnpm --filter @xid-kit/server smoke:pq-resource-server
```

The smoke runner builds Core and Console, migrates fresh local D1, and starts Core via the
Cloudflare Vite plugin on loopback. The test bootstraps the issuer, which provisions its only
active ML-DSA-65 key. It seeds a password for the bootstrap Instance Manager and resource audiences
in two tenants, then registers confidential clients over HTTP. It writes no algorithm setting for
the tenant, client or resource. The harness never signs access tokens and never inserts a usable
key: the issuer mints every token over HTTP, and the verifier at `scripts/pq-verifier/server.mjs`
reads keys only from the issuer's public discovery and JWKS endpoints. The runner cleans up workerd
and its temporary state. No deployed services, real credentials, or sibling checkouts are required.

The verifier accepts the PQ token for the registered resource. It rejects a forged ES256 token that
names the active kid and copies valid claims, a token for the client instead of the resource, a
request without a token, a token with insufficient scope, a token for the wrong tenant, and a token
for an unbound org. The issuer rejects a token request for another tenant's resource and introspects
the forged token as inactive.

For online status, a second, first-party client calls `/introspect`. An issued PQ token introspects
as active, the owning client revokes it, and it then introspects as inactive; a second revocation
also returns 200 and leaves it inactive. The offline verifier still accepts the revoked, unexpired
token, because JWKS verification does not see revocation.

For rotation, the test drives the real controls. It lists keys through `GET /v1/platform/signing-keys`
and publishes a next key with `POST /v1/platform/signing-keys` (a second publish returns 409). It
checks that activation before one JWKS cache TTL returns 409. The fixture then ages the next row in
D1 instead of sleeping for an hour, and the test activates it with
`POST /v1/platform/signing-keys/:kid/activate`. The previous key becomes `retiring` with
`retire_after` at least `SIGNING_KEY_OVERLAP_MS` ahead. A warm verifier accepts both kids without a
restart, and both tokens introspect as active. A stale classical `next` row seeded in D1 is never
listed, activated or published. The test then triggers the daily cron through the local
`/cdn-cgi/handler/scheduled` endpoint. With the active key aged past 90 days, the cron publishes an
ML-DSA-65 next key, creates no classical key and retires the classical row. After the fixture ends
the overlap window, the next cron run retires the old key. The JWKS drops it, introspection reports
the old token inactive, and a verifier with a cold cache rejects it while accepting the new token.

## Mandatory PQ identity

`pq-identity.test.mjs` checks that a fresh install issues only ML-DSA-65 identity JWTs. It covers
bootstrap keys, discovery, JWKS, human authorization code, refresh, classical-JWT rejection,
`client_credentials` without opt-ins, logout with an ML-DSA-65 `id_token_hint` and the password reset
signer. It also requests a `query.jwt` (JARM) authorization response, verifies the
`oauth-authz-resp+jwt` JWT natively against the published AKP key, and redeems its code. Hash-bound
response types (`code id_token`, `id_token`, `code token`) return a signed
`unsupported_response_type` error with no code or ID token. Tokens are verified with the TypeScript
SDK sources. It seeds no signing keys. Acceptance criteria are in
`docs/design/10-sdk-pq-verification.md`. Run:

```sh
node apps/server/scripts/run-l2-l3-smoke.mjs tests/smoke/pq-identity.test.mjs
```
