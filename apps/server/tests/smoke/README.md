# Local issuer-to-resource smoke

Run from the repository root with the workspace dependencies installed:

```sh
pnpm --filter @xid-kit/server smoke:resource-server
```

The existing smoke runner builds Core and Console, migrates fresh local D1, and starts Core
via the Cloudflare Vite plugin on loopback. The test bootstraps the issuer, seeds a resource audience
in D1, registers a confidential client over HTTP, and requests an access token from the discovered
`/token` endpoint using `client_credentials` and an RFC 8707 `resource` parameter.

A separate loopback HTTP listener verifies ES256 using keys fetched from the issuer's discovered
JWKS. It accepts the access token scoped to the resource and rejects a token for the wrong audience,
a token without the required scope, and a request without a token. The runner cleans up workerd
and its temporary state. No deployed services, real credentials, or sibling checkouts are required.

This command is the ES256 baseline and does not run the standalone verifier.

## Post-quantum integration

From the combined checkout containing the issuer and standalone verifier branches, with Node 24.24+
(native ML-DSA-65), workspace dependencies, and `scripts/pq-verifier` dependencies installed.
The issuer's workerd must also support native ML-DSA-65 PKCS#8 key import and signing. Core enables
this with the `webcrypto_modern_algorithms` compatibility flag in `apps/server/wrangler.jsonc`; the
pinned workerd 1.20261001.1 signs with it. The smoke fails on issuer 503 rather than substituting
Node-signed tokens.

Run:

```sh
pnpm --filter @xid-kit/server smoke:pq-resource-server
```

The smoke uses the checked-out verifier at `scripts/pq-verifier/server.mjs`. It uses the issuer's
key-generation helper and the smoke runner's ephemeral KEK to seed encrypted PQ signing keys in D1.
The test harness never signs access tokens itself. The issuer must mint them over HTTP; the
verifier's only key source is the issuer's public discovery and JWKS endpoints.

The verifier rejects a real ES256 token minted for the same client, audience, and scope. It also
rejects a PQ token with insufficient scope, for the wrong tenant, or for an unbound org. The issuer
rejects a token request for another tenant's resource. For online status, the test registers a
second confidential client and marks it first-party in the isolated D1 so it may call `/introspect`.
It introspects an issued PQ token as active, the owning client revokes it, and it then introspects
as inactive; a second revocation also returns 200 and leaves it inactive. The independent verifier
still accepts the revoked, unexpired token, because offline JWKS verification does not see
revocation. For rotation, the test warms one verifier
with a token from the first key. The fixture inserts a next ML-DSA-65 row into `instance_signing_keys`.
The issuer's JWKS cache key includes the PQ kid set, so no cache deletion is needed. The test checks the public JWKS,
promotes the next key in D1, and requires both the old and new tokens to work without restarting the
verifier or clearing its cache. This exercises verification during overlap, not the management API's
activation controls or post-retirement cache expiry.

## Mandatory PQ identity

`pq-identity.test.mjs` checks that a fresh install issues only ML-DSA-65 identity JWTs. It covers
bootstrap keys, discovery, JWKS, human authorization code, refresh, classical-JWT rejection and
`client_credentials` without opt-ins. Tokens are verified with the TypeScript SDK sources. It seeds
no signing keys. Acceptance criteria are in `docs/design/10-sdk-pq-verification.md`. Run:

```sh
node apps/server/scripts/run-l2-l3-smoke.mjs tests/smoke/pq-identity.test.mjs
```

It stays red until Core signs only with ML-DSA-65.
