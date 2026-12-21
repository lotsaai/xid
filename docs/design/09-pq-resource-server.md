# Independent PQ resource server

This standalone staging/reference API is a relying party, not a Worker, issuer feature, or SDK. It uses Node 24.24 native Web Crypto and never imports issuer code or key material. Local verification is not evidence of deployed issuer or ingress support.

## Contract

- `GET /v1/orgs/<org>/resource` accepts one Bearer authorization header and returns `{ "org_id": "…", "client_id": "…" }` after authorization. `GET /healthz` checks process liveness, not issuer readiness.
- Trust starts at an operator-configured issuer URL. Fetch its OpenID discovery document, require exact `issuer` equality, then fetch its same-origin `jwks_uri`. Both use HTTPS; an explicit loopback-only HTTP opt-in exists for local testing. No redirects, introspection, token-supplied key sources, or static key fallback.
- Accept only compact, signed `at+jwt` / `application/at+jwt` with `alg=ML-DSA-65`, `kid`, and the matching public RFC 9964 `kty=AKP`, `alg=ML-DSA-65` JWK. ES256 is never accepted, even in a mixed JWKS. Reject unsupported JOSE headers. This API accepts unbound Bearer tokens only: it checks no DPoP proof or mTLS certificate, so a token with any `cnf` claim (for example DPoP `jkt` or mTLS `x5t#S256`) returns 401 before any key lookup. XID adds that binding to a PQ token when the client presents DPoP or a client certificate at `/token`; such a token needs a resource server that verifies the binding, not this one. It never consults introspection, so it does not see revocation: a revoked token keeps verifying here until `exp` (chapter 03 section 11.3).
- Require exact issuer and audience, live `exp`, valid `iat` and optional `nbf`, and nonempty `sub`, `jti` and `client_id`. This API is for XID machine clients: `sub` must equal `client_id`. Require the configured case-sensitive OAuth scope as a whole scope token.
- Authorize the requested org against explicit client-to-org grants scoped to the API's configured issuer and tenant. `tenant_id` must be present in the signed token; it never selects the API's tenant. `active_org_id`, `org_id`, and `org.id`, if present, must agree with the requested org and never grant access. A null `active_org_id` means the token makes no org assertion; it neither grants nor denies access, and an explicit binding for the requested org is always required.
- Missing/invalid credentials return 401; insufficient scope or missing/mismatched org binding returns 403; required discovery/JWKS unavailable returns 503. A token that is not a structurally valid compact JWT with an acceptable JOSE header, a 3,309-byte signature and a claims payload of the required shape returns 401 before any key lookup, so it never contacts the issuer and gets 401 even during an issuer outage. The payload is decoded and shape-checked once; no claim is trusted or compared until the signature verifies. Responses do not expose token contents or upstream errors.
- Cache imported keys for 60 seconds. An unknown `kid` in a warm set can trigger a single coalesced refresh; forced refresh and failure retries are throttled for two seconds. Do not refresh for a bad signature under a known `kid`. Refresh replaces the snapshot, so removed keys stop working once a new snapshot is loaded or the old one expires. Do not reuse a `kid` or assume this API checks revocation. Publish old and new keys together during rotation; give intermediaries time to publish the new set.

## Reuse without PQ

Import `createMachineOrgAuthorizer({ issuer, tenantId, bindings })` from `scripts/pq-verifier/machine-org-authorization.mjs`. Pass the returned function a **verified** `{ issuer, tenantId, clientId, claimedOrgIds? }` identity and the org ID selected by the resource route. It returns a boolean. The caller must first authenticate the machine and validate credential constraints such as audience, expiry and scope. Never pass decoded-but-unverified claims or take the policy tenant from the request or token. `bindings` is a list of `[clientId, orgId]` pairs for that configured issuer and tenant. No JWT or crypto dependency in the policy; the PQ HTTP server still rejects ES256.

## Run on Node 24.24.0

From the repository root:

```bash
npm --prefix scripts/pq-verifier ci
npm --prefix scripts/pq-verifier test

export XID_ISSUER='https://issuer.staging.example'
export XID_TENANT_ID='staging-tenant'
export XID_AUDIENCE='https://resource.staging.example'
export XID_SCOPE='resource:read'
export XID_CLIENT_ORGS='[["staging-client","org-a"]]'
HOST=127.0.0.1 PORT=8789 node scripts/pq-verifier/server.mjs
```

Replace the example settings. This checkout contains both the verifier and ML-DSA-65 issuance in Core (`apps/server`). Run Core from this same checkout as the issuer, for example with `pnpm --filter @xid-kit/server dev`, and run the verifier as a separate Node process; the verifier never imports issuer code or key material. A local issuer on loopback is sufficient; no staging environment is required to run or test the verifier. That issuer issues ML-DSA-65 only for `client_credentials` and only when all three opt-ins hold: the tenant token policy sets `mlDsaClientCredentials`; the audience is registered as an RFC 8707 resource server with `signing_alg = 'ML-DSA-65'`; and the scope is granted to a confidential machine client with `access_token_signing_alg = 'ML-DSA-65'`. The issuer authenticates that client only with its registered `token_endpoint_auth_method` (for example `client_secret_basic`, `client_secret_post` or `private_key_jwt`); the PQ opt-ins do not depend on the method. The probe below sends `client_secret_basic` only, so probe with a client registered for that method; a client registered for another method is rejected at `/token` and is not evidence about PQ issuance. The issuer must also hold an `active` ML-DSA-65 key, published in its JWKS as an `AKP`/`ML-DSA-65` key. A `next` key is published but signs nothing. A resource not registered for ML-DSA-65 keeps the classical signing path, and scope errors are separate from these opt-ins. For a resource registered for ML-DSA-65, the issuer requires both the tenant and client opt-ins and never falls back to ES256. No active key, or no native ML-DSA-65 in the runtime, returns `temporarily_unavailable`. The server does not take or need the client secret. Keep it on loopback or behind a TLS-terminating proxy; do not send Bearer credentials over public cleartext HTTP. For an HTTP issuer on loopback only, also set `XID_ALLOW_LOOPBACK_HTTP=1` in both terminals.

## Probe staging

In another terminal at the same repository root, export the same issuer, audience and scope. Set the resource URL to the HTTPS ingress to measure the real staging path, or use the local listener to check only issuer interoperability:

```bash
export XID_PROBE_CLIENT_ID='staging-client'
export XID_PROBE_RESOURCE_URL='http://127.0.0.1:8789/v1/orgs/org-a/resource'
export XID_PROBE_WRONG_ORG='org-b'
read -r -s -p 'Staging client secret: ' XID_PROBE_CLIENT_SECRET; printf '\n'
XID_PROBE_CLIENT_SECRET="$XID_PROBE_CLIENT_SECRET" node scripts/pq-verifier/probe.mjs
unset XID_PROBE_CLIENT_SECRET
```

The probe discovers the token endpoint, requests `client_credentials` with `resource` and `scope`, and checks the issued token before sending it anywhere. The token must be a compact JWT of exactly three strict, canonical base64url segments: a JOSE header with exactly `alg=ML-DSA-65`, an accepted access token `typ` (`at+jwt` or `application/at+jwt`) and a `kid`; a payload that decodes to a JSON object; and a 3,309-byte signature. It uses the same structure helper as the server. A token that fails this check is never forwarded, and the probe exits nonzero without contacting the resource. This is a structure check only, not cryptographic verification; only the resource server verifies the signature. A structurally valid token is then sent to both org paths. The probe exits nonzero unless the bound path returns 200 with the expected org/client and the other returns the API's 403 `forbidden`. It reports the token's `kid` and byte counts, not the token or secret.

Rotation has two separate claims; do not infer one from the other. Overlap means the issuer publishes old and new keys together and the verifier accepts a token signed under each. Two successful probes, one under each `kid`, do not establish overlap on their own. Claim overlap only when a single JWKS snapshot lists both `kid`s at the same time and the verifier accepts a still-valid token signed under each during that interval. Overlap evidence does not show that the verifier refreshed its key set. Claim a warm cache miss only when all of these hold. Run an isolated verifier process that receives no requests other than the two probes. Start it fresh, so its key cache is empty, and run the first probe while the new `kid` is absent from the issuer's published JWKS. Run the second probe on the same process within the 60-second cache lifetime, after the issuer signs with the new `kid`. Observe the JWKS fetch that the second probe causes and confirm it returns the new `kid`, for example in the issuer's access log. A changed `kid`, a second 200, or an overlap probe is not refresh evidence on its own. XID publishes a PQ key while it is still `next` and activates it only after the JWKS cache TTL, so in a normal rotation the new `kid` is already published at warm-up, and a warm miss needs a test issuer arranged for it. The local suite separately checks concurrent misses, overlapping keys and removal; it asserts that the new key was absent from the warm snapshot and counts the refresh.

ML-DSA-65 signatures alone consume 4,412 base64url bytes. The API caps the Authorization value at 8,192 bytes; Node caps aggregate request headers at 16,384 bytes. Set compatible limits at every intermediary and leave room for other headers. A 4 KiB per-field limit cannot carry this token. The loopback tests measure a realistic Authorization line and check both local limits return 431 when exceeded; only a probe through staging ingress tests that deployment's limits.
