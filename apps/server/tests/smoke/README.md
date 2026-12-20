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

This is the ES256 baseline, not evidence of post-quantum issuance or standalone-verifier support.
