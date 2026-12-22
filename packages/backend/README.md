# @xid-kit/backend

XID publishes no packages to npm; `@xid-kit/backend` is distributed as source in the XID repository.

Backend SDK for XID token and webhook verification.

Status: current package.

Responsibilities:

- Verify JWTs with `verifyToken()`.
- Authenticate requests with `authenticateRequest()`.
- Exchange a same-origin Core opaque session cookie through `POST /v1/sessions/token`.
- Verify webhook signatures with `verifyWebhook()`.
- Support networkless verification with supplied JWKS public keys.

Security:

- Requires native Web Crypto ML-DSA-65 and public RFC 9964 AKP keys for XID access JWTs. No classical fallback.
- Requires the exact expected `issuer` and resource `audience`. For `/v1/sessions/token`, the audience is the issuer URL.
- `authenticateRequest()` does not verify DPoP or mTLS sender proofs. It rejects access tokens carrying `cnf`.
- Never attempts to verify `__Host-xid.rt.*` opaque refresh tokens locally.
- Forwards cookies only to an exact same-origin session-token endpoint.
- Does not store signing private keys.
- Keeps webhook replay tolerance bounded by timestamp verification.

`authenticateRequest()` accepts `Authorization: Bearer <jwt>` by default. `jwtCookieName` is
deprecated and kept only for non-browser callers that set a `Cookie` header themselves: an ML-DSA-65
signature alone is 4,412 base64url characters, over the 4,096-byte browser cookie limit. For a
same-origin Core deployment, configure `sessionTokenExchange: { endpoint: '/v1/sessions/token' }`.
A separate-origin deployment uses Bearer for requests that support it and an application server-side
session with a small opaque ID for navigation; it never forwards Core refresh cookies across origins. Pass a trusted public JWK or `parseJwks(jwks)` for
networkless verification, or keep one `new JwksCache({ issuer })` as `jwtKey` for discovery,
rotation and expiration. A pinned imported key must include its exact `kid`.

## Install

Inside the XID repository, reference the workspace package:

```json
{
  "dependencies": {
    "@xid-kit/backend": "workspace:^"
  }
}
```

In another repository, build the package from a pinned XID commit and pack its dependency closure:

```bash
git clone https://github.com/StringKe/xid.git
cd xid
git checkout <commit>
pnpm install --frozen-lockfile
pnpm --filter @xid-kit/backend... build
for pkg in types crypto protocol core backend; do
  pnpm --dir "packages/$pkg" pack --pack-destination /path/to/your-app/vendor/xid
done
```

Reference every tarball from the application's `package.json`:

```json
{
  "dependencies": {
    "@xid-kit/types": "file:vendor/xid/xid-kit-types-0.1.0-alpha.0.tgz",
    "@xid-kit/crypto": "file:vendor/xid/xid-kit-crypto-0.1.0-alpha.0.tgz",
    "@xid-kit/protocol": "file:vendor/xid/xid-kit-protocol-0.1.0-alpha.0.tgz",
    "@xid-kit/core": "file:vendor/xid/xid-kit-core-0.1.0-alpha.0.tgz",
    "@xid-kit/backend": "file:vendor/xid/xid-kit-backend-0.1.0-alpha.0.tgz"
  }
}
```

See the [SDK distribution guide](../../docs/sdks/distribution.md) for details.

See `docs/sdks/backend.md` and `docs/sdks/platform-matrix.md`.
