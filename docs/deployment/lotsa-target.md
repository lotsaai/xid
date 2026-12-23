# Lotsa deployment target (provisioned, not deployed)

Status: Cloudflare resources are provisioned; no Worker is deployed. Do not deploy this
configuration until the open gaps below are closed.

## Scope

- Internal authentication for Lotsa's own applications, services and agents.
- One Lotsa tenant. No tenant or organization subdomains.
- Cloudflare account: `3bacf97f2a3fadbb565259e15e0a0612` (Lotsa). Pinned in all three
  `wrangler.jsonc` files and in `apps/server/scripts/production-target.mjs`.

## Hostnames

| Phase                            | Core custom domain                                         | Issuer / WebAuthn RP ID                   |
| -------------------------------- | ---------------------------------------------------------- | ----------------------------------------- |
| Validation and Zitadel migration | `xid.lotsa.ai`                                             | `https://xid.lotsa.ai` / `xid.lotsa.ai`   |
| Final cutover                    | `auth.lotsa.ai` (inactive, owned by Zitadel until cutover) | `https://auth.lotsa.ai` / `auth.lotsa.ai` |

The issuer and RP ID derive from `instances.primary_domain`. Moving to `auth.lotsa.ai`
is an issuer and passkey-domain change, not a DNS change: clients must trust the new
issuer, users sign in again and re-enroll passkeys. Avoid permanent passkey enrollment on
`xid.lotsa.ai`.

## Routing

- Core (`xid`): exactly one route, custom domain `xid.lotsa.ai`. No wildcard, zone-wide
  fallback or tenant routes.
- Console (`xid-console`) and Site (`xid-site`): no public routes. Core reaches them only
  through the `CONSOLE_WORKER` and `SITE_WORKER` service bindings.
- All three Workers: `workers_dev: false`, `preview_urls: false`.

## Kept unchanged

- Every Core binding name, queue, Durable Object class and migration tag.
- `vars.ENVIRONMENT = "production"` (now pinned exactly by `production-target.mjs`: bootstrap's
  closed-creation default and `BOOTSTRAP_TOKEN` requirement depend on it), observability
  redaction settings, cron triggers.
- Bootstrap guard (`BOOTSTRAP_TOKEN` required in production).

## Bootstrap sign-up default

With `ENVIRONMENT = "production"`, `POST /admin/bootstrap` persists the default
Organization's Hosted Auth policy with public user creation closed (global and per-method
`allowUserCreation: false`); Magic Link and Email OTP login for existing users stay on. The
precreated, verified `adminEmail` user signs in by OTP or magic link. Pending invitation
claims count as user creation and stay unavailable until a manager opens creation. The
request body cannot reopen it. Design: `docs/design/00-overview.md` (bootstrap paragraph).

## Bootstrap mode

Send exactly this body once (no other fields; omitting `mode` also means `single_tenant`):

```json
{ "primaryDomain": "xid.lotsa.ai", "mode": "single_tenant", "adminEmail": "<admin mailbox>" }
```

`vars.BOOTSTRAP_INSTANCE_MODE = "single_tenant"` pins the mode, and `production-target.mjs`
requires that exact value. A `multi_tenant` request is refused with 400 `validation_failed`
(`mode`) before any row is written, so a corrected request can be retried. The postcondition
still applies: `pnpm smoke:lotsa:readonly` and the readiness audit require `/auth/config` on
`https://xid.lotsa.ai` to answer `guest: null` and `passkeyEntry.identifierRequired: false`.
No API changes `instances.mode` (platform settings update only locale and policies).

Caveat: this covers only the policy written at first bootstrap. An Organization whose stored
`hostedAuth` is missing or malformed still falls back, at read time, to the open built-in
default (`DEFAULT_HOSTED_AUTH_POLICY`). Organizations created later through the platform
API also start from that open default.

## Pinned Lotsa resources

Provisioned 2026-12-23 and checked read-only against authenticated Wrangler 4.147.0
listings. Identifiers are not secrets.

| Binding   | Resource                  | Pinned identifier                      |
| --------- | ------------------------- | -------------------------------------- |
| `DB`      | D1 `xid-db`               | `397559d2-1afa-4b24-b4df-e2ef88662d81` |
| `CACHE`   | KV `xid-cache`            | `6e4d924a409c41fb8d1fe53791b87f16`     |
| `STORAGE` | R2 `xid-storage`, private | bucket name (r2.dev off, no domains)   |

The upstream StringKe account, D1 and KV identifiers are gone. `production-target.mjs`
fails closed unless every pin matches exactly. A missing D1 `database_id` or KV `id`
fails before Wrangler can allocate a new resource implicitly.

## Transactional email sender

Production `vars`: `EMAIL_FROM_ADDRESS = "no-reply@lotsa.ai"`,
`EMAIL_FROM_NAME = "Lotsa"`. The guard pins both exactly. Sender availability on the
Cloudflare `send_email` binding is not yet verified; inbound mail routing is untouched.

## Open gaps (block any deploy)

1. Done: `apps/server/scripts/production-target.mjs` pins the Lotsa account, D1, KV,
   R2 bucket, the single Core custom domain and the email sender (see above).
2. `packages/types/src/web-route-ownership.ts` still hard-codes the upstream `xid.dev`
   ownership contract. `scripts/verify-worker-routes.mjs` now checks these configs
   against the Lotsa `xid.lotsa.ai` target instead (`verifyLotsaTargetConfigs`), and
   `pnpm test:web-routes` passes. The runtime route-ownership table is not yet
   target-aware.
3. Production smoke and evidence harness (`tests/production/`), partly adapted:
   - Done: default production origin is `https://xid.lotsa.ai`; `XID_PRODUCTION_BASE_URL`
     and `XID_PRODUCTION_TENANT_BASE_URL` overrides fail closed. The tenant origin is the
     instance host itself.
   - Done: the wildcard probe (random `xid-preflight-*` tenant subdomain) is replaced by
     `single-host-route-probe.mjs`: on the exact host, `/auth/config` must return 200 JSON
     from Core, and `/console` must return the Console shell through `CONSOLE_WORKER`.
   - Done: GitHub evidence and readiness are pinned to `lotsaai/xid`. `XID_GITHUB_REPO`
     may only repeat that value; any other repository fails closed, so wrong-repo check
     runs cannot count as evidence. Required check-run names and evidence schema are
     unchanged.
   - Done: `XID_PRODUCTION_SITE_BASE_URL`, `XID_PRODUCTION_CONSOLE_BASE_URL` and
     `XID_PRODUCTION_CORE_BASE_URL` fail closed on any value. Live probes and credentials
     go only to `https://xid.lotsa.ai`. All probes use `redirect: 'manual'`. The Console
     probe follows exactly one Console-owned redirect, `/console` to `/console/` on the same
     host, keeping only the probe query. Any other target (for example a stateful
     `/authorize`), userinfo, fragment or extra query fails without being requested, and the
     `Location` value is not printed. Discovery URLs with userinfo fail.
   - Done (decision 2026-12-23: internal single-tenant auth only): hosted smoke and
     readiness do not probe Site marketing or docs. Site checks stay defined in
     `smoke-production.mjs` (`isUpstreamSiteCheck`) and covered by local tests, but never
     run against the hosted origin. The single-host probe asserts instead:
     - `/` and `/sign-in`: 200 `text/html` Core SPA shell (`<div id="root">`), owner Core.
     - `/.well-known/openid-configuration`: `issuer` is exactly `https://xid.lotsa.ai`, and
       `jwks_uri` plus every non-null `*_endpoint` is on that origin.
     - `/auth/config`: 200 JSON Hosted Auth config from Core.
     - `/console`: Console shell through `CONSOLE_WORKER`, owner `console`.
   - Done: evidence fixtures use the Lotsa account and D1 identifiers.
   - Done: `/auth/config` checks (upstream HTTP smoke and `pnpm smoke:lotsa:readonly`) require closed public creation
     (global, Magic Link and Email OTP `allowUserCreation: false`) with existing-user login
     on, and a resolved single tenant (`guest: null`, `passkeyEntry.identifierRequired: false`).
     `goal-readiness-audit.mjs` applies the same predicate to a Core-owned, unfollowed
     (`redirect: 'manual'`) `/auth/config` response; SMS/WhatsApp channel readiness stays a
     separate audit (`hosted-auth-config-checks.mjs`, offline test `hosted-auth-config-checks.test.mjs`).
     `/sign-up` stays a 200 SPA redirect to `/sign-in?intent=sign-up`; it is not a 404.
     Browser smoke would assert plain `/sign-in` offers no Create account link, but it is
     refused on this target (see below), so that assertion is not live evidence. Route-level offline regression:
     `POST /auth/otp/email/send` with creation closed creates no account and sends no code
     for an unknown email, and still sends a code to an existing user.
   - Done (decision 2026-12-23): fixture, mutation and cleanup suites are refused on this
     target. Every `pnpm smoke:production*` entry (`runProduction*Smoke`) calls
     `refuseFixtureSuite` first, before any request, Wrangler or Chrome subprocess. There is no
     force flag. Defense in depth: the harness `d1()` executor accepts only one `SELECT`
     statement, so cleanup, sweep and seeding helpers cannot insert, update or delete rows from
     any entry point. The upstream suites and their offline unit tests stay unchanged in the
     repository; they are not run against Lotsa. Refused, among others: browser password, MFA
     and passkey smoke (temporary Organization insert with password `allowUserCreation: true`),
     password reset smoke, phone OTP Organization seeding, smoke residue sweeps.
     Offline proof: `tests/production/lotsa-fixture-refusal.test.mjs`.
   - Done: `pnpm smoke:lotsa:readonly` (`smoke-lotsa-readonly.mjs`) is the hosted check. It
     sends only GETs with `redirect: 'manual'`, no body, cookie or authorization header, to
     `https://xid.lotsa.ai`; any other request fails before it leaves the process. It needs no
     D1 or Cloudflare credentials and prints no key material. It runs the single-host route
     probe, requires closed public creation on `/auth/config`, requires discovery to advertise
     exactly `ML-DSA-65` with `jwks_uri` `https://xid.lotsa.ai/jwks`, and requires every JWKS key
     to carry only the public AKP members (`kty`, `alg`, `pub`, `kid`, `use`) with a 1952-byte
     ML-DSA-65 `pub`. A redirect, a missing or extra algorithm, an empty JWKS or any extra
     (private) key member is FAIL. Offline proof: `tests/production/lotsa-readonly-smoke.test.mjs`.

## Verification evidence, kept separate

`pnpm smoke:lotsa:readonly` is routing and public-signing-surface evidence only. It prints
`NOT EVIDENCE` lines and never reports any of the following:

- Real user login: the precreated verified user signs in with Email OTP sent to a human inbox.
  Magic Link is the alternative existing-user login. Neither is automated on Lotsa, because the
  upstream automation reads tokens from D1 and seeds fixtures.
- Recovery: password sign-in and password reset are disabled. There is no automated account
  recovery path; a lost mailbox is an operator action. Nothing here resets or proves login.
- Signed human verification: an ID token from a real login, verified against the published
  ML-DSA-65 JWKS. Not run.
- Signed machine verification: a client credential access token, verified against the same
  JWKS by the resource verifier. Not run.
- Production P0: tenant isolation, protocol and security gates come from CI on the merged
  commit, not from this command.

Missing evidence stays reported as missing.

- Open: `goal-readiness-audit.mjs` counts SMS/WhatsApp channels as ready only when global
  and method creation are open, so they never read ready under the Lotsa policy.
- Note: `smoke-production-browser.mjs` no longer checks Site docs or manifest content. It is
  refused on this target and was not run.
- Open: transactional email sender is configured (`no-reply@lotsa.ai`) but not yet
  verified as sendable on Cloudflare.

## Route handling on `xid.lotsa.ai` (verified in code and offline tests)

`resolveWebRouteOwnership` only matches `xid.dev` hosts, so every rule returns
`owner: null` on `xid.lotsa.ai` and Core handles the request first:

- Hosted Auth SPA (`/sign-in`, `/account`, ...), `/auth/*`, OIDC (`/authorize`, `/token`,
  `/jwks`, `/userinfo`, ...) and `/.well-known/*` discovery: served by Core.
- `/console` and `/console/*` (GET/HEAD): `serveUnroutedConsole` resolves the tenant and
  delegates to `CONSOLE_WORKER`. Mutations and unresolved hosts return 404. Covered by
  `apps/server/worker/__tests__/public-assets-console.test.ts`.
- `/docs` and `/docs/*`: 404 `owned-by-site`. `/`: Core SPA shell. Marketing and docs pages
  are not reachable on this host. That is acceptable: Site is not a functional auth path.
- `/.well-known/llms.txt` falls through to Core (the redirect rule only matches `xid.dev`).

4. Wrangler auto-provisioning must stay off. Every resource is pinned; never remove an
   identifier to let Wrangler create one.
5. Storage retention is out of scope for getting started.
