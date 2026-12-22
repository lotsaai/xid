// Route-issued ML-DSA-65 controls on a migrated SQLite D1. Every token under test comes from a
// local route: POST /v1/sessions/token (user), /token client_credentials (machine) and /token
// token exchange (delegated access and ID tokens). Each control passes /introspect, /revoke,
// token exchange and /userinfo; a genuine ES256 copy signed by the classical key still stored in
// the TenantContext is rejected by every one of them, and a TenantContext whose PQ key is no
// longer active never falls back to that classical key.

import { afterEach, describe, expect, it, vi } from 'vitest'
import { base64UrlDecodeToString, sha256Hex } from '@xid-kit/crypto'
import type { JwtClaims } from '@xid-kit/crypto'
import type { TenantContext } from '@xid-kit/types'
import { seedOrganization, seedUser, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { registerSessionAuthRoutes } from '../../me-auth'
import { makeSession } from '../../me-auth/__tests__/helpers'
import { registerIntrospect } from '../../oauth/introspect'
import { registerRevoke } from '../../oauth/revoke'
import { registerTokenRoutes } from '../token'
import { registerUserinfoRoutes } from '../userinfo'
import { buildTestTenant, makeApp, makeEnv, makeFakeKv, signClassicalTestJwt } from './helpers'

// Descriptor ids stand in for compiled Lingui messages; the node pool has no macro transform.
vi.mock('@xid-kit/i18n', () => ({
  errorMessages: new Proxy({}, { get: (_target, code) => ({ id: String(code) }) }),
}))

const SECRET = 'synthetic-secret'
const CLIENT = 'cli_first'
const USER = 'u_1'
const NOW = Date.now()
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token'
const ID = 'urn:ietf:params:oauth:token-type:id_token'
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange'

const { ctx: ACTIVE, kekB64 } = await buildTestTenant()
const STALE: TenantContext = {
  ...ACTIVE,
  pqSigningKeys: ACTIVE.pqSigningKeys!.map((key) => ({ ...key, status: 'retired' as const })),
}

let db: SqliteD1

afterEach(() => db.database.close())

async function seed(): Promise<void> {
  db = new SqliteD1()
  seedOrganization(db, { id: 't_1', tenantId: 't_1' })
  seedUser(db, { id: USER, tenantId: 't_1' })
  db.insert('applications', {
    id: 'app_first',
    tenant_id: 't_1',
    client_id: CLIENT,
    client_secret_hash: await sha256Hex(SECRET),
    client_type: 'confidential',
    token_endpoint_auth_method: 'client_secret_post',
    redirect_uris: '[]',
    post_logout_redirect_uris: '[]',
    allowed_grant_types: JSON.stringify(['client_credentials', EXCHANGE]),
    allowed_response_types: JSON.stringify(['code']),
    allowed_scopes: JSON.stringify(['openid', 'api.read']),
    access_token_ttl_sec: 600,
    first_party: 1,
    custom_claims_config: '{}',
    status: 'active',
    created_at: NOW,
    updated_at: NOW,
  })
}

function app(ctx: TenantContext) {
  return makeApp(
    ctx,
    (a) => {
      registerSessionAuthRoutes(a)
      registerTokenRoutes(a)
      registerIntrospect(a)
      registerRevoke(a)
      registerUserinfoRoutes(a)
    },
    makeSession(USER, 'sess_1'),
  )
}

function env(): Env {
  return makeEnv({ DB: db.asD1(), CACHE: makeFakeKv(), KEK: kekB64 })
}

function post(ctx: TenantContext, path: string, form?: Record<string, string>) {
  return app(ctx).request(
    `https://acme.xid.dev${path}`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(
        form ? { client_id: CLIENT, client_secret: SECRET, ...form } : {},
      ).toString(),
    },
    env(),
  )
}

function headerOf(token: string): Record<string, unknown> {
  return JSON.parse(base64UrlDecodeToString(token.split('.')[0] ?? ''))
}

function claimsOf(token: string): JwtClaims {
  return JSON.parse(base64UrlDecodeToString(token.split('.')[1] ?? ''))
}

async function sessionToken(ctx: TenantContext = ACTIVE): Promise<string> {
  const res = await post(ctx, '/v1/sessions/token')
  expect(res.status).toBe(200)
  const { token } = (await res.json()) as { token: string }
  expect(headerOf(token)).toEqual({ alg: 'ML-DSA-65', kid: 'pq_test', typ: 'at+jwt' })
  return token
}

async function machineToken(): Promise<string> {
  const res = await post(ACTIVE, '/token', { grant_type: 'client_credentials', scope: 'api.read' })
  expect(res.status).toBe(200)
  const token = ((await res.json()) as { access_token: string }).access_token
  expect(headerOf(token)).toMatchObject({ alg: 'ML-DSA-65', typ: 'at+jwt' })
  return token
}

function exchange(
  ctx: TenantContext,
  subject: [string, string],
  extra: Record<string, string> = {},
): Promise<Response> {
  return post(ctx, '/token', {
    grant_type: EXCHANGE,
    subject_token: subject[0],
    subject_token_type: subject[1],
    ...extra,
  })
}

async function exchanged(subject: [string, string], extra: Record<string, string> = {}) {
  const res = await exchange(ACTIVE, subject, extra)
  expect(res.status).toBe(200)
  const token = ((await res.json()) as { access_token: string }).access_token
  expect(headerOf(token).alg).toBe('ML-DSA-65')
  return token
}

async function introspect(ctx: TenantContext, token: string): Promise<Record<string, unknown>> {
  const res = await post(ctx, '/introspect', { token })
  expect(res.status).toBe(200)
  return (await res.json()) as Record<string, unknown>
}

function revoke(ctx: TenantContext, token: string) {
  return post(ctx, '/revoke', { token, token_type_hint: 'access_token' })
}

function userinfo(ctx: TenantContext, token: string) {
  return app(ctx).request(
    'https://acme.xid.dev/userinfo',
    { headers: { authorization: `Bearer ${token}` } },
    env(),
  )
}

function revokedJtis(): unknown[] {
  return db.rows('SELECT jti FROM access_token_revocations').map((row) => row['jti'])
}

// Same header and claims as the control, signed ES256 by the stored classical key.
function classicalCopy(token: string, kid?: string): Promise<string> {
  const header = headerOf(token)
  return signClassicalTestJwt(ACTIVE, kekB64, claimsOf(token), {
    typ: String(header['typ']),
    ...(kid ? { kid } : {}),
  })
}

describe('route-issued ML-DSA-65 controls', () => {
  it('session token: /userinfo, introspection and exchange accept it', async () => {
    await seed()
    const token = await sessionToken()

    const info = await userinfo(ACTIVE, token)
    expect(info.status).toBe(200)
    await expect(info.json()).resolves.toMatchObject({ sub: USER })
    await expect(introspect(ACTIVE, token)).resolves.toMatchObject({
      active: true,
      sub: USER,
      client_id: ACTIVE.issuer,
    })
    expect(claimsOf(await exchanged([token, ACCESS]))).toMatchObject({
      sub: USER,
      client_id: CLIENT,
      tenant_id: 't_1',
    })
  })

  it('delegated exchange: /userinfo and introspection accept it, owner revocation ends it', async () => {
    await seed()
    const actor = await machineToken()
    const token = await exchanged([await sessionToken(), ACCESS], {
      actor_token: actor,
      actor_token_type: ACCESS,
    })
    expect(claimsOf(token)).toMatchObject({ sub: USER, act: { sub: CLIENT } })

    expect((await userinfo(ACTIVE, token)).status).toBe(200)
    await expect(introspect(ACTIVE, token)).resolves.toMatchObject({ active: true, sub: USER })

    expect((await revoke(ACTIVE, token)).status).toBe(200)
    expect(revokedJtis()).toEqual([claimsOf(token).jti])
    await expect(introspect(ACTIVE, token)).resolves.toEqual({ active: false })
    expect((await userinfo(ACTIVE, token)).status).toBe(401)
    expect((await exchange(ACTIVE, [token, ACCESS])).status).toBe(400)
  })

  it('a revoked machine actor token can no longer delegate', async () => {
    await seed()
    const actor = await machineToken()
    expect((await revoke(ACTIVE, actor)).status).toBe(200)
    const res = await exchange(ACTIVE, [await sessionToken(), ACCESS], {
      actor_token: actor,
      actor_token_type: ACCESS,
    })
    expect(res.status).toBe(400)
    await expect(res.json()).resolves.toMatchObject({ error: 'invalid_grant' })
  })

  it('exchanged ID token: carries tenant_id and is accepted as a subject ID token', async () => {
    await seed()
    const idToken = await exchanged([await sessionToken(), ACCESS], { requested_token_type: ID })
    expect(headerOf(idToken)).toEqual({ alg: 'ML-DSA-65', kid: 'pq_test', typ: 'JWT' })
    expect(claimsOf(idToken)).toMatchObject({
      sub: USER,
      aud: CLIENT,
      azp: CLIENT,
      tenant_id: 't_1',
    })
    expect(claimsOf(await exchanged([idToken, ID]))).toMatchObject({ sub: USER })
  })

  it.each([
    ['the stored classical kid', undefined],
    ['the active PQ kid', 'pq_test'],
  ])('rejects a genuine ES256 copy naming %s everywhere', async (_label, kid) => {
    await seed()
    const session = await sessionToken()
    const machine = await machineToken()
    const idToken = await exchanged([session, ACCESS], { requested_token_type: ID })
    const [es256Session, es256Machine, es256Id] = await Promise.all(
      [session, machine, idToken].map((token) => classicalCopy(token, kid)),
    )

    expect((await userinfo(ACTIVE, es256Session as string)).status).toBe(401)
    for (const token of [es256Session, es256Machine]) {
      await expect(introspect(ACTIVE, token as string)).resolves.toEqual({ active: false })
      expect((await revoke(ACTIVE, token as string)).status).toBe(200)
    }
    expect(revokedJtis()).toEqual([])
    for (const res of [
      await exchange(ACTIVE, [es256Session as string, ACCESS]),
      await exchange(ACTIVE, [es256Id as string, ID]),
      await exchange(ACTIVE, [session, ACCESS], {
        actor_token: es256Machine as string,
        actor_token_type: ACCESS,
      }),
    ]) {
      expect(res.status).toBe(400)
      await expect(res.json()).resolves.toMatchObject({ error: 'invalid_grant' })
    }
    // The ML-DSA-65 controls stay valid: only the classical copies were refused.
    await expect(introspect(ACTIVE, machine)).resolves.toMatchObject({ active: true })
  })

  it('never falls back to the classical key once the PQ key is no longer active', async () => {
    await seed()
    const session = await sessionToken()
    const machine = await machineToken()

    expect((await post(STALE, '/v1/sessions/token')).status).toBe(503)
    const issued = await post(STALE, '/token', {
      grant_type: 'client_credentials',
      scope: 'api.read',
    })
    expect(issued.status).toBe(503)
    await expect(issued.json()).resolves.toMatchObject({ error: 'temporarily_unavailable' })

    expect((await userinfo(STALE, session)).status).toBe(401)
    await expect(introspect(STALE, machine)).resolves.toEqual({ active: false })
    expect((await revoke(STALE, machine)).status).toBe(200)
    expect(revokedJtis()).toEqual([])
    // /token itself has no active signer, so the exchange is refused before verification.
    expect((await exchange(STALE, [session, ACCESS])).status).toBe(503)
  })
})
