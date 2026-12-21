// Online status of ML-DSA-65 access tokens on a migrated SQLite D1: a client_credentials token the
// local /token route issues introspects active, its owner revokes it, and it then reads inactive;
// a user token is accepted the same way.
// The header only selects the lane; only an active or retiring PQ key verifies, the signed claims
// must hold, and a verifier or denylist failure is server_error, never a revocation or an inactive
// status that did not happen.

import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  base64UrlDecodeToString,
  generateMlDsaSigningKey,
  loadMlDsaSigningKey,
  sha256Hex,
  signMlDsaJwt,
} from '@xid-kit/crypto'
import type { JwtClaims } from '@xid-kit/crypto'
import type { PqSigningKeyMaterial, SigningKeyStatus, TenantContext } from '@xid-kit/types'
import { cleanupExpiredAccessTokenRevocations } from '../../crons/hourly'
import { seedOrganization, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { registerTokenRoutes } from '../../oidc/token'
import { buildTestTenant, makeApp, makeEnv, makeFakeKv } from '../../oidc/__tests__/helpers'
import { registerIntrospect } from '../introspect'
import { registerRevoke } from '../revoke'

const PQ_AUDIENCE = 'https://pq-api.example/v1'
const SECRET = 'synthetic-secret'
const NOW = Date.now()

const { ctx: classical, kekB64 } = await buildTestTenant()
const kekRaw = Uint8Array.from(atob(kekB64), (ch) => ch.charCodeAt(0))

async function pqKey(kid: string): Promise<PqSigningKeyMaterial> {
  const generated = await generateMlDsaSigningKey({ kid, kekRaw: kekRaw.slice(), kekVersion: 1 })
  if (!generated.ok) throw new Error('test runtime must support ML-DSA-65')
  return generated.value
}

const PQ_A = await pqKey('pq_a')
const PQ_B = await pqKey('pq_b')

function tenant(
  keys: [PqSigningKeyMaterial, SigningKeyStatus][],
  options: { tenantId?: string; optIn?: boolean } = {},
): TenantContext {
  return {
    ...classical,
    tenantId: options.tenantId ?? 't_1',
    pqSigningKeys: keys.map(([key, status]) => ({ ...key, status })),
    policy:
      options.optIn === false
        ? {}
        : {
            token: {
              accessTokenTtlSec: 3600,
              sessionTokenTtlSec: 60,
              refreshIdleTimeoutDays: 30,
              refreshAbsoluteTimeoutDays: 7,
              mlDsaClientCredentials: true,
            },
          },
  }
}

const ACTIVE_A = tenant([[PQ_A, 'active']])

async function application(
  db: SqliteD1,
  input: { tenantId: string; clientId: string; firstParty?: boolean; pq?: boolean },
): Promise<void> {
  db.insert('applications', {
    id: `app_${input.tenantId}_${input.clientId}`,
    tenant_id: input.tenantId,
    client_id: input.clientId,
    client_secret_hash: await sha256Hex(SECRET),
    client_type: 'confidential',
    token_endpoint_auth_method: 'client_secret_post',
    redirect_uris: '[]',
    post_logout_redirect_uris: '[]',
    allowed_grant_types: JSON.stringify(['client_credentials']),
    allowed_response_types: JSON.stringify(['code']),
    allowed_scopes: JSON.stringify(['api.read']),
    access_token_ttl_sec: 600,
    access_token_signing_alg: input.pq ? 'ML-DSA-65' : null,
    first_party: input.firstParty ? 1 : 0,
    custom_claims_config: '{}',
    status: 'active',
    created_at: NOW,
    updated_at: NOW,
  })
}

async function seed(): Promise<SqliteD1> {
  const db = new SqliteD1()
  seedOrganization(db, { id: 't_1', tenantId: 't_1' })
  seedOrganization(db, { id: 't_2', tenantId: 't_2' })
  db.insert('resource_servers', {
    id: 'rs_pq',
    tenant_id: 't_1',
    name: 'rs_pq',
    audience: PQ_AUDIENCE,
    scopes: JSON.stringify(['api.read']),
    access_token_format: 'jwt',
    signing_alg: 'ML-DSA-65',
    created_at: NOW,
    updated_at: NOW,
  })
  await application(db, { tenantId: 't_1', clientId: 'cli_pq', pq: true })
  await application(db, { tenantId: 't_1', clientId: 'cli_rs', firstParty: true })
  await application(db, { tenantId: 't_1', clientId: 'cli_other' })
  // client_id is unique across Tenants; t_2 has its own owner-like and trusted clients.
  await application(db, { tenantId: 't_2', clientId: 'cli_pq_t2', pq: true })
  await application(db, { tenantId: 't_2', clientId: 'cli_rs_t2', firstParty: true })
  return db
}

let db: SqliteD1

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
  db.database.close()
})

function env(d1: D1Database = db.asD1()): Env {
  return makeEnv({ DB: d1, CACHE: makeFakeKv(), KEK: kekB64 })
}

function post(ctx: TenantContext, path: string, form: Record<string, string>, e = env()) {
  const app = makeApp(ctx, (a) => {
    registerTokenRoutes(a)
    registerIntrospect(a)
    registerRevoke(a)
  })
  return app.request(
    `https://acme.xid.dev${path}`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_secret: SECRET, ...form }).toString(),
    },
    e,
  )
}

async function issue(ctx: TenantContext = ACTIVE_A): Promise<string> {
  const res = await post(ctx, '/token', {
    grant_type: 'client_credentials',
    scope: 'api.read',
    resource: PQ_AUDIENCE,
    client_id: 'cli_pq',
  })
  expect(res.status).toBe(200)
  const token = ((await res.json()) as { access_token: string }).access_token
  expect(JSON.parse(base64UrlDecodeToString(token.split('.')[0] ?? ''))).toMatchObject({
    alg: 'ML-DSA-65',
    typ: 'at+jwt',
  })
  return token
}

async function introspect(
  ctx: TenantContext,
  token: string,
  e?: Env,
  hint?: string,
): Promise<Record<string, unknown>> {
  const res = await post(
    ctx,
    '/introspect',
    {
      token,
      client_id: ctx.tenantId === 't_2' ? 'cli_rs_t2' : 'cli_rs',
      ...(hint ? { token_type_hint: hint } : {}),
    },
    e,
  )
  expect(res.status).toBe(200)
  return (await res.json()) as Record<string, unknown>
}

function revoke(ctx: TenantContext, token: string, clientId = 'cli_pq', e?: Env) {
  return post(ctx, '/revoke', { token, token_type_hint: 'access_token', client_id: clientId }, e)
}

function revocations(): Record<string, unknown>[] {
  return db.rows(
    'SELECT tenant_id, jti, client_id, subject, expires_at FROM access_token_revocations',
  )
}

function claimsOf(token: string): JwtClaims {
  return JSON.parse(base64UrlDecodeToString(token.split('.')[1] ?? '')) as JwtClaims
}

// Synthetic re-signing with a local PQ key, to vary one header member or claim at a time.
async function sign(
  key: PqSigningKeyMaterial,
  payload: JwtClaims,
  header: { kid?: string; typ?: string; extra?: Record<string, unknown> } = {},
): Promise<string> {
  const loaded = await loadMlDsaSigningKey(key.encryptedPrivateKey, kekRaw.slice())
  if (!loaded.ok) throw new Error('test runtime must support ML-DSA-65')
  const token = await signMlDsaJwt(
    { kid: header.kid ?? key.kid, typ: header.typ ?? 'at+jwt', payload },
    loaded.value,
  )
  if (!header.extra) return token
  const [h, p] = token.split('.') as [string, string]
  const merged = { ...JSON.parse(base64UrlDecodeToString(h)), ...header.extra }
  const encoded = Buffer.from(JSON.stringify(merged)).toString('base64url')
  const signature = await crypto.subtle.sign(
    { name: 'ML-DSA-65' },
    loaded.value,
    new TextEncoder().encode(`${encoded}.${p}`),
  )
  return `${encoded}.${p}.${Buffer.from(signature).toString('base64url')}`
}

// Signs a raw payload text, to carry JSON numbers such as 1e999 that parse to a non-finite value.
async function signPayloadText(key: PqSigningKeyMaterial, payloadText: string): Promise<string> {
  const loaded = await loadMlDsaSigningKey(key.encryptedPrivateKey, kekRaw.slice())
  if (!loaded.ok) throw new Error('test runtime must support ML-DSA-65')
  const h = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', kid: key.kid, typ: 'at+jwt' }))
  const signingInput = `${h.toString('base64url')}.${Buffer.from(payloadText).toString('base64url')}`
  const signature = await crypto.subtle.sign(
    { name: 'ML-DSA-65' },
    loaded.value,
    new TextEncoder().encode(signingInput),
  )
  return `${signingInput}.${Buffer.from(signature).toString('base64url')}`
}

// A client with no ML-DSA-65 setting and no resource: /token still signs ML-DSA-65.
async function issueUnconfigured(): Promise<string> {
  const res = await post(ACTIVE_A, '/token', {
    grant_type: 'client_credentials',
    scope: 'api.read',
    client_id: 'cli_other',
  })
  expect(res.status).toBe(200)
  const token = ((await res.json()) as { access_token: string }).access_token
  expect(JSON.parse(base64UrlDecodeToString(token.split('.')[0] ?? ''))).toMatchObject({
    alg: 'ML-DSA-65',
  })
  return token
}

describe('ML-DSA-65 access token introspection and revocation', () => {
  it('introspects active, owner revokes, then inactive; repeating the revoke changes nothing', async () => {
    db = await seed()
    const token = await issue()
    const claims = claimsOf(token)

    await expect(introspect(ACTIVE_A, token)).resolves.toEqual({
      active: true,
      token_type: 'Bearer',
      iss: 'https://acme.xid.dev',
      sub: 'cli_pq',
      aud: PQ_AUDIENCE,
      exp: claims.exp,
      iat: claims.iat,
      jti: claims.jti,
      scope: 'api.read',
      client_id: 'cli_pq',
    })
    expect((await revoke(ACTIVE_A, token)).status).toBe(200)
    await expect(introspect(ACTIVE_A, token)).resolves.toEqual({ active: false })
    expect((await revoke(ACTIVE_A, token)).status).toBe(200)
    expect(revocations()).toEqual([
      {
        tenant_id: 't_1',
        jti: claims.jti,
        client_id: 'cli_pq',
        subject: 'cli_pq',
        expires_at: (claims.exp ?? 0) * 1000,
      },
    ])
  })

  it('keeps the refresh_token hint order and reports a PQ token inactive under it', async () => {
    db = await seed()
    const token = await issue()

    await expect(introspect(ACTIVE_A, token, undefined, 'refresh_token')).resolves.toEqual({
      active: false,
    })
  })

  it('ignores a revoke from a client that does not own the token', async () => {
    db = await seed()
    const token = await issue()

    expect((await revoke(ACTIVE_A, token, 'cli_other')).status).toBe(200)
    expect(revocations()).toEqual([])
    await expect(introspect(ACTIVE_A, token)).resolves.toMatchObject({ active: true })
  })

  it('treats a token of another Tenant on the shared instance key as unknown', async () => {
    db = await seed()
    const token = await issue()
    const foreign = tenant([[PQ_A, 'active']], { tenantId: 't_2' })

    await expect(introspect(foreign, token)).resolves.toEqual({ active: false })
    expect((await revoke(foreign, token, 'cli_pq_t2')).status).toBe(200)
    expect(revocations()).toEqual([])
    await expect(introspect(ACTIVE_A, token)).resolves.toMatchObject({ active: true })
  })

  it('ignores signing settings for issuance and status checks', async () => {
    db = await seed()
    const token = await issue()
    const unset = tenant([[PQ_A, 'active']], { optIn: false })
    db.database.prepare(`UPDATE applications SET access_token_signing_alg = 'ES256'`).run()
    db.database.prepare(`UPDATE resource_servers SET signing_alg = 'ES256'`).run()

    await issue(unset)
    await expect(introspect(unset, token)).resolves.toMatchObject({ active: true })
    expect((await revoke(unset, token)).status).toBe(200)
    await expect(introspect(unset, token)).resolves.toEqual({ active: false })
  })

  it('introspects and revokes a user token whose sub is not the client', async () => {
    db = await seed()
    const claims = { ...claimsOf(await issue()), sub: 'u_1', jti: 'jti_user' }
    const token = await sign(PQ_A, claims)

    await expect(introspect(ACTIVE_A, token)).resolves.toMatchObject({
      active: true,
      sub: 'u_1',
      client_id: 'cli_pq',
    })
    expect((await revoke(ACTIVE_A, token)).status).toBe(200)
    expect(revocations()).toMatchObject([{ jti: 'jti_user', client_id: 'cli_pq', subject: 'u_1' }])
    await expect(introspect(ACTIVE_A, token)).resolves.toEqual({ active: false })
  })

  it('verifies through rotation while retiring and stops once the key is retired', async () => {
    db = await seed()
    const old = await issue()
    const rotated = tenant([
      [PQ_A, 'retiring'],
      [PQ_B, 'active'],
    ])
    const fresh = await issue(rotated)
    const retired = tenant([[PQ_B, 'active']])

    await expect(introspect(rotated, old)).resolves.toMatchObject({ active: true })
    await expect(introspect(retired, old)).resolves.toEqual({ active: false })
    expect((await revoke(retired, old)).status).toBe(200)
    expect(revocations()).toEqual([])
    await expect(introspect(retired, fresh)).resolves.toMatchObject({ active: true })
  })

  it('never accepts a next key', async () => {
    db = await seed()
    const token = await issue(tenant([[PQ_B, 'active']]))
    const unpromoted = tenant([
      [PQ_A, 'active'],
      [PQ_B, 'next'],
    ])

    await expect(introspect(unpromoted, token)).resolves.toEqual({ active: false })
    expect((await revoke(unpromoted, token)).status).toBe(200)
    expect(revocations()).toEqual([])
  })

  it('accepts a correct re-signature and rejects each wrong key, header or claim', async () => {
    db = await seed()
    const claims = claimsOf(await issue())
    const both = tenant([
      [PQ_A, 'active'],
      [PQ_B, 'retiring'],
    ])
    const { tenant_id: _tenant, ...noTenant } = claims
    const { nbf: _nbf, ...noNbf } = claims
    const rejected: [string, string][] = [
      ['kid of one key, signed by another', await sign(PQ_B, claims, { kid: 'pq_a' })],
      ['typ JWT', await sign(PQ_A, claims, { typ: 'JWT' })],
      ['extra header member', await sign(PQ_A, claims, { extra: { jku: 'https://x.example' } })],
      ['classical kid', await sign(PQ_A, claims, { kid: classical.signingKeys.activeKid })],
      ['ES256 header on a PQ kid', await sign(PQ_A, claims, { extra: { alg: 'ES256' } })],
      ['wrong issuer', await sign(PQ_A, { ...claims, iss: 'https://evil.example' })],
      ['missing tenant_id', await sign(PQ_A, noTenant)],
      ['foreign tenant_id', await sign(PQ_A, { ...claims, tenant_id: 't_2' })],
      ['empty sub', await sign(PQ_A, { ...claims, sub: '' })],
      ['missing nbf', await sign(PQ_A, noNbf)],
      ['future iat', await sign(PQ_A, { ...claims, iat: (claims.iat ?? 0) + 3600 })],
      ['expired', await sign(PQ_A, { ...claims, exp: Math.floor(NOW / 1000) - 120 })],
      ['missing jti', await sign(PQ_A, { ...claims, jti: '' })],
      ...(await Promise.all(
        (['exp', 'iat', 'nbf'] as const).map(async (name): Promise<[string, string]> => [
          `non-finite ${name}`,
          await signPayloadText(
            PQ_A,
            JSON.stringify({ ...claims, [name]: 0 }).replace(
              `"${name}":0`,
              `"${name}":${name === 'exp' ? '' : '-'}1e999`,
            ),
          ),
        ]),
      )),
    ]

    await expect(introspect(both, await sign(PQ_A, claims))).resolves.toMatchObject({
      active: true,
    })
    for (const [label, token] of rejected) {
      expect([label, await introspect(both, token)]).toEqual([label, { active: false }])
      expect([label, (await revoke(both, token)).status]).toEqual([label, 200])
    }
    expect(revocations()).toEqual([])
  })

  it('reports DPoP and echoes cnf for a PQ token bound to a key', async () => {
    db = await seed()
    const claims = claimsOf(await issue())
    const token = await sign(PQ_A, { ...claims, cnf: { jkt: 'synthetic-jkt' } })

    await expect(introspect(ACTIVE_A, token)).resolves.toMatchObject({
      active: true,
      token_type: 'DPoP',
      cnf: { jkt: 'synthetic-jkt' },
    })
  })

  it('fails revocation closed when the ML-DSA-65 verifier is unavailable', async () => {
    db = await seed()
    const token = await issue()
    const importKey = crypto.subtle.importKey.bind(crypto.subtle)
    vi.spyOn(crypto.subtle, 'importKey').mockImplementation(((
      ...args: Parameters<typeof importKey>
    ) =>
      (args[2] as { name?: string }).name === 'ML-DSA-65'
        ? Promise.reject(new DOMException('unsupported', 'NotSupportedError'))
        : importKey(...args)) as typeof importKey)

    const res = await revoke(ACTIVE_A, token)
    expect(res.status).toBe(500)
    await expect(res.json()).resolves.toMatchObject({ code: 'server_error' })
    expect(revocations()).toEqual([])
    const status = await post(ACTIVE_A, '/introspect', { token, client_id: 'cli_rs' })
    expect(status.status).toBe(500)
    await expect(status.json()).resolves.toEqual({ code: 'server_error' })
  })

  it('fails revocation closed when the denylist store fails', async () => {
    db = await seed()
    const token = await issue()
    const d1 = db.asD1()
    const failing = {
      ...d1,
      prepare: (sql: string) => {
        if (/access_token_revocations/i.test(sql)) throw new Error('synthetic D1 outage')
        return d1.prepare(sql)
      },
    } as D1Database

    const res = await revoke(ACTIVE_A, token, 'cli_pq', env(failing))
    expect(res.status).toBe(500)
    const status = await post(ACTIVE_A, '/introspect', { token, client_id: 'cli_rs' }, env(failing))
    expect(status.status).toBe(500)
    await expect(status.json()).resolves.toEqual({ code: 'server_error' })
    await expect(introspect(ACTIVE_A, token)).resolves.toMatchObject({ active: true })
  })

  it('keeps the denylist row through the accepted clock tolerance after exp', async () => {
    db = await seed()
    const token = await issue()
    const exp = claimsOf(token).exp ?? 0
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime((exp + 30) * 1000)

    await expect(introspect(ACTIVE_A, token)).resolves.toMatchObject({ active: true })
    expect((await revoke(ACTIVE_A, token)).status).toBe(200)
    await cleanupExpiredAccessTokenRevocations(env(), Date.now())
    expect(revocations()).toHaveLength(1)
    await expect(introspect(ACTIVE_A, token)).resolves.toEqual({ active: false })
  })

  it('answers 200 with one row when a concurrent owner revocation lands first', async () => {
    db = await seed()
    const token = await issue()
    const { jti, exp } = claimsOf(token)
    // The concurrent winner's row lands after this request's verification, right before its write.
    const prepare = db.prepare.bind(db)
    let landed = false
    vi.spyOn(db, 'prepare').mockImplementation((sql: string) => {
      if (!landed && /insert into "?access_token_revocations/i.test(sql)) {
        landed = true
        db.insert('access_token_revocations', {
          id: 'rev_winner',
          tenant_id: 't_1',
          jti,
          client_id: 'cli_pq',
          subject: 'cli_pq',
          expires_at: (exp ?? 0) * 1000,
          revoked_at: NOW,
          created_at: NOW,
        })
      }
      return prepare(sql)
    })

    const res = await revoke(ACTIVE_A, token)

    expect(res.status).toBe(200)
    expect(db.rows('SELECT id FROM access_token_revocations')).toEqual([{ id: 'rev_winner' }])
    await expect(introspect(ACTIVE_A, token)).resolves.toEqual({ active: false })
  })
})

// Both lanes accept a token while floor(now / 1000) <= exp + 60, through the last millisecond of
// that second. The hourly cleanup must keep a revoked token's row for that whole window and may
// delete it only once no lane accepts the token; an unrevoked twin shows validity is unchanged.
describe.each([
  ['ML-DSA-65', () => issue()],
  ['unconfigured-client ML-DSA-65', () => issueUnconfigured()],
])('%s revocation retention at the tolerance boundary', (lane, issueToken) => {
  it('keeps the row before, at and within the last accepted second and drops it after', async () => {
    db = await seed()
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Math.floor(NOW / 1000) * 1000)
    const revoked = await issueToken()
    const twin = await issueToken()
    const exp = claimsOf(revoked).exp ?? 0
    expect(claimsOf(twin).exp).toBe(exp)
    expect(
      (await revoke(ACTIVE_A, revoked, lane === 'ML-DSA-65' ? 'cli_pq' : 'cli_other')).status,
    ).toBe(200)
    expect(revocations()).toMatchObject([{ expires_at: exp * 1000 }])

    const lastAccepted = (exp + 61) * 1000 - 1
    const kept = [
      exp * 1000,
      (exp + 60) * 1000 - 1,
      (exp + 60) * 1000,
      (exp + 60) * 1000 + 1,
      (exp + 60) * 1000 + 500,
      lastAccepted,
    ]
    for (const at of kept) {
      vi.setSystemTime(at)
      await cleanupExpiredAccessTokenRevocations(env(), at)
      expect([at, revocations().length]).toEqual([at, 1])
      expect([at, await introspect(ACTIVE_A, revoked)]).toEqual([at, { active: false }])
      expect([at, (await introspect(ACTIVE_A, twin))['active']]).toEqual([at, true])
    }

    for (const at of [lastAccepted + 1, lastAccepted + 2, (exp + 3600) * 1000]) {
      vi.setSystemTime(at)
      await cleanupExpiredAccessTokenRevocations(env(), at)
      expect([at, revocations().length]).toEqual([at, 0])
      expect([at, await introspect(ACTIVE_A, revoked)]).toEqual([at, { active: false }])
      expect([at, await introspect(ACTIVE_A, twin)]).toEqual([at, { active: false }])
    }
  })
})
