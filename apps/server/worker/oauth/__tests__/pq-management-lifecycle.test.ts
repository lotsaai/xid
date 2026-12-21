// The ML-DSA-65 lane driven only through its real controls on one migrated SQLite D1: the step-up
// management routes publish and activate keys, TenantContext is resolved from D1 for every
// request, and the daily cron retires keys. Pausing issuance fails closed for the PQ audience,
// including an explicit Organization override, without touching introspection, revocation or an
// unrelated classical audience. Rotation overlaps both kids until the cron retires the old one.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { base64UrlDecodeToString, generateTenantSigningKey, sha256Hex } from '@xid-kit/crypto'
import { resolveTenantContext } from '@xid-kit/db'
import type { TenantContext } from '@xid-kit/types'
import { TOKEN_POLICY_BOUNDS } from '@xid-kit/types'
import { rotateSigningKeysCheck } from '../../crons/daily'
import { JWKS_CACHE_TTL_SEC } from '../../lib/ttl'
import {
  asUnknown,
  buildApp,
  makeSession,
  stepUpCookieFor,
  TEST_PEPPER,
} from '../../me/__tests__/harness'
import { seedOrganization, seedUser, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { registerJwksRoutes } from '../../oidc/jwks'
import { registerTokenRoutes } from '../../oidc/token'
import { makeApp, makeEnv, makeFakeKv } from '../../oidc/__tests__/helpers'
import { registerPlatformPqSigningKeyRoutes } from '../../platform/pq-signing-keys'
import { registerIntrospect } from '../introspect'
import { registerRevoke } from '../revoke'

vi.mock('../../lib/management-access', () => ({
  requireVerifiedManagementMutation: async () => undefined,
}))

const NOW = Date.UTC(2026, 9, 9, 12)
const PQ_AUDIENCE = 'https://pq-api.example/v1'
const ES_AUDIENCE = 'https://es-api.example/v1'
const SECRET = 'synthetic-secret'
const KEK_RAW = new Uint8Array(32).fill(7)
const KEK_B64 = btoa(String.fromCharCode(...KEK_RAW))
const WARM_MS = JWKS_CACHE_TTL_SEC * 1000 + 1
const RETIRING_GRACE_MS =
  TOKEN_POLICY_BOUNDS.accessTokenTtlSec.max * 1000 + JWKS_CACHE_TTL_SEC * 1000

let db: SqliteD1
let env: Env

async function application(clientId: string, input: { pq?: boolean; firstParty?: boolean }) {
  db.insert('applications', {
    id: `app_${clientId}`,
    tenant_id: 'acme',
    client_id: clientId,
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

function resourceServer(id: string, audience: string, signingAlg: string) {
  db.insert('resource_servers', {
    id,
    tenant_id: 'acme',
    name: id,
    audience,
    scopes: JSON.stringify(['api.read']),
    access_token_format: 'jwt',
    signing_alg: signingAlg,
    created_at: NOW,
    updated_at: NOW,
  })
}

async function seed(): Promise<void> {
  db = new SqliteD1()
  db.insert('instances', {
    id: 'inst_1',
    name: 'XID',
    primary_domain: 'xid.dev',
    mode: 'multi_tenant',
    default_locale: 'en',
    data_residency: 'us',
    mfa_policy: 'optional',
    password_policy: '{}',
    session_policy: '{}',
    token_policy: JSON.stringify({ ml_dsa_client_credentials: true }),
    status: 'active',
    created_at: NOW,
    updated_at: NOW,
  })
  seedOrganization(db, { id: 'acme', tenantId: 'acme' })
  seedUser(db, { id: 'u_admin', tenantId: 'acme' })
  db.insert('manager_assignments', {
    id: 'mgr_u_admin',
    tenant_id: 'acme',
    user_id: 'u_admin',
    manager_role: 'instance_manager',
    scope_type: 'instance',
    scope_id: null,
    created_at: NOW,
    updated_at: NOW,
  })
  db.insert('mfa_factors', {
    id: 'mfa_u_admin',
    tenant_id: 'acme',
    user_id: 'u_admin',
    factor_type: 'totp',
    status: 'active',
    is_default: 1,
    activated_at: NOW,
    created_at: NOW,
    updated_at: NOW,
  })
  const { material } = await generateTenantSigningKey({
    kid: 'k_es',
    kekRaw: KEK_RAW.slice(),
    kekVersion: 1,
    alg: 'ES256',
    status: 'active',
  })
  const enc = material.encryptedPrivateKey
  db.insert('instance_signing_keys', {
    id: 'sk_k_es',
    instance_id: 'inst_1',
    kid: 'k_es',
    alg: 'ES256',
    public_key_jwk: JSON.stringify(material.publicKeyJwk),
    private_key_iv: enc.iv,
    private_key_ciphertext: enc.ciphertext,
    private_key_tag: enc.tag,
    kek_version: enc.kekVersion,
    status: 'active',
    activated_at: NOW,
    retire_after: null,
    created_at: NOW,
    updated_at: NOW,
  })
  resourceServer('rs_pq', PQ_AUDIENCE, 'ML-DSA-65')
  resourceServer('rs_es', ES_AUDIENCE, 'ES256')
  await application('cli_pq', { pq: true })
  await application('cli_rs', { firstParty: true })
  await application('cli_es', {})
  env = makeEnv({
    DB: db.asD1(),
    CACHE: makeFakeKv(),
    KEK: KEK_B64,
    PEPPER: TEST_PEPPER,
  })
}

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(NOW)
  await seed()
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  db.database.close()
})

async function tenant(): Promise<TenantContext> {
  const result = await resolveTenantContext(
    new Request('https://acme.xid.dev/token', { headers: { host: 'acme.xid.dev' } }),
    asUnknown({ DB: db.asD1() }),
  )
  if (!result.ok) throw new Error(`tenant not resolved: ${result.error.code}`)
  return result.value
}

async function manage(path: string): Promise<Response> {
  const session = makeSession({ userId: 'u_admin' })
  const app = buildApp({
    register: registerPlatformPqSigningKeyRoutes,
    session,
    tenant: await tenant(),
  })
  return app.request(
    `https://xid.dev/v1/platform/pq-signing-keys${path}`,
    { method: 'POST', headers: { cookie: await stepUpCookieFor(session) } },
    env,
  )
}

// Publish a PQ next key and wait out the JWKS cache window; returns its kid.
async function publishWarm(): Promise<string> {
  const published = await manage('')
  expect(published.status).toBe(201)
  const { data } = (await published.json()) as { data: { kid: string; status: string }[] }
  const kid = data.find((key) => key.status === 'next')?.kid ?? ''
  vi.setSystemTime(Date.now() + WARM_MS)
  return kid
}

async function activate(kid: string): Promise<void> {
  expect((await manage(`/${kid}/activate`)).status).toBe(200)
}

async function rotate(): Promise<string> {
  const kid = await publishWarm()
  await activate(kid)
  return kid
}

async function post(path: string, form: Record<string, string>): Promise<Response> {
  const app = makeApp(await tenant(), (a) => {
    registerTokenRoutes(a)
    registerIntrospect(a)
    registerRevoke(a)
    registerJwksRoutes(a)
  })
  return app.request(
    `https://acme.xid.dev${path}`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_secret: SECRET, ...form }).toString(),
    },
    env,
  )
}

function token(clientId: string, resource: string): Promise<Response> {
  return post('/token', {
    grant_type: 'client_credentials',
    scope: 'api.read',
    resource,
    client_id: clientId,
  })
}

async function issued(clientId: string, resource: string): Promise<{ token: string; kid: string }> {
  const res = await token(clientId, resource)
  expect(res.status).toBe(200)
  const value = ((await res.json()) as { access_token: string }).access_token
  const header = JSON.parse(base64UrlDecodeToString(value.split('.')[0] ?? '')) as {
    kid: string
  }
  return { token: value, kid: header.kid }
}

async function active(value: string): Promise<boolean> {
  const res = await post('/introspect', { token: value, client_id: 'cli_rs' })
  expect(res.status).toBe(200)
  return ((await res.json()) as { active: boolean }).active
}

async function jwksKids(): Promise<string[]> {
  const app = makeApp(await tenant(), registerJwksRoutes)
  const res = await app.request('https://acme.xid.dev/jwks', {}, env)
  return ((await res.json()) as { keys: { kid: string }[] }).keys.map((key) => key.kid)
}

function setOrgOverride(value: boolean): void {
  db.database
    .prepare(
      `INSERT INTO org_policies (id, tenant_id, org_id, token_policy, created_at, updated_at)
       VALUES ('pol_acme', 'acme', 'acme', ?, ?, ?)
       ON CONFLICT(org_id) DO UPDATE SET token_policy = excluded.token_policy`,
    )
    .run(JSON.stringify({ mlDsaClientCredentials: value }), NOW, NOW)
}

function setInstanceOptIn(value: boolean): void {
  db.database
    .prepare(`UPDATE instances SET token_policy = ? WHERE id = 'inst_1'`)
    .run(JSON.stringify({ ml_dsa_client_credentials: value }))
}

async function expectPaused(): Promise<void> {
  const refused = await token('cli_pq', PQ_AUDIENCE)
  expect(refused.status).toBe(400)
  expect(await refused.json()).toMatchObject({ error: 'invalid_target' })
}

describe('ML-DSA-65 lane through management, TenantContext and cron', () => {
  it('pauses issuance fail closed, including an Organization override, and keeps status checks', async () => {
    const kid = await rotate()
    const before = await issued('cli_pq', PQ_AUDIENCE)
    expect(before.kid).toBe(kid)
    setOrgOverride(true)
    setInstanceOptIn(false)

    // The explicit Organization value wins, so turning only the Instance off does not pause.
    expect((await issued('cli_pq', PQ_AUDIENCE)).kid).toBe(kid)

    setOrgOverride(false)
    await expectPaused()
    setInstanceOptIn(true)
    await expectPaused()
    expect(await active(before.token)).toBe(true)
    const classical = await issued('cli_es', ES_AUDIENCE)
    expect(classical.kid).toBe('k_es')
    expect(await active(classical.token)).toBe(true)

    setOrgOverride(true)
    db.database.prepare(`UPDATE applications SET access_token_signing_alg = NULL`).run()
    await expectPaused()
    expect((await issued('cli_pq', ES_AUDIENCE)).kid).toBe('k_es')

    const revoked = await post('/revoke', {
      token: before.token,
      token_type_hint: 'access_token',
      client_id: 'cli_pq',
    })
    expect(revoked.status).toBe(200)
    expect(await active(before.token)).toBe(false)
    expect(await active(classical.token)).toBe(true)
  })

  it('overlaps both kids after rotation and stops the old kid only once the cron retires it', async () => {
    const first = await rotate()
    const second = await publishWarm()
    const old = await issued('cli_pq', PQ_AUDIENCE)
    const classical = await issued('cli_es', ES_AUDIENCE)
    const rotatedAt = Date.now()
    await activate(second)
    const fresh = await issued('cli_pq', PQ_AUDIENCE)

    expect([old.kid, fresh.kid]).toEqual([first, second])
    expect((await jwksKids()).sort()).toEqual(['k_es', first, second].sort())
    expect(await active(old.token)).toBe(true)
    expect(await active(fresh.token)).toBe(true)
    expect(await active(classical.token)).toBe(true)

    vi.setSystemTime(rotatedAt + RETIRING_GRACE_MS - 1)
    await rotateSigningKeysCheck(env)
    expect(await jwksKids()).toContain(first)

    vi.setSystemTime(rotatedAt + RETIRING_GRACE_MS + 1)
    await rotateSigningKeysCheck(env)

    expect(await jwksKids()).not.toContain(first)
    expect(await jwksKids()).toContain(second)
    const after = await issued('cli_pq', PQ_AUDIENCE)
    expect(after.kid).toBe(second)
    expect(await active(after.token)).toBe(true)
    expect(await active(old.token)).toBe(false)
    const unrelated = await issued('cli_es', ES_AUDIENCE)
    expect(unrelated.kid).toBe('k_es')
    expect(await active(unrelated.token)).toBe(true)
  })
})
