// /introspect on a migrated SQLite D1 for the ML-DSA-65 access tokens the local /token route issues,
// for clients with and without signing settings (neither changes the algorithm): the verified cnf of an mTLS-bound (x5t#S256) or DPoP-bound (jkt) token is
// echoed, an unbound token has none, and a cnf this issuer never writes is not reported as unbound.
// Malformed, invalid, expired and revoked tokens stay active:false and still try the refresh lane;
// a key, native verifier or denylist outage is server_error and never reaches the refresh lane.

import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  base64UrlDecodeToString,
  generateMlDsaSigningKey,
  loadMlDsaSigningKey,
  sha256Hex,
  signMlDsaJwt,
} from '@xid-kit/crypto'
import type { JwtClaims } from '@xid-kit/crypto'
import type { PqSigningKeyMaterial, TenantContext } from '@xid-kit/types'
import { seedOrganization, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { registerTokenRoutes } from '../../oidc/token'
import { buildTestTenant, makeApp, makeEnv, makeFakeKv } from '../../oidc/__tests__/helpers'
import { registerIntrospect } from '../introspect'
import { registerRevoke } from '../revoke'

const PQ_AUDIENCE = 'https://pq-api.example/v1'
const SECRET = 'synthetic-secret'
const SUBJECT_DN = 'CN=client.example.com'
// Synthetic 32-byte digest fb ff bf x10 00 01; X5T is its RFC 8705 x5t#S256, encoded independently
// (Node Buffer and Python base64.urlsafe_b64encode, padding stripped), not by the code under test.
const DIGEST_HEX = `${'fbffbf'.repeat(10)}0001`
const FINGERPRINT = (DIGEST_HEX.toUpperCase().match(/../g) ?? []).join(':')
const X5T = `${'-_'.repeat(20)}AAE`
const TLS_HEADER = JSON.stringify({
  certVerified: 'SUCCESS',
  certSubjectDN: SUBJECT_DN,
  certIssuerDN: 'CN=Synthetic CA',
  certFingerprintSHA256: FINGERPRINT,
})
const NOW = Date.now()

const { ctx: classical, kekB64 } = await buildTestTenant()
const kekRaw = Uint8Array.from(atob(kekB64), (ch) => ch.charCodeAt(0))
const generated = await generateMlDsaSigningKey({
  kid: 'pq_a',
  kekRaw: kekRaw.slice(),
  kekVersion: 1,
})
if (!generated.ok) throw new Error('test runtime must support ML-DSA-65')
const PQ_A: PqSigningKeyMaterial = generated.value

const CTX: TenantContext = {
  ...classical,
  tenantId: 't_1',
  pqSigningKeys: [{ ...PQ_A, status: 'active' }],
  policy: {
    token: {
      accessTokenTtlSec: 3600,
      sessionTokenTtlSec: 60,
      refreshIdleTimeoutDays: 30,
      refreshAbsoluteTimeoutDays: 7,
      mlDsaClientCredentials: true,
    },
  },
}

// 'classical': a client and resource with no ML-DSA-65 setting; /token still signs ML-DSA-65.
type Lane = 'classical' | 'pq'
type Binding = 'unbound' | 'mtls' | 'dpop'

async function application(
  db: SqliteD1,
  input: { clientId: string; firstParty?: boolean; pq?: boolean; mtls?: boolean },
): Promise<void> {
  db.insert('applications', {
    id: `app_${input.clientId}`,
    tenant_id: 't_1',
    client_id: input.clientId,
    client_secret_hash: input.mtls ? null : await sha256Hex(SECRET),
    client_type: 'confidential',
    token_endpoint_auth_method: input.mtls ? 'tls_client_auth' : 'client_secret_post',
    redirect_uris: '[]',
    post_logout_redirect_uris: '[]',
    allowed_grant_types: JSON.stringify(['client_credentials']),
    allowed_response_types: JSON.stringify(['code']),
    allowed_scopes: JSON.stringify(['api.read']),
    access_token_ttl_sec: 600,
    access_token_signing_alg: input.pq ? 'ML-DSA-65' : null,
    first_party: input.firstParty ? 1 : 0,
    custom_claims_config: JSON.stringify(input.mtls ? { tlsClientAuthSubjectDn: SUBJECT_DN } : {}),
    status: 'active',
    created_at: NOW,
    updated_at: NOW,
  })
}

async function seed(): Promise<SqliteD1> {
  const db = new SqliteD1()
  seedOrganization(db, { id: 't_1', tenantId: 't_1' })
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
  for (const pq of [false, true]) {
    await application(db, { clientId: pq ? 'cli_pq' : 'cli_es', pq })
    await application(db, { clientId: pq ? 'cli_pq_mtls' : 'cli_es_mtls', pq, mtls: true })
  }
  await application(db, { clientId: 'cli_rs', firstParty: true })
  await application(db, { clientId: 'cli_other' })
  return db
}

let db: SqliteD1

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
  db.database.close()
})

// Records every statement so a test can tell whether the refresh lane was reached.
function env(fail: RegExp | null = null): { env: Env; sql: string[] } {
  const d1 = db.asD1()
  const sql: string[] = []
  const recording = {
    ...d1,
    prepare: (statement: string) => {
      sql.push(statement)
      if (fail?.test(statement)) throw new Error('synthetic D1 outage')
      return d1.prepare(statement)
    },
  } as D1Database
  return { env: makeEnv({ DB: recording, CACHE: makeFakeKv(), KEK: kekB64 }), sql }
}

function post(
  path: string,
  form: Record<string, string>,
  options: { env?: Env; headers?: Record<string, string> } = {},
) {
  const app = makeApp(CTX, (a) => {
    registerTokenRoutes(a)
    registerIntrospect(a)
    registerRevoke(a)
  })
  return app.request(
    `https://acme.xid.dev${path}`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...options.headers },
      body: new URLSearchParams(form).toString(),
    },
    options.env ?? env().env,
  )
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url')
}

async function dpopProof(): Promise<{ proof: string; jkt: string }> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
  const { crv, x, y } = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey
  const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: { kty: 'EC', crv, x, y } }
  const payload = {
    jti: crypto.randomUUID(),
    htm: 'POST',
    htu: 'https://acme.xid.dev/token',
    iat: Math.floor(Date.now() / 1000),
  }
  const encode = (value: unknown) => b64url(new TextEncoder().encode(JSON.stringify(value)))
  const signingInput = `${encode(header)}.${encode(payload)}`
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    pair.privateKey,
    new TextEncoder().encode(signingInput),
  )
  const thumbprintInput = `{"crv":"${crv}","kty":"EC","x":"${x}","y":"${y}"}`
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(thumbprintInput))
  return {
    proof: `${signingInput}.${b64url(new Uint8Array(signature))}`,
    jkt: b64url(new Uint8Array(digest)),
  }
}

async function issue(lane: Lane, binding: Binding): Promise<{ token: string; jkt?: string }> {
  const pq = lane === 'pq'
  const mtls = binding === 'mtls'
  const clientId = `${pq ? 'cli_pq' : 'cli_es'}${mtls ? '_mtls' : ''}`
  const dpop = binding === 'dpop' ? await dpopProof() : undefined
  const res = await post(
    '/token',
    {
      grant_type: 'client_credentials',
      scope: 'api.read',
      client_id: clientId,
      ...(mtls ? {} : { client_secret: SECRET }),
      ...(pq ? { resource: PQ_AUDIENCE } : {}),
    },
    {
      headers: {
        ...(mtls ? { 'x-mock-tls-client-auth': TLS_HEADER } : {}),
        ...(dpop ? { dpop: dpop.proof } : {}),
      },
    },
  )
  expect(res.status).toBe(200)
  const token = ((await res.json()) as { access_token: string }).access_token
  expect(JSON.parse(base64UrlDecodeToString(token.split('.')[0] ?? ''))).toEqual({
    alg: 'ML-DSA-65',
    kid: PQ_A.kid,
    typ: 'at+jwt',
  })
  return dpop ? { token, jkt: dpop.jkt } : { token }
}

function introspect(token: string, e?: Env, clientId = 'cli_rs') {
  return post('/introspect', { token, client_id: clientId, client_secret: SECRET }, { env: e })
}

async function inspect(token: string, e?: Env): Promise<Record<string, unknown>> {
  const res = await introspect(token, e)
  expect(res.status).toBe(200)
  return (await res.json()) as Record<string, unknown>
}

function claimsOf(token: string): JwtClaims {
  return JSON.parse(base64UrlDecodeToString(token.split('.')[1] ?? '')) as JwtClaims
}

async function resignPq(payload: Record<string, unknown>): Promise<string> {
  const loaded = await loadMlDsaSigningKey(PQ_A.encryptedPrivateKey, kekRaw.slice())
  if (!loaded.ok) throw new Error('test runtime must support ML-DSA-65')
  return signMlDsaJwt({ kid: PQ_A.kid, typ: 'at+jwt', payload: payload as JwtClaims }, loaded.value)
}

function rejectImport(name: string) {
  const importKey = crypto.subtle.importKey.bind(crypto.subtle)
  vi.spyOn(crypto.subtle, 'importKey').mockImplementation(((
    ...args: Parameters<typeof importKey>
  ) =>
    (args[2] as { name?: string }).name === name
      ? Promise.reject(new DOMException('unsupported', 'NotSupportedError'))
      : importKey(...args)) as typeof importKey)
}

const reachedRefresh = (sql: string[]) => sql.some((s) => /refresh_tokens/i.test(s))

describe.each(['classical', 'pq'] as const)(
  '%s-client access token introspection binding',
  (lane) => {
    it('echoes the verified x5t#S256 of an mTLS-bound token as Bearer', async () => {
      db = await seed()
      const { token } = await issue(lane, 'mtls')
      expect(claimsOf(token).cnf).toEqual({ 'x5t#S256': X5T })

      const body = await inspect(token)
      expect(body).toMatchObject({ active: true, token_type: 'Bearer' })
      expect(body.cnf).toEqual({ 'x5t#S256': X5T })
    })

    it('issues no token, bound or unbound, for a malformed verified fingerprint', async () => {
      db = await seed()
      for (const fingerprint of [
        'AB:CD:EF:12',
        DIGEST_HEX.slice(2),
        `${DIGEST_HEX}00`,
        'zz'.repeat(32),
      ]) {
        const res = await post(
          '/token',
          {
            grant_type: 'client_credentials',
            scope: 'api.read',
            client_id: lane === 'pq' ? 'cli_pq_mtls' : 'cli_es_mtls',
            ...(lane === 'pq' ? { resource: PQ_AUDIENCE } : {}),
          },
          {
            headers: {
              'x-mock-tls-client-auth': JSON.stringify({
                ...(JSON.parse(TLS_HEADER) as object),
                certFingerprintSHA256: fingerprint,
              }),
            },
          },
        )
        expect([fingerprint, res.status]).toEqual([fingerprint, 500])
        expect(await res.json()).not.toHaveProperty('access_token')
      }
    })

    it('keeps DPoP: token_type DPoP and cnf.jkt only', async () => {
      db = await seed()
      const { token, jkt } = await issue(lane, 'dpop')

      const body = await inspect(token)
      expect(body).toMatchObject({ active: true, token_type: 'DPoP' })
      expect(body.cnf).toEqual({ jkt })
    })

    it('reports an unbound token as Bearer without cnf', async () => {
      db = await seed()
      const { token } = await issue(lane, 'unbound')

      const body = await inspect(token)
      expect(body).toMatchObject({ active: true, token_type: 'Bearer' })
      expect(body).not.toHaveProperty('cnf')
    })

    it('reads a revoked bound token inactive', async () => {
      db = await seed()
      const { token } = await issue(lane, 'mtls')
      const owner = lane === 'pq' ? 'cli_pq_mtls' : 'cli_es_mtls'
      const revoked = await post(
        '/revoke',
        { token, token_type_hint: 'access_token', client_id: owner },
        { headers: { 'x-mock-tls-client-auth': TLS_HEADER } },
      )
      expect(revoked.status).toBe(200)
      await expect(inspect(token)).resolves.toEqual({ active: false })
    })

    it('reads an expired bound token inactive and still tries the refresh lane', async () => {
      db = await seed()
      const { token } = await issue(lane, 'mtls')
      vi.useFakeTimers({ toFake: ['Date'] })
      vi.setSystemTime(((claimsOf(token).exp ?? 0) + 61) * 1000)
      const recorded = env()

      await expect(inspect(token, recorded.env)).resolves.toEqual({ active: false })
      expect(reachedRefresh(recorded.sql)).toBe(true)
    })

    it('fails with server_error on a denylist outage and never reaches the refresh lane', async () => {
      db = await seed()
      const { token } = await issue(lane, 'mtls')
      const failing = env(/access_token_revocations/i)

      const res = await introspect(token, failing.env)
      expect(res.status).toBe(500)
      expect(await res.json()).toEqual({ code: 'server_error' })
      expect(reachedRefresh(failing.sql)).toBe(false)
    })

    it('fails with server_error when the native verifier is unavailable', async () => {
      db = await seed()
      const { token } = await issue(lane, 'dpop')
      rejectImport('ML-DSA-65')
      const recorded = env()

      const res = await introspect(token, recorded.env)
      expect(res.status).toBe(500)
      expect(await res.json()).toEqual({ code: 'server_error' })
      expect(reachedRefresh(recorded.sql)).toBe(false)
    })

    it('authenticates the caller before any verifier outage can surface', async () => {
      db = await seed()
      const { token } = await issue(lane, 'mtls')
      rejectImport('ML-DSA-65')

      const res = await introspect(token, undefined, 'cli_other')
      expect(res.status).toBe(401)
      await expect(res.json()).resolves.toMatchObject({ error: 'invalid_client' })
    })
  },
)

describe('access token introspection outside the bound lanes', () => {
  it('reads malformed and wrongly signed tokens inactive through the refresh lane', async () => {
    db = await seed()
    const { token } = await issue('pq', 'mtls')
    const [h, p] = token.split('.') as [string, string]
    const forged = `${h}.${p}.${b64url(new Uint8Array(3309))}`

    for (const candidate of ['not-a-jwt', 'a.b.c', forged]) {
      const recorded = env()
      expect([candidate, await inspect(candidate, recorded.env)]).toEqual([
        candidate,
        { active: false },
      ])
      expect(reachedRefresh(recorded.sql)).toBe(true)
    }
  })

  it('never reports a signed cnf this issuer does not write as unbound', async () => {
    db = await seed()
    const claims = claimsOf((await issue('pq', 'unbound')).token)
    const shapes: unknown[] = [
      null,
      'x5t',
      [],
      {},
      { x5t: X5T },
      { 'x5t#S256': '' },
      { 'x5t#S256': 42 },
      { 'x5t#S256': DIGEST_HEX },
      { 'x5t#S256': `${X5T}=` },
      { 'x5t#S256': X5T.slice(0, 42) },
      { 'x5t#S256': `${X5T.slice(0, 42)}B` },
      { 'x5t#S256': X5T.replaceAll('-', '+').replaceAll('_', '/') },
      { jwk: { kty: 'EC' } },
      { 'x5t#S256': X5T, extra: 'x' },
      { jkt: 'synthetic-jkt', 'x5t#S256': X5T },
    ]

    for (const cnf of shapes) {
      const token = await resignPq({ ...claims, cnf })
      expect([cnf, await inspect(token)]).toEqual([cnf, { active: false }])
    }
    await expect(inspect(await resignPq({ ...claims }))).resolves.toMatchObject({
      active: true,
      token_type: 'Bearer',
    })
  })
})
