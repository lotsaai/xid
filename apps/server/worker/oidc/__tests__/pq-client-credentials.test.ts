// Optional ML-DSA-65 client_credentials: issued only with three-way opt-in (tenant / client /
// resource server). A resource server that requires PQ fails closed when the conditions are unmet
// and never silently downgrades to ES256; JWKS publishes RFC 9964 AKP keys.

import { createHash } from 'node:crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  base64UrlDecode,
  base64UrlDecodeToString,
  generateMlDsaSigningKey,
  sha256Hex,
  toBufferSource,
} from '@xid-kit/crypto'
import type { PqSigningKeyMaterial, SigningKeyStatus, TenantContext } from '@xid-kit/types'
import { jwksCacheKey, registerJwksRoutes } from '../jwks'
import { decidePqAccessToken } from '../pq-access-token'
import { registerTokenRoutes } from '../token'
import { buildTestTenant, makeApp, makeEnv, makeFakeD1, makeFakeKv, type TableSet } from './helpers'

const CLIENT_ID = 'cli_pq'
const CLIENT_SECRET = 'pq_secret'
const PQ_AUDIENCE = 'https://pq-api.example/v1'
const ES_AUDIENCE = 'https://api.example/v1'
const OTHER_TENANT_AUDIENCE = 'https://other-tenant-pq.example/v1'

// Independent oracle for the cache key: Node hashes the string as UTF-8, as Web Crypto does.
const sha256 = (input: string) => createHash('sha256').update(input).digest('hex')

type Setup = { tenantOptIn: boolean; clientAlg: string | null; pqStatus: SigningKeyStatus | null }

async function appRow(clientAlg: string | null): Promise<Record<string, unknown>> {
  const now = Date.now()
  return {
    id: 'app_pq',
    tenant_id: 't_1',
    client_id: CLIENT_ID,
    client_secret_hash: await sha256Hex(CLIENT_SECRET),
    client_type: 'confidential',
    token_endpoint_auth_method: 'client_secret_post',
    jwks: null,
    redirect_uris: JSON.stringify([]),
    post_logout_redirect_uris: JSON.stringify([]),
    allowed_grant_types: JSON.stringify(['client_credentials']),
    allowed_response_types: JSON.stringify(['code']),
    allowed_scopes: JSON.stringify(['api.read']),
    require_pkce: 0,
    dpop_bound_access_tokens: 0,
    access_token_format: 'jwt',
    access_token_ttl_sec: 600,
    id_token_signed_alg: 'ES256',
    access_token_signing_alg: clientAlg,
    first_party: 0,
    require_org_context: 0,
    custom_claims_config: JSON.stringify({}),
    registration_access_token_hash: null,
    project_id: null,
    status: 'active',
    created_at: now,
    updated_at: now,
  }
}

function resourceServerRow(id: string, audience: string, signingAlg: string, tenantId = 't_1') {
  const now = Date.now()
  return {
    id,
    tenant_id: tenantId,
    name: id,
    audience,
    scopes: JSON.stringify(['api.read']),
    access_token_format: 'jwt',
    signing_alg: signingAlg,
    created_at: now,
    updated_at: now,
  }
}

async function pqKey(kekB64: string, status: SigningKeyStatus): Promise<PqSigningKeyMaterial> {
  const kekRaw = Uint8Array.from(atob(kekB64), (ch) => ch.charCodeAt(0))
  const generated = await generateMlDsaSigningKey({ kid: `pq_${status}`, kekRaw, kekVersion: 1 })
  if (!generated.ok) throw new Error('test runtime must support ML-DSA-65')
  return { ...generated.value, status }
}

async function setup(input: Setup) {
  const { ctx: base, kekB64 } = await buildTestTenant()
  const pq = input.pqStatus ? [await pqKey(kekB64, input.pqStatus)] : []
  const ctx: TenantContext = {
    ...base,
    ...(pq.length > 0 ? { pqSigningKeys: pq } : {}),
    policy: input.tenantOptIn
      ? {
          token: {
            accessTokenTtlSec: 3600,
            sessionTokenTtlSec: 60,
            refreshIdleTimeoutDays: 30,
            refreshAbsoluteTimeoutDays: 7,
            mlDsaClientCredentials: true,
          },
        }
      : {},
  }
  const tables: TableSet = {
    applications: [await appRow(input.clientAlg)],
    resource_servers: [
      resourceServerRow('rs_pq', PQ_AUDIENCE, 'ML-DSA-65'),
      resourceServerRow('rs_es', ES_AUDIENCE, 'ES256'),
      resourceServerRow('rs_other_tenant', OTHER_TENANT_AUDIENCE, 'ML-DSA-65', 't_2'),
    ],
  }
  const env = makeEnv({ DB: makeFakeD1(tables), CACHE: makeFakeKv(), KEK: kekB64 })
  return { ctx, env, pq }
}

async function requestToken(ctx: TenantContext, env: Env, resource: string): Promise<Response> {
  return makeApp(ctx, registerTokenRoutes).request(
    'https://acme.xid.dev/token',
    {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        scope: 'api.read',
        resource,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
      }).toString(),
    },
    env,
  )
}

async function errorOf(res: Response): Promise<string | undefined> {
  return ((await res.json()) as { error?: string }).error
}

const FULL_OPT_IN: Setup = { tenantOptIn: true, clientAlg: 'ML-DSA-65', pqStatus: 'active' }

afterEach(() => {
  vi.restoreAllMocks()
})

describe('decidePqAccessToken', () => {
  it.each([
    [
      { tenantOptIn: true, clientSigningAlg: 'ML-DSA-65', resourceSigningAlg: 'ES256' },
      'classical',
    ],
    [{ tenantOptIn: true, clientSigningAlg: 'ML-DSA-65', resourceSigningAlg: null }, 'classical'],
    [
      { tenantOptIn: false, clientSigningAlg: 'ML-DSA-65', resourceSigningAlg: 'ML-DSA-65' },
      'denied',
    ],
    [{ tenantOptIn: true, clientSigningAlg: null, resourceSigningAlg: 'ML-DSA-65' }, 'denied'],
    [{ tenantOptIn: true, clientSigningAlg: 'ES256', resourceSigningAlg: 'ML-DSA-65' }, 'denied'],
    [
      { tenantOptIn: true, clientSigningAlg: 'ML-DSA-65', resourceSigningAlg: 'ML-DSA-65' },
      'ml_dsa',
    ],
  ] as const)('maps %o to %s', (input, expected) => {
    expect(decidePqAccessToken(input)).toBe(expected)
  })
})

describe('/token client_credentials ML-DSA-65', () => {
  it('issues an at+jwt ML-DSA-65 token that verifies against the published AKP JWK', async () => {
    const { ctx, env, pq } = await setup(FULL_OPT_IN)

    const res = await requestToken(ctx, env, PQ_AUDIENCE)
    const body = (await res.json()) as { access_token: string; token_type: string }
    const [h, p, s] = body.access_token.split('.') as [string, string, string]
    const header = JSON.parse(base64UrlDecodeToString(h)) as Record<string, unknown>
    const claims = JSON.parse(base64UrlDecodeToString(p)) as Record<string, unknown>
    const jwks = (await (
      await makeApp(ctx, registerJwksRoutes).request('https://acme.xid.dev/jwks', {}, env)
    ).json()) as { keys: Record<string, unknown>[] }
    const published = jwks.keys.find((k) => k['kid'] === pq[0]?.kid)
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      published as JsonWebKey,
      { name: 'ML-DSA-65' },
      false,
      ['verify'],
    )
    const valid = await crypto.subtle.verify(
      { name: 'ML-DSA-65' },
      publicKey,
      toBufferSource(base64UrlDecode(s)),
      new TextEncoder().encode(`${h}.${p}`),
    )

    expect(res.status).toBe(200)
    expect(body.token_type).toBe('Bearer')
    expect(header).toEqual({ alg: 'ML-DSA-65', kid: pq[0]?.kid, typ: 'at+jwt' })
    expect(claims).toMatchObject({
      iss: 'https://acme.xid.dev',
      sub: CLIENT_ID,
      aud: PQ_AUDIENCE,
      client_id: CLIENT_ID,
      tenant_id: 't_1',
      scope: 'api.read',
    })
    expect(Object.keys(claims).filter((k) => k.startsWith('org'))).toEqual([])
    expect(valid).toBe(true)
  })

  it('keeps ES256 for a resource server that does not require ML-DSA-65', async () => {
    const { ctx, env } = await setup(FULL_OPT_IN)

    const res = await requestToken(ctx, env, ES_AUDIENCE)
    const token = ((await res.json()) as { access_token: string }).access_token
    const header = JSON.parse(base64UrlDecodeToString(token.split('.')[0] ?? ''))

    expect(res.status).toBe(200)
    expect(header).toMatchObject({ alg: 'ES256', kid: 'kid-test', typ: 'at+jwt' })
  })

  it.each([
    ['client not opted in', { ...FULL_OPT_IN, clientAlg: null }],
    ['client pinned to ES256', { ...FULL_OPT_IN, clientAlg: 'ES256' }],
    ['tenant not opted in', { ...FULL_OPT_IN, tenantOptIn: false }],
  ])('rejects with invalid_target when %s instead of downgrading', async (_name, input) => {
    const { ctx, env } = await setup(input)

    const res = await requestToken(ctx, env, PQ_AUDIENCE)

    expect(res.status).toBe(400)
    expect(await errorOf(res)).toBe('invalid_target')
  })

  it('rejects a PQ resource server registered under another tenant', async () => {
    const { ctx, env } = await setup(FULL_OPT_IN)

    const res = await requestToken(ctx, env, OTHER_TENANT_AUDIENCE)

    expect(res.status).toBe(400)
    expect(await errorOf(res)).toBe('invalid_target')
  })

  it('fails closed with temporarily_unavailable when only a not-yet-activated key exists', async () => {
    const { ctx, env } = await setup({ ...FULL_OPT_IN, pqStatus: 'next' })

    const res = await requestToken(ctx, env, PQ_AUDIENCE)

    expect(res.status).toBe(503)
    expect(await errorOf(res)).toBe('temporarily_unavailable')
  })

  it('fails closed with temporarily_unavailable when the runtime lacks ML-DSA-65', async () => {
    const { ctx, env } = await setup(FULL_OPT_IN)
    const original = crypto.subtle.importKey.bind(crypto.subtle)
    vi.spyOn(crypto.subtle, 'importKey').mockImplementation(((
      ...args: Parameters<typeof original>
    ) => {
      if ((args[2] as { name?: string }).name === 'ML-DSA-65') {
        throw new DOMException('Unrecognized algorithm', 'NotSupportedError')
      }
      return original(...args)
    }) as typeof original)

    const res = await requestToken(ctx, env, PQ_AUDIENCE)

    expect(res.status).toBe(503)
    expect(await errorOf(res)).toBe('temporarily_unavailable')
  })
})

describe('/jwks ML-DSA-65 publication', () => {
  it('publishes a next key as an AKP JWK and never the classical keys', async () => {
    const { ctx, env, pq } = await setup({ ...FULL_OPT_IN, pqStatus: 'next' })

    const res = await makeApp(ctx, registerJwksRoutes).request('https://acme.xid.dev/jwks', {}, env)
    const jwks = (await res.json()) as { keys: Record<string, unknown>[] }

    expect(ctx.signingKeys.keys.map((k) => k.kid)).toEqual(['kid-test'])
    expect(jwks.keys.map((k) => k['kid'])).toEqual([pq[0]?.kid])
    expect(jwks.keys[0]).toEqual({
      kty: 'AKP',
      alg: 'ML-DSA-65',
      pub: pq[0]?.publicKeyJwk['pub' as keyof JsonWebKey],
      kid: pq[0]?.kid,
      use: 'sig',
    })
  })

  it('never serves a JWKS cached before the PQ key was published', async () => {
    const { ctx, env, pq } = await setup({ ...FULL_OPT_IN, pqStatus: 'next' })
    const stale = { keys: [{ kid: 'kid-test', kty: 'EC' }] }
    await env.CACHE.put(
      await jwksCacheKey(ctx.issuer, ctx.signingKeys.activeKid),
      JSON.stringify(stale),
    )

    const res = await makeApp(ctx, registerJwksRoutes).request('https://acme.xid.dev/jwks', {}, env)
    const jwks = (await res.json()) as { keys: Record<string, unknown>[] }
    const pqKid = pq[0]?.kid ?? ''

    expect(jwks.keys.map((k) => k['kid'])).toEqual([pqKid])
    expect(
      await env.CACHE.get(
        await jwksCacheKey(ctx.issuer, ctx.signingKeys.activeKid, [pqKid]),
        'json',
      ),
    ).toEqual(jwks)
  })

  it('stores an empty JWKS under the versioned key for an empty PQ kid set', async () => {
    const { ctx, env } = await setup({ ...FULL_OPT_IN, pqStatus: null })

    const res = await makeApp(ctx, registerJwksRoutes).request('https://acme.xid.dev/jwks', {}, env)
    const key = await jwksCacheKey(ctx.issuer, ctx.signingKeys.activeKid, [])

    expect(res.status).toBe(200)
    expect(await res.clone().json()).toEqual({ keys: [] })
    expect(key).toBe(`jwks:v2:${sha256('["https://acme.xid.dev","kid-test",[]]')}`)
    expect(await env.CACHE.get(key, 'json')).toEqual(await res.json())
  })

  it('derives the key from a SHA-256 of the JSON tuple with the PQ kids sorted', async () => {
    expect(await jwksCacheKey('https://i', 'k1', ['pq_b', 'pq_a'])).toBe(
      `jwks:v2:${sha256('["https://i","k1",["pq_a","pq_b"]]')}`,
    )
    expect(await jwksCacheKey('https://i', 'k1', ['pq_a'])).not.toBe(
      await jwksCacheKey('https://i', 'k1', ['pq_a', 'pq_b']),
    )
  })

  it('keeps tuples apart when separators or multibyte text appear inside a component', async () => {
    const keys = await Promise.all([
      jwksCacheKey('https://i:k1', 'pq', []),
      jwksCacheKey('https://i', 'k1:pq', []),
      jwksCacheKey('https://i', 'k1', ['pq_a,pq_b']),
      jwksCacheKey('https://i', 'k1', ['pq_a', 'pq_b']),
      jwksCacheKey('https://i', 'k1', ['pq_a"', 'pq_b']),
      jwksCacheKey('https://ä.example', 'k1', []),
      jwksCacheKey('https://a\u0308.example', 'k1', []),
      jwksCacheKey('https://i', 'k1', ['\ud800']),
      jwksCacheKey('https://i', 'k1', ['\udc00']),
    ])

    expect(new Set(keys).size).toBe(keys.length)
    expect(await jwksCacheKey('https://例え.example', 'kid-🔑', ['pq_🔑'])).toBe(
      `jwks:v2:${sha256('["https://例え.example","kid-🔑",["pq_🔑"]]')}`,
    )
  })

  it('keeps the key at 72 bytes for any issuer, kid or rotation count', async () => {
    const kids = Array.from({ length: 200 }, (_, i) => `pq_${'界'.repeat(40)}_${i}`)
    const keys = await Promise.all([
      jwksCacheKey('https://i', 'k1', kids.slice(0, 1)),
      jwksCacheKey('https://i', 'k1', kids),
      jwksCacheKey(`https://${'界'.repeat(600)}.example`, '🔑'.repeat(300), kids),
    ])

    for (const key of keys) expect(new TextEncoder().encode(key).byteLength).toBe(72)
  })
})
