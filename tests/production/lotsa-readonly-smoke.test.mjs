import { describe, expect, it, vi } from 'vitest'

// Offline: the read-only Lotsa smoke sends only manual-redirect GETs to the exact host, runs no
// subprocess, and never reports success for a redirect, a non-ML-DSA-65 issuer or a private JWK.
const spawn = vi.fn(() => {
  throw new Error('spawn must not run')
})
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal()),
  spawn,
}))

const { exactHostGetFetch, jwksPublicMlDsaOk, runLotsaReadOnlySmoke } =
  await import('./harness/smoke-lotsa-readonly.mjs')
// Server builders, so the realistic fixture tracks what /.well-known/openid-configuration and /jwks emit.
const { buildDiscoveryMetadata } = await import('../../packages/protocol/src/discovery.ts')
const { mlDsaPublicJwk } = await import('../../packages/crypto/src/ml-dsa.ts')

const ORIGIN = 'https://xid.lotsa.ai'
const PUB = Buffer.alloc(1952, 7).toString('base64url')
const off = { enabled: false, allowLogin: false, allowUserCreation: false }

function closedConfig() {
  return {
    resolution: { status: 'ready' },
    guest: null,
    passkeyEntry: { identifierRequired: false, reregistrationRequired: false },
    identifierMode: 'email',
    requireVerifiedEmail: true,
    allowedEmailDomains: [],
    blockedEmailDomains: [],
    forceSso: false,
    allowUserCreation: false,
    allowExistingUserLogin: true,
    profileFields: {
      email: 'required',
      username: 'hidden',
      phone: 'hidden',
      name: 'hidden',
      givenName: 'hidden',
      familyName: 'hidden',
    },
    methods: {
      magicLink: { enabled: true, allowLogin: true, allowUserCreation: false },
      emailOtp: { enabled: true, allowLogin: true, allowUserCreation: false },
      password: off,
      whatsappOtp: off,
      smsOtp: off,
      passkey: off,
      enterpriseSso: {
        enabled: false,
        allowLogin: false,
        allowJitUserCreation: false,
        domainDiscovery: false,
      },
    },
    socialProviders: [],
  }
}

function discovery(overrides = {}) {
  return {
    issuer: ORIGIN,
    authorization_endpoint: `${ORIGIN}/authorize`,
    token_endpoint: `${ORIGIN}/token`,
    jwks_uri: `${ORIGIN}/jwks`,
    id_token_signing_alg_values_supported: ['ML-DSA-65'],
    ...overrides,
  }
}

const akp = (overrides = {}) => ({
  kty: 'AKP',
  alg: 'ML-DSA-65',
  pub: PUB,
  kid: 'kid-1',
  use: 'sig',
  ...overrides,
})

function json(body, headers = {}, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
}

function html(owner) {
  return new Response('<!doctype html><div id="root"></div>', {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      ...(owner ? { 'x-xid-route-owner': owner } : {}),
    },
  })
}

function workers(overrides = {}) {
  return vi.fn(async (url) => {
    const { pathname } = new URL(url)
    if (overrides[pathname]) return overrides[pathname]()
    if (pathname === '/auth/config') return json(closedConfig())
    if (pathname === '/.well-known/openid-configuration') return json(discovery())
    if (pathname === '/jwks')
      return json({ keys: [akp()] }, { 'content-type': 'application/jwk-set+json' })
    if (pathname === '/console') return html('console')
    return html(null)
  })
}

async function smoke(fetchImpl) {
  const lines = []
  const outcome = await runLotsaReadOnlySmoke({
    environment: {},
    fetchImpl,
    log: (line) => lines.push(line),
  })
  const status = Object.fromEntries(outcome.results.map((r) => [r.name, r.status]))
  return { ...outcome, lines, status }
}

describe('Lotsa read-only smoke', () => {
  it('passes on discovery and JWKS built by the server code for the Lotsa issuer', async () => {
    const key = {
      kid: 'kid-1',
      status: 'active',
      publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-65', pub: PUB },
    }
    // Mirrors registerDiscoveryRoutes and registerJwksRoutes build inputs.
    const ctx = { tenantId: 'tenant-1', issuer: ORIGIN, pqSigningKeys: [key], policy: {} }
    const meta = buildDiscoveryMetadata({ ctx, requirePar: false, mtlsSupported: true })
    const fetchImpl = workers({
      '/.well-known/openid-configuration': () => json(meta),
      '/jwks': () =>
        json({ keys: [mlDsaPublicJwk(key)] }, { 'content-type': 'application/jwk-set+json' }),
    })
    const { ok, status } = await smoke(fetchImpl)
    expect(status['single-host-oidc-discovery']).toBe('PASS')
    expect(status['lotsa-discovery-ml-dsa-65']).toBe('PASS')
    expect(status['lotsa-jwks-public-ml-dsa-65']).toBe('PASS')
    expect(ok).toBe(true)
  })

  it('passes on the exact host with GET-only manual-redirect requests and no subprocess', async () => {
    const fetchImpl = workers()
    const { ok, lines } = await smoke(fetchImpl)
    expect(ok).toBe(true)
    for (const [url, init] of fetchImpl.mock.calls) {
      expect(new URL(url).origin).toBe(ORIGIN)
      expect(init.method).toBe('GET')
      expect(init.redirect).toBe('manual')
      expect(init.body).toBeUndefined()
    }
    expect(spawn).not.toHaveBeenCalled()
    const output = lines.join('\n')
    expect(output).not.toContain(PUB)
    expect(output).toMatch(/NOT EVIDENCE.*login/i)
    expect(output).toMatch(/NOT EVIDENCE.*recovery/i)
    expect(output).toMatch(/NOT EVIDENCE.*P0/i)
  })

  it('fails discovery without ML-DSA-65 or with a foreign jwks_uri', async () => {
    for (const body of [
      discovery({ id_token_signing_alg_values_supported: [] }),
      discovery({ id_token_signing_alg_values_supported: ['ML-DSA-65', 'ES256'] }),
      discovery({ jwks_uri: 'https://evil.example/jwks' }),
    ]) {
      const fetchImpl = workers({ '/.well-known/openid-configuration': () => json(body) })
      const { ok, status } = await smoke(fetchImpl)
      expect(ok).toBe(false)
      expect(status['lotsa-discovery-ml-dsa-65']).toBe('FAIL')
      for (const [url] of fetchImpl.mock.calls) expect(new URL(url).origin).toBe(ORIGIN)
    }
  })

  it('fails on redirects instead of following them', async () => {
    for (const path of ['/.well-known/openid-configuration', '/jwks', '/auth/config']) {
      const fetchImpl = workers({
        [path]: () =>
          new Response(null, { status: 302, headers: { location: `${ORIGIN}${path}` } }),
      })
      const { ok } = await smoke(fetchImpl)
      expect(ok).toBe(false)
      expect(fetchImpl.mock.calls.filter(([url]) => new URL(url).pathname === path)).toHaveLength(
        // Route probe and signing/config checks each GET the path once; neither follows.
        path === '/jwks' ? 1 : 2,
      )
    }
  })

  it('fails when public creation is open', async () => {
    const fetchImpl = workers({
      '/auth/config': () => json({ ...closedConfig(), allowUserCreation: true }),
    })
    const { ok, status } = await smoke(fetchImpl)
    expect(ok).toBe(false)
    expect(status['lotsa-hosted-auth-config-closed']).toBe('FAIL')
  })

  it('fails when the host is an unresolved multi_tenant root', async () => {
    const fetchImpl = workers({
      '/auth/config': () =>
        json({
          ...closedConfig(),
          guest: { capabilityToken: 'opaque' },
          passkeyEntry: { identifierRequired: true, reregistrationRequired: false },
        }),
    })
    const { ok, status } = await smoke(fetchImpl)
    expect(ok).toBe(false)
    expect(status['lotsa-hosted-auth-config-closed']).toBe('FAIL')
  })

  it('fails closed and prints no key material when JWKS carries a private member', async () => {
    const fetchImpl = workers({
      '/jwks': () =>
        json(
          { keys: [akp({ priv: 'SECRET-PRIV' })] },
          { 'content-type': 'application/jwk-set+json' },
        ),
    })
    const { ok, status, lines } = await smoke(fetchImpl)
    expect(ok).toBe(false)
    expect(status['lotsa-jwks-public-ml-dsa-65']).toBe('FAIL')
    expect(lines.join('\n')).not.toContain('SECRET-PRIV')
  })

  it('rejects invalid JWKS shapes', () => {
    const bad = [
      null,
      [],
      { keys: [] },
      { keys: [akp()], extra: true },
      { keys: [akp({ kty: 'EC' })] },
      { keys: [akp({ alg: 'ES256' })] },
      { keys: [akp({ use: 'enc' })] },
      { keys: [akp({ pub: PUB.slice(4) })] },
      { keys: [akp({ pub: `${PUB.slice(1)}+` })] },
      { keys: [akp({ kid: '' })] },
      { keys: [akp({ d: 'x' })] },
      { keys: [akp(), akp()] },
    ]
    for (const body of bad) expect(jwksPublicMlDsaOk(body)).toBe(false)
    expect(jwksPublicMlDsaOk({ keys: [akp(), akp({ kid: 'kid-2' })] })).toBe(true)
  })

  it('guard refuses non-GET, bodies, credentials, automatic redirects and other hosts', async () => {
    const inner = vi.fn(async () => new Response('ok'))
    const guarded = exactHostGetFetch(inner, ORIGIN)
    const refusals = [
      [`${ORIGIN}/token`, { method: 'POST', redirect: 'manual' }],
      [`${ORIGIN}/jwks`, { redirect: 'manual', body: 'x' }],
      [`${ORIGIN}/jwks`, { redirect: 'follow' }],
      [`${ORIGIN}/jwks`, {}],
      [`${ORIGIN}/jwks`, { redirect: 'manual', headers: { cookie: 'a=b' } }],
      [`${ORIGIN}/jwks`, { redirect: 'manual', headers: { authorization: 'Bearer x' } }],
      ['https://default.xid.dev/jwks', { redirect: 'manual' }],
      ['http://xid.lotsa.ai/jwks', { redirect: 'manual' }],
    ]
    for (const [url, init] of refusals) await expect(guarded(url, init)).rejects.toThrow(/refused/)
    expect(inner).not.toHaveBeenCalled()
  })
})
