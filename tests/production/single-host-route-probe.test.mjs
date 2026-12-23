import { describe, expect, it, vi } from 'vitest'
import { discoveryOriginsOk, runSingleHostRouteProbe } from './harness/single-host-route-probe.mjs'

const ORIGIN = 'https://xid.lotsa.ai'
const PROBE_NAMES = [
  'single-host-core-root',
  'single-host-core-sign-in',
  'single-host-oidc-discovery',
  'single-host-core-auth-config',
  'single-host-console-shell',
]

function discovery(origin = ORIGIN, overrides = {}) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/authorize`,
    token_endpoint: `${origin}/token`,
    userinfo_endpoint: `${origin}/userinfo`,
    jwks_uri: `${origin}/jwks`,
    end_session_endpoint: `${origin}/end_session`,
    backchannel_authentication_endpoint: null,
    ...overrides,
  }
}

function json(body, init = {}) {
  return new Response(JSON.stringify(body), {
    status: 200,
    ...init,
    headers: { 'content-type': 'application/json', ...init.headers },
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

// Mirrors the Worker contract on the exact host: Core answers SPA, discovery and auth config;
// Console answers /console through the CONSOLE_WORKER binding.
function workers(overrides = {}) {
  return vi.fn(async (url) => {
    const { pathname } = new URL(url)
    if (overrides[pathname]) return overrides[pathname](url)
    if (pathname === '/auth/config') return json({ methods: {} })
    if (pathname === '/.well-known/openid-configuration') return json(discovery())
    if (pathname === '/console' || pathname === '/console/') return html('console')
    return html(null)
  })
}

async function statuses(fetchImpl) {
  const results = await runSingleHostRouteProbe({ environment: {}, fetchImpl })
  return Object.fromEntries(results.map((result) => [result.name, result.status]))
}

describe('production single-host route probe', () => {
  it('checks Core root, sign-in, discovery, auth config and the delegated Console shell', async () => {
    const fetchImpl = workers()
    const results = await runSingleHostRouteProbe({ environment: {}, fetchImpl })
    expect(results.map((result) => result.name)).toEqual(PROBE_NAMES)
    expect(results.every((result) => result.status === 'PASS')).toBe(true)
    expect(results.map((result) => result.url)).toEqual([
      `${ORIGIN}/`,
      `${ORIGIN}/sign-in`,
      `${ORIGIN}/.well-known/openid-configuration`,
      `${ORIGIN}/auth/config?source=single-host-preflight`,
      `${ORIGIN}/console?source=single-host-preflight`,
    ])
    for (const [, init] of fetchImpl.mock.calls) expect(init.redirect).toBe('manual')
  })

  it('follows the console-owned trailing-slash redirect on the same origin', async () => {
    const fetchImpl = workers({
      '/console': (url) =>
        new Response(null, {
          status: 307,
          headers: { location: `/console/${new URL(url).search}`, 'x-xid-route-owner': 'console' },
        }),
    })
    expect((await statuses(fetchImpl))['single-host-console-shell']).toBe('PASS')
    expect(fetchImpl).toHaveBeenCalledTimes(6)
  })

  it('refuses a Console redirect that leaves the exact host', async () => {
    const fetchImpl = workers({
      '/console': () =>
        new Response(null, {
          status: 302,
          headers: { location: 'https://evil.example/console/', 'x-xid-route-owner': 'console' },
        }),
    })
    const results = await runSingleHostRouteProbe({ environment: {}, fetchImpl })
    const consoleResult = results.find((result) => result.name === 'single-host-console-shell')
    expect(consoleResult).toMatchObject({ status: 'FAIL', httpStatus: 'ERROR' })
    expect(consoleResult.error).toBe('console redirect is not the same-host /console/ hop')
    expect(JSON.stringify(consoleResult)).not.toContain('evil.example')
    expect(fetchImpl.mock.calls.map(([url]) => new URL(url).origin)).not.toContain(
      'https://evil.example',
    )
  })

  it.each([
    ['stateful /authorize', '/authorize?client_id=console&state=s'],
    ['arbitrary same-host GET', '/admin'],
    ['nested console path', '/console/login'],
    ['unexpected query', '/console/?next=/authorize'],
    ['added query on top of the probe query', '/console/?source=single-host-preflight&x=1'],
    ['fragment', '/console/#token'],
    ['empty fragment', '/console/#'],
    ['userinfo on the same host', 'https://u:p@xid.lotsa.ai/console/'],
    ['username only', 'https://u@xid.lotsa.ai/console/'],
    ['protocol-relative off host', '//evil.example/console/'],
    ['backslash off host', '\\\\evil.example/console/'],
    ['http downgrade', 'http://xid.lotsa.ai/console/'],
  ])('refuses a Console redirect to %s without requesting it', async (_name, location) => {
    const fetchImpl = workers({
      '/console': () =>
        new Response(null, {
          status: 302,
          headers: { location, 'x-xid-route-owner': 'console' },
        }),
    })
    const results = await runSingleHostRouteProbe({ environment: {}, fetchImpl })
    const consoleResult = results.find((result) => result.name === 'single-host-console-shell')
    expect(consoleResult).toMatchObject({ status: 'FAIL', httpStatus: 'ERROR' })
    expect(consoleResult.error).toBe('console redirect is not the same-host /console/ hop')
    expect(fetchImpl).toHaveBeenCalledTimes(5)
  })

  it('follows the trailing-slash hop at most once', async () => {
    const fetchImpl = workers({
      '/console': () =>
        new Response(null, {
          status: 308,
          headers: { location: '/console/', 'x-xid-route-owner': 'console' },
        }),
      '/console/': () =>
        new Response(null, {
          status: 302,
          headers: { location: '/console/', 'x-xid-route-owner': 'console' },
        }),
    })
    expect((await statuses(fetchImpl))['single-host-console-shell']).toBe('FAIL')
    expect(fetchImpl).toHaveBeenCalledTimes(6)
  })

  it('refuses a trailing-slash redirect not owned by Console', async () => {
    const fetchImpl = workers({
      '/console': () => new Response(null, { status: 302, headers: { location: '/console/' } }),
    })
    expect((await statuses(fetchImpl))['single-host-console-shell']).toBe('FAIL')
    expect(fetchImpl).toHaveBeenCalledTimes(5)
  })

  it('fails Core shells that are redirected, owned by Site or not HTML', async () => {
    const fetchImpl = workers({
      '/': () => new Response(null, { status: 302, headers: { location: 'https://xid.dev/' } }),
      '/sign-in': () => html('site'),
    })
    const result = await statuses(fetchImpl)
    expect(result['single-host-core-root']).toBe('FAIL')
    expect(result['single-host-core-sign-in']).toBe('FAIL')

    const plain = await statuses(
      workers({ '/': () => new Response('<div id="root">', { status: 200 }) }),
    )
    expect(plain['single-host-core-root']).toBe('FAIL')
  })

  it('fails closed when auth routes redirect off the exact host instead of following', async () => {
    const offOrigin = (location) => () =>
      new Response(null, { status: 302, headers: { location, 'x-xid-route-owner': 'core' } })
    const fetchImpl = workers({
      '/sign-in': offOrigin('https://auth.lotsa.ai/sign-in'),
      '/auth/config': offOrigin('https://auth.lotsa.ai/auth/config'),
      '/.well-known/openid-configuration': offOrigin(
        'https://auth.lotsa.ai/.well-known/openid-configuration',
      ),
    })
    const result = await statuses(fetchImpl)
    expect(result['single-host-core-sign-in']).toBe('FAIL')
    expect(result['single-host-core-auth-config']).toBe('FAIL')
    expect(result['single-host-oidc-discovery']).toBe('FAIL')
    for (const [url, init] of fetchImpl.mock.calls) {
      expect(new URL(url).origin).toBe(ORIGIN)
      expect(init.redirect).toBe('manual')
    }
  })

  it('fails discovery whose issuer or endpoints point at another origin', async () => {
    for (const body of [
      discovery('https://xid.dev'),
      discovery(ORIGIN, { token_endpoint: 'https://auth.lotsa.ai/token' }),
      discovery(ORIGIN, { jwks_uri: undefined }),
      discovery(ORIGIN, { jwks_uri: null }),
      discovery(ORIGIN, { jwks_uri: 'https://auth.lotsa.ai/jwks' }),
      discovery(ORIGIN, { jwks_uri: 'https://xid.lotsa.ai.evil.example/jwks' }),
      discovery(ORIGIN, { jwks_uri: 'http://xid.lotsa.ai/jwks' }),
      discovery(ORIGIN, { jwks_uri: '/jwks' }),
      discovery(ORIGIN, { userinfo_endpoint: 'not a url' }),
      discovery(ORIGIN, { token_endpoint: 'https://u:p@xid.lotsa.ai/token' }),
      discovery(ORIGIN, { jwks_uri: 'https://u@xid.lotsa.ai/jwks' }),
      discovery(ORIGIN, { authorization_endpoint: 'https://:p@xid.lotsa.ai/authorize' }),
    ]) {
      const result = await statuses(
        workers({ '/.well-known/openid-configuration': () => json(body) }),
      )
      expect(result['single-host-oidc-discovery']).toBe('FAIL')
    }
  })

  it('fails closed when the exact host does not resolve the tenant', async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response('{"error":"not_found"}', {
          status: 404,
          headers: { 'x-xid-core-route-status': 'owned-by-console' },
        }),
    )
    const results = await runSingleHostRouteProbe({ environment: {}, fetchImpl })
    expect(results.map((result) => result.status)).toEqual(PROBE_NAMES.map(() => 'FAIL'))
  })

  it('fails closed when every response is owned by the wrong Worker', async () => {
    const fetchImpl = vi.fn(async (url) =>
      new URL(url).pathname === '/console'
        ? html('site')
        : json(discovery(), { headers: { 'x-xid-route-owner': 'site' } }),
    )
    const results = await runSingleHostRouteProbe({ environment: {}, fetchImpl })
    expect(results.map((result) => result.status)).toEqual(PROBE_NAMES.map(() => 'FAIL'))
  })

  it('refuses a separate tenant origin instead of probing it', async () => {
    const fetchImpl = vi.fn()
    await expect(
      runSingleHostRouteProbe({
        environment: { XID_PRODUCTION_TENANT_BASE_URL: 'https://default.xid.lotsa.ai' },
        fetchImpl,
      }),
    ).rejects.toThrow('XID_PRODUCTION_TENANT_BASE_URL is forbidden on the single-host target')
    expect(fetchImpl).not.toHaveBeenCalled()
  })
})

describe('discoveryOriginsOk', () => {
  it('accepts null optional endpoints and rejects non-objects', () => {
    expect(discoveryOriginsOk(discovery(), ORIGIN)).toBe(true)
    expect(discoveryOriginsOk(null, ORIGIN)).toBe(false)
    expect(discoveryOriginsOk([], ORIGIN)).toBe(false)
  })
})
