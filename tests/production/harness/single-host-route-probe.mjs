import { productionTenantBaseUrl } from './production-auth.mjs'
import { webRouteOwnerMatches } from './web-route-owner.mjs'

function failedResult(name, url, error) {
  return {
    name,
    status: 'FAIL',
    httpStatus: 'ERROR',
    url,
    error: error instanceof Error ? error.message : String(error),
  }
}

// The exact host must resolve the single tenant: Core answers Hosted Auth config with 200 JSON.
async function probeCoreHostedAuthConfig(fetchImpl, origin) {
  const name = 'single-host-core-auth-config'
  const url = `${origin}/auth/config?source=single-host-preflight`
  try {
    const res = await fetchImpl(url, {
      redirect: 'manual',
      headers: { accept: 'application/json' },
    })
    const text = await res.text()
    let body
    try {
      body = JSON.parse(text)
    } catch {
      body = null
    }
    const ok =
      res.status === 200 &&
      webRouteOwnerMatches(res.headers, 'core') &&
      body !== null &&
      typeof body === 'object' &&
      !Array.isArray(body) &&
      body.error === undefined
    return {
      name,
      status: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      routeOwner: res.headers.get('x-xid-route-owner') ?? 'implicit-core',
      url,
    }
  } catch (error) {
    return failedResult(name, url, error)
  }
}

const CONSOLE_REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])

// The only redirect the probe follows is the assets trailing-slash hop /console -> /console/ on the
// exact host, keeping the probe query and adding nothing else. Any other target (e.g. a stateful
// /authorize) fails closed without being requested; the untrusted Location is never echoed.
function consoleTrailingSlashTarget(location, current, origin) {
  if (location.includes('#')) return null
  let next
  try {
    next = new URL(location, current)
  } catch {
    return null
  }
  const ok =
    next.origin === origin &&
    next.username === '' &&
    next.password === '' &&
    next.hash === '' &&
    next.pathname === '/console/' &&
    (next.search === '' || next.search === new URL(current).search)
  return ok ? next.toString() : null
}

// Console has no public route; Core must delegate /console on the exact host via CONSOLE_WORKER.
async function probeConsoleShell(fetchImpl, origin) {
  const name = 'single-host-console-shell'
  const url = `${origin}/console?source=single-host-preflight`
  const init = { redirect: 'manual', headers: { accept: 'text/html,application/xhtml+xml' } }
  try {
    let res = await fetchImpl(url, init)
    const location = res.headers.get('location')
    if (CONSOLE_REDIRECT_STATUSES.has(res.status) && location !== null) {
      await res.text()
      const next = webRouteOwnerMatches(res.headers, 'console')
        ? consoleTrailingSlashTarget(location, url, origin)
        : null
      if (next === null) throw new Error('console redirect is not the same-host /console/ hop')
      res = await fetchImpl(next, init)
    }
    const text = await res.text()
    const ok =
      res.status === 200 &&
      webRouteOwnerMatches(res.headers, 'console') &&
      text.includes('<div id="root">')
    return {
      name,
      status: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      routeOwner: res.headers.get('x-xid-route-owner') ?? 'missing',
      url,
    }
  } catch (error) {
    return failedResult(name, url, error)
  }
}

// Core serves the Hosted Auth SPA shell for `/` and `/sign-in` on the exact host (no Site route).
async function probeCoreShell(fetchImpl, origin, name, path) {
  const url = `${origin}${path}`
  try {
    const res = await fetchImpl(url, {
      redirect: 'manual',
      headers: { accept: 'text/html,application/xhtml+xml' },
    })
    const text = await res.text()
    const ok =
      res.status === 200 &&
      webRouteOwnerMatches(res.headers, 'core') &&
      res.headers.get('content-type')?.includes('text/html') === true &&
      text.includes('<div id="root">')
    return {
      name,
      status: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      routeOwner: res.headers.get('x-xid-route-owner') ?? 'implicit-core',
      url,
    }
  } catch (error) {
    return failedResult(name, url, error)
  }
}

// Discovery must name the exact host as issuer, and every advertised endpoint must stay on it
// without URL credentials (userinfo keeps the origin but changes what clients send).
export function discoveryOriginsOk(json, origin) {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) return false
  if (json.issuer !== origin) return false
  const urls = Object.entries(json).filter(
    ([key, value]) => (key.endsWith('_endpoint') || key === 'jwks_uri') && value !== null,
  )
  if (!urls.some(([key]) => key === 'jwks_uri')) return false
  if (!urls.some(([key]) => key === 'authorization_endpoint')) return false
  if (!urls.some(([key]) => key === 'token_endpoint')) return false
  return urls.every(([, value]) => {
    if (typeof value !== 'string') return false
    try {
      const url = new URL(value)
      return url.origin === origin && url.username === '' && url.password === ''
    } catch {
      return false
    }
  })
}

async function probeDiscovery(fetchImpl, origin) {
  const name = 'single-host-oidc-discovery'
  const url = `${origin}/.well-known/openid-configuration`
  try {
    const res = await fetchImpl(url, {
      redirect: 'manual',
      headers: { accept: 'application/json' },
    })
    const text = await res.text()
    let body
    try {
      body = JSON.parse(text)
    } catch {
      body = null
    }
    const ok =
      res.status === 200 &&
      webRouteOwnerMatches(res.headers, 'core') &&
      discoveryOriginsOk(body, origin)
    return {
      name,
      status: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      routeOwner: res.headers.get('x-xid-route-owner') ?? 'implicit-core',
      url,
    }
  } catch (error) {
    return failedResult(name, url, error)
  }
}

export async function runSingleHostRouteProbe({
  environment = process.env,
  fetchImpl = fetch,
} = {}) {
  const origin = productionTenantBaseUrl(environment)
  return await Promise.all([
    probeCoreShell(fetchImpl, origin, 'single-host-core-root', '/'),
    probeCoreShell(fetchImpl, origin, 'single-host-core-sign-in', '/sign-in'),
    probeDiscovery(fetchImpl, origin),
    probeCoreHostedAuthConfig(fetchImpl, origin),
    probeConsoleShell(fetchImpl, origin),
  ])
}
