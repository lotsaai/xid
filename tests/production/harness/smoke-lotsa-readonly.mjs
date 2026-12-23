#!/usr/bin/env node
// Read-only hosted smoke for the Lotsa single-host target. Only manual-redirect GETs to the exact
// host, no cookies, credentials, Wrangler or D1. It proves routing, closed public creation and the
// public ML-DSA-65 signing surface; it is not login, recovery or production P0 evidence.
// See docs/deployment/lotsa-target.md.

import { fileURLToPath } from 'node:url'
import { defaultAuthConfigOk } from './hosted-auth-config-checks.mjs'
import { productionBaseUrl } from './production-auth.mjs'
import { discoveryOriginsOk, runSingleHostRouteProbe } from './single-host-route-probe.mjs'
import { webRouteOwnerMatches } from './web-route-owner.mjs'

const PQ_SIGNING_ALG = 'ML-DSA-65'
// FIPS 204 ML-DSA-65 public key size in bytes.
const ML_DSA_65_PUBLIC_KEY_BYTES = 1952
const AKP_PUBLIC_MEMBERS = ['alg', 'kid', 'kty', 'pub', 'use']
const REQUEST_TIMEOUT_MS = 15_000
const FORBIDDEN_HEADERS = ['authorization', 'cookie', 'proxy-authorization']

export const NOT_EVIDENCE = Object.freeze([
  'NOT EVIDENCE login: real user Email OTP (or alternative magic link) sign-in needs a human inbox; not run',
  'NOT EVIDENCE recovery: password reset is disabled; account recovery is not exercised',
  'NOT EVIDENCE signed human verification: no ID token is issued or ML-DSA-65 verified here',
  'NOT EVIDENCE signed machine verification: no client credential token is issued or verified here',
  'NOT EVIDENCE production P0: tenant isolation, protocol and security gates are not proven by this command',
])

// Wraps fetch so this command can only send GETs without body or credentials to the exact host,
// with redirects left to the caller.
export function exactHostGetFetch(fetchImpl, origin) {
  return async (input, init = {}) => {
    const url = new URL(String(input))
    if (url.origin !== origin) throw new Error(`refused request to ${url.origin}; only ${origin}`)
    const method = (init.method ?? 'GET').toUpperCase()
    if (method !== 'GET') throw new Error(`refused ${method}; read-only smoke is GET-only`)
    if (init.body !== undefined && init.body !== null) throw new Error('refused request body')
    if (init.redirect !== 'manual') throw new Error('refused automatic redirect handling')
    const headers = new Headers(init.headers)
    for (const name of FORBIDDEN_HEADERS) {
      if (headers.has(name)) throw new Error(`refused ${name} header`)
    }
    return await fetchImpl(url.toString(), {
      method: 'GET',
      headers,
      redirect: 'manual',
      credentials: 'omit',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    })
  }
}

function isBase64Url(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]+$/u.test(value)
}

// Published JWKS must hold only ML-DSA-65 AKP public members: any extra member (priv, d, ...)
// or foreign key type fails, so a leaked private key or classical key never reads as success.
export function jwksPublicMlDsaOk(json) {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) return false
  if (Object.keys(json).join() !== 'keys' || !Array.isArray(json.keys) || json.keys.length === 0) {
    return false
  }
  const kids = new Set()
  for (const key of json.keys) {
    if (key === null || typeof key !== 'object' || Array.isArray(key)) return false
    if (Object.keys(key).sort().join() !== AKP_PUBLIC_MEMBERS.join()) return false
    if (key.kty !== 'AKP' || key.alg !== PQ_SIGNING_ALG || key.use !== 'sig') return false
    if (typeof key.kid !== 'string' || key.kid === '' || kids.has(key.kid)) return false
    if (!isBase64Url(key.pub)) return false
    if (Buffer.from(key.pub, 'base64url').length !== ML_DSA_65_PUBLIC_KEY_BYTES) return false
    kids.add(key.kid)
  }
  return true
}

async function getJson(fetchImpl, url, accept) {
  const res = await fetchImpl(url, { redirect: 'manual', headers: { accept } })
  const text = await res.text()
  let body = null
  try {
    body = JSON.parse(text)
  } catch {
    body = null
  }
  return { res, body }
}

async function check(name, url, run) {
  try {
    const { ok, httpStatus, detail } = await run()
    return { name, status: ok ? 'PASS' : 'FAIL', httpStatus, url, detail }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return { name, status: 'FAIL', httpStatus: 'ERROR', url, detail: message }
  }
}

async function checkAuthConfig(fetchImpl, origin) {
  const url = `${origin}/auth/config?source=lotsa-readonly`
  return await check('lotsa-hosted-auth-config-closed', url, async () => {
    const { res, body } = await getJson(fetchImpl, url, 'application/json')
    return {
      ok:
        res.status === 200 &&
        webRouteOwnerMatches(res.headers, 'core') &&
        defaultAuthConfigOk(body),
      httpStatus: res.status,
      detail: 'public_creation=closed existing_login=email_otp,magic_link',
    }
  })
}

async function checkSigningSurface(fetchImpl, origin) {
  const discoveryUrl = `${origin}/.well-known/openid-configuration`
  const jwksUrl = `${origin}/jwks`
  const discovery = await check('lotsa-discovery-ml-dsa-65', discoveryUrl, async () => {
    const { res, body } = await getJson(fetchImpl, discoveryUrl, 'application/json')
    const algs = body?.id_token_signing_alg_values_supported
    return {
      ok:
        res.status === 200 &&
        webRouteOwnerMatches(res.headers, 'core') &&
        discoveryOriginsOk(body, origin) &&
        body.jwks_uri === jwksUrl &&
        Array.isArray(algs) &&
        algs.length === 1 &&
        algs[0] === PQ_SIGNING_ALG,
      httpStatus: res.status,
      detail: `id_token_alg=${PQ_SIGNING_ALG}`,
    }
  })
  // jwks_uri is pinned to the exact host above, so the JWKS URL is fixed rather than taken from
  // the response.
  const jwks = await check('lotsa-jwks-public-ml-dsa-65', jwksUrl, async () => {
    const { res, body } = await getJson(fetchImpl, jwksUrl, 'application/jwk-set+json')
    const ok =
      res.status === 200 &&
      webRouteOwnerMatches(res.headers, 'core') &&
      res.headers.get('content-type')?.includes('application/jwk-set+json') === true &&
      jwksPublicMlDsaOk(body)
    return { ok, httpStatus: res.status, detail: ok ? `public_keys=${body.keys.length}` : '' }
  })
  return [discovery, jwks]
}

export async function runLotsaReadOnlySmoke({
  environment = process.env,
  fetchImpl = fetch,
  log = (line) => process.stdout.write(`${line}\n`),
} = {}) {
  const origin = productionBaseUrl(environment)
  const guarded = exactHostGetFetch(fetchImpl, origin)
  const results = [
    ...(await runSingleHostRouteProbe({ environment, fetchImpl: guarded })),
    await checkAuthConfig(guarded, origin),
    ...(await checkSigningSurface(guarded, origin)),
  ]
  for (const result of results) {
    const detail = result.detail ? ` ${result.detail}` : ''
    log(`${result.status} ${result.name} http=${result.httpStatus} url=${result.url}${detail}`)
  }
  for (const line of NOT_EVIDENCE) log(line)
  const ok = results.every((result) => result.status === 'PASS')
  log(`${ok ? 'PASS' : 'FAIL'} lotsa read-only smoke checks=${results.length} origin=${origin}`)
  return { ok, results }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { ok } = await runLotsaReadOnlySmoke()
  process.exitCode = ok ? 0 : 1
}
