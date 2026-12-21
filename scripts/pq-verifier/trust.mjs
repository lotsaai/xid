import { Buffer } from 'node:buffer'
import { performance } from 'node:perf_hooks'
import * as v from 'valibot'

export const algorithm = 'ML-DSA-65'
export const nonempty = v.pipe(v.string(), v.minLength(1))
export const accessTokenHeader = v.strictObject({
  alg: v.literal(algorithm),
  kid: v.pipe(nonempty, v.maxLength(256)),
  typ: v.picklist(['at+jwt', 'application/at+jwt']),
})
const discoverySchema = v.object({ issuer: nonempty, jwks_uri: nonempty })
const jwksSchema = v.object({ keys: v.pipe(v.array(v.looseObject({})), v.maxLength(64)) })
const publicKeySchema = v.object({
  kty: v.literal('AKP'),
  alg: v.literal(algorithm),
  kid: v.pipe(nonempty, v.maxLength(256)),
  pub: nonempty,
  use: v.optional(v.literal('sig')),
  key_ops: v.optional(v.strictTuple([v.literal('verify')])),
})
const ttlMs = 60_000
const retryMs = 2_000

export function trustedUrl(value, allowLoopbackHttp, origin) {
  const url = new URL(value)
  const loopback = ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
  if (
    (url.protocol !== 'https:' && !(allowLoopbackHttp && loopback && url.protocol === 'http:')) ||
    url.username ||
    url.password ||
    url.hash ||
    (origin && url.origin !== origin)
  ) {
    throw new Error('Untrusted endpoint URL')
  }
  return url
}

export function decodeBase64url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null
  const bytes = Buffer.from(value, 'base64url')
  return bytes.toString('base64url') === value ? bytes : null
}

function decodeJson(segment) {
  const bytes = decodeBase64url(segment)
  if (!bytes) return null
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof TypeError) return null
    throw error
  }
}

// Structure check only; it never substitutes for signature verification.
export function parseCompactJwt(token) {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const [encodedHeader, encodedPayload, encodedSignature] = parts
  const header = v.safeParse(accessTokenHeader, decodeJson(encodedHeader))
  const payload = decodeJson(encodedPayload)
  const signature = decodeBase64url(encodedSignature)
  if (
    !header.success ||
    payload === null ||
    typeof payload !== 'object' ||
    Array.isArray(payload) ||
    signature?.length !== 3309
  ) {
    return null
  }
  return {
    header: header.output,
    payload,
    signature,
    signingInput: `${encodedHeader}.${encodedPayload}`,
  }
}

export async function fetchJson(url, options = {}) {
  const signal = AbortSignal.timeout(5_000)
  const response = await fetch(url, { ...options, redirect: 'error', cache: 'no-store', signal })
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    throw new Error(`Upstream HTTP ${response.status}`)
  }
  const chunks = []
  let size = 0
  for await (const chunk of response.body) {
    size += chunk.length
    if (size > 256 * 1024) throw new Error('Upstream response exceeds size limit')
    chunks.push(chunk)
  }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))
}

export function issuerUrl(issuer, allowLoopbackHttp) {
  const url = trustedUrl(issuer, allowLoopbackHttp)
  if (/[\s?#]/.test(issuer))
    throw new Error('Issuer URL may not contain whitespace, query or fragment')
  return url
}

export async function discover(issuer, allowLoopbackHttp) {
  const url = issuerUrl(issuer, allowLoopbackHttp)
  const raw = await fetchJson(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`)
  const metadata = v.parse(discoverySchema, raw)
  if (metadata.issuer !== issuer) throw new Error('Discovery issuer mismatch')
  return { raw, url, jwksUrl: trustedUrl(metadata.jwks_uri, allowLoopbackHttp, url.origin) }
}

async function loadKeys({ issuer, allowLoopbackHttp }) {
  const { jwksUrl } = await discover(issuer, allowLoopbackHttp)
  const { keys } = v.parse(jwksSchema, await fetchJson(jwksUrl))
  const publicKeys = new Map()
  for (const key of keys) {
    if (key.kty !== 'AKP' || key.alg !== algorithm) continue
    const result = v.safeParse(publicKeySchema, key)
    if (!result.success || Object.hasOwn(key, 'priv') || Object.hasOwn(key, 'd')) {
      throw new Error('Invalid public ML-DSA-65 JWK')
    }
    const { kid, pub } = result.output
    if (publicKeys.has(kid) || decodeBase64url(pub)?.length !== 1952) {
      throw new Error('Duplicate kid or invalid ML-DSA-65 public key')
    }
    publicKeys.set(kid, pub)
  }
  return new Map(
    await Promise.all(
      [...publicKeys].map(async ([kid, pub]) => [
        kid,
        await crypto.subtle.importKey(
          'jwk',
          { kty: 'AKP', alg: algorithm, pub },
          algorithm,
          false,
          ['verify'],
        ),
      ]),
    ),
  )
}

export function createKeyLookup(config) {
  let keys = new Map()
  let expiresAt = 0
  let retryAt = 0
  let retryAfterFailure = false
  let inFlight

  async function refresh() {
    try {
      keys = await loadKeys(config)
      expiresAt = performance.now() + ttlMs
      retryAfterFailure = false
      return true
    } catch (error) {
      retryAt = performance.now() + retryMs
      retryAfterFailure = true
      // Upstream payloads and parser exceptions may contain sensitive material.
      console.error('Issuer discovery or JWKS refresh failed:', error.name)
      return false
    } finally {
      inFlight = undefined
    }
  }

  return async (kid) => {
    const now = performance.now()
    const warm = now < expiresAt
    if (warm && keys.has(kid)) return { key: keys.get(kid) }
    if (inFlight) return (await inFlight) ? { key: keys.get(kid) } : { unavailable: true }
    if (now < retryAt) return retryAfterFailure ? { unavailable: true } : {}
    if (warm) retryAt = now + retryMs
    inFlight = refresh()
    return (await inFlight) ? { key: keys.get(kid) } : { unavailable: true }
  }
}
