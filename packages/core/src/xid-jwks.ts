import { isXidRecord, readXidJwks, type XidKeySet } from './xid-jwt'

const DEFAULT_TTL_SEC = 3600
const REFRESH_COOLDOWN_SEC = 5
const FETCH_TIMEOUT_MS = 10_000

export function xidIssuerOrigin(value: string): string {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || url.href !== `${url.origin}/`) {
    throw new Error('XID issuer must be an HTTPS origin')
  }
  return url.origin
}

export type XidJwksOptions = (
  | { issuer: string; jwksUri?: never }
  | { jwksUri: string; issuer?: never }
) & {
  ttlSec?: number
  fetchFn?: typeof fetch
}

type Entry = { keys: XidKeySet; expiresAt: number }

/** Remote public keys, scoped to one configured trust source. */
export class XidJwksCache {
  readonly #issuer: string | undefined
  readonly #jwksUri: string | undefined
  readonly #ttlSec: number
  readonly #fetch: typeof fetch
  #entry: Entry | undefined
  #inFlight: Promise<XidKeySet> | undefined
  #retryAfter = -Infinity

  constructor(options: XidJwksOptions) {
    this.#issuer = options.issuer === undefined ? undefined : xidIssuerOrigin(options.issuer)
    this.#jwksUri = options.jwksUri === undefined ? undefined : this.#trustedUri(options.jwksUri)
    this.#fetch = options.fetchFn ?? globalThis.fetch.bind(globalThis)
    this.#ttlSec = options.ttlSec ?? DEFAULT_TTL_SEC
    if ((!this.#issuer && !this.#jwksUri) || !Number.isFinite(this.#ttlSec) || this.#ttlSec <= 0) {
      throw new Error('Invalid XID JWKS configuration')
    }
  }

  async getKeys(now = Date.now() / 1000, kid?: string): Promise<XidKeySet> {
    const fresh = this.#entry && now < this.#entry.expiresAt ? this.#entry : undefined
    if (fresh && (kid === undefined || fresh.keys.keys.some((key) => key.kid === kid)))
      return fresh.keys
    if (this.#inFlight) return this.#inFlight
    if (now < this.#retryAfter) {
      if (fresh) return fresh.keys
      throw new Error('XID JWKS refresh unavailable')
    }
    this.#inFlight = this.#load()
      .then((keys) => {
        this.#entry = { keys, expiresAt: now + this.#ttlSec }
        return keys
      })
      .catch((cause: unknown) => {
        this.#retryAfter = now + REFRESH_COOLDOWN_SEC
        throw cause
      })
      .finally(() => {
        this.#inFlight = undefined
      })
    if (fresh) this.#retryAfter = now + REFRESH_COOLDOWN_SEC
    return this.#inFlight
  }

  #trustedUri(value: string): string {
    const url = new URL(value)
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      url.href.includes('#') ||
      (this.#issuer && url.origin !== this.#issuer)
    )
      throw new Error('Untrusted XID JWKS URL')
    return url.href
  }

  async #json(url: string): Promise<unknown> {
    const response = await this.#fetch(url, {
      headers: { Accept: 'application/json' },
      cache: 'no-cache',
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    })
    if (!response.ok || response.redirected || (response.url && response.url !== url)) {
      throw new Error('XID trust endpoint fetch failed')
    }
    return response.json()
  }

  async #load(): Promise<XidKeySet> {
    let uri = this.#jwksUri
    if (!uri) {
      const discovery = await this.#json(`${this.#issuer}/.well-known/openid-configuration`)
      if (
        !isXidRecord(discovery) ||
        discovery.issuer !== this.#issuer ||
        typeof discovery.jwks_uri !== 'string'
      ) {
        throw new Error('Invalid XID issuer discovery')
      }
      uri = this.#trustedUri(discovery.jwks_uri)
    }
    return readXidJwks(await this.#json(uri))
  }
}
