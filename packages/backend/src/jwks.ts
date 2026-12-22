import {
  readXidJwks,
  XidJwksCache,
  type XidJwksOptions,
  type XidKeySet,
  type XidPublicJwk,
  type XidVerifyKey,
} from '@xid-kit/core'
import { AppError } from './errors'

export type JwtKey = XidPublicJwk | XidKeySet | XidVerifyKey | JwksCache
export type JwksCacheOptions = XidJwksOptions

export async function toVerifyKeySet(key: JwtKey, kid?: string): Promise<XidKeySet> {
  if (key instanceof JwksCache) return key.getKeys(undefined, kid)
  if ('keys' in key) return { keys: key.keys }
  return { keys: [key] }
}

export class JwksCache {
  readonly #cache: XidJwksCache

  constructor(options: JwksCacheOptions) {
    this.#cache = new XidJwksCache(options)
  }

  async getKeys(now?: number, kid?: string): Promise<XidKeySet> {
    try {
      return await this.#cache.getKeys(now, kid)
    } catch (cause) {
      throw new AppError('jwks_fetch_failed', 'XID signing keys unavailable', { cause })
    }
  }
}

/** Validate and select public ML-DSA-65 keys from a trusted JWKS document. */
export const parseJwks = readXidJwks
