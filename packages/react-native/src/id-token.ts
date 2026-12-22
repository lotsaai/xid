import { verifyXidJwt, XidJwksCache, xidIssuerOrigin, type XidJwtError } from '@xid-kit/core'
import type { JwtClaims } from '@xid-kit/crypto'

const caches = new WeakMap<typeof fetch, { issuer: string; jwks: XidJwksCache }>()

export type NativeIdTokenClaims = JwtClaims & {
  iss: string
  sub: string
  aud: string | readonly string[]
  exp: number
  iat: number
  nonce?: string
  sid?: string
  azp?: string
  email?: string
  email_verified?: boolean
  name?: string
  given_name?: string
  family_name?: string
  picture?: string
  phone_number?: string
  phone_number_verified?: boolean
  org_id?: string
  org_slug?: string
  org_name?: string
  provisioned_by?: string
}

export type VerifyNativeIdTokenInput = {
  issuer: string
  clientId: string
  expectedNonce?: string
  fetcher?: typeof fetch
}

export type NativeIdTokenFailure = XidJwtError | 'key_resolution' | 'nonce_mismatch'

/**
 * `unavailable`: trust material or the verifier could not be used right now, so the token is
 * neither accepted nor proven invalid. `invalid`: the token is definitively rejected.
 */
export class NativeIdTokenError extends Error {
  readonly kind: 'unavailable' | 'invalid'

  readonly reason: NativeIdTokenFailure

  constructor(reason: NativeIdTokenFailure, options?: ErrorOptions) {
    super(`[xid-kit/react-native] ID token verification failed: ${reason}`, options)
    this.name = 'NativeIdTokenError'
    this.reason = reason
    // A cached key set without the kid can be served during the refresh cooldown, so unknown_kid
    // does not prove the token invalid.
    this.kind =
      reason === 'key_resolution' || reason === 'unknown_kid' || reason === 'verifier_unavailable'
        ? 'unavailable'
        : 'invalid'
  }
}

export async function verifyNativeIdToken(
  idToken: string,
  input: VerifyNativeIdTokenInput,
): Promise<NativeIdTokenClaims> {
  const issuer = xidIssuerOrigin(input.issuer)
  const fetcher = input.fetcher ?? fetch
  let cache = caches.get(fetcher)
  if (cache?.issuer !== issuer) {
    cache = { issuer, jwks: new XidJwksCache({ issuer, fetchFn: fetcher }) }
    caches.set(fetcher, cache)
  }
  const { jwks } = cache
  // verifyXidJwt only throws when key resolution throws: discovery or JWKS fetch failure, fetch
  // timeout, an unusable trust document, or a refresh still in cooldown with no cached keys.
  const result = await verifyXidJwt(idToken, (kid) => jwks.getKeys(undefined, kid), {
    kind: 'id',
    issuer,
    audience: input.clientId,
  }).catch((cause: unknown) => {
    throw new NativeIdTokenError('key_resolution', { cause })
  })
  if (!result.ok) throw new NativeIdTokenError(result.error)

  const claims = result.value
  if (
    (claims.nonce !== undefined && typeof claims.nonce !== 'string') ||
    (input.expectedNonce !== undefined && claims.nonce !== input.expectedNonce)
  ) {
    throw new NativeIdTokenError('nonce_mismatch')
  }
  if (
    (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== input.clientId) ||
    (claims.azp !== undefined && claims.azp !== input.clientId)
  ) {
    throw new NativeIdTokenError('azp_mismatch')
  }
  return claims as NativeIdTokenClaims
}
