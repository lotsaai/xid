import { verifyXidJwt, XidJwksCache, xidIssuerOrigin } from '@xid-kit/core'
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
  const result = await verifyXidJwt(idToken, (kid) => jwks.getKeys(undefined, kid), {
    kind: 'id',
    issuer,
    audience: input.clientId,
  })
  if (!result.ok) {
    throw new Error(`[xid-kit/react-native] ID token verification failed: ${result.error}`)
  }

  const claims = result.value
  if (
    (claims.nonce !== undefined && typeof claims.nonce !== 'string') ||
    (input.expectedNonce !== undefined && claims.nonce !== input.expectedNonce)
  ) {
    throw new Error('[xid-kit/react-native] ID token nonce mismatch.')
  }
  if (
    (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== input.clientId) ||
    (claims.azp !== undefined && claims.azp !== input.clientId)
  ) {
    throw new Error('[xid-kit/react-native] ID token azp mismatch.')
  }
  return claims as NativeIdTokenClaims
}
