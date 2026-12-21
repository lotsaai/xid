// Online verification of ML-DSA-65 access tokens: machine tokens for /introspect and /revoke, any
// XID access token for /userinfo.
// The protected header only selects the lane; trust comes from the TenantContext PQ public key that
// is exactly active or retiring, native Web Crypto, and the signed claims. No network keys, no
// private keys, no fallback to the classical lane. Issuance opt-ins are not consulted, so pausing
// issuance never stops online status checks of tokens already issued.

import {
  base64UrlDecode,
  base64UrlDecodeToString,
  mlDsaPublicJwk,
  toBufferSource,
} from '@xid-kit/crypto'
import type { JwtClaims } from '@xid-kit/crypto'
import type { PqSigningKeyMaterial, TenantContext } from '@xid-kit/types'
import { PQ_SIGNING_ALG } from '@xid-kit/types'
import { AppError } from '../../lib/errors'

// Clock tolerance shared by both lanes; denylist rows must outlive exp by at least this much.
export const ACCESS_TOKEN_CLOCK_TOLERANCE_SEC = 60

// Both lanes accept a token while floor(now / 1000) <= exp + tolerance, so until (exp + 61) * 1000.
// A row whose expires_at is the token exp in ms still matters while expires_at > this cutoff: bulk
// revocation copies exactly those rows and the hourly denylist cleanup deletes only the rest.
export function accessTokenAcceptanceCutoffMs(nowMs: number): number {
  return nowMs - (ACCESS_TOKEN_CLOCK_TOLERANCE_SEC + 1) * 1000
}

const ML_DSA = { name: PQ_SIGNING_ALG } as const
const HEADER_MEMBERS = new Set(['alg', 'kid', 'typ'])
const ACCESS_TOKEN_TYPS = new Set(['at+jwt', 'application/at+jwt'])
const VERIFYING_STATUSES = new Set(['active', 'retiring'])
const encoder = new TextEncoder()

type Segments = { header: unknown; payload: unknown; signature: Uint8Array; signingInput: string }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function decodeSegments(token: string): Segments | null {
  const parts = token.split('.')
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null
  try {
    return {
      header: JSON.parse(base64UrlDecodeToString(parts[0])),
      payload: JSON.parse(base64UrlDecodeToString(parts[1])),
      signature: base64UrlDecode(parts[2]),
      signingInput: `${parts[0]}.${parts[1]}`,
    }
  } catch {
    return null
  }
}

// Lane selection reads only the unverified header alg; each lane then trusts only its own keys.
export function isMlDsaAccessToken(token: string): boolean {
  const header = decodeSegments(token)?.header
  return isRecord(header) && header.alg === PQ_SIGNING_ALG
}

function verifyingKey(ctx: TenantContext, header: Record<string, unknown>) {
  if (Object.keys(header).some((member) => !HEADER_MEMBERS.has(member))) return undefined
  if (header.alg !== PQ_SIGNING_ALG || typeof header.kid !== 'string') return undefined
  if (typeof header.typ !== 'string' || !ACCESS_TOKEN_TYPS.has(header.typ)) return undefined
  return ctx.pqSigningKeys?.find(
    (key) => key.kid === header.kid && VERIFYING_STATUSES.has(key.status),
  )
}

// A malformed attacker signature makes verify return false; any throw here is a local verifier
// failure (runtime lacks ML-DSA-65, stored public key unusable) and must not read as "invalid".
async function signatureValid(material: PqSigningKeyMaterial, segments: Segments) {
  try {
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      mlDsaPublicJwk(material),
      ML_DSA,
      false,
      ['verify'],
    )
    return await crypto.subtle.verify(
      ML_DSA,
      publicKey,
      toBufferSource(segments.signature),
      encoder.encode(segments.signingInput),
    )
  } catch (cause) {
    throw new AppError('server_error', { cause })
  }
}

function finite(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

function claimsValid(ctx: TenantContext, claims: Record<string, unknown>, now: number): boolean {
  const { exp, iat, nbf } = claims
  if (claims.iss !== ctx.issuer || claims.tenant_id !== ctx.tenantId) return false
  if (!finite(exp) || !finite(iat) || !finite(nbf)) return false
  if (now > exp + ACCESS_TOKEN_CLOCK_TOLERANCE_SEC) return false
  if (now + ACCESS_TOKEN_CLOCK_TOLERANCE_SEC < nbf) return false
  if (now + ACCESS_TOKEN_CLOCK_TOLERANCE_SEC < iat) return false
  if (typeof claims.client_id !== 'string' || claims.client_id === '') return false
  if (typeof claims.sub !== 'string' || claims.sub === '') return false
  return typeof claims.jti === 'string' && claims.jti !== ''
}

type VerifiedAccessClaims = JwtClaims & { sub: string; jti: string; exp: number; client_id: string }

// null: not a valid ML-DSA-65 access token of this Tenant, human or machine. Throws server_error on
// verifier failure.
export async function verifyMlDsaAccessJwt(
  ctx: TenantContext,
  token: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedAccessClaims | null> {
  const segments = decodeSegments(token)
  if (!segments || !isRecord(segments.header) || !isRecord(segments.payload)) return null
  const material = verifyingKey(ctx, segments.header)
  if (!material) return null
  if (!(await signatureValid(material, segments))) return null
  if (!claimsValid(ctx, segments.payload, now)) return null
  return segments.payload as VerifiedAccessClaims
}

// Machine (client_credentials) tokens only: sub must equal client_id.
export async function verifyMlDsaAccessToken(
  ctx: TenantContext,
  token: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedAccessClaims | null> {
  const claims = await verifyMlDsaAccessJwt(ctx, token, now)
  return claims && claims.sub === claims.client_id ? claims : null
}
