// Online verification of XID ML-DSA-65 access tokens (human and machine) for /introspect, /revoke,
// /userinfo and token exchange, of XID ML-DSA-65 ID tokens for token exchange and the /end_session
// id_token_hint, and of XID ML-DSA-65 one-time link tokens.
// The protected header only selects the lane; trust comes from the TenantContext PQ public key that
// is exactly active or retiring, native Web Crypto, and the signed claims. No network keys, no
// private keys, no fallback to the classical lane. Signing settings are not consulted.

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
import { ISSUER_JWT_CLOCK_TOLERANCE_SEC } from '../../lib/ttl'

// Clock tolerance shared by both lanes; denylist rows must outlive exp by at least this much.
export const ACCESS_TOKEN_CLOCK_TOLERANCE_SEC = ISSUER_JWT_CLOCK_TOLERANCE_SEC

// Both lanes accept a token while floor(now / 1000) <= exp + tolerance, so until (exp + 61) * 1000.
// A row whose expires_at is the token exp in ms still matters while expires_at > this cutoff: bulk
// revocation copies exactly those rows and the hourly denylist cleanup deletes only the rest.
export function accessTokenAcceptanceCutoffMs(nowMs: number): number {
  return nowMs - (ACCESS_TOKEN_CLOCK_TOLERANCE_SEC + 1) * 1000
}

const ML_DSA = { name: PQ_SIGNING_ALG } as const
const HEADER_MEMBERS = new Set(['alg', 'kid', 'typ'])
const ACCESS_TOKEN_TYPS = new Set(['at+jwt', 'application/at+jwt'])
const ID_TOKEN_TYPS = new Set(['JWT'])
// Explicit type so a link token never reads as an ID or access token, nor the reverse (RFC 8725 3.11).
export const LINK_TOKEN_TYP = 'xid-link+jwt'
const LINK_TOKEN_TYPS = new Set([LINK_TOKEN_TYP])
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

function verifyingKey(
  ctx: TenantContext,
  header: Record<string, unknown>,
  typs: ReadonlySet<string>,
) {
  if (Object.keys(header).some((member) => !HEADER_MEMBERS.has(member))) return undefined
  if (header.alg !== PQ_SIGNING_ALG || typeof header.kid !== 'string') return undefined
  if (typeof header.typ !== 'string' || !typs.has(header.typ)) return undefined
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

function nonEmpty(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}

function notBefore(value: unknown, now: number): boolean {
  return finite(value) && now + ACCESS_TOKEN_CLOCK_TOLERANCE_SEC >= value
}

function expired(exp: number, now: number): boolean {
  return now > exp + ACCESS_TOKEN_CLOCK_TOLERANCE_SEC
}

// Everything but expiry: issuer, Tenant, finite exp, iat not in the future, sub and jti.
function boundClaimsValid(
  ctx: TenantContext,
  claims: Record<string, unknown>,
  now: number,
): boolean {
  if (claims.iss !== ctx.issuer || claims.tenant_id !== ctx.tenantId) return false
  if (!finite(claims.exp) || !notBefore(claims.iat, now)) return false
  return nonEmpty(claims.sub) && nonEmpty(claims.jti)
}

function commonClaimsValid(
  ctx: TenantContext,
  claims: Record<string, unknown>,
  now: number,
): boolean {
  return boundClaimsValid(ctx, claims, now) && !expired(claims.exp as number, now)
}

function accessClaimsValid(ctx: TenantContext, claims: Record<string, unknown>, now: number) {
  if (!commonClaimsValid(ctx, claims, now) || !notBefore(claims.nbf, now)) return false
  return nonEmpty(claims.client_id)
}

// An XID ID token names one client: aud is that client as a single string, equal to azp.
function idClaimsValid(
  ctx: TenantContext,
  claims: Record<string, unknown>,
  now: number,
  allowExpired = false,
) {
  const bound = allowExpired
    ? boundClaimsValid(ctx, claims, now)
    : commonClaimsValid(ctx, claims, now)
  if (!bound) return false
  if ('nbf' in claims && !notBefore(claims.nbf, now)) return false
  if ('client_id' in claims) return false
  return nonEmpty(claims.aud) && claims.aud === claims.azp
}

async function verifiedPayload(
  ctx: TenantContext,
  token: string,
  typs: ReadonlySet<string>,
): Promise<Record<string, unknown> | null> {
  const segments = decodeSegments(token)
  if (!segments || !isRecord(segments.header) || !isRecord(segments.payload)) return null
  const material = verifyingKey(ctx, segments.header, typs)
  if (!material) return null
  if (!(await signatureValid(material, segments))) return null
  return segments.payload
}

type VerifiedAccessClaims = JwtClaims & { sub: string; jti: string; exp: number; client_id: string }

// null: not a valid ML-DSA-65 access token of this Tenant, human or machine. Throws server_error on
// verifier failure.
export async function verifyMlDsaAccessJwt(
  ctx: TenantContext,
  token: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedAccessClaims | null> {
  const payload = await verifiedPayload(ctx, token, ACCESS_TOKEN_TYPS)
  if (!payload || !accessClaimsValid(ctx, payload, now)) return null
  return payload as VerifiedAccessClaims
}

type VerifiedIdClaims = JwtClaims & { sub: string; jti: string; exp: number; aud: string }

// null: not a valid ML-DSA-65 ID token of this Tenant. Throws server_error on verifier failure.
export async function verifyMlDsaIdJwt(
  ctx: TenantContext,
  token: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedIdClaims | null> {
  const payload = await verifiedPayload(ctx, token, ID_TOKEN_TYPS)
  if (!payload || !idClaimsValid(ctx, payload, now)) return null
  return payload as VerifiedIdClaims
}

// The /end_session id_token_hint: the ID token check without exp, because RP-initiated logout
// allows an expired hint. null: not an ML-DSA-65 ID token of this Tenant.
export async function verifyMlDsaIdTokenHint(
  ctx: TenantContext,
  token: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedIdClaims | null> {
  const payload = await verifiedPayload(ctx, token, ID_TOKEN_TYPS)
  if (!payload || !idClaimsValid(ctx, payload, now, true)) return null
  return payload as VerifiedIdClaims
}

export type VerifiedLinkClaims = JwtClaims & { sub: string; jti: string; exp: number }

// expired only for a token whose signature, header, issuer, Tenant and other times all verify.
export type MlDsaLinkVerification =
  | { ok: true; payload: VerifiedLinkClaims }
  | { ok: false; reason: 'invalid' | 'expired' }

// An XID one-time link token (password reset, Email verification, invitation Email claim, magic
// link). Purpose-specific claims stay with each flow. Throws server_error on verifier failure.
export async function verifyMlDsaLinkJwt(
  ctx: TenantContext,
  token: string,
  now: number = Math.floor(Date.now() / 1000),
): Promise<MlDsaLinkVerification> {
  const payload = await verifiedPayload(ctx, token, LINK_TOKEN_TYPS)
  if (!payload || !boundClaimsValid(ctx, payload, now)) return { ok: false, reason: 'invalid' }
  if ('nbf' in payload && !notBefore(payload.nbf, now)) return { ok: false, reason: 'invalid' }
  if (expired(payload.exp as number, now)) return { ok: false, reason: 'expired' }
  return { ok: true, payload: payload as VerifiedLinkClaims }
}

// Verified confirmation of a sender-constrained token: DPoP cnf.jkt (RFC 9449 6) or mTLS
// cnf['x5t#S256'] (RFC 8705 3.1). undefined: unbound. null: a cnf that is not exactly one of the
// bindings this issuer writes, which must never read as unbound.
export type Confirmation = { jkt: string } | { 'x5t#S256': string }

// RFC 8705 3.1 x5t#S256 as /token signs it: unpadded base64url of exactly 32 digest bytes.
const X5T_S256 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/

export function confirmationOf(payload: Record<string, unknown>): Confirmation | null | undefined {
  if (!('cnf' in payload)) return undefined
  const cnf = payload.cnf
  if (!isRecord(cnf)) return null
  const members = Object.entries(cnf)
  if (members.length !== 1) return null
  const [member, value] = members[0] as [string, unknown]
  if (!nonEmpty(value)) return null
  if (member === 'jkt') return { jkt: value }
  if (member === 'x5t#S256' && X5T_S256.test(value)) return { 'x5t#S256': value }
  return null
}
