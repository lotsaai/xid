import { base64UrlDecode, base64UrlEncode, toBufferSource, type JwtClaims } from '@xid-kit/crypto'
import type { Result } from '@xid-kit/types'

const ALG = 'ML-DSA-65' as const
const ALGORITHM = { name: ALG }
const encoder = new TextEncoder()
const decoder = new TextDecoder()
const headerMembers = new Set(['alg', 'kid', 'typ'])
const jwkMembers = new Set(['alg', 'kid', 'kty', 'pub', 'use', 'key_ops', 'ext'])

export type XidPublicJwk = {
  readonly kty: 'AKP'
  readonly alg: typeof ALG
  readonly kid: string
  readonly pub: string
  readonly use?: 'sig'
  readonly key_ops?: readonly ['verify']
  readonly ext?: boolean
}

export type XidVerifyKey = {
  readonly kid: string
  readonly alg: typeof ALG
  readonly publicKey: CryptoKey
}
export type XidKeySet = { readonly keys: readonly (XidPublicJwk | XidVerifyKey)[] }
export type XidJwtError =
  | 'malformed'
  | 'unsupported_alg'
  | 'typ_mismatch'
  | 'unknown_kid'
  | 'invalid_key'
  | 'bad_signature'
  | 'verifier_unavailable'
  | 'invalid_claims'
  | 'expired'
  | 'not_yet_valid'
  | 'issued_in_future'
  | 'issuer_mismatch'
  | 'audience_mismatch'
  | 'azp_mismatch'

export function isXidRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function isNonemptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0
}

function decodeSegment(segment: string): Uint8Array {
  const decoded = base64UrlDecode(segment)
  if (!segment || base64UrlEncode(decoded) !== segment) throw new Error('Invalid base64url')
  return decoded
}

function decodeJson(segment: string): unknown {
  const text = decoder.decode(decodeSegment(segment))
  if (base64UrlEncode(encoder.encode(text)) !== segment) throw new Error('Invalid JWT UTF-8')
  return JSON.parse(text)
}

function isPublicJwk(value: unknown): value is XidPublicJwk {
  if (!isXidRecord(value) || Object.keys(value).some((key) => !jwkMembers.has(key))) return false
  const { kty, alg, kid, pub, use, key_ops, ext } = value
  if (
    kty !== 'AKP' ||
    alg !== ALG ||
    !isNonemptyString(kid) ||
    typeof pub !== 'string' ||
    pub.length !== 2603 ||
    (use !== undefined && use !== 'sig') ||
    (key_ops !== undefined &&
      (!Array.isArray(key_ops) || key_ops.length !== 1 || key_ops[0] !== 'verify')) ||
    (ext !== undefined && typeof ext !== 'boolean')
  )
    return false
  try {
    return decodeSegment(pub).length === 1952
  } catch {
    return false
  }
}

export function readXidJwks(document: unknown): XidKeySet {
  if (!isXidRecord(document) || !Array.isArray(document.keys)) throw new Error('Invalid XID JWKS')
  const keys: XidPublicJwk[] = []
  const kids = new Set<string>()
  for (const candidate of document.keys) {
    if (!isXidRecord(candidate) || candidate.alg !== ALG) continue
    if (!isPublicJwk(candidate) || kids.has(candidate.kid))
      throw new Error('Invalid XID signing key')
    kids.add(candidate.kid)
    keys.push(candidate)
  }
  if (!keys.length) throw new Error('XID JWKS has no ML-DSA-65 signing keys')
  return { keys }
}

type VerifyPolicy = {
  kind: 'id' | 'access'
  issuer: string
  audience: string
  now?: number
  clockToleranceSec?: number
}

type Header = { alg: typeof ALG; kid: string; typ: string }

function err(reason: XidJwtError): Result<never, XidJwtError> {
  return { ok: false, error: reason }
}

function numericDate(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

function claimError(claims: JwtClaims, options: VerifyPolicy): XidJwtError | undefined {
  const { sub, aud, exp, iat, nbf, sid, client_id, tenant_id, jti, scope, azp } = claims
  const audiences = Array.isArray(aud) ? aud : [aud]
  const now = options.now ?? Math.floor(Date.now() / 1000)
  const tolerance = options.clockToleranceSec ?? 60
  if (
    !isNonemptyString(sub) ||
    !audiences.length ||
    !audiences.every(isNonemptyString) ||
    !numericDate(exp) ||
    !numericDate(iat) ||
    exp <= iat ||
    ((options.kind === 'access' || nbf !== undefined) && (!numericDate(nbf) || nbf >= exp)) ||
    (sid !== undefined && !isNonemptyString(sid)) ||
    !numericDate(now) ||
    !numericDate(tolerance) ||
    tolerance < 0
  )
    return 'invalid_claims'
  if (options.kind === 'access') {
    if (![client_id, tenant_id, jti].every(isNonemptyString) || typeof scope !== 'string') {
      return 'invalid_claims'
    }
    if (azp !== undefined && azp !== client_id) return 'azp_mismatch'
  }
  if (!isNonemptyString(options.issuer) || claims.iss !== options.issuer) return 'issuer_mismatch'
  if (!isNonemptyString(options.audience) || !audiences.includes(options.audience))
    return 'audience_mismatch'
  if (now > exp + tolerance) return 'expired'
  if (nbf !== undefined && now + tolerance < nbf) return 'not_yet_valid'
  if (now + tolerance < iat) return 'issued_in_future'
  return undefined
}

async function verificationKey(key: XidPublicJwk | XidVerifyKey): Promise<CryptoKey | undefined> {
  if ('publicKey' in key) {
    const { publicKey } = key
    return key.alg === ALG &&
      publicKey?.type === 'public' &&
      publicKey.algorithm.name === ALG &&
      publicKey.usages.length === 1 &&
      publicKey.usages[0] === 'verify'
      ? publicKey
      : undefined
  }
  if (!isPublicJwk(key)) return undefined
  return crypto.subtle.importKey(
    'jwk',
    { kty: key.kty, alg: key.alg, pub: key.pub } as JsonWebKey,
    ALGORITHM,
    false,
    ['verify'],
  )
}

/** Verify XID-issued JWTs only. Resolve keys from caller trust configuration, never from the JWT. */
export async function verifyXidJwt(
  token: string,
  keyForKid: (kid: string) => Promise<XidKeySet>,
  options: VerifyPolicy,
): Promise<Result<JwtClaims, XidJwtError>> {
  const [protectedHeader, payload, encodedSignature, extra] = token.split('.')
  if (extra !== undefined || !protectedHeader || !payload || !encodedSignature)
    return err('malformed')
  let header: Header
  let claims: JwtClaims
  let signature: Uint8Array
  try {
    const raw: unknown = decodeJson(protectedHeader)
    if (
      !isXidRecord(raw) ||
      !isNonemptyString(raw.kid) ||
      Object.keys(raw).some((name) => !headerMembers.has(name))
    )
      return err('malformed')
    if (raw.alg !== ALG) return err('unsupported_alg')
    const allowedTypes = options.kind === 'id' ? ['JWT'] : ['at+jwt', 'application/at+jwt']
    if (typeof raw.typ !== 'string' || !allowedTypes.includes(raw.typ)) return err('typ_mismatch')
    header = { alg: ALG, kid: raw.kid, typ: raw.typ }
    if (encodedSignature.length !== 4412) return err('malformed')
    signature = decodeSegment(encodedSignature)
    const decoded: unknown = decodeJson(payload)
    if (!isXidRecord(decoded)) return err('malformed')
    claims = decoded
  } catch {
    return err('malformed')
  }
  const { keys } = await keyForKid(header.kid)
  const matches = keys.filter((key) => key.kid === header.kid && key.alg === ALG)
  if (matches.length === 0) return err('unknown_kid')
  if (matches.length !== 1) return err('invalid_key')
  try {
    const publicKey = await verificationKey(matches[0]!)
    if (!publicKey) return err('invalid_key')
    if (
      !(await crypto.subtle.verify(
        ALGORITHM,
        publicKey,
        toBufferSource(signature),
        encoder.encode(`${protectedHeader}.${payload}`),
      ))
    )
      return err('bad_signature')
  } catch {
    return err('verifier_unavailable')
  }
  const reason = claimError(claims, options)
  return reason ? err(reason) : { ok: true, value: claims }
}
