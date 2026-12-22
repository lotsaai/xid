import { verifyXidJwt, type XidJwtError } from '@xid-kit/core'
import { isOrganizationMembershipRole, type AccessTokenClaims, type Result } from '@xid-kit/types'

import { AppError } from './errors'
import type { JwtKey } from './jwks'
import { toVerifyKeySet } from './jwks'

export type VerifyTokenError = XidJwtError | 'invalid_org_role'

export type VerifyTokenOptions = {
  jwtKey: JwtKey
  issuer: string
  audience: string
  authorizedParties?: readonly string[]
  clockToleranceSec?: number
  now?: number
}

function checkAuthorizedParties(
  claims: AccessTokenClaims,
  authorizedParties: readonly string[] | undefined,
): boolean {
  if (!authorizedParties || authorizedParties.length === 0) {
    return true
  }
  return typeof claims.azp === 'string' && authorizedParties.includes(claims.azp)
}

export async function verifyToken(
  token: string,
  options: VerifyTokenOptions,
): Promise<Result<AccessTokenClaims, VerifyTokenError>> {
  if (!options.jwtKey) {
    throw new AppError(
      'missing_jwt_key',
      'verifyToken requires jwtKey for networkless verification',
    )
  }

  const verified = await verifyXidJwt(token, (kid) => toVerifyKeySet(options.jwtKey, kid), {
    kind: 'access',
    now: options.now,
    clockToleranceSec: options.clockToleranceSec,
    issuer: options.issuer,
    audience: options.audience,
  })
  if (!verified.ok) return verified
  const { org_role } = verified.value
  if (org_role !== undefined && !isOrganizationMembershipRole(org_role)) {
    return { ok: false, error: 'invalid_org_role' }
  }
  const claims = verified.value as AccessTokenClaims
  if (!checkAuthorizedParties(claims, options.authorizedParties)) {
    return { ok: false, error: 'azp_mismatch' }
  }

  return { ok: true, value: claims }
}
