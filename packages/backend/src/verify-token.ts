import { verifyXidJwt, type XidJwtError } from '@xid-kit/core'
import { isOrganizationMembershipRole, type AccessTokenClaims, type Result } from '@xid-kit/types'

import { AppError } from './errors'
import type { JwtKey } from './jwks'
import { toVerifyKeySet } from './jwks'

export type VerifyTokenError = XidJwtError | 'azp_mismatch' | 'invalid_org_role'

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
  const { client_id, tenant_id, jti, scope, org_role, azp } = verified.value
  if (
    typeof scope !== 'string' ||
    [client_id, tenant_id, jti].some((value) => typeof value !== 'string' || !value)
  ) {
    return { ok: false, error: 'invalid_claims' }
  }
  if (org_role !== undefined && !isOrganizationMembershipRole(org_role)) {
    return { ok: false, error: 'invalid_org_role' }
  }
  const claims = verified.value as AccessTokenClaims
  if (
    (azp !== undefined && azp !== client_id) ||
    !checkAuthorizedParties(claims, options.authorizedParties)
  ) {
    return { ok: false, error: 'azp_mismatch' }
  }

  return { ok: true, value: claims }
}
