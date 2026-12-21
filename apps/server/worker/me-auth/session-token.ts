// POST /v1/sessions/token:取 short-lived JWT 供 networkless 验证(前端 auth-context getToken)。
// 认证:cookie session(c.get('session')/readSession),不是 sk_live Bearer(区别于 v1/sessions 列表/撤销)。
// 复用 loadPqSigner @ oidc/shared(TenantContext active ML-DSA-65 signer)+ buildAccessTokenClaims @ protocol。
// No active ML-DSA-65 key or native support -> 503 temporarily_unavailable; never a classical fallback.
// claims:sub=userId,aud/azp/client_id=issuer(first-party self),scope='openid',sid=sessionId,
// ttl=租户 token 策略 sessionTokenTtlSec(默认 60s,见 api-sdk-conventions:getToken 返回 short-lived JWT)。

import { createTenantDb } from '@xid-kit/db'
import { signMlDsaJwt } from '@xid-kit/crypto'
import { buildAccessTokenClaims } from '@xid-kit/protocol'
import type { SessionTokenResponse } from '@xid-kit/types'
import type { Context } from 'hono'
import type { XidHonoEnv } from '../lib/types'
import { normalizeIssuedAcr } from '../lib/auth-context'
import { memberActiveOrgId } from '../lib/organization-access'
import { AppError } from '../lib/errors'
import { loadPqSigner, tokenPolicyOf } from '../oidc/shared'
import { requireSession } from './shared'

export async function handleSessionToken(c: Context<XidHonoEnv>): Promise<Response> {
  const tenant = c.get('tenant')
  const session = await requireSession(c)
  const acr = normalizeIssuedAcr(session.acr)

  const [signer, activeOrgId] = await Promise.all([
    loadPqSigner(tenant, c.env.KEK),
    memberActiveOrgId(createTenantDb(c.env.DB, tenant), {
      userId: session.userId,
      activeOrgId: session.activeOrgId,
    }),
  ])
  if (!signer) throw new AppError('temporarily_unavailable')
  const now = Math.floor(Date.now() / 1000)
  const claims = buildAccessTokenClaims({
    ctx: tenant,
    subject: { userId: session.userId },
    clientId: tenant.issuer,
    scope: 'openid',
    audience: tenant.issuer,
    now,
    ttlSec: tokenPolicyOf(tenant).sessionTokenTtlSec,
    options: {
      sid: session.sessionId,
      activeOrgId,
      authContext: {
        authTime: Math.floor(session.authenticatedAt.getTime() / 1000),
        ...(acr ? { acr } : {}),
        ...(session.amr ? { amr: session.amr } : {}),
      },
      ...(session.isImpersonation && session.impersonatorUserId
        ? { act: { sub: session.impersonatorUserId } }
        : {}),
    },
  })
  const token = await signMlDsaJwt(
    { kid: signer.kid, typ: 'at+jwt', payload: claims },
    signer.privateKey,
  )

  const response: SessionTokenResponse = { token }
  return c.json(response)
}
