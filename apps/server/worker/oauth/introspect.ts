// /introspect - RFC7662 Token Introspection
// 仅 confidential client 或受信 resource server 可调用。
// 支持 access token(JWT 校验)和 refresh token(D1 hash 查询)。
// 错误形状:RFC7662 2.3,client 认证失败 401 + WWW-Authenticate,其余 400 { error }。
// 见 oidc-oauth rule / docs/design/03-oidc-oauth.md endpoint 表。
// 铁律:TenantContext 从 c.get('tenant') 取;D1 查询走 @xid-kit/db 租户查询层。

import { Hono } from 'hono'
import { eq, and } from 'drizzle-orm'
import * as v from 'valibot'
import { hashRefreshToken } from '@xid-kit/protocol'
import { createTenantDb, schema } from '@xid-kit/db'
import type { TenantContext } from '@xid-kit/types'
import type { XidHonoEnv } from '../lib/types'
import { AppError } from '../lib/errors'
import { authenticateClient } from './lib/client-auth'
import { confirmationOf, verifyMlDsaAccessJwt } from './lib/pq-access-token-verify'
import { BASIC_AUTH_CHALLENGE, oauthError, oauthInvalidRequest, tokenJson } from '../oidc/shared'

const app = new Hono<XidHonoEnv>()

// inactive token 标准响应(RFC7662 2.2:inactive 只回 active=false)。
const INACTIVE = { active: false } as const

// 形状层:token 必填非空 string;hint 限 RFC7662 两个值(未知 hint 直接拒)。
const introspectFormSchema = v.object({
  token: v.pipe(v.string(), v.minLength(1)),
  token_type_hint: v.optional(v.picklist(['access_token', 'refresh_token'])),
})

app.post('/introspect', async (c) => {
  const ctx = c.get('tenant')
  const db = createTenantDb(c.env.DB, ctx)

  // client 认证(confidential only - 不接受 none/public client)。
  const clientResult = await authenticateClient(c, { requireConfidential: true })
  if (!clientResult.ok) {
    return oauthError(c, {
      status: clientResult.error.httpStatus,
      error: clientResult.error.code,
      description: clientResult.error.message,
      ...(clientResult.error.basicChallenge
        ? { extraHeaders: { 'www-authenticate': BASIC_AUTH_CHALLENGE } }
        : {}),
    })
  }
  if (!clientResult.value.firstParty) {
    return oauthError(c, {
      status: 401,
      error: 'invalid_client',
      description: 'token introspection requires a trusted first-party client',
    })
  }

  const form = await c.req.formData()
  const parsed = v.safeParse(introspectFormSchema, {
    token: form.get('token'),
    token_type_hint: form.get('token_type_hint') ?? undefined,
  })
  if (!parsed.success) return oauthInvalidRequest(c, parsed.issues)
  const input = parsed.output

  // hint 指示顺序:先按 hint 尝试,失败再尝试另一类。
  const isRefreshHint = input.token_type_hint === 'refresh_token'

  if (isRefreshHint) {
    const rt = await introspectRefreshToken(db, ctx.tenantId, input.token)
    return tokenJson(c, rt)
  }

  // 默认先尝试 access token(JWT),失败再尝 refresh token。
  // A verifier or denylist outage throws server_error here and never falls through to refresh.
  const atResult = await introspectAccessToken(db, ctx, input.token)
  if (atResult !== null) {
    return tokenJson(c, atResult)
  }

  const rt = await introspectRefreshToken(db, ctx.tenantId, input.token)
  return tokenJson(c, rt)
})

// Access token 内省:only ML-DSA-65 from a TenantContext PQ key; classical keys are never read, so a
// classical JWT is unknown even when its key is still stored or cached.
// null: not a valid, unrevoked access token of this Tenant (caller tries the refresh lane).
// Throws server_error when the PQ key or native verifier, or the denylist, is unavailable:
// reporting inactive or trying the refresh lane would hide the outage.
async function introspectAccessToken(
  db: ReturnType<typeof createTenantDb>,
  ctx: TenantContext,
  token: string,
): Promise<Record<string, unknown> | null> {
  let payload: Awaited<ReturnType<typeof verifyMlDsaAccessJwt>>
  try {
    payload = await verifyMlDsaAccessJwt(ctx, token)
  } catch (cause) {
    throw new AppError('server_error', { cause })
  }
  if (!payload) return null
  const cnf = confirmationOf(payload)
  if (cnf === null) return null
  let revoked: unknown
  try {
    revoked = await db.accessTokenRevocations.findOne(
      eq(schema.accessTokenRevocations.jti, payload.jti),
    )
  } catch (cause) {
    throw new AppError('server_error', { cause })
  }
  if (revoked) return null
  return {
    active: true,
    token_type: cnf && 'jkt' in cnf ? 'DPoP' : 'Bearer',
    iss: payload.iss,
    sub: payload.sub,
    aud: payload.aud,
    exp: payload.exp,
    iat: payload.iat,
    jti: payload.jti,
    scope: payload.scope,
    client_id: payload.client_id,
    ...(payload.sid ? { sid: payload.sid } : {}),
    ...(cnf ? { cnf } : {}),
    ...(payload.authorization_details
      ? { authorization_details: payload.authorization_details }
      : {}),
  }
}

// Refresh token 内省:SHA-256 hash 查 D1,校验 revokedAt / expiresAt。
// jkt 列在场说明签发时 DPoP 绑定(见 token-issue.ts),内省须报 DPoP + cnf。
async function introspectRefreshToken(
  db: ReturnType<typeof createTenantDb>,
  tenantId: string,
  token: string,
): Promise<typeof INACTIVE | Record<string, unknown>> {
  try {
    const tokenHash = await hashRefreshToken(token)
    const row = await db.refreshTokens.findOne(
      and(
        eq(schema.refreshTokens.tenantId, tenantId),
        eq(schema.refreshTokens.tokenHash, tokenHash),
      ),
    )
    if (!row) return INACTIVE
    if (row.revokedAt !== null) return INACTIVE
    const now = Math.floor(Date.now() / 1000)
    const expiresAtSec = Math.floor(row.expiresAt.getTime() / 1000)
    if (now > expiresAtSec) return INACTIVE
    return {
      active: true,
      token_type: row.jkt ? 'DPoP' : 'refresh_token',
      sub: row.userId,
      client_id: row.clientId,
      scope: row.scope,
      exp: expiresAtSec,
      iat: Math.floor(row.createdAt.getTime() / 1000),
      ...(row.jkt ? { cnf: { jkt: row.jkt } } : {}),
      ...(row.authorizationDetails ? { authorization_details: row.authorizationDetails } : {}),
    }
  } catch {
    return INACTIVE
  }
}

export function registerIntrospect(parent: Hono<XidHonoEnv>): void {
  parent.route('/', app)
}
