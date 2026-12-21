// POST /auth/forgot-password + /auth/reset-password。
// forgot-password:恒 200(邮箱不存在、形状错误、多组织都不泄露);identifier 匹配多个组织时逐个发信,
//   重置链接自带租户 hint。续跑上下文(client_id / continue / intent)写进 token 签名 claim。
// reset-password: verify signature -> length/HIBP/history -> user still active
//   -> recipient email still bound and allowed by policy
//   -> atomic D1 batch (single-use consume + Email proof + initial default membership + password
//      write + revoke old D1 credentials) -> SessionDO revoke-all
//   -> issue a new session and return redirectUrl from the resume context.

import { sha256Hex } from '@xid-kit/crypto'
import { createTenantDb, schema } from '@xid-kit/db'
import { defaultLandingPathFor } from '@xid-kit/types'
import { eq } from 'drizzle-orm'
import type { Context } from 'hono'
import * as v from 'valibot'
import { resolveHostedAuthFlow } from '../../shared/hosted-auth-continuation'
import { AppError } from '../lib/errors'
import { createPersistedId } from '../lib/persisted-id'
import type { TenantVar, XidHonoEnv } from '../lib/types'
import { assertActiveSessionUser, issueSession } from '../lib/session'
import { PASSWORD_AUTH_CONTEXT } from '../lib/auth-context'
import { firstIssuePath, readJsonBody, validateCredentialBody } from '../lib/validate'
import { hashPassword, passwordReuseTag, verifyResetToken } from '../auth/password'
import type { ResetTokenContext } from '../auth/password'
import { assertAcceptableNewPassword } from '../auth/new-password'
import { enforceSendRateLimit, requestIp, requestUserAgent, verifyTurnstile } from './shared'
import { resolveTokenTenant } from './token-tenant'
import { resolveEntryTenants, withTenant } from './instance-login'
import { buildVerifyKeySet } from '../oidc/shared'
import { assertMethodAllowed, assertEmailAllowed } from '../auth/hosted-policy'
import { auditPolicyDeniedError } from '../auth/hosted-audit'
import { postAuthRedirectPath, resolvePostAuthMfaGate } from '../lib/mfa-session'
import { shouldSkipDefaultMembership } from './passwordless-users'
import { queuePasswordResetEmail, type ResetFlow } from './password-reset-token'
import { redeemResetToken, resolveBoundResetEmail } from './password-reset-redeem'

const nullableString = v.optional(v.nullable(v.string()))
const forgotBodySchema = v.object({
  email: v.optional(v.string()),
  organizationId: nullableString,
  clientId: nullableString,
  intent: nullableString,
  continue: nullableString,
  turnstileToken: nullableString,
})
const resetBodySchema = v.object({
  token: v.optional(v.string()),
  password: v.optional(v.string()),
})
const NON_CREDENTIAL_FORGOT_FIELDS = new Set(['organizationId', 'clientId', 'intent', 'continue'])

type Db = ReturnType<typeof createTenantDb>

async function sendResetForTenant(
  c: Context<XidHonoEnv>,
  tenant: TenantVar,
  input: { email: string; flow: ResetFlow },
): Promise<void> {
  const { email, flow } = input
  // 限流:1/min + 5/hour per 邮箱(超限抛 rate_limited,前端唯一区分的错误)。
  await enforceSendRateLimit(c.env, `pwreset:${tenant.tenantId}`, email)
  try {
    assertMethodAllowed(tenant, 'password', 'login')
    assertEmailAllowed(tenant, email)
  } catch (error) {
    await auditPolicyDeniedError(c, error, {
      tenant,
      method: 'password',
      action: 'login',
      identifier: { type: 'email', value: email },
    })
    return
  }
  const db = createTenantDb(c.env.DB, tenant)
  const emailRow = await db.userEmails.findOne(eq(schema.userEmails.email, email))
  if (!emailRow) return
  // A recipient removed or moved after this lookup sends nothing and keeps the opaque 200.
  await queuePasswordResetEmail({
    env: c.env,
    tenant,
    db,
    userId: emailRow.userId,
    email,
    locale: c.get('locale'),
    flow,
  })
}

export async function handleForgotPassword(c: Context<XidHonoEnv>): Promise<Response> {
  const json = await readJsonBody(c)
  // 坏 JSON 与"邮箱不存在"同响应 200(枚举防护)。
  if (!json.ok) return c.json({ ok: true })
  const parsed = v.safeParse(forgotBodySchema, json.value)
  if (!parsed.success) {
    const paramName = firstIssuePath(parsed.issues)
    // email 形状失败同样静默 200;非凭证字段 422 精确映射。
    if (!NON_CREDENTIAL_FORGOT_FIELDS.has(paramName.split('.')[0] ?? ''))
      return c.json({ ok: true })
    throw new AppError('validation_failed', { httpStatus: 422, meta: { paramName } })
  }
  const body = parsed.output
  const email = (body.email ?? '').trim().toLowerCase()
  if (!email) return c.json({ ok: true })
  const flow = resolveHostedAuthFlow({
    intent: body.intent,
    continuePath: body.continue,
    applicationClientId: body.clientId,
    defaultContinuePath: defaultLandingPathFor(c.get('tenant')),
  })
  if (!flow) throw new AppError('invalid_request')
  await verifyTurnstile(body.turnstileToken, c.env, requestIp(c))
  const tenants = await resolveEntryTenants(
    c,
    { kind: 'email', value: email },
    body.organizationId,
    {
      applicationClientId: flow.applicationClientId,
    },
  )
  for (const tenant of tenants) {
    await withTenant(c, tenant, () => sendResetForTenant(c, tenant, { email, flow }))
  }
  return c.json({ ok: true })
}

// Read-only precheck that yields the exact token_invalid / token_expired code. The real single-use
// consume happens in redeemResetToken's atomic batch.
async function assertResetTokenRedeemable(
  db: Db,
  tokenHash: string,
  expectedUserId: string,
): Promise<void> {
  const row = await db.passwordResetTokens.findOne(
    eq(schema.passwordResetTokens.tokenHash, tokenHash),
  )
  // 签名有效但 DB 无记录 / 已消费 / userId 不符 -> 无效(防重放)。
  if (!row || row.consumedAt !== null || row.userId !== expectedUserId) {
    throw new AppError('token_invalid')
  }
  if (row.expiresAt.getTime() <= Date.now()) throw new AppError('token_expired')
}

function resetFlowFrom(tenant: TenantVar, context: ResetTokenContext): ResetFlow {
  const flow = resolveHostedAuthFlow({
    intent: context.intent,
    continuePath: context.continuePath,
    applicationClientId: context.clientId,
    defaultContinuePath: defaultLandingPathFor(tenant),
  })
  if (!flow) throw new AppError('token_invalid')
  return flow
}

export async function handleResetPassword(c: Context<XidHonoEnv>): Promise<Response> {
  const json = await readJsonBody(c)
  if (!json.ok) throw new AppError('token_invalid')
  // token 是凭证:形状失败与无效 token 同 token_invalid;password 形状失败 422 映射字段。
  const body = validateCredentialBody(resetBodySchema, json.value, {
    code: 'token_invalid',
    credentialFields: ['token'],
  })
  const token = body.token ?? ''
  const password = body.password ?? ''
  if (!token) throw new AppError('token_invalid')
  const tenant = await resolveTokenTenant(c, token, 'token_invalid')

  return withTenant(c, tenant, async () => {
    const verified = await verifyResetToken(token, await buildVerifyKeySet(tenant), {
      expectedIssuer: tenant.issuer,
      expectedTenantId: tenant.tenantId,
    })
    if (!verified.ok) {
      throw new AppError(verified.reason === 'expired' ? 'token_expired' : 'token_invalid')
    }
    const flow = resetFlowFrom(tenant, verified.context)

    try {
      assertMethodAllowed(tenant, 'password', 'login')
    } catch (error) {
      throw await auditPolicyDeniedError(c, error, { tenant, method: 'password', action: 'login' })
    }

    await assertAcceptableNewPassword({
      ctx: tenant,
      d1: c.env.DB,
      userId: verified.userId,
      password,
      pepperRaw: c.env.PEPPER,
      paramName: 'password',
    })

    const db = createTenantDb(c.env.DB, tenant)
    // 用户仍必须是 active non-deleted。不能先消费 token 或改密码,再由自动登录失败兜底。
    await assertActiveSessionUser(db, verified.userId)
    const tokenHash = await sha256Hex(token)
    await assertResetTokenRedeemable(db, tokenHash, verified.userId)
    // The recipient email bound at issuance must still be attached to this user and still pass the
    // current tenant email-domain policy.
    const boundEmail = await resolveBoundResetEmail(db, verified.userId, verified.context)
    try {
      assertEmailAllowed(tenant, boundEmail.email)
    } catch (error) {
      throw await auditPolicyDeniedError(c, error, {
        tenant,
        method: 'password',
        action: 'login',
        identifier: { type: 'email', value: boundEmail.email },
      })
    }
    const newHash = await hashPassword(password, c.env.PEPPER)
    // Consume the token, apply the Email proof and initial membership, write the password and
    // revoke all old sessions / access tokens / refresh families in one D1 transaction, then
    // SessionDO revoke-all; a reset implies old credentials may be compromised. Only then issue
    // this session.
    await redeemResetToken(c.env, tenant, {
      tokenHash,
      userId: verified.userId,
      boundEmail,
      password: {
        hash: newHash.hash,
        pepperVersion: newHash.pepperVersion,
        reuseTag: await passwordReuseTag(password, c.env.PEPPER),
      },
      grantDefaultMembership: !shouldSkipDefaultMembership({
        redirectAfterLogin: flow.continuePath,
        intent: flow.intent,
      }),
    })

    const returnPath = postAuthRedirectPath({
      intent: flow.intent,
      continueParam: flow.continuePath,
      fallback: defaultLandingPathFor(tenant),
    })
    const mfaGate = await resolvePostAuthMfaGate(c, tenant, {
      userId: verified.userId,
      returnPath,
      sessionAmr: PASSWORD_AUTH_CONTEXT.amr,
    })
    await issueSession(c, {
      sessionId: createPersistedId('session'),
      userId: verified.userId,
      ...(mfaGate.sessionStatus ? { status: mfaGate.sessionStatus } : {}),
      authContext: PASSWORD_AUTH_CONTEXT,
      authenticatedAt: new Date(),
      ip: requestIp(c),
      userAgent: requestUserAgent(c),
    })
    return c.json({ ok: true, redirectUrl: mfaGate.redirectUrl ?? returnPath })
  })
}
