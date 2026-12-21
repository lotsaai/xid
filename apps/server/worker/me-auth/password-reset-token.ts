// 密码重置 / 首次设密 token:签发(JWT + DB 只存 sha256)与重置邮件入队。
// 续跑上下文(intent / continue / client_id)和收件邮箱哈希写进签名 claim,重置成功后据此回到原流程。

import { sha256Hex } from '@xid-kit/crypto'
import { createTenantDb, schema } from '@xid-kit/db'
import type { Result } from '@xid-kit/types'
import { and, eq, isNotNull, lte, or, sql } from 'drizzle-orm'
import type { HostedAuthFlowResolution } from '../../shared/hosted-auth-continuation'
import { createResetToken } from '../auth/password'
import type { ResetTokenContext } from '../auth/password'
import { recordAuthTokenIssued } from '../auth/token-audit'
import { hostedAuthOriginForTenant } from '../lib/hosted-origin'
import { enqueueTransactionalEmail } from '../lib/transactional-email'
import { AppError } from '../lib/errors'
import type { TenantVar } from '../lib/types'
import { loadActiveSigner } from '../oidc/shared'

const RESET_PURPOSE = 'password_reset'

export type ResetFlow = Pick<
  HostedAuthFlowResolution,
  'intent' | 'continuePath' | 'applicationClientId'
>

type IssueResetTokenInput = {
  env: Env
  tenant: TenantVar
  db: ReturnType<typeof createTenantDb>
  userId: string
  flow?: ResetFlow | null
  email: string
  // 'verified_primary' narrows eligibility to the authoritative primary_email_id row, verified on
  // both fields; the account portal setup-link sender uses it. Default: the general rule below.
  recipient?: 'verified_primary'
}

// The recipient row vanished or moved to another user after the caller looked it up.
type StaleRecipient = 'recipient_not_found'

// Locate the recipient email row directly by tenant + user + normalized address and sign its row id
// into the token: removing and re-adding the same address creates a new row, which invalidates old
// links. Only the current primary (verified or not) or a verified non-primary row is eligible; the
// redemption guard re-checks the same rule. No eligible row, no token.
async function resetTokenContext(
  input: IssueResetTokenInput,
): Promise<Partial<ResetTokenContext> | null> {
  const email = input.email.trim().toLowerCase()
  const { users, userEmails } = schema
  const verified = and(eq(userEmails.verified, true), eq(userEmails.verificationStatus, 'verified'))
  const primary = sql`${userEmails.id} IN (SELECT ${users.primaryEmailId} FROM ${users}
    WHERE ${users.tenantId} = ${input.tenant.tenantId} AND ${users.id} = ${input.userId})`
  const row = await input.db.userEmails.findOne(
    and(
      eq(userEmails.userId, input.userId),
      eq(userEmails.email, email),
      input.recipient === 'verified_primary' ? and(primary, verified) : or(verified, primary),
    ),
  )
  if (!row || row.userId !== input.userId) return null
  return {
    intent: input.flow?.intent ?? null,
    continuePath: input.flow?.continuePath ?? null,
    clientId: input.flow?.applicationClientId ?? null,
    emailHash: await sha256Hex(email),
    emailId: row.id,
  }
}

async function issueResetToken(
  input: IssueResetTokenInput,
): Promise<Result<{ token: string; expiresAt: Date }, StaleRecipient>> {
  const { env, tenant, db, userId } = input
  const context = await resetTokenContext(input)
  if (!context) return { ok: false, error: 'recipient_not_found' }
  const signer = await loadActiveSigner(tenant, env.KEK)
  const { token, tokenHash, expiresAt } = await createResetToken(userId, signer, {
    issuer: tenant.issuer,
    tenantId: tenant.tenantId,
    context,
  })
  await db.passwordResetTokens.hardDelete(
    and(
      eq(schema.passwordResetTokens.userId, userId),
      eq(schema.passwordResetTokens.purpose, RESET_PURPOSE),
      or(
        isNotNull(schema.passwordResetTokens.consumedAt),
        lte(schema.passwordResetTokens.expiresAt, new Date()),
      ),
    ),
  )
  await db.passwordResetTokens.insert({
    id: crypto.randomUUID(),
    tenantId: tenant.tenantId,
    userId,
    tokenHash,
    purpose: RESET_PURPOSE,
    expiresAt,
  })
  await recordAuthTokenIssued({ env, tenant, purpose: RESET_PURPOSE, userId, kid: signer.kid })
  return { ok: true, value: { token, expiresAt } }
}

export async function issuePasswordResetToken(
  input: IssueResetTokenInput,
): Promise<{ token: string; expiresAt: Date }> {
  const issued = await issueResetToken(input)
  if (!issued.ok) throw new AppError('invalid_request')
  return issued.value
}

// Enumeration-resistant senders (forgot-password) treat a stale recipient like an unknown Email.
export async function queuePasswordResetEmail(
  input: IssueResetTokenInput & { locale: string },
): Promise<Result<void, StaleRecipient>> {
  const issued = await issueResetToken(input)
  if (!issued.ok) return issued
  const { token } = issued.value
  const fragment = new URLSearchParams({ token }).toString()
  await enqueueTransactionalEmail(input.env, {
    type: 'password_reset',
    recipient: input.email,
    locale: input.locale,
    payload: {
      tenantId: input.tenant.tenantId,
      userId: input.userId,
      token,
      link: `${hostedAuthOriginForTenant(input.tenant)}/reset-password#${fragment}`,
      expires: 15,
      expiresInMin: 15,
    },
  })
  return { ok: true, value: undefined }
}

export async function sendPasswordResetEmail(
  input: IssueResetTokenInput & { locale: string },
): Promise<void> {
  const queued = await queuePasswordResetEmail(input)
  if (!queued.ok) throw new AppError('invalid_request')
}
