// Atomic reset-token redemption: consume the token, write the new password (old hash to history)
// and revoke old D1 credentials in one D1 batch. Every statement requires that the user is still
// active and the recipient email bound at issuance is still attached to that user/tenant; if any of
// this changes concurrently after the precheck, the whole batch is a no-op (token unconsumed,
// password unchanged, credentials kept). A mid-batch failure rolls back the whole D1 transaction. A
// password written concurrently after the precheck is also moved to history before it is replaced.
// A successful redemption also consumes the user's other unused reset links. SessionDO revoke-all
// runs afterwards: session reads check both D1 status and the DO, so if the DO call fails the old
// sessions are already cut off in D1.

import { sha256Hex } from '@xid-kit/crypto'
import { createTenantDb, schema } from '@xid-kit/db'
import { and, eq } from 'drizzle-orm'
import { AppError } from '../lib/errors'
import { sessionDoRevokeAll } from '../lib/session'
import { userCredentialRevocationStatements } from '../lib/revoke-user-credentials'
import type { TenantVar } from '../lib/types'
import { constantTimeEqualStr } from '../auth/otp'

const RESET_PURPOSE = 'password_reset'

export type BoundResetEmail = { id: string; email: string }

// The recipient email row bound at issuance (email_id) must still belong to this user (same tenant)
// and match the address hash. The row is looked up by id; the user's emails are never enumerated.
// Row removed, re-added (new row id) or moved to another user, or a legacy link without email_id ->
// token_invalid (fail closed).
export async function resolveBoundResetEmail(
  db: ReturnType<typeof createTenantDb>,
  userId: string,
  binding: { emailId: string | null; emailHash: string | null },
): Promise<BoundResetEmail> {
  const { emailId, emailHash } = binding
  if (!emailId || !emailHash) throw new AppError('token_invalid')
  const row = await db.userEmails.findOne(
    and(eq(schema.userEmails.id, emailId), eq(schema.userEmails.userId, userId)),
  )
  if (!row || row.userId !== userId) throw new AppError('token_invalid')
  const hash = await sha256Hex(row.email.trim().toLowerCase())
  if (!constantTimeEqualStr(hash, emailHash)) throw new AppError('token_invalid')
  return { id: row.id, email: row.email }
}

export type RedeemResetInput = {
  tokenHash: string
  userId: string
  boundEmail: BoundResetEmail
  password: { hash: string; pepperVersion: number; reuseTag: string }
  nowMs?: number
}

type Guard = { sql: string; binds: readonly unknown[] }

// Token unconsumed and unexpired + user active + recipient email still bound. Every write in the
// batch depends on it, and the consume statements run last: earlier statements in the same
// transaction see the same snapshot, and a concurrent redemption sees consumed_at set once this
// transaction commits, so its whole batch is a no-op.
function redeemablePrecondition(tenantId: string, input: RedeemResetInput, now: number): Guard {
  return {
    sql: `EXISTS (
        SELECT 1 FROM password_reset_tokens
         WHERE tenant_id = ? AND token_hash = ? AND user_id = ? AND purpose = '${RESET_PURPOSE}'
           AND consumed_at IS NULL AND expires_at > ?
      )
      AND EXISTS (
        SELECT 1 FROM users
         WHERE tenant_id = ? AND id = ? AND status = 'active' AND deleted_at IS NULL
      )
      AND EXISTS (
        SELECT 1 FROM user_emails
         WHERE tenant_id = ? AND id = ? AND user_id = ? AND email = ?
      )`,
    binds: [
      tenantId,
      input.tokenHash,
      input.userId,
      now,
      tenantId,
      input.userId,
      tenantId,
      input.boundEmail.id,
      input.userId,
      input.boundEmail.email,
    ],
  }
}

function consumeStatements(
  env: Env,
  tenantId: string,
  input: RedeemResetInput,
  ctx: { guard: Guard; now: number },
): D1PreparedStatement[] {
  return [
    env.DB.prepare(
      `UPDATE password_reset_tokens
          SET consumed_at = ?
        WHERE tenant_id = ? AND user_id = ? AND purpose = '${RESET_PURPOSE}'
          AND token_hash != ? AND consumed_at IS NULL AND ${ctx.guard.sql}`,
    ).bind(ctx.now, tenantId, input.userId, input.tokenHash, ...ctx.guard.binds),
    env.DB.prepare(
      `UPDATE password_reset_tokens
          SET consumed_at = ?
        WHERE tenant_id = ? AND token_hash = ? AND user_id = ? AND ${ctx.guard.sql}`,
    ).bind(ctx.now, tenantId, input.tokenHash, input.userId, ...ctx.guard.binds),
  ]
}

function passwordStatements(
  env: Env,
  tenantId: string,
  input: RedeemResetInput,
  ctx: { guard: Guard; now: number },
): D1PreparedStatement[] {
  const { guard, now } = ctx
  const { userId, password } = input
  return [
    env.DB.prepare(
      `INSERT INTO password_history (id, tenant_id, user_id, hash, reuse_tag, created_at)
       SELECT ?, tenant_id, user_id, hash, reuse_tag, ?
         FROM passwords
        WHERE tenant_id = ? AND user_id = ? AND ${guard.sql}`,
    ).bind(crypto.randomUUID(), now, tenantId, userId, ...guard.binds),
    env.DB.prepare(
      `UPDATE passwords
          SET hash = ?, algo = 'argon2id', pepper_version = ?, reuse_tag = ?, breached = 0,
              updated_at = ?
        WHERE tenant_id = ? AND user_id = ? AND ${guard.sql}`,
    ).bind(
      password.hash,
      password.pepperVersion,
      password.reuseTag,
      now,
      tenantId,
      userId,
      ...guard.binds,
    ),
    env.DB.prepare(
      `INSERT INTO passwords (
         id, tenant_id, user_id, hash, algo, pepper_version, reuse_tag, breached,
         created_at, updated_at
       ) SELECT ?, ?, ?, ?, 'argon2id', ?, ?, 0, ?, ?
        WHERE ${guard.sql}
          AND NOT EXISTS (SELECT 1 FROM passwords WHERE tenant_id = ? AND user_id = ?)`,
    ).bind(
      crypto.randomUUID(),
      tenantId,
      userId,
      password.hash,
      password.pepperVersion,
      password.reuseTag,
      now,
      now,
      ...guard.binds,
      tenantId,
      userId,
    ),
  ]
}

function changes(result: D1Result<unknown> | undefined): number {
  return result?.meta.changes ?? 0
}

// Returns whether the user already had a password. A lost concurrent redemption or a state change
// after the precheck -> token_invalid with no writes.
export async function redeemResetToken(
  env: Env,
  tenant: TenantVar,
  input: RedeemResetInput,
): Promise<{ hadPassword: boolean }> {
  const now = input.nowMs ?? Date.now()
  const tenantId = tenant.tenantId
  const guard = redeemablePrecondition(tenantId, input, now)
  const statements = [
    ...passwordStatements(env, tenantId, input, { guard, now }),
    ...userCredentialRevocationStatements(env, tenant, input.userId, { nowMs: now, guard }),
    ...consumeStatements(env, tenantId, input, { guard, now }),
  ]
  const results = await env.DB.batch(statements)
  if (changes(results[statements.length - 1]) !== 1) throw new AppError('token_invalid')
  await sessionDoRevokeAll(env, input.userId)
  return { hadPassword: changes(results[0]) > 0 }
}
