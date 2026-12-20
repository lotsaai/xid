// 重置 token 兑换的原子提交:消费 token + 写新密码(旧 hash 入历史)+ 撤销旧 D1 凭据在同一 D1 batch。
// 消费语句同时要求用户仍 active 且签发时的收件邮箱仍绑定在该用户/租户上;任一条件在预检之后被并发改变,
// 整批为 no-op(token 不消费、密码不变、凭据不撤销)。batch 中途失败由 D1 事务整体回滚。
// 预检后并发写入的密码同样先入历史再被替换。成功兑换同时消费该用户其它未用的重置链接。
// 之后再 revoke-all SessionDO:读 session 时 D1 status 与 DO 同时校验,DO 失败时旧 session 已被 D1 截断。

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

// 签发时绑定的收件邮箱行(email_id)必须仍属于该用户(同租户)且地址哈希一致。按行 id 直接定位,不枚举用户邮箱。
// 行被移除/重新绑定(新行 id)/转给他人,或旧链接没有 email_id -> token_invalid(fail closed)。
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

// token 未消费未过期 + 用户 active + 收件邮箱仍绑定。batch 内所有写入都以它为前提,消费语句排在最后:
// 同一事务里前面的语句看到的是同一快照;并发兑换的另一方在本事务提交后看到 consumed_at 非空,整批 no-op。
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

// 返回此前是否已有密码。并发兑换/预检后状态变化 -> token_invalid 且无任何写入。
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
