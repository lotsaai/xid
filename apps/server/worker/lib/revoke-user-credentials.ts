// 撤销用户全部登录凭据:SessionDO(真相源)-> D1 sessions(含 pending MFA)-> access token denylist
// -> refresh token family。凭据变更(重置/修改密码)和 SCIM 停用共用。
// 三条 D1 写入同一 batch:family 栅栏与 denylist 同时生效,并发轮换只能落在 batch 之前并被一起撤销。
// 带 clientId 时只撤销该应用拿到的 access / refresh token,浏览器会话不受影响(撤销应用授权)。

import type { TenantContext } from '@xid-kit/types'
import { accessTokenAcceptanceCutoffMs } from '../oauth/lib/pq-access-token-verify'
import { sessionDoRevokeAll, sessionDoRevokeAllExcept } from './session'

export async function revokeUserCredentials(
  env: Env,
  tenant: TenantContext,
  userId: string,
  options: { keepSessionId?: string; clientId?: string } = {},
): Promise<void> {
  const { keepSessionId, clientId } = options
  if (clientId) {
    await revokeClientTokens(env, tenant, { userId, clientId })
    return
  }
  if (keepSessionId) await sessionDoRevokeAllExcept(env, userId, keepSessionId)
  else await sessionDoRevokeAll(env, userId)

  await env.DB.batch(
    userCredentialRevocationStatements(env, tenant, userId, {
      nowMs: Date.now(),
      ...(keepSessionId ? { keepSessionId } : {}),
    }),
  )
}

// Optional guard: callers that batch revocation with other writes revoke only while the guard holds
// (for example, while the reset token being redeemed is still unconsumed).
export type RevocationGuard = { sql: string; binds: readonly unknown[] }

// The three D1 revocation statements (sessions, access-token denylist, refresh families); excludes
// SessionDO. For callers that must commit "write new credential + revoke old credentials"
// atomically in their own batch.
export function userCredentialRevocationStatements(
  env: Env,
  tenant: TenantContext,
  userId: string,
  options: { nowMs: number; keepSessionId?: string; guard?: RevocationGuard },
): D1PreparedStatement[] {
  const { nowMs: now, keepSessionId, guard } = options
  const guardSql = guard ? ` AND ${guard.sql}` : ''
  const guardBinds = guard?.binds ?? []
  return [
    env.DB.prepare(
      `UPDATE sessions
          SET status = 'revoked'
        WHERE tenant_id = ?
          AND user_id = ?
          AND status IN ('active', 'pending_mfa', 'pending_mfa_setup')
          AND id != ?${guardSql}`,
    ).bind(tenant.tenantId, userId, keepSessionId ?? '', ...guardBinds),
    env.DB.prepare(
      `INSERT OR IGNORE INTO access_token_revocations (
         id, tenant_id, jti, client_id, subject, expires_at, revoked_at, created_at
       ) SELECT lower(hex(randomblob(16))), tenant_id, jti, client_id, subject, expires_at, ?, ?
           FROM access_token_issuances
          WHERE tenant_id = ? AND subject = ? AND expires_at > ?${guardSql}`,
    ).bind(now, now, tenant.tenantId, userId, accessTokenAcceptanceCutoffMs(now), ...guardBinds),
    env.DB.prepare(
      `UPDATE refresh_tokens
          SET revoked_at = COALESCE(revoked_at, ?), family_revoked_at = ?
        WHERE tenant_id = ?
          AND user_id = ?
          AND family_revoked_at IS NULL${guardSql}`,
    ).bind(now, now, tenant.tenantId, userId, ...guardBinds),
  ]
}

async function revokeClientTokens(
  env: Env,
  tenant: TenantContext,
  input: { userId: string; clientId: string },
): Promise<void> {
  const now = Date.now()
  await env.DB.batch([
    env.DB.prepare(
      `INSERT OR IGNORE INTO access_token_revocations (
         id, tenant_id, jti, client_id, subject, expires_at, revoked_at, created_at
       ) SELECT lower(hex(randomblob(16))), tenant_id, jti, client_id, subject, expires_at, ?, ?
           FROM access_token_issuances
          WHERE tenant_id = ? AND subject = ? AND client_id = ? AND expires_at > ?`,
    ).bind(
      now,
      now,
      tenant.tenantId,
      input.userId,
      input.clientId,
      accessTokenAcceptanceCutoffMs(now),
    ),
    env.DB.prepare(
      `UPDATE refresh_tokens
          SET revoked_at = COALESCE(revoked_at, ?), family_revoked_at = ?
        WHERE tenant_id = ?
          AND user_id = ?
          AND client_id = ?
          AND family_revoked_at IS NULL`,
    ).bind(now, now, tenant.tenantId, input.userId, input.clientId),
  ])
}
