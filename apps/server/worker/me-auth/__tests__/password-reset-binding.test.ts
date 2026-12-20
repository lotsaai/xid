// Reset links bind to the recipient user_emails row id at issuance. Real migrated SQLite D1:
// issuance signs email_id, redemption looks that row up directly, and removing the Email then
// enrolling the same address again (a new row) makes the old link fail closed with zero writes.

import { createTenantDb } from '@xid-kit/db'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { makeDb } from '../../v1/__tests__/console-fixtures'
import { verifyResetToken } from '../../auth/password'
import type { TenantVar } from '../../lib/types'
import { issuePasswordResetToken } from '../password-reset-token'
import { redeemResetToken, resolveBoundResetEmail } from '../password-reset-redeem'

const ISSUER = 'https://acme.xid.dev'
const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
  'sign',
  'verify',
])

vi.mock('../../oidc/shared', () => ({
  loadActiveSigner: async () => ({ kid: 'kid-1', alg: 'ES256', privateKey: keys.privateKey }),
}))

type SqliteD1 = ReturnType<typeof makeDb>

const TENANT = { tenantId: 'org_a', issuer: ISSUER } as TenantVar
const VERIFY_KEYS = { keys: [{ kid: 'kid-1', alg: 'ES256' as const, publicKey: keys.publicKey }] }

function seed(d1: SqliteD1) {
  const db = d1.database
  db.prepare(
    `INSERT INTO users (id, tenant_id, status, created_at, updated_at)
     VALUES ('user-1', 'org_a', 'active', 1000, 1000)`,
  ).run()
  db.prepare(
    `INSERT INTO user_emails (id, tenant_id, user_id, email, created_at, updated_at)
     VALUES ('email-1', 'org_a', 'user-1', 'user@example.com', 1000, 1000)`,
  ).run()
  db.prepare(
    `INSERT INTO passwords (id, tenant_id, user_id, hash, pepper_version, reuse_tag, created_at, updated_at)
     VALUES ('pw-1', 'org_a', 'user-1', '$old', 1, 'tag-old', 1000, 1000)`,
  ).run()
}

function reEnroll(d1: SqliteD1) {
  d1.database.prepare(`DELETE FROM user_emails WHERE id = 'email-1'`).run()
  d1.database
    .prepare(
      `INSERT INTO user_emails (id, tenant_id, user_id, email, created_at, updated_at)
       VALUES ('email-2', 'org_a', 'user-1', 'user@example.com', 2000, 2000)`,
    )
    .run()
}

describe('reset link email row binding', () => {
  let d1: SqliteD1
  let env: Env

  beforeEach(() => {
    d1 = makeDb()
    const fetch = vi.fn(async () => new Response('{}', { status: 200 }))
    env = {
      DB: d1 as unknown as D1Database,
      KEK: 'unused',
      AUDIT_QUEUE: { send: vi.fn(async () => undefined) },
      SESSION_REVOCATION: { idFromName: (name: string) => name, get: () => ({ fetch }) },
    } as unknown as Env
    seed(d1)
  })

  afterEach(() => d1.close())

  async function issue(email = 'User@Example.com') {
    const db = createTenantDb(env.DB, TENANT)
    const { token } = await issuePasswordResetToken({
      env,
      tenant: TENANT,
      db,
      userId: 'user-1',
      email,
    })
    const verified = await verifyResetToken(token, VERIFY_KEYS, {
      expectedIssuer: ISSUER,
      expectedTenantId: 'org_a',
    })
    if (!verified.ok) throw new Error('reset token did not verify')
    return { db, token, context: verified.context }
  }

  it('signs the recipient row id and resolves that row on redemption', async () => {
    const { db, context } = await issue()

    expect(context.emailId).toBe('email-1')
    await expect(resolveBoundResetEmail(db, 'user-1', context)).resolves.toEqual({
      id: 'email-1',
      email: 'user@example.com',
    })
  })

  it('refuses to issue when the address is not bound to the user', async () => {
    const db = createTenantDb(env.DB, TENANT)

    await expect(
      issuePasswordResetToken({
        env,
        tenant: TENANT,
        db,
        userId: 'user-1',
        email: 'x@example.com',
      }),
    ).rejects.toMatchObject({ code: 'invalid_request' })
    expect(d1.database.prepare(`SELECT COUNT(*) AS n FROM password_reset_tokens`).get()?.n).toBe(0)
  })

  it('rejects an old link after the email is removed and the same address re-enrolled', async () => {
    const { db, context } = await issue()
    reEnroll(d1)

    await expect(resolveBoundResetEmail(db, 'user-1', context)).rejects.toMatchObject({
      code: 'token_invalid',
    })
    // Even a caller that skipped the lookup cannot commit with the stale row binding.
    const tokenHash = (
      d1.database.prepare(`SELECT token_hash FROM password_reset_tokens`).get() as {
        token_hash: string
      }
    ).token_hash
    await expect(
      redeemResetToken(env, TENANT, {
        tokenHash,
        userId: 'user-1',
        boundEmail: { id: 'email-1', email: 'user@example.com' },
        password: { hash: '$new', pepperVersion: 1, reuseTag: 'tag-new' },
      }),
    ).rejects.toMatchObject({ code: 'token_invalid' })
    expect(d1.database.prepare(`SELECT hash FROM passwords`).get()?.hash).toBe('$old')
    expect(
      d1.database.prepare(`SELECT consumed_at FROM password_reset_tokens`).get()?.consumed_at,
    ).toBeNull()

    const fresh = await issue()
    expect(fresh.context.emailId).toBe('email-2')
    await expect(resolveBoundResetEmail(fresh.db, 'user-1', fresh.context)).resolves.toEqual({
      id: 'email-2',
      email: 'user@example.com',
    })
  })

  it('does not resolve the row id from another tenant', async () => {
    const { context } = await issue()
    const otherTenantDb = createTenantDb(env.DB, { tenantId: 'org_b' } as TenantVar)

    await expect(resolveBoundResetEmail(otherTenantDb, 'user-1', context)).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })

  it('fails closed for a legacy link without email_id', async () => {
    const { db, context } = await issue()

    await expect(
      resolveBoundResetEmail(db, 'user-1', { ...context, emailId: null }),
    ).rejects.toMatchObject({ code: 'token_invalid' })
  })
})
