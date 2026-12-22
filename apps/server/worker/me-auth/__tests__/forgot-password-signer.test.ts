// POST /auth/forgot-password stays opaque when the reset signer is unavailable. Real migrated SQLite
// D1 and a real ML-DSA-65 key: a matching and an unknown Email get the same 200 body whether the
// signer works, is missing, cannot be imported or fails, and a failing signer persists, audits and
// queues nothing. Administrator senders keep 503 temporarily_unavailable.

import { createTenantDb } from '@xid-kit/db'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { makeDb } from '../../v1/__tests__/console-fixtures'
import { buildTestTenant } from '../../oidc/__tests__/helpers'
import type { TenantVar } from '../../lib/types'
import { registerSessionAuthRoutes } from '../index'
import { issuePasswordResetToken } from '../password-reset-token'
import { execCtx, makeApp, makeEnv, makeTenant } from './helpers'

vi.mock('@xid-kit/i18n', () => ({ renderScopeDescription: (s: string) => s }))

const PQ = await buildTestTenant()
const OTHER = await buildTestTenant()

type SqliteD1 = ReturnType<typeof makeDb>

const TENANT = {
  ...makeTenant('org_a'),
  pqSigningKeys: PQ.ctx.pqSigningKeys,
} as unknown as TenantVar

function seed(d1: SqliteD1) {
  d1.database
    .prepare(
      `INSERT INTO users (id, tenant_id, status, created_at, updated_at)
       VALUES ('user-1', 'org_a', 'active', 1000, 1000)`,
    )
    .run()
  d1.database
    .prepare(
      `INSERT INTO user_emails (id, tenant_id, user_id, email, created_at, updated_at)
       VALUES ('email-1', 'org_a', 'user-1', 'user@example.com', 1000, 1000)`,
    )
    .run()
  d1.database.prepare(`UPDATE users SET primary_email_id = 'email-1' WHERE id = 'user-1'`).run()
}

type Signer = { tenant: TenantVar; kek: string }

const WORKING: Signer = { tenant: TENANT, kek: PQ.kekB64 }
const FAILING: [string, Signer, string][] = [
  [
    'no active ML-DSA-65 key',
    { tenant: { ...TENANT, pqSigningKeys: [] }, kek: PQ.kekB64 },
    'no_signer',
  ],
  ['a key the KEK cannot import', { tenant: TENANT, kek: OTHER.kekB64 }, 'signer_failed'],
  ['a KEK the runtime cannot decode', { tenant: TENANT, kek: '%not-base64%' }, 'signer_failed'],
]
const RECIPIENTS = [
  ['a matching Email', 'User@Example.com'],
  ['an unknown Email', 'nobody@example.com'],
] as const

describe('POST /auth/forgot-password with an unavailable reset signer', () => {
  let d1: SqliteD1
  let emailSend: ReturnType<typeof vi.fn>
  let auditSend: ReturnType<typeof vi.fn>
  let logged: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    d1 = makeDb()
    seed(d1)
    emailSend = vi.fn(async () => undefined)
    auditSend = vi.fn(async () => undefined)
    logged = vi.spyOn(console, 'error').mockImplementation(() => undefined)
  })

  afterEach(() => {
    logged.mockRestore()
    d1.close()
  })

  function env(signer: Signer): Env {
    return {
      ...makeEnv({ emailSend, auditSend }),
      DB: d1 as unknown as D1Database,
      KEK: signer.kek,
    } as Env
  }

  async function forgot(signer: Signer, email: string) {
    const app = makeApp(registerSessionAuthRoutes, { tenant: signer.tenant })
    const res = await app.request(
      '/auth/forgot-password',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      },
      env(signer),
      execCtx,
    )
    return { status: res.status, body: await res.text() }
  }

  function tokenCount(): number {
    const row = d1.database.prepare(`SELECT COUNT(*) AS n FROM password_reset_tokens`).get() as {
      n: number
    }
    return row.n
  }

  it('issues one link to a matching Email and nothing to an unknown one, with the same body', async () => {
    const matching = await forgot(WORKING, 'User@Example.com')
    expect(tokenCount()).toBe(1)
    expect(emailSend).toHaveBeenCalledOnce()
    expect(auditSend).toHaveBeenCalledOnce()

    const unknown = await forgot(WORKING, 'nobody@example.com')
    expect(tokenCount()).toBe(1)
    expect(emailSend).toHaveBeenCalledOnce()

    expect(matching).toEqual({ status: 200, body: JSON.stringify({ ok: true }) })
    expect(unknown).toEqual(matching)
    expect(logged).not.toHaveBeenCalled()
  })

  describe.each(FAILING)('with %s', (_label, signer, reason) => {
    it.each(RECIPIENTS)('answers %s with the working-signer response', async (_r, email) => {
      const expected = await forgot(WORKING, 'nobody@example.com')

      await expect(forgot(signer, email)).resolves.toEqual(expected)
      expect(tokenCount()).toBe(0)
      expect(emailSend).not.toHaveBeenCalled()
      expect(auditSend).not.toHaveBeenCalled()
    })

    it('logs the failure for a matching Email without the Email, user id or token', async () => {
      await forgot(signer, 'User@Example.com')

      expect(logged).toHaveBeenCalledOnce()
      const entry = logged.mock.calls[0]?.[0] as Record<string, unknown>
      expect(entry).toMatchObject({
        event: 'password_reset.signer_unavailable',
        severity: 'error',
        component: 'password_reset',
        operation: 'sign',
        reason,
      })
      const text = JSON.stringify(logged.mock.calls)
      for (const secret of ['user@example.com', 'User@Example.com', 'user-1', 'email-1'])
        expect(text).not.toContain(secret)
    })

    it('rejects an administrator sender with 503 temporarily_unavailable and stores nothing', async () => {
      const e = env(signer)
      await expect(
        issuePasswordResetToken({
          env: e,
          tenant: signer.tenant,
          db: createTenantDb(e.DB, signer.tenant),
          userId: 'user-1',
          email: 'user@example.com',
        }),
      ).rejects.toMatchObject({ code: 'temporarily_unavailable', httpStatus: 503 })
      expect(tokenCount()).toBe(0)
      expect(auditSend).not.toHaveBeenCalled()
    })
  })
})
