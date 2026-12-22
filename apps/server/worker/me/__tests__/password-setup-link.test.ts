// POST /v1/me/password/setup-link on a real migrated SQLite D1: a link goes only to the row named by
// users.primary_email_id for the same user and Tenant, verified on both fields. No fallback to the
// is_primary flag or another Email. Issuance re-checks the same rule for the row the handler
// selected, and the token insert re-asserts it once more after asynchronous signing.

import type { TenantContext } from '@xid-kit/types'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { verifyResetToken } from '../../auth/password'
import { buildTestTenant } from '../../oidc/__tests__/helpers'
import { registerPasswordRoutes } from '../password'
import { asUnknown, buildApp, makeSession } from './harness'
import { seedEmail, seedOrganization, seedUser, SqliteD1 } from './sqlite-d1'

const PQ = await buildTestTenant()

// Every issuance signs with this test tenant's real active ML-DSA-65 key.
vi.mock('../../oidc/shared', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../oidc/shared')>()
  return { ...actual, loadPqSigner: () => actual.loadPqSigner(PQ.ctx, PQ.kekB64) }
})

const URL_SETUP = 'https://acme.xid.dev/v1/me/password/setup-link'

let db: SqliteD1

afterEach(() => db.database.close())

function seed(): SqliteD1 {
  const d1 = new SqliteD1()
  seedOrganization(d1, { id: 't_1', tenantId: 't_1' })
  seedOrganization(d1, { id: 't_2', tenantId: 't_2' })
  seedUser(d1, { id: 'u_1', tenantId: 't_1', primaryEmail: 'ada@example.com' })
  return d1
}

// The rate limiter runs between the handler's primary read and issuance; `onSend` injects drift there.
// `beforeInsert` injects drift after the issuance lookup and signing, right before the token insert.
function send(
  d1: SqliteD1,
  onSend: () => void = () => undefined,
  beforeInsert: () => void = () => undefined,
) {
  const emailSend = vi.fn().mockResolvedValue(undefined)
  const auditSend = vi.fn().mockResolvedValue(undefined)
  const prepare = d1.prepare.bind(d1)
  vi.spyOn(d1, 'prepare').mockImplementation((sql: string) => {
    if (sql.includes('INSERT INTO password_reset_tokens')) beforeInsert()
    return prepare(sql)
  })
  const env = asUnknown<Env>({
    DB: d1.asD1(),
    KEK: 'unused',
    RATE_LIMITER: {
      idFromName: (n: string) => n,
      get: () => ({
        fetch: async () => {
          onSend()
          return Response.json({ allowed: true, retryAfter: 0, count: 1 })
        },
      }),
    },
    EMAIL_QUEUE: { send: emailSend },
    AUDIT_QUEUE: { send: auditSend },
  })
  const app = buildApp({ register: registerPasswordRoutes, session: makeSession() })
  return { emailSend, auditSend, res: app.request(URL_SETUP, { method: 'POST' }, env) }
}

function tokenCount(d1: SqliteD1): unknown {
  return d1.rows('SELECT COUNT(*) AS n FROM password_reset_tokens')[0]?.['n']
}

async function expectRejected(
  d1: SqliteD1,
  onSend?: () => void,
  beforeInsert?: () => void,
): Promise<void> {
  const { emailSend, auditSend, res } = send(d1, onSend, beforeInsert)
  const response = await res
  expect(response.status).toBe(400)
  await expect(response.json()).resolves.toMatchObject({ code: 'invalid_request' })
  expect(emailSend).not.toHaveBeenCalled()
  expect(auditSend).not.toHaveBeenCalled()
  expect(tokenCount(d1)).toBe(0)
}

// Drops the primary row and enrolls the same address again as a new verified primary row.
function replacePrimary(d1: SqliteD1): void {
  d1.database.prepare(`UPDATE users SET primary_email_id = NULL WHERE id = 'u_1'`).run()
  d1.database.prepare(`DELETE FROM user_emails WHERE id = 'em_u_1'`).run()
  seedEmail(d1, {
    id: 'em_again',
    tenantId: 't_1',
    userId: 'u_1',
    email: 'ada@example.com',
    verified: true,
    isPrimary: true,
  })
  d1.database.prepare(`UPDATE users SET primary_email_id = 'em_again' WHERE id = 'u_1'`).run()
}

describe('POST /v1/me/password/setup-link recipient', () => {
  it('sends to the verified authoritative primary and binds its row id', async () => {
    db = seed()
    const { emailSend, res } = send(db)
    const response = await res

    expect(response.status).toBe(200)
    expect(emailSend).toHaveBeenCalledTimes(1)
    const message = emailSend.mock.calls[0]?.[0] as {
      recipient: string
      payload: { token: string }
    }
    expect(message.recipient).toBe('ada@example.com')
    const verified = await verifyResetToken(message.payload.token, {
      tenantId: 't_1',
      issuer: 'https://acme.xid.dev',
      pqSigningKeys: PQ.ctx.pqSigningKeys,
    } as TenantContext)
    expect(verified.ok && verified.context.emailId).toBe('em_u_1')
    expect(tokenCount(db)).toBe(1)
  })

  it('rejects when primary_email_id is missing even with a verified is_primary row', async () => {
    db = seed()
    db.database.prepare(`UPDATE users SET primary_email_id = NULL WHERE id = 'u_1'`).run()
    await expectRejected(db)
  })

  it('does not fall back to another verified Email when the pointer names a missing row', async () => {
    db = seed()
    seedEmail(db, {
      id: 'em_other',
      tenantId: 't_1',
      userId: 'u_1',
      email: 'other@example.com',
      verified: true,
    })
    db.database.exec('PRAGMA foreign_keys = OFF')
    db.database.prepare(`UPDATE users SET primary_email_id = 'em_gone' WHERE id = 'u_1'`).run()
    await expectRejected(db)
  })

  it("rejects a pointer to another user's verified row in the same Tenant", async () => {
    db = seed()
    seedUser(db, { id: 'u_2', tenantId: 't_1', primaryEmail: 'bob@example.com' })
    db.database.prepare(`UPDATE users SET primary_email_id = 'em_u_2' WHERE id = 'u_1'`).run()
    await expectRejected(db)
  })

  it("rejects a pointer to another Tenant's verified row", async () => {
    db = seed()
    seedUser(db, { id: 'u_9', tenantId: 't_2', primaryEmail: 'ada@example.com' })
    db.database.prepare(`UPDATE users SET primary_email_id = 'em_u_9' WHERE id = 'u_1'`).run()
    await expectRejected(db)
  })

  it.each([
    ['verified flag without verified status', 1, 'unverified'],
    ['verified status without verified flag', 0, 'verified'],
    ['neither verification field', 0, 'unverified'],
  ])('rejects inconsistent data: %s', async (_label, flag, status) => {
    db = seed()
    db.database
      .prepare(`UPDATE user_emails SET verified = ?, verification_status = ? WHERE id = 'em_u_1'`)
      .run(flag, status)
    await expectRejected(db)
  })

  it('issues nothing when the primary moves to another verified Email after the handler read', async () => {
    db = seed()
    seedEmail(db, {
      id: 'em_new',
      tenantId: 't_1',
      userId: 'u_1',
      email: 'new@example.com',
      verified: true,
    })
    await expectRejected(db, () => {
      db.database.prepare(`UPDATE users SET primary_email_id = 'em_new' WHERE id = 'u_1'`).run()
    })
  })

  it('issues nothing when the primary loses verification after the handler read', async () => {
    db = seed()
    await expectRejected(db, () => {
      db.database
        .prepare(
          `UPDATE user_emails SET verified = 0, verification_status = 'unverified'
           WHERE id = 'em_u_1'`,
        )
        .run()
    })
  })

  it('binds the row the handler selected, not a new row for the same address', async () => {
    db = seed()
    // The send rate limiter may consult its Durable Object more than once; replace only once.
    let replaced = false
    await expectRejected(db, () => {
      if (!replaced) replacePrimary(db)
      replaced = true
    })
  })

  it.each([
    [
      'the primary moves to another verified Email',
      (d1: SqliteD1) => {
        seedEmail(d1, {
          id: 'em_new',
          tenantId: 't_1',
          userId: 'u_1',
          email: 'new@example.com',
          verified: true,
        })
        return () =>
          d1.database.prepare(`UPDATE users SET primary_email_id = 'em_new' WHERE id = 'u_1'`).run()
      },
    ],
    [
      'the primary loses its verified flag',
      (d1: SqliteD1) => () =>
        d1.database.prepare(`UPDATE user_emails SET verified = 0 WHERE id = 'em_u_1'`).run(),
    ],
    [
      'the primary loses its verified status',
      (d1: SqliteD1) => () =>
        d1.database
          .prepare(`UPDATE user_emails SET verification_status = 'unverified' WHERE id = 'em_u_1'`)
          .run(),
    ],
    ['the primary is replaced by a new row', (d1: SqliteD1) => () => replacePrimary(d1)],
  ])('persists, audits and queues nothing when %s right before the insert', async (_label, arm) => {
    db = seed()
    await expectRejected(db, undefined, arm(db))
  })
})
