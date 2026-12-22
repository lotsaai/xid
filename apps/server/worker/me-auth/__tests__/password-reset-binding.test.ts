// Reset links bind to the recipient user_emails row id at issuance. Real migrated SQLite D1:
// issuance signs email_id, redemption looks that row up directly, and removing the Email then
// enrolling the same address again (a new row) makes the old link fail closed with zero writes.
// Only the current primary or a verified non-primary row is an eligible recipient.

import { sha256Hex } from '@xid-kit/crypto'
import { createTenantDb } from '@xid-kit/db'
import { Hono } from 'hono'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { makeDb } from '../../v1/__tests__/console-fixtures'
import { verifyResetToken } from '../../auth/password'
import { readSessionById } from '../../lib/session'
import type { SessionData, TenantVar, XidHonoEnv } from '../../lib/types'
import { issuePasswordResetToken, queuePasswordResetEmail } from '../password-reset-token'
import { redeemResetToken, resolveBoundResetEmail } from '../password-reset-redeem'
import { buildTestTenant } from '../../oidc/__tests__/helpers'

const ISSUER = 'https://acme.xid.dev'
const PQ = await buildTestTenant()

// Every issuance signs with this test tenant's real active ML-DSA-65 key.
vi.mock('../../oidc/shared', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../oidc/shared')>()
  return { ...actual, loadPqSigner: () => actual.loadPqSigner(PQ.ctx, PQ.kekB64) }
})

type SqliteD1 = ReturnType<typeof makeDb>

const TENANT = {
  tenantId: 'org_a',
  issuer: ISSUER,
  pqSigningKeys: PQ.ctx.pqSigningKeys,
} as TenantVar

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
  db.prepare(`UPDATE users SET primary_email_id = 'email-1' WHERE id = 'user-1'`).run()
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
  d1.database.prepare(`UPDATE users SET primary_email_id = 'email-2' WHERE id = 'user-1'`).run()
}

// A verified email-3 becomes primary; email-1 stays attached, unverified and non-primary.
function demoteUnverifiedPrimary(d1: SqliteD1) {
  d1.database
    .prepare(
      `INSERT INTO user_emails (
         id, tenant_id, user_id, email, verified, verification_status, created_at, updated_at
       ) VALUES ('email-3', 'org_a', 'user-1', 'new@example.com', 1, 'verified', 2000, 2000)`,
    )
    .run()
  d1.database.prepare(`UPDATE users SET primary_email_id = 'email-3' WHERE id = 'user-1'`).run()
}

function setVerified(d1: SqliteD1, id: string, verified: boolean) {
  d1.database
    .prepare(`UPDATE user_emails SET verified = ?, verification_status = ? WHERE id = ?`)
    .run(verified ? 1 : 0, verified ? 'verified' : 'unverified', id)
}

function tokenRows(d1: SqliteD1) {
  return d1.database.prepare(`SELECT token_hash, consumed_at FROM password_reset_tokens`).all() as {
    token_hash: string
    consumed_at: number | null
  }[]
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
    const verified = await verifyResetToken(token, TENANT)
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

  it('verified_primary refuses an unverified primary and a verified non-primary', async () => {
    const db = createTenantDb(env.DB, TENANT)
    const issueFor = (email: string, emailId: string) =>
      issuePasswordResetToken({
        env,
        tenant: TENANT,
        db,
        userId: 'user-1',
        email,
        recipient: 'verified_primary',
        emailId,
      })

    await expect(issueFor('user@example.com', 'email-1')).rejects.toMatchObject({
      code: 'invalid_request',
    })
    demoteUnverifiedPrimary(d1)
    d1.database.prepare(`UPDATE users SET primary_email_id = 'email-1' WHERE id = 'user-1'`).run()
    await expect(issueFor('new@example.com', 'email-3')).rejects.toMatchObject({
      code: 'invalid_request',
    })
    expect(d1.database.prepare(`SELECT COUNT(*) AS n FROM password_reset_tokens`).get()?.n).toBe(0)

    // The default rule still serves both: first-password setup and verified non-primary recovery.
    await expect(issue('user@example.com')).resolves.toMatchObject({ token: expect.any(String) })
    await expect(issue('new@example.com')).resolves.toMatchObject({ token: expect.any(String) })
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
        grantDefaultMembership: true,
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

  it('issues nothing for an attached but unverified non-primary Email, like an unknown address', async () => {
    demoteUnverifiedPrimary(d1)
    const db = createTenantDb(env.DB, TENANT)
    const send = { env, tenant: TENANT, db, userId: 'user-1', locale: 'en' }

    await expect(
      issuePasswordResetToken({
        env,
        tenant: TENANT,
        db,
        userId: 'user-1',
        email: 'user@example.com',
      }),
    ).rejects.toMatchObject({ code: 'invalid_request' })
    const demoted = await queuePasswordResetEmail({ ...send, email: 'user@example.com' })
    const unknown = await queuePasswordResetEmail({ ...send, email: 'x@example.com' })

    expect(demoted).toEqual({ ok: false, error: 'recipient_not_found' })
    expect(demoted).toEqual(unknown)
    expect(tokenRows(d1)).toEqual([])
  })

  it('issues for a verified non-primary Email', async () => {
    d1.database
      .prepare(
        `UPDATE user_emails SET verified = 1, verification_status = 'verified' WHERE id = 'email-1'`,
      )
      .run()
    demoteUnverifiedPrimary(d1)

    const { context } = await issue()

    expect(context.emailId).toBe('email-1')
  })

  it('rejects a link whose unverified primary was demoted after issuance, with zero writes', async () => {
    const { db, context } = await issue()
    demoteUnverifiedPrimary(d1)
    const boundEmail = await resolveBoundResetEmail(db, 'user-1', context)
    const [{ token_hash: tokenHash }] = tokenRows(d1)

    await expect(
      redeemResetToken(env, TENANT, {
        tokenHash,
        userId: 'user-1',
        boundEmail,
        password: { hash: '$new', pepperVersion: 1, reuseTag: 'tag-new' },
        grantDefaultMembership: true,
      }),
    ).rejects.toMatchObject({ code: 'token_invalid' })

    expect(d1.database.prepare(`SELECT hash FROM passwords`).get()?.hash).toBe('$old')
    expect(tokenRows(d1)).toEqual([{ token_hash: tokenHash, consumed_at: null }])
  })

  it('an old session is unusable after a failed SessionDO revoke even while the DO says active', async () => {
    const now = Date.now()
    d1.database
      .prepare(
        `INSERT INTO sessions (
           id, tenant_id, user_id, refresh_token_hash, status, authenticated_at, last_active_at,
           expires_at, created_at
         ) VALUES ('sess-old', 'org_a', 'user-1', ?, 'active', ?, ?, ?, ?)`,
      )
      .run(await sha256Hex('rt-old'), now, now, now + 86_400_000, now)
    const doActions: string[] = []
    // A SessionDO whose revoke-all fails and which therefore still reports every session active.
    const fetch = vi.fn(async (url: string) => {
      const action = new URL(url).pathname.slice(1)
      doActions.push(action)
      if (action === 'revoke-all') return new Response('{}', { status: 500 })
      return Response.json({ active: true })
    })
    env = {
      ...env,
      SESSION_REVOCATION: { idFromName: (name: string) => name, get: () => ({ fetch }) },
    } as unknown as Env
    const readOldSession = async (): Promise<SessionData | null> => {
      const app = new Hono<XidHonoEnv>()
      let session: SessionData | null = null
      app.get('/', async (c) => {
        c.set('tenant', { ...TENANT, policy: {} } as TenantVar)
        session = await readSessionById(c, 'sess-old')
        return c.json({})
      })
      const res = await app.request(
        '/',
        { headers: { cookie: '__Host-xid.rt.sess-old=rt-old' } },
        env,
      )
      // A thrown read would also leave session null; require the read itself to succeed.
      expect(res.status).toBe(200)
      return session
    }
    const { db, context } = await issue()
    const boundEmail = await resolveBoundResetEmail(db, 'user-1', context)
    const [{ token_hash: tokenHash }] = tokenRows(d1)
    // Control: the harness reads the old session while D1 and the DO both say active.
    await expect(readOldSession()).resolves.toMatchObject({ sessionId: 'sess-old' })

    await expect(
      redeemResetToken(env, TENANT, {
        tokenHash,
        userId: 'user-1',
        boundEmail,
        password: { hash: '$new', pepperVersion: 1, reuseTag: 'tag-new' },
        grantDefaultMembership: true,
      }),
    ).rejects.toMatchObject({ code: 'server_error' })

    await expect(readOldSession()).resolves.toBeNull()
    expect(doActions).toEqual(['is-active', 'revoke-all'])
    expect(d1.database.prepare(`SELECT status FROM sessions`).get()?.status).toBe('revoked')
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

// The recipient lookup runs before asynchronous signing; the token insert itself must re-assert
// eligibility. Each change lands after the lookup and signing, right before that insert.
describe('reset token persistence guard', () => {
  let d1: SqliteD1
  let env: Env
  let auditSend: ReturnType<typeof vi.fn>
  let emailSend: ReturnType<typeof vi.fn>

  beforeEach(() => {
    d1 = makeDb()
    auditSend = vi.fn(async () => undefined)
    emailSend = vi.fn(async () => undefined)
    env = {
      DB: d1 as unknown as D1Database,
      KEK: 'unused',
      AUDIT_QUEUE: { send: auditSend },
      EMAIL_QUEUE: { send: emailSend },
    } as unknown as Env
    seed(d1)
    // An expired token row that a successful issuance cleans up.
    d1.database
      .prepare(
        `INSERT INTO password_reset_tokens (id, tenant_id, user_id, token_hash, purpose, expires_at, created_at)
         VALUES ('old-token', 'org_a', 'user-1', 'old-hash', 'password_reset', 1, 1)`,
      )
      .run()
  })

  afterEach(() => d1.close())

  function beforeTokenInsert(change: () => void): void {
    const prepare = d1.prepare.bind(d1)
    vi.spyOn(d1, 'prepare').mockImplementation((sql: string) => {
      if (sql.includes('INSERT INTO password_reset_tokens')) change()
      return prepare(sql)
    })
  }

  const sendInput = () => ({
    env,
    tenant: TENANT,
    db: createTenantDb(env.DB, TENANT),
    userId: 'user-1',
    email: 'user@example.com',
    locale: 'en',
  })

  it('persists, cleans up, audits and queues once when nothing changes', async () => {
    beforeTokenInsert(() => undefined)

    await expect(queuePasswordResetEmail(sendInput())).resolves.toEqual({
      ok: true,
      value: undefined,
    })

    expect(tokenRows(d1)).toEqual([{ token_hash: expect.any(String), consumed_at: null }])
    expect(tokenRows(d1)[0]?.token_hash).not.toBe('old-hash')
    expect(auditSend).toHaveBeenCalledOnce()
    expect(emailSend).toHaveBeenCalledOnce()

    // The queued link round-trips the way the Hosted UI reads it: fragment, then POST body.
    const message = emailSend.mock.calls[0]?.[0] as { payload: { link: string; token: string } }
    const link = new URL(message.payload.link)
    const token = new URLSearchParams(link.hash.slice(1)).get('token') ?? ''
    expect(link.pathname).toBe('/reset-password')
    expect(link.search).toBe('')
    expect(token).toBe(message.payload.token)
    expect(token.length).toBeGreaterThan(4412)
    await expect(verifyResetToken(token, TENANT)).resolves.toMatchObject({
      ok: true,
      userId: 'user-1',
    })
    expect(tokenRows(d1)[0]?.token_hash).toBe(await sha256Hex(token))
  })

  const changes: [string, (d: SqliteD1) => void, (d: SqliteD1) => void][] = [
    ['an unverified primary is demoted', () => undefined, demoteUnverifiedPrimary],
    [
      'a verified non-primary Email loses verification',
      (d) => {
        setVerified(d, 'email-1', true)
        demoteUnverifiedPrimary(d)
      },
      (d) => setVerified(d, 'email-1', false),
    ],
    ['the Email is replaced by a new row for the same address', () => undefined, reEnroll],
    [
      'the Email moves to another user',
      (d) => {
        d.database
          .prepare(
            `INSERT INTO users (id, tenant_id, status, created_at, updated_at)
             VALUES ('user-2', 'org_a', 'active', 1000, 1000)`,
          )
          .run()
      },
      (d) => {
        d.database.prepare(`UPDATE users SET primary_email_id = NULL WHERE id = 'user-1'`).run()
        d.database.prepare(`UPDATE user_emails SET user_id = 'user-2' WHERE id = 'email-1'`).run()
      },
    ],
    [
      'the Email is removed',
      () => undefined,
      (d) => {
        d.database.prepare(`UPDATE users SET primary_email_id = NULL WHERE id = 'user-1'`).run()
        d.database.prepare(`DELETE FROM user_emails WHERE id = 'email-1'`).run()
      },
    ],
  ]

  // Administrator and sign-up senders reject; the public forgot-password sender skips opaquely.
  it.each(changes)(
    'rejects issuance when %s right before the insert',
    async (_l, arrange, change) => {
      arrange(d1)
      beforeTokenInsert(() => change(d1))

      await expect(issuePasswordResetToken(sendInput())).rejects.toMatchObject({
        code: 'invalid_request',
      })
      expectNothingIssued()
    },
  )

  it.each(changes)(
    'skips the public send when %s right before the insert',
    async (_l, arrange, change) => {
      arrange(d1)
      beforeTokenInsert(() => change(d1))

      await expect(queuePasswordResetEmail(sendInput())).resolves.toEqual({
        ok: false,
        error: 'recipient_not_found',
      })
      expectNothingIssued()
    },
  )

  function expectNothingIssued(): void {
    expect(tokenRows(d1)).toEqual([{ token_hash: 'old-hash', consumed_at: null }])
    expect(auditSend).not.toHaveBeenCalled()
    expect(emailSend).not.toHaveBeenCalled()
  }
})
