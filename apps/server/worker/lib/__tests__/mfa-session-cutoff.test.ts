// MFA completion races a credential cutoff on a real migrated SQLite D1. A session read as
// pending_mfa / pending_mfa_setup / active and then revoked by the reset batch must stay revoked
// when the factor completes, even though SessionDO revoke-all failed and still reports it live.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Context } from 'hono'

vi.mock('../session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../session')>()),
  recordSessionActivated: vi.fn(),
}))

vi.mock('../step-up', () => ({
  issueStepUpCookie: vi.fn(),
}))

import { makeDb, TENANT_A } from '../../v1/__tests__/console-fixtures'
import { activateSessionAfterMfaSetup, completeMfaOnSession } from '../mfa-session'
import { userCredentialRevocationStatements } from '../revoke-user-credentials'
import { recordSessionActivated } from '../session'
import { issueStepUpCookie } from '../step-up'
import type { SessionData, XidHonoEnv } from '../types'

type SqliteD1 = ReturnType<typeof makeDb>
type SessionStatus = SessionData['status']

function seedSession(d1: SqliteD1, status: SessionStatus) {
  d1.database
    .prepare(
      `INSERT INTO sessions (
         id, tenant_id, user_id, refresh_token_hash, status, authenticated_at, last_active_at,
         expires_at, created_at
       ) VALUES ('sess-1', ?, 'user-1', 'rt-hash', ?, 1000, 1000, ?, 1000)`,
    )
    .run(TENANT_A.tenantId, status, Date.now() + 86_400_000)
}

function readStatus(d1: SqliteD1): unknown {
  return d1.database.prepare(`SELECT status FROM sessions WHERE id = 'sess-1'`).get()?.status
}

function sessionRead(status: SessionStatus): SessionData {
  return {
    sessionId: 'sess-1',
    userId: 'user-1',
    status,
    activeOrgId: null,
    authenticatedAt: new Date(1000),
    lastActiveAt: new Date(1000),
    expiresAt: new Date(Date.now() + 86_400_000),
    rememberMe: false,
    isImpersonation: false,
    impersonatorUserId: null,
    acr: 'urn:xid:aal1',
    amr: ['pwd'],
    aal: 1,
  }
}

describe('MFA completion after a credential cutoff', () => {
  let d1: SqliteD1
  let c: Context<XidHonoEnv>

  beforeEach(() => {
    vi.clearAllMocks()
    d1 = makeDb()
    c = { env: { DB: d1 as unknown as D1Database } } as unknown as Context<XidHonoEnv>
  })

  afterEach(() => d1.close())

  // The D1 half of a reset or password change commits; its SessionDO revoke-all is never sent here,
  // which is the state left behind when that call failed.
  async function cutOffCredentials() {
    await c.env.DB.batch(
      userCredentialRevocationStatements(c.env, TENANT_A, 'user-1', { nowMs: Date.now() }),
    )
  }

  it.each<SessionStatus>(['pending_mfa', 'active'])(
    'does not reactivate a %s session revoked between read and completion',
    async (status) => {
      seedSession(d1, status)
      const session = sessionRead(status)
      await cutOffCredentials()

      await expect(
        completeMfaOnSession(c, TENANT_A, { session, method: 'totp' }),
      ).rejects.toMatchObject({ code: 'unauthorized' })

      expect(readStatus(d1)).toBe('revoked')
      expect(recordSessionActivated).not.toHaveBeenCalled()
    },
  )

  it('does not reactivate a revoked session through mandatory setup completion', async () => {
    seedSession(d1, 'pending_mfa_setup')
    const session = sessionRead('pending_mfa_setup')
    await cutOffCredentials()

    await expect(
      activateSessionAfterMfaSetup(c, TENANT_A, { session, method: 'totp' }),
    ).rejects.toMatchObject({ code: 'unauthorized' })

    expect(readStatus(d1)).toBe('revoked')
    expect(issueStepUpCookie).not.toHaveBeenCalled()
  })

  it('does not promote a row whose status changed to another pending state', async () => {
    seedSession(d1, 'pending_mfa_setup')

    await expect(
      completeMfaOnSession(c, TENANT_A, { session: sessionRead('pending_mfa'), method: 'totp' }),
    ).rejects.toMatchObject({ code: 'unauthorized' })

    expect(readStatus(d1)).toBe('pending_mfa_setup')
  })

  it('does not promote another tenant or user session with the same id', async () => {
    seedSession(d1, 'pending_mfa')

    await expect(
      completeMfaOnSession(c, TENANT_A, {
        session: { ...sessionRead('pending_mfa'), userId: 'user-2' },
        method: 'totp',
      }),
    ).rejects.toMatchObject({ code: 'unauthorized' })
    await expect(
      completeMfaOnSession(
        c,
        { ...TENANT_A, tenantId: 't_b' },
        {
          session: sessionRead('pending_mfa'),
          method: 'totp',
        },
      ),
    ).rejects.toMatchObject({ code: 'unauthorized' })

    expect(readStatus(d1)).toBe('pending_mfa')
  })

  it('promotes a still pending session and records the factor', async () => {
    seedSession(d1, 'pending_mfa')

    await completeMfaOnSession(c, TENANT_A, { session: sessionRead('pending_mfa'), method: 'totp' })

    const row = d1.database
      .prepare(`SELECT status, aal, amr FROM sessions WHERE id = 'sess-1'`)
      .get() as { status: string; aal: number; amr: string }
    expect(row.status).toBe('active')
    expect(row.aal).toBe(2)
    expect(JSON.parse(row.amr)).toEqual(expect.arrayContaining(['pwd', 'otp']))
    expect(recordSessionActivated).toHaveBeenCalledOnce()
  })

  it('completes mandatory setup for a still pending session and issues step-up', async () => {
    seedSession(d1, 'pending_mfa_setup')

    await activateSessionAfterMfaSetup(c, TENANT_A, {
      session: sessionRead('pending_mfa_setup'),
      method: 'totp',
    })

    expect(readStatus(d1)).toBe('active')
    expect(issueStepUpCookie).toHaveBeenCalledOnce()
  })
})
