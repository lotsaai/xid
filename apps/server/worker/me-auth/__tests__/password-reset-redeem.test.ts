// redeemResetToken atomicity on SQLite D1 with the real migrated schema: consume + Email proof +
// initial default membership + password write + old-credential revocation commit in one
// transaction. Concurrent redemptions have one winner; email/user changes after the precheck, an
// ineligible recipient, a mid-batch failure, and cross-tenant attempts write nothing.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createBillingDatabase } from '../../billing/__tests__/sqlite-d1'
import type { TenantVar } from '../../lib/types'
import { redeemResetToken, type RedeemResetInput } from '../password-reset-redeem'

type SqliteD1 = ReturnType<typeof createBillingDatabase>

const TENANT = { tenantId: 'org_a' } as TenantVar
const NOW = 1_800_000_000_000

function sessionNs(status = 200) {
  const fetch = vi.fn(async () => new Response('{}', { status }))
  const ns = {
    idFromName: (name: string) => name,
    get: () => ({ fetch }),
  } as unknown as DurableObjectNamespace
  return { ns, fetch }
}

// user-1's recipient is its current (unverified) primary Email unless a test changes that.
function seed(d1: SqliteD1, options: { withPassword?: boolean } = {}) {
  const db = d1.database
  db.prepare(
    `INSERT INTO users (id, tenant_id, status, primary_email_id, created_at, updated_at)
     VALUES ('user-1', 'org_a', 'active', 'email-1', 1000, 1000),
            ('user-2', 'org_a', 'active', NULL, 1000, 1000)`,
  ).run()
  db.prepare(
    `INSERT INTO user_emails (id, tenant_id, user_id, email, created_at, updated_at)
     VALUES ('email-1', 'org_a', 'user-1', 'user@example.com', 1000, 1000)`,
  ).run()
  db.prepare(
    `INSERT INTO password_reset_tokens (id, tenant_id, user_id, token_hash, expires_at, created_at)
     VALUES ('prt-1', 'org_a', 'user-1', 'token-hash', ?, 1000)`,
  ).run(NOW + 900_000)
  if (options.withPassword !== false) {
    db.prepare(
      `INSERT INTO passwords (id, tenant_id, user_id, hash, pepper_version, reuse_tag, created_at, updated_at)
       VALUES ('pw-1', 'org_a', 'user-1', '$old', 1, 'tag-old', 1000, 1000)`,
    ).run()
  }
  db.prepare(
    `INSERT INTO sessions (
       id, tenant_id, user_id, refresh_token_hash, status, authenticated_at, last_active_at,
       expires_at, created_at
     ) VALUES ('sess-old', 'org_a', 'user-1', 'rt-hash', 'active', 1000, 1000, ?, 1000)`,
  ).run(NOW + 86_400_000)
}

function input(overrides: Partial<RedeemResetInput> = {}): RedeemResetInput {
  return {
    tokenHash: 'token-hash',
    userId: 'user-1',
    boundEmail: { id: 'email-1', email: 'user@example.com' },
    password: { hash: '$new', pepperVersion: 1, reuseTag: 'tag-new' },
    grantDefaultMembership: true,
    nowMs: NOW,
    ...overrides,
  }
}

function snapshot(d1: SqliteD1) {
  const db = d1.database
  return {
    consumedAt: db.prepare(`SELECT consumed_at FROM password_reset_tokens WHERE id = 'prt-1'`).get()
      ?.consumed_at,
    hash: db.prepare(`SELECT hash FROM passwords WHERE user_id = 'user-1'`).get()?.hash,
    history: db.prepare(`SELECT hash FROM password_history WHERE user_id = 'user-1'`).all(),
    sessionStatus: db.prepare(`SELECT status FROM sessions WHERE id = 'sess-old'`).get()?.status,
  }
}

// A hosted_password sign-up whose unverified primary Email received the first-password link.
function seedProofCandidate(d1: SqliteD1) {
  seed(d1, { withPassword: false })
  d1.database
    .prepare(`UPDATE users SET provisioned_by = 'hosted_password' WHERE id = 'user-1'`)
    .run()
}

function proofState(d1: SqliteD1) {
  const db = d1.database
  return {
    email: db
      .prepare(
        `SELECT verified, verification_status, verified_at FROM user_emails WHERE id = 'email-1'`,
      )
      .get(),
    memberships: db
      .prepare(
        `SELECT tenant_id, org_id, user_id, role, status FROM memberships ORDER BY tenant_id`,
      )
      .all(),
  }
}

const PROVEN = {
  email: { verified: 1, verification_status: 'verified', verified_at: NOW },
  memberships: [
    { tenant_id: 'org_a', org_id: 'org_a', user_id: 'user-1', role: 'member', status: 'active' },
  ],
}

const UNPROVEN = {
  email: { verified: 0, verification_status: 'unverified', verified_at: null },
  memberships: [],
}

// Moves the primary to a new verified email-2, leaving email-1 attached as a non-primary row.
function demoteBoundEmail(d1: SqliteD1) {
  d1.database
    .prepare(
      `INSERT INTO user_emails (
         id, tenant_id, user_id, email, verified, verification_status, created_at, updated_at
       ) VALUES ('email-2', 'org_a', 'user-1', 'other@example.com', 1, 'verified', 1000, 1000)`,
    )
    .run()
  d1.database.prepare(`UPDATE users SET primary_email_id = 'email-2' WHERE id = 'user-1'`).run()
}

function markBoundEmail(d1: SqliteD1, verified: 0 | 1, status: string) {
  d1.database
    .prepare(
      `UPDATE user_emails SET verified = ?, verification_status = ?, verified_at = 5
        WHERE id = 'email-1'`,
    )
    .run(verified, status)
}

describe('redeemResetToken', () => {
  let d1: SqliteD1
  let env: Env
  let doFetch: ReturnType<typeof sessionNs>['fetch']

  beforeEach(() => {
    d1 = createBillingDatabase(['org_a', 'org_b'])
    const session = sessionNs()
    doFetch = session.fetch
    env = { DB: d1 as unknown as D1Database, SESSION_REVOCATION: session.ns } as unknown as Env
  })

  afterEach(() => d1.close())

  it('consumes the token, replaces the password, archives the old hash and revokes old sessions', async () => {
    seed(d1)

    const result = await redeemResetToken(env, TENANT, input())

    expect(result).toEqual({ hadPassword: true })
    expect(snapshot(d1)).toEqual({
      consumedAt: NOW,
      hash: '$new',
      history: [{ hash: '$old' }],
      sessionStatus: 'revoked',
    })
    expect(doFetch).toHaveBeenCalledOnce()
  })

  it('inserts the first password for a passwordless user', async () => {
    seed(d1, { withPassword: false })

    const result = await redeemResetToken(env, TENANT, input())

    expect(result).toEqual({ hadPassword: false })
    expect(snapshot(d1)).toMatchObject({ hash: '$new', history: [] })
  })

  it('lets only one of two concurrent redemptions of the same token take effect', async () => {
    seed(d1)

    const outcomes = await Promise.allSettled([
      redeemResetToken(
        env,
        TENANT,
        input({ password: { hash: '$a', pepperVersion: 1, reuseTag: 'a' } }),
      ),
      redeemResetToken(
        env,
        TENANT,
        input({ password: { hash: '$b', pepperVersion: 1, reuseTag: 'b' } }),
      ),
    ])

    expect(outcomes.map((outcome) => outcome.status).sort()).toEqual(['fulfilled', 'rejected'])
    const rejected = outcomes.find((outcome) => outcome.status === 'rejected')
    expect((rejected as PromiseRejectedResult).reason).toMatchObject({ code: 'token_invalid' })
    const state = snapshot(d1)
    expect(state.history).toEqual([{ hash: '$old' }])
    expect(state.hash).toBe(outcomes[0]?.status === 'fulfilled' ? '$a' : '$b')
  })

  it('writes nothing when the bound email was removed after the precheck', async () => {
    seed(d1)
    d1.database.prepare(`DELETE FROM user_emails WHERE id = 'email-1'`).run()
    const before = snapshot(d1)

    await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
      code: 'token_invalid',
    })

    expect(snapshot(d1)).toEqual(before)
    expect(doFetch).not.toHaveBeenCalled()
  })

  it('writes nothing when the bound email moved to another user', async () => {
    seed(d1)
    d1.database.prepare(`UPDATE user_emails SET user_id = 'user-2' WHERE id = 'email-1'`).run()
    const before = snapshot(d1)

    await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
      code: 'token_invalid',
    })

    expect(snapshot(d1)).toEqual(before)
  })

  it('writes nothing when the user was deactivated after the precheck', async () => {
    seed(d1)
    d1.database.prepare(`UPDATE users SET status = 'banned' WHERE id = 'user-1'`).run()
    const before = snapshot(d1)

    await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
      code: 'token_invalid',
    })

    expect(snapshot(d1)).toEqual(before)
  })

  it('writes nothing for an expired token', async () => {
    seed(d1)
    const before = snapshot(d1)

    await expect(
      redeemResetToken(env, TENANT, input({ nowMs: NOW + 900_000 })),
    ).rejects.toMatchObject({ code: 'token_invalid' })

    expect(snapshot(d1)).toEqual(before)
  })

  it('cannot redeem another tenant token from tenant B context', async () => {
    seed(d1)
    const before = snapshot(d1)

    await expect(
      redeemResetToken(env, { tenantId: 'org_b' } as TenantVar, input()),
    ).rejects.toMatchObject({ code: 'token_invalid' })

    expect(snapshot(d1)).toEqual(before)
  })

  it('archives and replaces a first password written after the precheck', async () => {
    seed(d1, { withPassword: false })
    d1.database
      .prepare(
        `INSERT INTO passwords (id, tenant_id, user_id, hash, pepper_version, reuse_tag, created_at, updated_at)
         VALUES ('pw-race', 'org_a', 'user-1', '$race', 1, 'tag-race', 1000, 1000)`,
      )
      .run()

    await expect(redeemResetToken(env, TENANT, input())).resolves.toEqual({ hadPassword: true })

    expect(snapshot(d1)).toEqual({
      consumedAt: NOW,
      hash: '$new',
      history: [{ hash: '$race' }],
      sessionStatus: 'revoked',
    })
  })

  it("consumes the user's other unconsumed reset links and leaves other users' links alone", async () => {
    seed(d1)
    d1.database
      .prepare(
        `INSERT INTO password_reset_tokens (id, tenant_id, user_id, token_hash, expires_at, created_at)
         VALUES ('prt-2', 'org_a', 'user-1', 'token-hash-2', ?, 1000),
                ('prt-3', 'org_a', 'user-2', 'token-hash-3', ?, 1000)`,
      )
      .run(NOW + 900_000, NOW + 900_000)

    await redeemResetToken(env, TENANT, input())

    const consumed = d1.database
      .prepare(`SELECT id, consumed_at FROM password_reset_tokens ORDER BY id`)
      .all()
    expect(consumed).toEqual([
      { id: 'prt-1', consumed_at: NOW },
      { id: 'prt-2', consumed_at: NOW },
      { id: 'prt-3', consumed_at: null },
    ])
    await expect(
      redeemResetToken(env, TENANT, input({ tokenHash: 'token-hash-2' })),
    ).rejects.toMatchObject({ code: 'token_invalid' })
    expect(snapshot(d1)).toMatchObject({ hash: '$new', history: [{ hash: '$old' }] })
  })

  it('rolls back token consumption and password write when credential revocation fails mid-batch', async () => {
    seed(d1)
    const before = snapshot(d1)
    d1.failNext(/UPDATE refresh_tokens/)

    await expect(redeemResetToken(env, TENANT, input())).rejects.toThrow('injected_d1_failure')

    expect(snapshot(d1)).toEqual(before)
    await expect(redeemResetToken(env, TENANT, input())).resolves.toEqual({ hadPassword: true })
  })

  describe('recipient eligibility', () => {
    const ineligible: Array<[string, (d1: SqliteD1) => void]> = [
      ['the primary was demoted before it was ever verified', (db) => demoteBoundEmail(db)],
      [
        'a verified non-primary recipient lost its verification',
        (db) => {
          markBoundEmail(db, 1, 'verified')
          demoteBoundEmail(db)
          markBoundEmail(db, 0, 'unverified')
        },
      ],
      [
        'a non-primary recipient is flagged verified but its status is not verified',
        (db) => {
          markBoundEmail(db, 1, 'pending')
          demoteBoundEmail(db)
        },
      ],
      [
        'the user has no primary and the recipient is unverified',
        (db) => db.database.prepare(`UPDATE users SET primary_email_id = NULL`).run(),
      ],
    ]

    it.each(ineligible)('writes and consumes nothing when %s', async (_case, arrange) => {
      seedProofCandidate(d1)
      arrange(d1)
      const before = { ...snapshot(d1), proof: proofState(d1) }

      await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
        code: 'token_invalid',
      })

      expect({ ...snapshot(d1), proof: proofState(d1) }).toEqual(before)
      expect(before).toMatchObject({ consumedAt: null, hash: undefined, sessionStatus: 'active' })
      expect(doFetch).not.toHaveBeenCalled()
    })

    it('an unverified current primary still completes first-password setup', async () => {
      seedProofCandidate(d1)

      await expect(redeemResetToken(env, TENANT, input())).resolves.toEqual({ hadPassword: false })

      expect(proofState(d1)).toEqual(PROVEN)
    })
  })

  it('keeps the D1 credential cutoff committed when the SessionDO revoke fails afterwards', async () => {
    seed(d1)
    const failing = sessionNs(500)
    env = { ...env, SESSION_REVOCATION: failing.ns } as Env

    await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
      code: 'server_error',
    })

    expect(snapshot(d1)).toMatchObject({ consumedAt: NOW, hash: '$new', sessionStatus: 'revoked' })
    await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
      code: 'token_invalid',
    })
  })

  // A token whose exp is NOW - 61 s is accepted through NOW - 1 ms and invalid from NOW on.
  it.each([
    ['final accepted', NOW - 1, ['user-1-at']],
    ['first invalid', NOW, []],
  ])('at the %s millisecond revokes only the user tokens of its tenant', async (_, at, jtis) => {
    seed(d1)
    for (const [tenantId, subject, jti] of [
      ['org_a', 'user-1', 'user-1-at'],
      ['org_a', 'user-2', 'user-2-at'],
      ['org_b', 'user-1', 'other-tenant-at'],
    ]) {
      d1.database
        .prepare(
          `INSERT INTO access_token_issuances (id, tenant_id, jti, client_id, subject, expires_at, created_at)
           VALUES (?, ?, ?, 'cli_a', ?, ?, 1000)`,
        )
        .run(`iss-${jti}`, tenantId, jti, subject, NOW - 61_000)
    }

    await redeemResetToken(env, TENANT, input({ nowMs: at }))

    expect(snapshot(d1)).toMatchObject({ consumedAt: at, hash: '$new', sessionStatus: 'revoked' })
    expect(
      d1.database
        .prepare(`SELECT jti, expires_at, revoked_at FROM access_token_revocations ORDER BY jti`)
        .all(),
    ).toEqual(jtis.map((jti) => ({ jti, expires_at: NOW - 61_000, revoked_at: at })))
  })

  describe('Email proof and initial default membership', () => {
    it('commits them with the redemption and keeps them when the SessionDO revoke fails', async () => {
      seedProofCandidate(d1)
      env = { ...env, SESSION_REVOCATION: sessionNs(500).ns } as Env

      await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
        code: 'server_error',
      })

      expect(proofState(d1)).toEqual(PROVEN)
      expect(snapshot(d1)).toMatchObject({
        consumedAt: NOW,
        hash: '$new',
        sessionStatus: 'revoked',
      })
    })

    it('a retry after the SessionDO failure is token_invalid and grants nothing twice', async () => {
      seedProofCandidate(d1)
      env = { ...env, SESSION_REVOCATION: sessionNs(500).ns } as Env
      await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
        code: 'server_error',
      })

      await expect(redeemResetToken(env, TENANT, input({ nowMs: NOW + 1 }))).rejects.toMatchObject({
        code: 'token_invalid',
      })

      expect(proofState(d1)).toEqual(PROVEN)
    })

    it('only the winning concurrent redemption applies them', async () => {
      seedProofCandidate(d1)

      const outcomes = await Promise.allSettled([
        redeemResetToken(env, TENANT, input()),
        redeemResetToken(env, TENANT, input({ nowMs: NOW + 1 })),
      ])

      expect(outcomes.map((outcome) => outcome.status)).toEqual(['fulfilled', 'rejected'])
      expect(proofState(d1)).toEqual(PROVEN)
    })

    it('rolls them back with everything else when a later statement fails mid-batch', async () => {
      seedProofCandidate(d1)
      d1.failNext(/UPDATE refresh_tokens/)

      await expect(redeemResetToken(env, TENANT, input())).rejects.toThrow('injected_d1_failure')

      expect(proofState(d1)).toEqual(UNPROVEN)
      expect(snapshot(d1)).toMatchObject({ consumedAt: null, hash: undefined })
    })

    it('rolls back the redemption when the membership insert itself fails', async () => {
      seedProofCandidate(d1)
      d1.failNext(/INSERT INTO memberships/)

      await expect(redeemResetToken(env, TENANT, input())).rejects.toThrow('injected_d1_failure')

      expect(proofState(d1)).toEqual(UNPROVEN)
      expect(snapshot(d1)).toMatchObject({ consumedAt: null, hash: undefined })
    })

    it('resets the password of a verified non-primary recipient but proves and grants nothing', async () => {
      seedProofCandidate(d1)
      markBoundEmail(d1, 1, 'verified')
      demoteBoundEmail(d1)

      await expect(redeemResetToken(env, TENANT, input())).resolves.toEqual({ hadPassword: false })

      expect(proofState(d1)).toEqual({
        email: { verified: 1, verification_status: 'verified', verified_at: 5 },
        memberships: [],
      })
      expect(snapshot(d1)).toMatchObject({
        consumedAt: NOW,
        hash: '$new',
        sessionStatus: 'revoked',
      })
    })

    it('writes nothing when the bound row address changed after issuance', async () => {
      seedProofCandidate(d1)
      d1.database
        .prepare(`UPDATE user_emails SET email = 'changed@example.com' WHERE id = 'email-1'`)
        .run()

      await expect(redeemResetToken(env, TENANT, input())).rejects.toMatchObject({
        code: 'token_invalid',
      })

      expect(proofState(d1)).toEqual(UNPROVEN)
      expect(snapshot(d1)).toMatchObject({ consumedAt: null, hash: undefined })
    })

    it('verifies the Email but keeps the intentional membership skip', async () => {
      seedProofCandidate(d1)

      await redeemResetToken(env, TENANT, input({ grantDefaultMembership: false }))

      expect(proofState(d1)).toEqual({ ...PROVEN, memberships: [] })
    })

    it('verifies the Email but grants no membership when a password already existed', async () => {
      seedProofCandidate(d1)
      d1.database
        .prepare(
          `INSERT INTO passwords (id, tenant_id, user_id, hash, pepper_version, reuse_tag, created_at, updated_at)
           VALUES ('pw-1', 'org_a', 'user-1', '$old', 1, 'tag-old', 1000, 1000)`,
        )
        .run()

      await expect(redeemResetToken(env, TENANT, input())).resolves.toEqual({ hadPassword: true })

      expect(proofState(d1)).toEqual({ ...PROVEN, memberships: [] })
    })

    it('grants no membership to an account not provisioned by hosted password sign-up', async () => {
      seedProofCandidate(d1)
      d1.database.prepare(`UPDATE users SET provisioned_by = 'scim' WHERE id = 'user-1'`).run()

      await redeemResetToken(env, TENANT, input())

      expect(proofState(d1)).toEqual({ ...PROVEN, memberships: [] })
    })

    it('keeps an existing membership and an existing verification unchanged', async () => {
      seedProofCandidate(d1)
      d1.database
        .prepare(
          `UPDATE user_emails SET verified = 1, verification_status = 'verified', verified_at = 5
            WHERE id = 'email-1'`,
        )
        .run()
      d1.database
        .prepare(
          `INSERT INTO memberships (id, tenant_id, org_id, user_id, role, status, created_at, updated_at)
           VALUES ('m-1', 'org_a', 'org_a', 'user-1', 'admin', 'active', 1000, 1000)`,
        )
        .run()

      await expect(redeemResetToken(env, TENANT, input())).resolves.toEqual({ hadPassword: false })

      expect(proofState(d1)).toEqual({
        email: { verified: 1, verification_status: 'verified', verified_at: 5 },
        memberships: [{ ...PROVEN.memberships[0], role: 'admin' }],
      })
    })

    it('grants nothing in either tenant when redeemed from another tenant context', async () => {
      seedProofCandidate(d1)

      await expect(
        redeemResetToken(env, { tenantId: 'org_b' } as TenantVar, input()),
      ).rejects.toMatchObject({ code: 'token_invalid' })

      expect(proofState(d1)).toEqual(UNPROVEN)
    })
  })
})
