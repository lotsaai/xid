// Factor enrollment re-asserts its authorizing session inside the D1 write. Real migrated SQLite:
// a recovery cutoff that revokes the user's sessions immediately before the passkey insert or the
// pending TOTP activation leaves no new factor behind, and previously enrolled credentials stay.

import { toBufferSource } from '@xid-kit/crypto'
import { createTenantDb } from '@xid-kit/db'
import type { TenantContext } from '@xid-kit/types'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ChallengeStore } from '../../durable-objects/challenge-store'
import { MockDurableObjectState } from '../../durable-objects/__tests__/mock-do-state'
import { makeDb } from '../../v1/__tests__/console-fixtures'
import { activateTotp, encryptTotpSecret, type EnrollmentSession } from '../mfa'
import { persistNewCredential, type VerifiedRegistration } from '../passkey-helpers'

type SqliteD1 = ReturnType<typeof makeDb>

const TENANT: TenantContext = {
  tenantId: 'org_a',
  issuer: 'https://acme.xid.dev',
  rpId: 'acme.xid.dev',
  signingKeys: { activeKid: 'k1', defaultAlg: 'ES256', keys: [] },
  policy: {},
}
const KEK_RAW = Buffer.from(new Uint8Array(32).fill(0xcc)).toString('base64url')
const SECRET = new Uint8Array(20).fill(0x24)

const VERIFIED = {
  rpId: 'acme.xid.dev',
  publicKey: new Uint8Array([4, 5, 6]),
  coseAlg: -7,
  aaguid: new Uint8Array(16),
  signCount: 0,
  credentialDeviceType: 'singleDevice',
  credentialBackedUp: false,
  attestationFmt: 'none',
} as unknown as VerifiedRegistration

function seedSession(
  d1: SqliteD1,
  input: { id: string; userId?: string; status: string; expiresAt?: number },
) {
  d1.database
    .prepare(
      `INSERT INTO sessions (
         id, tenant_id, user_id, refresh_token_hash, status, authenticated_at, last_active_at,
         expires_at, created_at
       ) VALUES (?, 'org_a', ?, ?, ?, 1000, 1000, ?, 1000)`,
    )
    .run(
      input.id,
      input.userId ?? 'user-1',
      `rt-${input.id}`,
      input.status,
      input.expiresAt ?? Date.now() + 3_600_000,
    )
}

function seed(d1: SqliteD1) {
  d1.database
    .prepare(
      `INSERT INTO users (id, tenant_id, status, created_at, updated_at)
       VALUES ('user-1', 'org_a', 'active', 1000, 1000)`,
    )
    .run()
  // Enrolled before the cutoff: must survive every rejected enrollment below.
  d1.database
    .prepare(
      `INSERT INTO passkey_credentials (
         id, tenant_id, user_id, credential_id, public_key, cose_alg, aaguid,
         credential_device_type, created_at, updated_at
       ) VALUES ('pk-old', 'org_a', 'user-1', 'cred-old', x'01', -7, x'00', 'singleDevice', 1000, 1000)`,
    )
    .run()
}

// The recovery credential cutoff as committed to D1: every session of the user is revoked.
function recoveryCutoff(d1: SqliteD1) {
  d1.database
    .prepare(`UPDATE sessions SET status = 'revoked' WHERE tenant_id = 'org_a' AND user_id = ?`)
    .run('user-1')
}

// Runs the cutoff right before the statement containing marker executes.
function cutoffBefore(d1: SqliteD1, marker: string): D1Database {
  return {
    prepare(sql: string) {
      const statement = d1.prepare(sql)
      if (!sql.includes(marker)) return statement
      const run = statement.run.bind(statement)
      statement.run = (async () => {
        recoveryCutoff(d1)
        return run()
      }) as typeof statement.run
      return statement
    },
    batch: d1.batch.bind(d1),
  } as unknown as D1Database
}

function passkeyIds(d1: SqliteD1): string[] {
  return (
    d1.database
      .prepare(`SELECT credential_id FROM passkey_credentials ORDER BY credential_id`)
      .all() as { credential_id: string }[]
  ).map((row) => row.credential_id)
}

function factorStatus(d1: SqliteD1, id: string): string | undefined {
  const row = d1.database.prepare(`SELECT status FROM mfa_factors WHERE id = ?`).get(id) as
    | { status: string }
    | undefined
  return row?.status
}

async function seedFactor(
  d1: SqliteD1,
  input: { id: string; userId?: string; type?: string; status?: string },
) {
  const ciphertext = await encryptTotpSecret(SECRET, KEK_RAW)
  d1.database
    .prepare(
      `INSERT INTO mfa_factors (
         id, tenant_id, user_id, factor_type, status, secret_ciphertext, created_at, updated_at
       ) VALUES (?, 'org_a', ?, ?, ?, ?, 1000, 1000)`,
    )
    .run(
      input.id,
      input.userId ?? 'user-1',
      input.type ?? 'totp',
      input.status ?? 'pending',
      ciphertext,
    )
}

async function totpCode(nowSec: number): Promise<string> {
  const msg = new Uint8Array(8)
  let counter = BigInt(Math.floor(nowSec / 30))
  for (let i = 7; i >= 0; i--) {
    msg[i] = Number(counter & 0xffn)
    counter >>= 8n
  }
  const key = await crypto.subtle.importKey(
    'raw',
    toBufferSource(SECRET),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  )
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg))
  const offset = (sig[19] ?? 0) & 0x0f
  const code =
    (((sig[offset] ?? 0) & 0x7f) << 24) |
    ((sig[offset + 1] ?? 0) << 16) |
    ((sig[offset + 2] ?? 0) << 8) |
    (sig[offset + 3] ?? 0)
  return String(code % 1_000_000).padStart(6, '0')
}

function makeReplayStore(): DurableObjectNamespace {
  const objects = new Map<string, ChallengeStore>()
  return {
    idFromName: (name: string) => name,
    get: (id: string) => ({
      fetch: (input: RequestInfo | URL, init?: RequestInit) => {
        let instance = objects.get(id)
        if (!instance) {
          instance = new ChallengeStore(
            new MockDurableObjectState() as unknown as DurableObjectState,
          )
          objects.set(id, instance)
        }
        return instance.fetch(new Request(input, init))
      },
    }),
  } as unknown as DurableObjectNamespace
}

function session(id: string, status: EnrollmentSession['status']): EnrollmentSession {
  return { sessionId: id, userId: 'user-1', status }
}

describe('passkey enrollment authorizing-session cutoff', () => {
  let d1: SqliteD1

  beforeEach(() => {
    d1 = makeDb()
    seed(d1)
  })

  afterEach(() => d1.close())

  function persist(target: D1Database, authz: EnrollmentSession, credentialId = 'cred-new') {
    return persistNewCredential({
      db: createTenantDb(target, TENANT),
      d1: target,
      tenantId: TENANT.tenantId,
      session: authz,
      credentialIdBase64: credentialId,
      verified: VERIFIED,
      transports: ['internal', 'bogus'],
      deviceName: 'Phone',
    })
  }

  it.each(['active', 'pending_mfa_setup'] as const)(
    'persists exactly one credential for a current %s session',
    async (status) => {
      seedSession(d1, { id: 'sess-1', status })
      await persist(d1 as unknown as D1Database, session('sess-1', status))
      expect(passkeyIds(d1)).toEqual(['cred-new', 'cred-old'])
      const row = d1.database
        .prepare(
          `SELECT user_id, rp_id, transports, revoked_at FROM passkey_credentials
            WHERE credential_id = 'cred-new'`,
        )
        .get()
      expect(row).toEqual({
        user_id: 'user-1',
        rp_id: 'acme.xid.dev',
        transports: '["internal"]',
        revoked_at: null,
      })
    },
  )

  it.each(['active', 'pending_mfa_setup'] as const)(
    'writes nothing when a recovery cutoff revokes the %s session right before the insert',
    async (status) => {
      seedSession(d1, { id: 'sess-1', status })
      await expect(
        persist(cutoffBefore(d1, 'INSERT INTO passkey_credentials'), session('sess-1', status)),
      ).rejects.toMatchObject({ code: 'unauthorized', httpStatus: 401 })
      expect(passkeyIds(d1)).toEqual(['cred-old'])
    },
  )

  it('rejects an expired session, a changed status and another user session', async () => {
    seedSession(d1, { id: 'sess-expired', status: 'active', expiresAt: Date.now() - 1 })
    seedSession(d1, { id: 'sess-setup', status: 'pending_mfa_setup' })
    seedSession(d1, { id: 'sess-other', userId: 'user-2', status: 'active' })
    const target = d1 as unknown as D1Database
    for (const authz of [
      session('sess-expired', 'active'),
      session('sess-setup', 'active'),
      session('sess-other', 'active'),
    ]) {
      await expect(persist(target, authz)).rejects.toMatchObject({ code: 'unauthorized' })
    }
    expect(passkeyIds(d1)).toEqual(['cred-old'])
  })
})

describe('pending TOTP activation authorizing-session cutoff', () => {
  let d1: SqliteD1

  beforeEach(() => {
    d1 = makeDb()
    seed(d1)
  })

  afterEach(() => d1.close())

  async function activate(target: D1Database, authz: EnrollmentSession, factorId = 'f-pending') {
    return activateTotp({
      ctx: TENANT,
      d1: target,
      replayStore: makeReplayStore(),
      kekRaw: KEK_RAW,
      session: authz,
      factorId,
      code: await totpCode(Math.floor(Date.now() / 1000)),
    })
  }

  it.each(['active', 'pending_mfa_setup'] as const)(
    'activates the pending factor for a current %s session',
    async (status) => {
      seedSession(d1, { id: 'sess-1', status })
      await seedFactor(d1, { id: 'f-pending' })
      const result = await activate(d1 as unknown as D1Database, session('sess-1', status))
      expect(result).toEqual({ ok: true, value: true })
      expect(factorStatus(d1, 'f-pending')).toBe('active')
    },
  )

  it.each(['active', 'pending_mfa_setup'] as const)(
    'leaves the factor pending when a recovery cutoff revokes the %s session right before the update',
    async (status) => {
      seedSession(d1, { id: 'sess-1', status })
      await seedFactor(d1, { id: 'f-pending' })
      await seedFactor(d1, { id: 'f-sms', type: 'sms', status: 'active' })
      const result = await activate(
        cutoffBefore(d1, 'UPDATE mfa_factors'),
        session('sess-1', status),
      )
      expect(result).toEqual({ ok: false, error: { reason: 'enrollment_not_current' } })
      expect(factorStatus(d1, 'f-pending')).toBe('pending')
      expect(factorStatus(d1, 'f-sms')).toBe('active')
      expect(passkeyIds(d1)).toEqual(['cred-old'])
    },
  )

  it('rejects an expired session and a factor that is not the user pending TOTP', async () => {
    seedSession(d1, { id: 'sess-expired', status: 'active', expiresAt: Date.now() - 1 })
    seedSession(d1, { id: 'sess-1', status: 'active' })
    await seedFactor(d1, { id: 'f-pending' })
    await seedFactor(d1, { id: 'f-sms', type: 'sms' })
    await seedFactor(d1, { id: 'f-other', userId: 'user-2' })
    const target = d1 as unknown as D1Database

    expect(await activate(target, session('sess-expired', 'active'))).toEqual({
      ok: false,
      error: { reason: 'enrollment_not_current' },
    })
    expect(await activate(target, session('sess-1', 'active'), 'f-sms')).toMatchObject({
      ok: false,
    })
    expect(await activate(target, session('sess-1', 'active'), 'f-other')).toEqual({
      ok: false,
      error: { reason: 'factor_not_found' },
    })
    expect(factorStatus(d1, 'f-pending')).toBe('pending')
    expect(factorStatus(d1, 'f-sms')).toBe('pending')
    expect(factorStatus(d1, 'f-other')).toBe('pending')
  })
})
