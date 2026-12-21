// Bulk access-token revocation on a migrated SQLite D1, at the edge of the acceptance window. Both
// lanes accept a token while floor(now / 1000) <= exp + 60, so through (exp + 61) * 1000 - 1 ms.
// Every bulk path must denylist a token at that final accepted millisecond, even right after the
// hourly cleanup ran, and copy nothing at the first invalid millisecond. Tenant, subject, client and
// family guards, duplicate rows and the copied exp must not change.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hashRefreshToken } from '@xid-kit/protocol'
import type { TenantContext } from '@xid-kit/types'
import { runHourly } from '../../crons/hourly'
import { seedOrganization, seedUser, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { grantRefreshToken, revokeFamiliesForCode } from '../../oidc/token-grants'
import type { TokenContext } from '../../oidc/token-issue'
import { completePrivacyErasure } from '../../privacy/erasure'
import { deactivateDirectoryAccount } from '../../scim/user-deprovisioning'
import {
  revokeUserCredentials,
  userCredentialRevocationStatements,
} from '../revoke-user-credentials'

const EXP = 1_800_000_000
const EXP_MS = EXP * 1000
const LAST_ACCEPTED_MS = (EXP + 61) * 1000 - 1
const FIRST_INVALID_MS = (EXP + 61) * 1000
const REPLAYED_REFRESH = 'replayed-refresh-token'

const TENANT_A = { tenantId: 'org_a', issuer: 'https://a.example' } as TenantContext

type Issuance = {
  jti: string
  tenantId: string
  subject: string
  clientId: string
  code: string | null
  family: string | null
}

// Same exp for every row, so only the guards decide which ones a path copies.
const ISSUANCES: Issuance[] = [
  {
    jti: 'a-target',
    tenantId: 'org_a',
    subject: 'user-1',
    clientId: 'cli_a',
    code: 'code-1',
    family: 'fam-1',
  },
  {
    jti: 'b-other-tenant',
    tenantId: 'org_b',
    subject: 'user-1',
    clientId: 'cli_a',
    code: 'code-1',
    family: 'fam-1',
  },
  {
    jti: 'c-other-subject',
    tenantId: 'org_a',
    subject: 'user-2',
    clientId: 'cli_a',
    code: 'code-2',
    family: 'fam-2',
  },
  {
    jti: 'd-other-client',
    tenantId: 'org_a',
    subject: 'user-1',
    clientId: 'cli_b',
    code: null,
    family: 'fam-3',
  },
  {
    jti: 'e-family-linked',
    tenantId: 'org_a',
    subject: 'svc-x',
    clientId: 'cli_a',
    code: null,
    family: 'fam-1',
  },
  {
    jti: 'f-already-revoked',
    tenantId: 'org_a',
    subject: 'user-1',
    clientId: 'cli_a',
    code: 'code-1',
    family: 'fam-1',
  },
]

let db: SqliteD1

async function seed(): Promise<void> {
  db = new SqliteD1()
  seedOrganization(db, { id: 'org_a', tenantId: 'org_a' })
  seedOrganization(db, { id: 'org_b', tenantId: 'org_b' })
  seedUser(db, { id: 'user-1', tenantId: 'org_a' })
  seedUser(db, { id: 'user-2', tenantId: 'org_a' })
  for (const row of ISSUANCES) {
    db.insert('access_token_issuances', {
      id: `iss_${row.jti}`,
      tenant_id: row.tenantId,
      jti: row.jti,
      client_id: row.clientId,
      subject: row.subject,
      authorization_code: row.code,
      refresh_family_id: row.family,
      expires_at: EXP_MS,
      created_at: EXP_MS - 600_000,
    })
  }
  const tokenHash = await hashRefreshToken(REPLAYED_REFRESH)
  for (const [id, tenantId, family, userId, code, hash] of [
    ['rt-1', 'org_a', 'fam-1', 'user-1', 'code-1', tokenHash],
    ['rt-2', 'org_a', 'fam-2', 'user-2', 'code-2', 'hash-2'],
    ['rt-3', 'org_a', 'fam-3', 'user-1', null, 'hash-3'],
    ['rt-b', 'org_b', 'fam-1', 'user-1', 'code-1', 'hash-b'],
  ] as const) {
    db.insert('refresh_tokens', {
      id,
      tenant_id: tenantId,
      token_hash: hash,
      family_id: family,
      authorization_code: code,
      user_id: userId,
      client_id: 'cli_a',
      scope: 'openid',
      // rt-1 was already rotated, so presenting it again is a replay.
      revoked_at: id === 'rt-1' ? EXP_MS - 300_000 : null,
      expires_at: EXP_MS + 86_400_000,
      absolute_expires_at: EXP_MS + 86_400_000,
      created_at: EXP_MS - 600_000,
    })
  }
  // Every path selects this token too; its earlier revocation keeps its own timestamps.
  db.insert('access_token_revocations', {
    id: 'atr_earlier',
    tenant_id: 'org_a',
    jti: 'f-already-revoked',
    client_id: 'cli_a',
    subject: 'user-1',
    expires_at: EXP_MS,
    revoked_at: EXP_MS - 1000,
    created_at: EXP_MS - 1000,
  })
  db.insert('privacy_requests', {
    id: 'pr-1',
    tenant_id: 'org_a',
    user_id: 'user-1',
    request_type: 'delete',
    status: 'processing',
    created_at: EXP_MS - 600_000,
    updated_at: EXP_MS - 600_000,
  })
}

function env(): Env {
  const ok = { fetch: async () => new Response('{}', { status: 200 }) }
  return {
    DB: db.asD1(),
    SESSION_REVOCATION: { idFromName: (name: string) => name, get: () => ok },
    STORAGE: { delete: async () => undefined },
    AUDIT_QUEUE: { send: async () => undefined },
    SCIM_OUTBOUND_QUEUE: { send: async () => undefined },
  } as unknown as Env
}

function honoContext(): never {
  return {
    env: env(),
    executionCtx: { waitUntil: () => undefined, passThroughOnException: () => undefined },
    get: (key: string) => (key === 'tenant' ? TENANT_A : undefined),
  } as never
}

function tokenContext(at: number): TokenContext {
  return {
    c: honoContext(),
    client: { clientType: 'confidential' },
    clientId: 'cli_a',
    dpopJkt: null,
    mtlsCertThumbprint: null,
    form: { grant_type: 'refresh_token', refresh_token: REPLAYED_REFRESH },
    now: Math.floor(at / 1000),
  } as unknown as TokenContext
}

type BulkPath = {
  revoke: (at: number) => Promise<void>
  // The revoked_at / created_at the path stamps on rows it writes.
  stamp: (at: number) => number
  // Rows the path must newly denylist at the final accepted millisecond.
  jtis: string[]
}

const PATHS: [string, BulkPath][] = [
  [
    'user credential cutoff (lib/revoke-user-credentials.ts)',
    {
      revoke: async (at) => {
        await db.batch(userCredentialRevocationStatements(env(), TENANT_A, 'user-1', { nowMs: at }))
      },
      stamp: (at) => at,
      jtis: ['a-target', 'd-other-client'],
    },
  ],
  [
    'application authorization (lib/revoke-user-credentials.ts clientId)',
    {
      // Reads Date.now(), which each test sets to the instant under test.
      revoke: () => revokeUserCredentials(env(), TENANT_A, 'user-1', { clientId: 'cli_a' }),
      stamp: (at) => at,
      jtis: ['a-target'],
    },
  ],
  [
    'authorization code replay (oidc/token-grants.ts)',
    {
      revoke: (at) => revokeFamiliesForCode(tokenContext(at), 'code-1'),
      stamp: (at) => Math.floor(at / 1000) * 1000,
      jtis: ['a-target', 'e-family-linked'],
    },
  ],
  [
    'refresh token family replay (oidc/token-grants.ts)',
    {
      revoke: async (at) => {
        const result = await grantRefreshToken(tokenContext(at))
        expect(result.ok).toBe(false)
      },
      stamp: (at) => Math.floor(at / 1000) * 1000,
      jtis: ['a-target', 'e-family-linked'],
    },
  ],
  [
    'privacy erasure (privacy/erasure.ts)',
    {
      revoke: (at) =>
        completePrivacyErasure(env(), {
          requestId: 'pr-1',
          tenantId: 'org_a',
          userId: 'user-1',
          now: at,
        }),
      stamp: (at) => at,
      jtis: ['a-target', 'd-other-client'],
    },
  ],
  [
    'SCIM deprovisioning (scim/user-deprovisioning.ts)',
    {
      // Reads Date.now(), which each test sets to the instant under test.
      revoke: () =>
        deactivateDirectoryAccount(honoContext(), {
          tenant: TENANT_A,
          userId: 'user-1',
          orgId: 'org_a',
          directoryId: 'dir-1',
          reason: 'deactivated',
        }),
      stamp: (at) => at,
      jtis: ['a-target', 'd-other-client', 'e-family-linked'],
    },
  ],
]

function denylist(): Record<string, unknown>[] {
  return db.rows(
    `SELECT tenant_id, jti, client_id, subject, expires_at, revoked_at, created_at
       FROM access_token_revocations ORDER BY tenant_id, jti`,
  )
}

function issuanceJtis(): string[] {
  return db
    .rows(`SELECT tenant_id || '/' || jti AS k FROM access_token_issuances ORDER BY k`)
    .map((row) => String(row['k']))
}

const EARLIER = {
  tenant_id: 'org_a',
  jti: 'f-already-revoked',
  client_id: 'cli_a',
  subject: 'user-1',
  expires_at: EXP_MS,
  revoked_at: EXP_MS - 1000,
  created_at: EXP_MS - 1000,
}

function copied(jti: string, stamp: number): Record<string, unknown> {
  const row = ISSUANCES.find((issuance) => issuance.jti === jti)!
  return {
    tenant_id: row.tenantId,
    jti,
    client_id: row.clientId,
    subject: row.subject,
    expires_at: EXP_MS,
    revoked_at: stamp,
    created_at: stamp,
  }
}

async function hourlyAt(at: number): Promise<void> {
  vi.setSystemTime(at)
  await runHourly(env())
}

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'] })
  await seed()
})

afterEach(() => {
  vi.useRealTimers()
})

describe.each(PATHS)('%s', (_name, path) => {
  it('denylists a token at its final accepted millisecond after the hourly cleanup ran', async () => {
    const allIssuances = issuanceJtis()
    await hourlyAt(LAST_ACCEPTED_MS)
    // The cleanup leaves every tracked issuance row and the still-relevant earlier revocation.
    expect(issuanceJtis()).toEqual(allIssuances)
    expect(denylist()).toEqual([EARLIER])

    vi.setSystemTime(LAST_ACCEPTED_MS)
    await path.revoke(LAST_ACCEPTED_MS)

    const stamp = path.stamp(LAST_ACCEPTED_MS)
    expect(denylist()).toEqual(
      [EARLIER, ...path.jtis.map((jti) => copied(jti, stamp))].sort((x, y) =>
        String(x['jti']).localeCompare(String(y['jti'])),
      ),
    )

    // The rows outlive another cleanup in the same millisecond and go at the first invalid one.
    await hourlyAt(LAST_ACCEPTED_MS)
    expect(denylist()).toHaveLength(1 + path.jtis.length)
    await hourlyAt(FIRST_INVALID_MS)
    expect(denylist()).toEqual([])
  })

  it('copies nothing at the first invalid millisecond', async () => {
    vi.setSystemTime(FIRST_INVALID_MS)
    await path.revoke(FIRST_INVALID_MS)

    expect(denylist()).toEqual([EARLIER])
  })
})

describe('issuance row retention', () => {
  it('no hourly cleanup removes an issuance row, even long after the acceptance window', async () => {
    const allIssuances = issuanceJtis()
    for (const at of [EXP_MS, LAST_ACCEPTED_MS, FIRST_INVALID_MS, EXP_MS + 30 * 86_400_000]) {
      await hourlyAt(at)
      expect([at, issuanceJtis()]).toEqual([at, allIssuances])
    }
  })
})
