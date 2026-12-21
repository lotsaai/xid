import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { JWKS_CACHE_TTL_SEC } from '../../lib/ttl'
import type { SessionData } from '../../lib/types'
import {
  asUnknown,
  buildApp,
  makeSession,
  stepUpCookieFor,
  TEST_PEPPER,
} from '../../me/__tests__/harness'
import { seedOrganization, seedUser, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { registerPlatformPqSigningKeyRoutes } from '../pq-signing-keys'
import { registerPlatformSigningKeyRoutes } from '../signing-keys'

vi.mock('../../lib/management-access', () => ({
  requireVerifiedManagementMutation: async () => undefined,
}))

const NOW = Date.UTC(2026, 9, 9, 12)
const HOUR_MS = 60 * 60 * 1000
const BASE = 'https://xid.dev/v1/platform/pq-signing-keys'
const KEK_B64 = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))

type Harness = {
  db: SqliteD1
  env: Env
  cacheDelete: ReturnType<typeof vi.fn>
  session: SessionData
}

function seedBase(db: SqliteD1): void {
  db.insert('instances', {
    id: 'inst_1',
    name: 'XID',
    primary_domain: 'xid.dev',
    mode: 'multi_tenant',
    default_locale: 'en',
    data_residency: 'us',
    mfa_policy: 'optional',
    password_policy: '{}',
    session_policy: '{}',
    status: 'active',
    created_at: NOW,
    updated_at: NOW,
  })
  seedOrganization(db, { id: 't_1', tenantId: 't_1' })
  seedUser(db, { id: 'u_admin', tenantId: 't_1' })
  db.insert('manager_assignments', {
    id: 'mgr_u_admin',
    tenant_id: 't_1',
    user_id: 'u_admin',
    manager_role: 'instance_manager',
    scope_type: 'instance',
    scope_id: null,
    created_at: NOW,
    updated_at: NOW,
  })
  db.insert('mfa_factors', {
    id: 'mfa_u_admin',
    tenant_id: 't_1',
    user_id: 'u_admin',
    factor_type: 'totp',
    status: 'active',
    is_default: 1,
    activated_at: NOW,
    created_at: NOW,
    updated_at: NOW,
  })
}

type SeedKey = { kid: string; status: string; createdAt: number }

function seedKey(db: SqliteD1, alg: string, input: SeedKey): void {
  db.insert('instance_signing_keys', {
    id: `sk_${input.kid}`,
    instance_id: 'inst_1',
    kid: input.kid,
    alg,
    public_key_jwk: JSON.stringify(
      alg === 'ML-DSA-65' ? { kty: 'AKP', alg, pub: 'AA' } : { kty: 'EC', crv: 'P-256' },
    ),
    private_key_iv: new Uint8Array([1]),
    private_key_ciphertext: new Uint8Array([2]),
    private_key_tag: new Uint8Array([3]),
    kek_version: 1,
    status: input.status,
    activated_at: input.status === 'active' ? input.createdAt : null,
    retire_after: null,
    created_at: input.createdAt,
    updated_at: input.createdAt,
  })
}

const seedPqKey = (db: SqliteD1, input: SeedKey) => seedKey(db, 'ML-DSA-65', input)
const seedClassicalKey = (db: SqliteD1, input: SeedKey) => seedKey(db, 'ES256', input)

function harness(): Harness {
  const db = new SqliteD1()
  seedBase(db)
  const cacheDelete = vi.fn(async () => undefined)
  const env = asUnknown<Env>({
    DB: db.asD1(),
    CACHE: { delete: cacheDelete },
    AUDIT_QUEUE: { send: vi.fn(async () => undefined) },
    PEPPER: TEST_PEPPER,
    KEK: KEK_B64,
  })
  return { db, env, cacheDelete, session: makeSession({ userId: 'u_admin' }) }
}

async function post(
  h: Harness,
  path: string,
  withStepUp = true,
  route: { base: string; register: typeof registerPlatformPqSigningKeyRoutes } = {
    base: BASE,
    register: registerPlatformPqSigningKeyRoutes,
  },
): Promise<Response> {
  const headers: Record<string, string> = withStepUp
    ? { cookie: await stepUpCookieFor(h.session) }
    : {}
  return buildApp({ register: route.register, session: h.session }).request(
    `${route.base}${path}`,
    { method: 'POST', headers },
    h.env,
  )
}

const CLASSICAL = {
  base: 'https://xid.dev/v1/platform/signing-keys',
  register: registerPlatformSigningKeyRoutes,
}

function statuses(db: SqliteD1, lane: 'pq' | 'classical'): Record<string, unknown> {
  const op = lane === 'pq' ? '=' : '<>'
  return Object.fromEntries(
    db
      .rows(`SELECT kid, status FROM instance_signing_keys WHERE alg ${op} 'ML-DSA-65'`)
      .map((row) => [row['kid'], row['status']]),
  )
}

const pqStatuses = (db: SqliteD1) => statuses(db, 'pq')

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(NOW)
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('POST /v1/platform/pq-signing-keys', () => {
  it('publishes an encrypted ML-DSA-65 next key into instance_signing_keys', async () => {
    const h = harness()

    const res = await post(h, '')
    const rows = h.db.rows('SELECT * FROM instance_signing_keys')
    const raw = await res.text()

    expect(res.status).toBe(201)
    expect(raw).not.toMatch(/private|ciphertext|kek/i)
    expect(rows).toHaveLength(1)
    expect(rows[0]).toMatchObject({ alg: 'ML-DSA-65', status: 'next', kek_version: 1 })
    expect(String(rows[0]?.['kid'])).toMatch(/^pq_/)
    expect(JSON.parse(String(rows[0]?.['public_key_jwk']))).toMatchObject({ kty: 'AKP' })
    // The /jwks cache key includes the PQ kid set, so publishing needs no KV purge.
    expect(h.cacheDelete).not.toHaveBeenCalled()
    expect(
      h.db.rows(
        "SELECT id FROM platform_audit_outbox WHERE action = 'platform.pq_signing_key.published'",
      ),
    ).toHaveLength(1)
  })

  it('publishes alongside a pending classical next key without touching it', async () => {
    const h = harness()
    seedClassicalKey(h.db, {
      kid: 'k_active',
      status: 'active',
      createdAt: NOW - 30 * 24 * HOUR_MS,
    })
    seedClassicalKey(h.db, { kid: 'k_next', status: 'next', createdAt: NOW - HOUR_MS })

    const res = await post(h, '')

    expect(res.status).toBe(201)
    expect(statuses(h.db, 'classical')).toEqual({ k_active: 'active', k_next: 'next' })
    expect(Object.values(pqStatuses(h.db))).toEqual(['next'])
  })

  it('returns 409 and writes nothing while another PQ next key exists', async () => {
    const h = harness()
    seedPqKey(h.db, { kid: 'pq_pending', status: 'next', createdAt: NOW - HOUR_MS })

    const res = await post(h, '')

    expect(res.status).toBe(409)
    expect(Object.keys(pqStatuses(h.db))).toEqual(['pq_pending'])
    expect(h.db.rows('SELECT id FROM platform_audit_outbox')).toHaveLength(0)
  })

  it('returns 503 without writing when the runtime lacks ML-DSA-65', async () => {
    const h = harness()
    vi.spyOn(crypto.subtle, 'generateKey').mockImplementation(() => {
      throw new DOMException('Unrecognized algorithm', 'NotSupportedError')
    })

    const res = await post(h, '')

    expect(res.status).toBe(503)
    expect(pqStatuses(h.db)).toEqual({})
  })

  it('requires a fresh step-up', async () => {
    const h = harness()

    const res = await post(h, '', false)

    expect(res.status).toBe(401)
    expect(pqStatuses(h.db)).toEqual({})
  })
})

describe('POST /v1/platform/pq-signing-keys/:kid/activate', () => {
  it('refuses to activate a key still inside the JWKS cache window', async () => {
    const h = harness()
    seedPqKey(h.db, {
      kid: 'pq_new',
      status: 'next',
      createdAt: NOW - JWKS_CACHE_TTL_SEC * 1000 + 1,
    })

    const res = await post(h, '/pq_new/activate')

    expect(res.status).toBe(409)
    expect(pqStatuses(h.db)).toEqual({ pq_new: 'next' })
  })

  it('promotes a warm next key and moves the previous active key to retiring', async () => {
    const h = harness()
    seedClassicalKey(h.db, {
      kid: 'k_active',
      status: 'active',
      createdAt: NOW - 30 * 24 * HOUR_MS,
    })
    seedPqKey(h.db, { kid: 'pq_old', status: 'active', createdAt: NOW - 30 * 24 * HOUR_MS })
    seedPqKey(h.db, { kid: 'pq_new', status: 'next', createdAt: NOW - 2 * HOUR_MS })

    const res = await post(h, '/pq_new/activate')
    const retiring = h.db.rows(
      "SELECT retire_after FROM instance_signing_keys WHERE kid = 'pq_old'",
    )

    expect(res.status).toBe(200)
    expect(pqStatuses(h.db)).toEqual({ pq_old: 'retiring', pq_new: 'active' })
    expect(statuses(h.db, 'classical')).toEqual({ k_active: 'active' })
    expect(Number(retiring[0]?.['retire_after'])).toBeGreaterThan(NOW)
    expect(
      h.db.rows(
        "SELECT id FROM platform_audit_outbox WHERE action = 'platform.pq_signing_key.activated'",
      ),
    ).toHaveLength(1)
  })
})

describe('signing key lane isolation', () => {
  it('PQ activation refuses a classical next kid', async () => {
    const h = harness()
    seedClassicalKey(h.db, { kid: 'k_next', status: 'next', createdAt: NOW - 2 * HOUR_MS })

    const res = await post(h, '/k_next/activate')

    expect(res.status).toBe(404)
    expect(statuses(h.db, 'classical')).toEqual({ k_next: 'next' })
  })

  it('classical activation neither lists nor activates a PQ kid', async () => {
    const h = harness()
    seedClassicalKey(h.db, {
      kid: 'k_active',
      status: 'active',
      createdAt: NOW - 30 * 24 * HOUR_MS,
    })
    seedPqKey(h.db, { kid: 'pq_next', status: 'next', createdAt: NOW - 2 * HOUR_MS })

    const res = await post(h, '/pq_next/activate', true, CLASSICAL)

    expect(res.status).toBe(404)
    expect(pqStatuses(h.db)).toEqual({ pq_next: 'next' })
    expect(statuses(h.db, 'classical')).toEqual({ k_active: 'active' })
  })

  it('classical activation leaves the PQ active key in place', async () => {
    const h = harness()
    seedClassicalKey(h.db, { kid: 'k_old', status: 'active', createdAt: NOW - 30 * 24 * HOUR_MS })
    seedClassicalKey(h.db, { kid: 'k_new', status: 'next', createdAt: NOW - 2 * HOUR_MS })
    seedPqKey(h.db, { kid: 'pq_active', status: 'active', createdAt: NOW - 30 * 24 * HOUR_MS })

    const res = await post(h, '/k_new/activate', true, CLASSICAL)

    expect(res.status).toBe(200)
    expect(statuses(h.db, 'classical')).toEqual({ k_old: 'retiring', k_new: 'active' })
    expect(pqStatuses(h.db)).toEqual({ pq_active: 'active' })
  })

  it('enforces one next per lane and one PQ active per instance', () => {
    const h = harness()
    seedClassicalKey(h.db, { kid: 'k_next', status: 'next', createdAt: NOW })
    seedPqKey(h.db, { kid: 'pq_next', status: 'next', createdAt: NOW })
    seedPqKey(h.db, { kid: 'pq_active', status: 'active', createdAt: NOW })

    expect(() =>
      seedClassicalKey(h.db, { kid: 'k_next2', status: 'next', createdAt: NOW }),
    ).toThrow(/UNIQUE/)
    expect(() => seedPqKey(h.db, { kid: 'pq_next2', status: 'next', createdAt: NOW })).toThrow(
      /UNIQUE/,
    )
    expect(() => seedPqKey(h.db, { kid: 'pq_active2', status: 'active', createdAt: NOW })).toThrow(
      /UNIQUE/,
    )
  })
})
