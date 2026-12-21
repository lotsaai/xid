// Daily cron in the four-step rotation, ML-DSA-65 only: step 1 (publish next) and step 4 (retire).
// Steps 2-3 (promote_active) stay an explicit management action. The cron never creates a classical
// key and retires classical rows left in a visible status.

import { loadMlDsaSigningKey, planRotation } from '@xid-kit/crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { SIGNING_KEY_OVERLAP_MS } from '../../lib/ttl'
import { asUnknown } from '../../me/__tests__/harness'
import { SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { backfillRetiringKeyRetireAfter, rotateSigningKeysCheck } from '../daily'

const NOW = Date.now()
const DAY_MS = 24 * 60 * 60 * 1000
const KEK_RAW = new Uint8Array(32).fill(7)
const KEK_B64 = btoa(String.fromCharCode(...KEK_RAW))

function seedKey(
  db: SqliteD1,
  input: { kid: string; alg?: string; status: string; retireAfter?: number; activatedAt?: number },
): void {
  db.insert('instance_signing_keys', {
    id: `sk_${input.kid}`,
    instance_id: 'inst_1',
    kid: input.kid,
    alg: input.alg ?? 'ML-DSA-65',
    public_key_jwk: '{}',
    private_key_iv: new Uint8Array([1]),
    private_key_ciphertext: new Uint8Array([2]),
    private_key_tag: new Uint8Array([3]),
    kek_version: 1,
    status: input.status,
    activated_at: input.activatedAt ?? NOW - 1000,
    retire_after: input.retireAfter ?? null,
    created_at: NOW - 1000,
    updated_at: NOW - 1000,
  })
}

function rows(db: SqliteD1): Record<string, unknown>[] {
  return db.rows('SELECT kid, alg, status FROM instance_signing_keys ORDER BY kid')
}

function env(db: SqliteD1): Env {
  return asUnknown<Env>({ DB: db.asD1(), KEK: KEK_B64 })
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('rotateSigningKeysCheck', () => {
  it('publishes a native ML-DSA-65 next key for a stale active key, matching planRotation', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_active', status: 'active', activatedAt: NOW - 91 * DAY_MS })

    await rotateSigningKeysCheck(env(db))

    const [next] = db.rows(
      "SELECT kid, alg, public_key_jwk, private_key_iv, private_key_ciphertext, private_key_tag, kek_version FROM instance_signing_keys WHERE status = 'next'",
    )
    expect(next?.['alg']).toBe('ML-DSA-65')
    expect(String(next?.['kid'])).toMatch(/^pq_/)
    const jwk = JSON.parse(String(next?.['public_key_jwk'])) as Record<string, unknown>
    expect(Object.keys(jwk).sort()).toEqual(['alg', 'kty', 'pub'])
    expect(jwk).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65' })
    const loaded = await loadMlDsaSigningKey(
      {
        iv: new Uint8Array(next?.['private_key_iv'] as ArrayBuffer),
        ciphertext: new Uint8Array(next?.['private_key_ciphertext'] as ArrayBuffer),
        tag: new Uint8Array(next?.['private_key_tag'] as ArrayBuffer),
        kekVersion: Number(next?.['kek_version']),
        kid: String(next?.['kid']),
      },
      KEK_RAW,
    )
    expect(loaded.ok).toBe(true)
    expect(rows(db).find((r) => r['kid'] === 'pq_active')?.['status']).toBe('active')
    expect(
      planRotation([{ kid: 'pq_active', status: 'active' }], 'publish_next', String(next?.['kid'])),
    ).toEqual([
      { kid: 'pq_active', status: 'active' },
      { kid: next?.['kid'], status: 'next' },
    ])
  })

  it('never creates a classical key and retires leftover classical rows', async () => {
    const db = new SqliteD1()
    seedKey(db, {
      kid: 'es_active',
      alg: 'ES256',
      status: 'active',
      activatedAt: NOW - 91 * DAY_MS,
    })
    seedKey(db, { kid: 'es_next', alg: 'ES256', status: 'next' })
    seedKey(db, { kid: 'rs_retiring', alg: 'RS256', status: 'retiring', retireAfter: NOW + DAY_MS })
    seedKey(db, { kid: 'pq_active', status: 'active' })

    await rotateSigningKeysCheck(env(db))

    expect(rows(db)).toEqual([
      { kid: 'es_active', alg: 'ES256', status: 'retired' },
      { kid: 'es_next', alg: 'ES256', status: 'retired' },
      { kid: 'pq_active', alg: 'ML-DSA-65', status: 'active' },
      { kid: 'rs_retiring', alg: 'RS256', status: 'retired' },
    ])
  })

  it('retires only retiring keys past retire_after and never promotes', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_past', status: 'retiring', retireAfter: NOW - 1 })
    seedKey(db, { kid: 'pq_future', status: 'retiring', retireAfter: NOW + 60_000 })
    seedKey(db, { kid: 'pq_next', status: 'next' })
    seedKey(db, { kid: 'pq_active', status: 'active', activatedAt: NOW - 91 * DAY_MS })

    await rotateSigningKeysCheck(env(db))

    expect(rows(db)).toEqual([
      { kid: 'pq_active', alg: 'ML-DSA-65', status: 'active' },
      { kid: 'pq_future', alg: 'ML-DSA-65', status: 'retiring' },
      { kid: 'pq_next', alg: 'ML-DSA-65', status: 'next' },
      { kid: 'pq_past', alg: 'ML-DSA-65', status: 'retired' },
    ])
  })

  it('publishes nothing within the 90-day window', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_active', status: 'active', activatedAt: NOW - 30 * DAY_MS })

    await rotateSigningKeysCheck(env(db))

    expect(rows(db)).toEqual([{ kid: 'pq_active', alg: 'ML-DSA-65', status: 'active' }])
  })

  it('fails closed without native ML-DSA-65: no key, no classical fallback', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_active', status: 'active', activatedAt: NOW - 91 * DAY_MS })
    const unsupported = Object.assign(new Error('ML-DSA-65'), { name: 'NotSupportedError' })
    vi.spyOn(crypto.subtle, 'generateKey').mockRejectedValue(unsupported)
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined)

    await rotateSigningKeysCheck(env(db))

    expect(rows(db)).toEqual([{ kid: 'pq_active', alg: 'ML-DSA-65', status: 'active' }])
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'cron.daily.signing_key_unsupported' }),
    )
  })
})

describe('backfillRetiringKeyRetireAfter', () => {
  it('gives a retiring key without retire_after the full signing key overlap', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_retiring', status: 'retiring' })
    const before = Date.now()

    await backfillRetiringKeyRetireAfter(env(db))

    const [row] = db.rows(
      "SELECT retire_after FROM instance_signing_keys WHERE kid = 'pq_retiring'",
    )
    const retireAfter = Number(row?.['retire_after'])
    expect(retireAfter).toBeGreaterThanOrEqual(before + SIGNING_KEY_OVERLAP_MS)
    expect(retireAfter).toBeLessThanOrEqual(Date.now() + SIGNING_KEY_OVERLAP_MS)
  })
})
