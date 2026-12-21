import { describe, it, expect } from 'vitest'

import { SIGNING_KEY_OVERLAP_MS } from '../../lib/ttl'
import { SqliteD1 } from '../../me/__tests__/sqlite-d1'
import {
  backfillRetiringKeyRetireAfter,
  getPrevYearMonth,
  rotateSigningKeysCheck,
  shouldArchivePrevMonth,
} from '../daily'
import { DAY_MS, NOW, env, rows, seedKey } from './signing-key-fixture'

describe('getPrevYearMonth', () => {
  it('returns previous month in UTC', () => {
    expect(getPrevYearMonth(new Date('2026-03-15T12:00:00Z'))).toBe('2026-02')
    expect(getPrevYearMonth(new Date('2026-01-10T00:00:00Z'))).toBe('2025-12')
  })
})

describe('shouldArchivePrevMonth', () => {
  it('is true only on the first UTC day of month', () => {
    expect(shouldArchivePrevMonth(new Date('2026-06-01T00:00:01Z'))).toBe(true)
    expect(shouldArchivePrevMonth(new Date('2026-06-02T00:00:00Z'))).toBe(false)
  })
})

describe('rotateSigningKeysCheck retirement and window', () => {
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
