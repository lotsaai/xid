// Daily cron and the ML-DSA-65 lane: PQ rows only get step 4 (retire), never generation or
// activation. Classical step 1 (publish next) is neither blocked nor triggered by PQ rows.

import { describe, expect, it } from 'vitest'
import { asUnknown } from '../../me/__tests__/harness'
import { SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { rotateSigningKeysCheck } from '../daily'

const NOW = Date.now()
const DAY_MS = 24 * 60 * 60 * 1000

function seedKey(
  db: SqliteD1,
  input: { kid: string; alg: string; status: string; retireAfter?: number; activatedAt?: number },
): void {
  db.insert('instance_signing_keys', {
    id: `sk_${input.kid}`,
    instance_id: 'inst_1',
    kid: input.kid,
    alg: input.alg,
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

function run(db: SqliteD1): Promise<void> {
  return rotateSigningKeysCheck(asUnknown<Env>({ DB: db.asD1(), KEK: btoa('k'.repeat(32)) }))
}

describe('rotateSigningKeysCheck ML-DSA-65 lane', () => {
  it('retires only retiring PQ keys past retire_after and never promotes or publishes', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_past', alg: 'ML-DSA-65', status: 'retiring', retireAfter: NOW - 1 })
    seedKey(db, {
      kid: 'pq_future',
      alg: 'ML-DSA-65',
      status: 'retiring',
      retireAfter: NOW + 60_000,
    })
    seedKey(db, { kid: 'pq_next', alg: 'ML-DSA-65', status: 'next' })
    // A PQ active key older than 90 days triggers no publish: publishing a PQ key is an admin
    // action only.
    seedKey(db, {
      kid: 'pq_active',
      alg: 'ML-DSA-65',
      status: 'active',
      activatedAt: NOW - 91 * DAY_MS,
    })

    await run(db)

    expect(rows(db)).toEqual([
      { kid: 'pq_active', alg: 'ML-DSA-65', status: 'active' },
      { kid: 'pq_future', alg: 'ML-DSA-65', status: 'retiring' },
      { kid: 'pq_next', alg: 'ML-DSA-65', status: 'next' },
      { kid: 'pq_past', alg: 'ML-DSA-65', status: 'retired' },
    ])
  })

  it('publishes a classical next for a stale classical active even while a PQ next is pending', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'k_active', alg: 'ES256', status: 'active', activatedAt: NOW - 91 * DAY_MS })
    seedKey(db, { kid: 'pq_next', alg: 'ML-DSA-65', status: 'next' })

    await run(db)

    const published = rows(db).filter((r) => !['k_active', 'pq_next'].includes(String(r['kid'])))
    expect(published).toEqual([
      { kid: expect.stringMatching(/^key_/), alg: 'ES256', status: 'next' },
    ])
    expect(rows(db).filter((r) => r['alg'] === 'ML-DSA-65')).toEqual([
      { kid: 'pq_next', alg: 'ML-DSA-65', status: 'next' },
    ])
  })
})
