// Daily cron in the four-step rotation, ML-DSA-65 only: step 1 (publish next) and step 4 (retire).
// Steps 2-3 (promote_active) stay an explicit management action. The cron never creates a classical
// key and retires classical rows left in a visible status.

import { loadMlDsaSigningKey, planRotation } from '@xid-kit/crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { rotateSigningKeysCheck } from '../daily'
import { DAY_MS, KEK_RAW, NOW, env, rows, seedKey } from './signing-key-fixture'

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

  it('publishes a next key only for the instance whose active key is stale', async () => {
    const db = new SqliteD1()
    seedKey(db, { kid: 'pq_stale', status: 'active', activatedAt: NOW - 91 * DAY_MS })
    seedKey(db, {
      kid: 'pq_fresh',
      status: 'active',
      activatedAt: NOW - 30 * DAY_MS,
      instanceId: 'inst_2',
    })

    await rotateSigningKeysCheck(env(db))

    const published = db.rows(
      "SELECT instance_id, alg FROM instance_signing_keys WHERE status = 'next'",
    )
    expect(published).toEqual([{ instance_id: 'inst_1', alg: 'ML-DSA-65' }])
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
