// TenantContext reads only instance_signing_keys: visible alg=ML-DSA-65 rows (next/active/retiring)
// go only into pqSigningKeys; the classical signingKeys set and activeKid are unaffected. With no
// PQ rows, pqSigningKeys is absent.

import { resolveTenantContext } from '@xid-kit/db'
import { describe, expect, it } from 'vitest'
import { asUnknown } from '../../me/__tests__/harness'
import { seedOrganization, SqliteD1 } from '../../me/__tests__/sqlite-d1'

const NOW = Date.UTC(2026, 9, 9, 12)

function seed(db: SqliteD1): void {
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
  seedOrganization(db, { id: 'acme', tenantId: 'acme' })
}

function seedPq(db: SqliteD1, kid: string, status: string, alg = 'ML-DSA-65'): void {
  db.insert('instance_signing_keys', {
    id: `sk_${kid}`,
    instance_id: 'inst_1',
    kid,
    alg,
    public_key_jwk: JSON.stringify({ kty: 'AKP', alg: 'ML-DSA-65', pub: 'AA' }),
    private_key_iv: new Uint8Array([1]),
    private_key_ciphertext: new Uint8Array([2]),
    private_key_tag: new Uint8Array([3]),
    kek_version: 1,
    status,
    activated_at: null,
    retire_after: null,
    created_at: NOW,
    updated_at: NOW,
  })
}

async function resolve(db: SqliteD1) {
  const result = await resolveTenantContext(
    new Request('https://acme.xid.dev/jwks', { headers: { host: 'acme.xid.dev' } }),
    asUnknown({ DB: db.asD1() }),
  )
  if (!result.ok) throw new Error(`tenant not resolved: ${result.error.code}`)
  return result.value
}

describe('TenantContext pqSigningKeys', () => {
  it('omits pqSigningKeys when the instance has no PQ key', async () => {
    const db = new SqliteD1()
    seed(db)

    const ctx = await resolve(db)

    expect(ctx.pqSigningKeys).toBeUndefined()
  })

  it('partitions visible rows by alg and keeps the classical signer on the classical key', async () => {
    const db = new SqliteD1()
    seed(db)
    seedPq(db, 'pq_next', 'next')
    seedPq(db, 'pq_active', 'active')
    seedPq(db, 'pq_retired', 'retired')
    seedPq(db, 'k_active', 'active', 'ES256')
    seedPq(db, 'k_retiring', 'retiring', 'ES256')

    const ctx = await resolve(db)

    expect(ctx.pqSigningKeys?.map((k) => [k.kid, k.status]).sort()).toEqual([
      ['pq_active', 'active'],
      ['pq_next', 'next'],
    ])
    expect(ctx.signingKeys.keys.map((k) => [k.kid, k.alg]).sort()).toEqual([
      ['k_active', 'ES256'],
      ['k_retiring', 'ES256'],
    ])
    expect(ctx.signingKeys.activeKid).toBe('k_active')
    expect(ctx.signingKeys.defaultAlg).toBe('ES256')
  })

  it('never lets a PQ row become the classical activeKid fallback', async () => {
    const db = new SqliteD1()
    seed(db)
    seedPq(db, 'pq_active', 'active')

    const ctx = await resolve(db)

    expect(ctx.signingKeys).toEqual({ activeKid: '', defaultAlg: 'ES256', keys: [] })
    expect(ctx.pqSigningKeys?.map((k) => k.kid)).toEqual(['pq_active'])
  })
})
