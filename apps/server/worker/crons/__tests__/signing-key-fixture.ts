// Shared D1 fixture for the daily-cron signing key tests.

import { asUnknown } from '../../me/__tests__/harness'
import { SqliteD1 } from '../../me/__tests__/sqlite-d1'

export const NOW = Date.now()
export const DAY_MS = 24 * 60 * 60 * 1000
export const KEK_RAW = new Uint8Array(32).fill(7)
const KEK_B64 = btoa(String.fromCharCode(...KEK_RAW))

export function seedKey(
  db: SqliteD1,
  input: {
    kid: string
    alg?: string
    status: string
    retireAfter?: number
    activatedAt?: number
    instanceId?: string
  },
): void {
  db.insert('instance_signing_keys', {
    id: `sk_${input.kid}`,
    instance_id: input.instanceId ?? 'inst_1',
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

export function rows(db: SqliteD1): Record<string, unknown>[] {
  return db.rows('SELECT kid, alg, status FROM instance_signing_keys ORDER BY kid')
}

export function env(db: SqliteD1): Env {
  return asUnknown<Env>({ DB: db.asD1(), KEK: KEK_B64 })
}
